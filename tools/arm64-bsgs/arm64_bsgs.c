/*
 * arm64_bsgs.c - High-throughput multi-threaded secp256k1 Baby-Step Giant-Step
 * (BSGS) engine tuned for Apple Silicon (ARM64) and portable 64-bit POSIX CPUs.
 *
 * Copyright (c) 2026 cryptocoder (https://cryptocoder.org)
 * SPDX-License-Identifier: MIT
 *
 * Architecture highlights:
 *   1. Custom 4x64-bit secp256k1 prime-field arithmetic (2^256 - 2^32 - 977)
 *      using native 64x64->128-bit multiplies (ARM64 MUL/UMULH).
 *   2. Montgomery batch inversion (BATCH_SIZE = 1024) amortizing 1 modular
 *      inversion across 1,024 affine point additions, with exact handling of
 *      identity, doubling, and inverse special lanes.
 *   3. x-only negation symmetry halving baby-table memory and search operations
 *      for signed intervals [-W, +W] and arbitrary non-zero strides.
 *   4. 64-way sharded open-addressing hash table with Shift-Mixed Fibonacci
 *      hashing, thread-partitioned dynamic shard growth (immune to skewed-key
 *      hangs while respecting --max-ram-mb), and unlimited collision probing
 *      (zero silent truncation).
 *   5. Exact 264-bit split-position Base58Check compressed-WIF BSGS solver
 *      (held in 320-bit integers) supporting any subset of unknown '?' slots
 *      (including pos 0 K/L restriction and exact carry bounds for trailing
 *      checksum slots 45..51), with zero scalar multiplications in both outer
 *      and inner worker loops.
 *   6. Self-contained C99 SHA-256 (zero OpenSSL dependency; links only
 *      libsecp256k1 + pthreads). Every match is independently re-verified via
 *      libsecp256k1 before acceptance.
 *
 * Build (macOS Apple Silicon with Homebrew libsecp256k1):
 *   clang -O3 -mcpu=native -Wall -Wextra -Werror \
 *     -I/opt/homebrew/include -L/opt/homebrew/lib \
 *     arm64_bsgs.c -lsecp256k1 -lpthread -o arm64-bsgs
 *
 * Exit codes:
 *   0 - Completed cleanly (MATCH_FOUND / MATCH_WRITTEN / NO_MATCH / selftest PASS)
 *   1 - Selftest failure
 *   2 - Invalid CLI arguments, malformed input, or memory budget exceeded
 *   3 - Failed to persist a recovered key to --out
 */

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <secp256k1.h>

#define BATCH_SIZE        1024
#define NUM_SHARDS        64
#define SHARD_SHIFT       58 /* top 6 bits of mixed 64-bit key */
#define DEFAULT_MAX_RAM_MB 4096ULL
#define MAX_SUPPORTED_WIDTH (1ULL << 56)

typedef struct { uint64_t d[4]; } u256;
typedef struct { uint64_t d[5]; } u320;
typedef struct { u256 x, y; int inf; } pt_aff;
typedef struct { u256 x, y, z; int inf; } pt_jac;

static secp256k1_context *g_secp_ctx = NULL;

/* ============================================================================
 * 0. Self-contained C99 SHA-256 (FIPS 180-4, zero OpenSSL dependency)
 * ============================================================================ */

static const uint32_t SHA256_K[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32U - n)); }

static void sha256_compress(uint32_t state[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16) |
               ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=state[0], b=state[1], c=state[2], d=state[3];
    uint32_t e=state[4], f=state[5], g=state[6], h=state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
    state[4]+=e; state[5]+=f; state[6]+=g; state[7]+=h;
}

static void sha256_compute(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    size_t pos = 0;
    while (pos + 64 <= len) {
        sha256_compress(state, data + pos);
        pos += 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem > 0) memcpy(tail, data + pos, rem);
    tail[rem] = 0x80;
    size_t total_blks = (rem + 9 <= 64) ? 1 : 2;
    uint64_t bitlen = (uint64_t)len * 8ULL;
    size_t len_off = total_blks * 64 - 8;
    for (int i = 0; i < 8; i++) tail[len_off + i] = (uint8_t)(bitlen >> (56 - 8 * i));
    sha256_compress(state, tail);
    if (total_blks == 2) sha256_compress(state, tail + 64);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(state[i] >> 24);
        out[i*4+1] = (uint8_t)(state[i] >> 16);
        out[i*4+2] = (uint8_t)(state[i] >> 8);
        out[i*4+3] = (uint8_t)(state[i]);
    }
}

/* ============================================================================
 * 1. secp256k1 Constants & 256-bit Helpers
 * ============================================================================ */

static const u256 SECP_P = {{
    0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL
}};
static const uint64_t SECP_C = 0x1000003D1ULL; /* 2^256 - p */

static const u256 SECP_N = {{
    0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL,
    0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL
}};

static const u256 TWO256_MOD_N = {{
    0x402DA1732FC9BEBFULL, 0x4551231950B75FC4ULL,
    0x0000000000000001ULL, 0x0000000000000000ULL
}};

static const pt_aff SECP_G = {
    {{0x59F2815B16F81798ULL, 0x029BFCDB2DCE28D9ULL,
      0x55A06295CE870B07ULL, 0x79BE667EF9DCBBACULL}},
    {{0x9C47D08FFB10D4B8ULL, 0xFD17B448A6855419ULL,
      0x5DA4FBFC0E1108A8ULL, 0x483ADA7726A3C465ULL}},
    0
};

static inline double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static inline int u256_is_zero(const u256 *a) {
    return (a->d[0] | a->d[1] | a->d[2] | a->d[3]) == 0;
}

static inline int u256_eq(const u256 *a, const u256 *b) {
    return ((a->d[0] ^ b->d[0]) | (a->d[1] ^ b->d[1]) |
            (a->d[2] ^ b->d[2]) | (a->d[3] ^ b->d[3])) == 0;
}

static inline int u256_cmp(const u256 *a, const u256 *b) {
    for (int i = 3; i >= 0; i--) {
        if (a->d[i] != b->d[i]) return a->d[i] > b->d[i] ? 1 : -1;
    }
    return 0;
}

static inline void u256_from_be32(u256 *r, const uint8_t b[32]) {
    for (int i = 0; i < 4; i++) {
        int off = (3 - i) * 8;
        r->d[i] = ((uint64_t)b[off] << 56) | ((uint64_t)b[off+1] << 48) |
                  ((uint64_t)b[off+2] << 40) | ((uint64_t)b[off+3] << 32) |
                  ((uint64_t)b[off+4] << 24) | ((uint64_t)b[off+5] << 16) |
                  ((uint64_t)b[off+6] << 8)  | ((uint64_t)b[off+7]);
    }
}

static inline void u256_to_be32(uint8_t b[32], const u256 *a) {
    for (int i = 0; i < 4; i++) {
        int off = (3 - i) * 8;
        uint64_t v = a->d[i];
        b[off]   = (uint8_t)(v >> 56); b[off+1] = (uint8_t)(v >> 48);
        b[off+2] = (uint8_t)(v >> 40); b[off+3] = (uint8_t)(v >> 32);
        b[off+4] = (uint8_t)(v >> 24); b[off+5] = (uint8_t)(v >> 16);
        b[off+6] = (uint8_t)(v >> 8);  b[off+7] = (uint8_t)(v);
    }
}

/* ============================================================================
 * 2. Prime-Field Arithmetic mod p = 2^256 - 2^32 - 977 (4x64-bit)
 * ============================================================================ */

static inline void fe_sub_p(u256 *r, const u256 *a) {
    __uint128_t acc = (__uint128_t)a->d[0] + SECP_C;
    r->d[0] = (uint64_t)acc;
    acc = (__uint128_t)a->d[1] + (acc >> 64);
    r->d[1] = (uint64_t)acc;
    acc = (__uint128_t)a->d[2] + (acc >> 64);
    r->d[2] = (uint64_t)acc;
    r->d[3] = a->d[3] + (uint64_t)(acc >> 64);
}

static inline void fe_add(u256 *r, const u256 *a, const u256 *b) {
    __uint128_t c = (__uint128_t)a->d[0] + b->d[0];
    r->d[0] = (uint64_t)c;
    c = (__uint128_t)a->d[1] + b->d[1] + (c >> 64);
    r->d[1] = (uint64_t)c;
    c = (__uint128_t)a->d[2] + b->d[2] + (c >> 64);
    r->d[2] = (uint64_t)c;
    c = (__uint128_t)a->d[3] + b->d[3] + (c >> 64);
    r->d[3] = (uint64_t)c;
    if ((c >> 64) || u256_cmp(r, &SECP_P) >= 0) fe_sub_p(r, r);
}

static inline void fe_sub(u256 *r, const u256 *a, const u256 *b) {
    unsigned __int128 d0 = (unsigned __int128)a->d[0] - b->d[0];
    uint64_t borrow = (uint64_t)(d0 >> 127);
    r->d[0] = (uint64_t)d0;
    unsigned __int128 d1 = (unsigned __int128)a->d[1] - b->d[1] - borrow;
    borrow = (uint64_t)(d1 >> 127);
    r->d[1] = (uint64_t)d1;
    unsigned __int128 d2 = (unsigned __int128)a->d[2] - b->d[2] - borrow;
    borrow = (uint64_t)(d2 >> 127);
    r->d[2] = (uint64_t)d2;
    unsigned __int128 d3 = (unsigned __int128)a->d[3] - b->d[3] - borrow;
    borrow = (uint64_t)(d3 >> 127);
    r->d[3] = (uint64_t)d3;
    if (borrow) {
        unsigned __int128 x0 = (unsigned __int128)r->d[0] - SECP_C;
        uint64_t bw = (uint64_t)(x0 >> 127);
        r->d[0] = (uint64_t)x0;
        unsigned __int128 x1 = (unsigned __int128)r->d[1] - bw;
        bw = (uint64_t)(x1 >> 127);
        r->d[1] = (uint64_t)x1;
        unsigned __int128 x2 = (unsigned __int128)r->d[2] - bw;
        bw = (uint64_t)(x2 >> 127);
        r->d[2] = (uint64_t)x2;
        r->d[3] -= bw;
    }
}

static inline void fe_neg(u256 *r, const u256 *a) {
    if (u256_is_zero(a)) {
        r->d[0] = r->d[1] = r->d[2] = r->d[3] = 0;
        return;
    }
    fe_sub(r, &SECP_P, a);
}

static inline void fe_reduce_512(u256 *r, const uint64_t t[8]) {
    __uint128_t s;
    uint64_t r0, r1, r2, r3, hi;

    s = (__uint128_t)t[0] + (__uint128_t)t[4] * SECP_C;
    r0 = (uint64_t)s;
    s = (__uint128_t)t[1] + (__uint128_t)t[5] * SECP_C + (s >> 64);
    r1 = (uint64_t)s;
    s = (__uint128_t)t[2] + (__uint128_t)t[6] * SECP_C + (s >> 64);
    r2 = (uint64_t)s;
    s = (__uint128_t)t[3] + (__uint128_t)t[7] * SECP_C + (s >> 64);
    r3 = (uint64_t)s;
    hi = (uint64_t)(s >> 64);

    __uint128_t hc = (__uint128_t)hi * SECP_C;
    s = (__uint128_t)r0 + (uint64_t)hc;
    r0 = (uint64_t)s;
    s = (__uint128_t)r1 + (uint64_t)(hc >> 64) + (s >> 64);
    r1 = (uint64_t)s;
    s = (__uint128_t)r2 + (s >> 64);
    r2 = (uint64_t)s;
    s = (__uint128_t)r3 + (s >> 64);
    r3 = (uint64_t)s;
    uint64_t c2 = (uint64_t)(s >> 64);

    if (c2) {
        s = (__uint128_t)r0 + SECP_C;
        r0 = (uint64_t)s;
        s = (__uint128_t)r1 + (s >> 64);
        r1 = (uint64_t)s;
        s = (__uint128_t)r2 + (s >> 64);
        r2 = (uint64_t)s;
        r3 += (uint64_t)(s >> 64);
    }

    r->d[0] = r0; r->d[1] = r1; r->d[2] = r2; r->d[3] = r3;
    if (u256_cmp(r, &SECP_P) >= 0) fe_sub_p(r, r);
}

static inline void fe_mul(u256 *r, const u256 *a, const u256 *b) {
    uint64_t t[8] = {0};
    for (int i = 0; i < 4; i++) {
        __uint128_t c = 0;
        uint64_t ai = a->d[i];
        for (int j = 0; j < 4; j++) {
            c += (__uint128_t)ai * b->d[j] + t[i + j];
            t[i + j] = (uint64_t)c;
            c >>= 64;
        }
        t[i + 4] = (uint64_t)c;
    }
    fe_reduce_512(r, t);
}

static inline void fe_sqr(u256 *r, const u256 *a) {
    uint64_t t[8];
    __uint128_t c, p;
    p = (__uint128_t)a->d[0] * a->d[1]; t[1] = (uint64_t)p; c = p >> 64;
    p = (__uint128_t)a->d[0] * a->d[2] + c; t[2] = (uint64_t)p; c = p >> 64;
    p = (__uint128_t)a->d[0] * a->d[3] + c; t[3] = (uint64_t)p; t[4] = (uint64_t)(p >> 64);

    p = (__uint128_t)a->d[1] * a->d[2] + t[3]; t[3] = (uint64_t)p; c = p >> 64;
    p = (__uint128_t)a->d[1] * a->d[3] + t[4] + c; t[4] = (uint64_t)p; t[5] = (uint64_t)(p >> 64);

    p = (__uint128_t)a->d[2] * a->d[3] + t[5]; t[5] = (uint64_t)p; t[6] = (uint64_t)(p >> 64);

    t[7] = t[6] >> 63;
    t[6] = (t[6] << 1) | (t[5] >> 63);
    t[5] = (t[5] << 1) | (t[4] >> 63);
    t[4] = (t[4] << 1) | (t[3] >> 63);
    t[3] = (t[3] << 1) | (t[2] >> 63);
    t[2] = (t[2] << 1) | (t[1] >> 63);
    t[1] = (t[1] << 1);
    t[0] = 0;

    p = (__uint128_t)a->d[0] * a->d[0]; t[0] = (uint64_t)p; c = p >> 64;
    c += t[1]; t[1] = (uint64_t)c; c >>= 64;
    p = (__uint128_t)a->d[1] * a->d[1] + t[2] + c; t[2] = (uint64_t)p; c = p >> 64;
    c += t[3]; t[3] = (uint64_t)c; c >>= 64;
    p = (__uint128_t)a->d[2] * a->d[2] + t[4] + c; t[4] = (uint64_t)p; c = p >> 64;
    c += t[5]; t[5] = (uint64_t)c; c >>= 64;
    p = (__uint128_t)a->d[3] * a->d[3] + t[6] + c; t[6] = (uint64_t)p; c = p >> 64;
    t[7] += (uint64_t)c;

    fe_reduce_512(r, t);
}

/* Fermat inversion a^(p-2) mod p via standard secp256k1 addition chain */
static void fe_inv(u256 *r, const u256 *a) {
    u256 x2, x3, x6, x9, x11, x22, x44, x88, x176, x220, x223, t1;
    fe_sqr(&x2, a); fe_mul(&x2, &x2, a);
    fe_sqr(&x3, &x2); fe_mul(&x3, &x3, a);
    x6 = x3; for (int i = 0; i < 3; i++) fe_sqr(&x6, &x6); fe_mul(&x6, &x6, &x3);
    x9 = x6; for (int i = 0; i < 3; i++) fe_sqr(&x9, &x9); fe_mul(&x9, &x9, &x3);
    x11 = x9; for (int i = 0; i < 2; i++) fe_sqr(&x11, &x11); fe_mul(&x11, &x11, &x2);
    x22 = x11; for (int i = 0; i < 11; i++) fe_sqr(&x22, &x22); fe_mul(&x22, &x22, &x11);
    x44 = x22; for (int i = 0; i < 22; i++) fe_sqr(&x44, &x44); fe_mul(&x44, &x44, &x22);
    x88 = x44; for (int i = 0; i < 44; i++) fe_sqr(&x88, &x88); fe_mul(&x88, &x88, &x44);
    x176 = x88; for (int i = 0; i < 88; i++) fe_sqr(&x176, &x176); fe_mul(&x176, &x176, &x88);
    x220 = x176; for (int i = 0; i < 44; i++) fe_sqr(&x220, &x220); fe_mul(&x220, &x220, &x44);
    x223 = x220; for (int i = 0; i < 3; i++) fe_sqr(&x223, &x223); fe_mul(&x223, &x223, &x3);
    t1 = x223;
    for (int i = 0; i < 23; i++) fe_sqr(&t1, &t1);
    fe_mul(&t1, &t1, &x22);
    for (int i = 0; i < 5; i++) fe_sqr(&t1, &t1);
    fe_mul(&t1, &t1, a);
    for (int i = 0; i < 3; i++) fe_sqr(&t1, &t1);
    fe_mul(&t1, &t1, &x2);
    for (int i = 0; i < 2; i++) fe_sqr(&t1, &t1);
    fe_mul(r, &t1, a);
}

/* Montgomery batch inversion in-place (skips zeros cleanly) */
static void fe_batch_inv(u256 *vals, u256 *pref, int n) {
    u256 acc = {{1, 0, 0, 0}};
    for (int i = 0; i < n; i++) {
        pref[i] = acc;
        if (!u256_is_zero(&vals[i])) fe_mul(&acc, &acc, &vals[i]);
    }
    u256 inv_all;
    fe_inv(&inv_all, &acc);
    for (int i = n - 1; i >= 0; i--) {
        if (!u256_is_zero(&vals[i])) {
            u256 orig = vals[i];
            fe_mul(&vals[i], &inv_all, &pref[i]);
            fe_mul(&inv_all, &inv_all, &orig);
        }
    }
}

/* ============================================================================
 * 3. Scalar Arithmetic mod n (canonical [0, SECP_N - 1])
 * ============================================================================ */

static inline void sc_sub_n(u256 *r, const u256 *a) {
    unsigned __int128 d0 = (unsigned __int128)a->d[0] - SECP_N.d[0];
    uint64_t bw = (uint64_t)(d0 >> 127); r->d[0] = (uint64_t)d0;
    unsigned __int128 d1 = (unsigned __int128)a->d[1] - SECP_N.d[1] - bw;
    bw = (uint64_t)(d1 >> 127); r->d[1] = (uint64_t)d1;
    unsigned __int128 d2 = (unsigned __int128)a->d[2] - SECP_N.d[2] - bw;
    bw = (uint64_t)(d2 >> 127); r->d[2] = (uint64_t)d2;
    r->d[3] = a->d[3] - SECP_N.d[3] - bw;
}

static inline void sc_reduce(u256 *r) {
    if (u256_cmp(r, &SECP_N) >= 0) sc_sub_n(r, r);
}

static inline void sc_add(u256 *r, const u256 *a, const u256 *b) {
    /* Precondition: a, b in [0, SECP_N - 1] */
    __uint128_t c = (__uint128_t)a->d[0] + b->d[0]; r->d[0] = (uint64_t)c;
    c = (__uint128_t)a->d[1] + b->d[1] + (c >> 64); r->d[1] = (uint64_t)c;
    c = (__uint128_t)a->d[2] + b->d[2] + (c >> 64); r->d[2] = (uint64_t)c;
    c = (__uint128_t)a->d[3] + b->d[3] + (c >> 64); r->d[3] = (uint64_t)c;
    if ((c >> 64) || u256_cmp(r, &SECP_N) >= 0) sc_sub_n(r, r);
}

static inline void sc_sub(u256 *r, const u256 *a, const u256 *b) {
    /* Precondition: a, b in [0, SECP_N - 1] */
    unsigned __int128 d0 = (unsigned __int128)a->d[0] - b->d[0];
    uint64_t bw = (uint64_t)(d0 >> 127); r->d[0] = (uint64_t)d0;
    unsigned __int128 d1 = (unsigned __int128)a->d[1] - b->d[1] - bw;
    bw = (uint64_t)(d1 >> 127); r->d[1] = (uint64_t)d1;
    unsigned __int128 d2 = (unsigned __int128)a->d[2] - b->d[2] - bw;
    bw = (uint64_t)(d2 >> 127); r->d[2] = (uint64_t)d2;
    unsigned __int128 d3 = (unsigned __int128)a->d[3] - b->d[3] - bw;
    bw = (uint64_t)(d3 >> 127); r->d[3] = (uint64_t)d3;
    if (bw) {
        __uint128_t c = (__uint128_t)r->d[0] + SECP_N.d[0]; r->d[0] = (uint64_t)c;
        c = (__uint128_t)r->d[1] + SECP_N.d[1] + (c >> 64); r->d[1] = (uint64_t)c;
        c = (__uint128_t)r->d[2] + SECP_N.d[2] + (c >> 64); r->d[2] = (uint64_t)c;
        r->d[3] += SECP_N.d[3] + (uint64_t)(c >> 64);
    }
}

static inline void sc_mul_u64(u256 *r, const u256 *a, uint64_t k) {
    u256 base = *a;
    sc_reduce(&base);
    u256 acc = {{0, 0, 0, 0}};
    u256 cur = base;
    while (k) {
        if (k & 1ULL) sc_add(&acc, &acc, &cur);
        k >>= 1;
        if (k) sc_add(&cur, &cur, &cur);
    }
    *r = acc;
}

static void sc_mul(u256 *r, const u256 *a, const u256 *b) {
    u256 cur = *a;
    u256 bm = *b;
    sc_reduce(&cur);
    sc_reduce(&bm);
    u256 acc = {{0, 0, 0, 0}};
    for (int limb = 0; limb < 4; limb++) {
        uint64_t w = bm.d[limb];
        for (int bit = 0; bit < 64; bit++) {
            if ((w >> bit) & 1ULL) sc_add(&acc, &acc, &cur);
            sc_add(&cur, &cur, &cur);
        }
    }
    *r = acc;
}

/* ============================================================================
 * 4. Elliptic Curve Point Operations (Affine, Jacobian, Batch Affine)
 * ============================================================================ */

static inline void pt_aff_set_inf(pt_aff *r) {
    memset(r, 0, sizeof(*r));
    r->inf = 1;
}

static inline void pt_aff_neg(pt_aff *r, const pt_aff *p) {
    if (p->inf) {
        pt_aff_set_inf(r);
        return;
    }
    r->x = p->x;
    fe_neg(&r->y, &p->y);
    r->inf = 0;
}

static void pt_aff_add(pt_aff *r, const pt_aff *p, const pt_aff *q) {
    if (p->inf) { *r = *q; return; }
    if (q->inf) { *r = *p; return; }
    u256 lam, num, den, den_inv, x3, y3, t;
    if (u256_eq(&p->x, &q->x)) {
        if (!u256_eq(&p->y, &q->y) || u256_is_zero(&p->y)) {
            pt_aff_set_inf(r);
            return;
        }
        fe_sqr(&num, &p->x);
        fe_add(&t, &num, &num);
        fe_add(&num, &t, &num);
        fe_add(&den, &p->y, &p->y);
    } else {
        fe_sub(&num, &q->y, &p->y);
        fe_sub(&den, &q->x, &p->x);
    }
    fe_inv(&den_inv, &den);
    fe_mul(&lam, &num, &den_inv);
    fe_sqr(&x3, &lam);
    fe_sub(&x3, &x3, &p->x);
    fe_sub(&x3, &x3, &q->x);
    fe_sub(&t, &p->x, &x3);
    fe_mul(&y3, &lam, &t);
    fe_sub(&y3, &y3, &p->y);
    r->x = x3; r->y = y3; r->inf = 0;
}

static void jac_double(pt_jac *r, const pt_jac *p) {
    if (p->inf || u256_is_zero(&p->y)) { memset(r, 0, sizeof(*r)); r->inf = 1; return; }
    u256 s, m, t, x3, y3, z3, y2, y4;
    fe_sqr(&y2, &p->y);
    fe_mul(&s, &p->x, &y2); fe_add(&s, &s, &s); fe_add(&s, &s, &s);
    fe_sqr(&m, &p->x); fe_add(&t, &m, &m); fe_add(&m, &t, &m);
    fe_sqr(&x3, &m); fe_sub(&x3, &x3, &s); fe_sub(&x3, &x3, &s);
    fe_sqr(&y4, &y2); fe_add(&y4, &y4, &y4); fe_add(&y4, &y4, &y4); fe_add(&y4, &y4, &y4);
    fe_sub(&t, &s, &x3);
    fe_mul(&y3, &m, &t); fe_sub(&y3, &y3, &y4);
    fe_mul(&z3, &p->y, &p->z); fe_add(&z3, &z3, &z3);
    r->x = x3; r->y = y3; r->z = z3; r->inf = 0;
}

static void jac_add_aff(pt_jac *r, const pt_jac *p, const pt_aff *q) {
    if (q->inf) { *r = *p; return; }
    if (p->inf) { r->x = q->x; r->y = q->y; r->z = (u256){{1,0,0,0}}; r->inf = 0; return; }
    u256 z1z1, u2, s2, h, hh, i, j, rr, v, x3, y3, z3, t;
    fe_sqr(&z1z1, &p->z);
    fe_mul(&u2, &q->x, &z1z1);
    fe_mul(&s2, &q->y, &p->z); fe_mul(&s2, &s2, &z1z1);
    if (u256_eq(&p->x, &u2)) {
        if (u256_eq(&p->y, &s2)) { jac_double(r, p); return; }
        memset(r, 0, sizeof(*r)); r->inf = 1; return;
    }
    fe_sub(&h, &u2, &p->x);
    fe_sqr(&hh, &h);
    fe_add(&i, &hh, &hh); fe_add(&i, &i, &i);
    fe_mul(&j, &h, &i);
    fe_sub(&rr, &s2, &p->y); fe_add(&rr, &rr, &rr);
    fe_mul(&v, &p->x, &i);
    fe_sqr(&x3, &rr); fe_sub(&x3, &x3, &j); fe_sub(&x3, &x3, &v); fe_sub(&x3, &x3, &v);
    fe_sub(&t, &v, &x3); fe_mul(&y3, &rr, &t);
    fe_mul(&t, &p->y, &j); fe_add(&t, &t, &t);
    fe_sub(&y3, &y3, &t);
    fe_mul(&z3, &p->z, &h); fe_add(&z3, &z3, &z3);
    r->x = x3; r->y = y3; r->z = z3; r->inf = 0;
}

static void jac_to_aff(pt_aff *r, const pt_jac *j) {
    if (j->inf || u256_is_zero(&j->z)) { pt_aff_set_inf(r); return; }
    u256 zi, zi2, zi3;
    fe_inv(&zi, &j->z);
    fe_sqr(&zi2, &zi);
    fe_mul(&zi3, &zi2, &zi);
    fe_mul(&r->x, &j->x, &zi2);
    fe_mul(&r->y, &j->y, &zi3);
    r->inf = 0;
}

static void pt_scalar_mul(pt_aff *r, const pt_aff *base, const u256 *k_in) {
    u256 k = *k_in;
    sc_reduce(&k);
    pt_jac acc;
    memset(&acc, 0, sizeof(acc));
    acc.inf = 1;
    if (base->inf || u256_is_zero(&k)) { pt_aff_set_inf(r); return; }
    int started = 0;
    for (int limb = 3; limb >= 0; limb--) {
        uint64_t w = k.d[limb];
        for (int bit = 63; bit >= 0; bit--) {
            if (started) jac_double(&acc, &acc);
            if ((w >> bit) & 1ULL) {
                if (!started) {
                    acc.x = base->x; acc.y = base->y; acc.z = (u256){{1,0,0,0}}; acc.inf = 0;
                    started = 1;
                } else {
                    jac_add_aff(&acc, &acc, base);
                }
            }
        }
    }
    jac_to_aff(r, &acc);
}

/* Batch affine addition: P[i] += Q[i] for i in [0, n), n <= BATCH_SIZE */
static void batch_add_pts(pt_aff *P, const pt_aff *Q, int n, u256 *dx, u256 *pref) {
    assert(n >= 0 && n <= BATCH_SIZE);
    uint8_t special[BATCH_SIZE];
    for (int i = 0; i < n; i++) {
        if (P[i].inf || Q[i].inf || u256_eq(&P[i].x, &Q[i].x)) {
            special[i] = 1;
            dx[i] = (u256){{0, 0, 0, 0}};
        } else {
            special[i] = 0;
            fe_sub(&dx[i], &Q[i].x, &P[i].x);
        }
    }
    fe_batch_inv(dx, pref, n);
    for (int i = 0; i < n; i++) {
        if (special[i]) {
            pt_aff tmp;
            pt_aff_add(&tmp, &P[i], &Q[i]);
            P[i] = tmp;
        } else {
            u256 dy, lam, x3, y3, t;
            fe_sub(&dy, &Q[i].y, &P[i].y);
            fe_mul(&lam, &dy, &dx[i]);
            fe_sqr(&x3, &lam);
            fe_sub(&x3, &x3, &P[i].x);
            fe_sub(&x3, &x3, &Q[i].x);
            fe_sub(&t, &P[i].x, &x3);
            fe_mul(&y3, &lam, &t);
            fe_sub(&y3, &y3, &P[i].y);
            P[i].x = x3; P[i].y = y3; P[i].inf = 0;
        }
    }
}

/* Batch affine addition: P[i] += step for i in [0, n), n <= BATCH_SIZE */
static void batch_add_const(pt_aff *P, const pt_aff *step, int n, u256 *dx, u256 *pref) {
    assert(n >= 0 && n <= BATCH_SIZE);
    if (step->inf) return;
    uint8_t special[BATCH_SIZE];
    for (int i = 0; i < n; i++) {
        if (P[i].inf || u256_eq(&P[i].x, &step->x)) {
            special[i] = 1;
            dx[i] = (u256){{0, 0, 0, 0}};
        } else {
            special[i] = 0;
            fe_sub(&dx[i], &step->x, &P[i].x);
        }
    }
    fe_batch_inv(dx, pref, n);
    for (int i = 0; i < n; i++) {
        if (special[i]) {
            pt_aff tmp;
            pt_aff_add(&tmp, &P[i], step);
            P[i] = tmp;
        } else {
            u256 dy, lam, x3, y3, t;
            fe_sub(&dy, &step->y, &P[i].y);
            fe_mul(&lam, &dy, &dx[i]);
            fe_sqr(&x3, &lam);
            fe_sub(&x3, &x3, &P[i].x);
            fe_sub(&x3, &x3, &step->x);
            fe_sub(&t, &P[i].x, &x3);
            fe_mul(&y3, &lam, &t);
            fe_sub(&y3, &y3, &P[i].y);
            P[i].x = x3; P[i].y = y3; P[i].inf = 0;
        }
    }
}

/* ============================================================================
 * 5. Encoding, libsecp256k1 Verification & Safe Match Output
 * ============================================================================ */

static const char B58_ALPH[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bytes(uint8_t *out, size_t nbytes, const char *hex) {
    if (strlen(hex) != nbytes * 2) return 0;
    for (size_t i = 0; i < nbytes; i++) {
        int hi = hex_val(hex[2*i]);
        int lo = hex_val(hex[2*i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int verify_scalar_secp256k1(const u256 *d, const uint8_t target_pub33[33]) {
    uint8_t seckey[32];
    u256_to_be32(seckey, d);
    if (!secp256k1_ec_seckey_verify(g_secp_ctx, seckey)) return 0;
    secp256k1_pubkey pub;
    if (!secp256k1_ec_pubkey_create(g_secp_ctx, &pub, seckey)) return 0;
    uint8_t out[33];
    size_t outlen = 33;
    secp256k1_ec_pubkey_serialize(g_secp_ctx, out, &outlen, &pub, SECP256K1_EC_COMPRESSED);
    return memcmp(out, target_pub33, 33) == 0;
}

static int pub33_to_pt_aff(pt_aff *out, const uint8_t pub33[33]) {
    secp256k1_pubkey pub;
    if (!secp256k1_ec_pubkey_parse(g_secp_ctx, &pub, pub33, 33)) return 0;
    uint8_t unc[65];
    size_t ulen = 65;
    secp256k1_ec_pubkey_serialize(g_secp_ctx, unc, &ulen, &pub, SECP256K1_EC_UNCOMPRESSED);
    if (ulen != 65 || unc[0] != 0x04) return 0;
    u256_from_be32(&out->x, unc + 1);
    u256_from_be32(&out->y, unc + 33);
    out->inf = 0;
    return 1;
}

static void scalar_to_wif_compressed(char out[64], const u256 *d) {
    uint8_t payload[38];
    payload[0] = 0x80;
    u256_to_be32(payload + 1, d);
    payload[33] = 0x01;
    uint8_t h1[32], h2[32];
    sha256_compute(payload, 34, h1);
    sha256_compute(h1, 32, h2);
    memcpy(payload + 34, h2, 4);

    uint8_t tmp[38];
    memcpy(tmp, payload, 38);
    char rev[64];
    int n = 0;
    while (1) {
        int nonzero = 0;
        uint32_t rem = 0;
        for (int i = 0; i < 38; i++) {
            uint32_t cur = (rem << 8) | tmp[i];
            tmp[i] = (uint8_t)(cur / 58);
            rem = cur % 58;
            if (tmp[i]) nonzero = 1;
        }
        rev[n++] = B58_ALPH[rem];
        if (!nonzero) break;
    }
    for (int i = 0; i < 38 && payload[i] == 0; i++) rev[n++] = '1';
    for (int i = 0; i < n; i++) out[i] = rev[n - 1 - i];
    out[n] = '\0';
}

/* Recursively create parent directories of a file path (0700). */
static int mkdir_parents_0700(const char *filepath) {
    char buf[PATH_MAX];
    size_t len = strlen(filepath);
    if (len == 0 || len >= sizeof(buf)) return -1;
    memcpy(buf, filepath, len + 1);
    char *last_slash = strrchr(buf, '/');
    if (!last_slash || last_slash == buf) return 0;
    *last_slash = '\0';
    struct stat st;
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (!(stat(buf, &st) == 0 && S_ISDIR(st.st_mode))) {
                if (mkdir(buf, 0700) != 0 && errno != EEXIST) return -1;
            }
            *p = '/';
        }
    }
    if (!(stat(buf, &st) == 0 && S_ISDIR(st.st_mode))) {
        if (mkdir(buf, 0700) != 0 && errno != EEXIST) return -1;
    }
    return 0;
}

static int write_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

/* Returns 0 on success, -1 on I/O error (never silently drops a found key). */
static int emit_match(const u256 *d, const uint8_t pub33[33], const char *out_path) {
    uint8_t seckey[32];
    u256_to_be32(seckey, d);
    char hex_d[65], hex_pub[67], wif[64];
    for (int i = 0; i < 32; i++) snprintf(hex_d + 2*i, 3, "%02x", seckey[i]);
    hex_d[64] = '\0';
    for (int i = 0; i < 33; i++) snprintf(hex_pub + 2*i, 3, "%02x", pub33[i]);
    hex_pub[66] = '\0';
    scalar_to_wif_compressed(wif, d);

    if (!out_path) {
        printf("MATCH_FOUND hex=%s wif=%s\n", hex_d, wif);
        return 0;
    }

    char msg[512];
    int n = snprintf(msg, sizeof(msg),
        "PUBKEY=%s\nPRIVKEY_HEX=%s\nWIF_COMPRESSED=%s\n", hex_pub, hex_d, wif);
    if (n <= 0 || (size_t)n >= sizeof(msg)) {
        fprintf(stderr, "ERROR: match formatting overflow; recovery key NOT written.\n");
        return -1;
    }

    if (mkdir_parents_0700(out_path) != 0) {
        fprintf(stderr, "ERROR: failed to create parent directory for %s: %s\n", out_path, strerror(errno));
        return -1;
    }
    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        fprintf(stderr, "ERROR: open(%s) failed: %s\n", out_path, strerror(errno));
        return -1;
    }
    int err = 0;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        if (fchmod(fd, 0600) != 0) err = 1;
    }
    if (!err && write_all_fd(fd, msg, (size_t)n) != 0) err = 1;
    if (!err && S_ISREG(st.st_mode) && fsync(fd) != 0) err = 1;
    if (close(fd) != 0) err = 1;
    if (err) {
        fprintf(stderr, "ERROR: failed to durably write match to %s: %s\n", out_path, strerror(errno));
        return -1;
    }
    printf("MATCH_WRITTEN path=%s\n", out_path);
    return 0;
}

/* ============================================================================
 * 6. 64-Way Sharded Hash Table: Shift-Mixed Fibonacci + Dynamic Shard Growth
 *    + Unlimited Collision Probing (Zero Silent Truncation, Zero Deadlocks)
 * ============================================================================ */

typedef struct {
    uint64_t key; /* low 64 bits of x-coord (0 mapped to 1 via norm_key) */
    uint64_t val; /* baby index */
} ht_entry;

typedef struct {
    ht_entry *entries;
    uint64_t cap;     /* power of 2 */
    uint64_t mask;    /* cap - 1 */
    uint64_t count;   /* number of inserted entries */
    uint32_t shift;   /* 64 - log2(cap) for upper-bits Fibonacci hashing */
} ht_shard;

typedef struct {
    ht_shard shards[NUM_SHARDS];
    uint64_t max_ram_bytes;
    _Atomic uint64_t cur_bytes;
    _Atomic uint64_t peak_bytes;
} sharded_ht;

static inline uint64_t norm_key(uint64_t k) { return k ? k : 1ULL; }

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static inline uint32_t key_shard(uint64_t key) {
    return (uint32_t)(mix64(key) >> SHARD_SHIFT);
}

static inline uint64_t ht_slot(uint64_t key, uint32_t shift, uint64_t mask) {
    return ((key * 11400714819323198485ULL) >> shift) & mask;
}

static uint32_t calc_log2_pow2(uint64_t cap) {
    uint32_t lg = 0;
    while ((1ULL << lg) < cap) lg++;
    return lg;
}

static uint64_t ht_estimate_bytes(uint64_t total_items) {
    uint64_t per_shard = (total_items / NUM_SHARDS) + 16;
    /* Target <= 0.67 load factor -> power of 2 >= 1.5 * per_shard */
    uint64_t target = per_shard + (per_shard >> 1) + 32;
    uint64_t cap = 64;
    while (cap < target && cap < (1ULL << 34)) cap <<= 1;
    return (uint64_t)NUM_SHARDS * cap * sizeof(ht_entry);
}

static int ht_init(sharded_ht *ht, uint64_t total_items, uint64_t max_ram_bytes) {
    memset(ht, 0, sizeof(*ht));
    uint64_t per_shard = (total_items / NUM_SHARDS) + 16;
    uint64_t target = per_shard + (per_shard >> 1) + 32;
    uint64_t cap = 64;
    while (cap < target && cap < (1ULL << 34)) cap <<= 1;
    uint64_t needed = (uint64_t)NUM_SHARDS * cap * sizeof(ht_entry);
    if (max_ram_bytes && needed > max_ram_bytes) {
        fprintf(stderr, "ERROR: hash table requires %.1f MiB (exceeds --max-ram-mb limit %.1f MiB)\n",
                (double)needed / (1024.0 * 1024.0), (double)max_ram_bytes / (1024.0 * 1024.0));
        return 0;
    }
    uint32_t lg = calc_log2_pow2(cap);
    for (int s = 0; s < NUM_SHARDS; s++) {
        ht->shards[s].entries = (ht_entry *)calloc((size_t)cap, sizeof(ht_entry));
        if (!ht->shards[s].entries) {
            fprintf(stderr, "ERROR: calloc failed for hash shard %d (%llu bytes)\n",
                    s, (unsigned long long)(cap * sizeof(ht_entry)));
            for (int k = 0; k < s; k++) { free(ht->shards[k].entries); ht->shards[k].entries = NULL; }
            return 0;
        }
        ht->shards[s].cap = cap;
        ht->shards[s].mask = cap - 1;
        ht->shards[s].count = 0;
        ht->shards[s].shift = 64U - lg;
    }
    ht->max_ram_bytes = max_ram_bytes;
    atomic_store(&ht->cur_bytes, needed);
    atomic_store(&ht->peak_bytes, needed);
    return 1;
}

static void ht_free(sharded_ht *ht) {
    for (int s = 0; s < NUM_SHARDS; s++) {
        free(ht->shards[s].entries);
        ht->shards[s].entries = NULL;
    }
}

static void ht_record_peak(sharded_ht *ht, uint64_t val) {
    uint64_t prev = atomic_load_explicit(&ht->peak_bytes, memory_order_relaxed);
    while (val > prev &&
           !atomic_compare_exchange_weak_explicit(&ht->peak_bytes, &prev, val,
                                                  memory_order_relaxed, memory_order_relaxed)) {
    }
}

static int ht_grow_shard(sharded_ht *ht, ht_shard *sh) {
    if (sh->cap >= (1ULL << 32)) return 0;
    uint64_t old_bytes = sh->cap * sizeof(ht_entry);
    uint64_t new_cap = sh->cap << 1;
    uint64_t new_bytes = new_cap * sizeof(ht_entry);
    uint64_t transient = atomic_fetch_add_explicit(&ht->cur_bytes, new_bytes, memory_order_relaxed) + new_bytes;
    if (ht->max_ram_bytes && transient > ht->max_ram_bytes) {
        atomic_fetch_sub_explicit(&ht->cur_bytes, new_bytes, memory_order_relaxed);
        return 0;
    }
    ht_record_peak(ht, transient);
    uint64_t new_mask = new_cap - 1;
    uint32_t new_shift = 64U - calc_log2_pow2(new_cap);
    ht_entry *narr = (ht_entry *)calloc((size_t)new_cap, sizeof(ht_entry));
    if (!narr) {
        atomic_fetch_sub_explicit(&ht->cur_bytes, new_bytes, memory_order_relaxed);
        return 0;
    }
    for (uint64_t i = 0; i < sh->cap; i++) {
        uint64_t k = sh->entries[i].key;
        if (k != 0) {
            uint64_t idx = ht_slot(k, new_shift, new_mask);
            while (narr[idx].key != 0) idx = (idx + 1) & new_mask;
            narr[idx] = sh->entries[i];
        }
    }
    free(sh->entries);
    atomic_fetch_sub_explicit(&ht->cur_bytes, old_bytes, memory_order_relaxed);
    sh->entries = narr;
    sh->cap = new_cap;
    sh->mask = new_mask;
    sh->shift = new_shift;
    return 1;
}

/* Thread-partitioned within shard owner; grows shard dynamically before 75% load. */
static inline int ht_insert_shard(sharded_ht *ht, ht_shard *sh, uint64_t key, uint64_t val) {
    if ((sh->count + 1) * 4ULL >= sh->cap * 3ULL) {
        if (!ht_grow_shard(ht, sh)) return 0;
    }
    uint64_t m = sh->mask;
    uint64_t idx = ht_slot(key, sh->shift, m);
    ht_entry *arr = sh->entries;
    uint64_t probes = 0;
    while (arr[idx].key != 0) {
        idx = (idx + 1) & m;
        if (++probes >= sh->cap) return 0;
    }
    arr[idx].key = key;
    arr[idx].val = val;
    sh->count++;
    return 1;
}

typedef int (*ht_match_cb)(uint64_t val, void *udata);

/* Probes ALL entries matching `key` without any fixed cap; stops early if cb != 0. */
static inline int ht_probe_all(const sharded_ht *ht, uint64_t raw_key, ht_match_cb cb, void *udata) {
    uint64_t key = norm_key(raw_key);
    const ht_shard *sh = &ht->shards[key_shard(key)];
    uint64_t m = sh->mask;
    uint64_t idx = ht_slot(key, sh->shift, m);
    const ht_entry *arr = sh->entries;
    uint64_t probes = 0;
    while (arr[idx].key != 0 && probes++ < sh->cap) {
        if (arr[idx].key == key) {
            if (cb(arr[idx].val, udata)) return 1;
        }
        idx = (idx + 1) & m;
    }
    return 0;
}

/* ============================================================================
 * 7. Mode 1 & 2: Multi-Threaded Linear & Strided BSGS Engine (x-only symmetry)
 * ============================================================================ */

typedef struct {
    int tid;
    int nthreads;
    uint64_t m;
    uint64_t W;
    uint64_t total_giants;
    pt_aff SG;
    pt_aff step_B;
    pt_aff R_start;
    pt_aff giant_step;
    pt_aff giant_B;
    u256 k_0;
    u256 stride;
    uint8_t target_pub33[33];
    ht_entry *baby_flat;
    sharded_ht *ht;
    atomic_int *found_flag;
    atomic_int *oom_flag;
    pthread_mutex_t *found_mtx;
    u256 *found_d;
    uint64_t ops_done;
} linear_ctx_t;

static void *worker_baby_linear(void *arg) {
    linear_ctx_t *ctx = (linear_ctx_t *)arg;
    uint64_t total = ctx->m + 1;
    uint64_t j_start = (total * (uint64_t)ctx->tid) / (uint64_t)ctx->nthreads;
    uint64_t j_end   = (total * (uint64_t)(ctx->tid + 1)) / (uint64_t)ctx->nthreads;
    if (j_start >= j_end) return NULL;

    pt_aff *pts = (pt_aff *)malloc(BATCH_SIZE * sizeof(pt_aff));
    u256 *dx    = (u256 *)malloc(BATCH_SIZE * sizeof(u256));
    u256 *pref  = (u256 *)malloc(BATCH_SIZE * sizeof(u256));
    if (!pts || !dx || !pref) {
        free(pts); free(dx); free(pref);
        atomic_store(ctx->oom_flag, 1);
        return NULL;
    }

    uint64_t span = j_end - j_start;
    int lanes = (span < BATCH_SIZE) ? (int)span : BATCH_SIZE;

    u256 js = {{j_start, 0, 0, 0}};
    pt_scalar_mul(&pts[0], &ctx->SG, &js);
    for (int k = 1; k < lanes; k++) {
        pt_aff_add(&pts[k], &pts[k - 1], &ctx->SG);
    }

    uint64_t cur_j = j_start;
    while (cur_j < j_end) {
        int cnt = ((j_end - cur_j) < (uint64_t)lanes) ? (int)(j_end - cur_j) : lanes;
        for (int k = 0; k < cnt; k++) {
            uint64_t x0 = pts[k].inf ? 0ULL : pts[k].x.d[0];
            ctx->baby_flat[cur_j + (uint64_t)k].key = norm_key(x0);
            ctx->baby_flat[cur_j + (uint64_t)k].val = cur_j + (uint64_t)k;
        }
        cur_j += (uint64_t)cnt;
        ctx->ops_done += (uint64_t)cnt;
        if (cur_j < j_end) {
            int next_cnt = ((j_end - cur_j) < (uint64_t)lanes) ? (int)(j_end - cur_j) : lanes;
            batch_add_const(pts, &ctx->step_B, next_cnt, dx, pref);
        }
    }

    free(pts); free(dx); free(pref);
    return NULL;
}

static void *worker_insert_shards(void *arg) {
    linear_ctx_t *ctx = (linear_ctx_t *)arg;
    uint64_t total = ctx->m + 1;
    int tid = ctx->tid, nt = ctx->nthreads;
    ht_entry *flat = ctx->baby_flat;
    for (uint64_t j = 0; j < total; j++) {
        uint64_t k = flat[j].key;
        uint32_t s = key_shard(k);
        if ((int)(s % (uint32_t)nt) == tid) {
            if (!ht_insert_shard(ctx->ht, &ctx->ht->shards[s], k, flat[j].val)) {
                atomic_store(ctx->oom_flag, 1);
                return NULL;
            }
        }
    }
    return NULL;
}

typedef struct {
    linear_ctx_t *ctx;
    uint64_t c_gi;
} linear_probe_udata_t;

static int linear_probe_cb(uint64_t j, void *udata) {
    linear_probe_udata_t *u = (linear_probe_udata_t *)udata;
    linear_ctx_t *ctx = u->ctx;
    for (int sgn = 0; sgn < 2; sgn++) {
        __int128 u_cand = (sgn == 0)
            ? ((__int128)u->c_gi + (__int128)j)
            : ((__int128)u->c_gi - (__int128)j);
        __int128 x_cand = u_cand - (__int128)ctx->W;
        if (x_cand < -(__int128)ctx->W || x_cand > (__int128)ctx->W) continue;
        u256 d_cand, xs;
        uint64_t ax = (x_cand >= 0) ? (uint64_t)x_cand : (uint64_t)(-x_cand);
        sc_mul_u64(&xs, &ctx->stride, ax);
        if (x_cand >= 0) sc_add(&d_cand, &ctx->k_0, &xs);
        else             sc_sub(&d_cand, &ctx->k_0, &xs);
        if (verify_scalar_secp256k1(&d_cand, ctx->target_pub33)) {
            pthread_mutex_lock(ctx->found_mtx);
            if (!atomic_load(ctx->found_flag)) {
                *ctx->found_d = d_cand;
                atomic_store(ctx->found_flag, 1);
            }
            pthread_mutex_unlock(ctx->found_mtx);
            return 1;
        }
    }
    return 0;
}

static void *worker_giant_linear(void *arg) {
    linear_ctx_t *ctx = (linear_ctx_t *)arg;
    uint64_t g_start = (ctx->total_giants * (uint64_t)ctx->tid) / (uint64_t)ctx->nthreads;
    uint64_t g_end   = (ctx->total_giants * (uint64_t)(ctx->tid + 1)) / (uint64_t)ctx->nthreads;
    if (g_start >= g_end) return NULL;

    pt_aff *pts = (pt_aff *)malloc(BATCH_SIZE * sizeof(pt_aff));
    u256 *dx    = (u256 *)malloc(BATCH_SIZE * sizeof(u256));
    u256 *pref  = (u256 *)malloc(BATCH_SIZE * sizeof(u256));
    if (!pts || !dx || !pref) {
        free(pts); free(dx); free(pref);
        atomic_store(ctx->oom_flag, 1);
        return NULL;
    }

    uint64_t span = g_end - g_start;
    int lanes = (span < BATCH_SIZE) ? (int)span : BATCH_SIZE;

    __uint128_t c0 = ((__uint128_t)2 * g_start + 1) * ctx->m;
    u256 c0_u = {{(uint64_t)c0, (uint64_t)(c0 >> 64), 0, 0}};
    pt_aff c0SG, neg_c0SG;
    pt_scalar_mul(&c0SG, &ctx->SG, &c0_u);
    pt_aff_neg(&neg_c0SG, &c0SG);
    pt_aff_add(&pts[0], &ctx->R_start, &neg_c0SG);
    for (int k = 1; k < lanes; k++) {
        pt_aff_add(&pts[k], &pts[k - 1], &ctx->giant_step);
    }

    uint64_t cur_g = g_start;
    while (cur_g < g_end && !atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) {
        int cnt = ((g_end - cur_g) < (uint64_t)lanes) ? (int)(g_end - cur_g) : lanes;
        for (int k = 0; k < cnt; k++) {
            uint64_t x0 = pts[k].inf ? 0ULL : pts[k].x.d[0];
            linear_probe_udata_t udata = { ctx, (2ULL * (cur_g + (uint64_t)k) + 1ULL) * ctx->m };
            if (ht_probe_all(ctx->ht, x0, linear_probe_cb, &udata)) {
                ctx->ops_done += (uint64_t)(k + 1);
                free(pts); free(dx); free(pref);
                return NULL;
            }
        }
        cur_g += (uint64_t)cnt;
        ctx->ops_done += (uint64_t)cnt;
        if (cur_g < g_end && !atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) {
            int next_cnt = ((g_end - cur_g) < (uint64_t)lanes) ? (int)(g_end - cur_g) : lanes;
            batch_add_const(pts, &ctx->giant_B, next_cnt, dx, pref);
        }
    }

    free(pts); free(dx); free(pref);
    return NULL;
}

/* Returns: 1 = MATCH, 0 = NO_MATCH, -1 = ERROR (invalid input or OOM) */
static int run_bsgs_linear(const uint8_t target_pub33[33], const u256 *k0_in, const u256 *stride_in,
                           uint64_t W, int nthreads, uint64_t max_ram_mb,
                           u256 *out_d, double *out_dt, double *out_mops, uint64_t *out_ops,
                           double *out_peak_mib) {
    double t0 = now_sec();
    pt_aff Target;
    if (!pub33_to_pt_aff(&Target, target_pub33)) {
        fprintf(stderr, "ERROR: invalid compressed secp256k1 public key\n");
        return -1;
    }
    u256 k_0 = *k0_in, stride = *stride_in;
    sc_reduce(&k_0);
    sc_reduce(&stride);
    if (u256_is_zero(&stride)) {
        fprintf(stderr, "ERROR: --stride must be non-zero modulo secp256k1 order n\n");
        return -1;
    }

    /* Fast path for W == 0: check k_0 directly */
    if (W == 0) {
        int ok = verify_scalar_secp256k1(&k_0, target_pub33);
        if (ok) *out_d = k_0;
        double dt = now_sec() - t0;
        if (out_dt) *out_dt = dt;
        if (out_ops) *out_ops = 1;
        if (out_mops) *out_mops = dt > 0 ? 1.0 / (dt * 1e6) : 0.0;
        if (out_peak_mib) *out_peak_mib = 0.0;
        return ok ? 1 : 0;
    }

    uint64_t max_ram_bytes = max_ram_mb * 1024ULL * 1024ULL;
    uint64_t m = (uint64_t)ceil(sqrt((double)W));
    if (m < 1024) m = 1024;
    if (m > (1ULL << 26)) m = (1ULL << 26);

    /* Shrink m automatically if user set a tighter --max-ram-mb budget */
    while (m > 1024) {
        uint64_t est = (m + 1) * sizeof(ht_entry) + ht_estimate_bytes(m + 1);
        if (!max_ram_bytes || est <= max_ram_bytes) break;
        m >>= 1;
    }
    uint64_t baby_bytes = (m + 1) * sizeof(ht_entry);
    uint64_t total_est = baby_bytes + ht_estimate_bytes(m + 1);
    if (max_ram_bytes && total_est > max_ram_bytes) {
        fprintf(stderr, "ERROR: minimum working set (%.1f MiB) exceeds --max-ram-mb %llu\n",
                (double)total_est / (1024.0 * 1024.0), (unsigned long long)max_ram_mb);
        return -1;
    }

    /* Exact ceiling division: giant windows [2*gi*m, (2*gi+2)*m] cover [0, 2W] */
    uint64_t total_giants = (W / m) + ((W % m) ? 1ULL : 0ULL);
    if (total_giants < 1) total_giants = 1;

    pt_aff SG;
    pt_scalar_mul(&SG, &SECP_G, &stride);

    u256 b_sc = {{BATCH_SIZE, 0, 0, 0}}, tmp_sc;
    sc_mul(&tmp_sc, &stride, &b_sc);
    pt_aff step_B;
    pt_scalar_mul(&step_B, &SECP_G, &tmp_sc);

    /* R_start = Target - (k_0 - W*stride)*G */
    u256 wS, k_start;
    sc_mul_u64(&wS, &stride, W);
    sc_sub(&k_start, &k_0, &wS);
    pt_aff kstartG, neg_kstartG, R_start;
    pt_scalar_mul(&kstartG, &SECP_G, &k_start);
    pt_aff_neg(&neg_kstartG, &kstartG);
    pt_aff_add(&R_start, &Target, &neg_kstartG);

    /* giant_step = -(2m)*SG, giant_B = -(2m*BATCH_SIZE)*SG */
    u256 two_m = {{2ULL * m, 0, 0, 0}};
    pt_aff two_mSG, giant_step;
    pt_scalar_mul(&two_mSG, &SG, &two_m);
    pt_aff_neg(&giant_step, &two_mSG);

    __uint128_t two_mB = (__uint128_t)2 * m * BATCH_SIZE;
    u256 two_mB_u = {{(uint64_t)two_mB, (uint64_t)(two_mB >> 64), 0, 0}};
    pt_aff two_mBSG, giant_B;
    pt_scalar_mul(&two_mBSG, &SG, &two_mB_u);
    pt_aff_neg(&giant_B, &two_mBSG);

    ht_entry *baby_flat = (ht_entry *)malloc((size_t)baby_bytes);
    if (!baby_flat) {
        fprintf(stderr, "ERROR: malloc failed for baby_flat (%llu bytes)\n", (unsigned long long)baby_bytes);
        return -1;
    }
    sharded_ht ht;
    if (!ht_init(&ht, m + 1, max_ram_bytes > baby_bytes ? (max_ram_bytes - baby_bytes) : 1)) {
        free(baby_flat);
        return -1;
    }

    pthread_t *th = (pthread_t *)malloc((size_t)nthreads * sizeof(pthread_t));
    linear_ctx_t *ctxs = (linear_ctx_t *)calloc((size_t)nthreads, sizeof(linear_ctx_t));
    if (!th || !ctxs) {
        fprintf(stderr, "ERROR: malloc failed for thread contexts\n");
        free(th); free(ctxs); free(baby_flat); ht_free(&ht);
        return -1;
    }

    atomic_int found_flag = 0;
    atomic_int oom_flag = 0;
    pthread_mutex_t found_mtx = PTHREAD_MUTEX_INITIALIZER;
    u256 found_d = {{0}};

    for (int t = 0; t < nthreads; t++) {
        ctxs[t].tid = t; ctxs[t].nthreads = nthreads;
        ctxs[t].m = m; ctxs[t].W = W; ctxs[t].total_giants = total_giants;
        ctxs[t].SG = SG; ctxs[t].step_B = step_B;
        ctxs[t].R_start = R_start; ctxs[t].giant_step = giant_step; ctxs[t].giant_B = giant_B;
        ctxs[t].k_0 = k_0; ctxs[t].stride = stride;
        memcpy(ctxs[t].target_pub33, target_pub33, 33);
        ctxs[t].baby_flat = baby_flat; ctxs[t].ht = &ht;
        ctxs[t].found_flag = &found_flag; ctxs[t].oom_flag = &oom_flag;
        ctxs[t].found_mtx = &found_mtx; ctxs[t].found_d = &found_d;
    }

    /* Phase 1: Parallel baby-step EC generation */
    int created = 0;
    for (int t = 0; t < nthreads; t++) {
        if (pthread_create(&th[t], NULL, worker_baby_linear, &ctxs[t]) != 0) {
            atomic_store(&oom_flag, 1);
            break;
        }
        created++;
    }
    for (int t = 0; t < created; t++) pthread_join(th[t], NULL);

    if (atomic_load(&oom_flag)) {
        fprintf(stderr, "ERROR: worker launch or allocation failed in baby phase\n");
        free(th); free(ctxs); free(baby_flat); ht_free(&ht); pthread_mutex_destroy(&found_mtx);
        return -1;
    }

    /* Phase 2: Thread-partitioned parallel shard insertion */
    created = 0;
    for (int t = 0; t < nthreads; t++) {
        if (pthread_create(&th[t], NULL, worker_insert_shards, &ctxs[t]) != 0) {
            atomic_store(&oom_flag, 1);
            break;
        }
        created++;
    }
    for (int t = 0; t < created; t++) pthread_join(th[t], NULL);

    uint64_t peak_bytes = baby_bytes + atomic_load(&ht.peak_bytes);

    free(baby_flat);
    baby_flat = NULL;

    if (atomic_load(&oom_flag)) {
        fprintf(stderr, "ERROR: out of memory or --max-ram-mb exceeded growing hash shard\n");
        free(th); free(ctxs); ht_free(&ht); pthread_mutex_destroy(&found_mtx);
        return -1;
    }

    /* Phase 3: Parallel giant-step probing */
    created = 0;
    for (int t = 0; t < nthreads; t++) {
        if (pthread_create(&th[t], NULL, worker_giant_linear, &ctxs[t]) != 0) {
            atomic_store(&oom_flag, 1);
            break;
        }
        created++;
    }
    for (int t = 0; t < created; t++) pthread_join(th[t], NULL);

    if (atomic_load(&oom_flag)) {
        fprintf(stderr, "ERROR: worker launch or allocation failed in giant phase\n");
        free(th); free(ctxs); ht_free(&ht); pthread_mutex_destroy(&found_mtx);
        return -1;
    }

    uint64_t ops = 0;
    for (int t = 0; t < nthreads; t++) ops += ctxs[t].ops_done;
    double dt = now_sec() - t0;

    int hit = atomic_load(&found_flag);
    if (hit && out_d) *out_d = found_d;
    if (out_dt) *out_dt = dt;
    if (out_ops) *out_ops = ops;
    if (out_mops) *out_mops = dt > 0 ? (double)ops / (dt * 1e6) : 0.0;
    if (out_peak_mib) *out_peak_mib = (double)peak_bytes / (1024.0 * 1024.0);

    free(th);
    free(ctxs);
    ht_free(&ht);
    pthread_mutex_destroy(&found_mtx);
    return hit ? 1 : 0;
}

/* ============================================================================
 * 8. Mode 3: Exact 264-bit Split-Position Base58Check WIF BSGS (u320 storage)
 *    - Pos 0 restricted to {'K' (18), 'L' (19)} (all valid compressed WIFs)
 *    - Trailing slots 45..51 (< 2^40 weight) handled via exact carry kappa in
 *      [0, kappa_max] (<= 4) -> ZERO duplicate-quotient hash collisions &
 *      ZERO wasted 58x work on checksum slots!
 *    - Precomputed per-slot digit points -> ZERO pt_scalar_mul in outer OR
 *      inner worker loops!
 * ============================================================================ */

static void u320_zero(u320 *a) { memset(a, 0, sizeof(*a)); }

static void u320_add(u320 *r, const u320 *a, const u320 *b) {
    __uint128_t c = 0;
    for (int i = 0; i < 5; i++) {
        c += (__uint128_t)a->d[i] + b->d[i];
        r->d[i] = (uint64_t)c;
        c >>= 64;
    }
}

static void u320_mul_u64(u320 *r, const u320 *a, uint64_t k) {
    __uint128_t c = 0;
    for (int i = 0; i < 5; i++) {
        c += (__uint128_t)a->d[i] * k;
        r->d[i] = (uint64_t)c;
        c >>= 64;
    }
}

static void u320_add_u64(u320 *a, uint64_t k) {
    __uint128_t c = k;
    for (int i = 0; i < 5 && c; i++) {
        c += a->d[i];
        a->d[i] = (uint64_t)c;
        c >>= 64;
    }
}

/* Exact quotient q = floor(x / 2^40) as u320, plus remainder r = x mod 2^40 */
static void u320_shr40(u320 *q, uint64_t *rem_out, const u320 *x) {
    if (rem_out) *rem_out = x->d[0] & ((1ULL << 40) - 1ULL);
    q->d[0] = (x->d[0] >> 40) | (x->d[1] << 24);
    q->d[1] = (x->d[1] >> 40) | (x->d[2] << 24);
    q->d[2] = (x->d[2] >> 40) | (x->d[3] << 24);
    q->d[3] = (x->d[3] >> 40) | (x->d[4] << 24);
    q->d[4] = (x->d[4] >> 40);
}

/* Reduce 280-bit quotient q (from floor(x / 2^40)) modulo SECP_N */
static void u320_quot_mod_n(u256 *q_mod_n, const u320 *q) {
    u256 lo = {{q->d[0], q->d[1], q->d[2], q->d[3]}};
    sc_reduce(&lo);
    u256 hi_part;
    sc_mul_u64(&hi_part, &TWO256_MOD_N, q->d[4]);
    sc_add(q_mod_n, &lo, &hi_part);
}

static int b58_char_val(char c) {
    const char *p = strchr(B58_ALPH, c);
    return p ? (int)(p - B58_ALPH) : -1;
}

/* Verify that a 52-char WIF matches every non-'?' character of tmpl */
static int wif_matches_template(const char wif[64], const char tmpl[53]) {
    if (strlen(wif) != 52) return 0;
    for (int i = 0; i < 52; i++) {
        if (tmpl[i] != '?' && wif[i] != tmpl[i]) return 0;
    }
    return 1;
}

/* Check candidate 280-bit quotient q_tot == (0x80 << 256) + d against pub33 & tmpl */
static int check_wif_quotient(const u320 *q_tot, const uint8_t target_pub33[33],
                              const char tmpl[53], u256 *out_d) {
    if (q_tot->d[4] != 0x80ULL) return 0;
    u256 d = {{q_tot->d[0], q_tot->d[1], q_tot->d[2], q_tot->d[3]}};
    if (u256_is_zero(&d) || u256_cmp(&d, &SECP_N) >= 0) return 0;
    if (!verify_scalar_secp256k1(&d, target_pub33)) return 0;
    char wif[64];
    scalar_to_wif_compressed(wif, &d);
    if (!wif_matches_template(wif, tmpl)) return 0;
    *out_d = d;
    return 1;
}

#define MAX_HI_HALF 6

typedef struct {
    int tid;
    int nthreads;
    int nA, nB;
    int posA[MAX_HI_HALF], posB[MAX_HI_HALF];
    int nvalsA[MAX_HI_HALF], nvalsB[MAX_HI_HALF];
    uint8_t valsA[MAX_HI_HALF][58], valsB[MAX_HI_HALF][58];
    uint64_t totalA, totalB;
    uint64_t kappa_max;

    u320 N0;
    u320 Q_N0;
    uint64_t r_N0;
    pt_aff P_N0;

    u320 pow58[52];
    /* Precomputed per-slot, per-value-index (0..nvals-1) remainder and point
     * (active side <= 27.2 KiB per worker phase; 18.1 KiB for 4-slot half). */
    uint64_t r_A_dig[MAX_HI_HALF][58];
    pt_aff P_A_dig[MAX_HI_HALF][58];

    uint64_t r_B_dig[MAX_HI_HALF][58];
    pt_aff P_B_neg_dig[MAX_HI_HALF][58];

    /* Small carry points: +k*G and -k*G for k in 0..15 */
    pt_aff P_pos_small[16];
    pt_aff P_neg_small[16];

    /* Innermost slot step points (for batch_add_pts) */
    pt_aff pA_0, pA_1; /* +Q_in*G and +(Q_in+1)*G */
    pt_aff pB_0, pB_1; /* -Q_in*G and -(Q_in+1)*G */
    uint64_t rA_in_step, rB_in_step;

    pt_aff BaseTarget; /* Target + (0x80 << 256)*G */
    pt_aff neg_G;

    uint8_t target_pub33[33];
    char tmpl[53];
    ht_entry *baby_flat;
    sharded_ht *ht;
    atomic_int *found_flag;
    atomic_int *oom_flag;
    pthread_mutex_t *found_mtx;
    u256 *found_d;
    uint64_t ops_done;
} wif_ctx_t;

static void wif_eval_A_exact(const wif_ctx_t *ctx, uint64_t idxA, u320 *qA_out) {
    u320 sum = ctx->N0;
    uint64_t tmp = idxA;
    for (int t = ctx->nA - 1; t >= 0; t--) {
        uint64_t v_idx = tmp % (uint64_t)ctx->nvalsA[t];
        tmp /= (uint64_t)ctx->nvalsA[t];
        uint64_t dig = ctx->valsA[t][v_idx];
        if (dig) {
            u320 term;
            u320_mul_u64(&term, &ctx->pow58[51 - ctx->posA[t]], dig);
            u320_add(&sum, &sum, &term);
        }
    }
    u320_shr40(qA_out, NULL, &sum);
}

static void wif_eval_B_exact(const wif_ctx_t *ctx, uint64_t idxB, u320 *qB_out) {
    u320 sum;
    u320_zero(&sum);
    uint64_t tmp = idxB;
    for (int t = ctx->nB - 1; t >= 0; t--) {
        uint64_t v_idx = tmp % (uint64_t)ctx->nvalsB[t];
        tmp /= (uint64_t)ctx->nvalsB[t];
        uint64_t dig = ctx->valsB[t][v_idx];
        if (dig) {
            u320 term;
            u320_mul_u64(&term, &ctx->pow58[51 - ctx->posB[t]], dig);
            u320_add(&sum, &sum, &term);
        }
    }
    u320_shr40(qB_out, NULL, &sum);
}

static void *worker_baby_wif(void *arg) {
    wif_ctx_t *ctx = (wif_ctx_t *)arg;
    int inner_n = ctx->nvalsA[ctx->nA - 1];
    uint64_t outer_total = ctx->totalA / (uint64_t)inner_n;
    uint64_t o_start = (outer_total * (uint64_t)ctx->tid) / (uint64_t)ctx->nthreads;
    uint64_t o_end   = (outer_total * (uint64_t)(ctx->tid + 1)) / (uint64_t)ctx->nthreads;
    if (o_start >= o_end) return NULL;

    pt_aff *pts    = (pt_aff *)malloc(BATCH_SIZE * sizeof(pt_aff));
    pt_aff *deltas = (pt_aff *)malloc(BATCH_SIZE * sizeof(pt_aff));
    u256 *dx       = (u256 *)malloc(BATCH_SIZE * sizeof(u256));
    u256 *pref     = (u256 *)malloc(BATCH_SIZE * sizeof(u256));
    uint64_t *rems = (uint64_t *)malloc(BATCH_SIZE * sizeof(uint64_t));
    if (!pts || !deltas || !dx || !pref || !rems) {
        free(pts); free(deltas); free(dx); free(pref); free(rems);
        atomic_store(ctx->oom_flag, 1);
        return NULL;
    }

    int in_t = ctx->nA - 1;
    uint64_t r_step = ctx->rA_in_step;

    for (uint64_t ob = o_start; ob < o_end; ob += BATCH_SIZE) {
        int cnt = ((o_end - ob) < BATCH_SIZE) ? (int)(o_end - ob) : BATCH_SIZE;
        /* Construct starting point for each outer tuple with ZERO scalar multiplications */
        for (int i = 0; i < cnt; i++) {
            uint64_t tmp = ob + (uint64_t)i;
            uint64_t r_sum = ctx->r_N0 + ctx->r_A_dig[in_t][0];
            pt_aff p = ctx->P_N0;
            if (!ctx->P_A_dig[in_t][0].inf) pt_aff_add(&p, &p, &ctx->P_A_dig[in_t][0]);
            for (int t = in_t - 1; t >= 0; t--) {
                uint64_t vi = tmp % (uint64_t)ctx->nvalsA[t];
                tmp /= (uint64_t)ctx->nvalsA[t];
                r_sum += ctx->r_A_dig[t][vi];
                if (!ctx->P_A_dig[t][vi].inf) pt_aff_add(&p, &p, &ctx->P_A_dig[t][vi]);
            }
            uint64_t c_out = r_sum >> 40;
            if (c_out) pt_aff_add(&p, &p, &ctx->P_pos_small[c_out]);
            pts[i] = p;
            rems[i] = r_sum & ((1ULL << 40) - 1ULL);
        }
        /* Sweep innermost digit (vals are consecutive: 0..57 or 18..19) */
        for (int vi = 0; vi < inner_n; vi++) {
            for (int i = 0; i < cnt; i++) {
                uint64_t idx = (ob + (uint64_t)i) * (uint64_t)inner_n + (uint64_t)vi;
                uint64_t x0 = pts[i].inf ? 0ULL : pts[i].x.d[0];
                ctx->baby_flat[idx].key = norm_key(x0);
                ctx->baby_flat[idx].val = idx;
            }
            ctx->ops_done += (uint64_t)cnt;
            if (vi + 1 < inner_n) {
                for (int i = 0; i < cnt; i++) {
                    uint64_t nr = rems[i] + r_step;
                    uint64_t carry = nr >> 40;
                    rems[i] = nr & ((1ULL << 40) - 1ULL);
                    deltas[i] = carry ? ctx->pA_1 : ctx->pA_0;
                }
                batch_add_pts(pts, deltas, cnt, dx, pref);
            }
        }
    }

    free(pts); free(deltas); free(dx); free(pref); free(rems);
    return NULL;
}

static void *worker_insert_wif_shards(void *arg) {
    wif_ctx_t *ctx = (wif_ctx_t *)arg;
    int tid = ctx->tid, nt = ctx->nthreads;
    ht_entry *flat = ctx->baby_flat;
    for (uint64_t j = 0; j < ctx->totalA; j++) {
        uint64_t k = flat[j].key;
        uint32_t s = key_shard(k);
        if ((int)(s % (uint32_t)nt) == tid) {
            if (!ht_insert_shard(ctx->ht, &ctx->ht->shards[s], k, flat[j].val)) {
                atomic_store(ctx->oom_flag, 1);
                return NULL;
            }
        }
    }
    return NULL;
}

typedef struct {
    wif_ctx_t *ctx;
    uint64_t idxB;
    uint64_t kappa;
} wif_probe_udata_t;

static int wif_probe_cb(uint64_t idxA, void *udata) {
    wif_probe_udata_t *u = (wif_probe_udata_t *)udata;
    wif_ctx_t *ctx = u->ctx;
    u320 qA, qB, qTot;
    wif_eval_A_exact(ctx, idxA, &qA);
    wif_eval_B_exact(ctx, u->idxB, &qB);
    u320_add(&qTot, &qA, &qB);
    u320_add_u64(&qTot, u->kappa);
    u256 d_cand;
    if (check_wif_quotient(&qTot, ctx->target_pub33, ctx->tmpl, &d_cand)) {
        pthread_mutex_lock(ctx->found_mtx);
        if (!atomic_load(ctx->found_flag)) {
            *ctx->found_d = d_cand;
            atomic_store(ctx->found_flag, 1);
        }
        pthread_mutex_unlock(ctx->found_mtx);
        return 1;
    }
    return 0;
}

static void *worker_giant_wif(void *arg) {
    wif_ctx_t *ctx = (wif_ctx_t *)arg;
    int inner_n = ctx->nvalsB[ctx->nB - 1];
    uint64_t outer_total = ctx->totalB / (uint64_t)inner_n;
    uint64_t o_start = (outer_total * (uint64_t)ctx->tid) / (uint64_t)ctx->nthreads;
    uint64_t o_end   = (outer_total * (uint64_t)(ctx->tid + 1)) / (uint64_t)ctx->nthreads;
    if (o_start >= o_end) return NULL;

    pt_aff *pts       = (pt_aff *)malloc(BATCH_SIZE * sizeof(pt_aff));
    pt_aff *pts_shift = (pt_aff *)malloc(BATCH_SIZE * sizeof(pt_aff));
    pt_aff *deltas    = (pt_aff *)malloc(BATCH_SIZE * sizeof(pt_aff));
    u256 *dx          = (u256 *)malloc(BATCH_SIZE * sizeof(u256));
    u256 *pref        = (u256 *)malloc(BATCH_SIZE * sizeof(u256));
    uint64_t *rems    = (uint64_t *)malloc(BATCH_SIZE * sizeof(uint64_t));
    if (!pts || !pts_shift || !deltas || !dx || !pref || !rems) {
        free(pts); free(pts_shift); free(deltas); free(dx); free(pref); free(rems);
        atomic_store(ctx->oom_flag, 1);
        return NULL;
    }

    int in_t = ctx->nB - 1;
    uint64_t r_step = ctx->rB_in_step;

    for (uint64_t ob = o_start; ob < o_end && !atomic_load_explicit(ctx->found_flag, memory_order_relaxed); ob += BATCH_SIZE) {
        int cnt = ((o_end - ob) < BATCH_SIZE) ? (int)(o_end - ob) : BATCH_SIZE;
        /* Construct starting giant points with ZERO scalar multiplications */
        for (int i = 0; i < cnt; i++) {
            uint64_t tmp = ob + (uint64_t)i;
            uint64_t r_sum = ctx->r_B_dig[in_t][0];
            pt_aff p = ctx->BaseTarget;
            if (!ctx->P_B_neg_dig[in_t][0].inf) pt_aff_add(&p, &p, &ctx->P_B_neg_dig[in_t][0]);
            for (int t = in_t - 1; t >= 0; t--) {
                uint64_t vi = tmp % (uint64_t)ctx->nvalsB[t];
                tmp /= (uint64_t)ctx->nvalsB[t];
                r_sum += ctx->r_B_dig[t][vi];
                if (!ctx->P_B_neg_dig[t][vi].inf) pt_aff_add(&p, &p, &ctx->P_B_neg_dig[t][vi]);
            }
            uint64_t c_out = r_sum >> 40;
            if (c_out) pt_aff_add(&p, &p, &ctx->P_neg_small[c_out]);
            pts[i] = p;
            rems[i] = r_sum & ((1ULL << 40) - 1ULL);
        }

        for (int vi = 0; vi < inner_n && !atomic_load_explicit(ctx->found_flag, memory_order_relaxed); vi++) {
            /* Probe kappa = 0 */
            for (int i = 0; i < cnt; i++) {
                uint64_t idxB = (ob + (uint64_t)i) * (uint64_t)inner_n + (uint64_t)vi;
                uint64_t x0 = pts[i].inf ? 0ULL : pts[i].x.d[0];
                wif_probe_udata_t u = { ctx, idxB, 0ULL };
                if (ht_probe_all(ctx->ht, x0, wif_probe_cb, &u)) {
                    ctx->ops_done += (uint64_t)(i + 1);
                    free(pts); free(pts_shift); free(deltas); free(dx); free(pref); free(rems);
                    return NULL;
                }
            }
            ctx->ops_done += (uint64_t)cnt;

            /* Probe kappa = 1 .. kappa_max by shifting a copy by -G each step */
            if (ctx->kappa_max > 0) {
                memcpy(pts_shift, pts, (size_t)cnt * sizeof(pt_aff));
                for (uint64_t kap = 1; kap <= ctx->kappa_max; kap++) {
                    batch_add_const(pts_shift, &ctx->neg_G, cnt, dx, pref);
                    for (int i = 0; i < cnt; i++) {
                        uint64_t idxB = (ob + (uint64_t)i) * (uint64_t)inner_n + (uint64_t)vi;
                        uint64_t x0 = pts_shift[i].inf ? 0ULL : pts_shift[i].x.d[0];
                        wif_probe_udata_t u = { ctx, idxB, kap };
                        if (ht_probe_all(ctx->ht, x0, wif_probe_cb, &u)) {
                            ctx->ops_done += (uint64_t)(i + 1);
                            free(pts); free(pts_shift); free(deltas); free(dx); free(pref); free(rems);
                            return NULL;
                        }
                    }
                    ctx->ops_done += (uint64_t)cnt;
                }
            }

            if (vi + 1 < inner_n) {
                for (int i = 0; i < cnt; i++) {
                    uint64_t nr = rems[i] + r_step;
                    uint64_t carry = nr >> 40;
                    rems[i] = nr & ((1ULL << 40) - 1ULL);
                    deltas[i] = carry ? ctx->pB_1 : ctx->pB_0;
                }
                batch_add_pts(pts, deltas, cnt, dx, pref);
            }
        }
    }

    free(pts); free(pts_shift); free(deltas); free(dx); free(pref); free(rems);
    return NULL;
}

/* Returns: 1 = MATCH, 0 = NO_MATCH, -1 = ERROR */
static int run_bsgs_wif(const uint8_t target_pub33[33], const char *tmpl, int nthreads,
                        uint64_t max_ram_mb, u256 *out_d, double *out_dt, double *out_mops,
                        uint64_t *out_ops, double *out_peak_mib) {
    double t0 = now_sec();
    pt_aff Target;
    if (!pub33_to_pt_aff(&Target, target_pub33)) {
        fprintf(stderr, "ERROR: invalid compressed secp256k1 public key\n");
        return -1;
    }
    if (strlen(tmpl) != 52) {
        fprintf(stderr, "ERROR: WIF template must be exactly 52 characters (got %zu)\n", strlen(tmpl));
        return -1;
    }

    u320 pow58[52];
    u320_zero(&pow58[0]); pow58[0].d[0] = 1;
    for (int i = 1; i < 52; i++) u320_mul_u64(&pow58[i], &pow58[i - 1], 58);

    u320 N0; u320_zero(&N0);
    int hi_unk[52], n_hi = 0;
    int lo_unk[16], n_lo = 0;
    uint64_t L_max = 0; /* exact max contribution of unknown slots in 45..51 (< 58^7 < 2^42) */

    for (int p = 0; p < 52; p++) {
        if (tmpl[p] == '?') {
            if (p <= 44) {
                hi_unk[n_hi++] = p;
            } else {
                lo_unk[n_lo++] = p;
                /* pow58[51 - p] <= 58^6 = 38,068,692,544 -> fits in u64 */
                L_max += 57ULL * pow58[51 - p].d[0];
            }
        } else {
            int v = b58_char_val(tmpl[p]);
            if (v < 0) {
                fprintf(stderr, "ERROR: invalid Base58 character '%c' at position %d\n", tmpl[p], p);
                return -1;
            }
            if (p == 0 && v != 18 && v != 19) {
                /* A compressed mainnet WIF can only start with 'K' or 'L' */
                if (out_dt) *out_dt = now_sec() - t0;
                if (out_ops) *out_ops = 0;
                if (out_mops) *out_mops = 0.0;
                if (out_peak_mib) *out_peak_mib = 0.0;
                return 0;
            }
            if (v) {
                u320 term;
                u320_mul_u64(&term, &pow58[51 - p], (uint64_t)v);
                u320_add(&N0, &N0, &term);
            }
        }
    }

    /* Fast path 1: n_hi == 0 (0 unknowns OR all unknowns are in trailing 45..51) */
    if (n_hi == 0) {
        u320 q0; uint64_t r0 = 0;
        u320_shr40(&q0, &r0, &N0);
        uint64_t kap_max = (uint64_t)(((__uint128_t)r0 + (__uint128_t)L_max) >> 40);
        uint64_t ops = 0;
        for (uint64_t kap = 0; kap <= kap_max; kap++) {
            u320 qt = q0;
            u320_add_u64(&qt, kap);
            ops++;
            u256 d_cand;
            if (check_wif_quotient(&qt, target_pub33, tmpl, &d_cand)) {
                if (out_d) *out_d = d_cand;
                double dt = now_sec() - t0;
                if (out_dt) *out_dt = dt;
                if (out_ops) *out_ops = ops;
                if (out_mops) *out_mops = dt > 0 ? (double)ops / (dt * 1e6) : 0.0;
                if (out_peak_mib) *out_peak_mib = 0.0;
                return 1;
            }
        }
        double dt = now_sec() - t0;
        if (out_dt) *out_dt = dt;
        if (out_ops) *out_ops = ops;
        if (out_mops) *out_mops = dt > 0 ? (double)ops / (dt * 1e6) : 0.0;
        if (out_peak_mib) *out_peak_mib = 0.0;
        return 0;
    }

    /* Fast path 2: n_hi == 1 (at most 58 * 4 = 232 direct checks, < 0.5 ms) */
    if (n_hi == 1) {
        int p = hi_unk[0];
        int d_lo = (p == 0) ? 18 : 0;
        int d_hi = (p == 0) ? 19 : 57;
        uint64_t ops = 0;
        for (int dig = d_lo; dig <= d_hi; dig++) {
            u320 cur = N0;
            if (dig) {
                u320 term;
                u320_mul_u64(&term, &pow58[51 - p], (uint64_t)dig);
                u320_add(&cur, &cur, &term);
            }
            u320 q0; uint64_t r0 = 0;
            u320_shr40(&q0, &r0, &cur);
            uint64_t kap_max = (uint64_t)(((__uint128_t)r0 + (__uint128_t)L_max) >> 40);
            for (uint64_t kap = 0; kap <= kap_max; kap++) {
                u320 qt = q0;
                u320_add_u64(&qt, kap);
                ops++;
                u256 d_cand;
                if (check_wif_quotient(&qt, target_pub33, tmpl, &d_cand)) {
                    if (out_d) *out_d = d_cand;
                    double dt = now_sec() - t0;
                    if (out_dt) *out_dt = dt;
                    if (out_ops) *out_ops = ops;
                    if (out_mops) *out_mops = dt > 0 ? (double)ops / (dt * 1e6) : 0.0;
                    if (out_peak_mib) *out_peak_mib = 0.0;
                    return 1;
                }
            }
        }
        double dt = now_sec() - t0;
        if (out_dt) *out_dt = dt;
        if (out_ops) *out_ops = ops;
        if (out_mops) *out_mops = dt > 0 ? (double)ops / (dt * 1e6) : 0.0;
        if (out_peak_mib) *out_peak_mib = 0.0;
        return 0;
    }

    if (n_hi > 2 * MAX_HI_HALF) {
        fprintf(stderr, "ERROR: too many unknown high-weight WIF slots in positions 0..44 (%d > %d)\n",
                n_hi, 2 * MAX_HI_HALF);
        return -1;
    }

    /* Choose split (nA, nB) minimizing total ops = totalA + (kappa_max + 1)*totalB within RAM budget */
    uint64_t kappa_max = (uint64_t)((((__uint128_t)1 << 41) - 2ULL + (__uint128_t)L_max) >> 40);
    uint64_t max_ram_bytes = max_ram_mb * 1024ULL * 1024ULL;

    int best_nA = -1;
    int hit_hard_cap = 0;
    double best_cost = 1e300;
    uint64_t best_totA = 0, best_totB = 0;

    for (int cand_nA = 1; cand_nA < n_hi; cand_nA++) {
        int cand_nB = n_hi - cand_nA;
        if (cand_nA > MAX_HI_HALF || cand_nB > MAX_HI_HALF) continue;
        __uint128_t tA = 1, tB = 1;
        for (int i = 0; i < cand_nA; i++) tA *= (hi_unk[i] == 0) ? 2ULL : 58ULL;
        for (int i = 0; i < cand_nB; i++) tB *= (hi_unk[cand_nA + i] == 0) ? 2ULL : 58ULL;
        if (tA > (1ULL << 27)) { hit_hard_cap = 1; continue; }
        uint64_t est = (uint64_t)tA * sizeof(ht_entry) + ht_estimate_bytes((uint64_t)tA);
        if (max_ram_bytes && est > max_ram_bytes) continue;
        double cost = (double)tA + (double)(kappa_max + 1ULL) * (double)tB;
        if (cost < best_cost) {
            best_cost = cost;
            best_nA = cand_nA;
            best_totA = (uint64_t)tA;
            best_totB = (uint64_t)tB;
        }
    }

    if (best_nA < 0) {
        if (hit_hard_cap) {
            fprintf(stderr, "ERROR: WIF template has %d unknown slots in 0..44; baby table exceeds 2^27 entry cap or --max-ram-mb %llu\n",
                    n_hi, (unsigned long long)max_ram_mb);
        } else {
            fprintf(stderr, "ERROR: WIF template has %d unknown slots in 0..44; baby table exceeds --max-ram-mb %llu\n",
                    n_hi, (unsigned long long)max_ram_mb);
        }
        return -1;
    }

    wif_ctx_t *base = (wif_ctx_t *)calloc(1, sizeof(wif_ctx_t));
    if (!base) {
        fprintf(stderr, "ERROR: calloc failed for WIF context\n");
        return -1;
    }

    base->nA = best_nA;
    base->nB = n_hi - best_nA;
    base->totalA = best_totA;
    base->totalB = best_totB;
    base->kappa_max = kappa_max;
    base->N0 = N0;
    memcpy(base->pow58, pow58, sizeof(pow58));
    memcpy(base->target_pub33, target_pub33, 33);
    memcpy(base->tmpl, tmpl, 53);

    /* Ensure innermost slots have 58 values when possible for maximal batching */
    for (int i = 0; i < base->nA; i++) base->posA[i] = hi_unk[i];
    for (int i = 0; i < base->nB; i++) base->posB[i] = hi_unk[base->nA + i];

    for (int i = 0; i < base->nA; i++) {
        if (base->posA[i] == 0) {
            base->nvalsA[i] = 2;
            base->valsA[i][0] = 18;
            base->valsA[i][1] = 19;
        } else {
            base->nvalsA[i] = 58;
            for (int v = 0; v < 58; v++) base->valsA[i][v] = (uint8_t)v;
        }
    }
    for (int i = 0; i < base->nB; i++) {
        if (base->posB[i] == 0) {
            base->nvalsB[i] = 2;
            base->valsB[i][0] = 18;
            base->valsB[i][1] = 19;
        } else {
            base->nvalsB[i] = 58;
            for (int v = 0; v < 58; v++) base->valsB[i][v] = (uint8_t)v;
        }
    }

    /* Precompute N0 quotient/point */
    u320_shr40(&base->Q_N0, &base->r_N0, &base->N0);
    u256 qn0_modn;
    u320_quot_mod_n(&qn0_modn, &base->Q_N0);
    pt_scalar_mul(&base->P_N0, &SECP_G, &qn0_modn);

    /* Precompute small carry points +k*G and -k*G */
    pt_aff_set_inf(&base->P_pos_small[0]);
    pt_aff_set_inf(&base->P_neg_small[0]);
    pt_aff_neg(&base->neg_G, &SECP_G);
    for (int k = 1; k < 16; k++) {
        pt_aff_add(&base->P_pos_small[k], &base->P_pos_small[k - 1], &SECP_G);
        pt_aff_add(&base->P_neg_small[k], &base->P_neg_small[k - 1], &base->neg_G);
    }

    /* BaseTarget = Target + (0x80 * 2^256 mod n)*G */
    u256 v80_modn;
    sc_mul_u64(&v80_modn, &TWO256_MOD_N, 0x80ULL);
    pt_aff v80G;
    pt_scalar_mul(&v80G, &SECP_G, &v80_modn);
    pt_aff_add(&base->BaseTarget, &Target, &v80G);

    /* Precompute digit tables for Set A and Set B */
    for (int t = 0; t < base->nA; t++) {
        int p = base->posA[t];
        for (int vi = 0; vi < base->nvalsA[t]; vi++) {
            u320 prod, q_dig;
            u320_mul_u64(&prod, &pow58[51 - p], base->valsA[t][vi]);
            u320_shr40(&q_dig, &base->r_A_dig[t][vi], &prod);
            u256 qm;
            u320_quot_mod_n(&qm, &q_dig);
            pt_scalar_mul(&base->P_A_dig[t][vi], &SECP_G, &qm);
        }
    }
    for (int t = 0; t < base->nB; t++) {
        int p = base->posB[t];
        for (int vi = 0; vi < base->nvalsB[t]; vi++) {
            u320 prod, q_dig;
            u320_mul_u64(&prod, &pow58[51 - p], base->valsB[t][vi]);
            u320_shr40(&q_dig, &base->r_B_dig[t][vi], &prod);
            u256 qm;
            u320_quot_mod_n(&qm, &q_dig);
            pt_aff pos_pt;
            pt_scalar_mul(&pos_pt, &SECP_G, &qm);
            pt_aff_neg(&base->P_B_neg_dig[t][vi], &pos_pt);
        }
    }

    /* Innermost step increments (+1 digit in consecutive Base58 range) */
    {
        u320 qin;
        u320_shr40(&qin, &base->rA_in_step, &pow58[51 - base->posA[base->nA - 1]]);
        u256 qm;
        u320_quot_mod_n(&qm, &qin);
        pt_scalar_mul(&base->pA_0, &SECP_G, &qm);
        pt_aff_add(&base->pA_1, &base->pA_0, &SECP_G);
    }
    {
        u320 qin;
        u320_shr40(&qin, &base->rB_in_step, &pow58[51 - base->posB[base->nB - 1]]);
        u256 qm;
        u320_quot_mod_n(&qm, &qin);
        pt_aff pos_step;
        pt_scalar_mul(&pos_step, &SECP_G, &qm);
        pt_aff_neg(&base->pB_0, &pos_step);
        pt_aff_add(&base->pB_1, &base->pB_0, &base->neg_G);
    }

    uint64_t baby_bytes = base->totalA * sizeof(ht_entry);
    ht_entry *baby_flat = (ht_entry *)malloc((size_t)baby_bytes);
    if (!baby_flat) {
        fprintf(stderr, "ERROR: malloc failed for WIF baby_flat (%llu bytes)\n", (unsigned long long)baby_bytes);
        free(base);
        return -1;
    }

    sharded_ht ht;
    if (!ht_init(&ht, base->totalA, max_ram_bytes > baby_bytes ? (max_ram_bytes - baby_bytes) : 1)) {
        free(baby_flat);
        free(base);
        return -1;
    }

    pthread_t *th = (pthread_t *)malloc((size_t)nthreads * sizeof(pthread_t));
    wif_ctx_t *ctxs = (wif_ctx_t *)calloc((size_t)nthreads, sizeof(wif_ctx_t));
    if (!th || !ctxs) {
        fprintf(stderr, "ERROR: malloc failed for WIF thread contexts\n");
        free(th); free(ctxs); free(baby_flat); ht_free(&ht); free(base);
        return -1;
    }

    atomic_int found_flag = 0;
    atomic_int oom_flag = 0;
    pthread_mutex_t found_mtx = PTHREAD_MUTEX_INITIALIZER;
    u256 found_d = {{0}};

    base->baby_flat = baby_flat;
    base->ht = &ht;
    base->found_flag = &found_flag;
    base->oom_flag = &oom_flag;
    base->found_mtx = &found_mtx;
    base->found_d = &found_d;
    base->nthreads = nthreads;

    for (int t = 0; t < nthreads; t++) {
        ctxs[t] = *base;
        ctxs[t].tid = t;
    }

    int created = 0;
    for (int t = 0; t < nthreads; t++) {
        if (pthread_create(&th[t], NULL, worker_baby_wif, &ctxs[t]) != 0) {
            atomic_store(&oom_flag, 1);
            break;
        }
        created++;
    }
    for (int t = 0; t < created; t++) pthread_join(th[t], NULL);

    if (atomic_load(&oom_flag)) {
        fprintf(stderr, "ERROR: worker launch or allocation failed in WIF baby phase\n");
        free(th); free(ctxs); free(baby_flat); ht_free(&ht); free(base); pthread_mutex_destroy(&found_mtx);
        return -1;
    }

    created = 0;
    for (int t = 0; t < nthreads; t++) {
        if (pthread_create(&th[t], NULL, worker_insert_wif_shards, &ctxs[t]) != 0) {
            atomic_store(&oom_flag, 1);
            break;
        }
        created++;
    }
    for (int t = 0; t < created; t++) pthread_join(th[t], NULL);

    uint64_t peak_bytes = baby_bytes + atomic_load(&ht.peak_bytes);

    free(baby_flat);
    baby_flat = NULL;

    if (atomic_load(&oom_flag)) {
        fprintf(stderr, "ERROR: out of memory or --max-ram-mb exceeded growing WIF hash shard\n");
        free(th); free(ctxs); ht_free(&ht); free(base); pthread_mutex_destroy(&found_mtx);
        return -1;
    }

    created = 0;
    for (int t = 0; t < nthreads; t++) {
        if (pthread_create(&th[t], NULL, worker_giant_wif, &ctxs[t]) != 0) {
            atomic_store(&oom_flag, 1);
            break;
        }
        created++;
    }
    for (int t = 0; t < created; t++) pthread_join(th[t], NULL);

    if (atomic_load(&oom_flag)) {
        fprintf(stderr, "ERROR: worker launch or allocation failed in WIF giant phase\n");
        free(th); free(ctxs); ht_free(&ht); free(base); pthread_mutex_destroy(&found_mtx);
        return -1;
    }

    uint64_t ops = 0;
    for (int t = 0; t < nthreads; t++) ops += ctxs[t].ops_done;
    double dt = now_sec() - t0;

    int hit = atomic_load(&found_flag);
    if (hit && out_d) *out_d = found_d;
    if (out_dt) *out_dt = dt;
    if (out_ops) *out_ops = ops;
    if (out_mops) *out_mops = dt > 0 ? (double)ops / (dt * 1e6) : 0.0;
    if (out_peak_mib) *out_peak_mib = (double)peak_bytes / (1024.0 * 1024.0);

    free(th);
    free(ctxs);
    ht_free(&ht);
    free(base);
    pthread_mutex_destroy(&found_mtx);
    return hit ? 1 : 0;
}

/* ============================================================================
 * 9. Strict CLI Integer / Scalar Parsers (Always Canonical mod SECP_N)
 * ============================================================================ */

static int parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || !*s) return 0;
    while (isspace((unsigned char)*s)) s++;
    if (*s == '-' || *s == '+') return 0;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno == ERANGE || end == s || *end != '\0') return 0;
    *out = (uint64_t)v;
    return 1;
}

/*
 * Parse arbitrary-length hexadecimal (0x... prefix, or bare 64-char hex that
 * contains [a-fA-F] or leading '0') OR arbitrary-length decimal integer into
 * canonical scalar in [0, SECP_N - 1]. Canonical 64-digit decimal integers
 * (starting with '1'..'9' and containing only '0'..'9') are parsed as base 10.
 */
static int parse_scalar_mod_n(u256 *out, const char *s) {
    if (!s || !*s) return 0;
    int is_hex = 0;
    if (strncmp(s, "0x", 2) == 0 || strncmp(s, "0X", 2) == 0) {
        is_hex = 1;
        s += 2;
        if (!*s) return 0;
    } else if (strlen(s) == 64) {
        int all_hex = 1, has_alpha = 0;
        for (size_t i = 0; i < 64; i++) {
            int hv = hex_val(s[i]);
            if (hv < 0) { all_hex = 0; break; }
            if (hv >= 10) has_alpha = 1;
        }
        if (all_hex && (has_alpha || s[0] == '0')) is_hex = 1;
    }

    u256 acc = {{0, 0, 0, 0}};
    if (is_hex) {
        for (const char *p = s; *p; p++) {
            int hv = hex_val(*p);
            if (hv < 0) return 0;
            sc_mul_u64(&acc, &acc, 16ULL);
            u256 dig = {{(uint64_t)hv, 0, 0, 0}};
            sc_add(&acc, &acc, &dig);
        }
        *out = acc;
        return 1;
    }

    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        sc_mul_u64(&acc, &acc, 10ULL);
        u256 dig = {{(uint64_t)(*p - '0'), 0, 0, 0}};
        sc_add(&acc, &acc, &dig);
    }
    *out = acc;
    return 1;
}

/* ============================================================================
 * 10. Comprehensive Self-Test & Honest Benchmark Suites
 * ============================================================================ */

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return *s = x;
}

/* Full-range random scalar in [1, SECP_N - 1], including bit 255 ('L' WIFs!) */
static void random_scalar_full(u256 *d, uint64_t *rng) {
    do {
        d->d[0] = xorshift64(rng);
        d->d[1] = xorshift64(rng);
        d->d[2] = xorshift64(rng);
        d->d[3] = xorshift64(rng);
        sc_reduce(d);
    } while (u256_is_zero(d));
}

static void make_pub33(uint8_t pub33[33], const u256 *d) {
    uint8_t seckey[32];
    u256_to_be32(seckey, d);
    secp256k1_pubkey pub;
    int ok = secp256k1_ec_pubkey_create(g_secp_ctx, &pub, seckey);
    assert(ok); (void)ok;
    size_t len = 33;
    secp256k1_ec_pubkey_serialize(g_secp_ctx, pub33, &len, &pub, SECP256K1_EC_COMPRESSED);
}

typedef struct { int hits; uint64_t sum; } ht_test_ud_t;
static int ht_test_cb(uint64_t val, void *ud) {
    ht_test_ud_t *t = (ht_test_ud_t *)ud;
    t->hits++;
    t->sum += val;
    return 0; /* keep scanning all collisions */
}

static int run_selftest(int nthreads, uint64_t max_ram_mb) {
    printf("=== arm64-bsgs Comprehensive Self-Test (%d threads) ===\n", nthreads);
    uint64_t rng = 0xDEADBEEFCAFEBABEULL;

    /* Test 0a: Inline SHA-256 NIST FIPS 180-4 vectors */
    {
        uint8_t dig[32], exp[32];
        sha256_compute((const uint8_t *)"", 0, dig);
        hex_to_bytes(exp, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        if (memcmp(dig, exp, 32) != 0) { fprintf(stderr, "FAIL Test 0a (SHA256 empty)\n"); return 0; }
        sha256_compute((const uint8_t *)"abc", 3, dig);
        hex_to_bytes(exp, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        if (memcmp(dig, exp, 32) != 0) { fprintf(stderr, "FAIL Test 0a (SHA256 abc)\n"); return 0; }
        const char *m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        sha256_compute((const uint8_t *)m2, strlen(m2), dig);
        hex_to_bytes(exp, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        if (memcmp(dig, exp, 32) != 0) { fprintf(stderr, "FAIL Test 0a (SHA256 2-block)\n"); return 0; }
        printf("[PASS] Test 0a: Inline SHA-256 matches NIST FIPS 180-4 test vectors\n");
    }

    /* Test 0b: 2,000 EC ops + explicit special-lane torture (P==Q, P==-Q, P==O) vs libsecp256k1 */
    {
        pt_aff pts[4], qs[4], neg_g;
        pt_aff_neg(&neg_g, &SECP_G);
        u256 s2 = {{2,0,0,0}}, s3 = {{3,0,0,0}};
        pt_aff p2g, p3g;
        pt_scalar_mul(&p2g, &SECP_G, &s2);
        pt_scalar_mul(&p3g, &SECP_G, &s3);
        pts[0] = SECP_G;  qs[0] = SECP_G;  /* doubling -> 2G */
        pts[1] = SECP_G;  qs[1] = neg_g;   /* inverse  -> inf */
        pt_aff_set_inf(&pts[2]); qs[2] = p2g; /* O + 2G -> 2G */
        pts[3] = p2g;     qs[3] = SECP_G;  /* normal   -> 3G */
        u256 dx[4], pref[4];
        batch_add_pts(pts, qs, 4, dx, pref);
        if (pts[0].inf || !u256_eq(&pts[0].x, &p2g.x) || !pts[1].inf ||
            pts[2].inf || !u256_eq(&pts[2].x, &p2g.x) ||
            pts[3].inf || !u256_eq(&pts[3].x, &p3g.x)) {
            fprintf(stderr, "FAIL Test 0b (batch_add_pts special lanes)\n"); return 0;
        }
        /* Now batch_add_const: 2G+(-G)=G, inf+(-G)=-G, G+(-G)=inf, 3G+(-G)=2G */
        batch_add_const(pts, &neg_g, 4, dx, pref);
        if (pts[0].inf || !u256_eq(&pts[0].x, &SECP_G.x) ||
            pts[1].inf || !u256_eq(&pts[1].x, &neg_g.x) ||
            pts[2].inf || !u256_eq(&pts[2].x, &SECP_G.x) ||
            pts[3].inf || !u256_eq(&pts[3].x, &p2g.x)) {
            fprintf(stderr, "FAIL Test 0b (batch_add_const special lanes)\n"); return 0;
        }
        pt_aff cur = SECP_G;
        for (int k = 1; k <= 2000; k++) {
            u256 sc = {{(uint64_t)k, 0, 0, 0}};
            uint8_t ref_pub[33]; make_pub33(ref_pub, &sc);
            pt_aff ref_pt; pub33_to_pt_aff(&ref_pt, ref_pub);
            if (cur.inf || !u256_eq(&cur.x, &ref_pt.x) || !u256_eq(&cur.y, &ref_pt.y)) {
                fprintf(stderr, "FAIL Test 0b at k=%d\n", k); return 0;
            }
            pt_aff_add(&cur, &cur, &SECP_G);
        }
        printf("[PASS] Test 0b: 2,000 EC ops + batch special lanes (P==Q, P==-Q, P==O) verified vs libsecp256k1\n");
    }

    /* Test 0c: Hash table dynamic shard growth & 32-way identical-key collision probing */
    {
        sharded_ht ht;
        if (!ht_init(&ht, 16, 64ULL * 1024 * 1024)) { fprintf(stderr, "FAIL Test 0c init\n"); return 0; }
        uint64_t dup_key = 0x123456789ABCDEF1ULL;
        uint32_t s = key_shard(dup_key);
        /* Insert 512 identical keys into a 64-slot shard -> forces multiple 2x grows */
        uint64_t expected_sum = 0;
        for (uint64_t i = 1; i <= 512; i++) {
            if (!ht_insert_shard(&ht, &ht.shards[s], dup_key, i)) {
                fprintf(stderr, "FAIL Test 0c grow at i=%llu\n", (unsigned long long)i); ht_free(&ht); return 0;
            }
            expected_sum += i;
        }
        ht_test_ud_t ud = {0, 0};
        ht_probe_all(&ht, dup_key, ht_test_cb, &ud);
        ht_free(&ht);
        if (ud.hits != 512 || ud.sum != expected_sum) {
            fprintf(stderr, "FAIL Test 0c probe: hits=%d sum=%llu\n", ud.hits, (unsigned long long)ud.sum);
            return 0;
        }
        printf("[PASS] Test 0c: Hash table 512-way identical-key dynamic shard resize + unlimited probe\n");
    }

    /* Test 0d: Strict scalar & integer parsers (short/long hex, 64-digit decimal, >=N, invalid) */
    {
        u256 a, b;
        if (!parse_scalar_mod_n(&a, "0x100") || a.d[0] != 256 || a.d[1] || a.d[2] || a.d[3]) {
            fprintf(stderr, "FAIL Test 0d (0x100)\n"); return 0;
        }
        if (!parse_scalar_mod_n(&a, "0xff") || a.d[0] != 255) {
            fprintf(stderr, "FAIL Test 0d (0xff)\n"); return 0;
        }
        /* Arbitrary-length >64-nibble hex: 0x + 64 zeros + "2a" == 42 */
        if (!parse_scalar_mod_n(&a, "0x00000000000000000000000000000000000000000000000000000000000000002a") ||
            a.d[0] != 42 || a.d[1] || a.d[2] || a.d[3]) {
            fprintf(stderr, "FAIL Test 0d (>64-nibble 0x hex)\n"); return 0;
        }
        /* Canonical 64-digit decimal (10^63) must parse as base-10, NOT hex 16^63 */
        const char *dec64 = "1000000000000000000000000000000000000000000000000000000000000000";
        u256 exp10 = {{1, 0, 0, 0}};
        for (int i = 0; i < 63; i++) sc_mul_u64(&exp10, &exp10, 10ULL);
        if (!parse_scalar_mod_n(&a, dec64) || !u256_eq(&a, &exp10)) {
            fprintf(stderr, "FAIL Test 0d (64-digit decimal misparsed as hex)\n"); return 0;
        }
        /* N + 5 must reduce to 5 */
        if (!parse_scalar_mod_n(&a, "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364146") ||
            a.d[0] != 5 || a.d[1] || a.d[2] || a.d[3]) {
            fprintf(stderr, "FAIL Test 0d (N+5 reduction)\n"); return 0;
        }
        uint64_t uval = 0;
        if (parse_scalar_mod_n(&b, "0x") || parse_scalar_mod_n(&b, "0xzzzz") || parse_scalar_mod_n(&b, "-5") ||
            parse_u64_strict("-100", &uval) || parse_u64_strict("abc", &uval)) {
            fprintf(stderr, "FAIL Test 0d (invalid input accepted)\n"); return 0;
        }
        printf("[PASS] Test 0d: Strict scalar/u64 parsers (0x short & >64-nibble hex, 64-digit decimal, >=N, negatives)\n");
    }

    u256 one = {{1, 0, 0, 0}}, d_rec;
    double dt = 0, mops = 0, peak = 0;
    uint64_t ops = 0;

    /* Test 1: Interval exact edges (-W, 0, +W), wraparound (N-1, 1), and unreduced k0 = N+5 */
    {
        u256 k0; random_scalar_full(&k0, &rng);
        uint64_t W = 50000;
        int64_t offsets[5] = { -(int64_t)W, -1, 0, 1, (int64_t)W };
        for (int i = 0; i < 5; i++) {
            u256 d_t, off_u = {{(uint64_t)(offsets[i] >= 0 ? offsets[i] : -offsets[i]), 0, 0, 0}};
            if (offsets[i] >= 0) sc_add(&d_t, &k0, &off_u);
            else sc_sub(&d_t, &k0, &off_u);
            uint8_t pub[33]; make_pub33(pub, &d_t);
            int r = run_bsgs_linear(pub, &k0, &one, W, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak);
            if (r != 1 || !u256_eq(&d_rec, &d_t)) {
                fprintf(stderr, "FAIL Test 1 edge offset=%lld\n", (long long)offsets[i]); return 0;
            }
        }
        /* Wraparound across N: k0 = N - 50, x = +100 -> d = 50; and unreduced N+5, x = -2 -> d = 3 */
        u256 k_wrap, k_50 = {{50,0,0,0}}, k_100 = {{100,0,0,0}}, d_50 = {{50,0,0,0}};
        sc_sub(&k_wrap, &SECP_N, &k_50);
        uint8_t pub50[33]; make_pub33(pub50, &d_50);
        if (run_bsgs_linear(pub50, &k_wrap, &one, 200, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != 1 ||
            !u256_eq(&d_rec, &d_50)) {
            fprintf(stderr, "FAIL Test 1 wraparound\n"); return 0;
        }
        (void)k_100;
        u256 k_n5, d_3 = {{3,0,0,0}};
        parse_scalar_mod_n(&k_n5, "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364146");
        uint8_t pub3[33]; make_pub33(pub3, &d_3);
        if (run_bsgs_linear(pub3, &k_n5, &one, 1024, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != 1 ||
            !u256_eq(&d_rec, &d_3)) {
            fprintf(stderr, "FAIL Test 1 unreduced N+5 PoC\n"); return 0;
        }
        /* Verify strict out-of-range x = +W + 1 returns NO_MATCH (0) */
        u256 d_out, w_plus1 = {{W + 1, 0, 0, 0}};
        sc_add(&d_out, &k0, &w_plus1);
        uint8_t pub_out[33]; make_pub33(pub_out, &d_out);
        if (run_bsgs_linear(pub_out, &k0, &one, W, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != 0) {
            fprintf(stderr, "FAIL Test 1 out-of-range x=+W+1 matched\n"); return 0;
        }
        /* Verify stride == 0 is cleanly rejected (-1) without hanging */
        u256 zero_sc = {{0, 0, 0, 0}};
        if (run_bsgs_linear(pub3, &k_n5, &zero_sc, 1024, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != -1) {
            fprintf(stderr, "FAIL Test 1 stride=0 not rejected\n"); return 0;
        }
        printf("[PASS] Test 1: Interval exact edges (-W..+W), strict +W+1 miss, mod-n wrap, N+5 & stride=0 guard\n");
    }

    /* Test 2: Strided BSGS (stride = 0x10000 = 65536, +/- 2^30) */
    {
        u256 k0, stride = {{0x10000ULL, 0, 0, 0}}, xs, d_t;
        random_scalar_full(&k0, &rng);
        sc_mul_u64(&xs, &stride, 42198765ULL);
        sc_add(&d_t, &k0, &xs);
        uint8_t pub[33]; make_pub33(pub, &d_t);
        int r = run_bsgs_linear(pub, &k0, &stride, (1ULL << 30), nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak);
        if (r != 1 || !u256_eq(&d_rec, &d_t)) { fprintf(stderr, "FAIL Test 2 strided 0x10000\n"); return 0; }
        printf("[PASS] Test 2: Strided BSGS (stride=0x10000, +/-2^30) recovered in %.4fs (%.2f M EC-ops/s)\n", dt, mops);
    }

    /* Test 3a: WIF nunk=0, nunk=1, all-4-checksum (48..51), all-7-trailing (45..51), & Carbon d=23 PoC */
    {
        u256 d23 = {{23, 0, 0, 0}};
        uint8_t pub23[33]; make_pub33(pub23, &d23);
        char wif23[64], tmpl[64];
        scalar_to_wif_compressed(wif23, &d23);

        /* nunk=0 */
        if (run_bsgs_wif(pub23, wif23, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != 1 || !u256_eq(&d_rec, &d23)) {
            fprintf(stderr, "FAIL Test 3a (nunk=0)\n"); return 0;
        }
        /* nunk=1 */
        strcpy(tmpl, wif23); tmpl[15] = '?';
        if (run_bsgs_wif(pub23, tmpl, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != 1 || !u256_eq(&d_rec, &d23)) {
            fprintf(stderr, "FAIL Test 3a (nunk=1)\n"); return 0;
        }
        /* Multi-trailing-slot collision test: indices 10, 47, 48, 49 */
        strcpy(tmpl, wif23); tmpl[10] = '?'; tmpl[47] = '?'; tmpl[48] = '?'; tmpl[49] = '?';
        if (run_bsgs_wif(pub23, tmpl, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != 1 || !u256_eq(&d_rec, &d23)) {
            fprintf(stderr, "FAIL Test 3a (multi-trailing slots 10,47,48,49)\n"); return 0;
        }
        /* All 4 checksum chars 48..51 */
        strcpy(tmpl, wif23); tmpl[48] = '?'; tmpl[49] = '?'; tmpl[50] = '?'; tmpl[51] = '?';
        if (run_bsgs_wif(pub23, tmpl, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != 1 || !u256_eq(&d_rec, &d23)) {
            fprintf(stderr, "FAIL Test 3a (all 4 checksum chars 48..51)\n"); return 0;
        }
        /* All 7 trailing chars 45..51 (58^7 space solved in < 1 ms!) */
        strcpy(tmpl, wif23); for (int p = 45; p < 52; p++) tmpl[p] = '?';
        if (run_bsgs_wif(pub23, tmpl, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != 1 || !u256_eq(&d_rec, &d23)) {
            fprintf(stderr, "FAIL Test 3a (all 7 trailing chars 45..51)\n"); return 0;
        }
        printf("[PASS] Test 3a: WIF nunk=0, nunk=1, multi-trailing (10,47,48,49), 4-checksum & 7-trailing masks\n");
    }

    /* Test 3b: Full-range 'L'-prefixed WIFs (d = SECP_N - 1 AND random d >= 2^255), pos 0 + pos 45..51 */
    {
        u256 d_max; sc_sub(&d_max, &SECP_N, &one); /* d = n - 1 ('L' WIF!) */
        uint8_t pub_max[33]; make_pub33(pub_max, &d_max);
        char wif_max[64], tmpl[64];
        scalar_to_wif_compressed(wif_max, &d_max);
        if (wif_max[0] != 'L') { fprintf(stderr, "FAIL Test 3b (expected L prefix)\n"); return 0; }
        strcpy(tmpl, wif_max);
        /* 8 total '?'s: 4 high slots (0, 12, 24, 36) + 4 trailing slots (45, 48, 49, 51)! */
        int m8[8] = {0, 12, 24, 36, 45, 48, 49, 51};
        for (int i = 0; i < 8; i++) tmpl[m8[i]] = '?';
        int r = run_bsgs_wif(pub_max, tmpl, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak);
        if (r != 1 || !u256_eq(&d_rec, &d_max)) {
            fprintf(stderr, "FAIL Test 3b (L-WIF d=n-1 8-slot mixed high+low)\n"); return 0;
        }
        printf("[PASS] Test 3b: 'L'-prefixed WIF (d = n-1, 8 '?'s incl. pos 0 + pos 45..51) in %.4fs\n", dt);
    }

    /* Test 3c: 6 pure high-weight WIF slots (0..44, K/L + 5 body slots) */
    {
        u256 d_hi;
        do { random_scalar_full(&d_hi, &rng); } while ((d_hi.d[3] >> 63) == 0); /* force bit 255 = 1 */
        uint8_t pub_hi[33]; make_pub33(pub_hi, &d_hi);
        char wif_hi[64], tmpl[64];
        scalar_to_wif_compressed(wif_hi, &d_hi);
        strcpy(tmpl, wif_hi);
        int m6[6] = {0, 5, 14, 23, 32, 41};
        for (int i = 0; i < 6; i++) tmpl[m6[i]] = '?';
        int r = run_bsgs_wif(pub_hi, tmpl, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak);
        if (r != 1 || !u256_eq(&d_rec, &d_hi)) {
            fprintf(stderr, "FAIL Test 3c (6 high-weight WIF slots)\n"); return 0;
        }
        printf("[PASS] Test 3c: 6 high-weight WIF slots (pos 0 + 5 body slots, 2*58^5 = 1.31B WIFs) in %.4fs (%.2f M EC-ops/s)\n", dt, mops);
    }

    /* Test 4: Pre-flight OOM guard (12 high '?' WIF) & durable mode-0600 --out write/error handling */
    {
        uint8_t pub1[33]; make_pub33(pub1, &one);
        if (run_bsgs_wif(pub1, "KwDiBf89Qg????????????LrciVrZi3qYjgd9M7rFU73sVHnoWn1",
                         nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) != -1) {
            fprintf(stderr, "FAIL Test 4 (12-slot WIF RAM/cap guard)\n"); return 0;
        }
        char tmpdir[128], outpath[256], badpath[300];
        snprintf(tmpdir, sizeof(tmpdir), "/tmp/arm64_bsgs_selftest_%ld", (long)getpid());
        snprintf(outpath, sizeof(outpath), "%s/nested/match.txt", tmpdir);
        snprintf(badpath, sizeof(badpath), "%s/impossible.txt", outpath);
        if (emit_match(&one, pub1, outpath) != 0) {
            fprintf(stderr, "FAIL Test 4 (emit_match nested write)\n"); return 0;
        }
        struct stat st;
        if (stat(outpath, &st) != 0 || (st.st_mode & 0777) != 0600) {
            fprintf(stderr, "FAIL Test 4 (emit_match mode != 0600)\n"); return 0;
        }
        /* Writing under a regular file path must fail cleanly (!= 0) */
        if (emit_match(&one, pub1, badpath) == 0) {
            fprintf(stderr, "FAIL Test 4 (emit_match error not caught)\n"); return 0;
        }
        unlink(outpath);
        snprintf(badpath, sizeof(badpath), "%s/nested", tmpdir);
        rmdir(badpath);
        rmdir(tmpdir);
        printf("[PASS] Test 4: 12-slot WIF RAM/cap pre-flight guard & durable mode-0600 --out write/error check\n");
    }

    printf("=== ALL SELFTESTS PASSED 100%% ===\n");
    return 1;
}

static int run_benchmark(int nthreads, uint64_t max_ram_mb) {
    printf("=== arm64-bsgs End-to-End Benchmark (%d threads, max_ram=%llu MiB) ===\n",
           nthreads, (unsigned long long)max_ram_mb);
    printf("Note: Primary metric is raw EC point ops/sec (includes malloc, baby table, sharding, and probing).\n");
    printf("      'Effective keys/sec' is BSGS O(sqrt(W)) interval coverage (2W / wall_time) for fixed W.\n\n");

    uint64_t rng = 0x1337C0DECAFEBABEULL;
    u256 d_rand, k0, d_rec, one = {{1, 0, 0, 0}};
    random_scalar_full(&d_rand, &rng);
    random_scalar_full(&k0, &rng);
    uint8_t pub[33]; make_pub33(pub, &d_rand);

    double dt = 0, mops = 0, peak = 0;
    uint64_t ops = 0;

    uint64_t widths[2] = { (1ULL << 40), (1ULL << 44) };
    const char *wlabels[2] = { "+/- 2^40 (2.20T keys)", "+/- 2^44 (35.18T keys)" };
    for (int i = 0; i < 2; i++) {
        int r = run_bsgs_linear(pub, &k0, &one, widths[i], nthreads, max_ram_mb,
                                &d_rec, &dt, &mops, &ops, &peak);
        if (r < 0) return 0;
        double eff_tkeys = (double)(2ULL * widths[i]) / (dt * 1e12);
        printf("[BENCH] Interval %-22s | %10llu EC ops | %6.3fs | %6.2f M EC-ops/s | %6.1f MiB peak | %6.2f T eff-keys/s\n",
               wlabels[i], (unsigned long long)ops, dt, mops, peak, eff_tkeys);
    }

    /* Worst-case full WIF sweeps: 6 and 7 pure body slots (positions 1..44, no match) */
    char wif_base[64], tmpl[64];
    random_scalar_full(&d_rec, &rng);
    scalar_to_wif_compressed(wif_base, &d_rec);

    /* 6 body slots (58^6 = 38.07B) */
    strcpy(tmpl, wif_base);
    int b6[6] = {2, 9, 17, 25, 33, 41};
    for (int i = 0; i < 6; i++) tmpl[b6[i]] = '?';
    if (run_bsgs_wif(pub, tmpl, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) < 0) return 0;
    printf("[BENCH] WIF 6 body slots (58^6=38.1B)  | %10llu EC ops | %6.3fs | %6.2f M EC-ops/s | %6.1f MiB peak\n",
           (unsigned long long)ops, dt, mops, peak);

    /* 7 body slots (58^7 = 2.21T) */
    strcpy(tmpl, wif_base);
    int b7[7] = {2, 8, 15, 22, 29, 36, 43};
    for (int i = 0; i < 7; i++) tmpl[b7[i]] = '?';
    if (run_bsgs_wif(pub, tmpl, nthreads, max_ram_mb, &d_rec, &dt, &mops, &ops, &peak) < 0) return 0;
    printf("[BENCH] WIF 7 body slots (58^7=2.21T)  | %10llu EC ops | %6.3fs | %6.2f M EC-ops/s | %6.1f MiB peak\n",
           (unsigned long long)ops, dt, mops, peak);

    return 1;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s --selftest [--threads N] [--max-ram-mb M]\n"
        "  %s --bench    [--threads N] [--max-ram-mb M]\n"
        "  %s --mode interval --pubkey <33B_hex> --base <hex_or_dec> --width <W> [opts]\n"
        "  %s --mode stride   --pubkey <33B_hex> --base <hex_or_dec> --stride <S> --width <W> [opts]\n"
        "  %s --mode wif      --pubkey <33B_hex> --template <52char_with_?> [opts]\n"
        "\nOptions:\n"
        "  --threads <N>      Worker threads (default: online CPU count)\n"
        "  --max-ram-mb <M>   Peak RAM cap in MiB (default: %llu)\n"
        "  --out <path>       Write matched key ONLY to mode-600 file (fsynced)\n"
        "  -h, --help         Show this help\n"
        "\nExit codes: 0=completed, 1=selftest failed, 2=bad CLI/OOM, 3=output write error\n",
        prog, prog, prog, prog, prog, (unsigned long long)DEFAULT_MAX_RAM_MB);
}

int main(int argc, char **argv) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    int nthreads = (ncpu > 0 && ncpu <= 256) ? (int)ncpu : 4;
    uint64_t max_ram_mb = DEFAULT_MAX_RAM_MB;
    const char *mode = NULL;
    const char *pubkey_hex = NULL;
    const char *base_str = NULL;
    const char *stride_str = NULL;
    const char *wif_tmpl = NULL;
    const char *out_path = NULL;
    uint64_t width = (1ULL << 36);
    int width_set = 0;
    int do_selftest = 0;
    int do_bench = 0;

    if (argc <= 1) {
        print_usage(argv[0]);
        return 2;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--selftest") == 0) {
            do_selftest = 1;
        } else if (strcmp(argv[i], "--bench") == 0) {
            do_bench = 1;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --threads requires a value\n"); return 2; }
            uint64_t t = 0;
            if (!parse_u64_strict(argv[++i], &t) || t < 1 || t > 256) {
                fprintf(stderr, "ERROR: --threads must be in [1, 256]\n"); return 2;
            }
            nthreads = (int)t;
        } else if (strcmp(argv[i], "--max-ram-mb") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --max-ram-mb requires a value\n"); return 2; }
            if (!parse_u64_strict(argv[++i], &max_ram_mb) || max_ram_mb < 16) {
                fprintf(stderr, "ERROR: --max-ram-mb must be >= 16\n"); return 2;
            }
        } else if (strcmp(argv[i], "--mode") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --mode requires a value\n"); return 2; }
            mode = argv[++i];
        } else if (strcmp(argv[i], "--pubkey") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --pubkey requires a value\n"); return 2; }
            pubkey_hex = argv[++i];
        } else if (strcmp(argv[i], "--base") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --base requires a value\n"); return 2; }
            base_str = argv[++i];
        } else if (strcmp(argv[i], "--stride") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --stride requires a value\n"); return 2; }
            stride_str = argv[++i];
        } else if (strcmp(argv[i], "--width") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --width requires a value\n"); return 2; }
            if (!parse_u64_strict(argv[++i], &width) || width > MAX_SUPPORTED_WIDTH) {
                fprintf(stderr, "ERROR: --width must be an integer in [0, 2^56]\n"); return 2;
            }
            width_set = 1;
        } else if (strcmp(argv[i], "--template") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --template requires a value\n"); return 2; }
            wif_tmpl = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --out requires a value\n"); return 2; }
            out_path = argv[++i];
        } else {
            fprintf(stderr, "ERROR: unknown argument '%s'\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    g_secp_ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    if (!g_secp_ctx) {
        fprintf(stderr, "ERROR: failed to initialize libsecp256k1 context\n");
        return 2;
    }

    int exit_code = 0;

    if (do_selftest) {
        int ok = run_selftest(nthreads, max_ram_mb);
        if (!ok) {
            secp256k1_context_destroy(g_secp_ctx);
            return 1;
        }
        if (!do_bench && !mode) {
            secp256k1_context_destroy(g_secp_ctx);
            return 0;
        }
    }

    if (do_bench) {
        int ok = run_benchmark(nthreads, max_ram_mb);
        secp256k1_context_destroy(g_secp_ctx);
        return ok ? 0 : 2;
    }

    if (!mode) {
        fprintf(stderr, "ERROR: missing --mode <interval|stride|wif> (or --selftest / --bench)\n");
        secp256k1_context_destroy(g_secp_ctx);
        return 2;
    }
    if (!pubkey_hex) {
        fprintf(stderr, "ERROR: missing required --pubkey <66_hex_chars>\n");
        secp256k1_context_destroy(g_secp_ctx);
        return 2;
    }
    uint8_t pub33[33];
    if (!hex_to_bytes(pub33, 33, pubkey_hex) || (pub33[0] != 0x02 && pub33[0] != 0x03)) {
        fprintf(stderr, "ERROR: invalid compressed --pubkey (expected 66 hex chars starting with 02 or 03)\n");
        secp256k1_context_destroy(g_secp_ctx);
        return 2;
    }

    u256 d_found = {{0}};
    double dt = 0, mops = 0, peak = 0;
    uint64_t ops = 0;
    int res = -1;

    if (strcmp(mode, "interval") == 0 || strcmp(mode, "stride") == 0) {
        if (!base_str) {
            fprintf(stderr, "ERROR: --mode %s requires --base <hex_or_dec>\n", mode);
            secp256k1_context_destroy(g_secp_ctx);
            return 2;
        }
        if (wif_tmpl) {
            fprintf(stderr, "ERROR: --template is only valid with --mode wif\n");
            secp256k1_context_destroy(g_secp_ctx);
            return 2;
        }
        if (strcmp(mode, "interval") == 0 && stride_str) {
            fprintf(stderr, "ERROR: --stride is only valid with --mode stride\n");
            secp256k1_context_destroy(g_secp_ctx);
            return 2;
        }
        if (strcmp(mode, "stride") == 0 && !stride_str) {
            fprintf(stderr, "ERROR: --mode stride requires --stride <hex_or_dec>\n");
            secp256k1_context_destroy(g_secp_ctx);
            return 2;
        }
        u256 k0 = {{0}}, stride = {{1, 0, 0, 0}};
        if (!parse_scalar_mod_n(&k0, base_str)) {
            fprintf(stderr, "ERROR: invalid --base value '%s'\n", base_str);
            secp256k1_context_destroy(g_secp_ctx);
            return 2;
        }
        if (strcmp(mode, "stride") == 0) {
            if (!parse_scalar_mod_n(&stride, stride_str)) {
                fprintf(stderr, "ERROR: invalid --stride value '%s'\n", stride_str);
                secp256k1_context_destroy(g_secp_ctx);
                return 2;
            }
        }
        res = run_bsgs_linear(pub33, &k0, &stride, width, nthreads, max_ram_mb,
                              &d_found, &dt, &mops, &ops, &peak);
    } else if (strcmp(mode, "wif") == 0) {
        if (!wif_tmpl) {
            fprintf(stderr, "ERROR: --mode wif requires --template <52_chars>\n");
            secp256k1_context_destroy(g_secp_ctx);
            return 2;
        }
        if (base_str || stride_str || width_set) {
            fprintf(stderr, "ERROR: --base, --stride, and --width are not valid with --mode wif\n");
            secp256k1_context_destroy(g_secp_ctx);
            return 2;
        }
        res = run_bsgs_wif(pub33, wif_tmpl, nthreads, max_ram_mb,
                           &d_found, &dt, &mops, &ops, &peak);
    } else {
        fprintf(stderr, "ERROR: unknown --mode '%s' (expected interval, stride, or wif)\n", mode);
        secp256k1_context_destroy(g_secp_ctx);
        return 2;
    }

    if (res < 0) {
        exit_code = 2;
    } else if (res == 1) {
        if (emit_match(&d_found, pub33, out_path) != 0) exit_code = 3;
    } else {
        printf("NO_MATCH elapsed=%.3fs ops=%llu rate=%.2f M_EC_ops/s peak_ram=%.1f MiB\n",
               dt, (unsigned long long)ops, mops, peak);
    }

    secp256k1_context_destroy(g_secp_ctx);
    return exit_code;
}
