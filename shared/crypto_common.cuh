#pragma once
/*
 * crypto_common.cuh
 * Paper-verified GPU + Host cryptographic primitives:
 *   - secp256k1 field & Jacobian curve arithmetic (SEC 2 v2.0 + EFD dbl-2009-l / madd-2007-bl)
 *   - 4-bit windowed G_WIN4[64][16] scalar multiplication (64 mixed adds + 1 inversion)
 *   - SHA-256 (NIST FIPS 180-4)
 *   - SHA-512, HMAC-SHA512, PBKDF2-HMAC-SHA512 (NIST FIPS 180-4 + RFC 2898)
 *   - RIPEMD-160 (Dobbertin-Bosselaers-Preneel 1996) + Bitcoin HASH160
 *   - MD5 (RFC 1321) + OpenSSL EVP_BytesToKey(SHA-256 / MD5) + PBKDF2-HMAC-SHA256
 *   - AES-256-CBC decryption (NIST FIPS 197)
 */

#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK_CUDA(call) do { \
    cudaError_t err__ = (call); \
    if (err__ != cudaSuccess) { \
        fprintf(stderr, "CUDA error %s:%d: %s\n", __FILE__, __LINE__, cudaGetErrorString(err__)); \
        exit(2); \
    } \
} while(0)

struct u256 { uint32_t d[8]; }; // little-endian 8 x 32-bit limbs
struct AffinePt { u256 x, y; };
struct JacPt { u256 x, y, z; };

// ================= Device secp256k1 Field Arithmetic (64-bit carry verified) =================
__device__ __forceinline__ bool fe_is_zero(const u256 &a) {
    return (a.d[0]|a.d[1]|a.d[2]|a.d[3]|a.d[4]|a.d[5]|a.d[6]|a.d[7]) == 0;
}
__device__ __forceinline__ void fe_set_zero(u256 &r) {
    #pragma unroll
    for (int i = 0; i < 8; ++i) r.d[i] = 0;
}
__device__ __forceinline__ void fe_set_one(u256 &r) {
    r.d[0] = 1;
    #pragma unroll
    for (int i = 1; i < 8; ++i) r.d[i] = 0;
}
__device__ __forceinline__ bool fe_gte_p(const u256 &a) {
    if ((a.d[7]&a.d[6]&a.d[5]&a.d[4]&a.d[3]&a.d[2]) != 0xFFFFFFFFu) return false;
    if (a.d[1] > 0xFFFFFFFEu) return true;
    if (a.d[1] < 0xFFFFFFFEu) return false;
    return a.d[0] >= 0xFFFFFC2Fu;
}
__device__ __forceinline__ void fe_add_c(u256 &r, const u256 &a) {
    uint32_t carry;
    asm volatile(
        "add.cc.u32 %0, %9, 977;\n\t"
        "addc.cc.u32 %1, %10, 1;\n\t"
        "addc.cc.u32 %2, %11, 0;\n\t"
        "addc.cc.u32 %3, %12, 0;\n\t"
        "addc.cc.u32 %4, %13, 0;\n\t"
        "addc.cc.u32 %5, %14, 0;\n\t"
        "addc.cc.u32 %6, %15, 0;\n\t"
        "addc.cc.u32 %7, %16, 0;\n\t"
        "addc.u32 %8, 0, 0;\n\t"
        : "=&r"(r.d[0]), "=&r"(r.d[1]), "=&r"(r.d[2]), "=&r"(r.d[3]),
          "=&r"(r.d[4]), "=&r"(r.d[5]), "=&r"(r.d[6]), "=&r"(r.d[7]), "=r"(carry)
        : "r"(a.d[0]), "r"(a.d[1]), "r"(a.d[2]), "r"(a.d[3]),
          "r"(a.d[4]), "r"(a.d[5]), "r"(a.d[6]), "r"(a.d[7])
    );
    (void)carry;
}
__device__ __forceinline__ void fe_sub_c(u256 &r, const u256 &a) {
    uint32_t borrow;
    asm volatile(
        "sub.cc.u32 %0, %9, 977;\n\t"
        "subc.cc.u32 %1, %10, 1;\n\t"
        "subc.cc.u32 %2, %11, 0;\n\t"
        "subc.cc.u32 %3, %12, 0;\n\t"
        "subc.cc.u32 %4, %13, 0;\n\t"
        "subc.cc.u32 %5, %14, 0;\n\t"
        "subc.cc.u32 %6, %15, 0;\n\t"
        "subc.cc.u32 %7, %16, 0;\n\t"
        "subc.u32 %8, 0, 0;\n\t"
        : "=&r"(r.d[0]), "=&r"(r.d[1]), "=&r"(r.d[2]), "=&r"(r.d[3]),
          "=&r"(r.d[4]), "=&r"(r.d[5]), "=&r"(r.d[6]), "=&r"(r.d[7]), "=r"(borrow)
        : "r"(a.d[0]), "r"(a.d[1]), "r"(a.d[2]), "r"(a.d[3]),
          "r"(a.d[4]), "r"(a.d[5]), "r"(a.d[6]), "r"(a.d[7])
    );
    (void)borrow;
}
__device__ __forceinline__ void fe_add(u256 &r, const u256 &a, const u256 &b) {
    uint32_t carry;
    asm volatile(
        "add.cc.u32 %0, %9, %17;\n\t"
        "addc.cc.u32 %1, %10, %18;\n\t"
        "addc.cc.u32 %2, %11, %19;\n\t"
        "addc.cc.u32 %3, %12, %20;\n\t"
        "addc.cc.u32 %4, %13, %21;\n\t"
        "addc.cc.u32 %5, %14, %22;\n\t"
        "addc.cc.u32 %6, %15, %23;\n\t"
        "addc.cc.u32 %7, %16, %24;\n\t"
        "addc.u32 %8, 0, 0;\n\t"
        : "=&r"(r.d[0]), "=&r"(r.d[1]), "=&r"(r.d[2]), "=&r"(r.d[3]),
          "=&r"(r.d[4]), "=&r"(r.d[5]), "=&r"(r.d[6]), "=&r"(r.d[7]), "=r"(carry)
        : "r"(a.d[0]), "r"(a.d[1]), "r"(a.d[2]), "r"(a.d[3]),
          "r"(a.d[4]), "r"(a.d[5]), "r"(a.d[6]), "r"(a.d[7]),
          "r"(b.d[0]), "r"(b.d[1]), "r"(b.d[2]), "r"(b.d[3]),
          "r"(b.d[4]), "r"(b.d[5]), "r"(b.d[6]), "r"(b.d[7])
    );
    if (carry || fe_gte_p(r)) fe_add_c(r, r);
}
__device__ __forceinline__ void fe_sub(u256 &r, const u256 &a, const u256 &b) {
    uint32_t borrow;
    asm volatile(
        "sub.cc.u32 %0, %9, %17;\n\t"
        "subc.cc.u32 %1, %10, %18;\n\t"
        "subc.cc.u32 %2, %11, %19;\n\t"
        "subc.cc.u32 %3, %12, %20;\n\t"
        "subc.cc.u32 %4, %13, %21;\n\t"
        "subc.cc.u32 %5, %14, %22;\n\t"
        "subc.cc.u32 %6, %15, %23;\n\t"
        "subc.cc.u32 %7, %16, %24;\n\t"
        "subc.u32 %8, 0, 0;\n\t"
        : "=&r"(r.d[0]), "=&r"(r.d[1]), "=&r"(r.d[2]), "=&r"(r.d[3]),
          "=&r"(r.d[4]), "=&r"(r.d[5]), "=&r"(r.d[6]), "=&r"(r.d[7]), "=r"(borrow)
        : "r"(a.d[0]), "r"(a.d[1]), "r"(a.d[2]), "r"(a.d[3]),
          "r"(a.d[4]), "r"(a.d[5]), "r"(a.d[6]), "r"(a.d[7]),
          "r"(b.d[0]), "r"(b.d[1]), "r"(b.d[2]), "r"(b.d[3]),
          "r"(b.d[4]), "r"(b.d[5]), "r"(b.d[6]), "r"(b.d[7])
    );
    if (borrow) fe_sub_c(r, r);
}
__device__ __noinline__ void fe_mul(u256 &r, const u256 &a, const u256 &b) {
    uint32_t t[16];
    #pragma unroll
    for (int i = 0; i < 16; ++i) t[i] = 0;
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        uint64_t c = 0;
        uint64_t ai = a.d[i];
        #pragma unroll
        for (int j = 0; j < 8; ++j) {
            uint64_t p = ai * (uint64_t)b.d[j] + (uint64_t)t[i + j] + c;
            t[i + j] = (uint32_t)p;
            c = p >> 32;
        }
        t[i + 8] = (uint32_t)c;
    }
    uint64_t acc = 0;
    uint32_t w[8];
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        acc += (uint64_t)t[i] + (uint64_t)t[i + 8] * 977ULL;
        if (i > 0) acc += (uint64_t)t[i + 7];
        w[i] = (uint32_t)acc;
        acc >>= 32;
    }
    uint64_t hi = acc + (uint64_t)t[15];
    uint64_t c2 = (uint64_t)w[0] + hi * 977ULL;
    r.d[0] = (uint32_t)c2; c2 >>= 32;
    c2 += (uint64_t)w[1] + hi;
    r.d[1] = (uint32_t)c2; c2 >>= 32;
    #pragma unroll
    for (int i = 2; i < 8; ++i) {
        c2 += (uint64_t)w[i];
        r.d[i] = (uint32_t)c2;
        c2 >>= 32;
    }
    if (c2) fe_add_c(r, r);
    if (fe_gte_p(r)) fe_add_c(r, r);
}
__device__ __forceinline__ void fe_sqr(u256 &r, const u256 &a) { fe_mul(r, a, a); }
__device__ __noinline__ void fe_inv(u256 &r, const u256 &a) {
    u256 x2, x3, x6, x9, x11, x22, x44, x88, x176, x220, x223, t;
    fe_sqr(t, a); fe_mul(x2, t, a);
    fe_sqr(t, x2); fe_mul(x3, t, a);
    t = x3; for (int i = 0; i < 3; ++i) fe_sqr(t, t); fe_mul(x6, t, x3);
    t = x6; for (int i = 0; i < 3; ++i) fe_sqr(t, t); fe_mul(x9, t, x3);
    t = x9; for (int i = 0; i < 2; ++i) fe_sqr(t, t); fe_mul(x11, t, x2);
    t = x11; for (int i = 0; i < 11; ++i) fe_sqr(t, t); fe_mul(x22, t, x11);
    t = x22; for (int i = 0; i < 22; ++i) fe_sqr(t, t); fe_mul(x44, t, x22);
    t = x44; for (int i = 0; i < 44; ++i) fe_sqr(t, t); fe_mul(x88, t, x44);
    t = x88; for (int i = 0; i < 88; ++i) fe_sqr(t, t); fe_mul(x176, t, x88);
    t = x176; for (int i = 0; i < 44; ++i) fe_sqr(t, t); fe_mul(x220, t, x44);
    t = x220; for (int i = 0; i < 3; ++i) fe_sqr(t, t); fe_mul(x223, t, x3);
    t = x223;
    for (int i = 0; i < 23; ++i) fe_sqr(t, t); fe_mul(t, t, x22);
    for (int i = 0; i < 5; ++i) fe_sqr(t, t); fe_mul(t, t, a);
    for (int i = 0; i < 3; ++i) fe_sqr(t, t); fe_mul(t, t, x2);
    for (int i = 0; i < 2; ++i) fe_sqr(t, t); fe_mul(r, t, a);
}
__device__ __noinline__ void jac_double(JacPt &R, const JacPt &P) {
    if (fe_is_zero(P.z) || fe_is_zero(P.y)) { fe_set_zero(R.z); return; }
    u256 A, B, C, D, E, F, t1, t2;
    fe_sqr(A, P.x); fe_sqr(B, P.y); fe_sqr(C, B);
    fe_add(t1, P.x, B); fe_sqr(t1, t1); fe_sub(t1, t1, A); fe_sub(t1, t1, C); fe_add(D, t1, t1);
    fe_add(t1, A, A); fe_add(E, t1, A);
    fe_sqr(F, E);
    fe_add(t1, D, D); fe_sub(R.x, F, t1);
    fe_mul(t2, P.y, P.z); fe_add(R.z, t2, t2);
    fe_sub(t1, D, R.x); fe_mul(t1, E, t1);
    fe_add(t2, C, C); fe_add(t2, t2, t2); fe_add(t2, t2, t2);
    fe_sub(R.y, t1, t2);
}
__device__ __noinline__ void jac_add_mixed(JacPt &R, const JacPt &P, const AffinePt &Q) {
    if (fe_is_zero(P.z)) { R.x = Q.x; R.y = Q.y; fe_set_one(R.z); return; }
    u256 Z1Z1, U2, S2, H, HH, I, J, r, V, t1, t2;
    fe_sqr(Z1Z1, P.z);
    fe_mul(U2, Q.x, Z1Z1);
    fe_mul(t1, P.z, Z1Z1); fe_mul(S2, Q.y, t1);
    fe_sub(H, U2, P.x);
    fe_sub(t1, S2, P.y);
    if (fe_is_zero(H)) {
        if (fe_is_zero(t1)) { jac_double(R, P); return; }
        fe_set_zero(R.z); return;
    }
    fe_add(r, t1, t1);
    fe_sqr(HH, H);
    fe_add(I, HH, HH); fe_add(I, I, I);
    fe_mul(J, H, I);
    fe_mul(V, P.x, I);
    fe_sqr(t1, r); fe_sub(t1, t1, J); fe_add(t2, V, V); fe_sub(R.x, t1, t2);
    fe_sub(t1, V, R.x); fe_mul(t1, r, t1);
    fe_mul(t2, P.y, J); fe_add(t2, t2, t2); fe_sub(R.y, t1, t2);
    fe_add(t1, P.z, H); fe_sqr(t1, t1); fe_sub(t1, t1, Z1Z1); fe_sub(R.z, t1, HH);
}

// 4-bit precomputed table G_WIN4[64][16] (stored in global read-only cache, 64 KB total)
// G_WIN4[w][v] = v * 2^(4*w) * G for v = 1..15 (v=0 unused)
__device__ __noinline__ void pt_mul_G_win4(AffinePt &out, const u256 &k, const AffinePt *__restrict__ g_win4) {
    JacPt R;
    fe_set_zero(R.z);
    for (int limb = 0; limb < 8; ++limb) {
        uint32_t v = k.d[limb];
        #pragma unroll
        for (int nib = 0; nib < 8; ++nib) {
            uint32_t d = (v >> (nib * 4)) & 0xFu;
            if (d) {
                AffinePt Q = g_win4[(limb * 8 + nib) * 16 + d];
                jac_add_mixed(R, R, Q);
            }
        }
    }
    if (fe_is_zero(R.z)) {
        fe_set_zero(out.x); fe_set_zero(out.y);
        return;
    }
    u256 zi, zi2, zi3;
    fe_inv(zi, R.z);
    fe_sqr(zi2, zi);
    fe_mul(zi3, zi2, zi);
    fe_mul(out.x, R.x, zi2);
    fe_mul(out.y, R.y, zi3);
}

// Scalar arithmetic mod secp256k1 order N (for BIP32 & split keys)
__device__ __constant__ uint32_t DEV_N[8] = {
    0xD0364141u, 0xBFD25E8Cu, 0xAF48A03Bu, 0xBAAEDCE6u,
    0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu
};
__device__ __forceinline__ bool sc_is_zero(const u256 &a) { return fe_is_zero(a); }
__device__ __forceinline__ bool sc_gte_n(const u256 &a) {
    for (int i = 7; i >= 0; --i) {
        if (a.d[i] > DEV_N[i]) return true;
        if (a.d[i] < DEV_N[i]) return false;
    }
    return true;
}
__device__ __forceinline__ void sc_add_mod_n(u256 &r, const u256 &a, const u256 &b) {
    uint64_t c = 0;
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        c += (uint64_t)a.d[i] + (uint64_t)b.d[i];
        r.d[i] = (uint32_t)c;
        c >>= 32;
    }
    if (c || sc_gte_n(r)) {
        int64_t bw = 0;
        #pragma unroll
        for (int i = 0; i < 8; ++i) {
            int64_t d = (int64_t)r.d[i] - (int64_t)DEV_N[i] + bw;
            if (d < 0) { d += (1LL << 32); bw = -1; } else bw = 0;
            r.d[i] = (uint32_t)d;
        }
    }
}
__device__ __forceinline__ void sc_sub_mod_n(u256 &r, const u256 &a, const u256 &b) {
    int64_t bw = 0;
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        int64_t d = (int64_t)a.d[i] - (int64_t)b.d[i] + bw;
        if (d < 0) { d += (1LL << 32); bw = -1; } else bw = 0;
        r.d[i] = (uint32_t)d;
    }
    if (bw) {
        uint64_t c = 0;
        #pragma unroll
        for (int i = 0; i < 8; ++i) {
            c += (uint64_t)r.d[i] + (uint64_t)DEV_N[i];
            r.d[i] = (uint32_t)c;
            c >>= 32;
        }
    }
}
__device__ __forceinline__ void bytes32_be_to_u256(u256 &r, const uint8_t b[32]) {
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        int o = (7 - i) * 4;
        r.d[i] = ((uint32_t)b[o]<<24) | ((uint32_t)b[o+1]<<16) | ((uint32_t)b[o+2]<<8) | b[o+3];
    }
}
__device__ __forceinline__ void u256_to_bytes32_be(uint8_t b[32], const u256 &a) {
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        uint32_t w = a.d[7 - i];
        b[i*4]   = (uint8_t)(w >> 24);
        b[i*4+1] = (uint8_t)(w >> 16);
        b[i*4+2] = (uint8_t)(w >> 8);
        b[i*4+3] = (uint8_t)(w);
    }
}

// ================= SHA-256 (NIST FIPS 180-4) =================
__device__ __constant__ uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
__device__ __forceinline__ uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
__device__ __forceinline__ uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

__device__ __noinline__ void sha256_transform(uint32_t st[8], const uint32_t w_in[16]) {
    uint32_t w[64];
    #pragma unroll
    for (int i = 0; i < 16; ++i) w[i] = w_in[i];
    #pragma unroll
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
    #pragma unroll
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

__device__ void sha256_init(uint32_t st[8]) {
    st[0]=0x6a09e667u; st[1]=0xbb67ae85u; st[2]=0x3c6ef372u; st[3]=0xa54ff53au;
    st[4]=0x510e527fu; st[5]=0x9b05688cu; st[6]=0x1f83d9abu; st[7]=0x5be0cd19u;
}

__device__ __noinline__ void sha256_bytes(const uint8_t *msg, int len, uint8_t out[32]) {
    uint32_t st[8];
    sha256_init(st);
    int pos = 0;
    uint32_t w[16];
    while (len - pos >= 64) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) {
            int o = pos + i*4;
            w[i] = ((uint32_t)msg[o]<<24)|((uint32_t)msg[o+1]<<16)|((uint32_t)msg[o+2]<<8)|msg[o+3];
        }
        sha256_transform(st, w);
        pos += 64;
    }
    uint8_t tail[128];
    int rem = len - pos;
    for (int i = 0; i < 128; ++i) tail[i] = 0;
    for (int i = 0; i < rem; ++i) tail[i] = msg[pos + i];
    tail[rem] = 0x80;
    int blocks = (rem + 9 <= 64) ? 1 : 2;
    uint64_t bitlen = (uint64_t)len * 8ULL;
    int end_off = blocks * 64;
    for (int i = 0; i < 8; ++i) tail[end_off - 1 - i] = (uint8_t)(bitlen >> (i * 8));
    for (int b = 0; b < blocks; ++b) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) {
            int o = b*64 + i*4;
            w[i] = ((uint32_t)tail[o]<<24)|((uint32_t)tail[o+1]<<16)|((uint32_t)tail[o+2]<<8)|tail[o+3];
        }
        sha256_transform(st, w);
    }
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        out[i*4]   = (uint8_t)(st[i] >> 24);
        out[i*4+1] = (uint8_t)(st[i] >> 16);
        out[i*4+2] = (uint8_t)(st[i] >> 8);
        out[i*4+3] = (uint8_t)(st[i]);
    }
}

__device__ void hmac_sha256(const uint8_t *key, int klen, const uint8_t *msg, int mlen, uint8_t out[32]) {
    uint8_t kblk[64];
    for (int i = 0; i < 64; ++i) kblk[i] = 0;
    if (klen > 64) { sha256_bytes(key, klen, kblk); }
    else { for (int i = 0; i < klen; ++i) kblk[i] = key[i]; }
    uint32_t st[8], w[16];
    sha256_init(st);
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        int o = i*4;
        w[i] = ((uint32_t)(kblk[o]^0x36)<<24)|((uint32_t)(kblk[o+1]^0x36)<<16)|((uint32_t)(kblk[o+2]^0x36)<<8)|(kblk[o+3]^0x36);
    }
    sha256_transform(st, w);
    // Stream msg + pad
    int pos = 0;
    while (mlen - pos >= 64) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) {
            int o = pos + i*4;
            w[i] = ((uint32_t)msg[o]<<24)|((uint32_t)msg[o+1]<<16)|((uint32_t)msg[o+2]<<8)|msg[o+3];
        }
        sha256_transform(st, w);
        pos += 64;
    }
    uint8_t tail[128];
    for (int i = 0; i < 128; ++i) tail[i] = 0;
    int rem = mlen - pos;
    for (int i = 0; i < rem; ++i) tail[i] = msg[pos + i];
    tail[rem] = 0x80;
    int blocks = (rem + 9 <= 64) ? 1 : 2;
    uint64_t bitlen = (uint64_t)(64 + mlen) * 8ULL;
    int end_off = blocks * 64;
    for (int i = 0; i < 8; ++i) tail[end_off - 1 - i] = (uint8_t)(bitlen >> (i * 8));
    for (int b = 0; b < blocks; ++b) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) {
            int o = b*64 + i*4;
            w[i] = ((uint32_t)tail[o]<<24)|((uint32_t)tail[o+1]<<16)|((uint32_t)tail[o+2]<<8)|tail[o+3];
        }
        sha256_transform(st, w);
    }
    uint32_t inner[8];
    #pragma unroll
    for (int i = 0; i < 8; ++i) inner[i] = st[i];
    // Outer
    sha256_init(st);
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        int o = i*4;
        w[i] = ((uint32_t)(kblk[o]^0x5c)<<24)|((uint32_t)(kblk[o+1]^0x5c)<<16)|((uint32_t)(kblk[o+2]^0x5c)<<8)|(kblk[o+3]^0x5c);
    }
    sha256_transform(st, w);
    #pragma unroll
    for (int i = 0; i < 8; ++i) w[i] = inner[i];
    w[8] = 0x80000000u;
    for (int i = 9; i < 15; ++i) w[i] = 0;
    w[15] = (64 + 32) * 8;
    sha256_transform(st, w);
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        out[i*4]   = (uint8_t)(st[i] >> 24);
        out[i*4+1] = (uint8_t)(st[i] >> 16);
        out[i*4+2] = (uint8_t)(st[i] >> 8);
        out[i*4+3] = (uint8_t)(st[i]);
    }
}

// Fast PBKDF2-HMAC-SHA256 with midstate precomputation (dkLen = 48 -> 2 blocks, OpenSSL -pbkdf2)
__device__ __noinline__ void pbkdf2_hmac_sha256_48(const uint8_t *pw, int pwlen, const uint8_t salt[8], int iters, uint8_t dk[48]) {
    uint8_t kblk[64];
    for (int i = 0; i < 64; ++i) kblk[i] = 0;
    if (pwlen > 64) sha256_bytes(pw, pwlen, kblk);
    else for (int i = 0; i < pwlen; ++i) kblk[i] = pw[i];

    uint32_t ipad_st[8], opad_st[8], w[16];
    sha256_init(ipad_st);
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        int o = i*4;
        w[i] = ((uint32_t)(kblk[o]^0x36)<<24)|((uint32_t)(kblk[o+1]^0x36)<<16)|((uint32_t)(kblk[o+2]^0x36)<<8)|(kblk[o+3]^0x36);
    }
    sha256_transform(ipad_st, w);
    sha256_init(opad_st);
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        int o = i*4;
        w[i] = ((uint32_t)(kblk[o]^0x5c)<<24)|((uint32_t)(kblk[o+1]^0x5c)<<16)|((uint32_t)(kblk[o+2]^0x5c)<<8)|(kblk[o+3]^0x5c);
    }
    sha256_transform(opad_st, w);

    uint32_t out_w[16];
    for (uint32_t blk = 1; blk <= 2; ++blk) {
        uint32_t st[8];
        #pragma unroll
        for (int i = 0; i < 8; ++i) st[i] = ipad_st[i];
        w[0] = ((uint32_t)salt[0]<<24)|((uint32_t)salt[1]<<16)|((uint32_t)salt[2]<<8)|salt[3];
        w[1] = ((uint32_t)salt[4]<<24)|((uint32_t)salt[5]<<16)|((uint32_t)salt[6]<<8)|salt[7];
        w[2] = blk;
        w[3] = 0x80000000u;
        for (int i = 4; i < 15; ++i) w[i] = 0;
        w[15] = (64 + 12) * 8;
        sha256_transform(st, w);

        uint32_t u[8], t[8];
        #pragma unroll
        for (int i = 0; i < 8; ++i) w[i] = st[i];
        w[8] = 0x80000000u; for (int i = 9; i < 15; ++i) w[i] = 0; w[15] = (64 + 32) * 8;
        #pragma unroll
        for (int i = 0; i < 8; ++i) st[i] = opad_st[i];
        sha256_transform(st, w);
        #pragma unroll
        for (int i = 0; i < 8; ++i) u[i] = t[i] = st[i];

        for (int it = 1; it < iters; ++it) {
            #pragma unroll
            for (int i = 0; i < 8; ++i) st[i] = ipad_st[i];
            #pragma unroll
            for (int i = 0; i < 8; ++i) w[i] = u[i];
            w[8] = 0x80000000u; for (int i = 9; i < 15; ++i) w[i] = 0; w[15] = (64 + 32) * 8;
            sha256_transform(st, w);
            #pragma unroll
            for (int i = 0; i < 8; ++i) w[i] = st[i];
            w[8] = 0x80000000u; for (int i = 9; i < 15; ++i) w[i] = 0; w[15] = (64 + 32) * 8;
            #pragma unroll
            for (int i = 0; i < 8; ++i) st[i] = opad_st[i];
            sha256_transform(st, w);
            #pragma unroll
            for (int i = 0; i < 8; ++i) { u[i] = st[i]; t[i] ^= st[i]; }
        }
        #pragma unroll
        for (int i = 0; i < 8; ++i) out_w[(blk-1)*8 + i] = t[i];
    }
    for (int i = 0; i < 12; ++i) {
        dk[i*4]   = (uint8_t)(out_w[i] >> 24);
        dk[i*4+1] = (uint8_t)(out_w[i] >> 16);
        dk[i*4+2] = (uint8_t)(out_w[i] >> 8);
        dk[i*4+3] = (uint8_t)(out_w[i]);
    }
}

// ================= RIPEMD-160 (32-byte input -> 20-byte HASH160) =================
__device__ __forceinline__ uint32_t rmd_f1(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
__device__ __forceinline__ uint32_t rmd_f2(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
__device__ __forceinline__ uint32_t rmd_f3(uint32_t x, uint32_t y, uint32_t z) { return (x | ~y) ^ z; }
__device__ __forceinline__ uint32_t rmd_f4(uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); }
__device__ __forceinline__ uint32_t rmd_f5(uint32_t x, uint32_t y, uint32_t z) { return x ^ (y | ~z); }

__device__ __noinline__ void ripemd160_32(const uint8_t in[32], uint8_t out[20]) {
    uint32_t X[16];
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        X[i] = (uint32_t)in[i*4] | ((uint32_t)in[i*4+1]<<8) | ((uint32_t)in[i*4+2]<<16) | ((uint32_t)in[i*4+3]<<24);
    }
    X[8] = 0x00000080u;
    X[9]=X[10]=X[11]=X[12]=X[13]=0;
    X[14] = 256u; // 32 * 8 bits
    X[15] = 0;

    static const uint8_t RL[80] = {
        0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
        7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
        3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
        1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
        4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13
    };
    static const uint8_t RR[80] = {
        5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
        6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
        15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
        8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
        12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11
    };
    static const uint8_t SL[80] = {
        11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
        7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
        11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
        11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
        9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6
    };
    static const uint8_t SR[80] = {
        8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
        9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
        9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
        15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
        8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11
    };

    uint32_t h0=0x67452301u, h1=0xefcdab89u, h2=0x98badcfeu, h3=0x10325476u, h4=0xc3d2e1f0u;
    uint32_t al=h0, bl=h1, cl=h2, dl=h3, el=h4;
    uint32_t ar=h0, br=h1, cr=h2, dr=h3, er=h4;

    for (int j = 0; j < 80; ++j) {
        uint32_t fl, kl, fr, kr;
        if (j < 16)      { fl = rmd_f1(bl,cl,dl); kl = 0x00000000u; fr = rmd_f5(br,cr,dr); kr = 0x50a28be6u; }
        else if (j < 32) { fl = rmd_f2(bl,cl,dl); kl = 0x5a827999u; fr = rmd_f4(br,cr,dr); kr = 0x5c4dd124u; }
        else if (j < 48) { fl = rmd_f3(bl,cl,dl); kl = 0x6ed9eba1u; fr = rmd_f3(br,cr,dr); kr = 0x6d703ef3u; }
        else if (j < 64) { fl = rmd_f4(bl,cl,dl); kl = 0x8f1bbcdcu; fr = rmd_f2(br,cr,dr); kr = 0x7a6d76e9u; }
        else             { fl = rmd_f5(bl,cl,dl); kl = 0xa953fd4eu; fr = rmd_f1(br,cr,dr); kr = 0x00000000u; }
        uint32_t tl = rotl32(al + fl + X[RL[j]] + kl, SL[j]) + el;
        al = el; el = dl; dl = rotl32(cl, 10); cl = bl; bl = tl;
        uint32_t tr = rotl32(ar + fr + X[RR[j]] + kr, SR[j]) + er;
        ar = er; er = dr; dr = rotl32(cr, 10); cr = br; br = tr;
    }
    uint32_t t = h1 + cl + dr;
    uint32_t r1 = h2 + dl + er;
    uint32_t r2 = h3 + el + ar;
    uint32_t r3 = h4 + al + br;
    uint32_t r4 = h0 + bl + cr;
    uint32_t res[5] = {t, r1, r2, r3, r4};
    #pragma unroll
    for (int i = 0; i < 5; ++i) {
        out[i*4]   = (uint8_t)(res[i]);
        out[i*4+1] = (uint8_t)(res[i] >> 8);
        out[i*4+2] = (uint8_t)(res[i] >> 16);
        out[i*4+3] = (uint8_t)(res[i] >> 24);
    }
}

__device__ __noinline__ void pubkey_to_hash160_both(const AffinePt &P, uint8_t h160_comp[20], uint8_t h160_uncomp[20]) {
    uint8_t buf[65], sha[32];
    u256_to_bytes32_be(buf + 1, P.x);
    buf[0] = (P.y.d[0] & 1u) ? 0x03 : 0x02;
    sha256_bytes(buf, 33, sha);
    ripemd160_32(sha, h160_comp);
    buf[0] = 0x04;
    u256_to_bytes32_be(buf + 33, P.y);
    sha256_bytes(buf, 65, sha);
    ripemd160_32(sha, h160_uncomp);
}

// ================= SHA-512 + HMAC-SHA512 + PBKDF2-HMAC-SHA512 (BIP39 / BIP32) =================
__device__ __constant__ uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};
__device__ __forceinline__ uint64_t rotr64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

__device__ void sha512_init(uint64_t st[8]) {
    st[0]=0x6a09e667f3bcc908ULL; st[1]=0xbb67ae8584caa73bULL;
    st[2]=0x3c6ef372fe94f82bULL; st[3]=0xa54ff53a5f1d36f1ULL;
    st[4]=0x510e527fade682d1ULL; st[5]=0x9b05688c2b3e6c1fULL;
    st[6]=0x1f83d9abfb41bd6bULL; st[7]=0x5be0cd19137e2179ULL;
}
__device__ __noinline__ void sha512_transform(uint64_t st[8], const uint64_t w_in[16]) {
    uint64_t w[80];
    #pragma unroll
    for (int i = 0; i < 16; ++i) w[i] = w_in[i];
    for (int i = 16; i < 80; ++i) {
        uint64_t s0 = rotr64(w[i-15], 1) ^ rotr64(w[i-15], 8) ^ (w[i-15] >> 7);
        uint64_t s1 = rotr64(w[i-2], 19) ^ rotr64(w[i-2], 61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint64_t a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
    for (int i = 0; i < 80; ++i) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + SHA512_K[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

__device__ __noinline__ void hmac_sha512_short(const uint8_t *key, int klen, const uint8_t *msg, int mlen, uint8_t out[64]) {
    // Assumes klen <= 128 and mlen <= 111 (holds for all BIP32 calls!)
    uint8_t kblk[128];
    for (int i = 0; i < 128; ++i) kblk[i] = 0;
    for (int i = 0; i < klen; ++i) kblk[i] = key[i];
    uint64_t st[8], w[16];
    sha512_init(st);
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        uint64_t v = 0;
        #pragma unroll
        for (int b = 0; b < 8; ++b) v = (v << 8) | (uint8_t)(kblk[i*8+b] ^ 0x36);
        w[i] = v;
    }
    sha512_transform(st, w);
    uint8_t blk[128];
    for (int i = 0; i < 128; ++i) blk[i] = 0;
    for (int i = 0; i < mlen; ++i) blk[i] = msg[i];
    blk[mlen] = 0x80;
    uint64_t bitlen = (uint64_t)(128 + mlen) * 8ULL;
    for (int i = 0; i < 8; ++i) blk[127 - i] = (uint8_t)(bitlen >> (i * 8));
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        uint64_t v = 0;
        #pragma unroll
        for (int b = 0; b < 8; ++b) v = (v << 8) | blk[i*8+b];
        w[i] = v;
    }
    sha512_transform(st, w);
    uint64_t inner[8];
    #pragma unroll
    for (int i = 0; i < 8; ++i) inner[i] = st[i];
    sha512_init(st);
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        uint64_t v = 0;
        #pragma unroll
        for (int b = 0; b < 8; ++b) v = (v << 8) | (uint8_t)(kblk[i*8+b] ^ 0x5c);
        w[i] = v;
    }
    sha512_transform(st, w);
    #pragma unroll
    for (int i = 0; i < 8; ++i) w[i] = inner[i];
    w[8] = 0x8000000000000000ULL;
    for (int i = 9; i < 15; ++i) w[i] = 0;
    w[15] = (128 + 64) * 8ULL;
    sha512_transform(st, w);
    #pragma unroll
    for (int i = 0; i < 8; ++i)
        for (int b = 0; b < 8; ++b) out[i*8 + b] = (uint8_t)(st[i] >> ((7 - b)*8));
}

// Fast PBKDF2-HMAC-SHA512 for BIP39 (2048 iter, pwlen <= 128, saltlen <= 107)
__device__ __noinline__ void pbkdf2_bip39(const uint8_t *pw, int pwlen, const uint8_t *salt, int slen, uint8_t seed64[64]) {
    uint8_t kblk[128];
    for (int i = 0; i < 128; ++i) kblk[i] = 0;
    for (int i = 0; i < pwlen; ++i) kblk[i] = pw[i];

    uint64_t ipad_st[8], opad_st[8], w[16];
    sha512_init(ipad_st);
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        uint64_t v = 0;
        #pragma unroll
        for (int b = 0; b < 8; ++b) v = (v << 8) | (uint8_t)(kblk[i*8+b] ^ 0x36);
        w[i] = v;
    }
    sha512_transform(ipad_st, w);

    sha512_init(opad_st);
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        uint64_t v = 0;
        #pragma unroll
        for (int b = 0; b < 8; ++b) v = (v << 8) | (uint8_t)(kblk[i*8+b] ^ 0x5c);
        w[i] = v;
    }
    sha512_transform(opad_st, w);

    // U1 = HMAC(pw, salt || 0x00000001)
    uint8_t sblk[128];
    for (int i = 0; i < 128; ++i) sblk[i] = 0;
    for (int i = 0; i < slen; ++i) sblk[i] = salt[i];
    sblk[slen+3] = 1;
    sblk[slen+4] = 0x80;
    uint64_t bitlen1 = (uint64_t)(128 + slen + 4) * 8ULL;
    for (int i = 0; i < 8; ++i) sblk[127 - i] = (uint8_t)(bitlen1 >> (i * 8));

    uint64_t st[8];
    #pragma unroll
    for (int i = 0; i < 8; ++i) st[i] = ipad_st[i];
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        uint64_t v = 0;
        #pragma unroll
        for (int b = 0; b < 8; ++b) v = (v << 8) | sblk[i*8+b];
        w[i] = v;
    }
    sha512_transform(st, w);

    uint64_t u[8], t[8];
    #pragma unroll
    for (int i = 0; i < 8; ++i) w[i] = st[i];
    w[8] = 0x8000000000000000ULL;
    for (int i = 9; i < 15; ++i) w[i] = 0;
    w[15] = (128 + 64) * 8ULL;
    #pragma unroll
    for (int i = 0; i < 8; ++i) st[i] = opad_st[i];
    sha512_transform(st, w);
    #pragma unroll
    for (int i = 0; i < 8; ++i) u[i] = t[i] = st[i];

    for (int it = 1; it < 2048; ++it) {
        #pragma unroll
        for (int i = 0; i < 8; ++i) st[i] = ipad_st[i];
        #pragma unroll
        for (int i = 0; i < 8; ++i) w[i] = u[i];
        w[8] = 0x8000000000000000ULL;
        for (int i = 9; i < 15; ++i) w[i] = 0;
        w[15] = (128 + 64) * 8ULL;
        sha512_transform(st, w);
        #pragma unroll
        for (int i = 0; i < 8; ++i) w[i] = st[i];
        w[8] = 0x8000000000000000ULL;
        for (int i = 9; i < 15; ++i) w[i] = 0;
        w[15] = (128 + 64) * 8ULL;
        #pragma unroll
        for (int i = 0; i < 8; ++i) st[i] = opad_st[i];
        sha512_transform(st, w);
        #pragma unroll
        for (int i = 0; i < 8; ++i) { u[i] = st[i]; t[i] ^= st[i]; }
    }
    #pragma unroll
    for (int i = 0; i < 8; ++i)
        for (int b = 0; b < 8; ++b) seed64[i*8 + b] = (uint8_t)(t[i] >> ((7 - b)*8));
}

// ================= MD5 (RFC 1321) + OpenSSL EVP_BytesToKey =================
__device__ __constant__ uint32_t MD5_K[64] = {
    0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
    0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
    0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
    0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
    0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
    0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
    0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
    0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
};
__device__ void md5_transform(uint32_t st[4], const uint32_t M[16]) {
    static const uint8_t S[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    uint32_t a=st[0], b=st[1], c=st[2], d=st[3];
    for (int i = 0; i < 64; ++i) {
        uint32_t f, g;
        if (i < 16)      { f = (b & c) | ((~b) & d); g = i; }
        else if (i < 32) { f = (d & b) | ((~d) & c); g = (5*i + 1) & 15; }
        else if (i < 48) { f = b ^ c ^ d;            g = (3*i + 5) & 15; }
        else             { f = c ^ (b | (~d));       g = (7*i) & 15; }
        f += a + MD5_K[i] + M[g];
        a = d; d = c; c = b; b += rotl32(f, S[i]);
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d;
}
__device__ __noinline__ void md5_bytes(const uint8_t *msg, int len, uint8_t out[16]) {
    uint32_t st[4] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};
    int pos = 0;
    uint32_t M[16];
    while (len - pos >= 64) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) {
            int o = pos + i*4;
            M[i] = (uint32_t)msg[o] | ((uint32_t)msg[o+1]<<8) | ((uint32_t)msg[o+2]<<16) | ((uint32_t)msg[o+3]<<24);
        }
        md5_transform(st, M);
        pos += 64;
    }
    uint8_t tail[128];
    for (int i = 0; i < 128; ++i) tail[i] = 0;
    int rem = len - pos;
    for (int i = 0; i < rem; ++i) tail[i] = msg[pos + i];
    tail[rem] = 0x80;
    int blocks = (rem + 9 <= 64) ? 1 : 2;
    uint64_t bitlen = (uint64_t)len * 8ULL;
    int end_off = blocks * 64 - 8;
    for (int i = 0; i < 8; ++i) tail[end_off + i] = (uint8_t)(bitlen >> (i * 8));
    for (int b = 0; b < blocks; ++b) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) {
            int o = b*64 + i*4;
            M[i] = (uint32_t)tail[o] | ((uint32_t)tail[o+1]<<8) | ((uint32_t)tail[o+2]<<16) | ((uint32_t)tail[o+3]<<24);
        }
        md5_transform(st, M);
    }
    for (int i = 0; i < 4; ++i) {
        out[i*4]   = (uint8_t)(st[i]);
        out[i*4+1] = (uint8_t)(st[i] >> 8);
        out[i*4+2] = (uint8_t)(st[i] >> 16);
        out[i*4+3] = (uint8_t)(st[i] >> 24);
    }
}

__device__ __noinline__ void evp_bytes_to_key_sha256(const uint8_t *pw, int pwlen, const uint8_t salt[8], uint8_t key[32], uint8_t iv[16]) {
    uint8_t buf[256], d1[32], d2[32];
    for (int i = 0; i < pwlen; ++i) buf[i] = pw[i];
    for (int i = 0; i < 8; ++i) buf[pwlen + i] = salt[i];
    sha256_bytes(buf, pwlen + 8, d1);
    for (int i = 0; i < 32; ++i) buf[i] = d1[i];
    for (int i = 0; i < pwlen; ++i) buf[32 + i] = pw[i];
    for (int i = 0; i < 8; ++i) buf[32 + pwlen + i] = salt[i];
    sha256_bytes(buf, 32 + pwlen + 8, d2);
    for (int i = 0; i < 32; ++i) key[i] = d1[i];
    for (int i = 0; i < 16; ++i) iv[i] = d2[i];
}

__device__ __noinline__ void evp_bytes_to_key_md5(const uint8_t *pw, int pwlen, const uint8_t salt[8], uint8_t key[32], uint8_t iv[16]) {
    uint8_t buf[256], d1[16], d2[16], d3[16];
    for (int i = 0; i < pwlen; ++i) buf[i] = pw[i];
    for (int i = 0; i < 8; ++i) buf[pwlen + i] = salt[i];
    md5_bytes(buf, pwlen + 8, d1);
    for (int i = 0; i < 16; ++i) buf[i] = d1[i];
    for (int i = 0; i < pwlen; ++i) buf[16 + i] = pw[i];
    for (int i = 0; i < 8; ++i) buf[16 + pwlen + i] = salt[i];
    md5_bytes(buf, 16 + pwlen + 8, d2);
    for (int i = 0; i < 16; ++i) buf[i] = d2[i];
    for (int i = 0; i < pwlen; ++i) buf[16 + i] = pw[i];
    for (int i = 0; i < 8; ++i) buf[16 + pwlen + i] = salt[i];
    md5_bytes(buf, 16 + pwlen + 8, d3);
    for (int i = 0; i < 16; ++i) { key[i] = d1[i]; key[16+i] = d2[i]; iv[i] = d3[i]; }
}

// ================= AES-256 Decryption (NIST FIPS 197) =================
__device__ __constant__ uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};
__device__ __constant__ uint8_t AES_INV_SBOX[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};
__device__ __forceinline__ uint8_t gf_xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }
__device__ __forceinline__ uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        if (b & 1) p ^= a;
        a = gf_xtime(a);
        b >>= 1;
    }
    return p;
}
__device__ __noinline__ void aes256_expand_key(const uint8_t key[32], uint8_t rk[240]) {
    static const uint8_t RCON[8] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};
    #pragma unroll
    for (int i = 0; i < 32; ++i) rk[i] = key[i];
    int rci = 1;
    for (int i = 32; i < 240; i += 4) {
        uint8_t t0=rk[i-4], t1=rk[i-3], t2=rk[i-2], t3=rk[i-1];
        if ((i & 31) == 0) {
            uint8_t tmp = t0;
            t0 = AES_SBOX[t1] ^ RCON[rci++];
            t1 = AES_SBOX[t2];
            t2 = AES_SBOX[t3];
            t3 = AES_SBOX[tmp];
        } else if ((i & 31) == 16) {
            t0 = AES_SBOX[t0]; t1 = AES_SBOX[t1]; t2 = AES_SBOX[t2]; t3 = AES_SBOX[t3];
        }
        rk[i]   = rk[i-32] ^ t0;
        rk[i+1] = rk[i-31] ^ t1;
        rk[i+2] = rk[i-30] ^ t2;
        rk[i+3] = rk[i-29] ^ t3;
    }
}
__device__ __noinline__ void aes256_decrypt_block(const uint8_t ct[16], const uint8_t rk[240], uint8_t pt[16]) {
    uint8_t s[16];
    #pragma unroll
    for (int i = 0; i < 16; ++i) s[i] = ct[i] ^ rk[224 + i];
    for (int r = 13; r >= 1; --r) {
        // InvShiftRows + InvSubBytes
        uint8_t t[16];
        t[0]  = AES_INV_SBOX[s[0]];  t[1]  = AES_INV_SBOX[s[13]]; t[2]  = AES_INV_SBOX[s[10]]; t[3]  = AES_INV_SBOX[s[7]];
        t[4]  = AES_INV_SBOX[s[4]];  t[5]  = AES_INV_SBOX[s[1]];  t[6]  = AES_INV_SBOX[s[14]]; t[7]  = AES_INV_SBOX[s[11]];
        t[8]  = AES_INV_SBOX[s[8]];  t[9]  = AES_INV_SBOX[s[5]];  t[10] = AES_INV_SBOX[s[2]];  t[11] = AES_INV_SBOX[s[15]];
        t[12] = AES_INV_SBOX[s[12]]; t[13] = AES_INV_SBOX[s[9]];  t[14] = AES_INV_SBOX[s[6]];  t[15] = AES_INV_SBOX[s[3]];
        const uint8_t *rkp = rk + r * 16;
        #pragma unroll
        for (int i = 0; i < 16; ++i) t[i] ^= rkp[i];
        // InvMixColumns
        #pragma unroll
        for (int c = 0; c < 4; ++c) {
            uint8_t a0=t[c*4], a1=t[c*4+1], a2=t[c*4+2], a3=t[c*4+3];
            s[c*4]   = gf_mul(a0,14) ^ gf_mul(a1,11) ^ gf_mul(a2,13) ^ gf_mul(a3,9);
            s[c*4+1] = gf_mul(a0,9)  ^ gf_mul(a1,14) ^ gf_mul(a2,11) ^ gf_mul(a3,13);
            s[c*4+2] = gf_mul(a0,13) ^ gf_mul(a1,9)  ^ gf_mul(a2,14) ^ gf_mul(a3,11);
            s[c*4+3] = gf_mul(a0,11) ^ gf_mul(a1,13) ^ gf_mul(a2,9)  ^ gf_mul(a3,14);
        }
    }
    pt[0]  = AES_INV_SBOX[s[0]]  ^ rk[0];  pt[1]  = AES_INV_SBOX[s[13]] ^ rk[1];
    pt[2]  = AES_INV_SBOX[s[10]] ^ rk[2];  pt[3]  = AES_INV_SBOX[s[7]]  ^ rk[3];
    pt[4]  = AES_INV_SBOX[s[4]]  ^ rk[4];  pt[5]  = AES_INV_SBOX[s[1]]  ^ rk[5];
    pt[6]  = AES_INV_SBOX[s[14]] ^ rk[6];  pt[7]  = AES_INV_SBOX[s[11]] ^ rk[7];
    pt[8]  = AES_INV_SBOX[s[8]]  ^ rk[8];  pt[9]  = AES_INV_SBOX[s[5]]  ^ rk[9];
    pt[10] = AES_INV_SBOX[s[2]]  ^ rk[10]; pt[11] = AES_INV_SBOX[s[15]] ^ rk[11];
    pt[12] = AES_INV_SBOX[s[12]] ^ rk[12]; pt[13] = AES_INV_SBOX[s[9]]  ^ rk[13];
    pt[14] = AES_INV_SBOX[s[6]]  ^ rk[14]; pt[15] = AES_INV_SBOX[s[3]]  ^ rk[15];
}

// ================= Host secp256k1 Table Builder (G_WIN4[64][16]) =================
struct U256H { uint32_t d[8]; };
static const U256H H_P  = {{0xFFFFFC2Fu,0xFFFFFFFEu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu}};
static const U256H H_GX = {{0x16F81798u,0x59F2815Bu,0x2DCE28D9u,0x029BFCDBu,0xCE870B07u,0x55A06295u,0xF9DCBBACu,0x79BE667Eu}};
static const U256H H_GY = {{0xFB10D4B8u,0x9C47D08Fu,0xA6855419u,0xFD17B448u,0x0E1108A8u,0x5DA4FBFCu,0x26A3C465u,0x483ADA77u}};

static inline U256H h_zero() { return {{0,0,0,0,0,0,0,0}}; }
static inline U256H h_one()  { return {{1,0,0,0,0,0,0,0}}; }
static inline bool h_is_zero(const U256H &a) { return (a.d[0]|a.d[1]|a.d[2]|a.d[3]|a.d[4]|a.d[5]|a.d[6]|a.d[7]) == 0; }
static inline int h_cmp(const U256H &a, const U256H &b) {
    for (int i = 7; i >= 0; --i) { if (a.d[i] < b.d[i]) return -1; if (a.d[i] > b.d[i]) return 1; }
    return 0;
}
static inline U256H h_add_mod(const U256H &a, const U256H &b, const U256H &m) {
    U256H r; uint64_t c = 0;
    for (int i = 0; i < 8; ++i) { c += (uint64_t)a.d[i] + b.d[i]; r.d[i] = (uint32_t)c; c >>= 32; }
    if (c || h_cmp(r, m) >= 0) {
        int64_t bw = 0;
        for (int i = 0; i < 8; ++i) {
            int64_t d = (int64_t)r.d[i] - m.d[i] + bw;
            if (d < 0) { d += (1LL<<32); bw = -1; } else bw = 0;
            r.d[i] = (uint32_t)d;
        }
    }
    return r;
}
static inline U256H h_sub_mod(const U256H &a, const U256H &b, const U256H &m) {
    U256H r; int64_t bw = 0;
    for (int i = 0; i < 8; ++i) {
        int64_t d = (int64_t)a.d[i] - b.d[i] + bw;
        if (d < 0) { d += (1LL<<32); bw = -1; } else bw = 0;
        r.d[i] = (uint32_t)d;
    }
    if (bw) {
        uint64_t c = 0;
        for (int i = 0; i < 8; ++i) { c += (uint64_t)r.d[i] + m.d[i]; r.d[i] = (uint32_t)c; c >>= 32; }
    }
    return r;
}
static inline U256H h_mul_p(const U256H &a, const U256H &b) {
    uint32_t t[16] = {0};
    for (int i = 0; i < 8; ++i) {
        uint64_t c = 0, ai = a.d[i];
        for (int j = 0; j < 8; ++j) {
            uint64_t p = ai * b.d[j] + t[i+j] + c;
            t[i+j] = (uint32_t)p; c = p >> 32;
        }
        t[i+8] = (uint32_t)c;
    }
    uint64_t acc = 0; uint32_t w[8];
    for (int i = 0; i < 8; ++i) {
        acc += (uint64_t)t[i] + (uint64_t)t[i+8] * 977ULL;
        if (i > 0) acc += (uint64_t)t[i+7];
        w[i] = (uint32_t)acc; acc >>= 32;
    }
    uint64_t hi = acc + (uint64_t)t[15];
    U256H r;
    uint64_t c2 = (uint64_t)w[0] + hi * 977ULL;
    r.d[0] = (uint32_t)c2; c2 >>= 32;
    c2 += (uint64_t)w[1] + hi;
    r.d[1] = (uint32_t)c2; c2 >>= 32;
    for (int i = 2; i < 8; ++i) { c2 += (uint64_t)w[i]; r.d[i] = (uint32_t)c2; c2 >>= 32; }
    while (c2 || h_cmp(r, H_P) >= 0) {
        int64_t bw = 0;
        for (int i = 0; i < 8; ++i) {
            int64_t d = (int64_t)r.d[i] - H_P.d[i] + bw;
            if (d < 0) { d += (1LL<<32); bw = -1; } else bw = 0;
            r.d[i] = (uint32_t)d;
        }
        if (c2) c2--;
    }
    return r;
}
static inline U256H h_inv_p(const U256H &a) {
    U256H e = H_P; e.d[0] -= 2;
    U256H r = h_one(), base = a;
    for (int i = 0; i < 8; ++i)
        for (int b = 0; b < 32; ++b) {
            if ((e.d[i] >> b) & 1u) r = h_mul_p(r, base);
            base = h_mul_p(base, base);
        }
    return r;
}
struct AffH { U256H x, y; bool inf; };
struct JacH { U256H x, y, z; };
static JacH h_jac_dbl(const JacH &P) {
    if (h_is_zero(P.z) || h_is_zero(P.y)) return {h_zero(), h_zero(), h_zero()};
    U256H A = h_mul_p(P.x, P.x), B = h_mul_p(P.y, P.y), C = h_mul_p(B, B);
    U256H t1 = h_add_mod(P.x, B, H_P);
    t1 = h_sub_mod(h_sub_mod(h_mul_p(t1, t1), A, H_P), C, H_P);
    U256H D = h_add_mod(t1, t1, H_P);
    U256H E = h_add_mod(h_add_mod(A, A, H_P), A, H_P);
    U256H F = h_mul_p(E, E);
    U256H rx = h_sub_mod(F, h_add_mod(D, D, H_P), H_P);
    U256H rz = h_mul_p(P.y, P.z); rz = h_add_mod(rz, rz, H_P);
    U256H c8 = h_add_mod(C, C, H_P); c8 = h_add_mod(c8, c8, H_P); c8 = h_add_mod(c8, c8, H_P);
    U256H ry = h_sub_mod(h_mul_p(E, h_sub_mod(D, rx, H_P)), c8, H_P);
    return {rx, ry, rz};
}
static JacH h_jac_add_aff(const JacH &P, const AffH &Q) {
    if (Q.inf) return P;
    if (h_is_zero(P.z)) return {Q.x, Q.y, h_one()};
    U256H Z1Z1 = h_mul_p(P.z, P.z);
    U256H U2 = h_mul_p(Q.x, Z1Z1);
    U256H S2 = h_mul_p(Q.y, h_mul_p(P.z, Z1Z1));
    U256H H = h_sub_mod(U2, P.x, H_P);
    U256H t1 = h_sub_mod(S2, P.y, H_P);
    if (h_is_zero(H)) {
        if (h_is_zero(t1)) return h_jac_dbl(P);
        return {h_zero(), h_zero(), h_zero()};
    }
    U256H r = h_add_mod(t1, t1, H_P);
    U256H HH = h_mul_p(H, H);
    U256H I = h_add_mod(HH, HH, H_P); I = h_add_mod(I, I, H_P);
    U256H J = h_mul_p(H, I);
    U256H V = h_mul_p(P.x, I);
    U256H rx = h_sub_mod(h_sub_mod(h_mul_p(r, r), J, H_P), h_add_mod(V, V, H_P), H_P);
    U256H yj = h_mul_p(P.y, J); yj = h_add_mod(yj, yj, H_P);
    U256H ry = h_sub_mod(h_mul_p(r, h_sub_mod(V, rx, H_P)), yj, H_P);
    U256H zp = h_add_mod(P.z, H, H_P);
    U256H rz = h_sub_mod(h_sub_mod(h_mul_p(zp, zp), Z1Z1, H_P), HH, H_P);
    return {rx, ry, rz};
}
static AffH h_jac_to_aff(const JacH &P) {
    if (h_is_zero(P.z)) return {h_zero(), h_zero(), true};
    U256H zi = h_inv_p(P.z), zi2 = h_mul_p(zi, zi), zi3 = h_mul_p(zi2, zi);
    return {h_mul_p(P.x, zi2), h_mul_p(P.y, zi3), false};
}
static AffinePt* build_dev_g_win4() {
    AffinePt h_tab[64 * 16];
    memset(h_tab, 0, sizeof(h_tab));
    JacH base = {H_GX, H_GY, h_one()};
    for (int w = 0; w < 64; ++w) {
        AffH b_aff = h_jac_to_aff(base);
        JacH cur = {h_zero(), h_zero(), h_zero()};
        for (int v = 1; v < 16; ++v) {
            cur = h_jac_add_aff(cur, b_aff);
            AffH a = h_jac_to_aff(cur);
            for (int i = 0; i < 8; ++i) {
                h_tab[w*16 + v].x.d[i] = a.x.d[i];
                h_tab[w*16 + v].y.d[i] = a.y.d[i];
            }
        }
        for (int s = 0; s < 4; ++s) base = h_jac_dbl(base);
    }
    AffinePt *d_tab = nullptr;
    CHECK_CUDA(cudaMalloc(&d_tab, sizeof(h_tab)));
    CHECK_CUDA(cudaMemcpy(d_tab, h_tab, sizeof(h_tab), cudaMemcpyHostToDevice));
    return d_tab;
}
