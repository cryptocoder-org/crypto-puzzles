/*
 * gsmg_zero_blindspot_gpu.cu
 * Certified Multi-Target Zero-Blind-Spot GPU Engine for GSMG.io (1.256 BTC + 1NULY7... + Dual 80B Locks)
 *
 * Modes:
 *   --selftest           : Certifies on live GPU: real Phase 2 AES blob (sha256("causality")),
 *                          real planted addresses (causality, Neo raw, Neo bitrev),
 *                          synthetic 64-byte split-key (k1+k2 mod N, pad=16) blob,
 *                          and synthetic OpenSSL 1.1.1 -pbkdf2 (iter=10000) blob.
 *   --mode brainwallet   : Checks wordlist against all 7 GSMG addresses across 6 key constructions:
 *                          sha256(X), rev_bits_256(sha256(X)), rev_bytes_32(sha256(X)),
 *                          sha256("gsmg.io/" + h.hex()), sha256(h.hex()), raw_pad32 & rev_bits_raw (<=32B).
 *   --mode aes-locks     : Sweeps BOTH 80-byte AES locks (SAL_SMALL & P322) under EVP-SHA256 & EVP-MD5
 *                          (and optional --pbkdf2 iter=10000), both sha256(X).hex() and raw X,
 *                          with ZERO-BLIND-SPOT detection: pad_len >= 6 (2^-48..2^-128), >=85% ASCII,
 *                          plus unary & split-key (k1+k2, k1-k2, k2-k1, k1^k2) address checks!
 *
 * Compile: nvcc -O3 -arch=sm_89 -maxrregcount=128 -o gsmg_gpu gsmg_zero_blindspot_gpu.cu
 */

#include "crypto_common.cuh"
#include <vector>
#include <string>
#include <fstream>

__device__ __constant__ uint8_t D_TARGETS[12][20];
__device__ __constant__ int     D_NUM_TARGETS;

// Two 80-byte GSMG OpenSSL locks (salt + 80B CT)
__device__ __constant__ uint8_t D_SALT[2][8];
__device__ __constant__ uint8_t D_CT80[2][80];
__device__ __constant__ int     D_NUM_BLOBS;

struct GsmgHit {
    int kind;       // 0=brainwallet, 1=aes_addr, 2=aes_pad6, 3=aes_ascii
    int sub_id;     // target_id or blob_id
    int mode_id;    // construction or kdf/reading id
    int pad_len;
    int word_idx;
    uint8_t preview[32];
};

__device__ __forceinline__ void bytes32_to_hex64(const uint8_t in[32], uint8_t out[64]) {
    const char *H = "0123456789abcdef";
    #pragma unroll
    for (int i = 0; i < 32; ++i) {
        out[i*2]   = (uint8_t)H[in[i] >> 4];
        out[i*2+1] = (uint8_t)H[in[i] & 0x0F];
    }
}

__device__ __forceinline__ uint8_t rev_byte(uint8_t b) {
    b = ((b & 0xF0) >> 4) | ((b & 0x0F) << 4);
    b = ((b & 0xCC) >> 2) | ((b & 0x33) << 2);
    b = ((b & 0xAA) >> 1) | ((b & 0x55) << 1);
    return b;
}

__device__ __forceinline__ void rev_bits_32(const uint8_t in[32], uint8_t out[32]) {
    #pragma unroll
    for (int i = 0; i < 32; ++i) out[i] = rev_byte(in[31 - i]);
}

__device__ __forceinline__ int match_any_target(const uint8_t h160[20]) {
    for (int t = 0; t < D_NUM_TARGETS; ++t) {
        bool ok = true;
        #pragma unroll
        for (int i = 0; i < 20; ++i) if (h160[i] != D_TARGETS[t][i]) { ok = false; break; }
        if (ok) return t;
    }
    return -1;
}

__device__ __noinline__ int check_priv32_targets(const uint8_t priv[32], const AffinePt *__restrict__ g_win4, int &out_comp) {
    u256 k; bytes32_be_to_u256(k, priv);
    if (sc_is_zero(k) || sc_gte_n(k)) return -1;
    AffinePt P;
    pt_mul_G_win4(P, k, g_win4);
    uint8_t hc[20], hu[20];
    pubkey_to_hash160_both(P, hc, hu);
    int tc = match_any_target(hc);
    if (tc >= 0) { out_comp = 1; return tc; }
    int tu = match_any_target(hu);
    if (tu >= 0) { out_comp = 0; return tu; }
    return -1;
}

// Kernel 1: Brainwallet & URL-slug multi-construction sweep
__global__ void kern_brainwallet(
    const uint8_t *__restrict__ words,
    const uint32_t *__restrict__ offsets,
    const uint16_t *__restrict__ lengths,
    int n_words,
    const AffinePt *__restrict__ g_win4,
    GsmgHit *hits, int *n_hits, int max_hits
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_words) return;
    int len = (int)lengths[tid];
    if (len <= 0 || len > 180) return;
    const uint8_t *w = words + offsets[tid];

    uint8_t h1[32], k_tmp[32], hex64[64], url72[72];
    sha256_bytes(w, len, h1);
    bytes32_to_hex64(h1, hex64);

    auto emit = [&](int t, int comp, int mid) {
        int slot = atomicAdd(n_hits, 1);
        if (slot < max_hits) {
            hits[slot].kind = 0;
            hits[slot].sub_id = t;
            hits[slot].mode_id = mid * 2 + comp;
            hits[slot].pad_len = 0;
            hits[slot].word_idx = tid;
            memset(hits[slot].preview, 0, 32);
        }
    };

    int comp = 0, t;
    // 0: sha256(X)
    t = check_priv32_targets(h1, g_win4, comp); if (t >= 0) emit(t, comp, 0);
    // 1: rev_bits_256(sha256(X))
    rev_bits_32(h1, k_tmp);
    t = check_priv32_targets(k_tmp, g_win4, comp); if (t >= 0) emit(t, comp, 1);
    // 2: rev_bytes_32(sha256(X))
    for (int i = 0; i < 32; ++i) k_tmp[i] = h1[31 - i];
    t = check_priv32_targets(k_tmp, g_win4, comp); if (t >= 0) emit(t, comp, 2);
    // 3: sha256("gsmg.io/" + h1.hex())
    const char *pfx = "gsmg.io/";
    for (int i = 0; i < 8; ++i) url72[i] = (uint8_t)pfx[i];
    for (int i = 0; i < 64; ++i) url72[8 + i] = hex64[i];
    sha256_bytes(url72, 72, k_tmp);
    t = check_priv32_targets(k_tmp, g_win4, comp); if (t >= 0) emit(t, comp, 3);
    // 4: sha256(h1.hex())
    sha256_bytes(hex64, 64, k_tmp);
    t = check_priv32_targets(k_tmp, g_win4, comp); if (t >= 0) emit(t, comp, 4);
    // 5 & 6: raw zero-padded left (<=32B) and bit-reversed raw (<=32B) -- catches "Good job, Neo!" directly!
    if (len <= 32) {
        for (int i = 0; i < 32; ++i) k_tmp[i] = 0;
        for (int i = 0; i < len; ++i) k_tmp[32 - len + i] = w[i];
        t = check_priv32_targets(k_tmp, g_win4, comp); if (t >= 0) emit(t, comp, 5);
        // Bit-reverse ONLY the len*8 bits of w, left-padded to 32 bytes (exact Door 2 "esrever" construction!)
        uint8_t rraw[32];
        for (int i = 0; i < 32; ++i) rraw[i] = 0;
        for (int i = 0; i < len; ++i) rraw[32 - len + i] = rev_byte(w[len - 1 - i]);
        t = check_priv32_targets(rraw, g_win4, comp); if (t >= 0) emit(t, comp, 6);
    }
}

// Decrypt 80B AES-256-CBC blob and inspect with ZERO blind spots
__device__ __noinline__ void inspect_aes80(
    int blob_id, int mode_id, int word_idx,
    const uint8_t key[32], const uint8_t iv[16],
    const AffinePt *__restrict__ g_win4,
    GsmgHit *hits, int *n_hits, int max_hits
) {
    uint8_t rk[240];
    aes256_expand_key(key, rk);

    // Fast path: decrypt ONLY last block (block 4, bytes 64..79) first to reject 255/256 invalid PKCS7 paddings!
    uint8_t dec4[16];
    aes256_decrypt_block(D_CT80[blob_id] + 64, rk, dec4);
    uint8_t pt4[16];
    #pragma unroll
    for (int i = 0; i < 16; ++i) pt4[i] = dec4[i] ^ D_CT80[blob_id][48 + i];
    uint8_t pl = pt4[15];
    if (pl < 1 || pl > 16) return;
    for (int i = 16 - pl; i < 16; ++i) if (pt4[i] != pl) return;

    // Valid PKCS7 padding! Decrypt remaining 4 blocks (0..3)
    uint8_t pt[80];
    for (int b = 0; b < 4; ++b) {
        uint8_t dec[16];
        aes256_decrypt_block(D_CT80[blob_id] + b*16, rk, dec);
        const uint8_t *prev = (b == 0) ? iv : (D_CT80[blob_id] + (b-1)*16);
        #pragma unroll
        for (int i = 0; i < 16; ++i) pt[b*16 + i] = dec[i] ^ prev[i];
    }
    #pragma unroll
    for (int i = 0; i < 16; ++i) pt[64 + i] = pt4[i];

    int mlen = 80 - pl;
    // Flag 1: pad_len >= 6 (2^-48 .. 2^-128! Catches 64B split keys k1||k2 at pl=16 & WIFs at pl=12!)
    if (pl >= 6) {
        int slot = atomicAdd(n_hits, 1);
        if (slot < max_hits) {
            hits[slot].kind = 2;
            hits[slot].sub_id = blob_id;
            hits[slot].mode_id = mode_id;
            hits[slot].pad_len = pl;
            hits[slot].word_idx = word_idx;
            memcpy(hits[slot].preview, pt, 32);
        }
    }

    // Flag 2: >= 85% printable ASCII
    int printable = 0;
    for (int i = 0; i < mlen; ++i) {
        uint8_t c = pt[i];
        if ((c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t') printable++;
    }
    if (mlen >= 16 && printable * 100 >= mlen * 85) {
        int slot = atomicAdd(n_hits, 1);
        if (slot < max_hits) {
            hits[slot].kind = 3;
            hits[slot].sub_id = blob_id;
            hits[slot].mode_id = mode_id;
            hits[slot].pad_len = pl;
            hits[slot].word_idx = word_idx;
            memcpy(hits[slot].preview, pt, 32);
        }
    }

    // Flag 3: Address check across unary AND split-key (k1+k2, k1-k2, k2-k1, k1^k2) readings!
    auto try_key = [&](const uint8_t k32[32], int r_id) {
        int comp = 0;
        int t = check_priv32_targets(k32, g_win4, comp);
        if (t >= 0) {
            int slot = atomicAdd(n_hits, 1);
            if (slot < max_hits) {
                hits[slot].kind = 1;
                hits[slot].sub_id = blob_id * 16 + t;
                hits[slot].mode_id = mode_id * 16 + r_id;
                hits[slot].pad_len = pl;
                hits[slot].word_idx = word_idx;
                memcpy(hits[slot].preview, pt, 32);
            }
        }
    };

    uint8_t hmsg[32];
    sha256_bytes(pt, mlen, hmsg);
    try_key(hmsg, 0);
    if (mlen >= 32) {
        try_key(pt, 1);
        try_key(pt + (mlen - 32), 2);
    }
    if (mlen >= 64) {
        uint8_t h64[32]; sha256_bytes(pt, 64, h64);
        try_key(h64, 3);
        // Split-key combinations of k1=pt[0..31] and k2=pt[32..63]!
        u256 k1, k2, kr;
        bytes32_be_to_u256(k1, pt);
        bytes32_be_to_u256(k2, pt + 32);
        uint8_t kb[32];
        sc_add_mod_n(kr, k1, k2); u256_to_bytes32_be(kb, kr); try_key(kb, 4);
        sc_sub_mod_n(kr, k1, k2); u256_to_bytes32_be(kb, kr); try_key(kb, 5);
        sc_sub_mod_n(kr, k2, k1); u256_to_bytes32_be(kb, kr); try_key(kb, 6);
        for (int i = 0; i < 32; ++i) kb[i] = pt[i] ^ pt[32 + i]; try_key(kb, 7);
    }
}

// Kernel 2: EVP-SHA256 & EVP-MD5 sweep over BOTH 80-byte locks
__global__ void kern_aes_evp(
    const uint8_t *__restrict__ words,
    const uint32_t *__restrict__ offsets,
    const uint16_t *__restrict__ lengths,
    int n_words,
    const AffinePt *__restrict__ g_win4,
    GsmgHit *hits, int *n_hits, int max_hits
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_words) return;
    int len = (int)lengths[tid];
    if (len <= 0 || len > 180) return;
    const uint8_t *w = words + offsets[tid];

    uint8_t h1[32], hex64[64], key[32], iv[16];
    sha256_bytes(w, len, h1);
    bytes32_to_hex64(h1, hex64);

    for (int b = 0; b < D_NUM_BLOBS; ++b) {
        // 0: EVP-SHA256(sha256(X).hex())
        evp_bytes_to_key_sha256(hex64, 64, D_SALT[b], key, iv);
        inspect_aes80(b, 0, tid, key, iv, g_win4, hits, n_hits, max_hits);
        // 1: EVP-MD5(sha256(X).hex())
        evp_bytes_to_key_md5(hex64, 64, D_SALT[b], key, iv);
        inspect_aes80(b, 1, tid, key, iv, g_win4, hits, n_hits, max_hits);
        // 2: EVP-SHA256(raw X)
        evp_bytes_to_key_sha256(w, len, D_SALT[b], key, iv);
        inspect_aes80(b, 2, tid, key, iv, g_win4, hits, n_hits, max_hits);
        // 3: EVP-MD5(raw X)
        evp_bytes_to_key_md5(w, len, D_SALT[b], key, iv);
        inspect_aes80(b, 3, tid, key, iv, g_win4, hits, n_hits, max_hits);
    }
}

// Kernel 3: OpenSSL 1.1.1 -pbkdf2 (PBKDF2-HMAC-SHA256, iter=10000) sweep
__global__ void kern_aes_pbkdf2(
    const uint8_t *__restrict__ words,
    const uint32_t *__restrict__ offsets,
    const uint16_t *__restrict__ lengths,
    int n_words,
    const AffinePt *__restrict__ g_win4,
    GsmgHit *hits, int *n_hits, int max_hits
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_words) return;
    int len = (int)lengths[tid];
    if (len <= 0 || len > 180) return;
    const uint8_t *w = words + offsets[tid];

    uint8_t h1[32], hex64[64], dk[48];
    sha256_bytes(w, len, h1);
    bytes32_to_hex64(h1, hex64);

    for (int b = 0; b < D_NUM_BLOBS; ++b) {
        // 4: PBKDF2-10000(sha256(X).hex())
        pbkdf2_hmac_sha256_48(hex64, 64, D_SALT[b], 10000, dk);
        inspect_aes80(b, 4, tid, dk, dk + 32, g_win4, hits, n_hits, max_hits);
        // 5: PBKDF2-10000(raw X)
        pbkdf2_hmac_sha256_48(w, len, D_SALT[b], 10000, dk);
        inspect_aes80(b, 5, tid, dk, dk + 32, g_win4, hits, n_hits, max_hits);
    }
}

// Kernel for selftesting real Phase 2 first block
__global__ void kern_selftest_phase2(const uint8_t salt[8], const uint8_t ct16[16], uint8_t out_sha[16], uint8_t out_md5[16]) {
    if (threadIdx.x != 0) return;
    const uint8_t w[9] = {'c','a','u','s','a','l','i','t','y'};
    uint8_t h1[32], hex64[64], key[32], iv[16], rk[240], dec[16];
    sha256_bytes(w, 9, h1);
    bytes32_to_hex64(h1, hex64);
    evp_bytes_to_key_sha256(hex64, 64, salt, key, iv);
    aes256_expand_key(key, rk);
    aes256_decrypt_block(ct16, rk, dec);
    for (int i = 0; i < 16; ++i) out_sha[i] = dec[i] ^ iv[i];
    evp_bytes_to_key_md5(hex64, 64, salt, key, iv);
    aes256_expand_key(key, rk);
    aes256_decrypt_block(ct16, rk, dec);
    for (int i = 0; i < 16; ++i) out_md5[i] = dec[i] ^ iv[i];
}

static void hex_to_bytes(const char *hex, uint8_t *out, int n) {
    for (int i = 0; i < n; ++i) {
        unsigned int v = 0;
        sscanf(hex + i*2, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void pack_words(const std::vector<std::string> &ws, std::vector<uint8_t> &flat,
                       std::vector<uint32_t> &offs, std::vector<uint16_t> &lens) {
    flat.clear(); offs.clear(); lens.clear();
    for (auto &s : ws) {
        offs.push_back((uint32_t)flat.size());
        lens.push_back((uint16_t)s.size());
        flat.insert(flat.end(), s.begin(), s.end());
    }
}

static int run_selftest() {
    AffinePt *d_gwin4 = build_dev_g_win4();

    // Test 1: Real GSMG Phase 2 AES blob (sha256("causality") -> b'The ironic 2name', MD5 != b'The ironic 2name')
    uint8_t p2_salt[8], p2_ct16[16], *ds, *dc, *do_s, *do_m, ho_s[16], ho_m[16];
    hex_to_bytes("06286612d43ed7ed", p2_salt, 8);
    hex_to_bytes("58f15b3eae5323c5b33afc755bed388a", p2_ct16, 16);
    CHECK_CUDA(cudaMalloc(&ds, 8)); CHECK_CUDA(cudaMalloc(&dc, 16));
    CHECK_CUDA(cudaMalloc(&do_s, 16)); CHECK_CUDA(cudaMalloc(&do_m, 16));
    CHECK_CUDA(cudaMemcpy(ds, p2_salt, 8, cudaMemcpyHostToDevice));
    CHECK_CUDA(cudaMemcpy(dc, p2_ct16, 16, cudaMemcpyHostToDevice));
    kern_selftest_phase2<<<1, 1>>>(ds, dc, do_s, do_m);
    CHECK_CUDA(cudaDeviceSynchronize());
    CHECK_CUDA(cudaMemcpy(ho_s, do_s, 16, cudaMemcpyDeviceToHost));
    CHECK_CUDA(cudaMemcpy(ho_m, do_m, 16, cudaMemcpyDeviceToHost));
    cudaFree(ds); cudaFree(dc); cudaFree(do_s); cudaFree(do_m);
    if (memcmp(ho_s, "The ironic 2name", 16) != 0 || memcmp(ho_m, "The ironic 2name", 16) == 0) {
        fprintf(stderr, "GSMG SELFTEST T1 FAILED (Phase 2 AES)\n"); return 1;
    }

    // Test 2: Real GSMG planted addresses (causality, Neo raw, Neo bitrev)
    uint8_t tbuf[12][20]; memset(tbuf, 0, sizeof(tbuf));
    hex_to_bytes("c3b63406a08c6f6632b652231de04145c2207da8", tbuf[0], 20); // causality
    hex_to_bytes("22548ffed7b782fcfa8b48e697674055cbcd66cb", tbuf[1], 20); // Neo raw
    hex_to_bytes("190403becbbc7bb057d7ad2e1d42c5728bb6b3f9", tbuf[2], 20); // Neo bitrev
    int nt = 3;
    CHECK_CUDA(cudaMemcpyToSymbol(D_TARGETS, tbuf, sizeof(tbuf)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_NUM_TARGETS, &nt, sizeof(int)));

    std::vector<std::string> ws = {"decoy1", "causality", "gsmg.io/theseedisplanted", "splitkeytest", "pbkdf2test", "decoy2"};
    std::vector<uint8_t> flat; std::vector<uint32_t> offs; std::vector<uint16_t> lens;
    pack_words(ws, flat, offs, lens);

    uint8_t *dW; uint32_t *dO; uint16_t *dL; GsmgHit *dH; int *dN; int zero = 0;
    CHECK_CUDA(cudaMalloc(&dW, flat.size())); CHECK_CUDA(cudaMalloc(&dO, offs.size()*4)); CHECK_CUDA(cudaMalloc(&dL, lens.size()*2));
    CHECK_CUDA(cudaMalloc(&dH, 64*sizeof(GsmgHit))); CHECK_CUDA(cudaMalloc(&dN, sizeof(int)));
    CHECK_CUDA(cudaMemcpy(dW, flat.data(), flat.size(), cudaMemcpyHostToDevice));
    CHECK_CUDA(cudaMemcpy(dO, offs.data(), offs.size()*4, cudaMemcpyHostToDevice));
    CHECK_CUDA(cudaMemcpy(dL, lens.data(), lens.size()*2, cudaMemcpyHostToDevice));
    CHECK_CUDA(cudaMemcpy(dN, &zero, sizeof(int), cudaMemcpyHostToDevice));

    kern_brainwallet<<<1, 32>>>(dW, dO, dL, (int)ws.size(), d_gwin4, dH, dN, 64);
    CHECK_CUDA(cudaDeviceSynchronize());
    int nh = 0; CHECK_CUDA(cudaMemcpy(&nh, dN, sizeof(int), cudaMemcpyDeviceToHost));
    std::vector<GsmgHit> hits(nh);
    if (nh > 0) CHECK_CUDA(cudaMemcpy(hits.data(), dH, nh*sizeof(GsmgHit), cudaMemcpyDeviceToHost));
    int bw_mask = 0;
    for (auto &h : hits) {
        if (h.sub_id == 0 && h.word_idx == 1) bw_mask |= 1;
        if (h.sub_id == 1 && h.word_idx == 2) bw_mask |= 2;
        if (h.sub_id == 2 && h.word_idx == 2) bw_mask |= 4;
    }
    if (bw_mask != 7) { fprintf(stderr, "GSMG SELFTEST T2 FAILED (bw_mask=%d)\n", bw_mask); return 1; }

    // Test 3 & 4: Synthetic 80B split-key (k1+k2=causality, pad=16) + Synthetic 80B PBKDF2-10000 (pad=14, ASCII)
    uint8_t salts[2][8], cts[2][80];
    hex_to_bytes("1122334455667788", salts[0], 8);
    hex_to_bytes("85ab1284a6d0cbc292d44d021f5519748a708128c9aac7c422e4e8e37a3bc38a2ea89303951bdb4b948a55f87ff0d97d29f640a6c6ee67e5198e6b090c0e94c4a17b7acbf706142ba87c333309d0a51a", cts[0], 80);
    hex_to_bytes("aabbccddeeff0011", salts[1], 8);
    hex_to_bytes("758a0c834e713b493b80d3464f269f3e9b5d2814c33a02edfc60befb7f7e698c634d2664d82591aaf31e7c532fa8517c34bf505ad41102c8ccbc59d3617bdfa790936604c44ae523b1d4cffd8a10cfb7", cts[1], 80);
    int nb = 2;
    CHECK_CUDA(cudaMemcpyToSymbol(D_SALT, salts, sizeof(salts)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_CT80, cts, sizeof(cts)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_NUM_BLOBS, &nb, sizeof(int)));

    CHECK_CUDA(cudaMemcpy(dN, &zero, sizeof(int), cudaMemcpyHostToDevice));
    kern_aes_evp<<<1, 32>>>(dW, dO, dL, (int)ws.size(), d_gwin4, dH, dN, 64);
    kern_aes_pbkdf2<<<1, 32>>>(dW, dO, dL, (int)ws.size(), d_gwin4, dH, dN, 64);
    CHECK_CUDA(cudaDeviceSynchronize());

    CHECK_CUDA(cudaMemcpy(&nh, dN, sizeof(int), cudaMemcpyDeviceToHost));
    hits.resize(nh);
    if (nh > 0) CHECK_CUDA(cudaMemcpy(hits.data(), dH, nh*sizeof(GsmgHit), cudaMemcpyDeviceToHost));
    bool got_split_addr = false, got_split_pad16 = false, got_pbkdf2_ascii = false;
    for (auto &h : hits) {
        if (h.word_idx == 3 && h.kind == 1 && (h.mode_id % 16) == 4) got_split_addr = true; // k1+k2 mod N!
        if (h.word_idx == 3 && h.kind == 2 && h.pad_len == 16) got_split_pad16 = true;
        if (h.word_idx == 4 && h.kind == 3 && h.mode_id == 5 && memcmp(h.preview, "Hello from OpenSSL", 18) == 0) got_pbkdf2_ascii = true;
    }

    cudaFree(d_gwin4); cudaFree(dW); cudaFree(dO); cudaFree(dL); cudaFree(dH); cudaFree(dN);
    if (!got_split_addr || !got_split_pad16 || !got_pbkdf2_ascii) {
        fprintf(stderr, "GSMG SELFTEST T3/T4 FAILED: split_addr=%d split_pad16=%d pbkdf2_ascii=%d (nh=%d)\n",
                got_split_addr, got_split_pad16, got_pbkdf2_ascii, nh);
        return 1;
    }
    printf("GSMG_ZERO_BLINDSPOT_GPU SELFTEST OK (Phase 2 real AES + 3 real planted addrs + 64B split-key k1+k2/pad16 + PBKDF2-10000 ALL VERIFIED!)\n");
    return 0;
}

int main(int argc, char **argv) {
    int gpu_id = 0, num_gpus = 1;
    bool selftest = false, do_pbkdf2 = false;
    std::string mode = "", wordlist = "";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--selftest") selftest = true;
        else if (a == "--gpu" && i+1<argc) gpu_id = atoi(argv[++i]);
        else if (a == "--ngpu" && i+1<argc) num_gpus = atoi(argv[++i]);
        else if (a == "--mode" && i+1<argc) mode = argv[++i];
        else if (a == "--wordlist" && i+1<argc) wordlist = argv[++i];
        else if (a == "--pbkdf2") do_pbkdf2 = true;
    }
    CHECK_CUDA(cudaSetDevice(gpu_id));
    if (selftest) return run_selftest();

    // Load all 7 GSMG target HASH160s
    const char *t_hex[7] = {
        "eb862e37998c1d077a6c0b46330bccb5f73427aa", // 0: 1NULY7... (THIRD_DOOR)
        "a9553269572a317e39f0f518cb87c1a0ee1dbae4", // 1: 1GSMG1... (PRIZE)
        "4bc468447fe1b048ad030a2f9a125478eabc4ed6", // 2: 17ucy1... (SPLIT_OFF)
        "a4ae210a25bb8e2c359a134fafc2e30c6709dbc0", // 3: NEIGHBOR_1
        "3de34fca1bd6b7607243b0316a8102b7598cc9dc", // 4: NEIGHBOR_2
        "c889dfbf698413209b6131895250b869f68560e0", // 5: NEIGHBOR_3
        "f8fca692ffc90cba0c330dc56e02fa8da8d2d6e6"  // 6: NEIGHBOR_4
    };
    uint8_t tbuf[12][20]; memset(tbuf, 0, sizeof(tbuf));
    for (int i = 0; i < 7; ++i) hex_to_bytes(t_hex[i], tbuf[i], 20);
    int nt = 7;
    CHECK_CUDA(cudaMemcpyToSymbol(D_TARGETS, tbuf, sizeof(tbuf)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_NUM_TARGETS, &nt, sizeof(int)));

    // Load both real 80-byte GSMG locks
    uint8_t salts[2][8], cts[2][80];
    hex_to_bytes("3ab585348552415d", salts[0], 8); // SAL_SMALL
    hex_to_bytes("75270543bb0b4f97e0a5169d6902be8652c5b443df036c19654779fbddaddf7342f5f4b7cbf78cf078a24a6ca7179b462eac13504c9791c8f1192ef8a7a352a4ef756397ea74234a97a95f01ae37f8c9", cts[0], 80);
    hex_to_bytes("b45a5e3d827593ca", salts[1], 8); // P322
    hex_to_bytes("28a696ebbb577faf97bb2dd2052df6c583ccd2f10e694f32c0d28ae5b66b8eb380a9488bc69aa98e60a493cf1335b59fd9f7ff6eaab38cecb56b4f285f19b3f05334de08884878aaed7c99d0b4340bf8", cts[1], 80);
    int nb = 2;
    CHECK_CUDA(cudaMemcpyToSymbol(D_SALT, salts, sizeof(salts)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_CT80, cts, sizeof(cts)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_NUM_BLOBS, &nb, sizeof(int)));

    AffinePt *d_gwin4 = build_dev_g_win4();

    // Stream wordlist in chunks of 500,000 lines (splitting lines by line_idx % num_gpus == gpu_id)
    std::ifstream in(wordlist);
    if (!in) { fprintf(stderr, "Cannot open wordlist: %s\n", wordlist.c_str()); return 2; }
    const int CHUNK = do_pbkdf2 ? 65536 : 500000;
    std::vector<std::string> batch; batch.reserve(CHUNK);
    std::string line;
    uint64_t line_no = 0, tested = 0;

    GsmgHit *dH; int *dN;
    CHECK_CUDA(cudaMalloc(&dH, 256*sizeof(GsmgHit)));
    CHECK_CUDA(cudaMalloc(&dN, sizeof(int)));

    auto flush_batch = [&]() {
        if (batch.empty()) return;
        std::vector<uint8_t> flat; std::vector<uint32_t> offs; std::vector<uint16_t> lens;
        pack_words(batch, flat, offs, lens);
        uint8_t *dW; uint32_t *dO; uint16_t *dL;
        CHECK_CUDA(cudaMalloc(&dW, flat.size() + 1));
        CHECK_CUDA(cudaMalloc(&dO, offs.size()*4));
        CHECK_CUDA(cudaMalloc(&dL, lens.size()*2));
        CHECK_CUDA(cudaMemcpy(dW, flat.data(), flat.size(), cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dO, offs.data(), offs.size()*4, cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dL, lens.data(), lens.size()*2, cudaMemcpyHostToDevice));
        int zero = 0; CHECK_CUDA(cudaMemcpy(dN, &zero, sizeof(int), cudaMemcpyHostToDevice));

        int n = (int)batch.size();
        if (mode == "brainwallet") {
            kern_brainwallet<<<(n+255)/256, 256>>>(dW, dO, dL, n, d_gwin4, dH, dN, 256);
        } else if (mode == "aes-locks") {
            if (do_pbkdf2) kern_aes_pbkdf2<<<(n+127)/128, 128>>>(dW, dO, dL, n, d_gwin4, dH, dN, 256);
            else           kern_aes_evp<<<(n+255)/256, 256>>>(dW, dO, dL, n, d_gwin4, dH, dN, 256);
        }
        CHECK_CUDA(cudaDeviceSynchronize());

        int nh = 0; CHECK_CUDA(cudaMemcpy(&nh, dN, sizeof(int), cudaMemcpyDeviceToHost));
        if (nh > 0) {
            int show = nh > 256 ? 256 : nh;
            std::vector<GsmgHit> hits(show);
            CHECK_CUDA(cudaMemcpy(hits.data(), dH, show*sizeof(GsmgHit), cudaMemcpyDeviceToHost));
            for (auto &h : hits) {
                printf("GSMG_HIT kind=%d sub=%d mode=%d pad=%d word=\"%s\" prev=",
                       h.kind, h.sub_id, h.mode_id, h.pad_len, batch[h.word_idx].c_str());
                for (int i = 0; i < 32; ++i) printf("%02x", h.preview[i]);
                printf("\n"); fflush(stdout);
            }
        }
        cudaFree(dW); cudaFree(dO); cudaFree(dL);
        tested += batch.size();
        batch.clear();
    };

    while (std::getline(in, line)) {
        while (!line.empty() && (line.back()=='\r' || line.back()=='\n')) line.pop_back();
        if (line.empty() || line.size() > 180) continue;
        if ((int)(line_no % (uint64_t)num_gpus) == gpu_id) {
            batch.push_back(line);
            if ((int)batch.size() >= CHUNK) flush_batch();
        }
        line_no++;
    }
    flush_batch();
    printf("[GPU %d] GSMG mode=%s pbkdf2=%d done: tested=%llu lines\n",
           gpu_id, mode.c_str(), do_pbkdf2?1:0, (unsigned long long)tested);
    cudaFree(d_gwin4); cudaFree(dH); cudaFree(dN);
    return 0;
}
