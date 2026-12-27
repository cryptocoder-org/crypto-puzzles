/*
 * blm_bip39_gpu.cu
 * Certified Multi-Target BIP39 12-Word GPU Sweeper for BLM Collage (0.201 BTC)
 *
 * Checks ALL 3 May 10, 2020 Trezor-funded legacy 1... targets simultaneously:
 *   0: 1KfZGvwZxsvSmemoCmEV75uqcNzYBHjkHZ (ccbd031e54cde2a3189fd59bc49f731367a1779e) [Escrow 0.201 BTC]
 *   1: 1Arzbmrwz1hkTwDtHqZoh4SkdA2MtJbego (6c2d988a2d8347a0c3e14235207eb3a7535b956a) [Sibling 1, -28m, 0.2 BTC]
 *   2: 1PrHYe3sL6hLmScuAKhCmn7vQ88kceyHoM (faa4f5faa0ada2707a26c6045945e77a7ffd7bad) [Sibling 2, -19m, 0.112 BTC]
 *
 * For every checksum-valid 12-word BIP39 mnemonic, checks BOTH compressed & uncompressed P2PKH at:
 *   - m/44'/0'/0'/0/{0..20}   (includes index 9 = 10th row in iancoleman.io = "номер 10"!)
 *   - m/44'/0'/9'/0/0         (account 9')
 *   - m/44'/0'/10'/0/0        (account 10')
 *   - m/0'/0/0 and m/0/0
 *   - m/44'/0'/0'/1/0         (change 0)
 *
 * Zero-warp-divergence two-stage pipeline:
 *   Stage 1: GPU checksum filter compacts only valid 12-word indices (1/16 pass rate).
 *   Stage 2: Every thread executes PBKDF2-HMAC-SHA512 (2048 iter) + BIP32 + secp256k1 + HASH160.
 *
 * Compile: nvcc -O3 -arch=sm_89 -maxrregcount=128 -o blm_bip39_gpu blm_bip39_gpu.cu
 */

#include "crypto_common.cuh"
#include <vector>
#include <string>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <algorithm>

struct WordEntry {
    char s[12];
    uint8_t len;
};

__device__ __constant__ uint8_t D_TARGETS[4][20];
__device__ __constant__ int     D_NUM_TARGETS;
__device__ __constant__ uint8_t D_SALT[128];
__device__ __constant__ int     D_SALT_LEN;

struct ValidSeed {
    uint16_t w[12];
};

struct BlmHit {
    uint16_t w[12];
    int target_id;
    int path_id; // 0..20 = m/44'/0'/0'/0/i, 21=9'/0/0, 22=10'/0/0, 23=m/0'/0/0, 24=m/0/0, 25=m/44'/0'/0'/1/0
    int compressed;
};

__device__ __forceinline__ bool bip39_12_checksum_ok(const uint16_t w[12]) {
    uint8_t ent[16];
    // Pack 132 bits: first 128 bits = entropy, last 4 bits = checksum
    uint32_t acc = 0;
    int bits = 0, out_i = 0;
    #pragma unroll
    for (int i = 0; i < 12; ++i) {
        acc = (acc << 11) | (uint32_t)(w[i] & 0x7FFu);
        bits += 11;
        while (bits >= 8 && out_i < 16) {
            bits -= 8;
            ent[out_i++] = (uint8_t)((acc >> bits) & 0xFFu);
        }
    }
    uint8_t want_cs = (uint8_t)(acc & 0x0Fu);
    uint8_t h[32];
    sha256_bytes(ent, 16, h);
    return ((h[0] >> 4) == want_cs);
}

__device__ __noinline__ void ckd_priv_hardened(u256 &k, uint8_t c[32], uint32_t idx) {
    uint8_t data[37], I[64];
    data[0] = 0x00;
    u256_to_bytes32_be(data + 1, k);
    uint32_t hidx = idx | 0x80000000u;
    data[33] = (uint8_t)(hidx >> 24); data[34] = (uint8_t)(hidx >> 16);
    data[35] = (uint8_t)(hidx >> 8);  data[36] = (uint8_t)(hidx);
    hmac_sha512_short(c, 32, data, 37, I);
    u256 il; bytes32_be_to_u256(il, I);
    sc_add_mod_n(k, k, il);
    #pragma unroll
    for (int i = 0; i < 32; ++i) c[i] = I[32 + i];
}

__device__ __noinline__ void ckd_priv_normal(u256 &k, uint8_t c[32], uint32_t idx, const AffinePt *__restrict__ g_win4) {
    AffinePt P;
    pt_mul_G_win4(P, k, g_win4);
    uint8_t data[37], I[64];
    data[0] = (P.y.d[0] & 1u) ? 0x03 : 0x02;
    u256_to_bytes32_be(data + 1, P.x);
    data[33] = (uint8_t)(idx >> 24); data[34] = (uint8_t)(idx >> 16);
    data[35] = (uint8_t)(idx >> 8);  data[36] = (uint8_t)(idx);
    hmac_sha512_short(c, 32, data, 37, I);
    u256 il; bytes32_be_to_u256(il, I);
    sc_add_mod_n(k, k, il);
    #pragma unroll
    for (int i = 0; i < 32; ++i) c[i] = I[32 + i];
}

__device__ __noinline__ void check_key_targets(
    const u256 &k, int path_id, const uint16_t w[12],
    const AffinePt *__restrict__ g_win4,
    BlmHit *hits, int *n_hits, int max_hits
) {
    AffinePt P;
    pt_mul_G_win4(P, k, g_win4);
    uint8_t hc[20], hu[20];
    pubkey_to_hash160_both(P, hc, hu);
    for (int t = 0; t < D_NUM_TARGETS; ++t) {
        bool mc = true, mu = true;
        #pragma unroll
        for (int i = 0; i < 20; ++i) {
            if (hc[i] != D_TARGETS[t][i]) mc = false;
            if (hu[i] != D_TARGETS[t][i]) mu = false;
        }
        if (mc || mu) {
            int slot = atomicAdd(n_hits, 1);
            if (slot < max_hits) {
                for (int i = 0; i < 12; ++i) hits[slot].w[i] = w[i];
                hits[slot].target_id = t;
                hits[slot].path_id = path_id;
                hits[slot].compressed = mc ? 1 : 0;
            }
        }
    }
}

struct SubsetEntry {
    uint16_t w[12]; // first D_FREE_K entries are the free words in this subset
};

__device__ __constant__ int16_t  D_PIN[12];       // -1 if unpinned, else BIP39 idx
__device__ __constant__ uint8_t  D_FREE_POS[12];  // slot indices that are unpinned
__device__ __constant__ int      D_FREE_K;        // number of unpinned slots (<= 12)
__device__ __constant__ uint64_t D_FK_FACT;       // D_FREE_K!

__global__ void kern_filter_subsets(
    const SubsetEntry *__restrict__ subsets, int n_subsets,
    uint64_t offset, uint64_t count,
    ValidSeed *out_valid, int *out_count, int max_out
) {
    uint64_t idx = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    if (idx >= count) return;
    uint64_t gid = offset + idx;
    int fk = D_FREE_K;
    uint64_t sub_id = gid / D_FK_FACT;
    uint64_t rank   = gid % D_FK_FACT;
    if (sub_id >= (uint64_t)n_subsets) return;

    uint16_t avail[12];
    const SubsetEntry &se = subsets[sub_id];
    #pragma unroll
    for (int i = 0; i < 12; ++i) avail[i] = se.w[i];

    uint16_t w[12];
    #pragma unroll
    for (int i = 0; i < 12; ++i) w[i] = (D_PIN[i] >= 0) ? (uint16_t)D_PIN[i] : 0;

    for (int i = 0; i < fk; ++i) {
        int rem_n = fk - i;
        int pick = (int)(rank % (uint64_t)rem_n);
        rank /= (uint64_t)rem_n;
        w[D_FREE_POS[i]] = avail[pick];
        avail[pick] = avail[rem_n - 1];
    }

    if (bip39_12_checksum_ok(w)) {
        int pos = atomicAdd(out_count, 1);
        if (pos < max_out) {
            #pragma unroll
            for (int i = 0; i < 12; ++i) out_valid[pos].w[i] = w[i];
        }
    }
}

// Stage 2: Full PBKDF2-HMAC-SHA512 + BIP32 + Multi-Target HASH160 kernel (0 warp divergence!)
__global__ void kern_eval_bip39(
    const ValidSeed *__restrict__ seeds, int n_seeds,
    const WordEntry *__restrict__ dict,
    const AffinePt  *__restrict__ g_win4,
    int max_addr_idx, // >0: checks 0..max_addr_idx; if -1: fast mode checks {0,1,2,9,10} + 9' + 10' + m/0'/0/0 + m/0/0
    BlmHit *hits, int *n_hits, int max_hits
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_seeds) return;
    uint16_t w[12];
    #pragma unroll
    for (int i = 0; i < 12; ++i) w[i] = seeds[tid].w[i];

    uint8_t mnem[128];
    int mlen = 0;
    for (int i = 0; i < 12; ++i) {
        if (i > 0) mnem[mlen++] = ' ';
        const WordEntry &we = dict[w[i]];
        for (int j = 0; j < we.len; ++j) mnem[mlen++] = (uint8_t)we.s[j];
    }

    uint8_t seed64[64];
    pbkdf2_bip39(mnem, mlen, D_SALT, D_SALT_LEN, seed64);

    const uint8_t bseed[12] = {'B','i','t','c','o','i','n',' ','s','e','e','d'};
    uint8_t I[64];
    hmac_sha512_short(bseed, 12, seed64, 64, I);
    u256 mk; bytes32_be_to_u256(mk, I);
    uint8_t mc[32];
    #pragma unroll
    for (int i = 0; i < 32; ++i) mc[i] = I[32 + i];

    u256 k44_0 = mk; uint8_t c44_0[32];
    memcpy(c44_0, mc, 32);
    ckd_priv_hardened(k44_0, c44_0, 44);
    ckd_priv_hardened(k44_0, c44_0, 0);

    // Account 0': m/44'/0'/0'/0/{indices}
    {
        u256 ka = k44_0; uint8_t ca[32]; memcpy(ca, c44_0, 32);
        ckd_priv_hardened(ka, ca, 0);

        u256 ke = ka; uint8_t ce[32]; memcpy(ce, ca, 32);
        ckd_priv_normal(ke, ce, 0, g_win4);
        AffinePt Pe;
        pt_mul_G_win4(Pe, ke, g_win4);
        uint8_t data[37];
        data[0] = (Pe.y.d[0] & 1u) ? 0x03 : 0x02;
        u256_to_bytes32_be(data + 1, Pe.x);
        if (max_addr_idx < 0) {
            const int fast_ids[5] = {0, 1, 2, 9, 10};
            for (int fi = 0; fi < 5; ++fi) {
                int idx = fast_ids[fi];
                data[33] = 0; data[34] = 0; data[35] = 0; data[36] = (uint8_t)idx;
                uint8_t Ic[64];
                hmac_sha512_short(ce, 32, data, 37, Ic);
                u256 il; bytes32_be_to_u256(il, Ic);
                u256 kc; sc_add_mod_n(kc, ke, il);
                check_key_targets(kc, idx, w, g_win4, hits, n_hits, max_hits);
            }
        } else {
            for (int idx = 0; idx <= max_addr_idx; ++idx) {
                data[33] = 0; data[34] = 0; data[35] = 0; data[36] = (uint8_t)idx;
                uint8_t Ic[64];
                hmac_sha512_short(ce, 32, data, 37, Ic);
                u256 il; bytes32_be_to_u256(il, Ic);
                u256 kc; sc_add_mod_n(kc, ke, il);
                check_key_targets(kc, idx, w, g_win4, hits, n_hits, max_hits);
            }
            u256 kch = ka; uint8_t cch[32]; memcpy(cch, ca, 32);
            ckd_priv_normal(kch, cch, 1, g_win4);
            ckd_priv_normal(kch, cch, 0, g_win4);
            check_key_targets(kch, 25, w, g_win4, hits, n_hits, max_hits);
        }
    }

    // Account 9': m/44'/0'/9'/0/0
    {
        u256 k9 = k44_0; uint8_t c9[32]; memcpy(c9, c44_0, 32);
        ckd_priv_hardened(k9, c9, 9);
        ckd_priv_normal(k9, c9, 0, g_win4);
        ckd_priv_normal(k9, c9, 0, g_win4);
        check_key_targets(k9, 21, w, g_win4, hits, n_hits, max_hits);
    }

    // Account 10': m/44'/0'/10'/0/0
    {
        u256 k10 = k44_0; uint8_t c10[32]; memcpy(c10, c44_0, 32);
        ckd_priv_hardened(k10, c10, 10);
        ckd_priv_normal(k10, c10, 0, g_win4);
        ckd_priv_normal(k10, c10, 0, g_win4);
        check_key_targets(k10, 22, w, g_win4, hits, n_hits, max_hits);
    }

    // m/0'/0/0
    {
        u256 k0h = mk; uint8_t c0h[32]; memcpy(c0h, mc, 32);
        ckd_priv_hardened(k0h, c0h, 0);
        ckd_priv_normal(k0h, c0h, 0, g_win4);
        ckd_priv_normal(k0h, c0h, 0, g_win4);
        check_key_targets(k0h, 23, w, g_win4, hits, n_hits, max_hits);
    }

    // m/0/0
    {
        u256 k0 = mk; uint8_t c0[32]; memcpy(c0, mc, 32);
        ckd_priv_normal(k0, c0, 0, g_win4);
        ckd_priv_normal(k0, c0, 0, g_win4);
        check_key_targets(k0, 24, w, g_win4, hits, n_hits, max_hits);
    }
}

static void hex_to_20(const char *hex, uint8_t out[20]) {
    for (int i = 0; i < 20; ++i) {
        unsigned int v = 0;
        sscanf(hex + i*2, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static std::vector<WordEntry> load_bip39(const char *path, std::unordered_map<std::string, uint16_t> &w2i) {
    std::ifstream in(path);
    std::vector<WordEntry> dict;
    std::string line;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back()=='\r' || line.back()=='\n' || line.back()==' ')) line.pop_back();
        if (line.empty()) continue;
        WordEntry e; memset(&e, 0, sizeof(e));
        e.len = (uint8_t)line.size();
        memcpy(e.s, line.data(), e.len);
        w2i[line] = (uint16_t)dict.size();
        dict.push_back(e);
    }
    if (dict.size() != 2048) {
        fprintf(stderr, "ERROR: expected 2048 BIP39 words from %s, got %zu\n", path, dict.size());
        exit(2);
    }
    return dict;
}

static int run_selftest(const std::vector<WordEntry> &dict, const std::unordered_map<std::string, uint16_t> &w2i) {
    AffinePt *d_gwin4 = build_dev_g_win4();
    WordEntry *d_dict;
    CHECK_CUDA(cudaMalloc(&d_dict, 2048 * sizeof(WordEntry)));
    CHECK_CUDA(cudaMemcpy(d_dict, dict.data(), 2048 * sizeof(WordEntry), cudaMemcpyHostToDevice));

    // Certified vectors for "abandon"*11 + "about"
    const char *vec_names[4] = {"m/44'/0'/0'/0/0_comp", "m/44'/0'/0'/0/9_comp", "m/44'/0'/10'/0/0_comp", "m/44'/0'/0'/0/0_uncomp"};
    const char *vec_h160[4]  = {
        "d986ed01b7a22225a70edbf2ba7cfb63a15cb3aa",
        "88e656bd969ee7fb516195dc0619027acd3e55c2",
        "f46e3a643bbd8a0743c11c3cf4d8bfcae2151876",
        "5082d39777f1ddfb3a529cf9358aa4f486bdf1aa"
    };
    uint8_t tbuf[4][20];
    for (int i = 0; i < 4; ++i) hex_to_20(vec_h160[i], tbuf[i]);
    int nt = 4;
    CHECK_CUDA(cudaMemcpyToSymbol(D_TARGETS, tbuf, sizeof(tbuf)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_NUM_TARGETS, &nt, sizeof(int)));
    const char *salt = "mnemonic"; int slen = 8;
    CHECK_CUDA(cudaMemcpyToSymbol(D_SALT, salt, slen));
    CHECK_CUDA(cudaMemcpyToSymbol(D_SALT_LEN, &slen, sizeof(int)));

    // Put 256 seeds: index 137 is "abandon*11 about", rest are decoys
    std::vector<ValidSeed> h_seeds(256);
    uint16_t w_ab = w2i.at("abandon"), w_about = w2i.at("about");
    for (int i = 0; i < 256; ++i) {
        for (int j = 0; j < 11; ++j) h_seeds[i].w[j] = (uint16_t)((i + j) % 2048);
        h_seeds[i].w[11] = (uint16_t)((i * 7 + 3) % 2048);
    }
    for (int j = 0; j < 11; ++j) h_seeds[137].w[j] = w_ab;
    h_seeds[137].w[11] = w_about;

    ValidSeed *d_seeds; BlmHit *d_hits; int *d_nhits; int zero = 0;
    CHECK_CUDA(cudaMalloc(&d_seeds, 256 * sizeof(ValidSeed)));
    CHECK_CUDA(cudaMalloc(&d_hits, 32 * sizeof(BlmHit)));
    CHECK_CUDA(cudaMalloc(&d_nhits, sizeof(int)));
    CHECK_CUDA(cudaMemcpy(d_seeds, h_seeds.data(), 256 * sizeof(ValidSeed), cudaMemcpyHostToDevice));
    CHECK_CUDA(cudaMemcpy(d_nhits, &zero, sizeof(int), cudaMemcpyHostToDevice));

    kern_eval_bip39<<<1, 256>>>(d_seeds, 256, d_dict, d_gwin4, 20, d_hits, d_nhits, 32);
    CHECK_CUDA(cudaDeviceSynchronize());

    int nh = 0; CHECK_CUDA(cudaMemcpy(&nh, d_nhits, sizeof(int), cudaMemcpyDeviceToHost));
    std::vector<BlmHit> hits(nh);
    if (nh > 0) CHECK_CUDA(cudaMemcpy(hits.data(), d_hits, nh * sizeof(BlmHit), cudaMemcpyDeviceToHost));

    int found_mask = 0;
    for (auto &h : hits) {
        if (h.target_id == 0 && h.path_id == 0 && h.compressed == 1) found_mask |= 1;
        if (h.target_id == 1 && h.path_id == 9 && h.compressed == 1) found_mask |= 2;
        if (h.target_id == 2 && h.path_id == 22 && h.compressed == 1) found_mask |= 4;
        if (h.target_id == 3 && h.path_id == 0 && h.compressed == 0) found_mask |= 8;
    }

    // Also test kern_filter_subsets with 11 pinned "abandon" + 3 subsets {"ability"}, {"about"}, {"above"} -> must find exactly 1 ("about")!
    int16_t pins[12]; for (int j = 0; j < 11; ++j) pins[j] = (int16_t)w_ab; pins[11] = -1;
    uint8_t fpos[12] = {11}; int fk = 1; uint64_t fkf = 1;
    SubsetEntry hs[3]; memset(hs, 0, sizeof(hs));
    hs[0].w[0] = w2i.at("ability"); hs[1].w[0] = w_about; hs[2].w[0] = w2i.at("above");
    SubsetEntry *d_sub; CHECK_CUDA(cudaMalloc(&d_sub, sizeof(hs)));
    CHECK_CUDA(cudaMemcpy(d_sub, hs, sizeof(hs), cudaMemcpyHostToDevice));
    CHECK_CUDA(cudaMemcpyToSymbol(D_PIN, pins, sizeof(pins)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_FREE_POS, fpos, sizeof(fpos)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_FREE_K, &fk, sizeof(int)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_FK_FACT, &fkf, sizeof(uint64_t)));
    CHECK_CUDA(cudaMemcpy(d_nhits, &zero, sizeof(int), cudaMemcpyHostToDevice));
    kern_filter_subsets<<<1, 32>>>(d_sub, 3, 0, 3, d_seeds, d_nhits, 256);
    CHECK_CUDA(cudaDeviceSynchronize());
    int nfilt = 0; ValidSeed vs0;
    CHECK_CUDA(cudaMemcpy(&nfilt, d_nhits, sizeof(int), cudaMemcpyDeviceToHost));
    CHECK_CUDA(cudaMemcpy(&vs0, d_seeds, sizeof(ValidSeed), cudaMemcpyDeviceToHost));

    cudaFree(d_sub); cudaFree(d_gwin4); cudaFree(d_dict); cudaFree(d_seeds); cudaFree(d_hits); cudaFree(d_nhits);

    if (found_mask != 15 || nh != 4 || nfilt != 1 || vs0.w[11] != w_about) {
        fprintf(stderr, "BLM_BIP39 SELFTEST FAILED: found_mask=%d nh=%d nfilt=%d w11=%d\n", found_mask, nh, nfilt, vs0.w[11]);
        return 1;
    }
    printf("BLM_BIP39_GPU SELFTEST OK (all 4 BIP39/BIP32/P2PKH vectors: %s, %s, %s, %s + subset checksum compaction verified!)\n",
           vec_names[0], vec_names[1], vec_names[2], vec_names[3]);
    return 0;
}

static std::vector<std::string> split_csv(const std::string &s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string tok;
    while (std::getline(ss, tok, ',')) if (!tok.empty()) out.push_back(tok);
    return out;
}

static void gen_combos(const std::vector<uint16_t> &fillers, int start_i, int need,
                       std::vector<uint16_t> &cur, const std::vector<uint16_t> &must,
                       std::vector<SubsetEntry> &out) {
    if (need == 0) {
        SubsetEntry e; memset(&e, 0, sizeof(e));
        int k = 0;
        for (auto w : must) e.w[k++] = w;
        for (auto w : cur)  e.w[k++] = w;
        out.push_back(e);
        return;
    }
    for (int i = start_i; i <= (int)fillers.size() - need; ++i) {
        cur.push_back(fillers[i]);
        gen_combos(fillers, i + 1, need - 1, cur, must, out);
        cur.pop_back();
    }
}

int main(int argc, char **argv) {
    int gpu_id = 0, num_gpus = 1, max_idx = 20;
    bool selftest = false;
    std::string dict_path = "bip39_english.txt", pool_str = "", must_str = "", pins_str = "", passphrase = "";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--selftest") selftest = true;
        else if (a == "--gpu" && i+1<argc) gpu_id = atoi(argv[++i]);
        else if (a == "--ngpu" && i+1<argc) num_gpus = atoi(argv[++i]);
        else if (a == "--dict" && i+1<argc) dict_path = argv[++i];
        else if (a == "--pool" && i+1<argc) pool_str = argv[++i];
        else if (a == "--must" && i+1<argc) must_str = argv[++i]; // unpinned words REQUIRED in every subset
        else if (a == "--pins" && i+1<argc) pins_str = argv[++i]; // e.g. "0:subject,2:tower,9:black" (0-based slot:word)
        else if (a == "--passphrase" && i+1<argc) passphrase = argv[++i];
        else if (a == "--max-idx" && i+1<argc) max_idx = atoi(argv[++i]);
        else if (a == "--fast-paths") max_idx = -1;
    }
    CHECK_CUDA(cudaSetDevice(gpu_id));
    std::unordered_map<std::string, uint16_t> w2i;
    auto dict = load_bip39(dict_path.c_str(), w2i);
    if (selftest) return run_selftest(dict, w2i);

    // Load all 3 May 10, 2020 legacy targets
    uint8_t tbuf[4][20];
    memset(tbuf, 0, sizeof(tbuf));
    hex_to_20("ccbd031e54cde2a3189fd59bc49f731367a1779e", tbuf[0]); // 1KfZGvw...
    hex_to_20("6c2d988a2d8347a0c3e14235207eb3a7535b956a", tbuf[1]); // 1Arzbmr...
    hex_to_20("faa4f5faa0ada2707a26c6045945e77a7ffd7bad", tbuf[2]); // 1PrHYe3...
    int nt = 3;
    CHECK_CUDA(cudaMemcpyToSymbol(D_TARGETS, tbuf, sizeof(tbuf)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_NUM_TARGETS, &nt, sizeof(int)));

    std::string salt_s = "mnemonic" + passphrase;
    int slen = (int)salt_s.size();
    CHECK_CUDA(cudaMemcpyToSymbol(D_SALT, salt_s.data(), slen));
    CHECK_CUDA(cudaMemcpyToSymbol(D_SALT_LEN, &slen, sizeof(int)));

    int16_t pins[12]; for (int i = 0; i < 12; ++i) pins[i] = -1;
    std::vector<uint16_t> used_words;
    if (!pins_str.empty()) {
        for (auto &tok : split_csv(pins_str)) {
            auto colon = tok.find(':');
            int slot = atoi(tok.substr(0, colon).c_str());
            std::string wd = tok.substr(colon + 1);
            if (!w2i.count(wd)) { fprintf(stderr, "Unknown pin word: %s\n", wd.c_str()); return 2; }
            pins[slot] = (int16_t)w2i[wd];
            used_words.push_back(w2i[wd]);
        }
    }
    uint8_t fpos[12]; int fk = 0;
    for (int i = 0; i < 12; ++i) if (pins[i] < 0) fpos[fk++] = (uint8_t)i;

    std::vector<uint16_t> must_words;
    for (auto &wd : split_csv(must_str)) {
        if (!w2i.count(wd)) { fprintf(stderr, "Unknown must word: %s\n", wd.c_str()); return 2; }
        uint16_t wi = w2i[wd];
        if (std::find(used_words.begin(), used_words.end(), wi) != used_words.end()) continue;
        must_words.push_back(wi);
        used_words.push_back(wi);
    }

    std::vector<uint16_t> fillers;
    for (auto &wd : split_csv(pool_str)) {
        if (!w2i.count(wd)) { fprintf(stderr, "Unknown pool word: %s\n", wd.c_str()); return 2; }
        uint16_t wi = w2i[wd];
        if (std::find(used_words.begin(), used_words.end(), wi) != used_words.end()) continue;
        if (std::find(fillers.begin(), fillers.end(), wi) == fillers.end()) fillers.push_back(wi);
    }

    int need = fk - (int)must_words.size();
    if (need < 0 || need > (int)fillers.size()) {
        fprintf(stderr, "Invalid subset spec: fk=%d must=%zu fillers=%zu need=%d\n", fk, must_words.size(), fillers.size(), need);
        return 2;
    }

    std::vector<SubsetEntry> h_subs;
    std::vector<uint16_t> cur;
    gen_combos(fillers, 0, need, cur, must_words, h_subs);

    uint64_t fk_fact = 1;
    for (int i = 2; i <= fk; ++i) fk_fact *= (uint64_t)i;
    uint64_t total_perms = (uint64_t)h_subs.size() * fk_fact;

    uint64_t chunk = (total_perms + num_gpus - 1) / num_gpus;
    uint64_t start = chunk * gpu_id;
    uint64_t end = (start + chunk > total_perms) ? total_perms : (start + chunk);

    CHECK_CUDA(cudaMemcpyToSymbol(D_PIN, pins, sizeof(pins)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_FREE_POS, fpos, sizeof(fpos)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_FREE_K, &fk, sizeof(int)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_FK_FACT, &fk_fact, sizeof(uint64_t)));

    SubsetEntry *d_subs;
    CHECK_CUDA(cudaMalloc(&d_subs, h_subs.size() * sizeof(SubsetEntry)));
    CHECK_CUDA(cudaMemcpy(d_subs, h_subs.data(), h_subs.size() * sizeof(SubsetEntry), cudaMemcpyHostToDevice));

    AffinePt *d_gwin4 = build_dev_g_win4();
    WordEntry *d_dict;
    CHECK_CUDA(cudaMalloc(&d_dict, 2048 * sizeof(WordEntry)));
    CHECK_CUDA(cudaMemcpy(d_dict, dict.data(), 2048 * sizeof(WordEntry), cudaMemcpyHostToDevice));

    const uint64_t FILTER_BATCH = 1ULL << 23; // 8.38M raw perms -> ~524k valid seeds per batch!
    const int MAX_VALID = 1 << 20;            // 1M capacity (2x headroom)
    ValidSeed *d_valid; int *d_vcount; BlmHit *d_hits; int *d_nhits;
    CHECK_CUDA(cudaMalloc(&d_valid, MAX_VALID * sizeof(ValidSeed)));
    CHECK_CUDA(cudaMalloc(&d_vcount, sizeof(int)));
    CHECK_CUDA(cudaMalloc(&d_hits, 64 * sizeof(BlmHit)));
    CHECK_CUDA(cudaMalloc(&d_nhits, sizeof(int)));
    int zero = 0; CHECK_CUDA(cudaMemcpy(d_nhits, &zero, sizeof(int), cudaMemcpyHostToDevice));

    uint64_t total_valid = 0;
    for (uint64_t off = start; off < end; off += FILTER_BATCH) {
        uint64_t cnt = (off + FILTER_BATCH > end) ? (end - off) : FILTER_BATCH;
        CHECK_CUDA(cudaMemcpy(d_vcount, &zero, sizeof(int), cudaMemcpyHostToDevice));
        kern_filter_subsets<<<(cnt + 255)/256, 256>>>(d_subs, (int)h_subs.size(), off, cnt, d_valid, d_vcount, MAX_VALID);
        CHECK_CUDA(cudaDeviceSynchronize());
        int nval = 0;
        CHECK_CUDA(cudaMemcpy(&nval, d_vcount, sizeof(int), cudaMemcpyDeviceToHost));
        if (nval > MAX_VALID) nval = MAX_VALID;
        if (nval > 0) {
            kern_eval_bip39<<<(nval + 127)/128, 128>>>(d_valid, nval, d_dict, d_gwin4, max_idx, d_hits, d_nhits, 64);
            CHECK_CUDA(cudaDeviceSynchronize());
            total_valid += (uint64_t)nval;
        }
        int nh = 0; CHECK_CUDA(cudaMemcpy(&nh, d_nhits, sizeof(int), cudaMemcpyDeviceToHost));
        if (nh > 0) {
            int show = nh > 64 ? 64 : nh;
            std::vector<BlmHit> hits(show);
            CHECK_CUDA(cudaMemcpy(hits.data(), d_hits, show * sizeof(BlmHit), cudaMemcpyDeviceToHost));
            const char *tnames[3] = {"1KfZGvw(ESCROW)", "1Arzbmr(SIB1)", "1PrHYe3(SIB2)"};
            for (int i = 0; i < show; ++i) {
                printf("BLM_HIT target=%s path_id=%d comp=%d pass='%s' mnemonic=\"",
                       tnames[hits[i].target_id], hits[i].path_id, hits[i].compressed, passphrase.c_str());
                for (int j = 0; j < 12; ++j) printf("%s%s", j?" ":"", dict[hits[i].w[j]].s);
                printf("\"\n"); fflush(stdout);
            }
            break;
        }
    }
    printf("[GPU %d] BLM sweep done: subsets=%zu raw=%llu valid_bip39=%llu pins='%s' must='%s' fillers=%zu pass='%s'\n",
           gpu_id, h_subs.size(), (unsigned long long)(end>start?end-start:0), (unsigned long long)total_valid,
           pins_str.c_str(), must_str.c_str(), fillers.size(), passphrase.c_str());
    cudaFree(d_subs); cudaFree(d_gwin4); cudaFree(d_dict); cudaFree(d_valid); cudaFree(d_vcount); cudaFree(d_hits); cudaFree(d_nhits);
    return 0;
}
