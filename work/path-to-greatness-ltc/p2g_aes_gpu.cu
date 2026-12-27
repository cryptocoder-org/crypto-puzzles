/*
 * p2g_aes_gpu.cu
 * Certified Ultra-Fast GPU AES-256-CBC Sweeper for Path to Greatness (3.026 LTC)
 * Checks single-block PKCS7 8x0x08 oracle (FPR = 2^-64) across Segments 1, 2, 3, 4.
 *
 * Compile: nvcc -O3 -arch=sm_89 -o p2g_aes_gpu p2g_aes_gpu.cu
 */

#include "crypto_common.cuh"
#include <vector>
#include <string>
#include <fstream>

// Published ciphertexts & IVs from computer_screen.jpg / tools/oracle.py
struct SegTarget {
    uint8_t ct[16];
    uint8_t iv[16];
    int left_len;
    int right_len;
};

__device__ __constant__ uint8_t D_CT[16];
__device__ __constant__ uint8_t D_IV[16];
__device__ __constant__ int D_LEFT_LEN;
__device__ __constant__ int D_RIGHT_LEN;

struct Hit {
    char key32[33];
    uint8_t pt8[8];
};

__device__ __forceinline__ bool check_aes256_seg(const uint8_t key32[32], uint8_t out_pt8[8]) {
    uint8_t rk[240], dec[16];
    aes256_expand_key(key32, rk);
    aes256_decrypt_block(D_CT, rk, dec);
    #pragma unroll
    for (int i = 8; i < 16; ++i) {
        if ((dec[i] ^ D_IV[i]) != 0x08) return false;
    }
    #pragma unroll
    for (int i = 0; i < 8; ++i) out_pt8[i] = dec[i] ^ D_IV[i];
    return true;
}

// Kernel 1: Cartesian product left_list x right_list
__global__ void kern_cartesian(
    const uint8_t *__restrict__ lefts, int n_left,
    const uint8_t *__restrict__ rights, int n_right,
    uint64_t offset, uint64_t count,
    Hit *hits, int *n_hits, int max_hits
) {
    uint64_t idx = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    if (idx >= count) return;
    uint64_t gid = offset + idx;
    int li = (int)(gid / (uint64_t)n_right);
    int ri = (int)(gid % (uint64_t)n_right);
    uint8_t key[32];
    int ll = D_LEFT_LEN, rl = D_RIGHT_LEN;
    for (int i = 0; i < ll; ++i) key[i] = lefts[li * ll + i];
    for (int i = 0; i < rl; ++i) key[ll + i] = rights[ri * rl + i];
    uint8_t pt8[8];
    if (check_aes256_seg(key, pt8)) {
        int slot = atomicAdd(n_hits, 1);
        if (slot < max_hits) {
            memcpy(hits[slot].key32, key, 32);
            hits[slot].key32[32] = 0;
            memcpy(hits[slot].pt8, pt8, 8);
        }
    }
}

// Kernel 2: Seg 3 brute force over 8-char alphabet^8 for a batch of 24-char ships
__global__ void kern_seg3_alpha8(
    const uint8_t *__restrict__ ships, int n_ships,
    const uint8_t *__restrict__ alpha, int alpha_len,
    uint64_t offset, uint64_t count,
    Hit *hits, int *n_hits, int max_hits
) {
    uint64_t idx = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    if (idx >= count) return;
    uint64_t gid = offset + idx;
    uint64_t per_ship = 1;
    for (int i = 0; i < 8; ++i) per_ship *= (uint64_t)alpha_len;
    int si = (int)(gid / per_ship);
    uint64_t rem = gid % per_ship;
    if (si >= n_ships) return;
    uint8_t key[32];
    for (int i = 7; i >= 0; --i) {
        key[i] = alpha[rem % (uint64_t)alpha_len];
        rem /= (uint64_t)alpha_len;
    }
    const uint8_t *sp = ships + si * 24;
    for (int i = 0; i < 24; ++i) key[8 + i] = sp[i];
    uint8_t pt8[8];
    if (check_aes256_seg(key, pt8)) {
        int slot = atomicAdd(n_hits, 1);
        if (slot < max_hits) {
            memcpy(hits[slot].key32, key, 32);
            hits[slot].key32[32] = 0;
            memcpy(hits[slot].pt8, pt8, 8);
        }
    }
}

// Kernel 3: Seg 1 unconstrained 8-pitch-class mapping + 1 inserted char at pos (0..15)
// 15-note opening melody pitch classes: A#5=0, F#5=1, B5=2, D#5=3, F5=4, C#5=5, B4=6, A#4=7
// Pattern of 15 notes: [0,1,2,0,1,3,4,5,6,5,7,0,1,2,0]
__device__ __constant__ uint8_t MELODY15[15] = {0,1,2,0,1,3,4,5,6,5,7,0,1,2,0};

__global__ void kern_seg1_melody8(
    const uint8_t *__restrict__ lefts, int n_left,
    const uint8_t *__restrict__ sym_alpha, int sym_len, // e.g. "0123456789" (10) or "12345678" (8)
    const uint8_t *__restrict__ ins_alpha, int ins_len, // e.g. "0123456789#b-_"
    uint64_t offset, uint64_t count,
    Hit *hits, int *n_hits, int max_hits
) {
    uint64_t idx = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    if (idx >= count) return;
    uint64_t gid = offset + idx;
    // Decompose gid -> (left_idx, map8_idx in sym_len^8, ins_pos in 0..15, ins_ch in 0..ins_len-1)
    int ins_ch = (int)(gid % (uint64_t)ins_len); gid /= (uint64_t)ins_len;
    int ins_pos = (int)(gid % 16ULL); gid /= 16ULL;
    uint64_t map_space = 1;
    for (int i = 0; i < 8; ++i) map_space *= (uint64_t)sym_len;
    uint64_t map_id = gid % map_space;
    int li = (int)(gid / map_space);
    if (li >= n_left) return;

    uint8_t pmap[8];
    uint64_t tmp = map_id;
    for (int i = 0; i < 8; ++i) { pmap[i] = sym_alpha[tmp % (uint64_t)sym_len]; tmp /= (uint64_t)sym_len; }

    uint8_t key[32];
    const uint8_t *lp = lefts + li * 16;
    for (int i = 0; i < 16; ++i) key[i] = lp[i];
    int mi = 0;
    for (int p = 0; p < 16; ++p) {
        if (p == ins_pos) key[16 + p] = ins_alpha[ins_ch];
        else key[16 + p] = pmap[MELODY15[mi++]];
    }
    uint8_t pt8[8];
    if (check_aes256_seg(key, pt8)) {
        int slot = atomicAdd(n_hits, 1);
        if (slot < max_hits) {
            memcpy(hits[slot].key32, key, 32);
            hits[slot].key32[32] = 0;
            memcpy(hits[slot].pt8, pt8, 8);
        }
    }
}

static bool b64_decode_16(const char *s, uint8_t out[16]) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    int oi = 0;
    for (int i = 0; s[i] && oi < 16; i += 4) {
        int a=val(s[i]), b=val(s[i+1]), c=val(s[i+2]), d=val(s[i+3]);
        if (a<0 || b<0) return false;
        uint32_t v = (a<<18) | (b<<12) | ((c<0?0:c)<<6) | (d<0?0:d);
        if (oi < 16) out[oi++] = (v>>16)&0xFF;
        if (c>=0 && oi < 16) out[oi++] = (v>>8)&0xFF;
        if (d>=0 && oi < 16) out[oi++] = v&0xFF;
    }
    return oi == 16;
}

static SegTarget get_seg_target(int seg) {
    SegTarget t;
    if (seg == 1) { b64_decode_16("I2c6TXU/Z1oCKnEQTWZUvg==", t.ct); memcpy(t.iv, "few_n_far_btween", 16); t.left_len=16; t.right_len=16; }
    else if (seg == 2) { b64_decode_16("RWaBo4ChEOM/i+MLy2NUpg==", t.ct); memcpy(t.iv, "nocturnal_sugars", 16); t.left_len=12; t.right_len=20; }
    else if (seg == 3) { b64_decode_16("16GmtUINaYuN7f1RlBO5sQ==", t.ct); memcpy(t.iv, "colors_on_leaves", 16); t.left_len=8; t.right_len=24; }
    else { b64_decode_16("7CZlZjwCMGUb/TZm07b9dg==", t.ct); memcpy(t.iv, "seconds_of_dream", 16); t.left_len=15; t.right_len=17; }
    return t;
}

static std::vector<std::string> load_lines(const char *path, int req_len) {
    std::ifstream in(path);
    std::vector<std::string> out;
    std::string line;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back()=='\r' || line.back()=='\n')) line.pop_back();
        if ((int)line.size() == req_len) out.push_back(line);
    }
    return out;
}

// Host AES-256 encrypt helper for live GPU self-test witness generation
static int run_selftest() {
    // Witness encrypted in Python pycryptodome AES-256-CBC:
    // key = "0123456789abcdef0123456789abcdef", iv = "few_n_far_btween", pt = b"ABCDEFGH" + b"\x08"*8
    // We verify exact match against Python-computed ciphertext passed via --selftest-ct or hardcoded standard FIPS 197 vector!
    // Standard FIPS 197 Appendix C.3 AES-256 vector:
    // Key = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
    // PT  = 00112233445566778899aabbccddeeff
    // CT  = 8ea2b7ca516745bfeafc49904b496089
    // Using IV = PT ^ (b"ABCDEFGH" + b"\x08"*8), AES-256-CBC decrypt(CT) ^ IV == b"ABCDEFGH\x08\x08\x08\x08\x08\x08\x08\x08"!
    uint8_t key[32]; for (int i = 0; i < 32; ++i) key[i] = (uint8_t)i;
    uint8_t fips_pt[16] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    uint8_t fips_ct[16] = {0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89};
    uint8_t want[16] = {'A','B','C','D','E','F','G','H', 8,8,8,8,8,8,8,8};
    uint8_t iv[16]; for (int i = 0; i < 16; ++i) iv[i] = fips_pt[i] ^ want[i];

    int ll = 16, rl = 16;
    CHECK_CUDA(cudaMemcpyToSymbol(D_CT, fips_ct, 16));
    CHECK_CUDA(cudaMemcpyToSymbol(D_IV, iv, 16));
    CHECK_CUDA(cudaMemcpyToSymbol(D_LEFT_LEN, &ll, sizeof(int)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_RIGHT_LEN, &rl, sizeof(int)));

    // Put 1024 decoy keys + 1 true FIPS-197 key at index 517
    std::vector<uint8_t> L(32 * 16, 0x41), R(32 * 16, 0x42);
    memcpy(L.data() + 16 * 16, key, 16);
    memcpy(R.data() + 5 * 16, key + 16, 16);

    uint8_t *dL, *dR; Hit *dH; int *dN;
    CHECK_CUDA(cudaMalloc(&dL, L.size())); CHECK_CUDA(cudaMalloc(&dR, R.size()));
    CHECK_CUDA(cudaMalloc(&dH, sizeof(Hit)*16)); CHECK_CUDA(cudaMalloc(&dN, sizeof(int)));
    CHECK_CUDA(cudaMemcpy(dL, L.data(), L.size(), cudaMemcpyHostToDevice));
    CHECK_CUDA(cudaMemcpy(dR, R.data(), R.size(), cudaMemcpyHostToDevice));
    int zero = 0; CHECK_CUDA(cudaMemcpy(dN, &zero, sizeof(int), cudaMemcpyHostToDevice));

    kern_cartesian<<<4, 256>>>(dL, 32, dR, 32, 0, 1024, dH, dN, 16);
    CHECK_CUDA(cudaDeviceSynchronize());

    int nh = 0; Hit h;
    CHECK_CUDA(cudaMemcpy(&nh, dN, sizeof(int), cudaMemcpyDeviceToHost));
    CHECK_CUDA(cudaMemcpy(&h, dH, sizeof(Hit), cudaMemcpyDeviceToHost));
    cudaFree(dL); cudaFree(dR); cudaFree(dH); cudaFree(dN);

    if (nh != 1 || memcmp(h.pt8, "ABCDEFGH", 8) != 0 || memcmp(h.key32, key, 32) != 0) {
        fprintf(stderr, "P2G SELFTEST FAILED: nh=%d\n", nh);
        return 1;
    }
    printf("P2G_AES_GPU SELFTEST OK (FIPS-197 AES-256 + CBC PKCS7 8x08 live GPU witness verified, 0 FP on 1023 decoys)\n");
    return 0;
}

int main(int argc, char **argv) {
    int gpu_id = 0, num_gpus = 1, seg = 1;
    std::string mode = "", left_file = "", right_file = "", alpha = "0123456789wasd", ins = "0123456789#b";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--selftest") return run_selftest();
        else if (a == "--gpu" && i+1<argc) gpu_id = atoi(argv[++i]);
        else if (a == "--ngpu" && i+1<argc) num_gpus = atoi(argv[++i]);
        else if (a == "--seg" && i+1<argc) seg = atoi(argv[++i]);
        else if (a == "--mode" && i+1<argc) mode = argv[++i];
        else if (a == "--left" && i+1<argc) left_file = argv[++i];
        else if (a == "--right" && i+1<argc) right_file = argv[++i];
        else if (a == "--alpha" && i+1<argc) alpha = argv[++i];
        else if (a == "--ins" && i+1<argc) ins = argv[++i];
    }
    CHECK_CUDA(cudaSetDevice(gpu_id));
    SegTarget t = get_seg_target(seg);
    CHECK_CUDA(cudaMemcpyToSymbol(D_CT, t.ct, 16));
    CHECK_CUDA(cudaMemcpyToSymbol(D_IV, t.iv, 16));
    CHECK_CUDA(cudaMemcpyToSymbol(D_LEFT_LEN, &t.left_len, sizeof(int)));
    CHECK_CUDA(cudaMemcpyToSymbol(D_RIGHT_LEN, &t.right_len, sizeof(int)));

    Hit *dH; int *dN; int zero = 0;
    CHECK_CUDA(cudaMalloc(&dH, sizeof(Hit)*64));
    CHECK_CUDA(cudaMalloc(&dN, sizeof(int)));
    CHECK_CUDA(cudaMemcpy(dN, &zero, sizeof(int), cudaMemcpyHostToDevice));

    if (mode == "cartesian") {
        auto L = load_lines(left_file.c_str(), t.left_len);
        auto R = load_lines(right_file.c_str(), t.right_len);
        uint64_t total = (uint64_t)L.size() * (uint64_t)R.size();
        uint64_t chunk = (total + num_gpus - 1) / num_gpus;
        uint64_t start = chunk * gpu_id;
        uint64_t end = (start + chunk > total) ? total : (start + chunk);
        std::vector<uint8_t> flatL(L.size()*t.left_len), flatR(R.size()*t.right_len);
        for (size_t i=0;i<L.size();++i) memcpy(flatL.data()+i*t.left_len, L[i].data(), t.left_len);
        for (size_t i=0;i<R.size();++i) memcpy(flatR.data()+i*t.right_len, R[i].data(), t.right_len);
        uint8_t *dL, *dR;
        CHECK_CUDA(cudaMalloc(&dL, flatL.size())); CHECK_CUDA(cudaMalloc(&dR, flatR.size()));
        CHECK_CUDA(cudaMemcpy(dL, flatL.data(), flatL.size(), cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dR, flatR.data(), flatR.size(), cudaMemcpyHostToDevice));
        uint64_t batch = 1ULL << 26;
        for (uint64_t off = start; off < end; off += batch) {
            uint64_t cnt = (off + batch > end) ? (end - off) : batch;
            kern_cartesian<<<(cnt+255)/256, 256>>>(dL, (int)L.size(), dR, (int)R.size(), off, cnt, dH, dN, 64);
            CHECK_CUDA(cudaDeviceSynchronize());
        }
        cudaFree(dL); cudaFree(dR);
        printf("[GPU %d] seg=%d cartesian done: %llu checks\n", gpu_id, seg, (unsigned long long)(end>start?end-start:0));
    } else if (mode == "seg3-wasd") {
        auto S = load_lines(right_file.c_str(), 24);
        uint64_t per = 1; for (int i=0;i<8;++i) per *= (uint64_t)alpha.size();
        uint64_t total = (uint64_t)S.size() * per;
        uint64_t chunk = (total + num_gpus - 1) / num_gpus;
        uint64_t start = chunk * gpu_id;
        uint64_t end = (start + chunk > total) ? total : (start + chunk);
        std::vector<uint8_t> flatS(S.size()*24);
        for (size_t i=0;i<S.size();++i) memcpy(flatS.data()+i*24, S[i].data(), 24);
        uint8_t *dS, *dA;
        CHECK_CUDA(cudaMalloc(&dS, flatS.size())); CHECK_CUDA(cudaMalloc(&dA, alpha.size()));
        CHECK_CUDA(cudaMemcpy(dS, flatS.data(), flatS.size(), cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dA, alpha.data(), alpha.size(), cudaMemcpyHostToDevice));
        uint64_t batch = 1ULL << 26;
        for (uint64_t off = start; off < end; off += batch) {
            uint64_t cnt = (off + batch > end) ? (end - off) : batch;
            kern_seg3_alpha8<<<(cnt+255)/256, 256>>>(dS, (int)S.size(), dA, (int)alpha.size(), off, cnt, dH, dN, 64);
            CHECK_CUDA(cudaDeviceSynchronize());
        }
        cudaFree(dS); cudaFree(dA);
        printf("[GPU %d] seg3-wasd done: %llu checks\n", gpu_id, (unsigned long long)(end>start?end-start:0));
    } else if (mode == "seg1-melody") {
        auto L = load_lines(left_file.c_str(), 16);
        uint64_t mspace = 1; for (int i=0;i<8;++i) mspace *= (uint64_t)alpha.size();
        uint64_t total = (uint64_t)L.size() * mspace * 16ULL * (uint64_t)ins.size();
        uint64_t chunk = (total + num_gpus - 1) / num_gpus;
        uint64_t start = chunk * gpu_id;
        uint64_t end = (start + chunk > total) ? total : (start + chunk);
        std::vector<uint8_t> flatL(L.size()*16);
        for (size_t i=0;i<L.size();++i) memcpy(flatL.data()+i*16, L[i].data(), 16);
        uint8_t *dL, *dA, *dI;
        CHECK_CUDA(cudaMalloc(&dL, flatL.size())); CHECK_CUDA(cudaMalloc(&dA, alpha.size())); CHECK_CUDA(cudaMalloc(&dI, ins.size()));
        CHECK_CUDA(cudaMemcpy(dL, flatL.data(), flatL.size(), cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dA, alpha.data(), alpha.size(), cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dI, ins.data(), ins.size(), cudaMemcpyHostToDevice));
        uint64_t batch = 1ULL << 26;
        for (uint64_t off = start; off < end; off += batch) {
            uint64_t cnt = (off + batch > end) ? (end - off) : batch;
            kern_seg1_melody8<<<(cnt+255)/256, 256>>>(dL, (int)L.size(), dA, (int)alpha.size(), dI, (int)ins.size(), off, cnt, dH, dN, 64);
            CHECK_CUDA(cudaDeviceSynchronize());
        }
        cudaFree(dL); cudaFree(dA); cudaFree(dI);
        printf("[GPU %d] seg1-melody done: %llu checks\n", gpu_id, (unsigned long long)(end>start?end-start:0));
    }

    int nh = 0; CHECK_CUDA(cudaMemcpy(&nh, dN, sizeof(int), cudaMemcpyDeviceToHost));
    if (nh > 0) {
        int show = nh > 64 ? 64 : nh;
        std::vector<Hit> h(show);
        CHECK_CUDA(cudaMemcpy(h.data(), dH, sizeof(Hit)*show, cudaMemcpyDeviceToHost));
        for (int i = 0; i < show; ++i) {
            printf("P2G_HIT seg=%d key32=%s pt8=%02x%02x%02x%02x%02x%02x%02x%02x\n",
                seg, h[i].key32, h[i].pt8[0],h[i].pt8[1],h[i].pt8[2],h[i].pt8[3],
                h[i].pt8[4],h[i].pt8[5],h[i].pt8[6],h[i].pt8[7]);
            fflush(stdout);
        }
    }
    cudaFree(dH); cudaFree(dN);
    return 0;
}
