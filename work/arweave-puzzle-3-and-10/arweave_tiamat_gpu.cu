/*
 * arweave_tiamat_gpu.cu
 * Certified CUDA GPU Engine for Tiamat (@ArweaveP) CryptoJS Puzzle Weave Series (#3, #10, #8 selftest)
 * Exact pipeline: SHA-512 x 11,513 -> lowercase hex (128B) -> EvpKDF(MD5 x 10,000, 128B key + 16B IV)
 *                 -> Non-standard Rijndael (Nk=32, Nr=38, CryptoJS issue #293) CBC Block 0 check.
 *
 * Compile: nvcc -O3 -arch=sm_89 -o arweave_tiamat_gpu arweave_tiamat_gpu.cu
 */

#include "crypto_common.cuh"
#include <vector>
#include <string>
#include <fstream>
#include <sstream>

// Target constants (salt[8] + ct0[16] of first ciphertext block after "Salted__")
__device__ __constant__ uint8_t D_SALT[8];
__device__ __constant__ uint8_t D_CT0[16];
__device__ __constant__ uint8_t D_RCON[8] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};

struct ArHit {
    char cand[256];
    uint8_t pt0[16];
};

// SHA-512 over arbitrary short buffer (len <= 255)
__device__ __noinline__ void sha512_msg_init(const uint8_t *msg, int len, uint64_t st[8]) {
    sha512_init(st);
    int pos = 0;
    uint64_t w[16];
    while (len - pos >= 128) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) {
            uint64_t v = 0;
            #pragma unroll
            for (int b = 0; b < 8; ++b) v = (v << 8) | msg[pos + i * 8 + b];
            w[i] = v;
        }
        sha512_transform(st, w);
        pos += 128;
    }
    uint8_t tail[256];
    for (int i = 0; i < 256; ++i) tail[i] = 0;
    int rem = len - pos;
    for (int i = 0; i < rem; ++i) tail[i] = msg[pos + i];
    tail[rem] = 0x80;
    int blocks = (rem + 17 <= 128) ? 1 : 2;
    uint64_t bitlen = (uint64_t)len * 8ULL;
    int end_off = blocks * 128 - 8;
    for (int i = 0; i < 8; ++i) tail[end_off + 7 - i] = (uint8_t)(bitlen >> (i * 8));
    for (int blk = 0; blk < blocks; ++blk) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) {
            uint64_t v = 0;
            #pragma unroll
            for (int b = 0; b < 8; ++b) v = (v << 8) | tail[blk * 128 + i * 8 + b];
            w[i] = v;
        }
        sha512_transform(st, w);
    }
}

// SHA-512 x 11,513 -> 128-char lowercase hex ASCII
__device__ __noinline__ void tiamat_stretch(const uint8_t *msg, int len, uint8_t key_hex[128]) {
    uint64_t st[8];
    sha512_msg_init(msg, len, st);
    uint64_t w[16];
    w[8] = 0x8000000000000000ULL;
    w[9] = 0; w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0;
    w[15] = 512ULL; // 64 bytes * 8 bits
    for (int r = 0; r < 11512; ++r) {
        #pragma unroll
        for (int i = 0; i < 8; ++i) w[i] = st[i];
        sha512_init(st);
        sha512_transform(st, w);
    }
    const char HEX[16] = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        uint64_t v = st[i];
        #pragma unroll
        for (int b = 0; b < 8; ++b) {
            uint8_t byte_val = (uint8_t)(v >> ((7 - b) * 8));
            key_hex[i * 16 + b * 2]     = (uint8_t)HEX[byte_val >> 4];
            key_hex[i * 16 + b * 2 + 1] = (uint8_t)HEX[byte_val & 0x0F];
        }
    }
}

// EvpKDF(MD5, 10,000 iterations) deriving 128-byte key (32 uint32 big-endian words) + 16-byte IV
__device__ __noinline__ void tiamat_evpkdf_md5(const uint8_t key_hex[128], const uint8_t salt[8], uint8_t key128[128], uint8_t iv16[16]) {
    uint8_t buf[160];
    uint8_t prev[16];
    uint32_t M[16];
    M[4] = 0x00000080u;
    for (int i = 5; i < 14; ++i) M[i] = 0u;
    M[14] = 128u; // 16 bytes * 8 bits
    M[15] = 0u;

    for (int blk = 0; blk < 9; ++blk) {
        int mlen;
        if (blk == 0) {
            for (int i = 0; i < 128; ++i) buf[i] = key_hex[i];
            for (int i = 0; i < 8; ++i)   buf[128 + i] = salt[i];
            mlen = 136;
        } else {
            for (int i = 0; i < 16; ++i)  buf[i] = prev[i];
            for (int i = 0; i < 128; ++i) buf[16 + i] = key_hex[i];
            for (int i = 0; i < 8; ++i)   buf[144 + i] = salt[i];
            mlen = 152;
        }
        uint8_t d0[16];
        md5_bytes(buf, mlen, d0);
        uint32_t st[4];
        for (int i = 0; i < 4; ++i) {
            st[i] = (uint32_t)d0[i*4] | ((uint32_t)d0[i*4+1] << 8) | ((uint32_t)d0[i*4+2] << 16) | ((uint32_t)d0[i*4+3] << 24);
        }
        // 9,999 further MD5 iterations over 16-byte state
        for (int it = 1; it < 10000; ++it) {
            M[0] = st[0]; M[1] = st[1]; M[2] = st[2]; M[3] = st[3];
            st[0] = 0x67452301u; st[1] = 0xefcdab89u; st[2] = 0x98badcfeu; st[3] = 0x10325476u;
            md5_transform(st, M);
        }
        for (int i = 0; i < 4; ++i) {
            prev[i*4]   = (uint8_t)(st[i]);
            prev[i*4+1] = (uint8_t)(st[i] >> 8);
            prev[i*4+2] = (uint8_t)(st[i] >> 16);
            prev[i*4+3] = (uint8_t)(st[i] >> 24);
        }
        if (blk < 8) {
            for (int i = 0; i < 16; ++i) key128[blk * 16 + i] = prev[i];
        } else {
            for (int i = 0; i < 16; ++i) iv16[i] = prev[i];
        }
    }
}

__device__ __forceinline__ uint32_t rijn_sub_word(uint32_t w) {
    return ((uint32_t)AES_SBOX[(w >> 24) & 0xFF] << 24) |
           ((uint32_t)AES_SBOX[(w >> 16) & 0xFF] << 16) |
           ((uint32_t)AES_SBOX[(w >> 8)  & 0xFF] << 8)  |
           ((uint32_t)AES_SBOX[w & 0xFF]);
}
__device__ __forceinline__ uint32_t rijn_rot_word(uint32_t w) {
    return (w << 8) | (w >> 24);
}

// Rijndael Nk=32, Nr=38 single-block CBC decrypt (matches CryptoJS issue #293 and oracle.py byte-for-byte)
__device__ __noinline__ void rijndael_nk32_decrypt_block0(const uint8_t key128[128], const uint8_t iv16[16], const uint8_t ct0[16], uint8_t pt0[16]) {
    uint32_t w[156]; // 4 * (38 + 1)
    for (int i = 0; i < 32; ++i) {
        w[i] = ((uint32_t)key128[4*i] << 24) | ((uint32_t)key128[4*i+1] << 16) |
               ((uint32_t)key128[4*i+2] << 8) | (uint32_t)key128[4*i+3];
    }
    for (int o = 32; o < 156; ++o) {
        uint32_t s = w[o - 1];
        if (o % 32 == 0) {
            s = rijn_sub_word(rijn_rot_word(s)) ^ ((uint32_t)D_RCON[o / 32] << 24);
        } else if (o % 32 == 4) {
            s = rijn_sub_word(s);
        }
        w[o] = w[o - 32] ^ s;
    }

    uint8_t st[16], tmp[16];
    // AddRoundKey(38)
    for (int c = 0; c < 4; ++c) {
        uint32_t rk = w[38 * 4 + c];
        st[4*c+0] = ct0[4*c+0] ^ (uint8_t)(rk >> 24);
        st[4*c+1] = ct0[4*c+1] ^ (uint8_t)(rk >> 16);
        st[4*c+2] = ct0[4*c+2] ^ (uint8_t)(rk >> 8);
        st[4*c+3] = ct0[4*c+3] ^ (uint8_t)(rk);
    }

    for (int rnd = 37; rnd >= 1; --rnd) {
        // InvShiftRows + InvSubBytes
        tmp[0]  = AES_INV_SBOX[st[0]];  tmp[1]  = AES_INV_SBOX[st[13]]; tmp[2]  = AES_INV_SBOX[st[10]]; tmp[3]  = AES_INV_SBOX[st[7]];
        tmp[4]  = AES_INV_SBOX[st[4]];  tmp[5]  = AES_INV_SBOX[st[1]];  tmp[6]  = AES_INV_SBOX[st[14]]; tmp[7]  = AES_INV_SBOX[st[11]];
        tmp[8]  = AES_INV_SBOX[st[8]];  tmp[9]  = AES_INV_SBOX[st[5]];  tmp[10] = AES_INV_SBOX[st[2]];  tmp[11] = AES_INV_SBOX[st[15]];
        tmp[12] = AES_INV_SBOX[st[12]]; tmp[13] = AES_INV_SBOX[st[9]];  tmp[14] = AES_INV_SBOX[st[6]];  tmp[15] = AES_INV_SBOX[st[3]];
        // AddRoundKey(rnd)
        for (int c = 0; c < 4; ++c) {
            uint32_t rk = w[rnd * 4 + c];
            tmp[4*c+0] ^= (uint8_t)(rk >> 24);
            tmp[4*c+1] ^= (uint8_t)(rk >> 16);
            tmp[4*c+2] ^= (uint8_t)(rk >> 8);
            tmp[4*c+3] ^= (uint8_t)(rk);
        }
        // InvMixColumns
        for (int c = 0; c < 4; ++c) {
            uint8_t s0 = tmp[4*c+0], s1 = tmp[4*c+1], s2 = tmp[4*c+2], s3 = tmp[4*c+3];
            st[4*c+0] = gf_mul(s0,14) ^ gf_mul(s1,11) ^ gf_mul(s2,13) ^ gf_mul(s3,9);
            st[4*c+1] = gf_mul(s0,9)  ^ gf_mul(s1,14) ^ gf_mul(s2,11) ^ gf_mul(s3,13);
            st[4*c+2] = gf_mul(s0,13) ^ gf_mul(s1,9)  ^ gf_mul(s2,14) ^ gf_mul(s3,11);
            st[4*c+3] = gf_mul(s0,11) ^ gf_mul(s1,13) ^ gf_mul(s2,9)  ^ gf_mul(s3,14);
        }
    }
    // Final round: InvShiftRows + InvSubBytes + AddRoundKey(0) + XOR IV
    tmp[0]  = AES_INV_SBOX[st[0]];  tmp[1]  = AES_INV_SBOX[st[13]]; tmp[2]  = AES_INV_SBOX[st[10]]; tmp[3]  = AES_INV_SBOX[st[7]];
    tmp[4]  = AES_INV_SBOX[st[4]];  tmp[5]  = AES_INV_SBOX[st[1]];  tmp[6]  = AES_INV_SBOX[st[14]]; tmp[7]  = AES_INV_SBOX[st[11]];
    tmp[8]  = AES_INV_SBOX[st[8]];  tmp[9]  = AES_INV_SBOX[st[5]];  tmp[10] = AES_INV_SBOX[st[2]];  tmp[11] = AES_INV_SBOX[st[15]];
    tmp[12] = AES_INV_SBOX[st[12]]; tmp[13] = AES_INV_SBOX[st[9]];  tmp[14] = AES_INV_SBOX[st[6]];  tmp[15] = AES_INV_SBOX[st[3]];
    for (int c = 0; c < 4; ++c) {
        uint32_t rk = w[c];
        pt0[4*c+0] = tmp[4*c+0] ^ (uint8_t)(rk >> 24) ^ iv16[4*c+0];
        pt0[4*c+1] = tmp[4*c+1] ^ (uint8_t)(rk >> 16) ^ iv16[4*c+1];
        pt0[4*c+2] = tmp[4*c+2] ^ (uint8_t)(rk >> 8)  ^ iv16[4*c+2];
        pt0[4*c+3] = tmp[4*c+3] ^ (uint8_t)(rk)       ^ iv16[4*c+3];
    }
}

__device__ __forceinline__ bool is_jwk_block0(const uint8_t pt[16]) {
    if (pt[0] != '{' || pt[1] != '"') return false;
    #pragma unroll
    for (int i = 2; i < 16; ++i) {
        if (pt[i] < 0x20 || pt[i] > 0x7E) return false;
    }
    return true;
}

__global__ void kern_list(
    const uint8_t *__restrict__ flat, const int *__restrict__ offsets, const int *__restrict__ lens,
    uint64_t offset, uint64_t count,
    ArHit *hits, int *n_hits, int max_hits
) {
    uint64_t idx = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    if (idx >= count) return;
    uint64_t gid = offset + idx;
    const uint8_t *pw = flat + offsets[gid];
    int pwlen = lens[gid];
    uint8_t key_hex[128], key128[128], iv16[16], pt0[16];
    tiamat_stretch(pw, pwlen, key_hex);
    tiamat_evpkdf_md5(key_hex, D_SALT, key128, iv16);
    rijndael_nk32_decrypt_block0(key128, iv16, D_CT0, pt0);
    if (is_jwk_block0(pt0)) {
        int slot = atomicAdd(n_hits, 1);
        if (slot < max_hits) {
            int cl = pwlen < 255 ? pwlen : 255;
            for (int i = 0; i < cl; ++i) hits[slot].cand[i] = (char)pw[i];
            hits[slot].cand[cl] = 0;
            for (int i = 0; i < 16; ++i) hits[slot].pt0[i] = pt0[i];
        }
    }
}

// 8-slot Cartesian kernel for Arweave Puzzle #3 (each slot word <= 8 bytes, stored stride 8)
__global__ void kern_slots8(
    const uint8_t *__restrict__ slot_words, // 8 * max_per_slot * 8 bytes
    const uint8_t *__restrict__ slot_lens,  // 8 * max_per_slot bytes
    const int *__restrict__ slot_counts,    // 8 ints
    int max_per_slot,
    uint64_t offset, uint64_t count,
    ArHit *hits, int *n_hits, int max_hits
) {
    uint64_t idx = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    if (idx >= count) return;
    uint64_t gid = offset + idx;
    uint64_t tmp = gid;
    int sidx[8];
    for (int s = 7; s >= 0; --s) {
        int sc = slot_counts[s];
        sidx[s] = (int)(tmp % (uint64_t)sc);
        tmp /= (uint64_t)sc;
    }
    uint8_t pw[64];
    int pwlen = 0;
    for (int s = 0; s < 8; ++s) {
        int base_idx = s * max_per_slot + sidx[s];
        int l = slot_lens[base_idx];
        const uint8_t *wp = slot_words + base_idx * 8;
        for (int k = 0; k < l; ++k) pw[pwlen++] = wp[k];
    }
    uint8_t key_hex[128], key128[128], iv16[16], pt0[16];
    tiamat_stretch(pw, pwlen, key_hex);
    tiamat_evpkdf_md5(key_hex, D_SALT, key128, iv16);
    rijndael_nk32_decrypt_block0(key128, iv16, D_CT0, pt0);
    if (is_jwk_block0(pt0)) {
        int slot = atomicAdd(n_hits, 1);
        if (slot < max_hits) {
            for (int i = 0; i < pwlen; ++i) hits[slot].cand[i] = (char)pw[i];
            hits[slot].cand[pwlen] = 0;
            for (int i = 0; i < 16; ++i) hits[slot].pt0[i] = pt0[i];
        }
    }
}

static bool b64_decode_prefix32(const char *b64, uint8_t salt[8], uint8_t ct0[16]) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    uint8_t raw[48];
    int oi = 0;
    for (int i = 0; b64[i] && oi < 32; i += 4) {
        int a=val(b64[i]), b=val(b64[i+1]), c=val(b64[i+2]), d=val(b64[i+3]);
        if (a<0 || b<0) return false;
        uint32_t v = (a<<18) | (b<<12) | ((c<0?0:c)<<6) | (d<0?0:d);
        raw[oi++] = (v>>16)&0xFF;
        if (c>=0 && oi<32) raw[oi++] = (v>>8)&0xFF;
        if (d>=0 && oi<32) raw[oi++] = v&0xFF;
    }
    if (oi < 32 || memcmp(raw, "Salted__", 8) != 0) return false;
    memcpy(salt, raw + 8, 8);
    memcpy(ct0, raw + 16, 16);
    return true;
}

static void get_target(const std::string &name, uint8_t salt[8], uint8_t ct0[16]) {
    const char *b64 = nullptr;
    if (name == "ar3") {
        b64 = "U2FsdGVkX18fDwMiir2vqpWNLgbPWRSfUTF46w0Bd8DI5e4m2pOdUXScDSuq4Epko3EM";
    } else if (name == "ar10") {
        b64 = "U2FsdGVkX18Q23DTuKvD6i+mZJDqV6Rfs/YxnMWM5xefkognUTD2bShulMMmbqlwyqNX";
    } else {
        // ar8 selftest vector
        b64 = "U2FsdGVkX1+rfFqk2IJuPSiO7GTCMKBt4XhvBnhHxZXFYOeGA0Bagrl4hbChsGPZ6O4f";
    }
    if (!b64_decode_prefix32(b64, salt, ct0)) {
        fprintf(stderr, "Bad b64 target %s\n", name.c_str()); exit(1);
    }
}

static int run_selftest() {
    uint8_t salt[8], ct0[16];
    get_target("ar8", salt, ct0);
    CHECK_CUDA(cudaMemcpyToSymbol(D_SALT, salt, 8));
    CHECK_CUDA(cudaMemcpyToSymbol(D_CT0, ct0, 16));

    std::vector<std::string> cands;
    for (int i = 0; i < 256; ++i) {
        if (i == 137) cands.push_back("RasputinWilhelmAlekhine");
        else if (i == 138) cands.push_back("rasputinwilhelmalekhine"); // case-sensitive negative!
        else cands.push_back("DecoyCandidate_" + std::to_string(i));
    }
    std::vector<uint8_t> flat;
    std::vector<int> offs, lens;
    for (auto &s : cands) {
        offs.push_back((int)flat.size());
        lens.push_back((int)s.size());
        flat.insert(flat.end(), s.begin(), s.end());
    }
    uint8_t *dFlat; int *dOff, *dLen, *dN; ArHit *dH;
    CHECK_CUDA(cudaMalloc(&dFlat, flat.size()));
    CHECK_CUDA(cudaMalloc(&dOff, offs.size()*sizeof(int)));
    CHECK_CUDA(cudaMalloc(&dLen, lens.size()*sizeof(int)));
    CHECK_CUDA(cudaMalloc(&dH, sizeof(ArHit)*16));
    CHECK_CUDA(cudaMalloc(&dN, sizeof(int)));
    CHECK_CUDA(cudaMemcpy(dFlat, flat.data(), flat.size(), cudaMemcpyHostToDevice));
    CHECK_CUDA(cudaMemcpy(dOff, offs.data(), offs.size()*sizeof(int), cudaMemcpyHostToDevice));
    CHECK_CUDA(cudaMemcpy(dLen, lens.data(), lens.size()*sizeof(int), cudaMemcpyHostToDevice));
    int zero = 0; CHECK_CUDA(cudaMemcpy(dN, &zero, sizeof(int), cudaMemcpyHostToDevice));

    kern_list<<<2, 128>>>(dFlat, dOff, dLen, 0, cands.size(), dH, dN, 16);
    CHECK_CUDA(cudaDeviceSynchronize());

    int nh = 0; ArHit h;
    CHECK_CUDA(cudaMemcpy(&nh, dN, sizeof(int), cudaMemcpyDeviceToHost));
    CHECK_CUDA(cudaMemcpy(&h, dH, sizeof(ArHit), cudaMemcpyDeviceToHost));
    cudaFree(dFlat); cudaFree(dOff); cudaFree(dLen); cudaFree(dH); cudaFree(dN);

    if (nh != 1 || std::string(h.cand) != "RasputinWilhelmAlekhine" || memcmp(h.pt0, "{\"kty\":\"RSA\",\"ex", 16) != 0) {
        fprintf(stderr, "ARWEAVE_TIAMAT_GPU SELFTEST FAILED: nh=%d cand=%s pt0=%.16s\n", nh, nh>0?h.cand:"", nh>0?(char*)h.pt0:"");
        return 1;
    }
    printf("ARWEAVE_TIAMAT_GPU SELFTEST OK (real PZL8 'RasputinWilhelmAlekhine' -> '%.16s', 0 FP on 255 decoys incl lowercase)\n", (char*)h.pt0);
    return 0;
}

int main(int argc, char **argv) {
    int gpu_id = 0, num_gpus = 1;
    std::string target = "ar3", mode = "list", list_file = "", slots_file = "";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--selftest") return run_selftest();
        else if (a == "--gpu" && i+1<argc) gpu_id = atoi(argv[++i]);
        else if (a == "--ngpu" && i+1<argc) num_gpus = atoi(argv[++i]);
        else if (a == "--target" && i+1<argc) target = argv[++i];
        else if (a == "--mode" && i+1<argc) mode = argv[++i];
        else if (a == "--list" && i+1<argc) list_file = argv[++i];
        else if (a == "--slots" && i+1<argc) slots_file = argv[++i];
    }
    CHECK_CUDA(cudaSetDevice(gpu_id));
    uint8_t salt[8], ct0[16];
    get_target(target, salt, ct0);
    CHECK_CUDA(cudaMemcpyToSymbol(D_SALT, salt, 8));
    CHECK_CUDA(cudaMemcpyToSymbol(D_CT0, ct0, 16));

    ArHit *dH; int *dN; int zero = 0;
    CHECK_CUDA(cudaMalloc(&dH, sizeof(ArHit)*64));
    CHECK_CUDA(cudaMalloc(&dN, sizeof(int)));
    CHECK_CUDA(cudaMemcpy(dN, &zero, sizeof(int), cudaMemcpyHostToDevice));

    if (mode == "list") {
        std::ifstream in(list_file);
        std::vector<uint8_t> flat;
        std::vector<int> offs, lens;
        std::string line;
        while (std::getline(in, line)) {
            while (!line.empty() && (line.back()=='\r' || line.back()=='\n')) line.pop_back();
            if (line.empty() || line.size() > 250) continue;
            if (target == "ar3") {
                for (char &ch : line) if (ch >= 'A' && ch <= 'Z') ch = ch - 'A' + 'a';
            }
            offs.push_back((int)flat.size());
            lens.push_back((int)line.size());
            flat.insert(flat.end(), line.begin(), line.end());
        }
        uint64_t total = offs.size();
        uint64_t chunk = (total + num_gpus - 1) / num_gpus;
        uint64_t start = chunk * gpu_id;
        uint64_t end = (start + chunk > total) ? total : (start + chunk);
        uint8_t *dFlat; int *dOff, *dLen;
        CHECK_CUDA(cudaMalloc(&dFlat, flat.size()));
        CHECK_CUDA(cudaMalloc(&dOff, offs.size()*sizeof(int)));
        CHECK_CUDA(cudaMalloc(&dLen, lens.size()*sizeof(int)));
        CHECK_CUDA(cudaMemcpy(dFlat, flat.data(), flat.size(), cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dOff, offs.data(), offs.size()*sizeof(int), cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dLen, lens.data(), lens.size()*sizeof(int), cudaMemcpyHostToDevice));
        uint64_t batch = 16384;
        for (uint64_t off = start; off < end; off += batch) {
            uint64_t cnt = (off + batch > end) ? (end - off) : batch;
            kern_list<<<(cnt+127)/128, 128>>>(dFlat, dOff, dLen, off, cnt, dH, dN, 64);
            CHECK_CUDA(cudaDeviceSynchronize());
        }
        cudaFree(dFlat); cudaFree(dOff); cudaFree(dLen);
        printf("[GPU %d] target=%s list done: %llu checks\n", gpu_id, target.c_str(), (unsigned long long)(end>start?end-start:0));
    } else if (mode == "slots") {
        // Plain text file: 8 lines, tab-separated tokens per slot (lowercased for ar3)
        std::ifstream in(slots_file);
        std::vector<std::vector<std::string>> slots(8);
        std::string line;
        int si = 0;
        while (si < 8 && std::getline(in, line)) {
            while (!line.empty() && (line.back()=='\r' || line.back()=='\n')) line.pop_back();
            std::stringstream ss(line);
            std::string tok;
            while (std::getline(ss, tok, '\t')) {
                if (tok.size() <= 8) {
                    if (target == "ar3") {
                        for (char &ch : tok) if (ch >= 'A' && ch <= 'Z') ch = ch - 'A' + 'a';
                    }
                    slots[si].push_back(tok);
                }
            }
            si++;
        }
        int max_per = 1;
        int scounts[8];
        uint64_t total = 1;
        for (int s = 0; s < 8; ++s) {
            scounts[s] = (int)slots[s].size();
            if (scounts[s] > max_per) max_per = scounts[s];
            total *= (uint64_t)scounts[s];
        }
        std::vector<uint8_t> swords(8 * max_per * 8, 0), slens(8 * max_per, 0);
        for (int s = 0; s < 8; ++s) {
            for (int j = 0; j < scounts[s]; ++j) {
                int idx = s * max_per + j;
                slens[idx] = (uint8_t)slots[s][j].size();
                memcpy(swords.data() + idx * 8, slots[s][j].data(), slens[idx]);
            }
        }
        uint64_t chunk = (total + num_gpus - 1) / num_gpus;
        uint64_t start = chunk * gpu_id;
        uint64_t end = (start + chunk > total) ? total : (start + chunk);
        uint8_t *dW, *dL; int *dC;
        CHECK_CUDA(cudaMalloc(&dW, swords.size()));
        CHECK_CUDA(cudaMalloc(&dL, slens.size()));
        CHECK_CUDA(cudaMalloc(&dC, 8*sizeof(int)));
        CHECK_CUDA(cudaMemcpy(dW, swords.data(), swords.size(), cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dL, slens.data(), slens.size(), cudaMemcpyHostToDevice));
        CHECK_CUDA(cudaMemcpy(dC, scounts, 8*sizeof(int), cudaMemcpyHostToDevice));
        uint64_t batch = 16384;
        for (uint64_t off = start; off < end; off += batch) {
            uint64_t cnt = (off + batch > end) ? (end - off) : batch;
            kern_slots8<<<(cnt+127)/128, 128>>>(dW, dL, dC, max_per, off, cnt, dH, dN, 64);
            CHECK_CUDA(cudaDeviceSynchronize());
        }
        cudaFree(dW); cudaFree(dL); cudaFree(dC);
        printf("[GPU %d] target=%s slots done: %llu checks\n", gpu_id, target.c_str(), (unsigned long long)(end>start?end-start:0));
    }

    int nh = 0; CHECK_CUDA(cudaMemcpy(&nh, dN, sizeof(int), cudaMemcpyDeviceToHost));
    if (nh > 0) {
        int show = nh > 64 ? 64 : nh;
        std::vector<ArHit> h(show);
        CHECK_CUDA(cudaMemcpy(h.data(), dH, sizeof(ArHit)*show, cudaMemcpyDeviceToHost));
        for (int i = 0; i < show; ++i) {
            printf("AR_TIAMAT_HIT target=%s cand=%s pt0=%.16s\n", target.c_str(), h[i].cand, (char*)h[i].pt0);
            fflush(stdout);
        }
    }
    cudaFree(dH); cudaFree(dN);
    return 0;
}
