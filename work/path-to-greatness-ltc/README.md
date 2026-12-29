# Path to Greatness (3.026 LTC) - Ultra-Fast CUDA AES-256-CBC Sweeper

**Status:** **SOLVED / CLAIMED DEC 28, 2026** (`0.00000000 LTC` remaining at [`LUtL7qnm3gzxKjHcfVLSjydqhhinTVmTmS`](https://litecoinspace.org/address/LUtL7qnm3gzxKjHcfVLSjydqhhinTVmTmS); all `3.02608794 LTC` swept in Litecoin block `3,237,688` at `2026-12-28 06:32:44 UTC`, TX [`5cd40c1c...48297a`](https://litecoinspace.org/tx/5cd40c1cd776ab84aadd922d5339c73a22af7efd649c7174824f0d838e48297a) -> `ltc1qk6wymddha3pqk4e0fsgl5n379n9wqe6qw8r2am`, uncompressed pubkey `04372d0c...`; winning answers still unpublished)  
**Full Forensic Dossier & Sweep Analysis:** [cryptocoder.org/blog/path-to-greatness-litecoin-puzzle-dossier](https://cryptocoder.org/blog/path-to-greatness-litecoin-puzzle-dossier/)

## Cryptographic Oracle (`p2g_aes_gpu.cu`)

Each of the four segments encrypts an 8-byte plaintext under raw `AES-256-CBC` with published 16-byte ciphertext and 16-byte IV, creating a single-block **PKCS#7 `8 x 0x08`** padding oracle (false-positive rate `2^-64` per key).

Three dedicated GPU kernels are included:
1. **`kern_cartesian`:** Arbitrary `left_list x right_list` 32-byte key Cartesian sweep for Segments 1-4.
2. **`kern_seg3_alpha8`:** Exhaustive 8-character alphabet prefix (`alpha^8`) combined with a list of 24-character ship strings for Segment 3.
3. **`kern_seg1_melody8`:** Unconstrained 8-pitch-class mapping over the 15-note opening melody (`[0,1,2,0,1,3,4,5,6,5,7,0,1,2,0]`) plus 1 inserted character across positions `0..15` for Segment 1.

## Audited Campaign Totals

- **627.9 billion certified AES-256-CBC checks** across Segments 1-4 on multi-GPU RTX 4090 bursts + local Apple Silicon Seg 2 strike.
- Documented Unity torch km proof, *Black Sails* / Starz clues, `(0,0)` scroll overlay, Stanza 2 comma discovery, and December 28, 2026 on-chain sweep forensics.

## Build & Run

```bash
make ARCH=sm_89
./p2g_aes_gpu --selftest

# Example Segment 3 sweep using included sample ship strings:
./p2g_aes_gpu --seg 3 --mode seg3-alpha8 --right sample_seg3_ships.txt --alpha 0123456789
```
