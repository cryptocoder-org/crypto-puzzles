# Path to Greatness (3.026 LTC) - Ultra-Fast CUDA AES-256-CBC Sweeper

**Status:** LIVE (`3.0261 LTC` at [`LUtL7qnm3gzxKjHcfVLSjydqhhinTVmTmS`](https://litecoinspace.org/address/LUtL7qnm3gzxKjHcfVLSjydqhhinTVmTmS))  
**Full Forensic Dossier:** [cryptocoder.org/blog/path-to-greatness-litecoin-puzzle-dossier](https://cryptocoder.org/blog/path-to-greatness-litecoin-puzzle-dossier/)

## Cryptographic Oracle (`p2g_aes_gpu.cu`)

Each of the four segments encrypts an 8-byte plaintext under raw `AES-256-CBC` with published 16-byte ciphertext and 16-byte IV, creating a single-block **PKCS#7 `8 x 0x08`** padding oracle (false-positive rate `2^-64` per key).

Three dedicated GPU kernels are included:
1. **`kern_cartesian`:** Arbitrary `left_list x right_list` 32-byte key Cartesian sweep for Segments 1-4.
2. **`kern_seg3_alpha8`:** Exhaustive 8-character alphabet prefix (`alpha^8`) combined with a list of 24-character ship strings for Segment 3.
3. **`kern_seg1_melody8`:** Unconstrained 8-pitch-class mapping over the 15-note opening melody (`[0,1,2,0,1,3,4,5,6,5,7,0,1,2,0]`) plus 1 inserted character across positions `0..15` for Segment 1.

## Audited Campaign Totals

- **625.0 billion certified AES-256-CBC checks** across Segments 1-4 on multi-GPU RTX 4090 bursts.
- Documented Unity torch km proof, *Black Sails* / Starz clues, `(0,0)` scroll overlay, and Stanza 2 comma discovery.

## Build & Run

```bash
make ARCH=sm_89
./p2g_aes_gpu --selftest

# Example Segment 3 sweep using included sample ship strings:
./p2g_aes_gpu --seg 3 --mode seg3-alpha8 --right sample_seg3_ships.txt --alpha 0123456789
```
