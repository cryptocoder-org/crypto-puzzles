# Arweave Puzzles #3 (1,000 AR) & #10 (500 AR) - Tiamat CryptoJS CUDA Engine

**Status:** LIVE (`1,000.2 AR` on #3, `500 AR` on #10)  
**Full Dossiers:**
- [Arweave Puzzle #3 Forensic Dossier](https://cryptocoder.org/blog/arweave-puzzle-3-forensic-dossier/)
- [Arweave Puzzle #10 Forensic Dossier](https://cryptocoder.org/blog/arweave-puzzle-10-forensic-dossier/)

## Cryptographic Pipeline (`arweave_tiamat_gpu.cu`)

Tiamat's early Arweave Puzzle Weave series uses a subtle non-standard CryptoJS pipeline:
1. `SHA-512` iterated **11,513 times** -> 128-character lowercase hex passphrase.
2. `EvpKDF` with `MD5` (**10,000 iterations**) deriving a 128-byte key + 16-byte IV.
3. **Non-standard Rijndael** (`Nk = 32`, `Nr = 38`, matching the classic CryptoJS issue #293 bug where oversized keys expand past standard AES-256 `Nk=8, Nr=14`) in CBC mode checking Block 0 for Arweave JWK plaintext markers (`{"kty":"RSA"...`).

The CUDA kernel implements this exact quirk natively and self-certifies against the real solved **Arweave Puzzle #8** ciphertext via `--selftest`.

## Audited Campaign Totals

- **Puzzle #3 (`wHP6OPG5GMF5dedo_CD8AAy6x8La-gfI5b5pk65Tx_0`):** **32.05M** certified CUDA checks (`705.6k/s` on 8x RTX 4090), plus a 19,461-message pre-May-28 Discord audit ruling out `weve`/`a16z` and forensic recovery of the erased tree under Slot 8's 58 dots.
- **Puzzle #10 (`bkjJGw3NLxs8OAyRxgTL-QFpiB3lBJqZ76kDhWdB-Rs`):** **490.5k** certified checks across Block 0 #28, 21 English/French Genesis 28 Bibles, Darth Sidious silhouette readings, and Shanghai Globe keys.

## Build & Run

```bash
make ARCH=sm_89
./arweave_tiamat_gpu --selftest

# Wordlist sweep against Puzzle #3 or #10:
./arweave_tiamat_gpu --target ar3 --mode list --list candidates.txt
./arweave_tiamat_gpu --target ar10 --mode list --list candidates.txt

# 8-slot Cartesian product sweep (8 tab-separated lines):
./arweave_tiamat_gpu --target ar3 --mode slots --slots slots.txt
```
