# BLM Collage: Welcome to the Brave New World (0.201 BTC) - CUDA BIP-39 Engine

**Status:** LIVE (`0.201073 BTC` at [`1KfZGvwZxsvSmemoCmEV75uqcNzYBHjkHZ`](https://mempool.space/address/1KfZGvwZxsvSmemoCmEV75uqcNzYBHjkHZ))  
**Full Forensic Dossier:** [cryptocoder.org/blog/blm-and-open-crypto-puzzles](https://cryptocoder.org/blog/blm-and-open-crypto-puzzles/)

## Two-Stage Zero-Warp-Divergence GPU Engine (`blm_bip39_gpu.cu`)

Checks **all three May 10, 2020 Trezor-funded legacy `1...` addresses simultaneously**:
- `1KfZGvwZxsvSmemoCmEV75uqcNzYBHjkHZ` (primary escrow, `0.201 BTC`)
- `1Arzbmrwz1hkTwDtHqZoh4SkdA2MtJbego` (sibling 1, `-28m`, `0.2 BTC`)
- `1PrHYe3sL6hLmScuAKhCmn7vQ88kceyHoM` (sibling 2, `-19m`, `0.112 BTC`)

**Pipeline design:**
1. **Stage 1 (Checksum Compaction):** Evaluates the 4-bit SHA-256 BIP-39 checksum on GPU and compacts only valid 12-word mnemonics (`1/16` pass rate), eliminating warp divergence before expensive PBKDF2 work.
2. **Stage 2 (PBKDF2 + BIP-32 + secp256k1 + HASH160):** Runs 2,048-iteration `PBKDF2-HMAC-SHA512` and checks both compressed and uncompressed P2PKH across 26 derivation paths (`m/44'/0'/0'/0/{0..20}`, `m/44'/0'/9'/0/0`, `m/44'/0'/10'/0/0`, `m/0'/0/0`, `m/0/0`, and `m/44'/0'/0'/1/0`).

## Audited Campaign Totals

- **5.10 billion certified checksum-valid BIP-39 seeds** (**81.5 billion permutations**) swept across all three sibling wallets on 8x RTX 4090.

## Build & Run

```bash
make ARCH=sm_89
./blm_bip39_gpu --selftest --dict ../../shared/bip39_english.txt

# Example constrained subset sweep with pinned slots and required words:
./blm_bip39_gpu \
  --dict ../../shared/bip39_english.txt \
  --pins "0:subject,2:tower" \
  --must "black,world" \
  --pool "word1,word2,word3,..."
```
