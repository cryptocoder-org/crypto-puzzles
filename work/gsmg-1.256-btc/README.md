# GSMG.io 1.256 BTC Puzzle - Zero-Blind-Spot CUDA Engine

**Status:** LIVE (`1.2563 BTC` at [`1GSMG1JC9wtdSwfwApgj2xcmJPAwx7prBe`](https://mempool.space/address/1GSMG1JC9wtdSwfwApgj2xcmJPAwx7prBe))  
**Full Forensic Dossier:** [cryptocoder.org/blog/gsmg-io-bitcoin-puzzle-forensic-dossier](https://cryptocoder.org/blog/gsmg-io-bitcoin-puzzle-forensic-dossier/)

![GSMG.io Stage Chain](./images/stages-chain.svg)

## What `gsmg_zero_blindspot_gpu.cu` Checks

Instead of assuming a single OpenSSL KDF or private-key format, our CUDA engine sweeps all plausible interpretations simultaneously:

- **`--selftest`:** Certifies live on GPU against the real Phase 2 AES blob (`sha256("causality")`), real planted GSMG addresses (`causality`, `Neo` raw, `Neo` bit-reversed), a synthetic 64-byte split-key (`k1 + k2 mod N`, `pad = 16`) blob, and a synthetic OpenSSL 1.1.1 `-pbkdf2` (`iter = 10000`) blob.
- **`--mode brainwallet`:** Sweeps wordlists against all 7 GSMG target addresses across 6 key constructions (`sha256(X)`, bit-reversed, byte-reversed, `sha256("gsmg.io/" + h.hex())`, `sha256(h.hex())`, and raw left-padded / bit-reversed `<= 32B`).
- **`--mode aes-locks`:** Sweeps both 80-byte OpenSSL locks (`SAL_SMALL` and `P322`) under `EVP-SHA256`, `EVP-MD5`, and optional `--pbkdf2` (`iter = 10000`), checking both `sha256(X).hex()` and raw `X`, with zero-blind-spot detection (`pad_len >= 6`, `>= 85%` printable ASCII, plus unary and split-key `k1+k2`, `k1-k2`, `k2-k1`, `k1^k2` P2PKH checks).

## Audited Campaign Totals

- **55.7M+ certified GPU/CPU sweeps** (`54.13M` GPU + `1.6M` Architect transcript sweeps).
- Audited all 34 creator hints and debunked the `res60` `12x5` lag=5 anomaly under proper multiple-testing controls.

## Build & Run

```bash
make ARCH=sm_89
./gsmg_gpu --selftest

# Brainwallet sweep across all 7 targets & 6 constructions:
./gsmg_gpu --mode brainwallet --wordlist candidates.txt

# Both 80-byte AES-256-CBC locks (add --pbkdf2 to include 10,000-iter PBKDF2):
./gsmg_gpu --mode aes-locks --wordlist candidates.txt
```
