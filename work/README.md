# Our Crypto Puzzle Research Workbench (`work/`)

This directory holds our own original CUDA GPU engines, standalone Python verifiers, audited sweep ledgers, and forensic evidence for the puzzles we have solved or actively researched on **[cryptocoder.org](https://cryptocoder.org)**.

## Engineering Rules Every Harness Follows

1. **Pre-flight live escrow check:** Always run `python3 scripts/check_escrows.py` before renting GPUs.
2. **Canary-first certification (`--selftest`):** Every CUDA binary validates itself on live GPU silicon against real solved puzzle vectors (Phase 2 GSMG `causality`, Arweave Puzzle #8, FIPS 197 AES-256-CBC, known BIP-39 test vectors) before running a single real candidate.
3. **Zero-blind-spot checking:** Where puzzle formats have historical ambiguity (compressed vs. uncompressed pubkeys, multiple BIP-32 paths, EvpKDF MD5 vs. SHA-256 vs. PBKDF2, split-key arithmetic), the GPU checks all plausible variants simultaneously rather than silently missing a hit.
4. **Honest negative accounting:** Tested spaces are logged cleanly so future researchers do not re-burn compute on dead hypotheses.

## Building Individual Engines

You can build all four engines from the repo root with `make all`, or build any individual puzzle folder directly:

```bash
cd work/gsmg-1.256-btc && make && ./gsmg_gpu --selftest
cd work/path-to-greatness-ltc && make && ./p2g_aes_gpu --selftest
cd work/blm-0.2-btc && make && ./blm_bip39_gpu --selftest --dict ../../shared/bip39_english.txt
cd work/arweave-puzzle-3-and-10 && make && ./arweave_tiamat_gpu --selftest
```

## Full Narrative Dossiers

- [The Missing Solution to Arweave Puzzle #9](https://cryptocoder.org/blog/solving-arweave-puzzle-9/)
- [GSMG.io 1.256 BTC Forensic Dossier](https://cryptocoder.org/blog/gsmg-io-bitcoin-puzzle-forensic-dossier/)
- [BLM 0.2 BTC Collage Forensic Dossier](https://cryptocoder.org/blog/blm-and-open-crypto-puzzles/)
- [Path to Greatness 3.026 LTC Dossier](https://cryptocoder.org/blog/path-to-greatness-litecoin-puzzle-dossier/)
- [Arweave Puzzle #3 (1,000 AR) Dossier](https://cryptocoder.org/blog/arweave-puzzle-3-forensic-dossier/)
- [Arweave Puzzle #10 (500 AR) Dossier](https://cryptocoder.org/blog/arweave-puzzle-10-forensic-dossier/)
- [Arweave Puzzle #11 (1.0 ETH) Forensic Dossier](https://cryptocoder.org/blog/arweave-puzzle-11-forensic-dossier/)
- [kTimesG's Phy Challenge (0.008 BTC) Public Forensic Audit](./phy-challenge-ktimesg/)
- [Guntis Vitolins 10 ETH Solved Post-Mortem](https://cryptocoder.org/blog/guntis-vitolins-10-eth-challenge-solved/)
- [How Mempool Sweeper Bots Steal Crypto Puzzles (and How to Claim Safely)](https://cryptocoder.org/blog/mempool-sweeper-bots-bitcoin-puzzle-defense/)
