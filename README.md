# Open Crypto Puzzles Collection & CUDA Research Workbench

The complete structured catalog of **70 tracked on-chain crypto puzzles** across Bitcoin, Ethereum, Arweave, and Litecoin, paired with our own audited **`work/`** folder containing certified CUDA GPU engines, zero-dependency Python verifiers, and primary-source forensic dossiers.

Maintained by **[cryptocoder](https://cryptocoder.org)** | [Interactive Directory](https://cryptocoder.org/puzzles/directory/) | [Full Blog & Writeups](https://cryptocoder.org/blog/) | [RSS](https://cryptocoder.org/rss.xml) | [LLMs.txt](https://cryptocoder.org/llms.txt)

---

## Repository Layout

```text
crypto-puzzles/
├── catalog/
│   ├── INDEX.md                      # Full 70-puzzle directory (30 Live Open, 23 Solved, 17 Watch/Dead-End)
│   └── puzzles.json                  # Machine-readable JSON dataset for agents and scripts
├── shared/
│   ├── crypto_common.cuh             # Shared CUDA crypto primitives (SHA-256/512, MD5, RIPEMD-160, AES-256, PBKDF2, secp256k1)
│   └── bip39_english.txt             # Standard 2048-word BIP-39 English wordlist
├── scripts/
│   └── check_escrows.py              # Zero-dependency live on-chain balance checker (BTC / ETH / LTC / AR)
├── tools/
│   └── arm64-bsgs/                   # Native Apple Silicon (ARM64) secp256k1 BSGS + split-pos WIF solver (MIT)
└── work/                             # Our own research, verified solves, and certified CUDA GPU engines
    ├── arweave-puzzle-9/             # SOLVED: exact secp256k1 verifier + 4 unpublished draft wallets + evidence plates
    ├── arweave-puzzle-3-and-10/      # LIVE 1,000 AR + 500 AR: Tiamat CryptoJS CUDA engine (32.05M + 490.5k sweeps)
    ├── arweave-puzzle-11/            # LIVE 1.0 ETH: reproducible PNG/chunk/alpha forensic audit (public measurements only)
    ├── gsmg-1.256-btc/               # LIVE 1.256 BTC: zero-blind-spot multi-target EvpKDF AES-256-CBC CUDA engine
    ├── path-to-greatness-ltc/        # SOLVED DEC 2026: PKCS7 8x0x08 AES-256-CBC CUDA engine (627.9B checks) + sweep receipt
    ├── phy-challenge-ktimesg/        # LIVE 0.008 BTC: public BIP-137 / PNG / 136-post claim audit (public facts only)
    ├── blm-0.2-btc/                  # LIVE 0.201 BTC: 2-stage zero-warp-divergence BIP-39 12-word CUDA engine
    ├── guntis-10-eth-metamask/       # SOLVED DEC 2026: on-chain sweep receipt and Wayback metadata post-mortem
    └── sweeper-defense/              # Bitcoin #71 & Ethereum private-mempool claiming playbook
```

---

## Our Active & Solved Research Bench (`work/`)

| Folder | Puzzle | Status | CUDA / Verifier | Full Writeup |
|---|---|---|---|---|
| [`work/arweave-puzzle-9/`](./work/arweave-puzzle-9/) | Arweave Puzzle #9 (100 DAI) | **SOLVED** | Pure-Python `verify_puzzle9.py` (all 5 wallets) | [Read Walkthrough](https://cryptocoder.org/blog/solving-arweave-puzzle-9/) |
| [`work/gsmg-1.256-btc/`](./work/gsmg-1.256-btc/) | GSMG.io Matrix Puzzle | **LIVE 1.256 BTC** | `gsmg_zero_blindspot_gpu.cu` (`--selftest`) | [Read Dossier](https://cryptocoder.org/blog/gsmg-io-bitcoin-puzzle-forensic-dossier/) |
| [`work/blm-0.2-btc/`](./work/blm-0.2-btc/) | BLM: Brave New World | **LIVE 0.201 BTC** | `blm_bip39_gpu.cu` (`--selftest`) | [Read Dossier](https://cryptocoder.org/blog/blm-and-open-crypto-puzzles/) |
| [`work/path-to-greatness-ltc/`](./work/path-to-greatness-ltc/) | Path to Greatness | **SOLVED DEC 2026** | `p2g_aes_gpu.cu` (`--selftest`) + sweep receipt | [Read Dossier](https://cryptocoder.org/blog/path-to-greatness-litecoin-puzzle-dossier/) |
| [`work/arweave-puzzle-3-and-10/`](./work/arweave-puzzle-3-and-10/) | Arweave #3 & #10 | **LIVE 1,000 + 500 AR** | `arweave_tiamat_gpu.cu` (`--selftest`) | [AR #3](https://cryptocoder.org/blog/arweave-puzzle-3-forensic-dossier/) / [AR #10](https://cryptocoder.org/blog/arweave-puzzle-10-forensic-dossier/) |
| [`work/arweave-puzzle-11/`](./work/arweave-puzzle-11/) | Arweave Puzzle #11 | **LIVE 1.0 ETH** | `verify_png_forensics.py` (public metrics only) | [Read Dossier](https://cryptocoder.org/blog/arweave-puzzle-11-forensic-dossier/) |
| [`work/phy-challenge-ktimesg/`](./work/phy-challenge-ktimesg/) | kTimesG: Phy Challenge | **LIVE 0.008 BTC** | `verify_phy_public.py` (public claims & BIP-137 audit) | [Public Audit](./work/phy-challenge-ktimesg/) |
| [`work/guntis-10-eth-metamask/`](./work/guntis-10-eth-metamask/) | Guntis Vitolins 10 ETH | **SOLVED DEC 2026** | On-chain sweep receipt & escrow lesson | [Read Post-Mortem](https://cryptocoder.org/blog/guntis-vitolins-10-eth-challenge-solved/) |
| [`work/sweeper-defense/`](./work/sweeper-defense/) | Mempool Sweeper Defense | **GUIDE (BTC #71)** | Private relay & claiming checklist | [Read Defense Guide](https://cryptocoder.org/blog/mempool-sweeper-bots-bitcoin-puzzle-defense/) |

---

## Quickstart

### 1. Check Live Escrow Balances Before Spending GPU Time
Always verify a bounty is still funded on-chain before starting a run (this exact check caught Guntis Vitolins' 10 ETH wallet draining four days earlier):

```bash
python3 scripts/check_escrows.py
python3 scripts/check_escrows.py --all-open
```

### 2. Reproduce Arweave Puzzle #9 Locally (Zero Dependencies)
```bash
python3 work/arweave-puzzle-9/verify_puzzle9.py
```

### 3. Build & Certify All Four CUDA Engines on an NVIDIA GPU
Every CUDA engine ships with a mandatory `--selftest` canary gate that verifies end-to-end cryptographic correctness on the live GPU against known solved vectors before running a single candidate:

```bash
# Default targets Ada Lovelace / RTX 4090 (sm_89).
# Override ARCH=sm_86 for RTX 3090 / A100-class or ARCH=sm_90 for H100.
make all ARCH=sm_89
make selftest ARCH=sm_89
```

### 4. Build & Certify the Native Apple Silicon (ARM64) `secp256k1` BSGS Engine
When a puzzle exposes its public key, run our zero-OpenSSL ARM64 Baby-Step Giant-Step + split-position WIF solver locally (46.6 M EC-ops/sec 3-trial median on idle Apple M5, `+/- 2^44` in 0.18s, `+/- 2^48` in 0.88s, 8-slot WIFs in 1.47s; 5.4x to 15.4x faster cold-to-cold than native `keyhunt` legacy on the same M5):

```bash
make selftest-arm64
./bin/arm64-bsgs --bench
```

See [`tools/arm64-bsgs/README.md`](./tools/arm64-bsgs/README.md) for interval, stride, and Base58Check WIF recovery examples.

Need on-demand 1x to 8x RTX 4090 rigs for short CUDA bursts? See our practical guide: [Spinning Up On-Demand GPUs Inside AI Agent Sessions with the Vast.ai Python SDK](https://cryptocoder.org/blog/on-demand-gpus-in-ai-agent-sessions-vastai/).

---

## Credits & Evidence Policy

- Community puzzle catalog entries in [`catalog/`](./catalog/) cross-reference [`floflo777/open-crypto-puzzles`](https://github.com/floflo777/open-crypto-puzzles), Bitcointalk, Reddit, and primary on-chain explorers, alongside our own audited verification work in [`work/`](./work/).
- **Strict verification standard:** Reproducible cryptographic proofs and raw pixel/chain measurements are separated explicitly from speculation. On active unsolved bounties (such as Arweave Puzzle #11), only verified public measurements and open-source tools are published here.
- **License:** MIT (see [`LICENSE`](./LICENSE)). Contact & corrections: `hello@cryptocoder.org`.
