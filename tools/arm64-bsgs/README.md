# arm64-bsgs: Native Multi-Threaded secp256k1 BSGS for Apple Silicon

A single-file, MIT-licensed, multi-threaded C11 Baby-Step Giant-Step (BSGS) solver for `secp256k1` tuned for Apple Silicon (`ARM64` `MUL`/`UMULH` + unified memory) and portable 64-bit POSIX CPUs.

Maintained by **[cryptocoder](https://cryptocoder.org)** | Zero OpenSSL dependency (self-contained C99 SHA-256; links only `libsecp256k1` + `pthreads`).

## Capabilities

1. **Signed Interval BSGS (`--mode interval`)**: Searches `d = k_0 + x (mod n)` over `x in [-W, +W]` using x-only negation symmetry and 1,024-point Montgomery batch inversion.
2. **Strided BSGS (`--mode stride`)**: Searches `d = k_0 + x * S (mod n)` over `x in [-W, +W]` for any non-zero 256-bit hex or decimal stride `S`.
3. **Exact 280-bit Split-Position Base58Check WIF BSGS (`--mode wif`)**: Recovers compressed mainnet Bitcoin WIFs (`52` characters) with arbitrary unknown `?` positions:
   - Automatically restricts position `0` to `{'K', 'L'}` (29x faster than scanning all 58 symbols).
   - Handles trailing checksum/low-weight slots (`45..51`, weight `< 2^40`) via exact carry bounds `kappa in [0, kappa_max]` (`<= 4`) instead of bloating the baby table or colliding quotients.
   - Precomputes per-slot digit tables so both the outer and inner WIF loops perform **zero** scalar multiplications.
4. **Hardened against common BSGS bugs**:
   - Unlimited collision probing (`ht_probe_all`): never silently drops colliding 64-bit tags.
   - Lock-free dynamic shard growth: immune to infinite-loop deadlocks under skewed key distributions.
   - Canonical `mod SECP_N` input reduction on `--base` and `--stride`, strict CLI validation, configurable `--max-ram-mb` guard, and durable `fsync()` mode-`0600` key saving via `--out`.
   - Every candidate is independently re-verified via `libsecp256k1` before acceptance.

## Build & Certify

On macOS (Apple Silicon):

```bash
brew install secp256k1
make
./arm64-bsgs --selftest
./arm64-bsgs --bench
```

On Linux (`aarch64` or `x86_64`):

```bash
sudo apt-get install libsecp256k1-dev
make CC=gcc
./arm64-bsgs --selftest
```

## Usage Examples

```bash
# Signed interval search (+/- 2^36 = 137.4B keys around base)
./arm64-bsgs --mode interval \
  --pubkey <66_hex_compressed_pubkey> \
  --base 0x123456789abcdef0 \
  --width 68719476736 \
  --out ./match.txt

# Strided search (step = 0x10000 = 65536, fixed low 16 bits)
./arm64-bsgs --mode stride \
  --pubkey <66_hex_compressed_pubkey> \
  --base <hex_or_dec_scalar> \
  --stride 0x10000 \
  --width 1073741824

# Split-position compressed WIF recovery (any '?' positions)
./arm64-bsgs --mode wif \
  --pubkey <66_hex_compressed_pubkey> \
  --template "KwDiBf89Qg?bjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU7Eps???Kc"
```

## Verified Apple M5 Benchmarks (10 Cores, Worst-Case Full Sweeps)

Measured end-to-end on a 10-core Apple M5 (`clang -O3 -mcpu=native`), including `malloc`/`calloc`, baby-table generation, 64-way sharding, and full worst-case giant-step sweeps (no early exit):

| Workload | Search Space | Actual EC Ops | Wall Time | Raw EC Throughput | Peak RAM | BSGS Interval Coverage |
|---|---|---:|---:|---:|---:|---:|
| Interval `+/- 2^40` | `2.20T` keys | `2,097,154` | `0.060s` | `34.77 M EC-ops/s` | `48.0 MiB` | `36.46 T eff-keys/s` |
| Interval `+/- 2^44` | `35.18T` keys | `8,388,610` | `0.194s` | `43.27 M EC-ops/s` | `192.0 MiB` | `181.47 T eff-keys/s` |
| Interval `+/- 2^48` | `562.95T` keys | `33,554,434` | `0.696s` | **`48.20 M EC-ops/s`** | `768.0 MiB` | `808.8 T eff-keys/s` |
| Interval `+/- 2^50` | `2.25Q` keys | `67,108,866` | `1.700s` | `39.48 M EC-ops/s` | `1,536.0 MiB` | `1,324.6 T eff-keys/s` |
| WIF 6 body slots | `58^6 = 38.1B` | `585,336` | `0.027s` | `21.35 M EC-ops/s` | `11.0 MiB` | `1.41 T eff-WIFs/s` |
| WIF 7 body slots (`--max-ram-mb 64`) | `58^7 = 2.21T` | `22,828,104` | `0.755s` | `30.24 M EC-ops/s` | `11.0 MiB` | `2.92 T eff-WIFs/s` |
| WIF 8 body slots | `58^8 = 128.1T` | `33,949,488` | `1.363s` | `24.90 M EC-ops/s` | `684.7 MiB` | `93.98 T eff-WIFs/s` |

## Understanding the Benchmark Metrics

BSGS requires an **exposed public key** (it does not apply to unrevealed P2PKH/P2WPKH address hashes). Because BSGS achieves an `O(sqrt(N))` time-memory tradeoff:

- **Primary hardware metric**: **raw `M EC-ops/sec`** (actual elliptic-curve point additions/sec measured end-to-end across allocation, baby generation, sharding, and giant probing).
- **Interval coverage metric**: **`effective keys/sec` (`2W / wall_time`)**, which scales with `sqrt(W)` for a fixed hardware rate. Do not confuse BSGS interval coverage with raw key-testing throughput.
- **Memory ceiling**: Past roughly `+/- 2^52` to `2^54`, hash-table RAM becomes the bottleneck and memoryless Pollard's Kangaroo on GPUs takes over.

## License

MIT. See repository [`LICENSE`](../../LICENSE).
