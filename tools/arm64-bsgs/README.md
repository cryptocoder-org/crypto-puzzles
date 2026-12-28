# arm64-bsgs: Native Multi-Threaded secp256k1 BSGS for Apple Silicon

A single-file, MIT-licensed, multi-threaded C11 (with GCC/Clang `__uint128_t`) Baby-Step Giant-Step (BSGS) solver for `secp256k1`, tuned for Apple Silicon (`ARM64`) and portable 64-bit POSIX CPUs.

Maintained by **[cryptocoder](https://cryptocoder.org)** | Zero OpenSSL dependency (self-contained C99 SHA-256; links only `libsecp256k1` + `pthreads`).

## Capabilities

1. **Signed Interval BSGS (`--mode interval`)**: Searches `d = k_0 + x (mod n)` over `x in [-W, +W]` using x-only negation symmetry and 1,024-lane Montgomery batch inversion.
2. **Strided BSGS (`--mode stride`)**: Searches `d = k_0 + x * S (mod n)` over `x in [-W, +W]` for any non-zero arbitrary-length `0x` hex or decimal stride `S`.
3. **Exact 264-bit Split-Position Base58Check WIF BSGS (`--mode wif`)**: Recovers compressed mainnet Bitcoin WIFs (`52` characters, held in 320-bit integers) with arbitrary unknown `?` positions:
   - Automatically restricts position `0` to `{'K', 'L'}` (cutting candidate space 29x, a ~5.4x balanced BSGS reduction and up to 15x on odd-slot splits).
   - Handles trailing checksum/low-weight slots (`45..51`, weight `< 2^40`) via exact carry bounds `kappa in [0, kappa_max]` (`<= 4`) instead of bloating the baby table or colliding quotients.
   - Precomputes per-slot digit tables (`<= 27.2 KiB` active per worker phase) so both the outer and inner WIF worker loops perform **zero** scalar multiplications.
4. **Hardened against common BSGS bugs**:
   - Unlimited collision probing (`ht_probe_all`): never silently drops colliding 64-bit tags.
   - Thread-partitioned 2x dynamic shard growth (respecting `--max-ram-mb`): immune to infinite-loop deadlocks under skewed key distributions.
   - Canonical `mod SECP_N` input reduction on `--base` and `--stride`, unambiguous 64-digit decimal vs `0x` arbitrary-length hex parsing, strict cross-mode CLI validation, and durable `fsync()` mode-`0600` key saving via `--out`.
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
  --base <0x_hex_or_dec_scalar> \
  --stride 0x10000 \
  --width 1073741824

# Split-position compressed WIF recovery (any '?' positions)
./arm64-bsgs --mode wif \
  --pubkey <66_hex_compressed_pubkey> \
  --template "KwDiBf89Qg?bjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU7Eps???Kc"
```

## Verified Apple M5 Benchmarks (Worst-Case Full Sweeps)

Measured end-to-end on an **Apple M5 (10 cores: 4P + 6E), 16 GiB unified memory, macOS 26.6.2, Apple Clang 17.0.0 (`-O3 -mcpu=native`)**, including `malloc`/`calloc`, baby-table generation, 64-way sharding, and full worst-case giant-step sweeps (zero early exit). Peak RAM accounts for `baby_flat` (16 B/entry) plus power-of-2 sharded hash tables (32 B/entry at 0.50 load factor) during Phase 2 before `baby_flat` is freed; worker contexts/buffers add ~3-4 MiB across 10 threads.

| Workload | Search Space | Actual EC Ops | Wall Time | Raw EC Rate | Peak Table RAM | Interval Coverage |
|---|---|---:|---:|---:|---:|---:|
| Interval `+/- 2^40` (`--bench`) | `2.20T` keys | `2,097,153` | `0.052s` | `40.19 M ops/s` | `48.0 MiB` | `42.14 T/s` |
| Interval `+/- 2^44` (`--bench`) | `35.18T` keys | `8,388,609` | `0.202s` | `41.60 M ops/s` | `192.0 MiB` | `174.48 T/s` |
| Interval `+/- 2^48` | `562.95T` keys | `33,554,433` | `0.701s` | **`47.88 M ops/s`** | `768.0 MiB` | `803.1 T/s` |
| Interval `+/- 2^50` | `2.25Q` keys | `67,108,865` | `1.666s` | `40.29 M ops/s` | `1,536.0 MiB` | `1.35 Q/s` |
| Interval `+/- 2^52` | `9.01Q` keys | `134,217,729` | `3.775s` | `35.55 M ops/s` | `3,072.0 MiB` | `2.39 Q/s` |
| WIF 6 body slots (`--bench`) | `58^6 = 38.1B` | `585,336` | `0.026s` | `22.85 M ops/s` | `11.0 MiB` | `1.47 T/s` |
| WIF 7 body slots (`--bench`, default) | `58^7 = 2.21T` | `11,706,720` | `0.644s` | `18.19 M ops/s` | `684.7 MiB` | `3.43 T/s` |
| WIF 7 body slots (`--max-ram-mb 64`) | `58^7 = 2.21T` | `22,828,104` | `0.796s` | `28.66 M ops/s` | `11.0 MiB` | `2.77 T/s` |
| WIF 8 body slots | `58^8 = 128.1T` | `33,949,488` | `1.342s` | `25.29 M ops/s` | `684.7 MiB` | `95.4 T/s` |

## Understanding the Benchmark Metrics

BSGS requires an **exposed public key** (such as legacy P2PK, Taproot P2TR `bc1p...`, or any spent address; it does not apply to unspent P2PKH/P2WPKH address hashes). Because BSGS achieves an `O(sqrt(N))` time-memory tradeoff:

- **Primary hardware metric**: **raw `M EC-ops/sec`** (actual elliptic-curve point additions/sec measured end-to-end across allocation, baby generation, sharding, and giant probing).
- **Interval coverage metric**: **`effective keys/sec` (`2W / wall_time`)**, which scales with `sqrt(W)` for a fixed hardware rate. Do not confuse BSGS interval coverage with raw brute-force throughput.
- **Memory scaling**: At `m = sqrt(W)`, table memory grows as `O(sqrt(W))` (3.0 GiB at `+/- 2^52`). You can trade a smaller baby table for more giant steps via `--max-ram-mb`, or switch to low-memory Pollard's Kangaroo on GPUs for wider ranges (`> 2^54`).

## License

MIT. See repository [`LICENSE`](../../LICENSE).
