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

## Verified Apple M5 Benchmarks (Idle Machine, 3-Trial Medians)

Measured end-to-end on an idle **Apple M5 (10 cores: 4P + 6E), 16 GiB unified memory, macOS 26.6.2, Apple Clang 17.0.0 (`-O3 -mcpu=native`)**, including `malloc`/`calloc`, baby-table generation, 64-way sharding, and full worst-case giant-step sweeps (zero early exit). Peak OS RSS measured via `/usr/bin/time -l` matches internal table accounting (`baby_flat` 16 B/entry + 64 shards at ~0.50 load factor 32 B/entry) within ~4-7 MiB.

| Workload | Search Space | Actual EC Ops | Median Time (3 runs) | Raw EC Rate | OS Peak RSS | Interval Coverage |
|---|---|---:|---:|---:|---:|---:|
| Interval `+/- 2^40` | `2.20T` keys | `2,097,153` | `0.056s` (`0.054-0.059s`) | `37.34 M ops/s` | `51.6 MiB` | `39.3 T/s` |
| Interval `+/- 2^44` | `35.18T` keys | `8,388,609` | `0.180s` (`0.178-0.185s`) | **`46.60 M ops/s`** | `195.9 MiB` | `195.5 T/s` |
| Interval `+/- 2^48` | `562.95T` keys | `33,554,433` | `0.875s` (`0.781-1.044s`) | `38.33 M ops/s` | `772.6 MiB` | `643.4 T/s` |
| Interval `+/- 2^50` | `2.25Q` keys | `67,108,865` | `1.713s` (`1.709-1.977s`) | `39.17 M ops/s` | `1,540.3 MiB` | `1.31 Q/s` |
| Interval `+/- 2^52` | `9.01Q` keys | `134,217,729` | `3.463s` (`3.456-4.057s`) | `38.76 M ops/s` | `3,076.3 MiB` | `2.60 Q/s` |
| WIF 6 body slots | `58^6 = 38.1B` | `585,336` | `0.033s` (`0.031-0.033s`) | `17.79 M ops/s` | `15.0 MiB` | `1.15 T/s` |
| WIF 7 body slots (default) | `58^7 = 2.21T` | `11,706,720` | `0.621s` (`0.614-0.714s`) | `18.87 M ops/s` | `691.1 MiB` | `3.56 T/s` |
| WIF 7 body slots (`--max-ram-mb 64`) | `58^7 = 2.21T` | `22,828,104` | `0.827s` (`0.804-0.934s`) | `27.62 M ops/s` | `16.9 MiB` | `2.67 T/s` |
| WIF 8 body slots | `58^8 = 128.1T` | `33,949,488` | `1.470s` (`1.448-1.515s`) | `23.09 M ops/s` | `691.5 MiB` | `87.1 T/s` |

### Same-Machine M5 Baseline vs. `albertobsd/keyhunt`

`albertobsd/keyhunt`'s default `secp256k1` target hardcodes x86-64 intrinsics (`_addcarry_u64`/`_umul128`, `-mssse3`, `sha256_sse`/`ripemd160_sse`) and does not compile on ARM64; only its `legacy` (`libgmp`) target compiles natively on macOS ARM64 (after wrapping `#include <linux/random.h>` in `#ifdef __linux__` in `gmp256k1/Random.cpp`). Measured on the exact same idle M5 (10 threads, sequential worst-case sweep, same target pubkey):

| Exact Range Size | `arm64-bsgs` (Cold) | `keyhunt` legacy (Cold) | `keyhunt` (`-S` Warm Cache) | Speedup (Cold / Warm) |
|---|---:|---:|---:|---:|
| `2^41` (`2.20T`) | `0.056s` (`51.6 MiB`) | *Rejected (`range is small`)* | *Rejected* | N/A |
| `2^45` (`35.18T`) | **`0.180s`** (`195.9 MiB`) | `2.771s` (`-k 1`, `23.7 MiB`) | `2.062s` (`-k 1`) | **15.4x** / **11.5x** |
| `2^49` (`562.95T`) | **`0.875s`** (`772.6 MiB`) | `4.763s` (`-k 4`, `72.3 MiB`) | `2.089s` (`-k 4`) | **5.4x** / **2.4x** |
| `2^51` (`2.25Q`) | **`1.713s`** (`1,540 MiB`) | `12.162s` (`-k 4`, `72.2 MiB`) | *-* | **7.1x** cold |
| `2^53` (`9.01Q`) | **`3.463s`** (`3,076 MiB`) | `18.872s` (`-k 16`, `258 MiB`) | `9.320s` (`-k 16`) | **5.4x** / **2.7x** |

`keyhunt` wins decisively on memory footprint (using 8x to 21x less RAM via 3-tier Bloom filters) and supports multi-pubkey lists and disk-cached tables; `arm64-bsgs` wins on raw ARM64 wall-clock speed (5.4x to 15.4x cold, 2.4x to 11.5x warm) and adds small ranges (`< 2^44`), arbitrary strided BSGS, and split-position WIF recovery.

## Understanding the Benchmark Metrics

BSGS requires an **exposed public key** (such as legacy P2PK, Taproot P2TR `bc1p...`, or any spent address; it does not apply to unspent P2PKH/P2WPKH address hashes). Because BSGS achieves an `O(sqrt(N))` time-memory tradeoff:

- **Primary hardware metric**: **raw `M EC-ops/sec`** (actual elliptic-curve point additions/sec measured end-to-end across allocation, baby generation, sharding, and giant probing).
- **Interval coverage metric**: **`effective keys/sec` (`2W / wall_time`)**, which scales with `sqrt(W)` for a fixed hardware rate. Do not confuse BSGS interval coverage with raw brute-force throughput.
- **Memory scaling**: At `m = sqrt(W)`, table memory grows as `O(sqrt(W))` (3.0 GiB at `+/- 2^52`). You can trade a smaller baby table for more giant steps via `--max-ram-mb`, or switch to low-memory Pollard's Kangaroo on GPUs for wider ranges (`> 2^54`).

## License

MIT. See repository [`LICENSE`](../../LICENSE).
