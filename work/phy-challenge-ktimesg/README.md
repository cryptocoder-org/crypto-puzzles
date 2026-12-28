# kTimesG's Phy Challenge (0.008 BTC) - Public Forensic Audit & Claim Verification

**Status:** LIVE OPEN (`800,000 sats` / `0.008 BTC` at [`bc1qrpn28qa82uyjg37dvsz3w7wpm3kpdea957nm9p`](https://mempool.space/address/bc1qrpn28qa82uyjg37dvsz3w7wpm3kpdea957nm9p))  
**Source Thread:** [Bitcointalk Topic #5584952 (Phy Challenge)](https://bitcointalk.org/index.php?topic=5584952.0) (136 posts audited through December 27, 2026)

## Scope Note

In line with our policy on active unsolved bounties (see [`../arweave-puzzle-11/`](../arweave-puzzle-11/)), this folder publishes **only independently verifiable, primary-source measurements, chronological author statements, and a Verified vs. Debunked audit of public forum claims**. Active unpublished decoding hypotheses, private search sweeps, and custom transcriptions remain confidential while the bounty is live.

---

## Verified Public Baseline

- **Escrow address:** `bc1qrpn28qa82uyjg37dvsz3w7wpm3kpdea957nm9p` (funded June 21, 2026; `800,000 sats`, unspent as of December 28, 2026).
- **Compressed public key (BIP-137 recovered):** `02425afdd1716149faf414b6fdb96d5e7afc8ce42496042f4df559c80a7c6650eb`.
- **Signed message digest (`z`):** Bitcoin Signed Message double-SHA256 of the exact 959-byte OP text (no trailing newline) equals `0xbc4fda25213e0528c531760d82529fd2ac59570ee028f9909f1c83915e481d3f`.
- **Signature fields (`v=39`, corrected with leading `J`):**
  - `r = 0x4775bc7c8b5905e441664185f426656bbc8e05c0e780e02f1f9b3c940d06b2f8`
  - `s = 0x00000000000000000000000000000000000000000000005b890b292ba1abd9b1` (71-bit / 9 significant bytes)
- **Exact `s` algebraic decode:** Bit-reversing the 72-bit big-endian `s` tail and applying bitwise NOT (`~bitrev_72(s)`) yields the exact 9-byte ASCII postfix formula `rd*z+k/n%` (representing ECDSA `s = (r*d + z) / k mod n`).
- **PNG container integrity (`UrS0Mq.png`):** `2048x2048` RGBA, `1,687,922` bytes, SHA-256 `baf3ed80ffd8d2a1c17cdc8e212910abffdda4ede0b5900d542f587ef346cdc9`. Contains only standard `IHDR`, `IDAT`, and `IEND` chunks, zero trailing data, zero non-zero RGB values at `alpha == 0`, zero non-gray pixels outside the central coin + drop shadow, and balanced opaque grayscale LSBs (`0.4993`).
- **Public mirror law (`huanca2` #136):** Across the 256 Apple Color Emojis arranged on two 128-slot spiral arms (`k = 0..127`), all 124 regular mirror pairs satisfy `idx(127 - k) = 2047 - bitrev11(idx(k))` in Unicode 17.0 `fully-qualified` order, with 4 non-conforming object pairs (`❓/🧮`, `🔑/🔓`, `⚠️/🪙`, `🧩/💡`).

---

## Author Statements Index (`kTimesG`, Posts #1 to #132)

Raw HTML inspection across the Bitcointalk thread confirms **zero hidden font colors, invisible spans, or hidden links** in any `kTimesG` post (including #88).

| Post | Date (UTC) | Key Author Statement / Context |
|---|---|---|
| #1 | 2026-06-05 | Whitepaper parody ("phylo-based proof-of-equivalence", "no loose ends, no hashing"), Base64 BIP-137 signature (edited Jul 29 to restore missing leading `J`), and `UrS0Mq.png`. |
| #5 | 2026-06-21 | Prize funded (`0.008 BTC`); symmetric PGP message (`password's already mentioned` -> decrypts to `.\n`). |
| #7 | 2026-06-29 | Confirms PGP decryption is the puzzle hint, not the missing Base64 character. |
| #16 | 2026-07-23 | "the hints are already inside-out, and everyone seems to be stuck at the ASCII 8 cat incident" (ASCII 8 = Backspace). |
| #19 | 2026-07-29 | Restores leading `J`; rules out cat-path and Pollard's Kangaroo theories ("My cat is not part of this puzzle... no idea where it was ever hinted anything about using Kangaroo"). |
| #22 | 2026-08-13 | Confirms funded target address because the BIP-137 signature verifies. |
| (mod-removed) | ~2026-08-17 | Preserved in #28 and confirmed by `kTimesG` in #29: replied `🔀🔄` to `aakhey` asking about the 9-byte `s`. |
| #29 | 2026-08-22 | Credits `SecretAdmirere` with ~97% recoloring; notes "a much easier and precise normalization than grayscale-to-tone exists, if some overall observations are made." |
| #35 | 2026-08-28 | Extra LF in OP code block is not a clue; "everything required to solve is in the first post". |
| #43 | 2026-09-05 | Meta-clue `gvonys fhelucrM kbZ` (reverse + ROT13 -> `Mox Zephyrus flabit`, "Soon the West wind will blow"). |
| #51 | 2026-09-06 | "There's no 'useless' information added into the puzzle." |
| #64 | 2026-09-07 | Skin-tone clarification: changing skin tones to default yellow preserves the answer "Only if you already know that the image was redrawn and requires to test the skin-tone to fix the image." |
| #83 | 2026-09-15 | Replying to `KarTonP` #74 ("This phrase provides two clues right away" on `gvonys fhelucrM kbZ`): "The third one helps as well... The smart approach can find the correct solution in 4 milliseconds." |
| #88 | 2026-09-23 | Plain-text post: `This is a hint.` (no hidden HTML). |
| #96 | 2026-10-07 | `So what does everyone think about the cracking face emoji?` (Warning: "cracking face" was added in Unicode / Emoji 18.0 in Sep 2026, shifting indices away from Unicode 17.0). |
| #107 | 2026-11-18 | "Looks like actual progress has been made recently... everything is very logical and self-contained. Though one needs to 🤔 out of the 📦." |
| #124 | 2026-12-15 | Reacting to Mitokashi #123: "Pretty close until the LLM seems to have chewed some magic mushrooms... Hopefully whoever solves this manages to explain it in a few simple steps". |
| #130 | 2026-12-20 | Replied to `Ezkurdim` #129 ("64 Klein-4 squares") with animated GIF `awC5jm.gif` + `⁉️`. |
| #132 | 2026-12-20 | Rules out equinox/solstice dates as recovery steps: "Everything required to solve the puzzle and move the funds is in the first post. Hints are optional, not recovery steps. I think you guys are at around 70%. I'm still amazed on how no one noticed the obvious weird thing in the picture." |

---

## Community Theories: Verified vs. Debunked Audit

| Forum Claim / Post | Verdict | Reproducible Verification |
|---|---|---|
| `~bitrev_72(s) == b"rd*z+k/n%"` | **VERIFIED** | Checked in `verify_phy_public.py`. Matches exact ECDSA postfix relation. |
| `NotATether` #18 / `detechs` #39: 9 `s`-bytes select 9 emojis yielding `H.x = 031dffd7ff...` for an 80-bit Kangaroo search | **DEBUNKED** | Reproduced how GPT-5.6 generated `H.x`: indexing the 9 decimal `s`-bytes (`91, 137, 11, 41, 43, 161, 171, 217, 177`) into interleaved emojis and concatenating all UTF-32 codepoint low bytes (including skin-tone modifiers `fc/fd/fe/ff`, ZWJ `0d`, gender `40`, and `FE0F` `0f`) accidentally totaled 32 bytes. `s` is already fully accounted for by `rd*z+k/n%`, and `kTimesG` #19 explicitly rejected Kangaroo. |
| `aakhey` #114: `s bytes mod 8 == [3,1,3,1,3,1,3,1,1]` links to missing letters of `gvonys fhelucrM kbZ` | **DEBUNKED (EXPLAINED)** | Pure arithmetic consequence of `b"rd*z+k/n%"` alternating ASCII lowercase letters (`011xxxxx` -> `~bitrev_8` mod 8 = `1`) and arithmetic operators `* + / %` (`001xxxxx` -> `~bitrev_8` mod 8 = `3`). Verified in `verify_phy_public.py`. |
| `AFTB` #21: "8 emojis are mirrored" | **CORRECTED** | `UrS0Mq.png` contains **14** standard Unicode 15.1 `facing right` (`ZWJ + ➡️`) emojis. Zero emojis are manually horizontally flipped or rotated against Apple Color Emoji `sbix` strikes. |
| `brokebitcoiner` #27: "22 spirals of 12 emojis" | **DEBUNKED** | `22 * 12 = 264 != 256`. Exact spiral fit is 2 arms x 128 emojis (`r(k) = 50.11 + 75.479 * sqrt(k + 0.5)`, `dtheta = -49.7400 deg`, `RMS = 0.295 px`), visually forming 14 clockwise-curving spokes. |
| `whanau` #26 / `detechs` #84: "34 Bitcoin coin rim ticks align with emojis" | **DEBUNKED** | Circular Rayleigh test on `34 * theta` across all 256 emoji angles yields `nR^2 = 0.054` (`p = 0.948`), indistinguishable from uniform random placement. |
| `ch1p13` #99: "`💁` person tipping hand sits outside the main ring opposite a missing/covered emoji" | **DEBUNKED** | `💁` sits at `r = 858.28 px` vs predicted `857.77 px` (`0.51 px` residual, directly on the spiral), and its 180-degree opposite (`🦸‍♂️`) is present and unobstructed. |
| `uhdqad` #131: equinox / solstice posting dates are puzzle inputs | **DEBUNKED** | Directly ruled out by `kTimesG` #132 ("Everything required to solve the puzzle and move the funds is in the first post. Hints are optional, not recovery steps."). |
| `huanca2` #136: `idx(127-k) = 2047 - bitrev11(idx(k))` on 124/124 regular pairs; no offset `-64..+2048` fits the 4 object pairs | **VERIFIED** (minor label typo corrected) | Confirmed `124/124` exact on Unicode 17.0 `fq[0..2047]`, and verified in `verify_phy_public.py` that no single offset in `-64..+2048` satisfies all 4 object pairs (`🧩/💡` gets `0` hits across 11/12-bit plain, inverted, and constant-sum tests; note #136 mis-labeled `⚠️/🪙` and `🧩/💡` as `⚠️/💡`). |
| `SecretAdmirere` #118 public CSV (`Final_Emoji_Identified.csv`) | **PARTIAL (248/256 exact)** | Auditing against Unicode 17.0 `fully-qualified` + `~bitrev11` confirms 248/256 exact codepoint sequences, with 2 genuine glyph/tone mismatches and 6 `FE0F` variation-selector mismatches. |

---

## Reproduce Locally (Zero Dependencies)

```bash
python3 verify_phy_public.py
python3 verify_phy_public.py --check-escrow
python3 verify_phy_public.py --png /path/to/UrS0Mq.png
```
