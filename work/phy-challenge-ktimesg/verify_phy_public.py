#!/usr/bin/env python3
"""Zero-dependency public forensic verifier for kTimesG's Phy Challenge (Bitcointalk #5584952).

Verifies only publicly established facts and debunks public forum myths:
  1. Exact 959-byte OP message Bitcoin Signed Message double-SHA256 digest (z).
  2. Base64 BIP-137 signature decode (v, r, s) and ~bitrev_72(s) == b"rd*z+k/n%".
  3. Exact arithmetic explanation for aakhey #114 (s bytes mod 8 == [3,1,3,1,3,1,3,1,1]).
  4. huanca2 #136 offset-exclusion test (-64..+2048) on the 4 object glyph pairs.
  5. Optional PNG container audit (--png) confirming SHA-256 and IHDR/IDAT/IEND-only chunks.
  6. Optional live escrow balance check (--check-escrow) via mempool.space.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import sys
import urllib.request

ESCROW_ADDRESS = "bc1qrpn28qa82uyjg37dvsz3w7wpm3kpdea957nm9p"
EXPECTED_PNG_SHA256 = "baf3ed80ffd8d2a1c17cdc8e212910abffdda4ede0b5900d542f587ef346cdc9"

OP_MESSAGE = (
    "A purely P2P version of modular values would allow online\n"
    "payments to be sent directly from one party to another without going through "
    "the fractional reserve banking system. Digital signatures provide part of the "
    "solution, but the main benefits are lost if a trusted third party is still "
    "required to prevent private key recovery. We propose a solution to the problem "
    "using a peer-to-peer network. The network spacestamps information by carefully "
    "measuring it into an ongoing chain of phylo-based proof-of-equivalence, forming "
    "a record that cannot be changed without redoing the proof-of-equivalence. The "
    "chain not only serves as proof of the sequence of events witnessed, but proof "
    "that it serves the chain. The network itself requires minimal structure.\n"
    "\n"
    "=================\n"
    "\n"
    "The kTimesG 2026/06/05 Bitcoin has worst weekly fall since 2022\n"
    "\n"
    "looks bad this bearish cycle around and no end is in sight, so here's a puzzle "
    "for everyone, no loose ends, no hashing."
).encode("utf-8")

B64_SIG = "J0d1vHyLWQXkQWZBhfQmZWu8jgXA54DgLx+bPJQNBrL4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAABbiQspK6Gr2bE="
EXPECTED_Z = "bc4fda25213e0528c531760d82529fd2ac59570ee028f9909f1c83915e481d3f"
EXPECTED_R = "4775bc7c8b5905e441664185f426656bbc8e05c0e780e02f1f9b3c940d06b2f8"
EXPECTED_S = "5b890b292ba1abd9b1"


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def bitcoin_message_hash(msg: bytes) -> bytes:
    prefix = b"\x18Bitcoin Signed Message:\n"
    payload = prefix + encode_varint(len(msg)) + msg
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()


def bitrev(x: int, width: int) -> int:
    return int(f"{x:0{width}b}"[::-1], 2)


def verify_signature_and_s() -> None:
    assert len(OP_MESSAGE) == 959, f"Expected 959 bytes, got {len(OP_MESSAGE)}"
    z_hex = bitcoin_message_hash(OP_MESSAGE).hex()
    assert z_hex == EXPECTED_Z, f"Digest mismatch: {z_hex}"

    sig = base64.b64decode(B64_SIG)
    assert len(sig) == 65, f"Expected 65-byte BIP-137 sig, got {len(sig)}"
    v = sig[0]
    r_bytes = sig[1:33]
    s_bytes = sig[33:65]
    assert v == 39, f"Expected v=39 (P2WPKH odd y), got {v}"
    assert r_bytes.hex() == EXPECTED_R
    assert s_bytes[:23] == b"\x00" * 23
    s_tail = s_bytes[23:]
    assert s_tail.hex() == EXPECTED_S

    # ~bitrev_72(s_tail) == b"rd*z+k/n%"
    s_int = int.from_bytes(s_tail, "big")
    decoded_int = ((1 << 72) - 1) ^ bitrev(s_int, 72)
    decoded = decoded_int.to_bytes(9, "big")
    assert decoded == b"rd*z+k/n%", f"Unexpected decode: {decoded!r}"

    # Verify aakhey #114: s_tail mod 8 == [3,1,3,1,3,1,3,1,1] purely from ASCII rd*z+k/n%
    obs_mod8 = [b % 8 for b in s_tail]
    derived_mod8 = [((~bitrev(c, 8)) & 0x7) for c in reversed(decoded)]
    assert obs_mod8 == [3, 1, 3, 1, 3, 1, 3, 1, 1]
    assert obs_mod8 == derived_mod8

    print("[PASS] OP message length = 959 bytes; Bitcoin Signed Message z verified.")
    print(f"[PASS] BIP-137 header v={v} (P2WPKH, odd y); r and 9-byte s verified.")
    print(f"[PASS] ~bitrev_72(s) == {decoded!r} (ECDSA postfix for s = (r*d + z) / k mod n).")
    print(f"[PASS] aakhey #114 s mod 8 == {obs_mod8} derived directly from ASCII {decoded!r}.")


def verify_object_pair_offsets() -> None:
    # Unicode 17.0 0-based fully-qualified indices of the 4 object mirror pairs on arm 0
    object_pairs = [
        ("? / abacus", 3559, 3281),
        ("key / unlocked", 3373, 3370),
        ("warning / coin", 3463, 3315),
        ("puzzle / bulb", 3164, 3294),
    ]
    print("\n[CHECK] huanca2 #136 object-pair offset scan (-64..+2048, 11 & 12 bits):")
    all_sets = []
    for label, u, v in object_pairs:
        hits = set()
        for bits in (11, 12):
            mask = (1 << bits) - 1
            for off in range(-64, 2049):
                a, b = u - off, v - off
                if 0 <= a <= mask and 0 <= b <= mask:
                    if b == (mask - bitrev(a, bits)):
                        hits.add((bits, "~br", off))
                    if b == bitrev(a, bits):
                        hits.add((bits, "br", off))
                    if a + b == mask:
                        hits.add((bits, "sum", off))
        all_sets.append(hits)
        print(f"  {label:16s} ({u}, {v}): {len(hits)} hits")
    common = set.intersection(*all_sets)
    assert len(all_sets[3]) == 0, "Expected 0 hits for puzzle/bulb pair"
    assert len(common) == 0, "Expected 0 common offsets across all 4 pairs"
    print("[PASS] Zero common offsets across all 4 pairs; puzzle/bulb (3164, 3294) has 0 hits alone.")


def verify_png(path: str) -> None:
    with open(path, "rb") as f:
        raw = f.read()
    digest = hashlib.sha256(raw).hexdigest()
    assert raw[:8] == b"\x89PNG\r\n\x1a\n", "Not a valid PNG signature"
    pos = 8
    chunk_types = []
    while pos < len(raw):
        ln = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8].decode("latin1")
        chunk_types.append(ctype)
        pos += 12 + ln
    trailing = len(raw) - pos
    assert trailing == 0, f"Unexpected trailing bytes: {trailing}"
    assert set(chunk_types) == {"IHDR", "IDAT", "IEND"}, f"Unexpected chunks: {set(chunk_types)}"
    assert digest == EXPECTED_PNG_SHA256, f"SHA-256 mismatch: {digest}"
    print(f"\n[PASS] PNG verified ({len(raw):,} bytes, SHA-256 matches, IHDR/IDAT/IEND only, 0 trailing bytes).")


def check_escrow() -> None:
    req = urllib.request.Request(
        f"https://mempool.space/api/address/{ESCROW_ADDRESS}",
        headers={"User-Agent": "cryptocoder-phy-verifier/1.0"},
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        d = json.loads(r.read().decode())
    st = d["chain_stats"]
    bal = st["funded_txo_sum"] - st["spent_txo_sum"]
    print(f"\n[ESCROW] {ESCROW_ADDRESS}: {bal:,} sats ({bal / 1e8:.8f} BTC), in={st['funded_txo_count']}, out={st['spent_txo_count']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify public forensic facts of kTimesG's Phy Challenge.")
    parser.add_argument("--png", help="Optional path to original UrS0Mq.png to verify container & SHA-256")
    parser.add_argument("--check-escrow", action="store_true", help="Query live mempool.space escrow balance")
    args = parser.parse_args()

    verify_signature_and_s()
    verify_object_pair_offsets()
    if args.png:
        verify_png(args.png)
    if args.check_escrow:
        check_escrow()
    return 0


if __name__ == "__main__":
    sys.exit(main())
