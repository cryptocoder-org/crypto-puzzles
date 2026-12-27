#!/usr/bin/env python3
"""Standalone zero-dependency verifier for Arweave Puzzle #9 (100 DAI) and all four
December 29, 2019 unpublished draft wallets.

Uses pure-Python secp256k1 point multiplication and Keccak-256 (Ethereum original
Keccak padding 0x01, NOT NIST SHA3-256 0x06) so it runs with Python 3.8+ stdlib only.

Full writeup & live browser verifier:
https://cryptocoder.org/blog/solving-arweave-puzzle-9/
"""

from __future__ import annotations

import argparse
import sys

# --- Pure-Python secp256k1 ---
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * pow(2 * y1, -1, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _scalar_mul(k: int, pt: tuple[int, int] = (_GX, _GY)) -> tuple[int, int]:
    if not (1 <= k < _N):
        raise ValueError("Private key scalar out of secp256k1 range")
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    assert result is not None
    return result


# --- Pure-Python Keccak-256 (Ethereum padding 0x01) ---
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_MASK64 = (1 << 64) - 1


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            state[i] ^= d[i % 5]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y])
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136  # (1600 - 512) / 8
    padded = bytearray(data)
    padded.append(0x01)
    while (len(padded) % rate) != (rate - 1):
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8 : i * 8 + 8], "little")
        _keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def to_eip55(addr_lower_no_prefix: str) -> str:
    h = keccak256(addr_lower_no_prefix.encode("ascii")).hex()
    chars = [
        c.upper() if int(h[i], 16) >= 8 else c
        for i, c in enumerate(addr_lower_no_prefix)
    ]
    return "0x" + "".join(chars)


def derive_wallet(priv_hex: str) -> tuple[str, str]:
    k = int(priv_hex, 16)
    x, y = _scalar_mul(k)
    pub_uncompressed = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    pub_compressed = (b"\x02" if (y % 2 == 0) else b"\x03") + x.to_bytes(32, "big")
    addr_raw = keccak256(pub_uncompressed)[-20:].hex()
    return "0x" + pub_compressed.hex(), to_eip55(addr_raw)


WALLETS = [
    (
        "Arweave Puzzle #9 (100 DAI Prize)",
        "54e99" * 12 + "1984",
        "0x6f85D220C70abB69a1205B96b566c1eD5d9c3831",
        "0x02f1100d322a28855e242c57d4481192396ac2b50926568e4e12f3a6f2a44e34c9",
    ),
    (
        "Draft 4 (Gas Funder, Dec 29, 2019 08:12:11 UTC)",
        ("54e99" * 13)[:64],
        "0xe19CEcD83B7a483DE41511055Dbc1d60C44E04AF",
        None,
    ),
    (
        "Draft 3 (Dec 29, 2019 08:03:39 UTC)",
        ("7713f" * 13)[:64],
        "0xBe7567918a67E4b9474af90b1811D0C01d7B2f24",
        None,
    ),
    (
        "Draft 2 (Dec 29, 2019 07:58:15 UTC)",
        ("55f83" * 13)[:64],
        "0x5A570e3D7D72F38F1BEb93fEDbb973C1c7a90Be8",
        None,
    ),
    (
        "Draft 1 (4-hex ASCII 'wo'*16, drained in 20s)",
        "776f" * 16,
        "0xD2163a83c25B3be0018B91761E034d0367773565",
        None,
    ),
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Arweave Puzzle #9 and Dec 29, 2019 draft wallets.")
    parser.add_argument("--chunk", help="Custom 5-hex rainbow branch chunk (e.g. 54e99)")
    parser.add_argument("--suffix", default="1984", help="4-hex suffix (default: 1984)")
    args = parser.parse_args()

    if args.chunk:
        priv = (args.chunk.lower() * 12 + args.suffix.lower())[:64]
        pub, addr = derive_wallet(priv)
        print(f"Private key : 0x{priv}")
        print(f"Compressed  : {pub}")
        print(f"ETH Address : {addr}")
        return 0

    all_ok = True
    for label, priv, expected_addr, expected_pub in WALLETS:
        pub, addr = derive_wallet(priv)
        addr_ok = addr.lower() == expected_addr.lower()
        pub_ok = (expected_pub is None) or (pub.lower() == expected_pub.lower())
        status = "PASS" if (addr_ok and pub_ok) else "FAIL"
        if not (addr_ok and pub_ok):
            all_ok = False
        print(f"[{status}] {label}")
        print(f"       priv : 0x{priv}")
        print(f"       pub  : {pub}")
        print(f"       addr : {addr}")

    # Verify exact linear offset between Draft 4 and Puzzle #9
    offset = int(("54e99" * 13)[:64], 16) - int("54e99" * 12 + "1984", 16)
    offset_ok = offset == 0x3B65 == 15205
    print(f"\n[{'PASS' if offset_ok else 'FAIL'}] Linear offset Draft 4 - Puzzle #9 = 0x{offset:x} ({offset:,})")
    return 0 if (all_ok and offset_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
