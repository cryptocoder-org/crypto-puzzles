#!/usr/bin/env python3
"""Reproducible PNG container & pixel forensics verifier for Arweave Puzzle #11 (1.0 ETH).

Verifies ONLY published primary-source measurements (SHA-256 digest, PNG chunk structure,
dimensions, color mode, and alpha-channel histogram). Contains no unpublished hypotheses.

Full forensic dossier:
https://cryptocoder.org/blog/arweave-puzzle-11-forensic-dossier/
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
import zlib
from collections import Counter

DEFAULT_PNG = os.path.join(os.path.dirname(__file__), "images", "pzl11_original.png")
PNG_SIG = b"\x89PNG\r\n\x1a\n"


def parse_chunks(raw: bytes) -> list[tuple[str, int, bool]]:
    if not raw.startswith(PNG_SIG):
        raise ValueError("Invalid PNG signature")
    pos = 8
    chunks: list[tuple[str, int, bool]] = []
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8].decode("ascii", errors="replace")
        data = raw[pos + 8 : pos + 8 + length]
        crc_file = struct.unpack(">I", raw[pos + 8 + length : pos + 12 + length])[0]
        crc_calc = zlib.crc32(raw[pos + 4 : pos + 8 + length]) & 0xFFFFFFFF
        chunks.append((ctype, length, crc_file == crc_calc))
        pos += 12 + length
        if ctype == "IEND":
            break
    trailing = len(raw) - pos
    return chunks, trailing


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_PNG
    with open(path, "rb") as f:
        raw = f.read()

    sha256 = hashlib.sha256(raw).hexdigest()
    chunks, trailing = parse_chunks(raw)
    print(f"File     : {os.path.basename(path)}")
    print(f"Size     : {len(raw):,} bytes")
    print(f"SHA-256  : {sha256}")
    print(f"Trailing : {trailing} bytes after IEND")
    print("Chunks   :")
    for ctype, length, crc_ok in chunks:
        print(f"  - {ctype:4s}  {length:>9,} bytes  CRC={'OK' if crc_ok else 'BAD'}")

    try:
        from PIL import Image

        with Image.open(path) as im:
            print(f"\nImage    : {im.size[0]}x{im.size[1]}, mode={im.mode}")
            if "A" in im.getbands():
                alpha = im.getchannel("A").tobytes()
                opaque = alpha.count(255)
                partial = len(alpha) - opaque
                top_alpha = Counter(alpha).most_common(6)
                print(f"Alpha    : {opaque:,} fully opaque (255), {partial:,} alpha < 255")
                print(f"Top A    : {top_alpha}")
    except ImportError:
        print("\nInstall Pillow (`pip install pillow`) to run the pixel/alpha histogram pass.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
