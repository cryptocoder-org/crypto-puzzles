#!/usr/bin/env python3
"""Pre-flight on-chain escrow balance checker for cryptocoder-org/crypto-puzzles.

Always run this before renting GPUs on any puzzle! Checks live balances for Bitcoin,
Litecoin, Ethereum, and Arweave escrows from catalog/puzzles.json using public endpoints
with zero external dependencies (Python 3.8+ stdlib only).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request

CATALOG_PATH = os.path.join(os.path.dirname(__file__), "..", "catalog", "puzzles.json")
UA = "cryptocoder-escrow-checker/1.0"


def _get_json(url: str, data: bytes | None = None) -> dict:
    req = urllib.request.Request(
        url,
        data=data,
        headers={"User-Agent": UA, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


def check_utxo(base_url: str, address: str, unit: str) -> str:
    d = _get_json(f"{base_url}/api/address/{address}")
    st = d.get("chain_stats", {})
    sats = st.get("funded_txo_sum", 0) - st.get("spent_txo_sum", 0)
    return f"{sats / 1e8:.8f} {unit}"


def check_eth(address: str) -> str:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [address, "latest"]}
    ).encode()
    d = _get_json("https://ethereum-rpc.publicnode.com", data=payload)
    wei = int(d["result"], 16)
    return f"{wei / 1e18:.6f} ETH"


def check_arweave(address: str) -> str:
    req = urllib.request.Request(
        f"https://arweave.net/wallet/{address}/balance",
        headers={"User-Agent": UA},
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        winston = int(r.read().decode().strip())
    return f"{winston / 1e12:.4f} AR"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live on-chain escrow balances before GPU runs.")
    parser.add_argument("--all-open", action="store_true", help="Check all 21 open puzzles instead of worked-on bench")
    args = parser.parse_args()

    with open(CATALOG_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    targets = [
        p
        for p in data["puzzles"]
        if p["status"] == "open" and p.get("escrow") and (args.all_open or p.get("workedOn"))
    ]

    print(f"Checking {len(targets)} live escrow addresses...\n")
    for p in targets:
        chain = p["chain"].lower()
        addr = p["escrow"]
        try:
            if chain == "bitcoin":
                bal = check_utxo("https://mempool.space", addr, "BTC")
            elif chain == "litecoin":
                bal = check_utxo("https://litecoinspace.org", addr, "LTC")
            elif chain == "ethereum":
                bal = check_eth(addr)
            elif chain == "arweave":
                bal = check_arweave(addr)
            else:
                bal = "(unsupported chain)"
        except Exception as e:
            bal = f"ERROR: {e}"
        print(f"  [{chain:8s}] {p['title'][:42]:42s} | {addr[:18]:18s}... | {bal}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
