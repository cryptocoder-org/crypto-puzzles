# Arweave Puzzle #9 (100 DAI) - Complete Verified Solution

**Status:** SOLVED (verified private key + four unpublished Dec 29, 2019 draft wallets recovered)  
**Full Walkthrough & Interactive Browser Verifier:** [cryptocoder.org/blog/solving-arweave-puzzle-9](https://cryptocoder.org/blog/solving-arweave-puzzle-9/)

![Annotated Solution to Arweave Puzzle #9](./images/pzl9_annotated_solution.png)

## 4-Step Visual Key Reconstruction

1. **Order the five parrots in rainbow order (ROYGB):** Red, Orange, Yellow, Green, Blue.
2. **Count twigs/segments on each parrot's branch** -> `5, 4, 14, 9, 9`.
3. **Convert to lowercase hex:** `5, 4, e, 9, 9` -> 5-hex repeating seed **`54e99`**.
4. **Repeat 12 times (60 hex chars) and append the book year `1984`** (from George Orwell's opening sentence printed on the puzzle):

```text
Private Key : 0x54e9954e9954e9954e9954e9954e9954e9954e9954e9954e9954e9954e991984
Compressed  : 0x02f1100d322a28855e242c57d4481192396ac2b50926568e4e12f3a6f2a44e34c9
ETH Address : 0x6f85D220C70abB69a1205B96b566c1eD5d9c3831
```

## Five Verified December 29, 2019 Wallets

| Wallet | Pattern | Ethereum Address | Notes |
|---|---|---|---|
| **Puzzle #9 (100 DAI)** | `"54e99" * 12 + "1984"` | `0x6f85D220C70abB69a1205B96b566c1eD5d9c3831` | Published prize wallet (swept Jun 8, 2020) |
| **Draft 4 (Gas Funder)** | `("54e99" * 13)[:64]` | `0xE19CEcd83b7A483DE41511055DBC1D60c44E04Af` | Funded 0.009 ETH gas to Puzzle #9; linear offset `0x3b65` (`15,205`) |
| **Draft 3** | `("7713f" * 13)[:64]` | `0xBE7567918a67e4B9474af90b1811d0c01d7b2F24` | Unpublished draft, swept May 26, 2020 |
| **Draft 2** | `("55f83" * 13)[:64]` | `0x5a570E3d7D72F38F1BeB93feDbb973C1C7A90be8` | Unpublished draft, swept May 26, 2020 |
| **Draft 1** | `"776f" * 16` (`"wo" * 16`) | `0xd2163a83C25B3BE0018b91761E034D0367773565` | Drained in 20 seconds by automated sweeper bot |

## Run the Zero-Dependency Verifier Locally

```bash
python3 verify_puzzle9.py

# Or test any custom 5-hex branch count + 4-hex suffix:
python3 verify_puzzle9.py --chunk 54e99 --suffix 1984
```
