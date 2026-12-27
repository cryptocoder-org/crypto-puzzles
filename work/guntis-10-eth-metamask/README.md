# Guntis Vitolins' 10 ETH MetaMask Challenge - Solved Post-Mortem

**Status:** SOLVED (December 23, 2026 at 20:58:35 UTC)  
**Full Post-Mortem:** [cryptocoder.org/blog/guntis-vitolins-10-eth-challenge-solved](https://cryptocoder.org/blog/guntis-vitolins-10-eth-challenge-solved/)

## Verified On-Chain Receipt

- **Escrow Address:** [`0x9C2F44EFAd0c1E852a09dF9939e6DaF061140CaF`](https://etherscan.io/address/0x9C2F44EFAd0c1E852a09dF9939e6DaF061140CaF)
- **Winning Sweep:** `8.612434 ETH` drained in [`0x21a6f1e8fc6a25c76563e91d96ea1c0acd7223a1a43a2007ec9008f41fa90316`](https://etherscan.io/tx/0x21a6f1e8fc6a25c76563e91d96ea1c0acd7223a1a43a2007ec9008f41fa90316)
- **Author Confirmation:** Guntis Vitolins YouTube post ([*"Who cracked the challenge?"*](https://www.youtube.com/post/UgkxD3VqaeRgqBg5q9g2D9G0HnMcCKoO82hz))

## Operational Lesson

Our pre-flight RPC escrow check caught the drained wallet before we spun up a multi-GPU Vast.ai wave. Always run [`../../scripts/check_escrows.py`](../../scripts/check_escrows.py) before launching compute on any older puzzle.
