# Arweave Puzzle #11 (1.0 ETH) - Public Forensic Measurements

**Status:** LIVE (`1.0 ETH` at [`0xFF2142E98E09b5344994F9bEB9C56C95506B9F17`](https://etherscan.io/address/0xFF2142E98E09b5344994F9bEB9C56C95506B9F17))  
**Full Forensic Dossier:** [cryptocoder.org/blog/arweave-puzzle-11-forensic-dossier](https://cryptocoder.org/blog/arweave-puzzle-11-forensic-dossier/)

![Arweave Puzzle #11 Original Lossless PNG](./images/pzl11_original.png)

## Scope Note

This folder publishes **only independently verifiable, primary-source measurements** of the original lossless PNG (`pzl11_original.png`): SHA-256 digest, PNG container chunk structure, trailing-byte audit, dimensions, and alpha-channel histogram. Active unpublished decoding hypotheses under test are intentionally kept private.

## Reproduce Locally

```bash
python3 verify_png_forensics.py
```

The verifier confirms zero hidden trailing data after `IEND`, clean CRC checksums on every chunk, exact canvas dimensions, and the measured alpha-channel pixel distribution so researchers do not waste hours on PNG container myths.
