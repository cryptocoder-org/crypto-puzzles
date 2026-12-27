# Mempool Sweeper-Bot Defense & Safe Claiming Playbook

**Full Technical Guide:** [cryptocoder.org/blog/mempool-sweeper-bots-bitcoin-puzzle-defense](https://cryptocoder.org/blog/mempool-sweeper-bots-bitcoin-puzzle-defense/)

When you solve a bounded-keyspace Bitcoin puzzle (such as **Bitcoin Puzzle #71**, `7.1 BTC` at [`1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU`](https://mempool.space/address/1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU)) or a low-entropy Ethereum puzzle, broadcasting a standard claiming transaction to the public mempool exposes your uncompressed/compressed public key before confirmation. Automated RBF and Kangaroo sweeper bots monitor the mempool continuously and will replace your payout transaction with their own higher-fee sweep in seconds.

## Pre-Claim Checklist

1. **Never broadcast to the public mempool:**
   - **Bitcoin:** Submit the signed raw transaction privately directly to a mining pool relay (such as **MARA Slipstream** or a direct pool accelerator endpoint) with a competitive fee rate so it mines in a single block without ever hitting public peer relays.
   - **Ethereum:** Submit via **Flashbots Protect** or a private MEV-Share / builder RPC bundle; for ERC-20 tokens (like DAI) on a zero-ETH wallet, bundle the gas funding and token transfer atomically so front-runners cannot steal the gas top-up.
2. **Sweep straight to a fresh offline hardware-backed destination address** (never reuse an address from a hot browser wallet or your puzzle-solving rig).
3. **Verify the raw transaction offline** (`bitcoin-cli decoderawtransaction` or Sparrow Wallet) before submitting to the private relay.
