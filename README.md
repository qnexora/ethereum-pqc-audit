# QNexora Ethereum Post-Quantum Audit & Verifier Benchmark (`ethereum-pqc-audit`)

[![CI](https://github.com/qnexora/ethereum-pqc-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/qnexora/ethereum-pqc-audit/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Unsafe Code: Denied](https://img.shields.io/badge/unsafe__code-deny-brightgreen.svg)](Cargo.toml)

Pure-Rust (`#![deny(unsafe_code)]`), MIT/Apache-2.0 open-source toolkit for **Ethereum & EVM post-quantum readiness**: offline/RPC **EIP-7702 delegated EOA & historical public-key exposure auditing** plus a **trustless, zero-relayer `keccak256` WOTS+ verifier prototype & EVM gas benchmark**.

> **Engineering Honesty Notice:** Ethereum mainnet does **not** currently provide a native post-quantum signature precompile (EIP-8141 and hash-based PQ consensus proposals remain under active R&D). Rather than relying on a trusted off-chain relayer, this repository focuses on (1) accurate **EIP-7702 / EOA exposure auditing** (strictly fail-closed when on-chain history is missing) and (2) **trustless EVM `KECCAK256`-based WOTS+/XMSS verification benchmarks** that work on Ethereum today.

---

## Why EIP-7702 & `keccak256` WOTS+ Matter Today

1. **EIP-7702 Delegation Pitfall:** Naive scanners that check `eth_getCode != "0x"` misclassify EIP-7702 delegated EOAs (`23 bytes: 0xef0100<20B_delegate>`) as key-less smart contracts. In reality, control remains anchored to the underlying ECDSA secp256k1 key whose signed EIP-7702 authorization has **already exposed the public key on-chain**. `eth-pqc-core` explicitly distinguishes `Eoa`, `Eip7702Delegated`, and `SmartContract`.
2. **Trustless On-Chain Hash-Based PQC (`keccak256` WOTS+ / XMSS):** Because `KECCAK256` is a native EVM opcode (`30 + 6/word` gas), a `w=16` `keccak256` WOTS+ / XMSS smart-account verifier executes trustlessly on EVM today for roughly `~107k–120k` total transaction gas (including Pectra EIP-7623 calldata floor), vs. `~1.6M–4.5M+` gas for un-precompiled pure-Solidity lattice verification.

---

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `crates/eth-pqc-core` | EIP-55 checksum codec, EIP-7702 `0xef0100` bytecode classifier, fail-closed EVM exposure scorer, optional Etherscan API V2 live client, and trustless `keccak256` WOTS+ (`w=16`, 67 chains) + EVM gas comparison model |
| `crates/eth-pqc-cli` | Offline zero-network CLI (`classify-code`, `audit-file`, `demo-wots`, `benchmark`) |

---

## Quick Start (100% Offline)

```bash
# Run tests and strict clippy lints
cargo test --workspace
cargo clippy --all-targets -- -D warnings

# 1. Classify raw eth_getCode bytecode (detects EIP-7702 delegation vs EOA vs Contract)
cargo run -p eth-pqc-cli -- classify-code 0xef010011223344556677889900aabbccddeeff11223344

# 2. Batch-audit an Ethereum account inventory completely offline
cargo run -p eth-pqc-cli -- audit-file examples/sample-eth-inventory.csv

# 3. Run the trustless keccak256 WOTS+ sign/verify demo
cargo run -p eth-pqc-cli -- demo-wots

# 4. Run the local WOTS+ & EVM EIP-7623 gas benchmark
cargo run --release -p eth-pqc-cli -- benchmark --iterations 50
```

## Security & License

* `#![deny(unsafe_code)]` workspace-wide; `WotsSecretKey` implements `ZeroizeOnDrop` without `Debug` or `Clone`.
* **WOTS+ One-Time Invariant:** A WOTS+ secret key must NEVER sign two distinct digests; wrap WOTS+ leaves inside an XMSS Merkle tree for multi-transaction smart accounts.
* See [SECURITY.md](SECURITY.md) for vulnerability reporting.
* Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
