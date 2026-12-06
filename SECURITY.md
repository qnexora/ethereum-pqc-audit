# Security Policy

## Scope

This policy covers `eth-pqc-core` and `eth-pqc-cli` in `qnexora/ethereum-pqc-audit`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security-sensitive vulnerabilities (e.g., EIP-7702 misclassification, fail-open exposure downgrades, or WOTS+ verification flaws). Use GitHub **Private Vulnerability Reporting** (Security tab -> Report a vulnerability).

## Security Invariants

* `#![deny(unsafe_code)]` workspace-wide.
* Missing live `eth_getCode` or `eth_getTransactionCount` data is strictly fail-closed (`UNDETERMINED` / `RiskLevel::Unknown`).
* WOTS+ is a **one-time** signature scheme; never reuse a WOTS+ secret key across two distinct digests.
