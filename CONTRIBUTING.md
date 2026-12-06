# Contributing to `ethereum-pqc-audit`

Contributions, EIP-7702/EIP-8141 test vectors, Foundry/Yul gas benchmarks, and security reviews are welcome.

## Verification Checklist

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

All code must remain `#![deny(unsafe_code)]`, pure English, and dual-licensed under `MIT OR Apache-2.0`.
