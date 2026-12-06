//! Pure-Rust, zero-`unsafe` Ethereum post-quantum auditing and trustless
//! hash-based (`keccak256` WOTS+) EVM verification benchmark library.
//!
//! - [`address`]: EIP-55 address validation/checksum encoding and EIP-7702
//!   (`0xef0100<20B>`) delegated EOA bytecode classifier.
//! - [`exposure`]: Fail-closed Ethereum quantum-exposure classification,
//!   ETH-native risk scoring, and Etherscan API V2 live lookup client.
//! - [`wots`]: Trustless, zero-relayer `keccak256` WOTS+ (`w=16`, `n=32`)
//!   prototype and EVM calldata / execution gas estimator.

pub mod address;
pub mod error;
pub mod exposure;
pub mod wots;
