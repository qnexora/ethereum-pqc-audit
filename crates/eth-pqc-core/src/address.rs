use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

use crate::error::EthPqcError;

/// Canonical 20-byte Ethereum address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EthAddress([u8; 20]);

impl EthAddress {
    /// Parse a `0x`-prefixed (or bare) 40-hex-char Ethereum address.
    pub fn from_hex(s: &str) -> Result<Self, EthPqcError> {
        let stripped = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        if stripped.len() != 40 {
            return Err(EthPqcError::InvalidAddress(format!(
                "expected 40 hex chars, got {}",
                stripped.len()
            )));
        }
        let bytes = hex::decode(stripped)
            .map_err(|e| EthPqcError::InvalidAddress(format!("invalid hex: {e}")))?;
        let arr: [u8; 20] = bytes
            .try_into()
            .map_err(|_| EthPqcError::InvalidAddress("expected 20 bytes".into()))?;
        Ok(Self(arr))
    }

    /// Encode with EIP-55 mixed-case checksum (`0x...`).
    pub fn to_eip55(&self) -> String {
        let lower = hex::encode(self.0);
        let hash = Keccak256::digest(lower.as_bytes());
        let mut out = String::with_capacity(42);
        out.push_str("0x");
        for (i, ch) in lower.chars().enumerate() {
            let nibble = if i % 2 == 0 {
                hash[i / 2] >> 4
            } else {
                hash[i / 2] & 0x0f
            };
            if ch.is_ascii_alphabetic() && nibble >= 8 {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch);
            }
        }
        out
    }

    /// Verify whether `addr` matches its canonical EIP-55 checksum.
    pub fn is_valid_eip55(addr: &str) -> bool {
        Self::from_hex(addr).is_ok_and(|parsed| parsed.to_eip55() == addr)
    }

    /// Return the underlying 20 bytes.
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

/// Classification of an Ethereum account derived from `eth_getCode` bytecode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EthAccountKind {
    /// Standard Externally Owned Account (`code == 0x`).
    Eoa,
    /// EIP-7702 delegated EOA (`23 bytes: 0xef0100 || 20-byte delegate address`).
    ///
    /// Crucial quantum distinction: despite having non-empty bytecode, control
    /// remains anchored to an ECDSA secp256k1 key whose signed EIP-7702
    /// authorization has already exposed the public key on-chain.
    Eip7702Delegated { delegate: String },
    /// Deployed smart contract (EOA key does not control it directly; quantum
    /// risk depends on owner/admin/AA verifier logic).
    SmartContract { bytecode_len: usize },
}

/// Classify an Ethereum account from its `eth_getCode` hex bytecode string.
pub fn classify_eth_bytecode(code_hex: &str) -> Result<EthAccountKind, EthPqcError> {
    let trimmed = code_hex.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    if hex_body.is_empty() {
        return Ok(EthAccountKind::Eoa);
    }

    let bytes = hex::decode(hex_body)
        .map_err(|e| EthPqcError::InvalidBytecode(format!("invalid hex: {e}")))?;

    if bytes.is_empty() {
        return Ok(EthAccountKind::Eoa);
    }

    if bytes.len() == 23 && bytes[0] == 0xef && bytes[1] == 0x01 && bytes[2] == 0x00 {
        let mut delegate_arr = [0u8; 20];
        delegate_arr.copy_from_slice(&bytes[3..23]);
        let delegate = EthAddress(delegate_arr).to_eip55();
        return Ok(EthAccountKind::Eip7702Delegated { delegate });
    }

    Ok(EthAccountKind::SmartContract {
        bytecode_len: bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_official_vector_roundtrip() {
        let vitalik = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
        let parsed = EthAddress::from_hex(vitalik).unwrap();
        assert_eq!(parsed.to_eip55(), vitalik);
        assert!(EthAddress::is_valid_eip55(vitalik));
        assert!(!EthAddress::is_valid_eip55(
            "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"
        ));
    }

    #[test]
    fn classify_eoa_eip7702_and_contract() {
        assert_eq!(classify_eth_bytecode("0x").unwrap(), EthAccountKind::Eoa);
        assert_eq!(classify_eth_bytecode("").unwrap(), EthAccountKind::Eoa);

        let delegated = "0xef010011223344556677889900aabbccddeeff11223344";
        match classify_eth_bytecode(delegated).unwrap() {
            EthAccountKind::Eip7702Delegated { delegate } => {
                assert!(EthAddress::is_valid_eip55(&delegate));
                assert_eq!(
                    delegate.to_ascii_lowercase(),
                    "0x11223344556677889900aabbccddeeff11223344"
                );
            }
            other => panic!("expected Eip7702Delegated, got {other:?}"),
        }

        assert_eq!(
            classify_eth_bytecode("0x6080604052").unwrap(),
            EthAccountKind::SmartContract { bytecode_len: 5 }
        );
    }
}
