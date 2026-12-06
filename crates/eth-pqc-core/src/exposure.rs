use serde::{Deserialize, Serialize};

use crate::address::{EthAccountKind, EthAddress, classify_eth_bytecode};
use crate::error::EthPqcError;

/// Ethereum-specific quantum public-key exposure classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvmExposureClass {
    /// Secp256k1 public key is already recoverable on-chain from past outgoing
    /// transactions (`nonce > 0`).
    ExposedAtRest,
    /// Account has 23-byte EIP-7702 delegation bytecode (`0xef0100<addr>`);
    /// authorization revealed the EOA's secp256k1 public key on-chain.
    DelegateExposedEip7702,
    /// Fresh never-spent EOA (`nonce == 0`, empty code): pubkey remains hidden
    /// behind Keccak-256 until the first outgoing spend.
    ExposedOnSpend,
    /// Smart contract account (no native EOA key); exposure depends on owner,
    /// signer, or ERC-4337/EIP-8141 verifier implementation.
    ContractManaged,
    /// Offline / format-only input without live nonce & bytecode data (fail-closed).
    Undetermined,
}

/// Risk level for an audited Ethereum account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
    /// Missing live nonce/code data — never downgrade to Safe/Low.
    Unknown,
}

/// Input observation for auditing an Ethereum account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthAccountObservation {
    pub address: String,
    pub account_kind: Option<EthAccountKind>,
    pub tx_nonce: Option<u64>,
    pub balance_eth: Option<f64>,
    pub data_complete: bool,
}

/// Audit report for a single Ethereum account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthAuditReport {
    pub address: String,
    pub eip55_valid: bool,
    pub exposure_class: EvmExposureClass,
    pub risk_level: RiskLevel,
    pub score: u32,
    pub action_today: String,
    pub notes: Vec<String>,
}

/// Classify and score an Ethereum account observation (strictly fail-closed).
pub fn audit_observation(obs: &EthAccountObservation) -> Result<EthAuditReport, EthPqcError> {
    let parsed = EthAddress::from_hex(&obs.address)?;
    let eip55_valid = parsed.to_eip55() == obs.address;
    let mut notes = Vec::new();

    if !eip55_valid {
        notes.push(format!(
            "Address is not EIP-55 checksummed (canonical: {})",
            parsed.to_eip55()
        ));
    }

    let (exposure_class, base_score, action_today) = match (&obs.account_kind, obs.tx_nonce) {
        (Some(EthAccountKind::Eip7702Delegated { delegate }), _) => {
            notes.push(format!(
                "EIP-7702 delegation bytecode detected pointing to {delegate}; underlying secp256k1 key is exposed on-chain"
            ));
            (
                EvmExposureClass::DelegateExposedEip7702,
                75u32,
                "Audit delegated contract logic and plan migration to a smart-account architecture capable of post-quantum verifier rotation.",
            )
        }
        (Some(EthAccountKind::SmartContract { bytecode_len }), _) => {
            notes.push(format!(
                "Smart contract bytecode ({bytecode_len} bytes); review admin/owner EOA keys and AA signature verifiers"
            ));
            (
                EvmExposureClass::ContractManaged,
                35u32,
                "Audit contract owner/guardian keys and verify upgrade path for hash-based or EIP-8141 PQC verification.",
            )
        }
        (Some(EthAccountKind::Eoa), Some(nonce)) if nonce > 0 => {
            notes.push(format!(
                "Outgoing nonce is {nonce}; secp256k1 public key is permanently recoverable from historical transaction signatures"
            ));
            (
                EvmExposureClass::ExposedAtRest,
                80u32,
                "Public key is exposed on-chain; move high-value holdings to a fresh never-spent EOA or upgradeable smart account.",
            )
        }
        (Some(EthAccountKind::Eoa), Some(0)) => {
            notes.push(
                "Zero outgoing transactions observed; secp256k1 public key remains hidden behind Keccak-256 hash"
                    .into(),
            );
            (
                EvmExposureClass::ExposedOnSpend,
                25u32,
                "Avoid outgoing spends until ready to sweep, or plan migration once EVM PQC smart-account verifiers mature.",
            )
        }
        _ => {
            notes.push(
                "INCOMPLETE DATA: Missing live eth_getCode or eth_getTransactionCount; fail-closed UNDETERMINED"
                    .into(),
            );
            (
                EvmExposureClass::Undetermined,
                50u32,
                "Query an archive/full node or Etherscan V2 for live nonce and bytecode before classifying safety.",
            )
        }
    };

    let value_bonus = match obs.balance_eth {
        Some(eth) if eth >= 100.0 => 20,
        Some(eth) if eth >= 10.0 => 10,
        Some(eth) if eth >= 1.0 => 5,
        _ => 0,
    };
    let score = (base_score + value_bonus).min(100);

    let risk_level = if !obs.data_complete && exposure_class == EvmExposureClass::Undetermined {
        RiskLevel::Unknown
    } else {
        match score {
            0..=30 => RiskLevel::Low,
            31..=55 => RiskLevel::Medium,
            56..=80 => RiskLevel::High,
            _ => RiskLevel::Critical,
        }
    };

    Ok(EthAuditReport {
        address: parsed.to_eip55(),
        eip55_valid,
        exposure_class,
        risk_level,
        score,
        action_today: action_today.to_string(),
        notes,
    })
}

/// Configuration for live Ethereum / L2 lookups via Etherscan API V2.
#[derive(Debug, Clone)]
pub struct EtherscanV2Config {
    pub base_url: String,
    pub chain_id: u64,
    pub api_key: String,
}

impl EtherscanV2Config {
    /// Ethereum Mainnet (`chainid=1`).
    pub fn mainnet(api_key: impl Into<String>) -> Self {
        Self {
            base_url: "https://api.etherscan.io/v2/api".into(),
            chain_id: 1,
            api_key: api_key.into(),
        }
    }

    /// Ethereum Sepolia (`chainid=11155111`).
    pub fn sepolia(api_key: impl Into<String>) -> Self {
        Self {
            base_url: "https://api.etherscan.io/v2/api".into(),
            chain_id: 11_155_111,
            api_key: api_key.into(),
        }
    }
}

/// Optional live analyzer querying Etherscan API V2 (`eth_getCode`, `eth_getTransactionCount`, `balance`).
pub struct EtherscanV2Client {
    config: EtherscanV2Config,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct ProxyResult {
    result: Option<String>,
}

#[derive(Deserialize)]
struct BalanceResult {
    status: String,
    result: String,
}

impl EtherscanV2Client {
    pub fn new(config: EtherscanV2Config) -> Result<Self, EthPqcError> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| EthPqcError::DataSource(format!("http client init: {e}")))?;
        Ok(Self { config, http })
    }

    /// Fetch live bytecode, outgoing nonce, and balance for `address` via Etherscan V2.
    pub async fn fetch_observation(
        &self,
        address: &str,
    ) -> Result<EthAccountObservation, EthPqcError> {
        let parsed = EthAddress::from_hex(address)?;
        let canonical = parsed.to_eip55();

        let code_url = format!(
            "{}?chainid={}&module=proxy&action=eth_getCode&address={}&tag=latest&apikey={}",
            self.config.base_url, self.config.chain_id, canonical, self.config.api_key
        );
        let code_resp: ProxyResult = self
            .http
            .get(&code_url)
            .send()
            .await
            .map_err(|e| EthPqcError::DataSource(e.to_string()))?
            .json()
            .await
            .map_err(|e| EthPqcError::DataSource(e.to_string()))?;
        let account_kind = classify_eth_bytecode(code_resp.result.as_deref().unwrap_or("0x"))?;

        let nonce_url = format!(
            "{}?chainid={}&module=proxy&action=eth_getTransactionCount&address={}&tag=latest&apikey={}",
            self.config.base_url, self.config.chain_id, canonical, self.config.api_key
        );
        let nonce_resp: ProxyResult = self
            .http
            .get(&nonce_url)
            .send()
            .await
            .map_err(|e| EthPqcError::DataSource(e.to_string()))?
            .json()
            .await
            .map_err(|e| EthPqcError::DataSource(e.to_string()))?;
        let nonce_hex = nonce_resp
            .result
            .as_deref()
            .unwrap_or("0x0")
            .trim_start_matches("0x");
        let tx_nonce = u64::from_str_radix(nonce_hex, 16)
            .map_err(|e| EthPqcError::DataSource(format!("invalid nonce hex: {e}")))?;

        let bal_url = format!(
            "{}?chainid={}&module=account&action=balance&address={}&tag=latest&apikey={}",
            self.config.base_url, self.config.chain_id, canonical, self.config.api_key
        );
        let bal_resp: BalanceResult = self
            .http
            .get(&bal_url)
            .send()
            .await
            .map_err(|e| EthPqcError::DataSource(e.to_string()))?
            .json()
            .await
            .map_err(|e| EthPqcError::DataSource(e.to_string()))?;
        let balance_eth = if bal_resp.status == "1" {
            #[allow(clippy::cast_precision_loss)]
            bal_resp
                .result
                .parse::<u128>()
                .ok()
                .map(|wei| wei as f64 / 1e18)
        } else {
            None
        };

        Ok(EthAccountObservation {
            address: canonical,
            account_kind: Some(account_kind),
            tx_nonce: Some(tx_nonce),
            balance_eth,
            data_complete: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip7702_is_classified_as_delegate_exposed() {
        let kind =
            classify_eth_bytecode("0xef010011223344556677889900aabbccddeeff11223344").unwrap();
        let report = audit_observation(&EthAccountObservation {
            address: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045".into(),
            account_kind: Some(kind),
            tx_nonce: Some(0),
            balance_eth: Some(50.0),
            data_complete: true,
        })
        .unwrap();
        assert_eq!(
            report.exposure_class,
            EvmExposureClass::DelegateExposedEip7702
        );
        assert_eq!(report.risk_level, RiskLevel::Critical);
    }

    #[test]
    fn incomplete_offline_eoa_is_fail_closed_unknown() {
        let report = audit_observation(&EthAccountObservation {
            address: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045".into(),
            account_kind: None,
            tx_nonce: None,
            balance_eth: None,
            data_complete: false,
        })
        .unwrap();
        assert_eq!(report.exposure_class, EvmExposureClass::Undetermined);
        assert_eq!(report.risk_level, RiskLevel::Unknown);
    }

    #[test]
    fn spent_eoa_vs_fresh_eoa() {
        let fresh = audit_observation(&EthAccountObservation {
            address: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045".into(),
            account_kind: Some(EthAccountKind::Eoa),
            tx_nonce: Some(0),
            balance_eth: Some(0.5),
            data_complete: true,
        })
        .unwrap();
        assert_eq!(fresh.exposure_class, EvmExposureClass::ExposedOnSpend);
        assert_eq!(fresh.risk_level, RiskLevel::Low);

        let spent = audit_observation(&EthAccountObservation {
            address: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045".into(),
            account_kind: Some(EthAccountKind::Eoa),
            tx_nonce: Some(12),
            balance_eth: Some(25.0),
            data_complete: true,
        })
        .unwrap();
        assert_eq!(spent.exposure_class, EvmExposureClass::ExposedAtRest);
        assert_eq!(spent.risk_level, RiskLevel::Critical);
    }
}
