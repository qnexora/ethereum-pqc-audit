use thiserror::Error;

/// Errors produced by `eth-pqc-core`.
#[derive(Debug, Error)]
pub enum EthPqcError {
    #[error("invalid Ethereum address: {0}")]
    InvalidAddress(String),

    #[error("invalid hex bytecode: {0}")]
    InvalidBytecode(String),

    #[error("Etherscan / RPC data source error: {0}")]
    DataSource(String),

    #[error("WOTS+ cryptographic error: {0}")]
    Wots(String),
}
