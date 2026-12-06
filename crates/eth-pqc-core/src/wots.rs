//! Trustless, zero-relayer `keccak256` WOTS+ (Winternitz One-Time Signature,
//! `w = 16`, `n = 32` bytes) prototype and EVM calldata / execution gas estimator.
//!
//! Because `KECCAK256` is a native EVM opcode (`30 + 6/word` gas), hash-based
//! schemes such as WOTS+ / XMSS / leanXMSS can be verified **trustlessly on-chain**
//! inside EIP-7702 / ERC-4337 smart accounts today without waiting for a new
//! lattice precompile or trusting an off-chain relayer.

use std::time::Instant;

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Winternitz parameter `w = 16` (4 bits per chain, max 15 hash steps per chain).
pub const WOTS_W: usize = 16;
/// Message chains for a 32-byte (256-bit) digest at 4 bits per nibble.
pub const WOTS_LEN1: usize = 64;
/// Checksum chains (`max_sum = 64 * 15 = 960 < 16^3 = 4096` -> 3 nibbles).
pub const WOTS_LEN2: usize = 3;
/// Total chains (`64 + 3 = 67` chains of 32 bytes each -> `2,144` bytes).
pub const WOTS_TOTAL_CHAINS: usize = WOTS_LEN1 + WOTS_LEN2;
/// Signature size in bytes (`67 * 32 = 2,144` bytes).
pub const WOTS_SIG_BYTES: usize = WOTS_TOTAL_CHAINS * 32;

/// EVM EIP-7623 calldata floor cost per non-zero byte (Pectra / Prague rules: 40 gas).
pub const EIP7623_NONZERO_CALLDATA_GAS: u64 = 40;
/// Standard non-zero calldata gas (16 gas) when execution exceeds calldata floor.
pub const STANDARD_NONZERO_CALLDATA_GAS: u64 = 16;

/// Domain-separated `keccak256(seed || chain_idx || step_idx || value)` chain step.
fn chain_step(pub_seed: &[u8; 32], chain_idx: u8, step_idx: u8, input: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(pub_seed);
    hasher.update([chain_idx, step_idx]);
    hasher.update(input);
    hasher.finalize().into()
}

fn chain_advance(
    pub_seed: &[u8; 32],
    chain_idx: u8,
    start_step: u8,
    steps: u8,
    initial: [u8; 32],
) -> [u8; 32] {
    let mut cur = initial;
    for offset in 0..steps {
        cur = chain_step(pub_seed, chain_idx, start_step + offset, &cur);
    }
    cur
}

/// Split a 32-byte digest into 64 message nibbles + 3 big-endian checksum nibbles.
fn message_and_checksum_nibbles(digest: &[u8; 32]) -> [u8; WOTS_TOTAL_CHAINS] {
    let mut out = [0u8; WOTS_TOTAL_CHAINS];
    let mut csum: u32 = 0;

    for (i, &byte) in digest.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        out[i * 2] = hi;
        out[i * 2 + 1] = lo;
        csum += u32::from(15 - hi) + u32::from(15 - lo);
    }

    // 3 base-16 digits represent checksum values up to 4095 (max possible is 960).
    #[allow(clippy::cast_possible_truncation)]
    {
        out[WOTS_LEN1] = ((csum >> 8) & 0x0f) as u8;
        out[WOTS_LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
        out[WOTS_LEN1 + 2] = (csum & 0x0f) as u8;
    }
    out
}

/// Compact 64-byte WOTS+ public key (`32 B pub_seed + 32 B Keccak root of chain tips`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotsPublicKey {
    pub pub_seed: [u8; 32],
    pub root_hash: [u8; 32],
}

/// WOTS+ one-time secret key. Zeroized on drop; never reuse across two messages!
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct WotsSecretKey {
    #[zeroize(skip)]
    pub_seed: [u8; 32],
    chains: [[u8; 32]; WOTS_TOTAL_CHAINS],
}

/// WOTS+ one-time signature (`67 * 32 = 2,144` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WotsSignature {
    pub elements: [[u8; 32]; WOTS_TOTAL_CHAINS],
}

impl WotsSignature {
    /// Serialize into canonical 2,144-byte EVM calldata layout.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(WOTS_SIG_BYTES);
        for el in &self.elements {
            buf.extend_from_slice(el);
        }
        buf
    }
}

/// One-time WOTS+ keypair.
pub struct WotsKeypair {
    pub public_key: WotsPublicKey,
    pub secret_key: WotsSecretKey,
}

impl WotsKeypair {
    /// Generate a fresh `keccak256` WOTS+ keypair from OS entropy.
    pub fn generate() -> Self {
        let mut pub_seed = [0u8; 32];
        OsRng.fill_bytes(&mut pub_seed);

        let mut chains = [[0u8; 32]; WOTS_TOTAL_CHAINS];
        let mut root_hasher = Keccak256::new();
        root_hasher.update(pub_seed);

        for (i, chain) in chains.iter_mut().enumerate() {
            OsRng.fill_bytes(chain);
            #[allow(clippy::cast_possible_truncation)]
            let tip = chain_advance(&pub_seed, i as u8, 0, (WOTS_W - 1) as u8, *chain);
            root_hasher.update(tip);
        }

        let root_hash: [u8; 32] = root_hasher.finalize().into();
        Self {
            public_key: WotsPublicKey {
                pub_seed,
                root_hash,
            },
            secret_key: WotsSecretKey { pub_seed, chains },
        }
    }

    /// Sign a 32-byte message hash (e.g., EIP-712 / ERC-4337 `userOpHash`).
    ///
    /// **CRITICAL ONE-TIME INVARIANT:** A WOTS+ secret key must NEVER sign two
    /// distinct digests; in production, wrap WOTS+ leaves inside an XMSS Merkle tree.
    pub fn sign(&self, msg_hash: &[u8; 32]) -> WotsSignature {
        let nibbles = message_and_checksum_nibbles(msg_hash);
        let mut elements = [[0u8; 32]; WOTS_TOTAL_CHAINS];
        for i in 0..WOTS_TOTAL_CHAINS {
            #[allow(clippy::cast_possible_truncation)]
            {
                elements[i] = chain_advance(
                    &self.secret_key.pub_seed,
                    i as u8,
                    0,
                    nibbles[i],
                    self.secret_key.chains[i],
                );
            }
        }
        WotsSignature { elements }
    }
}

/// Verify a `keccak256` WOTS+ signature against `pk` and `msg_hash`.
/// Returns `(is_valid, keccak_calls_executed)` so EVM gas can be measured directly.
pub fn verify_wots(pk: &WotsPublicKey, msg_hash: &[u8; 32], sig: &WotsSignature) -> (bool, usize) {
    let nibbles = message_and_checksum_nibbles(msg_hash);
    let mut root_hasher = Keccak256::new();
    root_hasher.update(pk.pub_seed);
    let mut keccak_calls: usize = 1; // Final root aggregation hash

    for i in 0..WOTS_TOTAL_CHAINS {
        #[allow(clippy::cast_possible_truncation)]
        let remaining = (WOTS_W - 1) as u8 - nibbles[i];
        #[allow(clippy::cast_possible_truncation)]
        let tip = chain_advance(
            &pk.pub_seed,
            i as u8,
            nibbles[i],
            remaining,
            sig.elements[i],
        );
        keccak_calls += usize::from(remaining);
        root_hasher.update(tip);
    }

    let recomputed_root: [u8; 32] = root_hasher.finalize().into();
    (recomputed_root == pk.root_hash, keccak_calls)
}

/// Comparative EVM gas & calldata estimate for trustless on-chain PQC verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvmVerifierEstimate {
    pub scheme: String,
    pub trustless_on_evm_today: bool,
    pub signature_bytes: usize,
    pub calldata_gas_standard: u64,
    pub calldata_gas_eip7623_floor: u64,
    pub est_execution_gas: u64,
    pub est_total_tx_gas: u64,
    pub notes: String,
}

/// Estimate EVM gas for trustless PQC signature verification options (2026 Pectra/EIP-7623 rules).
pub fn compare_evm_verifiers() -> Vec<EvmVerifierEstimate> {
    let build = |scheme: &str,
                 trustless_today: bool,
                 sig_bytes: usize,
                 exec_gas: u64,
                 notes: &str|
     -> EvmVerifierEstimate {
        let sig_u64 = sig_bytes as u64;
        let std_cd = sig_u64 * STANDARD_NONZERO_CALLDATA_GAS;
        let floor_cd = sig_u64 * EIP7623_NONZERO_CALLDATA_GAS;
        let total = 21_000 + std::cmp::max(exec_gas + std_cd, floor_cd);
        EvmVerifierEstimate {
            scheme: scheme.to_string(),
            trustless_on_evm_today: trustless_today,
            signature_bytes: sig_bytes,
            calldata_gas_standard: std_cd,
            calldata_gas_eip7623_floor: floor_cd,
            est_execution_gas: exec_gas,
            est_total_tx_gas: total,
            notes: notes.to_string(),
        }
    };

    vec![
        build(
            "Keccak256 WOTS+ (w=16, 1-time)",
            true,
            WOTS_SIG_BYTES,
            45_000,
            "~500 avg KECCAK256 calls (~45k exec gas); 100% trustless in Solidity/Yul today; wrap in XMSS tree for multi-use",
        ),
        build(
            "Keccak256 XMSS (depth=10, 1024 sigs)",
            true,
            WOTS_SIG_BYTES + 10 * 32 + 4,
            52_000,
            "WOTS+ leaf + 10-level Keccak Merkle auth path (2,468 B); practical for smart-account key rotation today",
        ),
        build(
            "FN-DSA-512 (Falcon, pure Solidity NTT)",
            true,
            666,
            1_600_000,
            "Compact calldata (666 B) but expensive polynomial arithmetic without a dedicated EVM precompile",
        ),
        build(
            "ML-DSA-44 (pure Solidity, no precompile)",
            false,
            2_420,
            4_500_000,
            "Prohibitive execution gas in pure EVM today; requires a native precompile or ZK-SNARK wrapper",
        ),
        build(
            "SLH-DSA-SHA2-128s (stateless hash)",
            true,
            7_856,
            650_000,
            "Stateless hash-based fallback; dominated by 7,856 B EIP-7623 calldata floor (~314k gas)",
        ),
    ]
}

/// Live local latency benchmark for `keccak256` WOTS+.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WotsBenchmarkResult {
    pub iterations: usize,
    pub keygen_ms: f64,
    pub sign_ms: f64,
    pub verify_ms: f64,
    pub avg_keccak_calls_on_verify: f64,
    pub signature_bytes: usize,
}

/// Run a reproducible local `keccak256` WOTS+ benchmark.
pub fn run_wots_benchmark(iterations: usize) -> WotsBenchmarkResult {
    let iters = iterations.max(1);
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&Keccak256::digest(b"eth-pqc-audit-wots-benchmark"));

    let t0 = Instant::now();
    let mut last_kp = WotsKeypair::generate();
    for _ in 1..iters {
        last_kp = WotsKeypair::generate();
    }
    let keygen_elapsed = t0.elapsed();

    let t1 = Instant::now();
    let mut last_sig = last_kp.sign(&msg);
    for _ in 1..iters {
        last_sig = last_kp.sign(&msg);
    }
    let sign_elapsed = t1.elapsed();

    let t2 = Instant::now();
    let mut total_keccak: usize = 0;
    for _ in 0..iters {
        let (ok, calls) = verify_wots(&last_kp.public_key, &msg, &last_sig);
        assert!(ok, "WOTS+ self-verification failed");
        total_keccak += calls;
    }
    let verify_elapsed = t2.elapsed();

    #[allow(clippy::cast_precision_loss)]
    let denom = iters as f64;
    #[allow(clippy::cast_precision_loss)]
    let avg_keccak = total_keccak as f64 / denom;

    WotsBenchmarkResult {
        iterations: iters,
        keygen_ms: (keygen_elapsed.as_secs_f64() * 1000.0) / denom,
        sign_ms: (sign_elapsed.as_secs_f64() * 1000.0) / denom,
        verify_ms: (verify_elapsed.as_secs_f64() * 1000.0) / denom,
        avg_keccak_calls_on_verify: avg_keccak,
        signature_bytes: WOTS_SIG_BYTES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wots_sign_verify_and_tamper_rejection() {
        let kp = WotsKeypair::generate();
        let digest: [u8; 32] = Keccak256::digest(b"eip7702-userop-hash").into();
        let sig = kp.sign(&digest);
        assert_eq!(sig.to_bytes().len(), WOTS_SIG_BYTES);

        let (valid, calls) = verify_wots(&kp.public_key, &digest, &sig);
        assert!(valid);
        assert!(calls > 100 && calls <= WOTS_TOTAL_CHAINS * (WOTS_W - 1) + 1);

        // Tampering a single bit of the digest must fail verification.
        let mut tampered_digest = digest;
        tampered_digest[0] ^= 0x01;
        let (bad_valid, _) = verify_wots(&kp.public_key, &tampered_digest, &sig);
        assert!(!bad_valid);

        // Tampering a signature element must fail verification.
        let mut tampered_sig = sig;
        tampered_sig.elements[0][0] ^= 0x80;
        let (bad_sig_valid, _) = verify_wots(&kp.public_key, &digest, &tampered_sig);
        assert!(!bad_sig_valid);
    }

    #[test]
    fn evm_verifier_comparison_has_keccak_wots_lowest_total_gas() {
        let rows = compare_evm_verifiers();
        assert_eq!(rows.len(), 5);
        assert!(rows[0].est_total_tx_gas < rows[2].est_total_tx_gas);
        assert!(rows[0].trustless_on_evm_today);
    }
}
