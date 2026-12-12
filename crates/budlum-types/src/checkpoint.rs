//! Checkpoint and validator-set wire types shared by the node and mobile core.
//!
//! A phone following the chain without linking `budlum-core` must recompute
//! the exact validator-set commitment (`ValidatorSetSnapshot`) the full nodes
//! produce and check. Keeping a second copy in `mobile/` would compile cleanly
//! and fail silently on the first field-order edit. Defining the types and pure
//! checks here binds both sides to one implementation.
//!
//! Each validator entry carries its lane key: the canonical encoding of the
//! BPQS (SHAKE-256) key the validator signs LDF attestations with. There is no
//! lattice signature on the finality path.

use crate::Address;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeSet;
use std::fmt;

/// Quorum numerator: strictly more than `2/3` of stake, `ceil(2n/3)` of signers.
pub const FINALITY_QUORUM_NUMERATOR: u64 = 2;
/// Quorum denominator (`2/3`).
pub const FINALITY_QUORUM_DENOMINATOR: u64 = 3;
/// Whether `text` is a canonical 64-character lowercase hexadecimal digest.
#[must_use]
pub fn is_canonical_hash(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Hash a validator's consensus keys with explicit little-endian `u64` length
/// prefixes, matching `crypto::key_set_preimage::update_consensus_keys_sha3`.
pub fn update_consensus_keys_sha3(hasher: &mut impl Digest, bls: &[u8], pop: &[u8], lane: &[u8]) {
    for field in [bls, pop, lane] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
}

/// One validator entry inside a [`ValidatorSetSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorEntry {
    pub address: Address,
    pub stake: u64,
    #[serde(default)]
    pub bls_public_key: Vec<u8>,
    #[serde(default)]
    pub pop_signature: Vec<u8>,
    /// The canonical encoding of the validator's lane A key (BPQS).
    #[serde(default)]
    pub lane_key: Vec<u8>,
}

/// Consensus validator-set snapshot for one epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSetSnapshot {
    pub epoch: u64,
    pub validators: Vec<ValidatorEntry>,
    pub set_hash: String,
    pub total_stake: u64,
}

impl ValidatorSetSnapshot {
    #[must_use]
    pub fn new(epoch: u64, validators: Vec<ValidatorEntry>) -> Self {
        let total_stake = validators
            .iter()
            .fold(0u64, |acc, v| acc.saturating_add(v.stake));
        let set_hash = Self::compute_hash(&validators);
        Self {
            epoch,
            validators,
            set_hash,
            total_stake,
        }
    }

    #[must_use]
    pub fn compute_hash(validators: &[ValidatorEntry]) -> String {
        let mut sorted = validators.to_vec();
        sorted.sort_by_key(|v| v.address);

        let mut hasher = Sha3_256::new();
        for v in sorted {
            hasher.update(v.address.0);
            hasher.update(v.stake.to_le_bytes());
            update_consensus_keys_sha3(
                &mut hasher,
                &v.bls_public_key,
                &v.pop_signature,
                &v.lane_key,
            );
        }
        hex::encode(hasher.finalize())
    }

    /// Recomputes `set_hash` and `total_stake` from `validators` so an untrusted
    /// wire snapshot cannot forge a lower quorum denominator.
    ///
    /// # Errors
    ///
    /// Returns a descriptive mismatch error if either field disagrees.
    pub fn validate_metadata(&self) -> Result<(), String> {
        if self.validators.is_empty() {
            return Err("ValidatorSetSnapshot validator set is empty".into());
        }
        let mut seen = BTreeSet::new();
        for v in &self.validators {
            if v.address == Address::zero() {
                return Err("ValidatorSetSnapshot contains the zero address".into());
            }
            if v.stake == 0 {
                return Err(format!(
                    "ValidatorSetSnapshot validator {} has zero stake",
                    v.address
                ));
            }
            if !seen.insert(v.address) {
                return Err(format!(
                    "ValidatorSetSnapshot contains duplicate validator {}",
                    v.address
                ));
            }
        }
        let computed_hash = Self::compute_hash(&self.validators);
        if self.set_hash != computed_hash {
            return Err(format!(
                "ValidatorSetSnapshot set_hash mismatch: claimed {}, computed {}",
                self.set_hash, computed_hash
            ));
        }
        let sum: u128 = self.validators.iter().map(|v| u128::from(v.stake)).sum();
        let expected_total = u64::try_from(sum.min(u128::from(u64::MAX))).unwrap_or(u64::MAX);
        if self.total_stake != expected_total {
            return Err(format!(
                "ValidatorSetSnapshot total_stake mismatch: claimed {}, computed sum {}",
                self.total_stake, expected_total
            ));
        }
        Ok(())
    }

    /// This method is exposed for the node's parity test in `src/chain/finality.rs`, which checks the shared snapshot against the node's own.
    ///
    #[must_use]
    pub fn find_validator(&self, address: &Address) -> Option<&ValidatorEntry> {
        self.validators.iter().find(|v| &v.address == address)
    }

    /// This method is exposed for the node's parity test in `src/chain/finality.rs`, which checks the shared snapshot against the node's own.
    ///
    #[must_use]
    pub fn validator_index(&self, address: &Address) -> Option<usize> {
        self.validators.iter().position(|v| &v.address == address)
    }

    /// This method is exposed for the node's parity test in `src/chain/finality.rs`, which checks the shared snapshot against the node's own.
    ///
    pub fn stake_sum(&self) -> u128 {
        self.validators.iter().map(|v| u128::from(v.stake)).sum()
    }

    /// This method is exposed for the node's parity test in `src/chain/finality.rs`, which checks the shared snapshot against the node's own.
    ///
    /// Strictly more than two thirds of the exact `u128` summed stake.
    #[must_use]
    pub fn quorum_stake(&self) -> u128 {
        (self.stake_sum() * u128::from(FINALITY_QUORUM_NUMERATOR))
            / u128::from(FINALITY_QUORUM_DENOMINATOR)
            + 1
    }

    /// This method is exposed for the node's parity test in `src/chain/finality.rs`, which checks the shared snapshot against the node's own.
    ///
    /// Signer-count threshold `ceil(2n/3)`.
    #[must_use]
    pub fn quorum_count(&self) -> usize {
        let num = usize::try_from(FINALITY_QUORUM_NUMERATOR).unwrap_or(2);
        let den = usize::try_from(FINALITY_QUORUM_DENOMINATOR).unwrap_or(3);
        self.validators.len().saturating_mul(num).div_ceil(den)
    }
}

/// BLS finality certificate wire shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityCert {
    pub epoch: u64,
    pub checkpoint_height: u64,
    pub checkpoint_hash: String,
    #[serde(default)]
    pub chain_id: u64,
    pub agg_sig_bls: Vec<u8>,
    pub bitmap: Vec<u8>,
    pub set_hash: String,
    #[serde(default)]
    pub seat_table_version: u64,
}

/// The single trust anchor a light client is bootstrapped from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedCheckpoint {
    /// Block height of the anchor.
    pub height: u64,
    /// Canonical 64-hex block hash at `height`.
    pub block_hash: String,
    /// Canonical 64-hex hash of the validator set that finalized `height`.
    pub set_hash: String,
}

impl TrustedCheckpoint {
    /// Validate that both digests are canonical 64-hex lowercase strings.
    ///
    /// # Errors
    ///
    /// Returns [`CheckpointVerifyError::MalformedHash`] when either hash is malformed.
    pub fn validate(&self) -> Result<(), CheckpointVerifyError> {
        if !is_canonical_hash(&self.block_hash) {
            return Err(CheckpointVerifyError::MalformedHash(format!(
                "block hash {} is not a canonical 64-hex digest",
                self.block_hash
            )));
        }
        if !is_canonical_hash(&self.set_hash) {
            return Err(CheckpointVerifyError::MalformedHash(format!(
                "set hash {} is not a canonical 64-hex digest",
                self.set_hash
            )));
        }
        Ok(())
    }
}

/// This type is exposed for the mobile light client (`mobile/core`, `mobile/ffi`), which links this crate.
///
/// Minimal header commitment fields verified against a checkpoint certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSummary {
    /// Block height of the candidate checkpoint.
    pub height: u64,
    /// Canonical 64-hex block hash at `height`.
    pub block_hash: String,
    /// Canonical 64-hex state root recorded in the header at `height`.
    pub state_root: String,
}

/// A checkpoint verified against the trusted validator set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCheckpoint {
    /// Block height of the verified checkpoint.
    pub height: u64,
    /// Canonical 64-hex block hash at `height`.
    pub block_hash: String,
    /// Canonical 64-hex hash of the validator set the certificate verified against.
    pub set_hash: String,
    /// Epoch the finality certificate belonged to.
    pub epoch: u64,
    /// State root recorded in the finalized header.
    pub state_root: String,
}

impl VerifiedCheckpoint {
    /// Decode [`Self::state_root`] when it is a canonical 32-byte hex digest.
    #[must_use]
    pub fn external_root(&self) -> Option<[u8; 32]> {
        if !is_canonical_hash(&self.state_root) {
            return None;
        }
        let bytes = hex::decode(&self.state_root).ok()?;
        <[u8; 32]>::try_from(bytes.as_slice()).ok()
    }
}

/// This type is exposed for callers of `validate`, which names it in its signature,
/// and for the mobile light client (`mobile/core`, `mobile/ffi`).
///
/// Shared verification errors for checkpoint transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointVerifyError {
    MalformedHash(String),
    InvalidHeader(String),
    CertificateBinding(String),
    TrustBinding(String),
    VerificationFailed(String),
    NotForward { trusted: u64, candidate: u64 },
    SetChanged { trusted: String, candidate: String },
}

impl fmt::Display for CheckpointVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedHash(h) => write!(f, "malformed hash: {h}"),
            Self::InvalidHeader(r) => write!(f, "invalid header: {r}"),
            Self::CertificateBinding(r) => write!(f, "certificate does not bind to the header: {r}"),
            Self::TrustBinding(r) => write!(f, "certificate does not bind to the trusted set: {r}"),
            Self::VerificationFailed(r) => write!(f, "finality verification failed: {r}"),
            Self::NotForward { trusted, candidate } => write!(
                f,
                "checkpoint must move strictly forward: trusted {trusted}, candidate {candidate}"
            ),
            Self::SetChanged { trusted, candidate } => write!(
                f,
                "validator set changed under the light client: trusted {trusted}, candidate {candidate}"
            ),
        }
    }
}

impl std::error::Error for CheckpointVerifyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_hash_prevents_key_refolding_and_forged_totals() {
        let addr = Address::from([0x11; 32]);
        let honest = ValidatorSetSnapshot::new(
            3,
            vec![ValidatorEntry {
                address: addr,
                stake: 100,
                bls_public_key: vec![2; 96],
                pop_signature: vec![3; 48],
                lane_key: vec![4; 32],
            }],
        );
        assert!(honest.validate_metadata().is_ok());

        let mut refolded_bls = vec![2; 96];
        refolded_bls.extend_from_slice(&[3; 48]);
        let refolded = ValidatorSetSnapshot::new(
            3,
            vec![ValidatorEntry {
                address: addr,
                stake: 100,
                bls_public_key: refolded_bls,
                pop_signature: Vec::new(),
                lane_key: vec![4; 32],
            }],
        );
        assert_ne!(honest.set_hash, refolded.set_hash);

        let mut forged = honest;
        forged.total_stake = 10;
        assert!(forged.validate_metadata().is_err());
    }

    #[test]
    fn snapshot_metadata_refuses_empty_zero_and_duplicate_validators() {
        let entry = |address: Address, stake: u64| ValidatorEntry {
            address,
            stake,
            bls_public_key: vec![2; 96],
            pop_signature: vec![3; 48],
            lane_key: vec![4; 32],
        };
        assert!(ValidatorSetSnapshot::new(1, Vec::new())
            .validate_metadata()
            .is_err());
        assert!(
            ValidatorSetSnapshot::new(1, vec![entry(Address::zero(), 100)])
                .validate_metadata()
                .is_err()
        );
        let addr = Address::from([0x33; 32]);
        assert!(ValidatorSetSnapshot::new(1, vec![entry(addr, 0)])
            .validate_metadata()
            .is_err());
        assert!(
            ValidatorSetSnapshot::new(1, vec![entry(addr, 50), entry(addr, 50)])
                .validate_metadata()
                .is_err()
        );
    }
}
