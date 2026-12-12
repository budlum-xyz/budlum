//! Slashing evidence format.
//!
//! The single, canonical shape in which a proven offence is reported.
//! Carries an opaque, condition-specific proof payload plus a verified
//! Provenance flag.
//!
//! WIRING: library - the evidence shape of the standalone verifier registry;
//! no node path reads it.

use crate::address::Address;
use crate::registry::SlashingCondition;
use crate::role::RoleId;
use serde::{Deserialize, Serialize};

/// Where a piece of evidence's verification came from.
///
/// The default is the fail-closed one: a value that is not given is [`Self::Unverified`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProofProvenance {
    /// Verified by the local consensus engine.
    ConsensusVerified,
    /// Submitted externally and NOT yet verified. The registry must not slash.
    #[default]
    Unverified,
}

/// Opaque, condition-specific proof payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlashingProof {
    /// Two conflicting signed headers at the same height.
    DoubleSign {
        height: u64,
        block_hash_1: String,
        block_hash_2: String,
        signature_1: Vec<u8>,
        signature_2: Vec<u8>,
    },
    /// Missed duties over a window.
    Liveness {
        window_start_epoch: u64,
        window_end_epoch: u64,
        missed: u64,
        expected: u64,
    },
    /// A domain-defined proof carried opaquely.
    Other { tag: String, data: Vec<u8> },
    /// Repeated invalid-signature votes within a single epoch.
    InvalidSignatureSpam {
        epoch: u64,
        count: u64,
        threshold: u64,
    },
}

impl SlashingProof {
    pub fn condition(&self) -> SlashingCondition {
        match self {
            SlashingProof::DoubleSign { .. } => SlashingCondition::DoubleSign,
            SlashingProof::Liveness { .. } => SlashingCondition::LivenessFault,
            SlashingProof::Other { .. } => SlashingCondition::MaliciousBehaviour,
            SlashingProof::InvalidSignatureSpam { .. } => SlashingCondition::MaliciousBehaviour,
        }
    }
}

/// A complete, self-describing slashing report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashingReport {
    pub offender: Address,
    pub role: RoleId,
    pub proof: SlashingProof,
    /// Provenance of the proof's verification. Private, and never read from the wire:
    /// verification is local state that only the verifying side can set. A public field that
    /// deserialized let any submitter stamp `ConsensusVerified` on its own claim, and the
    /// registry slashed on it. A decoded report is always `Unverified`.
    #[serde(skip_deserializing)]
    provenance: ProofProvenance,
    pub reporter: Option<Address>,
}

/// Byte bounds on the free-form evidence fields.
///
/// The slashing history is capped by entry count
/// (`registry::MAX_SLASHING_HISTORY`), but a single report can carry a
/// multi-megabyte string or signature and make the *byte* footprint of the
/// history - and of any node that gossips the report - unbounded anyway.
/// These ceilings are enforced by [`SlashingReport::validate_shape`], which
/// runs before the registry records or acts on a report, so an oversized
/// report is refused where it would otherwise be retained or forwarded.
///
/// A block hash is a 32-byte value written as up to 64 hex characters; 128
/// bytes leaves room for a `0x` prefix and generous formatting. A signature
/// is bounded at 8 KiB so a post-quantum signature (ML-DSA-87 is under 5 KiB)
/// still fits. The opaque `Other` proof is bounded so a domain cannot attach
/// an unbounded blob to a slashing report.
const MAX_BLOCK_HASH_LEN: usize = 128;
const MAX_SIGNATURE_LEN: usize = 8192;
const MAX_EVIDENCE_TAG_LEN: usize = 64;
const MAX_EVIDENCE_DATA_LEN: usize = 4096;

/// Reasons a report is structurally invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    ZeroOffender,
    NonConflictingHashes,
    MissingSignature,
    ImpossibleLivenessWindow,
    /// A liveness proof that expected no duties or missed none proves no offence.
    EmptyLivenessWindow,
    EmptyProofTag,
    InsufficientInvalidVoteCount,
    BlockHashTooLong,
    SignatureTooLong,
    TagTooLong,
    DataTooLong,
    Unverified,
    /// An opaque proof carries no data.
    EmptyProofData,
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EvidenceError::ZeroOffender => write!(f, "offender is the zero address"),
            EvidenceError::NonConflictingHashes => {
                write!(f, "double-sign proof references identical block hashes")
            }
            EvidenceError::MissingSignature => write!(f, "double-sign proof missing a signature"),
            EvidenceError::ImpossibleLivenessWindow => {
                write!(f, "liveness proof claims more missed than expected")
            }
            EvidenceError::EmptyLivenessWindow => {
                write!(f, "liveness proof expects no duties or misses none")
            }
            EvidenceError::EmptyProofTag => write!(f, "opaque proof has an empty tag"),
            EvidenceError::EmptyProofData => write!(f, "opaque proof has empty data"),
            EvidenceError::InsufficientInvalidVoteCount => write!(
                f,
                "invalid-signature-spam proof does not cross its threshold"
            ),
            EvidenceError::BlockHashTooLong => {
                write!(f, "double-sign proof block hash exceeds the byte bound")
            }
            EvidenceError::SignatureTooLong => {
                write!(f, "double-sign proof signature exceeds the byte bound")
            }
            EvidenceError::TagTooLong => write!(f, "opaque proof tag exceeds the byte bound"),
            EvidenceError::DataTooLong => write!(f, "opaque proof data exceeds the byte bound"),
            EvidenceError::Unverified => write!(f, "cannot slash on an unverified evidence report"),
        }
    }
}

impl std::error::Error for EvidenceError {}

/// A block hash as text without its `0x` prefix, lower case.
fn canonical_hash(hash: &str) -> String {
    let trimmed = hash.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    body.to_ascii_lowercase()
}

impl SlashingReport {
    /// Builds an [`ProofProvenance::Unverified`] report: the only thing a public constructor may
    /// certify. A verified report comes from the consensus-side constructors of this module,
    /// never from a claim.
    pub fn new(
        offender: Address,
        role: RoleId,
        proof: SlashingProof,
        reporter: Option<Address>,
    ) -> Self {
        Self {
            offender,
            role,
            proof,
            provenance: ProofProvenance::Unverified,
            reporter,
        }
    }

    /// The consensus side's constructor. Not `pub` on purpose.
    pub(crate) fn new_verified(
        offender: Address,
        role: RoleId,
        proof: SlashingProof,
        reporter: Option<Address>,
    ) -> Self {
        Self {
            offender,
            role,
            proof,
            provenance: ProofProvenance::ConsensusVerified,
            reporter,
        }
    }

    /// The report's provenance (the field is private).
    #[must_use]
    pub fn provenance(&self) -> ProofProvenance {
        self.provenance
    }

    pub fn condition(&self) -> SlashingCondition {
        self.proof.condition()
    }

    /// Domain-agnostic structural validation.
    pub fn validate_shape(&self) -> Result<(), EvidenceError> {
        if self.offender == Address::zero() {
            return Err(EvidenceError::ZeroOffender);
        }
        match &self.proof {
            SlashingProof::DoubleSign {
                block_hash_1,
                block_hash_2,
                signature_1,
                signature_2,
                ..
            } => {
                // The same hash in another spelling ("AA", "aa",
                // "0xaa") is still the same block, not a conflict, and an
                // empty / bare-"0x" string is not a block hash at all.
                let h1 = canonical_hash(block_hash_1);
                let h2 = canonical_hash(block_hash_2);
                if h1.is_empty() || h2.is_empty() || h1 == h2 {
                    return Err(EvidenceError::NonConflictingHashes);
                }
                if signature_1.is_empty() || signature_2.is_empty() {
                    return Err(EvidenceError::MissingSignature);
                }
                if block_hash_1.len() > MAX_BLOCK_HASH_LEN
                    || block_hash_2.len() > MAX_BLOCK_HASH_LEN
                {
                    return Err(EvidenceError::BlockHashTooLong);
                }
                if signature_1.len() > MAX_SIGNATURE_LEN || signature_2.len() > MAX_SIGNATURE_LEN {
                    return Err(EvidenceError::SignatureTooLong);
                }
            }
            SlashingProof::Liveness {
                window_start_epoch,
                window_end_epoch,
                missed,
                expected,
            } => {
                if window_start_epoch > window_end_epoch || missed > expected {
                    return Err(EvidenceError::ImpossibleLivenessWindow);
                }
                // `0 of 0` and `0 of N` are not a fault: without this a report
                // with nothing missed is a structurally valid offence.
                if *missed == 0 || *expected == 0 {
                    return Err(EvidenceError::EmptyLivenessWindow);
                }
            }
            SlashingProof::Other { tag, data } => {
                if tag.trim().is_empty() {
                    return Err(EvidenceError::EmptyProofTag);
                }
                if data.is_empty() {
                    return Err(EvidenceError::EmptyProofData);
                }
                if tag.len() > MAX_EVIDENCE_TAG_LEN {
                    return Err(EvidenceError::TagTooLong);
                }
                if data.len() > MAX_EVIDENCE_DATA_LEN {
                    return Err(EvidenceError::DataTooLong);
                }
            }
            SlashingProof::InvalidSignatureSpam {
                count, threshold, ..
            } => {
                if *threshold == 0 || *count < *threshold {
                    return Err(EvidenceError::InsufficientInvalidVoteCount);
                }
            }
        }
        Ok(())
    }

    /// Whether the registry is allowed to act on this report.
    pub fn is_actionable(&self) -> Result<(), EvidenceError> {
        self.validate_shape()?;
        match self.provenance() {
            ProofProvenance::ConsensusVerified => Ok(()),
            ProofProvenance::Unverified => Err(EvidenceError::Unverified),
        }
    }

    /// Relayer invalid proof - griefing/fronting/wrong-relay
    pub fn consensus_invalid_relay_proof(
        offender: Address,
        reason: String,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(
            offender,
            crate::role::roles::RELAYER,
            SlashingProof::Other {
                tag: "relayer_invalid_proof".into(),
                data: reason.into_bytes(),
            },
            reporter,
        )
    }

    /// Attester invalid attestation
    pub fn consensus_invalid_attester_proof(
        offender: Address,
        reason: String,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(
            offender,
            crate::role::roles::ATTESTER,
            SlashingProof::Other {
                tag: "attester_invalid_attestation".into(),
                data: reason.into_bytes(),
            },
            reporter,
        )
    }

    /// Content validator invalid validation
    pub fn consensus_invalid_content_validation(
        offender: Address,
        reason: String,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(
            offender,
            crate::role::roles::CONTENT_VALIDATOR,
            SlashingProof::Other {
                tag: "content_validator_malicious".into(),
                data: reason.into_bytes(),
            },
            reporter,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::role::roles;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    /// One hash in two spellings is not a double sign.
    #[test]
    fn spellings_of_one_hash_are_not_a_conflict() {
        for (a, b) in [("aa", "AA"), ("aa", "0xaa"), ("0XAA", "aa")] {
            let r = SlashingReport::new_verified(
                addr(1),
                roles::MASTER_VERIFIER,
                SlashingProof::DoubleSign {
                    height: 10,
                    block_hash_1: a.into(),
                    block_hash_2: b.into(),
                    signature_1: vec![1],
                    signature_2: vec![2],
                },
                None,
            );
            assert_eq!(r.validate_shape(), Err(EvidenceError::NonConflictingHashes));
        }
    }

    #[test]
    fn double_sign_shape_ok() {
        let r = SlashingReport::new_verified(
            addr(1),
            roles::MASTER_VERIFIER,
            SlashingProof::DoubleSign {
                height: 10,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        assert!(r.validate_shape().is_ok());
        assert!(r.is_actionable().is_ok());
        assert_eq!(r.condition(), SlashingCondition::DoubleSign);
    }

    #[test]
    fn identical_hashes_rejected() {
        let r = SlashingReport::new_verified(
            addr(1),
            roles::MASTER_VERIFIER,
            SlashingProof::DoubleSign {
                height: 10,
                block_hash_1: "aa".into(),
                block_hash_2: "aa".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        assert_eq!(r.validate_shape(), Err(EvidenceError::NonConflictingHashes));
    }

    #[test]
    fn unverified_is_not_actionable() {
        let r = SlashingReport::new(
            addr(1),
            roles::ATTESTER,
            SlashingProof::Liveness {
                window_start_epoch: 0,
                window_end_epoch: 10,
                missed: 5,
                expected: 10,
            },
            Some(addr(2)),
        );
        assert!(r.validate_shape().is_ok());
        assert_eq!(r.is_actionable(), Err(EvidenceError::Unverified));
    }

    #[test]
    fn oversized_block_hash_rejected() {
        let r = SlashingReport::new_verified(
            addr(1),
            roles::MASTER_VERIFIER,
            SlashingProof::DoubleSign {
                height: 10,
                block_hash_1: "a".repeat(MAX_BLOCK_HASH_LEN + 1),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        assert_eq!(r.validate_shape(), Err(EvidenceError::BlockHashTooLong));
    }

    #[test]
    fn oversized_signature_rejected() {
        let r = SlashingReport::new_verified(
            addr(1),
            roles::MASTER_VERIFIER,
            SlashingProof::DoubleSign {
                height: 10,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1u8; MAX_SIGNATURE_LEN + 1],
                signature_2: vec![2],
            },
            None,
        );
        assert_eq!(r.validate_shape(), Err(EvidenceError::SignatureTooLong));
    }

    #[test]
    fn oversized_opaque_tag_and_data_rejected() {
        let tag = SlashingReport::new_verified(
            addr(1),
            roles::RELAYER,
            SlashingProof::Other {
                tag: "x".repeat(MAX_EVIDENCE_TAG_LEN + 1),
                data: vec![0],
            },
            None,
        );
        assert_eq!(tag.validate_shape(), Err(EvidenceError::TagTooLong));

        let data = SlashingReport::new_verified(
            addr(1),
            roles::RELAYER,
            SlashingProof::Other {
                tag: "relayer_invalid_proof".into(),
                data: vec![0u8; MAX_EVIDENCE_DATA_LEN + 1],
            },
            None,
        );
        assert_eq!(data.validate_shape(), Err(EvidenceError::DataTooLong));
    }

    #[test]
    fn evidence_at_the_byte_bound_is_accepted() {
        // A report whose free-form fields sit exactly at the ceilings is
        // valid: the bound refuses only what is beyond it.
        let r = SlashingReport::new_verified(
            addr(1),
            roles::RELAYER,
            SlashingProof::Other {
                tag: "t".repeat(MAX_EVIDENCE_TAG_LEN),
                data: vec![0u8; MAX_EVIDENCE_DATA_LEN],
            },
            None,
        );
        assert!(r.validate_shape().is_ok());
    }

    #[test]
    fn zero_offender_rejected() {
        let r = SlashingReport::new_verified(
            Address::zero(),
            roles::RELAYER,
            SlashingProof::Liveness {
                window_start_epoch: 0,
                window_end_epoch: 10,
                missed: 5,
                expected: 10,
            },
            None,
        );
        assert_eq!(r.validate_shape(), Err(EvidenceError::ZeroOffender));
    }

    #[test]
    fn inverted_liveness_window_is_rejected() {
        let r = SlashingReport::new_verified(
            addr(1),
            roles::RELAYER,
            SlashingProof::Liveness {
                window_start_epoch: 12,
                window_end_epoch: 5,
                missed: 3,
                expected: 10,
            },
            None,
        );
        assert_eq!(
            r.validate_shape(),
            Err(EvidenceError::ImpossibleLivenessWindow)
        );
    }

    /// A report decoded from the wire is `Unverified`, whatever its bytes say. The field used to
    /// be public and to deserialize, so a submitter could certify its own report.
    #[test]
    fn a_decoded_report_cannot_certify_itself() {
        let certified = SlashingReport::consensus_invalid_relay_proof(
            Address::from([9u8; 32]),
            "spam".into(),
            None,
        );
        assert_eq!(certified.provenance(), ProofProvenance::ConsensusVerified);
        let wire = serde_json::to_string(&certified).unwrap();
        assert!(
            wire.contains("ConsensusVerified"),
            "the claim is on the wire: {wire}"
        );

        let decoded: SlashingReport = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded.provenance(), ProofProvenance::Unverified);
        assert_eq!(decoded.is_actionable(), Err(EvidenceError::Unverified));
        // The rest of the report survives the round trip.
        assert_eq!(decoded.offender, certified.offender);
        assert_eq!(decoded.proof, certified.proof);

        // A report with the field missing is `Unverified` too.
        let mut value: serde_json::Value = serde_json::from_str(&wire).unwrap();
        value.as_object_mut().unwrap().remove("provenance");
        let without: SlashingReport = serde_json::from_value(value).unwrap();
        assert_eq!(without.provenance(), ProofProvenance::Unverified);
    }

    #[test]
    fn empty_or_prefix_only_double_sign_hash_and_empty_opaque_payload_are_rejected() {
        for (h1, h2) in [("", "bb"), ("0x", "bb"), ("   ", "bb"), ("aa", "0X")] {
            let r = SlashingReport::new_verified(
                addr(1),
                roles::MASTER_VERIFIER,
                SlashingProof::DoubleSign {
                    height: 10,
                    block_hash_1: h1.into(),
                    block_hash_2: h2.into(),
                    signature_1: vec![1],
                    signature_2: vec![2],
                },
                None,
            );
            assert_eq!(
                r.validate_shape(),
                Err(EvidenceError::NonConflictingHashes),
                "hashes ({h1:?}, {h2:?}) must be rejected as empty"
            );
        }

        let ws_tag = SlashingReport::new_verified(
            addr(1),
            roles::RELAYER,
            SlashingProof::Other {
                tag: "   ".into(),
                data: vec![1],
            },
            None,
        );
        assert_eq!(ws_tag.validate_shape(), Err(EvidenceError::EmptyProofTag));

        let empty_data =
            SlashingReport::consensus_invalid_relay_proof(addr(1), String::new(), None);
        assert_eq!(
            empty_data.validate_shape(),
            Err(EvidenceError::EmptyProofData)
        );
    }
}
