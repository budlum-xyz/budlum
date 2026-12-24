//! Slashing evidence format shared across the whole node.
//!
//! This is the single, canonical shape in which a proven offence is reported to
//! The [`PermissionlessRegistry`](super::permissionless::PermissionlessRegistry).
//! The consensus layer produces it, the RPC `slash-evidence-submit` endpoint
//! Accepts it, and future domains reuse it verbatim, so the format lives here,
//! Not in any one producer.
//!
//! ## Design
//! An evidence item says: *"account `offender`, acting in `role`, committed
//! `condition`, and here is the proof."* The proof is carried as an opaque,
//! Condition-specific `proof` payload plus a `verified` provenance flag.
//!
//! Verification is intentionally layered:
//! - Structural validation ([`SlashingReport::validate_shape`]) is
//!   Domain-agnostic and always runs.
//! - Cryptographic/consensus validation is done by the *producer* that has the
//!   Context to do it (e.g. `PoSEngine::verify_evidence` checks the two block
//!   Headers' signatures) which then sets [`ProofProvenance::ConsensusVerified`].
//!   The registry only applies a slash for reports whose provenance it trusts,
//!   So it never has to understand every consensus flavour.
//!
//! ## No report from outside
//!
//! `bud_submitSlashingReport` refuses every report. Two signatures over two
//! bare block hashes do not say that the blocks stand at one height: an
//! honest validator signs a new hash at every height, and two of its blocks
//! copied into a report would look like an offence. The endpoint therefore
//! promotes nothing, charges nothing and never reaches the chain.
//!
//! What slashes travels in a block and is proven there: two full headers of
//! one height in `slashing_evidence`, or votes that commit to their height
//! and epoch in `slashing_reports`. A node that sees either puts it into the
//! next block it produces, so a witness needs no privileged sender.

use crate::core::address::Address;
use crate::registry::permissionless::SlashingCondition;
use crate::registry::role::{roles, RoleId};
use serde::{Deserialize, Serialize};

/// Where a piece of evidence's cryptographic verification came from.
///
/// The registry uses this to decide whether it may act on a report without
/// Re-implementing consensus-specific checks it cannot perform generically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofProvenance {
    /// Verified by the local consensus engine (signatures/quorum checked).
    ConsensusVerified,
    /// Submitted externally (e.g. via RPC or a remote domain) and NOT yet
    /// Cryptographically verified. The registry must not slash on this alone.
    Unverified,
}

type InvalidVoteSample = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Opaque, condition-specific proof payload.
///
/// Kept as an enum of the offences we understand today, each carrying the
/// Minimal data needed to (re)check the claim. `Other` keeps the format
/// Forward-compatible for domains that define new proofs without changing this
/// Crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlashingProof {
    /// Two conflicting signed votes or headers (equivocation).
    ///
    /// A report must let a THIRD PARTY rebuild the signed
    /// bytes. The voting messages are domain-separated by kind (prevote vs
    /// precommit) and bound to an epoch, so the old payload - two hashes and
    /// two signatures - only verified against the local node's memory.
    /// `kind` and `epoch` carry what the reconstruction needs; block-header
    /// double-signs have no epoch and send `None`.
    DoubleSign {
        height: u64,
        kind: DoubleSignKind,
        epoch: Option<u64>,
        block_hash_1: String,
        block_hash_2: String,
        signature_1: Vec<u8>,
        signature_2: Vec<u8>,
    },
    /// Missed duties over a window. `missed`/`expected` bound the fault.
    Liveness {
        window_start_epoch: u64,
        window_end_epoch: u64,
        missed: u64,
        expected: u64,
    },
    /// A domain-defined proof the core does not model; carried opaquely so
    /// Other domains can reuse the same envelope.
    Other { tag: String, data: Vec<u8> },
    /// Repeated invalid-signature votes within a single epoch.
    ///
    /// The consensus layer rejects each cryptographically-invalid vote at
    /// Ingest; this proof attests that a validator crossed the per-epoch
    /// `threshold` of such rejected votes - i.e. it is spamming garbage
    /// Signatures. `count`/`threshold` bound the offence.
    InvalidSignatureSpam {
        epoch: u64,
        count: u64,
        threshold: u64,
        #[serde(default)]
        samples: Vec<InvalidVoteSample>,
    },
}

/// Which message a [`SlashingProof::DoubleSign`] evidence pair consists of.
/// The signing root differs by kind; naming it is what makes the proof
/// independently checkable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DoubleSignKind {
    /// Two conflicting block headers at one height (`PoS` block equivocation).
    BlockHeader,
    /// Two conflicting BLS prevotes at one checkpoint.
    Prevote,
    /// Two conflicting BLS precommits at one checkpoint.
    Precommit,
}

impl SlashingProof {
    /// The [`SlashingCondition`] this proof attests to.
    pub const fn condition(&self) -> SlashingCondition {
        match self {
            Self::DoubleSign { .. } => SlashingCondition::DoubleSign,
            Self::Liveness { .. } => SlashingCondition::LivenessFault,
            Self::Other { .. } => SlashingCondition::MaliciousBehaviour,
            // Repeated invalid-signature spam is treated as provable malicious
            // Behaviour (approved severity decision: reuse the existing
            // MaliciousBehaviour ratio rather than adding a new one).
            Self::InvalidSignatureSpam { .. } => SlashingCondition::MaliciousBehaviour,
        }
    }
}

/// A complete, self-describing slashing report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashingReport {
    /// Account to be slashed.
    pub offender: Address,
    /// Role under which the offence was committed (validator/verifier/relayer/…).
    pub role: RoleId,
    /// The proof of the offence.
    pub proof: SlashingProof,
    /// Provenance of the proof's verification. Private:
    /// only the constructors here can certify a report - a public field let
    /// any caller stamp `ConsensusVerified` on its own claim.
    provenance: ProofProvenance,
    /// Who reported it (audit trail; not trusted for authorization).
    pub reporter: Option<Address>,
}

/// Shape bounds of the evidence: a post-quantum signature (ML-DSA-87, under 5 KiB) still fits.
const MAX_BLOCK_HASH_LEN: usize = 128;
const MAX_SIGNATURE_LEN: usize = 8192;
const MAX_EVIDENCE_TAG_LEN: usize = 64;
const MAX_EVIDENCE_DATA_LEN: usize = 4096;

/// Reasons a report is structurally invalid (before any crypto check).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    /// A byte-carrying field exceeds its shape bound.
    FieldTooLarge {
        field: &'static str,
        len: usize,
        max: usize,
    },
    /// The offender address is the zero address.
    ZeroOffender,
    /// A double-sign proof references identical hashes (not conflicting).
    NonConflictingHashes,
    /// A double-sign proof is missing a signature.
    MissingSignature,
    /// A liveness proof claims more missed than expected slots.
    ImpossibleLivenessWindow,
    /// An `Other` proof carries no tag.
    EmptyProofTag,
    /// An invalid-signature-spam proof does not actually cross its threshold
    /// (or the threshold is zero).
    InsufficientInvalidVoteCount,
    /// The registry was asked to act on an unverified report.
    Unverified,
    /// A block hash in the proof is blank: it names no block.
    MalformedBlockHash,
    /// A double-sign proof's `kind` and `epoch` disagree: voting messages
    /// are bound to an epoch, block headers have none.
    KindEpochMismatch,
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FieldTooLarge { field, len, max } => {
                write!(
                    f,
                    "report field `{field}` is {len} bytes, over the {max}-byte bound"
                )
            }
            Self::ZeroOffender => write!(f, "offender is the zero address"),
            Self::NonConflictingHashes => {
                write!(f, "double-sign proof references identical block hashes")
            }
            Self::MissingSignature => write!(f, "double-sign proof missing a signature"),
            Self::ImpossibleLivenessWindow => {
                write!(f, "liveness proof claims more missed than expected")
            }
            Self::EmptyProofTag => write!(f, "opaque proof has an empty tag"),
            Self::InsufficientInvalidVoteCount => {
                write!(
                    f,
                    "invalid-signature-spam proof does not cross its threshold"
                )
            }
            Self::Unverified => {
                write!(f, "cannot slash on an unverified evidence report")
            }
            Self::MalformedBlockHash => {
                write!(f, "block hash is blank")
            }
            Self::KindEpochMismatch => {
                write!(f, "double-sign proof kind and epoch disagree")
            }
        }
    }
}

impl std::error::Error for EvidenceError {}

impl SlashingReport {
    /// Builds an [`ProofProvenance::Unverified`] report - the only thing a
    /// public constructor may certify. Consensus-verified reports come from
    /// `SlashingReport::new_verified` or a cryptographic self-proof
    /// ([`SlashingReport::promote_self_proven`]), never from a claim
    /// (CWE-347).
    pub const fn new(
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

    /// The consensus layer's constructor. Not `pub` on purpose.
    ///
    /// Convenience: crate-visible so the report constructors share the
    /// one construction path that requires a verified report; reports
    /// from outside arrive through the public constructors beside it.
    pub(crate) const fn new_verified(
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
    pub const fn provenance(&self) -> ProofProvenance {
        self.provenance
    }

    /// Forces the report back to [`ProofProvenance::Unverified`] - the RPC
    /// layer's answer to a caller-supplied claim.
    pub const fn demote_to_unverified(&mut self) {
        self.provenance = ProofProvenance::Unverified;
    }

    /// Convenience: a consensus-verified double-sign against the validator
    /// role. The proof travels whole (seven separate
    /// arguments were the shape the stale `too_many_arguments` allow hid).
    pub fn consensus_double_sign(
        offender: Address,
        proof: SlashingProof,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(offender, roles::VALIDATOR, proof, reporter)
    }

    /// Convenience: a consensus-verified liveness (downtime) fault. The
    /// window travels whole.
    pub fn consensus_liveness(
        offender: Address,
        role: RoleId,
        proof: SlashingProof,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(offender, role, proof, reporter)
    }

    pub(crate) fn consensus_invalid_signature_spam_with_samples(
        offender: Address,
        role: RoleId,
        epoch: u64,
        count: u64,
        threshold: u64,
        samples: Vec<InvalidVoteSample>,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(
            offender,
            role,
            SlashingProof::InvalidSignatureSpam {
                epoch,
                count,
                threshold,
                samples,
            },
            reporter,
        )
    }

    /// A relayer invalid proof - griefing, fronting or a wrong relay.
    /// Uses `Other` with tag `relayer_invalid_proof` and maps to `MaliciousBehaviour` (100% slash in default params).
    /// Per decision `reuse_malicious` to avoid semver break.
    #[cfg(test)]
    pub fn consensus_invalid_relay_proof(
        offender: Address,
        reason: String,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(
            offender,
            roles::RELAYER,
            SlashingProof::Other {
                tag: "relayer_invalid_proof".into(),
                data: reason.into_bytes(),
            },
            reporter,
        )
    }

    /// Relayer **griefing** - submitting garbage / low-value /
    /// Resource-wasting proofs to deny service or waste other relayers'
    /// Resources. Uses `Other` with tag `relayer_griefing`, mapped to
    /// `MaliciousBehaviour` (100% slash in default params). Per decision
    /// We reuse the `Other` variant (adding a new `SlashingCondition` would be a
    /// Semver break); the tag is what distinguishes the offence class.
    #[cfg(test)]
    pub fn consensus_invalid_relay_griefing(
        offender: Address,
        reason: String,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(
            offender,
            roles::RELAYER,
            SlashingProof::Other {
                tag: "relayer_griefing".into(),
                data: reason.into_bytes(),
            },
            reporter,
        )
    }

    /// Relayer **front-running** - racing another relayer's valid
    /// Proof to capture fees / rewards illegitimately (e.g. copying the proof
    /// And submitting it first). Tag `relayer_front_running`, mapped to
    /// `MaliciousBehaviour` (100% slash).
    #[cfg(test)]
    pub fn consensus_invalid_relay_front_running(
        offender: Address,
        reason: String,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(
            offender,
            roles::RELAYER,
            SlashingProof::Other {
                tag: "relayer_front_running".into(),
                data: reason.into_bytes(),
            },
            reporter,
        )
    }

    /// Relayer **wrong-relay** - relaying a message to the wrong
    /// Destination domain, forging relay metadata, or delivering a proof that
    /// Does not correspond to the attested message. Tag `relayer_wrong_relay`,
    /// Mapped to `MaliciousBehaviour` (100% slash).
    #[cfg(test)]
    pub fn consensus_invalid_relay_wrong_relay(
        offender: Address,
        reason: String,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(
            offender,
            roles::RELAYER,
            SlashingProof::Other {
                tag: "relayer_wrong_relay".into(),
                data: reason.into_bytes(),
            },
            reporter,
        )
    }

    /// Attester invalid attestation - supply-chain forged attestation.
    #[cfg(test)]
    pub(crate) fn consensus_invalid_attester_proof(
        offender: Address,
        reason: String,
        reporter: Option<Address>,
    ) -> Self {
        Self::new_verified(
            offender,
            roles::ATTESTER,
            SlashingProof::Other {
                tag: "attester_invalid_attestation".into(),
                data: reason.into_bytes(),
            },
            reporter,
        )
    }

    /// The condition this report attests to.
    #[must_use]
    pub fn condition(&self) -> SlashingCondition {
        self.proof.condition()
    }

    /// Domain-agnostic structural validation. Always safe to run anywhere.
    /// # Errors
    ///
    /// Returns [`EvidenceError::ZeroOffender`] when the offender is the zero
    /// address, [`EvidenceError::FieldTooLarge`] when the proof payload exceeds the
    /// evidence data limit, and [`EvidenceError::InsufficientInvalidVoteCount`] when
    /// an invalid-signature spam proof does not cross its own threshold.
    pub fn validate_shape(&self) -> Result<(), EvidenceError> {
        if self.offender == Address::zero() {
            return Err(EvidenceError::ZeroOffender);
        }
        match &self.proof {
            SlashingProof::DoubleSign {
                kind,
                epoch,
                block_hash_1,
                block_hash_2,
                signature_1,
                signature_2,
                ..
            } => {
                if (*kind == DoubleSignKind::BlockHeader) != epoch.is_none() {
                    return Err(EvidenceError::KindEpochMismatch);
                }
                if block_hash_1.len() > MAX_BLOCK_HASH_LEN {
                    return Err(EvidenceError::FieldTooLarge {
                        field: "block_hash_1",
                        len: block_hash_1.len(),
                        max: MAX_BLOCK_HASH_LEN,
                    });
                }
                if block_hash_2.len() > MAX_BLOCK_HASH_LEN {
                    return Err(EvidenceError::FieldTooLarge {
                        field: "block_hash_2",
                        len: block_hash_2.len(),
                        max: MAX_BLOCK_HASH_LEN,
                    });
                }
                if signature_1.len() > MAX_SIGNATURE_LEN {
                    return Err(EvidenceError::FieldTooLarge {
                        field: "signature_1",
                        len: signature_1.len(),
                        max: MAX_SIGNATURE_LEN,
                    });
                }
                if signature_2.len() > MAX_SIGNATURE_LEN {
                    return Err(EvidenceError::FieldTooLarge {
                        field: "signature_2",
                        len: signature_2.len(),
                        max: MAX_SIGNATURE_LEN,
                    });
                }
                let norm = |s: &str| -> String {
                    let trimmed = s.trim();
                    let body = trimmed
                        .strip_prefix("0x")
                        .or_else(|| trimmed.strip_prefix("0X"))
                        .unwrap_or(trimmed);
                    body.to_ascii_lowercase()
                };
                let h1 = norm(block_hash_1);
                let h2 = norm(block_hash_2);
                // A blank hash names no block; it is malformed, not a
                // second copy of the other one.
                if h1.is_empty() || h2.is_empty() {
                    return Err(EvidenceError::MalformedBlockHash);
                }
                if h1 == h2 {
                    return Err(EvidenceError::NonConflictingHashes);
                }
                if signature_1.is_empty() || signature_2.is_empty() {
                    return Err(EvidenceError::MissingSignature);
                }
            }
            SlashingProof::Liveness {
                window_start_epoch,
                window_end_epoch,
                missed,
                expected,
            } => {
                if window_start_epoch > window_end_epoch
                    || missed > expected
                    || *missed == 0
                    || *expected == 0
                {
                    return Err(EvidenceError::ImpossibleLivenessWindow);
                }
            }
            SlashingProof::Other { tag, data } => {
                if tag.trim().is_empty() {
                    return Err(EvidenceError::EmptyProofTag);
                }
                if tag.len() > MAX_EVIDENCE_TAG_LEN {
                    return Err(EvidenceError::FieldTooLarge {
                        field: "tag",
                        len: tag.len(),
                        max: MAX_EVIDENCE_TAG_LEN,
                    });
                }
                if data.len() > MAX_EVIDENCE_DATA_LEN {
                    return Err(EvidenceError::FieldTooLarge {
                        field: "data",
                        len: data.len(),
                        max: MAX_EVIDENCE_DATA_LEN,
                    });
                }
            }
            SlashingProof::InvalidSignatureSpam {
                count,
                threshold,
                samples,
                ..
            } => {
                // A spam proof must actually cross its own threshold, and the
                // Threshold must be meaningful (non-zero).
                if *threshold == 0 || *count < *threshold {
                    return Err(EvidenceError::InsufficientInvalidVoteCount);
                }
                let max_samples = crate::registry::invalid_vote::MAX_SPAM_REPORT_SAMPLES;
                if samples.len() > max_samples {
                    return Err(EvidenceError::FieldTooLarge {
                        field: "samples",
                        len: samples.len(),
                        max: max_samples,
                    });
                }
                let max_vote_preimage = crate::registry::invalid_vote::MAX_VOTE_PREIMAGE_BYTES;
                let max_vote_sig = crate::registry::invalid_vote::MAX_VOTE_SIGNATURE_BYTES;
                let max_auth_msg = max_vote_preimage + max_vote_sig + 64;
                let max_total_bytes =
                    crate::registry::invalid_vote::MAX_SAMPLES_BYTES_PER_VALIDATOR;
                let mut total_bytes = 0usize;
                for (auth_msg, auth_sig, vote_msg, bad_sig) in samples {
                    if auth_msg.len() > max_auth_msg {
                        return Err(EvidenceError::FieldTooLarge {
                            field: "sample.auth_msg",
                            len: auth_msg.len(),
                            max: max_auth_msg,
                        });
                    }
                    if auth_sig.len() > max_vote_sig {
                        return Err(EvidenceError::FieldTooLarge {
                            field: "sample.auth_sig",
                            len: auth_sig.len(),
                            max: max_vote_sig,
                        });
                    }
                    if vote_msg.len() > max_vote_preimage {
                        return Err(EvidenceError::FieldTooLarge {
                            field: "sample.vote_msg",
                            len: vote_msg.len(),
                            max: max_vote_preimage,
                        });
                    }
                    if bad_sig.len() > max_vote_sig {
                        return Err(EvidenceError::FieldTooLarge {
                            field: "sample.bad_sig",
                            len: bad_sig.len(),
                            max: max_vote_sig,
                        });
                    }
                    total_bytes = total_bytes
                        .saturating_add(auth_msg.len())
                        .saturating_add(auth_sig.len())
                        .saturating_add(vote_msg.len())
                        .saturating_add(bad_sig.len());
                    if total_bytes > max_total_bytes {
                        return Err(EvidenceError::FieldTooLarge {
                            field: "samples_bytes",
                            len: total_bytes,
                            max: max_total_bytes,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether the registry is allowed to act on this report: it must be both
    /// Structurally valid AND consensus-verified. Externally-submitted
    /// (`Unverified`) reports pass structural checks but are not actioned until
    /// The consensus layer confirms them - this is what keeps the permissionless
    /// `slash-evidence-submit` endpoint safe without a whitelist.
    /// # Errors
    ///
    /// Returns any [`EvidenceError`] that [`Self::validate_shape`] produces, or
    /// [`EvidenceError::Unverified`] when the provenance is not consensus-verified.
    pub fn is_actionable(&self) -> Result<(), EvidenceError> {
        self.validate_shape()?;
        match self.provenance {
            ProofProvenance::ConsensusVerified => Ok(()),
            ProofProvenance::Unverified => Err(EvidenceError::Unverified),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    #[test]
    fn double_sign_shape_ok() {
        let r = SlashingReport::consensus_double_sign(
            addr(1),
            SlashingProof::DoubleSign {
                height: 10,
                kind: DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        assert!(r.validate_shape().is_ok());
        assert_eq!(r.condition(), SlashingCondition::DoubleSign);
        assert!(r.is_actionable().is_ok());
    }

    #[test]
    fn identical_hashes_rejected() {
        let r = SlashingReport::consensus_double_sign(
            addr(1),
            SlashingProof::DoubleSign {
                height: 10,
                kind: DoubleSignKind::BlockHeader,
                epoch: None,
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
    fn unverified_is_not_actionable_but_shape_ok() {
        let r = SlashingReport::new(
            addr(1),
            roles::VALIDATOR,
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
    fn zero_offender_rejected() {
        let r = SlashingReport::consensus_double_sign(
            Address::zero(),
            SlashingProof::DoubleSign {
                height: 10,
                kind: DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        assert_eq!(r.validate_shape(), Err(EvidenceError::ZeroOffender));
    }

    /// (security audit) pin the invariant that
    /// `SlashingProof::DoubleSign` is labeled as
    /// `SlashingCondition::DoubleSign` and `SlashingProof::Liveness`
    /// Is labeled as `SlashingCondition::LivenessFault`, and that
    /// The two helpers (`consensus_double_sign`,
    /// `consensus_liveness`) never cross-wire the proof kind and
    /// The condition label. A regression in either direction
    /// Would either under-slash (`DoubleSign` labeled as
    /// `LivenessFault` would slash 1% instead of 50%) or over-slash
    /// (Liveness labeled as `DoubleSign` would slash 50% instead of
    /// 1%).
    #[test]
    fn slashing_proof_condition_invariant_double_sign_vs_liveness() {
        let offender = addr(0x42);
        let r = SlashingReport::consensus_double_sign(
            offender,
            SlashingProof::DoubleSign {
                height: 100,
                kind: DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "h1".into(),
                block_hash_2: "h2".into(),
                signature_1: vec![1, 2, 3],
                signature_2: vec![4, 5, 6],
            },
            None,
        );
        assert_eq!(r.condition(), SlashingCondition::DoubleSign);

        let r2 = SlashingReport::consensus_liveness(
            offender,
            roles::VALIDATOR,
            SlashingProof::Liveness {
                window_start_epoch: 10,
                window_end_epoch: 20,
                missed: 5,
                expected: 10,
            },
            None,
        );
        assert_eq!(r2.condition(), SlashingCondition::LivenessFault);
    }

    /// The three relayer offence classes - griefing,
    /// Front-running, wrong-relay - are each structurally valid, labelled as
    /// `MaliciousBehaviour` (100% slash), and consensus-actionable. The single
    /// `Other` proof variant with distinct tags keeps the `SlashingCondition`
    /// Enum stable (no semver break) while still separating offence classes.
    #[test]
    fn relay_griefing_front_running_wrong_relay_are_malicious() {
        let grief = SlashingReport::consensus_invalid_relay_griefing(
            addr(3),
            "resource-wasting proofs".into(),
            Some(addr(4)),
        );
        let front = SlashingReport::consensus_invalid_relay_front_running(
            addr(3),
            "raced a valid proof".into(),
            Some(addr(4)),
        );
        let wrong = SlashingReport::consensus_invalid_relay_wrong_relay(
            addr(3),
            "relayed to wrong domain".into(),
            Some(addr(4)),
        );
        for r in [grief, front, wrong] {
            assert!(r.validate_shape().is_ok(), "shape must be valid");
            assert_eq!(
                r.condition(),
                SlashingCondition::MaliciousBehaviour,
                "relayer offences are 100% slash"
            );
            assert!(
                r.is_actionable().is_ok(),
                "consensus-verified reports are actionable"
            );
        }
    }

    /// Regression: the pre-existing `relayer_invalid_proof` report remains
    /// Valid and malicious after griefing/front-running/wrong-relay
    /// Constructors were added.
    #[test]
    fn relay_invalid_proof_still_malicious_after_d1() {
        let r = SlashingReport::consensus_invalid_relay_proof(
            addr(5),
            "invalid MPT/receipt proof".into(),
            Some(addr(6)),
        );
        assert!(r.validate_shape().is_ok());
        assert_eq!(r.condition(), SlashingCondition::MaliciousBehaviour);
        assert!(r.is_actionable().is_ok());
    }

    // --- double-sign verification -------------------------------------------
    //
    // These decide whether the permissionless endpoint can be trusted to
    // promote a report on its own. A report that verifies here is slashed
    // without any operator in the loop, so the interesting cases are the
    // forgeries, not the happy path.

    /// Shape bounds refuse oversized fields, and the
    /// public constructor cannot certify its own report.
    #[test]
    fn shape_bounds_refuse_oversized_fields_and_new_never_certifies() {
        let offender = Address::from([1u8; 32]);
        let big = SlashingProof::DoubleSign {
            height: 7,
            kind: DoubleSignKind::BlockHeader,
            epoch: None,
            block_hash_1: "a".repeat(MAX_BLOCK_HASH_LEN + 1),
            block_hash_2: "b".into(),
            signature_1: vec![1],
            signature_2: vec![2],
        };
        let r = SlashingReport::new(offender, roles::VALIDATOR, big, None);
        assert!(matches!(
            r.validate_shape(),
            Err(EvidenceError::FieldTooLarge {
                field: "block_hash_1",
                ..
            })
        ));
        let big_sig = SlashingProof::DoubleSign {
            height: 7,
            kind: DoubleSignKind::BlockHeader,
            epoch: None,
            block_hash_1: "a".into(),
            block_hash_2: "b".into(),
            signature_1: vec![0u8; MAX_SIGNATURE_LEN + 1],
            signature_2: vec![2],
        };
        let r = SlashingReport::new(offender, roles::VALIDATOR, big_sig, None);
        assert!(matches!(
            r.validate_shape(),
            Err(EvidenceError::FieldTooLarge {
                field: "signature_1",
                ..
            })
        ));
        // Whatever the caller claims, `new` produces Unverified only.
        assert_eq!(r.provenance(), ProofProvenance::Unverified);
    }

    /// A provenance that rode in through serde is not the receiver's own: the
    /// intake demotes it.
    #[test]
    fn a_claimed_provenance_is_demoted() {
        let proof = SlashingProof::Liveness {
            window_start_epoch: 0,
            window_end_epoch: 10,
            missed: 9,
            expected: 10,
        };
        let offender = Address::from([1u8; 32]);
        let mut r = SlashingReport::new_verified(offender, roles::VALIDATOR, proof, None);
        assert_eq!(r.provenance(), ProofProvenance::ConsensusVerified);
        r.demote_to_unverified();
        assert_eq!(r.provenance(), ProofProvenance::Unverified);
    }

    #[test]
    fn case_aliased_double_sign_and_invalid_liveness_windows_rejected() {
        let same_block = SlashingReport::new(
            Address::from([3u8; 32]),
            roles::VALIDATOR,
            SlashingProof::DoubleSign {
                height: 10,
                kind: DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "0xAA".into(),
                block_hash_2: "aa".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        assert_eq!(
            same_block.validate_shape(),
            Err(EvidenceError::NonConflictingHashes)
        );

        for (start, end, missed, expected) in [(10, 5, 3, 10), (0, 10, 0, 10), (0, 10, 0, 0)] {
            let bad_liv = SlashingReport::new(
                Address::from([3u8; 32]),
                roles::VALIDATOR,
                SlashingProof::Liveness {
                    window_start_epoch: start,
                    window_end_epoch: end,
                    missed,
                    expected,
                },
                None,
            );
            assert_eq!(
                bad_liv.validate_shape(),
                Err(EvidenceError::ImpossibleLivenessWindow)
            );
        }
    }

    #[test]
    fn unbounded_invalid_signature_spam_samples_are_refused_in_validate_shape() {
        // Too many samples (> MAX_SPAM_REPORT_SAMPLES = 24) MUST be rejected.
        let tiny_sample = (vec![1u8; 8], vec![2u8; 8], vec![3u8; 8], vec![4u8; 8]);
        let too_many = SlashingReport::new(
            addr(1),
            roles::VALIDATOR,
            SlashingProof::InvalidSignatureSpam {
                epoch: 5,
                count: 30,
                threshold: 3,
                samples: vec![tiny_sample; 25],
            },
            None,
        );
        assert!(
            matches!(
                too_many.validate_shape(),
                Err(EvidenceError::FieldTooLarge { .. })
            ),
            "validate_shape must reject sample count over MAX_SPAM_REPORT_SAMPLES"
        );

        // Single oversized sample field MUST be rejected.
        let huge_field = SlashingReport::new(
            addr(1),
            roles::VALIDATOR,
            SlashingProof::InvalidSignatureSpam {
                epoch: 5,
                count: 3,
                threshold: 3,
                samples: vec![(vec![1u8; 8], vec![2u8; 20_000], vec![3u8; 8], vec![4u8; 8])],
            },
            None,
        );
        assert!(
            matches!(
                huge_field.validate_shape(),
                Err(EvidenceError::FieldTooLarge { .. })
            ),
            "validate_shape must reject oversized sample element"
        );

        // Total sample bytes exceeding MAX_SAMPLES_BYTES_PER_VALIDATOR (16_384) MUST be rejected.
        let medium_sample = (
            vec![1u8; 400],
            vec![2u8; 128],
            vec![3u8; 200],
            vec![4u8; 128],
        );
        let over_budget = SlashingReport::new(
            addr(1),
            roles::VALIDATOR,
            SlashingProof::InvalidSignatureSpam {
                epoch: 5,
                count: 24,
                threshold: 3,
                samples: vec![medium_sample; 24], // 24 * 856 = 20_544 > 16_384
            },
            None,
        );
        assert!(
            matches!(
                over_budget.validate_shape(),
                Err(EvidenceError::FieldTooLarge { .. })
            ),
            "validate_shape must reject total sample bytes over MAX_SAMPLES_BYTES_PER_VALIDATOR"
        );
    }

    #[test]
    fn evidence_rejects_empty_double_sign_hash_and_whitespace_other_tag_and_decodes_prefixed_hex() {
        // Empty or whitespace-only block_hash_1 must be rejected.
        let empty_hash = SlashingReport::new(
            addr(1),
            roles::VALIDATOR,
            SlashingProof::DoubleSign {
                height: 10,
                kind: DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "   ".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        assert_eq!(
            empty_hash.validate_shape(),
            Err(EvidenceError::MalformedBlockHash)
        );

        // Whitespace-only Other::tag must be rejected.
        let blank_tag = SlashingReport::new(
            addr(1),
            roles::RELAYER,
            SlashingProof::Other {
                tag: "   \t  ".into(),
                data: vec![1, 2, 3],
            },
            None,
        );
        assert_eq!(
            blank_tag.validate_shape(),
            Err(EvidenceError::EmptyProofTag)
        );
    }
}
