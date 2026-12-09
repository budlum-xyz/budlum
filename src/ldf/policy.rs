//! The decision-controlled LDF state: what the new proposal types of the
//! dual-lane decision change.
//!
//! WIRING: held by `GovernanceState::ldf` in `src/core/governance.rs`; the
//! proposal types are checked in `GovernanceState::create_proposal` and
//! applied by `AccountState::execute_proposal_on_chain` in
//! `src/core/account.rs`.
//!
//! Every value here moves only through a passed decision, and every move is
//! checked against the coded bounds and the hard guardrails: the
//! hash-family requirement of the minimum policy stays, the native archive
//! is off only in `Proven`, a proof set once recorded is never deleted, and
//! the parameters never leave their coded bounds.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::evidence_mode::{EvidenceModeMachine, LdfEvidenceMode, ModeTrigger, ProvenConditions};
use super::grade::HashFamily;
use super::params::{LaneParam, LaneParams, ParamError};
use crate::crypto::scheme::SchemeId;

/// The finality policy of the chain, as the global header names it in
/// `finality_policy_id`: a checkpoint is final only with the LDF certificate
/// of both lanes, each at `floor(2T/3) + 1` of its own total, in every mode.
/// The id moves only with a protocol version, never by a parameter, so a
/// header naming another policy is refused instead of lowering a threshold
/// silently.
pub const FINALITY_POLICY_LDF_V1: u32 = 1;

/// The network minimum every account policy must meet. Each flag requires
/// one key family; the hash-family flag can never be cleared (guardrail 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MinimumPolicyRule {
    /// A classical transaction key.
    pub classical: bool,
    /// A live hash-based transaction key (BUDL or SLH-DSA).
    pub live_hash: bool,
    /// An ML-DSA-87 transaction key.
    pub ml_dsa_87: bool,
    /// A root key.
    pub root: bool,
}

impl Default for MinimumPolicyRule {
    fn default() -> Self {
        Self {
            classical: true,
            live_hash: true,
            ml_dsa_87: true,
            root: true,
        }
    }
}

impl MinimumPolicyRule {
    /// Refuse a rule without the hash-family requirement.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Guardrail`] when `live_hash` is cleared.
    pub const fn validate(&self) -> Result<(), PolicyError> {
        if !self.live_hash {
            return Err(PolicyError::Guardrail(
                "the minimum policy keeps its hash-family requirement",
            ));
        }
        Ok(())
    }
}

/// The digests of the evidence a `Proven` decision carries: one per
/// condition the code cannot measure itself. The dual-lane decision is the
/// proposal; the shadow-epoch count is read from the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProvenEvidence {
    /// Proof bytes below half the opening bytes they replace.
    pub proof_size: [u8; 32],
    /// Proving time below half an epoch on the reference machine.
    pub proving_time: [u8; 32],
    /// Peak memory below the reference bound.
    pub peak_memory: [u8; 32],
    /// Soundness recomputed at 128 bits in the proven regime.
    pub soundness: [u8; 32],
    /// The shadow-epoch record.
    pub shadow_record: [u8; 32],
    /// The external audit of circuit and verifier.
    pub external_audit: [u8; 32],
    /// The recursion criteria.
    pub recursion: [u8; 32],
}

impl ProvenEvidence {
    const fn digests(&self) -> [[u8; 32]; 7] {
        [
            self.proof_size,
            self.proving_time,
            self.peak_memory,
            self.soundness,
            self.shadow_record,
            self.external_audit,
            self.recursion,
        ]
    }

    /// Every digest present and no two alike: one document cannot stand for
    /// two conditions.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Evidence`] naming what is missing.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let digests = self.digests();
        if digests.iter().any(|d| d == &[0u8; 32]) {
            return Err(PolicyError::Evidence("an evidence digest is missing"));
        }
        for (i, a) in digests.iter().enumerate() {
            if digests.iter().skip(i + 1).any(|b| b == a) {
                return Err(PolicyError::Evidence(
                    "one digest stands for two conditions",
                ));
            }
        }
        Ok(())
    }
}

/// A recorded proof parameter set. Old sets are never deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofParameterSet {
    /// The verifier key digest.
    pub verifier_key_digest: [u8; 32],
    /// The epoch the set was recorded.
    pub recorded_epoch: u64,
}

/// The class a native lane kind belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LaneKindClass {
    /// A staked quorum (signing-lane shape).
    StakedQuorum,
    /// A work-backed committee (work-lane shape).
    WorkCommittee,
}

/// A registered native lane kind. Its hash family is derived from the
/// scheme table, never declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLaneKind {
    /// Its class.
    pub class: LaneKindClass,
    /// The scheme its post-quantum signatures use.
    pub scheme: u16,
    /// The derived hash family.
    pub hash_family: HashFamily,
}

/// The hash family a scheme's signatures rest on, derived from the scheme
/// table. `None` for a scheme that is not hash-based.
#[must_use]
pub const fn hash_family_of(scheme: SchemeId) -> Option<HashFamily> {
    match scheme {
        SchemeId::SLH_DSA_SHAKE_256S
        | SchemeId::SLH_DSA_SHAKE_256F
        | SchemeId::BUDL_L5_H24
        | SchemeId::BUDL_L5_H20
        | SchemeId::BUDL_L5_H16
        | SchemeId::BUDL_L5_H12 => Some(HashFamily::ShakeKeccak),
        SchemeId::LMS_SHA256_M32_H20_W8 => Some(HashFamily::Sha2),
        _ => None,
    }
}

/// The cut-off of a classical scheme: verification only from `deprecated`,
/// nothing from `disabled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassicalCutoff {
    /// The epoch the scheme becomes verification-only.
    pub deprecated_epoch: u64,
    /// The epoch nothing is accepted.
    pub disabled_epoch: u64,
}

/// A decided protocol upgrade.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolUpgrade {
    /// The new protocol version.
    pub version: u32,
    /// The epoch it takes effect.
    pub activation_epoch: u64,
    /// The digest of the released client artefact.
    pub artifact_digest: [u8; 32],
}

/// Why an LDF decision was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// A hard guardrail.
    Guardrail(&'static str),
    /// A lane parameter outside its bounds or relations.
    Param(ParamError),
    /// The evidence mode machine refused the step.
    Mode(&'static str),
    /// Missing or malformed evidence.
    Evidence(&'static str),
    /// A malformed field.
    Invalid(&'static str),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Guardrail(s) => write!(f, "guardrail: {s}"),
            Self::Param(e) => write!(f, "lane parameter: {e}"),
            Self::Mode(s) => write!(f, "evidence mode: {s}"),
            Self::Evidence(s) => write!(f, "evidence: {s}"),
            Self::Invalid(s) => write!(f, "invalid: {s}"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl From<ParamError> for PolicyError {
    fn from(e: ParamError) -> Self {
        Self::Param(e)
    }
}

/// The decision-controlled LDF state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LdfPolicyState {
    /// The lane parameters.
    pub lane_params: LaneParams,
    /// The epoch-evidence mode machine.
    pub evidence: EvidenceModeMachine,
    /// The epoch shadow mode began, while in `Shadow`.
    pub shadow_since: Option<u64>,
    /// The network minimum of account policies.
    pub minimum_rule: MinimumPolicyRule,
    /// Every proof parameter set ever recorded, by id.
    pub proof_sets: BTreeMap<u32, ProofParameterSet>,
    /// The active proof parameter set.
    pub active_proof_set: Option<u32>,
    /// Registered native lane kinds, by kind id.
    pub lane_kinds: BTreeMap<u16, NativeLaneKind>,
    /// Decided classical cut-offs, by scheme id.
    pub classical_cutoffs: BTreeMap<u16, ClassicalCutoff>,
    /// The last decided protocol upgrade.
    pub protocol: Option<ProtocolUpgrade>,
}

impl LdfPolicyState {
    /// Whether nothing was ever decided: the governance root then hashes
    /// nothing for this state.
    #[must_use]
    pub fn is_genesis(&self) -> bool {
        *self == Self::default()
    }

    /// Commitment for the governance root.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let encoded = bincode::serialize(self).unwrap_or_default();
        super::hash::shake_tagged(
            b"BDLM_LDF_POLICY_V1",
            &[&super::hash::len32(&encoded), &encoded],
        )
    }

    /// Set one lane parameter.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Param`] outside the coded bounds or relations.
    pub fn set_lane_param(
        &mut self,
        param: LaneParam,
        value: u64,
        epoch_len: u64,
        slot_ms: u64,
    ) -> Result<(), PolicyError> {
        self.lane_params.set(param, value, epoch_len, slot_ms)?;
        Ok(())
    }

    /// Set the witness and archive parameters together; nothing changes when
    /// one is refused.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Param`] outside the coded bounds or relations.
    pub fn set_witness_archive(
        &mut self,
        retention_blocks: u64,
        epoch_blob_ttl_epochs: u64,
        sample_openings: u64,
        epoch_len: u64,
        slot_ms: u64,
    ) -> Result<(), PolicyError> {
        let mut next = self.lane_params.clone();
        next.set(
            LaneParam::WitnessRetentionBlocks,
            retention_blocks,
            epoch_len,
            slot_ms,
        )?;
        next.set(
            LaneParam::EpochBlobTtlEpochs,
            epoch_blob_ttl_epochs,
            epoch_len,
            slot_ms,
        )?;
        next.set(
            LaneParam::SampleOpenings,
            sample_openings,
            epoch_len,
            slot_ms,
        )?;
        self.lane_params = next;
        Ok(())
    }

    /// Replace the minimum policy rule.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Guardrail`] for a rule without the hash family.
    pub fn set_minimum_rule(&mut self, rule: MinimumPolicyRule) -> Result<(), PolicyError> {
        rule.validate()?;
        self.minimum_rule = rule;
        Ok(())
    }

    /// Move the evidence mode by decision. `Proven` needs the evidence
    /// digests, a recorded active proof set and the shadow epochs.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] for a step the mode table refuses or evidence that
    /// does not hold.
    pub fn set_evidence_mode(
        &mut self,
        to: LdfEvidenceMode,
        evidence: Option<&ProvenEvidence>,
        current_epoch: u64,
    ) -> Result<(), PolicyError> {
        let mut conditions = ProvenConditions {
            dual_lane_decision: true,
            ..ProvenConditions::default()
        };
        if to == LdfEvidenceMode::Proven {
            let evidence = evidence.ok_or(PolicyError::Evidence(
                "a proven decision carries its evidence digests",
            ))?;
            evidence.validate()?;
            let shadow_epochs = self
                .shadow_since
                .map_or(0, |since| current_epoch.saturating_sub(since));
            conditions = ProvenConditions {
                proof_under_half_the_openings: true,
                proving_under_half_an_epoch: true,
                memory_under_bound: true,
                soundness_recomputed: true,
                shadow_epochs_clean: shadow_epochs
                    >= self.lane_params.get(LaneParam::ShadowMinEpochs),
                external_audit: true,
                dual_lane_decision: true,
                recursion_criteria: true,
            };
        }
        let circuit_running = self.active_proof_set.is_some();
        self.evidence
            .transition(to, ModeTrigger::Decision, circuit_running, &conditions)
            .map_err(|_| PolicyError::Mode("the mode table refuses this step"))?;
        self.shadow_since = (to == LdfEvidenceMode::Shadow).then_some(current_epoch);
        Ok(())
    }

    /// Record and activate a proof parameter set. A recorded id keeps its
    /// verifier key forever.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Invalid`] for a zero digest or an id recorded with
    /// another key.
    pub fn activate_proof_set(
        &mut self,
        set_id: u32,
        verifier_key_digest: [u8; 32],
        current_epoch: u64,
    ) -> Result<(), PolicyError> {
        if verifier_key_digest == [0u8; 32] {
            return Err(PolicyError::Invalid("zero verifier key digest"));
        }
        match self.proof_sets.get(&set_id) {
            Some(set) if set.verifier_key_digest != verifier_key_digest => {
                return Err(PolicyError::Invalid(
                    "a recorded proof set keeps its verifier key",
                ));
            }
            Some(_) => {}
            None => {
                self.proof_sets.insert(
                    set_id,
                    ProofParameterSet {
                        verifier_key_digest,
                        recorded_epoch: current_epoch,
                    },
                );
            }
        }
        self.active_proof_set = Some(set_id);
        Ok(())
    }

    /// Register a native lane kind; the hash family comes from the scheme
    /// table.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Invalid`] for a scheme that is not hash-based or a
    /// kind already registered.
    pub fn register_lane_kind(
        &mut self,
        kind: u16,
        class: LaneKindClass,
        scheme: u16,
    ) -> Result<(), PolicyError> {
        let hash_family = hash_family_of(SchemeId(scheme)).ok_or(PolicyError::Invalid(
            "a native lane signs with a hash-based scheme",
        ))?;
        if self.lane_kinds.contains_key(&kind) {
            return Err(PolicyError::Invalid("the lane kind is already registered"));
        }
        self.lane_kinds.insert(
            kind,
            NativeLaneKind {
                class,
                scheme,
                hash_family,
            },
        );
        Ok(())
    }

    /// Decide a classical scheme's cut-off.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Invalid`] for a scheme other than BLS12-381 or
    /// Ed25519, or epochs out of order or in the past.
    pub fn set_classical_cutoff(
        &mut self,
        scheme: u16,
        deprecated_epoch: u64,
        disabled_epoch: u64,
        current_epoch: u64,
    ) -> Result<(), PolicyError> {
        check_classical_cutoff(scheme, deprecated_epoch, disabled_epoch)?;
        if deprecated_epoch <= current_epoch {
            return Err(PolicyError::Invalid("the cut-off lies in the past"));
        }
        self.classical_cutoffs.insert(
            scheme,
            ClassicalCutoff {
                deprecated_epoch,
                disabled_epoch,
            },
        );
        Ok(())
    }

    /// The decided status of a classical scheme at `epoch`, if a cut-off
    /// was decided.
    ///
    /// WIRING: the BLS gate reads it once the node runs the signing lane (`docs/pq/LDF_DESIGN.md` section 18).
    #[must_use]
    pub fn classical_status(
        &self,
        scheme: u16,
        epoch: u64,
    ) -> Option<crate::crypto::scheme::SchemeStatus> {
        use crate::crypto::scheme::SchemeStatus;
        let cutoff = self.classical_cutoffs.get(&scheme)?;
        Some(if epoch >= cutoff.disabled_epoch {
            SchemeStatus::Disabled
        } else if epoch >= cutoff.deprecated_epoch {
            SchemeStatus::Deprecated
        } else {
            SchemeStatus::Active
        })
    }

    /// Record a protocol upgrade.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Invalid`] for a version that does not move forward,
    /// an activation in the past or a zero artefact digest.
    pub fn upgrade_protocol(
        &mut self,
        upgrade: ProtocolUpgrade,
        current_epoch: u64,
    ) -> Result<(), PolicyError> {
        check_protocol_upgrade(&upgrade)?;
        if upgrade.activation_epoch <= current_epoch {
            return Err(PolicyError::Invalid(
                "the activation epoch lies in the past",
            ));
        }
        if self.protocol.is_some_and(|p| upgrade.version <= p.version) {
            return Err(PolicyError::Invalid(
                "the protocol version must move forward",
            ));
        }
        self.protocol = Some(upgrade);
        Ok(())
    }
}

/// The shape checks of a classical cut-off, usable at proposal time.
///
/// # Errors
///
/// [`PolicyError::Invalid`] for a scheme other than BLS12-381 or Ed25519 or
/// epochs out of order.
pub const fn check_classical_cutoff(
    scheme: u16,
    deprecated_epoch: u64,
    disabled_epoch: u64,
) -> Result<(), PolicyError> {
    if scheme != SchemeId::ED25519.0 && scheme != SchemeId::BLS12381_MINSIG.0 {
        return Err(PolicyError::Invalid(
            "a classical cut-off names BLS12-381 or Ed25519",
        ));
    }
    if disabled_epoch <= deprecated_epoch {
        return Err(PolicyError::Invalid(
            "the disabled epoch follows the deprecated epoch",
        ));
    }
    Ok(())
}

/// The shape checks of a protocol upgrade, usable at proposal time.
///
/// # Errors
///
/// [`PolicyError::Invalid`] for a zero version or artefact digest.
pub const fn check_protocol_upgrade(upgrade: &ProtocolUpgrade) -> Result<(), PolicyError> {
    if upgrade.version == 0 {
        return Err(PolicyError::Invalid("zero protocol version"));
    }
    let mut rest: &[u8] = &upgrade.artifact_digest;
    while let [first, tail @ ..] = rest {
        if *first != 0 {
            return Ok(());
        }
        rest = tail;
    }
    Err(PolicyError::Invalid("zero artefact digest"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH_LEN: u64 = 100;
    const SLOT_MS: u64 = 1_000;

    fn evidence() -> ProvenEvidence {
        ProvenEvidence {
            proof_size: [1; 32],
            proving_time: [2; 32],
            peak_memory: [3; 32],
            soundness: [4; 32],
            shadow_record: [5; 32],
            external_audit: [6; 32],
            recursion: [7; 32],
        }
    }

    #[test]
    fn the_minimum_rule_keeps_the_hash_family() {
        let mut state = LdfPolicyState::default();
        let weaker = MinimumPolicyRule {
            ml_dsa_87: false,
            ..MinimumPolicyRule::default()
        };
        assert_eq!(state.set_minimum_rule(weaker), Ok(()));
        let without_hash = MinimumPolicyRule {
            live_hash: false,
            ..MinimumPolicyRule::default()
        };
        assert!(matches!(
            state.set_minimum_rule(without_hash),
            Err(PolicyError::Guardrail(_))
        ));
        assert_eq!(state.minimum_rule, weaker);
    }

    #[test]
    fn a_lane_parameter_stays_inside_its_coded_bounds() {
        let mut state = LdfPolicyState::default();
        assert!(state
            .set_lane_param(LaneParam::WorkCommitteeSeats, 64, EPOCH_LEN, SLOT_MS)
            .is_ok());
        assert_eq!(state.lane_params.get(LaneParam::WorkCommitteeSeats), 64);
        assert!(state
            .set_lane_param(LaneParam::WorkCommitteeSeats, 4_096, EPOCH_LEN, SLOT_MS)
            .is_err());
        assert_eq!(state.lane_params.get(LaneParam::WorkCommitteeSeats), 64);
    }

    #[test]
    fn witness_and_archive_parameters_move_together_or_not_at_all() {
        let mut state = LdfPolicyState::default();
        assert!(state
            .set_witness_archive(200_000, 2_000, 32, EPOCH_LEN, SLOT_MS)
            .is_ok());
        assert_eq!(state.lane_params.get(LaneParam::SampleOpenings), 32);
        let before = state.clone();
        assert!(state
            .set_witness_archive(300_000, 3_000, 1, EPOCH_LEN, SLOT_MS)
            .is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn proven_needs_the_evidence_a_proof_set_and_the_shadow_epochs() {
        let mut state = LdfPolicyState::default();
        // No circuit running: shadow is refused.
        assert!(state
            .set_evidence_mode(LdfEvidenceMode::Shadow, None, 1)
            .is_err());
        state.activate_proof_set(1, [9; 32], 1).unwrap();
        state
            .set_evidence_mode(LdfEvidenceMode::Shadow, None, 1)
            .unwrap();
        assert_eq!(state.shadow_since, Some(1));
        // Missing evidence.
        assert!(state
            .set_evidence_mode(LdfEvidenceMode::Proven, None, 20_000)
            .is_err());
        // One digest for two conditions.
        let mut doubled = evidence();
        doubled.recursion = doubled.proof_size;
        assert!(state
            .set_evidence_mode(LdfEvidenceMode::Proven, Some(&doubled), 20_000)
            .is_err());
        // Too few shadow epochs.
        assert!(state
            .set_evidence_mode(LdfEvidenceMode::Proven, Some(&evidence()), 100)
            .is_err());
        state
            .set_evidence_mode(LdfEvidenceMode::Proven, Some(&evidence()), 20_000)
            .unwrap();
        assert_eq!(state.evidence.mode, LdfEvidenceMode::Proven);
        assert_eq!(state.shadow_since, None);
    }

    #[test]
    fn a_recorded_proof_set_is_never_rekeyed() {
        let mut state = LdfPolicyState::default();
        state.activate_proof_set(1, [9; 32], 1).unwrap();
        state.activate_proof_set(2, [8; 32], 2).unwrap();
        assert!(state.activate_proof_set(1, [7; 32], 3).is_err());
        state.activate_proof_set(1, [9; 32], 3).unwrap();
        assert_eq!(state.active_proof_set, Some(1));
        assert_eq!(state.proof_sets.len(), 2);
    }

    #[test]
    fn a_lane_kind_takes_its_hash_family_from_the_scheme_table() {
        let mut state = LdfPolicyState::default();
        state
            .register_lane_kind(
                7,
                LaneKindClass::WorkCommittee,
                SchemeId::LMS_SHA256_M32_H20_W8.0,
            )
            .unwrap();
        assert_eq!(state.lane_kinds[&7].hash_family, HashFamily::Sha2);
        assert!(state
            .register_lane_kind(8, LaneKindClass::StakedQuorum, SchemeId::ED25519.0)
            .is_err());
        assert!(state
            .register_lane_kind(7, LaneKindClass::StakedQuorum, SchemeId::BUDL_L5_H24.0)
            .is_err());
    }

    #[test]
    fn a_classical_cutoff_names_a_classical_scheme_in_order() {
        let mut state = LdfPolicyState::default();
        let bls = SchemeId::BLS12381_MINSIG.0;
        assert!(state.set_classical_cutoff(bls, 10, 5, 1).is_err());
        assert!(state
            .set_classical_cutoff(SchemeId::ML_DSA_87.0, 10, 20, 1)
            .is_err());
        state.set_classical_cutoff(bls, 10, 20, 1).unwrap();
        use crate::crypto::scheme::SchemeStatus;
        assert_eq!(state.classical_status(bls, 9), Some(SchemeStatus::Active));
        assert_eq!(
            state.classical_status(bls, 10),
            Some(SchemeStatus::Deprecated)
        );
        assert_eq!(
            state.classical_status(bls, 20),
            Some(SchemeStatus::Disabled)
        );
    }

    #[test]
    fn the_protocol_version_only_moves_forward() {
        let mut state = LdfPolicyState::default();
        let up = |version| ProtocolUpgrade {
            version,
            activation_epoch: 50,
            artifact_digest: [1; 32],
        };
        state.upgrade_protocol(up(2), 1).unwrap();
        assert!(state.upgrade_protocol(up(2), 1).is_err());
        assert!(state.upgrade_protocol(up(3), 60).is_err());
        assert!(state
            .upgrade_protocol(
                ProtocolUpgrade {
                    artifact_digest: [0; 32],
                    ..up(4)
                },
                1
            )
            .is_err());
    }

    #[test]
    fn an_untouched_state_is_genesis() {
        let mut state = LdfPolicyState::default();
        assert!(state.is_genesis());
        let genesis = state.commitment();
        state.activate_proof_set(1, [9; 32], 1).unwrap();
        assert!(!state.is_genesis());
        assert_ne!(state.commitment(), genesis);
    }
}
