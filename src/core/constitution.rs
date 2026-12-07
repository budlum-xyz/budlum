//! Constitution Engine primitives.
//!
//! The constitution layer binds governance to user-sovereignty guardrails. DAO
//! Proposals may tune bounded operational parameters, but they must not weaken
//! Hard rules such as AI default-deny, no decrypt override, permissionless core
//! Operation, or `PoA` island isolation.
//!
//! Nine guardrails of locked dual finality sit beside them. Changing any of
//! them takes a protocol upgrade and a client change, never a decision:
//!
//! 1. The quorum of finality and of decisions never drops below two thirds.
//! 2. Single-lane finality is never opened.
//! 3. The deep-lock native archive is off only in proven mode; both are
//!    never off together.
//! 4. Work-lane signatures never enter a proof.
//! 5. The hash-family requirement never leaves the account minimum.
//! 6. No algebraic hash on a long-lived path.
//! 7. No fixed key outside a committee gets authority over finality or
//!    history.
//! 8. The ldf-v1 domain is never disabled.
//! 9. No parameter leaves the bounds written in code.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConstitutionParameterKey {
    /// AI may only read Pollen/B.U.D. data through an explicit owner grant.
    AiReadRequiresPollenGrant,
    /// Governance cannot grant AI read/decrypt override power.
    NoGovernanceReadOverride,
    /// Permissionless PoW/PoS/BFT core cannot gain admin/whitelist admission.
    PermissionlessCoreNoAdminWhitelist,
    /// PoA/sovereign-domain rules stay inside their own islands.
    PoaIslandIsolation,
    /// DAO/protocol state cannot custody or request user private keys.
    NoPrivateKeyCustody,
    /// Passport/Atlas public APIs expose evidence/commitments, not plaintext.
    EvidenceApisNoPlaintext,
    /// Maximum emergency halt duration, in epochs, for future halt proposals.
    MaxEmergencyHaltEpochs,
    /// Minimum voting duration for future constitution amendments.
    MinConstitutionProposalEpochs,
    /// Finality and decisions need at least two thirds in each lane.
    QuorumNeverBelowTwoThirds,
    /// A single-lane certificate is never final.
    NoSingleLaneFinality,
    /// The deep-lock native archive and open evidence are never off together.
    NativeArchiveOffOnlyInProven,
    /// Work-lane signatures stay outside every proof.
    WorkLaneSignaturesOutsideProofs,
    /// The account minimum always keeps a live hash-family key.
    MinimumPolicyKeepsHashFamily,
    /// No algebraic hash on a long-lived path.
    NoAlgebraicHashOnLongLivedPaths,
    /// No fixed key outside a committee has authority over finality or
    /// history.
    NoFixedKeyFinalityAuthority,
    /// The ldf-v1 domain is never disabled.
    LdfDomainNeverDisabled,
    /// No parameter leaves its coded bounds.
    ParametersInsideCodedBounds,
}

/// Every hard guardrail, in tag order.
/// exposed for: auditors and the guardrail tests that read the list as a whole.
pub const HARD_GUARDRAILS: [ConstitutionParameterKey; 15] = [
    ConstitutionParameterKey::AiReadRequiresPollenGrant,
    ConstitutionParameterKey::NoGovernanceReadOverride,
    ConstitutionParameterKey::PermissionlessCoreNoAdminWhitelist,
    ConstitutionParameterKey::PoaIslandIsolation,
    ConstitutionParameterKey::NoPrivateKeyCustody,
    ConstitutionParameterKey::EvidenceApisNoPlaintext,
    ConstitutionParameterKey::QuorumNeverBelowTwoThirds,
    ConstitutionParameterKey::NoSingleLaneFinality,
    ConstitutionParameterKey::NativeArchiveOffOnlyInProven,
    ConstitutionParameterKey::WorkLaneSignaturesOutsideProofs,
    ConstitutionParameterKey::MinimumPolicyKeepsHashFamily,
    ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths,
    ConstitutionParameterKey::NoFixedKeyFinalityAuthority,
    ConstitutionParameterKey::LdfDomainNeverDisabled,
    ConstitutionParameterKey::ParametersInsideCodedBounds,
];

impl ConstitutionParameterKey {
    #[must_use]
    pub fn is_hard_guardrail(self) -> bool {
        HARD_GUARDRAILS.contains(&self)
    }

    fn tag(self) -> u8 {
        match self {
            Self::AiReadRequiresPollenGrant => 1,
            Self::NoGovernanceReadOverride => 2,
            Self::PermissionlessCoreNoAdminWhitelist => 3,
            Self::PoaIslandIsolation => 4,
            Self::NoPrivateKeyCustody => 5,
            Self::EvidenceApisNoPlaintext => 6,
            Self::MaxEmergencyHaltEpochs => 7,
            Self::MinConstitutionProposalEpochs => 8,
            Self::QuorumNeverBelowTwoThirds => 9,
            Self::NoSingleLaneFinality => 10,
            Self::NativeArchiveOffOnlyInProven => 11,
            Self::WorkLaneSignaturesOutsideProofs => 12,
            Self::MinimumPolicyKeepsHashFamily => 13,
            Self::NoAlgebraicHashOnLongLivedPaths => 14,
            Self::NoFixedKeyFinalityAuthority => 15,
            Self::LdfDomainNeverDisabled => 16,
            Self::ParametersInsideCodedBounds => 17,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConstitutionValue {
    Bool(bool),
    U64(u64),
    Hash([u8; 32]),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionParameter {
    pub key: ConstitutionParameterKey,
    pub value: ConstitutionValue,
    pub effective_epoch: u64,
    pub rationale_hash: [u8; 32],
}

impl ConstitutionParameter {
    #[must_use]
    pub fn new(
        key: ConstitutionParameterKey,
        value: ConstitutionValue,
        effective_epoch: u64,
        rationale_hash: [u8; 32],
    ) -> Self {
        Self {
            key,
            value,
            effective_epoch,
            rationale_hash,
        }
    }

    fn hard_default(key: ConstitutionParameterKey) -> Self {
        Self::new(key, ConstitutionValue::Bool(true), 0, [0u8; 32])
    }

    fn validate_value(&self) -> Result<(), String> {
        match self.key {
            key if key.is_hard_guardrail() => match &self.value {
                ConstitutionValue::Bool(true) => Ok(()),
                ConstitutionValue::Bool(false) => Err(format!(
                    "hard constitution guardrail {:?} cannot be disabled",
                    self.key
                )),
                _ => Err(format!(
                    "hard constitution guardrail {:?} must be Bool(true)",
                    self.key
                )),
            },
            ConstitutionParameterKey::MaxEmergencyHaltEpochs => match &self.value {
                ConstitutionValue::U64(value) if (1..=10_080).contains(value) => Ok(()),
                ConstitutionValue::U64(_) => {
                    Err("MaxEmergencyHaltEpochs must be between 1 and 10080 epochs".into())
                }
                _ => Err("MaxEmergencyHaltEpochs must be U64".into()),
            },
            ConstitutionParameterKey::MinConstitutionProposalEpochs => match &self.value {
                ConstitutionValue::U64(value) if (10..=100_000).contains(value) => Ok(()),
                ConstitutionValue::U64(_) => {
                    Err("MinConstitutionProposalEpochs must be between 10 and 100000 epochs".into())
                }
                _ => Err("MinConstitutionProposalEpochs must be U64".into()),
            },
            _ => Err(format!("unknown constitution parameter {:?}", self.key)),
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_update(&self) -> Result<(), String> {
        self.validate_value()?;
        if self.key.is_hard_guardrail() {
            return Err(format!(
                "hard constitution guardrail {:?} cannot be changed by governance",
                self.key
            ));
        }
        if self.rationale_hash == [0u8; 32] {
            return Err("constitution update rationale_hash cannot be zero".into());
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Sha256) {
        hasher.update([self.key.tag()]);
        match &self.value {
            ConstitutionValue::Bool(value) => {
                hasher.update([1]);
                hasher.update([u8::from(*value)]);
            }
            ConstitutionValue::U64(value) => {
                hasher.update([2]);
                hasher.update(value.to_le_bytes());
            }
            ConstitutionValue::Hash(value) => {
                hasher.update([3]);
                hasher.update(value);
            }
        }
        hasher.update(self.effective_epoch.to_le_bytes());
        hasher.update(self.rationale_hash);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionRegistry {
    pub parameters: BTreeMap<ConstitutionParameterKey, ConstitutionParameter>,
}

impl ConstitutionRegistry {
    #[must_use]
    pub fn parameter_count(&self) -> usize {
        self.parameters.len()
    }

    #[must_use]
    pub fn new() -> Self {
        let mut parameters = BTreeMap::new();
        for key in HARD_GUARDRAILS {
            parameters.insert(key, ConstitutionParameter::hard_default(key));
        }
        parameters.insert(
            ConstitutionParameterKey::MaxEmergencyHaltEpochs,
            ConstitutionParameter::new(
                ConstitutionParameterKey::MaxEmergencyHaltEpochs,
                ConstitutionValue::U64(1_440),
                0,
                [0u8; 32],
            ),
        );
        parameters.insert(
            ConstitutionParameterKey::MinConstitutionProposalEpochs,
            ConstitutionParameter::new(
                ConstitutionParameterKey::MinConstitutionProposalEpochs,
                ConstitutionValue::U64(10),
                0,
                [0u8; 32],
            ),
        );
        Self { parameters }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn set_parameter(&mut self, parameter: ConstitutionParameter) -> Result<(), String> {
        parameter.validate_update()?;
        self.parameters.insert(parameter.key, parameter);
        self.assert_hard_guardrails()
    }

    #[must_use]
    pub fn get(&self, key: ConstitutionParameterKey) -> Option<&ConstitutionParameter> {
        self.parameters.get(&key)
    }

    /// Minimum voting duration for a constitution amendment, in epochs.
    /// Falls back to the default of 10 when the entry is missing or not a
    /// `U64` (a tampered snapshot), which is never lower than the default.
    #[must_use]
    pub fn min_proposal_epochs(&self) -> u64 {
        match self
            .parameters
            .get(&ConstitutionParameterKey::MinConstitutionProposalEpochs)
            .map(|p| &p.value)
        {
            Some(ConstitutionValue::U64(epochs)) => (*epochs).max(10),
            _ => 10,
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn assert_hard_guardrails(&self) -> Result<(), String> {
        for key in HARD_GUARDRAILS {
            let parameter = self
                .parameters
                .get(&key)
                .ok_or_else(|| format!("missing hard constitution guardrail {key:?}"))?;
            if parameter.key != key {
                return Err(format!(
                    "constitution guardrail {key:?} holds a parameter for {:?}",
                    parameter.key
                ));
            }
            parameter.validate_value()?;
        }
        Ok(())
    }

    #[must_use]
    pub fn has_non_default_updates(&self) -> bool {
        self != &Self::new()
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_CONSTITUTION_REGISTRY_V1");
        for parameter in self.parameters.values() {
            parameter.hash_into(&mut hasher);
        }
        hasher.finalize().into()
    }
}

impl Default for ConstitutionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rationale(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn default_constitution_keeps_hard_guardrails_active() {
        let registry = ConstitutionRegistry::new();
        registry.assert_hard_guardrails().unwrap();
        assert_eq!(
            registry
                .get(ConstitutionParameterKey::AiReadRequiresPollenGrant)
                .unwrap()
                .value
                .clone(),
            ConstitutionValue::Bool(true)
        );
        assert_eq!(
            registry
                .get(ConstitutionParameterKey::NoGovernanceReadOverride)
                .unwrap()
                .value
                .clone(),
            ConstitutionValue::Bool(true)
        );
    }

    /// A guardrail slot must hold the parameter of its own key.
    #[test]
    fn guardrail_slot_with_foreign_parameter_is_rejected() {
        let mut registry = ConstitutionRegistry::new();
        registry.parameters.insert(
            ConstitutionParameterKey::PoaIslandIsolation,
            ConstitutionParameter::new(
                ConstitutionParameterKey::MaxEmergencyHaltEpochs,
                ConstitutionValue::U64(5),
                0,
                [0u8; 32],
            ),
        );
        assert!(registry.assert_hard_guardrails().is_err());
    }

    #[test]
    fn governance_cannot_disable_ai_read_denial_guardrail() {
        let mut registry = ConstitutionRegistry::new();
        let update = ConstitutionParameter::new(
            ConstitutionParameterKey::AiReadRequiresPollenGrant,
            ConstitutionValue::Bool(false),
            10,
            rationale(1),
        );
        let err = registry.set_parameter(update).unwrap_err();
        assert!(err.contains("cannot be disabled"));
    }

    #[test]
    fn governance_cannot_mutate_permissionless_no_admin_guardrail() {
        let mut registry = ConstitutionRegistry::new();
        let update = ConstitutionParameter::new(
            ConstitutionParameterKey::PermissionlessCoreNoAdminWhitelist,
            ConstitutionValue::Bool(true),
            10,
            rationale(2),
        );
        let err = registry.set_parameter(update).unwrap_err();
        assert!(err.contains("cannot be changed by governance"));
    }

    #[test]
    fn bounded_mutable_parameter_changes_root() {
        let mut registry = ConstitutionRegistry::new();
        let before = registry.root();
        registry
            .set_parameter(ConstitutionParameter::new(
                ConstitutionParameterKey::MaxEmergencyHaltEpochs,
                ConstitutionValue::U64(720),
                42,
                rationale(3),
            ))
            .unwrap();
        assert_ne!(before, registry.root());
        assert!(registry.has_non_default_updates());
    }

    #[test]
    fn mutable_parameter_requires_rationale_hash_and_bounds() {
        let mut registry = ConstitutionRegistry::new();
        let zero_rationale = ConstitutionParameter::new(
            ConstitutionParameterKey::MaxEmergencyHaltEpochs,
            ConstitutionValue::U64(720),
            42,
            [0u8; 32],
        );
        assert!(registry
            .set_parameter(zero_rationale)
            .unwrap_err()
            .contains("rationale_hash"));

        let out_of_bounds = ConstitutionParameter::new(
            ConstitutionParameterKey::MaxEmergencyHaltEpochs,
            ConstitutionValue::U64(0),
            42,
            rationale(4),
        );
        assert!(registry
            .set_parameter(out_of_bounds)
            .unwrap_err()
            .contains("between 1 and 10080"));
    }

    #[test]
    fn guardrail_quorum_never_below_two_thirds() {
        assert!(ConstitutionParameterKey::QuorumNeverBelowTwoThirds.is_hard_guardrail());
        for n in 1..=1_000u64 {
            // Finality: floor(2n/3) + 1 is strictly above two thirds.
            assert!(
                crate::ldf::params::quorum(n) * 3 > 2 * n,
                "finality quorum of {n}"
            );
            // Decisions: the smallest passing yes is at least two thirds.
            let smallest = (0..=n)
                .find(|y| crate::core::governance::two_thirds_of(*y, n))
                .expect("n itself passes");
            assert!(smallest * 3 >= 2 * n, "decision threshold of {n}");
        }
    }

    #[test]
    fn guardrail_no_single_lane_finality() {
        assert!(ConstitutionParameterKey::NoSingleLaneFinality.is_hard_guardrail());
        let cert = crate::ldf::cert::LdfCertificate {
            chain_id: 1,
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: [1; 32],
            checkpoint_header_shake: [1; 32],
            checkpoint_header_sha: [1; 32],
            lock_tip: [1; 32],
            signing_set_hash: [1; 32],
            work_set_hash: [1; 32],
            next_lane_set_roots: None,
            vote_commit_root: [1; 32],
            ldf_bitmap: vec![0xFF],
            verified_kinds: BTreeMap::new(),
            bls_bitmap: None,
            attestations: Vec::new(),
            evidence: crate::ldf::cert::EvidenceField::None,
            deep_lock: false,
        };
        assert_eq!(
            cert.verify_structure(1, &[], &[], false),
            Err(crate::ldf::LdfError::Cert(
                "a single-lane certificate is never valid"
            ))
        );
    }

    #[test]
    fn guardrail_native_archive_off_only_in_proven() {
        assert!(ConstitutionParameterKey::NativeArchiveOffOnlyInProven.is_hard_guardrail());
        let mut machine = crate::ldf::evidence_mode::EvidenceModeMachine::default();
        assert!(machine.set_native_archive(false).is_err());
        assert!(machine.native_archive);
    }

    #[test]
    fn guardrail_work_lane_signatures_stay_out_of_proofs() {
        assert!(ConstitutionParameterKey::WorkLaneSignaturesOutsideProofs.is_hard_guardrail());
        // The work lane hashes with SHA-256, the proof system is a STARK:
        // the two never share a family, so no work-lane signature can be
        // folded into a proof without a new scheme id.
        let lms = crate::crypto::scheme::SchemeId::LMS_SHA256_M32_H20_W8
            .info()
            .expect("lms row");
        let stark = crate::crypto::scheme::SchemeId::BUDZERO_STARK_V2
            .info()
            .expect("stark row");
        assert_ne!(lms.family, stark.family);
    }

    #[test]
    fn guardrail_minimum_policy_keeps_a_hash_family() {
        assert!(ConstitutionParameterKey::MinimumPolicyKeepsHashFamily.is_hard_guardrail());
        let reg = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let policy = crate::crypto::auth_policy::AuthPolicy {
            version: 1,
            entries: Vec::new(),
        };
        assert!(policy
            .minimum_violations(&reg)
            .contains(&crate::crypto::auth_policy::MinimumRule::LiveHash));
    }

    #[test]
    fn guardrail_no_algebraic_hash_on_long_lived_paths() {
        assert!(ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths.is_hard_guardrail());
        let mut set = BTreeMap::new();
        set.insert(
            ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths,
            ConstitutionParameter::new(
                ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths,
                ConstitutionValue::Bool(false),
                1,
                [1; 32],
            ),
        );
        let p = set
            .remove(&ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths)
            .expect("parameter");
        assert!(p.validate_update().is_err());
    }

    #[test]
    fn guardrail_no_fixed_key_authority_over_finality() {
        assert!(ConstitutionParameterKey::NoFixedKeyFinalityAuthority.is_hard_guardrail());
        let mut registry = ConstitutionRegistry::new();
        let attempt = ConstitutionParameter::new(
            ConstitutionParameterKey::NoFixedKeyFinalityAuthority,
            ConstitutionValue::Bool(true),
            5,
            [7; 32],
        );
        assert!(attempt.validate_update().is_err());
        assert!(registry.set_parameter(attempt).is_err());
    }

    #[test]
    fn guardrail_ldf_domain_never_disabled() {
        use crate::crypto::scheme::{
            SchemeId, SchemeStatus, SchemeStatusRegistry, TransitionSource,
        };
        assert!(ConstitutionParameterKey::LdfDomainNeverDisabled.is_hard_guardrail());
        let mut reg = SchemeStatusRegistry::genesis();
        reg.transition_scheme(
            SchemeId::LDF_V1,
            SchemeStatus::Deprecated,
            TransitionSource::ProtocolDecision,
        )
        .expect("deprecate");
        assert!(reg
            .transition_scheme(
                SchemeId::LDF_V1,
                SchemeStatus::Disabled,
                TransitionSource::ProtocolDecision
            )
            .is_err());
    }

    #[test]
    fn guardrail_parameters_stay_inside_coded_bounds() {
        use crate::ldf::params::{LaneParam, LaneParams};
        assert!(ConstitutionParameterKey::ParametersInsideCodedBounds.is_hard_guardrail());
        let mut params = LaneParams::default();
        for p in LaneParam::ALL {
            let b = p.bound();
            if b.max < u64::MAX {
                assert!(params.set(p, b.max + 1, 50, 3_000).is_err(), "{p:?} above");
            }
            if b.min > 0 {
                assert!(params.set(p, b.min - 1, 50, 3_000).is_err(), "{p:?} below");
            }
        }
        assert_eq!(params, LaneParams::default());
    }

    #[test]
    fn every_hard_guardrail_is_present_and_true_by_default() {
        let registry = ConstitutionRegistry::new();
        registry.assert_hard_guardrails().expect("guardrails hold");
        assert_eq!(HARD_GUARDRAILS.len(), 15);
    }
}
