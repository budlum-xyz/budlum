//! Constitution Engine primitives.
//!
//! The constitution layer binds governance to user-sovereignty guardrails. DAO
//! proposals may tune bounded operational parameters, but they must not weaken
//! hard rules such as AI default-deny, no decrypt override, permissionless core
//! operation, or `PoA` island isolation.
//!
//! Eleven further hard rules protect the two-lane finality design. They are
//! listed in [`FINALITY_GUARDRAILS`] and enforced by the functions of
//! [`guard`], which the paths they protect call. No decision changes them;
//! only a client release does.
//!
//! WIRING: library - check_quorum, check_signers_per_lane, check_proof_statement_scheme, check_policy_minimum, check_long_lived_hash, check_finality_authority: the rules stand ready for paths the tree does not have yet. The coded quorums are const-asserted with `quorum_holds`, and no quorum is read from configuration; no consensus object carries per-lane signers, no proof states a signature, no network minimum policy, no algebraic long-lived hash and no fixed-key finality claim exists. The path that introduces one calls its check.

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
    /// No finality or decision quorum is below two thirds.
    QuorumAtLeastTwoThirds,
    /// Finality needs both lanes; a single lane never finalizes.
    FinalityNeedsBothLanes,
    /// With deep lock records off, the evidence mode must be `Proven`; the
    /// two are never off together.
    DeepLockOrProvenEvidence,
    /// Lane B signatures (and LMS, ML-DSA and BLS signatures) are never
    /// statements inside a proof.
    NoLaneSignatureInProofs,
    /// The network's minimum account policy keeps its hash-family key.
    PolicyMinimumKeepsHashFamily,
    /// No algebraic hash on a long-lived path (addresses, roots, history).
    NoAlgebraicHashOnLongLivedPaths,
    /// No fixed-key signature outside the two lanes gets finality or
    /// history authority.
    NoOffLaneAuthority,
    /// The finality domain (`0x0601`) is never disabled.
    FinalityDomainStaysEnabled,
    /// No parameter leaves the bounds written in the code.
    ParametersWithinCodedBounds,
    /// A consensus signature object carries one signer per lane: no
    /// committee certificate, aggregator role or multi-signer lock.
    OneSignerPerLane,
    /// No decision passes while either lane is empty.
    NoDecisionWithEmptyLane,
}

/// The hard rules of the two-lane finality design, in order.
pub const FINALITY_GUARDRAILS: [ConstitutionParameterKey; 11] = [
    ConstitutionParameterKey::QuorumAtLeastTwoThirds,
    ConstitutionParameterKey::FinalityNeedsBothLanes,
    ConstitutionParameterKey::DeepLockOrProvenEvidence,
    ConstitutionParameterKey::NoLaneSignatureInProofs,
    ConstitutionParameterKey::PolicyMinimumKeepsHashFamily,
    ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths,
    ConstitutionParameterKey::NoOffLaneAuthority,
    ConstitutionParameterKey::FinalityDomainStaysEnabled,
    ConstitutionParameterKey::ParametersWithinCodedBounds,
    ConstitutionParameterKey::OneSignerPerLane,
    ConstitutionParameterKey::NoDecisionWithEmptyLane,
];

/// Every hard guardrail: the six sovereignty rules, then the eleven
/// finality rules.
pub const HARD_GUARDRAILS: [ConstitutionParameterKey; 17] = [
    ConstitutionParameterKey::AiReadRequiresPollenGrant,
    ConstitutionParameterKey::NoGovernanceReadOverride,
    ConstitutionParameterKey::PermissionlessCoreNoAdminWhitelist,
    ConstitutionParameterKey::PoaIslandIsolation,
    ConstitutionParameterKey::NoPrivateKeyCustody,
    ConstitutionParameterKey::EvidenceApisNoPlaintext,
    ConstitutionParameterKey::QuorumAtLeastTwoThirds,
    ConstitutionParameterKey::FinalityNeedsBothLanes,
    ConstitutionParameterKey::DeepLockOrProvenEvidence,
    ConstitutionParameterKey::NoLaneSignatureInProofs,
    ConstitutionParameterKey::PolicyMinimumKeepsHashFamily,
    ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths,
    ConstitutionParameterKey::NoOffLaneAuthority,
    ConstitutionParameterKey::FinalityDomainStaysEnabled,
    ConstitutionParameterKey::ParametersWithinCodedBounds,
    ConstitutionParameterKey::OneSignerPerLane,
    ConstitutionParameterKey::NoDecisionWithEmptyLane,
];

impl ConstitutionParameterKey {
    #[must_use]
    pub fn is_hard_guardrail(self) -> bool {
        !matches!(
            self,
            Self::MaxEmergencyHaltEpochs | Self::MinConstitutionProposalEpochs
        )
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
            Self::QuorumAtLeastTwoThirds => 9,
            Self::FinalityNeedsBothLanes => 10,
            Self::DeepLockOrProvenEvidence => 11,
            Self::NoLaneSignatureInProofs => 12,
            Self::PolicyMinimumKeepsHashFamily => 13,
            Self::NoAlgebraicHashOnLongLivedPaths => 14,
            Self::NoOffLaneAuthority => 15,
            Self::FinalityDomainStaysEnabled => 16,
            Self::ParametersWithinCodedBounds => 17,
            Self::OneSignerPerLane => 18,
            Self::NoDecisionWithEmptyLane => 19,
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
            other => Err(format!("constitution key {other:?} has no value rule")),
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

/// A finality guardrail a path was about to break.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardrailViolation {
    /// The rule that refused.
    pub guardrail: ConstitutionParameterKey,
    /// What the path asked for.
    pub detail: String,
}

impl std::fmt::Display for GuardrailViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "guardrail {:?} refused: {}", self.guardrail, self.detail)
    }
}

impl std::error::Error for GuardrailViolation {}

/// The checks behind the eleven finality guardrails. Each path a guardrail
/// protects calls its check; a check never repairs its input, it refuses.
pub mod guard {
    use super::{ConstitutionParameterKey as Key, GuardrailViolation};
    use crate::crypto::scheme::{SchemeFamily, SchemeId, SchemeStatus};

    fn refuse(guardrail: Key, detail: String) -> Result<(), GuardrailViolation> {
        Err(GuardrailViolation { guardrail, detail })
    }

    /// Whether `numerator / denominator` is a proper fraction of at least
    /// two thirds. An overflowing pair is refused rather than rounded.
    #[must_use]
    pub const fn quorum_holds(numerator: u64, denominator: u64) -> bool {
        if denominator == 0 || numerator > denominator {
            return false;
        }
        match (numerator.checked_mul(3), denominator.checked_mul(2)) {
            (Some(votes), Some(total)) => votes >= total,
            _ => false,
        }
    }

    /// Rule 1: no finality or decision quorum below two thirds.
    ///
    /// # Errors
    ///
    /// The fraction is below two thirds, improper, or has a zero
    /// denominator.
    pub fn check_quorum(numerator: u64, denominator: u64) -> Result<(), GuardrailViolation> {
        if quorum_holds(numerator, denominator) {
            return Ok(());
        }
        refuse(
            Key::QuorumAtLeastTwoThirds,
            format!("quorum {numerator}/{denominator} is below two thirds"),
        )
    }

    /// Rule 2: a block is final only when both lanes reached their quorum.
    ///
    /// # Errors
    ///
    /// Either lane is missing.
    pub fn check_finality_lanes(
        lane_a_quorum: bool,
        lane_b_quorum: bool,
    ) -> Result<(), GuardrailViolation> {
        if lane_a_quorum && lane_b_quorum {
            return Ok(());
        }
        refuse(
            Key::FinalityNeedsBothLanes,
            format!("lane A quorum {lane_a_quorum}, lane B quorum {lane_b_quorum}"),
        )
    }

    /// How the history of a chain is checked by a newcomer: by replaying the
    /// deep lock records (`Open`) or by a validity proof (`Proven`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EvidenceMode {
        /// History is checked against the deep lock records.
        Open,
        /// History is checked by a validity proof.
        Proven,
    }

    /// Rule 3: deep lock records may be off only while the evidence mode is
    /// `Proven`; the two are never off together.
    ///
    /// # Errors
    ///
    /// Deep lock records are off and the mode is `Open`.
    pub fn check_deep_lock_and_evidence(
        deep_lock_records: bool,
        mode: EvidenceMode,
    ) -> Result<(), GuardrailViolation> {
        if deep_lock_records || mode == EvidenceMode::Proven {
            return Ok(());
        }
        refuse(
            Key::DeepLockOrProvenEvidence,
            "deep lock records are off while the evidence mode is Open".into(),
        )
    }

    /// Rule 4: lane B signatures, and LMS, ML-DSA and BLS signatures, are
    /// never statements inside a proof.
    ///
    /// # Errors
    ///
    /// The scheme is one of those, or the table does not list it.
    pub fn check_proof_statement_scheme(scheme: SchemeId) -> Result<(), GuardrailViolation> {
        let family = scheme.info().map(|info| info.family);
        let refused = scheme == SchemeId::LMS_SHA256
            || scheme == SchemeId::BLS12381_MINSIG
            || matches!(family, Some(SchemeFamily::Lattice) | None);
        if !refused {
            return Ok(());
        }
        refuse(
            Key::NoLaneSignatureInProofs,
            format!("scheme 0x{:04x} cannot be proven inside a proof", scheme.0),
        )
    }

    /// Rule 5: the network's minimum account policy keeps a hash-family
    /// transaction key.
    ///
    /// # Errors
    ///
    /// No listed key is of the hash family.
    pub fn check_policy_minimum(families: &[SchemeFamily]) -> Result<(), GuardrailViolation> {
        if families.contains(&SchemeFamily::Hash) {
            return Ok(());
        }
        refuse(
            Key::PolicyMinimumKeepsHashFamily,
            "the minimum policy has no hash-family key".into(),
        )
    }

    /// The hash a path commits with.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HashKind {
        /// SHAKE-256 or SHA3-256 (Keccak family).
        Keccak,
        /// SHA-256 (SHA-2 family).
        Sha2,
        /// BLAKE3.
        Blake3,
        /// An arithmetic hash over a prime field, such as Poseidon.
        Algebraic,
    }

    /// Rule 6: no algebraic hash on a long-lived path. Proof-internal
    /// hashing is not a long-lived path and does not call this check.
    ///
    /// # Errors
    ///
    /// The hash is algebraic.
    pub fn check_long_lived_hash(path: &str, kind: HashKind) -> Result<(), GuardrailViolation> {
        if kind != HashKind::Algebraic {
            return Ok(());
        }
        refuse(
            Key::NoAlgebraicHashOnLongLivedPaths,
            format!("{path} commits with an algebraic hash"),
        )
    }

    /// Who vouches for a finality or history claim.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Authority {
        /// The pair seal and the accumulated votes of both lanes.
        Lanes,
        /// A key fixed outside the two lanes (an operator, a ceremony, an
        /// authority set of another domain).
        FixedKey,
    }

    /// Rule 7: no fixed-key signature outside the two lanes gets finality or
    /// history authority.
    ///
    /// # Errors
    ///
    /// The authority is a fixed key.
    pub fn check_finality_authority(
        claim: &str,
        authority: Authority,
    ) -> Result<(), GuardrailViolation> {
        if authority == Authority::Lanes {
            return Ok(());
        }
        refuse(
            Key::NoOffLaneAuthority,
            format!("{claim} rests on a fixed key outside the lanes"),
        )
    }

    /// Rule 8: the finality domain is never disabled.
    ///
    /// # Errors
    ///
    /// The step would disable the finality domain.
    pub fn check_scheme_step(scheme: SchemeId, to: SchemeStatus) -> Result<(), GuardrailViolation> {
        if scheme != SchemeId::LDF_PAIR_SEAL || to != SchemeStatus::Disabled {
            return Ok(());
        }
        refuse(
            Key::FinalityDomainStaysEnabled,
            "the finality domain 0x0601 cannot be disabled".into(),
        )
    }

    /// Rule 9: a parameter stays inside the bounds written in the code.
    ///
    /// # Errors
    ///
    /// The value is outside `min..=max`.
    pub fn check_bounds(
        name: &str,
        value: u64,
        min: u64,
        max: u64,
    ) -> Result<(), GuardrailViolation> {
        if (min..=max).contains(&value) {
            return Ok(());
        }
        refuse(
            Key::ParametersWithinCodedBounds,
            format!("{name} = {value} is outside {min}..={max}"),
        )
    }

    /// Rule 9 for a parameter set with its own validation: the set's
    /// refusal becomes this guardrail's refusal.
    ///
    /// # Errors
    ///
    /// The set's own validation refused.
    pub fn check_validated(
        name: &str,
        validation: Result<(), String>,
    ) -> Result<(), GuardrailViolation> {
        match validation {
            Ok(()) => Ok(()),
            Err(reason) => refuse(
                Key::ParametersWithinCodedBounds,
                format!("{name}: {reason}"),
            ),
        }
    }

    /// Rule 10: a consensus signature object carries exactly one signer per
    /// lane.
    ///
    /// # Errors
    ///
    /// Either lane has no signer or more than one.
    pub fn check_signers_per_lane(lane_a: usize, lane_b: usize) -> Result<(), GuardrailViolation> {
        if lane_a == 1 && lane_b == 1 {
            return Ok(());
        }
        refuse(
            Key::OneSignerPerLane,
            format!("{lane_a} lane A signers and {lane_b} lane B signers"),
        )
    }

    /// Rule 11: no decision passes while either lane is empty.
    ///
    /// # Errors
    ///
    /// Either lane has no eligible weight.
    pub fn check_decision_lanes(
        lane_a_total: u128,
        lane_b_total: u128,
    ) -> Result<(), GuardrailViolation> {
        if lane_a_total > 0 && lane_b_total > 0 {
            return Ok(());
        }
        refuse(
            Key::NoDecisionWithEmptyLane,
            format!("lane A weight {lane_a_total}, lane B weight {lane_b_total}"),
        )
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
        assert_ne!(registry, ConstitutionRegistry::new());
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
    fn the_eleven_finality_guardrails_are_hard_and_present() {
        let registry = ConstitutionRegistry::new();
        for key in FINALITY_GUARDRAILS {
            assert!(key.is_hard_guardrail(), "{key:?}");
            assert_eq!(
                registry.get(key).map(|p| p.value.clone()),
                Some(ConstitutionValue::Bool(true)),
                "{key:?}"
            );
            let off =
                ConstitutionParameter::new(key, ConstitutionValue::Bool(false), 1, rationale(9));
            assert!(registry.clone().set_parameter(off).is_err(), "{key:?}");
            let same =
                ConstitutionParameter::new(key, ConstitutionValue::Bool(true), 1, rationale(9));
            assert!(registry.clone().set_parameter(same).is_err(), "{key:?}");
        }
        let mut tags: Vec<u8> = HARD_GUARDRAILS.iter().map(|k| k.tag()).collect();
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags.len(), HARD_GUARDRAILS.len());
    }

    #[test]
    fn a_registry_missing_a_finality_guardrail_is_refused() {
        let mut registry = ConstitutionRegistry::new();
        registry
            .parameters
            .remove(&ConstitutionParameterKey::NoDecisionWithEmptyLane);
        assert!(registry
            .assert_hard_guardrails()
            .unwrap_err()
            .contains("NoDecisionWithEmptyLane"));
    }

    #[test]
    fn guardrail_one_refuses_every_quorum_below_two_thirds() {
        assert!(guard::check_quorum(2, 3).is_ok());
        assert!(guard::check_quorum(3, 4).is_ok());
        assert!(guard::check_quorum(1, 1).is_ok());
        for (n, d) in [
            (1, 2),
            (0, 1),
            (66, 100),
            (2, 0),
            (4, 3),
            (u64::MAX, u64::MAX),
        ] {
            let err = guard::check_quorum(n, d).unwrap_err();
            assert_eq!(
                err.guardrail,
                ConstitutionParameterKey::QuorumAtLeastTwoThirds
            );
        }
        assert!(guard::quorum_holds(
            crate::core::chain_config::FINALITY_QUORUM_NUMERATOR,
            crate::core::chain_config::FINALITY_QUORUM_DENOMINATOR
        ));
    }

    #[test]
    fn guardrail_two_refuses_single_lane_finality() {
        assert!(guard::check_finality_lanes(true, true).is_ok());
        for (a, b) in [(true, false), (false, true), (false, false)] {
            assert_eq!(
                guard::check_finality_lanes(a, b).unwrap_err().guardrail,
                ConstitutionParameterKey::FinalityNeedsBothLanes
            );
        }
    }

    #[test]
    fn guardrail_three_never_lets_both_history_checks_go() {
        use guard::EvidenceMode::{Open, Proven};
        assert!(guard::check_deep_lock_and_evidence(true, Open).is_ok());
        assert!(guard::check_deep_lock_and_evidence(true, Proven).is_ok());
        assert!(guard::check_deep_lock_and_evidence(false, Proven).is_ok());
        assert_eq!(
            guard::check_deep_lock_and_evidence(false, Open)
                .unwrap_err()
                .guardrail,
            ConstitutionParameterKey::DeepLockOrProvenEvidence
        );
    }

    #[test]
    fn guardrail_four_keeps_lane_and_lattice_signatures_out_of_proofs() {
        use crate::crypto::scheme::SchemeId;
        for refused in [
            SchemeId::LMS_SHA256,
            SchemeId::BLS12381_MINSIG,
            SchemeId::ML_DSA_87,
            SchemeId(0x7777),
        ] {
            assert_eq!(
                guard::check_proof_statement_scheme(refused)
                    .unwrap_err()
                    .guardrail,
                ConstitutionParameterKey::NoLaneSignatureInProofs
            );
        }
        assert!(guard::check_proof_statement_scheme(SchemeId::SLH_DSA_SHAKE_256S).is_ok());
    }

    #[test]
    fn guardrail_five_keeps_the_hash_family_in_the_minimum_policy() {
        use crate::crypto::scheme::SchemeFamily;
        assert!(
            guard::check_policy_minimum(&[SchemeFamily::Classical, SchemeFamily::Hash]).is_ok()
        );
        assert_eq!(
            guard::check_policy_minimum(&[SchemeFamily::Classical, SchemeFamily::Lattice])
                .unwrap_err()
                .guardrail,
            ConstitutionParameterKey::PolicyMinimumKeepsHashFamily
        );
    }

    #[test]
    fn guardrail_six_keeps_algebraic_hashes_off_long_lived_paths() {
        use guard::HashKind;
        for kind in [HashKind::Keccak, HashKind::Sha2, HashKind::Blake3] {
            assert!(guard::check_long_lived_hash("state root", kind).is_ok());
        }
        assert_eq!(
            guard::check_long_lived_hash("state root", HashKind::Algebraic)
                .unwrap_err()
                .guardrail,
            ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths
        );
    }

    #[test]
    fn guardrail_seven_gives_no_fixed_key_finality_authority() {
        assert!(guard::check_finality_authority("checkpoint", guard::Authority::Lanes).is_ok());
        assert_eq!(
            guard::check_finality_authority("checkpoint", guard::Authority::FixedKey)
                .unwrap_err()
                .guardrail,
            ConstitutionParameterKey::NoOffLaneAuthority
        );
    }

    #[test]
    fn guardrail_eight_keeps_the_finality_domain_enabled() {
        use crate::crypto::scheme::{SchemeId, SchemeStatus};
        assert_eq!(
            guard::check_scheme_step(SchemeId::LDF_PAIR_SEAL, SchemeStatus::Disabled)
                .unwrap_err()
                .guardrail,
            ConstitutionParameterKey::FinalityDomainStaysEnabled
        );
        assert!(guard::check_scheme_step(SchemeId::ML_DSA_87, SchemeStatus::Disabled).is_ok());
        let mut registry = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            let _ = registry.transition_scheme(
                SchemeId::LDF_PAIR_SEAL,
                to,
                crate::crypto::scheme::TransitionSource::CanaryAlarm,
            );
        }
        assert!(registry.scheme_verifies(SchemeId::LDF_PAIR_SEAL));
    }

    #[test]
    fn guardrail_nine_refuses_values_outside_the_coded_bounds() {
        assert!(guard::check_bounds("x", 5, 1, 10).is_ok());
        for value in [0, 11, u64::MAX] {
            assert_eq!(
                guard::check_bounds("x", value, 1, 10)
                    .unwrap_err()
                    .guardrail,
                ConstitutionParameterKey::ParametersWithinCodedBounds
            );
        }
        assert!(
            crate::core::governance::validate_governance_parameter_update("unbonding_epochs", "0")
                .is_err()
        );
    }

    #[test]
    fn guardrail_ten_allows_one_signer_per_lane_only() {
        assert!(guard::check_signers_per_lane(1, 1).is_ok());
        for (a, b) in [(0, 1), (1, 0), (2, 1), (1, 2), (32, 32)] {
            assert_eq!(
                guard::check_signers_per_lane(a, b).unwrap_err().guardrail,
                ConstitutionParameterKey::OneSignerPerLane
            );
        }
    }

    #[test]
    fn guardrail_eleven_passes_no_decision_with_an_empty_lane() {
        assert!(guard::check_decision_lanes(1, 1).is_ok());
        for (a, b) in [(0, 1), (1, 0), (0, 0)] {
            assert_eq!(
                guard::check_decision_lanes(a, b).unwrap_err().guardrail,
                ConstitutionParameterKey::NoDecisionWithEmptyLane
            );
        }
        let totals = crate::core::governance::LaneTotals {
            lane_a: 900,
            lane_b: 0,
        };
        assert!(!totals.passes(900, 0));
    }
}
