//! Constitution Engine primitives.
//!
//! The constitution layer binds governance to user-sovereignty guardrails. DAO
//! proposals may tune bounded operational parameters, but they must not weaken
//! hard rules such as AI default-deny, no decrypt override, permissionless core
//! operation, or `PoA` island isolation.
//!
//! Fifteen further hard rules protect the two-lane finality design. They are
//! listed in [`FINALITY_GUARDRAILS`] and enforced by the functions of
//! [`guard`], which the paths they protect call. No decision changes them;
//! only a client release does.
//!
//! Wired: rule 2 (`aggregate`), 4 (`aggregation::object::derive_claim`), 8
//! and 9 (`governance`, `ldf::params`), 10 (`ldf::lock`, `ldf::seal` and the
//! chain's lock pool), 11 (`ldf::certificate` and `governance`)
//! and 12 (`ldf::LdfState::leak_missed`). Rule 14 is restated in
//! `crypto::auth_policy::verify_v5`, which the wallet core builds without
//! this module.
//!
//! WIRING: library - `check_quorum`, `check_policy_minimum`, `check_long_lived_hash`, `check_finality_authority`, `check_stamped_block`, `check_dead_leg`, `check_lane_removal`: the rules stand ready for paths the tree does not have yet. The coded quorums are const-asserted with `quorum_holds`, and no quorum is read from configuration; no network minimum policy, no algebraic long-lived hash, no fixed-key or heir finality claim, no stamped block and no lane removal exists. The path that introduces one calls its check.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// This type is exposed for the callers of `FINALITY_GUARDRAILS`.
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
    /// 1. No finality or decision quorum is below two thirds.
    QuorumAtLeastTwoThirds,
    /// 2. Finality needs two healthy legs: both lanes; while one lane alone
    ///    is `Dead`, the surviving lane and a canonical anchor of the heir.
    FinalityNeedsTwoHealthyLegs,
    /// 3. With deep lock records off, the evidence mode must be `Proven`;
    ///    the two are never off together. In the one-lane mode the canonical
    ///    anchor record stands for the deep lock.
    DeepLockOrProvenEvidence,
    /// 4. A proof states only the `ML_DSA_87` leg of an account policy in the
    ///    `AccountPolicyLattice` role: never a lane, hash, Ed25519 or root
    ///    signature.
    OnlyAccountLatticeLegInProofs,
    /// 5. The network's minimum account policy keeps its hash-family key:
    ///    the slot stays, a dead row is skipped and the root registers a device
    ///    on the new row.
    PolicyMinimumKeepsHashFamily,
    /// 6. No algebraic hash on a long-lived path (addresses, roots, history).
    NoAlgebraicHashOnLongLivedPaths,
    /// 7. No fixed-key signature outside the two lanes gets finality or
    ///    history authority. The heir is not an authority either: it only
    ///    orders, and no signature of it is taken.
    NoOffLaneAuthority,
    /// 8. The finality domains (`LDF_PAIR_SEAL` `0x0601`,
    ///    `LDF_SUCCESSION_SEAL` `0x0602`) are never disabled.
    FinalityDomainStaysEnabled,
    /// 9. No parameter leaves the bounds written in the code.
    ParametersWithinCodedBounds,
    /// 10. In one slot a lane gives one seal per member, and one lock per
    ///     rank.
    OneSealPerLanePerSlot,
    /// 11. A lane with fewer than eight live members is never counted; only
    ///     the succession form may take a decision without it.
    NoEmptyLaneCounted,
    /// 12. A lane melts only by a witnessed leak, off devnet.
    LeakNeedsWitness,
    /// 13. A stamped block is invalid without its native lane B lock.
    StampedBlockNeedsNativeLock,
    /// 14. A dead leg is never required and its bytes are never accepted.
    DeadLegNeverRequiredNeverAccepted,
    /// 15. A living lane is never removed.
    LivingLaneCannotBeRemoved,
}

/// The hard rules of the two-lane finality design, in order.
pub const FINALITY_GUARDRAILS: [ConstitutionParameterKey; 15] = [
    ConstitutionParameterKey::QuorumAtLeastTwoThirds,
    ConstitutionParameterKey::FinalityNeedsTwoHealthyLegs,
    ConstitutionParameterKey::DeepLockOrProvenEvidence,
    ConstitutionParameterKey::OnlyAccountLatticeLegInProofs,
    ConstitutionParameterKey::PolicyMinimumKeepsHashFamily,
    ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths,
    ConstitutionParameterKey::NoOffLaneAuthority,
    ConstitutionParameterKey::FinalityDomainStaysEnabled,
    ConstitutionParameterKey::ParametersWithinCodedBounds,
    ConstitutionParameterKey::OneSealPerLanePerSlot,
    ConstitutionParameterKey::NoEmptyLaneCounted,
    ConstitutionParameterKey::LeakNeedsWitness,
    ConstitutionParameterKey::StampedBlockNeedsNativeLock,
    ConstitutionParameterKey::DeadLegNeverRequiredNeverAccepted,
    ConstitutionParameterKey::LivingLaneCannotBeRemoved,
];

/// Every hard guardrail: the six sovereignty rules, then the fifteen
/// finality rules.
pub(crate) const HARD_GUARDRAILS: [ConstitutionParameterKey; 21] = [
    ConstitutionParameterKey::AiReadRequiresPollenGrant,
    ConstitutionParameterKey::NoGovernanceReadOverride,
    ConstitutionParameterKey::PermissionlessCoreNoAdminWhitelist,
    ConstitutionParameterKey::PoaIslandIsolation,
    ConstitutionParameterKey::NoPrivateKeyCustody,
    ConstitutionParameterKey::EvidenceApisNoPlaintext,
    ConstitutionParameterKey::QuorumAtLeastTwoThirds,
    ConstitutionParameterKey::FinalityNeedsTwoHealthyLegs,
    ConstitutionParameterKey::DeepLockOrProvenEvidence,
    ConstitutionParameterKey::OnlyAccountLatticeLegInProofs,
    ConstitutionParameterKey::PolicyMinimumKeepsHashFamily,
    ConstitutionParameterKey::NoAlgebraicHashOnLongLivedPaths,
    ConstitutionParameterKey::NoOffLaneAuthority,
    ConstitutionParameterKey::FinalityDomainStaysEnabled,
    ConstitutionParameterKey::ParametersWithinCodedBounds,
    ConstitutionParameterKey::OneSealPerLanePerSlot,
    ConstitutionParameterKey::NoEmptyLaneCounted,
    ConstitutionParameterKey::LeakNeedsWitness,
    ConstitutionParameterKey::StampedBlockNeedsNativeLock,
    ConstitutionParameterKey::DeadLegNeverRequiredNeverAccepted,
    ConstitutionParameterKey::LivingLaneCannotBeRemoved,
];

impl ConstitutionParameterKey {
    #[must_use]
    pub(crate) fn is_hard_guardrail(self) -> bool {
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
            Self::FinalityNeedsTwoHealthyLegs => 10,
            Self::DeepLockOrProvenEvidence => 11,
            Self::OnlyAccountLatticeLegInProofs => 12,
            Self::PolicyMinimumKeepsHashFamily => 13,
            Self::NoAlgebraicHashOnLongLivedPaths => 14,
            Self::NoOffLaneAuthority => 15,
            Self::FinalityDomainStaysEnabled => 16,
            Self::ParametersWithinCodedBounds => 17,
            Self::OneSealPerLanePerSlot => 18,
            Self::NoEmptyLaneCounted => 19,
            Self::LeakNeedsWitness => 20,
            Self::StampedBlockNeedsNativeLock => 21,
            Self::DeadLegNeverRequiredNeverAccepted => 22,
            Self::LivingLaneCannotBeRemoved => 23,
        }
    }
}

/// This type is exposed for the callers of `ConstitutionParameter::value`.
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
    pub(crate) fn assert_hard_guardrails(&self) -> Result<(), String> {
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

/// The checks behind the fifteen finality guardrails. Each path a guardrail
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

    /// The state of one finality leg at a checkpoint.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Leg {
        /// The lane reached two thirds of its live weight with at least eight
        /// live members.
        Healthy,
        /// The lane is silent or below its floor, and not dead.
        Silent,
        /// The lane is recorded `Dead` after the full witnessed period.
        Dead,
    }

    /// Rule 2: a checkpoint is final on two healthy legs: both lanes, or,
    /// while exactly one lane is `Dead`, the surviving lane with a canonical
    /// anchor of the heir. One leg never finalizes.
    ///
    /// # Errors
    ///
    /// Fewer than two healthy legs.
    pub fn check_two_healthy_legs(
        lane_a: Leg,
        lane_b: Leg,
        canonical_anchor: bool,
    ) -> Result<(), GuardrailViolation> {
        let holds = match (lane_a, lane_b) {
            (Leg::Healthy, Leg::Healthy) => true,
            (Leg::Healthy, Leg::Dead) | (Leg::Dead, Leg::Healthy) => canonical_anchor,
            _ => false,
        };
        if holds {
            return Ok(());
        }
        refuse(
            Key::FinalityNeedsTwoHealthyLegs,
            format!("lane A {lane_a:?}, lane B {lane_b:?}, canonical anchor {canonical_anchor}"),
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

    /// The role a signature plays where it was made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SignatureRole {
        /// The lattice leg of an account policy.
        AccountPolicyLattice,
        /// A lane signature: a seal, a lock or an attestation.
        Lane,
        /// A device's hash signature.
        Device,
        /// The classical leg of an account policy.
        Classical,
        /// An account root or recovery signature.
        Root,
    }

    /// Rule 4: a proof states only the `ML_DSA_87` leg of an account policy:
    /// never a lane, hash, Ed25519 or root signature, which every node checks
    /// openly.
    ///
    /// # Errors
    ///
    /// Any other scheme or role.
    pub fn check_proof_statement(
        scheme: SchemeId,
        role: SignatureRole,
    ) -> Result<(), GuardrailViolation> {
        if scheme == SchemeId::ML_DSA_87 && role == SignatureRole::AccountPolicyLattice {
            return Ok(());
        }
        refuse(
            Key::OnlyAccountLatticeLegInProofs,
            format!(
                "scheme 0x{:04x} in the {role:?} role cannot be stated in a proof",
                scheme.0
            ),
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
        /// The heir: it orders the anchors of a silent lane and is never an
        /// authority; no signature of it is taken.
        Heir,
    }

    /// Rule 7: no fixed-key signature outside the two lanes gets finality or
    /// history authority, and the heir only orders.
    ///
    /// # Errors
    ///
    /// The authority is a fixed key or the heir.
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

    /// Rule 8: the finality domains are never disabled.
    ///
    /// # Errors
    ///
    /// The step would disable `LDF_PAIR_SEAL` or `LDF_SUCCESSION_SEAL`.
    pub fn check_scheme_step(scheme: SchemeId, to: SchemeStatus) -> Result<(), GuardrailViolation> {
        let finality = scheme == SchemeId::LDF_PAIR_SEAL || scheme == SchemeId::LDF_SUCCESSION_SEAL;
        if !finality || to != SchemeStatus::Disabled {
            return Ok(());
        }
        refuse(
            Key::FinalityDomainStaysEnabled,
            format!("the finality domain 0x{:04x} cannot be disabled", scheme.0),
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

    /// Rule 10: in one slot a lane signer gives one seal, and a lock rank one
    /// lock. `messages` counts the distinct messages one key signed for one
    /// `(slot, role)` or one rank signed for one height: a second one is the
    /// double sign the seal and lock evidence proves.
    ///
    /// # Errors
    ///
    /// More than one message.
    pub fn check_one_seal_per_lane_per_slot(messages: usize) -> Result<(), GuardrailViolation> {
        if messages <= 1 {
            return Ok(());
        }
        refuse(
            Key::OneSealPerLanePerSlot,
            format!("{messages} messages under one seal or lock slot"),
        )
    }

    /// Rule 11: a lane with fewer live members than `floor` (eight on a
    /// public network) is never counted in a certificate.
    ///
    /// # Errors
    ///
    /// Fewer live members than the floor.
    pub fn check_lane_counted(live: usize, floor: usize) -> Result<(), GuardrailViolation> {
        if live >= floor {
            return Ok(());
        }
        refuse(
            Key::NoEmptyLaneCounted,
            format!("{live} live members, the floor is {floor}"),
        )
    }

    /// Rule 11 for decisions: no decision passes while either lane is empty;
    /// only the succession form decides without a lane.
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
            Key::NoEmptyLaneCounted,
            format!("lane A weight {lane_a_total}, lane B weight {lane_b_total}"),
        )
    }

    /// Rule 12: a lane melts only by a witnessed leak (an anchor of the heir
    /// counts the missed checkpoints), except on devnet.
    ///
    /// # Errors
    ///
    /// An unwitnessed leak off devnet.
    pub fn check_leak_witnessed(devnet: bool, witnessed: bool) -> Result<(), GuardrailViolation> {
        if devnet || witnessed {
            return Ok(());
        }
        refuse(
            Key::LeakNeedsWitness,
            "an unwitnessed leak outside devnet".into(),
        )
    }

    /// Rule 13: a block that carries a stamped transaction is invalid without
    /// its native lane B lock.
    ///
    /// # Errors
    ///
    /// A stamped block without the lock.
    pub fn check_stamped_block(stamped: bool, lane_b_lock: bool) -> Result<(), GuardrailViolation> {
        if !stamped || lane_b_lock {
            return Ok(());
        }
        refuse(
            Key::StampedBlockNeedsNativeLock,
            "a stamped block without its lane B lock".into(),
        )
    }

    /// Rule 14: a dead leg is never required and its bytes are never
    /// accepted.
    ///
    /// # Errors
    ///
    /// A dead leg that is required or carries bytes.
    pub fn check_dead_leg(
        live: bool,
        required: bool,
        has_bytes: bool,
    ) -> Result<(), GuardrailViolation> {
        if live || (!required && !has_bytes) {
            return Ok(());
        }
        refuse(
            Key::DeadLegNeverRequiredNeverAccepted,
            format!("a dead leg (required {required}, carries bytes {has_bytes})"),
        )
    }

    /// Rule 15: only a lane recorded `Dead` may be removed.
    ///
    /// # Errors
    ///
    /// The lane is healthy or silent.
    pub fn check_lane_removal(lane: Leg) -> Result<(), GuardrailViolation> {
        if lane == Leg::Dead {
            return Ok(());
        }
        refuse(
            Key::LivingLaneCannotBeRemoved,
            format!("the lane is {lane:?}"),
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
    fn the_fifteen_finality_guardrails_are_hard_and_present() {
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
            .remove(&ConstitutionParameterKey::LivingLaneCannotBeRemoved);
        assert!(registry
            .assert_hard_guardrails()
            .unwrap_err()
            .contains("LivingLaneCannotBeRemoved"));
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
    fn guard_two_healthy_legs_passes() {
        use guard::Leg::{Dead, Healthy};
        assert!(guard::check_two_healthy_legs(Healthy, Healthy, false).is_ok());
        // One lane dead: the survivor and a canonical anchor are two legs.
        assert!(guard::check_two_healthy_legs(Healthy, Dead, true).is_ok());
        assert!(guard::check_two_healthy_legs(Dead, Healthy, true).is_ok());
    }

    #[test]
    fn guard_two_healthy_legs_rejects() {
        use guard::Leg::{Dead, Healthy, Silent};
        for (a, b, anchor) in [
            (Healthy, Silent, true),
            (Silent, Healthy, true),
            (Healthy, Dead, false),
            (Dead, Dead, true),
            (Silent, Silent, true),
        ] {
            assert_eq!(
                guard::check_two_healthy_legs(a, b, anchor)
                    .unwrap_err()
                    .guardrail,
                ConstitutionParameterKey::FinalityNeedsTwoHealthyLegs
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
    fn guard_only_lattice_leg_in_proofs_passes() {
        use crate::crypto::scheme::SchemeId;
        assert!(guard::check_proof_statement(
            SchemeId::ML_DSA_87,
            guard::SignatureRole::AccountPolicyLattice
        )
        .is_ok());
    }

    #[test]
    fn guard_only_lattice_leg_in_proofs_rejects() {
        use crate::crypto::scheme::SchemeId;
        use guard::SignatureRole::{AccountPolicyLattice, Classical, Device, Lane, Root};
        for (scheme, role) in [
            (SchemeId::BUDL2_L5_W8, Lane),
            (SchemeId::LMS_SHA256_W8, Lane),
            (SchemeId::BUDL2_L5_W8, Device),
            (SchemeId::ED25519, Classical),
            (SchemeId::SLH_DSA_SHAKE_256S, Root),
            (SchemeId::ML_DSA_87, Root),
            (SchemeId::SLH_DSA_SHAKE_256S, AccountPolicyLattice),
            (SchemeId(0x7777), AccountPolicyLattice),
        ] {
            assert_eq!(
                guard::check_proof_statement(scheme, role)
                    .unwrap_err()
                    .guardrail,
                ConstitutionParameterKey::OnlyAccountLatticeLegInProofs
            );
        }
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
    fn guard_heir_is_not_authority_passes() {
        assert!(guard::check_finality_authority("checkpoint", guard::Authority::Lanes).is_ok());
    }

    #[test]
    fn guard_heir_is_not_authority_rejects() {
        for authority in [guard::Authority::FixedKey, guard::Authority::Heir] {
            assert_eq!(
                guard::check_finality_authority("checkpoint", authority)
                    .unwrap_err()
                    .guardrail,
                ConstitutionParameterKey::NoOffLaneAuthority
            );
        }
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
        assert_eq!(
            guard::check_scheme_step(SchemeId::LDF_SUCCESSION_SEAL, SchemeStatus::Disabled)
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
    fn guard_one_seal_per_lane_per_slot_passes() {
        assert!(guard::check_one_seal_per_lane_per_slot(0).is_ok());
        assert!(guard::check_one_seal_per_lane_per_slot(1).is_ok());
    }

    #[test]
    fn guard_one_seal_per_lane_per_slot_rejects() {
        for messages in [2, 3, usize::MAX] {
            assert_eq!(
                guard::check_one_seal_per_lane_per_slot(messages)
                    .unwrap_err()
                    .guardrail,
                ConstitutionParameterKey::OneSealPerLanePerSlot
            );
        }
    }

    #[test]
    fn guard_no_empty_lane_counted_passes() {
        assert!(guard::check_lane_counted(8, 8).is_ok());
        assert!(guard::check_lane_counted(100, 8).is_ok());
        assert!(guard::check_decision_lanes(1, 1).is_ok());
    }

    #[test]
    fn guard_no_empty_lane_counted_rejects() {
        for live in [0, 1, 7] {
            assert_eq!(
                guard::check_lane_counted(live, 8).unwrap_err().guardrail,
                ConstitutionParameterKey::NoEmptyLaneCounted
            );
        }
        for (a, b) in [(0, 1), (1, 0), (0, 0)] {
            assert_eq!(
                guard::check_decision_lanes(a, b).unwrap_err().guardrail,
                ConstitutionParameterKey::NoEmptyLaneCounted
            );
        }
        let totals = crate::core::governance::LaneTotals {
            lane_a: 900,
            lane_b: 0,
        };
        assert!(!totals.passes(900, 0));
    }

    #[test]
    fn guard_leak_needs_witness_passes() {
        assert!(guard::check_leak_witnessed(false, true).is_ok());
        assert!(guard::check_leak_witnessed(true, false).is_ok());
    }

    #[test]
    fn guard_leak_needs_witness_rejects() {
        assert_eq!(
            guard::check_leak_witnessed(false, false)
                .unwrap_err()
                .guardrail,
            ConstitutionParameterKey::LeakNeedsWitness
        );
    }

    #[test]
    fn guard_stamped_block_needs_native_lock_passes() {
        assert!(guard::check_stamped_block(true, true).is_ok());
        assert!(guard::check_stamped_block(false, false).is_ok());
    }

    #[test]
    fn guard_stamped_block_needs_native_lock_rejects() {
        assert_eq!(
            guard::check_stamped_block(true, false)
                .unwrap_err()
                .guardrail,
            ConstitutionParameterKey::StampedBlockNeedsNativeLock
        );
    }

    #[test]
    fn guard_dead_leg_passes() {
        // A live leg is checked by its own scheme; a dead one that is
        // skipped and empty passes.
        assert!(guard::check_dead_leg(true, true, true).is_ok());
        assert!(guard::check_dead_leg(false, false, false).is_ok());
    }

    #[test]
    fn guard_dead_leg_rejects() {
        for (required, bytes) in [(true, false), (false, true), (true, true)] {
            assert_eq!(
                guard::check_dead_leg(false, required, bytes)
                    .unwrap_err()
                    .guardrail,
                ConstitutionParameterKey::DeadLegNeverRequiredNeverAccepted
            );
        }
    }

    #[test]
    fn guard_living_lane_cannot_be_removed_passes() {
        assert!(guard::check_lane_removal(guard::Leg::Dead).is_ok());
    }

    #[test]
    fn guard_living_lane_cannot_be_removed_rejects() {
        for lane in [guard::Leg::Healthy, guard::Leg::Silent] {
            assert_eq!(
                guard::check_lane_removal(lane).unwrap_err().guardrail,
                ConstitutionParameterKey::LivingLaneCannotBeRemoved
            );
        }
    }
}
