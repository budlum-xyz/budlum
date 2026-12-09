//! The capability registry and the one acceptance path of a domain
//! commitment.
//!
//! A validator verifies a domain's data with the adapter of the domain's
//! consensus kind. The built-in kinds are part of the protocol version, so
//! every validator runs all of them; a `Custom` kind is run only by the
//! validators that declared its adapter code digest in their capability set.
//!
//! There is no separate plugin gate. Every commitment takes the same path:
//!
//! 1. it passes the adapter admission (the finality proof its adapter
//!    accepts);
//! 2. it enters a block as pending and does not touch shared state;
//! 3. validators that hold the capability for its adapter digest attest it;
//! 4. it becomes accepted when, in each lane, the validators that are both
//!    capable and attested hold at least two thirds of the lane's whole
//!    weight; at the deadline it lapses;
//! 5. the capable weight share of each lane is written into the assurance
//!    record.
//!
//! A validator that declares a capability and does not attest counts as not
//! taking part. An attestation from a validator without the capability is
//! refused: a validator never signs for a kind it did not verify. An
//! attestation shown wrong by deterministic re-execution is slashing
//! evidence (`OffenceKind::WrongKindAttestation`).
//!
//! WIRING: the settlement path keeps accepting commitments through the adapter
//! admission alone until the two lanes are the live finality path; this
//! module is the acceptance rule they are moved onto, pinned by its tests.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::domain::types::{ConsensusKind, DomainId};
use crate::ldf::work_lane::Lane;

/// Domain separation of a custom kind's key.
const TAG_CUSTOM_KIND: &[u8] = b"BDLM_CAPABILITY_KIND_V1";

/// The identity of a consensus kind for the capability rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KindKey {
    /// A built-in kind: part of the protocol version, run by every validator.
    BuiltIn(u8),
    /// A custom kind, by the digest of its name.
    Custom([u8; 32]),
}

/// The capability key of a consensus kind.
#[must_use]
pub fn kind_key(kind: &ConsensusKind) -> KindKey {
    match kind {
        ConsensusKind::PoW => KindKey::BuiltIn(0),
        ConsensusKind::PoS => KindKey::BuiltIn(1),
        ConsensusKind::PoA => KindKey::BuiltIn(2),
        ConsensusKind::Bft => KindKey::BuiltIn(3),
        ConsensusKind::Zk => KindKey::BuiltIn(4),
        ConsensusKind::StorageAttestation(_) => KindKey::BuiltIn(5),
        ConsensusKind::AiInference => KindKey::BuiltIn(6),
        ConsensusKind::Dag => KindKey::BuiltIn(7),
        ConsensusKind::Poh => KindKey::BuiltIn(8),
        ConsensusKind::Pospace => KindKey::BuiltIn(9),
        ConsensusKind::Custom(name) => {
            let len = u32::try_from(name.len()).unwrap_or(u32::MAX).to_be_bytes();
            KindKey::Custom(crate::ldf::hash::shake_tagged(
                TAG_CUSTOM_KIND,
                &[&len, name.as_bytes()],
            ))
        }
    }
}

/// A validator's capability set: the adapter code digest it runs for each
/// custom kind.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    #[serde(with = "crate::core::map_keys")]
    adapters: BTreeMap<[u8; 32], [u8; 32]>,
}

impl CapabilitySet {
    /// Declare the adapter code digest run for a custom kind. A built-in
    /// kind needs no declaration.
    pub fn declare(&mut self, kind: KindKey, adapter_digest: [u8; 32]) {
        if let KindKey::Custom(key) = kind {
            self.adapters.insert(key, adapter_digest);
        }
    }

    /// Whether the set runs `kind` with exactly `adapter_digest`.
    #[must_use]
    pub fn runs(&self, kind: KindKey, adapter_digest: &[u8; 32]) -> bool {
        match kind {
            KindKey::BuiltIn(_) => true,
            KindKey::Custom(key) => self.adapters.get(&key) == Some(adapter_digest),
        }
    }
}

/// One validator of the registry: its lane, its weight and its capabilities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapableValidator {
    /// The validator's lane this epoch.
    pub lane: Lane,
    /// Its weight in that lane.
    pub weight: u64,
    /// Its capability set.
    pub capabilities: CapabilitySet,
}

/// The capability registry: consensus data, ordered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRegistry {
    #[serde(with = "crate::core::map_keys")]
    validators: BTreeMap<[u8; 32], CapableValidator>,
}

impl CapabilityRegistry {
    /// Enter or replace a validator.
    pub fn set(&mut self, id: [u8; 32], validator: CapableValidator) {
        self.validators.insert(id, validator);
    }

    fn lane_total(&self, lane: Lane) -> u64 {
        self.validators
            .values()
            .filter(|v| v.lane == lane)
            .map(|v| v.weight)
            .fold(0u64, u64::saturating_add)
    }

    fn lane_weight(
        &self,
        lane: Lane,
        include: impl Fn(&[u8; 32], &CapableValidator) -> bool,
    ) -> u64 {
        self.validators
            .iter()
            .filter(|(id, v)| v.lane == lane && include(id, v))
            .map(|(_, v)| v.weight)
            .fold(0u64, u64::saturating_add)
    }
}

/// Why an attestation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityError {
    /// The validator is not in the registry.
    UnknownValidator,
    /// The validator does not run the commitment's adapter.
    NotCapable,
    /// The commitment is no longer pending.
    NotPending,
}

impl std::fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownValidator => write!(f, "the validator is not in the capability registry"),
            Self::NotCapable => write!(
                f,
                "the validator does not run this adapter and cannot attest for it"
            ),
            Self::NotPending => write!(f, "the commitment is no longer pending"),
        }
    }
}

impl std::error::Error for CapabilityError {}

/// The state of a commitment on the acceptance path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcceptanceStatus {
    /// In a block, without effect on shared state.
    Pending,
    /// Accepted: its effect starts. The capable weight share of each lane in
    /// basis points goes into the assurance record.
    Accepted {
        /// Capable share of the signing lane.
        signing_capable_bps: u16,
        /// Capable share of the work lane.
        work_capable_bps: u16,
    },
    /// The deadline passed before both lanes attested.
    Lapsed,
}

/// A domain commitment on the acceptance path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCommitment {
    /// The domain.
    pub domain: DomainId,
    /// The commitment digest.
    pub commitment: [u8; 32],
    /// The domain's consensus kind.
    pub kind: KindKey,
    /// The adapter code digest the commitment was admitted with.
    pub adapter_digest: [u8; 32],
    /// The last epoch an attestation counts in.
    pub deadline_epoch: u64,
    attesters: BTreeSet<[u8; 32]>,
}

fn share_bps(part: u64, total: u64) -> u16 {
    if total == 0 {
        return 0;
    }
    let bps = u128::from(part) * 10_000 / u128::from(total);
    u16::try_from(bps.min(10_000)).unwrap_or(10_000)
}

impl PendingCommitment {
    /// A commitment that passed its adapter admission and entered a block.
    #[must_use]
    pub fn admitted(
        domain: DomainId,
        commitment: [u8; 32],
        kind: &ConsensusKind,
        adapter_digest: [u8; 32],
        deadline_epoch: u64,
    ) -> Self {
        Self {
            domain,
            commitment,
            kind: kind_key(kind),
            adapter_digest,
            deadline_epoch,
            attesters: BTreeSet::new(),
        }
    }

    /// Record a kind attestation by `validator` at `epoch`.
    ///
    /// # Errors
    ///
    /// [`CapabilityError`]: an unknown validator, one that does not run the
    /// adapter, or an attestation after the deadline.
    pub fn attest(
        &mut self,
        validator: [u8; 32],
        registry: &CapabilityRegistry,
        epoch: u64,
    ) -> Result<(), CapabilityError> {
        if epoch > self.deadline_epoch {
            return Err(CapabilityError::NotPending);
        }
        let entry = registry
            .validators
            .get(&validator)
            .ok_or(CapabilityError::UnknownValidator)?;
        if !entry.capabilities.runs(self.kind, &self.adapter_digest) {
            return Err(CapabilityError::NotCapable);
        }
        self.attesters.insert(validator);
        Ok(())
    }

    /// The commitment's state at `epoch`: accepted when, in each lane, the
    /// capable and attested weight is at least two thirds of the lane's whole
    /// weight; lapsed after the deadline otherwise.
    #[must_use]
    pub fn status(&self, registry: &CapabilityRegistry, epoch: u64) -> AcceptanceStatus {
        let [signing, work] = [Lane::Signing, Lane::Work].map(|lane| {
            let total = registry.lane_total(lane);
            let capable = registry.lane_weight(lane, |_, v| {
                v.capabilities.runs(self.kind, &self.adapter_digest)
            });
            let attested = registry.lane_weight(lane, |id, v| {
                self.attesters.contains(id) && v.capabilities.runs(self.kind, &self.adapter_digest)
            });
            (total, capable, attested)
        });
        let both = [signing, work].iter().all(|&(total, _, attested)| {
            total > 0 && u128::from(attested) * 3 >= u128::from(total) * 2
        });
        if both {
            AcceptanceStatus::Accepted {
                signing_capable_bps: share_bps(signing.1, signing.0),
                work_capable_bps: share_bps(work.1, work.0),
            }
        } else if epoch > self.deadline_epoch {
            AcceptanceStatus::Lapsed
        } else {
            AcceptanceStatus::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validator(lane: Lane, weight: u64, custom: Option<(KindKey, [u8; 32])>) -> CapableValidator {
        let mut capabilities = CapabilitySet::default();
        if let Some((kind, digest)) = custom {
            capabilities.declare(kind, digest);
        }
        CapableValidator {
            lane,
            weight,
            capabilities,
        }
    }

    fn registry(
        custom: Option<(KindKey, [u8; 32])>,
        capable_per_lane: usize,
    ) -> CapabilityRegistry {
        let mut registry = CapabilityRegistry::default();
        for (lane, base) in [(Lane::Signing, 0u8), (Lane::Work, 100u8)] {
            for i in 0..3u8 {
                let declared = if usize::from(i) < capable_per_lane {
                    custom
                } else {
                    None
                };
                registry.set([base + i; 32], validator(lane, 10, declared));
            }
        }
        registry
    }

    #[test]
    fn built_in_kinds_are_run_by_every_validator_and_need_both_lanes() {
        let registry = registry(None, 0);
        let mut pending = PendingCommitment::admitted(1, [9; 32], &ConsensusKind::PoS, [0; 32], 5);
        for id in [[0u8; 32], [1; 32]] {
            pending.attest(id, &registry, 1).expect("built-in kind");
        }
        assert_eq!(
            pending.status(&registry, 1),
            AcceptanceStatus::Pending,
            "the work lane has not attested: no effect"
        );
        for id in [[100u8; 32], [101; 32]] {
            pending.attest(id, &registry, 2).expect("built-in kind");
        }
        assert_eq!(
            pending.status(&registry, 2),
            AcceptanceStatus::Accepted {
                signing_capable_bps: 10_000,
                work_capable_bps: 10_000
            }
        );
    }

    #[test]
    fn a_custom_kind_needs_two_thirds_capable_and_attested_in_each_lane() {
        let kind = ConsensusKind::Custom("tendermint-light".to_string());
        let key = kind_key(&kind);
        let digest = [7u8; 32];
        let registry = registry(Some((key, digest)), 2);
        let mut pending = PendingCommitment::admitted(2, [8; 32], &kind, digest, 5);
        assert_eq!(
            pending.attest([2; 32], &registry, 1),
            Err(CapabilityError::NotCapable),
            "a validator never signs for a kind it did not verify"
        );
        pending.attest([0; 32], &registry, 1).expect("capable");
        pending.attest([100; 32], &registry, 1).expect("capable");
        assert_eq!(pending.status(&registry, 1), AcceptanceStatus::Pending);
        pending.attest([1; 32], &registry, 2).expect("capable");
        pending.attest([101; 32], &registry, 2).expect("capable");
        assert_eq!(
            pending.status(&registry, 2),
            AcceptanceStatus::Accepted {
                signing_capable_bps: 6_666,
                work_capable_bps: 6_666
            }
        );

        let other_adapter = PendingCommitment::admitted(2, [8; 32], &kind, [6; 32], 5);
        let mut other = other_adapter;
        assert_eq!(
            other.attest([0; 32], &registry, 1),
            Err(CapabilityError::NotCapable),
            "the capability is for one adapter digest"
        );
    }

    #[test]
    fn a_declared_capability_without_an_attestation_does_not_count_and_the_commitment_lapses() {
        let kind = ConsensusKind::Custom("rollup".to_string());
        let key = kind_key(&kind);
        let registry = registry(Some((key, [5; 32])), 3);
        let mut pending = PendingCommitment::admitted(3, [4; 32], &kind, [5; 32], 3);
        pending.attest([0; 32], &registry, 1).expect("capable");
        pending.attest([100; 32], &registry, 1).expect("capable");
        assert_eq!(pending.status(&registry, 3), AcceptanceStatus::Pending);
        assert_eq!(pending.status(&registry, 4), AcceptanceStatus::Lapsed);
        assert_eq!(
            pending.attest([1; 32], &registry, 4),
            Err(CapabilityError::NotPending)
        );
        assert_eq!(
            pending.attest([9; 32], &registry, 1),
            Err(CapabilityError::UnknownValidator)
        );
    }

    #[test]
    fn custom_kind_keys_follow_the_name() {
        let a = kind_key(&ConsensusKind::Custom("a".to_string()));
        let b = kind_key(&ConsensusKind::Custom("b".to_string()));
        assert_ne!(a, b);
        assert_eq!(a, kind_key(&ConsensusKind::Custom("a".to_string())));
        assert_eq!(kind_key(&ConsensusKind::PoW), KindKey::BuiltIn(0));
    }
}
