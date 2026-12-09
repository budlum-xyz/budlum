//! The merge rule: how a domain commitment joins the hub under locked dual
//! finality.
//!
//! | Rule | What it fixes |
//! |---|---|
//! | Entry | A commitment enters a block only with the finality proof its adapter accepts. |
//! | Effect | It changes shared state (messages, bridge state, replay counters) only once the hub block that holds it is LDF-final. |
//! | Assurance | A route's assurance is the meet of the source domain, the hub and the target domain; the hub's comes from its `CoFinality` record. |
//! | Atomic pair | A transaction resting on two domains runs only when both commitments sit in one global block and both entered by the entry rule. |
//! | Rollback | A domain that presents finality contradicting a height it had accepted is frozen; its unconsumed messages from that range are cancelled and its consumed ones are marked as resting on a reverted source. The hub does not roll back. |
//! | Bound | The value leaving reversible-class domains per epoch is capped. |
//! | Conflict | An asset seen in two domains counts as its registered home domain shows it. |
//!
//! WIRING: unwired - the settlement path applies commitments when they are
//! admitted until the two lanes are the live finality path; this module is the
//! rule it is moved onto, pinned by its tests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::crypto::facts::QuantumClass;
use crate::domain::types::DomainId;
use crate::ldf::grade::CoFinality;
use crate::settlement::domains::CommitmentAttestation;
use crate::settlement::universal_finality::{FinalityGuarantee, FinalityReversibility};

/// A commitment as the merge rule sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedCommitment {
    /// The domain.
    pub domain: DomainId,
    /// The domain height it commits.
    pub height: u64,
    /// The global block that holds it.
    pub global_height: u64,
    /// Whether it entered with the finality proof its adapter accepts.
    pub adapter_admitted: bool,
}

/// Effect: a commitment changes shared state only when it entered by the
/// entry rule and the hub block holding it is LDF-final.
///
/// WIRING: waits with its module for the settlement path to apply commitments; see the module note.
#[must_use]
pub const fn takes_effect(commitment: &MergedCommitment, hub_block_ldf_final: bool) -> bool {
    commitment.adapter_admitted && hub_block_ldf_final
}

/// The hub's guarantee read from its `CoFinality` record: a deterministic
/// quorum of two lanes whose signatures are hash based, slashable, tolerating
/// less than one third in each lane. A hash-family alarm on either lane lowers
/// the posture to the weakest reading; finality is never opened to one lane.
#[must_use]
pub fn hub_guarantee(record: &CoFinality) -> FinalityGuarantee {
    FinalityGuarantee {
        reversibility: FinalityReversibility::DeterministicQuorum,
        quantum_posture: if record.hash_based() {
            QuantumClass::Hash
        } else {
            QuantumClass::Classical
        },
        attestation: CommitmentAttestation {
            state_root: true,
            tx_root: true,
            event_root: true,
            parent: true,
        },
        slashable_backing: true,
        fault_tolerance_bps: 3_333,
    }
}

/// Assurance: the route's guarantee is the meet of source, hub and target.
///
/// WIRING: waits with its module for the settlement path to apply commitments; see the module note.
#[must_use]
pub fn route_guarantee(
    source: &FinalityGuarantee,
    hub: &CoFinality,
    target: &FinalityGuarantee,
) -> FinalityGuarantee {
    source.meet(&hub_guarantee(hub)).meet(target)
}

/// Atomic pair: both commitments in one global block, both admitted.
///
/// WIRING: waits with its module for the settlement path to apply commitments; see the module note.
#[must_use]
pub const fn atomic_pair_runs(a: &MergedCommitment, b: &MergedCommitment) -> bool {
    a.adapter_admitted && b.adapter_admitted && a.global_height == b.global_height
}

/// What became of a message when its source domain rolled back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RolledBackMessage {
    /// Not consumed yet: cancelled.
    Cancelled,
    /// Already consumed: kept, marked as resting on a reverted source.
    RestsOnRevertedSource,
}

/// The outcome of a contradiction by a domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rollback {
    /// The domain, now frozen until a decision unfreezes it.
    pub frozen: DomainId,
    /// The fate of each message of the contradicted range, by message id.
    #[serde(with = "crate::core::map_keys")]
    pub messages: BTreeMap<[u8; 32], RolledBackMessage>,
}

/// Rollback: `accepted_height` is the height the hub had accepted for
/// `domain`; `presented_height` is the height of the contradicting finality.
/// The domain freezes; the hub keeps every block it has. `messages` are the
/// messages of the domain with their source height and whether they were
/// consumed.
///
/// WIRING: waits with its module for the settlement path to apply commitments; see the module note.
#[must_use]
pub fn roll_back(
    domain: DomainId,
    accepted_height: u64,
    presented_height: u64,
    messages: &[([u8; 32], u64, bool)],
) -> Rollback {
    let from = presented_height.min(accepted_height);
    let messages = messages
        .iter()
        .filter(|(_, height, _)| *height >= from)
        .map(|(id, _, consumed)| {
            let fate = if *consumed {
                RolledBackMessage::RestsOnRevertedSource
            } else {
                RolledBackMessage::Cancelled
            };
            (*id, fate)
        })
        .collect();
    Rollback {
        frozen: domain,
        messages,
    }
}

/// Bound: the per-epoch outflow of a reversible-class domain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutflowBound {
    /// The cap per epoch, in base units.
    pub cap_per_epoch: u128,
    #[serde(with = "crate::core::map_keys")]
    spent: BTreeMap<(DomainId, u64), u128>,
}

impl OutflowBound {
    /// A bound of `cap_per_epoch` base units.
    #[must_use]
    pub fn new(cap_per_epoch: u128) -> Self {
        Self {
            cap_per_epoch,
            spent: BTreeMap::new(),
        }
    }

    /// Take `amount` out of `domain` in `epoch`. A guarantee that is not
    /// reversible (a deterministic quorum or a validity proof) is not bounded.
    /// Returns whether the outflow fits.
    pub fn take(
        &mut self,
        domain: DomainId,
        epoch: u64,
        amount: u128,
        guarantee: &FinalityGuarantee,
    ) -> bool {
        let reversible = matches!(
            guarantee.reversibility,
            FinalityReversibility::ProbabilisticWork { .. }
                | FinalityReversibility::DataAvailabilitySampled { .. }
        );
        if !reversible {
            return true;
        }
        let spent = self.spent.entry((domain, epoch)).or_insert(0);
        match spent.checked_add(amount) {
            Some(next) if next <= self.cap_per_epoch => {
                *spent = next;
                true
            }
            _ => false,
        }
    }
}

/// Conflict: an asset seen in two domains counts as its home domain shows it.
///
/// WIRING: waits with its module for the settlement path to apply commitments; see the module note.
#[must_use]
pub fn resolve_conflict<T: Copy>(home: DomainId, views: &[(DomainId, T)]) -> Option<T> {
    views
        .iter()
        .find(|(domain, _)| *domain == home)
        .map(|(_, view)| *view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldf::grade::{EchoRules, VerifierClass};
    use crate::ldf::params::LaneParams;

    fn record(shake_alarm: bool) -> CoFinality {
        let rules = EchoRules::from_params(&LaneParams::default());
        CoFinality::for_checkpoint(&[], &rules, VerifierClass::D1, shake_alarm, false)
    }

    fn commitment(domain: DomainId, global_height: u64, admitted: bool) -> MergedCommitment {
        MergedCommitment {
            domain,
            height: 10,
            global_height,
            adapter_admitted: admitted,
        }
    }

    fn pow_guarantee() -> FinalityGuarantee {
        FinalityGuarantee {
            reversibility: FinalityReversibility::ProbabilisticWork { confirmations: 6 },
            quantum_posture: QuantumClass::Hash,
            attestation: CommitmentAttestation {
                state_root: true,
                tx_root: true,
                event_root: false,
                parent: true,
            },
            slashable_backing: false,
            fault_tolerance_bps: 5_000,
        }
    }

    #[test]
    fn a_commitment_takes_effect_only_after_admission_and_ldf_finality() {
        assert!(!takes_effect(&commitment(1, 5, true), false));
        assert!(!takes_effect(&commitment(1, 5, false), true));
        assert!(takes_effect(&commitment(1, 5, true), true));
    }

    #[test]
    fn the_route_is_the_meet_of_source_hub_and_target() {
        let record = record(false);
        let route = route_guarantee(&pow_guarantee(), &record, &hub_guarantee(&record));
        assert_eq!(
            route.reversibility,
            FinalityReversibility::ProbabilisticWork { confirmations: 6 }
        );
        assert!(!route.attestation.event_root);
        assert!(!route.slashable_backing);
        assert_eq!(route.fault_tolerance_bps, 3_333);
        assert_eq!(route.quantum_posture, QuantumClass::Hash);
        let lowered = hub_guarantee(&super::tests::record(true));
        assert_eq!(lowered.quantum_posture, QuantumClass::Classical);
    }

    #[test]
    fn an_atomic_pair_needs_one_global_block_and_two_admissions() {
        assert!(atomic_pair_runs(
            &commitment(1, 5, true),
            &commitment(2, 5, true)
        ));
        assert!(!atomic_pair_runs(
            &commitment(1, 5, true),
            &commitment(2, 6, true)
        ));
        assert!(!atomic_pair_runs(
            &commitment(1, 5, true),
            &commitment(2, 5, false)
        ));
    }

    #[test]
    fn a_rollback_freezes_the_domain_and_never_the_hub() {
        let messages = [
            ([1; 32], 8, false),
            ([2; 32], 12, false),
            ([3; 32], 13, true),
        ];
        let rollback = roll_back(7, 14, 11, &messages);
        assert_eq!(rollback.frozen, 7);
        assert!(!rollback.messages.contains_key(&[1; 32]), "below the range");
        assert_eq!(
            rollback.messages.get(&[2; 32]),
            Some(&RolledBackMessage::Cancelled)
        );
        assert_eq!(
            rollback.messages.get(&[3; 32]),
            Some(&RolledBackMessage::RestsOnRevertedSource)
        );
    }

    #[test]
    fn reversible_outflow_is_capped_per_epoch_and_quorum_outflow_is_not() {
        let mut bound = OutflowBound::new(100);
        let pow = pow_guarantee();
        assert!(bound.take(1, 3, 60, &pow));
        assert!(!bound.take(1, 3, 50, &pow));
        assert!(bound.take(1, 4, 50, &pow), "a new epoch has a new cap");
        assert!(bound.take(1, 3, 1_000, &hub_guarantee(&record(false))));
    }

    #[test]
    fn the_home_domain_decides_a_conflict() {
        assert_eq!(resolve_conflict(2, &[(1, 10u64), (2, 20)]), Some(20));
        assert_eq!(resolve_conflict(3, &[(1, 10u64), (2, 20)]), None);
    }
}
