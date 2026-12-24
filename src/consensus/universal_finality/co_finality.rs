//! Finality algebra v2: `CoFinality`, `FinalityGrade` and the actions that
//! wait for finality.
//!
//! [`super::FinalityGuarantee::meet`] stays as it was: a route (a fact from
//! domain A to the hub, from the hub to domain B) is as strong as its weakest
//! stop. A second leg **never** raises bit security or a fault-tolerance
//! percentage. What v2 adds is a separate record of the independent
//! confirmations a checkpoint has:
//!
//! * [`CoFinality`] keeps every leg `(domain, derived family, guarantee)`
//!   apart. No "take the stronger one" join is computed. It also writes the
//!   absolute break condition: what it takes to revert the finality (for LDF:
//!   at least one third of both lanes double-signing, slashable; for an echo
//!   leg: that domain's own break condition).
//! * [`FinalityGrade`] is a label for how many independent confirmations
//!   there are:
//!
//! | Grade | Condition |
//! |---|---|
//! | `Dual` | LDF: both local lanes (the base grade of every final checkpoint) |
//! | `DualFamily` | LDF + at least one echo from a family other than `StakeQuorum` |
//! | `Triple` | LDF + at least two separate echo domains (three consensuses), at least two families |
//! | `TripleFamily` | at least three families |
//!
//! Laws (property tests in this file): `meet` is monotone and commutative;
//! the grade claims no bit security; one domain is never counted twice; a
//! `Validity` leg shows in the leg list but does not count as a family; the
//! grade of a route is the least grade of its stops; a `Frozen` domain is in
//! no record, so the grade is the one the others give.
//!
//! # Actions that wait for finality
//!
//! Ordinary transactions apply in the block and become irreversible when the
//! checkpoint holding them is LDF-final. The actions in [`GatedAction`] take
//! no effect before finality; [`GatedAction::admits`] checks their minimum.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::FinalityGuarantee;
use crate::domain::types::ConsensusKind;

/// The hub's own domain id in a [`CoFinality`] record (the LDF leg).
pub const HUB_DOMAIN: u32 = 0;

/// The family of assumptions a consensus rests on, derived from its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FinalityFamily {
    /// A bonded stake quorum (`PoS`, BFT, both LDF lanes).
    StakeQuorum,
    /// Proof of work or space: probabilistic, counted after confirmations.
    Work,
    /// A permissioned authority set (`PoA`, DAG/PoH authority sets).
    Authority,
    /// A validity proof. Listed as a leg, never counted as a family.
    Validity,
}

impl FinalityFamily {
    /// The family a consensus kind derives to.
    #[must_use]
    pub fn derive(kind: &ConsensusKind) -> Self {
        match kind {
            ConsensusKind::PoW | ConsensusKind::Pospace => Self::Work,
            ConsensusKind::PoS | ConsensusKind::Bft | ConsensusKind::AiInference => {
                Self::StakeQuorum
            }
            ConsensusKind::Zk => Self::Validity,
            ConsensusKind::PoA
            | ConsensusKind::Dag
            | ConsensusKind::Poh
            | ConsensusKind::Custom(_) => Self::Authority,
        }
    }
}

/// How many independent confirmations a final checkpoint has. The order is
/// [`Self::rank`]: `succession` < `dual` < `dual_family` < `triple` <
/// `triple_family`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FinalityGrade {
    /// LDF: both local lanes.
    Dual,
    /// LDF + an echo from a family other than `StakeQuorum`.
    DualFamily,
    /// LDF + two separate echo domains, two families.
    Triple,
    /// Three families.
    TripleFamily,
    /// One-lane mode: the surviving lane's half certificate and the heir's
    /// canonical anchor of it, while the other lane is dead (scheme
    /// `LDF_SUCCESSION_SEAL`). Below `dual`. Appended last so the encoding
    /// of the older grades stays as it was.
    Succession,
}

impl PartialOrd for FinalityGrade {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FinalityGrade {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl FinalityGrade {
    /// The grade's strength: `succession` is the weakest.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Succession => 0,
            Self::Dual => 1,
            Self::DualFamily => 2,
            Self::Triple => 3,
            Self::TripleFamily => 4,
        }
    }

    /// The grade as the RPC reports it: `dual`, `dual_family`, `triple`,
    /// `triple_family`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dual => "dual",
            Self::DualFamily => "dual_family",
            Self::Triple => "triple",
            Self::TripleFamily => "triple_family",
            Self::Succession => "succession",
        }
    }
}

/// One leg of a [`CoFinality`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoFinalityLeg {
    /// The domain ([`HUB_DOMAIN`] for the LDF leg).
    pub domain: u32,
    /// Its derived family.
    pub family: FinalityFamily,
    /// Its own guarantee, kept apart.
    pub guarantee: FinalityGuarantee,
}

/// This type is exposed for readers of the `CoFinality::break_conditions` field.
///
/// What it takes to revert a leg.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreakCondition {
    /// LDF: at least this share of **both** lanes double-signs (slashable),
    /// and both hash families (SHAKE-256 and SHA-256) are forged or broken.
    LdfDoubleSign {
        /// Lane A share, in basis points.
        lane_a_bps: u16,
        /// Lane B share, in basis points.
        lane_b_bps: u16,
    },
    /// An echo domain's own break condition.
    Domain {
        /// The domain.
        domain: u32,
        /// Its condition, in words.
        condition: String,
    },
}

/// The co-finality record of one checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoFinality {
    /// The legs, the LDF leg first.
    pub legs: Vec<CoFinalityLeg>,
    /// The grade the legs give.
    pub grade: FinalityGrade,
    /// What reverting the finality takes, per leg.
    pub break_conditions: Vec<BreakCondition>,
}

/// The break condition text of a family.
#[must_use]
fn family_break_condition(family: FinalityFamily) -> &'static str {
    match family {
        FinalityFamily::StakeQuorum => "at least one third of the domain's stake double-signs",
        FinalityFamily::Work => "a majority of the domain's work rewrites the confirmations",
        FinalityFamily::Authority => "a quorum of the domain's authorities signs twice",
        FinalityFamily::Validity => "the proof system's soundness breaks",
    }
}

/// The grade a set of legs gives.
#[must_use]
pub fn grade_of(legs: &[CoFinalityLeg]) -> FinalityGrade {
    let echoes: BTreeSet<u32> = legs
        .iter()
        .filter(|l| l.domain != HUB_DOMAIN && l.family != FinalityFamily::Validity)
        .map(|l| l.domain)
        .collect();
    let mut families: BTreeSet<FinalityFamily> = legs
        .iter()
        .filter(|l| l.family != FinalityFamily::Validity)
        .map(|l| l.family)
        .collect();
    // The LDF leg is always a stake quorum.
    families.insert(FinalityFamily::StakeQuorum);
    if families.len() >= 3 {
        FinalityGrade::TripleFamily
    } else if echoes.len() >= 2 && families.len() >= 2 {
        FinalityGrade::Triple
    } else if families.len() >= 2 {
        FinalityGrade::DualFamily
    } else {
        FinalityGrade::Dual
    }
}

impl CoFinality {
    /// The record of a checkpoint that is LDF-final and has no echo yet.
    #[must_use]
    pub fn ldf(hub: FinalityGuarantee) -> Self {
        Self {
            legs: vec![CoFinalityLeg {
                domain: HUB_DOMAIN,
                family: FinalityFamily::StakeQuorum,
                guarantee: hub,
            }],
            grade: FinalityGrade::Dual,
            break_conditions: vec![BreakCondition::LdfDoubleSign {
                lane_a_bps: 3_334,
                lane_b_bps: 3_334,
            }],
        }
    }

    /// Add an echo leg. A domain already in the record is not counted again
    /// (the call is a no-op), and the hub domain cannot echo itself.
    pub fn add_echo(&mut self, leg: CoFinalityLeg) {
        if leg.domain == HUB_DOMAIN || self.legs.iter().any(|l| l.domain == leg.domain) {
            return;
        }
        self.break_conditions.push(BreakCondition::Domain {
            domain: leg.domain,
            condition: family_break_condition(leg.family).to_owned(),
        });
        self.legs.push(leg);
        self.grade = grade_of(&self.legs);
    }

    /// The LDF leg's guarantee. The grade never changes it.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn hub_guarantee(&self) -> FinalityGuarantee {
        self.legs[0].guarantee
    }
}

/// The grade of a route: the least grade of its stops.
#[cfg(test)]
pub(crate) fn route_grade(stops: &[CoFinality]) -> Option<FinalityGrade> {
    stops.iter().map(|s| s.grade).min()
}

/// An action that takes no effect before finality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GatedAction {
    /// Minting on the bridge against a lock on the other side: source fact
    /// established, containing checkpoint LDF-final, ceilings in place.
    BridgeMint,
    /// Releasing value outward; a high amount needs `DualFamily`
    /// ([`Self::release_of`]).
    BridgeRelease {
        /// Whether the amount is at or above the high-value bar.
        high_value: bool,
    },
    /// Object-layer arrivals and departures.
    ObjectLayerTransit,
    /// Domain registration, freeze or adapter change: a two-lane 2/3 vote.
    DomainRegistry,
    /// A lane set change (seat table version).
    LaneSetChange,
    /// An irreversible penalty (burn), after the slash delay.
    IrreversibleSlash,
    /// A governance parameter change: a two-lane 2/3 vote.
    GovernanceParam,
    /// Releasing a B.U.D. object's shares after deletion.
    BudShareRelease,
    /// A B.U.D. successor assignment or `ReplaceObject`: attesters from
    /// both lanes.
    BudSuccessorOrReplace,
    /// Consuming a one-time grant, or a key release board share release.
    OneTimeGrantConsume,
    /// A governance content takedown: a two-lane 2/3 vote.
    GovernanceTakedown,
    /// Taking a deep lock: LDF-final checkpoints only.
    DeepLock,
    /// Writing a consumable fact.
    ConsumableFact,
}

/// This type is exposed for callers of `GatedAction::requirement`, which returns it.
///
/// What a gated action needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateRequirement {
    /// The containing checkpoint must be LDF-final.
    pub ldf: bool,
    /// A two-lane two-thirds vote.
    pub dual_lane_vote: bool,
    /// Attesters from both lanes.
    pub both_lane_attesters: bool,
    /// The least grade, if any.
    pub min_grade: Option<FinalityGrade>,
    /// Epochs to wait after finality.
    pub delay_epochs: u64,
}

/// This constant is exposed for `consensus::ldf::lane_tx`, which reads it through the `universal_finality` re-export (both files define the name, so the idle scan cannot attribute the read).
///
/// Epochs an irreversible slash waits after finality.
pub const SLASH_EXECUTION_DELAY_EPOCHS: u64 = 2;

/// The amount (in atoms, 100 000 BUD) from which a release is a high-value
/// one: it needs a `DualFamily` grade besides LDF. It is compared with what
/// leaves together, not with one transfer, so that splitting an amount does
/// not take it below the bar.
///
/// WIRING: every release asks through [`GatedAction::release_of`].
pub const HIGH_VALUE_RELEASE_ATOMS: u64 = 100_000 * 1_000_000;

/// What is known about the checkpoint holding a gated action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateContext {
    /// Whether the checkpoint is LDF-final.
    pub ldf_final: bool,
    /// Its grade.
    pub grade: FinalityGrade,
    /// Whether an echo domain of a family that raises the grade is live.
    pub echo_live: bool,
    /// Whether a two-lane 2/3 vote passed.
    pub dual_lane_vote: bool,
    /// Whether attesters from both lanes signed.
    pub both_lane_attesters: bool,
    /// Epochs since finality.
    pub epochs_since_final: u64,
    /// Whether the chain is in one-lane mode (a lane is dead).
    pub one_lane: bool,
}

impl GateContext {
    /// A context that knows only whether the checkpoint is LDF-final: the
    /// grade is the LDF floor, no echo is live, and nothing else is claimed.
    #[must_use]
    pub const fn ldf_only(ldf_final: bool) -> Self {
        Self {
            ldf_final,
            grade: FinalityGrade::Dual,
            echo_live: false,
            dual_lane_vote: false,
            both_lane_attesters: false,
            epochs_since_final: 0,
            one_lane: false,
        }
    }
}

/// Why a gated action was held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateRefusal {
    /// Not LDF-final yet.
    NotFinal,
    /// The two-lane vote is missing.
    NoDualLaneVote,
    /// Attesters from both lanes are missing.
    NoBothLaneAttesters,
    /// The grade is below the minimum.
    GradeTooLow {
        /// What is needed.
        need: FinalityGrade,
        /// What there is.
        have: FinalityGrade,
    },
    /// The delay has not passed.
    Delayed {
        /// Epochs left.
        left: u64,
    },
    /// The action waits for the return to two lanes.
    OneLaneMode,
}

impl std::fmt::Display for GateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFinal => write!(f, "the checkpoint it relies on is not LDF-final yet"),
            Self::NoDualLaneVote => write!(f, "no two-lane two-thirds vote"),
            Self::NoBothLaneAttesters => write!(f, "no attesters from both lanes"),
            Self::GradeTooLow { need, have } => {
                write!(f, "finality grade {have:?} is below {need:?}")
            }
            Self::Delayed { left } => write!(f, "{left} more epoch(s) to wait after finality"),
            Self::OneLaneMode => write!(f, "the action waits for the return to two lanes"),
        }
    }
}

impl std::error::Error for GateRefusal {}

impl GatedAction {
    /// The release of `atoms` that leave together.
    #[must_use]
    pub const fn release_of(atoms: u128) -> Self {
        Self::BridgeRelease {
            // A widening cast: `u128::from` is not const.
            high_value: atoms >= HIGH_VALUE_RELEASE_ATOMS as u128,
        }
    }

    /// What the action needs.
    #[must_use]
    pub const fn requirement(self) -> GateRequirement {
        let base = GateRequirement {
            ldf: true,
            dual_lane_vote: false,
            both_lane_attesters: false,
            min_grade: None,
            delay_epochs: 0,
        };
        match self {
            Self::BridgeRelease { high_value: true } => GateRequirement {
                min_grade: Some(FinalityGrade::DualFamily),
                ..base
            },
            Self::DomainRegistry | Self::GovernanceParam | Self::GovernanceTakedown => {
                GateRequirement {
                    dual_lane_vote: true,
                    ..base
                }
            }
            Self::BudSuccessorOrReplace => GateRequirement {
                both_lane_attesters: true,
                ..base
            },
            Self::IrreversibleSlash => GateRequirement {
                delay_epochs: SLASH_EXECUTION_DELAY_EPOCHS,
                ..base
            },
            _ => base,
        }
    }

    /// Whether the action waits for the return to two lanes while one lane
    /// is dead: bridge exits, governance, domain registry changes, lane set
    /// changes by vote and deep locks.
    #[must_use]
    const fn waits_for_return(self) -> bool {
        matches!(
            self,
            Self::BridgeRelease { .. }
                | Self::GovernanceParam
                | Self::GovernanceTakedown
                | Self::DomainRegistry
                | Self::DeepLock
        )
    }

    /// Whether the action may take effect now.
    ///
    /// When no echo domain that could give the grade is live, an action that
    /// asks for `DualFamily` goes ahead on LDF alone ("otherwise LDF").
    ///
    /// # Errors
    ///
    /// [`GateRefusal`] naming the first unmet requirement.
    pub const fn admits(self, ctx: &GateContext) -> Result<(), GateRefusal> {
        let req = self.requirement();
        // In one-lane mode value leaves only after the return, governance
        // is deferred and no deep lock is taken (`BUDLUM.md`, "Finality").
        if ctx.one_lane && self.waits_for_return() {
            return Err(GateRefusal::OneLaneMode);
        }
        if req.ldf && !ctx.ldf_final {
            return Err(GateRefusal::NotFinal);
        }
        if req.dual_lane_vote && !ctx.dual_lane_vote {
            return Err(GateRefusal::NoDualLaneVote);
        }
        if req.both_lane_attesters && !ctx.both_lane_attesters {
            return Err(GateRefusal::NoBothLaneAttesters);
        }
        if let Some(need) = req.min_grade {
            if ctx.echo_live && ctx.grade.rank() < need.rank() {
                return Err(GateRefusal::GradeTooLow {
                    need,
                    have: ctx.grade,
                });
            }
        }
        if ctx.epochs_since_final < req.delay_epochs {
            return Err(GateRefusal::Delayed {
                left: req.delay_epochs - ctx.epochs_since_final,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::universal_finality::FinalityReversibility;
    use crate::crypto::facts::QuantumClass;
    use crate::settlement::domains::CommitmentAttestation;

    fn g(bps: u16) -> FinalityGuarantee {
        FinalityGuarantee {
            reversibility: FinalityReversibility::DeterministicQuorum,
            quantum_posture: QuantumClass::Hash,
            attestation: CommitmentAttestation {
                state_root: true,
                tx_root: true,
                event_root: true,
                parent: true,
                hub_echo: false,
            },
            slashable_backing: true,
            data_availability: false,
            fault_tolerance_bps: bps,
        }
    }

    fn leg(domain: u32, family: FinalityFamily) -> CoFinalityLeg {
        CoFinalityLeg {
            domain,
            family,
            guarantee: g(3_333),
        }
    }

    #[test]
    fn the_grade_table_holds() {
        let mut c = CoFinality::ldf(FinalityGuarantee::settlement_hub());
        assert_eq!(c.grade, FinalityGrade::Dual);
        // A second stake-quorum domain (BFT) adds no family.
        c.add_echo(leg(3, FinalityFamily::StakeQuorum));
        assert_eq!(c.grade, FinalityGrade::Dual);
        // An authority echo (PoA) gives DualFamily...
        c.add_echo(leg(4, FinalityFamily::Authority));
        // ...and with two echo domains and two families, Triple.
        assert_eq!(c.grade, FinalityGrade::Triple);
        c.add_echo(leg(1, FinalityFamily::Work));
        assert_eq!(c.grade, FinalityGrade::TripleFamily);
        let mut d = CoFinality::ldf(FinalityGuarantee::settlement_hub());
        d.add_echo(leg(4, FinalityFamily::Authority));
        assert_eq!(d.grade, FinalityGrade::DualFamily);
    }

    #[test]
    fn a_domain_is_counted_once_and_validity_is_listed_not_counted() {
        let mut c = CoFinality::ldf(FinalityGuarantee::settlement_hub());
        c.add_echo(leg(4, FinalityFamily::Authority));
        c.add_echo(leg(4, FinalityFamily::Work));
        assert_eq!(c.legs.len(), 2);
        assert_eq!(c.grade, FinalityGrade::DualFamily);
        c.add_echo(leg(9, FinalityFamily::Validity));
        assert_eq!(c.legs.len(), 3);
        assert_eq!(c.grade, FinalityGrade::DualFamily);
        c.add_echo(leg(HUB_DOMAIN, FinalityFamily::Work));
        assert_eq!(c.legs.len(), 3);
    }

    /// Every state a checkpoint can be in: no echo, one of each family, two
    /// of one family and two of different ones.
    #[test]
    fn every_set_of_echoes_has_its_grade() {
        use FinalityFamily::{Authority as A, StakeQuorum as S, Validity as V, Work as W};
        use FinalityGrade::{Dual, DualFamily, Triple, TripleFamily};
        for (echoes, grade) in [
            (vec![], Dual),
            (vec![S], Dual),
            (vec![A], DualFamily),
            (vec![W], DualFamily),
            (vec![V], Dual),
            (vec![S, S], Dual),
            (vec![A, A], Triple),
            (vec![S, A], Triple),
            (vec![S, W], Triple),
            (vec![A, W], TripleFamily),
            (vec![S, A, W], TripleFamily),
            (vec![A, V], DualFamily),
        ] {
            let mut record = CoFinality::ldf(FinalityGuarantee::settlement_hub());
            for (domain, family) in (1..).zip(&echoes) {
                record.add_echo(leg(domain, *family));
            }
            assert_eq!(record.grade, grade, "{echoes:?}");
        }
    }

    #[test]
    fn the_grade_claims_no_bit_security() {
        let mut c = CoFinality::ldf(g(3_333));
        let before = c.hub_guarantee();
        c.add_echo(leg(4, FinalityFamily::Authority));
        c.add_echo(leg(1, FinalityFamily::Work));
        assert_eq!(c.hub_guarantee(), before);
        assert_eq!(c.hub_guarantee().fault_tolerance_bps, 3_333);
    }

    #[test]
    fn meet_is_commutative_and_monotone() {
        for a in [0u16, 1_000, 3_333, 9_999] {
            for b in [0u16, 1_000, 3_333, 9_999] {
                let (ga, gb) = (g(a), g(b));
                assert_eq!(ga.meet(&gb), gb.meet(&ga));
                assert!(ga.meet(&gb).fault_tolerance_bps <= a.min(b));
            }
        }
    }

    #[test]
    fn a_route_is_as_graded_as_its_weakest_stop() {
        let mut strong = CoFinality::ldf(g(3_333));
        strong.add_echo(leg(4, FinalityFamily::Authority));
        let weak = CoFinality::ldf(g(3_333));
        assert_eq!(route_grade(&[strong, weak]), Some(FinalityGrade::Dual));
        assert_eq!(route_grade(&[]), None);
    }

    #[test]
    fn the_family_is_derived_from_the_kind() {
        assert_eq!(
            FinalityFamily::derive(&ConsensusKind::PoW),
            FinalityFamily::Work
        );
        assert_eq!(
            FinalityFamily::derive(&ConsensusKind::Bft),
            FinalityFamily::StakeQuorum
        );
        assert_eq!(
            FinalityFamily::derive(&ConsensusKind::PoA),
            FinalityFamily::Authority
        );
        assert_eq!(
            FinalityFamily::derive(&ConsensusKind::Zk),
            FinalityFamily::Validity
        );
    }

    #[test]
    fn a_release_is_high_value_from_the_bar_on() {
        let bar = u128::from(HIGH_VALUE_RELEASE_ATOMS);
        for (atoms, high_value) in [(0, false), (bar - 1, false), (bar, true), (u128::MAX, true)] {
            assert_eq!(
                GatedAction::release_of(atoms),
                GatedAction::BridgeRelease { high_value },
                "{atoms}"
            );
        }
    }

    #[test]
    fn gated_actions_wait_for_their_minimum() {
        let ctx = GateContext {
            ldf_final: false,
            grade: FinalityGrade::Dual,
            echo_live: true,
            dual_lane_vote: false,
            both_lane_attesters: false,
            epochs_since_final: 0,
            one_lane: false,
        };
        assert_eq!(
            GatedAction::BridgeMint.admits(&ctx),
            Err(GateRefusal::NotFinal)
        );
        let fin = GateContext {
            ldf_final: true,
            ..ctx
        };
        assert_eq!(GatedAction::BridgeMint.admits(&fin), Ok(()));
        assert!(matches!(
            GatedAction::BridgeRelease { high_value: true }.admits(&fin),
            Err(GateRefusal::GradeTooLow { .. })
        ));
        let no_echo = GateContext {
            echo_live: false,
            ..fin
        };
        assert_eq!(
            GatedAction::BridgeRelease { high_value: true }.admits(&no_echo),
            Ok(())
        );
        assert_eq!(
            GatedAction::GovernanceParam.admits(&fin),
            Err(GateRefusal::NoDualLaneVote)
        );
        assert_eq!(
            GatedAction::IrreversibleSlash.admits(&fin),
            Err(GateRefusal::Delayed {
                left: SLASH_EXECUTION_DELAY_EPOCHS
            })
        );
        assert_eq!(
            GatedAction::BudSuccessorOrReplace.admits(&fin),
            Err(GateRefusal::NoBothLaneAttesters)
        );
    }
}

/// The algebra and grade laws as property tests.
#[cfg(test)]
mod laws {
    use super::*;
    use crate::consensus::universal_finality::FinalityReversibility;
    use crate::crypto::facts::QuantumClass;
    use crate::settlement::domains::CommitmentAttestation;
    use proptest::prelude::*;

    fn family() -> impl Strategy<Value = FinalityFamily> {
        prop_oneof![
            Just(FinalityFamily::StakeQuorum),
            Just(FinalityFamily::Work),
            Just(FinalityFamily::Authority),
            Just(FinalityFamily::Validity),
        ]
    }

    fn reversibility() -> impl Strategy<Value = FinalityReversibility> {
        prop_oneof![
            (0u64..100).prop_map(|confirmations| FinalityReversibility::ProbabilisticWork {
                confirmations
            }),
            (0u16..64).prop_map(
                |min_samples| FinalityReversibility::DataAvailabilitySampled { min_samples }
            ),
            Just(FinalityReversibility::DeterministicQuorum),
            Just(FinalityReversibility::CryptographicValidity),
        ]
    }

    fn quantum() -> impl Strategy<Value = QuantumClass> {
        prop_oneof![Just(QuantumClass::Classical), Just(QuantumClass::Hash),]
    }

    fn guarantee() -> impl Strategy<Value = FinalityGuarantee> {
        (
            reversibility(),
            quantum(),
            any::<[bool; 5]>(),
            any::<bool>(),
            0u16..=10_000,
        )
            .prop_map(|(reversibility, quantum_posture, roots, slashable, bps)| {
                FinalityGuarantee {
                    reversibility,
                    quantum_posture,
                    attestation: CommitmentAttestation {
                        state_root: roots[0],
                        tx_root: roots[1],
                        event_root: roots[2],
                        parent: roots[3],
                        hub_echo: false,
                    },
                    slashable_backing: slashable,
                    data_availability: roots[4],
                    fault_tolerance_bps: bps,
                }
            })
    }

    /// Whether `a` promises nothing that `b` does not.
    fn at_most(a: &FinalityGuarantee, b: &FinalityGuarantee) -> bool {
        a.meet(b).reversibility == a.reversibility
            && (a.quantum_posture == QuantumClass::Classical
                || a.quantum_posture == b.quantum_posture)
            && a.fault_tolerance_bps <= b.fault_tolerance_bps
            && [
                (a.attestation.state_root, b.attestation.state_root),
                (a.attestation.tx_root, b.attestation.tx_root),
                (a.attestation.event_root, b.attestation.event_root),
                (a.attestation.parent, b.attestation.parent),
                (a.slashable_backing, b.slashable_backing),
                (a.data_availability, b.data_availability),
            ]
            .iter()
            .all(|(held, there)| !held || *there)
    }

    fn legs() -> impl Strategy<Value = Vec<CoFinalityLeg>> {
        prop::collection::vec((1u32..12, family(), guarantee()), 0..8).prop_map(|v| {
            v.into_iter()
                .map(|(domain, family, guarantee)| CoFinalityLeg {
                    domain,
                    family,
                    guarantee,
                })
                .collect()
        })
    }

    fn record(hub: FinalityGuarantee, echoes: &[CoFinalityLeg]) -> CoFinality {
        let mut c = CoFinality::ldf(hub);
        for leg in echoes {
            c.add_echo(*leg);
        }
        c
    }

    proptest! {
        #[test]
        fn meet_is_commutative_associative_idempotent_and_never_stronger(
            a in guarantee(), b in guarantee(), c in guarantee()
        ) {
            prop_assert_eq!(a.meet(&b), b.meet(&a));
            prop_assert_eq!(a.meet(&b).meet(&c), a.meet(&b.meet(&c)));
            let aa = a.meet(&a);
            prop_assert_eq!(aa.fault_tolerance_bps, a.fault_tolerance_bps.min(10_000));
            prop_assert_eq!(aa.reversibility, a.reversibility);
            let m = a.meet(&b);
            prop_assert!(m.fault_tolerance_bps <= a.fault_tolerance_bps);
            prop_assert!(m.fault_tolerance_bps <= b.fault_tolerance_bps);
            prop_assert!(!m.slashable_backing || (a.slashable_backing && b.slashable_backing));
            prop_assert!(!m.attestation.event_root
                || (a.attestation.event_root && b.attestation.event_root));
        }

        /// A route is worth its weakest leg on every axis, and a stronger leg
        /// in one place makes no route weaker.
        #[test]
        fn a_route_is_its_weakest_leg_on_every_axis(
            a in guarantee(), b in guarantee(), c in guarantee()
        ) {
            let route = a.meet(&b).meet(&c);
            for leg in [&a, &b, &c] {
                prop_assert!(at_most(&route, leg), "{route:?} against {leg:?}");
            }
            // Greatest lower bound: whatever is under both legs is under the route.
            prop_assert!(at_most(&a.meet(&c).meet(&b), &b.meet(&c)));
            if at_most(&a, &b) {
                prop_assert!(at_most(&a.meet(&c), &b.meet(&c)));
            }
            let weaker = a.meet(&b);
            prop_assert!(at_most(&weaker.meet(&c), &a.meet(&c)));
        }

        #[test]
        fn the_grade_never_touches_the_ldf_guarantee(hub in guarantee(), echoes in legs()) {
            let c = record(hub, &echoes);
            prop_assert_eq!(c.hub_guarantee(), hub);
            prop_assert_eq!(c.legs[0].domain, HUB_DOMAIN);
        }

        #[test]
        fn a_domain_counts_once(hub in guarantee(), echoes in legs()) {
            let once = record(hub, &echoes);
            let mut twice_legs = echoes.clone();
            twice_legs.extend(echoes.iter().copied());
            let twice = record(hub, &twice_legs);
            prop_assert_eq!(once.grade, twice.grade);
            prop_assert_eq!(once.legs.len(), twice.legs.len());
            let domains: BTreeSet<u32> = once.legs.iter().map(|l| l.domain).collect();
            prop_assert_eq!(domains.len(), once.legs.len());
        }

        #[test]
        fn validity_is_listed_but_never_counted(hub in guarantee(), echoes in legs(), d in 20u32..30) {
            let without = record(hub, &echoes);
            let mut with = without.clone();
            with.add_echo(CoFinalityLeg { domain: d, family: FinalityFamily::Validity, guarantee: hub });
            prop_assert_eq!(without.grade, with.grade);
            prop_assert!(with.legs.iter().any(|l| l.domain == d));
        }

        #[test]
        fn adding_an_echo_never_lowers_the_grade(hub in guarantee(), echoes in legs(), extra in (12u32..20, family(), guarantee())) {
            let before = record(hub, &echoes);
            let mut after = before.clone();
            after.add_echo(CoFinalityLeg { domain: extra.0, family: extra.1, guarantee: extra.2 });
            prop_assert!(after.grade >= before.grade);
        }

        #[test]
        fn the_order_of_the_echoes_does_not_matter(hub in guarantee(), echoes in legs()) {
            // One leg per domain: which of two legs of one domain counts is
            // the first one's right (`a_domain_counts_once`).
            let mut domains = BTreeSet::new();
            let mut echoes = echoes;
            echoes.retain(|l| domains.insert(l.domain));
            let there = record(hub, &echoes);
            echoes.reverse();
            let back = record(hub, &echoes);
            prop_assert_eq!(there.grade, back.grade);
            prop_assert_eq!(there.legs.len(), back.legs.len());
        }

        #[test]
        fn a_route_is_as_graded_as_its_weakest_stop(hub in guarantee(), stops in prop::collection::vec(legs(), 1..5)) {
            let records: Vec<CoFinality> = stops.iter().map(|e| record(hub, e)).collect();
            let least = records.iter().map(|r| r.grade).min();
            prop_assert_eq!(route_grade(&records), least);
            for r in &records {
                prop_assert!(route_grade(&records) <= Some(r.grade));
            }
        }
    }
}
