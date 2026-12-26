//! The hub finality gate.
//!
//! Some actions take no effect before the hub checkpoint that holds what
//! they rely on is LDF-final ([`GatedAction`]): a bridge mint waits for the
//! checkpoint that recorded its source commitment, a work-lane bond is
//! destroyed only once the checkpoint that carried its evidence is final, a
//! passed governance proposal executes only once the checkpoint that tallied
//! it is final. This module reads what the gate needs from the state: the
//! LDF `final_height`, the grade the certified checkpoints over the recorded
//! height have reached, and whether an echo that raises a grade is live.
//!
//! A chain whose work lane seats no committee has no LDF at all (a chain
//! still bringing its lanes up). There the LDF requirement is open, as it is
//! for the work-lane slash executor; a chain with both lanes waits for LDF.

use crate::consensus::universal_finality::{
    FinalityFamily, FinalityGrade, GateContext, GateRefusal, GatedAction,
};
use crate::core::account::AccountState;

/// Whether the chain runs LDF: the work lane seats a committee.
#[must_use]
pub fn ldf_running(state: &AccountState) -> bool {
    state.settlement.ldf.locks_active()
}

/// Whether hub height `height` is LDF-final (always, on a chain without
/// LDF).
#[must_use]
pub fn is_final(state: &AccountState, height: u64) -> bool {
    state.settlement.hub_final(height)
}

/// The grade hub height `height` has reached: the best one among the
/// certified checkpoints at or above it, because an echo confirms the chain
/// under the checkpoint it names. An echo domain slower than the checkpoints
/// skips some, and what those recorded is confirmed by the next one it names.
/// `Dual` until echoes add to it.
#[must_use]
pub fn grade_at(state: &AccountState, height: u64) -> FinalityGrade {
    let settlement = &state.settlement;
    let succession = &settlement.ldf.succession;
    // A height only a succession certificate made final carries the
    // succession grade, below dual, until a full certificate covers it.
    if height
        > settlement
            .ldf
            .checkpoint_hashes
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
        && succession.successions.iter().any(|s| s.height >= height)
    {
        return FinalityGrade::Succession;
    }
    settlement
        .ldf
        .checkpoint_hashes
        .range(height..)
        .filter_map(|(checkpoint, _)| settlement.co_finality(*checkpoint))
        .map(|record| record.grade)
        .max()
        .unwrap_or(FinalityGrade::Dual)
}

/// The newest certified checkpoint whose own grade is `DualFamily` or better:
/// what a height above it recorded still rests on the hub alone. Zero before
/// the first.
#[must_use]
pub fn echoed_height(state: &AccountState) -> u64 {
    let settlement = &state.settlement;
    settlement
        .ldf
        .checkpoint_hashes
        .keys()
        .rev()
        .find(|checkpoint| {
            settlement
                .co_finality(**checkpoint)
                .is_some_and(|record| record.grade >= FinalityGrade::DualFamily)
        })
        .copied()
        .unwrap_or(0)
}

/// What `bud_getLaneStatus` reports: the grade of the newest final height,
/// each lane's state, one-lane mode, whether both lanes share a hash family
/// and the heir ledger position the chain has replayed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LaneStatusView {
    /// The newest LDF-final hub height.
    pub final_height: u64,
    /// Its grade (`succession` below `dual`).
    pub grade: &'static str,
    /// Lane A's state.
    pub lane_a: &'static str,
    /// Lane B's state.
    pub lane_b: &'static str,
    /// Whether the chain runs on one lane.
    pub one_lane_mode: bool,
    /// Whether both lanes sign with one hash family now.
    pub lane_family_shared: bool,
    /// Heir ledger entries replayed.
    pub heir_cursor_count: u64,
    /// The digest chain over them, hex.
    pub heir_cursor_acc: String,
    /// Points of the ledger past the cursor that earlier syncs proved, the
    /// lowest last: the count and the digest chain, hex.
    pub heir_marks: Vec<(u64, String)>,
    /// The sync-committee period the heir's light client follows; `None`
    /// before its first header.
    pub heir_period: Option<u64>,
    /// Whether the client already holds the next period's committee.
    pub heir_next_committee: bool,
    /// The finalized beacon slot of the newest heir root.
    pub heir_slot: Option<u64>,
    /// The heir state roots a sync may open against, newest last, hex.
    pub heir_roots: Vec<String>,
    /// Succession certificates issued.
    pub successions: usize,
    /// Return certificates issued.
    pub returns: usize,
    /// The account policy format transactions open (`V5`).
    pub policy_format: &'static str,
    /// Whether session transactions are admitted (an alarm at `Restrict`
    /// or above suspends them).
    pub sessions_allowed: bool,
    /// Whether the stamp is closed by an alarm (only full and session
    /// witnesses are admitted).
    pub stamp_closed: bool,
}

/// The lane status at chain height `height` of `chain_id`.
#[must_use]
pub fn lane_status(state: &AccountState, chain_id: u64, height: u64) -> LaneStatusView {
    use crate::consensus::ldf::sig::Lane;
    let ldf = &state.settlement.ldf;
    let succession = &ldf.succession;
    let params = crate::consensus::ldf::params::LdfParams::for_chain(chain_id);
    let final_height = succession
        .successions
        .iter()
        .map(|s| s.height)
        .max()
        .unwrap_or(0)
        .max(ldf.final_height);
    LaneStatusView {
        final_height,
        grade: grade_at(state, final_height).label(),
        lane_a: succession.lane_state(Lane::A, &params).label(),
        lane_b: succession.lane_state(Lane::B, &params).label(),
        one_lane_mode: succession.one_lane_mode(),
        lane_family_shared: ldf.lane_family_shared(height),
        heir_cursor_count: succession.cursor.count,
        heir_cursor_acc: hex::encode(succession.cursor.acc),
        heir_marks: succession
            .marks
            .iter()
            .map(|mark| (mark.count, hex::encode(mark.acc)))
            .collect(),
        heir_period: succession.client.committee.map(|(period, _)| period),
        heir_next_committee: succession.client.next.is_some(),
        heir_slot: succession.client.newest().map(|root| root.slot),
        heir_roots: succession
            .client
            .roots
            .iter()
            .map(|root| hex::encode(root.state_root))
            .collect(),
        successions: succession.successions.len(),
        returns: succession.returns.len(),
        policy_format: "V5",
        sessions_allowed: !state.quantum_alarm_restricts(),
        stamp_closed: crate::security::alarm_effects::stamp_closed(
            state.settlement.quantum.alarm(),
        ),
    }
}

/// Whether an echo domain that can give a `DualFamily` grade attested one of
/// the last `stale` certified checkpoints. A stake-quorum echo is a leg of its
/// own but no other family: while only that one is live, a wait for the grade
/// would never end.
#[must_use]
pub fn echo_live(state: &AccountState, stale: u64) -> bool {
    let ldf = &state.settlement.ldf;
    let window = usize::try_from(stale.max(1)).unwrap_or(usize::MAX);
    let Some(oldest) = ldf.checkpoint_hashes.keys().rev().take(window).next_back() else {
        return false;
    };
    ldf.echoes.range((*oldest, 0)..).any(|((_, domain), echo)| {
        matches!(
            echo.family,
            FinalityFamily::Work | FinalityFamily::Authority
        ) && !state.settlement.domain_frozen(*domain)
    })
}

/// What the gate knows about hub height `recorded_height`. The vote and
/// attester flags and the delay are the caller's: it knows the action.
#[must_use]
pub fn context(state: &AccountState, recorded_height: u64) -> GateContext {
    let stale = crate::consensus::ldf::params::LdfParams::testnet().echo_stale_checkpoints;
    GateContext {
        ldf_final: is_final(state, recorded_height),
        grade: grade_at(state, recorded_height),
        echo_live: echo_live(state, stale),
        dual_lane_vote: false,
        both_lane_attesters: false,
        epochs_since_final: 0,
        one_lane: state.settlement.ldf.succession.one_lane_mode(),
    }
}

/// Whether `action`, relying on what hub height `recorded_height` recorded,
/// may take effect now.
///
/// # Errors
///
/// The [`GateRefusal`] naming the first unmet requirement.
pub fn admit(
    state: &AccountState,
    action: GatedAction,
    recorded_height: u64,
) -> Result<(), GateRefusal> {
    action.admits(&context(state, recorded_height))
}

/// Whether the single-use fact `record` may be consumed now: the hub
/// checkpoint that recorded it must be LDF-final.
///
/// # Errors
///
/// [`GateRefusal::NotFinal`] before that checkpoint is final.
pub fn admit_fact_consumption(
    state: &AccountState,
    record: &crate::settlement::registries::FactRecord,
) -> Result<(), GateRefusal> {
    admit(state, GatedAction::ConsumableFact, record.verified_at)
}

/// Whether the holders of a deleted object may let its shares go: the hub
/// checkpoint that recorded its `Deletion` fact must be LDF-final.
#[must_use]
pub fn shares_releasable(
    state: &AccountState,
    deletion: &crate::settlement::registries::FactRecord,
) -> bool {
    admit(state, GatedAction::BudShareRelease, deletion.verified_at).is_ok()
}

/// [`admit`] with the caller's knowledge folded into the context: a passed
/// two-lane vote, attesters from both lanes, or the epochs since finality.
///
/// # Errors
///
/// The [`GateRefusal`] naming the first unmet requirement.
pub fn admit_with(
    state: &AccountState,
    action: GatedAction,
    recorded_height: u64,
    known: impl FnOnce(&mut GateContext),
) -> Result<(), GateRefusal> {
    let mut ctx = context(state, recorded_height);
    known(&mut ctx);
    action.admits(&ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::lanes::{LaneMember, LaneSet};
    use crate::consensus::ldf::sig::{Lane, LaneSigner};
    use budlum_budl::lms::LmsHeight;

    fn with_ldf() -> AccountState {
        let mut state = AccountState::new();
        let signer = LaneSigner::lms(LmsHeight::H5, [7; 32], [7; 16]);
        let mut committee = LaneSet::new(Lane::B);
        committee
            .insert(LaneMember {
                id: [7; 32],
                weight: 1,
                key: signer.key(),
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .unwrap();
        state.settlement.ldf.committee = committee;
        state.settlement.ldf.committee_seats = vec![crate::consensus::ldf::lanes::CommitteeSeat {
            seat: 0,
            member: [7; 32],
        }];
        state
    }

    #[test]
    fn without_ldf_the_gate_is_open() {
        let state = AccountState::new();
        assert!(admit(&state, GatedAction::BridgeMint, 500).is_ok());
    }

    #[test]
    fn with_ldf_an_action_waits_for_the_final_height() {
        let mut state = with_ldf();
        assert_eq!(
            admit(&state, GatedAction::BridgeMint, 10),
            Err(GateRefusal::NotFinal)
        );
        state.settlement.ldf.final_height = 10;
        assert!(admit(&state, GatedAction::BridgeMint, 10).is_ok());
        assert_eq!(
            admit(&state, GatedAction::BridgeMint, 11),
            Err(GateRefusal::NotFinal)
        );
    }

    /// The state above with certificates at 10, 20 and 30 and the echoes of
    /// `echoes` (checkpoint, domain, family).
    fn echoed_by(echoes: &[(u64, u32, FinalityFamily)]) -> AccountState {
        use crate::consensus::universal_finality::FinalityGuarantee;
        let mut state = with_ldf();
        let ldf = &mut state.settlement.ldf;
        for checkpoint in [10, 20, 30] {
            ldf.record_certificate(checkpoint, [7; 32]).unwrap();
            ldf.checkpoint_hashes.insert(checkpoint, [6; 32]);
        }
        for (checkpoint, domain_id, family) in echoes {
            let echo = crate::consensus::ldf::echo::EchoAttestation {
                checkpoint: *checkpoint,
                checkpoint_hash: [6; 32],
                certificate_digest: [7; 32],
                domain_id: *domain_id,
                family: *family,
                domain_height: 1,
                commitment_digest: [5; 32],
                domain_finality_digest: [8; 32],
                confirmations: 6,
                guarantee: FinalityGuarantee::settlement_hub(),
            };
            ldf.record_echo_attestation(&echo, &std::collections::BTreeMap::new());
        }
        state
    }

    /// An echo confirms the chain under the checkpoint it names, and nothing
    /// above it.
    #[test]
    fn a_later_echo_grades_everything_under_it() {
        let state = echoed_by(&[(20, 4, FinalityFamily::Authority)]);
        for (height, grade) in [
            (1, FinalityGrade::DualFamily),
            (10, FinalityGrade::DualFamily),
            (20, FinalityGrade::DualFamily),
            (21, FinalityGrade::Dual),
            (30, FinalityGrade::Dual),
        ] {
            assert_eq!(grade_at(&state, height), grade, "{height}");
        }
        assert_eq!(echoed_height(&state), 20);
        let bar =
            u128::from(crate::consensus::universal_finality::co_finality::HIGH_VALUE_RELEASE_ATOMS);
        assert!(admit(&state, GatedAction::release_of(bar), 20).is_ok());
        assert!(matches!(
            admit(&state, GatedAction::release_of(bar), 21),
            Err(GateRefusal::GradeTooLow { .. })
        ));
        assert!(admit(&state, GatedAction::release_of(bar - 1), 21).is_ok());
    }

    /// While only a stake-quorum domain echoes, no checkpoint can reach
    /// `DualFamily`: a release that asked for it would never come.
    #[test]
    fn an_echo_that_raises_no_grade_holds_no_release() {
        let release = GatedAction::BridgeRelease { high_value: true };
        let state = echoed_by(&[(30, 3, FinalityFamily::StakeQuorum)]);
        assert!(!echo_live(&state, 8));
        assert_eq!(echoed_height(&state), 0);
        assert!(admit(&state, release, 30).is_ok());
        for family in [FinalityFamily::Work, FinalityFamily::Authority] {
            let state = echoed_by(&[(20, 1, family)]);
            assert!(echo_live(&state, 8));
            assert!(admit(&state, release, 30).is_err(), "{family:?}");
        }
    }

    #[test]
    fn a_governance_action_needs_the_two_lane_vote_as_well() {
        let mut state = with_ldf();
        state.settlement.ldf.final_height = 20;
        assert_eq!(
            admit(&state, GatedAction::GovernanceParam, 15),
            Err(GateRefusal::NoDualLaneVote)
        );
        assert!(admit_with(&state, GatedAction::GovernanceParam, 15, |c| {
            c.dual_lane_vote = true;
        })
        .is_ok());
    }

    #[test]
    fn a_single_use_fact_and_a_deletion_wait_for_the_checkpoint_that_recorded_them() {
        use crate::settlement::registries::{Fact, FactKind};
        let mut state = with_ldf();
        for (kind, subject) in [
            (FactKind::Event, [1u8; 32]),
            (FactKind::Deletion, [2u8; 32]),
        ] {
            let fact = Fact {
                domain: 0,
                height: 12,
                kind,
                subject,
                value_hash: [3; 32],
                finality_ref: [4; 32],
                guarantee: crate::consensus::universal_finality::FinalityGuarantee::settlement_hub(
                ),
            };
            state
                .settlement
                .facts
                .record(fact, crate::core::address::Address::zero(), 12, None)
                .unwrap();
        }
        let event = crate::settlement::registries::fact_id(0, FactKind::Event, &[1; 32], 12);
        let deletion = crate::settlement::registries::fact_id(0, FactKind::Deletion, &[2; 32], 12);
        let record = |s: &AccountState, id| s.settlement.facts.get(id).cloned().unwrap();
        state.settlement.ldf.final_height = 10;
        assert_eq!(
            admit_fact_consumption(&state, &record(&state, &event)),
            Err(GateRefusal::NotFinal)
        );
        assert!(!shares_releasable(&state, &record(&state, &deletion)));
        state.settlement.ldf.final_height = 12;
        assert!(admit_fact_consumption(&state, &record(&state, &event)).is_ok());
        assert!(shares_releasable(&state, &record(&state, &deletion)));
    }

    #[test]
    fn a_takedown_proposal_passes_the_takedown_gate() {
        let takedown = crate::core::governance::ProposalType::TakedownContent {
            content: crate::bud::ContentId::public(b"taken down"),
            reason_hash: [7; 32],
        };
        assert_eq!(takedown.gated_action(), GatedAction::GovernanceTakedown);
    }

    #[test]
    fn an_irreversible_slash_waits_out_its_delay_after_finality() {
        let mut state = with_ldf();
        state.settlement.ldf.final_height = 20;
        assert!(matches!(
            admit(&state, GatedAction::IrreversibleSlash, 15),
            Err(GateRefusal::Delayed { .. })
        ));
        assert!(admit_with(&state, GatedAction::IrreversibleSlash, 15, |c| {
            c.epochs_since_final = u64::MAX;
        })
        .is_ok());
    }
}
