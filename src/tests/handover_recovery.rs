//! Instant Duty Handover and Disaster Recovery Mode
//! unit and live-chain regression suite.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::bud::custody::CUSTODY_READ_TIMEOUT_MS;
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::pipeline::prepare_public_upload;
use crate::bud::registry::BudRegistry;
use crate::bud::repair::{assign_repairer, REPAIR_HANDOVER_BLOCKS};
use crate::chain::blockchain::Blockchain;
use crate::consensus::pow::PoWEngine;
use crate::core::address::Address;
use crate::core::metrics::Metrics;
use crate::validators::handover::{
    handover_custody_assignments, handover_spec, is_finality_stalled,
    proposer_round_for_timestamps, select_next_endpoint, select_round_proposer, DutyKind,
    HandoverBound, PresenceAggregateQueue, RecoveryTracker, SeatHandoverTracker,
    CUSTODY_ACK_DEADLINE_SECS, FINALITY_STALL_BLOCKS, FINALITY_STALL_CHECKPOINTS, HANDOVER_TABLE,
    PROPOSER_ROUND_TIMEOUT_MS, TESTNET_CHECKPOINT_INTERVAL_BLOCKS,
};
use crate::validators::ValidatorClass;

const TEST_PROFILE: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};

#[test]
fn handover_table_covers_all_nine_duties_and_bounds() {
    assert_eq!(HANDOVER_TABLE.len(), 9);
    assert_eq!(
        handover_spec(DutyKind::BlockProposal).bound,
        HandoverBound::Milliseconds(PROPOSER_ROUND_TIMEOUT_MS)
    );
    assert_eq!(
        handover_spec(DutyKind::FinalitySeat).bound,
        HandoverBound::Blocks(3 * TESTNET_CHECKPOINT_INTERVAL_BLOCKS)
    );
    assert_eq!(
        handover_spec(DutyKind::CustodyShareRead).bound,
        HandoverBound::Immediate {
            timeout_ms: CUSTODY_READ_TIMEOUT_MS,
        }
    );
    assert_eq!(
        handover_spec(DutyKind::NewCustodyAssignment).bound,
        HandoverBound::Seconds(CUSTODY_ACK_DEADLINE_SECS)
    );
    assert_eq!(
        handover_spec(DutyKind::RepairTask).bound,
        HandoverBound::Blocks(REPAIR_HANDOVER_BLOCKS)
    );
    assert_eq!(
        handover_spec(DutyKind::UploadGateway).bound,
        HandoverBound::Immediate { timeout_ms: 0 }
    );
    assert_eq!(
        handover_spec(DutyKind::RelayReservation).bound,
        HandoverBound::Immediate { timeout_ms: 0 }
    );
    assert_eq!(
        handover_spec(DutyKind::PresenceAggregation).bound,
        HandoverBound::Blocks(1)
    );
    assert_eq!(
        select_next_endpoint(&[[1u8; 32]], &[[1u8; 32], [2u8; 32]]),
        Some([2u8; 32])
    );
}

#[test]
fn proposer_round_handover() {
    let parent_ts = 1_700_000_000_000u128;
    assert_eq!(
        proposer_round_for_timestamps(parent_ts, parent_ts + 1_000),
        0
    );
    assert_eq!(
        proposer_round_for_timestamps(parent_ts, parent_ts + 4_000),
        1
    );
    assert_eq!(
        proposer_round_for_timestamps(parent_ts, parent_ts + 7_000),
        2
    );

    let active = [[1u8; 32], [2u8; 32], [3u8; 32]];
    let r0 = select_round_proposer(10, 0, &active).unwrap();
    let r1 = select_round_proposer(10, 1, &active).unwrap();
    assert_ne!(r0, r1, "next round must hand proposal duty to a successor");
}

#[test]
fn repair_task_handover_after_20_blocks() {
    let key = [0x55; 32];
    let fulls = [[10u8; 32], [11u8; 32], [12u8; 32]];
    let first = assign_repairer(&key, 0, &fulls, 0).unwrap();
    assert_eq!(
        assign_repairer(&key, 0, &fulls, REPAIR_HANDOVER_BLOCKS - 1),
        Some(first)
    );
    let moved = assign_repairer(&key, 0, &fulls, REPAIR_HANDOVER_BLOCKS).unwrap();
    assert_ne!(moved, first);
}

#[test]
fn custody_assignment_handover_after_the_ack_deadline() {
    let mut registry = BudRegistry::with_full_custodians(6);
    let upload = prepare_public_upload(
        &b"custody handover".repeat(20),
        &TEST_PROFILE,
        &BudLimits::default(),
        crate::bud::pipeline::test_space(&TEST_PROFILE),
    )
    .unwrap();
    let key = upload.record.commitment;
    registry
        .register_object([0x01; 32], upload.record, 5, 50)
        .unwrap();
    let placed = registry.place_pending(5);
    let holders: Vec<_> = registry
        .object_view(&key)
        .unwrap()
        .first_holders()
        .into_iter()
        .collect();
    assert!(holders.len() >= 4);
    // One holder acknowledges; the others stay silent.
    assert!(registry.ack(&key, &holders[0]).unwrap() > 0);
    // The placement spreads every segment over every Full custodian, so a
    // share can only move to a custodian that joined after it was drawn.
    registry.set_directory(BudRegistry::full_directory(12));

    let deadline = registry.params().ack_deadline_epochs();
    assert_eq!(
        handover_custody_assignments(&mut registry, placed + deadline - 1),
        0
    );
    let moved = handover_custody_assignments(&mut registry, placed + deadline);
    assert_eq!(moved, holders.len() - 1);
    // Every silent holder's share went to a renewal that waits for its new
    // holder; the holder that acknowledged keeps its share.
    let shares = registry.shares_of(&key);
    for silent in &holders[1..] {
        assert!(
            shares
                .iter()
                .any(|s| s.renewal.is_some() && !s.acked && s.share.validator != *silent),
            "no renewal away from {silent:?}: {shares:?}"
        );
    }
    assert!(shares
        .iter()
        .any(|s| s.share.validator == holders[0] && s.renewal.is_none()));
}

#[test]
fn presence_aggregate_fallback_next_block() {
    let mut queue = PresenceAggregateQueue::new();
    queue.enqueue(3, 40, vec![0xFF]);
    // Proposer at height 40 omits window 3; height 41 still sees it eligible.
    let at_41 = queue.collect_for_block(41);
    assert_eq!(at_41.len(), 1);
    assert_eq!(at_41[0].window_id, 3);
    assert!(queue.mark_included(3));
    assert_eq!(queue.pending_count(), 0);
}

#[test]
fn ten_percent_full_departure_keeps_finality() {
    let mut candidates = Vec::new();
    for i in 0..25u8 {
        candidates.push(([i + 1; 32], ValidatorClass::Full));
    }
    let mut tracker = SeatHandoverTracker::from_epoch_candidates(20, &candidates);
    assert_eq!(tracker.active_seats().len(), 20);
    assert_eq!(tracker.standby_len(), 5);

    // 10% (2 of 20) active seats stop voting.
    let dropped_a = tracker.active_seats()[0];
    let dropped_b = tracker.active_seats()[1];
    let online: BTreeSet<[u8; 32]> = tracker
        .active_seats()
        .iter()
        .copied()
        .filter(|a| *a != dropped_a && *a != dropped_b)
        .collect();
    assert!(online.len() >= tracker.quorum_threshold());

    // Checkpoint 1: 1st miss, not yet rotated.
    assert!(tracker.record_checkpoint_participation(&online).is_empty());
    // Checkpoint 2: 2nd consecutive miss -> ceil(20/10) == 2 seats rotate immediately.
    let rotated = tracker.record_checkpoint_participation(&online);
    assert_eq!(rotated.len(), 2);
    assert!(!tracker.active_seats().contains(&dropped_a));
    assert!(!tracker.active_seats().contains(&dropped_b));
}

#[test]
fn all_mobile_departure_does_not_touch_finality() {
    let candidates = [
        ([1u8; 32], ValidatorClass::Full),
        ([2u8; 32], ValidatorClass::Full),
        ([3u8; 32], ValidatorClass::Full),
        ([4u8; 32], ValidatorClass::Mobile),
        ([5u8; 32], ValidatorClass::MobileOpportunistic),
    ];
    let tracker = SeatHandoverTracker::from_epoch_candidates(10, &candidates);
    // Neither Mobile nor MobileOpportunistic ever enters active or standby seats.
    assert_eq!(tracker.active_seats().len(), 3);
    assert_eq!(tracker.standby_len(), 0);
}

#[test]
fn finality_stall_enters_recovery_mode() {
    assert_eq!(FINALITY_STALL_CHECKPOINTS, 8);
    assert_eq!(FINALITY_STALL_BLOCKS, 40);
    assert!(!is_finality_stalled(39, 0));
    assert!(is_finality_stalled(40, 0));

    // Verify live Blockchain + Prometheus `budlum_finality_stalled` gauge path.
    let consensus = Arc::new(PoWEngine::new(0));
    let metrics = Arc::new(Metrics::new().expect("metrics registry"));
    let mut bc = Blockchain::new(consensus, None, 45262, None).with_metrics(metrics.clone());
    bc.emit_chain_metrics();
    assert!(metrics.encode().contains("budlum_finality_stalled"));
    assert_eq!(metrics.finality_stalled.get(), 0);

    let miner = Address::from([0x77; 32]);
    let checkpoint = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
    let stall_height = FINALITY_STALL_CHECKPOINTS * checkpoint;
    assert_eq!(stall_height, 16, "devnet uses two-block checkpoints");
    for _ in 0..stall_height - 1 {
        bc.produce_block(miner);
    }
    assert_eq!(metrics.finality_stalled.get(), 0);
    assert!(!bc.recovery_tracker.is_stalled());

    // The chain-specific threshold triggers disaster recovery and sets gauge = 1.
    bc.produce_block(miner);
    assert!(bc.recovery_tracker.is_stalled());
    assert_eq!(metrics.finality_stalled.get(), 1);
    assert!(bc.recovery_tracker.entered_at().is_some());

    // Verify 1-epoch wait and Full-only committee derivation in RecoveryTracker.
    let mut tracker = RecoveryTracker::new();
    assert!(tracker.observe_block(40, 2, 0));
    assert!(!tracker.recovery_committee_ready(2));
    assert!(tracker.recovery_committee_ready(3));
    let presence = [
        ([1u8; 32], ValidatorClass::Full, true),
        ([2u8; 32], ValidatorClass::Mobile, true),
        ([3u8; 32], ValidatorClass::Full, false),
    ];
    let recovered = tracker.derive_recovery_committee(3, 10, &presence).unwrap();
    assert_eq!(recovered, vec![[1u8; 32]]);
}

#[test]
fn recovery_threshold_uses_the_running_checkpoint_interval() {
    let mut tracker = RecoveryTracker::new();
    assert!(!tracker.observe_block_at_interval(40, 1, 0, 10));
    assert!(!tracker.observe_block_at_interval(79, 1, 0, 10));
    assert!(tracker.observe_block_at_interval(80, 1, 0, 10));
    assert!(!tracker.observe_finality_at_interval(80, 1, 80, 10));
}

/// Production derives no recovery committee and does not call
/// `proposer_round_for_timestamps`: `RecoveryTracker` only feeds the
/// `budlum_finality_stalled` reading, the proposers price rounds with
/// `affordable_leader_round` directly, and finality always waits for both LDF
/// lanes. The module used to say a committee was derived after one epoch of
/// recovery and that `PoS` called the round helper; neither had a caller. A
/// production caller added later fails this test until the module
/// documentation and its partition analysis are revisited with it.
#[test]
fn recovery_committee_and_round_helper_have_no_production_caller() {
    use super::wall_clock_locks::{production_sources, without_test_modules};
    for name in [
        "derive_recovery_committee(",
        "proposer_round_for_timestamps(",
    ] {
        let definition = format!("fn {name}");
        let callers: Vec<String> = production_sources()
            .into_iter()
            .filter_map(|path| {
                let body = without_test_modules(&std::fs::read_to_string(&path).ok()?);
                let calls = body
                    .matches(name)
                    .count()
                    .saturating_sub(body.matches(definition.as_str()).count());
                (calls > 0).then(|| path.display().to_string())
            })
            .collect();
        assert!(
            callers.is_empty(),
            "`{name}` gained a production caller in {callers:?}: revisit the \
             recovery-mode documentation in src/validators/handover.rs"
        );
    }
    let module = include_str!("../validators/handover.rs");
    assert!(module.contains("No production path derives a recovery committee"));
    assert!(!module.contains("`PoS` calls"));
}
