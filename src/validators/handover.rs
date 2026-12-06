//! Instant Duty Handover (Section 7.6) and Disaster Recovery Mode (Section 7.7).
//!
//! Budlum validators never forfeit stake merely for going offline (`V-4`), and
//! Mobile / `MobileOpportunistic` validators never sit on the finality path (`V-2`).
//! Every protocol duty therefore defines a deterministic, bounded-latency
//! handover rule when its current holder fails to respond, alongside a bounded
//! disaster recovery mode when more than one third of active finality seats go
//! silent simultaneously.
//!
//! # Residual Partition Risk (`R-03`)
//!
//! If finality remains stalled for `FINALITY_STALL_BLOCKS` (8 checkpoint
//! intervals = 40 blocks on testnet), nodes raise `budlum_finality_stalled = 1`
//! and enter recovery mode. After `RECOVERY_COMMITTEE_WAIT_EPOCHS` (1 full
//! epoch) in recovery mode without finality, the next epoch's committee is
//! derived from the available chain's presence records (Full validators only).
//! Under a clean mass crash, all surviving nodes share one available chain and
//! converge on the same recovery committee. Under a network partition lasting
//! longer than one epoch where both sides still produce blocks, each side can
//! derive a distinct recovery committee (`R-03`, the same residual safety/liveness
//! trade-off as Ethereum's inactivity leak), requiring post-partition social
//! coordination if conflicting checkpoints finalize.
//!
//! WIRING: `Blockchain` owns `RecoveryTracker` and `PoS` calls
//! `proposer_round_for_timestamps`. The seat, custody, repair and presence
//! helpers remain drill/churn utilities until their state-transition callers
//! adopt them; those harnesses are not production activation evidence.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::bud::custody::CUSTODY_READ_TIMEOUT_MS;
use crate::bud::registry::{Address, BudRegistry};
use crate::bud::repair::{RepairScheduler, REPAIR_TASK_HANDOVER_BLOCKS};
use crate::consensus::{affordable_leader_round, ROUND_TIMEOUT_MS};

use super::ValidatorClass;

/// The default deadline for a new custody holder to acknowledge, in seconds
/// (30 minutes). The chain reads the live value from its B.U.D. parameters.
pub const CUSTODY_ACK_DEADLINE_SECS: u64 = crate::bud::params::BudParams::TESTNET
    .placement
    .ack_deadline_secs;

/// Consensus proposer round timeout in milliseconds (`3_000` ms, matching
/// [`ROUND_TIMEOUT_MS`]).
pub const PROPOSER_ROUND_TIMEOUT_MS: u64 = 3_000;
const _: () = assert!((PROPOSER_ROUND_TIMEOUT_MS as u128) == ROUND_TIMEOUT_MS);

/// Consecutive missed `SeatParticipation` checkpoints before an active finality
/// seat hands over to the standby Full queue (Section 7.6, Row 2).
pub const SEAT_MISSED_CHECKPOINTS_FOR_HANDOVER: u32 = 2;

/// Divisor capping per-checkpoint seat handovers to `ceil(S / 10)` so seat
/// turnover stays gradual under correlated jitter (Section 7.6, Row 2).
pub const SEAT_MAX_HANDOVER_DIVISOR: usize = 10;

/// Testnet checkpoint interval in blocks (`I = 5`).
pub const TESTNET_CHECKPOINT_INTERVAL_BLOCKS: u64 = 5;

/// Unseen Full validator window before its custody shares enter lazy repair
/// (24 hours, Section 7.6, Row 4).
pub const FULL_DURABILITY_UNSEEN_HOURS: u64 = 24;

/// Unseen Mobile validator window before its custody shares enter lazy repair
/// (7 days = 168 hours, Section 7.6, Row 4).
pub const MOBILE_DURABILITY_UNSEEN_HOURS: u64 = 168;

/// Maximum block delay when a proposer omits a ready `PresenceAggregate`
/// (next block proposer includes it: 1 block, Section 7.6, Row 9).
pub const PRESENCE_FALLBACK_MAX_BLOCKS: u64 = 1;

/// Checkpoint intervals without finality before entering disaster recovery mode
/// (Section 7.7).
pub const FINALITY_STALL_CHECKPOINTS: u64 = 8;

/// Blocks without finality before `budlum_finality_stalled` becomes `1` and the
/// node enters disaster recovery mode (`8 * 5 = 40` blocks, Section 7.7).
pub const FINALITY_STALL_BLOCKS: u64 =
    FINALITY_STALL_CHECKPOINTS * TESTNET_CHECKPOINT_INTERVAL_BLOCKS;

/// Full epochs spent in disaster recovery mode before deriving a recovery
/// committee from the available chain's presence records (Section 7.7).
pub const RECOVERY_COMMITTEE_WAIT_EPOCHS: u64 = 1;

/// Every protocol duty governed by Section 7.6 Instant Duty Handover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum DutyKind {
    /// Block proposal (1 round / 3 s).
    BlockProposal,
    /// Finality committee seat (2 missed checkpoints, `ceil(S/10)` per checkpoint).
    FinalitySeat,
    /// Custody share client read (2 s timeout -> immediate alternate holder).
    CustodyShareRead,
    /// Custody share long-term durability (1 d Full / 7 d Mobile -> lazy repair).
    CustodyShareDurability,
    /// Newly placed custody share confirmation (3 epochs -> next candidate).
    NewCustodyAssignment,
    /// Segment repair task (20 blocks without `RecordRepair` -> next Full candidate).
    RepairTask,
    /// Upload gateway endpoint (no response -> immediate alternate gateway).
    UploadGateway,
    /// P2P relay reservation (dropped reservation -> immediate next relay).
    RelayReservation,
    /// Presence window aggregation (omitted at `h` -> included at `h + 1`).
    PresenceAggregation,
}

/// Canonical latency ceiling unit for one row of the Section 7.6 handover table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoverBound {
    /// Immediate client/peer failover with zero block wait and an optional
    /// request timeout in milliseconds.
    Immediate { timeout_ms: u64 },
    /// Handover bounded by consensus round timeout in milliseconds.
    Milliseconds(u64),
    /// Handover bounded by a fixed number of blocks.
    Blocks(u64),
    /// Handover bounded by a fixed number of epochs.
    Epochs(u64),
    /// Handover bounded by seconds, converted to epochs by the chain's
    /// epoch length (a governance parameter).
    Seconds(u64),
    /// Handover bounded by hours unseen before lazy background repair.
    UnseenHours { full_hours: u64, mobile_hours: u64 },
}

/// Specification of one row in the Section 7.6 Instant Duty Handover table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DutyHandoverSpec {
    /// Duty identifier.
    pub duty: DutyKind,
    /// Deterministic handover bound.
    pub bound: HandoverBound,
    /// Whether only `ValidatorClass::Full` may receive this duty (`V-2`).
    pub full_only: bool,
}

/// Complete 9-row Section 7.6 Instant Duty Handover specification table.
pub const HANDOVER_TABLE: [DutyHandoverSpec; 9] = [
    DutyHandoverSpec {
        duty: DutyKind::BlockProposal,
        bound: HandoverBound::Milliseconds(PROPOSER_ROUND_TIMEOUT_MS),
        full_only: true,
    },
    DutyHandoverSpec {
        duty: DutyKind::FinalitySeat,
        // 2 missed checkpoints + ceil(S/10) cap => worst-case 3 checkpoints = 15 blocks (45 s).
        bound: HandoverBound::Blocks(3 * TESTNET_CHECKPOINT_INTERVAL_BLOCKS),
        full_only: true,
    },
    DutyHandoverSpec {
        duty: DutyKind::CustodyShareRead,
        bound: HandoverBound::Immediate {
            timeout_ms: CUSTODY_READ_TIMEOUT_MS,
        },
        full_only: false,
    },
    DutyHandoverSpec {
        duty: DutyKind::CustodyShareDurability,
        bound: HandoverBound::UnseenHours {
            full_hours: FULL_DURABILITY_UNSEEN_HOURS,
            mobile_hours: MOBILE_DURABILITY_UNSEEN_HOURS,
        },
        full_only: false,
    },
    DutyHandoverSpec {
        duty: DutyKind::NewCustodyAssignment,
        bound: HandoverBound::Seconds(CUSTODY_ACK_DEADLINE_SECS),
        full_only: false,
    },
    DutyHandoverSpec {
        duty: DutyKind::RepairTask,
        bound: HandoverBound::Blocks(REPAIR_TASK_HANDOVER_BLOCKS),
        full_only: true,
    },
    DutyHandoverSpec {
        duty: DutyKind::UploadGateway,
        bound: HandoverBound::Immediate { timeout_ms: 0 },
        full_only: true,
    },
    DutyHandoverSpec {
        duty: DutyKind::RelayReservation,
        bound: HandoverBound::Immediate { timeout_ms: 0 },
        full_only: true,
    },
    DutyHandoverSpec {
        duty: DutyKind::PresenceAggregation,
        bound: HandoverBound::Blocks(PRESENCE_FALLBACK_MAX_BLOCKS),
        full_only: true,
    },
];

/// Convenience: look up the canonical Section 7.6 specification for `duty`.
#[must_use]
pub fn handover_spec(duty: DutyKind) -> DutyHandoverSpec {
    for spec in HANDOVER_TABLE {
        if spec.duty == duty {
            return spec;
        }
    }
    DutyHandoverSpec {
        duty,
        bound: HandoverBound::Immediate { timeout_ms: 0 },
        full_only: true,
    }
}

/// Leader round reached between `parent_timestamp_ms` and `now_ms`, using the
/// consensus round-pricing rule (`ROUND_TIMEOUT_MS = 3_000` ms per missed round).
#[must_use]
pub fn proposer_round_for_timestamps(parent_timestamp_ms: u128, now_ms: u128) -> u64 {
    affordable_leader_round(parent_timestamp_ms, now_ms)
}

/// Convenience: select the deterministic proposer for `(slot, round)` from the
/// active Full validator list `active_full`. When round `0`'s leader produces
/// no block within `ROUND_TIMEOUT_MS`, `round + 1` deterministically hands the
/// slot to a successor without waiting for an epoch boundary.
#[must_use]
pub fn select_round_proposer(slot: u64, round: u64, active_full: &[Address]) -> Option<Address> {
    if active_full.is_empty() {
        return None;
    }
    let len = u64::try_from(active_full.len()).unwrap_or(1);
    let idx =
        usize::try_from(slot.wrapping_mul(131).wrapping_add(round).rem_euclid(len)).unwrap_or(0);
    active_full.get(idx).copied()
}

/// Convenience: immediate client/peer failover for custody share reads, upload
/// gateways, and relay reservations (Section 7.6, Rows 3, 7, 8).
#[must_use]
pub fn select_next_endpoint(failed: &[Address], candidates: &[Address]) -> Option<Address> {
    candidates
        .iter()
        .find(|cand| !failed.contains(cand))
        .copied()
}

/// Convenience: hand every custody assignment not acknowledged within the
/// ack deadline to the next holder the placement rule draws (Section 7.6,
/// Row 5). Returns how many assignments moved.
pub fn handover_custody_assignments(registry: &mut BudRegistry, current_epoch: u64) -> usize {
    registry.handover_unacked(current_epoch)
}

/// Convenience: coordinate 20-block repair task handover on `scheduler`
/// (Section 7.6, Row 6).
pub fn handover_repair_tasks(
    scheduler: &mut RepairScheduler,
    current_height: u64,
    full_candidates: &[Address],
) -> Vec<([u8; 32], u64, Address)> {
    scheduler.handover_expired(current_height, full_candidates)
}

/// One pending `PresenceAggregate` payload awaiting block inclusion (Section 7.6, Row 9).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingPresenceAggregate {
    /// Presence window identifier.
    pub window_id: u64,
    /// Height at which the window closed and first became eligible for inclusion.
    pub ready_height: u64,
    /// Aggregated participation bitmap / digest bytes.
    pub bitmap: Vec<u8>,
}

/// Queue ensuring that if proposer at height `h` omits a ready
/// `PresenceAggregate`, proposer at `h + 1` includes it (max 1 block delay).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PresenceAggregateQueue {
    pending: BTreeMap<u64, PendingPresenceAggregate>,
}

impl PresenceAggregateQueue {
    /// Convenience: create an empty presence-aggregate fallback queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Convenience: enqueue a closed presence window at `ready_height`.
    pub fn enqueue(&mut self, window_id: u64, ready_height: u64, bitmap: Vec<u8>) {
        self.pending
            .entry(window_id)
            .or_insert(PendingPresenceAggregate {
                window_id,
                ready_height,
                bitmap,
            });
    }

    /// Convenience: collect all pending aggregates eligible for inclusion in a
    /// block at `block_height`.
    #[must_use]
    pub fn collect_for_block(&self, block_height: u64) -> Vec<PendingPresenceAggregate> {
        self.pending
            .values()
            .filter(|agg| agg.ready_height <= block_height)
            .cloned()
            .collect()
    }

    /// Convenience: mark `window_id` included on chain so subsequent blocks do
    /// not re-include it.
    pub fn mark_included(&mut self, window_id: u64) -> bool {
        self.pending.remove(&window_id).is_some()
    }

    /// Convenience: number of aggregates still waiting for block inclusion.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

/// Finality seat handover tracker implementing Section 7.6 Row 2 (`Instant Seat Handover`).
///
/// Invariant `V-2` is enforced at construction and registration: only
/// [`ValidatorClass::Full`] validators can enter `active_seats` or `standby_queue`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SeatHandoverTracker {
    active_seats: Vec<Address>,
    standby_queue: VecDeque<Address>,
    consecutive_misses: BTreeMap<Address, u32>,
    vacated_this_epoch: BTreeSet<Address>,
}

impl SeatHandoverTracker {
    /// Convenience: build an epoch's seat tracker from candidate `(address, class)`
    /// entries, filtering strictly to `ValidatorClass::Full` (`V-2`).
    #[must_use]
    pub fn from_epoch_candidates(
        max_seats: usize,
        candidates: &[(Address, ValidatorClass)],
    ) -> Self {
        let mut active_seats = Vec::new();
        let mut standby_queue = VecDeque::new();
        for (addr, class) in candidates {
            if *class != ValidatorClass::Full {
                continue;
            }
            if active_seats.contains(addr) || standby_queue.contains(addr) {
                continue;
            }
            if active_seats.len() < max_seats {
                active_seats.push(*addr);
            } else {
                standby_queue.push_back(*addr);
            }
        }
        Self {
            active_seats,
            standby_queue,
            consecutive_misses: BTreeMap::new(),
            vacated_this_epoch: BTreeSet::new(),
        }
    }

    /// Convenience: current active finality seat holders.
    #[must_use]
    pub fn active_seats(&self) -> &[Address] {
        &self.active_seats
    }

    /// Convenience: number of standby Full validators ready to take vacated seats.
    #[must_use]
    pub fn standby_len(&self) -> usize {
        self.standby_queue.len()
    }

    /// Convenience: strict BFT finality seat quorum (`floor(2 * S / 3) + 1`).
    #[must_use]
    pub fn quorum_threshold(&self) -> usize {
        let s = self.active_seats.len();
        if s == 0 {
            return 0;
        }
        (2 * s) / 3 + 1
    }

    /// Convenience: apply one finalized checkpoint's `participating` set,
    /// rotating up to `ceil(S / 10)` seats that missed at least 2 consecutive
    /// checkpoints to standby Full validators. Returns `(vacated, promoted)` pairs.
    pub fn record_checkpoint_participation(
        &mut self,
        participating: &BTreeSet<Address>,
    ) -> Vec<(Address, Address)> {
        if self.active_seats.is_empty() {
            return Vec::new();
        }
        let cap = self
            .active_seats
            .len()
            .div_ceil(SEAT_MAX_HANDOVER_DIVISOR)
            .max(1);
        let mut replacements = Vec::new();

        for idx in 0..self.active_seats.len() {
            let Some(holder) = self.active_seats.get(idx).copied() else {
                continue;
            };
            if participating.contains(&holder) {
                self.consecutive_misses.insert(holder, 0);
                continue;
            }
            let misses = self
                .consecutive_misses
                .get(&holder)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            self.consecutive_misses.insert(holder, misses);

            if misses >= SEAT_MISSED_CHECKPOINTS_FOR_HANDOVER && replacements.len() < cap {
                let next_standby = self.pop_eligible_standby();
                if let Some(promoted) = next_standby {
                    if let Some(slot) = self.active_seats.get_mut(idx) {
                        *slot = promoted;
                    }
                    self.consecutive_misses.remove(&holder);
                    self.consecutive_misses.insert(promoted, 0);
                    // Vacated validator cannot reclaim a seat in the same epoch.
                    self.vacated_this_epoch.insert(holder);
                    replacements.push((holder, promoted));
                }
            }
        }
        replacements
    }

    fn pop_eligible_standby(&mut self) -> Option<Address> {
        while let Some(cand) = self.standby_queue.pop_front() {
            if !self.vacated_this_epoch.contains(&cand) && !self.active_seats.contains(&cand) {
                return Some(cand);
            }
        }
        None
    }
}

/// Whether finality lag reaches eight of the supplied checkpoint intervals.
#[must_use]
pub const fn is_finality_stalled_at_interval(
    head_height: u64,
    finalized_height: u64,
    checkpoint_interval: u64,
) -> bool {
    head_height.saturating_sub(finalized_height)
        >= FINALITY_STALL_CHECKPOINTS.saturating_mul(if checkpoint_interval > 1 {
            checkpoint_interval
        } else {
            1
        })
}

/// Testnet convenience wrapper using the five-block checkpoint interval.
#[must_use]
pub const fn is_finality_stalled(head_height: u64, finalized_height: u64) -> bool {
    is_finality_stalled_at_interval(
        head_height,
        finalized_height,
        TESTNET_CHECKPOINT_INTERVAL_BLOCKS,
    )
}

/// Node-level disaster recovery tracker implementing Section 7.7.
///
/// Tracks when finality stalls (`lag >= 40` blocks), drives the
/// `budlum_finality_stalled` Prometheus gauge (`0` or `1`), and enables
/// available-chain recovery committee derivation after 1 full epoch in recovery
/// mode (`R-03`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecoveryTracker {
    stalled: bool,
    entered_height: Option<u64>,
    entered_epoch: Option<u64>,
}

impl RecoveryTracker {
    /// Create a fresh tracker in normal (non-stalled) finality mode.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe a committed block at `(head_height, current_epoch)` against
    /// `finalized_height`, updating recovery mode state. Returns whether
    /// finality is currently stalled.
    pub fn observe_block(
        &mut self,
        head_height: u64,
        current_epoch: u64,
        finalized_height: u64,
    ) -> bool {
        self.observe_block_at_interval(
            head_height,
            current_epoch,
            finalized_height,
            TESTNET_CHECKPOINT_INTERVAL_BLOCKS,
        )
    }

    /// Observe a block using the running chain's checkpoint interval.
    pub fn observe_block_at_interval(
        &mut self,
        head_height: u64,
        current_epoch: u64,
        finalized_height: u64,
        checkpoint_interval: u64,
    ) -> bool {
        if is_finality_stalled_at_interval(head_height, finalized_height, checkpoint_interval) {
            if !self.stalled {
                self.stalled = true;
                self.entered_height = Some(head_height);
                self.entered_epoch = Some(current_epoch);
            }
        } else {
            self.clear();
        }
        self.stalled
    }

    /// Testnet convenience wrapper for an advancing finalized height.
    pub fn observe_finality(
        &mut self,
        head_height: u64,
        current_epoch: u64,
        finalized_height: u64,
    ) -> bool {
        self.observe_block(head_height, current_epoch, finalized_height)
    }

    /// Observe finality using the running chain's checkpoint interval.
    pub fn observe_finality_at_interval(
        &mut self,
        head_height: u64,
        current_epoch: u64,
        finalized_height: u64,
        checkpoint_interval: u64,
    ) -> bool {
        self.observe_block_at_interval(
            head_height,
            current_epoch,
            finalized_height,
            checkpoint_interval,
        )
    }

    /// Whether the chain is currently in disaster recovery mode
    /// (`budlum_finality_stalled == 1`).
    #[must_use]
    pub const fn is_stalled(&self) -> bool {
        self.stalled
    }

    /// Convenience: `(entered_height, entered_epoch)` if currently in recovery mode.
    #[must_use]
    pub const fn entered_at(&self) -> Option<(u64, u64)> {
        match (self.entered_height, self.entered_epoch) {
            (Some(h), Some(e)) => Some((h, e)),
            _ => None,
        }
    }

    /// Convenience: whether at least [`RECOVERY_COMMITTEE_WAIT_EPOCHS`] (1 epoch)
    /// has elapsed in recovery mode so the next epoch's committee may be derived
    /// from available-chain presence records.
    #[must_use]
    pub const fn recovery_committee_ready(&self, current_epoch: u64) -> bool {
        match (self.stalled, self.entered_epoch) {
            (true, Some(entered)) => {
                current_epoch.saturating_sub(entered) >= RECOVERY_COMMITTEE_WAIT_EPOCHS
            }
            _ => false,
        }
    }

    /// Convenience: derive the recovery committee from available-chain presence
    /// records `(address, class, present_on_available_chain)` once at least 1
    /// epoch has elapsed in recovery mode.
    ///
    /// Preserves invariant `V-2`: Mobile and `MobileOpportunistic` validators are
    /// never admitted to the recovery committee. See module docs for residual
    /// partition risk `R-03`.
    #[must_use]
    pub fn derive_recovery_committee(
        &self,
        current_epoch: u64,
        max_seats: usize,
        available_presence: &[(Address, ValidatorClass, bool)],
    ) -> Option<Vec<Address>> {
        if !self.recovery_committee_ready(current_epoch) || max_seats == 0 {
            return None;
        }
        let mut committee = Vec::new();
        for (addr, class, present) in available_presence {
            if *present && *class == ValidatorClass::Full && !committee.contains(addr) {
                committee.push(*addr);
                if committee.len() >= max_seats {
                    break;
                }
            }
        }
        if committee.is_empty() {
            None
        } else {
            Some(committee)
        }
    }

    fn clear(&mut self) {
        self.stalled = false;
        self.entered_height = None;
        self.entered_epoch = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duty_rule_table_matches_section_7_6() {
        let expected = [
            (
                DutyKind::BlockProposal,
                HandoverBound::Milliseconds(PROPOSER_ROUND_TIMEOUT_MS),
            ),
            (
                DutyKind::FinalitySeat,
                HandoverBound::Blocks(3 * TESTNET_CHECKPOINT_INTERVAL_BLOCKS),
            ),
            (
                DutyKind::CustodyShareRead,
                HandoverBound::Immediate {
                    timeout_ms: CUSTODY_READ_TIMEOUT_MS,
                },
            ),
            (
                DutyKind::CustodyShareDurability,
                HandoverBound::UnseenHours {
                    full_hours: FULL_DURABILITY_UNSEEN_HOURS,
                    mobile_hours: MOBILE_DURABILITY_UNSEEN_HOURS,
                },
            ),
            (
                DutyKind::NewCustodyAssignment,
                HandoverBound::Seconds(CUSTODY_ACK_DEADLINE_SECS),
            ),
            (
                DutyKind::RepairTask,
                HandoverBound::Blocks(REPAIR_TASK_HANDOVER_BLOCKS),
            ),
            (
                DutyKind::UploadGateway,
                HandoverBound::Immediate { timeout_ms: 0 },
            ),
            (
                DutyKind::RelayReservation,
                HandoverBound::Immediate { timeout_ms: 0 },
            ),
            (
                DutyKind::PresenceAggregation,
                HandoverBound::Blocks(PRESENCE_FALLBACK_MAX_BLOCKS),
            ),
        ];
        assert_eq!(HANDOVER_TABLE.len(), expected.len());
        for (spec, (duty, bound)) in HANDOVER_TABLE.iter().zip(expected.iter()) {
            assert_eq!(spec.duty, *duty);
            assert_eq!(spec.bound, *bound);
            assert_eq!(handover_spec(*duty), *spec);
        }
    }

    fn full(seed: u8) -> (Address, ValidatorClass) {
        ([seed; 32], ValidatorClass::Full)
    }

    #[test]
    fn an_empty_seat_set_rotates_nothing_and_has_no_quorum() {
        let mut tracker = SeatHandoverTracker::from_epoch_candidates(0, &[full(1), full(2)]);
        assert!(tracker.active_seats().is_empty());
        assert_eq!(tracker.standby_len(), 2);
        assert_eq!(tracker.quorum_threshold(), 0);
        for _ in 0..4 {
            assert!(tracker
                .record_checkpoint_participation(&BTreeSet::new())
                .is_empty());
        }
        assert!(tracker.active_seats().is_empty());
        assert_eq!(tracker.standby_len(), 2);
    }

    #[test]
    fn a_single_seat_hands_over_after_two_misses_and_not_before() {
        let mut tracker = SeatHandoverTracker::from_epoch_candidates(1, &[full(1), full(2)]);
        assert_eq!(tracker.active_seats(), &[[1u8; 32]]);
        assert_eq!(tracker.quorum_threshold(), 1);
        let nobody = BTreeSet::new();
        assert!(tracker.record_checkpoint_participation(&nobody).is_empty());
        assert_eq!(
            tracker.record_checkpoint_participation(&nobody),
            vec![([1u8; 32], [2u8; 32])]
        );
        assert_eq!(tracker.active_seats(), &[[2u8; 32]]);
        assert_eq!(tracker.standby_len(), 0);
    }

    #[test]
    fn a_seat_with_no_standby_keeps_its_holder() {
        let mut tracker = SeatHandoverTracker::from_epoch_candidates(1, &[full(1)]);
        let nobody = BTreeSet::new();
        for _ in 0..5 {
            assert!(tracker.record_checkpoint_participation(&nobody).is_empty());
        }
        assert_eq!(tracker.active_seats(), &[[1u8; 32]]);
    }

    #[test]
    fn handovers_per_checkpoint_stay_under_the_cap_at_every_seat_count() {
        for seats in 1..=31u8 {
            let candidates: Vec<_> = (1..=seats.saturating_mul(2)).map(full).collect();
            let mut tracker =
                SeatHandoverTracker::from_epoch_candidates(usize::from(seats), &candidates);
            let cap = usize::from(seats).div_ceil(SEAT_MAX_HANDOVER_DIVISOR);
            let nobody = BTreeSet::new();
            assert!(tracker.record_checkpoint_participation(&nobody).is_empty());
            let rotated = tracker.record_checkpoint_participation(&nobody);
            assert_eq!(rotated.len(), cap, "seat count {seats}");
            assert_eq!(tracker.active_seats().len(), usize::from(seats));
        }
    }

    #[test]
    fn a_vacated_holder_does_not_return_in_the_same_epoch() {
        let mut tracker = SeatHandoverTracker::from_epoch_candidates(1, &[full(1), full(2)]);
        let nobody = BTreeSet::new();
        let _ = tracker.record_checkpoint_participation(&nobody);
        assert_eq!(tracker.record_checkpoint_participation(&nobody).len(), 1);
        for _ in 0..4 {
            assert!(tracker.record_checkpoint_participation(&nobody).is_empty());
        }
        assert_eq!(tracker.active_seats(), &[[2u8; 32]]);
    }
}
