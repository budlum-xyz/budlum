//! One-lane mode scenarios (directive section 10): the heir's ledger, the
//! anchor chain, the witnessed leak, the alive mark, death, succession
//! finality, the door, the return and the fallback proposer.
//!
//! Lane A anchors in these scenarios: its test keys take a wide window, so
//! a checkpoint thousands of blocks out still signs with a leaf the key
//! holds. The anchors carry real lane signatures and the ledger sync real
//! digest chains; only the heir's state proof is the in-tree fake, which a
//! development chain alone accepts.

use crate::consensus::global_block::LaneSetRoots;
use crate::consensus::ldf::certificate::tests::{lanes_with_window, Lanes};
use crate::consensus::ldf::certificate::{CheckpointSubject, LaneAttestation};
use crate::consensus::ldf::heir::{declare_heir, HeirConfig};
use crate::consensus::ldf::lanes::{CommitteeSeat, WorkLaneState};
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::{Lane, LaneSigner};
use crate::consensus::ldf::succession::{
    door_entry, fallback_allowed, heir_acc, lane_a_block_wins, EntryOutcome, HalfCertificate,
    HeirProof, HeirSync, LaneAlive, LaneState, SuccessionError,
};
use crate::consensus::ldf::LdfState;
use crate::consensus::universal_finality::{FinalityGrade, GateContext, GateRefusal, GatedAction};

/// A development chain with an heir.
const CHAIN: u64 = 0x00B0_D1E0;
/// A development chain without one.
const NO_HEIR_CHAIN: u64 = 0x00B0_D1E1;
/// Lane A blocks per slot in these scenarios.
const WINDOW: u64 = 100_000;

fn heir() -> HeirConfig {
    HeirConfig {
        heir_order: vec![1],
        ledger_address: "0x00000000000000000000000000000000000b0d1e".into(),
        heir_chain_id: crate::consensus::ldf::heir::ETHEREUM_SEPOLIA_CHAIN_ID,
    }
}

fn params() -> LdfParams {
    LdfParams::for_chain(CHAIN)
}

fn cp() -> u64 {
    params().checkpoint_blocks.max(1)
}

/// The checkpoints that make a silent lane dead.
fn death_checkpoints() -> u64 {
    let p = params();
    p.leak_start_checkpoints + p.leak_span_checkpoints
}

struct World {
    lanes: Lanes,
    ldf: LdfState,
    work: WorkLaneState,
}

fn world() -> World {
    declare_heir(CHAIN, &heir()).expect("the heir declares");
    let lanes = lanes_with_window(3, WINDOW);
    let mut ldf = LdfState::default();
    ldf.rotate_lanes(lanes.a.clone(), lanes.b.clone(), Vec::new());
    World {
        lanes,
        ldf,
        work: WorkLaneState::default(),
    }
}

/// Open the section at the last full certificate (height 0).
fn open(w: &mut World) {
    let a = w.lanes.a.total_weight();
    let b = w.lanes.b.total_weight();
    let last = w.ldf.last_certificate;
    let height = w.ldf.final_height;
    w.ldf.succession.on_missed(height, last, a, b);
}

fn subject(w: &World, height: u64, prev: [u8; 32]) -> CheckpointSubject {
    CheckpointSubject {
        chain_id: CHAIN,
        height,
        block_hash: [(height % 251) as u8; 32],
        lock_hash: [0x5A; 32],
        state_root: [3; 32],
        prev_certificate: prev,
        lane_set_roots: LaneSetRoots {
            lane_a: w.lanes.a.root(),
            lane_b: w.lanes.b.root(),
        },
        policy_id: params().finality_policy_id,
    }
}

/// A lane A half certificate over `subject` with `signers` fresh signers.
fn half_a(subject: CheckpointSubject, signers: u8) -> HalfCertificate {
    let message = subject.message(Lane::A);
    let signatures = (1..=signers)
        .map(|i| {
            let mut s = LaneSigner::budl_test([i; 32], WINDOW).unwrap();
            LaneAttestation {
                member: [i; 32],
                signature: s.sign(subject.height, &message).unwrap(),
            }
        })
        .collect();
    HalfCertificate {
        subject,
        lane: Lane::A,
        signatures,
    }
}

/// A lane B half certificate over `subject`.
fn half_b(subject: CheckpointSubject, signers: u8) -> HalfCertificate {
    let message = subject.message(Lane::B);
    let signatures = (1..=signers)
        .map(|i| {
            let mut s = LaneSigner::lms(budlum_budl::lms::LmsHeight::H5, [0x40 | i; 32], [i; 16]);
            LaneAttestation {
                member: [0x80 | i; 32],
                signature: s.sign(subject.height, &message).unwrap(),
            }
        })
        .collect();
    HalfCertificate {
        subject,
        lane: Lane::B,
        signatures,
    }
}

fn anchor_entries(half: &HalfCertificate) -> Vec<Vec<u8>> {
    half.entries(CHAIN, usize::MAX).unwrap()
}

/// The sync of `entries` on top of the chain's cursor.
fn sync_of(ldf: &LdfState, entries: Vec<Vec<u8>>) -> HeirSync {
    let cursor = &ldf.succession.cursor;
    let acc = entries.iter().fold(cursor.acc, |acc, e| heir_acc(&acc, e));
    HeirSync {
        root_ref: [0; 32],
        count: cursor.count + entries.len() as u64,
        acc,
        proof: HeirProof::Fake,
        entries,
    }
}

fn replay(w: &mut World, entries: Vec<Vec<u8>>) -> Result<Vec<EntryOutcome>, SuccessionError> {
    let sync = sync_of(&w.ldf, entries);
    w.ldf.apply_heir_sync(&sync, CHAIN, None, &mut w.work)
}

/// Anchor lane A at `checkpoints` checkpoints past the tip.
fn anchor_ahead(w: &mut World, checkpoints: u64) -> EntryOutcome {
    let tip = w.ldf.succession.section.as_ref().unwrap();
    let height = tip.tip_height + checkpoints * cp();
    let prev = tip.tip_digest;
    let half = half_a(subject(w, height, prev), 3);
    replay(w, anchor_entries(&half)).unwrap().pop().unwrap()
}

fn alive_b(w: &World, signers: u8) -> LaneAlive {
    let tip = w.ldf.succession.section.as_ref().unwrap().tip_digest;
    let mut alive = LaneAlive {
        hub_chain_id: CHAIN,
        lane: Lane::B,
        anchor_digest: tip,
        slot: 1,
        signatures: Vec::new(),
    };
    let message = alive.message();
    alive.signatures = (1..=signers)
        .map(|i| {
            let mut s = LaneSigner::lms(budlum_budl::lms::LmsHeight::H5, [0x40 | i; 32], [i; 16]);
            LaneAttestation {
                member: [0x80 | i; 32],
                signature: s.sign(1, &message).unwrap(),
            }
        })
        .collect();
    alive
}

/// Kill lane B: one anchor over the whole witnessed period.
fn kill_lane_b(w: &mut World) {
    open(w);
    let outcome = anchor_ahead(w, death_checkpoints());
    assert!(matches!(outcome, EntryOutcome::Anchor { death: true, .. }));
    assert_eq!(w.ldf.succession.dead, Some(Lane::B));
}

#[test]
fn leak_does_not_advance_without_anchor() {
    let mut w = world();
    open(&mut w);
    for _ in 0..1_000 {
        w.ldf.note_missed_checkpoint();
    }
    let p = params();
    assert_eq!(w.ldf.succession.witnessed_missed(&p), 0);
    assert_eq!(w.ldf.succession.leak_view(&p).missed, 0);
    assert_eq!(w.ldf.succession.lane_state(Lane::B, &p), LaneState::Healthy);
}

#[test]
fn leak_does_not_advance_without_two_thirds_half_certificate() {
    let mut w = world();
    open(&mut w);
    let height = 300 * cp();
    let half = half_a(subject(&w, height, [0; 32]), 1);
    let out = replay(&mut w, anchor_entries(&half)).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Void(_)]));
    assert_eq!(w.ldf.succession.witnessed_missed(&params()), 0);
    // The cursor still passed the void entry.
    assert_eq!(w.ldf.succession.cursor.count, 1);
}

#[test]
fn anchor_below_two_thirds_is_void() {
    let mut w = world();
    open(&mut w);
    // Two of three equal weights reach two thirds; one does not.
    let half = half_a(subject(&w, 5 * cp(), [0; 32]), 2);
    let below = half_a(subject(&w, 5 * cp(), [0; 32]), 1);
    let out = replay(&mut w, anchor_entries(&below)).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Void(_)]));
    assert!(w.ldf.succession.anchors.is_empty());
    let out = replay(&mut w, anchor_entries(&half)).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Anchor { .. }]));
}

#[test]
fn lane_alive_resets_and_undoes_leak() {
    let mut w = world();
    open(&mut w);
    let p = params();
    anchor_ahead(&mut w, p.leak_start_checkpoints + 10);
    assert_eq!(w.ldf.succession.lane_state(Lane::B, &p), LaneState::Leaking);
    assert!(w.ldf.succession.leak_view(&p).missed > p.leak_start_checkpoints);
    let alive = alive_b(&w, 2);
    let out = replay(&mut w, vec![alive.entry().unwrap()]).unwrap();
    assert_eq!(out, vec![EntryOutcome::Alive]);
    assert_eq!(w.ldf.succession.witnessed_missed(&p), 0);
    assert_eq!(w.ldf.succession.lane_state(Lane::B, &p), LaneState::Silent);
    // A third or less is not a mark.
    let weak = alive_b(&w, 1);
    let out = replay(&mut w, vec![weak.entry().unwrap()]).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Void(_)]));
}

#[test]
fn only_non_anchor_lane_leaks() {
    let mut w = world();
    open(&mut w);
    let p = params();
    anchor_ahead(&mut w, p.leak_start_checkpoints + 20);
    let view = w.ldf.succession.leak_view(&p);
    assert_eq!(view.leaking, Some(Lane::B));
    assert_eq!(view.missed_for(Lane::A), 0);
    assert!(view.missed_for(Lane::B) > p.leak_start_checkpoints);
    assert_eq!(w.ldf.succession.lane_state(Lane::A, &p), LaneState::Healthy);
}

#[test]
fn partition_a_side_b_side_only_first_anchor_progresses() {
    let mut w = world();
    open(&mut w);
    // Lane B anchors first: it is the section's anchor lane.
    let b = half_b(subject(&w, cp(), [0; 32]), 3);
    let out = replay(&mut w, anchor_entries(&b)).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Anchor { .. }]));
    let tip = w.ldf.succession.section.as_ref().unwrap().tip_digest;
    // Lane A, on the other side, anchors on the same tip: void.
    let a = half_a(subject(&w, 2 * cp(), tip), 3);
    let out = replay(&mut w, anchor_entries(&a)).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Void(_)]));
    assert_eq!(w.ldf.succession.anchors.len(), 1);
    assert_eq!(w.ldf.succession.leak_view(&params()).leaking, Some(Lane::A));
}

#[test]
fn symmetric_partition_never_finalizes() {
    let mut w = world();
    open(&mut w);
    // Each side holds part of each lane: no half certificate reaches two
    // thirds, nothing anchors, nothing melts and nothing finalizes.
    let a = half_a(subject(&w, 600 * cp(), [0; 32]), 1);
    let b = half_b(subject(&w, 600 * cp(), [0; 32]), 1);
    let mut entries = anchor_entries(&a);
    entries.extend(anchor_entries(&b));
    let out = replay(&mut w, entries).unwrap();
    assert!(out.iter().all(|o| matches!(o, EntryOutcome::Void(_))));
    assert_eq!(w.ldf.final_height, 0);
    assert_eq!(w.ldf.succession.dead, None);
    assert_eq!(w.ldf.succession.leak_view(&params()).missed, 0);
}

#[test]
fn captured_lane_cannot_leak_living_lane() {
    let mut w = world();
    open(&mut w);
    let p = params();
    // A captured lane A anchors toward the death of lane B, but lane B is
    // alive and marks itself so before the period runs out.
    anchor_ahead(&mut w, death_checkpoints() - 1);
    let alive = alive_b(&w, 3);
    replay(&mut w, vec![alive.entry().unwrap()]).unwrap();
    let outcome = anchor_ahead(&mut w, death_checkpoints() - 1);
    assert!(matches!(outcome, EntryOutcome::Anchor { death: false, .. }));
    assert_eq!(w.ldf.succession.dead, None);
    assert!(w.ldf.succession.witnessed_missed(&p) < death_checkpoints());
}

#[test]
fn death_after_full_witnessed_period() {
    let mut w = world();
    open(&mut w);
    let outcome = anchor_ahead(&mut w, death_checkpoints() - 1);
    assert!(matches!(outcome, EntryOutcome::Anchor { death: false, .. }));
    assert_eq!(w.ldf.succession.dead, None);
    let outcome = anchor_ahead(&mut w, 1);
    assert!(matches!(outcome, EntryOutcome::Anchor { death: true, .. }));
    assert_eq!(w.ldf.succession.dead, Some(Lane::B));
    assert_eq!(
        w.ldf.succession.lane_state(Lane::B, &params()),
        LaneState::Dead
    );
    // An alive mark after death is void: the dead lane returns by
    // registration and the joint run alone.
    let alive = alive_b(&w, 3);
    let out = replay(&mut w, vec![alive.entry().unwrap()]).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Void(_)]));
}

#[test]
fn succession_needs_half_certificate_and_canonical_anchor() {
    let mut w = world();
    kill_lane_b(&mut w);
    let before = w.ldf.final_height;
    let tip = w.ldf.succession.section.as_ref().unwrap();
    let (height, prev) = (tip.tip_height + cp(), tip.tip_digest);
    // Below two thirds: no succession.
    let weak = half_a(subject(&w, height, prev), 1);
    let out = replay(&mut w, anchor_entries(&weak)).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Void(_)]));
    assert_eq!(w.ldf.final_height, before);
    // Not on the tip: no succession.
    let off = half_a(subject(&w, height, [9; 32]), 3);
    let out = replay(&mut w, anchor_entries(&off)).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Void(_)]));
    // A canonical anchor of the surviving lane is a succession certificate.
    let good = half_a(subject(&w, height, prev), 3);
    let out = replay(&mut w, anchor_entries(&good)).unwrap();
    assert!(matches!(
        out[..],
        [EntryOutcome::Anchor {
            succession: true,
            ..
        }]
    ));
    assert_eq!(w.ldf.final_height, height);
    assert_eq!(w.ldf.last_certificate, good.digest());
    let cert = w.ldf.succession.successions.last().unwrap();
    assert_eq!((cert.height, cert.heir), (height, 1));
    assert!(FinalityGrade::Succession < FinalityGrade::Dual);
    assert_eq!(FinalityGrade::Succession.label(), "succession");
}

#[test]
fn second_anchor_on_same_parent_is_void() {
    let mut w = world();
    open(&mut w);
    let first = half_a(subject(&w, 2 * cp(), [0; 32]), 3);
    let second = half_a(subject(&w, 3 * cp(), [0; 32]), 3);
    let mut entries = anchor_entries(&first);
    entries.extend(anchor_entries(&second));
    let out = replay(&mut w, entries).unwrap();
    assert!(matches!(out[0], EntryOutcome::Anchor { .. }));
    assert!(matches!(out[1], EntryOutcome::Void(_)));
    assert_eq!(
        w.ldf.succession.section.as_ref().unwrap().tip_digest,
        first.digest()
    );
}

#[test]
fn multipart_anchor_counts_at_last_part() {
    let mut w = world();
    open(&mut w);
    let half = half_a(subject(&w, 4 * cp(), [0; 32]), 3);
    let parts = half.entries(CHAIN, 4_000).unwrap();
    assert!(parts.len() > 1, "the anchor splits");
    let last = parts.len() - 1;
    let out = replay(&mut w, parts[..last].to_vec()).unwrap();
    assert!(out.iter().all(|o| *o == EntryOutcome::Part));
    assert!(w.ldf.succession.anchors.is_empty());
    let out = replay(&mut w, parts[last..].to_vec()).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Anchor { .. }]));
    assert_eq!(w.ldf.succession.anchors.len(), 1);
    assert_eq!(
        w.ldf.succession.anchors[0].sequence,
        parts.len() as u64,
        "the anchor sits at its last part"
    );
}

#[test]
fn heir_sync_rejects_gaps_and_missing_data() {
    let mut w = world();
    open(&mut w);
    let half = half_a(subject(&w, cp(), [0; 32]), 3);
    let entries = anchor_entries(&half);
    // A count past the entries carried: a gap.
    let mut gap = sync_of(&w.ldf, entries.clone());
    gap.count += 1;
    assert!(matches!(
        w.ldf.apply_heir_sync(&gap, CHAIN, None, &mut w.work),
        Err(SuccessionError::Gap { .. })
    ));
    // An entry swapped for other bytes: the digest chain breaks.
    let mut altered = sync_of(&w.ldf, entries.clone());
    altered.entries[0].push(0);
    assert_eq!(
        w.ldf.apply_heir_sync(&altered, CHAIN, None, &mut w.work),
        Err(SuccessionError::AccMismatch)
    );
    // No progress.
    let mut stale = sync_of(&w.ldf, Vec::new());
    stale.count = 0;
    assert_eq!(
        w.ldf.apply_heir_sync(&stale, CHAIN, None, &mut w.work),
        Err(SuccessionError::NoProgress)
    );
    assert_eq!(w.ldf.succession.cursor.count, 0);
    assert!(w.ldf.succession.anchors.is_empty());
    // A fake heir proof is refused off a development chain.
    let public = crate::core::chain_config::Network::Testnet
        .chain_id()
        .value();
    let err = crate::consensus::ldf::succession::verify_heir_log(
        &sync_of(&w.ldf, entries),
        &heir(),
        None,
        public,
    );
    assert!(matches!(err, Err(SuccessionError::Proof(_))));
}

fn signed_stake(
    chain_id: u64,
) -> (
    crate::core::transaction::Transaction,
    crate::core::address::Address,
) {
    use crate::core::address::Address;
    use crate::core::transaction::{Transaction, TransactionType};
    let keypair = crate::crypto::primitives::KeyPair::generate().unwrap();
    let from = Address::from(keypair.public_key_bytes());
    let mut tx = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        1,
        0,
        vec![],
        chain_id,
        TransactionType::Stake,
    );
    tx.sign(&keypair);
    (tx, from)
}

#[test]
fn door_entry_executes_when_cursor_passes() {
    let mut w = world();
    open(&mut w);
    let (tx, from) = signed_stake(CHAIN);
    let out = replay(&mut w, vec![door_entry(&tx).unwrap()]).unwrap();
    assert_eq!(out, vec![EntryOutcome::Door]);
    let mut state = crate::core::account::AccountState::new();
    state.add_balance(&from, 1_000_000);
    state.settlement.ldf = w.ldf.clone();
    let mut expected = state.clone();
    expected.settlement.ldf.succession.door_queue.clear();
    crate::execution::executor::Executor::apply_transaction_checked(&mut expected, &tx)
        .expect("the door transaction applies");
    crate::execution::executor::Executor::execute_door_entries(&mut state);
    assert!(state.settlement.ldf.succession.door_queue.is_empty());
    // The door ran the transaction exactly as the executor runs it.
    assert_eq!(state.get_nonce(&from), 1);
    assert_eq!(state.get_nonce(&from), expected.get_nonce(&from));
    assert_eq!(state.get_balance(&from), expected.get_balance(&from));
    // A door entry that carries a transaction of another kind is void.
    let mut transfer = tx.clone();
    transfer.tx_type = crate::core::transaction::TransactionType::Transfer;
    let out = replay(&mut w, vec![door_entry(&transfer).unwrap()]).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Void(_)]));
}

#[test]
fn captured_lane_cannot_skip_door_entry() {
    let mut w = world();
    open(&mut w);
    let (tx, _) = signed_stake(CHAIN);
    let door = door_entry(&tx).unwrap();
    let anchor = anchor_entries(&half_a(subject(&w, cp(), [0; 32]), 3));
    // The ledger holds the door, then the anchor. A sync that leaves the
    // door out does not chain to the ledger's digest.
    let mut full = vec![door.clone()];
    full.extend(anchor.clone());
    let real = sync_of(&w.ldf, full);
    let mut skipped = real.clone();
    skipped.entries.remove(0);
    skipped.count -= 1;
    assert!(w
        .ldf
        .apply_heir_sync(&skipped, CHAIN, None, &mut w.work)
        .is_err());
    assert!(w.ldf.succession.anchors.is_empty());
    let out = w
        .ldf
        .apply_heir_sync(&real, CHAIN, None, &mut w.work)
        .unwrap();
    assert_eq!(out[0], EntryOutcome::Door);
    assert!(matches!(out[1], EntryOutcome::Anchor { .. }));
}

#[test]
fn return_needs_sixteen_joint_checkpoints_and_anchor() {
    let mut w = world();
    kill_lane_b(&mut w);
    let p = params();
    let start = w.ldf.succession.section.as_ref().unwrap().tip_height;
    // Fifteen joint checkpoints, then an anchor: a succession, no return.
    for k in 1..p.return_checkpoints {
        w.ldf
            .succession
            .on_full_certificate(start + k * cp(), [k as u8; 32], cp());
    }
    let outcome = anchor_ahead(&mut w, 1);
    assert!(matches!(
        outcome,
        EntryOutcome::Anchor {
            returned: false,
            ..
        }
    ));
    assert_eq!(w.ldf.succession.dead, Some(Lane::B));
    // A missed checkpoint breaks the run.
    w.ldf.succession.on_missed(0, [0; 32], 0, 0);
    assert_eq!(w.ldf.succession.joint, 0);
    // Sixteen in a row, then an anchor covering the last: the return.
    let start = w.ldf.succession.section.as_ref().unwrap().tip_height;
    for k in 1..=p.return_checkpoints {
        w.ldf
            .succession
            .on_full_certificate(start + k * cp(), [k as u8; 32], cp());
    }
    assert_eq!(w.ldf.succession.joint, p.return_checkpoints);
    assert_eq!(
        w.ldf.succession.lane_state(Lane::B, &p),
        LaneState::Returning
    );
    let outcome = anchor_ahead(&mut w, 1);
    assert!(matches!(
        outcome,
        EntryOutcome::Anchor { returned: true, .. }
    ));
    assert_eq!(w.ldf.succession.dead, None);
    assert!(w.ldf.succession.section.is_none());
    let ret = w.ldf.succession.returns.last().unwrap();
    assert_eq!(ret.to - ret.from, (p.return_checkpoints - 1) * cp());
}

#[test]
fn no_heir_means_no_leak_and_no_succession() {
    let lanes = lanes_with_window(3, WINDOW);
    let mut ldf = LdfState::default();
    ldf.rotate_lanes(lanes.a.clone(), lanes.b.clone(), Vec::new());
    let mut work = WorkLaneState::default();
    let sync = sync_of(&ldf, vec![vec![0x01]]);
    assert_eq!(
        ldf.apply_heir_sync(&sync, NO_HEIR_CHAIN, None, &mut work),
        Err(SuccessionError::NoHeir)
    );
    // On a public network the leak runs only on the heir's witness: with
    // no anchor nothing melts, however many checkpoints pass.
    let testnet = crate::core::chain_config::Network::Testnet
        .chain_id()
        .value();
    for _ in 0..2_000 {
        ldf.note_missed_checkpoint();
    }
    assert_eq!(ldf.leak_view(testnet).missed, 0);
    assert!(ldf.succession.successions.is_empty());
}

#[test]
fn fallback_proposer_only_after_gap() {
    let p = params();
    let gap_ms = u128::from(p.fallback_gap_slots) * u128::from(p.slot_secs) * 1_000;
    assert!(!fallback_allowed(0, gap_ms - 1, &p, LaneState::Silent));
    assert!(fallback_allowed(0, gap_ms, &p, LaneState::Silent));
    assert!(fallback_allowed(0, 1, &p, LaneState::Dead));
    let mut w = world();
    w.ldf.committee_seats = vec![CommitteeSeat {
        seat: 0,
        member: [0x81; 32],
    }];
    assert_eq!(w.ldf.fallback_proposer(CHAIN, 10, 0, gap_ms - 1), None);
    assert_eq!(
        w.ldf.fallback_proposer(CHAIN, 10, 0, gap_ms),
        Some([0x81; 32])
    );
}

#[test]
fn lane_a_block_beats_fallback_block() {
    assert!(lane_a_block_wins(40, 40));
    assert!(lane_a_block_wins(39, 40));
    assert!(!lane_a_block_wins(41, 40));
}

#[test]
fn bridge_exits_wait_for_return() {
    let mut ctx = GateContext::ldf_only(true);
    ctx.one_lane = true;
    for action in [
        GatedAction::BridgeRelease { high_value: false },
        GatedAction::BridgeRelease { high_value: true },
        GatedAction::DeepLock,
    ] {
        assert_eq!(action.admits(&ctx), Err(GateRefusal::OneLaneMode));
    }
    ctx.dual_lane_vote = true;
    assert_eq!(
        GatedAction::GovernanceParam.admits(&ctx),
        Err(GateRefusal::OneLaneMode)
    );
    // Inflows and consumable facts go on.
    assert_eq!(GatedAction::BridgeMint.admits(&ctx), Ok(()));
    ctx.one_lane = false;
    assert_eq!(
        GatedAction::BridgeRelease { high_value: false }.admits(&ctx),
        Ok(())
    );
    // The state's gate reads one-lane mode from the LDF state.
    let mut w = world();
    kill_lane_b(&mut w);
    let mut state = crate::core::account::AccountState::new();
    state.settlement.ldf = w.ldf;
    assert!(crate::settlement::hub_gate::context(&state, 0).one_lane);
}
