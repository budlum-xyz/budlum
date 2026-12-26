//! One-lane mode scenarios (`BUDLUM.md`, "Finality"): the heir's ledger, the
//! anchor chain, the witnessed leak, the alive mark, death, succession
//! finality, the door, the return and the fallback proposer.
//!
//! Lane A anchors in these scenarios: its test keys take a wide window, so
//! a checkpoint thousands of blocks out still signs with a leaf the key
//! holds. The anchors carry real lane signatures and the ledger sync real
//! digest chains; only the heir's state proof is the in-tree fake, which a
//! development chain alone accepts.

use crate::consensus::global_block::LaneSetRoots;
use crate::consensus::ldf::certificate::tests::{lanes_in_era, lanes_with_window, Lanes};
use crate::consensus::ldf::certificate::{CheckpointSubject, LaneAttestation};
use crate::consensus::ldf::heir::{declare_heir, HeirConfig};
use crate::consensus::ldf::lanes::{CommitteeSeat, WorkLaneState, WorkMember};
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::{Lane, LaneSigner};
use crate::consensus::ldf::succession::{
    door_entry, fallback_opens, heir_acc, lane_a_block_wins, EntryOutcome, HalfCertificate,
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
        checkpoint: None,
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
    world_in_era(0)
}

/// A world whose lane B keys sign the heights from `era_start` on: an LMS test
/// key has 16 slots, far fewer than these scenarios have heights.
fn world_in_era(era_start: u64) -> World {
    declare_heir(CHAIN, &heir()).expect("the heir declares");
    let lanes = lanes_in_era(3, WINDOW, era_start);
    let mut ldf = LdfState::default();
    ldf.rotate_lanes(lanes.a.clone(), lanes.b.clone(), Vec::new());
    let mut work = WorkLaneState::default();
    for seat in lanes.b.members.values() {
        work.members.insert(
            seat.id,
            WorkMember {
                bond: 10_000,
                key: seat.key.clone(),
                hcle_commitment: [0; 32],
                last_leaf: None,
                recent_leaves: Vec::new(),
                work_credit: 0,
                joined_epoch: 0,
                standby: None,
            },
        );
    }
    World { lanes, ldf, work }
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

/// A lane B half certificate over `subject`, of the lanes of
/// [`world_in_era`].
fn half_b(subject: CheckpointSubject, signers: u8, era_start: u64) -> HalfCertificate {
    let message = subject.message(Lane::B);
    let signatures = (1..=signers)
        .map(|i| {
            let mut s = LaneSigner::lms_in_era(
                budlum_budl::lms::LmsHeight::H5,
                [0x40 | i; 32],
                [i; 16],
                era_start,
                None,
            );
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
    half.entries(usize::MAX).unwrap()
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
        rest: Vec::new(),
        below: None,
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

/// The certificate step of the empty block at `height` of a chain whose
/// earlier blocks all hash to `held`.
fn pass_block(w: &mut World, height: u64, held: [u8; 32]) {
    let view = crate::consensus::ldf::BlockCertificateView {
        chain_id: CHAIN,
        height,
        digest: None,
        certificate: None,
    };
    w.ldf
        .apply_block_certificate(&mut w.work, &view, |_| Some(held))
        .unwrap();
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
    assert_eq!(out, [EntryOutcome::Part]);
    assert_eq!(w.ldf.succession.witnessed_missed(&params()), 0);
    // The cursor still passed the entry.
    assert_eq!(w.ldf.succession.cursor.count, 1);
}

#[test]
fn an_anchor_below_two_thirds_waits() {
    let mut w = world();
    open(&mut w);
    // Two of three equal weights reach two thirds; one does not.
    let half = half_a(subject(&w, 5 * cp(), [0; 32]), 2);
    let below = half_a(subject(&w, 5 * cp(), [0; 32]), 1);
    let out = replay(&mut w, anchor_entries(&below)).unwrap();
    assert_eq!(out, [EntryOutcome::Part]);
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
    let b = half_b(subject(&w, cp(), [0; 32]), 3, 0);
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
    let height = 600 * cp();
    let mut w = world_in_era(height);
    open(&mut w);
    // Each side holds part of each lane: no half certificate reaches two
    // thirds, nothing anchors, nothing melts and nothing finalizes.
    let a = half_a(subject(&w, height, [0; 32]), 1);
    let b = half_b(subject(&w, height, [0; 32]), 1, height);
    let mut entries = anchor_entries(&a);
    entries.extend(anchor_entries(&b));
    let out = replay(&mut w, entries).unwrap();
    assert!(out.iter().all(|o| *o == EntryOutcome::Part));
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

/// The anchor lane writes the heights, the heir's clock says how much time
/// they had: one anchor a whole period ahead used to kill the other lane at
/// once, before it could answer anything.
#[test]
fn a_height_ahead_of_the_heir_clock_melts_nothing() {
    let mut w = world();
    open(&mut w);
    let p = params();
    let period = death_checkpoints();
    let slots = (period * cp() * p.slot_secs).div_ceil(12);
    let read = |w: &mut World, half: &HalfCertificate, slot: u64| {
        let entries = anchor_entries(half);
        let mut out = w.ldf.replay_at_slot(&entries, CHAIN, slot, &mut w.work);
        out.pop().unwrap()
    };
    let next = |w: &World, height: u64| {
        let tip = w.ldf.succession.section.as_ref().unwrap().tip_digest;
        half_a(subject(w, height, tip), 3)
    };
    let alive = |outcome| matches!(outcome, EntryOutcome::Anchor { death: false, .. });

    let first = next(&w, (period + 5) * cp());
    assert!(alive(read(&mut w, &first, 1_000)));
    assert_eq!(w.ldf.succession.witnessed_missed(&p), 0);
    let mark = alive_b(&w, 3);
    let second = next(&w, (period + 6) * cp());
    assert!(alive(read(&mut w, &second, 1_000 + slots - 1)));
    assert!(w.ldf.succession.witnessed_missed(&p) > 0);

    // The mark answers the first anchor: the second did not void it.
    let entry = mark.entry().unwrap();
    let marked = 1_000 + slots;
    let mut replay_mark = || {
        let entries = std::slice::from_ref(&entry);
        w.ldf.replay_at_slot(entries, CHAIN, marked, &mut w.work)
    };
    assert_eq!(replay_mark(), vec![EntryOutcome::Alive]);
    assert!(
        matches!(replay_mark()[..], [EntryOutcome::Void(_)]),
        "a mark counts once"
    );
    assert_eq!(w.ldf.succession.witnessed_missed(&p), 0);

    // Heights and clock together: the whole period again, then death.
    let third = next(&w, (3 * period) * cp());
    assert!(alive(read(&mut w, &third, marked + slots - 1)));
    let last = next(&w, (3 * period + 1) * cp());
    let outcome = read(&mut w, &last, marked + slots);
    assert!(matches!(outcome, EntryOutcome::Anchor { death: true, .. }));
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
    assert_eq!(out, [EntryOutcome::Part]);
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
    // Final only on the chain that holds the certified block: a chain that is
    // not there yet waits, one that holds another block never takes it.
    let mut elsewhere = w.ldf.clone();
    assert_eq!(w.ldf.final_height, before);
    pass_block(&mut w, height, [0; 32]);
    assert_eq!(w.ldf.final_height, before);
    pass_block(&mut w, height + 1, good.subject.block_hash);
    assert_eq!(w.ldf.final_height, height);
    assert_eq!(w.ldf.last_certificate, good.digest());
    assert!(w.ldf.succession.waiting.is_empty());
    std::mem::swap(&mut w.ldf, &mut elsewhere);
    pass_block(&mut w, height + 1, [0xEE; 32]);
    assert_eq!(w.ldf.final_height, before);
    assert!(w.ldf.succession.successions.is_empty() && w.ldf.succession.waiting.is_empty());
    w.ldf = elsewhere;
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
fn an_anchor_in_parts_stands_what_others_write_between() {
    let mut w = world();
    open(&mut w);
    let half = half_a(subject(&w, 4 * cp(), [0; 32]), 3);
    let parts = half.entries(1).unwrap();
    assert_eq!(parts.len(), 3, "one signature a part");
    let alone = |half: &HalfCertificate, signature: usize| HalfCertificate {
        signatures: vec![half.signatures[signature].clone()],
        ..half.clone()
    };
    // Between two parts, for the price of a write each: a repeated part, the
    // same subject with another member's signature altered, a subject with no
    // signature, bytes that decode to nothing, and ten more subjects.
    let mut forged = alone(&half, 1);
    forged.signatures[0].signature[40] ^= 1;
    let empty = HalfCertificate {
        signatures: Vec::new(),
        ..half.clone()
    };
    let mut entries = vec![parts[0].clone(), parts[0].clone()];
    entries.extend(anchor_entries(&forged));
    entries.extend(anchor_entries(&empty));
    entries.push(vec![1, 2, 3]);
    for height in 5..15 {
        let mut other = alone(&half, 0);
        other.subject.height = height * cp();
        entries.extend(anchor_entries(&other));
    }
    let out = replay(&mut w, entries).unwrap();
    assert_eq!(out[0], EntryOutcome::Part);
    assert!(out[1..].iter().all(|o| matches!(o, EntryOutcome::Void(_))));
    let gathering = |w: &World| {
        let section = w.ldf.succession.section.as_ref().unwrap();
        section.gathering.0.clone()
    };
    assert_eq!(gathering(&w).len(), 1);
    assert!(w.ldf.succession.anchors.is_empty());

    // A member that signs one subject after another fills no more than the
    // room there is.
    let mut full = world();
    open(&mut full);
    let spam = (5..20)
        .flat_map(|height| anchor_entries(&half_a(subject(&full, height * cp(), [0; 32]), 1)))
        .collect();
    replay(&mut full, spam).unwrap();
    assert_eq!(gathering(&full).len(), 8);

    // The last part completes it, whatever the order.
    let out = replay(&mut w, vec![parts[2].clone()]).unwrap();
    assert!(matches!(out[..], [EntryOutcome::Anchor { .. }]));
    let anchors = &w.ldf.succession.anchors;
    assert_eq!(anchors.len(), 1);
    assert_eq!(
        anchors[0].sequence, w.ldf.succession.cursor.count,
        "the anchor sits at its last part"
    );
    assert!(gathering(&w).is_empty());
}

/// A lone member that signs subject after subject pushes out its own, not the
/// anchor most of the lane is behind.
#[test]
fn the_lightest_gathering_anchor_goes_first() {
    use crate::consensus::ldf::succession::{AnchorRules, GatheringAnchors};
    let mut w = world();
    w.lanes = lanes_with_window(6, WINDOW);
    let dead = std::collections::BTreeSet::new();
    let rules = AnchorRules {
        chain_id: CHAIN,
        tip: (0, [0; 32]),
        lane_a: &w.lanes.a,
        lane_b: &w.lanes.b,
        dead_schemes: &dead,
    };
    let mut gathering = GatheringAnchors::default();
    let mut add = |half| gathering.add(half, &rules, |_, _| true);
    let honest = half_a(subject(&w, cp(), [0; 32]), 3);
    assert_eq!(add(honest.clone()), Ok(None));
    for height in 2..20 {
        assert_eq!(
            add(half_a(subject(&w, height * cp(), [0; 32]), 1)),
            Ok(None)
        );
    }
    let mut rest = half_a(honest.subject, 6);
    rest.signatures.drain(..3);
    let whole = add(rest).unwrap().expect("the first three were kept");
    assert_eq!(whole.signatures.len(), 6);
}

/// The digests of `entries`, as [`HeirSync::rest`] carries them.
fn digests(entries: &[Vec<u8>]) -> Vec<[u8; 32]> {
    use crate::consensus::ldf::succession::keccak;
    entries.iter().map(|entry| keccak(entry)).collect()
}

/// Two entries of the ledger's largest size fit no transaction together, and
/// anybody can write them in one block of the heir. The chain once took only
/// syncs that carry every entry up to the ledger's count: with no root of the
/// heir between the two, its cursor would never have moved again.
#[test]
fn a_ledger_ahead_of_one_transaction_is_replayed_in_steps() {
    let mut w = world();
    open(&mut w);
    let half = half_a(subject(&w, cp(), [0; 32]), 3);
    let mut entries = vec![vec![0xF0; 120_000]; 2];
    entries.extend(anchor_entries(&half));
    let whole = sync_of(&w.ldf, entries.clone());
    for next in 0..entries.len() {
        let step = HeirSync {
            entries: vec![entries[next].clone()],
            rest: digests(&entries[next + 1..]),
            ..whole.clone()
        };
        // An entry that is not the ledger's next one, or a digest left out.
        let mut skipped = step.clone();
        skipped.entries[0][5] ^= 1;
        assert_eq!(
            w.ldf
                .apply_heir_sync(&skipped, CHAIN, None, &mut w.work)
                .unwrap_err(),
            SuccessionError::AccMismatch
        );
        if let Some(last) = step.rest.len().checked_sub(1) {
            let mut short = step.clone();
            short.rest.truncate(last);
            assert!(matches!(
                w.ldf.apply_heir_sync(&short, CHAIN, None, &mut w.work),
                Err(SuccessionError::Gap { .. })
            ));
            let bare = HeirSync {
                entries: Vec::new(),
                rest: digests(&entries[next..]),
                ..step.clone()
            };
            assert_eq!(
                w.ldf.apply_heir_sync(&bare, CHAIN, None, &mut w.work),
                Err(SuccessionError::NoProgress)
            );
        }
        let out = w
            .ldf
            .apply_heir_sync(&step, CHAIN, None, &mut w.work)
            .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(w.ldf.succession.cursor.count, next as u64 + 1);
        assert_eq!(
            w.ldf.succession.anchors.is_empty(),
            next + 1 < entries.len()
        );
    }
    assert_eq!(w.ldf.succession.cursor.acc, whole.acc);
}

/// A ledger so far ahead that the digests alone fill no transaction is walked
/// down from its proved count, and read from the marks that leaves.
#[test]
fn a_ledger_ahead_of_every_transaction_is_walked_down() {
    let mut w = world();
    open(&mut w);
    let entries: Vec<Vec<u8>> = (0..1_000u32).map(|n| n.to_le_bytes().to_vec()).collect();
    let mut chain = vec![[0u8; 32]];
    for entry in &entries {
        chain.push(heir_acc(chain.last().unwrap(), entry));
    }
    let whole = sync_of(&w.ldf, entries.clone());
    let walk = |proof: HeirProof, from: usize, to: usize| HeirSync {
        count: from as u64,
        acc: chain[from],
        proof,
        entries: Vec::new(),
        rest: digests(&entries[to..from]),
        below: Some(chain[to]),
        ..whole.clone()
    };
    let apply = |w: &mut World, sync: &HeirSync| {
        let before = w.ldf.succession.clone();
        let out = w.ldf.apply_heir_sync(sync, CHAIN, None, &mut w.work);
        if out.is_err() {
            assert_eq!(before, w.ldf.succession, "a refused sync moves nothing");
        }
        out
    };
    let marks =
        |w: &World| -> Vec<u64> { w.ldf.succession.marks.iter().map(|m| m.count).collect() };

    // Too few steps for a free relay, down to the cursor, onto a point that is
    // not the ledger's, and from a mark nobody proved.
    for refused in [
        walk(HeirProof::Fake, 1_000, 745),
        walk(HeirProof::Fake, 1_000, 0),
    ] {
        assert_eq!(apply(&mut w, &refused), Err(SuccessionError::Walk));
    }
    let mut elsewhere = walk(HeirProof::Fake, 1_000, 700);
    elsewhere.below = Some([9; 32]);
    assert_eq!(apply(&mut w, &elsewhere), Err(SuccessionError::AccMismatch));
    let unproved = walk(HeirProof::Held, 1_000, 700);
    assert!(matches!(
        apply(&mut w, &unproved),
        Err(SuccessionError::Proof(_))
    ));

    let root = w.ldf.succession.digest();
    assert_eq!(
        apply(&mut w, &walk(HeirProof::Fake, 1_000, 700)),
        Ok(vec![])
    );
    assert_ne!(
        root,
        w.ldf.succession.digest(),
        "the state root holds a mark"
    );
    // Lower by a few entries only, or from the mark's own count but not it.
    assert_eq!(
        apply(&mut w, &walk(HeirProof::Fake, 1_000, 500)),
        Err(SuccessionError::Walk)
    );
    let mut other = walk(HeirProof::Held, 700, 400);
    other.acc = [7; 32];
    assert!(matches!(
        apply(&mut w, &other),
        Err(SuccessionError::Proof(_))
    ));
    assert_eq!(apply(&mut w, &walk(HeirProof::Held, 700, 60)), Ok(vec![]));
    assert_eq!(marks(&w), [700, 60]);

    // Entries against the lowest mark; passing it uncovers the one above.
    let read = |from: usize, to: usize, up_to: usize| HeirSync {
        count: up_to as u64,
        acc: chain[up_to],
        proof: HeirProof::Held,
        entries: entries[from..to].to_vec(),
        rest: digests(&entries[to..up_to]),
        below: None,
        ..whole.clone()
    };
    assert_eq!(apply(&mut w, &read(0, 40, 60)).unwrap().len(), 40);
    assert_eq!(marks(&w), [700, 60]);
    assert_eq!(apply(&mut w, &read(40, 60, 60)).unwrap().len(), 20);
    assert_eq!(marks(&w), [700]);
    assert_eq!(apply(&mut w, &read(60, 124, 700)).unwrap().len(), 64);
    assert_eq!(w.ldf.succession.cursor.count, 124);
    assert_eq!(w.ldf.succession.cursor.acc, chain[124]);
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
        5,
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
    state
        .validate_transaction(&tx)
        .expect("the door transaction is valid");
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
    let mut full = vec![door];
    full.extend(anchor);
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
    // The dead lane has to be live again at the anchor that returns it. The
    // run below: the death anchor, fifteen joint checkpoints and an anchor
    // (16), a missed checkpoint, then sixteen joint checkpoints and the
    // anchor on the last of them (17).
    let returns_at = death_checkpoints() + 2 * params().return_checkpoints + 1;
    let mut w = world_in_era(returns_at * cp());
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
    ldf.rotate_lanes(lanes.a.clone(), lanes.b, Vec::new());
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
    let slot_ms = u128::from(p.slot_secs) * 1_000;
    let gap_ms = u128::from(p.fallback_gap_slots) * slot_ms;
    assert_eq!(fallback_opens(7, &p, LaneState::Silent), 7 + gap_ms);
    assert_eq!(fallback_opens(7, &p, LaneState::Healthy), 7 + gap_ms);
    assert_eq!(fallback_opens(7, &p, LaneState::Dead), 7 + slot_ms);
    let mut w = world();
    w.ldf.committee_seats = (0..5)
        .map(|seat| CommitteeSeat {
            seat,
            member: [0x81 + u8::try_from(seat).unwrap(); 32],
        })
        .collect();
    // Every seat gets its turn, one slot after the one before it, past the
    // ranks a lock may have: the chain does not wait for one leader for ever.
    let mut ranks = Vec::new();
    for seat in &w.ldf.committee_seats {
        let rank_at = |ms| w.ldf.fallback_rank(CHAIN, 10, 0, ms, &seat.member);
        let rank = rank_at(u128::MAX).expect("every committee member has a rank");
        let turn = gap_ms + u128::from(rank) * slot_ms;
        assert_eq!(rank_at(turn - 1), None);
        assert_eq!(rank_at(turn), Some(rank));
        ranks.push(rank);
    }
    ranks.sort_unstable();
    assert_eq!(ranks, [0, 1, 2, 3, 4]);
    assert_eq!(
        w.ldf.fallback_rank(CHAIN, 10, 0, u128::MAX, &[0x99; 32]),
        None
    );
}

#[test]
fn lane_a_block_beats_fallback_block() {
    let p = params();
    let slot_ms = u128::from(p.slot_secs) * 1_000;
    let at = |slot: u128| slot * slot_ms;
    assert!(lane_a_block_wins(at(40), at(40), &p));
    assert!(lane_a_block_wins(at(41) - 1, at(40), &p), "the same slot");
    assert!(lane_a_block_wins(at(39), at(40), &p));
    assert!(!lane_a_block_wins(at(41), at(40), &p));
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

/// What a client that runs no node holds at the section start of `w`.
fn client_trust<'a>(
    w: &'a World,
    heir: &'a HeirConfig,
    dead: &'a std::collections::BTreeSet<u16>,
) -> crate::light_client::succession::SuccessionTrust<'a> {
    crate::light_client::succession::SuccessionTrust {
        chain_id: CHAIN,
        heir,
        heir_root: None,
        cursor: w.ldf.succession.cursor.clone(),
        lane_a: &w.lanes.a,
        lane_b: &w.lanes.b,
        dead_schemes: dead,
        prev_certificate: w.ldf.last_certificate,
        tip_height: w.ldf.final_height,
    }
}

/// A client that runs no node takes a succession only with its
/// canonical proof: the ledger proof, the anchor among the entries, a two
/// thirds half certificate that extends its tip.
#[test]
fn light_client_accepts_succession_only_with_canonical_proof() {
    use crate::light_client::succession::{verify_succession, SuccessionProof};
    let mut w = world();
    open(&mut w);
    let heir = heir();
    let dead = std::collections::BTreeSet::new();
    let trust = client_trust(&w, &heir, &dead);
    let half = half_a(subject(&w, cp(), w.ldf.last_certificate), 3);
    let entries = anchor_entries(&half);
    let proof = SuccessionProof {
        subject: half.subject.clone(),
        lane: half.lane,
        sync: sync_of(&w.ldf, entries.clone()),
    };
    let verified = verify_succession(&trust, &proof).expect("the canonical proof is taken");
    assert_eq!(verified.grade, FinalityGrade::Succession);
    assert_eq!(verified.height, cp());
    assert_eq!(verified.lane, Lane::A);
    assert_eq!(verified.digest, half.digest());
    assert_eq!(verified.sequence, entries.len() as u64);
    assert_eq!(verified.cursor.count, proof.sync.count);

    // The same signatures without the anchor in the ledger: no succession.
    let unanchored = SuccessionProof {
        sync: sync_of(&w.ldf, vec![vec![0xF0, 1]]),
        ..proof.clone()
    };
    let err = verify_succession(&trust, &unanchored).expect_err("no anchor, no succession");
    assert!(err.contains("not anchored"), "{err}");

    // The fake ledger proof outside a development chain.
    let testnet = crate::core::chain_config::Network::Testnet
        .chain_id()
        .value();
    let public = crate::light_client::succession::SuccessionTrust {
        chain_id: testnet,
        ..trust.clone()
    };
    let err = verify_succession(&public, &proof).expect_err("the fake proof is dev only");
    assert!(err.contains("heir ledger proof"), "{err}");

    // A real proof form against no trusted heir root.
    let mut evm = proof.clone();
    evm.sync.proof = HeirProof::Evm {
        account_proof: Vec::new(),
        count_proof: Vec::new(),
        acc_proof: Vec::new(),
    };
    let err = verify_succession(&trust, &evm).expect_err("no trusted heir root");
    assert!(err.contains("heir ledger proof"), "{err}");

    // Below two thirds.
    let thin = half_a(subject(&w, cp(), w.ldf.last_certificate), 1);
    let thin_proof = SuccessionProof {
        sync: sync_of(&w.ldf, anchor_entries(&thin)),
        subject: thin.subject,
        lane: thin.lane,
    };
    let err = verify_succession(&trust, &thin_proof).expect_err("one signer of three");
    assert!(err.contains("two thirds"), "{err}");

    // A half certificate that does not extend the client's tip.
    let stray = half_a(subject(&w, cp(), [0xEE; 32]), 3);
    let stray_proof = SuccessionProof {
        sync: sync_of(&w.ldf, anchor_entries(&stray)),
        subject: stray.subject,
        lane: stray.lane,
    };
    let err = verify_succession(&trust, &stray_proof).expect_err("another parent");
    assert!(err.contains("does not extend"), "{err}");

    // Another checkpoint on the same parent that the ledger holds first is the
    // canonical one, whichever the proof names.
    let rival = half_a(subject(&w, 2 * cp(), w.ldf.last_certificate), 3);
    let mut both = anchor_entries(&rival);
    both.extend(entries.clone());
    let second = SuccessionProof {
        sync: sync_of(&w.ldf, both),
        ..proof.clone()
    };
    let err = verify_succession(&trust, &second).expect_err("the second on one parent");
    assert!(err.contains("first"), "{err}");

    // In parts, with entries between and after them: the client stops at the
    // part that completes the anchor, and reads on from there.
    let parts = half.entries(1).unwrap();
    let ledger = vec![
        parts[0].clone(),
        vec![0xF0, 1],
        parts[2].clone(),
        vec![0xF0, 2],
    ];
    let mut parted = SuccessionProof {
        sync: sync_of(&w.ldf, ledger.clone()),
        ..proof.clone()
    };
    parted.sync.rest = digests(&ledger[3..]);
    parted.sync.entries.truncate(3);
    let verified = verify_succession(&trust, &parted).expect("two parts of three");
    assert_eq!((verified.sequence, verified.cursor.count), (3, 3));
    let after = ledger[..3].iter().fold([0; 32], |acc, e| heir_acc(&acc, e));
    assert_eq!(verified.cursor.acc, after);
}

/// An entry the proof leaves out, or carries out of order, is caught
/// by the digest chain, whatever the ledger proof says.
#[test]
fn light_client_rejects_skipped_heir_entry() {
    use crate::light_client::succession::{verify_succession, SuccessionProof};
    let mut w = world();
    open(&mut w);
    let heir = heir();
    let dead = std::collections::BTreeSet::new();
    let trust = client_trust(&w, &heir, &dead);
    let half = half_a(subject(&w, cp(), w.ldf.last_certificate), 3);
    let mut entries = vec![vec![0xF0, 1], vec![0xF0, 2]];
    entries.extend(anchor_entries(&half));
    let full = SuccessionProof {
        subject: half.subject,
        lane: half.lane,
        sync: sync_of(&w.ldf, entries),
    };
    assert!(verify_succession(&trust, &full).is_ok());
    assert_eq!(
        verify_succession(&trust, &full).unwrap().sequence,
        full.sync.count
    );

    // One entry left out: the count no longer matches the entries.
    let mut skipped = full.clone();
    skipped.sync.entries.remove(0);
    let err = verify_succession(&trust, &skipped).expect_err("a skipped entry");
    assert!(err.contains("gap"), "{err}");

    // The count adjusted to the shorter list: the digest chain breaks.
    skipped.sync.count -= 1;
    let err = verify_succession(&trust, &skipped).expect_err("a skipped entry");
    assert!(err.contains("do not chain"), "{err}");

    // Two entries swapped.
    let mut swapped = full.clone();
    swapped.sync.entries.swap(0, 1);
    let err = verify_succession(&trust, &swapped).expect_err("reordered entries");
    assert!(err.contains("do not chain"), "{err}");

    // A client further along than the proof.
    let ahead = crate::light_client::succession::SuccessionTrust {
        cursor: crate::consensus::ldf::succession::HeirCursor {
            count: full.sync.count + 1,
            acc: [0; 32],
        },
        ..trust.clone()
    };
    let err = verify_succession(&ahead, &full).expect_err("behind the cursor");
    assert!(err.contains("does not move"), "{err}");
}

/// The RPC reads the grade, each lane's state, one-lane mode, the
/// shared family flag and the heir cursor out of the state.
#[test]
fn rpc_reports_grade_and_lane_state() {
    use crate::settlement::hub_gate::lane_status;
    let mut w = world();
    let mut state = crate::core::account::AccountState::new();
    state.settlement.ldf = w.ldf.clone();
    let healthy = lane_status(&state, CHAIN, 1);
    assert_eq!((healthy.lane_a, healthy.lane_b), ("healthy", "healthy"));
    assert!(!healthy.one_lane_mode);
    assert_eq!(healthy.grade, "dual");
    assert!(!healthy.lane_family_shared);
    assert_eq!(healthy.heir_cursor_count, 0);

    kill_lane_b(&mut w);
    let tip = w.ldf.succession.section.as_ref().unwrap();
    let (height, prev) = (tip.tip_height + cp(), tip.tip_digest);
    let good = half_a(subject(&w, height, prev), 3);
    replay(&mut w, anchor_entries(&good)).unwrap();
    pass_block(&mut w, height + 1, good.subject.block_hash);
    state.settlement.ldf = w.ldf.clone();
    let one_lane = lane_status(&state, CHAIN, height);
    assert_eq!(one_lane.lane_a, "healthy");
    assert_eq!(one_lane.lane_b, "dead");
    assert!(one_lane.one_lane_mode);
    assert_eq!(one_lane.final_height, height);
    assert_eq!(one_lane.grade, FinalityGrade::Succession.label());
    assert_eq!(one_lane.successions, 1);
    assert_eq!(one_lane.heir_cursor_count, w.ldf.succession.cursor.count);
    assert_eq!(
        one_lane.heir_cursor_acc,
        hex::encode(w.ldf.succession.cursor.acc)
    );
    let json = serde_json::to_value(&one_lane).unwrap();
    for field in [
        "grade",
        "lane_a",
        "lane_b",
        "one_lane_mode",
        "lane_family_shared",
        "heir_cursor_count",
        "policy_format",
        "sessions_allowed",
    ] {
        assert!(json.get(field).is_some(), "the RPC answer names {field}");
    }
}

/// A client that runs no node takes the return only over a full run
/// of `return_checkpoints` joint certificates and the anchor on its last.
#[test]
fn light_client_verifies_return_over_joint_run() {
    use crate::light_client::succession::{verify_return, SuccessionProof};
    let p = params();
    // The returning lane is live at the anchor above the joint run.
    let w = world_in_era((p.return_checkpoints + 1) * cp());
    let heir = heir();
    let dead = std::collections::BTreeSet::new();
    let trust = client_trust(&w, &heir, &dead);
    let joint: Vec<(u64, [u8; 32])> = (1..=p.return_checkpoints)
        .map(|k| (k * cp(), [k as u8; 32]))
        .collect();
    let last = *joint.last().unwrap();
    let half = half_a(subject(&w, last.0 + cp(), last.1), 3);
    let proof = SuccessionProof {
        sync: sync_of(&w.ldf, anchor_entries(&half)),
        subject: half.subject,
        lane: half.lane,
    };
    let ret = verify_return(&trust, &joint, &proof).expect("the return");
    assert_eq!((ret.from, ret.to), (cp(), last.0));
    assert_eq!(ret.anchor.grade, FinalityGrade::Dual);

    // One joint certificate short.
    let err = verify_return(&trust, &joint[1..], &proof).expect_err("a short run");
    assert!(err.contains("needs"), "{err}");
    // A gap in the run.
    let mut gapped = joint.clone();
    gapped.remove(3);
    gapped.push((last.0 + 2 * cp(), [0x77; 32]));
    let err = verify_return(&trust, &gapped, &proof).expect_err("a gap");
    assert!(err.contains("skips"), "{err}");
    // An anchor that is not on the last joint certificate.
    let mut other = joint;
    other.last_mut().unwrap().1 = [0x99; 32];
    let err = verify_return(&trust, &other, &proof).expect_err("another parent");
    assert!(err.contains("does not extend"), "{err}");
}
