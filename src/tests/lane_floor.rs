//! A lane that is about to fall below the live members a certificate needs
//! (`LdfParams::min_live_lane_members`) keeps enough of its members to stay
//! countable. A certificate is what hands a lane set over, so a set below the
//! floor could never be replaced: one validator that left an eight-member lane
//! stopped finality for good.

use std::collections::BTreeSet;

use crate::consensus::ldf::lane_tx::{
    apply, derived_lane_a, lane_margin, prospective_sets, LaneTx, LaneTxContext, LaneTxError,
};
use crate::consensus::ldf::lanes::{committee_set, select_committee, LaneSet, MIN_WORK_BOND};
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::{BudlRow, Lane, LaneKey};
use crate::core::account::{AccountState, UnbondingEntry, Validator};
use crate::core::address::Address;
use crate::core::chain_config::Network;

/// Slots of one production era.
const ERA: u64 = 1 << 19;

fn testnet() -> u64 {
    Network::Testnet.chain_id().value()
}

/// A lane A key of validator `i` for the era from `era_start`. Nothing here
/// signs, so the tree root is a label.
fn lane_a_key(i: u8, era_start: u64) -> LaneKey {
    LaneKey::Budl {
        row: BudlRow::L5W8,
        param: [i; 16],
        root: [i.wrapping_add(u8::try_from(era_start / ERA).unwrap()); 32],
        window: 1,
        era_start,
    }
}

/// A lane B key of member `i` for the era from `era_start`: LMS height 20 over
/// the W8 one-time type.
fn lane_b_key(i: u8, era_start: u64) -> LaneKey {
    let mut public_key = Vec::from([0, 0, 0, 8, 0, 0, 0, 4]);
    public_key.extend([i; 16]);
    public_key.extend([i.wrapping_add(u8::try_from(era_start / ERA).unwrap()); 32]);
    LaneKey::Lms {
        public_key,
        era_start,
    }
}

fn join_lane_a(state: &mut AccountState, i: u8, stake: u64) {
    let address = Address([i; 32]);
    let mut validator = Validator::new(address, stake);
    validator.lane_key = lane_a_key(i, 0).to_bytes();
    state.validators.insert(address, validator);
}

fn join_lane_b(state: &mut AccountState, i: u8) {
    let work = &mut state.settlement.work_lane;
    let none = LaneSet::new(Lane::A);
    work.register([i; 32], MIN_WORK_BOND, lane_b_key(i, 0), [i; 32], 0, &none)
        .unwrap();
}

/// Validators `1..=a` and work members `101..=100 + b`, all seated.
fn seated(a: u8, b: u8) -> AccountState {
    let mut state = AccountState::new();
    for i in 1..=a {
        join_lane_a(&mut state, i, 1_000);
    }
    for i in 101..=100 + b {
        join_lane_b(&mut state, i);
    }
    let members = state.settlement.work_lane.lane_set();
    let seats = select_committee(&members, &[1; 32], 0, &LdfParams::for_chain(testnet()));
    let lane_a = derived_lane_a(&state);
    let committee = committee_set(&members, &seats);
    state.settlement.ldf.rotate_lanes(lane_a, committee, seats);
    state
}

/// The last checkpoint of the epoch that holds `height`.
fn committing_checkpoint(height: u64) -> u64 {
    let params = LdfParams::for_chain(testnet());
    (height / params.epoch_blocks() + 1) * params.epoch_blocks() - params.checkpoint_blocks
}

/// The members each lane is handed over to at the end of the first epoch.
fn next_members(state: &AccountState) -> (BTreeSet<u8>, BTreeSet<u8>) {
    let sets = prospective_sets(state, testnet(), committing_checkpoint(0)).expect("next sets");
    let ids = |set: &LaneSet| set.members.keys().map(|id| id[0]).collect();
    (ids(&sets.lane_a), ids(&sets.committee))
}

fn leave_lane_a(state: &mut AccountState, i: u8) {
    let validator = state.validators.get_mut(&Address([i; 32])).unwrap();
    validator.active = false;
    validator.stake = 0;
}

#[test]
fn a_lane_at_its_floor_keeps_a_leaving_member_until_another_takes_the_seat() {
    let mut state = seated(8, 8);
    leave_lane_a(&mut state, 3);
    assert!(state.settlement.work_lane.exit(&[103; 32], 9));
    let (lane_a, lane_b) = next_members(&state);
    assert_eq!(lane_a, (1..=8).collect());
    assert_eq!(lane_b, (101..=108).collect());
    // The operators of the network see that nobody can be spared, and that two
    // seats wait for a new member.
    assert_eq!(lane_margin(&state, testnet(), 1), (0, 2));
    assert_eq!(lane_margin(&seated(10, 9), testnet(), 1), (1, 0));
    assert_eq!(lane_margin(&seated(8, 8), testnet(), ERA), (-8, 0));

    // A ninth member of each lane takes the seat.
    join_lane_a(&mut state, 9, 1_000);
    join_lane_b(&mut state, 109);
    let (lane_a, lane_b) = next_members(&state);
    assert_eq!(lane_a, (1..=9).filter(|i| *i != 3).collect());
    assert_eq!(lane_b, (101..=109).filter(|i| *i != 103).collect());
}

#[test]
fn a_slashed_member_is_the_last_one_a_lane_keeps() {
    let mut state = seated(9, 9);
    // Two of nine leave each lane: a seat is short, and the honest one of the
    // two keeps it although its id is the higher.
    let slashed = state.validators.get_mut(&Address([1; 32])).unwrap();
    (slashed.slashed, slashed.active) = (true, false);
    state.validators.get_mut(&Address([7; 32])).unwrap().active = false;
    let work = &mut state.settlement.work_lane;
    assert!(work.end_membership(&[101; 32]).is_some());
    assert!(work.exit(&[107; 32], 9));
    let (lane_a, lane_b) = next_members(&state);
    assert_eq!(lane_a, (2..=9).collect());
    assert_eq!(lane_b, (102..=109).collect());

    // With no other to keep it stays all the same: its one voice decides
    // nothing, and a lane without it could decide nothing.
    let mut state = seated(8, 8);
    state.validators.get_mut(&Address([1; 32])).unwrap().slashed = true;
    let work = &mut state.settlement.work_lane;
    assert!(work.end_membership(&[101; 32]).is_some());
    let (lane_a, lane_b) = next_members(&state);
    assert_eq!(lane_a, (1..=8).collect());
    assert_eq!(lane_b, (101..=108).collect());
}

/// A member that went over to the other lane is never in both.
#[test]
fn a_member_that_changes_lanes_stays_where_it_cannot_be_spared() {
    let mut state = seated(8, 8);
    leave_lane_a(&mut state, 3);
    let work = &mut state.settlement.work_lane;
    let none = LaneSet::new(Lane::A);
    work.register([3; 32], MIN_WORK_BOND, lane_b_key(33, 0), [3; 32], 0, &none)
        .unwrap();
    let (lane_a, lane_b) = next_members(&state);
    assert_eq!(lane_a, (1..=8).collect());
    assert_eq!(lane_b, (101..=108).collect());
    join_lane_a(&mut state, 9, 1_000);
    let (lane_a, lane_b) = next_members(&state);
    assert!(!lane_a.contains(&3) && lane_b.contains(&3));
}

/// The keys of too many members run out before their successors are registered.
/// No checkpoint can be final after that, so the next sets take over without
/// one; a lane that still counts waits for its certificate as ever.
#[test]
fn the_next_sets_take_over_from_a_lane_no_certificate_can_count() {
    let blocks = LdfParams::for_chain(testnet()).epoch_blocks();
    let hand_over = |state: &mut AccountState, i: u8| {
        let validator = state.validators.get_mut(&Address([i; 32])).unwrap();
        validator.lane_key = lane_a_key(i, ERA).to_bytes();
        let member = state.settlement.work_lane.members.get_mut(&[100 + i; 32]);
        member.unwrap().key = lane_b_key(100 + i, ERA);
    };
    let live = |state: &AccountState, height: u64| {
        let (a, b) = state.settlement.ldf.live_sets(height);
        (a.len(), b.len())
    };
    // The epoch boundary after the checkpoint at `height`, as a block runs it.
    let next_epoch = |state: &mut AccountState, height: u64| {
        let checkpoint = committing_checkpoint(height);
        state.settlement.ldf.pending_sets = prospective_sets(state, testnet(), checkpoint);
        let boundary = (checkpoint / blocks + 1) * blocks;
        (
            state.settlement.ldf.maybe_rotate(boundary, testnet()),
            boundary,
        )
    };

    // Nobody handed over in time. Seven members return in the next epoch and
    // the last one in the epoch after it.
    let mut state = seated(8, 8);
    (1..=7).for_each(|i| hand_over(&mut state, i));
    let (rotated, height) = next_epoch(&mut state, ERA + blocks);
    assert!(rotated);
    assert_eq!(live(&state, height), (7, 7));
    hand_over(&mut state, 8);
    let (rotated, height) = next_epoch(&mut state, height);
    assert!(rotated);
    assert_eq!(live(&state, height), (8, 8));

    // The lanes count again: the next change waits for its certificate.
    join_lane_a(&mut state, 9, 1_000);
    let ninth = state.validators.get_mut(&Address([9; 32])).unwrap();
    ninth.lane_key = lane_a_key(9, ERA).to_bytes();
    let (rotated, height) = next_epoch(&mut state, height);
    assert!(!rotated);
    assert_eq!(live(&state, height), (8, 8));
    let ldf = &mut state.settlement.ldf;
    ldf.final_height = ldf.pending_sets.as_ref().unwrap().checkpoint;
    assert!(ldf.maybe_rotate(height, testnet()));
    assert_eq!(live(&state, height), (9, 8));
}

/// A member on its way out that the committee still needs answers for its
/// seat with its bond.
#[test]
fn a_bond_stays_while_its_member_holds_a_seat() {
    let mut state = seated(8, 8);
    let who = Address([103; 32]);
    let bond = u64::try_from(MIN_WORK_BOND).unwrap();
    assert!(state.settlement.work_lane.exit(&who.0, 9));
    let ctx = LaneTxContext {
        sender: who,
        amount: 0,
        epoch: 9,
        height: 500,
        chain_id: testnet(),
    };
    assert_eq!(
        apply(&mut state, &ctx, &LaneTx::WithdrawWork),
        Err(LaneTxError::StillSeated)
    );
    // Another member took the seat.
    state.settlement.ldf.committee.members.remove(&who.0);
    apply(&mut state, &ctx, &LaneTx::WithdrawWork).unwrap();
    assert_eq!(state.get_balance(&who), bond);
}

#[test]
fn a_validator_that_left_is_paid_out_once_its_seat_is_taken() {
    let mut state = seated(8, 8);
    let (leaver, other) = (Address([3; 32]), Address([4; 32]));
    leave_lane_a(&mut state, 3);
    for address in [leaver, other] {
        state.unbonding_queue.push(UnbondingEntry {
            address,
            amount: 500,
            release_epoch: 5,
        });
    }
    state.epoch_index = 6;
    state.process_unbonding();
    // A validator that only took a part of its stake out is paid as before.
    assert_eq!(state.get_balance(&other), 500);
    assert_eq!(state.get_balance(&leaver), 0);
    assert_eq!(state.unbonding_queue.len(), 1);

    // One unit staked again does not give it its seat back, and frees nothing.
    let row = state.validators.get_mut(&leaver).unwrap();
    (row.stake, row.active) = (1, false);
    state.epoch_index = 7;
    state.process_unbonding();
    assert_eq!(state.get_balance(&leaver), 0);

    state
        .settlement
        .ldf
        .lane_a
        .members
        .remove(&leaver.0)
        .unwrap();
    // What it signed in its last epoch there is evidence for a whole window.
    let window = state.registry.params().unbonding_epochs;
    state.epoch_index = 6 + window;
    state.process_unbonding();
    assert_eq!(state.get_balance(&leaver), 0);
    state.epoch_index = 7 + window;
    state.process_unbonding();
    assert_eq!(state.get_balance(&leaver), 500);
    assert!(state.unbonding_queue.is_empty());
}
