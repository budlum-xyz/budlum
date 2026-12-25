//! Selections no proposer can grind: the placement of a record and the lock
//! order come from the HCLE epoch seed. Two chains whose blocks differ only
//! in content draw the same holders and the same lock leaders; a different
//! reveal two epochs back moves the seed.

use crate::bud::limits::{BudLimits, Profile};
use crate::bud::pipeline::{committed_symbols, prepare_public_upload};
use crate::bud::tx::BudTx;
use crate::consensus::ldf::lanes::CommitteeSeat;
use crate::consensus::ldf::lock::lock_order;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::LdfState;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::execution::executor::Executor;

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};

/// A hub with eight custodians and one public record registered in epoch 0.
fn hub_with_record() -> (AccountState, [u8; 32]) {
    let uploader = Address::from([1u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 10_000);
    for id in 10u8..18 {
        state.add_validator(Address::from([id; 32]), 50_000);
    }
    state.install_bud_directory();
    let space = committed_symbols(&P, &crate::bud::BudParams::default()).unwrap();
    let up = prepare_public_upload(
        &b"a record whose holders no proposer picks".repeat(16),
        &P,
        &BudLimits::default(),
        space,
    )
    .unwrap();
    let key = up.record.commitment;
    let register = Transaction::new_with_chain_id(
        uploader,
        Address::zero(),
        0,
        1,
        0,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        TransactionType::Bud(Box::new(BudTx::RegisterObject {
            record: up.record,
            lifetime_epochs: 100,
            gateway: None,
            max_fee: None,
            ticket: None,
        })),
    );
    Executor::apply_transaction_checked(&mut state, &register).unwrap();
    (state, key)
}

/// Run the epoch boundaries up to the record's seed epoch. Before each
/// boundary the epoch's HCLE reveal (if `reveal` gives one) is absorbed and
/// the boundary block carries the entropy `entropy` gives.
fn run_to_placement(
    state: &mut AccountState,
    entropy: impl Fn(u64) -> [u8; 32],
    reveal: impl Fn(u64) -> Option<[u8; 32]>,
) -> u64 {
    let start = state.epoch_index;
    let due = start + state.bud.params().placement.seed_lag_epochs;
    for epoch in start + 1..=due {
        if let Some(r) = reveal(epoch - 1) {
            state.settlement.ldf.absorb_reveal(epoch - 1, &r);
        }
        state.current_block_entropy = entropy(epoch);
        state.step_bud_epoch(epoch);
    }
    due
}

#[test]
fn block_content_does_not_move_the_placement() {
    let (mut honest, key) = hub_with_record();
    let mut grinder = honest.clone();
    let reveals = |e: u64| Some([u8::try_from(e).unwrap() + 0x40; 32]);
    let due = run_to_placement(&mut honest, |e| [u8::try_from(e).unwrap(); 32], reveals);
    // The grinding proposer tries other block contents at every boundary.
    run_to_placement(
        &mut grinder,
        |e| [0xF0 ^ u8::try_from(e).unwrap(); 32],
        reveals,
    );

    let placed = honest.bud.shares_of(&key);
    assert!(!placed.is_empty(), "the record is placed at its seed epoch");
    assert_ne!(
        honest.bud.epoch_seed(),
        grinder.bud.epoch_seed(),
        "the block content did differ: the challenge seeds differ"
    );
    assert_eq!(honest.bud.selection_seed(), grinder.bud.selection_seed());
    assert_eq!(placed, grinder.bud.shares_of(&key), "the same holders");
    assert_eq!(
        honest.bud.selection_seed(),
        *honest.settlement.ldf.lock_randomness(),
        "the lock order and the placement read one seed"
    );
    assert_eq!(
        honest
            .bud
            .object(&key)
            .unwrap()
            .custody
            .placement
            .unwrap()
            .epoch,
        due
    );
}

#[test]
fn a_reveal_two_epochs_back_moves_the_selection_seed() {
    let (mut a, _) = hub_with_record();
    let mut b = a.clone();
    let due = a.epoch_index + a.bud.params().placement.seed_lag_epochs;
    let source = due - 2;
    run_to_placement(
        &mut a,
        |_| [0; 32],
        |e| Some([u8::try_from(e).unwrap(); 32]),
    );
    run_to_placement(
        &mut b,
        |_| [0; 32],
        |e| {
            let byte = u8::try_from(e).unwrap();
            Some(if e == source { [0xEE; 32] } else { [byte; 32] })
        },
    );
    assert_ne!(a.bud.selection_seed(), b.bud.selection_seed());
    // A reveal of the seed epoch itself is too late to matter.
    let mut c = a.clone();
    let mut d = a.clone();
    c.settlement.ldf.absorb_reveal(due, &[1; 32]);
    d.settlement.ldf.absorb_reveal(due, &[2; 32]);
    assert_eq!(
        c.settlement.ldf.reveal_digests.seed(DEFAULT_CHAIN_ID, due),
        d.settlement.ldf.reveal_digests.seed(DEFAULT_CHAIN_ID, due)
    );
}

#[test]
fn the_lock_order_does_not_follow_the_checkpoint_content() {
    let params = LdfParams::for_chain(DEFAULT_CHAIN_ID);
    let seats: Vec<CommitteeSeat> = (0u8..6)
        .map(|i| CommitteeSeat {
            seat: u32::from(i),
            member: [i + 1; 32],
        })
        .collect();
    let mut a = LdfState::default();
    let mut b = LdfState::default();
    a.absorb_reveal(1, &[7; 32]);
    b.absorb_reveal(1, &[7; 32]);
    a.open_seed_epoch(DEFAULT_CHAIN_ID, 3);
    b.open_seed_epoch(DEFAULT_CHAIN_ID, 3);
    // Two checkpoint blocks with different content certify differently.
    a.record_certificate(10, [0xA1; 32]).unwrap();
    b.record_certificate(10, [0xB2; 32]).unwrap();
    assert_ne!(a.last_certificate, b.last_certificate);
    assert_eq!(a.lock_randomness(), b.lock_randomness());
    for height in 11..15u64 {
        assert_eq!(
            lock_order(&seats, a.lock_randomness(), height, 0, &params),
            lock_order(&seats, b.lock_randomness(), height, 0, &params)
        );
    }
    // Another reveal in the source epoch is another seed.
    let mut c = LdfState::default();
    c.absorb_reveal(1, &[8; 32]);
    c.open_seed_epoch(DEFAULT_CHAIN_ID, 3);
    assert_ne!(c.lock_randomness(), a.lock_randomness());
}
