//! The deposit of a canary commit in a crowded book.
//!
//! The book's own rules live in `src/security/quantum_canary.rs`. Here is what
//! only the executor sees: the money a commit locks once half of the places
//! are taken, and that it comes back when the commit leaves the book.

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::execution::executor::Executor;
use crate::security::quantum_canary::{CANARY_REVEAL_WINDOW, MAX_PENDING_COMMITS};
use crate::tokenomics::pool_deposit::crowding_floor;
use crate::tokenomics::BUD_UNIT;

/// What a row asks when the book has just become half full.
const DEPOSIT: u64 = crowding_floor(1, 2);

const SOLVER: Address = Address([1; 32]);

/// A state whose book holds `rows` commits of as many accounts.
fn crowded(rows: usize) -> AccountState {
    let mut state = AccountState::new();
    for n in 0..rows {
        let mut claimer = [0xC0u8; 32];
        claimer[..8].copy_from_slice(&(n as u64).to_be_bytes());
        state
            .settlement
            .quantum
            .commit(0, Address(claimer), [0xAB; 32])
            .expect("a place in the book");
    }
    state.add_balance(&SOLVER, BUD_UNIT);
    state
}

fn commit(state: &mut AccountState, commitment: [u8; 32], nonce: u64) -> Result<(), String> {
    let tx = Transaction::new_with_chain_id(
        SOLVER,
        Address::zero(),
        0,
        1,
        nonce,
        vec![],
        DEFAULT_CHAIN_ID,
        TransactionType::CanaryCommit { commitment },
    );
    Executor::apply_transaction_checked(state, &tx).map_err(|e| e.message().to_string())
}

#[test]
fn a_commit_in_a_quiet_book_locks_nothing() {
    let mut state = crowded(MAX_PENDING_COMMITS / 2 - 1);
    commit(&mut state, [7; 32], 0).unwrap();
    assert_eq!(state.get_balance(&SOLVER), BUD_UNIT - 1);
    assert_eq!(state.total_pool_deposit_supply(), 0);
}

#[test]
fn a_commit_in_a_crowded_book_locks_a_deposit_until_its_window_ends() {
    let mut state = crowded(MAX_PENDING_COMMITS / 2);
    commit(&mut state, [7; 32], 0).unwrap();
    let locked = BUD_UNIT - 1 - DEPOSIT;
    assert_eq!(state.get_balance(&SOLVER), locked);

    // The epoch step holds it as long as the commit stands ...
    state.current_block_height = CANARY_REVEAL_WINDOW;
    state.advance_epoch(0, DEFAULT_CHAIN_ID);
    assert_eq!(state.get_balance(&SOLVER), locked);
    assert_eq!(state.total_pool_deposit_supply(), u128::from(DEPOSIT));

    // ... and gives it back once the window closed on it.
    state.current_block_height = CANARY_REVEAL_WINDOW + 1;
    state.advance_epoch(0, DEFAULT_CHAIN_ID);
    assert_eq!(state.get_balance(&SOLVER), BUD_UNIT - 1);
    assert_eq!(state.total_pool_deposit_supply(), 0);
    assert!(state.pool_deposit_rows.is_empty());
}

#[test]
fn a_commit_made_again_after_its_window_locks_one_deposit() {
    let mut state = crowded(0);
    let row = AccountState::canary_commit_row(&[7; 32], &SOLVER);
    state.settlement.quantum.commit(0, SOLVER, [7; 32]).unwrap();
    state.lock_pool_deposit_row(&row, &SOLVER, DEPOSIT).unwrap();
    state.current_block_height = CANARY_REVEAL_WINDOW + 1;
    commit(&mut state, [7; 32], 0).unwrap();
    assert_eq!(state.get_balance(&SOLVER), BUD_UNIT - 1);
    assert_eq!(state.total_pool_deposit_supply(), 0);
}

#[test]
fn a_commit_nobody_can_back_leaves_the_book_as_it_was() {
    let mut state = crowded(MAX_PENDING_COMMITS / 2);
    let account = state.get_or_create(&SOLVER);
    account.balance = DEPOSIT;
    let refused = commit(&mut state, [7; 32], 0).unwrap_err();
    assert!(refused.contains("deposit"), "{refused}");
    assert!(!state.settlement.quantum.holds_commit(&SOLVER, [7; 32]));
    assert_eq!(state.get_balance(&SOLVER), DEPOSIT);
}
