//! The state a producer selects a block's transactions on.
//!
//! A transaction the executor refuses may have written half of its changes, so
//! it must leave nothing behind. The producer used to run every candidate on a
//! copy of the whole state, which made a block of n transactions cost n copies
//! of every account. [`Selection`] runs them on one state and keeps a copy a
//! few transactions back: only a refusal pays for one, and is undone from it.

use crate::core::account::AccountState;
use crate::core::transaction::{Transaction, TransactionType};
use crate::execution::executor::Executor;
use std::time::Duration;

/// How many accepted transactions a refusal has to run again at most.
const COPY_EVERY: usize = 64;

/// How many executions may be refused while one block is put together.
const MAX_REFUSALS: usize = 256;

/// How long refused executions may take in one block: a quarter of a slot. A
/// refused proof costs its whole verification, so a count alone let a few of
/// them take the slot from everybody else.
pub(super) const REFUSAL_TIME: Duration =
    Duration::from_millis(crate::core::chain_config::SLOT_MS / 4);

/// How many plain transfers may be refused once the rest is spent.
const MAX_REFUSED_TRANSFERS: usize = 16;

/// What a producer still spends on transactions that pay nothing.
///
/// A refused transaction pays no fee. When the allowance is gone only plain
/// transfers are tried: the check of balance and nonce before the execution
/// already refuses nearly all that would fail, so whoever fills the front of
/// the queue with what no block takes does not empty the block behind it.
#[derive(Debug, Default)]
pub(super) struct RefusalAllowance {
    refused: usize,
    refused_transfers: usize,
    spent: Duration,
}

impl RefusalAllowance {
    /// Whether `tx` may still be executed.
    pub(super) fn allows(&self, tx: &Transaction) -> bool {
        if self.refused < MAX_REFUSALS && self.spent < REFUSAL_TIME {
            return true;
        }
        matches!(tx.tx_type, TransactionType::Transfer)
            && self.refused_transfers < MAX_REFUSED_TRANSFERS
    }

    /// Note that `tx` was refused after `took`.
    pub(super) fn refused(&mut self, tx: &Transaction, took: Duration) {
        self.refused = self.refused.saturating_add(1);
        self.spent = self.spent.saturating_add(took);
        if matches!(tx.tx_type, TransactionType::Transfer) {
            self.refused_transfers = self.refused_transfers.saturating_add(1);
        }
    }
}

/// The transactions taken so far and the state after them.
pub(super) struct Selection {
    state: AccountState,
    taken: Vec<Transaction>,
    /// The state after the first `copied` transactions of `taken`.
    copy: AccountState,
    copied: usize,
}

impl Selection {
    pub(super) fn new(state: AccountState, taken: Vec<Transaction>) -> Self {
        Self {
            copy: state.clone(),
            copied: taken.len(),
            state,
            taken,
        }
    }

    pub(super) const fn state(&self) -> &AccountState {
        &self.state
    }

    pub(super) fn len(&self) -> usize {
        self.taken.len()
    }

    /// What was taken, and the state after it.
    pub(super) fn into_parts(self) -> (Vec<Transaction>, AccountState) {
        (self.taken, self.state)
    }

    /// Execute `tx` and take it. A refused transaction leaves the state and
    /// the list as they were.
    ///
    /// # Errors
    ///
    /// The executor's refusal.
    pub(super) fn execute(&mut self, tx: &Transaction) -> Result<(), String> {
        self.execute_with(tx, |state, tx| {
            Executor::apply_transaction_checked(state, tx).map_err(|e| e.to_string())
        })
    }

    fn execute_with(
        &mut self,
        tx: &Transaction,
        run: impl Fn(&mut AccountState, &Transaction) -> Result<(), String>,
    ) -> Result<(), String> {
        let refused = match run(&mut self.state, tx) {
            Ok(()) => {
                self.taken.push(tx.clone());
                if self.taken.len().saturating_sub(self.copied) >= COPY_EVERY {
                    self.copy = self.state.clone();
                    self.copied = self.taken.len();
                }
                return Ok(());
            }
            Err(refused) => refused,
        };
        self.state = self.copy.clone();
        if self.copied == self.taken.len() {
            return Err(refused);
        }
        for again in self.taken.iter().skip(self.copied) {
            // Execution follows from the state and the transaction, so what
            // was accepted is accepted again. Should it ever not be, the block
            // goes with the transactions the copy stands behind.
            if let Err(error) = run(&mut self.state, again) {
                tracing::error!(
                    "transaction {} was accepted and then refused on the same state: {error}",
                    again.hash
                );
                self.state = self.copy.clone();
                self.taken.truncate(self.copied);
                return Err(refused);
            }
        }
        self.copy = self.state.clone();
        self.copied = self.taken.len();
        Err(refused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::address::Address;

    fn tx(nonce: u64) -> Transaction {
        let mut tx = Transaction::new(Address::from([1; 32]), Address::from([2; 32]), 1, vec![]);
        tx.nonce = nonce;
        tx
    }

    /// Writes, and refuses odd nonces after half of the write.
    fn half_writer(state: &mut AccountState, tx: &Transaction) -> Result<(), String> {
        state.add_balance(&tx.from, 1);
        if tx.nonce % 2 == 1 {
            return Err(format!("odd {}", tx.nonce));
        }
        state.add_balance(&tx.to, 1);
        Ok(())
    }

    /// A refused transaction leaves nothing of its writes, wherever it falls
    /// between two copies, and never costs an accepted one its place.
    #[test]
    fn a_refused_transaction_leaves_nothing_behind() {
        let mut selection = Selection::new(AccountState::new(), Vec::new());
        let mut accepted = 0;
        for nonce in 0..400 {
            // Runs of refusals and long runs of acceptance.
            let nonce = if nonce < 200 { nonce * 2 } else { nonce };
            let taken = selection.execute_with(&tx(nonce), half_writer);
            assert_eq!(taken.is_err(), nonce % 2 == 1);
            accepted += u64::from(taken.is_ok());
            for side in [1, 2] {
                let balance = selection.state().get_balance(&Address::from([side; 32]));
                assert_eq!(balance, accepted, "after nonce {nonce}");
            }
        }
        assert_eq!(selection.len(), usize::try_from(accepted).unwrap());
        let (taken, state) = selection.into_parts();
        assert!(taken.iter().all(|tx| tx.nonce % 2 == 0));
        assert_eq!(state.get_balance(&Address::from([2; 32])), accepted);
    }

    /// Few slow refusals or many quick ones end the search the same way, and
    /// neither keeps the transfers behind them out of the block.
    #[test]
    fn refusals_end_by_time_and_by_count_and_leave_room_for_transfers() {
        let transfer = tx(0);
        let mut other = tx(0);
        other.tx_type = TransactionType::Stake;
        for (took, last) in [
            (REFUSAL_TIME / 2, 2),
            (Duration::ZERO, MAX_REFUSALS),
            (Duration::MAX, 1),
        ] {
            let mut allowance = RefusalAllowance::default();
            for _ in 0..last {
                assert!(allowance.allows(&other));
                allowance.refused(&other, took);
            }
            assert!(!allowance.allows(&other));
            for _ in 0..MAX_REFUSED_TRANSFERS {
                assert!(allowance.allows(&transfer));
                allowance.refused(&transfer, took);
            }
            assert!(!allowance.allows(&transfer));
        }
    }
}
