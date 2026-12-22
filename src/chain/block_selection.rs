//! The state a producer selects a block's transactions on.
//!
//! A transaction the executor refuses may have written half of its changes, so
//! it must leave nothing behind. The producer used to run every candidate on a
//! copy of the whole state, which made a block of n transactions cost n copies
//! of every account. [`Selection`] runs them on one state and keeps a copy a
//! few transactions back: only a refusal pays for one, and is undone from it.

use crate::core::account::AccountState;
use crate::core::transaction::Transaction;
use crate::execution::executor::Executor;

/// How many accepted transactions a refusal has to run again at most.
const COPY_EVERY: usize = 64;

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

    pub(super) fn into_taken(self) -> Vec<Transaction> {
        self.taken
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
            if nonce % 2 == 1 {
                assert!(taken.is_err(), "nonce {nonce} is refused");
            } else {
                assert!(taken.is_ok(), "nonce {nonce} is taken");
            }
            accepted += u64::from(taken.is_ok());
            for side in [1, 2] {
                let balance = selection.state().get_balance(&Address::from([side; 32]));
                assert_eq!(balance, accepted, "after nonce {nonce}");
            }
        }
        assert_eq!(selection.len(), usize::try_from(accepted).unwrap());
        assert!(selection.into_taken().iter().all(|tx| tx.nonce % 2 == 0));
    }
}
