//! Block budgets measured on the binary encoding.
//!
//! The measure is the protobuf `encoded_len` of the body and of the witness section, never the
//! JSON length. The body budget is 1,000,000 bytes and the witness budget 2,000,000 bytes; the
//! propagation measurement tunes the witness budget, so it is a constant here and not
//! a consensus fact before then. The raw annex of stamped transactions (the signatures a
//! stamp proof replaces in the lean block) has its own budget of 4,000,000 bytes, apart
//! from both, so a block carries at most [`MAX_STAMPED_TX_PER_BLOCK`] stamped transactions.

/// The body budget in bytes (transactions, evidence, headers).
/// WIRING: read through `BlockBudget`, which the block door in `chain::blockchain` charges.
pub const BODY_BUDGET_BYTES: usize = 1_000_000;

/// The witness budget in bytes (transaction witnesses and the lock record).
/// WIRING: read through `BlockBudget`, which the block door in `chain::blockchain` charges.
pub const WITNESS_BUDGET_BYTES: usize = 2_000_000;

/// The annex budget in bytes: the raw signatures of the stamped transactions,
/// which the lean block replaces with a proof and the annex keeps.
/// WIRING: read through `BlockBudget`, which the block door in `chain::blockchain` charges.
pub const ANNEX_BUDGET_BYTES: usize = 4_000_000;

/// The most stamped transactions one block carries (the annex budget over
/// the raw witness of one stamped transaction, rounded down).
pub const MAX_STAMPED_TX_PER_BLOCK: usize = 864;

/// The largest single transaction, in binary bytes.
pub const MAX_TX_BYTES: usize = 160 * 1024;

/// Which budget an item is charged to. The block door charges a block's
/// witness section (its transaction witnesses and its lock record) here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// The block body.
    Body,
    /// The witness section.
    Witness,
    /// The raw annex of the stamped transactions.
    Annex,
}

/// Why an item was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// WIRING: read through `BlockBudget`, which the block door in `chain::blockchain` charges.
pub enum BudgetError {
    /// One transaction is larger than [`MAX_TX_BYTES`].
    TxTooLarge(usize),
    /// The section would exceed its budget.
    OverBudget(Section),
}

/// Running binary size of a block under construction or validation.
#[derive(Debug, Default, Clone, Copy)]
pub struct BlockBudget {
    body: usize,
    witness: usize,
    annex: usize,
}

impl BlockBudget {
    /// An empty budget.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes charged to `section` so far.
    #[must_use]
    pub const fn used(&self, section: Section) -> usize {
        match section {
            Section::Body => self.body,
            Section::Witness => self.witness,
            Section::Annex => self.annex,
        }
    }

    /// Charges `bytes` to `section`, refusing an item that does not fit. A refused item
    /// leaves the budget unchanged.
    ///
    /// # Errors
    ///
    /// [`BudgetError::OverBudget`] when the section would pass its budget.
    pub fn charge(&mut self, section: Section, bytes: usize) -> Result<(), BudgetError> {
        let (used, limit) = match section {
            Section::Body => (&mut self.body, BODY_BUDGET_BYTES),
            Section::Witness => (&mut self.witness, WITNESS_BUDGET_BYTES),
            Section::Annex => (&mut self.annex, ANNEX_BUDGET_BYTES),
        };
        let next = used
            .checked_add(bytes)
            .ok_or(BudgetError::OverBudget(section))?;
        if next > limit {
            return Err(BudgetError::OverBudget(section));
        }
        *used = next;
        Ok(())
    }

    /// Charges one transaction: its body bytes to the body and its witness bytes to the
    /// witness, after the per-transaction bound.
    ///
    /// # Errors
    ///
    /// [`BudgetError::TxTooLarge`] or [`BudgetError::OverBudget`]; nothing is charged on error.
    /// Test fixture: the block door charges the witness section whole.
    #[cfg(test)]
    pub(crate) fn charge_tx(
        &mut self,
        body_bytes: usize,
        witness_bytes: usize,
    ) -> Result<(), BudgetError> {
        let total = body_bytes.saturating_add(witness_bytes);
        if total > MAX_TX_BYTES {
            return Err(BudgetError::TxTooLarge(total));
        }
        let before = *self;
        let result = self
            .charge(Section::Body, body_bytes)
            .and_then(|()| self.charge(Section::Witness, witness_bytes));
        if result.is_err() {
            *self = before;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transaction_over_the_bound_is_refused_and_uncharged() {
        let mut b = BlockBudget::new();
        assert_eq!(
            b.charge_tx(MAX_TX_BYTES, 1),
            Err(BudgetError::TxTooLarge(MAX_TX_BYTES + 1))
        );
        assert_eq!(b.used(Section::Body), 0);
    }

    #[test]
    fn the_body_budget_is_exact() {
        let mut b = BlockBudget::new();
        b.charge(Section::Body, BODY_BUDGET_BYTES)
            .expect("fits exactly");
        assert_eq!(
            b.charge(Section::Body, 1),
            Err(BudgetError::OverBudget(Section::Body))
        );
    }

    #[test]
    fn the_annex_budget_stands_apart_and_holds_864_stamped_transactions() {
        let mut b = BlockBudget::new();
        b.charge(Section::Witness, WITNESS_BUDGET_BYTES)
            .expect("the witness section is full");
        b.charge(Section::Annex, ANNEX_BUDGET_BYTES)
            .expect("the annex is charged apart");
        assert_eq!(
            b.charge(Section::Annex, 1),
            Err(BudgetError::OverBudget(Section::Annex))
        );
        // The count the budget is sized for: 864 stamped transactions fill the annex.
        let mut annex = BlockBudget::new();
        let per_stamped = ANNEX_BUDGET_BYTES / MAX_STAMPED_TX_PER_BLOCK;
        for _ in 0..MAX_STAMPED_TX_PER_BLOCK {
            annex.charge(Section::Annex, per_stamped).expect("fits");
        }
        assert_eq!(
            annex.charge(Section::Annex, per_stamped),
            Err(BudgetError::OverBudget(Section::Annex))
        );
    }

    #[test]
    fn a_failed_witness_charge_rolls_the_body_back() {
        let mut b = BlockBudget::new();
        b.charge(Section::Witness, WITNESS_BUDGET_BYTES - 10)
            .expect("fits");
        assert!(b.charge_tx(100, 100).is_err());
        assert_eq!(b.used(Section::Body), 0);
    }
}
