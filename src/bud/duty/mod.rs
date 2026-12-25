//! The custody duty of a node: what it owes the chain for the shares it
//! holds, and the worker that pays it one transaction at a time.
//!
//! [`plan`](fn@plan) decides, from consensus state and the node's own store, which
//! audits to answer, which lost shares to reclaim, which shares to
//! acknowledge and which renewals to rebuild. [`DutyWorker`] turns the plan
//! into transactions under the pool's rule for duty: one pending duty
//! transaction per validator. It sends the first transaction of the plan,
//! and sends nothing more until the chain's nonce shows that transaction in
//! a block, or until `PENDING_TIMEOUT_BLOCKS` pass without it and the pool
//! is taken to have dropped it. The node runs the worker once per new block
//! (`crate::network::custody_duty`).

pub mod plan;
pub mod repair;

#[cfg(test)]
pub use plan::repairer_at;
pub use plan::{plan, DutyAt, DutyPlan, DutyTask, ShareStore};
pub use repair::{rebuild_renewal, repair_job, RebuiltSegment, RepairJob};

use super::tx::BudTx;

/// Bytes kept free in the lane's share for the signature and the account
/// policy witness a signed transaction carries beyond its unsigned form.
const SIGNATURE_ROOM_BYTES: usize = 64 * 1024;

/// Blocks a sent duty transaction may stay out of the chain before the
/// worker stops waiting for it and plans again at the chain's nonce.
const PENDING_TIMEOUT_BLOCKS: u64 = 20;

/// A duty transaction sent and not seen in a block yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingDuty {
    /// The nonce it was signed at.
    pub nonce: u64,
    /// The height it was sent at.
    pub sent_height: u64,
}

/// What the worker does at one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DutyStep {
    /// Nothing: this block was seen already, or there is no duty.
    Idle,
    /// A duty transaction is pending: wait for it.
    Wait,
    /// Sign `tx` at `nonce` and send it.
    Send {
        /// The transaction.
        tx: Box<BudTx>,
        /// The nonce to sign at: the chain's next nonce of the node.
        nonce: u64,
    },
}

/// The one-pending-duty discipline, per block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DutyWorker {
    pending: Option<PendingDuty>,
    last_height: Option<u64>,
}

impl DutyWorker {
    /// A worker with nothing sent.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: None,
            last_height: None,
        }
    }

    /// The duty transaction in flight, if any.
    #[cfg(test)]
    #[must_use]
    const fn pending(&self) -> Option<PendingDuty> {
        self.pending
    }

    /// The step at block `height`, where the chain's next nonce of the node
    /// is `chain_nonce` and `plan` is the node's duty at this block. Runs at
    /// most once per height.
    pub fn step(&mut self, height: u64, chain_nonce: u64, plan: &DutyPlan) -> DutyStep {
        if self.last_height.is_some_and(|h| h >= height) {
            return DutyStep::Idle;
        }
        self.last_height = Some(height);
        if let Some(p) = self.pending {
            let included = chain_nonce > p.nonce;
            let timed_out = height.saturating_sub(p.sent_height) >= PENDING_TIMEOUT_BLOCKS;
            if !included && !timed_out {
                return DutyStep::Wait;
            }
            self.pending = None;
        }
        match plan.tasks.iter().find_map(DutyTask::transaction) {
            Some(tx) => DutyStep::Send {
                tx: Box::new(tx),
                nonce: chain_nonce,
            },
            None => DutyStep::Idle,
        }
    }

    /// Record that the transaction of the last [`DutyStep::Send`] entered
    /// the pool at `nonce`.
    pub const fn sent(&mut self, nonce: u64, height: u64) {
        self.pending = Some(PendingDuty {
            nonce,
            sent_height: height,
        });
    }
}

#[cfg(test)]
mod tests;
