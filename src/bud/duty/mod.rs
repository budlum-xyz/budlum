//! The custody duty of a node: what it owes the chain for the shares it
//! holds, and the worker that pays it one transaction at a time.
//!
//! [`plan`](fn@plan) decides, from consensus state and the node's own store, which
//! audits to answer, which lost shares to reclaim, which shares to
//! acknowledge and which renewals to rebuild. [`DutyWorker`] turns the plan
//! into transactions under the pool's rule for duty: one pending duty
//! transaction for a Mobile validator, four for a Full one
//! ([`DutyAt::batches`]). It sends the first transactions of the plan at
//! consecutive nonces, and nothing more until the chain's nonce shows the
//! last of them in a block, or until `PENDING_TIMEOUT_BLOCKS` pass without it and the pool
//! is taken to have dropped it. The node runs the worker once per new block
//! (`crate::network::custody_duty`).

pub mod group;
pub mod plan;
pub mod read;
pub mod repair;

pub use group::{GroupJob, GroupRebuild, MemberSource};
#[cfg(test)]
pub use plan::repairer_at;
pub use plan::{plan, DutyAt, DutyPlan, DutyTask, ShareStore};
pub use read::{read_plan, ReadObject};
pub use repair::{rebuild_renewal, repair_job, RebuiltSegment, RepairJob};

use super::custody::CustodyProof;
use super::tx::BudTx;

/// Bytes kept free in the lane's share for the signature and the account
/// policy witness a signed transaction carries beyond its unsigned form.
const SIGNATURE_ROOM_BYTES: usize = 64 * 1024;

/// Blocks a sent duty transaction may stay out of the chain before the
/// worker stops waiting for it and plans again at the chain's nonce.
const PENDING_TIMEOUT_BLOCKS: u64 = 20;

/// Duty transactions sent together and not seen in a block yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingDuty {
    /// The nonce the last of them was signed at.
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
    /// Sign `txs` at `nonce` and the nonces after it and send them.
    Send {
        /// The transactions, never empty.
        txs: Vec<DutySend>,
        /// The first nonce: the chain's next nonce of the node.
        nonce: u64,
    },
}

/// One duty transaction to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DutySend {
    /// The body.
    pub tx: BudTx,
    /// The custody proofs of its witness.
    pub proofs: Vec<CustodyProof>,
    /// Shares it acknowledges.
    pub acks: u64,
    /// Audits and challenges it answers.
    pub answers: u64,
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
    /// is `chain_nonce` and `plan` is the node's duty at this block, of which
    /// it sends at most `batches` transactions. Runs at most once per height.
    pub fn step(
        &mut self,
        height: u64,
        chain_nonce: u64,
        plan: &DutyPlan,
        batches: usize,
    ) -> DutyStep {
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
        let txs: Vec<DutySend> = plan
            .tasks
            .iter()
            .filter_map(DutyTask::send)
            .take(batches.max(1))
            .collect();
        if txs.is_empty() {
            return DutyStep::Idle;
        }
        DutyStep::Send {
            txs,
            nonce: chain_nonce,
        }
    }

    /// Record that a transaction of the last [`DutyStep::Send`] entered the
    /// pool at `nonce`.
    pub const fn sent(&mut self, nonce: u64, height: u64) {
        self.pending = Some(PendingDuty {
            nonce,
            sent_height: height,
        });
    }
}

#[cfg(test)]
mod tests;
