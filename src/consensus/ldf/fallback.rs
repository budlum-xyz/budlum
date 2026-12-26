//! The fallback block: what a lane B member may propose while lane A is
//! silent (`BUDLUM.md`, "Finality").
//!
//! Lane A elects the producer of every height. When its last block is
//! [`fallback_gap_slots`](super::params::LdfParams::fallback_gap_slots) slots
//! old, or lane A is dead, the lock leaders of the height may propose in its
//! place:
//!
//! * **Who.** The lock order of the height, rank by rank: rank 0 as soon as
//!   the gap has passed, every further rank one slot later. The order does not
//!   stop at the ranks a lock may have, so one absent leader never stops the
//!   chain.
//! * **What it carries.** [`LaneFlags::FALLBACK`] in its header, the leader as
//!   producer, the leader's next HCLE link, no Ed25519 signature. Its
//!   `proposal_commit` binds the whole header ([`Block::proposal_commitment`]).
//! * **One signature.** The seal is the leader's lock over the block
//!   ([`seal_lock`]), made at the one block leaf the slot has. The next block
//!   carries it as its parent lock when the leader's rank is one a lock may
//!   have. A leader that seals a fallback block and locks another block of the
//!   height, or seals two, has locked twice: that is a
//!   [`LockEquivocation`](super::lock::LockEquivocation).
//! * **Fork choice.** Where two branches of equal ladder part, a lane A block
//!   beats a fallback block stamped in the same or a later slot
//!   ([`super::succession::lane_a_block_wins`]).

use super::lock::{next_ladder, BlockLock, LaneFlags, LOCK_ROUND};
use super::sig::LaneRole;
use crate::core::account::AccountState;
use crate::core::block::Block;

/// Why a fallback block was refused.
///
/// exposed for: the error `PosConsensus::validate_block` prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FallbackError {
    /// It names no producer, or is the genesis block.
    NoProducer,
    /// Lane A's turn is not over at this time, or the producer's rank is not
    /// up yet, or it is no lock leader of the height.
    NotAllowed,
    /// The leader round is not the one the block's lock state asks for.
    Round {
        /// The round it must name.
        expected: u64,
    },
    /// It carries an identity signature: nothing binds one.
    IdentitySignature,
    /// The HCLE reveal does not open the leader's commitment.
    Reveal,
    /// The seal is not the leader's lock over the block.
    Seal,
}

impl std::fmt::Display for FallbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoProducer => f.write_str("the fallback block names no producer"),
            Self::NotAllowed => f.write_str("it is not this leader's turn to propose a fallback"),
            Self::Round { expected } => {
                write!(f, "the fallback block must name leader round {expected}")
            }
            Self::IdentitySignature => {
                f.write_str("a fallback block carries no identity signature")
            }
            Self::Reveal => f.write_str("the HCLE reveal does not open the leader's commitment"),
            Self::Seal => f.write_str("the seal is not the leader's lock over the block"),
        }
    }
}

impl std::error::Error for FallbackError {}

impl Block {
    /// Whether a lane B lock leader proposed this block in lane A's place.
    #[must_use]
    pub const fn is_fallback(&self) -> bool {
        self.lane_flags.has(LaneFlags::FALLBACK)
    }
}

/// The leader round a fallback block names: none when it carries the lock
/// over its parent, the provisional round when it does not.
#[must_use]
pub fn round_of(chain_id: u64, height: u64, has_parent_lock: bool) -> u64 {
    if has_parent_lock || height <= 1 {
        0
    } else {
        u64::from(super::params::LdfParams::for_chain(chain_id).provisional_min_round)
    }
}

/// The lock a fallback block's seal is: the leader's lock of `rank` over this
/// block, on the lock and ladder the block's own header names.
#[must_use]
pub fn seal_lock(block: &Block, rank: u8) -> Option<BlockLock> {
    let leader = block.producer.filter(|_| block.is_fallback())?.0;
    let (ladder_index, ladder_value) = next_ladder(
        block.ladder_index,
        &block.ladder_value,
        &block.parent_lock_hash,
        &block.proposal_commit,
    );
    Some(BlockLock {
        chain_id: block.chain_id,
        height: block.index,
        round: LOCK_ROUND,
        proposal_commit: block.proposal_commit,
        parent_lock_hash: block.parent_lock_hash,
        ladder_index,
        ladder_value,
        rank,
        leader,
        hcle_reveal: block.hcle_reveal,
        signature: block.seal.clone(),
        pruned: None,
    })
}

/// Check `block` as a fallback block on `parent` against `state`, the state
/// after `parent`: whose turn it is, the round, the HCLE link and the seal.
///
/// # Errors
///
/// [`FallbackError`] naming the broken rule.
pub fn check(block: &Block, parent: &Block, state: &AccountState) -> Result<(), FallbackError> {
    let leader = block.producer.ok_or(FallbackError::NoProducer)?.0;
    let settlement = &state.settlement;
    let rank = settlement
        .ldf
        .fallback_rank(
            block.chain_id,
            block.index,
            parent.timestamp,
            block.timestamp,
            &leader,
        )
        .ok_or(FallbackError::NotAllowed)?;
    let expected = round_of(block.chain_id, block.index, block.parent_lock.is_some());
    if block.nonce != expected {
        return Err(FallbackError::Round { expected });
    }
    if block.signature.as_ref().is_some_and(|s| !s.is_empty()) {
        return Err(FallbackError::IdentitySignature);
    }
    // The lock this block carries spends its leader's link first.
    let head = block
        .parent_lock
        .as_ref()
        .filter(|lock| lock.leader == leader)
        .map(|lock| lock.hcle_reveal)
        .or_else(|| {
            settlement
                .work_lane
                .members
                .get(&leader)
                .map(|member| member.hcle_commitment)
        })
        .ok_or(FallbackError::NotAllowed)?;
    if !super::lanes::work_hcle_opens(&leader, &head, &block.hcle_reveal) {
        return Err(FallbackError::Reveal);
    }
    let lock = seal_lock(block, rank).ok_or(FallbackError::NoProducer)?;
    settlement
        .ldf
        .committee
        .live_view(block.index, &settlement.ldf.dead_lane_schemes)
        .get(&leader)
        .ok_or(FallbackError::NotAllowed)?
        .key
        .verify_role(
            LaneRole::Block,
            block.index,
            &lock.message(),
            &lock.signature,
        )
        .map(|_| ())
        .map_err(|_| FallbackError::Seal)
}
