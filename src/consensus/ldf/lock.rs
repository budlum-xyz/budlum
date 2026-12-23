//! The block lock (T0): every block is taken by both lanes.
//!
//! Lane A's proposer builds the block and commits to it (`proposal_commit`).
//! One lane B committee member, the **lock leader**, signs a lock over that
//! commitment with LMS (SHA-256). The block header carries the lock fields
//! (`proposal_commit`, `parent_lock_hash`, `ladder_index`, `ladder_value`,
//! `lane_flags`), so a block is never accepted on lane A's word alone.
//!
//! * **Lock order.** For each `(height, round)` the committee seats are
//!   ranked by `SHA-256(tag, randomness, height, round, seat, member)`; the
//!   first [`super::params::LdfParams::max_lock_ranks`] distinct members are
//!   the lock leaders in rank order. Rank `r` may lock once rank `r - 1` has
//!   had `lock_rank_timeout_ms` without a lock. A height has one lock round,
//!   [`LOCK_ROUND`]: a leader does not pick the order it is ranked in.
//! * **HCLE reveal.** The lock opens one link of the leader's SHA-256 HCLE
//!   chain; the chain advances the leader's commitment to the reveal.
//! * **Ladder.** Each locked block extends a sequential SHA-256 ladder:
//!   `ladder_value = H(tag, previous ladder value, parent lock hash,
//!   proposal_commit)`, `ladder_index = previous + 1`. The ladder orders
//!   locked blocks; a long-range fork has to rebuild it link by link.
//! * **Provisional block.** When no rank locks, from round
//!   `provisional_min_round` on the block is accepted as provisional
//!   ([`LaneFlags::PROVISIONAL`]): transactions go on, finality waits.
//! * **Catch-up lock.** When the committee is back, the first lock after a
//!   provisional run carries [`LaneFlags::CATCH_UP`]; its parent-lock chain
//!   runs over the provisional blocks and the next LDF certificate closes it.
//! * **Fork choice.** Higher `final_height` first, then the longer ladder,
//!   then the lower hash ([`fork_choice`]). A chain that reverts a final
//!   checkpoint is never chosen.
//! * **Penalties.** Two locks by one leader for one `(height, round)` with
//!   different commitments are lock equivocation ([`LockEquivocation`]):
//!   the work bond is slashed at the registry's double-sign ratio and burned
//!   after the slash delay.
//! * **Size and pruning.** A lock record is about 2.4 KB, nearly all of it
//!   the LMS signature. The block that carries it charges it to the witness
//!   budget ([`crate::consensus::budget::WITNESS_BUDGET_BYTES`]). Once the
//!   block is final and past the retention window its witnesses are pruned:
//!   the lock keeps its hash ([`PrunedSignature`]) and the
//!   header's lock and ladder fields stay for good. A pruned lock is
//!   replayed on every rule but its signature, and only where the block's
//!   witnesses were pruned.
//! * **Reward share.** The work lane takes
//!   [`super::params::LdfParams::work_share_of_consensus_bps`] of the
//!   consensus reward (`tokenomics::reward_pool`) and `work_fee_share_bps` of
//!   the fees (the executor's fee split).

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::lanes::{work_hcle_opens, CommitteeSeat, LaneMember, LaneSet};
use super::params::LdfParams;
use super::sig::{Lane, LaneKey, LaneRole};

/// The round every block lock names.
///
/// A height that gets no lock waits out its block rounds and goes
/// provisional; its lock leaders are ranked once. No header field says which
/// round a lock was made in, so nothing else holds the lock to a round: with
/// any round accepted, a committee member looked for one that ranked it first
/// and led every lock it wanted, and two locks over one height counted as no
/// equivocation when they named two rounds.
pub const LOCK_ROUND: u32 = 0;

/// Header flags of the lock state of a block.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct LaneFlags(pub u8);

impl LaneFlags {
    /// The block carries a lane B lock.
    pub const LOCKED: u8 = 1;
    /// The block was accepted without a lock.
    pub const PROVISIONAL: u8 = 1 << 1;
    /// The block carries a catch-up lock that closes a provisional run.
    pub const CATCH_UP: u8 = 1 << 2;
    /// This constant is exposed for the tests in `src/consensus/ldf/mod.rs`, `src/network/proto_conversions.rs` and 1 more.
    ///
    /// The block is a checkpoint block.
    pub const CHECKPOINT: u8 = 1 << 3;
    /// The block is the last checkpoint block of its epoch and carries the
    /// next epoch's set commitments.
    pub const EPOCH_LAST: u8 = 1 << 4;
    /// A lane B lock leader proposed the block in lane A's place
    /// ([`super::fallback`]).
    pub const FALLBACK: u8 = 1 << 5;
    /// The chain runs on one lane as of the parent block: one lane is dead and
    /// finality is of the `succession` grade ([`super::succession`]).
    pub const ONE_LANE: u8 = 1 << 6;
    /// Every bit that has a meaning.
    pub const KNOWN: u8 = Self::LOCKED
        | Self::PROVISIONAL
        | Self::CATCH_UP
        | Self::CHECKPOINT
        | Self::EPOCH_LAST
        | Self::FALLBACK
        | Self::ONE_LANE;

    /// Whether `flag` is set.
    #[must_use]
    pub const fn has(self, flag: u8) -> bool {
        self.0 & flag != 0
    }

    /// The flags the height alone decides on the chain with `chain_id`:
    /// [`Self::CHECKPOINT`] on a checkpoint block and [`Self::EPOCH_LAST`] on
    /// the last checkpoint block of an epoch.
    #[must_use]
    pub fn positional(height: u64, chain_id: u64) -> Self {
        let params = LdfParams::for_chain(chain_id);
        let mut flags = 0;
        if height > 0 && params.is_checkpoint(height) {
            flags |= Self::CHECKPOINT;
            if params.is_epoch_last_checkpoint(height) {
                flags |= Self::EPOCH_LAST;
            }
        }
        Self(flags)
    }

    /// The flags of a block that carries no lock over its parent: the
    /// positional bits and, past the first block, [`Self::PROVISIONAL`]. An
    /// unlocked block is provisional whether or not a lock could have come.
    #[must_use]
    pub fn unlocked(height: u64, chain_id: u64) -> Self {
        let mut flags = Self::positional(height, chain_id);
        if height > 1 {
            flags.0 |= Self::PROVISIONAL;
        }
        flags
    }

    /// The positional bits of these flags.
    #[must_use]
    pub const fn positional_bits(self) -> u8 {
        self.0 & (Self::CHECKPOINT | Self::EPOCH_LAST)
    }
}

/// The lock fields of a block as the chain rule reads them.
#[derive(Debug, Clone, Copy)]
pub struct BlockLockView<'a> {
    /// The chain id.
    pub chain_id: u64,
    /// The block height.
    pub height: u64,
    /// The leader round the block claims: how many round timeouts after its
    /// parent it was produced. On the `PoS` chain this is the round the block
    /// nonce carries, which validation already prices against the parent's
    /// timestamp; the block slot is the height there, so it cannot say how
    /// long a block waited.
    pub round: u32,
    /// The header's parent lock hash.
    pub parent_lock_hash: [u8; 32],
    /// The header's ladder `(index, value)`.
    pub ladder: (u64, [u8; 32]),
    /// The header's lane flags.
    pub lane_flags: LaneFlags,
    /// The header's hub echo (domain blocks only).
    pub hub_echo: Option<[u8; 32]>,
    /// The header's next validator set hash.
    pub next_validator_set_hash: Option<[u8; 32]>,
    /// The header's next lane set root.
    pub next_lane_set_root: Option<[u8; 32]>,
    /// The lock over the parent block the body carries.
    pub parent_lock: Option<&'a BlockLock>,
}

/// What the lock rule reads from the parent block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentView {
    /// The parent height.
    pub height: u64,
    /// The parent's lane A proposal commitment.
    pub proposal_commit: [u8; 32],
}

/// Why a block's lock fields were refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockLockRuleError {
    /// The checkpoint or epoch-last bits do not match the height.
    PositionalFlags { expected: u8, got: u8 },
    /// A flag bit that has no meaning.
    UnknownFlags(u8),
    /// The locked, provisional or catch-up bit does not match the lock.
    StatusFlags(&'static str),
    /// A hub block carries a hub echo.
    HubEchoOnHub,
    /// The next set commitments are missing, present off the epoch's last
    /// checkpoint, or do not match the lanes.
    NextSets,
    /// A lock while the committee holds no seat.
    LocksInactive,
    /// The lock names another chain or does not cover the parent.
    WrongSubject,
    /// The rule needs the parent block and was not given it.
    MissingParent,
    /// The lock's leader is not a work-lane member.
    UnknownLeader,
    /// The lock did not verify.
    Lock(LockError),
    /// The header's parent lock hash or ladder does not follow the lock.
    HeaderMismatch(&'static str),
    /// A lane write was refused (LMS leaf reuse).
    Lane(crate::consensus::ldf::lanes::LaneError),
}

impl std::fmt::Display for BlockLockRuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "block lock refused: {self:?}")
    }
}

impl std::error::Error for BlockLockRuleError {}

/// A lane B lock over one block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockLock {
    /// The chain id.
    pub chain_id: u64,
    /// The block height.
    pub height: u64,
    /// The round.
    pub round: u32,
    /// Lane A's commitment to the block.
    pub proposal_commit: [u8; 32],
    /// The hash of the parent block's lock (zero at genesis).
    pub parent_lock_hash: [u8; 32],
    /// The ladder index after this block.
    pub ladder_index: u64,
    /// The ladder value after this block.
    pub ladder_value: [u8; 32],
    /// The leader's rank.
    pub rank: u8,
    /// The lock leader.
    pub leader: [u8; 32],
    /// The opened link of the leader's HCLE chain.
    pub hcle_reveal: [u8; 32],
    /// The leader's LMS signature over [`BlockLock::message`]. Empty once the
    /// lock is pruned.
    pub signature: Vec<u8>,
    /// What a pruned lock keeps of its signature; `None` on a signed lock.
    #[serde(default)]
    pub pruned: Option<PrunedSignature>,
}

/// This type is exposed for the tests in `src/consensus/ldf/mod.rs`.
///
/// What a lock keeps of its signature once the witnesses of its block are
/// pruned: the lock hash it gave. The leaf it used is not kept, because the
/// height of the lock gives it ([`super::sig::LaneKey::lane_leaf`]). The
/// header's ladder fields stay for good; the signature, nearly all of the
/// record, goes with the witnesses after the retention window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunedSignature {
    /// [`BlockLock::hash`] of the signed lock.
    pub hash: [u8; 32],
}

/// Why a lock was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// The rank is beyond `max_lock_ranks`, or the leader is not the
    /// member of that rank.
    WrongLeader,
    /// The lock does not extend the parent lock.
    ParentMismatch,
    /// The ladder fields are not the next ladder step.
    LadderMismatch,
    /// The HCLE reveal does not open the leader's commitment.
    HcleMismatch,
    /// The leader is not in the committee lane set.
    UnknownLeader,
    /// The signature did not verify.
    BadSignature,
    /// The lock names a round other than [`LOCK_ROUND`].
    WrongRound {
        /// The round it names.
        round: u32,
    },
    /// A block without a lock before `provisional_min_round`.
    MissingLock { round: u32 },
}

/// The length of [`BlockLock::message`]: a tag, the lane byte and fixed-width
/// fields only.
#[cfg(test)]
const LOCK_MESSAGE_LEN: usize = 16 + 18 + 1 + 8 + 8 + 4 + 32 + 32 + 8 + 32 + 1 + 32 + 32;

impl BlockLock {
    /// The bytes the leader signs: under `BDLM/LDF/SEAL/V2`, the context of
    /// the producer's seal, as both T0 signatures are.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        let mut m = crate::crypto::ctx::LDF_SEAL_V2.to_vec();
        m.extend_from_slice(b"BDLM_BLOCK_LOCK_V1");
        m.push(Lane::B.tag());
        m.extend_from_slice(&self.chain_id.to_le_bytes());
        m.extend_from_slice(&self.height.to_le_bytes());
        m.extend_from_slice(&self.round.to_le_bytes());
        m.extend_from_slice(&self.proposal_commit);
        m.extend_from_slice(&self.parent_lock_hash);
        m.extend_from_slice(&self.ladder_index.to_le_bytes());
        m.extend_from_slice(&self.ladder_value);
        m.push(self.rank);
        m.extend_from_slice(&self.leader);
        m.extend_from_slice(&self.hcle_reveal);
        m
    }

    /// The bytes this lock record takes in the witness section of the block
    /// that carries it: its binary encoding.
    #[must_use]
    pub fn record_bytes(&self) -> usize {
        bincode::serialized_size(self)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(usize::MAX)
    }

    /// Whether this is a pruned lock: no signature, the kept hash instead.
    #[must_use]
    pub fn is_pruned(&self) -> bool {
        self.signature.is_empty() && self.pruned.is_some()
    }

    /// This lock with its signature pruned: the lock hash is kept. A lock
    /// already pruned, or one without a signature, comes back unchanged.
    #[must_use]
    pub fn without_signature(&self) -> Self {
        if self.signature.is_empty() || self.pruned.is_some() {
            return self.clone();
        }
        Self {
            signature: Vec::new(),
            pruned: Some(PrunedSignature { hash: self.hash() }),
            ..self.clone()
        }
    }

    /// The lock hash this record stands for: [`Self::hash`] of a signed lock,
    /// the kept hash of a pruned one.
    #[must_use]
    pub fn record_hash(&self) -> [u8; 32] {
        match self.pruned {
            Some(kept) if self.signature.is_empty() => kept.hash,
            _ => self.hash(),
        }
    }

    /// The lock hash: the next block's `parent_lock_hash`.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        // Every field of the signed message is fixed-width, so the message is
        // always LOCK_MESSAGE_LEN bytes and the signature after it cannot take
        // bytes from it; `lock_message_is_fixed_width` holds this.
        let fixed_width_message = self.message();
        let mut h = Sha256::new();
        h.update(b"BDLM_BLOCK_LOCK_HASH_V1");
        h.update(&fixed_width_message);
        h.update(&self.signature);
        h.finalize().into()
    }
}

/// The next ladder step after `(index, value)` for a block with
/// `parent_lock_hash` and `proposal_commit`.
#[must_use]
pub fn next_ladder(
    index: u64,
    value: &[u8; 32],
    parent_lock_hash: &[u8; 32],
    proposal_commit: &[u8; 32],
) -> (u64, [u8; 32]) {
    let mut h = Sha256::new();
    h.update(b"BDLM_LADDER_V1");
    h.update(value);
    h.update(parent_lock_hash);
    h.update(proposal_commit);
    (index.saturating_add(1), h.finalize().into())
}

/// The lock leaders of `(height, round)` in rank order.
#[must_use]
pub fn lock_order(
    committee: &[CommitteeSeat],
    randomness: &[u8; 32],
    height: u64,
    round: u32,
    params: &LdfParams,
) -> Vec<[u8; 32]> {
    let mut ranked: Vec<([u8; 32], [u8; 32])> = committee
        .iter()
        .map(|s| {
            let mut h = Sha256::new();
            h.update(b"BDLM_LOCK_ORDER_V1");
            h.update(randomness);
            h.update(height.to_le_bytes());
            h.update(round.to_le_bytes());
            h.update(s.seat.to_le_bytes());
            h.update(s.member);
            (h.finalize().into(), s.member)
        })
        .collect();
    ranked.sort();
    let mut out: Vec<[u8; 32]> = Vec::new();
    for (_, member) in ranked {
        if out.len() as u32 >= params.max_lock_ranks {
            break;
        }
        if !out.contains(&member) {
            out.push(member);
        }
    }
    out
}

/// What the chain expects of the next lock.
#[derive(Debug, Clone, Copy)]
pub struct LockContext<'a> {
    /// The committee seats of the epoch.
    pub committee: &'a [CommitteeSeat],
    /// The committee as it signs at the lock's height
    /// ([`LaneSet::live_view`]).
    pub committee_set: &'a LaneSet,
    /// The epoch randomness.
    pub randomness: &'a [u8; 32],
    /// The parent block's lock hash.
    pub parent_lock_hash: &'a [u8; 32],
    /// The parent's ladder `(index, value)`.
    pub parent_ladder: (u64, &'a [u8; 32]),
    /// The parameters.
    pub params: &'a LdfParams,
}

/// Verify `lock` and return the leaf it used, counted along the lane
/// ([`super::sig::LaneKey::lane_leaf`]).
///
/// # Errors
///
/// [`LockError`] for another round, the wrong leader, a broken parent or
/// ladder link, an HCLE reveal that does not open `hcle_commitment`, or a bad
/// signature.
pub fn verify_lock(
    lock: &BlockLock,
    ctx: &LockContext<'_>,
    hcle_commitment: &[u8; 32],
) -> Result<u64, LockError> {
    if lock.pruned.is_some() {
        return Err(LockError::BadSignature);
    }
    let member = verify_lock_fields(lock, ctx, hcle_commitment)?;
    // A lock is a block message: role 0 at the block's own slot.
    member
        .key
        .verify_role(
            LaneRole::Block,
            lock.height,
            &lock.message(),
            &lock.signature,
        )
        .map_err(|_| LockError::BadSignature)?;
    member
        .key
        .lane_leaf(lock.height, LaneRole::Block)
        .ok_or(LockError::BadSignature)
}

/// Verify a pruned `lock` on every rule but its signature, and return the
/// leaf it used and the hash it kept. The signature was checked when its block was first accepted;
/// only a block whose witnesses were pruned (by this node, or inside a
/// segment a finality certificate ends, whose state roots still bind every
/// field kept here) is replayed this way.
///
/// # Errors
///
/// [`LockError::BadSignature`] for a lock that is not a pruned one, and the
/// errors of [`verify_lock`] for its other rules.
pub fn verify_pruned_lock(
    lock: &BlockLock,
    ctx: &LockContext<'_>,
    hcle_commitment: &[u8; 32],
) -> Result<(u64, [u8; 32]), LockError> {
    let kept = lock
        .pruned
        .filter(|_| lock.signature.is_empty())
        .ok_or(LockError::BadSignature)?;
    let leaf = verify_lock_fields(lock, ctx, hcle_commitment)?
        .key
        .lane_leaf(lock.height, LaneRole::Block)
        .ok_or(LockError::BadSignature)?;
    Ok((leaf, kept.hash))
}

/// Every lock rule but the signature; returns the leader's committee entry.
fn verify_lock_fields<'c>(
    lock: &BlockLock,
    ctx: &LockContext<'c>,
    hcle_commitment: &[u8; 32],
) -> Result<&'c LaneMember, LockError> {
    if lock.round != LOCK_ROUND {
        return Err(LockError::WrongRound { round: lock.round });
    }
    let order = lock_order(
        ctx.committee,
        ctx.randomness,
        lock.height,
        LOCK_ROUND,
        ctx.params,
    );
    if order.get(lock.rank as usize) != Some(&lock.leader) {
        return Err(LockError::WrongLeader);
    }
    if lock.parent_lock_hash != *ctx.parent_lock_hash {
        return Err(LockError::ParentMismatch);
    }
    let (index, value) = next_ladder(
        ctx.parent_ladder.0,
        ctx.parent_ladder.1,
        &lock.parent_lock_hash,
        &lock.proposal_commit,
    );
    if lock.ladder_index != index || lock.ladder_value != value {
        return Err(LockError::LadderMismatch);
    }
    if !work_hcle_opens(&lock.leader, hcle_commitment, &lock.hcle_reveal) {
        return Err(LockError::HcleMismatch);
    }
    ctx.committee_set
        .get(&lock.leader)
        .ok_or(LockError::UnknownLeader)
}

/// The lock state a block is accepted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockStatus {
    /// Locked by lane B.
    Locked,
    /// Accepted without a lock: transactions apply, finality waits.
    Provisional,
}

/// The status of a block of `round` with or without a lock.
///
/// # Errors
///
/// [`LockError::MissingLock`] for a block without a lock before
/// `provisional_min_round`.
pub fn block_status(
    round: u32,
    lock: Option<&BlockLock>,
    params: &LdfParams,
) -> Result<LockStatus, LockError> {
    match lock {
        Some(_) => Ok(LockStatus::Locked),
        None if round >= params.provisional_min_round => Ok(LockStatus::Provisional),
        None => Err(LockError::MissingLock { round }),
    }
}

/// A chain tip as fork choice sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkTip {
    /// The highest LDF-final checkpoint on the chain.
    pub final_height: u64,
    /// The ladder index of the tip.
    pub ladder_index: u64,
    /// The tip hash.
    pub hash: [u8; 32],
}

/// Order two tips: the greater one is preferred.
#[must_use]
pub fn fork_choice(a: &ForkTip, b: &ForkTip) -> Ordering {
    a.final_height
        .cmp(&b.final_height)
        .then(a.ladder_index.cmp(&b.ladder_index))
        .then(b.hash.cmp(&a.hash))
}

/// Two locks by one leader for one `(height, round)` with different
/// commitments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockEquivocation {
    /// The first lock.
    pub first: BlockLock,
    /// The second lock.
    pub second: BlockLock,
}

impl LockEquivocation {
    /// Verify the evidence against `keys`, the lane keys of the leader, and
    /// return the offender. The two locks may stand under two of its keys: a
    /// signer that changes its key between them has locked twice all the same.
    ///
    /// # Errors
    ///
    /// [`LockError::UnknownLeader`] without a key,
    /// [`LockError::BadSignature`] when either lock does not verify, and
    /// [`LockError::WrongLeader`] when the locks are not one leader's two
    /// locks for one slot with different commitments.
    pub fn verify(&self, keys: &[LaneKey]) -> Result<[u8; 32], LockError> {
        let (a, b) = (&self.first, &self.second);
        if a.leader != b.leader
            || a.height != b.height
            || a.round != b.round
            || a.chain_id != b.chain_id
        {
            return Err(LockError::WrongLeader);
        }
        // Guardrail 10: one lock per rank and height. Two commitments break
        // it; one is not evidence.
        let messages = if a.proposal_commit == b.proposal_commit {
            1
        } else {
            2
        };
        if crate::core::constitution::guard::check_one_seal_per_lane_per_slot(messages).is_ok() {
            return Err(LockError::WrongLeader);
        }
        if keys.is_empty() {
            return Err(LockError::UnknownLeader);
        }
        for l in [a, b] {
            let message = l.message();
            if !keys.iter().any(|key| {
                key.verify_role(LaneRole::Block, l.height, &message, &l.signature)
                    .is_ok()
            }) {
                return Err(LockError::BadSignature);
            }
        }
        Ok(a.leader)
    }
}

/// The penalty in tokens for burning `bps` of `bond`.
#[must_use]
pub fn penalty(bond: u128, bps: u16) -> u128 {
    bond.saturating_mul(u128::from(bps)) / 10_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::lanes::{committee_set, work_hcle_link, LaneMember};

    #[test]
    fn lock_message_is_fixed_width() {
        for (v, signature) in [(0u8, Vec::new()), (0xFF, vec![7u8; 1000])] {
            let lock = BlockLock {
                chain_id: u64::from(v),
                height: u64::MAX - u64::from(v),
                round: u32::from(v),
                proposal_commit: [v; 32],
                parent_lock_hash: [v; 32],
                ladder_index: u64::from(v),
                ladder_value: [v; 32],
                rank: v,
                leader: [v; 32],
                hcle_reveal: [v; 32],
                signature,
                pruned: None,
            };
            assert_eq!(lock.message().len(), LOCK_MESSAGE_LEN);
        }
    }
    use crate::consensus::ldf::sig::LaneSigner;
    use budlum_budl::lms::LmsHeight;
    use std::collections::BTreeMap;

    struct Fixture {
        seats: Vec<CommitteeSeat>,
        set: LaneSet,
        signers: BTreeMap<[u8; 32], LaneSigner>,
        params: LdfParams,
    }

    fn fixture() -> Fixture {
        let mut lane_b = LaneSet::new(Lane::B);
        let mut signers = BTreeMap::new();
        for i in 1..=4u8 {
            let s = LaneSigner::lms(LmsHeight::H5, [i; 32], [i; 16]);
            lane_b
                .insert(LaneMember {
                    id: [i; 32],
                    weight: 100,
                    key: s.key(),
                    export_key: Vec::new(),
                    next: None,
                    standby: None,
                })
                .unwrap();
            signers.insert([i; 32], s);
        }
        let params = LdfParams::testnet();
        let seats = crate::consensus::ldf::lanes::select_committee(&lane_b, &[1; 32], 0, &params);
        let set = committee_set(&lane_b, &seats);
        Fixture {
            seats,
            set,
            signers,
            params,
        }
    }

    fn make_lock(f: &mut Fixture, rank: u8, commit: [u8; 32]) -> BlockLock {
        let order = lock_order(&f.seats, &[1; 32], 7, 0, &f.params);
        let leader = order[rank as usize];
        let (ladder_index, ladder_value) = next_ladder(6, &[6; 32], &[5; 32], &commit);
        let mut lock = BlockLock {
            chain_id: 1,
            height: 7,
            round: 0,
            proposal_commit: commit,
            parent_lock_hash: [5; 32],
            ladder_index,
            ladder_value,
            rank,
            leader,
            hcle_reveal: [leader[0]; 32],
            signature: Vec::new(),
            pruned: None,
        };
        lock.signature = f
            .signers
            .get_mut(&leader)
            .unwrap()
            .sign_role(7, LaneRole::Block, &lock.message())
            .unwrap();
        lock
    }

    #[test]
    fn a_lock_by_the_ranked_leader_verifies_and_a_wrong_one_does_not() {
        let mut f = fixture();
        let lock = make_lock(&mut f, 0, [9; 32]);
        let commitment = work_hcle_link(&lock.leader, &lock.hcle_reveal);
        let ctx = LockContext {
            committee: &f.seats,
            committee_set: &f.set,
            randomness: &[1; 32],
            parent_lock_hash: &[5; 32],
            parent_ladder: (6, &[6; 32]),
            params: &f.params,
        };
        assert!(verify_lock(&lock, &ctx, &commitment).is_ok());
        let mut wrong_rank = lock.clone();
        wrong_rank.rank = 1;
        assert_eq!(
            verify_lock(&wrong_rank, &ctx, &commitment),
            Err(LockError::WrongLeader)
        );
        let mut bad_ladder = lock.clone();
        bad_ladder.ladder_index += 1;
        assert_eq!(
            verify_lock(&bad_ladder, &ctx, &commitment),
            Err(LockError::LadderMismatch)
        );
        assert_eq!(
            verify_lock(&lock, &ctx, &[0; 32]),
            Err(LockError::HcleMismatch)
        );
        let mut bad_sig = lock;
        bad_sig.proposal_commit = [8; 32];
        let (i, v) = next_ladder(6, &[6; 32], &[5; 32], &[8; 32]);
        bad_sig.ladder_index = i;
        bad_sig.ladder_value = v;
        assert_eq!(
            verify_lock(&bad_sig, &ctx, &commitment),
            Err(LockError::BadSignature)
        );
    }

    #[test]
    fn lock_order_has_distinct_leaders_up_to_the_rank_limit() {
        let f = fixture();
        let order = lock_order(&f.seats, &[1; 32], 7, 0, &f.params);
        assert_eq!(order.len(), 3);
        let mut d = order.clone();
        d.dedup();
        assert_eq!(d.len(), 3);
        assert_ne!(order, lock_order(&f.seats, &[1; 32], 7, 1, &f.params));
    }

    #[test]
    fn provisional_blocks_start_at_the_minimum_round() {
        let p = LdfParams::testnet();
        assert_eq!(
            block_status(0, None, &p),
            Err(LockError::MissingLock { round: 0 })
        );
        assert_eq!(block_status(2, None, &p), Ok(LockStatus::Provisional));
    }

    #[test]
    fn fork_choice_prefers_finality_then_ladder() {
        let a = ForkTip {
            final_height: 10,
            ladder_index: 5,
            hash: [9; 32],
        };
        let b = ForkTip {
            final_height: 5,
            ladder_index: 50,
            hash: [0; 32],
        };
        assert_eq!(fork_choice(&a, &b), Ordering::Greater);
        let c = ForkTip {
            ladder_index: 6,
            ..a
        };
        assert_eq!(fork_choice(&c, &a), Ordering::Greater);
    }

    /// Two locks as a leader signs them, on the block leaf of the height: a
    /// second process with the same key file makes the second one. The proof
    /// was once checked on the finality leaf, where no lock ever stands, so
    /// no equivocation could be slashed.
    #[test]
    fn lock_equivocation_names_the_leader() {
        let mut f = fixture();
        let l1 = make_lock(&mut f, 0, [9; 32]);
        let mut twin = fixture();
        let l2 = make_lock(&mut twin, 0, [8; 32]);
        let keys = [f.set.get(&l1.leader).unwrap().key.clone()];
        let ev = LockEquivocation {
            first: l1.clone(),
            second: l2.clone(),
        };
        assert_eq!(ev.verify(&keys), Ok(l1.leader));
        assert_eq!(ev.verify(&[]), Err(LockError::UnknownLeader));
        let stranger = LaneSigner::lms(LmsHeight::H5, [0x77; 32], [0x77; 16]).key();
        assert_eq!(
            ev.verify(std::slice::from_ref(&stranger)),
            Err(LockError::BadSignature)
        );
        // The leader changed its key between the two locks.
        let mut moved = l2;
        let mut next = LaneSigner::lms(LmsHeight::H5, [0x78; 32], [0x78; 16]);
        moved.signature = next
            .sign_role(7, LaneRole::Block, &moved.message())
            .unwrap();
        let across = LockEquivocation {
            first: l1.clone(),
            second: moved,
        };
        assert_eq!(across.verify(&keys), Err(LockError::BadSignature));
        let [current] = keys.clone();
        assert_eq!(
            across.verify(&[stranger, next.key(), current]),
            Ok(l1.leader)
        );
        let same = LockEquivocation {
            first: l1.clone(),
            second: l1,
        };
        assert_eq!(same.verify(&keys), Err(LockError::WrongLeader));
    }
}
