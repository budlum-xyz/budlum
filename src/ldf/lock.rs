//! The block lock (rules R1 to R11).
//!
//! Every block is formed by a second signature: the work lane's lock leader
//! locks a proposal after checking it, running the delay ladder over the
//! sealed digest and signing the lock message with LMS. A block without a
//! lock is provisional and cannot be finalized.
//!
//! Definitions:
//!
//! * `m`: the proposal digest under `BDLM/LDF_PROPOSAL/V1`. It covers the
//!   chain id, height, round, parent hash, the parent lock's digest and the
//!   SHAKE-256 digest of the full header bytes (family separation: the
//!   header digest the chain keys blocks by is SHA-256).
//! * Proposal commitment: SHAKE-256 of the commit tag, `PK.root`, era, leaf,
//!   `m` and the proposer's BUDL signature.
//! * Sealed digest: SHA-256 of the seal tag, the SHA-256 of the header bytes
//!   and the SHA-256 of the proposal commitment.
//! * Lock message: SHA-256 of the lock tag, chain id, height, round, lock
//!   rank, sealed digest and the SHA-256 of the ladder's start and end
//!   counters and values. Signed with LMS under `BDLM/LDF_LOCK/V1`.
//!
//! WIRING: the header rule ([`check_header_lock`]) runs on every received
//! block in `Blockchain::validate_and_add_block_with`; the block types carry
//! [`HeaderLdfFields`] and the body lock in `src/core/block.rs`. The node
//! does not run the two lanes yet (`docs/pq/LDF_DESIGN.md` section 18), so the
//! lock producer side is reached by the LDF tests and the recovery source
//! until that lands.

use serde::{Deserialize, Serialize};

use super::hash::{len32, sha, sha_tagged, shake, shake_tagged};
use super::LdfError;
use crate::consensus::poh::LadderTip;
use crate::consensus::poh::{ladder_span_digest, verify_lock_ladder, LadderParams, LadderRun};
use crate::crypto::ctx;
use crate::crypto::lms::tree::{verify as lms_verify, PublicKey as LmsPublicKey};

/// Domain tag of the proposal commitment.
pub const TAG_COMMIT: &[u8] = b"BDLM_LDF_COMMIT_V1";
/// Domain tag of the sealed digest.
pub const TAG_SEALED: &[u8] = b"BDLM_LDF_SEALED_V1";
/// Domain tag of the lock message.
pub const TAG_LOCK: &[u8] = b"BDLM_LDF_LOCK_V1";

/// Lane flags carried in a block header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LaneFlags(pub u8);

impl LaneFlags {
    /// The block was built on an unlocked parent (R6).
    pub const PROVISIONAL: u8 = 0b0000_0001;
    /// The parent lock is a catch-up lock covering a provisional span (R7).
    pub const CATCH_UP: u8 = 0b0000_0010;

    /// Whether the provisional flag is set.
    #[must_use]
    pub const fn provisional(self) -> bool {
        self.0 & Self::PROVISIONAL != 0
    }

    /// Whether the catch-up flag is set.
    #[must_use]
    pub const fn catch_up(self) -> bool {
        self.0 & Self::CATCH_UP != 0
    }

    /// Whether only defined bits are set.
    #[must_use]
    pub const fn is_known(self) -> bool {
        self.0 & !(Self::PROVISIONAL | Self::CATCH_UP) == 0
    }
}

/// What the proposal digest `m` covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalHeader<'a> {
    /// Chain id.
    pub chain_id: u64,
    /// Height.
    pub height: u64,
    /// Signing-lane round.
    pub round: u32,
    /// Parent block hash.
    pub parent_hash: [u8; 32],
    /// Digest of the parent's lock; zero for a provisional block.
    pub parent_lock_hash: [u8; 32],
    /// The full header bytes (every root the header carries).
    pub header_bytes: &'a [u8],
}

impl ProposalHeader<'_> {
    /// `m`: the digest the proposer signs with its BUDL proposal leaf.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        shake_tagged(
            ctx::LDF_PROPOSAL_V1,
            &[
                &self.chain_id.to_be_bytes(),
                &self.height.to_be_bytes(),
                &self.round.to_be_bytes(),
                &self.parent_hash,
                &self.parent_lock_hash,
                &shake(self.header_bytes),
            ],
        )
    }
}

/// The proposal commitment: what the block header carries in place of the
/// proposer's hash-based signature.
///
/// WIRING: the proposer fills `HeaderLdfFields::proposal_commit` with it once the node runs the signing lane (`docs/pq/LDF_DESIGN.md` section 18).
#[must_use]
pub fn proposal_commitment(
    pk_root: &[u8; 32],
    era: u32,
    leaf: u32,
    m: &[u8; 32],
    signature: &[u8],
) -> [u8; 32] {
    shake_tagged(
        TAG_COMMIT,
        &[
            pk_root,
            &era.to_be_bytes(),
            &leaf.to_be_bytes(),
            m,
            &len32(signature),
            signature,
        ],
    )
}

/// The sealed digest the lock binds and the ladder absorbs.
#[must_use]
pub fn sealed_digest(header_bytes: &[u8], proposal_commit: &[u8; 32]) -> [u8; 32] {
    sha_tagged(TAG_SEALED, &[&sha(header_bytes), &sha(proposal_commit)])
}

/// The sealed digest of a catch-up lock: the provisional span's first height
/// is folded in, so the lock covers the whole span (R7).
#[must_use]
pub fn catch_up_sealed_digest(
    header_bytes: &[u8],
    proposal_commit: &[u8; 32],
    span_start: u64,
) -> [u8; 32] {
    sha_tagged(
        TAG_SEALED,
        &[
            &sha(header_bytes),
            &sha(proposal_commit),
            &span_start.to_be_bytes(),
        ],
    )
}

/// A block lock as it rides in the child block's body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockLock {
    /// Chain id.
    pub chain_id: u64,
    /// Height of the locked block.
    pub height: u64,
    /// Signing-lane round of the locked block.
    pub round: u32,
    /// The lock candidate's rank for `(height, round)`.
    pub rank: u8,
    /// The locked block's hash.
    pub block_hash: [u8; 32],
    /// The sealed digest.
    pub sealed_digest: [u8; 32],
    /// First height of the provisional span this lock covers, for a catch-up
    /// lock (R7).
    pub catch_up_from: Option<u64>,
    /// The ladder run.
    pub ladder: LadderRun,
    /// The signer's index in the work-lane set.
    pub signer: u32,
    /// The LMS signature over the lock message.
    pub signature: Vec<u8>,
}

impl BlockLock {
    /// The lock message the LMS signature covers.
    #[must_use]
    pub fn message(&self) -> [u8; 32] {
        lock_message(
            self.chain_id,
            self.height,
            self.round,
            self.rank,
            &self.sealed_digest,
            &self.ladder,
        )
    }

    /// The lock's digest: what the child header carries as `parent_lock_hash`.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        sha_tagged(
            TAG_LOCK,
            &[
                &self.message(),
                &self.signer.to_be_bytes(),
                &len32(&self.signature),
                &self.signature,
            ],
        )
    }

    /// The ladder tip the child header records.
    #[must_use]
    pub fn tip(&self) -> LadderTip {
        self.ladder.end
    }
}

/// The lock message.
#[must_use]
pub fn lock_message(
    chain_id: u64,
    height: u64,
    round: u32,
    rank: u8,
    sealed: &[u8; 32],
    ladder: &LadderRun,
) -> [u8; 32] {
    sha_tagged(
        TAG_LOCK,
        &[
            ctx::LDF_LOCK_V1,
            &chain_id.to_be_bytes(),
            &height.to_be_bytes(),
            &round.to_be_bytes(),
            &[rank],
            sealed,
            &ladder_span_digest(ladder),
        ],
    )
}

/// What a verifier knows about the lock's context.
#[derive(Clone, Debug)]
pub struct LockContext<'a> {
    /// Chain id.
    pub chain_id: u64,
    /// The ladder parameters.
    pub ladder: LadderParams,
    /// The parent's ladder tip (from the parent's lock, or the chain seed).
    pub parent_tip: LadderTip,
    /// The locked block's header bytes.
    pub header_bytes: &'a [u8],
    /// The locked block's proposal commitment.
    pub proposal_commit: [u8; 32],
    /// The locked block's hash.
    pub block_hash: [u8; 32],
    /// The signer's LMS public key.
    pub signer_key: &'a LmsPublicKey,
    /// The lock candidates for `(height, round)` in rank order, as work-lane
    /// set indices.
    pub ranked_candidates: &'a [u32],
    /// The most lock ranks a `(height, round)` has.
    pub max_ranks: u8,
}

/// Verify a lock against its context: the candidate rank (R4), the sealed
/// digest, the ladder (determinism, segments) and the LMS signature.
///
/// The LMS counter rule is applied by the caller's key registry after this
/// returns, so a refused lock never moves a counter.
///
/// # Errors
///
/// [`LdfError`] naming the first check that failed.
pub fn verify_lock(lock: &BlockLock, ctx_: &LockContext<'_>) -> Result<(), LdfError> {
    if lock.chain_id != ctx_.chain_id {
        return Err(LdfError::Lock("lock is for another chain"));
    }
    if lock.block_hash != ctx_.block_hash {
        return Err(LdfError::Lock("lock is for another block"));
    }
    if lock.rank >= ctx_.max_ranks {
        return Err(LdfError::Lock("lock rank above the most lock ranks"));
    }
    if ctx_.ranked_candidates.get(usize::from(lock.rank)) != Some(&lock.signer) {
        return Err(LdfError::Lock("signer is not the candidate of this rank"));
    }
    let expected = match lock.catch_up_from {
        None => sealed_digest(ctx_.header_bytes, &ctx_.proposal_commit),
        Some(from) => {
            if from > lock.height {
                return Err(LdfError::Lock("catch-up span starts above the lock"));
            }
            catch_up_sealed_digest(ctx_.header_bytes, &ctx_.proposal_commit, from)
        }
    };
    if lock.sealed_digest != expected {
        return Err(LdfError::Lock("sealed digest does not match the block"));
    }
    verify_lock_ladder(
        &ctx_.ladder,
        &lock.ladder,
        &ctx_.parent_tip,
        &lock.sealed_digest,
    )
    .map_err(LdfError::Ladder)?;
    lms_verify(ctx_.signer_key, &lock.message(), &lock.signature).map_err(LdfError::Lms)?;
    Ok(())
}

/// R4: the earliest moment, in milliseconds after the proposal was seen, at
/// which the candidate of `rank` may publish a lock.
///
/// WIRING: the lock publisher waits on it once the node runs the work lane (`docs/pq/LDF_DESIGN.md` section 18).
#[must_use]
pub const fn earliest_publish_ms(rank: u8, rank_timeout_ms: u64) -> u64 {
    rank as u64 * rank_timeout_ms
}

/// The fields a child header carries about its parent's lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentLockFields {
    /// `parent_lock_hash`.
    pub parent_lock_hash: [u8; 32],
    /// `ladder_index`.
    pub ladder_index: u64,
    /// `ladder_value`.
    pub ladder_value: [u8; 32],
    /// `lane_flags`.
    pub lane_flags: LaneFlags,
}

/// R5 and R6: check the parent-lock fields of a child header.
///
/// With a lock in the body, the header must bind the lock's digest and its
/// ladder end, and must not be provisional. Without one, the block is
/// provisional: allowed only from round `provisional_min_round` on, with the
/// provisional flag set and a zero lock digest.
///
/// # Errors
///
/// [`LdfError::Lock`] naming the broken rule.
pub fn check_parent_lock_fields(
    fields: &ParentLockFields,
    parent_lock: Option<&BlockLock>,
    round: u32,
    provisional_min_round: u32,
) -> Result<(), LdfError> {
    if !fields.lane_flags.is_known() {
        return Err(LdfError::Lock("unknown lane flag"));
    }
    match parent_lock {
        Some(lock) => {
            if fields.lane_flags.provisional() {
                return Err(LdfError::Lock(
                    "a locked parent cannot carry the provisional flag",
                ));
            }
            if fields.parent_lock_hash != lock.digest() {
                return Err(LdfError::Lock("parent_lock_hash does not bind the lock"));
            }
            if fields.ladder_index != lock.tip().index || fields.ladder_value != lock.tip().value {
                return Err(LdfError::Lock("ladder fields do not carry the lock's tip"));
            }
            if fields.lane_flags.catch_up() != lock.catch_up_from.is_some() {
                return Err(LdfError::Lock("catch-up flag does not match the lock"));
            }
            Ok(())
        }
        None => {
            if !fields.lane_flags.provisional() {
                return Err(LdfError::Lock(
                    "an unlocked parent requires the provisional flag",
                ));
            }
            if fields.parent_lock_hash != [0u8; 32] {
                return Err(LdfError::Lock(
                    "a provisional block carries a zero lock digest",
                ));
            }
            if round < provisional_min_round {
                return Err(LdfError::Lock(
                    "an unlocked parent before the provisional round is invalid",
                ));
            }
            Ok(())
        }
    }
}

/// The next epoch's lane sets, carried only by the last checkpoint block of
/// an epoch (S8): the signing lane's next seat table hash and the work lane's
/// next committee root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextLaneSets {
    /// `next_validator_set_hash`.
    pub next_validator_set_hash: [u8; 32],
    /// `next_lane_set_root`.
    pub next_lane_set_root: [u8; 32],
}

/// The LDF fields of a block header: the proposal commitment (R1), the
/// parent-lock fields (R5, R6) and, at an epoch's last checkpoint, the next
/// lane sets (S8). The block hash seals them; the parent lock itself rides in
/// the body and is bound by `parent.parent_lock_hash`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderLdfFields {
    /// `proposal_commit`.
    pub proposal_commit: [u8; 32],
    /// `parent_lock_hash`, `ladder_index`, `ladder_value`, `lane_flags`.
    pub parent: ParentLockFields,
    /// The next lane sets, only at an epoch's last checkpoint block.
    pub next_sets: Option<NextLaneSets>,
}

impl HeaderLdfFields {
    /// The canonical bytes the block hash folds: fixed widths, the next
    /// sets behind a presence byte.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 32 + 8 + 32 + 1 + 65);
        out.extend_from_slice(&self.proposal_commit);
        out.extend_from_slice(&self.parent.parent_lock_hash);
        out.extend_from_slice(&self.parent.ladder_index.to_be_bytes());
        out.extend_from_slice(&self.parent.ladder_value);
        out.push(self.parent.lane_flags.0);
        match &self.next_sets {
            None => out.push(0),
            Some(next) => {
                out.push(1);
                out.extend_from_slice(&next.next_validator_set_hash);
                out.extend_from_slice(&next.next_lane_set_root);
            }
        }
        out
    }
}

/// What the chain knows about the block whose header is checked.
#[derive(Clone, Copy, Debug)]
pub struct HeaderLockContext {
    /// Chain id.
    pub chain_id: u64,
    /// The parent block's height.
    pub parent_height: u64,
    /// The parent block's hash.
    pub parent_hash: [u8; 32],
    /// The signing-lane round of the block: the slots that passed since the
    /// parent without a block.
    pub round: u32,
    /// `PROVISIONAL_MIN_ROUND`.
    pub provisional_min_round: u32,
    /// Whether the block is a finality checkpoint.
    pub checkpoint: bool,
    /// Whether the chain requires the LDF fields: from the first recorded
    /// LDF certificate on, every block carries them.
    pub required: bool,
}

/// R1, R5, R6 and S8 on a block as the chain receives it: the header's LDF
/// fields against the parent lock in the body. A body lock without the
/// header fields is refused, the lock must lock the parent (chain, height,
/// hash), the parent-lock fields must follow R5 or R6, and the next lane sets
/// ride only on a checkpoint block.
///
/// The lock's own signature and ladder are verified by [`verify_lock`]
/// against the work lane's committee; this check is what every node runs on
/// every block whatever it knows about that committee.
///
/// # Errors
///
/// [`LdfError::Lock`] naming the broken rule.
pub fn check_header_lock(
    fields: Option<&HeaderLdfFields>,
    parent_lock: Option<&BlockLock>,
    ctx_: &HeaderLockContext,
) -> Result<(), LdfError> {
    let Some(fields) = fields else {
        if parent_lock.is_some() {
            return Err(LdfError::Lock(
                "a parent lock in the body needs the header's LDF fields",
            ));
        }
        if ctx_.required {
            return Err(LdfError::Lock("the block carries no LDF fields"));
        }
        return Ok(());
    };
    if let Some(lock) = parent_lock {
        if lock.chain_id != ctx_.chain_id {
            return Err(LdfError::Lock("the parent lock is for another chain"));
        }
        if lock.height != ctx_.parent_height || lock.block_hash != ctx_.parent_hash {
            return Err(LdfError::Lock("the body lock does not lock the parent"));
        }
    }
    check_parent_lock_fields(
        &fields.parent,
        parent_lock,
        ctx_.round,
        ctx_.provisional_min_round,
    )?;
    if fields.next_sets.is_some() && !ctx_.checkpoint {
        return Err(LdfError::Lock(
            "the next lane sets ride only on a checkpoint block",
        ));
    }
    Ok(())
}

/// The lock state of one block on a branch, for R8.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockState {
    /// Locked by its own lock.
    Locked,
    /// Provisional, not yet covered.
    Provisional,
    /// Provisional, covered by a later catch-up lock.
    Covered,
}

/// R8: a checkpoint may be voted on only when it and every ancestor back to
/// the last final checkpoint are locked or covered by a catch-up lock.
#[must_use]
pub fn may_vote_on(states_since_final: &[LockState]) -> bool {
    states_since_final
        .iter()
        .all(|s| matches!(s, LockState::Locked | LockState::Covered))
}

/// R7: apply a catch-up lock that covers heights `from..=to` of a branch
/// whose lock states start at `base_height`.
///
/// # Errors
///
/// [`LdfError::Lock`] when the span leaves the branch or covers a height
/// that is not provisional.
pub fn apply_catch_up(
    states: &mut [LockState],
    base_height: u64,
    from: u64,
    to: u64,
) -> Result<(), LdfError> {
    if from > to || from < base_height {
        return Err(LdfError::Lock("catch-up span outside the branch"));
    }
    let start = usize::try_from(from - base_height).map_err(|_| LdfError::Lock("span"))?;
    let end = usize::try_from(to - base_height).map_err(|_| LdfError::Lock("span"))?;
    let span = states
        .get_mut(start..=end)
        .ok_or(LdfError::Lock("catch-up span outside the branch"))?;
    for (i, state) in span.iter_mut().enumerate() {
        match state {
            LockState::Provisional => *state = LockState::Covered,
            LockState::Covered => {}
            LockState::Locked if start + i == end => {}
            LockState::Locked => {
                return Err(LdfError::Lock("catch-up span covers a locked block"));
            }
        }
    }
    Ok(())
}

/// R3: two locks by one work-lane validator for one `(height, round)` over
/// different sealed digests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoubleLockEvidence {
    /// The first lock.
    pub a: BlockLock,
    /// The second lock.
    pub b: BlockLock,
}

impl DoubleLockEvidence {
    /// Check the evidence against the signer's LMS key.
    ///
    /// # Errors
    ///
    /// [`LdfError::NotEvidence`] when the locks do not conflict, and the LMS
    /// errors when a signature does not verify.
    pub fn check(&self, signer_key: &LmsPublicKey) -> Result<u32, LdfError> {
        let (a, b) = (&self.a, &self.b);
        if a.signer != b.signer
            || a.chain_id != b.chain_id
            || a.height != b.height
            || a.round != b.round
        {
            return Err(LdfError::NotEvidence("the locks are not for one slot"));
        }
        if a.sealed_digest == b.sealed_digest {
            return Err(LdfError::NotEvidence("the locks seal the same digest"));
        }
        lms_verify(signer_key, &a.message(), &a.signature).map_err(LdfError::Lms)?;
        lms_verify(signer_key, &b.message(), &b.signature).map_err(LdfError::Lms)?;
        Ok(a.signer)
    }
}

/// R11: the proposal leaf attempt of a validator leading `(height, round)`
/// for the `nth` time at this height (0-based). A third lead has no leaf:
/// the validator abstains and the round times out.
#[must_use]
pub const fn proposal_attempt(nth_lead_at_height: u32) -> Option<u8> {
    match nth_lead_at_height {
        0 => Some(0),
        1 => Some(1),
        _ => None,
    }
}
