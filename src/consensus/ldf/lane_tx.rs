//! The lane transactions.
//!
//! Joining and leaving the work lane (lane B, the `WORK_VALIDATOR` role),
//! renewing a member's SHA-256 HCLE chain, and the lane evidence door: a lock
//! equivocation (two locks by one leader for one height and round) and an LMS
//! leaf reuse (one leaf over two messages) are slashable. A lane A double
//! proposal is the existing block-header double-sign evidence.
//!
//! Every write here runs inside a block, in the `(state, block) -> state`
//! transition. A slashed bond leaves the member at once and is destroyed only
//! after [`SLASH_EXECUTION_DELAY_EPOCHS`] and once the checkpoint that carried
//! the evidence is LDF-final; until then it stays visible in the work-lane
//! state.

use serde::{Deserialize, Serialize};

use super::lanes::{LaneError, WorkExit, WorkLaneState, WorkSlash, MIN_WORK_BOND};
use super::lock::{LockEquivocation, LockError};
use super::sig::{Lane, LaneKey};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;

/// Epochs a slashed work bond waits before it is destroyed.
pub const SLASH_EXECUTION_DELAY_EPOCHS: u64 =
    crate::settlement::universal_finality::SLASH_EXECUTION_DELAY_EPOCHS;

/// Epochs a work-lane exit waits before its bond can be withdrawn. The bond
/// stays slashable for the whole window.
pub const WORK_UNBOND_EPOCHS: u64 = 4;

/// A lane transaction. The sender is the member: its account address bytes
/// are its lane member id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaneTx {
    /// Join the work lane. The transaction amount is the bond, at least
    /// [`MIN_WORK_BOND`]; `key` is the member's LMS key and
    /// `hcle_commitment` the head of its HCLE chain.
    RegisterWork {
        key: LaneKey,
        hcle_commitment: [u8; 32],
    },
    /// Replace the member's HCLE chain head with the head of a fresh chain.
    RefreshWorkHcle { hcle_commitment: [u8; 32] },
    /// Leave the work lane: the member stops locking and attesting at once,
    /// and its bond returns after [`WORK_UNBOND_EPOCHS`].
    ExitWork,
    /// Withdraw a matured work-lane exit.
    WithdrawWork,
    /// Lane evidence: a slashable offence of a work-lane member.
    SubmitEvidence(Box<LaneEvidence>),
}

/// A slashable offence of a work-lane member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaneEvidence {
    /// Two locks by one leader for one height and round over different
    /// proposals.
    LockEquivocation(LockEquivocation),
    /// One LMS leaf used over two different messages.
    LeafReuse(LeafReuse),
}

/// One signed message of a lane member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLaneMessage {
    /// The height the signature names.
    pub height: u64,
    /// The signed message.
    pub message: Vec<u8>,
    /// The LMS signature.
    pub signature: Vec<u8>,
}

/// Two messages signed by one work-lane member with one LMS leaf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafReuse {
    /// The member.
    pub member: [u8; 32],
    /// The first message.
    pub first: SignedLaneMessage,
    /// The second message.
    pub second: SignedLaneMessage,
}

/// The largest message a leaf-reuse half may carry.
pub const MAX_EVIDENCE_MESSAGE_BYTES: usize = 4_096;

/// Why a lane transaction was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneTxError {
    /// The bond is below the floor.
    BondTooLow,
    /// Only a registration carries an amount.
    UnexpectedAmount,
    /// The sender already sits in the work lane or has an exit pending.
    AlreadyMember,
    /// The sender is not a work-lane member.
    NotMember,
    /// No exit, or the exit has not matured.
    ExitNotMatured,
    /// A lane write was refused.
    Lane(LaneError),
    /// The evidence did not verify.
    Evidence(&'static str),
    /// The evidence was already used.
    EvidenceReplay,
}

impl std::fmt::Display for LaneTxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lane transaction refused: {self:?}")
    }
}

impl std::error::Error for LaneTxError {}

impl LaneEvidence {
    /// The digest a submitted piece of evidence is remembered by: the same
    /// offence cannot be slashed twice.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        match self {
            Self::LockEquivocation(e) => {
                let (a, b) = if e.first.hash() <= e.second.hash() {
                    (e.first.hash(), e.second.hash())
                } else {
                    (e.second.hash(), e.first.hash())
                };
                hash_fields_bytes(&[b"BDLM_LANE_EVIDENCE_LOCK_V1", &a, &b])
            }
            Self::LeafReuse(r) => {
                let one = hash_fields_bytes(&[
                    &r.first.height.to_le_bytes(),
                    &r.first.message,
                    &r.first.signature,
                ]);
                let two = hash_fields_bytes(&[
                    &r.second.height.to_le_bytes(),
                    &r.second.message,
                    &r.second.signature,
                ]);
                let (a, b) = if one <= two { (one, two) } else { (two, one) };
                hash_fields_bytes(&[b"BDLM_LANE_EVIDENCE_LEAF_V1", &r.member, &a, &b])
            }
        }
    }

    /// Verify the evidence and return the offender.
    ///
    /// A lock equivocation is checked against the epoch's committee, falling
    /// back to the offender's work-lane key; a leaf reuse against the
    /// member's work-lane key (or its exiting key).
    ///
    /// # Errors
    ///
    /// [`LaneTxError::Evidence`] naming what does not hold.
    pub fn verify(&self, state: &AccountState) -> Result<[u8; 32], LaneTxError> {
        let ldf = &state.settlement.ldf;
        let work = &state.settlement.work_lane;
        match self {
            Self::LockEquivocation(e) => {
                let mut set = ldf.committee.clone();
                if set.get(&e.first.leader).is_none() {
                    if let Some(key) = work.key_of(&e.first.leader) {
                        let _ = set.insert(super::lanes::LaneMember {
                            id: e.first.leader,
                            weight: 1,
                            key: key.clone(),
                        });
                    }
                }
                e.verify(&set).map_err(|err| match err {
                    LockError::BadSignature => LaneTxError::Evidence("lock signature"),
                    LockError::UnknownLeader => LaneTxError::Evidence("unknown leader"),
                    _ => LaneTxError::Evidence("not two locks of one slot"),
                })
            }
            Self::LeafReuse(r) => {
                if r.first.message == r.second.message {
                    return Err(LaneTxError::Evidence("one message twice"));
                }
                if r.first.message.len() > MAX_EVIDENCE_MESSAGE_BYTES
                    || r.second.message.len() > MAX_EVIDENCE_MESSAGE_BYTES
                {
                    return Err(LaneTxError::Evidence("message too large"));
                }
                let key = work
                    .key_of(&r.member)
                    .ok_or(LaneTxError::Evidence("unknown member"))?;
                if key.lane() != Lane::B {
                    return Err(LaneTxError::Evidence("not a work-lane key"));
                }
                let leaf =
                    |m: &SignedLaneMessage| match key.verify(m.height, &m.message, &m.signature) {
                        Ok(Some(leaf)) => Ok(leaf),
                        _ => Err(LaneTxError::Evidence("leaf signature")),
                    };
                if leaf(&r.first)? != leaf(&r.second)? {
                    return Err(LaneTxError::Evidence("two different leaves"));
                }
                Ok(r.member)
            }
        }
    }
}

/// What a lane transaction reads from its transaction.
#[derive(Debug, Clone, Copy)]
pub struct LaneTxContext {
    /// The sender.
    pub sender: Address,
    /// The transaction amount.
    pub amount: u64,
    /// The epoch of the block.
    pub epoch: u64,
    /// The height of the block.
    pub height: u64,
}

/// The amount a lane transaction takes from the sender beyond its fee: the
/// bond of a registration, nothing otherwise.
#[must_use]
pub const fn bonded_amount(tx: &LaneTx, amount: u64) -> u64 {
    match tx {
        LaneTx::RegisterWork { .. } => amount,
        _ => 0,
    }
}

/// Apply a lane transaction. The caller has checked the sender can pay the
/// bond and the fee, takes the fee, and moves the nonce; this moves the bond
/// and writes the work-lane state.
///
/// # Errors
///
/// [`LaneTxError`] for a refused write; nothing is written then.
pub fn apply(
    state: &mut AccountState,
    ctx: &LaneTxContext,
    tx: &LaneTx,
) -> Result<(), LaneTxError> {
    let member = ctx.sender.0;
    if !matches!(tx, LaneTx::RegisterWork { .. }) && ctx.amount != 0 {
        return Err(LaneTxError::UnexpectedAmount);
    }
    match tx {
        LaneTx::RegisterWork {
            key,
            hcle_commitment,
        } => {
            let bond = u128::from(ctx.amount);
            if bond < MIN_WORK_BOND {
                return Err(LaneTxError::BondTooLow);
            }
            let work = &state.settlement.work_lane;
            if work.members.contains_key(&member) || work.exits.contains_key(&member) {
                return Err(LaneTxError::AlreadyMember);
            }
            let lane_a = state.settlement.ldf.lane_a.clone();
            state
                .settlement
                .work_lane
                .register(
                    member,
                    bond,
                    key.clone(),
                    *hcle_commitment,
                    ctx.epoch,
                    &lane_a,
                )
                .map_err(LaneTxError::Lane)?;
            let account = state.get_or_create(&ctx.sender);
            account.balance = account
                .balance
                .checked_sub(ctx.amount)
                .ok_or(LaneTxError::BondTooLow)?;
            Ok(())
        }
        LaneTx::RefreshWorkHcle { hcle_commitment } => {
            let m = state
                .settlement
                .work_lane
                .members
                .get_mut(&member)
                .ok_or(LaneTxError::NotMember)?;
            m.hcle_commitment = *hcle_commitment;
            Ok(())
        }
        LaneTx::ExitWork => {
            let work = &mut state.settlement.work_lane;
            let m = work.members.remove(&member).ok_or(LaneTxError::NotMember)?;
            work.exits.insert(
                member,
                WorkExit {
                    bond: m.bond,
                    key: m.key,
                    release_epoch: ctx.epoch.saturating_add(WORK_UNBOND_EPOCHS),
                },
            );
            Ok(())
        }
        LaneTx::WithdrawWork => {
            let work = &mut state.settlement.work_lane;
            let exit = work.exits.get(&member).ok_or(LaneTxError::ExitNotMatured)?;
            if ctx.epoch < exit.release_epoch {
                return Err(LaneTxError::ExitNotMatured);
            }
            let bond = u64::try_from(exit.bond).map_err(|_| LaneTxError::ExitNotMatured)?;
            work.exits.remove(&member);
            let account = state.get_or_create(&ctx.sender);
            account.balance = account.balance.saturating_add(bond);
            Ok(())
        }
        LaneTx::SubmitEvidence(evidence) => {
            let digest = evidence.digest();
            if state.settlement.work_lane.used_evidence.contains(&digest) {
                return Err(LaneTxError::EvidenceReplay);
            }
            let offender = evidence.verify(state)?;
            let work = &mut state.settlement.work_lane;
            let bond = match work.members.remove(&offender) {
                Some(m) => m.bond,
                None => work
                    .exits
                    .remove(&offender)
                    .map(|e| e.bond)
                    .ok_or(LaneTxError::Evidence("offender holds no bond"))?,
            };
            work.used_evidence.insert(digest);
            work.slashes.push(WorkSlash {
                member: offender,
                amount: bond,
                evidence: digest,
                recorded_height: ctx.height,
                execute_epoch: ctx.epoch.saturating_add(SLASH_EXECUTION_DELAY_EPOCHS),
            });
            Ok(())
        }
    }
}

/// Lane A as the active validator set gives it: every active, unslashed,
/// unjailed validator with stake and a lane A key, weighted by stake. A
/// validator whose account or key sits in the work lane is left out, so the
/// lanes stay disjoint.
#[must_use]
pub fn derived_lane_a(state: &AccountState) -> super::lanes::LaneSet {
    let work = &state.settlement.work_lane;
    let mut set = super::lanes::LaneSet::new(Lane::A);
    for (address, v) in &state.validators {
        if !v.active || v.slashed || v.jailed || v.stake == 0 {
            continue;
        }
        let Ok(key) = LaneKey::from_bytes(&v.lane_key) else {
            continue;
        };
        if key.lane() != Lane::A || work.key_of(&address.0).is_some() {
            continue;
        }
        let digest = key.digest();
        if work.members.values().any(|m| m.key.digest() == digest) {
            continue;
        }
        let _ = set.insert(super::lanes::LaneMember {
            id: address.0,
            weight: u128::from(v.stake),
            key,
        });
    }
    set
}

/// The sets the block at `height` commits when it is the last checkpoint of
/// its epoch, read from the state the block applies on.
#[must_use]
pub fn prospective_sets(
    state: &AccountState,
    chain_id: u64,
    height: u64,
) -> Option<super::PendingSets> {
    use super::lock::LaneFlags;
    if !LaneFlags::positional(height, chain_id).has(LaneFlags::EPOCH_LAST) {
        return None;
    }
    state.settlement.ldf.prospective_sets(
        derived_lane_a(state),
        &state.settlement.work_lane,
        chain_id,
        height,
    )
}

/// Destroy the slashed bonds whose delay has passed and whose evidence
/// height is LDF-final (or every one, on a chain without lane B locks).
/// Runs at an epoch boundary inside the block transition.
pub fn execute_matured_slashes(state: &mut AccountState, epoch: u64) {
    let final_height = state.settlement.ldf.final_height;
    let locks_active = state.settlement.ldf.locks_active();
    let work: &mut WorkLaneState = &mut state.settlement.work_lane;
    let (due, keep): (Vec<WorkSlash>, Vec<WorkSlash>) = std::mem::take(&mut work.slashes)
        .into_iter()
        .partition(|s| {
            epoch >= s.execute_epoch && (!locks_active || final_height >= s.recorded_height)
        });
    work.slashes = keep;
    let destroyed: u128 = due.iter().map(|s| s.amount).sum();
    if destroyed > 0 {
        state.record_destroyed(destroyed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::lanes::{committee_set, select_committee, WorkHcleChain};
    use crate::consensus::ldf::sig::LaneSigner;
    use budlum_bpqs::lms::LmsHeight;

    fn funded(state: &mut AccountState, who: Address, amount: u64) {
        state.get_or_create(&who).balance = amount;
    }

    fn register(state: &mut AccountState, who: Address, seed: u8) -> (LaneSigner, WorkHcleChain) {
        let signer = LaneSigner::lms(LmsHeight::H5, [seed; 32], [seed; 16]);
        let chain = WorkHcleChain::new(who.0, [seed; 32], 4);
        funded(state, who, 50_000);
        apply(
            state,
            &LaneTxContext {
                sender: who,
                amount: 20_000,
                epoch: 0,
                height: 1,
            },
            &LaneTx::RegisterWork {
                key: signer.key(),
                hcle_commitment: chain.commitment(),
            },
        )
        .unwrap();
        (signer, chain)
    }

    fn ctx(who: Address, epoch: u64) -> LaneTxContext {
        LaneTxContext {
            sender: who,
            amount: 0,
            epoch,
            height: 10,
        }
    }

    #[test]
    fn a_member_registers_with_a_bond_and_leaves_after_the_unbonding_window() {
        let mut state = AccountState::new();
        let who = Address([3; 32]);
        register(&mut state, who, 3);
        assert_eq!(state.get_balance(&who), 30_000);
        assert_eq!(state.settlement.work_lane.members[&who.0].bond, 20_000);
        // A second registration is refused.
        assert_eq!(
            apply(
                &mut state,
                &LaneTxContext {
                    amount: 20_000,
                    ..ctx(who, 0)
                },
                &LaneTx::RegisterWork {
                    key: LaneSigner::lms(LmsHeight::H5, [4; 32], [4; 16]).key(),
                    hcle_commitment: [0; 32],
                },
            ),
            Err(LaneTxError::AlreadyMember)
        );
        apply(&mut state, &ctx(who, 1), &LaneTx::ExitWork).unwrap();
        assert!(!state.settlement.work_lane.members.contains_key(&who.0));
        assert_eq!(
            apply(&mut state, &ctx(who, 2), &LaneTx::WithdrawWork),
            Err(LaneTxError::ExitNotMatured)
        );
        apply(
            &mut state,
            &ctx(who, 1 + WORK_UNBOND_EPOCHS),
            &LaneTx::WithdrawWork,
        )
        .unwrap();
        assert_eq!(state.get_balance(&who), 50_000);
        assert_eq!(
            apply(
                &mut state,
                &ctx(who, 1 + WORK_UNBOND_EPOCHS),
                &LaneTx::WithdrawWork
            ),
            Err(LaneTxError::ExitNotMatured)
        );
    }

    #[test]
    fn a_bond_below_the_floor_is_refused() {
        let mut state = AccountState::new();
        let who = Address([5; 32]);
        funded(&mut state, who, 50_000);
        assert_eq!(
            apply(
                &mut state,
                &LaneTxContext {
                    amount: 10,
                    ..ctx(who, 0)
                },
                &LaneTx::RegisterWork {
                    key: LaneSigner::lms(LmsHeight::H5, [5; 32], [5; 16]).key(),
                    hcle_commitment: [0; 32],
                },
            ),
            Err(LaneTxError::BondTooLow)
        );
    }

    #[test]
    fn a_lock_equivocation_slashes_the_leader_once_and_the_bond_burns_after_the_delay() {
        let mut state = AccountState::new();
        let mut keys = Vec::new();
        for i in 1..=4u8 {
            keys.push((Address([i; 32]), register(&mut state, Address([i; 32]), i)));
        }
        let params = crate::consensus::ldf::params::LdfParams::for_chain(45_262);
        let lane_b = state.settlement.work_lane.lane_set();
        let seats = select_committee(&lane_b, &[1; 32], 0, &params);
        state.settlement.ldf.committee = committee_set(&lane_b, &seats);
        state.settlement.ldf.committee_seats = seats;

        let (who, (signer, chain)) = &mut keys[0];
        let head = state.settlement.work_lane.members[&who.0].hcle_commitment;
        let reveal = chain.reveal_for(&head).unwrap();
        let mut one = state
            .settlement
            .ldf
            .unsigned_lock(45_262, 7, [1; 32], 0, who.0, reveal);
        one.signature = signer.sign(7, &one.message()).unwrap();
        let mut two = state
            .settlement
            .ldf
            .unsigned_lock(45_262, 7, [2; 32], 0, who.0, reveal);
        two.signature = signer.sign(7, &two.message()).unwrap();
        let evidence =
            LaneTx::SubmitEvidence(Box::new(LaneEvidence::LockEquivocation(LockEquivocation {
                first: one.clone(),
                second: two.clone(),
            })));
        let reporter = Address([9; 32]);
        let burned_before = state.burned_total;
        apply(&mut state, &ctx(reporter, 3), &evidence).unwrap();
        assert!(!state.settlement.work_lane.members.contains_key(&who.0));
        assert_eq!(state.settlement.work_lane.slashes.len(), 1);
        // The same offence, halves swapped, is a replay.
        let swapped =
            LaneTx::SubmitEvidence(Box::new(LaneEvidence::LockEquivocation(LockEquivocation {
                first: two,
                second: one,
            })));
        assert_eq!(
            apply(&mut state, &ctx(reporter, 3), &swapped),
            Err(LaneTxError::EvidenceReplay)
        );
        // Not before the delay and the evidence height is final.
        execute_matured_slashes(&mut state, 3);
        assert_eq!(state.settlement.work_lane.slashes.len(), 1);
        state.settlement.ldf.final_height = 10;
        execute_matured_slashes(&mut state, 3 + SLASH_EXECUTION_DELAY_EPOCHS);
        assert!(state.settlement.work_lane.slashes.is_empty());
        assert_eq!(state.burned_total, burned_before + 20_000);
    }

    #[test]
    fn one_leaf_over_two_messages_is_slashable_and_two_leaves_are_not() {
        let mut state = AccountState::new();
        let who = Address([6; 32]);
        let (mut fresh, _) = register(&mut state, who, 6);
        // A second signer from the same seed starts at leaf 0 again: the
        // reuse an operator makes by restoring a stale counter.
        let mut stale = LaneSigner::lms(LmsHeight::H5, [6; 32], [6; 16]);
        let a = SignedLaneMessage {
            height: 1,
            message: b"one".to_vec(),
            signature: fresh.sign(1, b"one").unwrap(),
        };
        let b = SignedLaneMessage {
            height: 1,
            message: b"two".to_vec(),
            signature: stale.sign(1, b"two").unwrap(),
        };
        let c = SignedLaneMessage {
            height: 2,
            message: b"three".to_vec(),
            signature: fresh.sign(2, b"three").unwrap(),
        };
        let honest = LaneEvidence::LeafReuse(LeafReuse {
            member: who.0,
            first: a.clone(),
            second: c,
        });
        assert_eq!(
            honest.verify(&state),
            Err(LaneTxError::Evidence("two different leaves"))
        );
        let reuse = LaneEvidence::LeafReuse(LeafReuse {
            member: who.0,
            first: a,
            second: b,
        });
        assert_eq!(reuse.verify(&state), Ok(who.0));
        apply(
            &mut state,
            &ctx(Address([1; 32]), 0),
            &LaneTx::SubmitEvidence(Box::new(reuse)),
        )
        .unwrap();
        assert!(!state.settlement.work_lane.members.contains_key(&who.0));
    }
}
