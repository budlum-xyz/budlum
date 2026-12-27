//! The lane transactions.
//!
//! Joining and leaving the work lane (lane B, the `WORK_VALIDATOR` role),
//! renewing a member's SHA-256 HCLE chain, the era handover of a validator's
//! lane A key (BUDL-2: the next era's key is registered before the current
//! tree runs out, and the lane A set takes it at the first epoch boundary its
//! era covers), and the lane evidence door: a lock
//! equivocation (two locks by one leader for one height and round), an LMS
//! leaf reuse (one leaf over two messages) and two conflicting LDF
//! certificates for one checkpoint height are slashable. Conflicting
//! certificates are double-sign evidence on both lanes at once: every lane B
//! member who signed both loses its work bond and every lane A validator who
//! signed both loses its stake. A lane A double proposal is the existing
//! block-header double-sign evidence.
//!
//! Every write here runs inside a block, in the `(state, block) -> state`
//! transition. A slashed bond leaves the member at once and is destroyed only
//! after `SLASH_EXECUTION_DELAY_EPOCHS` and once the checkpoint that carried
//! the evidence is LDF-final; until then it stays visible in the work-lane
//! state.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::certificate::LdfCertificate;
use super::lane_era::LATE_HANDOVER_SLOTS;
use super::lanes::{LaneError, LaneSet, WorkLaneState, WorkSlash, MAX_WORK_ERAS_AHEAD};
use super::lock::{LockEquivocation, LockError};
use super::sig::{Lane, LaneKey};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;

/// Epochs a slashed work bond waits before it is destroyed.
pub(crate) const SLASH_EXECUTION_DELAY_EPOCHS: u64 =
    crate::consensus::universal_finality::SLASH_EXECUTION_DELAY_EPOCHS;

/// A lane transaction. The sender is the member: its account address bytes
/// are its lane member id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaneTx {
    /// Join the work lane. The transaction amount is the bond, at least
    /// the chain's [`super::lanes::work_bond_floor`]; `key` is the member's LMS key and
    /// `hcle_commitment` the head of its HCLE chain.
    RegisterWork {
        key: LaneKey,
        hcle_commitment: [u8; 32],
    },
    /// Replace the member's HCLE chain head with the head of a fresh chain,
    /// from the next epoch on.
    RefreshWorkHcle { hcle_commitment: [u8; 32] },
    /// Leave the work lane: the member leads no further block lock. A
    /// committee seat it still holds attests until the lanes hand over, and
    /// the bond answers for it: it returns after the registry's unbonding
    /// window, the same one lane A stake waits.
    ExitWork,
    /// Withdraw a matured work-lane exit.
    WithdrawWork,
    /// Lane evidence: a slashable offence of a work-lane member.
    SubmitEvidence(Box<LaneEvidence>),
    /// The era handover of the sender's lane A key. The sender is a
    /// validator; `next_key` is its BUDL-2 key for an era that starts after
    /// the current chain epoch and no later than the current key's era end,
    /// on the same row and window. The lane A set takes it at the first epoch
    /// boundary its era covers (`derived_lane_a_at`), and the validator
    /// record takes it once the era has begun ([`promote_lane_handovers`]).
    /// `next_standby`, an LMS key, replaces the member's standby with it.
    HandoverLaneA {
        next_key: LaneKey,
        next_standby: Option<LaneKey>,
    },
    /// The next era of the sender's work-lane key. `next_key` is its LMS key
    /// for the era that starts where the last registered one ends (LMS eras
    /// never overlap), up to [`MAX_WORK_ERAS_AHEAD`] eras ahead; an era that
    /// has not begun can be registered again, which drops the ones after it. A
    /// member that was away when its last era ended starts a new one at most
    /// [`LATE_HANDOVER_SLOTS`] ahead. The committee holds the key beside the
    /// current one from the first epoch boundary after the registration, and
    /// the member signs with it from its first slot
    /// ([`super::lanes::LaneMember::live_key`]). `next_standby`, a BUDL-2 key,
    /// replaces the member's standby with it.
    HandoverLaneB {
        next_key: LaneKey,
        next_standby: Option<LaneKey>,
    },
    /// Register or replace the sender's standby key, the key of the other
    /// hash family its lane signs with once its primary scheme is disabled:
    /// an LMS key for a validator (lane A), a BUDL-2 key for a work-lane
    /// member (lane B). A member registers a new one within the first epoch
    /// after a switch.
    SetStandby { key: LaneKey },
    /// The next entries of the heir's ledger, proved against a finalized
    /// state root the heir's light client holds (`BUDLUM.md`, "Finality").
    /// Anyone may relay it; it needs no fee and carries no amount.
    HeirSync(Box<super::succession::HeirSync>),
    /// The next finalized header of the heir's beacon chain, verified by the
    /// chain's own light client ([`super::heir_client`]). Anyone may relay
    /// it; it needs no fee and carries no amount.
    HeirHeader(Box<super::heir_client::HeirHeader>),
}

/// A slashable offence of a work-lane member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaneEvidence {
    /// Two locks by one leader for one height and round over different
    /// proposals.
    LockEquivocation(LockEquivocation),
    /// One LMS leaf used over two different messages.
    LeafReuse(LeafReuse),
    /// Two LDF certificates of one chain and height over different subjects.
    ConflictingCertificates(ConflictingCertificates),
}

/// Two LDF certificates of one chain and one checkpoint height whose
/// subjects differ. Only the signers who appear in both, with a signature
/// that verifies in both, are slashed; neither certificate needs a quorum,
/// so a submitter trims both to the double signers it names. The evidence is
/// remembered by its subject pair and that signer list: a large group is
/// convicted over several submissions, and a submission whose signers were
/// all slashed already is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictingCertificates {
    /// The first certificate.
    pub first: LdfCertificate,
    /// The second certificate.
    pub second: LdfCertificate,
}

/// The most attestations one conflicting-certificate half may carry, per
/// lane.
const MAX_EVIDENCE_ATTESTATIONS: usize = crate::consensus::MAX_BLOCK_LDF_ATTESTATIONS;

/// This type is exposed for callers of `LaneEvidence::verify`, which returns it.
///
/// A member a verified piece of evidence convicts, with its lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Offender {
    /// The lane the member signed on.
    pub lane: Lane,
    /// The member id: a work-lane member, or a validator address.
    pub member: [u8; 32],
}

/// One signed message of a lane member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLaneMessage {
    /// The height the signature names.
    pub height: u64,
    /// The signed message.
    pub message: Vec<u8>,
    /// The lane signature (LMS or BUDL-2).
    pub signature: Vec<u8>,
}

/// Two messages signed by one lane member with one leaf of one of its lane
/// keys (primary, standby or next-era, on either lane).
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
const MAX_EVIDENCE_MESSAGE_BYTES: usize = 4_096;

/// This type is exposed for callers of `apply`, `verify`, which name it in their signatures.
///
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
    /// The member still holds a committee seat: the lane cannot spare it until
    /// another member joins, and its bond answers for what it signs there.
    StillSeated,
    /// The member's balance cannot take the returned bond.
    BalanceOverflow,
    /// A lane write was refused.
    Lane(LaneError),
    /// The evidence did not verify.
    Evidence(&'static str),
    /// The evidence was already used.
    EvidenceReplay,
    /// The era handover was refused.
    Handover(&'static str),
    /// The work-lane key was refused.
    WorkKey(&'static str),
    /// The standby key was refused.
    Standby(&'static str),
    /// The heir sync was refused.
    Heir(super::succession::SuccessionError),
    /// The heir header was refused.
    HeirHeader(super::heir_client::HeirHeaderError),
}

impl std::fmt::Display for LaneTxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("lane transaction refused: ")?;
        match self {
            Self::BondTooLow => f.write_str("the bond is below the lane's floor"),
            Self::AlreadyMember => {
                f.write_str("the account is a work-lane member or its exit is pending")
            }
            Self::NotMember => f.write_str("the account is no work-lane member"),
            Self::ExitNotMatured => f.write_str(
                "the account has no exit whose waiting time is over (`bud work status` names \
                 the epoch)",
            ),
            Self::StillSeated => f.write_str(
                "the member still holds a committee seat: the lane cannot spare it until \
                 another member joins",
            ),
            other => write!(f, "{other:?}"),
        }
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
            Self::ConflictingCertificates(c) => {
                let one = c.first.subject.digest();
                let two = c.second.subject.digest();
                let (a, b) = if one <= two { (one, two) } else { (two, one) };
                let mut signers: Vec<(Lane, [u8; 32])> = c.first.double_signers(&c.second);
                signers.sort_unstable();
                let mut named = Vec::with_capacity(signers.len() * 33);
                for (lane, member) in signers {
                    named.push(lane.tag());
                    named.extend_from_slice(&member);
                }
                hash_fields_bytes(&[b"BDLM_LANE_EVIDENCE_CERT_V1", &a, &b, &named])
            }
        }
    }

    /// The chain the offence was committed on, which is the only one whose
    /// bond answers for it: a leader that runs one key on a test network and
    /// here locked nothing twice here. A leaf used twice names no chain, for
    /// the key it opens is the same one everywhere.
    const fn chain(&self) -> Option<u64> {
        match self {
            Self::LockEquivocation(e) => Some(e.first.chain_id),
            Self::ConflictingCertificates(c) => Some(c.first.subject.chain_id),
            Self::LeafReuse(_) => None,
        }
    }

    /// Verify the evidence and return the offenders.
    ///
    /// Each kind is checked against every key the member signs or signed with
    /// on its lane (`lane_keys`): the current, the coming and the standby
    /// ones, those the seated sets hold, and the ones it gave up within the
    /// evidence window. The two halves of a lock equivocation or of a
    /// certificate conflict may stand under two of them; a leaf reuse is two
    /// messages under one leaf of one key. Conflicting certificates convict
    /// every signer present in both with a signature that verifies in both.
    ///
    /// # Errors
    ///
    /// [`LaneTxError::Evidence`] naming what does not hold.
    pub fn verify(&self, state: &AccountState) -> Result<Vec<Offender>, LaneTxError> {
        match self {
            Self::ConflictingCertificates(c) => verify_conflicting(state, c),
            Self::LockEquivocation(e) => e
                .verify(&lane_keys(state, Lane::B, &e.first.leader))
                .map(|member| {
                    vec![Offender {
                        lane: Lane::B,
                        member,
                    }]
                })
                .map_err(|err| match err {
                    LockError::BadSignature => LaneTxError::Evidence("lock signature"),
                    LockError::UnknownLeader => LaneTxError::Evidence("unknown leader"),
                    _ => LaneTxError::Evidence("not two locks of one slot"),
                }),
            Self::LeafReuse(r) => {
                if r.first.message == r.second.message {
                    return Err(LaneTxError::Evidence("one message twice"));
                }
                if r.first.message.len() > MAX_EVIDENCE_MESSAGE_BYTES
                    || r.second.message.len() > MAX_EVIDENCE_MESSAGE_BYTES
                {
                    return Err(LaneTxError::Evidence("message too large"));
                }
                let keys: Vec<(Lane, LaneKey)> = lanes_of(state, &r.member)
                    .into_iter()
                    .flat_map(|lane| {
                        let keys = lane_keys(state, lane, &r.member);
                        keys.into_iter().map(move |key| (lane, key))
                    })
                    .collect();
                if keys.is_empty() {
                    return Err(LaneTxError::Evidence("unknown member"));
                }
                let mut signed = false;
                for (lane, key) in &keys {
                    let leaf =
                        |m: &SignedLaneMessage| key.verify_any_slot(&m.message, &m.signature);
                    match (leaf(&r.first), leaf(&r.second)) {
                        (Ok(first), Ok(second)) if first == second => {
                            return Ok(vec![Offender {
                                lane: *lane,
                                member: r.member,
                            }]);
                        }
                        (Ok(_), Ok(_)) => signed = true,
                        _ => {}
                    }
                }
                if signed {
                    return Err(LaneTxError::Evidence("two different leaves"));
                }
                Err(LaneTxError::Evidence("leaf signature"))
            }
        }
    }

    /// Verify the evidence and return the offenders when at least one of them
    /// still has a bond to lose. This is the whole of what a block asks of it
    /// beside its use, so a node that holds evidence can tell when no block
    /// will take it any more.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::verify`], and [`LaneTxError::Evidence`] when
    /// every offender was slashed already or has withdrawn.
    pub fn bonded_offenders(&self, state: &AccountState) -> Result<Vec<Offender>, LaneTxError> {
        let offenders = self.verify(state)?;
        let work = &state.settlement.work_lane;
        let bonded = |o: &Offender| match o.lane {
            Lane::B => work.members.contains_key(&o.member) || work.exits.contains_key(&o.member),
            Lane::A => state
                .validators
                .get(&Address(o.member))
                .is_some_and(|v| !v.slashed),
        };
        if offenders.iter().any(bonded) {
            Ok(offenders)
        } else {
            Err(LaneTxError::Evidence("offender holds no bond"))
        }
    }
}

/// The lanes `member` answers for: the work lane while it holds a membership
/// or a seat there, and lane A while it holds a seat there, has a validator row
/// or belongs to no work lane. A member that changed lanes answers for both:
/// its stake, bonded or on its way out, for what it signed as a validator.
fn lanes_of(state: &AccountState, member: &[u8; 32]) -> Vec<Lane> {
    let work = &state.settlement.work_lane;
    let seated = |lane| seated_sets(state, lane).any(|set| set.get(member).is_some());
    let mut lanes = Vec::new();
    if work.members.contains_key(member) || work.exits.contains_key(member) || seated(Lane::B) {
        lanes.push(Lane::B);
    }
    if lanes.is_empty() || seated(Lane::A) || state.validators.contains_key(&Address(*member)) {
        lanes.push(Lane::A);
    }
    lanes
}

/// The sets of `lane` the chain has seated or committed: the one that signs,
/// the one that takes over from it, and the one it replaced while a checkpoint
/// of that set is open.
fn seated_sets(state: &AccountState, lane: Lane) -> impl Iterator<Item = &LaneSet> {
    let ldf = &state.settlement.ldf;
    let pending = ldf.pending_sets.as_ref();
    let retired = ldf.retired_sets.as_ref();
    let (seated, next, left) = match lane {
        Lane::A => (
            &ldf.lane_a,
            pending.map(|sets| &sets.lane_a),
            retired.map(|sets| &sets.lane_a),
        ),
        Lane::B => (
            &ldf.committee,
            pending.map(|sets| &sets.committee),
            retired.map(|sets| &sets.committee),
        ),
    };
    std::iter::once(seated).chain(next).chain(left)
}

/// Every key `member` signs or signed with on `lane` while its bond answers for
/// them: those the seated sets hold, those its account registered, and those
/// it gave up within the evidence window. A key whose scheme is disabled is
/// left out: once a family is broken, anybody can write both halves of an
/// offence under its keys.
pub(crate) fn lane_keys(state: &AccountState, lane: Lane, member: &[u8; 32]) -> Vec<LaneKey> {
    let seated = seated_sets(state, lane)
        .filter_map(|set| set.get(member))
        .flat_map(|m| m.keys().cloned());
    let dead = &state.settlement.ldf.dead_lane_schemes;
    let mut distinct: Vec<LaneKey> = Vec::new();
    for key in seated.chain(keys_on_record(state, lane, member)) {
        if !dead.contains(&key.scheme_id().0) && !distinct.contains(&key) {
            distinct.push(key);
        }
    }
    distinct
}

/// The keys the account of `member` has on record for `lane`, apart from any
/// seat: those it registered, and those it gave up within the evidence window.
fn keys_on_record(state: &AccountState, lane: Lane, member: &[u8; 32]) -> Vec<LaneKey> {
    let ldf = &state.settlement.ldf;
    let work = &state.settlement.work_lane;
    let mut keys: Vec<LaneKey> = Vec::new();
    match lane {
        Lane::B => {
            if let Some(m) = work.members.get(member) {
                keys.push(m.key.clone());
                keys.extend(m.standby.clone());
            }
            for era in work.next_keys.get(member).into_iter().flatten() {
                keys.push(era.key.clone());
                keys.extend(era.standby.clone());
            }
            keys.extend(work.exits.get(member).map(|e| e.key.clone()));
        }
        Lane::A => {
            keys.extend(
                state
                    .validators
                    .get(&Address(*member))
                    .and_then(|v| LaneKey::from_bytes(&v.lane_key).ok()),
            );
            for map in [
                &ldf.lane_a_next,
                &ldf.lane_a_standby,
                &ldf.lane_a_next_standby,
            ] {
                keys.extend(map.get(member).cloned());
            }
        }
    }
    keys.extend(
        ldf.past_keys
            .get(member)
            .into_iter()
            .flatten()
            .filter(|past| past.lane == lane)
            .map(|past| past.key.clone()),
    );
    keys
}

fn verify_conflicting(
    state: &AccountState,
    c: &ConflictingCertificates,
) -> Result<Vec<Offender>, LaneTxError> {
    let (a, b) = (&c.first.subject, &c.second.subject);
    if a.chain_id != b.chain_id || a.height != b.height {
        return Err(LaneTxError::Evidence("not one checkpoint"));
    }
    if a == b {
        return Err(LaneTxError::Evidence("one subject twice"));
    }
    for cert in [&c.first, &c.second] {
        if cert.lane_a.len() > MAX_EVIDENCE_ATTESTATIONS
            || cert.lane_b.len() > MAX_EVIDENCE_ATTESTATIONS
        {
            return Err(LaneTxError::Evidence("certificate too large"));
        }
    }
    let signature = |cert: &LdfCertificate, lane: Lane, member: &[u8; 32]| {
        let list = match lane {
            Lane::A => &cert.lane_a,
            Lane::B => &cert.lane_b,
        };
        list.iter()
            .find(|att| att.member == *member)
            .map(|att| att.signature.clone())
    };
    let mut offenders = std::collections::BTreeSet::new();
    for (lane, member) in c.first.double_signers(&c.second) {
        let keys = lane_keys(state, lane, &member);
        let signed = |cert: &LdfCertificate| {
            let message = cert.subject.message(lane);
            signature(cert, lane, &member).is_some_and(|sig| {
                keys.iter()
                    .any(|key| key.verify(cert.subject.height, &message, &sig).is_ok())
            })
        };
        if signed(&c.first) && signed(&c.second) {
            offenders.insert(Offender { lane, member });
        }
    }
    if offenders.is_empty() {
        return Err(LaneTxError::Evidence("no signer verified in both"));
    }
    Ok(offenders.into_iter().collect())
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
    /// The chain id the transaction is signed for.
    pub chain_id: u64,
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
            if bond < super::lanes::work_bond_floor(ctx.chain_id) {
                return Err(LaneTxError::BondTooLow);
            }
            let work = &state.settlement.work_lane;
            // A member that lost its bond keeps its seat until the lanes
            // rotate. Taken back before that, it would answer with the new
            // bond for what the old one was burned for.
            if work.members.contains_key(&member)
                || work.exits.contains_key(&member)
                || seated_sets(state, Lane::B).any(|set| set.get(&member).is_some())
            {
                return Err(LaneTxError::AlreadyMember);
            }
            // The bond is checked before anything is written, so a sender
            // who cannot pay it leaves no member behind.
            if state.get_balance(&ctx.sender) < ctx.amount {
                return Err(LaneTxError::BondTooLow);
            }
            check_work_key(state, ctx, key)?;
            if key_held_by_another(state, &member, key) {
                return Err(LaneTxError::WorkKey("another member holds the key"));
            }
            if !key
                .chain_epoch(ctx.height)
                .is_some_and(|slot| key.covers_slot(slot))
            {
                return Err(LaneTxError::WorkKey(
                    "the key's era does not cover the current slot",
                ));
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
                    // Epoch 0 marks a genesis member.
                    ctx.epoch.max(1),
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
        LaneTx::RefreshWorkHcle { hcle_commitment } => state
            .settlement
            .work_lane
            .refresh_hcle(&member, *hcle_commitment, ctx.epoch)
            .map_err(|_| LaneTxError::NotMember),
        LaneTx::ExitWork => {
            let release_epoch = evidence_until(state, ctx.epoch);
            // The exit keeps the current key. The member signs from its seat
            // until the lanes rotate, and with the other keys the seat holds.
            // A seat that ended before the exit may have signed with the
            // standby key, which the exit does not carry.
            let work = &state.settlement.work_lane;
            let standby = work.members.get(&member).and_then(|m| m.standby.clone());
            let given_up: Vec<LaneKey> = seated_sets(state, Lane::B)
                .filter_map(|set| set.get(&member))
                .flat_map(|m| m.keys().cloned())
                .chain(standby)
                .collect();
            if !state.settlement.work_lane.exit(&member, release_epoch) {
                return Err(LaneTxError::NotMember);
            }
            for key in given_up {
                state
                    .settlement
                    .ldf
                    .keep_past_key(member, Lane::B, key, release_epoch);
            }
            drop_lane_b_votes(state, &ctx.sender);
            Ok(())
        }
        LaneTx::WithdrawWork => {
            let work = &state.settlement.work_lane;
            let exit = work.exits.get(&member).ok_or(LaneTxError::ExitNotMatured)?;
            if ctx.epoch < exit.release_epoch {
                return Err(LaneTxError::ExitNotMatured);
            }
            if seated_sets(state, Lane::B).any(|set| set.get(&member).is_some()) {
                return Err(LaneTxError::StillSeated);
            }
            let bond = u64::try_from(exit.bond).map_err(|_| LaneTxError::ExitNotMatured)?;
            // The credit is computed before the exit row goes: a balance that
            // cannot take the bond keeps the exit instead of losing it.
            let credited = state
                .get_balance(&ctx.sender)
                .checked_add(bond)
                .ok_or(LaneTxError::BalanceOverflow)?;
            state.settlement.work_lane.end_membership(&member);
            state.settlement.ldf.forget_past_keys(&member, Lane::B);
            state.get_or_create(&ctx.sender).balance = credited;
            Ok(())
        }
        LaneTx::HandoverLaneA {
            next_key,
            next_standby,
        } => {
            promote_lane_a_handovers(state, ctx.height, ctx.epoch);
            check_handover(state, ctx, next_key)?;
            if let Some(standby) = next_standby {
                check_standby(state, ctx, Lane::A, standby, next_key.era_start())?;
            }
            let replaced = state.settlement.ldf.lane_a_next.get(&member).cloned();
            keep_seated_key(state, ctx, Lane::A, replaced, next_key)
                .map_err(LaneTxError::Handover)?;
            let ldf = &mut state.settlement.ldf;
            ldf.lane_a_next.insert(member, next_key.clone());
            match next_standby {
                Some(standby) => ldf.lane_a_next_standby.insert(member, standby.clone()),
                None => ldf.lane_a_next_standby.remove(&member),
            };
            Ok(())
        }
        LaneTx::HandoverLaneB {
            next_key,
            next_standby,
        } => {
            let place = check_handover_b(state, ctx, next_key)?;
            if let Some(standby) = next_standby {
                check_standby(state, ctx, Lane::B, standby, next_key.era_start())?;
            }
            let replaced = state
                .settlement
                .work_lane
                .next_keys
                .get(&member)
                .and_then(|eras| eras.get(place))
                .map(|era| era.key.clone());
            keep_seated_key(state, ctx, Lane::B, replaced, next_key)
                .map_err(LaneTxError::Handover)?;
            let eras = state
                .settlement
                .work_lane
                .next_keys
                .entry(member)
                .or_default();
            eras.truncate(place);
            eras.push(super::lanes::WorkHandover {
                key: next_key.clone(),
                standby: next_standby.clone(),
            });
            Ok(())
        }
        LaneTx::HeirSync(sync) => {
            // A mark is as good as the client that proved it: with that
            // client out of trust the chain takes nothing more from it.
            if matches!(sync.proof, super::succession::HeirProof::Held)
                && !heir_is_eligible(state, ctx.chain_id)
            {
                return Err(LaneTxError::Heir(
                    super::succession::SuccessionError::Proof("the heir is not eligible".into()),
                ));
            }
            let heir_root = eligible_heir_root(state, ctx.chain_id, &sync.root_ref);
            let settlement = &mut state.settlement;
            settlement
                .ldf
                .apply_heir_sync(sync, ctx.chain_id, heir_root, &mut settlement.work_lane)
                .map_err(LaneTxError::Heir)?;
            Ok(())
        }
        LaneTx::HeirHeader(header) => {
            use super::heir_client::HeirHeaderError;
            if !heir_is_eligible(state, ctx.chain_id) {
                return Err(LaneTxError::HeirHeader(HeirHeaderError::NoCheckpoint));
            }
            let checkpoint = super::heir::heir_for_chain(ctx.chain_id)
                .and_then(|heir| heir.checkpoint)
                .and_then(|checkpoint| checkpoint.pin().ok())
                .ok_or(LaneTxError::HeirHeader(HeirHeaderError::NoCheckpoint))?;
            state
                .settlement
                .ldf
                .succession
                .client
                .apply(&checkpoint, header)
                .map_err(LaneTxError::HeirHeader)?;
            Ok(())
        }
        LaneTx::SetStandby { key } => {
            let lane = if state.settlement.work_lane.members.contains_key(&member) {
                Lane::B
            } else {
                Lane::A
            };
            let slot = lane_slot(state, ctx, lane)?;
            check_standby(state, ctx, lane, key, slot)?;
            let replaced = match lane {
                Lane::A => state.settlement.ldf.lane_a_standby.get(&member).cloned(),
                Lane::B => state
                    .settlement
                    .work_lane
                    .members
                    .get(&member)
                    .and_then(|m| m.standby.clone()),
            };
            keep_seated_key(state, ctx, lane, replaced, key).map_err(LaneTxError::Standby)?;
            match lane {
                Lane::A => {
                    state
                        .settlement
                        .ldf
                        .lane_a_standby
                        .insert(member, key.clone());
                }
                Lane::B => {
                    if let Some(m) = state.settlement.work_lane.members.get_mut(&member) {
                        m.standby = Some(key.clone());
                    }
                }
            }
            Ok(())
        }
        LaneTx::SubmitEvidence(evidence) => {
            let digest = evidence.digest();
            if state.settlement.work_lane.used_evidence.contains(&digest) {
                return Err(LaneTxError::EvidenceReplay);
            }
            let offenders = evidence.bonded_offenders(state)?;
            if evidence.chain().is_some_and(|chain| chain != ctx.chain_id) {
                return Err(LaneTxError::Evidence("another chain"));
            }
            let lane_a_ratio = state
                .registry
                .params()
                .slash_ratio(crate::registry::permissionless::SlashingCondition::DoubleSign);
            for offender in &offenders {
                match offender.lane {
                    Lane::B => {
                        let settlement = &mut state.settlement;
                        let work = &mut settlement.work_lane;
                        let Some(bond) = work.end_membership(&offender.member) else {
                            continue;
                        };
                        settlement.ldf.forget_past_keys(&offender.member, Lane::B);
                        work.slashes.push(WorkSlash {
                            member: offender.member,
                            amount: bond,
                            evidence: digest,
                            recorded_height: ctx.height,
                            execute_epoch: ctx.epoch.saturating_add(SLASH_EXECUTION_DELAY_EPOCHS),
                        });
                        drop_lane_b_votes(state, &Address(offender.member));
                    }
                    Lane::A => {
                        let _ = state.slash_validator(
                            &Address(offender.member),
                            lane_a_ratio,
                            "conflicting LDF certificates",
                        );
                    }
                }
            }
            state.settlement.work_lane.used_evidence.insert(digest);
            Ok(())
        }
    }
}

/// Take a departing work-lane member's bond out of every open governance
/// tally. Lane B's eligible weight is the bonds of the current members
/// (`AccountState::governance_lane_totals`), so a vote cast with a bond that
/// has left the lane kept counting against a total it was no longer part
/// of: members that voted and then exited could carry lane B on their own.
/// Lane A trims a leaving validator's vote the same way.
fn drop_lane_b_votes(state: &mut AccountState, member: &Address) {
    for proposal in &mut state.governance.proposals {
        if proposal.status == crate::core::governance::ProposalStatus::Active {
            proposal.reduce_lane_b_vote_weight(member, u128::MAX);
        }
    }
}

/// Refuse a work-lane key that cannot sign, that the network does not take,
/// that another member holds, or that signed for a membership that ended.
///
/// The genesis ceremony always held its work members to these rules; the
/// transaction door checked the lane alone. An attestation names its member
/// beside the signature, not inside the signed message, so a member that
/// registered somebody else's public key was counted, with its own bond, by
/// every signature the real holder made: committee weight nobody behind it
/// could answer for. An exiting member's key counts as held too, because its
/// bond still answers for what that key signs. Once the membership is over the
/// chain no longer holds the leaves the key spent, so the key stays retired:
/// registered again it would start from leaf zero, and one leaf over two
/// messages gives an LMS key away.
fn check_work_key(
    state: &AccountState,
    ctx: &LaneTxContext,
    key: &LaneKey,
) -> Result<(), LaneTxError> {
    use LaneTxError::WorkKey as K;
    let LaneKey::Lms { public_key, .. } = key else {
        return Err(LaneTxError::Lane(LaneError::WrongLane));
    };
    if budlum_budl::lms::LmsPublicKey::from_bytes(public_key).is_err() {
        return Err(K("the key is not an LMS public key"));
    }
    if !super::work_key::key_names(key, &ctx.sender.0) {
        return Err(K(
            "the key's identifier does not name the sender and the era",
        ));
    }
    if crate::core::chain_config::Network::from_chain_id(ctx.chain_id)
        .is_some_and(|network| network.is_public_network())
        && !key.is_production()
    {
        return Err(K("a public network does not take a test-height key"));
    }
    if !state.scheme_registry.scheme_signs(key.scheme_id()) {
        return Err(K("the key's scheme does not sign"));
    }
    let work = &state.settlement.work_lane;
    let mut held = work
        .members
        .values()
        .map(|m| &m.key)
        .chain(work.exits.values().map(|e| &e.key));
    if held.any(|k| k.same_signer(key)) {
        return Err(K("another member holds the key"));
    }
    if work.key_is_retired(key) {
        return Err(K("the key signed for a membership that ended"));
    }
    Ok(())
}

/// The epoch until which evidence for something signed in `epoch` is taken:
/// the bond behind it can leave no earlier.
fn evidence_until(state: &AccountState, epoch: u64) -> u64 {
    epoch.saturating_add(state.registry.params().unbonding_epochs)
}

const TOO_MANY_KEYS: &str = "too many key changes within one evidence window";

/// Whether `member` may have signed on `lane` with `key`, which its account
/// has on record: a set of the lane holds it, or its era has begun at `height`.
///
/// A member keeps the keys of its last seat on record until it replaces them,
/// and nothing tells when that seat was. A set that seats it again under other
/// keys says nothing of it either: a work member that sat out an epoch between
/// two draws once lost the key of the first. So every key that could sign by
/// now counts, unless it is of a validator row that never had a seat to lose.
fn evidence_may_name(
    state: &AccountState,
    lane: Lane,
    member: &[u8; 32],
    key: &LaneKey,
    height: u64,
) -> bool {
    let mut seats = seated_sets(state, lane).filter_map(|set| set.get(member));
    if seats.any(|m| m.keys().any(|held| held == key)) {
        return true;
    }
    let had_a_seat = lane == Lane::B || reached_the_floor(&state.registry, &Address(*member));
    had_a_seat
        && key
            .chain_epoch(height)
            .is_some_and(|slot| slot >= key.era_start())
}

/// Keep the key the sender replaces with `by` when it may have signed on `lane`
/// with it: it signs until the lanes rotate, and answers for that as long as its
/// bond can be taken.
///
/// # Errors
///
/// The refusal of a member that changed its keys too often within one evidence
/// window: there is no room to keep another one, and none is dropped for it.
fn keep_seated_key(
    state: &mut AccountState,
    ctx: &LaneTxContext,
    lane: Lane,
    replaced: Option<LaneKey>,
    by: &LaneKey,
) -> Result<(), &'static str> {
    let member = ctx.sender.0;
    let Some(replaced) = replaced.filter(|key| key != by) else {
        return Ok(());
    };
    if !evidence_may_name(state, lane, &member, &replaced, ctx.height) {
        return Ok(());
    }
    let until = evidence_until(state, ctx.epoch);
    let ldf = &mut state.settlement.ldf;
    if ldf.past_keys_full(&member) {
        return Err(TOO_MANY_KEYS);
    }
    ldf.keep_past_key(member, lane, replaced, until);
    Ok(())
}

/// Whether the tree of `key` already serves another era of `member`. An LMS
/// tree is not derived for its era, so the same tree with another era start
/// would sign other slots with leaves it has spent.
fn tree_serves_another_era(state: &AccountState, member: &[u8; 32], key: &LaneKey) -> bool {
    let tree = key.tree_digest();
    [Lane::A, Lane::B]
        .into_iter()
        .flat_map(|lane| lane_keys(state, lane, member))
        .any(|held| held != *key && held.tree_digest() == tree)
}

/// Whether a validator other than `owner` already signs with the lane A
/// `key`: it is that validator's current key, or its registered next-era key.
/// A work-lane member holds the BUDL-2 keys it stands by with the same way.
///
/// The lane A half of [`check_work_key`]. A lane A key carries no proof of
/// possession, so a second seat on a public key would be paid and counted for
/// signatures its owner never made. A row that never reached the validator
/// floor does not hold a key against anybody: otherwise a bond of one unit,
/// sent ahead of every registration it sees, would keep newcomers out. The
/// next-era key such a row announces holds nobody off either.
/// [`release_unbonded_lane_a_key`] takes both keys away from such a row.
#[must_use]
pub(crate) fn lane_a_key_held_elsewhere(
    state: &AccountState,
    owner: &Address,
    key: &LaneKey,
) -> bool {
    let next = &state.settlement.ldf.lane_a_next;
    state.validators.iter().any(|(address, v)| {
        address != owner
            && reached_the_floor(&state.registry, address)
            && (LaneKey::from_bytes(&v.lane_key).is_ok_and(|k| k.same_signer(key))
                || next.get(&address.0).is_some_and(|k| k.same_signer(key)))
    }) || work_standby_held_elsewhere(state, &owner.0, key)
}

/// Whether the validator row of `address` was ever bonded to the floor.
fn reached_the_floor(
    registry: &crate::registry::permissionless::PermissionlessRegistry,
    address: &Address,
) -> bool {
    registry
        .get(address, crate::registry::role::roles::VALIDATOR)
        .is_some()
}

/// Whether a work-lane member other than `owner` stands by with `key`, now or
/// from a coming era on.
fn work_standby_held_elsewhere(state: &AccountState, owner: &[u8; 32], key: &LaneKey) -> bool {
    let work = &state.settlement.work_lane;
    work.members
        .iter()
        .filter_map(|(member, m)| m.standby.as_ref().map(|standby| (member, standby)))
        .chain(work.next_keys.iter().flat_map(|(member, eras)| {
            eras.iter()
                .filter_map(move |era| era.standby.as_ref().map(|standby| (member, standby)))
        }))
        .any(|(member, standby)| member != owner && standby.same_signer(key))
}

/// Clear the lane A `key`, now registered by `owner`, from every validator
/// row that never reached the validator floor, and the next era such a row
/// announced on it: that era would put the key back into the row when it
/// begins, and refuse the owner its own handover from then on. Such a row has
/// to register a key of its own before it can be activated.
pub(crate) fn release_unbonded_lane_a_key(state: &mut AccountState, owner: &Address, key: &[u8]) {
    let Ok(key) = LaneKey::from_bytes(key) else {
        return;
    };
    let AccountState {
        validators,
        registry,
        settlement,
        ..
    } = state;
    let next = &settlement.ldf.lane_a_next;
    let announced: Vec<[u8; 32]> = next
        .iter()
        .filter(|(member, next)| {
            **member != owner.0
                && !reached_the_floor(registry, &Address(**member))
                && next.same_signer(&key)
        })
        .map(|(member, _)| *member)
        .collect();
    if !announced.is_empty() {
        let ldf = &mut settlement.ldf;
        for member in announced {
            ldf.lane_a_next.remove(&member);
            ldf.lane_a_next_standby.remove(&member);
        }
    }
    for (address, v) in validators.iter_mut() {
        if address != owner
            && !reached_the_floor(registry, address)
            && LaneKey::from_bytes(&v.lane_key).is_ok_and(|k| k.same_signer(&key))
        {
            v.lane_key = Vec::new();
            v.active = false;
        }
    }
}

/// The keys on record for `owner` that its registration of the lane A key
/// `new` replaces, and that evidence may still name: the key of its row, and the
/// era it announced on that one.
///
/// # Errors
///
/// The refusal of a member that changed its keys too often within one evidence
/// window.
fn lane_a_keys_given_up(
    state: &AccountState,
    owner: &Address,
    new: &[u8],
) -> Result<Vec<LaneKey>, &'static str> {
    let Some(row) = state.validators.get(owner).filter(|v| v.lane_key != new) else {
        return Ok(Vec::new());
    };
    let ldf = &state.settlement.ldf;
    let keys: Vec<LaneKey> = LaneKey::from_bytes(&row.lane_key)
        .ok()
        .into_iter()
        .chain(ldf.lane_a_next.get(&owner.0).cloned())
        .chain(ldf.lane_a_next_standby.get(&owner.0).cloned())
        .filter(|key| evidence_may_name(state, Lane::A, &owner.0, key, state.current_block_height))
        .collect();
    if !keys.is_empty() && ldf.past_keys_full(&owner.0) {
        return Err(TOO_MANY_KEYS);
    }
    Ok(keys)
}

/// Whether `owner` may register the lane A key `new` over the one its row
/// holds.
///
/// # Errors
///
/// The refusals of [`replace_lane_a_key`].
pub(crate) fn may_replace_lane_a_key(
    state: &AccountState,
    owner: &Address,
    new: &[u8],
) -> Result<(), &'static str> {
    lane_a_keys_given_up(state, owner, new).map(|_| ())
}

/// What has to happen before `owner` registers the lane A key `new` over the
/// one its row holds.
///
/// A validator that is out of the active set sits in the lane it was seated in
/// until the lanes rotate, and signed there with the key it now replaces, so
/// that key stays on record for as long as evidence is taken. The next era it
/// announced belongs to the key it gives up: installed later, it would put a key
/// back that its owner has replaced, often because it was lost.
///
/// # Errors
///
/// A member that changed its keys too often within one evidence window: there is
/// no room to keep another one, and none is dropped for it.
pub(crate) fn replace_lane_a_key(
    state: &mut AccountState,
    owner: &Address,
    new: &[u8],
) -> Result<(), &'static str> {
    let given_up = lane_a_keys_given_up(state, owner, new)?;
    let until = evidence_until(state, state.epoch_index);
    if state
        .validators
        .get(owner)
        .is_none_or(|v| v.lane_key == new)
    {
        return Ok(());
    }
    for key in given_up {
        state
            .settlement
            .ldf
            .keep_past_key(owner.0, Lane::A, key, until);
    }
    if state.settlement.ldf.lane_a_next.contains_key(&owner.0) {
        let ldf = &mut state.settlement.ldf;
        ldf.lane_a_next.remove(&owner.0);
        ldf.lane_a_next_standby.remove(&owner.0);
    }
    Ok(())
}

/// The BLS key `owner` gives up by registering `new`, when it may have voted
/// with it: its row was once bonded to the floor.
///
/// # Errors
///
/// The refusal of a member that changed its keys too often within one evidence
/// window.
fn bls_key_given_up(
    state: &AccountState,
    owner: &Address,
    new: &[u8],
) -> Result<Option<Vec<u8>>, &'static str> {
    let given_up = state
        .validators
        .get(owner)
        .map(|v| &v.bls_public_key)
        .filter(|old| !old.is_empty() && old.as_slice() != new)
        .filter(|_| reached_the_floor(&state.registry, owner));
    if given_up.is_some() && state.settlement.ldf.past_bls_keys_full(&owner.0) {
        return Err(TOO_MANY_KEYS);
    }
    Ok(given_up.cloned())
}

/// Whether `owner` may register the BLS vote key `new`.
///
/// # Errors
///
/// The refusal of [`keep_replaced_bls_key`].
pub(crate) fn may_replace_bls_key(
    state: &AccountState,
    owner: &Address,
    new: &[u8],
) -> Result<(), &'static str> {
    bls_key_given_up(state, owner, new).map(|_| ())
}

/// Keep the BLS key `owner` replaces with `new`. A double vote is proven under
/// the key that cast it. The chain once asked the key of the row alone, so a
/// validator that had voted for two blocks left the active set, registered
/// another key and was free of it.
///
/// # Errors
///
/// A member that changed its keys too often within one evidence window.
pub(crate) fn keep_replaced_bls_key(
    state: &mut AccountState,
    owner: &Address,
    new: &[u8],
) -> Result<(), &'static str> {
    if let Some(old) = bls_key_given_up(state, owner, new)? {
        let until = evidence_until(state, state.epoch_index);
        let ldf = &mut state.settlement.ldf;
        ldf.keep_past_bls_key(owner.0, old, until);
    }
    Ok(())
}

/// Whether `signature` over `message` is one of `validator`, under the BLS key
/// it votes with or one it replaced within the evidence window.
pub(crate) fn bls_signed(
    state: &AccountState,
    validator: &Address,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let current = state.validators.get(validator).map(|v| &v.bls_public_key);
    let past = state.settlement.ldf.past_bls_keys.get(&validator.0);
    current
        .into_iter()
        .chain(past.into_iter().flatten().map(|past| &past.key))
        .any(|key| crate::chain::finality::verify_bls_sig(key, message, signature).is_ok())
}

/// Refuse an era handover that would leave the sender without a key, on a
/// key the network does not take, or on a key another member holds.
fn check_handover(
    state: &AccountState,
    ctx: &LaneTxContext,
    next: &LaneKey,
) -> Result<(), LaneTxError> {
    use LaneTxError::Handover as H;
    let validator = state
        .validators
        .get(&ctx.sender)
        .ok_or(H("only a validator hands over a lane A key"))?;
    let current = LaneKey::from_bytes(&validator.lane_key)
        .map_err(|_| H("the validator holds no lane A key"))?;
    let (
        LaneKey::Budl {
            row, root, window, ..
        },
        LaneKey::Budl {
            row: next_row,
            root: next_root,
            window: next_window,
            era_start: next_start,
            ..
        },
    ) = (&current, next)
    else {
        return Err(H("both keys must be lane A keys"));
    };
    if next_row != row || next_window != window {
        return Err(H("the next key must keep the row and the window"));
    }
    if *next_row != super::params::LdfParams::lane_a_row(ctx.chain_id) {
        return Err(H("the network does not take this row"));
    }
    if next_root == root {
        return Err(H("the next key is the current key"));
    }
    // One lane seed gives every era of a signer the same parameter, and a node
    // signs with one seed. A key of another signer is one its sender saw in
    // somebody's pending registration: taken here, it would hold the newcomer
    // off its own key.
    if !next.same_signer(&current) {
        return Err(H("the next key is of another signer than the current one"));
    }
    if !state.scheme_registry.scheme_signs(next.scheme_id()) {
        return Err(H("the next key's scheme does not sign"));
    }
    let map = current
        .leaf_map()
        .ok_or(H("the validator holds no lane A key"))?;
    let now = map
        .chain_epoch(ctx.height)
        .map_err(|_| H("zero epoch window"))?;
    if *next_start <= now {
        return Err(H("the next era must start after the current chain epoch"));
    }
    // A validator that was away when its era ended has no start left inside
    // it: the first era it can still derive is taken, or its seat would stay
    // silent until it left the set.
    if !super::lane_era::usable_starts(&map, now).contains(next_start) {
        return Err(H(
            "the next era must start before the current one ends, or right after it when that is too close",
        ));
    }
    if lane_a_key_held_elsewhere(state, &ctx.sender, next) {
        return Err(H("another member holds the next key"));
    }
    Ok(())
}

/// The slot of the sender's current primary key at the transaction's
/// height, on `lane`.
fn lane_slot(state: &AccountState, ctx: &LaneTxContext, lane: Lane) -> Result<u64, LaneTxError> {
    use LaneTxError::Standby as S;
    let primary = match lane {
        Lane::A => state
            .validators
            .get(&ctx.sender)
            .and_then(|v| LaneKey::from_bytes(&v.lane_key).ok())
            .ok_or(S("only a lane member registers a standby key"))?,
        Lane::B => state
            .settlement
            .work_lane
            .members
            .get(&ctx.sender.0)
            .map(|m| m.key.clone())
            .ok_or(S("only a lane member registers a standby key"))?,
    };
    primary
        .chain_epoch(ctx.height)
        .ok_or(S("the primary key has no slot"))
}

/// Whether any member other than `owner` holds `key`, as a primary, a
/// standby or a next-era key, on either lane.
fn key_held_by_another(state: &AccountState, owner: &[u8; 32], key: &LaneKey) -> bool {
    let ldf = &state.settlement.ldf;
    let work = &state.settlement.work_lane;
    let others = |map: &BTreeMap<[u8; 32], LaneKey>| {
        map.iter()
            .any(|(member, k)| member != owner && k.same_signer(key))
    };
    lane_a_key_held_elsewhere(state, &Address(*owner), key)
        || others(&ldf.lane_a_standby)
        || others(&ldf.lane_a_next_standby)
        || work
            .members
            .iter()
            .any(|(member, m)| member != owner && m.key.same_signer(key))
        || work
            .exits
            .iter()
            .any(|(member, e)| member != owner && e.key.same_signer(key))
        || work
            .next_keys
            .iter()
            .any(|(member, eras)| member != owner && eras.iter().any(|e| e.key.same_signer(key)))
        || work.key_is_retired(key)
}

/// Refuse a standby key for a member of `lane` that is of the lane's own
/// family, does not sign, does not cover slot `slot`, is a test key on a
/// public network, or is held by another member.
fn check_standby(
    state: &AccountState,
    ctx: &LaneTxContext,
    lane: Lane,
    key: &LaneKey,
    slot: u64,
) -> Result<(), LaneTxError> {
    use LaneTxError::Standby as S;
    if key.lane() == lane {
        return Err(S("a standby key comes from the other hash family"));
    }
    if let LaneKey::Lms { public_key, .. } = key {
        if budlum_budl::lms::LmsPublicKey::from_bytes(public_key).is_err() {
            return Err(S("the key is not an LMS public key"));
        }
    }
    if !super::work_key::key_names(key, &ctx.sender.0) {
        return Err(S(
            "the key's identifier does not name the sender and the era",
        ));
    }
    if let LaneKey::Budl { row, .. } = key {
        if *row != super::params::LdfParams::lane_a_row(ctx.chain_id) {
            return Err(S("the network does not take this row"));
        }
    }
    if crate::core::chain_config::Network::from_chain_id(ctx.chain_id)
        .is_some_and(|network| network.is_public_network())
        && !key.is_production()
    {
        return Err(S("a public network does not take a test key"));
    }
    if !state.scheme_registry.scheme_signs(key.scheme_id()) {
        return Err(S("the key's scheme does not sign"));
    }
    if !key.covers_slot(slot) {
        return Err(S("the key's era does not cover the member's slot"));
    }
    if key_held_by_another(state, &ctx.sender.0, key) {
        return Err(S("another member holds the key"));
    }
    if tree_serves_another_era(state, &ctx.sender.0, key) {
        return Err(S("the key's tree already serves another era"));
    }
    Ok(())
}

/// Refuse a work-lane era handover that does not follow the sender's last
/// registered era, on a key that does not sign or that another member or
/// another era of the sender holds. Returns the place of the era in the
/// sender's queue: the eras from there on are replaced by it.
fn check_handover_b(
    state: &AccountState,
    ctx: &LaneTxContext,
    next: &LaneKey,
) -> Result<usize, LaneTxError> {
    use LaneTxError::Handover as H;
    let work = &state.settlement.work_lane;
    let member = work
        .members
        .get(&ctx.sender.0)
        .ok_or(H("only a work-lane member hands over a work-lane key"))?;
    if next.lane() != Lane::B {
        return Err(H("the next key must be a work-lane (LMS) key"));
    }
    if member.key.same_signer(next) {
        return Err(H("the next key is the current key"));
    }
    check_work_key(state, ctx, next)?;
    let now = member
        .key
        .chain_epoch(ctx.height)
        .ok_or(H("the current key has no slot"))?;
    let start = next.era_start();
    if start <= now {
        return Err(H("the next era must start after the current slot"));
    }
    let eras = work
        .next_keys
        .get(&ctx.sender.0)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let place = eras
        .iter()
        .position(|era| era.key.era_start() == start)
        .unwrap_or(eras.len());
    if place == eras.len() {
        let last = eras.last().map_or(&member.key, |era| &era.key).era_end();
        // A member that was away when its last era ended has no start left
        // that continues it: it takes the first era it can still derive.
        let follows = start == last;
        let is_late = last <= now && start <= now.saturating_add(LATE_HANDOVER_SLOTS);
        if !follows && !is_late {
            return Err(H("an LMS era starts where the one before it ends"));
        }
        if eras.len() >= MAX_WORK_ERAS_AHEAD {
            return Err(H("the member has registered as many eras ahead as it can"));
        }
    }
    if eras.iter().take(place).any(|era| era.key.same_signer(next))
        || tree_serves_another_era(state, &ctx.sender.0, next)
    {
        return Err(H("the next key serves another era"));
    }
    if key_held_by_another(state, &ctx.sender.0, next) {
        return Err(H("another member holds the next key"));
    }
    Ok(place)
}

/// Move the keys of both lanes on at the epoch boundary at `height`: every
/// registered era that has begun is its member's key from here on, and the
/// keys it replaces stay for evidence. Runs inside the block transition.
pub fn promote_lane_handovers(state: &mut AccountState, height: u64, epoch: u64) {
    promote_lane_a_handovers(state, height, epoch);
    let until = evidence_until(state, epoch);
    let settlement = &mut state.settlement;
    for (member, key) in settlement.work_lane.promote_handovers(height) {
        settlement.ldf.keep_past_key(member, Lane::B, key, until);
    }
    // A lane that cannot spare a member keeps it, with the key it was seated
    // with, for as many epochs as it takes: a key it gave up meanwhile still
    // signs there, and its evidence window opens when the seat ends. So does
    // the wait of the bond of a member on its way out.
    let leaving: Vec<[u8; 32]> = state
        .settlement
        .work_lane
        .exits
        .keys()
        .filter(|member| seated_sets(state, Lane::B).any(|set| set.get(member).is_some()))
        .copied()
        .collect();
    for member in leaving {
        if let Some(exit) = state.settlement.work_lane.exits.get_mut(&member) {
            exit.release_epoch = exit.release_epoch.max(until);
        }
    }
    // Nor does a seat ask how its member came to give a key up. An era handed
    // over once more after the next sets were committed drops the standby key
    // of the first handover, and in lane B every era behind it, and the seat
    // signs with them.
    let mut seated: Vec<([u8; 32], Lane, LaneKey)> = Vec::new();
    for lane in [Lane::A, Lane::B] {
        for member in seated_sets(state, lane).flat_map(|set| set.members.values()) {
            let past = state.settlement.ldf.past_keys.get(&member.id);
            let registered = keys_on_record(state, lane, &member.id);
            let given_up = |key: &LaneKey| {
                let mut kept = past.into_iter().flatten();
                kept.any(|past| past.lane == lane && past.key == *key) || !registered.contains(key)
            };
            let keys = member.keys().filter(|key| given_up(key));
            seated.extend(keys.map(|key| (member.id, lane, key.clone())));
        }
    }
    let ldf = &mut state.settlement.ldf;
    for (member, lane, key) in seated {
        ldf.keep_past_key(member, lane, key, until);
    }
    ldf.prune_past_keys(epoch);
}

/// The lane A half of [`promote_lane_handovers`]. It also runs before a lane A
/// handover is registered, so a member never holds two pending eras.
fn promote_lane_a_handovers(state: &mut AccountState, height: u64, epoch: u64) {
    let due: Vec<([u8; 32], LaneKey)> = state
        .settlement
        .ldf
        .lane_a_next
        .iter()
        .filter(|(_, key)| {
            key.leaf_map()
                .is_some_and(|map| map.chain_epoch(height).is_ok_and(|e| e >= map.era_start))
        })
        .map(|(member, key)| (*member, key.clone()))
        .collect();
    let until = evidence_until(state, epoch);
    for (member, key) in due {
        let ldf = &mut state.settlement.ldf;
        ldf.lane_a_next.remove(&member);
        if let Some(standby) = ldf.lane_a_next_standby.remove(&member) {
            if let Some(old) = ldf.lane_a_standby.insert(member, standby) {
                ldf.keep_past_key(member, Lane::A, old, until);
            }
        }
        if let Some(v) = state.validators.get_mut(&Address(member)) {
            let old = std::mem::replace(&mut v.lane_key, key.to_bytes());
            if let Ok(old) = LaneKey::from_bytes(&old) {
                state
                    .settlement
                    .ldf
                    .keep_past_key(member, Lane::A, old, until);
            }
        }
    }
}

/// Lane A as the active validator set gives it: every active, unslashed,
/// unjailed validator with stake and a lane A key, weighted by stake. A
/// validator whose account or key sits in the work lane is left out, so the
/// lanes stay disjoint.
#[must_use]
pub fn derived_lane_a(state: &AccountState) -> super::lanes::LaneSet {
    derived_lane_a_at(state, None)
}

/// [`derived_lane_a`] for the set whose first checkpoint is at height
/// `first_signed`: a member's registered next-era key replaces its current
/// key once the era of the next key covers that checkpoint, and is its next
/// key until then.
#[must_use]
fn derived_lane_a_at(state: &AccountState, first_signed: Option<u64>) -> super::lanes::LaneSet {
    let work = &state.settlement.work_lane;
    let mut set = super::lanes::LaneSet::new(Lane::A);
    for (address, v) in &state.validators {
        if !v.active || v.slashed || v.jailed || v.stake == 0 {
            continue;
        }
        let ldf = &state.settlement.ldf;
        let (handover, next) = ldf
            .lane_a_next
            .get(&address.0)
            .cloned()
            .zip(first_signed)
            .map_or((None, None), |(next, height)| {
                if next
                    .chain_epoch(height)
                    .is_some_and(|slot| slot >= next.era_start())
                {
                    (Some(next), None)
                } else {
                    (None, Some(next))
                }
            });
        let standby = handover
            .as_ref()
            .and_then(|_| ldf.lane_a_next_standby.get(&address.0))
            .or_else(|| ldf.lane_a_standby.get(&address.0))
            .filter(|standby| standby.lane() == Lane::B)
            .cloned();
        let key = match handover {
            Some(next) => next,
            None => match LaneKey::from_bytes(&v.lane_key) {
                Ok(key) => key,
                Err(_) => continue,
            },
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
            export_key: v.bls_public_key.clone(),
            next,
            standby,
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
    let first_signed =
        height.saturating_add(super::params::LdfParams::for_chain(chain_id).checkpoint_blocks);
    state.settlement.ldf.prospective_sets(
        derived_lane_a_at(state, Some(first_signed)),
        &slashed_validators(state),
        &state.settlement.work_lane,
        chain_id,
        height,
    )
}

fn slashed_validators(state: &AccountState) -> std::collections::BTreeSet<[u8; 32]> {
    let slashed = state.validators.iter().filter(|(_, v)| v.slashed);
    slashed.map(|(address, _)| address.0).collect()
}

/// How far the lanes are from the members a certificate needs: the live
/// members at `height` the shorter lane has beyond them (below zero no
/// checkpoint can be final), and the seats of members that left, are suspended
/// or are slashed, which a lane without a spare one keeps
/// ([`super::lanes::hold_floor`]). Zero for a chain without both lanes.
#[must_use]
pub fn lane_margin(state: &AccountState, chain_id: u64, height: u64) -> (i64, i64) {
    let count = |members: usize| i64::try_from(members).unwrap_or(i64::MAX);
    let ldf = &state.settlement.ldf;
    if ldf.lane_a.is_empty() || ldf.committee.is_empty() {
        return (0, 0);
    }
    let floor = super::params::LdfParams::min_live_lane_members(chain_id);
    let (lane_a, lane_b) = ldf.live_sets(height);
    let eligible = derived_lane_a(state);
    let members = &state.settlement.work_lane.members;
    let left_a = ldf.lane_a.members.keys();
    let left_b = ldf.committee.members.keys();
    let held = left_a.filter(|id| eligible.get(id).is_none()).count()
        + left_b.filter(|id| !members.contains_key(*id)).count();
    (
        count(lane_a.len().min(lane_b.len())) - count(floor),
        count(held),
    )
}

/// Destroy the slashed bonds whose delay has passed and whose evidence
/// height is LDF-final (or every one, on a chain without lane B locks).
/// Runs at an epoch boundary inside the block transition.
pub fn execute_matured_slashes(state: &mut AccountState, epoch: u64) {
    use crate::consensus::universal_finality::GatedAction;
    // The burn is an irreversible penalty: LDF over the evidence height, then
    // the slash delay (counted from the evidence epoch, the earliest the
    // checkpoint can have become final).
    let admitted: Vec<bool> = state
        .settlement
        .work_lane
        .slashes
        .iter()
        .map(|s| {
            crate::settlement::hub_gate::admit_with(
                state,
                GatedAction::IrreversibleSlash,
                s.recorded_height,
                |ctx| {
                    ctx.epochs_since_final = epoch
                        .saturating_add(SLASH_EXECUTION_DELAY_EPOCHS)
                        .saturating_sub(s.execute_epoch);
                },
            )
            .is_ok()
        })
        .collect();
    let work: &mut WorkLaneState = &mut state.settlement.work_lane;
    let mut gate = admitted.into_iter();
    let (due, keep): (Vec<WorkSlash>, Vec<WorkSlash>) = std::mem::take(&mut work.slashes)
        .into_iter()
        .partition(|_| gate.next().unwrap_or(false));
    work.slashes = keep;
    let destroyed: u128 = due.iter().map(|s| s.amount).sum();
    if destroyed > 0 {
        state.record_destroyed(destroyed);
    }
}

/// Whether the chain's heir may be read. An heir whose domain the quantum
/// alarm froze, or whose finality rests on a scheme that is no longer
/// `Active` (Ethereum's sync committees sign with BLS12-381), proves nothing.
fn heir_is_eligible(state: &AccountState, chain_id: u64) -> bool {
    use crate::crypto::scheme::{SchemeId, SchemeStatus};
    super::heir::heir_for_chain(chain_id)
        .and_then(|heir| heir.heir_order.first().copied())
        .is_some_and(|domain| !state.settlement.domain_frozen(domain))
        && state
            .scheme_registry
            .scheme_status(SchemeId::BLS12381_MINSIG)
            == Some(SchemeStatus::Active)
}

/// `root` when the heir is eligible and the light client holds it as one of
/// the heir's finalized state roots.
#[must_use]
pub(crate) fn eligible_heir_root(
    state: &AccountState,
    chain_id: u64,
    root: &[u8; 32],
) -> Option<[u8; 32]> {
    (heir_is_eligible(state, chain_id) && state.settlement.ldf.succession.client.holds(root))
        .then_some(*root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::lanes::{committee_set, select_committee, WorkHcleChain};
    use crate::consensus::ldf::sig::{LaneRole, LaneSigner};
    use budlum_budl::lms::LmsHeight;

    const CHAIN: u64 = 1;

    fn funded(state: &mut AccountState, who: Address, amount: u64) {
        state.get_or_create(&who).balance = amount;
    }

    const NOT_ITS_OWN: &str = "the key's identifier does not name the sender and the era";

    fn register(state: &mut AccountState, who: Address, seed: u8) -> (LaneSigner, WorkHcleChain) {
        let signer = work_key(who, seed, 0);
        let chain = WorkHcleChain::new(who.0, [seed; 32], 4);
        funded(state, who, 50_000);
        apply(
            state,
            &LaneTxContext {
                sender: who,
                amount: 20_000,
                epoch: 0,
                height: 1,
                chain_id: CHAIN,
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
            chain_id: CHAIN,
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
                    key: work_key(who, 4, 0).key(),
                    hcle_commitment: [0; 32],
                },
            ),
            Err(LaneTxError::AlreadyMember)
        );
        apply(&mut state, &ctx(who, 1), &LaneTx::ExitWork).unwrap();
        assert!(!state.settlement.work_lane.members.contains_key(&who.0));
        let window = state.registry.params().unbonding_epochs;
        assert_eq!(
            apply(&mut state, &ctx(who, window), &LaneTx::WithdrawWork),
            Err(LaneTxError::ExitNotMatured)
        );
        apply(&mut state, &ctx(who, 1 + window), &LaneTx::WithdrawWork).unwrap();
        assert_eq!(state.get_balance(&who), 50_000);
        assert_eq!(
            apply(&mut state, &ctx(who, 1 + window), &LaneTx::WithdrawWork),
            Err(LaneTxError::ExitNotMatured)
        );
    }

    /// The leaf record goes with the membership, so the key goes too: joined
    /// again it would sign from leaf zero, and a second message under one leaf
    /// gives an LMS key away.
    #[test]
    fn a_work_key_serves_one_membership() {
        let mut state = AccountState::new();
        let who = Address([3; 32]);
        let (signer, chain) = register(&mut state, who, 3);
        // Epoch 0 marks a genesis member, whatever epoch a member joins in.
        let joined = state.settlement.work_lane.members[&who.0].joined_epoch;
        assert_eq!(joined, 1);
        let release = 1 + state.registry.params().unbonding_epochs;
        apply(&mut state, &ctx(who, 1), &LaneTx::ExitWork).unwrap();
        apply(&mut state, &ctx(who, release), &LaneTx::WithdrawWork).unwrap();
        let join = |state: &mut AccountState, key: LaneKey| {
            apply(
                state,
                &LaneTxContext {
                    amount: 20_000,
                    ..ctx(who, release)
                },
                &LaneTx::RegisterWork {
                    key,
                    hcle_commitment: chain.commitment(),
                },
            )
        };
        assert_eq!(
            join(&mut state, signer.key()),
            Err(LaneTxError::WorkKey(
                "the key signed for a membership that ended"
            ))
        );
        assert_eq!(state.get_balance(&who), 50_000);
        let fresh = work_key(who, 4, 0).key();
        assert_eq!(join(&mut state, fresh), Ok(()));
    }

    /// A work-lane vote is weighted by the member's bond, and lane B's
    /// eligible weight is the bonds of the current members. A member that
    /// voted and then exited kept its whole bond in the tally while the bond
    /// left the lane total, so departed members could carry lane B on their
    /// own. The exit now takes the weight with it, and the address still
    /// cannot vote a second time.
    #[test]
    fn an_exit_takes_the_members_vote_out_of_open_tallies() {
        use crate::core::governance::{Proposal, ProposalType};

        let mut state = AccountState::new();
        let leaver = Address([3; 32]);
        let stayer = Address([4; 32]);
        register(&mut state, leaver, 3);
        register(&mut state, stayer, 4);
        let mut proposal =
            Proposal::new(0, Address([9; 32]), ProposalType::ChangeBaseFee(100), 0, 10);
        proposal.cast_vote(leaver, 0, 20_000, true, 0).unwrap();
        proposal.cast_vote(stayer, 0, 20_000, false, 0).unwrap();
        state.governance.proposals.push(proposal);

        apply(&mut state, &ctx(leaver, 1), &LaneTx::ExitWork).unwrap();

        assert_eq!(state.governance_lane_totals().lane_b, 20_000);
        let proposal = &state.governance.proposals[0];
        assert_eq!(proposal.lane_b_for, 0, "the departed bond no longer counts");
        assert_eq!(proposal.lane_b_against, 20_000, "the stayer's vote stands");
        let mut proposal = proposal.clone();
        assert!(
            proposal.cast_vote(leaver, 0, 20_000, true, 1).is_err(),
            "the leaver cannot vote again"
        );
    }

    #[test]
    fn a_sender_who_cannot_pay_the_bond_leaves_no_member_behind() {
        let mut state = AccountState::new();
        let who = Address([6; 32]);
        funded(&mut state, who, 19_999);
        let signer = work_key(who, 6, 0);
        assert_eq!(
            apply(
                &mut state,
                &LaneTxContext {
                    amount: 20_000,
                    ..ctx(who, 0)
                },
                &LaneTx::RegisterWork {
                    key: signer.key(),
                    hcle_commitment: WorkHcleChain::new(who.0, [6; 32], 4).commitment(),
                },
            ),
            Err(LaneTxError::BondTooLow)
        );
        assert!(!state.settlement.work_lane.members.contains_key(&who.0));
        assert_eq!(state.get_balance(&who), 19_999);
    }

    /// The transaction door holds a work-lane key to the genesis rules. A
    /// member seated on another member's public key would be counted, with its
    /// own bond, by every signature the real holder makes.
    #[test]
    fn a_work_key_must_sign_fit_the_network_and_belong_to_one_member() {
        use crate::core::chain_config::Network;

        let mut state = AccountState::new();
        let holder = Address([3; 32]);
        register(&mut state, holder, 3);
        let taken = state.settlement.work_lane.members[&holder.0].key.clone();
        let newcomer = Address([4; 32]);
        funded(&mut state, newcomer, u64::MAX / 2);
        let join = |state: &mut AccountState, chain_id: u64, key: LaneKey| {
            let bond = super::super::lanes::work_bond_floor(chain_id).max(20_000);
            apply(
                state,
                &LaneTxContext {
                    amount: u64::try_from(bond).unwrap(),
                    chain_id,
                    ..ctx(newcomer, 0)
                },
                &LaneTx::RegisterWork {
                    key,
                    hcle_commitment: [4; 32],
                },
            )
        };
        let untouched = state.settlement.work_lane.root();

        // A held key is refused while its holder is seated and while the
        // holder's exit is still slashable.
        let held = Err(LaneTxError::WorkKey(NOT_ITS_OWN));
        assert_eq!(join(&mut state, CHAIN, taken.clone()), held);
        let mut leaving = state.clone();
        apply(&mut leaving, &ctx(holder, 1), &LaneTx::ExitWork).unwrap();
        assert_eq!(join(&mut leaving, CHAIN, taken), held);

        // Bytes that are no LMS key can never sign.
        for public_key in [Vec::new(), vec![0; 56], vec![7; 4_096]] {
            assert_eq!(
                join(
                    &mut state,
                    CHAIN,
                    LaneKey::Lms {
                        public_key,
                        era_start: 0
                    }
                ),
                Err(LaneTxError::WorkKey("the key is not an LMS public key"))
            );
        }

        // Test-height keys stay on development chains.
        let short = work_key(newcomer, 4, 0).key();
        for network in [Network::Mainnet, Network::Testnet] {
            assert_eq!(
                join(&mut state, network.chain_id().value(), short.clone()),
                Err(LaneTxError::WorkKey(
                    "a public network does not take a test-height key"
                ))
            );
        }
        assert_eq!(state.settlement.work_lane.root(), untouched);
        assert_eq!(join(&mut state, CHAIN, short), Ok(()));
    }

    /// The lane holds a bond from its registration until a withdrawal returns
    /// it. Every step moves the same units between places the supply count
    /// covers. The lane's own holdings were once in none of them: each bond
    /// read as supply that had left the chain, and opened as much mint
    /// headroom under the fixed cap.
    #[test]
    fn a_bond_the_lane_holds_stays_in_committed_supply() {
        let mut state = AccountState::new();
        let who = Address([3; 32]);
        register(&mut state, who, 3);
        let headroom = crate::tokenomics::BUD_TOTAL_SUPPLY - 50_000;
        let held = |state: &AccountState| {
            (
                state.settlement.work_lane.total_bonded_supply(),
                state.total_bud_committed(),
                state.supply_capacity_remaining(),
            )
        };
        assert_eq!(held(&state), (20_000, 50_000, headroom));
        apply(&mut state, &ctx(who, 1), &LaneTx::ExitWork).unwrap();
        assert_eq!(held(&state), (20_000, 50_000, headroom));
        let release = 1 + state.registry.params().unbonding_epochs;

        // A balance that cannot take the bond back keeps the exit row.
        let mut full = state.clone();
        full.get_or_create(&who).balance = u64::MAX;
        assert_eq!(
            apply(&mut full, &ctx(who, release), &LaneTx::WithdrawWork),
            Err(LaneTxError::BalanceOverflow)
        );
        assert!(full.settlement.work_lane.exits.contains_key(&who.0));

        apply(&mut state, &ctx(who, release), &LaneTx::WithdrawWork).unwrap();
        assert_eq!(held(&state), (0, 50_000, headroom));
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
                    key: work_key(who, 5, 0).key(),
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
            .unsigned_lock(CHAIN, 7, [1; 32], 0, who.0, reveal);
        // A leader signs a lock on the block leaf of its height; a second
        // process on the same key file signs the other one.
        let mut twin = work_key(*who, 1, 0);
        assert_eq!(twin.key(), signer.key());
        one.signature = signer
            .sign_role(7, LaneRole::Block, &one.message())
            .unwrap();
        let mut two = state
            .settlement
            .ldf
            .unsigned_lock(CHAIN, 7, [2; 32], 0, who.0, reveal);
        two.signature = twin.sign_role(7, LaneRole::Block, &two.message()).unwrap();
        let equivocation = LaneEvidence::LockEquivocation(LockEquivocation {
            first: one.clone(),
            second: two.clone(),
        });
        let leader = Offender {
            lane: Lane::B,
            member: who.0,
        };
        assert_eq!(equivocation.bonded_offenders(&state), Ok(vec![leader]));
        let evidence = LaneTx::SubmitEvidence(Box::new(equivocation.clone()));
        let reporter = Address([9; 32]);
        let burned_before = state.burned_total;
        // The slashed bond is the lane's until it burns, so what was issued
        // stays the same at every step and no step opens mint headroom.
        let issued =
            |state: &AccountState| state.total_bud_committed() + u128::from(state.burned_total);
        let issued_before = issued(&state);
        let mut foreign = ctx(reporter, 3);
        foreign.chain_id = CHAIN + 1;
        assert_eq!(
            apply(&mut state, &foreign, &evidence),
            Err(LaneTxError::Evidence("another chain")),
            "two locks of another network cost nothing here"
        );
        assert!(state.settlement.work_lane.members.contains_key(&who.0));
        apply(&mut state, &ctx(reporter, 3), &evidence).unwrap();
        assert!(!state.settlement.work_lane.members.contains_key(&who.0));
        assert_eq!(state.settlement.work_lane.slashes.len(), 1);
        assert_eq!(issued(&state), issued_before);
        // The proof still holds and there is no bond left for it: a node that
        // keeps another piece about this leader learns that no block takes it.
        assert_eq!(equivocation.verify(&state).map(|o| o.len()), Ok(1));
        assert_eq!(
            equivocation.bonded_offenders(&state),
            Err(LaneTxError::Evidence("offender holds no bond"))
        );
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
        assert_eq!(issued(&state), issued_before);
    }

    #[test]
    fn one_leaf_over_two_messages_is_slashable_and_two_leaves_are_not() {
        let mut state = AccountState::new();
        let who = Address([6; 32]);
        let (mut fresh, _) = register(&mut state, who, 6);
        // A second signer from the same seed starts at leaf 0 again: the
        // reuse an operator makes by restoring a stale counter.
        let mut stale = work_key(who, 6, 0);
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
        assert_eq!(
            reuse.verify(&state),
            Ok(vec![Offender {
                lane: Lane::B,
                member: who.0
            }])
        );
        apply(
            &mut state,
            &ctx(Address([1; 32]), 0),
            &LaneTx::SubmitEvidence(Box::new(reuse)),
        )
        .unwrap();
        assert!(!state.settlement.work_lane.members.contains_key(&who.0));
    }

    /// One lane A leaf over two messages, the slip of an active and a
    /// standby node on one lane seed, is slashable whatever the messages;
    /// two leaves of one key are not.
    #[test]
    fn two_messages_one_leaf_is_slashable() {
        use crate::core::account::Validator;
        let mut state = AccountState::new();
        let who = Address([7; 32]);
        let mut node = LaneSigner::budl_test([7; 32], 1).unwrap();
        let mut twin = LaneSigner::budl_test([7; 32], 1).unwrap();
        let mut v = Validator::new(who, 1_000);
        v.active = true;
        v.lane_key = node.key().to_bytes();
        state.validators.insert(who, v);

        let one = SignedLaneMessage {
            height: 3,
            message: b"one".to_vec(),
            signature: node.sign(3, b"one").unwrap(),
        };
        let two = SignedLaneMessage {
            height: 3,
            message: b"two".to_vec(),
            signature: twin.sign(3, b"two").unwrap(),
        };
        let later = SignedLaneMessage {
            height: 4,
            message: b"three".to_vec(),
            signature: node.sign(4, b"three").unwrap(),
        };
        let honest = LaneEvidence::LeafReuse(LeafReuse {
            member: who.0,
            first: one.clone(),
            second: later,
        });
        assert_eq!(
            honest.verify(&state),
            Err(LaneTxError::Evidence("two different leaves"))
        );
        let reuse = LaneEvidence::LeafReuse(LeafReuse {
            member: who.0,
            first: one,
            second: two,
        });
        let offender = Ok(vec![Offender {
            lane: Lane::A,
            member: who.0,
        }]);
        assert_eq!(reuse.verify(&state), offender);
        // It went over to the work lane after the next sets were committed and
        // before they took over: it answers for the leaves it signs in lane A.
        let mut moved = state.clone();
        let committed = derived_lane_a(&moved);
        register(&mut moved, who, 8);
        assert!(moved.settlement.work_lane.members.contains_key(&who.0));
        moved
            .settlement
            .ldf
            .rotate_lanes(committed, LaneSet::new(Lane::B), Vec::new());
        assert_eq!(reuse.verify(&moved), offender);
        apply(
            &mut state,
            &ctx(Address([9; 32]), 0),
            &LaneTx::SubmitEvidence(Box::new(reuse)),
        )
        .unwrap();
        assert!(state.validators[&who].slashed);
    }

    /// A lane A handover registered mid-era takes effect at the epoch
    /// boundary the next era covers: the set committed there carries the
    /// next key and its standby, and the validator record takes both once
    /// the era has begun.
    #[test]
    fn handover_takes_effect_at_epoch_end() {
        use crate::consensus::ldf::params::LdfParams;
        use crate::consensus::ldf::sig::BudlRow;
        use crate::core::account::Validator;
        let mut state = AccountState::new();
        let who = Address([8; 32]);
        let w = LdfParams::lane_a_window(CHAIN);
        let row = LdfParams::lane_a_row(CHAIN);
        assert_eq!(row, BudlRow::TestFast);
        let current = LaneSigner::lane_a(row, [8; 32], w).unwrap().key();
        let era_end = current.era_end();
        let mut v = Validator::new(who, 1_000);
        v.active = true;
        v.lane_key = current.to_bytes();
        state.validators.insert(who, v);

        let next = LaneSigner::lane_a_from_chain(row, [8; 32], w, era_end, None)
            .unwrap()
            .key();
        let next_standby = work_key(who, 0x18, era_end).key();
        let at = |height: u64| LaneTxContext {
            sender: who,
            amount: 0,
            epoch: 0,
            height,
            chain_id: CHAIN,
        };
        // An era that would start in the past is refused.
        let stale = LaneSigner::lane_a_from_chain(row, [8; 32], w, 1, None)
            .unwrap()
            .key();
        assert!(matches!(
            apply(
                &mut state,
                &at(2 * w),
                &LaneTx::HandoverLaneA {
                    next_key: stale,
                    next_standby: None,
                },
            ),
            Err(LaneTxError::Handover(_))
        ));
        apply(
            &mut state,
            &at(2 * w),
            &LaneTx::HandoverLaneA {
                next_key: next.clone(),
                next_standby: Some(next_standby.clone()),
            },
        )
        .unwrap();

        // A set whose first checkpoint is still in the current era keeps
        // the current key.
        let before = derived_lane_a_at(&state, Some((era_end - 1) * w));
        assert_eq!(before.get(&who.0).map(|m| &m.key), Some(&current));
        assert_eq!(
            before.get(&who.0).and_then(|m| m.next.as_ref()),
            Some(&next)
        );
        // The set committed at the epoch end whose first checkpoint opens
        // the new era carries the new key with its standby.
        let at_end = derived_lane_a_at(&state, Some(era_end * w));
        let member = at_end.get(&who.0).unwrap();
        assert_eq!(member.key, next);
        assert_eq!(member.standby.as_ref(), Some(&next_standby));

        // The record moves once the era has begun, and not before.
        promote_lane_handovers(&mut state, (era_end - 1) * w, 0);
        assert_eq!(state.validators[&who].lane_key, current.to_bytes());
        promote_lane_handovers(&mut state, era_end * w, 0);
        assert_eq!(state.validators[&who].lane_key, next.to_bytes());
        assert!(state.settlement.ldf.lane_a_next.is_empty());
        assert_eq!(
            state.settlement.ldf.lane_a_standby.get(&who.0),
            Some(&next_standby)
        );
    }

    /// The LMS key of `seed` that `who` holds for the era from `era_start`: 16
    /// slots.
    fn work_key(who: Address, seed: u8, era_start: u64) -> LaneSigner {
        let seed = [seed; 32];
        let id = super::super::work_key::lms_identifier(&who.0, era_start, &seed);
        LaneSigner::lms_in_era(LmsHeight::H5, seed, id, era_start, None)
    }

    /// The BUDL standby of `seed` that `who` holds on the work lane from slot
    /// `era_start`: 8 slots.
    fn work_standby(who: Address, seed: u8, era_start: u64) -> LaneKey {
        super::super::work_key::WorkKeySecret::new(
            who.0,
            [seed; 32],
            LmsHeight::H5,
            super::super::leaf_rows::LeafRowCache::default(),
        )
        .standby_signer(era_start, 0)
        .expect("the test row")
        .key()
    }

    /// The tree of `key` announced for the era from `era_start`.
    fn in_era(key: &LaneKey, era_start: u64) -> LaneKey {
        let LaneKey::Lms { public_key, .. } = key else {
            panic!("an LMS key");
        };
        LaneKey::Lms {
            public_key: public_key.clone(),
            era_start,
        }
    }

    fn next_era(who: Address, seed: u8, era_start: u64) -> LaneTx {
        LaneTx::HandoverLaneB {
            next_key: work_key(who, seed, era_start).key(),
            next_standby: None,
        }
    }

    /// A work-lane handover starts exactly where the LMS era ends. The
    /// committee holds the next key beside the current one before that and in
    /// its place after it, and the leaf record goes on: it counts along the
    /// lane, so no leaf of the old era opens again.
    #[test]
    fn a_work_lane_handover_starts_where_the_lms_era_ends() {
        let mut state = AccountState::new();
        let who = Address([4; 32]);
        let (signer, _) = register(&mut state, who, 4);
        let current = signer.key();
        let end = current.era_end();
        state.settlement.work_lane.accept_leaf(&who.0, 5).unwrap();
        assert_eq!(
            apply(&mut state, &ctx(who, 0), &next_era(who, 0x44, end - 1)),
            Err(LaneTxError::Handover(
                "an LMS era starts where the one before it ends"
            ))
        );
        apply(&mut state, &ctx(who, 0), &next_era(who, 0x44, end)).unwrap();
        let next = work_key(who, 0x44, end).key();

        let nothing_dead = std::collections::BTreeSet::new();
        let work = &state.settlement.work_lane;
        let seat = |first_signed: u64| {
            work.seatable_set_at(9, first_signed)
                .get(&who.0)
                .cloned()
                .unwrap()
        };
        let before = seat(end - 1);
        assert_eq!((&before.key, before.next.as_ref()), (&current, Some(&next)));
        assert_eq!(before.live_key(end - 1, &nothing_dead), Some(&current));
        assert_eq!(before.live_key(end, &nothing_dead), Some(&next));
        let after = seat(end);
        assert_eq!((&after.key, after.next.as_ref()), (&next, None));

        promote_lane_handovers(&mut state, end, 1);
        let work = &state.settlement.work_lane;
        let member = &work.members[&who.0];
        assert_eq!(member.key, next);
        assert_eq!(member.last_leaf, Some(5));
        assert!(work.check_leaf(&who.0, 5).is_err());
        assert_eq!(
            work.check_leaf(&who.0, next.lane_leaf(end, LaneRole::Block).unwrap()),
            Ok(())
        );
        assert!(work.key_is_retired(&current));
        assert!(work.next_keys.is_empty());

        // A standby of the work lane is a BUDL-2 key covering the slot.
        assert!(matches!(
            apply(
                &mut state,
                &ctx(who, 0),
                &LaneTx::SetStandby {
                    key: work_key(who, 0x44, end + 32).key(),
                },
            ),
            Err(LaneTxError::Standby(_))
        ));
        let mut late = ctx(who, 0);
        late.height = end;
        let standby_key = work_standby(who, 0x45, end);
        apply(
            &mut state,
            &late,
            &LaneTx::SetStandby {
                key: standby_key.clone(),
            },
        )
        .unwrap();
        assert_eq!(
            state.settlement.work_lane.members[&who.0].standby.as_ref(),
            Some(&standby_key)
        );
    }

    /// A handover is signed by the account wallet, which the node of a member
    /// does not hold, so a member registers several eras at once. Each follows
    /// the one before it, an era that has not begun can be registered again,
    /// and one LMS tree serves one era.
    #[test]
    fn a_work_member_registers_several_eras_ahead() {
        let mut state = AccountState::new();
        let who = Address([4; 32]);
        register(&mut state, who, 4);
        let span = 16;
        for i in 1..=8u8 {
            let start = u64::from(i) * span;
            apply(&mut state, &ctx(who, 0), &next_era(who, 0x40 + i, start)).unwrap();
        }
        assert_eq!(
            apply(&mut state, &ctx(who, 0), &next_era(who, 0x4a, 9 * span)),
            Err(LaneTxError::Handover(
                "the member has registered as many eras ahead as it can"
            ))
        );
        // The third era again, on another tree: the eras after it go with
        // the one it replaces.
        let eras = |state: &AccountState| {
            state.settlement.work_lane.next_keys[&who.0]
                .iter()
                .map(|era| era.key.era_start())
                .collect::<Vec<_>>()
        };
        for reused in [1, 2] {
            let tree = work_key(who, 0x40 + reused, u64::from(reused) * span).key();
            assert_eq!(
                apply(
                    &mut state,
                    &ctx(who, 0),
                    &LaneTx::HandoverLaneB {
                        next_key: in_era(&tree, 3 * span),
                        next_standby: None,
                    }
                ),
                Err(LaneTxError::WorkKey(NOT_ITS_OWN))
            );
        }
        apply(&mut state, &ctx(who, 0), &next_era(who, 0x4a, 3 * span)).unwrap();
        assert_eq!(eras(&state), [span, 2 * span, 3 * span]);

        // A member that was away for two eras wakes up in the third.
        promote_lane_handovers(&mut state, 2 * span + 3, 0);
        let member = &state.settlement.work_lane.members[&who.0];
        assert_eq!(member.key, work_key(who, 0x42, 2 * span).key());
        assert_eq!(eras(&state), [3 * span]);
        let seat = state
            .settlement
            .work_lane
            .seatable_set_at(9, 2 * span + 5)
            .get(&who.0)
            .cloned()
            .unwrap();
        assert_eq!(seat.next, Some(work_key(who, 0x4a, 3 * span).key()));

        // Leaving retires every tree it announced.
        apply(&mut state, &ctx(who, 1), &LaneTx::ExitWork).unwrap();
        let work = &state.settlement.work_lane;
        assert!(work.next_keys.is_empty());
        assert!(work.key_is_retired(&in_era(&work_key(who, 0x4a, 3 * span).key(), 0)));
    }

    /// A member that was away when its last era ended could never return: the
    /// chain took only an era that starts at that end, and that slot had
    /// passed.
    #[test]
    fn a_work_member_whose_era_ended_hands_over_to_a_later_one() {
        let mut state = AccountState::new();
        let who = Address([4; 32]);
        register(&mut state, who, 4);
        let mut at = ctx(who, 0);
        at.height = 16 + 7;
        for start in [16, 23, 23 + LATE_HANDOVER_SLOTS + 1] {
            assert!(matches!(
                apply(&mut state, &at, &next_era(who, 0x44, start)),
                Err(LaneTxError::Handover(_))
            ));
        }
        apply(&mut state, &at, &next_era(who, 0x44, 25)).unwrap();
        promote_lane_handovers(&mut state, 30, 0);
        assert_eq!(
            state.settlement.work_lane.members[&who.0].key,
            work_key(who, 0x44, 25).key()
        );
    }

    /// What a member signed on both sides of a fork stays an offence after its
    /// key has handed over, until its bond could have left. Every genesis key
    /// ends its era at one height, so without the record all of them would be
    /// free of their past at once.
    #[test]
    fn an_offence_under_the_key_of_a_past_era_is_slashable_until_the_window_ends() {
        let mut state = AccountState::new();
        let who = Address([4; 32]);
        let (mut signer, _) = register(&mut state, who, 4);
        let mut twin = work_key(who, 4, 0);
        let sign = |signer: &mut LaneSigner, message: &[u8]| SignedLaneMessage {
            height: 9,
            message: message.to_vec(),
            signature: signer.sign(9, message).unwrap(),
        };
        let reuse = LaneEvidence::LeafReuse(LeafReuse {
            member: who.0,
            first: sign(&mut signer, b"one"),
            second: sign(&mut twin, b"two"),
        });
        apply(&mut state, &ctx(who, 0), &next_era(who, 0x44, 16)).unwrap();
        promote_lane_handovers(&mut state, 20, 2);
        assert_eq!(state.settlement.ldf.past_keys[&who.0].len(), 1);
        let root = state.settlement.ldf.root();
        assert_eq!(reuse.bonded_offenders(&state).map(|o| o.len()), Ok(1));

        let window = state.registry.params().unbonding_epochs;
        promote_lane_handovers(&mut state, 21, 1 + window);
        assert_eq!(reuse.bonded_offenders(&state).map(|o| o.len()), Ok(1));
        promote_lane_handovers(&mut state, 22, 2 + window);
        assert!(state.settlement.ldf.past_keys.is_empty());
        assert_ne!(state.settlement.ldf.root(), root);
        assert_eq!(
            reuse.bonded_offenders(&state),
            Err(LaneTxError::Evidence("leaf signature"))
        );
    }

    /// Once a family is broken, both halves of an offence under its keys can
    /// be written by anybody.
    #[test]
    fn evidence_under_a_disabled_scheme_convicts_nobody() {
        let mut state = AccountState::new();
        let who = Address([4; 32]);
        let (mut signer, _) = register(&mut state, who, 4);
        let mut twin = work_key(who, 4, 0);
        let sign = |signer: &mut LaneSigner, message: &[u8]| SignedLaneMessage {
            height: 9,
            message: message.to_vec(),
            signature: signer.sign(9, message).unwrap(),
        };
        let reuse = LaneEvidence::LeafReuse(LeafReuse {
            member: who.0,
            first: sign(&mut signer, b"one"),
            second: sign(&mut twin, b"two"),
        });
        assert!(reuse.verify(&state).is_ok());
        let scheme = signer.key().scheme_id().0;
        state.settlement.ldf.dead_lane_schemes.insert(scheme);
        assert_eq!(
            reuse.verify(&state),
            Err(LaneTxError::Evidence("unknown member"))
        );
    }

    /// A key another member announced for its next era, or stands by with, is
    /// taken as much as the one it signs with. A newcomer that registered it
    /// first would be counted by the signatures its real holder makes later.
    #[test]
    fn a_newcomer_cannot_register_a_key_somebody_announced() {
        let mut state = AccountState::new();
        let holder = Address([4; 32]);
        register(&mut state, holder, 4);
        // A test key has eight slots; `ctx` stands at slot 10.
        let standby = work_standby(holder, 0x45, 8);
        apply(
            &mut state,
            &ctx(holder, 0),
            &LaneTx::HandoverLaneB {
                next_key: work_key(holder, 0x44, 16).key(),
                next_standby: None,
            },
        )
        .unwrap();
        apply(
            &mut state,
            &ctx(holder, 0),
            &LaneTx::SetStandby {
                key: standby.clone(),
            },
        )
        .unwrap();
        let newcomer = Address([5; 32]);
        funded(&mut state, newcomer, 50_000);
        let join = |state: &mut AccountState, key: LaneKey| {
            apply(
                state,
                &LaneTxContext {
                    amount: 20_000,
                    ..ctx(newcomer, 0)
                },
                &LaneTx::RegisterWork {
                    key,
                    hcle_commitment: [5; 32],
                },
            )
        };
        assert_eq!(
            join(&mut state, work_key(holder, 0x44, 16).key()),
            Err(LaneTxError::WorkKey(NOT_ITS_OWN))
        );
        assert!(lane_a_key_held_elsewhere(&state, &newcomer, &standby));
        assert!(!lane_a_key_held_elsewhere(&state, &holder, &standby));
        // A key whose era has not begun signs nothing now.
        for start in [11, 1_000] {
            assert_eq!(
                join(&mut state, work_key(newcomer, 5, start).key()),
                Err(LaneTxError::WorkKey(
                    "the key's era does not cover the current slot"
                ))
            );
        }
        assert_eq!(join(&mut state, work_key(newcomer, 5, 10).key()), Ok(()));
    }

    /// The key a member replaces while a seated set holds it signs until the
    /// lanes rotate, so it stays in the record; a member cannot change its
    /// keys so often that one of them falls out.
    #[test]
    fn a_replaced_key_stays_in_the_record_and_the_record_does_not_overflow() {
        let mut state = AccountState::new();
        let who = Address([4; 32]);
        register(&mut state, who, 4);
        let seat = |state: &mut AccountState| {
            state.settlement.ldf.committee = state.settlement.work_lane.lane_set();
        };
        let kept = |state: &AccountState| {
            state
                .settlement
                .ldf
                .past_keys
                .get(&who.0)
                .map_or(0, Vec::len)
        };
        apply(&mut state, &ctx(who, 0), &next_era(who, 0x50, 16)).unwrap();
        // Not seated yet: nothing signs with it.
        apply(&mut state, &ctx(who, 0), &next_era(who, 0x51, 16)).unwrap();
        assert_eq!(kept(&state), 0);
        for i in 0..8u8 {
            seat(&mut state);
            // Registering the same era again changes nothing.
            apply(&mut state, &ctx(who, 0), &next_era(who, 0x51 + i, 16)).unwrap();
            assert_eq!(kept(&state), usize::from(i));
            apply(&mut state, &ctx(who, 0), &next_era(who, 0x52 + i, 16)).unwrap();
            assert_eq!(kept(&state), usize::from(i) + 1);
        }
        seat(&mut state);
        assert_eq!(
            apply(&mut state, &ctx(who, 0), &next_era(who, 0x70, 16)),
            Err(LaneTxError::Handover(
                "too many key changes within one evidence window"
            ))
        );
    }

    /// The test-row lane A key of `seed` for the era from `era_start`.
    fn test_lane_a_key(seed: u8, window: u64, era_start: u64) -> LaneKey {
        LaneSigner::lane_a_from_chain(
            crate::consensus::ldf::sig::BudlRow::TestFast,
            [seed; 32],
            window,
            era_start,
            None,
        )
        .expect("the test row")
        .key()
    }

    /// An active validator with stake and the lane A key `key`.
    fn lane_a_validator(state: &mut AccountState, who: Address, key: &LaneKey) {
        let mut v = crate::core::account::Validator::new(who, 1_000);
        v.active = true;
        v.lane_key = key.to_bytes();
        state.validators.insert(who, v);
    }

    /// The key of a registered validator, and the key it announced for its next
    /// era, are held against everybody but itself. A row that never reached the
    /// validator floor blocks nobody.
    #[test]
    fn a_lane_a_key_is_held_against_everybody_but_its_owner() {
        let mut state = AccountState::new();
        let (owner, other) = (Address([4; 32]), Address([5; 32]));
        let (current, next) = (test_lane_a_key(4, 1, 0), test_lane_a_key(6, 1, 8));
        lane_a_validator(&mut state, owner, &current);
        assert!(!lane_a_key_held_elsewhere(&state, &other, &current));
        let stake = state.registry.params().min_stake;
        state.registry.register_validator(owner, stake, 0).unwrap();
        assert!(lane_a_key_held_elsewhere(&state, &other, &current));
        assert!(!lane_a_key_held_elsewhere(&state, &owner, &current));

        assert!(!lane_a_key_held_elsewhere(&state, &other, &next));
        state
            .settlement
            .ldf
            .lane_a_next
            .insert(owner.0, next.clone());
        assert!(lane_a_key_held_elsewhere(&state, &other, &next));
        assert!(!lane_a_key_held_elsewhere(&state, &owner, &next));
        let unrelated = test_lane_a_key(7, 1, 0);
        assert!(!lane_a_key_held_elsewhere(&state, &other, &unrelated));
    }

    /// A row of one unit copies the lane A key of a pending registration and
    /// announces a next era on it. The parameter of the key is public and the
    /// tree of the next era is anybody's word, so nothing tells the copy from
    /// an honest handover. The chain once held that next era against the
    /// newcomer, and one unit kept a validator of any size out.
    #[test]
    fn a_next_era_on_a_copied_key_holds_nobody_off() {
        let (owner, squatter) = (Address([4; 32]), Address([5; 32]));
        let window = crate::consensus::ldf::params::LdfParams::lane_a_window(CHAIN);
        let key = test_lane_a_key(4, window, 0);
        let mut state = AccountState::new();
        lane_a_validator(&mut state, squatter, &key);
        let mut copied_next = test_lane_a_key(4, window, key.era_end() - 2);
        if let LaneKey::Budl { root, .. } = &mut copied_next {
            root[0] ^= 1;
        }
        let mut at = ctx(squatter, 0);
        at.height = 2 * window;
        let hand = LaneTx::HandoverLaneA {
            next_key: copied_next,
            next_standby: Some(work_key(squatter, 0x47, key.era_end() - 2).key()),
        };
        assert_eq!(apply(&mut state, &at, &hand), Ok(()));
        assert!(!lane_a_key_held_elsewhere(&state, &owner, &key));

        // The owner's registration takes the key back, coming eras included:
        // installed at their start they would refuse the owner its handover.
        release_unbonded_lane_a_key(&mut state, &owner, &key.to_bytes());
        assert!(state.settlement.ldf.lane_a_next.is_empty());
        assert!(state.settlement.ldf.lane_a_next_standby.is_empty());
        promote_lane_handovers(&mut state, key.era_end() * window, 0);
        assert!(state.validators[&squatter].lane_key.is_empty());
    }

    /// A validator below its floor registers another lane A key while the lane
    /// still seats it with the first. What it signs with that one stays
    /// evidence after the lanes have rotated, and the next era it announced on
    /// the first key does not come back over the second.
    #[test]
    fn a_replaced_lane_a_key_stays_on_record_and_its_next_era_does_not_return() {
        let who = Address([4; 32]);
        let window = crate::consensus::ldf::params::LdfParams::lane_a_window(CHAIN);
        let (first, second) = (test_lane_a_key(4, window, 0), test_lane_a_key(9, window, 0));
        let mut state = AccountState::new();
        lane_a_validator(&mut state, who, &first);
        let seated = derived_lane_a(&state);
        let empty = || LaneSet::new(Lane::B);
        let ldf = &mut state.settlement.ldf;
        ldf.rotate_lanes(seated, empty(), Vec::new());
        ldf.lane_a_next
            .insert(who.0, test_lane_a_key(4, window, first.era_end() - 2));

        // The key it holds already: nothing is replaced.
        replace_lane_a_key(&mut state, &who, &first.to_bytes()).unwrap();
        assert!(state.settlement.ldf.lane_a_next.contains_key(&who.0));
        assert!(state.settlement.ldf.past_keys.is_empty());

        replace_lane_a_key(&mut state, &who, &second.to_bytes()).unwrap();
        state.validators.get_mut(&who).unwrap().lane_key = second.to_bytes();
        let ldf = &mut state.settlement.ldf;
        for _ in 0..2 {
            ldf.rotate_lanes(LaneSet::new(Lane::A), empty(), Vec::new());
        }
        ldf.retired_sets = None;
        let keys = lane_keys(&state, Lane::A, &who.0);
        assert!(keys.contains(&first) && keys.contains(&second));
        promote_lane_handovers(&mut state, first.era_end() * window, 0);
        assert_eq!(state.validators[&who].lane_key, second.to_bytes());
        let window_ends = evidence_until(&state, 0);
        promote_lane_handovers(&mut state, first.era_end() * window, window_ends);
        assert_eq!(lane_keys(&state, Lane::A, &who.0), vec![second]);
    }

    /// The committee is drawn, so a member sits out an epoch between two
    /// seats. The standby key of the first seat was once forgotten when it was
    /// replaced after the second draw, which seats the member under other keys;
    /// so was one that only the committed seat still held, once its era was
    /// handed over again.
    #[test]
    fn a_standby_key_stays_on_record_after_the_seat_that_signed_with_it() {
        let who = Address([4; 32]);
        let mut state = AccountState::new();
        register(&mut state, who, 4);
        let kept = |state: &AccountState, key: &LaneKey| {
            let past = state.settlement.ldf.past_keys.get(&who.0);
            past.is_some_and(|kept| kept.iter().any(|past| past.key == *key))
        };
        let rotate = |state: &mut AccountState, lane_b| {
            let ldf = &mut state.settlement.ldf;
            ldf.rotate_lanes(LaneSet::new(Lane::A), lane_b, Vec::new());
            ldf.retired_sets = None;
        };
        let standby = |seed| LaneTx::SetStandby {
            key: work_standby(who, seed, 8),
        };
        apply(&mut state, &ctx(who, 0), &standby(0x51)).unwrap();
        let first = state.settlement.work_lane.lane_set();
        rotate(&mut state, first);
        rotate(&mut state, LaneSet::new(Lane::B));

        // The second draw seats it with the next era, whose standby is another.
        let era = |seed: u8| LaneTx::HandoverLaneB {
            next_key: work_key(who, seed, 16).key(),
            next_standby: Some(work_standby(who, seed, 16)),
        };
        apply(&mut state, &ctx(who, 0), &era(0x61)).unwrap();
        let second = state.settlement.work_lane.seatable_set_at(9, 16);
        assert_eq!(
            second.get(&who.0).unwrap().standby,
            Some(work_standby(who, 0x61, 16))
        );
        rotate(&mut state, second);
        apply(&mut state, &ctx(who, 0), &standby(0x52)).unwrap();
        assert!(kept(&state, &work_standby(who, 0x51, 8)));

        // The era is handed over again before it begins.
        apply(&mut state, &ctx(who, 0), &era(0x62)).unwrap();
        promote_lane_handovers(&mut state, 16, 0);
        rotate(&mut state, LaneSet::new(Lane::B));
        assert!(kept(&state, &work_key(who, 0x61, 16).key()));
        assert!(kept(&state, &work_standby(who, 0x61, 16)));
    }

    /// A validator that once worked in lane B takes its work bond back, or
    /// loses it. Both once wiped every key it had given up, the ones a lane A
    /// set still seated among them, and what it signed twice as a validator
    /// was an offence no more.
    #[test]
    fn the_end_of_a_work_bond_leaves_the_keys_of_the_validator_seat_on_record() {
        let who = Address([4; 32]);
        let key = test_lane_a_key(4, 1, 0);
        let sign = |message: &[u8]| {
            let row = crate::consensus::ldf::sig::BudlRow::TestFast;
            let mut signer = LaneSigner::lane_a_from_chain(row, [4; 32], 1, 0, None).unwrap();
            SignedLaneMessage {
                height: 5,
                message: message.to_vec(),
                signature: signer.sign(5, message).unwrap(),
            }
        };
        let as_validator = LaneEvidence::LeafReuse(LeafReuse {
            member: who.0,
            first: sign(b"one"),
            second: sign(b"two"),
        });
        let start = || {
            let mut state = AccountState::new();
            let (signer, _) = register(&mut state, who, 4);
            lane_a_validator(&mut state, who, &test_lane_a_key(9, 1, 0));
            let ldf = &mut state.settlement.ldf;
            ldf.keep_past_key(who.0, Lane::A, key.clone(), 1_000);
            ldf.keep_past_key(who.0, Lane::B, work_key(who, 0x60, 0).key(), 1_000);
            (state, signer)
        };
        let convicts_the_validator = |state: &AccountState| {
            let convicted = as_validator.bonded_offenders(state).unwrap();
            assert_eq!(
                convicted,
                vec![Offender {
                    lane: Lane::A,
                    member: who.0
                }]
            );
            let kept = &state.settlement.ldf.past_keys[&who.0];
            assert!(kept.iter().any(|past| past.key == key));
        };

        // It answers as a validator while it works in lane B, too.
        let (mut state, mut signer) = start();
        convicts_the_validator(&state);

        // The bond is taken back.
        apply(&mut state, &ctx(who, 1), &LaneTx::ExitWork).unwrap();
        let release = evidence_until(&state, 1);
        apply(&mut state, &ctx(who, release), &LaneTx::WithdrawWork).unwrap();
        convicts_the_validator(&state);
        assert_eq!(state.settlement.ldf.past_keys[&who.0].len(), 1);

        // The bond is burned.
        let (mut state, _) = start();
        let mut twin = work_key(who, 4, 0);
        let at_work = |signer: &mut LaneSigner, message: &[u8]| SignedLaneMessage {
            height: 9,
            message: message.to_vec(),
            signature: signer.sign(9, message).unwrap(),
        };
        let reuse = LaneEvidence::LeafReuse(LeafReuse {
            member: who.0,
            first: at_work(&mut signer, b"one"),
            second: at_work(&mut twin, b"two"),
        });
        let submit = LaneTx::SubmitEvidence(Box::new(reuse));
        apply(&mut state, &ctx(Address([9; 32]), 1), &submit).unwrap();
        assert!(!state.settlement.work_lane.members.contains_key(&who.0));
        convicts_the_validator(&state);
        assert_eq!(state.settlement.ldf.past_keys[&who.0].len(), 1);
    }

    /// A lane that would fall below its floor keeps a member that left it, and
    /// that member signs with the key it was seated with. Given up at the first
    /// of those epochs, the key was once forgotten one window later, while the
    /// member still sat there with it.
    #[test]
    fn a_key_given_up_stays_on_record_while_a_lane_still_seats_it() {
        let who = Address([4; 32]);
        let key = test_lane_a_key(4, 1, 0);
        let mut state = AccountState::new();
        lane_a_validator(&mut state, who, &key);
        let seated = derived_lane_a(&state);
        let ldf = &mut state.settlement.ldf;
        ldf.rotate_lanes(seated, LaneSet::new(Lane::B), Vec::new());
        ldf.keep_past_key(who.0, Lane::A, key.clone(), 3);
        let window = state.registry.params().unbonding_epochs;
        promote_lane_handovers(&mut state, 1, 3);
        let ldf = &mut state.settlement.ldf;
        assert_eq!(ldf.past_keys[&who.0][0].until_epoch, 3 + window);

        ldf.rotate_lanes(LaneSet::new(Lane::A), LaneSet::new(Lane::B), Vec::new());
        promote_lane_handovers(&mut state, 1, 2 + window);
        assert_eq!(state.settlement.ldf.past_keys[&who.0][0].key, key);
        promote_lane_handovers(&mut state, 1, 3 + window);
        assert!(state.settlement.ldf.past_keys.is_empty());
    }

    /// A member the lane keeps seated signs after its exit, and its bond
    /// answers for the last of that as long as for anything else. The wait once
    /// ran from the exit alone: a member held over it could sign two forks and
    /// take its bond out an epoch later.
    #[test]
    fn a_bond_waits_a_whole_window_after_the_last_seat() {
        let mut state = AccountState::new();
        let who = Address([3; 32]);
        register(&mut state, who, 3);
        let seated = state.settlement.work_lane.lane_set();
        let rotate = |state: &mut AccountState, lane_b| {
            let ldf = &mut state.settlement.ldf;
            ldf.rotate_lanes(LaneSet::new(Lane::A), lane_b, Vec::new());
        };
        rotate(&mut state, seated);
        apply(&mut state, &ctx(who, 1), &LaneTx::ExitWork).unwrap();
        let window = state.registry.params().unbonding_epochs;
        promote_lane_handovers(&mut state, 1, 5);
        rotate(&mut state, LaneSet::new(Lane::B));
        promote_lane_handovers(&mut state, 1, 6);
        let withdraw =
            |state: &mut AccountState, epoch| apply(state, &ctx(who, epoch), &LaneTx::WithdrawWork);
        assert_eq!(
            withdraw(&mut state, 4 + window),
            Err(LaneTxError::ExitNotMatured)
        );
        assert_eq!(withdraw(&mut state, 5 + window), Ok(()));
    }

    /// Whoever copies the keys of a pending handover and gets its own
    /// transaction in first holds nobody's place: the key still goes to the
    /// member it was made for. The chain once took the copy, refused the
    /// owner, and an owner has one key for an era.
    #[test]
    fn a_copied_handover_does_not_hold_its_owner_off() {
        let mut state = AccountState::new();
        let (owner, copier) = (Address([4; 32]), Address([5; 32]));
        register(&mut state, owner, 4);
        register(&mut state, copier, 5);
        let next_key = work_key(owner, 0x44, 16).key();
        let mut near = next_key.clone();
        if let LaneKey::Lms { public_key, .. } = &mut near {
            // The same identifier over a made-up tree.
            *public_key.last_mut().unwrap() ^= 1;
        }
        for copied in [next_key.clone(), near] {
            assert_eq!(
                apply(
                    &mut state,
                    &ctx(copier, 0),
                    &LaneTx::HandoverLaneB {
                        next_key: copied,
                        next_standby: None,
                    }
                ),
                Err(LaneTxError::WorkKey(NOT_ITS_OWN))
            );
        }
        let hand = next_era(owner, 0x44, 16);
        assert_eq!(apply(&mut state, &ctx(owner, 0), &hand), Ok(()));

        // A standby travels with the handover, and its refusal would refuse
        // the handover: the BUDL key names its member too.
        for (member, taken) in [
            (copier, Err(LaneTxError::Standby(NOT_ITS_OWN))),
            (owner, Ok(())),
        ] {
            let key = work_standby(owner, 0x45, 8);
            assert_eq!(
                apply(&mut state, &ctx(member, 0), &LaneTx::SetStandby { key }),
                taken
            );
        }

        // Lane A's standbys are LMS keys as well.
        let validator = Address([6; 32]);
        lane_a_validator(&mut state, validator, &test_lane_a_key(6, 4, 0));
        for (key, taken) in [
            (
                work_key(owner, 0x46, 0).key(),
                Err(LaneTxError::Standby(NOT_ITS_OWN)),
            ),
            (work_key(validator, 0x46, 0).key(), Ok(())),
        ] {
            assert_eq!(
                apply(&mut state, &ctx(validator, 0), &LaneTx::SetStandby { key }),
                taken
            );
        }
    }

    /// The parameter of a lane A key is its signer's in every era. A validator
    /// that could announce a next key of another signer would hold a newcomer
    /// off the key in its pending registration.
    #[test]
    fn a_next_lane_a_key_of_another_signer_is_refused() {
        let who = Address([4; 32]);
        let window = crate::consensus::ldf::params::LdfParams::lane_a_window(CHAIN);
        let first = test_lane_a_key(4, window, 0);
        let start = first.era_end() - 2;
        let mut state = AccountState::new();
        lane_a_validator(&mut state, who, &first);
        let mut at = ctx(who, 0);
        at.height = 2 * window;
        let mut hand = |seed| {
            let next_key = test_lane_a_key(seed, window, start);
            apply(
                &mut state,
                &at,
                &LaneTx::HandoverLaneA {
                    next_key,
                    next_standby: None,
                },
            )
        };
        assert_eq!(
            hand(9),
            Err(LaneTxError::Handover(
                "the next key is of another signer than the current one"
            ))
        );
        assert_eq!(hand(4), Ok(()));
    }

    /// The tree of a work key signs one era. Announced for an earlier era while
    /// it already waits for a later one, it would open the same leaves twice.
    #[test]
    fn a_work_tree_is_not_taken_for_a_second_era() {
        let mut state = AccountState::new();
        let who = Address([4; 32]);
        register(&mut state, who, 4);
        let later = work_key(who, 0x44, 16).key().era_end();
        apply(&mut state, &ctx(who, 0), &next_era(who, 0x44, 16)).unwrap();
        apply(&mut state, &ctx(who, 0), &next_era(who, 0x45, later)).unwrap();
        let waiting = work_key(who, 0x45, later).key();
        assert_eq!(
            apply(
                &mut state,
                &ctx(who, 0),
                &LaneTx::HandoverLaneB {
                    next_key: in_era(&waiting, 16),
                    next_standby: None,
                }
            ),
            Err(LaneTxError::WorkKey(NOT_ITS_OWN))
        );
        assert_eq!(
            apply(&mut state, &ctx(who, 0), &next_era(who, 0x46, 16)),
            Ok(())
        );
    }

    /// The next era's key is taken for a start the current one still reaches,
    /// signs from the first set whose checkpoints it covers, and replaces the
    /// registered key at its first slot.
    #[test]
    fn a_lane_a_era_hands_over_inside_the_set_and_the_record() {
        use crate::consensus::ldf::params::LdfParams;
        let who = Address([4; 32]);
        let window = LdfParams::lane_a_window(CHAIN);
        let checkpoint = LdfParams::for_chain(CHAIN).checkpoint_blocks;
        let key = |start| test_lane_a_key(4, window, start);
        let (first, end) = (key(0), key(0).era_end());
        let mut state = AccountState::new();
        lane_a_validator(&mut state, who, &first);
        let mut at = ctx(who, 0);
        at.height = 2 * window;
        let hand = |next: LaneKey| LaneTx::HandoverLaneA {
            next_key: next,
            next_standby: None,
        };

        for start in [0, 1, 2] {
            assert_eq!(
                apply(&mut state, &at, &hand(key(start))),
                Err(LaneTxError::Handover(if start == 0 {
                    "the next key is the current key"
                } else {
                    "the next era must start after the current chain epoch"
                }))
            );
        }
        let next = key(end - 2);
        apply(&mut state, &at, &hand(next.clone())).unwrap();
        assert_eq!(state.settlement.ldf.lane_a_next.get(&who.0), Some(&next));

        let covers = (end - 2) * window;
        let signs = |state: &AccountState, height| {
            derived_lane_a_at(state, Some(height))
                .get(&who.0)
                .expect("a member")
                .key
                .clone()
        };
        assert_eq!(signs(&state, covers - checkpoint.min(covers)), first);
        assert_eq!(signs(&state, covers), next);

        promote_lane_handovers(&mut state, covers - 1, 0);
        assert_eq!(state.validators[&who].lane_key, first.to_bytes());
        promote_lane_handovers(&mut state, covers, 0);
        assert_eq!(state.validators[&who].lane_key, next.to_bytes());
        assert!(state.settlement.ldf.lane_a_next.is_empty());
    }

    /// A validator that was away when its era ended had no way back: every
    /// start inside the old era had passed, and the chain took no other. Its
    /// stake stayed in the set as weight that never signs.
    #[test]
    fn a_validator_whose_era_ended_hands_over_to_a_later_one() {
        use crate::consensus::ldf::lane_era::LATE_HANDOVER_SLOTS;
        use crate::consensus::ldf::params::LdfParams;
        let who = Address([5; 32]);
        let window = LdfParams::lane_a_window(CHAIN);
        let key = |start| test_lane_a_key(5, window, start);
        let mut state = AccountState::new();
        lane_a_validator(&mut state, who, &key(0));
        let now = key(0).era_end() + 7;
        let mut at = ctx(who, 0);
        at.height = now * window;
        for start in [now, now + LATE_HANDOVER_SLOTS + 1] {
            assert!(matches!(
                apply(
                    &mut state,
                    &at,
                    &LaneTx::HandoverLaneA {
                        next_key: key(start),
                        next_standby: None,
                    }
                ),
                Err(LaneTxError::Handover(_))
            ));
        }
        let next_key = key(now + 3);
        apply(
            &mut state,
            &at,
            &LaneTx::HandoverLaneA {
                next_key: next_key.clone(),
                next_standby: None,
            },
        )
        .unwrap();
        promote_lane_handovers(&mut state, (now + 3) * window, 0);
        assert_eq!(state.validators[&who].lane_key, next_key.to_bytes());
    }

    #[test]
    fn conflicting_certificates_slash_the_double_signers_of_both_lanes() {
        use crate::consensus::ldf::certificate::tests::{certify, lanes, subject};
        use crate::consensus::ldf::certificate::LaneAttestation;
        use crate::core::account::Validator;

        let mut state = AccountState::new();
        let mut l = lanes(3);
        for (id, _) in &l.sa {
            let mut v = Validator::new(Address(*id), 1_000);
            v.active = true;
            state.validators.insert(Address(*id), v);
        }
        state.settlement.ldf.lane_a = l.a.clone();
        state.settlement.ldf.committee = l.b.clone();
        for (id, signer) in &l.sb {
            state
                .settlement
                .work_lane
                .register(
                    *id,
                    super::super::lanes::MIN_WORK_BOND,
                    signer.key(),
                    [0; 32],
                    0,
                    &l.a,
                )
                .unwrap();
        }

        // Lane A 1 and 2, lane B 0x81 and 0x82 certify block 1.
        let first_subject = subject(&l, 10, 1);
        let first = certify(&mut l, first_subject, 2, 2);
        // Lane A 2 and 3, lane B 0x82 and 0x83 certify block 2 at the same
        // height; a forged lane A 1 attestation rides along.
        let second_subject = subject(&l, 10, 2);
        let ma = second_subject.message(Lane::A);
        let mb = second_subject.message(Lane::B);
        let mut lane_a = vec![LaneAttestation {
            member: [1; 32],
            signature: vec![0; 64],
        }];
        for i in [2u8, 3] {
            let mut fresh = LaneSigner::budl_test([i; 32], 5).unwrap();
            lane_a.push(LaneAttestation {
                member: [i; 32],
                signature: fresh.sign(10, &ma).unwrap(),
            });
        }
        let lane_b = [2u8, 3]
            .into_iter()
            .map(|i| {
                let mut twin = LaneSigner::lms(LmsHeight::H5, [0x40 | i; 32], [i; 16]);
                LaneAttestation {
                    member: [0x80 | i; 32],
                    signature: twin.sign(10, &mb).unwrap(),
                }
            })
            .collect();
        let second = LdfCertificate {
            subject: second_subject,
            lane_a,
            lane_b,
        };

        let same = LaneEvidence::ConflictingCertificates(ConflictingCertificates {
            first: first.clone(),
            second: first.clone(),
        });
        assert_eq!(
            same.verify(&state),
            Err(LaneTxError::Evidence("one subject twice"))
        );

        let evidence =
            LaneEvidence::ConflictingCertificates(ConflictingCertificates { first, second });
        let convicted = vec![
            Offender {
                lane: Lane::A,
                member: [2; 32],
            },
            Offender {
                lane: Lane::B,
                member: [0x82; 32],
            },
        ];
        assert_eq!(evidence.verify(&state), Ok(convicted));

        let submit = LaneTx::SubmitEvidence(Box::new(evidence));
        let mut foreign = ctx(Address([9; 32]), 0);
        foreign.chain_id = CHAIN + 1;
        assert_eq!(
            apply(&mut state, &foreign, &submit),
            Err(LaneTxError::Evidence("another chain"))
        );
        apply(&mut state, &ctx(Address([9; 32]), 0), &submit).unwrap();

        // Lane A: the double signer loses stake; the forged name does not.
        assert!(state.validators[&Address([2; 32])].slashed);
        assert!(!state.validators[&Address([1; 32])].slashed);
        assert!(!state.validators[&Address([3; 32])].slashed);
        // Lane B: the double signer's bond waits to be destroyed.
        let work = &state.settlement.work_lane;
        assert!(!work.members.contains_key(&[0x82; 32]));
        assert!(work.members.contains_key(&[0x81; 32]));
        assert!(work.members.contains_key(&[0x83; 32]));
        assert_eq!(work.slashes.len(), 1);
        assert_eq!(work.slashes[0].member, [0x82; 32]);
        assert_eq!(work.slashes[0].amount, super::super::lanes::MIN_WORK_BOND);

        assert_eq!(
            apply(&mut state, &ctx(Address([9; 32]), 0), &submit),
            Err(LaneTxError::EvidenceReplay)
        );
    }
}
