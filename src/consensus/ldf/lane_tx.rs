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
use super::lanes::{LaneError, WorkLaneState, WorkSlash};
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
    /// The era handover of the sender's work-lane key. `next_key` is its
    /// LMS key for the era that starts where the current one ends (LMS eras
    /// never overlap); the committee takes it at the first epoch boundary
    /// its era covers ([`super::lanes::WorkLaneState::seatable_set_at`]).
    /// `next_standby`, a BUDL-2 key, replaces the member's standby with it.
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
    /// The next entries of the heir's ledger, proved against the heir's
    /// anchored state root (directive section 10). Anyone may relay it;
    /// it pays the ordinary lane fee and carries no amount.
    HeirSync(Box<super::succession::HeirSync>),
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

    /// Verify the evidence and return the offenders.
    ///
    /// A lock equivocation is checked against the epoch's committee, falling
    /// back to the offender's work-lane key; a leaf reuse against the
    /// member's work-lane key (or its exiting key). Conflicting certificates
    /// convict every signer present in both with a signature that verifies
    /// in both: a lane B signer against its work-lane key, a lane A signer
    /// against lane A or its validator's lane key.
    ///
    /// # Errors
    ///
    /// [`LaneTxError::Evidence`] naming what does not hold.
    pub fn verify(&self, state: &AccountState) -> Result<Vec<Offender>, LaneTxError> {
        let ldf = &state.settlement.ldf;
        let work = &state.settlement.work_lane;
        let one = |member: [u8; 32]| {
            vec![Offender {
                lane: Lane::B,
                member,
            }]
        };
        match self {
            Self::ConflictingCertificates(c) => verify_conflicting(state, c),
            Self::LockEquivocation(e) => {
                let mut set = ldf.committee.clone();
                if set.get(&e.first.leader).is_none() {
                    if let Some(key) = work.key_of(&e.first.leader) {
                        let _ = set.insert(super::lanes::LaneMember {
                            id: e.first.leader,
                            weight: 1,
                            key: key.clone(),
                            export_key: Vec::new(),
                            standby: None,
                        });
                    }
                }
                e.verify(&set).map(one).map_err(|err| match err {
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
                let (lane, keys) = member_keys(state, &r.member);
                if keys.is_empty() {
                    return Err(LaneTxError::Evidence("unknown member"));
                }
                let mut signed = false;
                for key in &keys {
                    let leaf =
                        |m: &SignedLaneMessage| key.verify_any_slot(&m.message, &m.signature);
                    match (leaf(&r.first), leaf(&r.second)) {
                        (Ok(first), Ok(second)) if first == second => {
                            return Ok(vec![Offender {
                                lane,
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

/// The key a conflicting-certificate signer is checked against.
fn signer_key(state: &AccountState, lane: Lane, member: &[u8; 32]) -> Option<LaneKey> {
    let ldf = &state.settlement.ldf;
    match lane {
        Lane::B => ldf
            .committee
            .get(member)
            .map(|m| m.key.clone())
            .or_else(|| state.settlement.work_lane.key_of(member).cloned()),
        Lane::A => ldf.lane_a.get(member).map(|m| m.key.clone()).or_else(|| {
            state
                .validators
                .get(&Address(*member))
                .and_then(|v| LaneKey::from_bytes(&v.lane_key).ok())
        }),
    }
    .filter(|key| key.lane() == lane)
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
        let Some(key) = signer_key(state, lane, &member) else {
            continue;
        };
        let signed = |cert: &LdfCertificate| {
            signature(cert, lane, &member).is_some_and(|sig| {
                key.verify(cert.subject.height, &cert.subject.message(lane), &sig)
                    .is_ok()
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
            if work.members.contains_key(&member) || work.exits.contains_key(&member) {
                return Err(LaneTxError::AlreadyMember);
            }
            // The bond is checked before anything is written, so a sender
            // who cannot pay it leaves no member behind.
            if state.get_balance(&ctx.sender) < ctx.amount {
                return Err(LaneTxError::BondTooLow);
            }
            check_work_key(state, ctx, key)?;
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
            let release_epoch = ctx
                .epoch
                .saturating_add(state.registry.params().unbonding_epochs);
            if !state.settlement.work_lane.exit(&member, release_epoch) {
                return Err(LaneTxError::NotMember);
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
            let bond = u64::try_from(exit.bond).map_err(|_| LaneTxError::ExitNotMatured)?;
            // The credit is computed before the exit row goes: a balance that
            // cannot take the bond keeps the exit instead of losing it.
            let credited = state
                .get_balance(&ctx.sender)
                .checked_add(bond)
                .ok_or(LaneTxError::BalanceOverflow)?;
            state.settlement.work_lane.end_membership(&member);
            state.get_or_create(&ctx.sender).balance = credited;
            Ok(())
        }
        LaneTx::HandoverLaneA {
            next_key,
            next_standby,
        } => {
            promote_lane_handovers(state, ctx.height);
            check_handover(state, ctx, next_key)?;
            if let Some(standby) = next_standby {
                check_standby(state, ctx, Lane::A, standby, next_key.era_start())?;
            }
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
            check_handover_b(state, ctx, next_key)?;
            if let Some(standby) = next_standby {
                check_standby(state, ctx, Lane::B, standby, next_key.era_start())?;
            }
            state.settlement.work_lane.next_keys.insert(
                member,
                super::lanes::WorkHandover {
                    key: next_key.clone(),
                    standby: next_standby.clone(),
                },
            );
            Ok(())
        }
        LaneTx::HeirSync(sync) => {
            let heir_root = eligible_heir_root(state, ctx.chain_id);
            let settlement = &mut state.settlement;
            settlement
                .ldf
                .apply_heir_sync(sync, ctx.chain_id, heir_root, &mut settlement.work_lane)
                .map_err(LaneTxError::Heir)?;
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
            if let LaneEvidence::ConflictingCertificates(c) = evidence.as_ref() {
                if c.first.subject.chain_id != ctx.chain_id {
                    return Err(LaneTxError::Evidence("another chain"));
                }
            }
            let lane_a_ratio = state
                .registry
                .params()
                .slash_ratio(crate::registry::permissionless::SlashingCondition::DoubleSign);
            for offender in &offenders {
                match offender.lane {
                    Lane::B => {
                        let work = &mut state.settlement.work_lane;
                        let Some(bond) = work.end_membership(&offender.member) else {
                            continue;
                        };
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

/// Whether a validator other than `owner` already signs with the lane A
/// `key`: it is that validator's current key, or its registered next-era key.
///
/// The lane A half of [`check_work_key`]. A lane A key carries no proof of
/// possession, so a second seat on a public key would be paid and counted for
/// signatures its owner never made. A row that never reached the validator
/// floor does not hold a key against anybody: otherwise a bond of one unit,
/// sent ahead of every registration it sees, would keep newcomers out.
/// [`release_unbonded_lane_a_key`] takes the key away from such a row.
#[must_use]
pub(crate) fn lane_a_key_held_elsewhere(
    state: &AccountState,
    owner: &Address,
    key: &LaneKey,
) -> bool {
    state.validators.iter().any(|(address, v)| {
        address != owner
            && state
                .registry
                .get(address, crate::registry::role::roles::VALIDATOR)
                .is_some()
            && LaneKey::from_bytes(&v.lane_key).is_ok_and(|k| k.same_signer(key))
    }) || state
        .settlement
        .ldf
        .lane_a_next
        .iter()
        .any(|(member, k)| *member != owner.0 && k.same_signer(key))
}

/// Clear the lane A `key`, now registered by `owner`, from every validator
/// row that never reached the validator floor. Such a row has to register a
/// key of its own before it can be activated.
pub(crate) fn release_unbonded_lane_a_key(state: &mut AccountState, owner: &Address, key: &[u8]) {
    let Ok(key) = LaneKey::from_bytes(key) else {
        return;
    };
    let AccountState {
        validators,
        registry,
        ..
    } = state;
    for (address, v) in validators.iter_mut() {
        if address != owner
            && registry
                .get(address, crate::registry::role::roles::VALIDATOR)
                .is_none()
            && LaneKey::from_bytes(&v.lane_key).is_ok_and(|k| k.same_signer(&key))
        {
            v.lane_key = Vec::new();
            v.active = false;
        }
    }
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

/// The lane of `member` and every lane key it signs or signed with: on
/// the work lane its key, standby and next-era keys (and the key of an exit
/// in progress); on lane A its validator key, its next-era key and both
/// standbys. A leaf reuse under any of them is slashable.
fn member_keys(state: &AccountState, member: &[u8; 32]) -> (Lane, Vec<LaneKey>) {
    let work = &state.settlement.work_lane;
    let ldf = &state.settlement.ldf;
    if let Some(m) = work.members.get(member) {
        let mut keys = vec![m.key.clone()];
        keys.extend(m.standby.clone());
        if let Some(next) = work.next_keys.get(member) {
            keys.push(next.key.clone());
            keys.extend(next.standby.clone());
        }
        return (Lane::B, keys);
    }
    if let Some(e) = work.exits.get(member) {
        return (Lane::B, vec![e.key.clone()]);
    }
    let mut keys: Vec<LaneKey> = state
        .validators
        .get(&Address(*member))
        .and_then(|v| LaneKey::from_bytes(&v.lane_key).ok())
        .into_iter()
        .collect();
    for map in [
        &ldf.lane_a_next,
        &ldf.lane_a_standby,
        &ldf.lane_a_next_standby,
    ] {
        keys.extend(map.get(member).cloned());
    }
    (Lane::A, keys)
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
        || work.members.iter().any(|(member, m)| {
            member != owner
                && (m.key.same_signer(key)
                    || m.standby.as_ref().is_some_and(|s| s.same_signer(key)))
        })
        || work
            .exits
            .iter()
            .any(|(member, e)| member != owner && e.key.same_signer(key))
        || work.next_keys.iter().any(|(member, next)| {
            member != owner
                && (next.key.same_signer(key)
                    || next.standby.as_ref().is_some_and(|s| s.same_signer(key)))
        })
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
    Ok(())
}

/// Refuse a work-lane era handover that is not the sender's next LMS era:
/// another family, a key that does not sign or another member holds, or an
/// era that does not start exactly where the current one ends, after the
/// current slot.
fn check_handover_b(
    state: &AccountState,
    ctx: &LaneTxContext,
    next: &LaneKey,
) -> Result<(), LaneTxError> {
    use LaneTxError::Handover as H;
    let current = state
        .settlement
        .work_lane
        .members
        .get(&ctx.sender.0)
        .map(|m| m.key.clone())
        .ok_or(H("only a work-lane member hands over a work-lane key"))?;
    if next.lane() != Lane::B {
        return Err(H("the next key must be a work-lane (LMS) key"));
    }
    check_work_key(state, ctx, next)?;
    if current.same_signer(next) {
        return Err(H("the next key is the current key"));
    }
    let now = current
        .chain_epoch(ctx.height)
        .ok_or(H("the current key has no slot"))?;
    if next.era_start() != current.era_end() {
        return Err(H("an LMS era starts where the current one ends"));
    }
    if next.era_start() <= now {
        return Err(H("the next era must start after the current slot"));
    }
    if key_held_by_another(state, &ctx.sender.0, next) {
        return Err(H("another member holds the next key"));
    }
    Ok(())
}

/// Install every registered next-era key whose era has begun at `height` as
/// its validator's lane A key. Runs at each epoch boundary inside the block
/// transition, and before a handover is registered, so a member never holds
/// two pending eras.
pub fn promote_lane_handovers(state: &mut AccountState, height: u64) {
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
    for (member, key) in due {
        let ldf = &mut state.settlement.ldf;
        ldf.lane_a_next.remove(&member);
        if let Some(standby) = ldf.lane_a_next_standby.remove(&member) {
            ldf.lane_a_standby.insert(member, standby);
        }
        if let Some(v) = state.validators.get_mut(&Address(member)) {
            v.lane_key = key.to_bytes();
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
/// key once the era of the next key covers that checkpoint.
#[must_use]
fn derived_lane_a_at(state: &AccountState, first_signed: Option<u64>) -> super::lanes::LaneSet {
    let work = &state.settlement.work_lane;
    let mut set = super::lanes::LaneSet::new(Lane::A);
    for (address, v) in &state.validators {
        if !v.active || v.slashed || v.jailed || v.stake == 0 {
            continue;
        }
        let handover = first_signed.and_then(|height| {
            state
                .settlement
                .ldf
                .lane_a_next
                .get(&address.0)
                .filter(|next| {
                    next.leaf_map().is_some_and(|map| {
                        map.chain_epoch(height).is_ok_and(|e| e >= map.era_start)
                    })
                })
                .cloned()
        });
        let ldf = &state.settlement.ldf;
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
        &state.settlement.work_lane,
        chain_id,
        height,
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

/// The anchored root of the chain's first heir, when the heir is eligible.
/// An heir whose domain the quantum alarm froze (a classical finality the
/// curve canaries broke, frozen at Isolate) is no longer eligible: its root
/// proves nothing, and no succession reads it.
#[must_use]
pub fn eligible_heir_root(state: &AccountState, chain_id: u64) -> Option<[u8; 32]> {
    super::heir::heir_for_chain(chain_id)
        .and_then(|heir| heir.heir_order.first().copied())
        .filter(|domain| !state.settlement.domain_frozen(*domain))
        .and_then(|domain| state.external_roots.get(&domain).copied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::lanes::{committee_set, select_committee, WorkHcleChain};
    use crate::consensus::ldf::sig::LaneSigner;
    use budlum_budl::lms::LmsHeight;

    const CHAIN: u64 = 1;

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
                    key: LaneSigner::lms(LmsHeight::H5, [4; 32], [4; 16]).key(),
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
        let fresh = LaneSigner::lms(LmsHeight::H5, [4; 32], [4; 16]).key();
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
        let signer = LaneSigner::lms(LmsHeight::H5, [6; 32], [6; 16]);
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
        let held = Err(LaneTxError::WorkKey("another member holds the key"));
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
        let short = LaneSigner::lms(LmsHeight::H5, [4; 32], [4; 16]).key();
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
        assert_eq!(
            reuse.verify(&state),
            Ok(vec![Offender {
                lane: Lane::A,
                member: who.0
            }])
        );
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
        let next_standby =
            LaneSigner::lms_in_era(LmsHeight::H5, [0x18; 32], [0x18; 16], era_end, None).key();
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
        // The set committed at the epoch end whose first checkpoint opens
        // the new era carries the new key with its standby.
        let at_end = derived_lane_a_at(&state, Some(era_end * w));
        let member = at_end.get(&who.0).unwrap();
        assert_eq!(member.key, next);
        assert_eq!(member.standby.as_ref(), Some(&next_standby));

        // The record moves once the era has begun, and not before.
        promote_lane_handovers(&mut state, (era_end - 1) * w);
        assert_eq!(state.validators[&who].lane_key, current.to_bytes());
        promote_lane_handovers(&mut state, era_end * w);
        assert_eq!(state.validators[&who].lane_key, next.to_bytes());
        assert!(state.settlement.ldf.lane_a_next.is_empty());
        assert_eq!(
            state.settlement.ldf.lane_a_standby.get(&who.0),
            Some(&next_standby)
        );
    }

    /// A work-lane handover starts exactly where the LMS era ends; the
    /// committee committed at the boundary before it carries the next key,
    /// and the member's leaf record starts over with the new tree.
    #[test]
    fn a_work_lane_handover_starts_where_the_lms_era_ends() {
        let mut state = AccountState::new();
        let who = Address([4; 32]);
        let (signer, _) = register(&mut state, who, 4);
        let current = signer.key();
        let era_end = current.era_end();
        state.settlement.work_lane.accept_leaf(&who.0, 5).unwrap();
        let next_at = |start: u64| {
            LaneSigner::lms_in_era(LmsHeight::H5, [0x44; 32], [0x44; 16], start, None).key()
        };
        assert!(matches!(
            apply(
                &mut state,
                &ctx(who, 0),
                &LaneTx::HandoverLaneB {
                    next_key: next_at(era_end - 1),
                    next_standby: None,
                },
            ),
            Err(LaneTxError::Handover(_))
        ));
        apply(
            &mut state,
            &ctx(who, 0),
            &LaneTx::HandoverLaneB {
                next_key: next_at(era_end),
                next_standby: None,
            },
        )
        .unwrap();
        let work = &state.settlement.work_lane;
        assert_eq!(
            work.seatable_set_at(9, era_end - 1)
                .get(&who.0)
                .map(|m| &m.key),
            Some(&current)
        );
        assert_eq!(
            work.seatable_set_at(9, era_end).get(&who.0).map(|m| &m.key),
            Some(&next_at(era_end))
        );
        state.settlement.work_lane.promote_handovers(era_end);
        let work = &state.settlement.work_lane;
        let member = &work.members[&who.0];
        assert_eq!(member.key, next_at(era_end));
        assert_eq!(member.last_leaf, None);
        assert!(work.key_is_retired(&current));

        // A standby of the work lane is a BUDL-2 key covering the slot.
        assert!(matches!(
            apply(
                &mut state,
                &ctx(who, 0),
                &LaneTx::SetStandby {
                    key: next_at(era_end + 32),
                },
            ),
            Err(LaneTxError::Standby(_))
        ));
        let mut late = ctx(who, 0);
        late.height = era_end;
        let standby_key = LaneSigner::lane_a_from_chain(
            crate::consensus::ldf::sig::BudlRow::TestFast,
            [0x45; 32],
            1,
            era_end,
            None,
        )
        .unwrap()
        .key();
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

        promote_lane_handovers(&mut state, covers - 1);
        assert_eq!(state.validators[&who].lane_key, first.to_bytes());
        promote_lane_handovers(&mut state, covers);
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
        promote_lane_handovers(&mut state, (now + 3) * window);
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
        let lane_b = l.sb[1..]
            .iter_mut()
            .map(|(id, s)| LaneAttestation {
                member: *id,
                signature: s.sign(10, &mb).unwrap(),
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
