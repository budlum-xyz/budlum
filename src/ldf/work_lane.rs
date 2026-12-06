//! The work lane (8.2, 8.3): membership, lane disjointness, the committee,
//! the SHA-256 hash-chain election of lock candidates, work credit and the
//! reward split.
//!
//! The work lane is a second bonded committee. Its "work" gives order and a
//! time proof (the delay ladder) but no Sybil resistance: seats come from
//! the bond. Work credit only arises from protocol-assigned tasks (a lock
//! that entered the ledger, an attestation that entered the ledger, an
//! accepted proof task); user-originated tasks never produce credit.
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (docs/pq/LDF_DESIGN.md section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use super::hash::sha_tagged;
use super::params::{LaneParam, LaneParams};
use super::LdfError;
use crate::crypto::lms::counter::CounterState;
use crate::crypto::lms::tree::PublicKey as LmsPublicKey;

/// Domain tag of a link of a work-lane validator's hash chain (SHA-256:
/// the work lane stays in the SHA-2 family).
pub const TAG_WORK_LINK: &[u8] = b"BDLM_HCLE_WORK_LINK_V1";
/// Domain tag of a work-lane eligibility output.
pub const TAG_WORK_RANK: &[u8] = b"BDLM_HCLE_WORK_RANK_V1";
/// Domain tag of the committee draw.
pub const TAG_COMMITTEE: &[u8] = b"BDLM_LDF_COMMITTEE_V1";

/// The lane a validator is bonded to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Lane {
    /// The signing lane (proof of stake, BLS and BPQS-2).
    Signing,
    /// The work lane (delay ladder and LMS).
    Work,
}

/// A work-lane validator's record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkValidator {
    /// The validator's address.
    pub address: [u8; 32],
    /// Its LMS public key bytes.
    pub lms_pk: Vec<u8>,
    /// Its LMS counter state.
    pub counter: CounterState,
    /// A pending next LMS key (rotation), effective at the epoch boundary.
    pub pending_lms_pk: Option<Vec<u8>>,
    /// Its committed hash-chain anchor (SHA-256 chain).
    pub hcle_anchor: [u8; 32],
    /// Bond, in base units.
    pub bond: u128,
    /// Work credit by epoch inside the window. Ordered: consensus data.
    pub credit: BTreeMap<u64, u64>,
}

impl WorkValidator {
    /// Credit inside the window ending at `epoch`.
    #[must_use]
    pub fn credit_in_window(&self, epoch: u64, window: u64) -> u64 {
        let from = epoch.saturating_sub(window.saturating_sub(1));
        self.credit
            .range(from..=epoch)
            .map(|(_, c)| *c)
            .fold(0u64, u64::saturating_add)
    }

    /// The LMS key.
    ///
    /// # Errors
    ///
    /// [`LdfError::Lms`] for a malformed key.
    pub fn key(&self) -> Result<LmsPublicKey, LdfError> {
        LmsPublicKey::from_bytes(&self.lms_pk).map_err(LdfError::Lms)
    }
}

/// What earns work credit. Only protocol-assigned tasks do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CreditTask {
    /// A block lock that entered the ledger.
    LockInLedger,
    /// A checkpoint attestation that entered the ledger.
    AttestationInLedger,
    /// An accepted epoch-proof task.
    AcceptedProof,
}

impl CreditTask {
    /// Credit units the task earns.
    #[must_use]
    pub const fn units(self) -> u64 {
        match self {
            Self::LockInLedger => 2,
            Self::AttestationInLedger => 1,
            Self::AcceptedProof => 8,
        }
    }
}

/// The registry of both lanes' memberships, enforcing disjointness and
/// epoch-boundary lane changes. Ordered maps: consensus data.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneRegistry {
    signing: BTreeSet<[u8; 32]>,
    #[serde(with = "crate::core::map_keys")]
    work: BTreeMap<[u8; 32], WorkValidator>,
    /// Lane changes waiting for the next epoch boundary.
    #[serde(with = "crate::core::map_keys")]
    pending_changes: BTreeMap<[u8; 32], (Lane, u64)>,
}

impl LaneRegistry {
    /// The lane `address` is bonded to now.
    #[must_use]
    pub fn lane_of(&self, address: &[u8; 32]) -> Option<Lane> {
        if self.signing.contains(address) {
            Some(Lane::Signing)
        } else if self.work.contains_key(address) {
            Some(Lane::Work)
        } else {
            None
        }
    }

    /// Bond `address` to the signing lane.
    ///
    /// # Errors
    ///
    /// [`LdfError::Lane`] when the address is already in the work lane.
    pub fn join_signing(&mut self, address: [u8; 32]) -> Result<(), LdfError> {
        if self.work.contains_key(&address) {
            return Err(LdfError::Lane("an address is never in both lanes"));
        }
        self.signing.insert(address);
        Ok(())
    }

    /// Bond a validator to the work lane.
    ///
    /// # Errors
    ///
    /// [`LdfError::Lane`] when the address is already in the signing lane or
    /// the bond is below `min_bond`; [`LdfError::Lms`] for a malformed key.
    pub fn join_work(&mut self, v: WorkValidator, min_bond: u128) -> Result<(), LdfError> {
        if self.signing.contains(&v.address) {
            return Err(LdfError::Lane("an address is never in both lanes"));
        }
        if v.bond < min_bond {
            return Err(LdfError::Lane("bond below the role minimum"));
        }
        v.key()?;
        self.work.insert(v.address, v);
        Ok(())
    }

    /// Request a lane change: unbond and bond in the other lane. It takes
    /// effect only at the start of `effective_epoch`, which must be a later
    /// epoch than `current_epoch`.
    ///
    /// # Errors
    ///
    /// [`LdfError::Lane`] for an unknown address, the same lane, or an
    /// effective epoch that is not in the future.
    pub fn request_lane_change(
        &mut self,
        address: [u8; 32],
        to: Lane,
        current_epoch: u64,
        effective_epoch: u64,
    ) -> Result<(), LdfError> {
        let from = self
            .lane_of(&address)
            .ok_or(LdfError::Lane("unknown validator"))?;
        if from == to {
            return Err(LdfError::Lane("already in that lane"));
        }
        if effective_epoch <= current_epoch {
            return Err(LdfError::Lane(
                "a lane change takes effect only at a later epoch boundary",
            ));
        }
        self.pending_changes.insert(address, (to, effective_epoch));
        Ok(())
    }

    /// Apply the lane changes due at the start of `epoch`. A validator that
    /// moves to the work lane needs a work record (`work_record`) carrying
    /// its LMS key; one without stays where it is.
    pub fn enter_epoch(
        &mut self,
        epoch: u64,
        mut work_record: impl FnMut(&[u8; 32]) -> Option<WorkValidator>,
    ) -> Vec<([u8; 32], Lane)> {
        let due: Vec<_> = self
            .pending_changes
            .iter()
            .filter(|(_, (_, e))| *e <= epoch)
            .map(|(a, (l, _))| (*a, *l))
            .collect();
        let mut applied = Vec::new();
        for (address, to) in due {
            self.pending_changes.remove(&address);
            match to {
                Lane::Signing => {
                    self.work.remove(&address);
                    self.signing.insert(address);
                    applied.push((address, to));
                }
                Lane::Work => {
                    if let Some(rec) = work_record(&address) {
                        if rec.key().is_ok() {
                            self.signing.remove(&address);
                            self.work.insert(address, rec);
                            applied.push((address, to));
                        }
                    }
                }
            }
        }
        // Pending LMS key rotations also land at the boundary.
        for v in self.work.values_mut() {
            if let Some(next) = v.pending_lms_pk.take() {
                v.lms_pk = next;
                v.counter = CounterState::fresh();
            }
        }
        applied
    }

    /// A work-lane validator.
    #[must_use]
    pub fn work_validator(&self, address: &[u8; 32]) -> Option<&WorkValidator> {
        self.work.get(address)
    }

    /// Record work credit for a protocol-assigned task.
    ///
    /// # Errors
    ///
    /// [`LdfError::Lane`] for an address outside the work lane.
    pub fn credit(
        &mut self,
        address: &[u8; 32],
        epoch: u64,
        task: CreditTask,
    ) -> Result<(), LdfError> {
        let v = self.work.get_mut(address).ok_or(LdfError::Lane(
            "credit for an address outside the work lane",
        ))?;
        let e = v.credit.entry(epoch).or_insert(0);
        *e = e.saturating_add(task.units());
        Ok(())
    }

    /// Drop credit older than the window ending at `epoch`.
    pub fn prune_credit(&mut self, epoch: u64, window: u64) {
        let from = epoch.saturating_sub(window.saturating_sub(1));
        for v in self.work.values_mut() {
            v.credit = v.credit.split_off(&from);
        }
    }

    /// Validators eligible for a committee seat at `epoch`: bond at or above
    /// the minimum and, after the bootstrap epochs, credit in the window at
    /// or above `WorkCreditMin`.
    #[must_use]
    pub fn eligible(&self, epoch: u64, min_bond: u128, params: &LaneParams) -> Vec<&WorkValidator> {
        let bootstrap = epoch < params.get(LaneParam::WorkBootstrapEpochs);
        let window = params.get(LaneParam::WorkCreditWindowEpochs);
        let min_credit = params.get(LaneParam::WorkCreditMin);
        self.work
            .values()
            .filter(|v| v.bond >= min_bond)
            .filter(|v| {
                bootstrap || v.credit_in_window(epoch.saturating_sub(1), window) >= min_credit
            })
            .collect()
    }
}

/// The next link of a work-lane hash chain (SHA-256).
#[must_use]
pub fn work_next_link(validator: &[u8; 32], x: &[u8; 32]) -> [u8; 32] {
    sha_tagged(TAG_WORK_LINK, &[validator, x])
}

/// Whether `reveal` is the preimage of `commitment` on `validator`'s chain.
#[must_use]
pub fn work_reveal_matches(validator: &[u8; 32], commitment: &[u8; 32], reveal: &[u8; 32]) -> bool {
    work_next_link(validator, reveal) == *commitment
}

/// A lock candidate's eligibility output for `(height, round)` under the
/// epoch seed. The block content and the ladder tip never enter it: the
/// seed comes from reveals two epochs back (8.3).
#[must_use]
pub fn work_rank_output(
    seed: &[u8; 32],
    height: u64,
    round: u32,
    validator: &[u8; 32],
    reveal: &[u8; 32],
) -> [u8; 32] {
    sha_tagged(
        TAG_WORK_RANK,
        &[
            seed,
            &height.to_be_bytes(),
            &round.to_be_bytes(),
            validator,
            reveal,
        ],
    )
}

/// Rank the lock candidates of `(height, round)`: the lowest outputs first,
/// at most `max_ranks`. Every eligible work-lane validator may lead a lock;
/// the leader is not limited to the committee.
#[must_use]
pub fn rank_candidates(
    seed: &[u8; 32],
    height: u64,
    round: u32,
    reveals: &[([u8; 32], [u8; 32])],
    max_ranks: usize,
) -> Vec<[u8; 32]> {
    let mut scored: Vec<([u8; 32], [u8; 32])> = reveals
        .iter()
        .map(|(v, r)| (work_rank_output(seed, height, round, v, r), *v))
        .collect();
    scored.sort();
    scored.into_iter().take(max_ranks).map(|(_, v)| v).collect()
}

/// The committee seats at the opening: `min(32, 2 * work validators)`.
#[must_use]
pub fn opening_seats(work_validators: u64) -> u64 {
    work_validators.saturating_mul(2).min(32)
}

/// Draw the epoch committee: `seats` draws, bond-weighted, from the epoch
/// seed, at most `per_validator` seats per validator. Returns the seat
/// holders in seat order.
#[must_use]
pub fn draw_committee(
    seed: &[u8; 32],
    epoch: u64,
    eligible: &[(&[u8; 32], u128)],
    seats: u64,
    per_validator: u64,
) -> Vec<[u8; 32]> {
    let mut pool: Vec<(&[u8; 32], u128)> =
        eligible.iter().filter(|(_, b)| *b > 0).copied().collect();
    pool.sort_by(|a, b| a.0.cmp(b.0));
    let mut held: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let mut out = Vec::new();
    let mut draw: u64 = 0;
    while (out.len() as u64) < seats && !pool.is_empty() {
        let total: u128 = pool.iter().map(|(_, b)| *b).sum();
        let r = sha_tagged(
            TAG_COMMITTEE,
            &[seed, &epoch.to_be_bytes(), &draw.to_be_bytes()],
        );
        draw = draw.saturating_add(1);
        let mut wide = [0u8; 16];
        for (slot, byte) in wide.iter_mut().zip(r.iter()) {
            *slot = *byte;
        }
        let mut point = u128::from_be_bytes(wide) % total;
        let mut chosen = 0usize;
        for (i, (_, b)) in pool.iter().enumerate() {
            if point < *b {
                chosen = i;
                break;
            }
            point -= *b;
        }
        let Some(&(who, _)) = pool.get(chosen) else {
            break;
        };
        let who = *who;
        out.push(who);
        let h = held.entry(who).or_insert(0);
        *h += 1;
        if *h >= per_validator {
            pool.remove(chosen);
        }
    }
    out
}

/// The work lane's reward for one epoch and how it splits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct WorkReward {
    /// To the proposers who included locks (1/8).
    pub proposers: u128,
    /// To lock leaders.
    pub lock_leaders: u128,
    /// To attesters.
    pub attesters: u128,
    /// To the prover; zero when no proof was delivered (its share goes to
    /// the attesters).
    pub prover: u128,
}

impl WorkReward {
    /// The sum of every share: never more than what came in.
    #[must_use]
    pub const fn total(&self) -> u128 {
        self.proposers + self.lock_leaders + self.attesters + self.prover
    }
}

/// Split the work lane's epoch reward: `WorkFeeShareBps` of the net fee and
/// `WorkShareOfConsensusBps` of the consensus share of the existing reward
/// pool's epoch payout. No new issuance and no new pool. One eighth goes to
/// the proposers who included locks; the rest splits 2 : 4 : 1 between lock
/// leaders, attesters and the prover. Rounding dust stays with the
/// attesters, so the shares sum exactly to the work lane's income.
#[must_use]
pub fn split_work_reward(
    net_fee: u128,
    consensus_payout: u128,
    params: &LaneParams,
    prover_delivered: bool,
) -> WorkReward {
    let fee = net_fee.saturating_mul(u128::from(params.get(LaneParam::WorkFeeShareBps))) / 10_000;
    let cons = consensus_payout
        .saturating_mul(u128::from(params.get(LaneParam::WorkShareOfConsensusBps)))
        / 10_000;
    let income = fee.saturating_add(cons);
    let proposers = income / 8;
    let rest = income - proposers;
    let lock_leaders = rest * 2 / 7;
    let prover_share = rest / 7;
    let (prover, attesters) = if prover_delivered {
        (prover_share, rest - lock_leaders - prover_share)
    } else {
        (0, rest - lock_leaders)
    };
    WorkReward {
        proposers,
        lock_leaders,
        attesters,
        prover,
    }
}
