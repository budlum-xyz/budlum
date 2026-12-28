//! The two local lanes: membership, weights, the work-lane committee and the
//! disjointness rule.
//!
//! * **Lane A** is the stake lane: the `PoS` validator set, weighted by stake.
//! * **Lane B** is the work lane: accounts registered under
//!   [`crate::registry::roles::WORK_VALIDATOR`] (`RoleId` 10), each with its
//!   own bond, an LMS (SHA-256) key and a SHA-256 HCLE chain commitment. Each
//!   epoch a committee of [`super::params::LdfParams::committee_seats`] seats
//!   is drawn from it, at most
//!   [`super::params::WORK_SEATS_PER_VALIDATOR`] seats per member.
//!
//! The lanes are disjoint: no account and no key sits in both. The
//! intersection of two weighted sets is measured in basis points of the
//! smaller set's weight ([`intersection_bps`]); for the two lanes it must be
//! zero, for two echo domains of one family it is capped.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize as _;

use super::params::{LdfParams, WORK_SEATS_PER_VALIDATOR};
use super::sig::{Lane, LaneKey};
use crate::consensus::global_block::LANE_SET_DOMAIN;
use crate::core::hash::hash_fields_bytes;
use crate::core::module_tree::KeyedMerkle;

/// One member of a lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneMember {
    /// The member's account id.
    pub id: [u8; 32],
    /// Its weight: stake on lane A, bond on lane B.
    pub weight: u128,
    /// Its lane key.
    pub key: LaneKey,
    /// The key the export profiles verify a lane A member by: its BLS12-381
    /// public key (96-byte compressed G2), the one an EVM or a `CosmWasm`
    /// target can check with a pairing. Empty for lane B and for a member
    /// without one; the leaf commits it only when present.
    #[serde(default)]
    pub export_key: Vec<u8>,
    /// The member's key of the next era, once it registered one, of the same
    /// lane as `key`. An LMS era never overlaps the one before it and ends in
    /// the middle of an epoch, and a set holds its seats at least to the end
    /// of the epoch: from the slot `key`'s era ends at, the member signs with
    /// this one ([`Self::live_key`]). The leaf commits it when present.
    #[serde(default)]
    pub next: Option<LaneKey>,
    /// The member's standby key, from the other hash family than `key`
    /// (LMS behind a lane A BUDL-2 key, BUDL-2 behind a lane B LMS key). The
    /// lane signs with it from the checkpoint the primary's scheme is
    /// disabled at ([`Self::live_key`]). The leaf commits it when present.
    #[serde(default)]
    pub standby: Option<LaneKey>,
}

impl LaneMember {
    fn leaf(&self) -> [u8; 32] {
        let weight = self.weight.to_le_bytes();
        let key = self.key.digest();
        let next = self.next.as_ref().map(LaneKey::digest);
        let standby = self.standby.as_ref().map(LaneKey::digest);
        let mut fields: Vec<&[u8]> = vec![b"BDLM_LANE_MEMBER_V1", &self.id, &weight, &key];
        if !self.export_key.is_empty() {
            fields.push(&self.export_key);
        }
        if let Some(next) = &next {
            fields.push(b"next");
            fields.push(next);
        }
        if let Some(standby) = &standby {
            fields.push(b"standby");
            fields.push(standby);
        }
        hash_fields_bytes(&fields)
    }

    /// The key the member signs with at chain height `height` when the
    /// schemes in `dead` are disabled: its primary if that scheme signs and
    /// its era covers the slot of `height`, else its next-era key and then
    /// its standby on the same terms, else none. A member with no live key is
    /// not live: it carries no weight and no signature of it counts.
    #[must_use]
    pub fn live_key(&self, height: u64, dead: &BTreeSet<u16>) -> Option<&LaneKey> {
        let live = |key: &LaneKey| {
            !dead.contains(&key.scheme_id().0)
                && key
                    .chain_epoch(height)
                    .is_some_and(|slot| key.covers_slot(slot))
        };
        self.keys().find(|key| live(key))
    }

    /// Every key of the member, in the order it signs with them: the
    /// primary, the next era's and the standby.
    pub fn keys(&self) -> impl Iterator<Item = &LaneKey> {
        std::iter::once(&self.key)
            .chain(self.next.as_ref())
            .chain(self.standby.as_ref())
    }

    /// Verify a finality-role signature the member made over `message` at a
    /// slot of `from_height` or later, under the key it signs with at that
    /// slot, and return the height of the slot.
    ///
    /// # Errors
    ///
    /// [`super::sig::LaneSigError`] when no live key of the member gives such
    /// a signature.
    pub fn verify_from(
        &self,
        from_height: u64,
        message: &[u8],
        signature: &[u8],
        dead: &BTreeSet<u16>,
    ) -> Result<u64, super::sig::LaneSigError> {
        use super::sig::{LaneRole, LaneSigError};
        let mut refused = LaneSigError::WrongLeaf;
        for key in self.keys() {
            let Some(first) = key.chain_epoch(from_height) else {
                continue;
            };
            match key.verify_in_slots(LaneRole::Finality, first, u64::MAX, message, signature) {
                Ok((_, slot)) => {
                    let height = slot.saturating_mul(key.window());
                    if self.live_key(height, dead) == Some(key) {
                        return Ok(height);
                    }
                }
                Err(e) => refused = e,
            }
        }
        Err(refused)
    }
}

/// Why a lane write or a quorum check was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneError {
    /// The key belongs to the other lane.
    WrongLane,
    /// A member with no weight.
    ZeroWeight,
    /// The account or key already sits in the other lane.
    NotDisjoint([u8; 32]),
    /// The bond is below the work-lane floor.
    BondTooLow { have: u128, need: u128 },
    /// The member is not registered.
    Unknown([u8; 32]),
    /// A standby key of the member's own family: it would fall with the
    /// primary.
    StandbyFamily,
    /// A next-era key of the other lane.
    NextFamily,
    /// A lane B leaf that is not above the last accepted one.
    LeafReused {
        member: [u8; 32],
        last: u64,
        got: u64,
    },
    /// A lane A signature at a chain epoch the leaf map already holds for
    /// the member: a BUDL-2 leaf is spent once.
    EpochSpent {
        member: [u8; 32],
        last: u64,
        got: u64,
    },
    /// A network genesis may not carry a test key.
    TestKey([u8; 32]),
    /// Fewer members than the network floor.
    TooFew {
        lane: Lane,
        have: usize,
        need: usize,
    },
}

/// The members of one lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneSet {
    /// Which lane.
    pub lane: Lane,
    /// Members by account id.
    #[serde(with = "crate::core::map_keys")]
    pub members: BTreeMap<[u8; 32], LaneMember>,
}

impl LaneSet {
    /// An empty set of `lane`.
    #[must_use]
    pub const fn new(lane: Lane) -> Self {
        Self {
            lane,
            members: BTreeMap::new(),
        }
    }

    /// Add or replace a member.
    ///
    /// # Errors
    ///
    /// [`LaneError::WrongLane`] for a key of the other lane,
    /// [`LaneError::ZeroWeight`] for a member without weight,
    /// [`LaneError::NextFamily`] for a next-era key of the other lane and
    /// [`LaneError::StandbyFamily`] for a standby of the lane's own family.
    pub fn insert(&mut self, member: LaneMember) -> Result<(), LaneError> {
        if member.key.lane() != self.lane {
            return Err(LaneError::WrongLane);
        }
        if member.weight == 0 {
            return Err(LaneError::ZeroWeight);
        }
        if member
            .next
            .as_ref()
            .is_some_and(|next| next.lane() != self.lane)
        {
            return Err(LaneError::NextFamily);
        }
        if member
            .standby
            .as_ref()
            .is_some_and(|standby| standby.lane() == member.key.lane())
        {
            return Err(LaneError::StandbyFamily);
        }
        self.members.insert(member.id, member);
        Ok(())
    }

    /// The set as it signs at chain height `height` with the schemes in
    /// `dead` disabled: each member with its live key in place of its
    /// primary ([`LaneMember::live_key`]), and without the members that have
    /// none. Its weight is the live weight quorums are measured against.
    #[must_use]
    pub fn live_view(&self, height: u64, dead: &BTreeSet<u16>) -> Self {
        let members = self
            .members
            .iter()
            .filter_map(|(id, member)| {
                let key = member.live_key(height, dead)?.clone();
                Some((
                    *id,
                    LaneMember {
                        key,
                        next: None,
                        standby: None,
                        ..member.clone()
                    },
                ))
            })
            .collect();
        Self {
            lane: self.lane,
            members,
        }
    }

    /// The scheme ids of every key of the set.
    #[must_use]
    pub fn scheme_ids(&self) -> BTreeSet<u16> {
        self.members
            .values()
            .flat_map(LaneMember::keys)
            .map(|key| key.scheme_id().0)
            .collect()
    }

    /// The member `id`.
    #[must_use]
    pub fn get(&self, id: &[u8; 32]) -> Option<&LaneMember> {
        self.members.get(id)
    }

    /// How many members.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// The total weight.
    #[must_use]
    pub fn total_weight(&self) -> u128 {
        self.members
            .values()
            .fold(0u128, |acc, m| acc.saturating_add(m.weight))
    }

    /// The weight of the distinct members among `ids`; unknown ids count 0.
    pub fn weight_of<'a>(&self, ids: impl IntoIterator<Item = &'a [u8; 32]>) -> u128 {
        let distinct: BTreeSet<&[u8; 32]> = ids.into_iter().collect();
        distinct
            .into_iter()
            .filter_map(|id| self.members.get(id))
            .fold(0u128, |acc, m| acc.saturating_add(m.weight))
    }

    /// Whether `weight` is at least two thirds of the set's weight.
    #[must_use]
    pub fn reaches_two_thirds(&self, weight: u128) -> bool {
        crate::consensus::quorum_math::reaches_two_thirds(weight, self.total_weight())
    }

    /// Whether `weight` is more than one third of the set's weight.
    #[must_use]
    pub fn exceeds_one_third(&self, weight: u128) -> bool {
        crate::consensus::quorum_math::exceeds_one_third(weight, self.total_weight())
    }

    /// The set root, the value the header's `lane_set_roots` carries.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(LANE_SET_DOMAIN);
        // By the row's key, which is what every lookup goes by; the leaf
        // names the member itself.
        for (id, member) in &self.members {
            tree.insert(id.to_vec(), member.leaf());
        }
        tree.root()
    }

    /// The `(id, weight)` pairs, for intersection measurement.
    #[must_use]
    pub fn weights(&self) -> BTreeMap<[u8; 32], u128> {
        self.members.iter().map(|(id, m)| (*id, m.weight)).collect()
    }

    /// Refuse a set a network genesis may not carry: a test key, or fewer
    /// members than `min_members`.
    ///
    /// # Errors
    ///
    /// [`LaneError::TestKey`] or [`LaneError::TooFew`].
    pub fn check_network(&self, min_members: usize) -> Result<(), LaneError> {
        if let Some(m) = self.members.values().find(|m| !m.key.is_production()) {
            return Err(LaneError::TestKey(m.id));
        }
        if self.members.len() < min_members {
            return Err(LaneError::TooFew {
                lane: self.lane,
                have: self.members.len(),
                need: min_members,
            });
        }
        Ok(())
    }
}

/// Refuse two lanes that share an account or a key.
///
/// # Errors
///
/// [`LaneError::NotDisjoint`] with the shared account id.
pub fn check_disjoint(a: &LaneSet, b: &LaneSet) -> Result<(), LaneError> {
    let keys_a: Vec<&LaneKey> = a.members.values().flat_map(LaneMember::keys).collect();
    for member in b.members.values() {
        if a.members.contains_key(&member.id) || holds_a_signer_of(member, &keys_a) {
            return Err(LaneError::NotDisjoint(member.id));
        }
    }
    Ok(())
}

/// Whether one of `member`'s keys names a signer among `held`.
fn holds_a_signer_of(member: &LaneMember, held: &[&LaneKey]) -> bool {
    member
        .keys()
        .any(|key| held.iter().any(|other| other.same_signer(key)))
}

/// `lane_a` without any member the committee also seats, by account or by
/// key ([`check_disjoint`]): the lanes are two houses, and one signer sitting
/// in both would be counted by each.
#[must_use]
pub fn without_shared_members(mut lane_a: LaneSet, committee: &LaneSet) -> LaneSet {
    let seated: Vec<&LaneKey> = committee
        .members
        .values()
        .flat_map(LaneMember::keys)
        .collect();
    lane_a.members.retain(|account, member| {
        !committee.members.contains_key(account) && !holds_a_signer_of(member, &seated)
    });
    lane_a
}

/// `next` filled up to `floor` members live at `height` (with the schemes in
/// `dead` disabled) from the members of `seated` it leaves out.
///
/// A lane below its floor is counted in no certificate, and a lane set is
/// handed over by a certificate alone: a set below the floor could never be
/// replaced and finality would stop for good. A member that leaves, is
/// suspended or is jailed therefore keeps its seat until another one takes it.
/// The members in `last_resort` (slashed ones) are taken after all others and
/// weigh one unit, then the heavier one first, then the lower id. A member that
/// `other`, the other lane, holds is never taken.
#[must_use]
pub fn hold_floor(
    mut next: LaneSet,
    seated: &LaneSet,
    other: &LaneSet,
    last_resort: &BTreeSet<[u8; 32]>,
    (height, dead): (u64, &BTreeSet<u16>),
    floor: usize,
) -> LaneSet {
    let mut missing = floor.saturating_sub(next.live_view(height, dead).len());
    if missing == 0 {
        return next;
    }
    let mut leaving: Vec<LaneMember> = without_shared_members(seated.clone(), other)
        .members
        .into_values()
        .filter(|m| !next.members.contains_key(&m.id) && m.live_key(height, dead).is_some())
        .collect();
    leaving.sort_by_key(|m| {
        (
            last_resort.contains(&m.id),
            std::cmp::Reverse(m.weight),
            m.id,
        )
    });
    for mut member in leaving {
        if missing == 0 {
            break;
        }
        if last_resort.contains(&member.id) {
            member.weight = 1;
        }
        if next.insert(member).is_ok() {
            missing -= 1;
        }
    }
    next
}

/// The intersection of two weighted sets, in basis points of the smaller
/// set's weight: `10_000 * Σ min(wa, wb) / min(W_a, W_b)` over shared ids.
#[must_use]
pub fn intersection_bps(a: &BTreeMap<[u8; 32], u128>, b: &BTreeMap<[u8; 32], u128>) -> u16 {
    let total_a: u128 = a.values().sum();
    let total_b: u128 = b.values().sum();
    let smaller = total_a.min(total_b);
    if smaller == 0 {
        return 0;
    }
    let shared: u128 = a
        .iter()
        .filter_map(|(id, wa)| b.get(id).map(|wb| (*wa).min(*wb)))
        .sum();
    let bps = shared.saturating_mul(10_000) / smaller;
    u16::try_from(bps.min(10_000)).unwrap_or(10_000)
}

/// A registered work-lane member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkMember {
    /// Its own bond, separate from any stake.
    pub bond: u128,
    /// Its LMS key (lane B).
    pub key: LaneKey,
    /// The head of its SHA-256 HCLE chain; each lock it leads opens one link.
    pub hcle_commitment: [u8; 32],
    /// The highest leaf the chain accepted from it, counted along the whole
    /// lane ([`LaneKey::lane_leaf`]): the count goes on when the key of one
    /// era hands over to the next.
    pub last_leaf: Option<u64>,
    /// The other leaves accepted within `LEAF_REORDER_WINDOW` below
    /// `last_leaf`, ascending. A lock and a checkpoint attestation of one
    /// member are signed at about the same time but land in blocks in
    /// either order, so a leaf a little below the highest is still taken
    /// once.
    #[serde(default)]
    pub recent_leaves: Vec<u64>,
    /// Work credit earned by locks and attestations.
    pub work_credit: u128,
    /// The epoch it joined; 0 for a genesis member. A member that joins by
    /// transaction is recorded from epoch 1 on, so 0 always means the member
    /// was fixed before any seed existed ([`WorkLaneState::seatable_set_at`]).
    pub joined_epoch: u64,
    /// Its standby key: a BUDL-2 key the lane signs with once the LMS
    /// scheme is disabled ([`LaneMember::live_key`]).
    #[serde(default)]
    pub standby: Option<LaneKey>,
}

/// One coming era of a work-lane member's keys (`LaneTx::HandoverLaneB`),
/// waiting for its era to begin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkHandover {
    /// The LMS key; its era starts where the one before it ends.
    pub key: LaneKey,
    /// The standby key that comes with it, if the handover names one; else
    /// the standby before it stays.
    pub standby: Option<LaneKey>,
}

/// How many eras ahead a work-lane member can register its keys. A handover
/// is signed by the member's account wallet, which its node does not hold, so
/// a member registers a stretch of eras at once.
pub const MAX_WORK_ERAS_AHEAD: usize = 8;

/// A lane key a member signed with before, or announced and replaced. Its
/// signatures stay slashable for as long as the bond behind them can be
/// taken, so the chain keeps the key for that long.
///
/// exposed for: the finality state's `past_keys`, which snapshots carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PastKey {
    /// The lane it signed on. A member that changed lanes keeps keys of both,
    /// and each lane's bond answers for its own.
    pub lane: Lane,
    /// The key.
    pub key: LaneKey,
    /// The epoch from which no evidence under it is taken any more.
    pub until_epoch: u64,
}

/// A BLS vote key a validator replaced: what it voted twice under it stays an
/// offence for as long as its bond can be taken.
///
/// exposed for: the finality state's `past_bls_keys`, which snapshots carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PastBlsKey {
    /// The public key.
    pub key: Vec<u8>,
    /// The epoch from which no evidence under it is taken any more.
    pub until_epoch: u64,
}

/// How far below a member's highest accepted lane B leaf another leaf of it
/// is still taken (once).
const LEAF_REORDER_WINDOW: u64 = 64;

/// How many epochs after it joined a member can first be drawn into the
/// committee.
///
/// The committee of epoch `n` is drawn during epoch `n - 1` with that
/// epoch's seed, which hashes the reveals of epoch
/// `n - 1 - SEED_LOOKBACK_EPOCHS`. A member that joins once those reveals are
/// public can try account addresses until the draw favours them, so it has to
/// have joined in an earlier epoch than the reveals.
const WORK_SEAT_DELAY_EPOCHS: u64 = crate::consensus::epoch_seed::SEED_LOOKBACK_EPOCHS + 2;

/// Whether `leaf` may still be taken from a member whose highest accepted
/// lane B leaf is `last` and whose other leaves of the reorder window are
/// `recent`: once only, above the highest or a little below it.
fn leaf_is_open(last: u64, recent: &[u64], leaf: u64) -> bool {
    leaf > last
        || (leaf != last
            && last - leaf < LEAF_REORDER_WINDOW
            && recent.binary_search(&leaf).is_err())
}

/// Record an open `leaf` as spent.
fn spend_leaf(last: &mut Option<u64>, recent: &mut Vec<u64>, leaf: u64) {
    let highest = match *last {
        None => leaf,
        Some(highest) if leaf > highest => {
            recent.push(highest);
            leaf
        }
        Some(highest) => {
            let at = recent.partition_point(|l| *l < leaf);
            recent.insert(at, leaf);
            highest
        }
    };
    *last = Some(highest);
    recent.retain(|l| highest - *l < LEAF_REORDER_WINDOW);
}

/// A member that left the work lane, waiting for its bond.
///
/// It keeps its seat until the lanes hand over, and what it attests until
/// then still counts: its bond answers for it. So the chain goes on keeping
/// its leaf record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkExit {
    /// The bond, still slashable.
    pub bond: u128,
    /// The key it signed with, so evidence against it still verifies.
    pub key: LaneKey,
    /// The epoch from which the bond can be withdrawn.
    pub release_epoch: u64,
    /// The highest leaf the chain accepted from it, as [`WorkMember`] counts
    /// them.
    #[serde(default)]
    pub last_leaf: Option<u64>,
    /// The other leaves of the reorder window, as [`WorkMember`] keeps them.
    #[serde(default)]
    pub recent_leaves: Vec<u64>,
}

/// This type is exposed for readers of the `next_hcle` field(s) that carry it.
///
/// The head of a fresh HCLE chain, waiting for the epoch it takes effect in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWorkHcle {
    /// The new head.
    pub commitment: [u8; 32],
    /// The epoch from which locks open it.
    pub from_epoch: u64,
}

/// A slashed work bond waiting to be destroyed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkSlash {
    /// The offender.
    pub member: [u8; 32],
    /// The slashed bond.
    pub amount: u128,
    /// The evidence digest.
    pub evidence: [u8; 32],
    /// The height of the block that carried the evidence.
    pub recorded_height: u64,
    /// The epoch from which it may be destroyed.
    pub execute_epoch: u64,
}

/// The work-lane state: the `work_lane_v1` leaf of the Module Root Tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkLaneState {
    /// Members by account id.
    #[serde(with = "crate::core::map_keys")]
    pub members: BTreeMap<[u8; 32], WorkMember>,
    /// Members that left, by account id.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub exits: BTreeMap<[u8; 32], WorkExit>,
    /// Slashed bonds waiting for the execution delay.
    #[serde(default)]
    pub slashes: Vec<WorkSlash>,
    /// Digests of evidence already used.
    #[serde(default)]
    pub used_evidence: std::collections::BTreeSet<[u8; 32]>,
    /// New HCLE heads by member, each waiting for the epoch after the one it
    /// was registered in.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub next_hcle: BTreeMap<[u8; 32], PendingWorkHcle>,
    /// Digests of the trees ([`LaneKey::tree_digest`]) of the lane keys whose
    /// era or membership ended, by handover, withdrawal or slashing. Such a
    /// tree never signs again, for this member or another one: its spent
    /// leaves would be open again.
    #[serde(default)]
    pub retired_keys: BTreeSet<[u8; 32]>,
    /// The keys of the coming eras by member ([`WorkHandover`]), in era order,
    /// at most [`MAX_WORK_ERAS_AHEAD`]; a member takes them at the first epoch
    /// boundary at or past their era start ([`Self::promote_handovers`]).
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub next_keys: BTreeMap<[u8; 32], Vec<WorkHandover>>,
}

/// The smallest work-lane bond on any chain.
pub(crate) const MIN_WORK_BOND: u128 = 10_000;

/// The work-lane bond floor of `chain_id`: the network's validator minimum
/// stake (1,000 BUD on testnet), so the two lanes ask the same bond, and never
/// below `MIN_WORK_BOND`.
#[must_use]
pub fn work_bond_floor(chain_id: u64) -> u128 {
    crate::core::chain_config::Network::from_chain_id(chain_id).map_or(MIN_WORK_BOND, |network| {
        MIN_WORK_BOND.max(u128::from(network.min_stake()))
    })
}

impl WorkLaneState {
    /// Register `id` in the work lane.
    ///
    /// # Errors
    ///
    /// [`LaneError::WrongLane`] for a key that is not an LMS key,
    /// [`LaneError::BondTooLow`] below `MIN_WORK_BOND`, and
    /// [`LaneError::NotDisjoint`] when the account or key sits in lane A.
    pub fn register(
        &mut self,
        id: [u8; 32],
        bond: u128,
        key: LaneKey,
        hcle_commitment: [u8; 32],
        epoch: u64,
        lane_a: &LaneSet,
    ) -> Result<(), LaneError> {
        if key.lane() != Lane::B {
            return Err(LaneError::WrongLane);
        }
        if bond < MIN_WORK_BOND {
            return Err(LaneError::BondTooLow {
                have: bond,
                need: MIN_WORK_BOND,
            });
        }
        let digest = key.digest();
        if lane_a.members.contains_key(&id)
            || lane_a.members.values().any(|m| m.key.digest() == digest)
        {
            return Err(LaneError::NotDisjoint(id));
        }
        self.members.insert(
            id,
            WorkMember {
                bond,
                key,
                hcle_commitment,
                last_leaf: None,
                recent_leaves: Vec::new(),
                work_credit: 0,
                joined_epoch: epoch,
                standby: None,
            },
        );
        Ok(())
    }

    /// Whether the chain would take the lane B leaf `leaf`
    /// ([`LaneKey::lane_leaf`]) from `member`, a member or one on its way out:
    /// once only, and either above the highest leaf taken so far or within
    /// `LEAF_REORDER_WINDOW` below it.
    ///
    /// # Errors
    ///
    /// [`LaneError::Unknown`] or [`LaneError::LeafReused`] for a leaf taken
    /// before or too far below the highest.
    pub fn check_leaf(&self, member: &[u8; 32], leaf: u64) -> Result<(), LaneError> {
        let (last, recent) = match (self.members.get(member), self.exits.get(member)) {
            (Some(m), _) => (m.last_leaf, &m.recent_leaves),
            (None, Some(e)) => (e.last_leaf, &e.recent_leaves),
            (None, None) => return Err(LaneError::Unknown(*member)),
        };
        match last {
            Some(last) if !leaf_is_open(last, recent, leaf) => Err(LaneError::LeafReused {
                member: *member,
                last,
                got: leaf,
            }),
            _ => Ok(()),
        }
    }

    /// Accept the lane B leaf `leaf` from `member` ([`Self::check_leaf`]) and
    /// record it as spent.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::check_leaf`].
    pub fn accept_leaf(&mut self, member: &[u8; 32], leaf: u64) -> Result<(), LaneError> {
        self.check_leaf(member, leaf)?;
        if let Some(m) = self.members.get_mut(member) {
            spend_leaf(&mut m.last_leaf, &mut m.recent_leaves, leaf);
        } else if let Some(e) = self.exits.get_mut(member) {
            spend_leaf(&mut e.last_leaf, &mut e.recent_leaves, leaf);
        }
        Ok(())
    }

    /// The highest lane B leaf the chain took from `member`, a member or one
    /// on its way out: what a restored signer of any of its keys resumes
    /// above. `None` before its first leaf.
    #[must_use]
    pub fn spent_leaf(&self, member: &[u8; 32]) -> Option<u64> {
        match (self.members.get(member), self.exits.get(member)) {
            (Some(m), _) => m.last_leaf,
            (None, Some(e)) => e.last_leaf,
            (None, None) => None,
        }
    }

    /// Register the head of a fresh HCLE chain for `member` in `epoch`. It
    /// takes effect with the next epoch ([`Self::open_epoch`]): the reveals of
    /// an epoch feed a later seed, and a head set while they come in could be
    /// chosen to steer it.
    ///
    /// # Errors
    ///
    /// [`LaneError::Unknown`].
    pub fn refresh_hcle(
        &mut self,
        member: &[u8; 32],
        commitment: [u8; 32],
        epoch: u64,
    ) -> Result<(), LaneError> {
        if !self.members.contains_key(member) {
            return Err(LaneError::Unknown(*member));
        }
        self.next_hcle.insert(
            *member,
            PendingWorkHcle {
                commitment,
                from_epoch: epoch.saturating_add(1),
            },
        );
        Ok(())
    }

    /// Open `epoch`: every registered HCLE head that was waiting for it
    /// becomes its member's head.
    pub fn open_epoch(&mut self, epoch: u64) {
        let members = &mut self.members;
        self.next_hcle.retain(|id, next| {
            let Some(m) = members.get_mut(id) else {
                return false;
            };
            if next.from_epoch > epoch {
                return true;
            }
            m.hcle_commitment = next.commitment;
            false
        });
    }

    /// Move `member` out of the lane: its bond waits until `release_epoch`,
    /// and its key and leaf record stay with it. Returns whether there was
    /// such a member.
    pub fn exit(&mut self, member: &[u8; 32], release_epoch: u64) -> bool {
        let Some(m) = self.members.remove(member) else {
            return false;
        };
        self.next_hcle.remove(member);
        self.retire_coming_eras(member);
        self.exits.insert(
            *member,
            WorkExit {
                bond: m.bond,
                key: m.key,
                release_epoch,
                last_leaf: m.last_leaf,
                recent_leaves: m.recent_leaves,
            },
        );
        true
    }

    /// Drop the keys of `member`'s coming eras and retire their trees.
    fn retire_coming_eras(&mut self, member: &[u8; 32]) {
        for era in self.next_keys.remove(member).unwrap_or_default() {
            self.retired_keys.insert(era.key.tree_digest());
        }
    }

    /// End the membership of `member`, seated or on its way out, and retire
    /// its key. Returns the bond it held.
    pub fn end_membership(&mut self, member: &[u8; 32]) -> Option<u128> {
        self.next_hcle.remove(member);
        self.retire_coming_eras(member);
        let (bond, key) = match self.members.remove(member) {
            Some(m) => (m.bond, m.key),
            None => self.exits.remove(member).map(|e| (e.bond, e.key))?,
        };
        self.retired_keys.insert(key.tree_digest());
        Some(bond)
    }

    /// Whether `handover`'s era has begun at chain height `height`.
    fn handover_due(handover: &WorkHandover, height: u64) -> bool {
        handover.key.leaf_map().is_some_and(|map| {
            map.chain_epoch(height)
                .is_ok_and(|slot| slot >= map.era_start)
        })
    }

    /// Install every coming era that has begun at `height` as its member's
    /// key (and its standby, when the handover names one), and retire the
    /// tree before it: it never signs for the lane again. The leaf record
    /// goes on, because it counts leaves along the lane and not inside a
    /// tree. Returns the replaced keys, whose signatures stay slashable. Runs
    /// at each epoch boundary inside the block transition.
    pub fn promote_handovers(&mut self, height: u64) -> Vec<([u8; 32], LaneKey)> {
        let mut replaced = Vec::new();
        let members = &mut self.members;
        let retired = &mut self.retired_keys;
        self.next_keys.retain(|id, eras| {
            let due = eras
                .iter()
                .take_while(|era| Self::handover_due(era, height))
                .count();
            for era in eras.drain(..due) {
                let Some(m) = members.get_mut(id) else {
                    continue;
                };
                let old = std::mem::replace(&mut m.key, era.key);
                retired.insert(old.tree_digest());
                replaced.push((*id, old));
                if let Some(standby) = era.standby {
                    replaced.extend(m.standby.replace(standby).map(|old| (*id, old)));
                }
            }
            !eras.is_empty()
        });
        replaced
    }

    /// `Self::seatable_set` for the committee whose first checkpoint is
    /// at height `first_signed`: a member's keys of the coming eras replace
    /// its current ones once their era covers that checkpoint, as lane A's do,
    /// and the era after them is the member's next.
    #[must_use]
    pub fn seatable_set_at(&self, epoch: u64, first_signed: u64) -> LaneSet {
        let mut set = self.seatable_set(epoch);
        for (id, member) in &mut set.members {
            let mut eras = self.next_keys.get(id).into_iter().flatten().peekable();
            while let Some(era) = eras.next_if(|era| Self::handover_due(era, first_signed)) {
                member.key = era.key.clone();
                if let Some(standby) = &era.standby {
                    member.standby = Some(standby.clone());
                }
            }
            member.next = eras.next().map(|era| era.key.clone());
        }
        set
    }

    /// Whether the tree of `key` signed for an era or a membership that has
    /// ended.
    #[must_use]
    pub fn key_is_retired(&self, key: &LaneKey) -> bool {
        self.retired_keys.contains(&key.tree_digest())
    }

    /// Advance `member`'s HCLE commitment to `reveal` after a lock it led.
    ///
    /// # Errors
    ///
    /// [`LaneError::Unknown`].
    pub fn advance_hcle(&mut self, member: &[u8; 32], reveal: [u8; 32]) -> Result<(), LaneError> {
        let m = self
            .members
            .get_mut(member)
            .ok_or(LaneError::Unknown(*member))?;
        m.hcle_commitment = reveal;
        Ok(())
    }

    /// The lane key of a member or of a member that is leaving.
    #[must_use]
    pub fn key_of(&self, member: &[u8; 32]) -> Option<&LaneKey> {
        self.members
            .get(member)
            .map(|m| &m.key)
            .or_else(|| self.exits.get(member).map(|e| &e.key))
    }

    /// Credit `member` with `amount` of work.
    pub fn credit(&mut self, member: &[u8; 32], amount: u128) {
        if let Some(m) = self.members.get_mut(member) {
            m.work_credit = m.work_credit.saturating_add(amount);
        }
    }

    /// Lane B as a lane set, weighted by bond.
    #[must_use]
    pub fn lane_set(&self) -> LaneSet {
        let mut set = LaneSet::new(Lane::B);
        for (id, m) in &self.members {
            if m.bond > 0 {
                set.members.insert(
                    *id,
                    LaneMember {
                        id: *id,
                        weight: m.bond,
                        key: m.key.clone(),
                        export_key: Vec::new(),
                        next: self
                            .next_keys
                            .get(id)
                            .and_then(|eras| eras.first())
                            .map(|era| era.key.clone()),
                        standby: m.standby.clone(),
                    },
                );
            }
        }
        set
    }

    /// The members the committee of `epoch` is drawn from: lane B without the
    /// members that joined after the draw's seed could be known
    /// (`WORK_SEAT_DELAY_EPOCHS`). Genesis members can be drawn from the
    /// start.
    #[must_use]
    fn seatable_set(&self, epoch: u64) -> LaneSet {
        let mut set = self.lane_set();
        set.members.retain(|id, _| {
            self.members.get(id).is_some_and(|m| {
                m.joined_epoch == 0
                    || m.joined_epoch.saturating_add(WORK_SEAT_DELAY_EPOCHS) <= epoch
            })
        });
        set
    }

    /// All the $BUD the work lane holds: the bonds of its members and of its
    /// pending exits, and the slashed bonds whose delay has not passed. Every
    /// unit left a balance when it was bonded, and is in no balance until a
    /// withdrawal returns it or a matured slash records it as burned.
    #[must_use]
    pub fn total_bonded_supply(&self) -> u128 {
        let members = self.members.values().map(|m| m.bond);
        let exits = self.exits.values().map(|e| e.bond);
        let slashes = self.slashes.iter().map(|s| s.amount);
        members
            .chain(exits)
            .chain(slashes)
            .fold(0u128, u128::saturating_add)
    }

    /// The `work_lane_v1` leaf.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let highest = |last: Option<u64>| {
            last.map_or([0xFF; 9], |l| {
                let mut b = [0u8; 9];
                for (slot, byte) in b.iter_mut().skip(1).zip(l.to_le_bytes()) {
                    *slot = byte;
                }
                b
            })
        };
        let recent = |leaves: &[u64]| {
            leaves
                .iter()
                .flat_map(|l| l.to_le_bytes())
                .collect::<Vec<u8>>()
        };
        let mut tree = KeyedMerkle::new(b"BDLM_WORK_LANE_V1");
        for (id, m) in &self.members {
            let bond = m.bond.to_le_bytes();
            let key = m.key.digest();
            let last = highest(m.last_leaf);
            let credit = m.work_credit.to_le_bytes();
            let joined = m.joined_epoch.to_le_bytes();
            let leaves = recent(&m.recent_leaves);
            let standby = m.standby.as_ref().map(LaneKey::digest);
            let mut fields: Vec<&[u8]> = vec![
                &bond,
                &key,
                &m.hcle_commitment,
                &last,
                &credit,
                &joined,
                &leaves,
            ];
            if let Some(standby) = &standby {
                fields.push(b"standby");
                fields.push(standby);
            }
            tree.insert(id.to_vec(), hash_fields_bytes(&fields));
        }
        for (id, eras) in &self.next_keys {
            let mut key = b"next/".to_vec();
            key.extend_from_slice(id);
            let digests: Vec<[u8; 32]> = eras
                .iter()
                .flat_map(|era| {
                    let standby = era.standby.as_ref().map_or([0u8; 32], LaneKey::digest);
                    [era.key.digest(), standby]
                })
                .collect();
            let fields: Vec<&[u8]> = digests.iter().map(<[u8; 32]>::as_slice).collect();
            tree.insert(key, hash_fields_bytes(&fields));
        }
        for (id, e) in &self.exits {
            let mut key = b"exit/".to_vec();
            key.extend_from_slice(id);
            tree.insert(
                key,
                hash_fields_bytes(&[
                    &e.bond.to_le_bytes(),
                    &e.key.digest(),
                    &e.release_epoch.to_le_bytes(),
                    &highest(e.last_leaf),
                    &recent(&e.recent_leaves),
                ]),
            );
        }
        for (id, next) in &self.next_hcle {
            let mut key = b"hcle/".to_vec();
            key.extend_from_slice(id);
            tree.insert(
                key,
                hash_fields_bytes(&[&next.commitment, &next.from_epoch.to_le_bytes()]),
            );
        }
        for digest in &self.retired_keys {
            let mut key = b"retired/".to_vec();
            key.extend_from_slice(digest);
            tree.insert(key, *digest);
        }
        for (i, slash) in self.slashes.iter().enumerate() {
            let mut key = b"slash/".to_vec();
            key.extend_from_slice(&(i as u64).to_be_bytes());
            tree.insert(
                key,
                hash_fields_bytes(&[
                    &slash.member,
                    &slash.amount.to_le_bytes(),
                    &slash.evidence,
                    &slash.recorded_height.to_le_bytes(),
                    &slash.execute_epoch.to_le_bytes(),
                ]),
            );
        }
        for digest in &self.used_evidence {
            let mut key = b"evidence/".to_vec();
            key.extend_from_slice(digest);
            tree.insert(key, *digest);
        }
        tree.root()
    }
}

/// One seat of the work-lane committee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CommitteeSeat {
    /// The seat number, `0..seats`.
    pub seat: u32,
    /// The member holding it.
    pub member: [u8; 32],
}

/// Draw the work-lane committee of one epoch from lane B.
///
/// Every member gets [`WORK_SEATS_PER_VALIDATOR`] tickets; ticket `t` of
/// member `m` scores `SHA-256(tag, randomness, epoch, m, t) / bond`, lowest
/// first (a weighted draw without replacement). The committee is the lowest
/// `params.committee_seats(B)` tickets.
#[must_use]
pub fn select_committee(
    lane_b: &LaneSet,
    randomness: &[u8; 32],
    epoch: u64,
    params: &LdfParams,
) -> Vec<CommitteeSeat> {
    let seats = params.committee_seats(lane_b.len());
    let mut tickets: Vec<(u128, [u8; 32], u32)> = Vec::new();
    for member in lane_b.members.values() {
        for t in 0..WORK_SEATS_PER_VALIDATOR {
            let mut h = Sha256::new();
            h.update(b"BDLM_WORK_COMMITTEE_V1");
            h.update(randomness);
            h.update(epoch.to_le_bytes());
            h.update(member.id);
            h.update(t.to_le_bytes());
            let digest: [u8; 32] = h.finalize().into();
            let mut head = [0u8; 16];
            for (slot, byte) in head.iter_mut().zip(digest) {
                *slot = byte;
            }
            let score = u128::from_be_bytes(head) / member.weight.max(1);
            tickets.push((score, member.id, t));
        }
    }
    tickets.sort();
    tickets
        .into_iter()
        .take(seats as usize)
        .enumerate()
        .map(|(i, (_, member, _))| CommitteeSeat {
            seat: u32::try_from(i).unwrap_or(u32::MAX),
            member,
        })
        .collect()
}

/// The committee as a lane set: each member weighted by its seat count.
#[must_use]
pub fn committee_set(lane_b: &LaneSet, seats: &[CommitteeSeat]) -> LaneSet {
    let mut counts: BTreeMap<[u8; 32], u128> = BTreeMap::new();
    for s in seats {
        *counts.entry(s.member).or_default() += 1;
    }
    let mut set = LaneSet::new(Lane::B);
    for (id, count) in counts {
        if let Some(m) = lane_b.get(&id) {
            set.members.insert(
                id,
                LaneMember {
                    id,
                    weight: count,
                    key: m.key.clone(),
                    export_key: Vec::new(),
                    next: m.next.clone(),
                    standby: m.standby.clone(),
                },
            );
        }
    }
    set
}

/// One link of a work-lane HCLE chain: `SHA-256(tag, member, x)`.
///
/// Lane A's leader election uses the SHA3-256 HCLE chain
/// (`crate::consensus::hash_chain_election`); the work lane uses its own
/// SHA-256 chain, so the two elections rest on different hash families.
#[must_use]
pub(crate) fn work_hcle_link(member: &[u8; 32], x: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"BDLM_WORK_HCLE_LINK_V1");
    h.update(member);
    h.update(x);
    h.finalize().into()
}

/// Whether `reveal` opens `commitment` for `member`.
#[must_use]
pub fn work_hcle_opens(member: &[u8; 32], commitment: &[u8; 32], reveal: &[u8; 32]) -> bool {
    work_hcle_link(member, reveal) == *commitment
}

/// The distance between two links a [`WorkHcleChain`] keeps.
const WORK_HCLE_STRIDE: usize = 1_024;

/// A work-lane member's SHA-256 HCLE chain.
///
/// `x_N` is the seed and `x_i = work_hcle_link(member, x_{i+1})`; the
/// member registers `x_0`, and each lock it leads opens the preimage of its
/// current head, which becomes the new head. The chain holds `length` locks.
///
/// A chain as long as an LMS key has leaves is a million links, so only every
/// `WORK_HCLE_STRIDE`th one is kept and the stretch in use is hashed again.
/// A longer chain from the same seed holds every head of a shorter one.
pub struct WorkHcleChain {
    member: [u8; 32],
    /// `x_0`, the registered commitment.
    commitment: [u8; 32],
    length: usize,
    /// `kept[k]` is the link `k * WORK_HCLE_STRIDE` hashes above the seed;
    /// `kept[0]` is the seed.
    kept: Vec<[u8; 32]>,
    /// Where the last head was found.
    cursor: std::sync::Mutex<HcleCursor>,
}

/// The stretch of a [`WorkHcleChain`] in use.
struct HcleCursor {
    /// Which stretch `links` holds.
    stretch: usize,
    /// The links from `kept[stretch]` up to and including the next kept one,
    /// or up to `x_0`. Empty until the first search.
    links: Vec<[u8; 32]>,
    /// The last head no stretch held, so a member that asks again on every
    /// tick does not hash the whole chain each time.
    absent: Option<[u8; 32]>,
}

impl std::fmt::Debug for WorkHcleChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkHcleChain")
            .field("member", &self.member)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl Drop for WorkHcleChain {
    fn drop(&mut self) {
        self.kept.zeroize();
        if let Ok(cursor) = self.cursor.get_mut() {
            cursor.links.zeroize();
        }
    }
}

impl WorkHcleChain {
    /// The chain of `member` from `seed`, with room for `length` locks.
    #[must_use]
    pub fn new(member: [u8; 32], seed: [u8; 32], length: usize) -> Self {
        let mut kept = vec![seed];
        let mut link = seed;
        for i in 1..=length {
            link = work_hcle_link(&member, &link);
            if i % WORK_HCLE_STRIDE == 0 {
                kept.push(link);
            }
        }
        Self {
            member,
            commitment: link,
            length,
            kept,
            cursor: std::sync::Mutex::new(HcleCursor {
                stretch: length.div_ceil(WORK_HCLE_STRIDE).saturating_sub(1),
                links: Vec::new(),
                absent: None,
            }),
        }
    }

    /// The links of `stretch`, from its kept link up.
    fn stretch(&self, stretch: usize) -> Vec<[u8; 32]> {
        let Some(mut link) = self.kept.get(stretch).copied() else {
            return Vec::new();
        };
        let above = self
            .length
            .saturating_sub(stretch.saturating_mul(WORK_HCLE_STRIDE))
            .min(WORK_HCLE_STRIDE);
        let mut links = Vec::with_capacity(above.saturating_add(1));
        links.push(link);
        for _ in 0..above {
            link = work_hcle_link(&self.member, &link);
            links.push(link);
        }
        links
    }

    /// The member this chain belongs to.
    #[must_use]
    pub const fn member(&self) -> &[u8; 32] {
        &self.member
    }

    /// The commitment the member registers (`x_0`).
    #[must_use]
    pub const fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    /// The reveal that opens `head`: the next link, if `head` is a link of
    /// this chain and not its seed.
    #[must_use]
    pub fn reveal_for(&self, head: &[u8; 32]) -> Option<[u8; 32]> {
        self.locate(head)?.1
    }

    /// How many locks this chain still opens from `head`: 0 when `head` is
    /// its seed, `None` when `head` is no link of it.
    #[must_use]
    pub fn links_left(&self, head: &[u8; 32]) -> Option<usize> {
        Some(self.locate(head)?.0)
    }

    /// The links below `head`, and the first of them.
    fn locate(&self, head: &[u8; 32]) -> Option<(usize, Option<[u8; 32]>)> {
        if self.kept.first() == Some(head) {
            return Some((0, None));
        }
        let mut cursor = self.cursor.lock().ok()?;
        if cursor.absent == Some(*head) {
            return None;
        }
        let stretches = self.length.div_ceil(WORK_HCLE_STRIDE);
        let held = cursor.stretch;
        // A head moves toward the seed, one link per lock: the stretch in
        // use, the ones below it, and last the ones above it, for a chain a
        // reorganization or a fresh node took back.
        for stretch in (0..=held)
            .rev()
            .chain((held.saturating_add(1)..stretches).rev())
        {
            if cursor.stretch != stretch || cursor.links.is_empty() {
                cursor.links.zeroize();
                cursor.links = self.stretch(stretch);
                cursor.stretch = stretch;
            }
            if let Some(below) = cursor.links.iter().skip(1).position(|x| x == head) {
                let left = stretch
                    .saturating_mul(WORK_HCLE_STRIDE)
                    .saturating_add(below)
                    .saturating_add(1);
                return Some((left, cursor.links.get(below).copied()));
            }
        }
        cursor.absent = Some(*head);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budl_member(i: u8, weight: u128) -> LaneMember {
        LaneMember {
            id: [i; 32],
            weight,
            key: crate::consensus::ldf::sig::LaneSigner::budl_test([i; 32], 1)
                .unwrap()
                .key(),
            export_key: Vec::new(),
            next: None,
            standby: None,
        }
    }

    /// A key signs the slots of its era and no other: past the era a member
    /// that handed over nothing is not live and weighs nothing.
    #[test]
    fn era_expiry_makes_member_not_live() {
        let none = BTreeSet::new();
        let member = budl_member(1, 10);
        // A sixteen-leaf test key with two roles covers slots 0..8.
        assert_eq!(member.key.era_end(), 8);
        assert!(member.live_key(7, &none).is_some());
        assert!(member.live_key(8, &none).is_none());
        let mut set = LaneSet::new(Lane::A);
        set.insert(member).unwrap();
        set.insert(budl_member(2, 30)).unwrap();
        assert_eq!(set.live_view(7, &none).total_weight(), 40);
        assert!(set.live_view(8, &none).is_empty());
        assert_eq!(set.live_view(8, &none).total_weight(), 0);
    }

    /// With the primary's scheme disabled, a member with a live standby
    /// signs on with it and keeps its weight; a member without one, or whose
    /// standby is dead too, weighs nothing in the quorum.
    #[test]
    fn member_without_live_key_has_zero_weight() {
        let budl = budl_member(1, 10).key.scheme_id().0;
        let lms = lms_key(9).scheme_id().0;
        let mut set = LaneSet::new(Lane::A);
        set.insert(budl_member(1, 10)).unwrap();
        set.insert(LaneMember {
            standby: Some(lms_key(2)),
            ..budl_member(2, 30)
        })
        .unwrap();
        // A standby of the primary's own family would fall with it.
        assert_eq!(
            set.insert(LaneMember {
                standby: Some(budl_member(3, 1).key),
                ..budl_member(4, 5)
            }),
            Err(LaneError::StandbyFamily)
        );

        let alarm: BTreeSet<u16> = [budl].into();
        let live = set.live_view(5, &alarm);
        assert_eq!(live.total_weight(), 30);
        assert_eq!(live.weight_of([&[1; 32], &[2; 32]]), 30);
        assert_eq!(live.get(&[2; 32]).map(|m| &m.key), Some(&lms_key(2)));
        assert!(live.reaches_two_thirds(30));

        let both: BTreeSet<u16> = [budl, lms].into();
        assert!(set.live_view(5, &both).is_empty());
        // The full set's root still names both members: liveness is how a
        // set signs, not who it is.
        assert_eq!(set.root(), set.clone().root());
        assert_eq!(set.total_weight(), 40);
    }

    #[test]
    fn a_work_hcle_chain_opens_each_head_in_turn_and_stops_at_the_seed() {
        let member = [7u8; 32];
        let chain = WorkHcleChain::new(member, [9u8; 32], 3);
        let mut head = chain.commitment();
        for _ in 0..3 {
            let reveal = chain.reveal_for(&head).expect("a link remains");
            assert!(work_hcle_opens(&member, &head, &reveal));
            head = reveal;
        }
        assert_eq!(head, [9u8; 32]);
        assert!(chain.reveal_for(&head).is_none());
        assert!(chain.reveal_for(&[0u8; 32]).is_none());
    }

    /// A chain keeps one link in a thousand and hashes the rest again. Every
    /// head still opens, across the kept links and on a chain whose length is
    /// not a multiple of their distance, and a longer chain from the seed
    /// opens the heads a shorter one registered.
    #[test]
    fn a_sparse_work_hcle_chain_opens_every_head_of_the_plain_one() {
        let member = [7u8; 32];
        let seed = [9u8; 32];
        let length = 2 * WORK_HCLE_STRIDE + 5;
        let mut plain = vec![seed];
        for i in 0..length {
            plain.push(work_hcle_link(&member, &plain[i]));
        }
        let chain = WorkHcleChain::new(member, seed, length);
        assert_eq!(chain.commitment(), plain[length]);
        for i in (1..=length).rev() {
            assert_eq!(chain.reveal_for(&plain[i]), Some(plain[i - 1]), "link {i}");
        }
        assert_eq!(chain.reveal_for(&seed), None, "nothing is left to open");
        // A head this chain does not hold, asked twice, and the first head
        // again after it: a reorganization can bring an earlier head back.
        assert_eq!(chain.reveal_for(&[1; 32]), None);
        assert_eq!(chain.reveal_for(&[1; 32]), None);
        assert_eq!(chain.reveal_for(&plain[length]), Some(plain[length - 1]));

        let short = WorkHcleChain::new(member, seed, WORK_HCLE_STRIDE);
        assert_eq!(
            chain.reveal_for(&short.commitment()),
            Some(plain[WORK_HCLE_STRIDE - 1])
        );
        // An empty chain has a head and opens nothing.
        let empty = WorkHcleChain::new(member, seed, 0);
        assert_eq!(empty.commitment(), seed);
        assert_eq!(empty.reveal_for(&seed), None);
        assert_eq!(empty.reveal_for(&[1; 32]), None);
    }

    /// The leaf record follows a member out of the lane: what it attests from
    /// the seat it still holds is taken once, as from a member, and nothing is
    /// taken from an account the lane does not know. Withdrawing ends the
    /// record, so the key stays retired.
    #[test]
    fn an_exit_keeps_the_leaf_record_and_its_end_retires_the_key() {
        let mut work = WorkLaneState::default();
        let id = [3u8; 32];
        let key = lms_key(3);
        let lane_a = LaneSet::new(Lane::A);
        work.register(id, MIN_WORK_BOND, key.clone(), [4; 32], 1, &lane_a)
            .unwrap();
        for leaf in [0, 2, 5] {
            work.accept_leaf(&id, leaf).unwrap();
        }
        let seated = work.root();
        assert!(work.exit(&id, 9));
        assert!(!work.exit(&id, 9), "it left already");
        assert_ne!(work.root(), seated);

        assert_eq!(
            work.accept_leaf(&id, 2),
            Err(LaneError::LeafReused {
                member: id,
                last: 5,
                got: 2
            })
        );
        let before = work.root();
        work.accept_leaf(&id, 3).unwrap();
        assert_ne!(work.root(), before, "the exit row commits its leaves");
        work.accept_leaf(&id, 6).unwrap();
        assert!(work.check_leaf(&id, 3).is_err());
        assert!(work.check_leaf(&id, 6).is_err());
        assert_eq!(work.check_leaf(&id, 7), Ok(()));
        assert_eq!(
            work.check_leaf(&[8; 32], 0),
            Err(LaneError::Unknown([8; 32]))
        );

        assert!(!work.key_is_retired(&key));
        assert_eq!(work.end_membership(&id), Some(MIN_WORK_BOND));
        assert_eq!(work.end_membership(&id), None);
        assert!(work.key_is_retired(&key));
        assert!(!work.key_is_retired(&lms_key(4)));
        assert_eq!(work.accept_leaf(&id, 7), Err(LaneError::Unknown(id)));
    }

    /// A fresh HCLE head waits for the next epoch: the last leader of an epoch
    /// could otherwise pick the reveal that steers a later seed. A head whose
    /// member has left goes with it.
    #[test]
    fn a_fresh_hcle_head_takes_effect_with_the_next_epoch() {
        let mut work = WorkLaneState::default();
        let (id, other) = ([3u8; 32], [4u8; 32]);
        let lane_a = LaneSet::new(Lane::A);
        for (id, seed) in [(id, 3), (other, 4)] {
            work.register(id, MIN_WORK_BOND, lms_key(seed), [1; 32], 1, &lane_a)
                .unwrap();
        }
        let before = work.root();
        work.refresh_hcle(&id, [2; 32], 7).unwrap();
        work.refresh_hcle(&other, [2; 32], 7).unwrap();
        assert_eq!(
            work.refresh_hcle(&[9; 32], [2; 32], 7),
            Err(LaneError::Unknown([9; 32]))
        );
        assert_ne!(work.root(), before, "the waiting head is committed");
        work.open_epoch(7);
        assert_eq!(work.members[&id].hcle_commitment, [1; 32]);
        assert!(work.exit(&other, 20));
        assert!(!work.next_hcle.contains_key(&other));
        work.open_epoch(8);
        assert_eq!(work.members[&id].hcle_commitment, [2; 32]);
        assert!(work.next_hcle.is_empty());
    }

    /// The committee of an epoch is drawn with a seed that is public well
    /// before the draw. A member that could join after that seed was known and
    /// still be drawn would pick its account address to win both seats.
    #[test]
    fn a_member_is_drawn_only_if_it_joined_before_the_seed_could_be_known() {
        let mut work = WorkLaneState::default();
        let lane_a = LaneSet::new(Lane::A);
        for (id, joined) in [(1u8, 0), (2, 6), (3, 7)] {
            work.register(
                [id; 32],
                MIN_WORK_BOND,
                lms_key(id),
                [0; 32],
                joined,
                &lane_a,
            )
            .unwrap();
        }
        let seatable = |epoch: u64| {
            work.seatable_set(epoch)
                .members
                .keys()
                .map(|id| id[0])
                .collect::<Vec<_>>()
        };
        // The seed of the draw for epoch 10 hashes the reveals of epoch 7.
        assert_eq!(
            10 - 1 - crate::consensus::epoch_seed::SEED_LOOKBACK_EPOCHS,
            7
        );
        assert_eq!(seatable(9), [1]);
        assert_eq!(seatable(10), [1, 2]);
        assert_eq!(seatable(11), [1, 2, 3]);
        assert_eq!(work.lane_set().len(), 3);
    }

    use crate::consensus::ldf::sig::LaneSigner;
    use budlum_budl::lms::LmsHeight;

    fn lms_key(i: u8) -> LaneKey {
        LaneSigner::lms(LmsHeight::H5, [i; 32], [i; 16]).key()
    }

    #[test]
    fn the_work_bond_floor_follows_the_network_stake() {
        use crate::core::chain_config::Network;
        let testnet = Network::Testnet.chain_id().value();
        assert_eq!(
            work_bond_floor(testnet),
            u128::from(crate::tokenomics::bud(1_000))
        );
        assert_eq!(work_bond_floor(1), MIN_WORK_BOND);
        let devnet = Network::Devnet.chain_id().value();
        assert!(work_bond_floor(devnet) >= MIN_WORK_BOND);
    }

    fn budl_key(i: u8) -> LaneKey {
        LaneKey::Budl {
            row: crate::consensus::ldf::sig::BudlRow::TestFast,
            param: [i; 16],
            root: [i; 32],
            window: 5,
            era_start: 0,
        }
    }

    #[test]
    fn a_member_seated_in_both_lanes_leaves_lane_a() {
        let mut a = LaneSet::new(Lane::A);
        for i in 1..=3u8 {
            a.insert(LaneMember {
                id: [i; 32],
                weight: 10,
                key: budl_key(i),
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .unwrap();
        }
        let mut b = LaneSet::new(Lane::B);
        for i in [2u8, 9] {
            b.insert(LaneMember {
                id: [i; 32],
                weight: 10,
                key: lms_key(i),
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .unwrap();
        }
        assert_eq!(check_disjoint(&a, &b), Err(LaneError::NotDisjoint([2; 32])));
        let kept = without_shared_members(a.clone(), &b);
        assert!(check_disjoint(&kept, &b).is_ok());
        assert_eq!(kept.len(), 2);
        assert!(kept.get(&[2; 32]).is_none());
        let empty = LaneSet::new(Lane::B);
        assert_eq!(without_shared_members(a.clone(), &empty), a);
    }

    #[test]
    fn quorum_thresholds_are_two_thirds_and_one_third() {
        let mut s = LaneSet::new(Lane::A);
        for i in 1..=3u8 {
            s.insert(LaneMember {
                id: [i; 32],
                weight: 10,
                key: budl_key(i),
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .unwrap();
        }
        assert!(s.reaches_two_thirds(s.weight_of([&[1; 32], &[2; 32]])));
        assert!(!s.reaches_two_thirds(s.weight_of([&[1; 32], &[1; 32]])));
        assert!(s.exceeds_one_third(s.weight_of([&[1; 32], &[2; 32]])));
        assert!(!s.exceeds_one_third(10));
        assert_eq!(
            s.insert(LaneMember {
                id: [9; 32],
                weight: 1,
                key: lms_key(9),
                export_key: Vec::new(),
                next: None,
                standby: None,
            }),
            Err(LaneError::WrongLane)
        );
    }

    #[test]
    fn the_lanes_are_disjoint_and_the_intersection_is_measured() {
        let mut a = LaneSet::new(Lane::A);
        a.insert(LaneMember {
            id: [1; 32],
            weight: 10,
            key: budl_key(1),
            export_key: Vec::new(),
            next: None,
            standby: None,
        })
        .unwrap();
        let mut w = WorkLaneState::default();
        assert_eq!(
            w.register([1; 32], MIN_WORK_BOND, lms_key(1), [0; 32], 0, &a),
            Err(LaneError::NotDisjoint([1; 32]))
        );
        assert!(matches!(
            w.register([2; 32], 1, lms_key(2), [0; 32], 0, &a),
            Err(LaneError::BondTooLow { .. })
        ));
        w.register([2; 32], MIN_WORK_BOND, lms_key(2), [0; 32], 0, &a)
            .unwrap();
        let b = w.lane_set();
        check_disjoint(&a, &b).unwrap();
        assert_eq!(intersection_bps(&a.weights(), &b.weights()), 0);
        let mut overlap = b.weights();
        overlap.insert([1; 32], 10);
        assert_eq!(intersection_bps(&a.weights(), &overlap), 10_000);
    }

    #[test]
    fn a_reused_lms_leaf_is_refused() {
        let a = LaneSet::new(Lane::A);
        let mut w = WorkLaneState::default();
        w.register([2; 32], MIN_WORK_BOND, lms_key(2), [0; 32], 0, &a)
            .unwrap();
        w.accept_leaf(&[2; 32], 0).unwrap();
        w.accept_leaf(&[2; 32], 3).unwrap();
        assert!(matches!(
            w.accept_leaf(&[2; 32], 3),
            Err(LaneError::LeafReused { .. })
        ));
        // A leaf a little below the highest lands once (a lock and an
        // attestation signed close together, carried in either order).
        w.accept_leaf(&[2; 32], 2).unwrap();
        assert!(matches!(
            w.accept_leaf(&[2; 32], 2),
            Err(LaneError::LeafReused { .. })
        ));
        assert!(matches!(
            w.accept_leaf(&[2; 32], 0),
            Err(LaneError::LeafReused { .. })
        ));
        w.accept_leaf(&[2; 32], 2 + LEAF_REORDER_WINDOW).unwrap();
        assert!(matches!(
            w.accept_leaf(&[2; 32], 1),
            Err(LaneError::LeafReused { .. })
        ));
        assert_eq!(w.members[&[2; 32]].recent_leaves, vec![3]);
    }

    /// The V2 state snapshot is JSON, and JSON keys must be strings: a
    /// byte-keyed map with one entry failed the whole snapshot write.
    /// An H5 test key of the era from slot `era_start`: sixteen slots.
    fn lms_era_key(i: u8, era_start: u64) -> LaneKey {
        use budlum_budl::lms::LmsHeight;
        let era = u8::try_from(era_start / 16).unwrap();
        crate::consensus::ldf::sig::LaneSigner::lms_in_era(
            LmsHeight::H5,
            [i.wrapping_mul(16).wrapping_add(era); 32],
            [i.wrapping_mul(16).wrapping_add(era); 16],
            era_start,
            None,
        )
        .key()
    }

    /// The set of an epoch holds until the next one takes over, and an LMS
    /// era ends inside it: the member signs with its next key from there on.
    #[test]
    fn a_member_signs_with_its_next_key_once_its_era_is_over() {
        let none = BTreeSet::new();
        let (first, second) = (lms_era_key(1, 0), lms_era_key(1, 16));
        let mut member = LaneMember {
            id: [1; 32],
            weight: 10,
            key: first.clone(),
            export_key: Vec::new(),
            next: None,
            standby: None,
        };
        let mut set = LaneSet::new(Lane::B);
        set.insert(member.clone()).unwrap();
        let alone = set.root();
        assert_eq!(member.live_key(15, &none), Some(&first));
        assert_eq!(member.live_key(16, &none), None);

        member.next = Some(second.clone());
        set.insert(member.clone()).unwrap();
        // The committed root names the key: a client that reads the set knows
        // who signs after the era.
        assert_ne!(set.root(), alone);
        assert_eq!(member.live_key(15, &none), Some(&first));
        assert_eq!(member.live_key(16, &none), Some(&second));
        assert_eq!(set.live_view(16, &none).total_weight(), 10);
        assert_eq!(member.live_key(32, &none), None);

        // A next key of the other lane is no key of this one.
        member.next = Some(budl_key(3));
        assert_eq!(set.insert(member), Err(LaneError::NextFamily));
    }

    /// Two members of two lanes with one standby are one signer in both.
    #[test]
    fn a_shared_standby_or_next_key_seats_a_member_once() {
        let committee_member = |next: Option<LaneKey>, standby: Option<LaneKey>| {
            let mut set = LaneSet::new(Lane::B);
            set.insert(LaneMember {
                id: [9; 32],
                weight: 1,
                key: lms_era_key(9, 0),
                export_key: Vec::new(),
                next,
                standby,
            })
            .unwrap();
            set
        };
        let mut lane_a = LaneSet::new(Lane::A);
        lane_a
            .insert(LaneMember {
                standby: Some(lms_era_key(2, 16)),
                ..budl_member(1, 10)
            })
            .unwrap();
        let apart = committee_member(None, None);
        assert_eq!(without_shared_members(lane_a.clone(), &apart), lane_a);
        for shared in [
            committee_member(Some(lms_era_key(2, 16)), None),
            committee_member(None, Some(budl_member(1, 10).key)),
        ] {
            assert!(check_disjoint(&lane_a, &shared).is_err());
            assert!(without_shared_members(lane_a.clone(), &shared).is_empty());
        }
    }

    /// The member's keys move along its registered eras at the epoch
    /// boundaries. The leaf record goes on: it counts along the lane, so a
    /// block that arrives late cannot bring a spent leaf of the old tree in.
    #[test]
    fn a_member_moves_along_its_registered_eras() {
        let lane_a = LaneSet::new(Lane::A);
        let id = [1; 32];
        let keys: Vec<LaneKey> = [0, 16, 32].map(|start| lms_era_key(1, start)).into();
        let standby = budl_key(7);
        let mut work = WorkLaneState::default();
        work.register(id, MIN_WORK_BOND, keys[0].clone(), [7; 32], 0, &lane_a)
            .unwrap();
        work.next_keys.insert(
            id,
            vec![
                WorkHandover {
                    key: keys[1].clone(),
                    standby: Some(standby.clone()),
                },
                WorkHandover {
                    key: keys[2].clone(),
                    standby: None,
                },
            ],
        );
        work.accept_leaf(&id, 31).unwrap();

        // The committee whose first checkpoint is still in the first era
        // knows the key after it, one in the second era the third key.
        let seat =
            |work: &WorkLaneState, height| work.seatable_set_at(9, height).members[&id].clone();
        let early = seat(&work, 10);
        assert_eq!(
            (&early.key, early.next.as_ref()),
            (&keys[0], Some(&keys[1]))
        );
        assert!(early.standby.is_none());
        let later = seat(&work, 20);
        assert_eq!(
            (&later.key, later.next.as_ref()),
            (&keys[1], Some(&keys[2]))
        );
        assert_eq!(later.standby.as_ref(), Some(&standby));

        assert!(work.promote_handovers(10).is_empty());
        assert_eq!(work.promote_handovers(20), vec![(id, keys[0].clone())]);
        let member = &work.members[&id];
        assert_eq!((&member.key, member.last_leaf), (&keys[1], Some(31)));
        assert_eq!(member.standby.as_ref(), Some(&standby));
        assert_eq!(work.next_keys[&id].len(), 1);
        assert!(work.key_is_retired(&keys[0]) && !work.key_is_retired(&keys[1]));
        assert!(work.accept_leaf(&id, 31).is_err(), "taken in the first era");
        assert!(work.accept_leaf(&id, 32).is_ok());

        // A member that was away for two eras takes the last one that began.
        assert_eq!(work.promote_handovers(40), vec![(id, keys[1].clone())]);
        assert_eq!(work.members[&id].key, keys[2]);
        assert!(!work.next_keys.contains_key(&id));
    }

    #[test]
    fn work_lane_state_with_members_round_trips_through_json() {
        let a = LaneSet::new(Lane::A);
        let mut w = WorkLaneState::default();
        for i in 1..=3u8 {
            w.register([i; 32], MIN_WORK_BOND, lms_key(i), [0; 32], 0, &a)
                .unwrap();
        }
        let set = w.lane_set();
        let json = serde_json::to_string(&w).unwrap();
        assert_eq!(serde_json::from_str::<WorkLaneState>(&json).unwrap(), w);
        let json = serde_json::to_string(&set).unwrap();
        assert_eq!(serde_json::from_str::<LaneSet>(&json).unwrap(), set);
        let bytes = bincode::serialize(&w).unwrap();
        assert_eq!(bincode::deserialize::<WorkLaneState>(&bytes).unwrap(), w);
    }

    #[test]
    fn the_committee_has_the_seat_count_and_at_most_two_seats_per_member() {
        let a = LaneSet::new(Lane::A);
        let mut w = WorkLaneState::default();
        for i in 1..=10u8 {
            w.register(
                [i; 32],
                MIN_WORK_BOND * u128::from(i),
                lms_key(i),
                [0; 32],
                0,
                &a,
            )
            .unwrap();
        }
        let b = w.lane_set();
        let p = LdfParams::testnet();
        let seats = select_committee(&b, &[7; 32], 3, &p);
        assert_eq!(seats.len(), 20);
        let mut per: BTreeMap<[u8; 32], u32> = BTreeMap::new();
        for s in &seats {
            *per.entry(s.member).or_default() += 1;
        }
        assert!(per.values().all(|c| *c <= WORK_SEATS_PER_VALIDATOR));
        assert_eq!(seats, select_committee(&b, &[7; 32], 3, &p));
        assert_ne!(seats, select_committee(&b, &[8; 32], 3, &p));
        assert_eq!(committee_set(&b, &seats).total_weight(), 20);
    }

    #[test]
    fn a_work_hcle_reveal_opens_only_its_own_member() {
        let reveal = [5u8; 32];
        let c = work_hcle_link(&[1; 32], &reveal);
        assert!(work_hcle_opens(&[1; 32], &c, &reveal));
        assert!(!work_hcle_opens(&[2; 32], &c, &reveal));
    }
}
