//! The two local lanes: membership, weights, the work-lane committee and the
//! disjointness rule.
//!
//! * **Lane A** is the stake lane: the PoS validator set, weighted by stake.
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
    /// public key (96-byte compressed G2), the one an EVM or a CosmWasm
    /// target can check with a pairing. Empty for lane B and for a member
    /// without one; the leaf commits it only when present.
    #[serde(default)]
    pub export_key: Vec<u8>,
}

impl LaneMember {
    fn leaf(&self) -> [u8; 32] {
        let weight = self.weight.to_le_bytes();
        let key = self.key.digest();
        let mut fields: Vec<&[u8]> = vec![b"BDLM_LANE_MEMBER_V1", &self.id, &weight, &key];
        if !self.export_key.is_empty() {
            fields.push(&self.export_key);
        }
        hash_fields_bytes(&fields)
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
    /// An LMS leaf that is not above the last accepted one.
    LeafReused {
        member: [u8; 32],
        last: u32,
        got: u32,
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
    /// [`LaneError::WrongLane`] for a key of the other lane and
    /// [`LaneError::ZeroWeight`] for a member without weight.
    pub fn insert(&mut self, member: LaneMember) -> Result<(), LaneError> {
        if member.key.lane() != self.lane {
            return Err(LaneError::WrongLane);
        }
        if member.weight == 0 {
            return Err(LaneError::ZeroWeight);
        }
        self.members.insert(member.id, member);
        Ok(())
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
        let total = self.total_weight();
        total > 0 && weight.saturating_mul(3) >= total.saturating_mul(2)
    }

    /// Whether `weight` is more than one third of the set's weight.
    #[must_use]
    pub fn exceeds_one_third(&self, weight: u128) -> bool {
        let total = self.total_weight();
        total > 0 && weight.saturating_mul(3) > total
    }

    /// The set root, the value the header's `lane_set_roots` carries.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(LANE_SET_DOMAIN);
        for member in self.members.values() {
            tree.insert(member.id.to_vec(), member.leaf());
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
    let keys_a: BTreeSet<[u8; 32]> = a.members.values().map(|m| m.key.digest()).collect();
    for member in b.members.values() {
        if a.members.contains_key(&member.id) || keys_a.contains(&member.key.digest()) {
            return Err(LaneError::NotDisjoint(member.id));
        }
    }
    Ok(())
}

/// `lane_a` without any member the committee also seats, by account or by
/// key ([`check_disjoint`]): the lanes are two houses, and one signer sitting
/// in both would be counted by each.
#[must_use]
pub fn without_shared_members(mut lane_a: LaneSet, committee: &LaneSet) -> LaneSet {
    while let Err(LaneError::NotDisjoint(id)) = check_disjoint(&lane_a, committee) {
        let digest = committee.get(&id).map(|m| m.key.digest());
        let before = lane_a.members.len();
        lane_a
            .members
            .retain(|account, m| *account != id && Some(m.key.digest()) != digest);
        if lane_a.members.len() == before {
            break;
        }
    }
    lane_a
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

/// This type is exposed for the tests in `src/consensus/ldf/mod.rs`, `src/tests/integration.rs` and 1 more.
///
/// A registered work-lane member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkMember {
    /// Its own bond, separate from any stake.
    pub bond: u128,
    /// Its LMS key (lane B).
    pub key: LaneKey,
    /// The head of its SHA-256 HCLE chain; each lock it leads opens one link.
    pub hcle_commitment: [u8; 32],
    /// The highest LMS leaf the chain accepted from it.
    pub last_leaf: Option<u32>,
    /// The other leaves accepted within `LEAF_REORDER_WINDOW` below
    /// `last_leaf`, ascending. A lock and a checkpoint attestation of one
    /// member are signed at about the same time but land in blocks in
    /// either order, so a leaf a little below the highest is still taken
    /// once.
    #[serde(default)]
    pub recent_leaves: Vec<u32>,
    /// Work credit earned by locks and attestations.
    pub work_credit: u128,
    /// The epoch it joined.
    pub joined_epoch: u64,
}

/// How far below a member's highest accepted LMS leaf another leaf of it
/// is still taken (once).
const LEAF_REORDER_WINDOW: u32 = 64;

/// A member that left the work lane, waiting for its bond.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkExit {
    /// The bond, still slashable.
    pub bond: u128,
    /// The key it signed with, so evidence against it still verifies.
    pub key: LaneKey,
    /// The epoch from which the bond can be withdrawn.
    pub release_epoch: u64,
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
}

/// This constant is exposed for the tests in `src/consensus/ldf/lane_tx.rs`, `src/consensus/ldf/mod.rs` and 1 more.
///
/// The smallest work-lane bond on any chain.
pub const MIN_WORK_BOND: u128 = 10_000;

/// The work-lane bond floor of `chain_id`: the network's validator minimum
/// stake (1,000 BUD on testnet), so the two lanes ask the same bond, and never
/// below [`MIN_WORK_BOND`].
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
    /// [`LaneError::BondTooLow`] below [`MIN_WORK_BOND`], and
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
            },
        );
        Ok(())
    }

    /// Accept LMS leaf `leaf` from `member`: once only, and either above
    /// the highest leaf taken so far or within `LEAF_REORDER_WINDOW` below
    /// it.
    ///
    /// # Errors
    ///
    /// [`LaneError::Unknown`] or [`LaneError::LeafReused`] for a leaf taken
    /// before or too far below the highest.
    pub fn accept_leaf(&mut self, member: &[u8; 32], leaf: u32) -> Result<(), LaneError> {
        let m = self
            .members
            .get_mut(member)
            .ok_or(LaneError::Unknown(*member))?;
        match m.last_leaf {
            None => m.last_leaf = Some(leaf),
            Some(last) if leaf > last => {
                m.recent_leaves.push(last);
                m.last_leaf = Some(leaf);
            }
            Some(last)
                if leaf != last
                    && last - leaf < LEAF_REORDER_WINDOW
                    && m.recent_leaves.binary_search(&leaf).is_err() =>
            {
                let at = m.recent_leaves.partition_point(|l| *l < leaf);
                m.recent_leaves.insert(at, leaf);
            }
            Some(last) => {
                return Err(LaneError::LeafReused {
                    member: *member,
                    last,
                    got: leaf,
                })
            }
        }
        if let Some(last) = m.last_leaf {
            m.recent_leaves.retain(|l| last - *l < LEAF_REORDER_WINDOW);
        }
        Ok(())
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

    /// Remove `member` (exit or slash to zero).
    pub fn remove(&mut self, member: &[u8; 32]) -> Option<WorkMember> {
        self.members.remove(member)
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
                    },
                );
            }
        }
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
        let mut tree = KeyedMerkle::new(b"BDLM_WORK_LANE_V1");
        for (id, m) in &self.members {
            tree.insert(
                id.to_vec(),
                hash_fields_bytes(&[
                    &m.bond.to_le_bytes(),
                    &m.key.digest(),
                    &m.hcle_commitment,
                    &m.last_leaf.map_or([0xFF; 5], |l| {
                        let mut b = [0u8; 5];
                        for (slot, byte) in b.iter_mut().skip(1).zip(l.to_le_bytes()) {
                            *slot = byte;
                        }
                        b
                    }),
                    &m.work_credit.to_le_bytes(),
                    &m.joined_epoch.to_le_bytes(),
                    &m.recent_leaves
                        .iter()
                        .flat_map(|l| l.to_le_bytes())
                        .collect::<Vec<u8>>(),
                ]),
            );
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
                ]),
            );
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
                },
            );
        }
    }
    set
}

/// This function is exposed for the tests in `src/consensus/ldf/lock.rs`.
///
/// One link of a work-lane HCLE chain: `SHA-256(tag, member, x)`.
///
/// Lane A's leader election uses the SHA3-256 HCLE chain
/// (`crate::consensus::hash_chain_election`); the work lane uses its own
/// SHA-256 chain, so the two elections rest on different hash families.
#[must_use]
pub fn work_hcle_link(member: &[u8; 32], x: &[u8; 32]) -> [u8; 32] {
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

/// A work-lane member's SHA-256 HCLE chain.
///
/// `x_N` is the seed and `x_i = work_hcle_link(member, x_{i+1})`; the
/// member registers `x_0`, and each lock it leads opens the preimage of its
/// current head, which becomes the new head. The chain holds `length` locks.
#[derive(Clone)]
pub struct WorkHcleChain {
    member: [u8; 32],
    /// `links[i]` is `x_i`; `links[0]` is the registered commitment.
    links: Vec<[u8; 32]>,
}

impl std::fmt::Debug for WorkHcleChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkHcleChain")
            .field("member", &self.member)
            .field("length", &self.links.len().saturating_sub(1))
            .finish_non_exhaustive()
    }
}

impl WorkHcleChain {
    /// The chain of `member` from `seed`, with room for `length` locks.
    #[must_use]
    pub fn new(member: [u8; 32], seed: [u8; 32], length: usize) -> Self {
        // Built from the seed toward the first lock, then turned around:
        // links.first() is the deepest hash, links.last() the seed.
        let mut links = Vec::with_capacity(length.saturating_add(1));
        let mut cur = seed;
        links.push(cur);
        for _ in 0..length {
            cur = work_hcle_link(&member, &cur);
            links.push(cur);
        }
        links.reverse();
        Self { member, links }
    }

    /// The member this chain belongs to.
    #[must_use]
    pub const fn member(&self) -> &[u8; 32] {
        &self.member
    }

    /// The commitment the member registers (`x_0`).
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        self.links[0]
    }

    /// The reveal that opens `head`: the next link, if `head` is a link of
    /// this chain and not its seed.
    #[must_use]
    pub fn reveal_for(&self, head: &[u8; 32]) -> Option<[u8; 32]> {
        let i = self.links.iter().position(|x| x == head)?;
        self.links.get(i + 1).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
