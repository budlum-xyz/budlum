//! One-lane mode: the heir's ledger, the anchor chain, the witnessed leak,
//! the alive mark, death, succession finality, the door and the return
//! (`BUDLUM.md`, "Finality").
//!
//! The chain reads the heir through its own light client
//! ([`super::heir_client`]), which any relayer feeds. No node writes to the
//! ledger: anchors, alive marks and door entries are paid for on the heir by
//! whoever sends them.
//!
//! A section opens at the first checkpoint that passes without a
//! certificate. From then on the chain reads the heir's ledger through
//! [`HeirSync`]: an append-only, counted log on the heir (an Ethereum
//! contract, `contracts/BudlumHeirLog.sol`) whose `count` and `acc` the chain
//! checks against the heir's finalized state root, and whose entries it
//! replays in order, each with its data, recomputing the digest chain. An
//! entry that is left out, or whose data is missing, is refused with the
//! whole sync. Anybody writes to the ledger, and a transaction holds a
//! hundred and sixty kilobytes: a sync names the entries it has no room for
//! by their digests, and leaves them to the next one
//! ([`HeirSync::rest`], [`HeirSync::below`]).
//!
//! - An **anchor** (`0x01`) is a half certificate: one lane's two-thirds
//!   signature set over a checkpoint subject. It is canonical when it names
//!   this chain, comes from the section's anchor lane (the lane of the
//!   section's first canonical anchor), extends the tip (`prev_certificate`
//!   is the tip and the height is above it) and carries two thirds of the
//!   live weight of the lane set its subject binds with at least the
//!   network's floor of live members. An entry may carry a part of the
//!   signatures: verified ones over one subject add up
//!   ([`GatheringAnchors`]). Anything else is void. Every node that
//!   replays the same ledger reaches the same tip, whatever fork it is on.
//! - The **witnessed leak**: the lane that is not the anchor lane melts over
//!   the checkpoints the latest canonical anchor covers since the section
//!   start or the last alive mark, and never over more of them than the
//!   heir's own clock had room for since the first anchor or that mark
//!   (`SuccessionState::witnessed_missed`). The anchor lane alone writes the
//!   heights, so without the clock a captured lane would name a height one
//!   whole period ahead and leave the other lane no time to answer.
//!   Without an anchor nothing melts; the anchor lane never melts.
//! - An **alive mark** (`0x02`, [`LaneAlive`]) of the silent lane carrying
//!   more than a third of its live weight at the section start resets the
//!   witnessed count and so undoes the melt. It answers any anchor of the
//!   section above the one the last mark answered, so a new anchor does not
//!   void a mark on its way. After death it is void.
//! - **Death**: a silent lane whose witnessed count reaches
//!   `leak_start + leak_span` is `Dead`. From then on a canonical anchor of
//!   the surviving lane is a [`SuccessionCertificate`]: the checkpoint and
//!   its ancestors are final on two healthy legs, the surviving lane and the
//!   heir's canonical anchor (guardrail 2). A fork replays the anchors of
//!   another one too, so a chain takes the finality only when it holds the
//!   certified block at that height (`LdfState::settle_successions`).
//!
//! - The **door** (`0x03`): a lane, validator, key registration or stake
//!   transaction the heir carries. The chain must execute it when the
//!   cursor passes it, so a captured surviving lane cannot keep honest
//!   candidates out of the dead lane: it reaches no anchor without passing
//!   the door entries before it.
//! - The **return**: once the dead lane counts its floor of live members
//!   again and both lanes certify [`super::params::LdfParams::return_checkpoints`]
//!   checkpoints in a row, the next canonical anchor that covers the last of
//!   them is a [`ReturnCertificate`] (both lanes and the heir: three legs)
//!   and the section closes.
//!
//! In one-lane mode no deep lock is taken (every canonical anchor is kept
//! with its ledger position instead), bridge exits wait for the return, and
//! a stamped transaction is refused.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::certificate::{CheckpointSubject, LaneAttestation, LdfCertificate};
use super::lanes::LaneSet;
use super::leak::LeakView;
use super::params::LdfParams;
use super::sig::Lane;
use crate::core::hash::hash_fields_bytes;

/// The first byte of an anchor entry.
const ENTRY_ANCHOR: u8 = 0x01;
/// The first byte of an alive mark entry.
const ENTRY_ALIVE: u8 = 0x02;
/// The first byte of a door entry.
const ENTRY_DOOR: u8 = 0x03;
/// The largest entry the ledger contract writes.
const MAX_ENTRY_BYTES: usize = 120_000;
/// The largest transaction a door entry carries.
const MAX_DOOR_TX_BYTES: usize = 16_384;
/// The most entries one [`HeirSync`] replays.
pub(crate) const MAX_SYNC_ENTRIES: usize = 64;
/// Seconds of one slot of the heir's beacon chain.
const HEIR_SLOT_SECS: u64 = 12;
/// The most anchors gathered side by side ([`GatheringAnchors`]).
const MAX_GATHERING: usize = 8;
/// The fewest entries a sync that lowers the held mark steps over
/// ([`HeirSync::below`]). Each of them cost its writer a burn on the heir, and
/// a relay may be free here.
pub(crate) const MIN_WALK: usize = 256;
/// The most marks held at once; past it the lowest one gives way to the next.
const MAX_MARKS: usize = 256;
/// The ledger's storage slot of `count` (a `uint64` at slot 0).
pub const COUNT_SLOT: [u8; 32] = [0; 32];
/// The ledger's storage slot of `acc` (a `bytes32` at slot 1).
pub const ACC_SLOT: [u8; 32] = {
    let mut slot = [0u8; 32];
    slot[31] = 1;
    slot
};

/// Keccak-256, the heir's hash.
#[must_use]
pub fn keccak(data: &[u8]) -> [u8; 32] {
    crate::cross_domain::evm::mpt::keccak256(data)
}

/// The ledger's digest chain: `acc' = keccak256(acc ‖ keccak256(data))`.
#[must_use]
pub fn heir_acc(acc: &[u8; 32], data: &[u8]) -> [u8; 32] {
    heir_link(acc, &keccak(data))
}

/// One step of [`heir_acc`] over an entry known by its digest.
#[must_use]
pub(crate) fn heir_link(acc: &[u8; 32], entry: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 64];
    let (head, tail) = preimage.split_at_mut(32);
    head.copy_from_slice(acc);
    tail.copy_from_slice(entry);
    keccak(&preimage)
}

/// Where the chain stands in the heir's ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeirCursor {
    /// Entries replayed.
    pub count: u64,
    /// The digest chain over them.
    pub acc: [u8; 32],
}

/// The state of one lane.
///
/// exposed for: the lane states of the succession section and its tests in
/// `src/tests/heir_succession.rs`; `bud_getLaneStatus` prints them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaneState {
    /// Both lanes sign; finality is ordinary.
    Healthy,
    /// The lane does not reach its quorum; the other lane anchors.
    Silent,
    /// The witnessed count passed the leak start: the lane melts.
    Leaking,
    /// The witnessed period ran out: the lane is dead.
    Dead,
    /// The dead lane counts its floor again and certifies jointly.
    Returning,
}

impl LaneState {
    /// The wire name of the state.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Silent => "silent",
            Self::Leaking => "leaking",
            Self::Dead => "dead",
            Self::Returning => "returning",
        }
    }
}

/// One lane's signature set over a checkpoint: what an anchor carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HalfCertificate {
    /// The checkpoint subject, as both lanes sign it.
    pub subject: CheckpointSubject,
    /// The lane that signed.
    pub lane: Lane,
    /// Its signatures.
    pub signatures: Vec<LaneAttestation>,
}

impl HalfCertificate {
    /// The certificate with the other lane empty.
    #[must_use]
    fn as_certificate(&self) -> LdfCertificate {
        let (lane_a, lane_b) = match self.lane {
            Lane::A => (self.signatures.clone(), Vec::new()),
            Lane::B => (Vec::new(), self.signatures.clone()),
        };
        LdfCertificate {
            subject: self.subject.clone(),
            lane_a,
            lane_b,
        }
    }

    /// The half certificate's digest: the certificate digest with the other
    /// lane's signer set empty.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.as_certificate().digest()
    }

    /// The ledger entries that write this half certificate, each with as many
    /// of the signatures as fit `part_bytes` (one at least). Every entry is a
    /// half certificate of its own over the same subject.
    ///
    /// # Errors
    ///
    /// The certificate does not encode.
    pub fn entries(&self, part_bytes: usize) -> Result<Vec<Vec<u8>>, String> {
        let size = |part: &Self| -> Result<usize, String> {
            bincode::serialized_size(part)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| "the anchor does not encode".into())
        };
        let empty = Self {
            subject: self.subject.clone(),
            lane: self.lane,
            signatures: Vec::new(),
        };
        let base = size(&empty)?.saturating_add(1);
        let mut parts = vec![(base, empty.clone())];
        for signature in &self.signatures {
            // A member id, a length and the bytes.
            let added = signature.signature.len().saturating_add(40);
            let fits = parts.last().is_some_and(|(held, part)| {
                part.signatures.is_empty() || held.saturating_add(added) <= part_bytes
            });
            if !fits {
                parts.push((base, empty.clone()));
            }
            if let Some((held, part)) = parts.last_mut() {
                *held = held.saturating_add(added);
                part.signatures.push(signature.clone());
            }
        }
        parts
            .iter()
            .map(|(_, part)| {
                let mut entry = vec![ENTRY_ANCHOR];
                entry.extend(bincode::serialize(part).map_err(|e| e.to_string())?);
                Ok(entry)
            })
            .collect()
    }
}

/// The half certificate, whole or in part, that an anchor `entry` carries.
/// `None` for an entry of another kind and for one that does not decode.
#[must_use]
pub(crate) fn anchor_part(entry: &[u8]) -> Option<HalfCertificate> {
    match entry.split_first() {
        Some((&ENTRY_ANCHOR, body)) => bincode::deserialize(body).ok(),
        _ => None,
    }
}

/// What an anchor has to match, whoever reads the ledger.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AnchorRules<'a> {
    pub chain_id: u64,
    /// The height and the digest of the tip an anchor extends.
    pub tip: (u64, [u8; 32]),
    pub lane_a: &'a LaneSet,
    pub lane_b: &'a LaneSet,
    pub dead_schemes: &'a BTreeSet<u16>,
}

impl AnchorRules<'_> {
    /// The live members of `lane` whose signatures over `subject` count, or
    /// why none does.
    pub(crate) fn live(
        &self,
        subject: &CheckpointSubject,
        lane: Lane,
    ) -> Result<LaneSet, &'static str> {
        let policy = LdfParams::for_chain(self.chain_id).finality_policy_id;
        if subject.chain_id != self.chain_id || subject.policy_id != policy {
            return Err("the anchor names another chain or policy");
        }
        let (tip_height, tip_digest) = self.tip;
        if subject.prev_certificate != tip_digest || subject.height <= tip_height {
            return Err("the anchor does not extend the tip");
        }
        if subject.lane_set_roots.lane_a != self.lane_a.root()
            || subject.lane_set_roots.lane_b != self.lane_b.root()
        {
            return Err("the anchor binds other lane sets");
        }
        let set = match lane {
            Lane::A => self.lane_a,
            Lane::B => self.lane_b,
        };
        let live = set.live_view(subject.height, self.dead_schemes);
        let floor = LdfParams::min_live_lane_members(self.chain_id);
        let members = live.members.values().filter(|m| m.weight > 0).count();
        if crate::core::constitution::guard::check_lane_counted(members, floor).is_err() {
            return Err("the anchor lane counts fewer live members than the floor");
        }
        Ok(live)
    }
}

/// The verified signatures over one subject that have not reached two thirds.
///
/// exposed for: a row of [`GatheringAnchors`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatheringAnchor {
    /// The subject and its signatures so far.
    pub half: HalfCertificate,
    /// Their live weight.
    pub weight: u128,
}

/// The anchors whose signatures are arriving.
///
/// Anybody writes to the ledger, so an anchor in parts has to stand entries
/// between them. A part is held only for signatures that verify, and those
/// over one subject add up in any order and from any writer: an entry of
/// somebody else takes nothing away from it. When there are too many, the
/// lightest goes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatheringAnchors(pub Vec<GatheringAnchor>);

impl GatheringAnchors {
    /// Add the signatures of `part`, and take the whole anchor out once two
    /// thirds of its lane's live weight signed. `leaf_open` refuses a one-time
    /// leaf the reader has seen spent.
    ///
    /// # Errors
    ///
    /// Why the part adds nothing.
    pub(crate) fn add(
        &mut self,
        part: HalfCertificate,
        rules: &AnchorRules<'_>,
        leaf_open: impl Fn(&[u8; 32], u64) -> bool,
    ) -> Result<Option<HalfCertificate>, &'static str> {
        let HalfCertificate {
            subject,
            lane,
            mut signatures,
        } = part;
        let live = rules.live(&subject, lane)?;
        let at = self
            .0
            .iter()
            .position(|held| held.half.lane == lane && held.half.subject == subject);
        let held = at.and_then(|at| self.0.get(at));
        if let Some(held) = held {
            let known: BTreeSet<_> = held.half.signatures.iter().map(|a| a.member).collect();
            signatures.retain(|a| !known.contains(&a.member));
        }
        let leaves = super::certificate::verify_lane(
            lane,
            &live,
            subject.height,
            &subject.message(lane),
            &signatures,
            |_, weight| weight > 0,
        )
        .map_err(|_| "the anchor adds no weight or carries a bad signature")?;
        if !leaves.iter().all(|(member, leaf)| leaf_open(member, *leaf)) {
            return Err("the anchor reuses an LMS leaf");
        }
        if let Some(held) = held {
            signatures.extend(held.half.signatures.iter().cloned());
        }
        let weight = live.weight_of(signatures.iter().map(|a| &a.member));
        let anchor = GatheringAnchor {
            half: HalfCertificate {
                subject,
                lane,
                signatures,
            },
            weight,
        };
        if let Some(at) = at {
            self.0.remove(at);
        }
        if live.reaches_two_thirds(weight) {
            // The signatures held so far were read under the schemes of their
            // own time; one disabled since signs for nobody.
            let half = &anchor.half;
            super::certificate::verify_lane(
                lane,
                &live,
                half.subject.height,
                &half.subject.message(lane),
                &half.signatures,
                LaneSet::reaches_two_thirds,
            )
            .map_err(|_| "a signature held for the anchor no longer counts")?;
            return Ok(Some(anchor.half));
        }
        self.0.push(anchor);
        if self.0.len() > MAX_GATHERING {
            let lightest = self
                .0
                .iter()
                .enumerate()
                .min_by_key(|(at, held)| (held.weight, std::cmp::Reverse(*at)))
                .map(|(at, _)| at);
            if let Some(lightest) = lightest {
                self.0.remove(lightest);
            }
        }
        Ok(None)
    }
}

/// The alive mark of a silent lane: more than a third of its live weight
/// says it is alive and the anchor `anchor_digest` is not its branch.
///
/// exposed for: the entry a silent lane writes, built in
/// `src/tests/heir_succession.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneAlive {
    /// The hub chain.
    pub hub_chain_id: u64,
    /// The silent lane.
    pub lane: Lane,
    /// The canonical anchor the mark answers.
    pub anchor_digest: [u8; 32],
    /// The slot whose finality leaf the members sign with.
    pub slot: u64,
    /// The members' signatures over [`Self::message`].
    pub signatures: Vec<LaneAttestation>,
}

impl LaneAlive {
    /// The bytes each member signs.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        let mut m = b"BDLM_LANE_ALIVE_V1".to_vec();
        m.extend_from_slice(&self.hub_chain_id.to_le_bytes());
        m.push(self.lane.tag());
        m.extend_from_slice(&self.anchor_digest);
        m.extend_from_slice(&self.slot.to_le_bytes());
        m
    }

    /// The ledger entry.
    ///
    /// # Errors
    ///
    /// The mark does not encode.
    pub fn entry(&self) -> Result<Vec<u8>, String> {
        let mut entry = vec![ENTRY_ALIVE];
        entry.extend(bincode::serialize(self).map_err(|e| e.to_string())?);
        Ok(entry)
    }
}

/// The door entry carrying `tx`.
///
/// # Errors
///
/// The transaction does not encode.
pub fn door_entry(tx: &crate::core::transaction::Transaction) -> Result<Vec<u8>, String> {
    let mut entry = vec![ENTRY_DOOR];
    entry.extend(bincode::serialize(tx).map_err(|e| e.to_string())?);
    Ok(entry)
}

/// The calldata of `write(bytes)`, the ledger contract's one function, for
/// one entry.
#[must_use]
pub fn ledger_calldata(entry: &[u8]) -> Vec<u8> {
    const WORD: usize = 32;
    let word = |value: usize| {
        let mut word = [0u8; WORD];
        if let Some(low) = word.last_chunk_mut::<8>() {
            *low = u64::try_from(value).unwrap_or(u64::MAX).to_be_bytes();
        }
        word
    };
    let mut out = keccak(b"write(bytes)")
        .get(..4)
        .unwrap_or_default()
        .to_vec();
    out.extend_from_slice(&word(WORD));
    out.extend_from_slice(&word(entry.len()));
    out.extend_from_slice(entry);
    out.resize(
        4 + 2 * WORD + entry.len().div_ceil(WORD).saturating_mul(WORD),
        0,
    );
    out
}

/// An anchor ready to be written to the heir's ledger, as
/// `bud_getHeirAnchor` answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeirAnchor {
    /// The checkpoint height the anchor certifies.
    pub height: u64,
    /// The lane that signed (`a` or `b`).
    pub lane: &'static str,
    /// The ledger contract, hex.
    pub ledger: String,
    /// One `write(bytes)` call per part, in order, hex.
    pub calldata: Vec<String>,
}

/// How the chain checks the ledger's `count` and `acc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeirProof {
    /// The heir is an EVM chain: the ledger contract's account proof and
    /// the storage proofs of `count` (slot 0) and `acc` (slot 1) against the
    /// heir's finalized state root the chain anchored.
    Evm {
        /// The contract's state trie proof nodes.
        account_proof: Vec<Vec<u8>>,
        /// The storage trie proof nodes of slot 0.
        count_proof: Vec<Vec<u8>>,
        /// The storage trie proof nodes of slot 1.
        acc_proof: Vec<Vec<u8>>,
    },
    /// The in-tree fake heir: `count` and `acc` are taken as stated, the
    /// entries are still replayed against them. Accepted on a development
    /// chain alone.
    Fake,
    /// The lowest mark the chain holds from an earlier sync
    /// ([`HeirSync::below`]): `count` and `acc` are its own.
    Held,
}

/// `LaneTx::HeirSync`: the next entries of the heir's ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeirSync {
    /// The heir's finalized state root the proof opens against: the root
    /// the chain anchored for the heir's domain.
    pub root_ref: [u8; 32],
    /// The ledger's `count` at that root.
    pub count: u64,
    /// The ledger's `acc` at that root.
    pub acc: [u8; 32],
    /// The proof of both.
    pub proof: HeirProof,
    /// The entries after the chain's cursor, in order: up to `count`, or as
    /// many as the transaction holds.
    pub entries: Vec<Vec<u8>>,
    /// The Keccak-256 digests of the entries after those, up to `count`. The
    /// chain checks with them that `entries` is what the ledger holds next,
    /// and leaves the entries themselves to a later sync. Without them one
    /// burst of writes between two roots of the heir, more than a transaction
    /// carries, would have closed the ledger to the chain for good.
    #[serde(default)]
    pub rest: Vec<[u8; 32]>,
    /// The ledger's digest before the entries `rest` names. Such a sync
    /// carries no entry: `rest` runs down from `count`, and the chain keeps
    /// the point it reaches as a mark that the next one opens against
    /// ([`HeirProof::Held`]). For a ledger so far ahead that even the digests
    /// do not fit one transaction.
    #[serde(default)]
    pub below: Option<[u8; 32]>,
}

impl HeirSync {
    /// Check that the entries continue `cursor` and that they and `rest` chain
    /// to `count` and `acc`. Returns the cursor after the entries.
    ///
    /// # Errors
    ///
    /// [`SuccessionError`] for a sync behind the cursor, one with no entry, a
    /// gap, or entries that are not the ledger's.
    pub(crate) fn follow(&self, cursor: &HeirCursor) -> Result<HeirCursor, SuccessionError> {
        let expected = self
            .count
            .checked_sub(cursor.count)
            .filter(|gap| *gap > 0)
            .ok_or(SuccessionError::NoProgress)?;
        let got = self.entries.len().saturating_add(self.rest.len());
        if u64::try_from(got).ok() != Some(expected) {
            return Err(SuccessionError::Gap { expected, got });
        }
        if self.entries.is_empty() {
            return Err(SuccessionError::NoProgress);
        }
        if self
            .entries
            .iter()
            .any(|entry| entry.len() > MAX_ENTRY_BYTES)
        {
            return Err(SuccessionError::Oversize);
        }
        let acc = self
            .entries
            .iter()
            .fold(cursor.acc, |acc, entry| heir_acc(&acc, entry));
        if self
            .rest
            .iter()
            .fold(acc, |acc, entry| heir_link(&acc, entry))
            != self.acc
        {
            return Err(SuccessionError::AccMismatch);
        }
        Ok(HeirCursor {
            count: self.count.saturating_sub(self.rest.len() as u64),
            acc,
        })
    }
}

/// Why a [`HeirSync`] was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuccessionError {
    /// The chain names no heir.
    NoHeir,
    /// The proof of `count` and `acc` did not open.
    Proof(String),
    /// The sync does not move the cursor.
    NoProgress,
    /// The entries do not fill the gap between the cursor and `count`.
    Gap {
        /// Entries the gap holds.
        expected: u64,
        /// Entries the sync carried.
        got: usize,
    },
    /// The sync carries more than `MAX_SYNC_ENTRIES` entries.
    TooMany,
    /// An entry is larger than the ledger writes.
    Oversize,
    /// The entries do not chain to `acc`: one was left out or altered.
    AccMismatch,
    /// A sync that lowers the held mark carries an entry, steps over too few,
    /// or does not end between the cursor and the lowest mark.
    Walk,
}

impl std::fmt::Display for SuccessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoHeir => write!(f, "the chain names no heir"),
            Self::Proof(why) => write!(f, "the heir ledger proof does not open: {why}"),
            Self::NoProgress => write!(f, "the sync does not move the cursor"),
            Self::Gap { expected, got } => write!(
                f,
                "the sync carries {got} entries; the gap to its count holds {expected}"
            ),
            Self::TooMany => write!(f, "the sync carries more than {MAX_SYNC_ENTRIES} entries"),
            Self::Oversize => write!(f, "an entry is larger than the ledger writes"),
            Self::AccMismatch => write!(
                f,
                "the entries do not chain to the ledger's digest: one is missing or altered"
            ),
            Self::Walk => write!(
                f,
                "a sync below the ledger's count steps over {MIN_WALK} entries or more, to a point above the cursor and that far under the lowest mark"
            ),
        }
    }
}

impl std::error::Error for SuccessionError {}

/// What one entry did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryOutcome {
    /// A part of an anchor still waiting for the rest.
    Part,
    /// A canonical anchor: the new tip.
    Anchor {
        /// Its checkpoint height.
        height: u64,
        /// It made the silent lane dead.
        death: bool,
        /// It is a succession certificate: final on the chain that holds the
        /// block it names.
        succession: bool,
        /// It is a return certificate.
        returned: bool,
    },
    /// An alive mark that reset the witnessed count.
    Alive,
    /// A door entry queued for execution.
    Door,
    /// The entry is void; the cursor passes it.
    Void(&'static str),
}

/// A one-lane section: from the last full certificate to the return.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    /// The height of the last full certificate.
    pub start_height: u64,
    /// Its digest.
    pub start_digest: [u8; 32],
    /// The lane of the section's first canonical anchor.
    pub anchor_lane: Option<Lane>,
    /// The tip's height: the last full certificate, then each canonical
    /// anchor.
    pub tip_height: u64,
    /// The tip's digest.
    pub tip_digest: [u8; 32],
    /// The height the witnessed count runs from: the section start or the
    /// anchor the last alive mark answered.
    pub witness_base: u64,
    /// The heir's newest finalized slot the chain held when the witnessing
    /// began: at the first canonical anchor, then at each alive mark. `None`
    /// before that, and with the fake heir, which has no clock.
    #[serde(default)]
    pub witness_since: Option<u64>,
    /// The heir's finalized slot the newest anchor was read at.
    #[serde(default)]
    pub witness_slot: u64,
    /// The live weight of lane A and lane B at the section start.
    pub alive_total: [u128; 2],
    /// The anchors whose signatures are arriving.
    pub gathering: GatheringAnchors,
}

/// A canonical anchor, kept forever with its ledger position.
///
/// exposed for: a field of the succession state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalAnchor {
    /// The checkpoint height.
    pub height: u64,
    /// The half certificate's digest.
    pub digest: [u8; 32],
    /// The lane that signed.
    pub lane: Lane,
    /// The ledger position of its last part.
    pub sequence: u64,
}

/// Finality while one lane is dead: the surviving lane's half certificate
/// and the heir's canonical anchor of it (scheme `LDF_SUCCESSION_SEAL`,
/// grade `succession`).
///
/// exposed for: a field of the succession state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessionCertificate {
    /// The half certificate's digest.
    pub half: [u8; 32],
    /// The checkpoint height.
    pub height: u64,
    /// The checkpoint block it certifies.
    pub block_hash: [u8; 32],
    /// The heir's domain.
    pub heir: u32,
    /// The anchor's ledger position.
    pub sequence: u64,
}

/// The return to two lanes: the joint run and the canonical anchor that
/// covers its last checkpoint (both lanes and the heir).
///
/// exposed for: a field of the succession state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnCertificate {
    /// The anchor's digest.
    pub anchor: [u8; 32],
    /// The first checkpoint of the joint run.
    pub from: u64,
    /// The last checkpoint of the joint run.
    pub to: u64,
    /// The anchor's ledger position.
    pub sequence: u64,
}

/// The bytes of [`SuccessionState::encoded`]: little-endian numbers, counted
/// lists, one byte before an optional value.
#[derive(Default)]
struct StateBytes(Vec<u8>);

impl StateBytes {
    fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn number(&mut self, number: u64) {
        self.raw(&number.to_le_bytes());
    }

    fn length(&mut self, length: usize) {
        self.number(length as u64);
    }

    fn flag(&mut self, set: bool) {
        self.0.push(u8::from(set));
    }

    fn lane(&mut self, lane: Lane) {
        let index: u32 = match lane {
            Lane::A => 0,
            Lane::B => 1,
        };
        self.raw(&index.to_le_bytes());
    }

    fn optional_lane(&mut self, lane: Option<Lane>) {
        self.flag(lane.is_some());
        if let Some(lane) = lane {
            self.lane(lane);
        }
    }

    fn section(&mut self, section: &Section) {
        let Section {
            start_height,
            start_digest,
            anchor_lane,
            tip_height,
            tip_digest,
            witness_base,
            witness_since,
            witness_slot,
            alive_total,
            gathering,
        } = section;
        self.number(*start_height);
        self.raw(start_digest);
        self.optional_lane(*anchor_lane);
        self.number(*tip_height);
        self.raw(tip_digest);
        self.number(*witness_base);
        self.flag(witness_since.is_some());
        if let Some(since) = witness_since {
            self.number(*since);
        }
        self.number(*witness_slot);
        for weight in alive_total {
            self.raw(&weight.to_le_bytes());
        }
        self.length(gathering.0.len());
        for GatheringAnchor { half, weight } in &gathering.0 {
            let HalfCertificate {
                subject,
                lane,
                signatures,
            } = half;
            self.subject(subject);
            self.lane(*lane);
            self.length(signatures.len());
            for LaneAttestation { member, signature } in signatures {
                self.raw(member);
                self.length(signature.len());
                self.raw(signature);
            }
            self.raw(&weight.to_le_bytes());
        }
    }

    fn subject(&mut self, subject: &CheckpointSubject) {
        let CheckpointSubject {
            chain_id,
            height,
            block_hash,
            lock_hash,
            state_root,
            prev_certificate,
            lane_set_roots: crate::consensus::global_block::LaneSetRoots { lane_a, lane_b },
            policy_id,
        } = subject;
        self.number(*chain_id);
        self.number(*height);
        for digest in [
            block_hash,
            lock_hash,
            state_root,
            prev_certificate,
            lane_a,
            lane_b,
        ] {
            self.raw(digest);
        }
        self.raw(&policy_id.to_le_bytes());
    }
}

/// The chain's one-lane state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessionState {
    /// The ledger cursor.
    pub cursor: HeirCursor,
    /// The open section.
    pub section: Option<Section>,
    /// The lane recorded dead.
    pub dead: Option<Lane>,
    /// Full certificates in a row since the death.
    pub joint: u64,
    /// The first checkpoint of that run.
    pub joint_first: u64,
    /// The last checkpoint of that run.
    pub joint_last: u64,
    /// Every canonical anchor.
    pub anchors: Vec<CanonicalAnchor>,
    /// Every succession certificate this chain took finality from.
    pub successions: Vec<SuccessionCertificate>,
    /// Succession certificates of checkpoints this chain has not been matched
    /// with yet, in anchor order.
    #[serde(default)]
    pub waiting: Vec<SuccessionCertificate>,
    /// Every return certificate.
    pub returns: Vec<ReturnCertificate>,
    /// Door entries the cursor passed, waiting for the block to execute
    /// them.
    pub door_queue: Vec<Vec<u8>>,
    /// The heir's light client: the finalized roots a sync opens against.
    pub client: super::heir_client::HeirClient,
    /// Points of the ledger above the cursor that earlier syncs proved, the
    /// lowest last ([`HeirSync::below`]).
    #[serde(default)]
    pub marks: Vec<HeirCursor>,
}

/// The heir's time a sync is read at, in finalized beacon slots.
#[derive(Debug, Clone, Copy)]
struct HeirClock {
    /// The slot of the root the sync opens against: no entry of the sync is
    /// younger.
    read: u64,
    /// The newest slot the chain holds.
    newest: u64,
}

impl SuccessionState {
    /// Move the cursor over the entries of `sync`, or a mark down to the point
    /// it steps to. The proof of any `sync` but one against a mark is the
    /// caller's to check.
    pub(crate) fn pass(&mut self, sync: &HeirSync) -> Result<(), SuccessionError> {
        if matches!(sync.proof, HeirProof::Held) {
            self.opens_against_a_mark(sync)?;
        }
        if let Some(below) = &sync.below {
            return self.lower_mark(sync, below);
        }
        if sync.entries.len() > MAX_SYNC_ENTRIES {
            return Err(SuccessionError::TooMany);
        }
        let passed = sync.follow(&self.cursor)?;
        self.marks.retain(|mark| mark.count > passed.count);
        self.cursor = passed;
        Ok(())
    }

    /// Check that `sync` opens against the lowest held mark.
    fn opens_against_a_mark(&self, sync: &HeirSync) -> Result<(), SuccessionError> {
        match self.marks.last() {
            Some(mark) if (mark.count, mark.acc) == (sync.count, sync.acc) => Ok(()),
            _ => Err(SuccessionError::Proof(
                "the chain holds no such mark as its lowest".into(),
            )),
        }
    }

    /// Keep the point `sync` steps down to as the lowest mark. The digest
    /// chain has one preimage, so `below` is what the ledger held there.
    fn lower_mark(&mut self, sync: &HeirSync, below: &[u8; 32]) -> Result<(), SuccessionError> {
        let steps = sync.rest.len() as u64;
        let count = sync
            .count
            .checked_sub(steps)
            .filter(|count| *count > self.cursor.count)
            .ok_or(SuccessionError::Walk)?;
        let far_enough = self
            .marks
            .last()
            .is_none_or(|lowest| count.saturating_add(MIN_WALK as u64) <= lowest.count);
        if !sync.entries.is_empty() || sync.rest.len() < MIN_WALK || !far_enough {
            return Err(SuccessionError::Walk);
        }
        let reached = sync
            .rest
            .iter()
            .fold(*below, |acc, entry| heir_link(&acc, entry));
        if reached != sync.acc {
            return Err(SuccessionError::AccMismatch);
        }
        if self.marks.len() >= MAX_MARKS {
            self.marks.pop();
        }
        self.marks.push(HeirCursor { count, acc: *below });
        Ok(())
    }

    /// The heir's time `sync` is read at. `None` for the fake heir, which a
    /// development chain alone accepts.
    fn heir_clock(&self, sync: &HeirSync) -> Option<HeirClock> {
        if matches!(sync.proof, HeirProof::Fake) {
            return None;
        }
        let newest = self.client.newest()?.slot;
        if matches!(sync.proof, HeirProof::Held) {
            // Nobody says when the heir held a mark, so it moves no clock.
            return Some(HeirClock { read: 0, newest });
        }
        let read = self
            .client
            .roots
            .iter()
            .find(|held| held.state_root == sync.root_ref)
            .map_or(0, |held| held.slot);
        Some(HeirClock { read, newest })
    }

    /// The digest the LDF state root folds in.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields_bytes(&[b"BDLM_HEIR_SUCCESSION_STATE_V1", &self.encoded()])
    }

    /// The encoding the digest covers: byte for byte the stored one, written
    /// here by a function that cannot fail, so no two states share a digest.
    fn encoded(&self) -> Vec<u8> {
        let Self {
            cursor: HeirCursor { count, acc },
            section,
            dead,
            joint,
            joint_first,
            joint_last,
            anchors,
            successions,
            waiting,
            returns,
            door_queue,
            client:
                super::heir_client::HeirClient {
                    committee,
                    next,
                    roots,
                },
            marks,
        } = self;
        let mut out = StateBytes::default();
        out.number(*count);
        out.raw(acc);
        out.flag(section.is_some());
        if let Some(section) = section {
            out.section(section);
        }
        out.optional_lane(*dead);
        for number in [joint, joint_first, joint_last] {
            out.number(*number);
        }
        out.length(anchors.len());
        for CanonicalAnchor {
            height,
            digest,
            lane,
            sequence,
        } in anchors
        {
            out.number(*height);
            out.raw(digest);
            out.lane(*lane);
            out.number(*sequence);
        }
        for certificates in [successions, waiting] {
            out.length(certificates.len());
            for SuccessionCertificate {
                half,
                height,
                block_hash,
                heir,
                sequence,
            } in certificates
            {
                out.raw(half);
                out.number(*height);
                out.raw(block_hash);
                out.raw(&heir.to_le_bytes());
                out.number(*sequence);
            }
        }
        out.length(returns.len());
        for ReturnCertificate {
            anchor,
            from,
            to,
            sequence,
        } in returns
        {
            out.raw(anchor);
            for number in [from, to, sequence] {
                out.number(*number);
            }
        }
        out.length(door_queue.len());
        for entry in door_queue {
            out.length(entry.len());
            out.raw(entry);
        }
        out.flag(committee.is_some());
        if let Some((period, root)) = committee {
            out.number(*period);
            out.raw(root);
        }
        out.flag(next.is_some());
        if let Some(root) = next {
            out.raw(root);
        }
        out.length(roots.len());
        for super::heir_client::HeirRoot { slot, state_root } in roots {
            out.number(*slot);
            out.raw(state_root);
        }
        out.length(marks.len());
        for HeirCursor { count, acc } in marks {
            out.number(*count);
            out.raw(acc);
        }
        out.0
    }

    /// Whether a lane is dead: the chain is in one-lane mode.
    #[must_use]
    pub const fn one_lane_mode(&self) -> bool {
        self.dead.is_some()
    }

    /// The checkpoints the latest canonical anchor witnessed since the
    /// section start or the last alive mark: those its height covers, and at
    /// most those that fit into the time the heir's finalized slots show
    /// between the start of the witnessing and that anchor.
    #[must_use]
    pub(crate) fn witnessed_missed(&self, params: &LdfParams) -> u64 {
        self.section.as_ref().map_or(0, |s| {
            if s.anchor_lane.is_none() {
                return 0;
            }
            let covered =
                s.tip_height.saturating_sub(s.witness_base) / params.checkpoint_blocks.max(1);
            let Some(since) = s.witness_since else {
                return covered;
            };
            let elapsed = s
                .witness_slot
                .saturating_sub(since)
                .saturating_mul(HEIR_SLOT_SECS);
            let checkpoint_secs = params
                .checkpoint_blocks
                .saturating_mul(params.slot_secs)
                .max(1);
            covered.min(elapsed / checkpoint_secs)
        })
    }

    /// The leak in force: the non-anchor lane over the witnessed count; a
    /// dead lane melted through; nothing without an anchor.
    #[must_use]
    pub fn leak_view(&self, params: &LdfParams) -> LeakView {
        let through = params
            .leak_start_checkpoints
            .saturating_add(params.leak_span_checkpoints);
        if let Some(dead) = self.dead {
            return LeakView::lane(dead, through);
        }
        match self.section.as_ref().and_then(|s| s.anchor_lane) {
            Some(anchor) => LeakView::lane(anchor.other(), self.witnessed_missed(params)),
            None => LeakView::none(),
        }
    }

    /// The state of `lane`.
    #[must_use]
    pub fn lane_state(&self, lane: Lane, params: &LdfParams) -> LaneState {
        if self.dead == Some(lane) {
            return if self.joint > 0 {
                LaneState::Returning
            } else {
                LaneState::Dead
            };
        }
        match self.section.as_ref().and_then(|s| s.anchor_lane) {
            Some(anchor) if anchor != lane => {
                if self.witnessed_missed(params) > params.leak_start_checkpoints {
                    LaneState::Leaking
                } else {
                    LaneState::Silent
                }
            }
            _ => LaneState::Healthy,
        }
    }

    /// The digest the next checkpoint subject names as `prev_certificate`:
    /// the anchor chain's tip while a section has one, else `last`.
    #[must_use]
    pub fn chain_prev(&self, last: [u8; 32]) -> [u8; 32] {
        match &self.section {
            Some(s) if s.anchor_lane.is_some() || self.dead.is_some() => s.tip_digest,
            _ => last,
        }
    }

    /// Open a section at a missed checkpoint, from the last full
    /// certificate; a missed checkpoint also breaks a joint run.
    pub(crate) fn on_missed(
        &mut self,
        final_height: u64,
        last_certificate: [u8; 32],
        live_a: u128,
        live_b: u128,
    ) {
        self.joint = 0;
        if self.section.is_none() {
            self.section = Some(Section {
                start_height: final_height,
                start_digest: last_certificate,
                anchor_lane: None,
                tip_height: final_height,
                tip_digest: last_certificate,
                witness_base: final_height,
                witness_since: None,
                witness_slot: 0,
                alive_total: [live_a, live_b],
                gathering: GatheringAnchors::default(),
            });
        }
    }

    /// A full certificate of both lanes at `height`: it closes the section
    /// when no lane is dead, and counts toward the return when one is.
    pub fn on_full_certificate(&mut self, height: u64, digest: [u8; 32], checkpoint_blocks: u64) {
        if self.dead.is_none() {
            self.section = None;
            return;
        }
        if self.joint > 0 && height == self.joint_last.saturating_add(checkpoint_blocks) {
            self.joint += 1;
        } else {
            self.joint = 1;
            self.joint_first = height;
        }
        self.joint_last = height;
        if let Some(s) = self.section.as_mut() {
            s.tip_height = height;
            s.tip_digest = digest;
        }
    }
}

/// When the first lane B lock leader may propose on a parent stamped
/// `parent_ms`: in the next slot when lane A is dead, else after
/// `fallback_gap_slots` slots.
///
/// WIRING: [`LdfState::fallback_rank`] opens the ranks with it.
#[must_use]
pub(crate) const fn fallback_opens(parent_ms: u128, params: &LdfParams, lane_a: LaneState) -> u128 {
    let gap = match lane_a {
        LaneState::Dead => 1,
        _ => params.fallback_gap_slots,
    };
    parent_ms.saturating_add(slots_ms(gap, params))
}

/// `slots` slots in milliseconds.
const fn slots_ms(slots: u64, params: &LdfParams) -> u128 {
    (slots as u128)
        .saturating_mul(params.slot_secs as u128)
        .saturating_mul(1_000)
}

/// Fork choice between a lane A block and a fallback block on the same
/// parent: the lane A block wins at the same or an earlier slot. The slots
/// are those of the blocks' timestamps.
#[must_use]
pub const fn lane_a_block_wins(lane_a_ms: u128, fallback_ms: u128, params: &LdfParams) -> bool {
    let slot = slots_ms(1, params);
    if slot == 0 {
        return lane_a_ms <= fallback_ms;
    }
    lane_a_ms / slot <= fallback_ms / slot
}

/// Check `count` and `acc` against the heir.
///
/// # Errors
///
/// [`SuccessionError::Proof`] when the proof does not open, or names a root
/// other than the one the chain anchored for the heir; a fake proof off a
/// development chain.
pub fn verify_heir_log(
    sync: &HeirSync,
    heir: &super::heir::HeirConfig,
    anchored_root: Option<[u8; 32]>,
    chain_id: u64,
) -> Result<(), SuccessionError> {
    use crate::cross_domain::evm::account_proof::{verify_account, verify_storage};
    match &sync.proof {
        HeirProof::Held => Err(SuccessionError::Proof(
            "a held mark is the chain's own and proves nothing elsewhere".into(),
        )),
        HeirProof::Fake => {
            if super::params::is_dev_chain(chain_id) {
                Ok(())
            } else {
                Err(SuccessionError::Proof(
                    "the fake heir is accepted on a development chain alone".into(),
                ))
            }
        }
        HeirProof::Evm {
            account_proof,
            count_proof,
            acc_proof,
        } => {
            let root = anchored_root.ok_or_else(|| {
                SuccessionError::Proof("the chain anchored no root of the heir".into())
            })?;
            if root != sync.root_ref {
                return Err(SuccessionError::Proof(
                    "the proof opens against another root than the heir's anchored one".into(),
                ));
            }
            let ledger = heir.ledger().map_err(SuccessionError::Proof)?;
            let account = verify_account(account_proof, &root, &ledger)
                .map_err(|e| SuccessionError::Proof(format!("the ledger account: {e}")))?;
            let count_word = verify_storage(count_proof, &account.storage_root, &COUNT_SLOT)
                .map_err(|e| SuccessionError::Proof(format!("the count slot: {e}")))?
                .unwrap_or([0; 32]);
            let acc = verify_storage(acc_proof, &account.storage_root, &ACC_SLOT)
                .map_err(|e| SuccessionError::Proof(format!("the acc slot: {e}")))?
                .unwrap_or([0; 32]);
            // `uint64 count` sits in the low eight bytes of slot 0.
            let count = count_word
                .split_last_chunk::<8>()
                .filter(|(high, _)| high.iter().all(|byte| *byte == 0))
                .map(|(_, low)| u64::from_be_bytes(*low));
            if count != Some(sync.count) || acc != sync.acc {
                return Err(SuccessionError::Proof(
                    "the ledger holds another count or digest".into(),
                ));
            }
            Ok(())
        }
    }
}

/// The transaction kinds a door entry may carry.
#[must_use]
pub fn door_admits(tx: &crate::core::transaction::Transaction) -> bool {
    use crate::core::transaction::TransactionType;
    match &tx.tx_type {
        TransactionType::Lane(lane) => !matches!(
            lane,
            super::lane_tx::LaneTx::HeirSync(_) | super::lane_tx::LaneTx::HeirHeader(_)
        ),
        TransactionType::Validator(_)
        | TransactionType::RegisterConsensusKeys(_)
        | TransactionType::Stake => true,
        _ => false,
    }
}

fn live_weight(set: &LaneSet, height: u64, dead: &BTreeSet<u16>) -> u128 {
    set.live_view(height, dead).total_weight()
}

impl super::LdfState {
    /// Open the one-lane section at a missed checkpoint where the leak is
    /// witnessed (everywhere but a development chain that runs the
    /// unwitnessed leak).
    pub fn open_section_if_witnessed(&mut self, chain_id: u64) {
        let params = LdfParams::for_chain(chain_id);
        if super::params::is_dev_chain(chain_id) && !params.leak_requires_witness {
            return;
        }
        let height = self.final_height;
        let live_a = live_weight(&self.lane_a, height, &self.dead_lane_schemes);
        let live_b = live_weight(&self.committee, height, &self.dead_lane_schemes);
        self.succession
            .on_missed(self.final_height, self.last_certificate, live_a, live_b);
    }

    /// The rank `member` may propose the fallback block of `height` with, on
    /// a parent stamped `parent_ms` and at `block_ms`: its place in the
    /// height's lock order, once that place's turn has come
    /// (`fallback_opens`, then one slot per rank). `None`: the block belongs
    /// to lane A or to an earlier rank.
    #[must_use]
    pub fn fallback_rank(
        &self,
        chain_id: u64,
        height: u64,
        parent_ms: u128,
        block_ms: u128,
        member: &[u8; 32],
    ) -> Option<u8> {
        let params = LdfParams::for_chain(chain_id);
        // The whole order, not the ranks a lock may have: in one-lane mode an
        // absent leader must not stop the chain.
        let order = super::lock::lock_order(
            &self.committee_seats,
            &self.epoch_seed,
            height,
            super::lock::LOCK_ROUND,
            &LdfParams {
                max_lock_ranks: u32::MAX,
                ..params
            },
        );
        let rank = u8::try_from(order.iter().position(|m| m == member)?).ok()?;
        let lane_a = self.succession.lane_state(Lane::A, &params);
        let turn = fallback_opens(parent_ms, &params, lane_a)
            .saturating_add(slots_ms(u64::from(rank), &params));
        (block_ms >= turn).then_some(rank)
    }

    /// The `prev_certificate` the next checkpoint subject names.
    #[must_use]
    pub fn chain_prev(&self) -> [u8; 32] {
        self.succession.chain_prev(self.last_certificate)
    }

    /// Replay the heir's ledger entries of `sync` after checking them
    /// against the ledger's `count` and `acc`. `heir_root` is the heir's
    /// finalized state root the chain anchored; `work_lane` takes the LMS
    /// leaves of the anchors.
    ///
    /// # Errors
    ///
    /// [`SuccessionError`]: the sync is refused whole and nothing moves.
    pub fn apply_heir_sync(
        &mut self,
        sync: &HeirSync,
        chain_id: u64,
        heir_root: Option<[u8; 32]>,
        work_lane: &mut super::lanes::WorkLaneState,
    ) -> Result<Vec<EntryOutcome>, SuccessionError> {
        let heir = super::heir::heir_for_chain(chain_id).ok_or(SuccessionError::NoHeir)?;
        if !matches!(sync.proof, HeirProof::Held) {
            verify_heir_log(sync, &heir, heir_root, chain_id)?;
        }
        let first = self.succession.cursor.count.saturating_add(1);
        let clock = self.succession.heir_clock(sync);
        self.succession.pass(sync)?;
        let heir_domain = heir.heir_order.first().copied().unwrap_or_default();
        let outcomes = sync
            .entries
            .iter()
            .zip(first..)
            .map(|(entry, sequence)| {
                self.replay_entry(entry, sequence, chain_id, heir_domain, clock, work_lane)
            })
            .collect();
        Ok(outcomes)
    }

    /// Replay `entries` as a sync read at the heir's slot `slot`, which is
    /// also the newest the chain holds, would: the ledger proof is taken as
    /// checked.
    #[cfg(test)]
    pub(crate) fn replay_at_slot(
        &mut self,
        entries: &[Vec<u8>],
        chain_id: u64,
        slot: u64,
        work_lane: &mut super::lanes::WorkLaneState,
    ) -> Vec<EntryOutcome> {
        let clock = Some(HeirClock {
            read: slot,
            newest: slot,
        });
        entries
            .iter()
            .map(|entry| self.replay_entry(entry, 1, chain_id, 1, clock, work_lane))
            .collect()
    }

    fn replay_entry(
        &mut self,
        entry: &[u8],
        sequence: u64,
        chain_id: u64,
        heir_domain: u32,
        clock: Option<HeirClock>,
        work_lane: &mut super::lanes::WorkLaneState,
    ) -> EntryOutcome {
        match entry.split_first() {
            Some((&ENTRY_ANCHOR, body)) => {
                let Ok(part) = bincode::deserialize::<HalfCertificate>(body) else {
                    return EntryOutcome::Void("the anchor does not decode");
                };
                self.take_anchor_part(part, sequence, chain_id, heir_domain, clock, work_lane)
            }
            Some((&ENTRY_ALIVE, body)) => match bincode::deserialize::<LaneAlive>(body) {
                Ok(alive) => self.take_alive(&alive, chain_id, clock),
                Err(_) => EntryOutcome::Void("the alive mark does not decode"),
            },
            Some((&ENTRY_DOOR, body)) => {
                if body.len() > MAX_DOOR_TX_BYTES {
                    return EntryOutcome::Void("the door transaction is too large");
                }
                match bincode::deserialize::<crate::core::transaction::Transaction>(body) {
                    Ok(tx) if tx.chain_id == chain_id && door_admits(&tx) => {
                        self.succession.door_queue.push(body.to_vec());
                        EntryOutcome::Door
                    }
                    Ok(_) => EntryOutcome::Void("the door admits no such transaction"),
                    Err(_) => EntryOutcome::Void("the door transaction does not decode"),
                }
            }
            _ => EntryOutcome::Void("an unknown entry kind"),
        }
    }

    /// Add an anchor entry's signatures to those over the same subject, and
    /// take the anchor once two thirds of its lane signed.
    fn take_anchor_part(
        &mut self,
        part: HalfCertificate,
        sequence: u64,
        chain_id: u64,
        heir_domain: u32,
        clock: Option<HeirClock>,
        work_lane: &mut super::lanes::WorkLaneState,
    ) -> EntryOutcome {
        let lane = part.lane;
        if self.succession.dead == Some(lane) {
            return EntryOutcome::Void("a dead lane anchors nothing");
        }
        let Some(section) = self.succession.section.as_mut() else {
            return EntryOutcome::Void("no section is open");
        };
        if section.anchor_lane.is_some_and(|anchor| anchor != lane) {
            return EntryOutcome::Void("only the section's anchor lane anchors");
        }
        let rules = AnchorRules {
            chain_id,
            tip: (section.tip_height, section.tip_digest),
            lane_a: &self.lane_a,
            lane_b: &self.committee,
            dead_schemes: &self.dead_lane_schemes,
        };
        let added = section.gathering.add(part, &rules, |member, leaf| {
            work_lane.check_leaf(member, leaf).is_ok()
        });
        match added {
            Err(why) => EntryOutcome::Void(why),
            Ok(None) => EntryOutcome::Part,
            Ok(Some(half)) => {
                self.take_anchor(&half, sequence, chain_id, heir_domain, clock, work_lane)
            }
        }
    }

    /// Take the canonical anchor `half`, whose signatures and place on the tip
    /// [`GatheringAnchors::add`] checked.
    fn take_anchor(
        &mut self,
        half: &HalfCertificate,
        sequence: u64,
        chain_id: u64,
        heir_domain: u32,
        clock: Option<HeirClock>,
        work_lane: &mut super::lanes::WorkLaneState,
    ) -> EntryOutcome {
        let params = LdfParams::for_chain(chain_id);
        let floor = LdfParams::min_live_lane_members(chain_id);
        let lane = half.lane;
        let height = half.subject.height;
        let set = match lane {
            Lane::A => &self.lane_a,
            Lane::B => &self.committee,
        };
        let live = set.live_view(height, &self.dead_lane_schemes);
        let leaves = super::certificate::lms_leaves(lane, &live, height, &half.signatures);
        // A leaf an anchor spends is spent: the same once-only record as a
        // certificate's.
        let mut lanes = work_lane.clone();
        for (member, leaf) in &leaves {
            if lanes.accept_leaf(member, *leaf).is_err() {
                return EntryOutcome::Void("the anchor reuses an LMS leaf");
            }
        }
        *work_lane = lanes;
        if lane == Lane::A {
            for a in &half.signatures {
                if let Some(epoch) = live.get(&a.member).and_then(|m| m.key.chain_epoch(height)) {
                    self.lane_a_leaves.insert(a.member, epoch);
                }
            }
        }
        let digest = half.digest();
        let Some(section) = self.succession.section.as_mut() else {
            return EntryOutcome::Void("no section is open");
        };
        if let Some(clock) = clock {
            section.witness_since.get_or_insert(clock.newest);
            section.witness_slot = section.witness_slot.max(clock.read);
        }
        section.anchor_lane = Some(lane);
        section.tip_height = height;
        section.tip_digest = digest;
        // None of them extends the new tip.
        section.gathering = GatheringAnchors::default();
        self.succession.anchors.push(CanonicalAnchor {
            height,
            digest,
            lane,
            sequence,
        });
        let mut outcome = EntryOutcome::Anchor {
            height,
            death: false,
            succession: false,
            returned: false,
        };
        match self.succession.dead {
            Some(dead) if dead == lane.other() => {
                let dead_set = match dead {
                    Lane::A => &self.lane_a,
                    Lane::B => &self.committee,
                };
                let dead_live = dead_set
                    .live_view(height, &self.dead_lane_schemes)
                    .members
                    .values()
                    .filter(|m| m.weight > 0)
                    .count();
                let returns = self.succession.joint >= params.return_checkpoints
                    && height >= self.succession.joint_last
                    && dead_live >= floor;
                if returns {
                    self.succession.returns.push(ReturnCertificate {
                        anchor: digest,
                        from: self.succession.joint_first,
                        to: self.succession.joint_last,
                        sequence,
                    });
                    self.succession.dead = None;
                    self.succession.section = None;
                    self.succession.joint = 0;
                    outcome = EntryOutcome::Anchor {
                        height,
                        death: false,
                        succession: false,
                        returned: true,
                    };
                } else if crate::core::constitution::guard::check_two_healthy_legs(
                    crate::core::constitution::guard::Leg::Healthy,
                    crate::core::constitution::guard::Leg::Dead,
                    true,
                )
                .is_ok()
                    && height > self.final_height
                {
                    self.succession.waiting.push(SuccessionCertificate {
                        half: digest,
                        height,
                        block_hash: half.subject.block_hash,
                        heir: heir_domain,
                        sequence,
                    });
                    outcome = EntryOutcome::Anchor {
                        height,
                        death: false,
                        succession: true,
                        returned: false,
                    };
                }
            }
            Some(_) => {}
            None => {
                let witnessed = self.succession.witnessed_missed(&params);
                if witnessed
                    >= params
                        .leak_start_checkpoints
                        .saturating_add(params.leak_span_checkpoints)
                {
                    self.succession.dead = Some(lane.other());
                    self.succession.joint = 0;
                    outcome = EntryOutcome::Anchor {
                        height,
                        death: true,
                        succession: false,
                        returned: false,
                    };
                }
            }
        }
        outcome
    }

    /// Take the finality of the waiting succession certificates whose
    /// checkpoint lies below the block at `height`: the ones that name the
    /// block this chain holds there. One that names another block certifies
    /// another fork and is dropped here; one above this chain waits.
    pub(super) fn settle_successions(
        &mut self,
        height: u64,
        checkpoint_hash: impl Fn(u64) -> Option<[u8; 32]>,
    ) {
        if self.succession.waiting.is_empty() {
            return;
        }
        let (due, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.succession.waiting)
            .into_iter()
            .partition(|certificate| certificate.height < height);
        self.succession.waiting = waiting;
        for certificate in due {
            if certificate.height <= self.final_height {
                continue;
            }
            if checkpoint_hash(certificate.height) != Some(certificate.block_hash) {
                tracing::warn!(
                    height = certificate.height,
                    block = %hex::encode(certificate.block_hash),
                    "a succession certificate names a block this chain does not hold"
                );
                continue;
            }
            self.certificates
                .insert(certificate.height, certificate.half);
            self.final_height = certificate.height;
            self.last_certificate = certificate.half;
            self.succession.successions.push(certificate);
        }
        while self.certificates.len() > super::LDF_WINDOW {
            self.certificates.pop_first();
        }
    }

    fn take_alive(
        &mut self,
        alive: &LaneAlive,
        chain_id: u64,
        clock: Option<HeirClock>,
    ) -> EntryOutcome {
        if alive.hub_chain_id != chain_id {
            return EntryOutcome::Void("the alive mark names another hub chain");
        }
        if self.succession.dead == Some(alive.lane) {
            return EntryOutcome::Void("a dead lane returns by registration alone");
        }
        let Some(section) = self.succession.section.as_ref() else {
            return EntryOutcome::Void("no section is open");
        };
        if section.anchor_lane != Some(alive.lane.other()) {
            return EntryOutcome::Void("only the silent lane marks itself alive");
        }
        // Any anchor of the section above the last answered one: were it the
        // tip alone, an anchor lane that writes a new anchor every block of
        // the heir would void every mark on its way.
        let Some(answered) = self
            .succession
            .anchors
            .iter()
            .rev()
            .take_while(|anchor| anchor.height > section.witness_base)
            .find(|anchor| anchor.digest == alive.anchor_digest)
            .map(|anchor| anchor.height)
        else {
            return EntryOutcome::Void("the alive mark answers no open anchor of the section");
        };
        let set = match alive.lane {
            Lane::A => &self.lane_a,
            Lane::B => &self.committee,
        };
        let live = set.live_view(alive.slot, &self.dead_lane_schemes);
        let message = alive.message();
        let mut signers = BTreeSet::new();
        for a in &alive.signatures {
            let Some(member) = live.get(&a.member) else {
                return EntryOutcome::Void("an alive signer is not a live member");
            };
            if !signers.insert(a.member)
                || member
                    .key
                    .verify(alive.slot, &message, &a.signature)
                    .is_err()
            {
                return EntryOutcome::Void("a repeated or bad alive signature");
            }
        }
        let signed = live.weight_of(signers.iter());
        let [total_a, total_b] = section.alive_total;
        let total = match alive.lane {
            Lane::A => total_a,
            Lane::B => total_b,
        };
        if signed.saturating_mul(3) <= total {
            return EntryOutcome::Void("the alive mark carries a third or less");
        }
        if let Some(section) = self.succession.section.as_mut() {
            section.witness_base = answered;
            if let Some(clock) = clock {
                section.witness_since = Some(clock.newest);
            }
        }
        EntryOutcome::Alive
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `write(bytes)` of one entry, against the ABI by hand.
    #[test]
    fn ledger_calldata_is_the_abi_encoding() {
        let call = ledger_calldata(&[0xAA; 33]);
        assert_eq!(call.len(), 4 + 32 + 32 + 64);
        assert_eq!(call[..4], keccak(b"write(bytes)")[..4]);
        assert_eq!(call[4 + 31], 0x20);
        assert_eq!(call[4 + 63], 33);
        assert_eq!(call[68..101], [0xAA; 33]);
        assert!(call[101..].iter().all(|byte| *byte == 0));
        assert_eq!(ledger_calldata(&[]).len(), 68);
    }

    /// The digest covers the stored encoding, whatever the state holds.
    #[test]
    fn the_digest_covers_the_stored_encoding() {
        let mut state = SuccessionState::default();
        let stored = |state: &SuccessionState| bincode::serialize(state).unwrap();
        assert_eq!(state.encoded(), stored(&state));
        state.cursor = HeirCursor {
            count: 7,
            acc: [1; 32],
        };
        state.dead = Some(Lane::B);
        (state.joint, state.joint_first, state.joint_last) = (3, 40, 50);
        state.section = Some(Section {
            start_height: 10,
            start_digest: [2; 32],
            anchor_lane: Some(Lane::A),
            tip_height: 25,
            tip_digest: [3; 32],
            witness_base: 15,
            witness_since: Some(77),
            witness_slot: 78,
            alive_total: [u128::MAX, 9],
            gathering: GatheringAnchors::default(),
        });
        assert_eq!(state.encoded(), stored(&state));
        if let Some(section) = state.section.as_mut() {
            section.anchor_lane = None;
            section.gathering.0.push(GatheringAnchor {
                half: HalfCertificate {
                    subject: CheckpointSubject {
                        chain_id: 1,
                        height: 2,
                        block_hash: [3; 32],
                        lock_hash: [4; 32],
                        state_root: [5; 32],
                        prev_certificate: [6; 32],
                        lane_set_roots: crate::consensus::global_block::LaneSetRoots {
                            lane_a: [7; 32],
                            lane_b: [8; 32],
                        },
                        policy_id: 9,
                    },
                    lane: Lane::B,
                    signatures: vec![LaneAttestation {
                        member: [4; 32],
                        signature: vec![5; 3],
                    }],
                },
                weight: 300,
            });
        }
        state.marks = vec![HeirCursor {
            count: 900,
            acc: [9; 32],
        }];
        state.anchors = vec![CanonicalAnchor {
            height: 20,
            digest: [6; 32],
            lane: Lane::B,
            sequence: 4,
        }];
        state.successions = vec![SuccessionCertificate {
            half: [7; 32],
            height: 20,
            block_hash: [8; 32],
            heir: 3,
            sequence: 4,
        }];
        state.waiting = state.successions.clone();
        state.returns = vec![ReturnCertificate {
            anchor: [8; 32],
            from: 40,
            to: 50,
            sequence: 9,
        }];
        state.door_queue = vec![vec![1, 2], Vec::new()];
        state.client = super::super::heir_client::HeirClient {
            committee: Some((1_915, [9; 32])),
            next: Some([10; 32]),
            roots: vec![super::super::heir_client::HeirRoot {
                slot: 11,
                state_root: [12; 32],
            }],
        };
        assert_eq!(state.encoded(), stored(&state));
    }
}
