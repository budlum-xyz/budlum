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
//! whole sync.
//!
//! - An **anchor** (`0x01`) is a half certificate: one lane's two-thirds
//!   signature set over a checkpoint subject. It is canonical when it names
//!   this chain, comes from the section's anchor lane (the lane of the
//!   section's first canonical anchor), extends the tip (`prev_certificate`
//!   is the tip and the height is above it) and carries two thirds of the
//!   live weight of the lane set its subject binds with at least the
//!   network's floor of live members. Anything else is void. Every node that
//!   replays the same ledger reaches the same tip, whatever fork it is on.
//! - The **witnessed leak**: the lane that is not the anchor lane melts over
//!   the checkpoints the latest canonical anchor covers since the section
//!   start or the last alive mark, and never over more of them than the
//!   heir's own clock had room for since the first anchor or that mark
//!   ([`SuccessionState::witnessed_missed`]). The anchor lane alone writes the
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
//!   certified block at that height ([`LdfState::settle_successions`]).
//!
//! [`LdfState::settle_successions`]: super::LdfState::settle_successions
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
const MAX_SYNC_ENTRIES: usize = 64;
/// Seconds of one slot of the heir's beacon chain.
const HEIR_SLOT_SECS: u64 = 12;
/// The most parts one anchor is split into.
const MAX_ANCHOR_PARTS: u16 = 16;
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
    let mut preimage = Vec::with_capacity(64);
    preimage.extend_from_slice(acc);
    preimage.extend_from_slice(&keccak(data));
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

    /// The ledger entries that write this half certificate for the hub
    /// chain `hub_chain_id`, split into parts of at most `part_bytes`.
    ///
    /// # Errors
    ///
    /// The certificate does not encode, or needs more than
    /// `MAX_ANCHOR_PARTS` parts.
    pub fn entries(&self, hub_chain_id: u64, part_bytes: usize) -> Result<Vec<Vec<u8>>, String> {
        let bytes = bincode::serialize(self).map_err(|e| e.to_string())?;
        let chunks: Vec<&[u8]> = bytes.chunks(part_bytes.max(1)).collect();
        let total = u16::try_from(chunks.len())
            .ok()
            .filter(|t| *t <= MAX_ANCHOR_PARTS)
            .ok_or("the anchor needs too many parts")?;
        let subject_digest = self.subject.digest();
        chunks
            .iter()
            .enumerate()
            .map(|(part, chunk)| {
                let part = AnchorPart {
                    hub_chain_id,
                    lane: self.lane,
                    subject_digest,
                    part: u16::try_from(part).unwrap_or(u16::MAX),
                    total,
                    bytes: chunk.to_vec(),
                };
                let mut entry = vec![ENTRY_ANCHOR];
                entry.extend(bincode::serialize(&part).map_err(|e| e.to_string())?);
                Ok(entry)
            })
            .collect()
    }
}

/// One part of an anchor entry.
///
/// exposed for: the parts `HalfCertificate` splits an anchor into.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPart {
    /// The hub chain the anchor is for.
    pub hub_chain_id: u64,
    /// The lane that signed.
    pub lane: Lane,
    /// The digest of the subject the anchor certifies.
    pub subject_digest: [u8; 32],
    /// This part's index.
    pub part: u16,
    /// The parts of the anchor.
    pub total: u16,
    /// This part's slice of the encoded [`HalfCertificate`].
    pub bytes: Vec<u8>,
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
    /// Every entry after the chain's cursor up to `count`, in order.
    pub entries: Vec<Vec<u8>>,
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
        }
    }
}

impl std::error::Error for SuccessionError {}

/// What one entry did.
///
/// exposed for: what a replay reports for each entry.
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

/// The anchor parts received so far.
///
/// exposed for: a field of the open section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAnchor {
    /// The lane.
    pub lane: Lane,
    /// The subject digest every part names.
    pub subject_digest: [u8; 32],
    /// The parts of the anchor.
    pub total: u16,
    /// The bytes of the parts received, in order.
    pub bytes: Vec<u8>,
    /// The next part expected.
    pub next: u16,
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
    /// The anchor whose parts are arriving.
    pub pending: Option<PendingAnchor>,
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
            pending,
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
        self.flag(pending.is_some());
        if let Some(PendingAnchor {
            lane,
            subject_digest,
            total,
            bytes,
            next,
        }) = pending
        {
            self.lane(*lane);
            self.raw(subject_digest);
            self.raw(&total.to_le_bytes());
            self.length(bytes.len());
            self.raw(bytes);
            self.raw(&next.to_le_bytes());
        }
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
    /// The heir's time `sync` is read at. `None` for the fake heir, which a
    /// development chain alone accepts.
    fn heir_clock(&self, sync: &HeirSync) -> Option<HeirClock> {
        if matches!(sync.proof, HeirProof::Fake) {
            return None;
        }
        let newest = self.client.newest()?.slot;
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
    ///
    /// exposed for: `src/tests/heir_succession.rs`.
    #[must_use]
    pub fn witnessed_missed(&self, params: &LdfParams) -> u64 {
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
    ///
    /// exposed for: `src/tests/heir_succession.rs`; the chain opens a section
    /// through `LdfState::open_section_if_witnessed`.
    pub fn on_missed(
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
                pending: None,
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
        verify_heir_log(sync, &heir, heir_root, chain_id)?;
        let cursor = self.succession.cursor.clone();
        if sync.count <= cursor.count {
            return Err(SuccessionError::NoProgress);
        }
        let expected = sync.count - cursor.count;
        if u64::try_from(sync.entries.len()).ok() != Some(expected) {
            return Err(SuccessionError::Gap {
                expected,
                got: sync.entries.len(),
            });
        }
        if sync.entries.len() > MAX_SYNC_ENTRIES {
            return Err(SuccessionError::TooMany);
        }
        let mut acc = cursor.acc;
        for entry in &sync.entries {
            if entry.len() > MAX_ENTRY_BYTES {
                return Err(SuccessionError::Oversize);
            }
            acc = heir_acc(&acc, entry);
        }
        if acc != sync.acc {
            return Err(SuccessionError::AccMismatch);
        }
        let clock = self.succession.heir_clock(sync);
        let heir_domain = heir.heir_order.first().copied().unwrap_or_default();
        let outcomes = sync
            .entries
            .iter()
            .zip(cursor.count + 1..)
            .map(|(entry, sequence)| {
                self.replay_entry(entry, sequence, chain_id, heir_domain, clock, work_lane)
            })
            .collect();
        self.succession.cursor = HeirCursor {
            count: sync.count,
            acc,
        };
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
                let Ok(part) = bincode::deserialize::<AnchorPart>(body) else {
                    return EntryOutcome::Void("the anchor part does not decode");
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

    fn take_anchor_part(
        &mut self,
        part: AnchorPart,
        sequence: u64,
        chain_id: u64,
        heir_domain: u32,
        clock: Option<HeirClock>,
        work_lane: &mut super::lanes::WorkLaneState,
    ) -> EntryOutcome {
        if part.hub_chain_id != chain_id {
            return EntryOutcome::Void("the anchor names another hub chain");
        }
        let Some(section) = self.succession.section.as_mut() else {
            return EntryOutcome::Void("no section is open");
        };
        if part.total == 0 || part.total > MAX_ANCHOR_PARTS || part.part >= part.total {
            return EntryOutcome::Void("the anchor part is out of range");
        }
        let mut pending = match section.pending.take() {
            Some(p)
                if p.subject_digest == part.subject_digest
                    && p.lane == part.lane
                    && p.total == part.total
                    && p.next == part.part =>
            {
                p
            }
            // A part out of order, or a new anchor over an unfinished one,
            // starts over: only a first part opens an anchor.
            _ if part.part == 0 => PendingAnchor {
                lane: part.lane,
                subject_digest: part.subject_digest,
                total: part.total,
                bytes: Vec::new(),
                next: 0,
            },
            _ => return EntryOutcome::Void("an anchor part out of order"),
        };
        pending.bytes.extend_from_slice(&part.bytes);
        pending.next += 1;
        if pending.next < pending.total {
            section.pending = Some(pending);
            return EntryOutcome::Part;
        }
        let Ok(half) = bincode::deserialize::<HalfCertificate>(&pending.bytes) else {
            return EntryOutcome::Void("the anchor does not decode");
        };
        if half.lane != pending.lane || half.subject.digest() != pending.subject_digest {
            return EntryOutcome::Void("the anchor's parts name another subject");
        }
        self.take_anchor(&half, sequence, chain_id, heir_domain, clock, work_lane)
    }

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
        let lane = half.lane;
        let subject = &half.subject;
        let Some(section) = self.succession.section.as_ref() else {
            return EntryOutcome::Void("no section is open");
        };
        if subject.chain_id != chain_id || subject.policy_id != params.finality_policy_id {
            return EntryOutcome::Void("the anchor names another chain or policy");
        }
        if self.succession.dead == Some(lane) {
            return EntryOutcome::Void("a dead lane anchors nothing");
        }
        if section.anchor_lane.is_some_and(|anchor| anchor != lane) {
            return EntryOutcome::Void("only the section's anchor lane anchors");
        }
        if subject.prev_certificate != section.tip_digest || subject.height <= section.tip_height {
            return EntryOutcome::Void("the anchor does not extend the tip");
        }
        if subject.lane_set_roots.lane_a != self.lane_a.root()
            || subject.lane_set_roots.lane_b != self.committee.root()
        {
            return EntryOutcome::Void("the anchor binds other lane sets");
        }
        let set = match lane {
            Lane::A => &self.lane_a,
            Lane::B => &self.committee,
        };
        let height = subject.height;
        let live = set.live_view(height, &self.dead_lane_schemes);
        let floor = LdfParams::min_live_lane_members(chain_id);
        let live_members = live.members.values().filter(|m| m.weight > 0).count();
        if crate::core::constitution::guard::check_lane_counted(live_members, floor).is_err() {
            return EntryOutcome::Void("the anchor lane counts fewer live members than the floor");
        }
        let Ok(leaves) = super::certificate::verify_lane(
            lane,
            &live,
            height,
            &subject.message(lane),
            &half.signatures,
            LaneSet::reaches_two_thirds,
        ) else {
            return EntryOutcome::Void(
                "the anchor carries less than two thirds or a bad signature",
            );
        };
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
            pending: None,
        });
        assert_eq!(state.encoded(), stored(&state));
        if let Some(section) = state.section.as_mut() {
            section.anchor_lane = None;
            section.pending = Some(PendingAnchor {
                lane: Lane::B,
                subject_digest: [4; 32],
                total: 300,
                bytes: vec![5; 3],
                next: 2,
            });
        }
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
