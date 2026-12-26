//! Volumes: small objects share one placed segment.
//!
//! An object of at most one mebibyte is not placed on its own. It becomes a
//! member of a volume, and the volume is an ordinary public object of one
//! segment: coded, placed, audited and paid like any other. The chain keeps
//! the volume's record, the Merkle root of its members and one bit a member;
//! it never sees a member's row until somebody proves one.
//!
//! The content of a volume object is, in order:
//!
//! | Part | Bytes |
//! |---|---|
//! | magic | `BVL1` |
//! | codec | the codec of the coded blocks |
//! | member count, member bytes | varints |
//! | owners | a varint a member: the place in the owner dictionary; the next free place is a new owner, whose 32 bytes follow |
//! | lengths | a varint a member |
//! | flags | a byte a member |
//! | block index | a varint a block: twice its stored length, plus one when it is stored as it is |
//! | blocks | the joined members in flat blocks of 64 KiB, each coded on its own |
//!
//! Offsets follow from the lengths. The table holds no content digest: a
//! member's leaf binds `H(content)`, so whoever has the bytes rebuilds the
//! whole tree, and whoever reads one member checks its bytes and its row
//! against the root with one path.
//!
//! * Member leaf: `SHA-256` over the length-prefixed fields
//!   `BDLM_BUD_VOLUME_V2`, `0x00`, the owner, the length (`u64` little
//!   endian), the flags byte and `SHA-256(content)`. It does not name the
//!   member's place, so a member keeps its leaf when its volume is compacted.
//! * Member root: a binary Merkle tree over the leaves in table order, an odd
//!   node moving up unchanged, closed over the member count, the member bytes
//!   and whether the volume belongs to one owner alone.
//!
//! A volume never changes. A deletion burns the member's bit on the chain;
//! once less than half of the member bytes are live the owner moves the live
//! members to a new volume, whose root the chain derives from the old
//! leaves (`super::ids::volumes`).

use super::content_id::ContentId;
use super::ids::Address;
use super::varint;
use crate::hash::hash_fields_bytes;
use bud_codec::{CodecId, ZSTD};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// The domain tag of every member hash.
const VOLUME_TAG: &[u8] = b"BDLM_BUD_VOLUME_V2";
/// The first bytes of a volume's content.
pub const VOLUME_MAGIC: [u8; 4] = *b"BVL1";
/// The largest volume object: one full segment of the canonical profile.
pub const DEFAULT_VOLUME_BYTES: u64 = 11_923_456;
/// The largest member.
pub const DEFAULT_MEMBER_MAX_BYTES: u64 = 1024 * 1024;
/// The joined members are cut into blocks of this many bytes.
pub const VOLUME_BLOCK_BYTES: usize = 64 * 1024;
/// The most members one volume carries.
pub const MAX_VOLUME_MEMBERS: u64 = 1 << 20;
/// The longest member path: enough for [`MAX_VOLUME_MEMBERS`].
const MAX_MEMBER_PATH: usize = 20;
/// The member is a sealed object.
pub const MEMBER_SEALED: u8 = 1;
/// Every flag a member may carry.
const MEMBER_FLAGS: u8 = MEMBER_SEALED;
/// Room for the object header around a volume's content.
pub const OBJECT_HEADER_ROOM: u64 = 128;
/// Days one expiry bucket covers.
const EXPIRY_BUCKET_DAYS: u64 = 30;

const VARINT_COUNT: usize = 4;
const VARINT_BYTES: usize = 5;

/// One step of a member path: the sibling, or `None` where the node had no
/// sibling and moved up unchanged.
pub type PathStep = Option<[u8; 32]>;

/// The epoch in which a member paid until `expires_at` leaves: the end of its
/// thirty-day bucket. Members of one volume share it, so a volume never
/// outlives one of its members and never ends before one.
#[must_use]
pub const fn bucket_end(expires_at: u64, epochs_per_day: u64) -> u64 {
    let bucket = match epochs_per_day.checked_mul(EXPIRY_BUCKET_DAYS) {
        Some(0) | None => 1,
        Some(b) => b,
    };
    expires_at.div_ceil(bucket).saturating_mul(bucket)
}

/// What a table keeps of one member.
///
/// Convenience: a row of `OpenVolume`, which `src/bud/volume_desk.rs` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberRow {
    /// Who may delete it.
    pub owner: Address,
    /// Its length in bytes.
    pub len: u32,
    /// [`MEMBER_SEALED`] or nothing.
    pub flags: u8,
}

impl MemberRow {
    /// Whether the member is a sealed object.
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        self.flags & MEMBER_SEALED != 0
    }

    /// The leaf of this row for a member whose content hashes to `content`.
    #[must_use]
    pub fn leaf(&self, content: &[u8; 32]) -> [u8; 32] {
        hash_fields_bytes(&[
            VOLUME_TAG,
            &[0x00],
            &self.owner,
            &u64::from(self.len).to_le_bytes(),
            &[self.flags],
            content,
        ])
    }
}

/// A member named to the chain: where it stands, what its row says, its
/// content digest and the path to the volume's root.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberProof {
    /// The place in the table.
    pub index: u32,
    /// The row.
    pub row: MemberRow,
    /// The plain SHA-256 of the member's bytes.
    pub content: [u8; 32],
    /// The siblings from the leaf up.
    pub path: Vec<PathStep>,
}

/// What the chain is told about a volume's members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberSet {
    /// The member root.
    pub root: [u8; 32],
    /// How many members.
    pub count: u32,
    /// Their bytes together, before the blocks are coded.
    pub bytes: u64,
    /// Every member belongs to the volume's owner. Sealed members stand only
    /// in such a volume, and only such a volume is deleted as a whole.
    pub own: bool,
}

/// Why a volume was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeError {
    /// The member is empty or longer than the chain takes into a volume.
    MemberLength {
        /// The member's length.
        len: u64,
        /// The longest one.
        max: u64,
    },
    /// The volume has no room left for the member.
    Full,
    /// Another owner's member, or a sealed one, does not enter this volume.
    ForeignMember,
    /// The volume has no member.
    Empty,
    /// The bytes are not a volume.
    Malformed(&'static str),
    /// The members do not hash to the recorded root.
    RootMismatch,
    /// The volume's blocks need a coder this build does not have.
    NoCoder(CodecId),
    /// A block did not decode to its length.
    BadBlock,
    /// The table has no such place.
    NoMember,
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[VOLUME_TAG, &[0x01], left, right])
}

fn close_root(top: &[u8; 32], count: u64, bytes: u64, own: bool) -> [u8; 32] {
    hash_fields_bytes(&[
        VOLUME_TAG,
        &[0x02],
        &count.to_le_bytes(),
        &bytes.to_le_bytes(),
        &[u8::from(own)],
        top,
    ])
}

/// A member tree built leaf by leaf, in as many hashes as it has levels.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Frontier {
    /// Whole subtrees from the left, each smaller than the one before.
    peaks: Vec<(u8, [u8; 32])>,
    count: u64,
}

impl Frontier {
    /// Add the next leaf.
    pub fn push(&mut self, leaf: [u8; 32]) {
        let mut height = 0u8;
        let mut hash = leaf;
        while let Some((h, left)) = self.peaks.last().copied() {
            if h != height {
                break;
            }
            self.peaks.pop();
            hash = node(&left, &hash);
            height = height.saturating_add(1);
        }
        self.peaks.push((height, hash));
        self.count = self.count.saturating_add(1);
    }

    /// Leaves so far.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count
    }

    /// The root over the leaves so far.
    #[must_use]
    pub fn root(&self, bytes: u64, own: bool) -> [u8; 32] {
        let mut peaks = self.peaks.iter().rev();
        let Some((_, last)) = peaks.next() else {
            return close_root(&[0u8; 32], 0, bytes, own);
        };
        let top = peaks.fold(*last, |right, (_, left)| node(left, &right));
        close_root(&top, self.count, bytes, own)
    }

    /// The frontier's bytes, for a digest over it.
    #[must_use]
    pub fn encoded(&self) -> Vec<u8> {
        let mut out = self.count.to_le_bytes().to_vec();
        for (h, peak) in &self.peaks {
            out.push(*h);
            out.extend_from_slice(peak);
        }
        out
    }
}

/// The path of the leaf at `index`, and the root of `set` it leads to.
///
/// Convenience: re-exported by `src/bud/mod.rs` for clients that build a
/// volume.
#[must_use]
pub fn member_path(leaves: &[[u8; 32]], index: usize) -> Option<Vec<PathStep>> {
    leaves.get(index)?;
    let mut level = leaves.to_vec();
    let mut at = index;
    let mut path = Vec::new();
    while level.len() > 1 {
        let sibling = if at.is_multiple_of(2) { at + 1 } else { at - 1 };
        path.push(level.get(sibling).copied());
        at /= 2;
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => node(l, r),
                [one] => *one,
                _ => [0u8; 32],
            })
            .collect();
    }
    Some(path)
}

/// Whether `proof` names a member of `set`. The path must have a sibling
/// exactly where the tree has one, so one member has one path.
#[must_use]
pub fn verify_member(set: &MemberSet, proof: &MemberProof) -> bool {
    if proof.index >= set.count
        || proof.path.len() > MAX_MEMBER_PATH
        || proof.row.len == 0
        || proof.row.flags & !MEMBER_FLAGS != 0
    {
        return false;
    }
    let mut width = set.count;
    let mut at = proof.index;
    let mut acc = proof.row.leaf(&proof.content);
    let mut steps = proof.path.iter();
    while width > 1 {
        let has_sibling = at % 2 == 1 || at + 1 < width;
        match (has_sibling, steps.next()) {
            (true, Some(Some(sibling))) => {
                acc = if at.is_multiple_of(2) {
                    node(&acc, sibling)
                } else {
                    node(sibling, &acc)
                };
            }
            (false, Some(None)) => {}
            _ => return false,
        }
        at /= 2;
        width = width.div_ceil(2);
    }
    steps.next().is_none() && close_root(&acc, u64::from(set.count), set.bytes, set.own) == set.root
}

/// Codes one block of a volume on its own.
///
/// Convenience: what `open_blocks` reads blocks with;
/// `src/bud/volume_desk.rs` gives the coder.
pub trait BlockCoder {
    /// The codec the volume names.
    fn codec(&self) -> CodecId;
    /// The coded block, or none when it does not get smaller.
    fn encode(&self, block: &[u8]) -> Option<Vec<u8>>;
    /// The block back, exactly `len` bytes long.
    fn decode(&self, coded: &[u8], len: usize) -> Option<Vec<u8>>;
}

/// Codec 1: every block a zstd frame of its own.
#[derive(Debug, Clone, Copy, Default)]
pub struct ZstdBlocks;

impl BlockCoder for ZstdBlocks {
    fn codec(&self) -> CodecId {
        ZSTD
    }

    fn encode(&self, block: &[u8]) -> Option<Vec<u8>> {
        bud_codec::encode_small_block(block)
    }

    fn decode(&self, coded: &[u8], len: usize) -> Option<Vec<u8>> {
        bud_codec::decode(ZSTD, coded, len as u64).ok()
    }
}

/// A block as a volume stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Block {
    bytes: Vec<u8>,
    plain: bool,
}

/// A volume being filled. Members go in until it is full or its bucket
/// closes; then [`Self::finish`] gives the content to code and place.
pub struct VolumeBuilder {
    owner: Address,
    own: bool,
    capacity: u64,
    member_max: u64,
    coder: Box<dyn BlockCoder + Send + Sync>,
    rows: Vec<MemberRow>,
    leaves: Vec<[u8; 32]>,
    owners: BTreeMap<Address, u32>,
    blocks: Vec<Block>,
    /// The bytes after the last whole block.
    tail: Vec<u8>,
    member_bytes: u64,
    /// The table and the stored blocks so far.
    stored: u64,
}

impl std::fmt::Debug for VolumeBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeBuilder")
            .field("own", &self.own)
            .field("members", &self.rows.len())
            .field("member_bytes", &self.member_bytes)
            .field("stored", &self.stored)
            .finish_non_exhaustive()
    }
}

/// A finished volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltVolume {
    /// The content of the volume object.
    pub content: Vec<u8>,
    /// What the chain is told.
    pub set: MemberSet,
}

impl VolumeBuilder {
    /// An empty volume `owner` will register. `own` says that every member is
    /// the owner's; only then does it take sealed members, and it stores
    /// those as they are.
    #[must_use]
    pub fn new(
        owner: Address,
        own: bool,
        limits: &super::limits::BudLimits,
        coder: Box<dyn BlockCoder + Send + Sync>,
    ) -> Self {
        Self {
            owner,
            own,
            capacity: limits.volume_bytes.saturating_sub(OBJECT_HEADER_ROOM),
            member_max: limits.volume_member_max_bytes,
            coder,
            rows: Vec::new(),
            leaves: Vec::new(),
            owners: BTreeMap::new(),
            blocks: Vec::new(),
            tail: Vec::new(),
            member_bytes: 0,
            // Magic, codec and two counts at their widest.
            stored: 4 + 3 + VARINT_COUNT as u64 + VARINT_BYTES as u64,
        }
    }

    /// Members so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether nothing was put in yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The bytes the content takes at most if it is finished now.
    #[must_use]
    pub fn content_len(&self) -> u64 {
        self.stored
            .saturating_add(self.tail.len() as u64)
            .saturating_add(5)
    }

    /// Put one member in and return its place.
    ///
    /// # Errors
    ///
    /// [`VolumeError::MemberLength`], [`VolumeError::ForeignMember`] or
    /// [`VolumeError::Full`]; a refused member changes nothing.
    pub fn push(
        &mut self,
        owner: Address,
        sealed: bool,
        content: &[u8],
    ) -> Result<u32, VolumeError> {
        let len = content.len() as u64;
        if len == 0 || len > self.member_max {
            return Err(VolumeError::MemberLength {
                len,
                max: self.member_max,
            });
        }
        if (self.own && owner != self.owner) || (sealed && !self.own) {
            return Err(VolumeError::ForeignMember);
        }
        let len32 = u32::try_from(len).map_err(|_| VolumeError::Full)?;
        let known = self.owners.get(&owner).copied();
        let place = known.unwrap_or(self.owners.len() as u32);
        let row_bytes = varint::len(u64::from(place)) as u64
            + if known.is_some() { 0 } else { 32 }
            + varint::len(len) as u64
            + 1;
        // Each new block costs its bytes and at most five in the index; a
        // block that gets smaller gives the difference back.
        let new_blocks = (self.tail.len() as u64 + len) / VOLUME_BLOCK_BYTES as u64;
        let after = self
            .content_len()
            .saturating_add(row_bytes)
            .saturating_add(len)
            .saturating_add(new_blocks * 5);
        if after > self.capacity || self.rows.len() as u64 >= MAX_VOLUME_MEMBERS {
            return Err(VolumeError::Full);
        }
        let row = MemberRow {
            owner,
            len: len32,
            flags: if sealed { MEMBER_SEALED } else { 0 },
        };
        let index = u32::try_from(self.rows.len()).map_err(|_| VolumeError::Full)?;
        self.owners.entry(owner).or_insert(place);
        self.leaves
            .push(row.leaf(&ContentId::public(content).digest));
        self.rows.push(row);
        self.member_bytes += len;
        self.stored += row_bytes;
        self.tail.extend_from_slice(content);
        while self.tail.len() >= VOLUME_BLOCK_BYTES {
            let rest = self.tail.split_off(VOLUME_BLOCK_BYTES);
            let whole = std::mem::replace(&mut self.tail, rest);
            let block = self.code(whole);
            self.stored += block.bytes.len() as u64 + 5;
            self.blocks.push(block);
        }
        Ok(index)
    }

    fn code(&self, block: Vec<u8>) -> Block {
        // Sealed bytes do not get smaller; a volume that holds any is one
        // owner's, and that owner's public members are coded with the rest.
        let coded = self.coder.encode(&block).filter(|c| c.len() < block.len());
        match coded {
            Some(bytes) => Block {
                bytes,
                plain: false,
            },
            None => Block {
                bytes: block,
                plain: true,
            },
        }
    }

    /// What the chain is told about the members so far.
    #[must_use]
    pub fn set(&self) -> MemberSet {
        let mut tree = Frontier::default();
        for leaf in &self.leaves {
            tree.push(*leaf);
        }
        MemberSet {
            root: tree.root(self.member_bytes, self.own),
            count: self.rows.len() as u32,
            bytes: self.member_bytes,
            own: self.own,
        }
    }

    /// The path of the member at `index`.
    #[must_use]
    pub fn proof(&self, index: u32) -> Option<Vec<PathStep>> {
        member_path(&self.leaves, usize::try_from(index).ok()?)
    }

    /// Close the volume.
    ///
    /// # Errors
    ///
    /// [`VolumeError::Empty`] without a member.
    pub fn finish(mut self) -> Result<BuiltVolume, VolumeError> {
        if self.rows.is_empty() {
            return Err(VolumeError::Empty);
        }
        if !self.tail.is_empty() {
            let last = std::mem::take(&mut self.tail);
            let block = self.code(last);
            self.blocks.push(block);
        }
        let set = self.set();
        let mut out = VOLUME_MAGIC.to_vec();
        varint::write(&mut out, u64::from(self.coder.codec()));
        varint::write(&mut out, u64::from(set.count));
        varint::write(&mut out, set.bytes);
        let mut seen: BTreeMap<Address, u64> = BTreeMap::new();
        for row in &self.rows {
            let next = seen.len() as u64;
            if let Some(place) = seen.get(&row.owner) {
                varint::write(&mut out, *place);
            } else {
                varint::write(&mut out, next);
                out.extend_from_slice(&row.owner);
                seen.insert(row.owner, next);
            }
        }
        for row in &self.rows {
            varint::write(&mut out, u64::from(row.len));
        }
        out.extend(self.rows.iter().map(|r| r.flags));
        for block in &self.blocks {
            let len = block.bytes.len() as u64;
            varint::write(&mut out, len * 2 + u64::from(block.plain));
        }
        for block in &self.blocks {
            out.extend_from_slice(&block.bytes);
        }
        Ok(BuiltVolume { content: out, set })
    }
}

/// Where one block lies in the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlockAt {
    /// Its first byte in the volume's content.
    pub at: u64,
    /// Its stored length.
    pub stored: u32,
    /// Its length once decoded.
    pub len: u32,
    /// It is stored as it is.
    pub plain: bool,
}

/// The table and the block index of a volume: all a reader needs to know
/// which bytes a member lies in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeIndex {
    /// The codec of the coded blocks.
    pub codec: CodecId,
    /// The rows in table order.
    pub rows: Vec<MemberRow>,
    /// Where each member starts in the joined members.
    starts: Vec<u64>,
    /// The blocks.
    pub blocks: Vec<BlockAt>,
    /// The members' bytes together.
    pub member_bytes: u64,
}

/// A bounded reader of a volume's head.
struct Head<'a> {
    rest: &'a [u8],
    at: usize,
}

impl Head<'_> {
    fn varint(&mut self, max_bytes: usize) -> Result<u64, VolumeError> {
        let (value, used) = varint::read(self.rest, max_bytes)
            .map_err(|_| VolumeError::Malformed("a number in the head"))?;
        self.skip(used)?;
        Ok(value)
    }

    fn skip(&mut self, n: usize) -> Result<(), VolumeError> {
        self.rest = self
            .rest
            .get(n..)
            .ok_or(VolumeError::Malformed("the head ends early"))?;
        self.at += n;
        Ok(())
    }

    fn address(&mut self) -> Result<Address, VolumeError> {
        let bytes = self
            .rest
            .get(..32)
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or(VolumeError::Malformed("the owner dictionary ends early"))?;
        self.skip(32)?;
        Ok(bytes)
    }
}

impl VolumeIndex {
    /// Read the table and the block index at the start of `content`; the
    /// blocks need not be there yet. `total` is the content's whole length.
    ///
    /// # Errors
    ///
    /// [`VolumeError::Malformed`] naming the first thing that is wrong. One
    /// volume has one encoding: a dictionary place out of order, an empty
    /// member, an unknown flag or a length that does not add up is refused.
    pub fn read(content: &[u8], total: u64) -> Result<Self, VolumeError> {
        if content.get(..4) != Some(VOLUME_MAGIC.as_slice()) {
            return Err(VolumeError::Malformed("not a volume"));
        }
        let mut head = Head {
            rest: content,
            at: 0,
        };
        head.skip(4)?;
        let codec =
            CodecId::try_from(head.varint(3)?).map_err(|_| VolumeError::Malformed("the codec"))?;
        let count = head.varint(VARINT_COUNT)?;
        let member_bytes = head.varint(VARINT_BYTES)?;
        if count == 0 || count > MAX_VOLUME_MEMBERS || member_bytes < count {
            return Err(VolumeError::Malformed("the member count"));
        }
        // Three bytes a member at least: the count is checked against what is
        // there before anything is allocated for it.
        let count = usize::try_from(count).map_err(|_| VolumeError::Malformed("the count"))?;
        if head.rest.len() / 3 < count {
            return Err(VolumeError::Malformed("the table ends early"));
        }
        let mut dictionary: Vec<Address> = Vec::new();
        let mut listed: BTreeSet<Address> = BTreeSet::new();
        let mut rows = Vec::with_capacity(count);
        for _ in 0..count {
            let place = usize::try_from(head.varint(VARINT_COUNT)?)
                .map_err(|_| VolumeError::Malformed("an owner's place"))?;
            if place == dictionary.len() {
                let owner = head.address()?;
                if !listed.insert(owner) {
                    return Err(VolumeError::Malformed("an owner is listed twice"));
                }
                dictionary.push(owner);
            }
            let owner = *dictionary
                .get(place)
                .ok_or(VolumeError::Malformed("an owner's place"))?;
            rows.push(MemberRow {
                owner,
                len: 0,
                flags: 0,
            });
        }
        let mut starts = Vec::with_capacity(count);
        let mut at = 0u64;
        for row in &mut rows {
            let len = head.varint(VARINT_BYTES)?;
            row.len = u32::try_from(len).map_err(|_| VolumeError::Malformed("a length"))?;
            if len == 0 {
                return Err(VolumeError::Malformed("an empty member"));
            }
            starts.push(at);
            at = at.saturating_add(len);
        }
        if at != member_bytes {
            return Err(VolumeError::Malformed("the lengths do not add up"));
        }
        for row in &mut rows {
            row.flags = *head
                .rest
                .first()
                .ok_or(VolumeError::Malformed("the flags end early"))?;
            if row.flags & !MEMBER_FLAGS != 0 {
                return Err(VolumeError::Malformed("an unknown flag"));
            }
            head.skip(1)?;
        }
        let block_count = member_bytes.div_ceil(VOLUME_BLOCK_BYTES as u64);
        if (head.rest.len() as u64) < block_count {
            return Err(VolumeError::Malformed("the block index ends early"));
        }
        let mut sizes = Vec::new();
        for i in 0..block_count {
            let word = head.varint(VARINT_COUNT)?;
            let len = member_bytes
                .saturating_sub(i * VOLUME_BLOCK_BYTES as u64)
                .min(VOLUME_BLOCK_BYTES as u64);
            let (stored, plain) = (word / 2, word % 2 == 1);
            if (plain && stored != len) || (!plain && (stored == 0 || stored >= len)) {
                return Err(VolumeError::Malformed("a block's length"));
            }
            sizes.push((stored as u32, len as u32, plain));
        }
        let mut at = head.at as u64;
        let blocks = sizes
            .into_iter()
            .map(|(stored, len, plain)| {
                let block = BlockAt {
                    at,
                    stored,
                    len,
                    plain,
                };
                at += u64::from(stored);
                block
            })
            .collect();
        if at != total {
            return Err(VolumeError::Malformed("the blocks do not fill the content"));
        }
        Ok(Self {
            codec,
            rows,
            starts,
            blocks,
            member_bytes,
        })
    }

    /// The blocks the member at `index` lies in, and its range in them once
    /// they are decoded and joined.
    ///
    /// # Errors
    ///
    /// [`VolumeError::NoMember`] past the table.
    pub fn locate(&self, index: u32) -> Result<(&[BlockAt], Range<usize>), VolumeError> {
        let i = usize::try_from(index).map_err(|_| VolumeError::NoMember)?;
        let row = self.rows.get(i).ok_or(VolumeError::NoMember)?;
        let start = *self.starts.get(i).ok_or(VolumeError::NoMember)?;
        let block = VOLUME_BLOCK_BYTES as u64;
        let end = start + u64::from(row.len);
        let first = usize::try_from(start / block).map_err(|_| VolumeError::NoMember)?;
        let last = usize::try_from(end.div_ceil(block)).map_err(|_| VolumeError::NoMember)?;
        let blocks = self
            .blocks
            .get(first..last)
            .ok_or(VolumeError::Malformed("the block index"))?;
        let from = usize::try_from(start % block).map_err(|_| VolumeError::NoMember)?;
        Ok((blocks, from..from + row.len as usize))
    }
}

/// Decode blocks laid one after another in `stored` and take `range` of what
/// they join to: how a reader turns the bytes it fetched into a member.
///
/// # Errors
///
/// [`VolumeError::NoCoder`] for another coder's volume and
/// [`VolumeError::BadBlock`] for a block that does not decode.
pub fn open_blocks(
    codec: CodecId,
    blocks: &[BlockAt],
    stored: &[u8],
    range: Range<usize>,
    coder: &dyn BlockCoder,
) -> Result<Vec<u8>, VolumeError> {
    let mut joined = Vec::new();
    let mut at = 0usize;
    for block in blocks {
        let end = at
            .checked_add(block.stored as usize)
            .ok_or(VolumeError::BadBlock)?;
        let bytes = stored.get(at..end).ok_or(VolumeError::BadBlock)?;
        at = end;
        if block.len as usize > VOLUME_BLOCK_BYTES {
            return Err(VolumeError::BadBlock);
        }
        if block.plain {
            joined.extend_from_slice(bytes);
            continue;
        }
        if codec != coder.codec() {
            return Err(VolumeError::NoCoder(codec));
        }
        let decoded = coder
            .decode(bytes, block.len as usize)
            .filter(|b| b.len() == block.len as usize)
            .ok_or(VolumeError::BadBlock)?;
        joined.extend_from_slice(&decoded);
    }
    joined
        .get(range)
        .map(<[u8]>::to_vec)
        .ok_or(VolumeError::BadBlock)
}

/// A whole volume opened: its index, its members' bytes and their leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVolume {
    /// The table and the block index.
    pub index: VolumeIndex,
    joined: Vec<u8>,
    /// The SHA-256 of each member.
    pub digests: Vec<[u8; 32]>,
    leaves: Vec<[u8; 32]>,
}

impl OpenVolume {
    /// Open `content` and rebuild its member tree.
    ///
    /// # Errors
    ///
    /// [`VolumeError`] for bytes that are not a volume.
    pub fn open(content: &[u8], coder: &dyn BlockCoder) -> Result<Self, VolumeError> {
        let index = VolumeIndex::read(content, content.len() as u64)?;
        let first = index.blocks.first().map_or(content.len() as u64, |b| b.at);
        let stored = usize::try_from(first)
            .ok()
            .and_then(|at| content.get(at..))
            .ok_or(VolumeError::Malformed("the blocks"))?;
        let len = usize::try_from(index.member_bytes)
            .map_err(|_| VolumeError::Malformed("the member bytes"))?;
        let joined = open_blocks(index.codec, &index.blocks, stored, 0..len, coder)?;
        let mut digests = Vec::with_capacity(index.rows.len());
        let mut leaves = Vec::with_capacity(index.rows.len());
        for (row, start) in index.rows.iter().zip(&index.starts) {
            let start = usize::try_from(*start).map_err(|_| VolumeError::NoMember)?;
            let bytes = joined
                .get(start..start + row.len as usize)
                .ok_or(VolumeError::NoMember)?;
            let digest = ContentId::public(bytes).digest;
            leaves.push(row.leaf(&digest));
            digests.push(digest);
        }
        Ok(Self {
            index,
            joined,
            digests,
            leaves,
        })
    }

    /// Open `content` and hold it to what the chain recorded. A volume that
    /// is one owner's holds nobody else's row, and one that is not holds no
    /// sealed member.
    ///
    /// # Errors
    ///
    /// [`VolumeError::RootMismatch`] or [`VolumeError::ForeignMember`].
    pub fn open_checked(
        content: &[u8],
        set: &MemberSet,
        owner: &Address,
        coder: &dyn BlockCoder,
    ) -> Result<Self, VolumeError> {
        let volume = Self::open(content, coder)?;
        if volume.set(set.own) != *set {
            return Err(VolumeError::RootMismatch);
        }
        let foreign = |row: &MemberRow| {
            if set.own {
                row.owner != *owner
            } else {
                row.is_sealed()
            }
        };
        if volume.index.rows.iter().any(foreign) {
            return Err(VolumeError::ForeignMember);
        }
        Ok(volume)
    }

    /// The member set these bytes rebuild.
    #[must_use]
    pub fn set(&self, own: bool) -> MemberSet {
        let mut tree = Frontier::default();
        for leaf in &self.leaves {
            tree.push(*leaf);
        }
        MemberSet {
            root: tree.root(self.index.member_bytes, own),
            count: u32::try_from(self.leaves.len()).unwrap_or(u32::MAX),
            bytes: self.index.member_bytes,
            own,
        }
    }

    /// The bytes of a member.
    #[must_use]
    pub fn member(&self, index: u32) -> Option<&[u8]> {
        let i = usize::try_from(index).ok()?;
        let row = self.index.rows.get(i)?;
        let start = usize::try_from(*self.index.starts.get(i)?).ok()?;
        self.joined.get(start..start + row.len as usize)
    }

    /// Everything that names a member to the chain.
    #[must_use]
    pub fn proof(&self, index: u32) -> Option<MemberProof> {
        let i = usize::try_from(index).ok()?;
        Some(MemberProof {
            index,
            row: *self.index.rows.get(i)?,
            content: *self.digests.get(i)?,
            path: member_path(&self.leaves, i)?,
        })
    }

    /// The leaves in table order: what a compaction shows the chain.
    #[must_use]
    pub fn leaves(&self) -> &[[u8; 32]] {
        &self.leaves
    }

    /// Fill `into` with every member `gone` does not name.
    ///
    /// # Errors
    ///
    /// As [`VolumeBuilder::push`].
    pub fn compact_into(
        &self,
        gone: impl Fn(u32) -> bool,
        into: &mut VolumeBuilder,
    ) -> Result<(), VolumeError> {
        for (i, row) in self.index.rows.iter().enumerate() {
            let index = u32::try_from(i).map_err(|_| VolumeError::NoMember)?;
            if gone(index) {
                continue;
            }
            let bytes = self.member(index).ok_or(VolumeError::NoMember)?;
            into.push(row.owner, row.is_sealed(), bytes)?;
        }
        Ok(())
    }
}

/// One bit a member: burnt once the member was deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GoneBits(Vec<u8>);

impl GoneBits {
    /// No member of `count` gone. The bits are written as they burn, so an
    /// untouched volume keeps none.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Whether the member at `index` is gone.
    #[must_use]
    pub fn has(&self, index: u32) -> bool {
        self.0
            .get(index as usize / 8)
            .is_some_and(|b| b & (1 << (index % 8)) != 0)
    }

    /// Burn a bit. False when it was burnt already.
    pub fn burn(&mut self, index: u32) -> bool {
        let at = index as usize / 8;
        if self.0.len() <= at {
            self.0.resize(at + 1, 0);
        }
        let bit = 1u8 << (index % 8);
        match self.0.get_mut(at) {
            Some(b) if *b & bit == 0 => {
                *b |= bit;
                true
            }
            _ => false,
        }
    }

    /// How many are gone.
    #[must_use]
    pub fn count(&self) -> u32 {
        self.0.iter().map(|b| b.count_ones()).sum()
    }

    /// How many places before `index` are gone.
    #[must_use]
    pub fn before(&self, index: u32) -> u32 {
        let whole = index as usize / 8;
        let full: u32 = self.0.iter().take(whole).map(|b| b.count_ones()).sum();
        let part = self
            .0
            .get(whole)
            .map_or(0, |b| (b & ((1u8 << (index % 8)) - 1)).count_ones());
        full + part
    }

    /// The bits, eight members a byte.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
#[path = "volume_tests.rs"]
mod tests;
