//! Sealed volumes: private files and their NFTs inside one object of a fixed
//! length.
//!
//! The outer object is a sealed BOF-1 object like any other: a node places,
//! audits and serves it unchanged. What is new is its length, one of four,
//! and what it holds: a [`Frame`] with a table of [`Item`]s, each a file and
//! the NFT it was born with, and then their bodies. Outside the seal nothing
//! tells how many there are, what they are, or whose.
//!
//! An NFT that leaves its volume shows a [`BirthProof`]: twelve hashes from
//! the `meta_commitment` the chain recorded. It names the volume and nothing
//! else in it.
//!
//! No clock, no randomness: the caller hands every random byte in.

use crate::content_id::{ContentId, ContentKey};
use crate::hash::hash_fields_bytes as h;
use crate::ticket::Ticket;
use crate::varint;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

/// A 32-byte digest.
pub type Hash = [u8; 32];

const KEY_TAG: &[u8] = b"BDLM_BUD_SEAL_KEY_V3";
const NONCE_TAG: &[u8] = b"BDLM_BUD_SEAL_NONCE_V3";
const ID_TAG: &[u8] = b"BDLM_BUD_SEAL_ID_V3";
const AAD_TAG: &[u8] = b"BDLM_BUD_SEAL_AAD_V3";
const META_TAG: &[u8] = b"BDLM_NFT_VOLUME_META_V1";
const BIND_TAG: &[u8] = b"BDLM_NFT_VOLUME_BIND_V1";
const ITEM_META_TAG: &[u8] = b"BDLM_NFT_ITEM_META_V1";
const ITEM_TAG: &[u8] = b"BDLM_NFT_ITEM_V1";
const STATE_TAG: &[u8] = b"BDLM_NFT_SEALED_STATE_V1";
const ITEMS_TAG: &[u8] = b"BDLM_NFT_ITEMS_V1";
const VOLUME_KEY_TAG: &[u8] = b"BDLM_BUD_VOLUME_KEY_V1";
const CIRCLE_TAG_TAG: &[u8] = b"BDLM_BUD_CIRCLE_TAG_V1";
const OWNER_TAG: &[u8] = b"bud/object-owner/v1";

/// The bytes of one scene.
pub const SYMBOL: usize = 2_911;
/// The bytes one slice of the seal covers.
pub const CHUNK: usize = 65_536;
/// The bytes a slice adds.
pub const TAG: usize = 16;
/// The frame version this module writes.
pub const FRAME_VERSION: u8 = 3;
/// References a frame may name.
const MAX_REFS: usize = 64;
/// The codec of a body that is a QR video.
pub const CODEC_FILM: u16 = 29;

/// Why a volume or a proof was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VolumeRefusal {
    /// Not one of the four lengths, or a frame longer than its class holds.
    #[error("not the length of a sealed volume")]
    Size,
    /// The outer header is not that of a sealed volume.
    #[error("not the header of a sealed volume")]
    Header,
    /// Another key, or a changed byte.
    #[error("the volume does not open with this key")]
    Seal,
    /// The frame is malformed.
    #[error("the volume's frame is malformed")]
    Frame,
    /// The bytes after the frame are not zero.
    #[error("the volume's padding is not zero")]
    Padding,
    /// The table of items is malformed.
    #[error("the volume's table is malformed")]
    Table,
    /// The proof does not lead to the volume.
    #[error("the proof does not lead to this volume")]
    Proof,
}

/// A reader that never panics and refuses a varint that is not minimal.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], VolumeRefusal> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(VolumeRefusal::Frame)?;
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], VolumeRefusal> {
        self.take(N)?.try_into().map_err(|_| VolumeRefusal::Frame)
    }
    fn varint(&mut self) -> Result<u64, VolumeRefusal> {
        let (value, used) = varint::read(self.0, 9).map_err(|_| VolumeRefusal::Frame)?;
        self.take(used)?;
        Ok(value)
    }
    fn size(&mut self, max: usize) -> Result<usize, VolumeRefusal> {
        usize::try_from(self.varint()?)
            .ok()
            .filter(|n| *n <= max)
            .ok_or(VolumeRefusal::Frame)
    }
    fn number(&mut self) -> Result<u32, VolumeRefusal> {
        u32::try_from(self.varint()?).map_err(|_| VolumeRefusal::Frame)
    }
}

// ---------------------------------------------------------------- classes

/// The four lengths a sealed volume may have.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[repr(u8)]
pub enum Class {
    /// 64 scenes.
    S = 0,
    /// 512 scenes.
    M = 1,
    /// 4 096 scenes, one whole segment.
    L = 2,
    /// 262 144 scenes, 64 whole segments: large archives.
    Xl = 3,
}

impl Class {
    /// Every class, smallest first.
    pub const ALL: [Self; 4] = [Self::S, Self::M, Self::L, Self::Xl];

    /// The scenes of the object.
    #[must_use]
    pub const fn scenes(self) -> usize {
        match self {
            Self::S => 64,
            Self::M => 512,
            Self::L => 4_096,
            Self::Xl => 262_144,
        }
    }

    /// The bytes of the object.
    #[must_use]
    pub const fn object_len(self) -> usize {
        SYMBOL * self.scenes()
    }

    /// The payload of the BOF-1 object that fills the class: 40 fixed header
    /// bytes, then the payload length itself as a varint.
    #[must_use]
    pub const fn payload_len(self) -> usize {
        let mut width = 1;
        loop {
            let left = self.object_len() - 40 - width;
            if varint::len(left as u64) <= width {
                return left;
            }
            width += 1;
        }
    }

    /// The frame and its zero padding, the largest length that fits.
    #[must_use]
    pub const fn inner_len(self) -> usize {
        let room = self.payload_len() - 32;
        room - TAG * room.div_ceil(CHUNK + TAG)
    }

    /// The class of an object of `len` bytes.
    #[must_use]
    pub fn of_object(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.object_len() == len)
    }

    /// The smallest class whose frame may have `len` bytes.
    #[must_use]
    pub fn holding(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.inner_len() >= len)
    }

    /// The ticket that keeps it for 90 days.
    #[must_use]
    pub const fn ticket(self) -> Ticket {
        match self {
            Self::S => Ticket::S,
            Self::M => Ticket::M,
            Self::L => Ticket::L,
            Self::Xl => Ticket::Xl,
        }
    }

    /// The class a storing ticket keeps.
    #[must_use]
    pub const fn of_ticket(ticket: Ticket) -> Option<Self> {
        match ticket {
            Ticket::S => Some(Self::S),
            Ticket::M => Some(Self::M),
            Ticket::L => Some(Self::L),
            Ticket::Xl => Some(Self::Xl),
            _ => None,
        }
    }
}

// ------------------------------------------------------------------- seal

struct Keys {
    aead: Hash,
    nonce: Hash,
    id: ContentKey,
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.aead.zeroize();
        self.nonce.zeroize();
        self.id.0.zeroize();
    }
}

fn keys(content_key: &ContentKey, salt: &Hash) -> Keys {
    Keys {
        aead: h(&[KEY_TAG, &content_key.0, salt]),
        nonce: h(&[NONCE_TAG, &content_key.0, salt]),
        id: ContentKey(h(&[ID_TAG, &content_key.0, salt])),
    }
}

/// The nonce of slice `index`: 19 bytes of the prefix, the index, and
/// whether it is the last.
pub(crate) fn chunk_nonce(prefix: &Hash, index: u32, last: bool) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    let bytes = prefix
        .iter()
        .take(19)
        .copied()
        .chain(index.to_be_bytes())
        .chain([u8::from(last)]);
    nonce
        .iter_mut()
        .zip(bytes)
        .for_each(|(to, from)| *to = from);
    nonce
}

/// The outer header: flag SEALED; profile, codec, dictionary and content
/// length 0.
fn header(digest: &Hash, payload_len: usize) -> Vec<u8> {
    let mut out = vec![b'B', b'D', 1, 1, 0, 0, 0, 0];
    out.extend_from_slice(digest);
    varint::write(&mut out, payload_len as u64);
    out
}

/// Seals a frame as an object of `class`. `salt` is random and fresh for
/// every object.
///
/// # Errors
///
/// [`VolumeRefusal::Size`] for a frame the class does not hold.
pub fn seal(
    class: Class,
    frame: &[u8],
    content_key: &ContentKey,
    salt: &Hash,
) -> Result<Vec<u8>, VolumeRefusal> {
    if frame.len() > class.inner_len() {
        return Err(VolumeRefusal::Size);
    }
    let keys = keys(content_key, salt);
    let digest = ContentId::sealed(&keys.id, frame).digest;
    let aad = h(&[AAD_TAG, &digest]);
    let mut out = header(&digest, class.payload_len());
    out.reserve_exact(class.payload_len());
    out.extend_from_slice(salt);
    let cipher = XChaCha20Poly1305::new((&keys.aead).into());
    let count = class.inner_len().div_ceil(CHUNK);
    let mut chunk = Zeroizing::new(Vec::with_capacity(CHUNK));
    for index in 0..count {
        let from = index * CHUNK;
        let len = CHUNK.min(class.inner_len() - from);
        chunk.clear();
        chunk.extend(frame.iter().skip(from).take(len));
        chunk.resize(len, 0);
        let number = u32::try_from(index).map_err(|_| VolumeRefusal::Size)?;
        let nonce = XNonce::from(chunk_nonce(&keys.nonce, number, index + 1 == count));
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &chunk,
                    aad: &aad,
                },
            )
            .map_err(|_| VolumeRefusal::Seal)?;
        out.extend_from_slice(&sealed);
    }
    Ok(out)
}

/// A volume whose slices are opened one by one, for a player that shows a
/// place in it and does not fetch the rest. Each slice is authentic for the
/// volume; only [`open`] checks the volume as a whole.
pub struct Opener {
    class: Class,
    digest: Hash,
    keys: Keys,
}

/// The bytes of the object an [`Opener`] starts from.
pub const OPENER_BYTES: usize = 96;

impl Opener {
    /// From the first [`OPENER_BYTES`] bytes of an object of `class`.
    ///
    /// # Errors
    ///
    /// [`VolumeRefusal::Header`] when they are not those of a volume.
    pub fn new(
        class: Class,
        start: &[u8],
        content_key: &ContentKey,
    ) -> Result<Self, VolumeRefusal> {
        let digest: Hash = start
            .get(8..40)
            .and_then(|d| d.try_into().ok())
            .ok_or(VolumeRefusal::Header)?;
        let expected = header(&digest, class.payload_len());
        let salt: Hash = start
            .strip_prefix(expected.as_slice())
            .and_then(|rest| rest.first_chunk().copied())
            .ok_or(VolumeRefusal::Header)?;
        let keys = keys(content_key, &salt);
        Ok(Self {
            class,
            digest,
            keys,
        })
    }

    /// The slices the volume has.
    #[must_use]
    pub const fn slices(&self) -> usize {
        self.class.inner_len().div_ceil(CHUNK)
    }

    /// Where slice `index` stands in the object.
    #[must_use]
    pub fn range(&self, index: usize) -> Option<core::ops::Range<usize>> {
        let from = self.class.object_len() - self.class.payload_len() + 32;
        let start = from + index.checked_mul(CHUNK + TAG)?;
        let end = (start + CHUNK + TAG).min(self.class.object_len());
        (start < end).then_some(start..end)
    }

    /// The plain bytes of slice `index`.
    ///
    /// # Errors
    ///
    /// [`VolumeRefusal::Seal`] for another key or a changed byte.
    pub fn open(&self, index: usize, sealed: &[u8]) -> Result<Vec<u8>, VolumeRefusal> {
        let number = u32::try_from(index).map_err(|_| VolumeRefusal::Size)?;
        let last = index + 1 == self.slices();
        let nonce = XNonce::from(chunk_nonce(&self.keys.nonce, number, last));
        let aad = h(&[AAD_TAG, &self.digest]);
        XChaCha20Poly1305::new((&self.keys.aead).into())
            .decrypt(
                &nonce,
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| VolumeRefusal::Seal)
    }
}

/// Whether `object` has the length and the header of a sealed volume.
#[must_use]
pub fn is_volume(object: &[u8]) -> bool {
    let Some(class) = Class::of_object(object.len()) else {
        return false;
    };
    let digest = object.get(8..40).and_then(|d| Hash::try_from(d).ok());
    digest.is_some_and(|d| object.starts_with(&header(&d, class.payload_len())))
}

/// Opens an object and returns its frame. A wrong key, a changed byte, a
/// length outside the classes and padding that is not zero are refused.
///
/// # Errors
///
/// [`VolumeRefusal`] says which.
pub fn open(object: &[u8], content_key: &ContentKey) -> Result<Frame, VolumeRefusal> {
    let class = Class::of_object(object.len()).ok_or(VolumeRefusal::Size)?;
    let opener = Opener::new(class, object, content_key)?;
    let mut inner = Zeroizing::new(Vec::with_capacity(class.inner_len()));
    for index in 0..opener.slices() {
        let sealed = opener
            .range(index)
            .and_then(|r| object.get(r))
            .ok_or(VolumeRefusal::Size)?;
        inner.extend_from_slice(&Zeroizing::new(opener.open(index, sealed)?));
    }
    let (frame, used) = Frame::decode(&inner)?;
    let (written, rest) = inner.split_at_checked(used).ok_or(VolumeRefusal::Frame)?;
    if rest.iter().any(|b| *b != 0) {
        return Err(VolumeRefusal::Padding);
    }
    // The digest binds key and content, so nobody can show another content
    // under another key for the same sealed bytes.
    if ContentId::sealed(&opener.keys.id, written).digest != opener.digest {
        return Err(VolumeRefusal::Seal);
    }
    Ok(frame)
}

// ------------------------------------------------------------------ frame

/// Where a content the body leans on lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RefKind {
    /// A volume of the same circle.
    Circle = 0,
    /// A public object.
    Public = 1,
}

/// What a volume says once it is open. None of it is visible outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Its number within its circle's epoch.
    pub volume_no: u64,
    /// Hides the items root; never leaves the circle.
    pub blind: Hash,
    /// The objects the payload needs, by commitment.
    pub refs: Vec<(RefKind, Hash)>,
    /// 0 raw, [`CODEC_FILM`] the QR video of table and bodies.
    pub codec: u16,
    /// The length of table and bodies.
    pub raw_len: u64,
    /// Table and bodies, as `codec` writes them.
    pub payload: Vec<u8>,
}

impl Frame {
    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 80 + 33 * self.refs.len());
        out.push(FRAME_VERSION);
        varint::write(&mut out, self.volume_no);
        out.extend_from_slice(&self.blind);
        varint::write(&mut out, self.refs.len() as u64);
        for (kind, commitment) in &self.refs {
            out.push(*kind as u8);
            out.extend_from_slice(commitment);
        }
        varint::write(&mut out, u64::from(self.codec));
        varint::write(&mut out, self.raw_len);
        varint::write(&mut out, self.payload.len() as u64);
        out.extend_from_slice(&self.payload);
        out
    }

    /// The frame at the front of `inner`, and the bytes it takes.
    ///
    /// # Errors
    ///
    /// [`VolumeRefusal::Frame`] for anything that is not one.
    pub fn decode(inner: &[u8]) -> Result<(Self, usize), VolumeRefusal> {
        let mut r = Reader(inner);
        if r.array::<1>()? != [FRAME_VERSION] {
            return Err(VolumeRefusal::Frame);
        }
        let volume_no = r.varint()?;
        let blind = r.array()?;
        let count = r.size(MAX_REFS)?;
        let mut refs = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = match r.array::<1>()? {
                [0] => RefKind::Circle,
                [1] => RefKind::Public,
                _ => return Err(VolumeRefusal::Frame),
            };
            refs.push((kind, r.array()?));
        }
        let codec = u16::try_from(r.varint()?).map_err(|_| VolumeRefusal::Frame)?;
        let raw_len = r.varint()?;
        let len = r.size(inner.len())?;
        if codec != CODEC_FILM && (codec != 0 || raw_len != len as u64) {
            return Err(VolumeRefusal::Frame);
        }
        let payload = r.take(len)?.to_vec();
        let used = inner.len() - r.0.len();
        let frame = Self {
            volume_no,
            blind,
            refs,
            codec,
            raw_len,
            payload,
        };
        Ok((frame, used))
    }

    /// What the volume's NFT carries on chain as `meta_commitment`.
    ///
    /// # Errors
    ///
    /// [`VolumeRefusal::Table`] for two items in one slot.
    pub fn meta_commitment(&self, items: &[Item]) -> Result<Hash, VolumeRefusal> {
        let root = ItemTree::new(&self.blind, items)?.root();
        Ok(h(&[META_TAG, &self.binding(), &root]))
    }

    fn binding(&self) -> Hash {
        h(&[BIND_TAG, &self.blind])
    }
}

// ------------------------------------------------ the NFTs inside a volume

/// The slots of a volume's tree.
pub const SLOTS: usize = 4_096;
/// Its height.
///
/// Convenience: the depth `src/network/reports.rs` holds a report's path to.
pub const DEPTH: usize = 12;

/// One file, or one part of a file that spans volumes, with its NFT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// A random place in the tree, so a proof tells nothing about the count.
    pub slot: u16,
    /// Random, so the NFT's id does not tell the file.
    pub salt: [u8; 16],
    /// What it is: [`item_kind`].
    pub kind: u8,
    /// Which part of the file.
    pub part: u32,
    /// How many there are.
    pub parts: u32,
    /// The public content digest of the whole file.
    pub digest: Hash,
    /// The length of the whole file.
    pub content_len: u64,
    /// The one-time owner of the NFT.
    pub owner: Hash,
    /// The blind of that ownership.
    pub owner_blind: [u8; 16],
    /// Name, type, times: canonical bytes the network never sees.
    pub meta: Vec<u8>,
    /// The bytes of this part.
    pub body: Vec<u8>,
}

/// What an [`Item`] is.
pub mod item_kind {
    /// A file.
    pub const FILE: u8 = 1;
    /// A file the network already keeps in the open: the item has no body
    /// and names it by digest.
    pub const PUBLIC: u8 = 2;
    /// A circle's record of who is in it.
    pub const COMMIT: u8 = 3;
    /// A copy of a circle's journal.
    pub const JOURNAL: u8 = 4;
    /// The recovery box of a circle's epoch.
    pub const RECOVERY: u8 = 5;
    /// The packets of a call its members agreed to keep.
    pub const CALL: u8 = 6;
}

impl Item {
    /// The id of its NFT.
    #[must_use]
    pub fn id(&self) -> Hash {
        let meta = h(&[ITEM_META_TAG, &self.meta]);
        let len = self.content_len.to_le_bytes();
        h(&[
            ITEM_TAG,
            &self.salt,
            &[self.kind],
            &self.digest,
            &len,
            &meta,
        ])
    }

    /// The state its NFT was born in.
    #[must_use]
    pub fn state(&self) -> Hash {
        owner_state(&self.id(), &self.owner, &self.owner_blind)
    }
}

/// The hash a sealed NFT is owned under. A move publishes only the next one.
#[must_use]
pub fn owner_state(item: &Hash, owner: &Hash, blind: &[u8; 16]) -> Hash {
    h(&[STATE_TAG, item, owner, blind])
}

/// Table and bodies, one content for the difference machine.
#[must_use]
pub fn encode_items(items: &[Item]) -> Vec<u8> {
    let mut out = Vec::new();
    varint::write(&mut out, items.len() as u64);
    for i in items {
        out.extend_from_slice(&i.slot.to_le_bytes());
        out.extend_from_slice(&i.salt);
        out.push(i.kind);
        varint::write(&mut out, u64::from(i.part));
        varint::write(&mut out, u64::from(i.parts));
        out.extend_from_slice(&i.digest);
        varint::write(&mut out, i.content_len);
        out.extend_from_slice(&i.owner);
        out.extend_from_slice(&i.owner_blind);
        varint::write(&mut out, i.meta.len() as u64);
        out.extend_from_slice(&i.meta);
        varint::write(&mut out, i.body.len() as u64);
    }
    for i in items {
        out.extend_from_slice(&i.body);
    }
    out
}

/// The items of an opened volume.
///
/// # Errors
///
/// [`VolumeRefusal::Frame`] or [`VolumeRefusal::Table`] for a table that is
/// not one, two items in a slot, or bytes left over.
pub fn decode_items(raw: &[u8]) -> Result<Vec<Item>, VolumeRefusal> {
    let mut r = Reader(raw);
    let count = r.size(SLOTS)?;
    let mut used = vec![false; SLOTS];
    let mut items: Vec<(Item, usize)> = Vec::with_capacity(count);
    for _ in 0..count {
        let slot = u16::from_le_bytes(r.array()?);
        let salt = r.array()?;
        let [kind] = r.array::<1>()?;
        let part = r.number()?;
        let parts = r.number()?;
        let digest = r.array()?;
        let content_len = r.varint()?;
        let owner = r.array()?;
        let owner_blind = r.array()?;
        let meta_len = r.size(raw.len())?;
        let meta = r.take(meta_len)?.to_vec();
        let len = r.size(raw.len())?;
        let taken = used
            .get_mut(usize::from(slot))
            .ok_or(VolumeRefusal::Table)?;
        if part >= parts || core::mem::replace(taken, true) {
            return Err(VolumeRefusal::Table);
        }
        let item = Item {
            slot,
            salt,
            kind,
            part,
            parts,
            digest,
            content_len,
            owner,
            owner_blind,
            meta,
            body: Vec::new(),
        };
        items.push((item, len));
    }
    let mut out = Vec::with_capacity(count);
    for (mut item, len) in items {
        item.body = r.take(len)?.to_vec();
        out.push(item);
    }
    if r.0.is_empty() {
        Ok(out)
    } else {
        Err(VolumeRefusal::Table)
    }
}

/// A full tree of [`SLOTS`] slots. Empty slots are blinded, so a path does
/// not show how many NFTs the volume holds.
pub struct ItemTree(Vec<Vec<Hash>>);

impl ItemTree {
    /// The tree of `items` under a volume's blind.
    ///
    /// # Errors
    ///
    /// [`VolumeRefusal::Table`] for two items in one slot.
    pub fn new(blind: &Hash, items: &[Item]) -> Result<Self, VolumeRefusal> {
        let mut taken: Vec<Option<Hash>> = vec![None; SLOTS];
        for i in items {
            let slot = taken
                .get_mut(usize::from(i.slot))
                .ok_or(VolumeRefusal::Table)?;
            if slot.replace(leaf(i.slot, &i.state())).is_some() {
                return Err(VolumeRefusal::Table);
            }
        }
        let mut row: Vec<Hash> = (0u16..)
            .zip(taken)
            .map(|(s, item)| item.unwrap_or_else(|| h(&[ITEMS_TAG, &[5], blind, &s.to_le_bytes()])))
            .collect();
        let mut levels = Vec::with_capacity(DEPTH + 1);
        for _ in 0..DEPTH {
            let up = row
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[l, r]| h(&[ITEMS_TAG, &[1], l, r]))
                .collect();
            levels.push(core::mem::replace(&mut row, up));
        }
        levels.push(row);
        Ok(Self(levels))
    }

    /// Its root.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.0
            .last()
            .and_then(|top| top.first())
            .copied()
            .unwrap_or_default()
    }

    /// The hashes beside the way from `slot` up.
    #[must_use]
    pub fn path(&self, slot: u16) -> [Hash; DEPTH] {
        core::array::from_fn(|depth| {
            self.0
                .get(depth)
                .and_then(|row| row.get((usize::from(slot) >> depth) ^ 1))
                .copied()
                .unwrap_or_default()
        })
    }
}

fn leaf(slot: u16, state: &Hash) -> Hash {
    h(&[ITEMS_TAG, &[0], &slot.to_le_bytes(), state])
}

/// Shows that one NFT was inside a volume the chain recorded. It names the
/// volume and nothing else in it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BirthProof {
    /// Ties the root to the volume without giving its blind away.
    pub binding: Hash,
    /// The NFT's slot.
    pub slot: u16,
    /// The hashes beside its way up.
    pub path: [Hash; DEPTH],
}

impl BirthProof {
    /// The bytes of one.
    pub const BYTES: usize = 32 + 2 + 32 * DEPTH;

    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let slot = self.slot.to_le_bytes();
        [self.binding.as_slice(), &slot, self.path.as_flattened()].concat()
    }

    /// The proof these bytes are.
    ///
    /// # Errors
    ///
    /// [`VolumeRefusal::Proof`] for another length.
    pub fn decode(bytes: &[u8]) -> Result<Self, VolumeRefusal> {
        let (binding, rest) = bytes.split_first_chunk().ok_or(VolumeRefusal::Proof)?;
        let (slot, rest) = rest.split_first_chunk().ok_or(VolumeRefusal::Proof)?;
        let (path, left) = rest.as_chunks::<32>();
        if !left.is_empty() {
            return Err(VolumeRefusal::Proof);
        }
        Ok(Self {
            binding: *binding,
            slot: u16::from_le_bytes(*slot),
            path: path.try_into().map_err(|_| VolumeRefusal::Proof)?,
        })
    }
}

/// The proof of `item`, one of the `items` of `frame`.
///
/// # Errors
///
/// [`VolumeRefusal::Table`] for two items in one slot.
pub fn birth_proof(
    frame: &Frame,
    items: &[Item],
    item: &Item,
) -> Result<BirthProof, VolumeRefusal> {
    let path = ItemTree::new(&frame.blind, items)?.path(item.slot);
    Ok(BirthProof {
        binding: frame.binding(),
        slot: item.slot,
        path,
    })
}

/// Checks that an NFT in `state` was born in the volume that recorded
/// `meta_commitment`.
///
/// # Errors
///
/// [`VolumeRefusal::Proof`] when the proof leads elsewhere.
pub fn verify_birth(
    meta_commitment: &Hash,
    state: &Hash,
    proof: &BirthProof,
) -> Result<(), VolumeRefusal> {
    if usize::from(proof.slot) >= SLOTS {
        return Err(VolumeRefusal::Proof);
    }
    let mut node = leaf(proof.slot, state);
    for (depth, sibling) in proof.path.iter().enumerate() {
        node = if (proof.slot >> depth) & 1 == 0 {
            h(&[ITEMS_TAG, &[1], &node, sibling])
        } else {
            h(&[ITEMS_TAG, &[1], sibling, &node])
        };
    }
    if h(&[META_TAG, &proof.binding, &node]) == *meta_commitment {
        Ok(())
    } else {
        Err(VolumeRefusal::Proof)
    }
}

/// The most owners the history of one sealed NFT names.
///
/// Convenience: `src/tests/bud_tickets.rs` moves an NFT that many times.
pub const MAX_OWNERS: usize = 64;

/// Checks the whole history of a sealed NFT: born in the volume that
/// recorded `meta_commitment`, and handed on by each owner in `owners` to
/// the next. `moved` gives the state an owner wrote on the chain. Returns
/// who has it now.
///
/// A receiver runs this on its own device before it takes an NFT, and the
/// chain runs it before it issues one.
///
/// # Errors
///
/// [`VolumeRefusal::Proof`] for a birth elsewhere, a move the chain does not
/// hold, no owner or more than [`MAX_OWNERS`], and one who has moved it on.
pub fn verify_history(
    meta_commitment: &Hash,
    item: &Hash,
    proof: &BirthProof,
    owners: &[(Hash, [u8; 16])],
    moved: impl Fn(&Hash) -> Option<Hash>,
) -> Result<Hash, VolumeRefusal> {
    if owners.len() > MAX_OWNERS {
        return Err(VolumeRefusal::Proof);
    }
    let (first, _) = owners.split_first().ok_or(VolumeRefusal::Proof)?;
    let state = |(owner, blind): &(Hash, [u8; 16])| owner_state(item, owner, blind);
    verify_birth(meta_commitment, &state(first), proof)?;
    for (from, to) in owners.iter().zip(owners.iter().skip(1)) {
        if moved(&from.0) != Some(state(to)) {
            return Err(VolumeRefusal::Proof);
        }
    }
    let (last, _) = owners.last().ok_or(VolumeRefusal::Proof)?;
    if moved(last).is_some() {
        return Err(VolumeRefusal::Proof);
    }
    Ok(*last)
}

// ----------------------------------------------------------- circle names

/// The volume keys of one circle epoch: a binary tree over the volume
/// number, its root the epoch's archive key. Forgetting a key keeps only the
/// branches beside its path, so a device opened later cannot derive it
/// again.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VolumeKeys(Vec<(u32, u32, Hash)>);

impl core::fmt::Debug for VolumeKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VolumeKeys({} branches)", self.0.len())
    }
}

impl Drop for VolumeKeys {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|(_, _, node)| node.zeroize());
    }
}

impl VolumeKeys {
    /// The keys under `archive_key`, all of them.
    #[must_use]
    pub fn new(archive_key: &Hash) -> Self {
        Self(vec![(0, 0, *archive_key)])
    }

    fn child(node: &Hash, bit: u32) -> Hash {
        h(&[VOLUME_KEY_TAG, node, &[u8::from(bit & 1 == 1)]])
    }

    /// The branch (first volume, depth, node) that holds volume `n`.
    fn branch(&self, n: u32) -> Option<usize> {
        self.0
            .iter()
            .position(|(first, depth, _)| *depth == 0 || (n ^ first) >> (32 - depth) == 0)
    }

    /// The key of volume `n`; `None` once it is forgotten.
    #[must_use]
    pub fn key(&self, n: u32) -> Option<ContentKey> {
        let (_, depth, node) = self.0.get(self.branch(n)?)?;
        let key = (*depth..32).fold(*node, |k, d| Self::child(&k, n >> (31 - d)));
        Some(ContentKey(key))
    }

    /// Forgets the key of volume `n`, for good.
    pub fn forget(&mut self, n: u32) {
        let Some(at) = self.branch(n) else { return };
        let (_, depth, mut node) = self.0.swap_remove(at);
        for d in depth..32 {
            let path = n >> (31 - d);
            let beside = Self::child(&node, path ^ 1);
            self.0.push(((path ^ 1) << (31 - d), d + 1, beside));
            let next = Self::child(&node, path);
            node.zeroize();
            node = next;
        }
        node.zeroize();
    }

    /// The branches it keeps.
    #[must_use]
    pub fn branches(&self) -> usize {
        self.0.len()
    }
}

/// The `n`-th catalog tag of a circle's epoch. Each tag is used once.
#[must_use]
pub fn circle_tag(name_key: &Hash, n: u64) -> Hash {
    h(&[CIRCLE_TAG_TAG, name_key, &n.to_le_bytes()])
}

/// The seed of the `n`-th one-time owner: a chain of keys for a ticket, or
/// an address where an account pays.
#[must_use]
pub fn owner_seed(owner_root: &Hash, n: u64) -> Hash {
    h(&[OWNER_TAG, owner_root, &n.to_le_bytes()])
}

#[cfg(test)]
#[path = "sealed_volume_tests.rs"]
mod tests;
