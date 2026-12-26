//! The Reference Fabric: a near-copy of public content is stored as a
//! delta against a base, and a base others stand on retires through a
//! successor instead of vanishing under them.
//!
//! Three layers keep near-identical and spam content from swelling the
//! network:
//!
//! | Layer | Condition | Stored |
//! |---|---|---|
//! | exact | same content, same commitment | nothing new (the public index) |
//! | near copy | the content is close to a base | only the delta (codec 11) |
//! | spam | any | every registration pays the minimum fee |
//!
//! **Bases.** Only public objects are bases or derivatives, and only one
//! level deep: a base stands alone, so opening a derivative needs at most
//! two objects. A record names its base by commitment
//! ([`ReferenceFields::base`]); an uploader that sets
//! [`ReferenceFields::no_base`] keeps its content from ever being a base, so
//! it is always deleted at once. A base takes at most [`MAX_DEPENDENTS`]
//! derivatives, which bounds a succession's work.
//!
//! **Finding a base.** The client cuts its content into content-defined
//! chunks (16 KiB on average) and computes a 24-byte [`Sketch`]: for each of
//! twelve frozen feature functions the largest value over the chunk digests,
//! the twelve grouped by four, each group hashed down to an 8-byte
//! super-feature. Near copies share most chunks, so they share at least one
//! super-feature. `bud_storageFindBase` answers the public, standalone
//! objects sharing one with the query, from a [`SketchIndex`] that is local
//! to the node, not consensus state, and rebuilt from the records. The
//! client fetches a candidate, computes the delta, and keeps it only when it
//! is under half of storing the content alone ([`delta_pays`]).
//!
//! **Retiring a base.** Burning the last reference of a base with
//! dependents does not delete it: it turns `Retiring` and its NFT
//! `Burning`. At the start of epoch `e + 3` a successor is drawn among the
//! dependents from that epoch's seed, weighted by remaining lifetime
//! ([`select_successor`]); a worker ([`retire_worker`], the repair ranking
//! and its hand-over every 20 blocks) codes the successor as a standalone
//! object and the other dependents as deltas against it, each through
//! `ReplaceObject` (same content id, new commitment). Once every rebase is
//! final and each changed NFT's lineage is checked, `CompleteRetire` releases
//! the base's shares and only then deletes its NFT.
//!
//! `register_object` in `src/bud/registry.rs` checks [`ReferenceFields`] and
//! writes the dependency edge, keeps a [`SketchIndex`] for
//! `bud_storageFindBase`, and draws successors in `begin_epoch`;
//! `bud storage put` sketches public content and stores a delta when one
//! pays.

pub mod traces;

use super::ids::{Address, ObjectKey};
use crate::hash::hash_fields_bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Domain of a super-feature.
const SKETCH_TAG: &[u8] = b"bud/sketch/v1";
/// Domain of a successor draw.
const SUCCESSOR_TAG: &[u8] = b"bud/successor/v1";
/// A sketch's length: three 8-byte super-features.
const SKETCH_LEN: usize = 24;
/// Feature functions per sketch.
const FEATURES: usize = 12;
/// Features hashed into one super-feature.
const FEATURES_PER_SUPER: usize = 4;
/// No chunk is cut shorter than this, except the last.
const CHUNK_MIN: usize = 4 * 1024;
/// A chunk is cut at this length whatever the content.
pub const CHUNK_MAX: usize = 64 * 1024;
/// The most derivatives one base takes.
pub const MAX_DEPENDENTS: usize = 1024;
/// The most candidates `bud_storageFindBase` answers.
pub const FIND_BASE_LIMIT: usize = 16;
/// The segment slot a retirement's worker is ranked under, apart from every
/// real segment's repair.
const RETIRE_TASK_SLOT: u64 = u64::MAX;

/// A cut falls where the top 14 bits of the rolling hash are zero: once in
/// 16 KiB on average.
const BOUNDARY_MASK: u64 = !(u64::MAX >> 14);

const fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The rolling hash's byte table, frozen: `splitmix("BUD_GEAR" ^ i)`.
const GEAR: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    let mut v = 0u64;
    while i < 256 {
        table[i] = splitmix(0x4255_445F_4745_4152 ^ v);
        i += 1;
        v += 1;
    }
    table
};

/// The feature functions' keys, frozen: `splitmix("BUD_FEAT" ^ i)`.
const FEATURE_KEYS: [u64; FEATURES] = {
    let mut keys = [0u64; FEATURES];
    let mut i = 0usize;
    let mut v = 0u64;
    while i < FEATURES {
        keys[i] = splitmix(0x4255_445F_4645_4154 ^ v);
        i += 1;
        v += 1;
    }
    keys
};

/// A content's similarity sketch: three super-features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Sketch(pub [u8; SKETCH_LEN]);

impl Sketch {
    /// The three super-features.
    #[must_use]
    fn super_features(&self) -> [[u8; 8]; 3] {
        let mut out = [[0u8; 8]; 3];
        for (slot, chunk) in out.iter_mut().zip(self.0.chunks_exact(8)) {
            slot.copy_from_slice(chunk);
        }
        out
    }

    /// How many super-features two sketches share, position by position.
    #[must_use]
    pub fn shared(&self, other: &Self) -> usize {
        self.super_features()
            .iter()
            .zip(other.super_features().iter())
            .filter(|(a, b)| a == b)
            .count()
    }

    /// Parse 48 hex digits.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = hex::decode(text.trim_start_matches("0x")).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }
}

/// The content-defined cut rule on its own: the chunk boundaries the
/// sketch uses, found over content handed in pieces.
#[derive(Debug, Clone, Copy, Default)]
pub struct ChunkCutter {
    hash: u64,
    len: usize,
}

impl ChunkCutter {
    /// A cutter at the start of a content.
    #[must_use]
    pub const fn new() -> Self {
        Self { hash: 0, len: 0 }
    }

    /// The first cut in `data`: the length of the chunk it closes within
    /// `data`, or `None` when `data` ends inside the open chunk.
    pub fn next_cut(&mut self, data: &[u8]) -> Option<usize> {
        for (i, &b) in data.iter().enumerate() {
            self.hash = (self.hash << 1).wrapping_add(GEAR[usize::from(b)]);
            self.len += 1;
            if (self.len >= CHUNK_MIN && self.hash & BOUNDARY_MASK == 0) || self.len >= CHUNK_MAX {
                self.hash = 0;
                self.len = 0;
                return Some(i + 1);
            }
        }
        None
    }
}

/// A sketch computed over content handed in pieces: the same content gives
/// the same sketch however it is split.
#[derive(Clone, Default)]
pub struct SketchBuilder {
    hash: u64,
    chunk_len: usize,
    chunk: Sha256,
    maxima: [u64; FEATURES],
    chunks: u64,
}

impl SketchBuilder {
    /// An empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed the next bytes.
    pub fn update(&mut self, data: &[u8]) {
        let mut start = 0usize;
        for (i, &b) in data.iter().enumerate() {
            self.hash = (self.hash << 1).wrapping_add(GEAR[usize::from(b)]);
            self.chunk_len += 1;
            if (self.chunk_len >= CHUNK_MIN && self.hash & BOUNDARY_MASK == 0)
                || self.chunk_len >= CHUNK_MAX
            {
                self.absorb(&data[start..=i]);
                self.cut();
                start = i + 1;
            }
        }
        self.absorb(&data[start..]);
    }

    /// Feed bytes to the open chunk. A chunk digest covers one contiguous run
    /// of the content; [`Self::cut`] closes it, so two calls on either side of
    /// a cut never land in the same digest.
    fn absorb(&mut self, bytes: &[u8]) {
        self.chunk.update(bytes);
    }

    fn cut(&mut self) {
        let digest: [u8; 32] = std::mem::take(&mut self.chunk).finalize().into();
        let mut head = [0u8; 8];
        head.copy_from_slice(&digest[..8]);
        let x = u64::from_le_bytes(head);
        for (max, key) in self.maxima.iter_mut().zip(FEATURE_KEYS) {
            *max = (*max).max(splitmix(x ^ key));
        }
        self.hash = 0;
        self.chunk_len = 0;
        self.chunks += 1;
    }

    /// The sketch, or `None` for empty content.
    #[must_use]
    pub fn finish(mut self) -> Option<Sketch> {
        if self.chunk_len > 0 {
            self.cut();
        }
        if self.chunks == 0 {
            return None;
        }
        let mut out = [0u8; SKETCH_LEN];
        for (group, (slot, features)) in [0u8, 1, 2].iter().zip(
            out.chunks_exact_mut(8)
                .zip(self.maxima.chunks_exact(FEATURES_PER_SUPER)),
        ) {
            let mut bytes = [0u8; 8 * FEATURES_PER_SUPER];
            for (dst, f) in bytes.chunks_exact_mut(8).zip(features) {
                dst.copy_from_slice(&f.to_le_bytes());
            }
            let digest = hash_fields_bytes(&[SKETCH_TAG, &[*group], &bytes]);
            slot.copy_from_slice(&digest[..8]);
        }
        Some(Sketch(out))
    }
}

/// The sketch of `content`, or `None` when it is empty.
#[must_use]
pub fn sketch(content: &[u8]) -> Option<Sketch> {
    let mut builder = SketchBuilder::new();
    builder.update(content);
    builder.finish()
}

/// What a record says about bases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReferenceFields {
    /// The base the object is a delta against, by commitment.
    #[serde(default)]
    pub base: Option<ObjectKey>,
    /// The content's sketch: public content only.
    #[serde(default)]
    pub sketch: Option<Sketch>,
    /// The uploader keeps the content from serving as a base.
    #[serde(default)]
    pub no_base: bool,
    /// The bases a reference map (codec 28) copies from, or the sources a
    /// QR video (codec 29) was laid down on, bound by their root: the
    /// signed encoding carries the root and the count, the transaction the
    /// list.
    #[serde(default)]
    pub map: Option<MapRef>,
    /// What the content is called in the covers of the videos that lean on
    /// it ([`super::film`]): public content only, from `qrv_rule_1` on.
    #[serde(default)]
    pub name: Option<super::film::FilmName>,
}

/// The bases of a reference map, as its record binds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapRef {
    /// [`map_bases_root`] of the map's bases, in their order.
    pub bases_root: [u8; 32],
    /// How many bases the map names.
    pub base_count: u16,
}

impl MapRef {
    /// The map field of a record over `bases`; `None` past 65 535 bases.
    #[must_use]
    pub fn of(bases: &[ObjectKey]) -> Option<Self> {
        Some(Self {
            bases_root: map_bases_root(bases),
            base_count: u16::try_from(bases.len()).ok()?,
        })
    }
}

/// The root binding a map's base list: the count, then every base in order.
#[must_use]
pub fn map_bases_root(bases: &[ObjectKey]) -> [u8; 32] {
    let count = (bases.len() as u64).to_le_bytes();
    let mut fields: Vec<&[u8]> = Vec::with_capacity(bases.len() + 2);
    fields.push(b"BDLM_BUD_MAP_BASES_V1");
    fields.push(&count);
    for base in bases {
        fields.push(base);
    }
    hash_fields_bytes(&fields)
}

impl ReferenceFields {
    /// Whether the record says nothing about bases.
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// One flags byte (bit0 base, bit1 sketch, bit2 `no_base`, bit3 map,
    /// bit4 name), then the base, the sketch, the map's root and count and
    /// the name when present:
    /// what a signed transaction and the record digest carry.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u8;
        if self.base.is_some() {
            flags |= 1;
        }
        if self.sketch.is_some() {
            flags |= 2;
        }
        if self.no_base {
            flags |= 4;
        }
        if self.map.is_some() {
            flags |= 8;
        }
        if self.name.is_some() {
            flags |= 16;
        }
        let mut out = vec![flags];
        if let Some(base) = &self.base {
            out.extend_from_slice(base);
        }
        if let Some(sketch) = &self.sketch {
            out.extend_from_slice(&sketch.0);
        }
        if let Some(map) = &self.map {
            out.extend_from_slice(&map.bases_root);
            out.extend_from_slice(&map.base_count.to_le_bytes());
        }
        if let Some(name) = &self.name {
            out.extend_from_slice(name);
        }
        out
    }
}

/// Whether a delta of `delta_len` bytes is worth keeping over storing the
/// content alone in `standalone_len` bytes: it must be under half.
#[must_use]
pub const fn delta_pays(delta_len: u64, standalone_len: u64) -> bool {
    delta_len.saturating_mul(2) < standalone_len
}

/// The node-local similarity index: super-feature to the objects carrying
/// it. Not consensus state; rebuilt from the records' sketches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SketchIndex {
    by_feature: BTreeMap<[u8; 8], BTreeSet<ObjectKey>>,
    sketches: BTreeMap<ObjectKey, Sketch>,
}

impl SketchIndex {
    /// Index `key` under its sketch.
    pub fn insert(&mut self, key: ObjectKey, sketch: Sketch) {
        if let Some(old) = self.sketches.insert(key, sketch) {
            self.unlink(&key, &old);
        }
        for feature in sketch.super_features() {
            self.by_feature.entry(feature).or_default().insert(key);
        }
    }

    /// Forget `key`.
    pub fn remove(&mut self, key: &ObjectKey) {
        if let Some(old) = self.sketches.remove(key) {
            self.unlink(key, &old);
        }
    }

    fn unlink(&mut self, key: &ObjectKey, sketch: &Sketch) {
        for feature in sketch.super_features() {
            if let Some(set) = self.by_feature.get_mut(&feature) {
                set.remove(key);
                if set.is_empty() {
                    self.by_feature.remove(&feature);
                }
            }
        }
    }

    /// The indexed objects sharing at least one super-feature with
    /// `sketch`, most shared first, then by commitment.
    #[must_use]
    pub fn find(&self, sketch: &Sketch) -> Vec<(ObjectKey, usize)> {
        let mut hits: BTreeMap<ObjectKey, usize> = BTreeMap::new();
        for feature in sketch.super_features() {
            for key in self.by_feature.get(&feature).into_iter().flatten() {
                *hits.entry(*key).or_default() += 1;
            }
        }
        let mut out: Vec<(ObjectKey, usize)> = hits.into_iter().collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        out
    }

    /// Indexed objects.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sketches.len()
    }

    /// Whether nothing is indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sketches.is_empty()
    }
}

/// The successor of `retired` among `candidates` (dependent, remaining
/// lifetime in epochs), drawn from the epoch `seed`, weighted by remaining
/// lifetime: unpredictable before the seed and not steerable by stacking
/// near copies. `None` without candidates.
#[must_use]
pub fn select_successor(
    seed: &[u8; 32],
    retired: &ObjectKey,
    candidates: &[(ObjectKey, u64)],
) -> Option<ObjectKey> {
    let mut ordered: Vec<(ObjectKey, u64)> = candidates
        .iter()
        .map(|(k, life)| (*k, life.saturating_add(1)))
        .collect();
    ordered.sort_unstable();
    ordered.dedup_by(|a, b| a.0 == b.0);
    let total = ordered
        .iter()
        .fold(0u128, |acc, (_, w)| acc.saturating_add(u128::from(*w)));
    if total == 0 {
        return None;
    }
    let draw = hash_fields_bytes(&[SUCCESSOR_TAG, seed, retired]);
    let mut wide = [0u8; 16];
    wide.copy_from_slice(&draw[..16]);
    let mut point = u128::from_le_bytes(wide) % total;
    for (key, weight) in &ordered {
        let w = u128::from(*weight);
        if point < w {
            return Some(*key);
        }
        point -= w;
    }
    ordered.last().map(|(k, _)| *k)
}

/// The worker that rebases `dependent` of a retirement, among the
/// dependent's healthy Full holders, `elapsed_blocks` after the successor
/// was drawn: the repair ranking, handing over every 20 blocks, under a
/// slot no real segment uses.
#[must_use]
pub fn retire_worker(
    dependent: &ObjectKey,
    holders: &[Address],
    elapsed_blocks: u64,
) -> Option<Address> {
    super::repair::assign_repairer(dependent, RETIRE_TASK_SLOT, holders, elapsed_blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(len: usize, salt: u32) -> Vec<u8> {
        let mut x = 0x1234_5678u32 ^ salt;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn a_sketch_is_the_same_however_the_content_arrives() {
        let data = content(300 * 1024, 1);
        let whole = sketch(&data).unwrap();
        let mut pieces = SketchBuilder::new();
        for piece in data.chunks(7919) {
            pieces.update(piece);
        }
        assert_eq!(pieces.finish(), Some(whole));
        assert_eq!(sketch(&[]), None);
        assert_eq!(Sketch::from_hex(&hex::encode(whole.0)), Some(whole));
    }

    #[test]
    fn near_copies_share_a_super_feature_and_strangers_do_not() {
        let a = content(1 << 20, 2);
        let mut near = a.clone();
        near[400_000] ^= 0xFF;
        let other = content(1 << 20, 3);
        let (sa, sn, so) = (
            sketch(&a).unwrap(),
            sketch(&near).unwrap(),
            sketch(&other).unwrap(),
        );
        assert!(sa.shared(&sn) >= 1, "a one-byte edit keeps a super-feature");
        assert_eq!(sa.shared(&so), 0);

        let mut index = SketchIndex::default();
        index.insert([1; 32], sa);
        index.insert([2; 32], so);
        let found = index.find(&sn);
        assert_eq!(found.first().map(|h| h.0), Some([1; 32]));
        assert!(found.iter().all(|h| h.0 != [2; 32]));
        index.remove(&[1; 32]);
        assert!(index.find(&sn).is_empty());
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn the_successor_draw_is_fixed_by_the_seed_and_weighted_by_lifetime() {
        let cands = [([1; 32], 10), ([2; 32], 10), ([3; 32], 10)];
        let s = select_successor(&[9; 32], &[7; 32], &cands).unwrap();
        assert_eq!(select_successor(&[9; 32], &[7; 32], &cands), Some(s));
        let mut reversed = cands;
        reversed.reverse();
        assert_eq!(select_successor(&[9; 32], &[7; 32], &reversed), Some(s));
        // A long remaining life wins nearly every draw.
        let weighted = [([1; 32], 1000), ([2; 32], 0)];
        let mut wins = [0usize; 2];
        for seed in 0u8..=255 {
            let pick = select_successor(&[seed; 32], &[7; 32], &weighted).unwrap();
            wins[usize::from(pick == [2; 32])] += 1;
        }
        assert!(wins[0] > 240, "{wins:?}");
        assert_eq!(select_successor(&[9; 32], &[7; 32], &[]), None);
    }

    #[test]
    fn a_delta_pays_under_half_and_the_fields_encode_unambiguously() {
        assert!(delta_pays(49, 100));
        assert!(!delta_pays(50, 100));
        let none = ReferenceFields::default();
        assert!(none.is_default());
        assert_eq!(none.encode(), vec![0]);
        let full = ReferenceFields {
            base: Some([4; 32]),
            sketch: Some(Sketch([5; 24])),
            no_base: true,
            map: None,
            name: None,
        };
        assert_eq!(full.encode().len(), 1 + 32 + 24);
        assert_eq!(full.encode()[0], 7);
        let map = ReferenceFields {
            map: Some(MapRef {
                bases_root: map_bases_root(&[[1; 32], [2; 32]]),
                base_count: 2,
            }),
            ..ReferenceFields::default()
        };
        assert_eq!(map.encode().len(), 1 + 32 + 2);
        assert_eq!(map.encode()[0], 8);
        let named = ReferenceFields {
            name: Some([6; 8]),
            ..ReferenceFields::default()
        };
        assert_eq!(named.encode(), [vec![16u8], vec![6; 8]].concat());
        assert_ne!(
            map_bases_root(&[[1; 32], [2; 32]]),
            map_bases_root(&[[2; 32], [1; 32]]),
            "the root binds the order"
        );
    }

    #[test]
    fn the_worker_hands_over_every_twenty_blocks() {
        let holders = [[1u8; 32], [2; 32], [3; 32]];
        let first = retire_worker(&[8; 32], &holders, 0).unwrap();
        assert_eq!(retire_worker(&[8; 32], &holders, 19), Some(first));
        let next = retire_worker(&[8; 32], &holders, 20).unwrap();
        assert_ne!(first, next);
        assert_eq!(retire_worker(&[8; 32], &[], 0), None);
    }
}
