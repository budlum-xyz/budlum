//! Custody proofs: the sub-block tree, the audit draw and proof checking.
//!
//! * A symbol is cut into 64-byte sub-blocks; the last one is zero-padded.
//! * Symbol leaf: the Merkle root over the sub-blocks (tag
//!   `BDLM_BUD_SYMBOL_V1`).
//! * Segment root: the Merkle root over the symbol leaves of the whole
//!   committed space of a segment, ESI `0..E_max`, in ESI order (tag
//!   `BDLM_BUD_SYMBOLS_V1`). Repairs take fresh symbols from the same space,
//!   so they need no new root.
//! * Segments root: the Merkle root over the segment roots (tag
//!   `BDLM_BUD_SEGMENTS_V1`). The object record holds only this one value;
//!   a holder receives its segment roots and their paths with its share.
//!
//! Each epoch the audit seed picks at most one audit per (object, holder),
//! with a per-class probability in parts per million. An audit names a
//! segment the holder holds, one symbol of its share there and one sub-block
//! of it. The holder answers with the sub-block bytes and three Merkle paths:
//! sub-block to symbol, symbol to segment root, segment root to the record's
//! segments root. The draw uses no floating point and no wall clock.
//!
//! The Merkle trees here hash an odd node up unchanged and bind the leaf count
//! into the root, the same rule as the object commitment.

use crate::hash::hash_fields_bytes;

/// Sub-block size in bytes.
pub const SUB_BLOCK: usize = 64;
/// Symbol leaf tag.
const SYMBOL_TAG: &[u8] = b"BDLM_BUD_SYMBOL_V1";
/// Symbol root tag.
const SYMBOLS_TAG: &[u8] = b"BDLM_BUD_SYMBOLS_V1";
/// Segments tree tag.
const SEGMENTS_TAG: &[u8] = b"BDLM_BUD_SEGMENTS_V1";
/// Audit draw tag.
const AUDIT_TAG: &[u8] = b"BDLM_BUD_AUDIT_V1";

/// Parts per million.
pub const PPM: u32 = 1_000_000;

/// The longest Merkle path a proof may carry (2^32 leaves).
const MAX_PATH: usize = 32;

fn leaf_hash(tag: &[u8], index: u64, bytes: &[u8]) -> [u8; 32] {
    hash_fields_bytes(&[tag, &[0x00], &index.to_le_bytes(), bytes])
}

fn node_hash(tag: &[u8], left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    count_space_hash(tag);
    hash_fields_bytes(&[tag, &[0x01], left, right])
}

#[cfg(test)]
thread_local! {
    /// Segment-tree node hashes this thread made.
    static SPACE_HASHES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Count a segment-tree node hash, so a test can tell a tree built once
/// from one built again for every proof.
#[cfg(test)]
fn count_space_hash(tag: &[u8]) {
    if tag == SYMBOLS_TAG {
        SPACE_HASHES.with(|count| count.set(count.get().saturating_add(1)));
    }
}

/// Outside tests nothing is counted.
#[cfg(not(test))]
const fn count_space_hash(_tag: &[u8]) {}

/// Segment-tree node hashes this thread has made so far.
#[cfg(test)]
pub(crate) fn space_hashes() -> u64 {
    SPACE_HASHES.with(std::cell::Cell::get)
}

fn root_hash(tag: &[u8], count: u64, root: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[tag, &[0x02], &count.to_le_bytes(), root])
}

/// One step of a Merkle path: the sibling, or `None` where the node had no
/// sibling and moved up unchanged.
pub type PathStep = Option<[u8; 32]>;

fn level_above(tag: &[u8], level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [l, r] => node_hash(tag, l, r),
            [one] => *one,
            _ => [0u8; 32],
        })
        .collect()
}

/// Merkle root and the path of every leaf would be costly; this builds the
/// root and, when asked, the path of one leaf.
fn merkle(tag: &[u8], leaves: Vec<[u8; 32]>, want: Option<usize>) -> ([u8; 32], Vec<PathStep>) {
    let count = leaves.len() as u64;
    let mut level = leaves;
    let mut pos = want;
    let mut path = Vec::new();
    while level.len() > 1 {
        if let Some(p) = pos {
            let sibling = if p.is_multiple_of(2) { p + 1 } else { p - 1 };
            path.push(level.get(sibling).copied());
            pos = Some(p / 2);
        }
        level = level_above(tag, &level);
    }
    let top = level.first().copied().unwrap_or([0u8; 32]);
    (root_hash(tag, count, &top), path)
}

/// Fold a path from a leaf hash up to the root.
fn fold(tag: &[u8], count: u64, index: u64, leaf: [u8; 32], path: &[PathStep]) -> Option<[u8; 32]> {
    if path.len() > MAX_PATH || index >= count {
        return None;
    }
    // Recompute the shape so a path cannot claim a sibling where the tree has
    // none, or skip one where it has one.
    let mut width = count;
    let mut pos = index;
    let mut acc = leaf;
    let mut steps = path.iter();
    while width > 1 {
        let has_sibling = pos % 2 == 1 || pos + 1 < width;
        let step = steps.next()?;
        match (has_sibling, step) {
            (true, Some(s)) => {
                acc = if pos.is_multiple_of(2) {
                    node_hash(tag, &acc, s)
                } else {
                    node_hash(tag, s, &acc)
                };
            }
            (false, None) => {}
            _ => return None,
        }
        pos /= 2;
        width = width.div_ceil(2);
    }
    if steps.next().is_some() {
        return None;
    }
    Some(root_hash(tag, count, &acc))
}

/// The sub-blocks of a symbol, the last one zero-padded.
fn sub_blocks(symbol: &[u8]) -> Vec<[u8; SUB_BLOCK]> {
    let mut out: Vec<[u8; SUB_BLOCK]> = symbol
        .chunks(SUB_BLOCK)
        .map(|c| {
            let mut b = [0u8; SUB_BLOCK];
            for (d, s) in b.iter_mut().zip(c) {
                *d = *s;
            }
            b
        })
        .collect();
    if out.is_empty() {
        out.push([0u8; SUB_BLOCK]);
    }
    out
}

/// The number of sub-blocks of a symbol of `symbol_size` bytes.
#[must_use]
pub const fn sub_block_count(symbol_size: usize) -> u64 {
    let n = symbol_size.div_ceil(SUB_BLOCK) as u64;
    if n == 0 {
        1
    } else {
        n
    }
}

fn sub_leaves(symbol: &[u8]) -> Vec<[u8; 32]> {
    sub_blocks(symbol)
        .iter()
        .enumerate()
        .map(|(i, b)| leaf_hash(SYMBOL_TAG, i as u64, b))
        .collect()
}

/// The leaf of one symbol: the root over its sub-blocks.
#[must_use]
pub fn symbol_leaf(symbol: &[u8]) -> [u8; 32] {
    merkle(SYMBOL_TAG, sub_leaves(symbol), None).0
}

/// The `(esi, leaf)` pairs of `symbols`, in their order, hashed over the
/// machine's cores: the pairs, and so the root, are those of a serial pass.
#[must_use]
pub fn symbol_leaves(symbols: &[super::fountain::Symbol]) -> Vec<(u32, [u8; 32])> {
    let leaf = |s: &super::fountain::Symbol| (s.esi, symbol_leaf(&s.data));
    #[cfg(not(target_family = "wasm"))]
    {
        use rayon::prelude::*;
        symbols.par_iter().map(leaf).collect()
    }
    // A page has one core for a module.
    #[cfg(target_family = "wasm")]
    symbols.iter().map(leaf).collect()
}

fn symbol_root_leaves(leaves: &[(u32, [u8; 32])]) -> Vec<[u8; 32]> {
    leaves
        .iter()
        .map(|(esi, leaf)| leaf_hash(SYMBOLS_TAG, u64::from(*esi), leaf))
        .collect()
}

/// The tree over the symbols of one segment, for whoever proves more than
/// one of them: every level is hashed once.
pub struct SymbolTree {
    esis: Vec<u32>,
    /// The levels, the leaves first.
    levels: Vec<Vec<[u8; 32]>>,
    root: [u8; 32],
}

impl SymbolTree {
    /// The tree over `(esi, symbol_leaf)` pairs in ESI order.
    #[must_use]
    pub fn new(placed: &[(u32, [u8; 32])]) -> Self {
        let mut levels = vec![symbol_root_leaves(placed)];
        while let Some(level) = levels.last().filter(|l| l.len() > 1) {
            levels.push(level_above(SYMBOLS_TAG, level));
        }
        let top = levels.last().and_then(|l| l.first()).copied();
        Self {
            esis: placed.iter().map(|(esi, _)| *esi).collect(),
            levels,
            root: root_hash(SYMBOLS_TAG, placed.len() as u64, &top.unwrap_or([0; 32])),
        }
    }

    /// The symbol root: [`symbol_root`] of the same leaves.
    #[must_use]
    pub const fn root(&self) -> [u8; 32] {
        self.root
    }

    /// Where the symbol `esi` stands.
    #[must_use]
    pub fn position(&self, esi: u32) -> Option<usize> {
        self.esis.binary_search(&esi).ok()
    }

    /// As [`prove`], of the symbol at `position`.
    #[must_use]
    pub fn prove(
        &self,
        segment: u64,
        position: usize,
        symbol: &[u8],
        sub_block: usize,
    ) -> Option<CustodyProof> {
        let esi = *self.esis.get(position)?;
        let blocks = sub_blocks(symbol);
        let bytes = *blocks.get(sub_block)?;
        let (_, symbol_path) = merkle(SYMBOL_TAG, sub_leaves(symbol), Some(sub_block));
        let mut at = position;
        let mut root_path = Vec::new();
        for level in self.levels.iter().filter(|l| l.len() > 1) {
            root_path.push(level.get(at ^ 1).copied());
            at /= 2;
        }
        Some(CustodyProof {
            segment,
            esi,
            position: position as u64,
            sub_block: sub_block as u64,
            bytes,
            symbol_path,
            root_path,
            segment_root: self.root,
            segment_path: Vec::new(),
        })
    }
}

/// The symbol root over `(esi, symbol_leaf)` pairs in ESI order.
#[must_use]
pub fn symbol_root(leaves: &[(u32, [u8; 32])]) -> [u8; 32] {
    merkle(SYMBOLS_TAG, symbol_root_leaves(leaves), None).0
}

/// Serde for a 64-byte sub-block (serde derives arrays only up to 32).
mod sub_block_serde {
    use super::SUB_BLOCK;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8; SUB_BLOCK], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(b)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; SUB_BLOCK], D::Error> {
        struct SubBlockVisitor;

        impl<'de> serde::de::Visitor<'de> for SubBlockVisitor {
            type Value = [u8; SUB_BLOCK];

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "exactly {SUB_BLOCK} bytes")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::custom("a sub-block is 64 bytes"))
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                self.visit_bytes(&v)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                if let Some(hint) = seq.size_hint() {
                    if hint != SUB_BLOCK {
                        return Err(serde::de::Error::custom("a sub-block is 64 bytes"));
                    }
                }
                let mut out = [0u8; SUB_BLOCK];
                for slot in &mut out {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::custom("a sub-block is 64 bytes"))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::custom("a sub-block is 64 bytes"));
                }
                Ok(out)
            }
        }

        d.deserialize_bytes(SubBlockVisitor)
    }
}

/// One custody proof: a sub-block of a symbol and its three paths.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CustodyProof {
    /// Segment index.
    pub segment: u64,
    /// The symbol's ESI.
    pub esi: u32,
    /// Position of the symbol under its root (the ESI minus the root's first
    /// ESI).
    pub position: u64,
    /// The sub-block index inside the symbol.
    pub sub_block: u64,
    /// The sub-block bytes.
    #[serde(with = "sub_block_serde")]
    pub bytes: [u8; SUB_BLOCK],
    /// Path from the sub-block to the symbol leaf.
    pub symbol_path: Vec<PathStep>,
    /// Path from the symbol leaf to the segment root.
    pub root_path: Vec<PathStep>,
    /// The segment root the symbol is under.
    pub segment_root: [u8; 32],
    /// Path from the segment root to the record's segments root. Empty when
    /// the symbol is under a space the chain opened later and stores itself.
    pub segment_path: Vec<PathStep>,
}

/// Build the proof a holder sends. `placed` is every `(esi, symbol_leaf)` of
/// the root in ESI order; `position` is the audited symbol in it. The
/// segment path is left empty: [`CustodyProof::with_segment_path`] adds it.
///
/// This builds the whole segment tree for one proof. A caller that proves
/// many symbols of one space builds a [`SymbolTree`] once instead.
#[must_use]
pub fn prove(
    segment: u64,
    placed: &[(u32, [u8; 32])],
    position: usize,
    symbol: &[u8],
    sub_block: usize,
) -> Option<CustodyProof> {
    SymbolTree::new(placed).prove(segment, position, symbol, sub_block)
}

impl CustodyProof {
    /// The proof with the path from its segment root to the segments root.
    #[must_use]
    pub fn with_segment_path(mut self, path: Vec<PathStep>) -> Self {
        self.segment_path = path;
        self
    }
}

/// The proof of sub-block `sub_block` of a symbol a holder stores, from the
/// symbol bytes and the proof it was delivered with (the sub-block 0 proof
/// carrying the symbol's root path and segment path). The sub-block path is
/// recomputed from the symbol; the paths above the symbol leaf are the
/// stored ones, so no leaf of the segment space is needed. `None` when the
/// stored proof is not this symbol's or the sub-block is past its end.
#[must_use]
pub fn prove_stored(symbol: &[u8], stored: &CustodyProof, sub_block: u64) -> Option<CustodyProof> {
    let blocks = sub_blocks(symbol);
    let stored_at = usize::try_from(stored.sub_block).ok()?;
    if blocks.get(stored_at)? != &stored.bytes {
        return None;
    }
    let at = usize::try_from(sub_block).ok()?;
    let bytes = *blocks.get(at)?;
    let (_, symbol_path) = merkle(SYMBOL_TAG, sub_leaves(symbol), Some(at));
    Some(CustodyProof {
        segment: stored.segment,
        esi: stored.esi,
        position: stored.position,
        sub_block,
        bytes,
        symbol_path,
        root_path: stored.root_path.clone(),
        segment_root: stored.segment_root,
        segment_path: stored.segment_path.clone(),
    })
}

/// Build a Merkle inclusion path from a symbol leaf at `position`
/// up to the segment root (`SYMBOLS_TAG`) over `placed`.
#[must_use]
pub fn prove_symbol_root_path(
    placed: &[(u32, [u8; 32])],
    position: usize,
) -> Option<Vec<PathStep>> {
    if position >= placed.len() {
        return None;
    }
    Some(merkle(SYMBOLS_TAG, symbol_root_leaves(placed), Some(position)).1)
}

/// Verify that `(esi, sym_leaf)` at `position` under a `symbol_count`-leaf
/// `SYMBOLS_TAG` tree folds to `expected_root`.
#[must_use]
pub fn verify_symbol_root_path(
    expected_root: [u8; 32],
    symbol_count: u64,
    position: u64,
    esi: u32,
    sym_leaf: [u8; 32],
    path: &[PathStep],
) -> bool {
    let entry = leaf_hash(SYMBOLS_TAG, u64::from(esi), &sym_leaf);
    fold(SYMBOLS_TAG, symbol_count, position, entry, path).is_some_and(|root| {
        bool::from(subtle::ConstantTimeEq::ct_eq(
            root.as_slice(),
            expected_root.as_slice(),
        ))
    })
}

fn segment_leaves(roots: &[[u8; 32]]) -> Vec<[u8; 32]> {
    roots
        .iter()
        .enumerate()
        .map(|(i, r)| leaf_hash(SEGMENTS_TAG, i as u64, r))
        .collect()
}

/// The segments root over every segment root of an object, in segment order:
/// the one value the object record holds.
#[must_use]
pub fn segments_root(roots: &[[u8; 32]]) -> [u8; 32] {
    merkle(SEGMENTS_TAG, segment_leaves(roots), None).0
}

/// The path from segment root `index` to the segments root.
#[must_use]
pub fn prove_segment_root(roots: &[[u8; 32]], index: usize) -> Option<Vec<PathStep>> {
    if index >= roots.len() {
        return None;
    }
    Some(merkle(SEGMENTS_TAG, segment_leaves(roots), Some(index)).1)
}

/// A segment root somebody proved, with its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenRoot {
    /// The segment.
    pub segment: u64,
    /// Its root.
    pub root: [u8; 32],
    /// The path to the segments root.
    pub path: Vec<PathStep>,
}

/// The segment whose path alone gives the path of `index` in an object of
/// `count` segments: its sibling, or, for a last segment with none, a
/// segment of the first subtree it is joined with. `None` for an object of
/// one segment, whose path is empty.
#[must_use]
pub fn path_neighbour(count: u64, index: u64) -> Option<u64> {
    let (mut width, mut at, mut level) = (count, index, 0u32);
    while width > 1 {
        let sibling = at ^ 1;
        if sibling < width {
            return Some(sibling << level);
        }
        at /= 2;
        width = width.div_ceil(2);
        level += 1;
    }
    None
}

/// The path of segment `index`, put together from what other segments prove:
/// a segment that lost every holder has nobody left to show its own.
/// `proven` are roots with their paths; `made` are roots computed from
/// recovered bytes. `None` when some sibling is under none of them. The
/// answer is checked by [`verify_segment_root`] like any other path.
#[must_use]
pub fn path_from_others(
    count: u64,
    index: u64,
    proven: &[ProvenRoot],
    made: &[(u64, [u8; 32])],
) -> Option<Vec<PathStep>> {
    if index >= count {
        return None;
    }
    let mut path = Vec::new();
    let (mut width, mut at, mut level) = (count, index, 0u32);
    while width > 1 {
        let sibling = at ^ 1;
        path.push(if sibling < width {
            Some(node_from_others(count, (level, sibling), proven, made)?)
        } else {
            None
        });
        at /= 2;
        width = width.div_ceil(2);
        level += 1;
    }
    Some(path)
}

/// The node `at` of level `level` in the tree over segment roots.
fn node_from_others(
    count: u64,
    (level, at): (u32, u64),
    proven: &[ProvenRoot],
    made: &[(u64, [u8; 32])],
) -> Option<[u8; 32]> {
    let steps = usize::try_from(level).ok()?;
    for p in proven {
        // A segment on the other side of the pair shows the node as is; one
        // under it folds up to it.
        if p.segment >> level == at ^ 1 {
            if let Some(Some(node)) = p.path.get(steps) {
                return Some(*node);
            }
        }
        if p.segment >> level == at && p.path.len() >= steps {
            let mut node = leaf_hash(SEGMENTS_TAG, p.segment, &p.root);
            for (up, step) in p.path.iter().take(steps).enumerate() {
                if let Some(other) = step {
                    node = if (p.segment >> up).is_multiple_of(2) {
                        node_hash(SEGMENTS_TAG, &node, other)
                    } else {
                        node_hash(SEGMENTS_TAG, other, &node)
                    };
                }
            }
            return Some(node);
        }
    }
    if level == 0 {
        return made
            .iter()
            .find(|(segment, _)| *segment == at)
            .map(|(_, root)| leaf_hash(SEGMENTS_TAG, at, root));
    }
    // Nothing proven is under the node: it is joined from recovered roots,
    // which are few, so a subtree with none of them is not walked.
    if !made.iter().any(|(segment, _)| segment >> level == at) {
        return None;
    }
    let below = level - 1;
    let left = node_from_others(count, (below, at * 2), proven, made)?;
    let width = count.div_ceil(1u64.checked_shl(below)?);
    if at * 2 + 1 >= width {
        return Some(left);
    }
    let right = node_from_others(count, (below, at * 2 + 1), proven, made)?;
    Some(node_hash(SEGMENTS_TAG, &left, &right))
}

/// Whether `segment_root` is segment `index` of an object of `count`
/// segments whose record holds `expected`.
#[must_use]
pub fn verify_segment_root(
    expected: &[u8; 32],
    count: u64,
    index: u64,
    segment_root: &[u8; 32],
    path: &[PathStep],
) -> bool {
    let entry = leaf_hash(SEGMENTS_TAG, index, segment_root);
    fold(SEGMENTS_TAG, count, index, entry, path).is_some_and(|root| {
        bool::from(subtle::ConstantTimeEq::ct_eq(
            root.as_slice(),
            expected.as_slice(),
        ))
    })
}

/// Why a proof failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    /// The proof answers another audit.
    WrongChallenge,
    /// A path does not lead to the root.
    BadPath,
}

/// What block execution knows when it checks a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofContext {
    /// The root the symbol must be under: a segment root already checked
    /// against the segments root, or a space root the chain stores.
    pub symbol_root: [u8; 32],
    /// Number of symbols under the root.
    pub symbol_count: u64,
    /// Sub-blocks per symbol.
    pub sub_blocks: u64,
}

impl CustodyProof {
    /// Check the proof against the audit and the root it must be under.
    ///
    /// # Errors
    ///
    /// [`ProofError::WrongChallenge`] when it answers another audit,
    /// [`ProofError::BadPath`] when it does not hash to the root.
    pub fn verify(&self, audit: &Audit, ctx: &ProofContext) -> Result<(), ProofError> {
        if self.segment != audit.segment
            || self.position != audit.position
            || self.sub_block != audit.sub_block
        {
            return Err(ProofError::WrongChallenge);
        }
        self.verify_symbol(ctx)
    }

    /// Check only that the sub-block is part of a symbol under `ctx`'s root.
    ///
    /// # Errors
    ///
    /// [`ProofError::BadPath`] when it does not hash to the root.
    fn verify_symbol(&self, ctx: &ProofContext) -> Result<(), ProofError> {
        let leaf = leaf_hash(SYMBOL_TAG, self.sub_block, &self.bytes);
        let symbol = fold(
            SYMBOL_TAG,
            ctx.sub_blocks,
            self.sub_block,
            leaf,
            &self.symbol_path,
        )
        .ok_or(ProofError::BadPath)?;
        let entry = leaf_hash(SYMBOLS_TAG, u64::from(self.esi), &symbol);
        let root = fold(
            SYMBOLS_TAG,
            ctx.symbol_count,
            self.position,
            entry,
            &self.root_path,
        )
        .ok_or(ProofError::BadPath)?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            root.as_slice(),
            ctx.symbol_root.as_slice(),
        )) {
            return Err(ProofError::BadPath);
        }
        Ok(())
    }
}

/// One audit: a symbol of a share and a sub-block of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Audit {
    /// Segment index.
    pub segment: u64,
    /// Position of the audited symbol under its root.
    pub position: u64,
    /// Sub-block index.
    pub sub_block: u64,
}

/// A custody share as the audit draw sees it: the positions it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareRef {
    /// Segment index.
    pub segment: u64,
    /// The holder.
    pub holder: [u8; 32],
    /// First position under the root.
    pub first_position: u64,
    /// Number of symbols held.
    pub symbols: u64,
}

fn draw_u64(fields: &[&[u8]]) -> u64 {
    let h = hash_fields_bytes(fields);
    let mut b = [0u8; 8];
    b.copy_from_slice(h.get(..8).unwrap_or(&[0u8; 8]));
    u64::from_le_bytes(b)
}

/// The draws of one (object, holder) audit this epoch, if the holder is
/// drawn: which segment to try first, which symbol of the share and which
/// sub-block.
///
/// Convenience: the answer of `holder_draw`, which `src/bud/registry.rs` calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HolderDraw {
    /// Picks the segment: `segment_pick % segments` is tried first.
    pub segment_pick: u64,
    /// Picks the symbol inside the share.
    pub position_pick: u64,
    /// Picks the sub-block.
    pub sub_block_pick: u64,
}

impl HolderDraw {
    /// The audit of `share` these draws name.
    #[must_use]
    pub const fn audit(&self, share: &ShareRef, sub_blocks: u64) -> Option<Audit> {
        if share.symbols == 0 || sub_blocks == 0 {
            return None;
        }
        Some(Audit {
            segment: share.segment,
            position: share.first_position + self.position_pick % share.symbols,
            sub_block: self.sub_block_pick % sub_blocks,
        })
    }
}

/// Whether `holder` of `object` is audited this epoch: one draw per
/// (object, holder), against the class probability in ppm.
#[must_use]
pub fn holder_draw(
    seed: &[u8; 32],
    object: &[u8; 32],
    holder: &[u8; 32],
    probability_ppm: u32,
) -> Option<HolderDraw> {
    let pick = |what: u8| draw_u64(&[AUDIT_TAG, seed, object, holder, &[what]]);
    if pick(0) % u64::from(PPM) >= u64::from(probability_ppm.min(PPM)) {
        return None;
    }
    Some(HolderDraw {
        segment_pick: pick(1),
        position_pick: pick(2),
        sub_block_pick: pick(3),
    })
}

/// How many symbols a reclaim must prove, spread over the holder's shares.
const RECLAIM_CHALLENGES: usize = 16;

/// The challenges a holder answers to take a lost share back: for each of
/// `RECLAIM_CHALLENGES` draws, one share (by index into `shares`), one
/// symbol of it and one sub-block. The seed is the epoch seed, so the holder
/// cannot know them before the epoch opens, and answering them all needs the
/// whole share at hand.
#[must_use]
pub fn reclaim_challenges(
    seed: &[u8; 32],
    object: &[u8; 32],
    holder: &[u8; 32],
    shares: &[ShareRef],
    sub_blocks: u64,
) -> Vec<Audit> {
    if shares.is_empty() || sub_blocks == 0 {
        return Vec::new();
    }
    (0..RECLAIM_CHALLENGES as u64)
        .filter_map(|i| {
            let pick = |what: u8| {
                draw_u64(&[
                    b"BDLM_BUD_RECLAIM_V1",
                    seed,
                    object,
                    holder,
                    &i.to_le_bytes(),
                    &[what],
                ])
            };
            let share = shares.get(usize::try_from(pick(0) % shares.len() as u64).ok()?)?;
            if share.symbols == 0 {
                return None;
            }
            Some(Audit {
                segment: share.segment,
                position: share.first_position + pick(1) % share.symbols,
                sub_block: pick(2) % sub_blocks,
            })
        })
        .collect()
}

/// The testnet audit probability of a Full holder, in ppm.
pub const FULL_AUDIT_PPM: u32 = 20_000;
/// The testnet audit probability of a Mobile holder, in ppm.
pub const MOBILE_AUDIT_PPM: u32 = 10_000;

/// Client custody-share read timeout before immediate failover to the next
/// share holder (Instant Duty Handover).
pub const CUSTODY_READ_TIMEOUT_MS: u64 = 2_000;

#[cfg(test)]
mod tests {
    use super::*;

    /// The tree kept whole proves each symbol exactly as the tree built for
    /// that one proof did: the same root, root path and sub-block path, at
    /// every position of spaces with odd and even levels.
    #[test]
    fn a_space_tree_proves_each_symbol_as_a_tree_built_for_it_alone() {
        for n in [1u32, 2, 3, 5, 8, 9, 33, 100] {
            let syms = symbols(n, 150);
            let placed: Vec<(u32, [u8; 32])> =
                syms.iter().map(|(esi, d)| (*esi, symbol_leaf(d))).collect();
            let tree = SymbolTree::new(&placed);
            assert_eq!(tree.root(), symbol_root(&placed), "{n} symbols");
            for (pos, (esi, data)) in syms.iter().enumerate() {
                let (root, root_path) = merkle(SYMBOLS_TAG, symbol_root_leaves(&placed), Some(pos));
                for sub_block in [0usize, 2] {
                    let (_, symbol_path) = merkle(SYMBOL_TAG, sub_leaves(data), Some(sub_block));
                    let proof = tree
                        .prove(7, pos, data, sub_block)
                        .expect("a placed symbol proves");
                    assert_eq!(proof.esi, *esi);
                    assert_eq!(proof.position, pos as u64);
                    assert_eq!(proof.segment_root, root, "{n} symbols, position {pos}");
                    assert_eq!(proof.root_path, root_path, "{n} symbols, position {pos}");
                    assert_eq!(proof.symbol_path, symbol_path);
                    assert_eq!(proof.bytes, sub_blocks(data)[sub_block]);
                }
            }
            assert!(tree.prove(7, syms.len(), &syms[0].1, 0).is_none());
            assert!(tree.prove(7, 0, &syms[0].1, 3).is_none());
        }
    }

    /// A delivery proves every symbol of a segment. Built again for each
    /// proof, the segment tree cost `n - 1` node hashes per symbol, `n^2`
    /// for the segment: a 4 GiB upload spent about a minute of CPU per
    /// segment there and did not finish in the nightly job's five hours.
    /// Kept whole, the segment is hashed once.
    #[test]
    fn proving_every_symbol_of_a_space_hashes_the_space_once() {
        let n = 512u32;
        let syms = symbols(n, 64);
        let placed: Vec<(u32, [u8; 32])> =
            syms.iter().map(|(esi, d)| (*esi, symbol_leaf(d))).collect();
        let before = space_hashes();
        let tree = SymbolTree::new(&placed);
        for (pos, (_, data)) in syms.iter().enumerate() {
            assert!(tree.prove(0, pos, data, 0).is_some());
        }
        let spent = space_hashes() - before;
        assert!(
            spent < u64::from(n),
            "proving {n} symbols made {spent} segment-tree hashes; one tree takes {}",
            n - 1
        );
    }

    fn symbols(n: u32, size: usize) -> Vec<(u32, Vec<u8>)> {
        (0..n)
            .map(|esi| {
                (
                    esi * 3 + 1,
                    (0..size).map(|i| (i as u32 ^ esi) as u8).collect(),
                )
            })
            .collect()
    }

    type Setup = (Vec<(u32, Vec<u8>)>, Vec<(u32, [u8; 32])>, ProofContext);

    fn setup(n: u32, size: usize) -> Setup {
        let syms = symbols(n, size);
        let leaves: Vec<(u32, [u8; 32])> = syms.iter().map(|(e, s)| (*e, symbol_leaf(s))).collect();
        let ctx = ProofContext {
            symbol_root: symbol_root(&leaves),
            symbol_count: u64::from(n),
            sub_blocks: sub_block_count(size),
        };
        (syms, leaves, ctx)
    }

    #[test]
    fn every_position_and_sub_block_proves() {
        // 7 symbols (odd tree) of 2911 bytes (46 sub-blocks, last padded).
        let (syms, leaves, ctx) = setup(7, 2911);
        assert_eq!(ctx.sub_blocks, 46);
        for (pos, (_, symbol)) in syms.iter().enumerate() {
            for sb in [0usize, 1, 44, 45] {
                let proof = prove(3, &leaves, pos, symbol, sb).unwrap();
                let audit = Audit {
                    segment: 3,
                    position: pos as u64,
                    sub_block: sb as u64,
                };
                assert_eq!(proof.verify(&audit, &ctx), Ok(()), "pos {pos} sb {sb}");
            }
        }
    }

    #[test]
    fn a_stored_symbol_answers_an_audit_of_any_sub_block() {
        // The holder keeps each symbol with its delivered sub-block 0 proof
        // and nothing else of the segment space.
        let (syms, leaves, ctx) = setup(9, 2911);
        for (pos, (_, symbol)) in syms.iter().enumerate() {
            let stored = prove(2, &leaves, pos, symbol, 0).unwrap();
            for sb in 0..ctx.sub_blocks {
                let audit = Audit {
                    segment: 2,
                    position: pos as u64,
                    sub_block: sb,
                };
                let proof = prove_stored(symbol, &stored, sb).unwrap();
                assert_eq!(proof.verify(&audit, &ctx), Ok(()), "pos {pos} sb {sb}");
            }
            assert!(prove_stored(symbol, &stored, ctx.sub_blocks).is_none());
        }
        // A stored proof of another symbol is refused, not misapplied.
        let stored = prove(2, &leaves, 0, &syms[0].1, 0).unwrap();
        assert!(prove_stored(&syms[1].1, &stored, 3).is_none());
        // A segment path carried with the stored proof is carried over.
        let with_path = stored.with_segment_path(vec![Some([7; 32])]);
        assert_eq!(
            prove_stored(&syms[0].1, &with_path, 5)
                .unwrap()
                .segment_path,
            vec![Some([7; 32])]
        );
    }

    #[test]
    fn a_wrong_byte_or_path_fails() {
        let (syms, leaves, ctx) = setup(5, 300);
        let audit = Audit {
            segment: 0,
            position: 2,
            sub_block: 1,
        };
        let good = prove(0, &leaves, 2, &syms[2].1, 1).unwrap();

        let mut p = good.clone();
        p.bytes[0] ^= 1;
        assert_eq!(p.verify(&audit, &ctx), Err(ProofError::BadPath));

        let mut p = good.clone();
        p.esi += 1;
        assert_eq!(p.verify(&audit, &ctx), Err(ProofError::BadPath));

        let mut p = good.clone();
        p.root_path.pop();
        assert_eq!(p.verify(&audit, &ctx), Err(ProofError::BadPath));

        let mut p = good.clone();
        p.root_path.push(None);
        assert_eq!(p.verify(&audit, &ctx), Err(ProofError::BadPath));

        let other = Audit {
            segment: 0,
            position: 3,
            sub_block: 1,
        };
        assert_eq!(good.verify(&other, &ctx), Err(ProofError::WrongChallenge));

        // The bytes of another symbol at the same position do not prove.
        let forged = prove(0, &leaves, 2, &syms[3].1, 1).unwrap();
        assert_eq!(forged.verify(&audit, &ctx), Err(ProofError::BadPath));
    }

    #[test]
    fn a_proof_is_about_640_bytes() {
        let (syms, leaves, ctx) = setup(4096, 64);
        let p = prove(0, &leaves, 1234, &syms[1234].1, 0).unwrap();
        let _ = ctx;
        let size = 8 + 4 + 8 + 8 + SUB_BLOCK + 33 * (p.symbol_path.len() + p.root_path.len());
        assert!(size < 700, "{size}");
    }

    #[test]
    fn the_audit_draw_is_deterministic_and_near_its_rate() {
        // The draw the registry makes: one per (object, holder), keyed by the
        // live object key, then the audit of the share it names.
        let audit_for = |seed: &[u8; 32], share: &ShareRef, ppm: u32, sub_blocks: u64| {
            holder_draw(seed, &[7u8; 32], &share.holder, ppm)?.audit(share, sub_blocks)
        };
        let seed = [9u8; 32];
        let mut hits = 0u32;
        for i in 0..20_000u64 {
            let mut holder = [0u8; 32];
            holder[..8].copy_from_slice(&i.to_le_bytes());
            let share = ShareRef {
                segment: i % 17,
                holder,
                first_position: 10,
                symbols: 5,
            };
            let a = audit_for(&seed, &share, FULL_AUDIT_PPM, 46);
            assert_eq!(a, audit_for(&seed, &share, FULL_AUDIT_PPM, 46));
            if let Some(a) = a {
                hits += 1;
                assert!((10..15).contains(&a.position));
                assert!(a.sub_block < 46);
            }
        }
        // 2 % of 20 000 = 400.
        assert!((300..500).contains(&hits), "{hits}");
        let share = ShareRef {
            segment: 0,
            holder: [1; 32],
            first_position: 0,
            symbols: 1,
        };
        assert_eq!(audit_for(&seed, &share, 0, 46), None);
        assert!(audit_for(&seed, &share, PPM, 46).is_some());
        assert_eq!(
            audit_for(
                &seed,
                &ShareRef {
                    symbols: 0,
                    ..share
                },
                PPM,
                46
            ),
            None
        );
    }

    #[test]
    fn custody_proof_sub_block_deserializer_refuses_oversized_length_without_allocating() {
        // Forged bincode CustodyProof: segment(8) + esi(4) + position(8) + sub_block(8)
        // + forged byte-slice length u64::MAX (8). Must reject immediately via size check.
        let mut forged = Vec::with_capacity(40);
        forged.extend_from_slice(&0u64.to_le_bytes());
        forged.extend_from_slice(&0u32.to_le_bytes());
        forged.extend_from_slice(&0u64.to_le_bytes());
        forged.extend_from_slice(&0u64.to_le_bytes());
        forged.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(bincode::deserialize::<CustodyProof>(&forged).is_err());

        // Short sub-block (63 bytes) is rejected cleanly as well.
        let mut short = Vec::with_capacity(120);
        short.extend_from_slice(&0u64.to_le_bytes());
        short.extend_from_slice(&0u32.to_le_bytes());
        short.extend_from_slice(&0u64.to_le_bytes());
        short.extend_from_slice(&0u64.to_le_bytes());
        short.extend_from_slice(&63u64.to_le_bytes());
        short.extend_from_slice(&[0xAA; 63]);
        short.extend_from_slice(&0u64.to_le_bytes());
        short.extend_from_slice(&0u64.to_le_bytes());
        assert!(bincode::deserialize::<CustodyProof>(&short).is_err());
    }

    #[test]
    fn segment_roots_prove_against_the_one_record_root() {
        let roots: Vec<[u8; 32]> = (0..7u8).map(|i| [i + 1; 32]).collect();
        let top = segments_root(&roots);
        for (i, r) in roots.iter().enumerate() {
            let path = prove_segment_root(&roots, i).unwrap();
            assert!(verify_segment_root(&top, 7, i as u64, r, &path));
            assert!(!verify_segment_root(&top, 7, i as u64, &[0xEE; 32], &path));
            assert!(!verify_segment_root(&top, 8, i as u64, r, &path));
        }
        assert!(prove_segment_root(&roots, 7).is_none());
        // A full proof chains sub-block, symbol and segment.
        let (syms, leaves, ctx) = setup(9, 100);
        let mut roots = roots;
        roots[3] = ctx.symbol_root;
        let p = prove(3, &leaves, 4, &syms[4].1, 1)
            .unwrap()
            .with_segment_path(prove_segment_root(&roots, 3).unwrap());
        assert_eq!(p.segment_root, ctx.symbol_root);
        assert!(verify_segment_root(
            &segments_root(&roots),
            7,
            3,
            &p.segment_root,
            &p.segment_path
        ));
        let audit = Audit {
            segment: 3,
            position: 4,
            sub_block: 1,
        };
        assert_eq!(p.verify(&audit, &ctx), Ok(()));
    }

    #[test]
    fn reclaim_challenges_cover_the_shares_and_follow_the_seed() {
        let shares: Vec<ShareRef> = (0..5u64)
            .map(|segment| ShareRef {
                segment,
                holder: [7; 32],
                first_position: 100,
                symbols: 50,
            })
            .collect();
        let a = reclaim_challenges(&[1; 32], &[2; 32], &[7; 32], &shares, 46);
        assert_eq!(a.len(), RECLAIM_CHALLENGES);
        assert_eq!(
            a,
            reclaim_challenges(&[1; 32], &[2; 32], &[7; 32], &shares, 46)
        );
        assert_ne!(
            a,
            reclaim_challenges(&[3; 32], &[2; 32], &[7; 32], &shares, 46)
        );
        assert!(a
            .iter()
            .all(|c| (100..150).contains(&c.position) && c.sub_block < 46));
        assert!(reclaim_challenges(&[1; 32], &[2; 32], &[7; 32], &[], 46).is_empty());
    }
}
