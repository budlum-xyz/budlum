//! Symbols with their proofs as holders serve them, and the checks a reader
//! makes before it uses one.

use super::custody::{
    sub_block_count, symbol_leaf, verify_symbol_root_path, CustodyProof, ProofContext, SymbolTree,
};
use super::fountain::verify::{self, VerifiedSymbol};
use super::fountain::Symbol;
use super::ids::ObjectKey;
use super::roots::{ObjectRoots, SymbolRoot};
use super::segment::SegmentHint;
use std::collections::BTreeSet;

/// Maximum symbols a peer may request in one `/budlum/bud/symbols/2` message.
pub const MAX_SYMBOLS_PER_REQUEST: u32 = 64;

/// Request message on `/budlum/bud/symbols/2`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SymbolRangeRequest {
    /// Target object commitment.
    pub object: ObjectKey,
    /// Segment index.
    pub segment: u64,
    /// First requested ESI.
    pub first_esi: u32,
    /// Number of symbols requested (`1..=64`).
    pub count: u32,
}

/// One symbol accompanied by its sub-block-0 custody proof anchoring it to `symbol_root`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VerifiedSymbolItem {
    /// Coded RFC 6330 symbol.
    pub symbol: Symbol,
    /// Merkle proof of sub-block 0 under the segment's symbol root.
    pub proof: CustodyProof,
    /// The segment's digest with its path to the object commitment, on the
    /// first item of a batch. It is checked before it is kept.
    #[serde(default)]
    pub hint: Option<SegmentHint>,
}

/// Response message on `/budlum/bud/symbols/2`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SymbolRangeResponse {
    /// Returned symbols and Merkle proofs.
    pub items: Vec<VerifiedSymbolItem>,
}

/// Protocol limit or verification failure on `/budlum/bud/{symbols,custody}/1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolProtocolError {
    /// `count == 0` or `count > MAX_SYMBOLS_PER_REQUEST` (64).
    InvalidSymbolCount,
    /// Peer exceeded `MAX_SYMBOL_REQUESTS_PER_SEC` (16 req/s) or
    /// `MAX_CUSTODY_PUSHES_PER_SEC` (64 pushes/s).
    RateLimited,
    /// Mobile validator is on metered cellular without available daily allowance.
    MeteredNetworkBlocked,
    /// Peer exceeded `MAX_CUSTODY_STREAMS_PER_PEER` (4) or per-share stream cap (1).
    TooManyCustodyStreams,
    /// Returned symbol failed Merkle proof verification against `symbol_root`.
    BadMerkleProof,
}

/// Build a verified `/budlum/bud/symbols/2` response for `req` from `placed_leaves`
/// (`(esi, symbol_leaf)` in root order) and the holder's local symbols, for
/// an object of one segment or a space opened later (no segment path).
///
/// # Errors
///
/// [`SymbolProtocolError::InvalidSymbolCount`] if `req.count` is outside `1..=64`.
#[cfg(any(test, feature = "testing"))]
pub fn build_symbol_range_response(
    req: &SymbolRangeRequest,
    placed_leaves: &[(u32, [u8; 32])],
    held_symbols: &[Symbol],
) -> Result<SymbolRangeResponse, SymbolProtocolError> {
    build_symbol_range_response_with_path(req, placed_leaves, &[], held_symbols)
}

/// Build a verified `/budlum/bud/symbols/2` response whose proofs carry the
/// segment root's `segment_path` to the record's segments root, so a reader
/// checks them against consensus without the per-segment root on chain.
///
/// Convenience: what a holder answers, for the readers' tests in
/// `src/tests/bud_custody_acceptance.rs`; an upload cuts its shares with
/// `Cutter`, which keeps the tree.
///
/// # Errors
///
/// [`SymbolProtocolError::InvalidSymbolCount`] if `req.count` is outside `1..=64`.
pub fn build_symbol_range_response_with_path(
    req: &SymbolRangeRequest,
    placed_leaves: &[(u32, [u8; 32])],
    segment_path: &[super::custody::PathStep],
    held_symbols: &[Symbol],
) -> Result<SymbolRangeResponse, SymbolProtocolError> {
    if req.count == 0 || req.count > MAX_SYMBOLS_PER_REQUEST {
        return Err(SymbolProtocolError::InvalidSymbolCount);
    }
    let tree = SymbolTree::new(placed_leaves);
    let last_esi = req.first_esi.saturating_add(req.count);
    let mut items = Vec::new();
    for sym in held_symbols {
        if sym.segment != req.segment || sym.esi < req.first_esi || sym.esi >= last_esi {
            continue;
        }
        if let Some(pos) = tree.position(sym.esi) {
            if let Some(proof) = tree.prove(req.segment, pos, &sym.data, 0) {
                items.push(VerifiedSymbolItem {
                    symbol: sym.clone(),
                    proof: proof.with_segment_path(segment_path.to_vec()),
                    hint: None,
                });
            }
        }
    }
    Ok(SymbolRangeResponse { items })
}

/// Verify every item in `resp` against the segment's on-chain `symbol_root`.
///
/// Authenticates the full symbol payload (`symbol_leaf(&item.symbol.data)` via
/// `verify_symbol_root_path`), exact `symbol_size` byte length, matching
/// `(segment, esi)` metadata, bounded item count, duplicate-ESI rejection, and
/// sub-block-0 custody proof consistency.
///
/// # Errors
///
/// [`SymbolProtocolError::InvalidSymbolCount`] if `resp.items` exceeds `MAX_SYMBOLS_PER_REQUEST`,
/// or [`SymbolProtocolError::BadMerkleProof`] if any item fails size, metadata,
/// sub-block 0, or full-symbol Merkle root verification.
pub fn verify_symbol_range_response(
    segment: u64,
    symbol_root: [u8; 32],
    symbol_count: u64,
    symbol_size: u16,
    resp: &SymbolRangeResponse,
) -> Result<(), SymbolProtocolError> {
    verify_items(segment, symbol_root, symbol_count, symbol_size, &resp.items)
}

fn verify_items(
    segment: u64,
    symbol_root: [u8; 32],
    symbol_count: u64,
    symbol_size: u16,
    items: &[VerifiedSymbolItem],
) -> Result<(), SymbolProtocolError> {
    if symbol_size == 0 {
        return Err(SymbolProtocolError::BadMerkleProof);
    }
    if usize::try_from(MAX_SYMBOLS_PER_REQUEST).is_ok_and(|max| items.len() > max) {
        return Err(SymbolProtocolError::InvalidSymbolCount);
    }
    let mut seen_esis = BTreeSet::new();
    for item in items {
        if !seen_esis.insert(item.symbol.esi) {
            return Err(SymbolProtocolError::BadMerkleProof);
        }
        check_proof(segment, symbol_root, symbol_count, symbol_size, item)?;
        if !verify_symbol_root_path(
            symbol_root,
            symbol_count,
            item.proof.position,
            item.proof.esi,
            symbol_leaf(&item.symbol.data),
            &item.proof.root_path,
        ) {
            return Err(SymbolProtocolError::BadMerkleProof);
        }
    }
    Ok(())
}

/// Everything about one item but the path of its whole symbol: its place,
/// its length, and its first sub-block, proven and equal to the symbol's.
fn check_proof(
    segment: u64,
    symbol_root: [u8; 32],
    symbol_count: u64,
    symbol_size: u16,
    item: &VerifiedSymbolItem,
) -> Result<(), SymbolProtocolError> {
    let expected_len = usize::from(symbol_size);
    if expected_len == 0
        || item.symbol.segment != segment
        || item.symbol.esi != item.proof.esi
        || item.symbol.data.len() != expected_len
    {
        return Err(SymbolProtocolError::BadMerkleProof);
    }
    let ctx = ProofContext {
        symbol_root,
        symbol_count,
        sub_blocks: sub_block_count(expected_len),
    };
    let audit = super::custody::Audit {
        segment,
        position: item.proof.position,
        sub_block: 0,
    };
    item.proof
        .verify(&audit, &ctx)
        .map_err(|_| SymbolProtocolError::BadMerkleProof)?;
    let prefix = ..expected_len.min(super::custody::SUB_BLOCK);
    match (item.symbol.data.get(prefix), item.proof.bytes.get(prefix)) {
        (Some(own), Some(proven)) if own == proven => Ok(()),
        _ => Err(SymbolProtocolError::BadMerkleProof),
    }
}

/// Verify one [`VerifiedSymbolItem`] of `segment` against an object's
/// consensus roots: the root covering its ESI resolves (the committed
/// segment root through its path to the segments root, or a later space),
/// its position matches, and the full symbol and its sub-block 0 prove
/// under that root. Returns the root.
///
/// # Errors
///
/// [`SymbolProtocolError::BadMerkleProof`] if any check fails.
pub fn verify_item(
    roots: &ObjectRoots,
    symbol_size: u16,
    segment: u64,
    item: &VerifiedSymbolItem,
) -> Result<SymbolRoot, SymbolProtocolError> {
    let sym_root = root_over(roots, segment, item)?;
    verify_items(
        segment,
        sym_root.root,
        u64::from(sym_root.count),
        symbol_size,
        std::slice::from_ref(item),
    )?;
    Ok(sym_root)
}

/// The root that covers an item's ESI, and the item standing where that root
/// has it.
fn root_over(
    roots: &ObjectRoots,
    segment: u64,
    item: &VerifiedSymbolItem,
) -> Result<SymbolRoot, SymbolProtocolError> {
    if item.symbol.segment != segment || item.proof.segment != segment {
        return Err(SymbolProtocolError::BadMerkleProof);
    }
    let sym_root = roots
        .resolve(
            segment,
            item.symbol.esi,
            &item.proof.segment_root,
            &item.proof.segment_path,
        )
        .ok_or(SymbolProtocolError::BadMerkleProof)?;
    let expected_pos = u64::from(item.symbol.esi - sym_root.first_esi);
    if item.proof.position != expected_pos {
        return Err(SymbolProtocolError::BadMerkleProof);
    }
    Ok(sym_root)
}

/// What [`verify_item`] checks, and the item's symbol as a [`VerifiedSymbol`] a decoder
/// takes: the symbol's leaf folds through the item's root path to the root
/// the object's roots resolve.
///
/// # Errors
///
/// [`SymbolProtocolError::BadMerkleProof`] if any check fails.
pub fn verify_item_symbol(
    roots: &ObjectRoots,
    symbol_size: u16,
    segment: u64,
    item: &VerifiedSymbolItem,
) -> Result<VerifiedSymbol, SymbolProtocolError> {
    let sym_root = root_over(roots, segment, item)?;
    let count = u64::from(sym_root.count);
    check_proof(segment, sym_root.root, count, symbol_size, item)?;
    verify::verify_proven(
        item.symbol.clone(),
        &sym_root.root,
        count,
        item.proof.position,
        &item.proof.root_path,
    )
    .ok_or(SymbolProtocolError::BadMerkleProof)
}
