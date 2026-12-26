//! B.U.D. request-response symbol protocols (`/budlum/bud/symbols/1` and
//! `/budlum/bud/custody/1`) and Mobile Wi-Fi-by-default serving policy.
//! `src/bud/rpc.rs`, `src/bud/delivery.rs` and `src/bud/duty/repair.rs` use it.
//!
//! Protocols and bounds:
//! * `/budlum/bud/symbols/1`: client requests an ESI range from a segment
//!   (capped at `64` symbols per request and `16` requests/second per peer);
//!   holder responds with symbols and sub-block/root Merkle proofs.
//! * `/budlum/bud/custody/1`: gateway or repairer pushes a share's symbols to
//!   a new holder (`1` stream per share, at most `4` concurrent streams per peer).
//! * Mobile validators serve symbols only on unmetered networks (Wi-Fi) by
//!   default; operators may opt into a bounded daily cellular byte ceiling.

use super::custody::{
    sub_block_count, symbol_leaf, verify_symbol_root_path, CustodyProof, ProofContext, SpaceTree,
};
#[cfg(test)]
use super::fountain::verify::{self, VerifiedSymbol};
use super::fountain::Symbol;
use super::registry::{Address, BudRegistry, ObjectKey, ObjectRoots, SymbolRoot, View};
use std::collections::{BTreeMap, BTreeSet};

/// libp2p protocol identifier for client symbol reads.
pub const SYMBOLS_PROTOCOL_ID: &str = "/budlum/bud/symbols/1";

/// libp2p protocol identifier for pushing custody shares to holders.
pub const CUSTODY_PROTOCOL_ID: &str = "/budlum/bud/custody/1";

/// Maximum symbols a peer may request in one `/budlum/bud/symbols/1` message.
pub const MAX_SYMBOLS_PER_REQUEST: u32 = 64;

test_visible! {
    /// Maximum `/budlum/bud/symbols/1` requests permitted per peer per second.
    const MAX_SYMBOL_REQUESTS_PER_SEC: u32 = 16;
}

/// Maximum concurrent `/budlum/bud/custody/1` streams per peer.
const MAX_CUSTODY_STREAMS_PER_PEER: u32 = 4;

test_visible! {
    /// Maximum `/budlum/bud/custody/1` pushes taken from one peer per second:
    /// one full segment of source symbols ([`MAX_SYMBOLS_PER_REQUEST`] each),
    /// so a gateway can hand a holder its share of the widest segment within
    /// one second's budget.
    const MAX_CUSTODY_PUSHES_PER_SEC: u32 =
        crate::bud::limits::Profile::P0.k_max / MAX_SYMBOLS_PER_REQUEST;
}

/// Maximum distinct peer identifiers tracked concurrently in [`SymbolPeerLimiter`].
const MAX_TRACKED_SYMBOL_PEERS: usize = 4_096;

/// Network link metering classification for Mobile symbol serving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkMetering {
    /// Unmetered link (Wi-Fi / Ethernet): Mobile validators serve by default.
    Unmetered,
    /// Metered cellular link: refused by default unless within the user's daily cap.
    MeteredCellular,
}

/// Mobile validator serving policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg(test)]
pub struct MobileServePolicy {
    /// Optional user-configured daily cellular serving cap in bytes (`0` = Wi-Fi only).
    pub daily_cellular_cap_bytes: u64,
    /// Bytes already served over metered cellular during the current UTC day.
    pub served_cellular_today_bytes: u64,
}

#[cfg(test)]
impl MobileServePolicy {
    /// Check and account `bytes_to_serve` on `link`. Unmetered Wi-Fi always
    /// passes; cellular passes only when `daily_cellular_cap_bytes` covers it.
    #[cfg(test)]
    pub fn admit_serve(&mut self, link: LinkMetering, bytes_to_serve: u64) -> bool {
        match link {
            LinkMetering::Unmetered => true,
            LinkMetering::MeteredCellular => {
                let next = self
                    .served_cellular_today_bytes
                    .saturating_add(bytes_to_serve);
                if self.daily_cellular_cap_bytes == 0 || next > self.daily_cellular_cap_bytes {
                    false
                } else {
                    self.served_cellular_today_bytes = next;
                    true
                }
            }
        }
    }
}

/// Request message on `/budlum/bud/symbols/1`.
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
}

/// Response message on `/budlum/bud/symbols/1`.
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

/// Per-peer rate and stream limiter enforcing the symbol protocol bounds.
#[derive(Debug, Default)]
pub struct SymbolPeerLimiter {
    window_sec: BTreeMap<[u8; 32], (u64, u32)>,
    custody_window_sec: BTreeMap<[u8; 32], (u64, u32)>,
    active_custody_streams: BTreeMap<[u8; 32], u32>,
}

/// Count one event of `peer` at `now_sec` in a one-second window capped at
/// `cap`, tracking at most [`MAX_TRACKED_SYMBOL_PEERS`] peers.
fn count_in_window(
    window: &mut BTreeMap<[u8; 32], (u64, u32)>,
    peer: &[u8; 32],
    now_sec: u64,
    cap: u32,
) -> Result<(), SymbolProtocolError> {
    if !window.contains_key(peer) && window.len() >= MAX_TRACKED_SYMBOL_PEERS {
        window.retain(|_, (sec, _)| *sec >= now_sec);
        if window.len() >= MAX_TRACKED_SYMBOL_PEERS {
            return Err(SymbolProtocolError::RateLimited);
        }
    }
    let entry = window.entry(*peer).or_insert((now_sec, 0));
    if now_sec > entry.0 {
        *entry = (now_sec, 0);
    }
    if entry.1 >= cap {
        return Err(SymbolProtocolError::RateLimited);
    }
    entry.1 += 1;
    Ok(())
}

impl SymbolPeerLimiter {
    /// Check and record one `/budlum/bud/symbols/1` request from `peer` at `now_sec`.
    ///
    /// # Errors
    ///
    /// [`SymbolProtocolError::InvalidSymbolCount`] or [`SymbolProtocolError::RateLimited`].
    pub fn check_symbol_request(
        &mut self,
        peer: &[u8; 32],
        req: &SymbolRangeRequest,
        now_sec: u64,
    ) -> Result<(), SymbolProtocolError> {
        if req.count == 0 || req.count > MAX_SYMBOLS_PER_REQUEST {
            return Err(SymbolProtocolError::InvalidSymbolCount);
        }
        count_in_window(
            &mut self.window_sec,
            peer,
            now_sec,
            MAX_SYMBOL_REQUESTS_PER_SEC,
        )
    }

    /// Check and record one `/budlum/bud/custody/1` push from `peer` at
    /// `now_sec`. This is the push's rate budget: the general message budget
    /// of the peer manager is not charged for it, so a large share neither
    /// drains the budget the sender's blocks and votes travel on nor is cut
    /// at that budget's burst.
    ///
    /// # Errors
    ///
    /// [`SymbolProtocolError::RateLimited`].
    pub fn check_custody_push(
        &mut self,
        peer: &[u8; 32],
        now_sec: u64,
    ) -> Result<(), SymbolProtocolError> {
        count_in_window(
            &mut self.custody_window_sec,
            peer,
            now_sec,
            MAX_CUSTODY_PUSHES_PER_SEC,
        )
    }

    /// Open a `/budlum/bud/custody/1` stream from `peer` (capped at 4 per peer).
    ///
    /// # Errors
    ///
    /// [`SymbolProtocolError::TooManyCustodyStreams`].
    pub fn open_custody_stream(&mut self, peer: &[u8; 32]) -> Result<(), SymbolProtocolError> {
        if !self.active_custody_streams.contains_key(peer)
            && self.active_custody_streams.len() >= MAX_TRACKED_SYMBOL_PEERS
        {
            self.active_custody_streams.retain(|_, count| *count > 0);
            if self.active_custody_streams.len() >= MAX_TRACKED_SYMBOL_PEERS {
                return Err(SymbolProtocolError::TooManyCustodyStreams);
            }
        }
        let count = self.active_custody_streams.entry(*peer).or_insert(0);
        if *count >= MAX_CUSTODY_STREAMS_PER_PEER {
            return Err(SymbolProtocolError::TooManyCustodyStreams);
        }
        *count += 1;
        Ok(())
    }

    /// Close one `/budlum/bud/custody/1` stream from `peer`.
    pub fn close_custody_stream(&mut self, peer: &[u8; 32]) {
        if let Some(count) = self.active_custody_streams.get_mut(peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.active_custody_streams.remove(peer);
            }
        }
    }
}

/// Build a verified `/budlum/bud/symbols/1` response for `req` from `placed_leaves`
/// (`(esi, symbol_leaf)` in root order) and the holder's local symbols, for
/// an object of one segment or a space opened later (no segment path).
///
/// # Errors
///
/// [`SymbolProtocolError::InvalidSymbolCount`] if `req.count` is outside `1..=64`.
#[cfg(test)]
pub fn build_symbol_range_response(
    req: &SymbolRangeRequest,
    placed_leaves: &[(u32, [u8; 32])],
    held_symbols: &[Symbol],
) -> Result<SymbolRangeResponse, SymbolProtocolError> {
    build_symbol_range_response_with_path(req, placed_leaves, &[], held_symbols)
}

/// Build a verified `/budlum/bud/symbols/1` response whose proofs carry the
/// segment root's `segment_path` to the record's segments root, so a reader
/// checks them against consensus without the per-segment root on chain.
///
/// # Errors
///
/// [`SymbolProtocolError::InvalidSymbolCount`] if `req.count` is outside `1..=64`.
#[cfg(test)]
pub fn build_symbol_range_response_with_path(
    req: &SymbolRangeRequest,
    placed_leaves: &[(u32, [u8; 32])],
    segment_path: &[super::custody::PathStep],
    held_symbols: &[Symbol],
) -> Result<SymbolRangeResponse, SymbolProtocolError> {
    if req.count == 0 || req.count > MAX_SYMBOLS_PER_REQUEST {
        return Err(SymbolProtocolError::InvalidSymbolCount);
    }
    build_symbol_range_response_in(
        req,
        placed_leaves,
        &SpaceTree::new(placed_leaves),
        segment_path,
        held_symbols,
    )
}

/// Build a verified `/budlum/bud/symbols/1` response for `req` whose proofs
/// carry `segment_path` to the record's segments root, reading each proof
/// from `tree`: the [`SpaceTree`] of `placed_leaves`, built once by a caller
/// that answers many ranges of one segment.
///
/// # Errors
///
/// [`SymbolProtocolError::InvalidSymbolCount`] if `req.count` is outside `1..=64`.
pub fn build_symbol_range_response_in(
    req: &SymbolRangeRequest,
    placed_leaves: &[(u32, [u8; 32])],
    tree: &SpaceTree,
    segment_path: &[super::custody::PathStep],
    held_symbols: &[Symbol],
) -> Result<SymbolRangeResponse, SymbolProtocolError> {
    if req.count == 0 || req.count > MAX_SYMBOLS_PER_REQUEST {
        return Err(SymbolProtocolError::InvalidSymbolCount);
    }
    let last_esi = req.first_esi.saturating_add(req.count);
    let mut items = Vec::new();
    for sym in held_symbols {
        if sym.segment != req.segment || sym.esi < req.first_esi || sym.esi >= last_esi {
            continue;
        }
        if let Some(pos) = placed_leaves.iter().position(|(esi, _)| *esi == sym.esi) {
            if let Some(proof) = tree.prove(req.segment, pos, &sym.data, 0) {
                items.push(VerifiedSymbolItem {
                    symbol: sym.clone(),
                    proof: proof.with_segment_path(segment_path.to_vec()),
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
    if symbol_size == 0 {
        return Err(SymbolProtocolError::BadMerkleProof);
    }
    if usize::try_from(MAX_SYMBOLS_PER_REQUEST).is_ok_and(|max| resp.items.len() > max) {
        return Err(SymbolProtocolError::InvalidSymbolCount);
    }
    let expected_len = usize::from(symbol_size);
    let ctx = ProofContext {
        symbol_root,
        symbol_count,
        sub_blocks: sub_block_count(expected_len),
    };
    let mut seen_esis = BTreeSet::new();
    for item in &resp.items {
        if item.symbol.segment != segment
            || item.symbol.esi != item.proof.esi
            || item.symbol.data.len() != expected_len
            || !seen_esis.insert(item.symbol.esi)
        {
            return Err(SymbolProtocolError::BadMerkleProof);
        }
        let audit = super::custody::Audit {
            segment,
            position: item.proof.position,
            sub_block: 0,
        };
        item.proof
            .verify(&audit, &ctx)
            .map_err(|_| SymbolProtocolError::BadMerkleProof)?;
        let prefix_len = expected_len.min(super::custody::SUB_BLOCK);
        let Some(sym_prefix) = item.symbol.data.get(..prefix_len) else {
            return Err(SymbolProtocolError::BadMerkleProof);
        };
        let Some(proof_prefix) = item.proof.bytes.get(..prefix_len) else {
            return Err(SymbolProtocolError::BadMerkleProof);
        };
        if sym_prefix != proof_prefix {
            return Err(SymbolProtocolError::BadMerkleProof);
        }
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

/// Maximum verified symbol items retained in node-local memory cache.
const MAX_CACHED_SYMBOL_ITEMS: usize = 65_536;

/// Verify one [`VerifiedSymbolItem`] a holder serves for `segment` of a
/// registered object: `holder` holds a live share, or an unacknowledged
/// renewal, covering the item's ESI ([`View::admits_symbol`]),
/// and the item checks under the root the object's roots resolve
/// ([`verify_item`]).
///
/// # Errors
///
/// [`SymbolProtocolError::BadMerkleProof`] if any membership, metadata,
/// length, root or Merkle proof check fails.
pub fn verify_item_against_entry(
    view: &View<'_>,
    holder: &Address,
    segment: u64,
    item: &VerifiedSymbolItem,
) -> Result<SymbolRoot, SymbolProtocolError> {
    if !view.admits_symbol(holder, segment, item.symbol.esi) {
        return Err(SymbolProtocolError::BadMerkleProof);
    }
    verify_item(
        &view.roots(),
        view.record.profile.symbol_size,
        segment,
        item,
    )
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
    let single = SymbolRangeResponse {
        items: vec![item.clone()],
    };
    verify_symbol_range_response(
        segment,
        sym_root.root,
        u64::from(sym_root.count),
        symbol_size,
        &single,
    )?;
    Ok(sym_root)
}

/// [`verify_item`], and the item's symbol as a [`VerifiedSymbol`] a decoder
/// takes: the symbol's leaf folds through the item's root path to the root
/// the object's roots resolve.
///
/// # Errors
///
/// [`SymbolProtocolError::BadMerkleProof`] if any check fails.
#[cfg(test)]
pub fn verify_item_symbol(
    roots: &ObjectRoots,
    symbol_size: u16,
    segment: u64,
    item: &VerifiedSymbolItem,
) -> Result<VerifiedSymbol, SymbolProtocolError> {
    let sym_root = verify_item(roots, symbol_size, segment, item)?;
    verify::verify_proven(
        item.symbol.clone(),
        &sym_root.root,
        u64::from(sym_root.count),
        item.proof.position,
        &item.proof.root_path,
    )
    .ok_or(SymbolProtocolError::BadMerkleProof)
}

/// Bounded node-local store of verified [`VerifiedSymbolItem`]s indexed by
/// `(holder, object, segment, esi)` (kept outside consensus `AccountState`).
#[derive(Debug, Default, Clone)]
pub struct BudSymbolStore {
    slots: BTreeMap<CacheKey, BTreeMap<u32, VerifiedSymbolItem>>,
    /// The slots in the order they were last written, oldest first: the one
    /// a full cache gives up. Dropping the lowest key instead kept the holders
    /// with high addresses for good and lost a share of a low one the moment
    /// it was written, so an object of theirs could not be read at all.
    written: BTreeMap<u64, CacheKey>,
    /// The place of each slot in `written`.
    turns: BTreeMap<CacheKey, u64>,
    next_turn: u64,
    total_items: usize,
}

/// Whose symbols a slot keeps: holder, object, segment.
type CacheKey = (Address, ObjectKey, u64);

/// Check a batch of items a holder is handed for `segment` of `object`
/// without keeping it: the batch is `1..=MAX_SYMBOLS_PER_REQUEST` items with
/// distinct ESIs, and every item verifies for `holder` under the live object
/// ([`verify_item_against_entry`]). Returns the live object key.
///
/// # Errors
///
/// [`SymbolProtocolError::InvalidSymbolCount`] or [`SymbolProtocolError::BadMerkleProof`].
pub fn verify_batch(
    registry: &BudRegistry,
    holder: &Address,
    object: &ObjectKey,
    segment: u64,
    items: &[VerifiedSymbolItem],
) -> Result<ObjectKey, SymbolProtocolError> {
    if items.is_empty()
        || usize::try_from(MAX_SYMBOLS_PER_REQUEST).is_ok_and(|max| items.len() > max)
    {
        return Err(SymbolProtocolError::InvalidSymbolCount);
    }
    let (live_key, _) = registry
        .resolve_live_object(object)
        .ok_or(SymbolProtocolError::BadMerkleProof)?;
    let view = registry
        .object_view(&live_key)
        .ok_or(SymbolProtocolError::BadMerkleProof)?;
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert(item.symbol.esi) {
            return Err(SymbolProtocolError::BadMerkleProof);
        }
        verify_item_against_entry(&view, holder, segment, item)?;
    }
    Ok(live_key)
}

impl BudSymbolStore {
    /// Verify every item against `registry` and insert into the node-local store.
    /// Refuses the entire batch if the object is unknown/tombstoned, the batch is
    /// empty or exceeds `MAX_SYMBOLS_PER_REQUEST`, contains duplicate ESIs, or any
    /// item fails holder/share/Merkle verification.
    ///
    /// # Errors
    ///
    /// [`SymbolProtocolError::InvalidSymbolCount`] or [`SymbolProtocolError::BadMerkleProof`].
    pub fn insert_verified(
        &mut self,
        registry: &BudRegistry,
        holder: &Address,
        object: &ObjectKey,
        segment: u64,
        items: &[VerifiedSymbolItem],
    ) -> Result<Vec<VerifiedSymbolItem>, SymbolProtocolError> {
        let live_key = verify_batch(registry, holder, object, segment, items)?;
        let key = (*holder, live_key, segment);
        self.touch(key);
        let slot = self.slots.entry(key).or_default();
        for item in items {
            if slot.insert(item.symbol.esi, item.clone()).is_none() {
                self.total_items = self.total_items.saturating_add(1);
            }
        }
        if self.total_items > MAX_CACHED_SYMBOL_ITEMS {
            let _ = self.prune_unregistered(registry);
        }
        self.evict_to(MAX_CACHED_SYMBOL_ITEMS);
        Ok(items.to_vec())
    }

    /// Make `key` the slot written last.
    fn touch(&mut self, key: CacheKey) {
        if let Some(turn) = self.turns.insert(key, self.next_turn) {
            self.written.remove(&turn);
        }
        self.written.insert(self.next_turn, key);
        self.next_turn = self.next_turn.saturating_add(1);
    }

    /// Drop the slots written longest ago until at most `max` items are
    /// left. The slot written last stays: it is the share being read.
    fn evict_to(&mut self, max: usize) {
        while self.total_items > max && self.written.len() > 1 {
            let Some((_, key)) = self.written.pop_first() else {
                break;
            };
            self.forget(&key);
        }
    }

    /// Remove one slot; whether it was there.
    fn forget(&mut self, key: &CacheKey) -> bool {
        if let Some(turn) = self.turns.remove(key) {
            self.written.remove(&turn);
        }
        let Some(removed) = self.slots.remove(key) else {
            return false;
        };
        self.total_items = self.total_items.saturating_sub(removed.len());
        true
    }

    /// The ESIs of `first_esi ..= last_esi` cached for `(holder, object,
    /// segment)`, where `object` is the live key. Nothing is checked again:
    /// every item was verified when it was admitted, and
    /// [`Self::verified_range`] verifies it again before it is served.
    pub fn cached_esis(
        &self,
        holder: &Address,
        object: &ObjectKey,
        segment: u64,
        first_esi: u32,
        last_esi: u32,
    ) -> impl Iterator<Item = u32> + '_ {
        self.slots
            .get(&(*holder, *object, segment))
            .into_iter()
            .flat_map(move |slot| slot.range(first_esi..=last_esi.max(first_esi)))
            .filter(move |(esi, _)| **esi <= last_esi)
            .map(|(esi, _)| *esi)
    }

    /// Return verified items for `(holder, object, segment, first_esi..+count)`,
    /// re-verifying every item against live `registry` state on read.
    #[must_use]
    pub fn verified_range(
        &self,
        registry: &BudRegistry,
        holder: &Address,
        object: &ObjectKey,
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> SymbolRangeResponse {
        if count == 0 {
            return SymbolRangeResponse { items: Vec::new() };
        }
        let Some((live_key, _)) = registry.resolve_live_object(object) else {
            return SymbolRangeResponse { items: Vec::new() };
        };
        let Some(view) = registry.object_view(&live_key) else {
            return SymbolRangeResponse { items: Vec::new() };
        };
        let Some(slot) = self.slots.get(&(*holder, live_key, segment)) else {
            return SymbolRangeResponse { items: Vec::new() };
        };
        let capped = count.min(MAX_SYMBOLS_PER_REQUEST);
        let last_inclusive = first_esi.saturating_add(capped - 1);
        let items = slot
            .range(first_esi..=last_inclusive)
            .filter_map(|(_, item)| {
                verify_item_against_entry(&view, holder, segment, item)
                    .ok()
                    .map(|_| item.clone())
            })
            .collect();
        SymbolRangeResponse { items }
    }

    /// Remove cached entries whose objects are no longer live in `registry`,
    /// returning the unique removed object keys for backing-store cleanup.
    pub fn prune_unregistered(&mut self, registry: &BudRegistry) -> Vec<ObjectKey> {
        let stale_keys: Vec<(Address, ObjectKey, u64)> = self
            .slots
            .keys()
            .filter(|(_, obj, _)| registry.object(obj).is_none())
            .copied()
            .collect();
        let mut removed_objects = BTreeSet::new();
        for key in stale_keys {
            if self.forget(&key) {
                removed_objects.insert(key.1);
            }
        }
        removed_objects.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::custody::{symbol_leaf, symbol_root};
    use super::super::fountain::SegmentEncoder;
    use super::super::limits::{BudLimits, Profile};
    use super::super::pipeline::prepare_public_upload;
    use super::*;

    /// A full cache gives up what was written longest ago. It gave up the
    /// lowest holder address, so a share of such a holder was dropped by its
    /// own insertion and its object never became readable.
    #[test]
    fn a_full_cache_gives_up_the_oldest_share_and_keeps_the_newest() {
        let symbol = |esi: u32| VerifiedSymbolItem {
            symbol: Symbol {
                segment: 0,
                esi,
                data: vec![0u8; 4],
            },
            proof: super::super::custody::CustodyProof {
                segment: 0,
                esi,
                position: u64::from(esi),
                sub_block: 0,
                bytes: [0u8; super::super::custody::SUB_BLOCK],
                symbol_path: Vec::new(),
                root_path: Vec::new(),
                segment_root: [0u8; 32],
                segment_path: Vec::new(),
            },
        };
        let mut store = BudSymbolStore::default();
        let mut write = |holder: u8, max: usize| {
            let key = ([holder; 32], [7u8; 32], 0u64);
            store.touch(key);
            let slot = store.slots.entry(key).or_default();
            for esi in 0..4 {
                if slot.insert(esi, symbol(esi)).is_none() {
                    store.total_items += 1;
                }
            }
            store.evict_to(max);
            store.slots.keys().map(|k| k.0[0]).collect::<Vec<_>>()
        };
        assert_eq!(write(9, 8), vec![9]);
        assert_eq!(write(8, 8), vec![8, 9]);
        // The lowest address, written last, stays; the oldest goes.
        assert_eq!(write(1, 8), vec![1, 8]);
        // A slot written again is young again.
        assert_eq!(write(8, 8), vec![1, 8]);
        assert_eq!(write(5, 8), vec![5, 8]);
        // One share larger than the bound is still kept, alone.
        assert_eq!(write(2, 3), vec![2]);
        assert_eq!(store.total_items, 4);
        assert_eq!(store.written.len(), store.slots.len());
        assert_eq!(store.turns.len(), store.slots.len());
    }

    /// A holder's share of the widest segment is pushed within one second's
    /// custody budget, and that budget is per peer. The general message
    /// budget, which used to charge every push as well, cuts the same share
    /// at its burst on the testnet profile: the pushes past it were dropped
    /// unanswered, so a holder of a large object never held its share whole.
    #[test]
    fn a_share_of_the_widest_segment_fits_the_push_budget_and_not_the_general_one() {
        let pushes = Profile::P0.k_max.div_ceil(MAX_SYMBOLS_PER_REQUEST);
        assert_eq!(pushes, MAX_CUSTODY_PUSHES_PER_SEC);
        let mut limiter = SymbolPeerLimiter::default();
        let (gateway, other) = ([9u8; 32], [8u8; 32]);
        for _ in 0..pushes {
            assert_eq!(limiter.check_custody_push(&gateway, 1_000), Ok(()));
        }
        assert_eq!(
            limiter.check_custody_push(&gateway, 1_000),
            Err(SymbolProtocolError::RateLimited),
            "the budget is bounded"
        );
        assert_eq!(limiter.check_custody_push(&other, 1_000), Ok(()));
        assert_eq!(limiter.check_custody_push(&gateway, 1_001), Ok(()));

        let mut general = crate::network::peer_manager::PeerManager::new();
        general
            .apply_security_config(crate::core::chain_config::Network::Testnet.security_config());
        let sender = libp2p::PeerId::random();
        let admitted = (0..pushes)
            .filter(|_| general.check_rate_limit(&sender))
            .count();
        assert!(
            admitted < usize::try_from(pushes).unwrap_or(usize::MAX),
            "the general budget takes {admitted} of {pushes} pushes: \
             it is not the budget a share can travel on"
        );
    }

    #[test]
    fn bud_symbol_store_verifies_on_store_read_loss_and_tombstone() {
        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let up = prepare_public_upload(
            b"verified symbol store content payload",
            &profile,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&profile),
        )
        .unwrap();
        let obj = up.record.commitment;
        let nft_id = [0x33u8; 32];
        let mut reg = BudRegistry::with_full_custodians(4);
        reg.register_placed([0x01u8; 32], up.record.clone(), 0, 20)
            .unwrap();
        reg.bind_nft(nft_id, [0x01u8; 32], Some([0x01u8; 32]), &obj)
            .unwrap();
        let shares = reg.object_view(&obj).unwrap().live_shares(0);
        let holder_a = shares[0].share.validator;
        let holder_b = shares[1].share.validator;
        let first = shares[0].share.first_esi;
        let count = shares[0].share.symbols.min(4);

        let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let resp_a = build_symbol_range_response(
            &SymbolRangeRequest {
                object: obj,
                segment: 0,
                first_esi: first,
                count,
            },
            &leaves,
            &up.segments[0][first as usize..(first + count) as usize],
        )
        .unwrap();

        let mut store = BudSymbolStore::default();
        // Wrong holder cannot ingest holder_a's ESIs.
        assert_eq!(
            store.insert_verified(&reg, &holder_b, &obj, 0, &resp_a.items),
            Err(SymbolProtocolError::BadMerkleProof)
        );
        // Tampered payload fails verification before insertion.
        let mut forged = resp_a.items.clone();
        forged[0].symbol.data[90] ^= 0xFF;
        assert_eq!(
            store.insert_verified(&reg, &holder_a, &obj, 0, &forged),
            Err(SymbolProtocolError::BadMerkleProof)
        );
        // Valid items store cleanly and re-verify on read.
        assert_eq!(
            store
                .insert_verified(&reg, &holder_a, &obj, 0, &resp_a.items)
                .unwrap()
                .len(),
            count as usize
        );
        assert_eq!(
            store
                .verified_range(&reg, &holder_a, &obj, 0, first, count)
                .items
                .len(),
            count as usize
        );

        // Once holder_a's share is lost or the object is burned/tombstoned, reads refuse to serve.
        reg.burn_reference(&nft_id, &[0x01u8; 32], 1).unwrap();
        assert!(store
            .verified_range(&reg, &holder_a, &obj, 0, first, count)
            .items
            .is_empty());
        assert_eq!(store.prune_unregistered(&reg), vec![obj]);
    }

    #[test]
    fn symbols_protocol_caps_rate_and_verifies_merkle_paths() {
        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let enc = SegmentEncoder::new(0, &[0x42; 512], &profile).unwrap();
        let syms = enc.source_symbols();
        let leaves: Vec<(u32, [u8; 32])> =
            syms.iter().map(|s| (s.esi, symbol_leaf(&s.data))).collect();
        let root = symbol_root(&leaves);

        let mut limiter = SymbolPeerLimiter::default();
        let peer = [7u8; 32];
        let too_big = SymbolRangeRequest {
            object: [1; 32],
            segment: 0,
            first_esi: 0,
            count: 65,
        };
        assert_eq!(
            limiter.check_symbol_request(&peer, &too_big, 100),
            Err(SymbolProtocolError::InvalidSymbolCount)
        );

        let req = SymbolRangeRequest {
            object: [1; 32],
            segment: 0,
            first_esi: 0,
            count: 4,
        };
        for _ in 0..MAX_SYMBOL_REQUESTS_PER_SEC {
            limiter.check_symbol_request(&peer, &req, 100).unwrap();
        }
        assert_eq!(
            limiter.check_symbol_request(&peer, &req, 100),
            Err(SymbolProtocolError::RateLimited)
        );

        let resp = build_symbol_range_response(&req, &leaves, &syms).unwrap();
        assert_eq!(resp.items.len(), 4);
        verify_symbol_range_response(0, root, syms.len() as u64, profile.symbol_size, &resp)
            .unwrap();
    }

    #[test]
    fn mobile_policy_defaults_to_wifi_only() {
        let mut policy = MobileServePolicy::default();
        assert!(policy.admit_serve(LinkMetering::Unmetered, 1_000_000));
        assert!(!policy.admit_serve(LinkMetering::MeteredCellular, 1));

        policy.daily_cellular_cap_bytes = 4_096;
        assert!(policy.admit_serve(LinkMetering::MeteredCellular, 2_048));
        assert!(!policy.admit_serve(LinkMetering::MeteredCellular, 3_000));
    }

    #[test]
    fn verify_symbol_range_response_rejects_tampered_trailing_bytes_truncated_and_wrong_metadata() {
        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let enc = SegmentEncoder::new(0, &[0x42; 512], &profile).unwrap();
        let syms = enc.source_symbols();
        let leaves: Vec<(u32, [u8; 32])> =
            syms.iter().map(|s| (s.esi, symbol_leaf(&s.data))).collect();
        let root = symbol_root(&leaves);
        let req = SymbolRangeRequest {
            object: [1; 32],
            segment: 0,
            first_esi: 0,
            count: 4,
        };
        let valid_resp = build_symbol_range_response(&req, &leaves, &syms).unwrap();

        // Tampering bytes beyond the 64-byte sub-block 0 prefix must be rejected.
        let mut tampered_tail = valid_resp.clone();
        tampered_tail.items[0].symbol.data[64] ^= 0xFF;
        assert_eq!(
            verify_symbol_range_response(
                0,
                root,
                syms.len() as u64,
                profile.symbol_size,
                &tampered_tail
            ),
            Err(SymbolProtocolError::BadMerkleProof)
        );

        // Truncated or empty symbol payloads cannot bypass the prefix check.
        let mut empty_data = valid_resp.clone();
        empty_data.items[0].symbol.data.clear();
        assert_eq!(
            verify_symbol_range_response(
                0,
                root,
                syms.len() as u64,
                profile.symbol_size,
                &empty_data
            ),
            Err(SymbolProtocolError::BadMerkleProof)
        );

        // Spoofed symbol.segment or symbol.esi with a valid proof must be refused.
        let mut wrong_seg = valid_resp.clone();
        wrong_seg.items[0].symbol.segment = 7;
        assert_eq!(
            verify_symbol_range_response(
                0,
                root,
                syms.len() as u64,
                profile.symbol_size,
                &wrong_seg
            ),
            Err(SymbolProtocolError::BadMerkleProof)
        );
        let mut wrong_esi = valid_resp.clone();
        wrong_esi.items[0].symbol.esi = 99;
        assert_eq!(
            verify_symbol_range_response(
                0,
                root,
                syms.len() as u64,
                profile.symbol_size,
                &wrong_esi
            ),
            Err(SymbolProtocolError::BadMerkleProof)
        );

        // Duplicate ESIs inside one response must be refused.
        let mut dup_esi = valid_resp;
        let first_item = dup_esi.items[0].clone();
        dup_esi.items.push(first_item);
        assert_eq!(
            verify_symbol_range_response(0, root, syms.len() as u64, profile.symbol_size, &dup_esi),
            Err(SymbolProtocolError::BadMerkleProof)
        );
    }

    #[test]
    fn bud_symbol_store_resolves_finalized_replacement_commitment() {
        use super::super::custody::symbol_leaf;
        use super::super::pipeline::{prepare_public_upload, ObjectRecord};
        use super::super::replace::sign_replace_attestation;

        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let old_up = prepare_public_upload(
            b"symbol store replacement payload",
            &profile,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&profile),
        )
        .unwrap();
        let old_key = old_up.record.commitment;
        let validators = [[10u8; 32], [11u8; 32], [12u8; 32]];
        let mut reg = BudRegistry::with_full_custodians(4);
        reg.register_placed([1; 32], old_up.record.clone(), 0, 50)
            .unwrap();

        let new_up = prepare_public_upload(
            b"symbol store replacement payload\0",
            &profile,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&profile),
        )
        .unwrap();
        let leaves: Vec<(u32, [u8; 32])> = new_up.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let new_rec = ObjectRecord {
            content_id: old_up.record.content_id,
            object_len: new_up.record.object_len,
            commitment: [0xCA; 32],
            profile,
            codec: 0,
            symbols_per_segment: new_up.record.symbols_per_segment,
            segments_root: new_up.record.segments_root,
            reference: Default::default(),
        };
        let vkeys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12]
            .into_iter()
            .map(|v| {
                (
                    [v; 32],
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation([v; 32], &[v; 32], &old_key, &new_rec).unwrap())
            .collect();
        let new_key = reg
            .replace_object(
                (validators[0], 10_000),
                &old_key,
                new_rec,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    2,
                    &vkeys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();
        reg.ack_all(&new_key);

        // The holder serves the range the rule gave it in the new object.
        let held = reg
            .object_view(&new_key)
            .unwrap()
            .holder_shares(&validators[0])[0];
        let first = held.share.first_esi;
        let count = held.share.symbols.min(4);
        let end = (first + count) as usize;
        let resp = build_symbol_range_response(
            &SymbolRangeRequest {
                object: new_key,
                segment: 0,
                first_esi: first,
                count,
            },
            &leaves,
            &new_up.segments[0][first as usize..end],
        )
        .unwrap();
        let mut store = BudSymbolStore::default();
        store
            .insert_verified(&reg, &validators[0], &old_key, 0, &resp.items)
            .expect("insert_verified must resolve finalized replacement redirects");
        assert_eq!(
            store
                .verified_range(&reg, &validators[0], &old_key, 0, first, count)
                .items
                .len(),
            count as usize
        );
        assert_eq!(
            store
                .verified_range(&reg, &validators[0], &new_key, 0, first, count)
                .items
                .len(),
            count as usize
        );
        // A holder the rule did not give that range cannot store it.
        let other = reg
            .object_view(&new_key)
            .unwrap()
            .live_shares(0)
            .into_iter()
            .find(|s| s.share.validator != validators[0])
            .unwrap()
            .share
            .validator;
        assert!(store
            .insert_verified(&reg, &other, &new_key, 0, &resp.items)
            .is_err());
    }

    #[test]
    fn symbol_peer_limiter_bounds_peer_tables_and_drops_closed_streams() {
        let mut limiter = SymbolPeerLimiter::default();
        let req = SymbolRangeRequest {
            object: [0x11; 32],
            segment: 0,
            first_esi: 0,
            count: 1,
        };
        // Churning 5_000 distinct peers across seconds must evict expired windows
        // and keep window_sec bounded at or below 4_096 entries.
        for i in 0u32..5_000 {
            let mut peer = [0u8; 32];
            peer[..4].copy_from_slice(&i.to_le_bytes());
            let now_sec = u64::from(i / 64);
            assert!(limiter.check_symbol_request(&peer, &req, now_sec).is_ok());
            assert!(limiter.open_custody_stream(&peer).is_ok());
            limiter.close_custody_stream(&peer);
        }
        assert!(
            limiter.window_sec.len() <= 4_096,
            "window_sec leaked {} peers without bound",
            limiter.window_sec.len()
        );
        assert!(
            limiter.active_custody_streams.is_empty(),
            "closed custody streams remained retained: {}",
            limiter.active_custody_streams.len()
        );
    }
}
