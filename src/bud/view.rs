//! B.U.D. view flow, network reveal sessions, and paid fallback decoding.
//!
//! Covers G1-G8 views (`bud_storageOpenReveal`, `bud_storageRevealFrames`,
//! `bud_storageCloseReveal`) and paid public G8 fallback decoding (Section 6.5).
//! exposed for `BudRpcService`, `BudContentGateway`, and BNS/SocialFi viewers.
//!
//! Security invariants enforced here:
//! 1. ** closure**: reveal sessions NEVER accept caller-supplied content bytes.
//!    `open_reveal` fetches `>= k + 2` symbols strictly through [`NetworkSymbolSource`]
//!    (querying Full holders first, then Mobile holders per G3) and verifies the
//!    reconstructed object against `record.commitment` before emitting frames.
//! 2. **G8 Paid Public Fallback (`bud-paid-view`)**: server-side fallback decoding
//!    (`fallback_decode_public`) requires a [`PaidViewReceipt`] covering at least
//!    `MIN_PAID_VIEW_FEE_ATOMS` and unconditionally refuses `ContentIdKind::Sealed`
//!    (`ViewBudError::SealedFallbackForbidden`).

use super::bof1::Object;
use super::content_id::{ContentIdKind, ContentKey};
use super::custody::{prove_segment_root, symbol_leaf, symbol_root, verify_segment_root, PathStep};
use super::fountain::{FountainError, SegmentDecoder, SegmentEncoder, Symbol};
use super::frame::{frames_for_object_bytes, BudFrame};
use super::meter::Meter;
use super::pipeline::{view_public, view_sealed, ObjectRecord, PipelineError};
use super::placement::{Class, Share};
use super::registry::{Address, BudRegistry, ObjectKey, ObjectRoots};
use super::segment::{commit_object, Segmentation};
use std::collections::{BTreeMap, BTreeSet};

/// Minimum fee in BUD base units required for G8 validator fallback decoding
/// (`0.0001 BUD` = `100` base units at `10^6` scale, Section 6.5 G8).
pub const MIN_PAID_VIEW_FEE_ATOMS: u64 = 100;

/// Seconds a paid view receipt stays in consensus state after payment: 30
/// days, turned into epochs by the chain's own epoch length
/// ([`super::params::BudParams::paid_view_retention_epochs`]).
///
/// A receipt authorizes one decode; one that was never presented inside this
/// window is dropped by `BudRegistry::expire` instead of being folded into the
/// state root, kept in the snapshot and hashed again on every block forever.
pub const PAID_VIEW_RETENTION_SECS: u64 = 30 * 86_400;

/// Maximum concurrent reveal sessions held in memory on one node.
pub const MAX_REVEAL_SESSIONS: usize = 128;

/// Proof of fee payment authorizing a G8 public fallback decode (`bud_storageGetContent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaidViewReceipt {
    /// Payer account.
    pub payer: Address,
    /// Target object commitment.
    pub object: ObjectKey,
    /// Unique on-chain receipt identifier written by `BudTx::PayFallbackView`.
    pub receipt_id: [u8; 32],
    /// Paid fee in BUD base units (`>= MIN_PAID_VIEW_FEE_ATOMS`).
    pub fee_paid_atoms: u64,
}

/// Abstract network symbol fetcher so reveal sessions and content gateways
/// collect symbols strictly from custody holders (Full first, Mobile second, G3)
/// rather than caller-supplied content bytes.
pub trait NetworkSymbolSource {
    /// Fetch symbols held by `holder` for `(object, segment, first_esi, count)`.
    fn fetch_holder_symbols(
        &self,
        holder: &Address,
        object: &ObjectKey,
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> Vec<Symbol>;

    /// The root of `segment` of `object` and its path to the record's
    /// segments root, as `holder` keeps them from the custody push. The
    /// reader checks the path, so the answer needs no trust. `None` when the
    /// holder does not know them.
    fn fetch_segment_path(
        &self,
        _holder: &Address,
        _object: &ObjectKey,
        _segment: u64,
    ) -> Option<([u8; 32], Vec<PathStep>)> {
        None
    }
}

/// In-memory network symbol map for tests and local custody pools.
#[derive(Debug, Default, Clone)]
pub struct MemorySymbolNetwork {
    holders: BTreeMap<(Address, ObjectKey, u64), Vec<Symbol>>,
    paths: BTreeMap<(ObjectKey, u64), ([u8; 32], Vec<PathStep>)>,
}

impl MemorySymbolNetwork {
    /// Push every live holder of `key` its share of `segments`, and the
    /// segment roots. Returns the number of shares pushed.
    pub fn push_object(
        &mut self,
        registry: &BudRegistry,
        key: &ObjectKey,
        segments: &[Vec<Symbol>],
        segment_roots: &[[u8; 32]],
    ) -> usize {
        self.store_segment_roots(*key, segment_roots);
        let Some(view) = registry.object_view(key) else {
            return 0;
        };
        let mut pushed = 0;
        for seg in 0..view.segments() {
            for live in view.live_shares(seg) {
                let start = live.share.first_esi as usize;
                let end = start + live.share.symbols as usize;
                let Some(symbols) = segments
                    .get(seg as usize)
                    .and_then(|s| s.get(start..end.min(s.len())))
                else {
                    continue;
                };
                self.store_holder_share(live.share.validator, *key, seg, symbols.to_vec());
                pushed += 1;
            }
        }
        pushed
    }
}

impl MemorySymbolNetwork {
    /// Populate `holder`'s custody symbols for `(object, segment)`.
    pub fn store_holder_share(
        &mut self,
        holder: Address,
        object: ObjectKey,
        segment: u64,
        symbols: Vec<Symbol>,
    ) {
        self.holders.insert((holder, object, segment), symbols);
    }

    /// Record every segment root of `object` and its path to the segments
    /// root, as the holders keep them.
    pub fn store_segment_roots(&mut self, object: ObjectKey, segment_roots: &[[u8; 32]]) {
        for (i, root) in segment_roots.iter().enumerate() {
            if let Some(path) = prove_segment_root(segment_roots, i) {
                self.paths.insert((object, i as u64), (*root, path));
            }
        }
    }
}

/// Symbol source of a node that holds no symbols and has no symbol transport.
///
/// Convenience: exposed for empty-network test callers and fixture views. Every
/// read comes back empty, so a view through it fails with a missing-symbols
/// error and never returns unverified bytes.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoSymbolsHeld;

impl NetworkSymbolSource for NoSymbolsHeld {
    fn fetch_holder_symbols(
        &self,
        _holder: &Address,
        _object: &ObjectKey,
        _segment: u64,
        _first_esi: u32,
        _count: u32,
    ) -> Vec<Symbol> {
        Vec::new()
    }
}

impl NetworkSymbolSource for MemorySymbolNetwork {
    fn fetch_holder_symbols(
        &self,
        holder: &Address,
        object: &ObjectKey,
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> Vec<Symbol> {
        let Some(all) = self.holders.get(&(*holder, *object, segment)) else {
            return Vec::new();
        };
        let end = first_esi.saturating_add(count);
        all.iter()
            .filter(|s| s.esi >= first_esi && s.esi < end)
            .cloned()
            .collect()
    }

    fn fetch_segment_path(
        &self,
        holder: &Address,
        object: &ObjectKey,
        segment: u64,
    ) -> Option<([u8; 32], Vec<PathStep>)> {
        self.holders
            .contains_key(&(*holder, *object, segment))
            .then(|| self.paths.get(&(*object, segment)).cloned())
            .flatten()
    }
}

/// Errors during B.U.D. view, reveal session, or G8 fallback decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewBudError {
    /// Object is unknown or tombstoned in `BudRegistry`.
    UnknownObject,
    /// Sealed object requires an authorized `ContentKey` / active view grant (G2).
    AccessDenied,
    /// G8 validator fallback decode is strictly forbidden on sealed objects (Section 6.5 G8).
    SealedFallbackForbidden,
    /// G8 fallback decode requires `fee_paid_atoms >= MIN_PAID_VIEW_FEE_ATOMS` for the target object.
    UnpaidFallbackView,
    /// Too many open reveal sessions on this node.
    TooManyRevealSessions,
    /// Unknown reveal session ID.
    UnknownRevealSession,
    /// Network holders did not return `k + 2` valid symbols to rebuild segment `u64`.
    InsufficientNetworkSymbols(u64),
    /// Pipeline commitment or content-id verification failed.
    Pipeline(PipelineError),
}

impl From<PipelineError> for ViewBudError {
    fn from(e: PipelineError) -> Self {
        Self::Pipeline(e)
    }
}

/// Whether `root` is the committed root of `segment`: its `path` folds to
/// the record's segments root.
fn segment_root_proven(
    roots: &ObjectRoots,
    segment: u64,
    root: &[u8; 32],
    path: &[PathStep],
) -> bool {
    verify_segment_root(&roots.segments_root, roots.segments, segment, root, path)
}

/// Which roots a decoded segment may have: the roots proven against the
/// record's segments root.
type RootCheck<'a> = &'a dyn Fn(&[u8; 32]) -> bool;

fn verify_segment_candidate(
    seg: u64,
    seg_len: u64,
    (record, root_ok): (&ObjectRecord, RootCheck<'_>),
    candidate_syms: &[Symbol],
    all_share_batches: &[Vec<Symbol>],
) -> Option<Vec<Symbol>> {
    let mut dec = SegmentDecoder::new(seg, seg_len, &record.profile).ok()?;
    let mut meter = Meter::new(
        seg_len.saturating_mul(4).saturating_add(1 << 20),
        u64::from(record.symbols_per_segment)
            .saturating_add(u64::try_from(candidate_syms.len()).unwrap_or(u64::MAX)),
    );
    let mut seen = BTreeSet::new();
    for sym in candidate_syms {
        if !seen.insert(sym.esi) {
            continue;
        }
        if !dec.is_done() {
            let _ = dec.push(sym.clone(), &mut meter);
        }
    }
    let bytes = dec.into_bytes()?;
    if u64::try_from(bytes.len()) != Ok(seg_len) {
        return None;
    }
    // An unbounded record would materialize symbols_per_segment symbols
    // right here, before any root check: refuse above the protocol ceiling.
    if record.symbols_per_segment > super::pipeline::MAX_SYMBOLS_PER_SEGMENT {
        return None;
    }
    let enc = SegmentEncoder::new(seg, &bytes, &record.profile).ok()?;
    let k = enc.k();
    let initial_count = record.symbols_per_segment.max(k);
    let mut initial = enc.source_symbols();
    initial.extend(
        enc.repair_symbols(0, initial_count.saturating_sub(k))
            .ok()?,
    );
    if record.symbols_per_segment < k {
        return None;
    }
    let take_n = usize::try_from(record.symbols_per_segment).ok()?;
    let leaves: Vec<(u32, [u8; 32])> = initial
        .iter()
        .take(take_n)
        .map(|s| (s.esi, symbol_leaf(&s.data)))
        .collect();
    if !root_ok(&symbol_root(&leaves)) {
        return None;
    }
    let mut verified = Vec::new();
    let mut emitted = BTreeSet::new();
    for batch in all_share_batches {
        for sym in batch {
            if !emitted.insert(sym.esi) {
                continue;
            }
            let matches = if let Some(init_sym) = usize::try_from(sym.esi)
                .ok()
                .and_then(|idx| initial.get(idx))
            {
                init_sym.data == sym.data
            } else if sym.esi >= k {
                enc.repair_symbols(sym.esi - k, 1)
                    .ok()
                    .and_then(|mut r| r.pop())
                    .is_some_and(|r| r.data == sym.data)
            } else {
                false
            };
            if matches {
                verified.push(sym.clone());
            }
        }
    }
    Some(verified)
}

fn isolate_verified_segment_symbols(
    seg: u64,
    seg_len: u64,
    record: (&ObjectRecord, RootCheck<'_>),
    share_batches: &[Vec<Symbol>],
) -> Vec<Symbol> {
    let mut all_flat = Vec::new();
    for b in share_batches {
        all_flat.extend(b.iter().cloned());
    }
    if all_flat.is_empty() {
        return all_flat;
    }
    if let Some(verified) = verify_segment_candidate(seg, seg_len, record, &all_flat, share_batches)
    {
        return verified;
    }
    // Fast leave-one-share-out isolates a single Byzantine holder without failing recovery.
    let m = share_batches.len();
    if m > 1 {
        for skip in 0..m {
            let mut subset = Vec::new();
            for (idx, batch) in share_batches.iter().enumerate() {
                if idx != skip {
                    subset.extend(batch.iter().cloned());
                }
            }
            if let Some(verified) =
                verify_segment_candidate(seg, seg_len, record, &subset, share_batches)
            {
                return verified;
            }
        }
    }
    // Bounded multi-holder fallback (leave-two-out, single shares, then pairs)
    // capped at `budget` evaluations so CWE-400 complexity stays strictly bounded.
    let mut budget = 128usize;
    if m >= 3 {
        for skip_a in 0..m {
            for skip_b in (skip_a + 1)..m {
                if budget == 0 {
                    return Vec::new();
                }
                budget -= 1;
                let mut subset = Vec::new();
                for (idx, batch) in share_batches.iter().enumerate() {
                    if idx != skip_a && idx != skip_b {
                        subset.extend(batch.iter().cloned());
                    }
                }
                if !subset.is_empty() {
                    if let Some(verified) =
                        verify_segment_candidate(seg, seg_len, record, &subset, share_batches)
                    {
                        return verified;
                    }
                }
            }
        }
    }
    for batch in share_batches {
        if budget == 0 {
            return Vec::new();
        }
        budget -= 1;
        if let Some(verified) = verify_segment_candidate(seg, seg_len, record, batch, share_batches)
        {
            return verified;
        }
    }
    for (i, bi) in share_batches.iter().enumerate() {
        for bj in share_batches.iter().skip(i + 1) {
            if budget == 0 {
                return Vec::new();
            }
            budget -= 1;
            let mut pair = Vec::with_capacity(bi.len().saturating_add(bj.len()));
            pair.extend(bi.iter().cloned());
            pair.extend(bj.iter().cloned());
            if let Some(verified) =
                verify_segment_candidate(seg, seg_len, record, &pair, share_batches)
            {
                return verified;
            }
        }
    }
    // Never forward unverified Byzantine symbols when no subset verifies against
    // the segment's symbol root and decoded byte length.
    Vec::new()
}

fn collect_verified_for_live_key<N: NetworkSymbolSource>(
    registry: &BudRegistry,
    resolved_key: &ObjectKey,
    network: &N,
) -> Result<(ObjectRecord, Vec<Symbol>, bool), ViewBudError> {
    let view = registry
        .object_view(resolved_key)
        .ok_or(ViewBudError::UnknownObject)?;
    let record = view.record.clone();
    let roots = view.roots();
    let mut shares_ordered: Vec<(u64, Share)> = (0..view.segments())
        .flat_map(|seg| {
            view.live_shares(seg)
                .into_iter()
                .map(move |s| (seg, s.share))
        })
        .collect();
    // G3: Full class first (0), Mobile class second (1).
    shares_ordered.sort_by_key(|(seg, sh)| {
        let rank = match sh.class {
            Class::Full => 0u8,
            Class::Mobile => 1u8,
        };
        (*seg, rank, sh.first_esi)
    });
    // The segment roots a decode may land on: proven against the segments
    // root through the paths the segment's holders keep.
    let mut proven: BTreeMap<u64, BTreeSet<[u8; 32]>> = BTreeMap::new();
    for (seg, sh) in &shares_ordered {
        if let Some((root, path)) = network.fetch_segment_path(&sh.validator, resolved_key, *seg) {
            if segment_root_proven(&roots, *seg, &root, &path) {
                proven.entry(*seg).or_default().insert(root);
            }
        }
    }

    let expected_sym_len = usize::from(record.profile.symbol_size);
    let mut per_segment_batches: BTreeMap<u64, Vec<Vec<Symbol>>> = BTreeMap::new();
    for (seg, sh) in shares_ordered {
        let mut syms = Vec::new();
        let mut cursor = sh.first_esi;
        let mut remaining = sh.symbols;
        while remaining > 0 {
            let chunk = remaining.min(super::symbol_protocol::MAX_SYMBOLS_PER_REQUEST);
            syms.extend(network.fetch_holder_symbols(
                &sh.validator,
                resolved_key,
                seg,
                cursor,
                chunk,
            ));
            remaining -= chunk;
            let Some(next) = cursor.checked_add(chunk) else {
                break;
            };
            cursor = next;
        }
        let end_esi = sh.first_esi.saturating_add(sh.symbols);
        let mut seen_esis = BTreeSet::new();
        let clean: Vec<Symbol> = syms
            .into_iter()
            .filter(|s| {
                s.segment == seg
                    && s.esi >= sh.first_esi
                    && s.esi < end_esi
                    && s.data.len() == expected_sym_len
                    && seen_esis.insert(s.esi)
            })
            .collect();
        per_segment_batches.entry(seg).or_default().push(clean);
    }

    let segmentation = Segmentation::new(record.object_len, &record.profile).ok_or(
        ViewBudError::Pipeline(PipelineError::Fountain(FountainError::InvalidProfile)),
    )?;
    let seg_count = segmentation.count();
    let mut verified_segments = 0u64;
    let mut collected = Vec::new();
    for seg in 0..seg_count {
        let Some(batches) = per_segment_batches.get(&seg) else {
            continue;
        };
        let Some(seg_len) = segmentation.len(seg) else {
            continue;
        };
        let known = proven.get(&seg);
        let root_ok = |root: &[u8; 32]| {
            known.is_some_and(|k| k.contains(root))
                || (roots.segments == 1 && segment_root_proven(&roots, seg, root, &[]))
        };
        let verified = isolate_verified_segment_symbols(seg, seg_len, (&record, &root_ok), batches);
        if !verified.is_empty() {
            verified_segments = verified_segments.saturating_add(1);
            collected.extend(verified);
        }
    }
    Ok((record, collected, verified_segments == seg_count))
}

/// Collect symbols for every segment of `object` from `network`, querying
/// `Class::Full` shares before `Class::Mobile` shares (Section 6.5 G3) and
/// isolating Byzantine holder replies against segment roots proven to the
/// record's segments root.
///
/// When `object` is a pending `ReplaceObject` successor awaiting custody
/// confirmation and holders do not yet serve the new shares, transparently falls
/// back to the still-confirmed predecessor object's verified symbols.
///
/// # Errors
///
/// [`ViewBudError::UnknownObject`] if `object` is not registered.
pub fn collect_symbols_full_then_mobile<N: NetworkSymbolSource>(
    registry: &BudRegistry,
    object: &ObjectKey,
    network: &N,
) -> Result<(ObjectRecord, Vec<Symbol>), ViewBudError> {
    let (resolved_key, _) = registry
        .resolve_live_object(object)
        .ok_or(ViewBudError::UnknownObject)?;
    let (record, collected, complete) =
        collect_verified_for_live_key(registry, &resolved_key, network)?;
    if !complete {
        if let Some(fallback_key) = registry.pending_confirmed_fallback(&resolved_key) {
            if let Ok((fb_record, fb_collected, true)) =
                collect_verified_for_live_key(registry, &fallback_key, network)
            {
                return Ok((fb_record, fb_collected));
            }
        }
    }
    Ok((record, collected))
}

/// Client-side logical view (G4): reconstruct and verify public or grant-authorized
/// sealed content from symbols collected over the network.
///
/// # Errors
///
/// [`ViewBudError`] if access is missing (`Sealed` without `grant_key`) or verification fails.
pub fn view_from_network<N: NetworkSymbolSource>(
    registry: &BudRegistry,
    object: &ObjectKey,
    grant_key: Option<&ContentKey>,
    network: &N,
) -> Result<Vec<u8>, ViewBudError> {
    let (record, symbols) = collect_symbols_full_then_mobile(registry, object, network)?;
    match record.content_id.kind {
        ContentIdKind::Public => Ok(view_public(&record, symbols)?),
        ContentIdKind::Sealed => {
            let key = grant_key.ok_or(ViewBudError::AccessDenied)?;
            Ok(view_sealed(&record, key, symbols)?)
        }
    }
}

/// G8 Validator Fallback Decode (`bud_storageGetContent`): permitted ONLY for
/// `ContentIdKind::Public` and ONLY when accompanied by a valid [`PaidViewReceipt`].
///
/// # Errors
///
/// [`ViewBudError::SealedFallbackForbidden`], [`ViewBudError::UnpaidFallbackView`],
/// or [`ViewBudError::Pipeline`].
pub fn fallback_decode_public<N: NetworkSymbolSource>(
    registry: &BudRegistry,
    object: &ObjectKey,
    receipt: &PaidViewReceipt,
    network: &N,
) -> Result<Vec<u8>, ViewBudError> {
    let (resolved_key, entry) = registry
        .resolve_live_object(object)
        .ok_or(ViewBudError::UnknownObject)?;
    if entry.record.content_id.kind == ContentIdKind::Sealed {
        return Err(ViewBudError::SealedFallbackForbidden);
    }
    let receipt_resolved = registry
        .resolve_live_object(&receipt.object)
        .map(|(k, _)| k);
    if receipt_resolved != Some(resolved_key)
        || receipt.fee_paid_atoms < MIN_PAID_VIEW_FEE_ATOMS
        || !registry.verify_paid_view_at(receipt, registry.observed_paid_view_epoch())
    {
        return Err(ViewBudError::UnpaidFallbackView);
    }
    let (record, symbols) = collect_symbols_full_then_mobile(registry, object, network)?;
    Ok(view_public(&record, symbols)?)
}

const MAX_REVEAL_TOTAL_BYTES: usize = 64 * 1024 * 1024;

struct RevealSession {
    object: ObjectKey,
    frames: Vec<BudFrame>,
    retained_bytes: usize,
}

/// Node-local reveal session manager (`bud_storageOpenReveal`, `bud_storageRevealFrames`,
/// `bud_storageCloseReveal`). Collects strictly from [`NetworkSymbolSource`].
#[derive(Default)]
pub struct RevealSessionManager {
    next_id: u64,
    sessions: BTreeMap<u64, RevealSession>,
    retained_bytes: usize,
}

impl RevealSessionManager {
    /// `bud_storageOpenReveal`: collect verified symbols from the network,
    /// rebuild the BOF-1 object in memory (without writing to disk, G7), verify
    /// `commit_object == object`, and prepare logical `BUDF` frames for paging.
    ///
    /// # Errors
    ///
    /// [`ViewBudError`] if `object` is unknown, session table is full, or
    /// network holders do not supply enough valid symbols.
    pub fn open_reveal<N: NetworkSymbolSource>(
        &mut self,
        registry: &BudRegistry,
        object: &ObjectKey,
        repair_per_segment: u32,
        network: &N,
    ) -> Result<u64, ViewBudError> {
        if self.sessions.len() >= MAX_REVEAL_SESSIONS
            || self.retained_bytes >= MAX_REVEAL_TOTAL_BYTES
        {
            return Err(ViewBudError::TooManyRevealSessions);
        }
        let (record, symbols) = collect_symbols_full_then_mobile(registry, object, network)?;
        let seg = Segmentation::new(record.object_len, &record.profile).ok_or(
            ViewBudError::Pipeline(PipelineError::Fountain(FountainError::InvalidProfile)),
        )?;
        let seg_count = seg.count();
        let _ = usize::try_from(seg_count)
            .map_err(|_| ViewBudError::Pipeline(PipelineError::TooLarge))?;
        let mut decoders: BTreeMap<u64, SegmentDecoder> = BTreeMap::new();
        let mut seen_esis: BTreeSet<(u64, u32)> = BTreeSet::new();
        let step_budget = u64::from(
            record
                .symbols_per_segment
                .saturating_add(super::fountain::MAX_EXTRA_SYMBOLS),
        )
        .saturating_mul(seg_count);
        let byte_budget = step_budget
            .saturating_mul(u64::from(record.profile.symbol_size))
            .max(record.object_len.saturating_mul(4).saturating_add(1 << 20));
        let mut meter = Meter::new(byte_budget, step_budget);
        for sym in symbols {
            if sym.segment >= seg_count || !seen_esis.insert((sym.segment, sym.esi)) {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(e) = decoders.entry(sym.segment) {
                let len = seg
                    .len(sym.segment)
                    .ok_or(ViewBudError::Pipeline(PipelineError::TooLarge))?;
                let dec = SegmentDecoder::new(sym.segment, len, &record.profile)
                    .map_err(PipelineError::Fountain)?;
                e.insert(dec);
            }
            if let Some(dec) = decoders.get_mut(&sym.segment) {
                if !dec.is_done() {
                    let _ = dec.push(sym, &mut meter);
                }
            }
        }
        let cap = usize::try_from(record.object_len)
            .map_err(|_| ViewBudError::Pipeline(PipelineError::TooLarge))?;
        let mut object_bytes = Vec::with_capacity(cap.min(1 << 20));
        for idx in 0..seg_count {
            let dec = decoders
                .remove(&idx)
                .ok_or(ViewBudError::InsufficientNetworkSymbols(idx))?;
            let bytes = dec
                .into_bytes()
                .ok_or(ViewBudError::InsufficientNetworkSymbols(idx))?;
            object_bytes.extend_from_slice(&bytes);
        }
        if u64::try_from(object_bytes.len()) != Ok(record.object_len)
            || commit_object(&object_bytes, &record.profile) != Some(record.commitment)
        {
            return Err(ViewBudError::Pipeline(PipelineError::CommitmentMismatch));
        }
        let mut parse_meter = Meter::for_object(record.object_len);
        let _ = Object::decode(&object_bytes, &mut parse_meter).map_err(PipelineError::Object)?;
        let frames = frames_for_object_bytes(&object_bytes, &record.profile, repair_per_segment)
            .map_err(|_| ViewBudError::Pipeline(PipelineError::TooLarge))?;
        let session_bytes = frames.iter().fold(0usize, |acc, f| {
            acc.saturating_add(f.data.len())
                .saturating_add(core::mem::size_of::<BudFrame>())
        });
        if self.retained_bytes.saturating_add(session_bytes) > MAX_REVEAL_TOTAL_BYTES {
            return Err(ViewBudError::TooManyRevealSessions);
        }

        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        self.retained_bytes = self.retained_bytes.saturating_add(session_bytes);
        self.sessions.insert(
            id,
            RevealSession {
                object: *object,
                frames,
                retained_bytes: session_bytes,
            },
        );
        Ok(id)
    }

    /// `bud_storageRevealFrames`: read a bounded page of self-describing `BUDF`
    /// frames (`offset..offset + limit`) from an open reveal session.
    ///
    /// # Errors
    ///
    /// [`ViewBudError::UnknownRevealSession`].
    pub fn reveal_frames(
        &self,
        session_id: u64,
        offset: usize,
        limit: usize,
    ) -> Result<(ObjectKey, Vec<BudFrame>, usize), ViewBudError> {
        let s = self
            .sessions
            .get(&session_id)
            .ok_or(ViewBudError::UnknownRevealSession)?;
        let capped = limit.min(64);
        let total = s.frames.len();
        let page = s
            .frames
            .get(offset..)
            .map(|tail| tail.iter().take(capped).cloned().collect())
            .unwrap_or_default();
        Ok((s.object, page, total))
    }

    /// `bud_storageCloseReveal`: drop the reveal session from memory immediately.
    ///
    /// # Errors
    ///
    /// [`ViewBudError::UnknownRevealSession`].
    pub fn close_reveal(&mut self, session_id: u64) -> Result<(), ViewBudError> {
        let removed = self
            .sessions
            .remove(&session_id)
            .ok_or(ViewBudError::UnknownRevealSession)?;
        self.retained_bytes = self.retained_bytes.saturating_sub(removed.retained_bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::keys::derive_object_content_key;
    use super::super::limits::{BudLimits, Profile};
    use super::super::params::BudParams;
    use super::super::pipeline::{
        committed_symbols, prepare_public_upload, prepare_sealed_upload, PreparedUpload,
    };
    use super::*;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    /// The symbols a segment commits under the default parameters.
    fn space() -> u32 {
        committed_symbols(&SMALL, &BudParams::default()).unwrap()
    }

    fn public(content: &[u8]) -> PreparedUpload {
        prepare_public_upload(content, &SMALL, &BudLimits::default(), space()).unwrap()
    }

    /// Validator keys of the Full holders `[10..10 + n]` of
    /// [`BudRegistry::with_full_custodians`].
    fn holder_keys(n: u8) -> BTreeMap<Address, Vec<u8>> {
        use crate::crypto::pq::ml_dsa_public_key;
        use crate::crypto::scheme::SchemeId;
        (10..10 + n)
            .map(|v| {
                (
                    [v; 32],
                    ml_dsa_public_key(SchemeId::ML_DSA_65, &[v; 32]).unwrap(),
                )
            })
            .collect()
    }

    /// Store a corrupted copy of `holder`'s share of segment 0.
    fn poison(
        net: &mut MemorySymbolNetwork,
        reg: &BudRegistry,
        key: &ObjectKey,
        up: &PreparedUpload,
        holder: &Address,
    ) {
        let share = reg
            .object_view(key)
            .unwrap()
            .live_shares(0)
            .into_iter()
            .find(|s| s.share.validator == *holder)
            .unwrap();
        let start = share.share.first_esi as usize;
        let mut bad = up.segments[0][start..start + share.share.symbols as usize].to_vec();
        bad[0].data[0] ^= 0xFF;
        net.store_holder_share(*holder, *key, 0, bad);
    }

    #[test]
    fn bud_e2e_reveal_collects_from_network_and_enforces_paid_public_fallback() {
        let mut reg = BudRegistry::with_full_custodians(4);
        let mut net = MemorySymbolNetwork::default();

        let pub_up = public(b"network-collected reveal payload");
        let pub_key = pub_up.record.commitment;
        reg.register_placed([1; 32], pub_up.record.clone(), 0, 20)
            .unwrap();
        assert!(net.push_object(&reg, &pub_key, &pub_up.segments, &pub_up.segment_roots) >= 4);

        // Reveal session fails if network has no symbols, succeeds when network holders serve.
        let empty_net = MemorySymbolNetwork::default();
        let mut reveal_mgr = RevealSessionManager::default();
        assert!(matches!(
            reveal_mgr.open_reveal(&reg, &pub_key, 2, &empty_net),
            Err(ViewBudError::InsufficientNetworkSymbols(0))
        ));

        let sid = reveal_mgr.open_reveal(&reg, &pub_key, 2, &net).unwrap();
        let (obj, frames, total) = reveal_mgr.reveal_frames(sid, 0, 16).unwrap();
        assert_eq!(obj, pub_key);
        assert!(!frames.is_empty());
        assert_eq!(frames.len(), total.min(16));
        reveal_mgr.close_reveal(sid).unwrap();
        assert_eq!(
            reveal_mgr.reveal_frames(sid, 0, 4),
            Err(ViewBudError::UnknownRevealSession)
        );

        let receipt_id = [0xA5; 32];
        // Unpaid or unrecorded off-chain fallback is refused; an on-chain
        // paid fallback succeeds on public content.
        assert_eq!(
            fallback_decode_public(
                &reg,
                &pub_key,
                &PaidViewReceipt {
                    payer: [2; 32],
                    object: pub_key,
                    receipt_id,
                    fee_paid_atoms: MIN_PAID_VIEW_FEE_ATOMS - 1,
                },
                &net,
            ),
            Err(ViewBudError::UnpaidFallbackView)
        );
        assert_eq!(
            fallback_decode_public(
                &reg,
                &pub_key,
                &PaidViewReceipt {
                    payer: [2; 32],
                    object: pub_key,
                    receipt_id,
                    fee_paid_atoms: MIN_PAID_VIEW_FEE_ATOMS,
                },
                &net,
            ),
            Err(ViewBudError::UnpaidFallbackView)
        );
        reg.record_paid_view([2; 32], pub_key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 1)
            .unwrap();
        let decoded = fallback_decode_public(
            &reg,
            &pub_key,
            &PaidViewReceipt {
                payer: [2; 32],
                object: pub_key,
                receipt_id,
                fee_paid_atoms: MIN_PAID_VIEW_FEE_ATOMS,
            },
            &net,
        )
        .unwrap();
        assert_eq!(decoded, b"network-collected reveal payload");

        // Sealed content never allows validator fallback decode, even when paid.
        let ck = derive_object_content_key(&[0x77; 32], 1);
        let sealed_up = prepare_sealed_upload(
            b"private",
            &ck,
            [0x22; 24],
            &SMALL,
            &BudLimits::default(),
            space(),
        )
        .unwrap();
        let sealed_key = sealed_up.record.commitment;
        reg.register_placed([1; 32], sealed_up.record, 0, 20)
            .unwrap();
        assert_eq!(
            fallback_decode_public(
                &reg,
                &sealed_key,
                &PaidViewReceipt {
                    payer: [2; 32],
                    object: sealed_key,
                    receipt_id: [0xA6; 32],
                    fee_paid_atoms: 10_000,
                },
                &net,
            ),
            Err(ViewBudError::SealedFallbackForbidden)
        );
    }

    #[test]
    fn collect_and_reveal_survive_byzantine_full_holder_poisoning() {
        let mut reg = BudRegistry::with_full_custodians(4);
        let mut net = MemorySymbolNetwork::default();

        let payload = b"Byzantine holder poisoning must not stop verified recovery".repeat(8);
        let up = public(&payload);
        let key = up.record.commitment;
        reg.register_placed([1; 32], up.record.clone(), 0, 20)
            .unwrap();
        net.push_object(&reg, &key, &up.segments, &up.segment_roots);
        // One of four Full holders serves a corrupted share: f = 1, so the
        // other three still carry k + 2 symbols.
        poison(&mut net, &reg, &key, &up, &[10; 32]);

        assert_eq!(view_from_network(&reg, &key, None, &net).unwrap(), payload);

        let mut reveal_mgr = RevealSessionManager::default();
        let sid = reveal_mgr.open_reveal(&reg, &key, 2, &net).unwrap();
        let (_, frames, _) = reveal_mgr.reveal_frames(sid, 0, 64).unwrap();
        let mut meter = Meter::for_object(1 << 20);
        let extracted = super::super::two_path::extract_object_from_frames(&frames, &mut meter)
            .unwrap()
            .public_content()
            .unwrap();
        assert_eq!(extracted, payload);
    }

    #[test]
    fn collect_survives_two_simultaneous_byzantine_holders_and_refuses_total_poison() {
        // Seven Full holders tolerate f = 2: the base of the rule gives the
        // other five at least k + 2 symbols.
        let mut reg = BudRegistry::with_full_custodians(7);
        let mut net = MemorySymbolNetwork::default();

        // An incompressible payload, so a segment needs k distinct symbols.
        let payload: Vec<u8> = (0u64..48)
            .flat_map(|i| crate::core::hash::hash_fields_bytes(&[b"BYZ5", &i.to_le_bytes()]))
            .collect();
        let up = public(&payload);
        let key = up.record.commitment;
        reg.register_placed([1; 32], up.record.clone(), 0, 20)
            .unwrap();
        net.push_object(&reg, &key, &up.segments, &up.segment_roots);
        poison(&mut net, &reg, &key, &up, &[10; 32]);
        poison(&mut net, &reg, &key, &up, &[11; 32]);

        assert_eq!(view_from_network(&reg, &key, None, &net).unwrap(), payload);

        // When all shares are poisoned, collection returns no unverified
        // symbols rather than leaking Byzantine bytes.
        for v in 10u8..17 {
            poison(&mut net, &reg, &key, &up, &[v; 32]);
        }
        let (_, syms) = collect_symbols_full_then_mobile(&reg, &key, &net).unwrap();
        assert!(
            syms.is_empty(),
            "unverified Byzantine symbols must never leak out of collect_symbols_full_then_mobile"
        );
        assert!(matches!(
            view_from_network(&reg, &key, None, &net),
            Err(ViewBudError::Pipeline(PipelineError::SegmentMissing(0)))
        ));
    }

    #[test]
    fn finalized_replacement_redirects_view_reveal_and_paid_fallback() {
        use super::super::bof1::Object;
        use super::super::custody::{segments_root, symbol_leaf, symbol_root};
        use super::super::pipeline::ObjectRecord;
        use super::super::replace::sign_replace_attestation;

        let payload = b"redirectable public B.U.D. payload ".repeat(6);
        let up_old = public(&payload);
        let old_key = up_old.record.commitment;
        let raw_obj = Object::raw_public(&payload);
        let raw_bytes = raw_obj.encode();
        let new_commit = commit_object(&raw_bytes, &SMALL).unwrap();
        let enc_raw = SegmentEncoder::new(0, &raw_bytes, &SMALL).unwrap();
        let k_raw = enc_raw.k();
        let mut syms_new = enc_raw.source_symbols();
        syms_new.extend(enc_raw.repair_symbols(0, space() - k_raw).unwrap());
        let leaves_new: Vec<(u32, [u8; 32])> = syms_new
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let root_new = symbol_root(&leaves_new);
        let new_record = ObjectRecord {
            content_id: up_old.record.content_id,
            object_len: raw_bytes.len() as u64,
            commitment: new_commit,
            profile: SMALL,
            codec: raw_obj.header.codec,
            symbols_per_segment: space(),
            segments_root: segments_root(&[root_new]),
        };

        let mut reg = BudRegistry::with_full_custodians(4);
        reg.register_placed([1; 32], up_old.record.clone(), 0, 40)
            .unwrap();
        let receipt_id = [0xE4; 32];
        reg.record_paid_view([9; 32], old_key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 1)
            .unwrap();

        let attestations: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation([v; 32], &[v; 32], &old_key, &new_record).unwrap())
            .collect();
        let new_key = reg
            .replace_object(
                ([10; 32], 10_000),
                &old_key,
                new_record,
                &attestations,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    3,
                    &holder_keys(4),
                ),
            )
            .unwrap();
        reg.ack_all(&new_key);
        assert!(reg.object(&old_key).is_none());

        let mut net = MemorySymbolNetwork::default();
        net.push_object(&reg, &new_key, &[syms_new], &[root_new]);

        assert_eq!(
            view_from_network(&reg, &old_key, None, &net).unwrap(),
            payload
        );
        let mut reveal = RevealSessionManager::default();
        let sid = reveal.open_reveal(&reg, &old_key, 1, &net).unwrap();
        reveal.close_reveal(sid).unwrap();
        assert_eq!(
            fallback_decode_public(
                &reg,
                &old_key,
                &PaidViewReceipt {
                    payer: [9; 32],
                    object: old_key,
                    receipt_id,
                    fee_paid_atoms: MIN_PAID_VIEW_FEE_ATOMS,
                },
                &net,
            )
            .unwrap(),
            payload
        );
    }

    #[test]
    fn pending_replacement_falls_back_to_confirmed_old_symbols_when_new_shares_not_yet_pushed() {
        use super::super::content_gateway::BudContentGateway;
        use super::super::content_ref::ContentRef;
        use super::super::pipeline::ObjectRecord;
        use super::super::registry::BudQuery;
        use super::super::replace::sign_replace_attestation;

        let mut reg = BudRegistry::with_full_custodians(4);
        let mut net = MemorySymbolNetwork::default();
        let owner = [1u8; 32];
        let payload =
            b"content available from confirmed old shares during pending handover".repeat(4);
        let old_up = public(&payload);
        let old_key = old_up.record.commitment;
        reg.register_placed(owner, old_up.record.clone(), 0, 50)
            .unwrap();
        let nft = [0xF1; 32];
        reg.bind_nft(nft, owner, Some(owner), &old_key).unwrap();
        net.push_object(&reg, &old_key, &old_up.segments, &old_up.segment_roots);

        let mut new_bytes = payload.clone();
        new_bytes.push(0x00);
        let new_up = public(&new_bytes);
        let new_record = ObjectRecord {
            content_id: old_up.record.content_id,
            object_len: new_up.record.object_len,
            commitment: [0xEE; 32],
            profile: SMALL,
            codec: 0,
            symbols_per_segment: new_up.record.symbols_per_segment,
            segments_root: new_up.record.segments_root,
        };
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation([v; 32], &[v; 32], &old_key, &new_record).unwrap())
            .collect();
        let new_key = reg
            .replace_object(
                ([10; 32], 10_000),
                &old_key,
                new_record,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    3,
                    &holder_keys(4),
                ),
            )
            .unwrap();

        // `new_key` is not placed or acknowledged yet and no holder has its
        // symbols; the NFT metadata advertises both states.
        let nft_info = reg.query_json(&BudQuery::Nft(nft));
        assert_eq!(nft_info["custody_confirmed"], false);
        assert_eq!(
            nft_info["pending_fallback_commitment"],
            hex::encode(old_key)
        );

        assert_eq!(
            view_from_network(&reg, &new_key, None, &net).unwrap(),
            payload
        );
        let cref = ContentRef::new(old_up.record.content_id, new_key, Some(nft)).unwrap();
        let bundle = BudContentGateway::fetch_symbol_bundle(&reg, &cref, &net).unwrap();
        assert_eq!(
            BudContentGateway::decode_symbol_bundle(&bundle, None).unwrap(),
            payload
        );
    }

    #[test]
    fn verify_segment_candidate_refuses_a_root_no_proof_admits() {
        let up = public(b"an unproven segment root must never skip Merkle verification");
        let refuse: RootCheck<'_> = &|_| false;
        assert!(verify_segment_candidate(
            0,
            up.record.object_len,
            (&up.record, refuse),
            &up.segments[0],
            std::slice::from_ref(&up.segments[0]),
        )
        .is_none());
        let root = up.segment_roots[0];
        let admit = move |r: &[u8; 32]| *r == root;
        assert!(verify_segment_candidate(
            0,
            up.record.object_len,
            (&up.record, &admit),
            &up.segments[0],
            std::slice::from_ref(&up.segments[0]),
        )
        .is_some());
    }
}

#[cfg(test)]
mod view_entry_ceiling_tests {
    use super::super::limits::{BudLimits, Profile};
    use super::super::pipeline::{prepare_public_upload, view_public, MAX_SYMBOLS_PER_SEGMENT};
    use super::*;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    /// `view_public` derives its step and byte budgets from
    /// `record.symbols_per_segment`, which the submitter chose. A record above
    /// the protocol ceiling must be refused at the entry with a named error,
    /// not silently filtered deeper in, so no caller can mistake the refusal
    /// for a missing segment.
    #[test]
    fn view_public_refuses_a_record_above_the_ceiling_at_the_entry() {
        let data = b"a viewer payload whose record overstates its placement";
        let up = prepare_public_upload(data, &SMALL, &BudLimits::default(), 20).unwrap();
        let mut record = up.record.clone();
        record.symbols_per_segment = MAX_SYMBOLS_PER_SEGMENT + 1;
        match view_public(&record, up.segments.concat()) {
            Err(PipelineError::TooManySymbols { want, max }) => {
                assert_eq!(
                    (want, max),
                    (MAX_SYMBOLS_PER_SEGMENT + 1, MAX_SYMBOLS_PER_SEGMENT)
                );
            }
            other => panic!("an overstated record must be refused at the entry, got {other:?}"),
        }
    }
}
