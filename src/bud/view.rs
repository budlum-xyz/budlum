//! B.U.D. view flow and paid fallback decoding.
//!
//! A viewer collects symbols from the network and decodes on its own device;
//! the node assembles nothing for it. The paid public fallback
//! (`bud_storageGetContent`) is the one server-side decode, served from
//! `src/bud/rpc.rs`.
//!
//! Security invariants enforced here:
//! 1. **Network closure**: a view never accepts caller-supplied content
//!    bytes. Symbols come strictly through [`NetworkSymbolSource`] (Full
//!    holders first, then Mobile holders) and the reconstructed object is
//!    checked against `record.commitment`.
//! 2. **G8 Paid Public Fallback (`bud-paid-view`)**: server-side fallback decoding
//!    (`fallback_decode_public`) requires a [`PaidViewReceipt`] covering at least
//!    `MIN_PAID_VIEW_FEE_ATOMS` and unconditionally refuses `ContentIdKind::Sealed`
//!    (`ViewBudError::SealedFallbackForbidden`).

use super::content_id::ContentIdKind;
#[cfg(test)]
use super::content_id::ContentKey;
#[cfg(test)]
use super::custody::prove_segment_root;
use super::custody::{verify_segment_root, PathStep};
use super::fountain::verify::{self, VerifiedSymbol};
use super::fountain::{FountainError, Symbol};
#[cfg(test)]
use super::pipeline::view_sealed;
use super::pipeline::{view_public, ObjectRecord, PipelineError};
use super::placement::{Class, Share};
use super::registry::{Address, BudRegistry, ObjectKey, ObjectRoots};
use super::segment::Segmentation;
use std::collections::{BTreeMap, BTreeSet};

/// Minimum fee in BUD base units required for G8 validator fallback decoding
/// (`0.0001 BUD` = `100` base units at `10^6` scale).
pub const MIN_PAID_VIEW_FEE_ATOMS: u64 = 100;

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

    /// The same range as [`Self::fetch_holder_symbols`], each symbol with
    /// its custody proof, when the source keeps proofs. Empty otherwise.
    fn fetch_proven_symbols(
        &self,
        _holder: &Address,
        _object: &ObjectKey,
        _segment: u64,
        _first_esi: u32,
        _count: u32,
    ) -> Vec<super::symbol_protocol::VerifiedSymbolItem> {
        Vec::new()
    }
}

/// In-memory network symbol map for tests and local custody pools.
#[derive(Debug, Default, Clone)]
#[cfg(test)]
pub struct MemorySymbolNetwork {
    holders: BTreeMap<(Address, ObjectKey, u64), Vec<Symbol>>,
    paths: BTreeMap<(ObjectKey, u64), ([u8; 32], Vec<PathStep>)>,
}

#[cfg(test)]
impl MemorySymbolNetwork {
    /// Push every live holder of `key` its share of `segments`, and the
    /// segment roots. Returns the number of shares pushed.
    #[cfg(test)]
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

#[cfg(test)]
impl MemorySymbolNetwork {
    /// Populate `holder`'s custody symbols for `(object, segment)`.
    #[cfg(test)]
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
    #[cfg(test)]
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
/// For empty-network test views. Every
/// read comes back empty, so a view through it fails with a missing-symbols
/// error and never returns unverified bytes.
#[derive(Debug, Default, Clone, Copy)]
#[cfg(test)]
pub struct NoSymbolsHeld;

#[cfg(test)]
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

#[cfg(test)]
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
    /// G8 validator fallback decode is strictly forbidden on sealed objects.
    SealedFallbackForbidden,
    /// G8 fallback decode requires `fee_paid_atoms >= MIN_PAID_VIEW_FEE_ATOMS` for the target object.
    UnpaidFallbackView,
    /// Network holders did not return `k + 2` valid symbols to rebuild segment `u64`.
    InsufficientNetworkSymbols(u64),
    /// The object's bytes, more than the node puts together in one answer:
    /// it is read by its symbols.
    TooLongForOneAnswer(u64),
    /// Pipeline commitment or content-id verification failed.
    Pipeline(PipelineError),
}

/// The longest object a node puts together itself. A volume, whose members
/// it answers for, is the longest; anything else is read by its symbols,
/// segment by segment, by whoever wants it.
pub const MAX_WHOLE_READ_BYTES: u64 = 16 * 1024 * 1024;

/// The longest object a node puts together for nothing, for whoever asks
/// what a name serves: a site's manifest, not its films.
pub const MAX_FREE_READ_BYTES: u64 = super::upload::MAX_BUFFERED_UPLOAD_BYTES;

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
) -> Option<Vec<VerifiedSymbol>> {
    let segment = verify::verify_segment(
        seg,
        seg_len,
        &record.profile,
        record.space_of(seg),
        root_ok,
        candidate_syms,
    )?;
    Some(segment.confirm(all_share_batches.iter().flatten()))
}

fn isolate_verified_segment_symbols(
    seg: u64,
    seg_len: u64,
    record: (&ObjectRecord, RootCheck<'_>),
    share_batches: &[Vec<Symbol>],
) -> Vec<VerifiedSymbol> {
    let mut all_flat = Vec::new();
    for b in share_batches {
        all_flat.extend(b.iter().cloned());
    }
    if all_flat.is_empty() {
        return Vec::new();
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

/// Symbols past the source count a decode takes when a source symbol is
/// missing: it then fails about once in ten million.
const DECODE_SLACK: u64 = 2;

/// Whether `have` decodes `segment`: all its source symbols, or its count
/// and [`DECODE_SLACK`] more.
fn suffices(layout: &Segmentation, segment: u64, have: &[VerifiedSymbol]) -> bool {
    let Some(k) = layout.source_symbols(segment).map(|k| k.max(1)) else {
        return false;
    };
    let source = have.iter().filter(|s| u64::from(s.esi()) < k).count() as u64;
    source == k || have.len() as u64 >= k + DECODE_SLACK
}

/// Add to `have` what the holder of `share` answers with proofs, each
/// symbol checked under the segment's root and taken once.
fn collect_proven<N: NetworkSymbolSource>(
    network: &N,
    roots: &ObjectRoots,
    record: &ObjectRecord,
    key: &ObjectKey,
    (segment, share): (u64, &Share),
    have: &mut Vec<VerifiedSymbol>,
) {
    let mut seen: BTreeSet<u32> = have.iter().map(VerifiedSymbol::esi).collect();
    let end = share.first_esi.saturating_add(share.symbols);
    let mut at = share.first_esi;
    while at < end {
        let count = (end - at).min(super::symbol_protocol::MAX_SYMBOLS_PER_REQUEST);
        for item in network.fetch_proven_symbols(&share.validator, key, segment, at, count) {
            if let Ok(symbol) = super::symbol_protocol::verify_item_symbol(
                roots,
                record.profile.symbol_size,
                segment,
                &item,
            ) {
                if seen.insert(symbol.esi()) {
                    have.push(symbol);
                }
            }
        }
        at = at.saturating_add(count);
    }
}

fn collect_verified_for_live_key<N: NetworkSymbolSource>(
    registry: &BudRegistry,
    resolved_key: &ObjectKey,
    network: &N,
) -> Result<(ObjectRecord, Vec<VerifiedSymbol>, Option<u64>), ViewBudError> {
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

    let segmentation = Segmentation::new(record.object_len, &record.profile).ok_or(
        ViewBudError::Pipeline(PipelineError::Fountain(FountainError::InvalidProfile)),
    )?;
    // Symbols with a proof are checked one by one, which codes nothing. A
    // segment they suffice for needs no second look: the bytes decoded from
    // them are held to the object's commitment.
    let mut proven_symbols: BTreeMap<u64, Vec<VerifiedSymbol>> = BTreeMap::new();
    for (seg, sh) in &shares_ordered {
        let have = proven_symbols.entry(*seg).or_default();
        if !suffices(&segmentation, *seg, have) {
            collect_proven(network, &roots, &record, resolved_key, (*seg, sh), have);
        }
    }
    proven_symbols.retain(|seg, have| suffices(&segmentation, *seg, have));
    shares_ordered.retain(|(seg, _)| !proven_symbols.contains_key(seg));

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

    let seg_count = segmentation.count();
    let mut first_missing: Option<u64> = None;
    let mut collected = Vec::new();
    for seg in 0..seg_count {
        if let Some(have) = proven_symbols.remove(&seg) {
            collected.extend(have);
            continue;
        }
        let (Some(batches), Some(seg_len)) = (per_segment_batches.get(&seg), segmentation.len(seg))
        else {
            first_missing.get_or_insert(seg);
            continue;
        };
        let known = proven.get(&seg);
        let root_ok = |root: &[u8; 32]| {
            known.is_some_and(|k| k.contains(root))
                || (roots.segments == 1 && segment_root_proven(&roots, seg, root, &[]))
        };
        let verified = isolate_verified_segment_symbols(seg, seg_len, (&record, &root_ok), batches);
        if verified.is_empty() {
            first_missing.get_or_insert(seg);
        } else {
            collected.extend(verified);
        }
    }
    Ok((record, collected, first_missing))
}

/// Collect symbols for every segment of `object` from `network`, querying
/// `Class::Full` shares before `Class::Mobile` shares and
/// isolating Byzantine holder replies against segment roots proven to the
/// record's segments root.
///
/// When `object` is a pending `ReplaceObject` successor awaiting custody
/// confirmation and holders do not yet serve the new shares, transparently falls
/// back to the still-confirmed predecessor object's verified symbols.
///
/// # Errors
///
/// [`ViewBudError::UnknownObject`] if `object` is not registered,
/// [`ViewBudError::TooLongForOneAnswer`] over [`MAX_WHOLE_READ_BYTES`], or
/// [`ViewBudError::InsufficientNetworkSymbols`] naming the first segment no
/// holder's reply rebuilt (after the confirmed predecessor, if any).
pub fn collect_symbols_full_then_mobile<N: NetworkSymbolSource>(
    registry: &BudRegistry,
    object: &ObjectKey,
    network: &N,
) -> Result<(ObjectRecord, Vec<VerifiedSymbol>), ViewBudError> {
    let (resolved_key, entry) = registry
        .resolve_live_object(object)
        .ok_or(ViewBudError::UnknownObject)?;
    if entry.record.object_len > MAX_WHOLE_READ_BYTES {
        return Err(ViewBudError::TooLongForOneAnswer(entry.record.object_len));
    }
    // A successor whose placement is not drawn yet has no holders to ask:
    // like one whose holders do not serve it yet, it reads through its
    // confirmed predecessor.
    let missing = match collect_verified_for_live_key(registry, &resolved_key, network) {
        Ok((record, collected, None)) => return Ok((record, collected)),
        Ok((_, _, Some(segment))) => Some(segment),
        Err(ViewBudError::UnknownObject) => None,
        Err(e) => return Err(e),
    };
    if let Some(fallback_key) = registry.pending_confirmed_fallback(&resolved_key) {
        if let Ok((fb_record, fb_collected, None)) =
            collect_verified_for_live_key(registry, &fallback_key, network)
        {
            return Ok((fb_record, fb_collected));
        }
    }
    // A segment no holder rebuilt cannot be decoded: say which, rather than
    // hand on a set that only fails later.
    Err(missing.map_or(
        ViewBudError::UnknownObject,
        ViewBudError::InsufficientNetworkSymbols,
    ))
}

/// Client-side logical view (G4): reconstruct and verify public or grant-authorized
/// sealed content from symbols collected over the network.
///
/// # Errors
///
/// [`ViewBudError`] if access is missing (`Sealed` without `grant_key`) or verification fails.
#[cfg(test)]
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

#[cfg(test)]
mod tests {
    use super::super::fountain::SegmentEncoder;
    use super::super::keys::derive_object_content_key;
    use super::super::limits::{BudLimits, Profile};
    use super::super::params::BudParams;
    use super::super::pipeline::{
        committed_symbols, prepare_public_upload, prepare_sealed_upload, PreparedUpload,
    };
    use super::super::segment::commit_object;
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
        (10..10 + n)
            .map(|v| {
                (
                    [v; 32],
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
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
    fn bud_e2e_view_collects_from_network_and_enforces_paid_public_fallback() {
        let mut reg = BudRegistry::with_full_custodians(4);
        let mut net = MemorySymbolNetwork::default();

        let pub_up = public(b"network-collected reveal payload");
        let pub_key = pub_up.record.commitment;
        reg.register_placed([1; 32], pub_up.record.clone(), 0, 20)
            .unwrap();
        assert!(net.push_object(&reg, &pub_key, &pub_up.segments, &pub_up.segment_roots) >= 4);

        // A view collects from the network: nothing without holders, the
        // content once they serve.
        let empty_net = MemorySymbolNetwork::default();
        assert!(matches!(
            view_from_network(&reg, &pub_key, None, &empty_net),
            Err(ViewBudError::InsufficientNetworkSymbols(0))
        ));
        assert_eq!(
            view_from_network(&reg, &pub_key, None, &net).unwrap(),
            b"network-collected reveal payload"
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
            [0x22; 32],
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

        // The optical path is built on the viewer's device from the same
        // collected symbols: object bytes, then frames, then back.
        let (record, symbols) = collect_symbols_full_then_mobile(&reg, &key, &net).unwrap();
        let object_bytes = super::super::pipeline::decode_object(&record, symbols).unwrap();
        let frames =
            super::super::frame::frames_for_object_bytes(&object_bytes, &record.profile, 2)
                .unwrap();
        let mut meter = super::super::meter::Meter::for_object(1 << 20);
        let extracted = super::super::two_path::extract_object_from_frames(
            &frames,
            &up.record.commitment,
            &up.record.profile,
            &mut meter,
        )
        .unwrap()
        .public_content()
        .unwrap();
        assert_eq!(extracted, payload);
    }

    #[test]
    fn a_long_object_is_read_by_its_symbols_and_not_put_together_here() {
        let mut reg = BudRegistry::with_full_custodians(4);
        let up = public(b"the first bytes of a film");
        let mut film = up.record;
        film.object_len = MAX_WHOLE_READ_BYTES + 1;
        let key = film.commitment;
        reg.register_placed([1; 32], film, 0, 20).unwrap();
        let net = MemorySymbolNetwork::default();
        assert!(matches!(
            collect_symbols_full_then_mobile(&reg, &key, &net),
            Err(ViewBudError::TooLongForOneAnswer(len)) if len == MAX_WHOLE_READ_BYTES + 1
        ));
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

        // When all shares are poisoned, collection names the segment it
        // could not rebuild rather than leaking Byzantine bytes.
        for v in 10u8..17 {
            poison(&mut net, &reg, &key, &up, &[v; 32]);
        }
        assert!(
            matches!(
                collect_symbols_full_then_mobile(&reg, &key, &net),
                Err(ViewBudError::InsufficientNetworkSymbols(0))
            ),
            "unverified Byzantine symbols must never leak out of collect_symbols_full_then_mobile"
        );
        assert!(matches!(
            view_from_network(&reg, &key, None, &net),
            Err(ViewBudError::InsufficientNetworkSymbols(0))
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
        let raw_bytes = raw_obj.encode().unwrap();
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
            reference: Default::default(),
            class: Default::default(),
            placement_rule: 1,
            tail_symbols: 0,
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
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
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
            reference: Default::default(),
            class: Default::default(),
            placement_rule: 1,
            tail_symbols: 0,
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
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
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
    use super::super::pipeline::{
        prepare_public_upload, verify_object_symbols, view_public, MAX_SYMBOLS_PER_SEGMENT,
    };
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
        let verified = verify_object_symbols(&up.record, up.segments.concat()).unwrap();
        let mut record = up.record.clone();
        record.symbols_per_segment = MAX_SYMBOLS_PER_SEGMENT + 1;
        for outcome in [
            verify_object_symbols(&record, up.segments.concat()).map(|_| Vec::new()),
            view_public(&record, verified),
        ] {
            match outcome {
                Err(PipelineError::TooManySymbols { want, max }) => {
                    assert_eq!(
                        (want, max),
                        (MAX_SYMBOLS_PER_SEGMENT + 1, MAX_SYMBOLS_PER_SEGMENT)
                    );
                }
                other => {
                    panic!("an overstated record must be refused at the entry, got {other:?}")
                }
            }
        }
    }
}
