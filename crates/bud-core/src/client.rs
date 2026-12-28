//! The client side of B.U.D.: what a wallet, an SDK or the `bud storage`
//! CLI runs on the user's device.
//!
//! Coding and sealing happen here, never on a node:
//!
//! * `prepare_upload` codes an object (and seals it when given a content
//!   key) into its record, its symbols and its segment roots;
//!   [`seal`] does so under a wallet's [`DataRoot`] at a derivation path.
//! * `share_items` cuts one holder's share, each symbol with its custody
//!   proof, in batches the `bud_storagePutSymbols` door takes.
//! * `open_view` checks fetched symbols against the record and decodes
//!   them, opening a sealed object with its content key.
//! * [`prepare_upload_stream`], [`seal_stream`] and [`open_view_stream`] do
//!   the same for content of any size with one segment in memory
//!   ([`super::stream`]); [`cut_share`] cuts a holder's share from one
//!   streamed segment.
//! * [`grant`] builds a 112-byte grant row and its capsule for the
//!   `IssueViewGrant` transaction.
//!
//! The `*_from_answer` helpers read the node's JSON answers; nothing a node
//! answers is trusted past what the record and the proofs check.

use super::bof1::Object;
use super::content_id::{ContentIdKind, ContentKey};
use super::custody::{symbol_leaves, PathStep, SymbolTree};
use super::fountain::Symbol;
use super::grants::{
    build_grant, compute_grant_tag, Capsule, GrantBudError, GrantPolicy, GrantRow,
};
use super::ids::{Address, NftId, ObjectKey};
use super::limits::{BudLimits, Profile};
#[cfg(test)]
use super::pipeline::{
    prepare_public_upload, prepare_sealed_upload_csprng, view_public, view_sealed,
};
use super::pipeline::{
    prepare_sealed_object, prepare_sealed_upload, verify_object_symbols, ObjectRecord,
    PipelineError, PreparedUpload, SpacePlan, TailSpace,
};
use super::placement::RULE_2;
use super::seal::Padding;
use super::segment::SegmentHint;
use super::stream::{view_stream, Reopen, SegmentFetch, StreamUpload};
use super::symbol_items::{VerifiedSymbolItem, MAX_SYMBOLS_PER_REQUEST};
use super::wallet_data::DataRoot;
use serde_json::Value;

/// Convenience: the type `cut_share`, `grant` and `open_view_derived` take;
/// `src/bin/support/storage_cli.rs` calls them.
///
/// Why a client step failed.
///
/// Convenience: the error of `prepare_upload_stream` and the other client steps, which
/// `src/bin/support/storage_cli.rs` runs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    /// Coding, checking or decoding failed.
    #[error("pipeline: {0:?}")]
    Pipeline(PipelineError),
    /// A node's answer lacks a field or has the wrong shape.
    #[error("malformed answer: {0}")]
    Answer(&'static str),
    /// A sealed object needs its content key.
    #[error("a sealed object needs its content key")]
    KeyRequired,
    /// A share names a segment or a range the upload does not have.
    #[error("the share is outside the upload")]
    ShareOutOfRange,
    /// The grant row or its capsule failed its checks.
    #[error("grant: {0:?}")]
    Grant(GrantBudError),
    /// The source could not be read.
    #[error("reading the source: {0}")]
    Io(String),
}

impl From<PipelineError> for ClientError {
    fn from(e: PipelineError) -> Self {
        Self::Pipeline(e)
    }
}

/// One holder's share of one segment, as the placement answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Share {
    /// `false` for a Full holder, so Full holders sort first.
    pub mobile: bool,
    /// The segment.
    pub segment: u64,
    /// The share's first ESI.
    pub first_esi: u32,
    /// The share's symbol count.
    pub symbols: u32,
    /// The holder.
    pub holder: Address,
}

fn hex32(val: &Value) -> Option<[u8; 32]> {
    let raw = val.as_str()?;
    let bytes = hex::decode(raw.strip_prefix("0x").unwrap_or(raw)).ok()?;
    bytes.try_into().ok()
}

/// The shares of `segment` from a `bud_storageGetPlacement` answer asked
/// with `{"object", "segment"}`, Full holders first.
#[must_use]
pub fn shares_from_answer(segment: u64, answer: &Value) -> Vec<Share> {
    let Some(items) = answer.get("shares").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut shares: Vec<Share> = items
        .iter()
        .filter_map(|s| {
            Some(Share {
                mobile: s.get("class")?.as_str()? != "Full",
                segment,
                first_esi: u32::try_from(s.get("first_esi")?.as_u64()?).ok()?,
                symbols: u32::try_from(s.get("symbols")?.as_u64()?).ok()?,
                holder: hex32(s.get("validator")?)?,
            })
        })
        .collect();
    shares.sort_unstable();
    shares
}

/// The record a `bud_storageGetObject` answer carries.
///
/// # Errors
///
/// [`ClientError::Answer`] when the object is not live or the answer
/// carries no record.
pub fn record_from_answer(answer: &Value) -> Result<ObjectRecord, ClientError> {
    if answer.get("status").and_then(Value::as_str) != Some("live") {
        return Err(ClientError::Answer("the object is not live"));
    }
    serde_json::from_value(answer.get("record").cloned().unwrap_or(Value::Null))
        .map_err(|_| ClientError::Answer("the answer carries no record"))
}

/// Symbols fetched beyond a segment's source count before decoding: the
/// fountain decodes from `k` with a small overhead.
const FETCH_SLACK: u64 = 4;

/// Retries of one symbol read refused for its rate: by the holder's
/// per-second limit, or by the door's per-address budget (HTTP 429). The
/// pause doubles from [`RATE_LIMIT_PAUSE`] up to [`RATE_LIMIT_PAUSE_MAX`],
/// so the retries outlast a door's one-minute window; a fixed quarter of a
/// second gave up after five seconds and left the segment short.
const RATE_LIMIT_RETRIES: u32 = 20;

/// The first pause before a rate-limited read is asked again.
const RATE_LIMIT_PAUSE: std::time::Duration = std::time::Duration::from_millis(250);

/// The longest pause between two asks of one rate-limited read.
const RATE_LIMIT_PAUSE_MAX: std::time::Duration = std::time::Duration::from_secs(8);

/// The pause before the retry after `tries` rate-limited asks.
fn rate_limit_pause(tries: u32) -> std::time::Duration {
    RATE_LIMIT_PAUSE
        .saturating_mul(1 << tries.min(5))
        .min(RATE_LIMIT_PAUSE_MAX)
}

/// Enough symbols of one segment of `object` to decode it, Full holders
/// first, and the roots the holders claim for it, read through `call` (a
/// `bud_storage*` method and its one parameter object). Nothing is trusted
/// yet: the view checks every symbol against the record.
///
/// # Errors
///
/// The placement read's error, or a holder's when those that did answer had
/// fewer symbols than any decode takes. One that does not answer is skipped.
pub fn fetch_segment_via(
    call: &dyn Fn(&str, Value) -> Result<Value, String>,
    object: &ObjectKey,
    seg: &super::segment::Segmentation,
    segment: u64,
) -> Result<SegmentFetch, String> {
    let object_hex = hex::encode(object);
    let need = symbols_needed(seg, segment);
    let placement = call(
        "bud_storageGetPlacement",
        serde_json::json!({ "object": object_hex, "segment": segment }),
    )?;
    let mut fetch = SegmentFetch::default();
    let mut got = 0u64;
    let mut refused = None;
    for share in shares_from_answer(segment, &placement) {
        for request in share_requests(object, &share) {
            if got >= need {
                break;
            }
            let mut tries = 0;
            let answer = loop {
                match call("bud_storageGetSymbols", request.clone()) {
                    Err(e) if is_rate_limited(&e) && tries < RATE_LIMIT_RETRIES => {
                        std::thread::sleep(rate_limit_pause(tries));
                        tries += 1;
                    }
                    other => break other,
                }
            };
            let took = match answer {
                Ok(answer) => absorb_answer(&mut fetch, &answer),
                Err(e) => {
                    refused = Some(e);
                    0
                }
            };
            if took == 0 {
                break;
            }
            got = got.saturating_add(took);
        }
        if got >= need {
            break;
        }
    }
    match refused {
        Some(why) if got.saturating_add(FETCH_SLACK) < need => Err(why),
        _ => Ok(fetch),
    }
}

/// Symbols a reader of `segment` asks for before it decodes.
#[must_use]
pub fn symbols_needed(seg: &super::segment::Segmentation, segment: u64) -> u64 {
    seg.source_symbols(segment)
        .unwrap_or(0)
        .saturating_add(FETCH_SLACK)
}

/// The `bud_storageGetSymbols` requests that read all of `share`, in order.
pub fn share_requests<'a>(
    object: &'a ObjectKey,
    share: &'a Share,
) -> impl Iterator<Item = Value> + 'a {
    let end = share.first_esi.saturating_add(share.symbols);
    (share.first_esi..end)
        .step_by(MAX_SYMBOLS_PER_REQUEST as usize)
        .map(move |esi| {
            serde_json::json!({
                "holder": hex::encode(share.holder),
                "object": hex::encode(object),
                "segment": share.segment,
                "first_esi": esi,
                "count": (end - esi).min(MAX_SYMBOLS_PER_REQUEST),
            })
        })
}

/// The waits, in seconds, before a call refused for its rate is sent again. A
/// node admits so many calls a minute from one address and frees a place as
/// each one ages out, so together they outlast its minute: a large file takes
/// longer then, instead of failing on the way.
pub const RATE_WAITS: [u32; 7] = [1, 2, 4, 8, 15, 20, 30];

/// Whether a node refused a call for its rate, so it may be sent again. It
/// says so with HTTP 429 or inside its answer; a page names it itself.
#[must_use]
pub fn is_rate_limited(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    ["rate limit", "too many requests"]
        .iter()
        .any(|said| error.contains(said))
}

/// Add what a `bud_storageGetSymbols` answer carries to `fetch`: how many
/// symbols it had.
pub fn absorb_answer(fetch: &mut SegmentFetch, answer: &Value) -> u64 {
    for claim in roots_from_answer(answer) {
        if !fetch.roots.contains(&claim) {
            fetch.roots.push(claim);
        }
    }
    let (items, symbols) = symbols_from_answer(answer);
    let took = (items.len() + symbols.len()) as u64;
    fetch.items.extend(items);
    fetch.symbols.extend(symbols);
    took
}

/// The symbols of a `bud_storageGetSymbols` answer: those with a custody
/// proof, and the rest. The reader checks both against the record.
#[must_use]
pub(crate) fn symbols_from_answer(answer: &Value) -> (Vec<VerifiedSymbolItem>, Vec<Symbol>) {
    let items: Vec<VerifiedSymbolItem> = answer
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| serde::Deserialize::deserialize(item).ok())
        .collect();
    let proven: std::collections::BTreeSet<(u64, u32)> = items
        .iter()
        .map(|i| (i.symbol.segment, i.symbol.esi))
        .collect();
    let bare = answer
        .get("symbols")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|s| {
                    Some(Symbol {
                        segment: s.get("segment")?.as_u64()?,
                        esi: u32::try_from(s.get("esi")?.as_u64()?).ok()?,
                        data: hex::decode(s.get("data_hex")?.as_str()?).ok()?,
                    })
                })
                .filter(|s| !proven.contains(&(s.segment, s.esi)))
                .collect()
        })
        .unwrap_or_default();
    (items, bare)
}

/// The segment roots a `bud_storageGetSymbols` answer claims, each with its
/// path to the record's segments root: the holder's `segment_path` and the
/// roots under the items' custody proofs, once each. Claims only: a reader
/// proves every root against the record before a symbol under it counts.
#[must_use]
fn roots_from_answer(answer: &Value) -> Vec<([u8; 32], Vec<PathStep>)> {
    /// The part of a custody proof that names its segment root.
    #[derive(serde::Deserialize)]
    struct RootClaim {
        segment_root: [u8; 32],
        #[serde(default)]
        segment_path: Vec<PathStep>,
    }
    let mut roots: Vec<([u8; 32], Vec<PathStep>)> = Vec::new();
    let mut add = |root: [u8; 32], steps: Vec<PathStep>| {
        if !roots.iter().any(|(r, s)| *r == root && *s == steps) {
            roots.push((root, steps));
        }
    };
    if let Some(path) = answer.get("segment_path") {
        let root = path
            .get("segment_root")
            .and_then(Value::as_str)
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        let steps = path
            .get("steps")
            .cloned()
            .and_then(|v| serde_json::from_value::<Vec<PathStep>>(v).ok());
        if let (Some(root), Some(steps)) = (root, steps) {
            add(root, steps);
        }
    }
    for item in answer
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let claim = item
            .get("proof")
            .cloned()
            .and_then(|p| serde_json::from_value::<RootClaim>(p).ok());
        // An empty path is a claim too: a one-segment object's root is the
        // record's segments root. A claim that does not prove is dropped by
        // the reader, so none is filtered here.
        if let Some(claim) = claim {
            add(claim.segment_root, claim.segment_path);
        }
    }
    roots
}

/// Code `content` for upload on this device: sealed under `key` when one is
/// given, public otherwise. `symbols_per_segment` is the repair space the
/// chain's parameters set (`bud_storagePlan` answers it); a record with
/// another value is refused at registration.
///
/// # Errors
///
/// [`ClientError::Pipeline`] for a refused length or a coding error.
#[cfg(test)]
fn prepare_upload(
    content: &[u8],
    key: Option<&ContentKey>,
    symbols_per_segment: impl Into<SpacePlan>,
    limits: &BudLimits,
) -> Result<PreparedUpload, ClientError> {
    let profile = Profile::P0;
    Ok(match key {
        Some(key) => {
            prepare_sealed_upload_csprng(content, key, &profile, limits, symbols_per_segment)?
        }
        None => prepare_public_upload(content, &profile, limits, symbols_per_segment)?,
    })
}

/// The longest base a viewer holds in memory to rebuild a derivative; a
/// longer one is spooled to a file and read by position
/// ([`open_view_derived_at`]), so its length costs no memory.
const MAX_DERIVATIVE_BASE_BYTES: u64 = 2 * bud_codec::MAX_BLOCK_BYTES;

/// Whether a derivative's base of `base_len` content bytes is held in
/// memory; otherwise it is read from a file by position.
#[must_use]
pub const fn derivative_base_in_memory(base_len: u64) -> bool {
    base_len <= MAX_DERIVATIVE_BASE_BYTES
}

/// Seal `content` under the content key of `(device, index)` below the
/// wallet's Data Root and code it for upload. The same seed on another
/// device derives the same key from the catalog's derivation path.
///
/// The salt derives from the root, the path and the content
/// ([`DataRoot::seal_salt`]), so the same file at the same path seals to
/// the same object: an interrupted delivery resumes from the file.
///
/// # Errors
///
/// As `prepare_upload`.
pub fn seal(
    content: &[u8],
    root: &DataRoot,
    (device, index): (u32, u64),
    symbols_per_segment: impl Into<SpacePlan>,
    limits: &BudLimits,
) -> Result<PreparedUpload, ClientError> {
    Ok(prepare_sealed_upload(
        content,
        &root.content_key(device, index),
        root.seal_salt(device, index, content),
        &Profile::P0,
        limits,
        symbols_per_segment,
    )?)
}

/// `prepare_upload` streamed: the source is read in passes and never held
/// whole. Sealed under `key` with a fresh salt, or public; spool files go
/// to `spool_dir`. The returned upload yields its record and, segment by
/// segment, the symbols to cut shares from ([`cut_share`]).
///
/// # Errors
///
/// [`ClientError::Pipeline`] for a refused length or a coding error.
pub fn prepare_upload_stream<'a>(
    source: &'a dyn Reopen,
    key: Option<&ContentKey>,
    symbols_per_segment: impl Into<SpacePlan>,
    limits: &BudLimits,
    spool_dir: &(impl super::stream::Scratch + ?Sized),
) -> Result<StreamUpload<'a>, ClientError> {
    let profile = Profile::P0;
    Ok(match key {
        Some(key) => StreamUpload::sealed(
            source,
            key,
            super::pipeline::fresh_sealed_salt(),
            &profile,
            limits,
            symbols_per_segment,
            spool_dir,
        )?,
        None => StreamUpload::public(source, &profile, limits, symbols_per_segment, spool_dir)?,
    })
}

/// [`seal`] streamed: the salt derives from the root, the path and the
/// content as [`seal`] derives it, read in one more pass, so the streamed
/// object is the object [`seal`] makes of the same bytes. Padme is the
/// default; without padding the network sees the file's real length.
///
/// # Errors
///
/// [`ClientError::Io`] when the source does not read, and as
/// [`prepare_upload_stream`].
pub fn seal_stream<'a>(
    source: &'a dyn Reopen,
    root: &DataRoot,
    (device, index): (u32, u64),
    symbols_per_segment: impl Into<SpacePlan>,
    limits: &BudLimits,
    spool_dir: &(impl super::stream::Scratch + ?Sized),
    padding: Padding,
) -> Result<StreamUpload<'a>, ClientError> {
    let reader = source
        .reopen()
        .map_err(|e| ClientError::Io(e.to_string()))?;
    let salt = root
        .seal_salt_stream(device, index, source.content_len(), reader)
        .map_err(|e| ClientError::Io(e.to_string()))?;
    Ok(StreamUpload::sealed(
        source,
        &root.content_key(device, index),
        padding.salt(salt),
        &Profile::P0,
        limits,
        symbols_per_segment,
        spool_dir,
    )?
    .padded(padding)?)
}

/// `open_view` streamed: segment by segment, each accepted only under a
/// root its path proves, its content written to `out` as it decodes.
/// `fetch` answers one segment's candidates and claimed roots.
///
/// # Errors
///
/// [`ClientError::KeyRequired`] for a sealed object without a key, and
/// [`ClientError::Pipeline`] as [`view_stream`].
pub fn open_view_stream<F>(
    record: &ObjectRecord,
    key: Option<&ContentKey>,
    out: &mut dyn std::io::Write,
    fetch: F,
) -> Result<u64, ClientError>
where
    F: FnMut(u64) -> Result<SegmentFetch, PipelineError>,
{
    if record.content_id.kind == ContentIdKind::Sealed && key.is_none() {
        return Err(ClientError::KeyRequired);
    }
    Ok(view_stream(record, key, out, fetch)?)
}

/// Code an already sealed BOF-1 object (a catalog version) for upload.
///
/// # Errors
///
/// [`ClientError::Pipeline`] for an object that is not sealed.
pub fn prepare_sealed(
    object: &Object,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<PreparedUpload, ClientError> {
    Ok(prepare_sealed_object(
        object,
        &Profile::P0,
        symbols_per_segment,
    )?)
}

/// The items of `share`, each symbol with its custody proof up to the
/// record's segments root, in batches of at most
/// [`MAX_SYMBOLS_PER_REQUEST`] for `bud_storagePutSymbols`.
///
/// # Errors
///
/// [`ClientError::ShareOutOfRange`] for a segment the upload does not have
/// or a range past its committed space.
#[cfg(test)]
pub(crate) fn share_items(
    prepared: &PreparedUpload,
    share: &Share,
) -> Result<Vec<Vec<VerifiedSymbolItem>>, ClientError> {
    let index = usize::try_from(share.segment).map_err(|_| ClientError::ShareOutOfRange)?;
    let symbols = prepared
        .segments
        .get(index)
        .ok_or(ClientError::ShareOutOfRange)?;
    let path = prepared
        .segment_path(share.segment)
        .ok_or(ClientError::ShareOutOfRange)?;
    let hints = prepared.segment_hints();
    cut_share(symbols, &path, hints.get(index), share)
}

/// `share_items` for one segment a streaming upload hands over: its
/// committed symbols in ESI order and the path from its root to the
/// record's segments root. The first item of every batch carries `hint`.
///
/// One share alone: a caller that cuts every share of a segment builds one
/// [`Cutter`] and cuts each share from it.
///
/// # Errors
///
/// [`ClientError::ShareOutOfRange`] for a range past the segment's
/// committed space.
///
/// Convenience: `src/bin/budlum-gateway.rs` cuts its test shares with it.
pub fn cut_share(
    symbols: &[Symbol],
    path: &[PathStep],
    hint: Option<&SegmentHint>,
    share: &Share,
) -> Result<Vec<Vec<VerifiedSymbolItem>>, ClientError> {
    Cutter::new(symbols, path, hint).cut(share)
}

/// One coded segment, ready to be cut into the shares of its holders: the
/// symbols are hashed once, however many holders there are.
pub struct Cutter<'s> {
    symbols: &'s [Symbol],
    tree: SymbolTree,
    path: &'s [PathStep],
    hint: Option<&'s SegmentHint>,
}

impl<'s> Cutter<'s> {
    /// The committed `symbols` of a segment in ESI order, the
    /// `path` from its root to the record's segments root, and the digest
    /// hint every batch starts with.
    #[must_use]
    pub fn new(symbols: &'s [Symbol], path: &'s [PathStep], hint: Option<&'s SegmentHint>) -> Self {
        Self {
            symbols,
            tree: SymbolTree::new(&symbol_leaves(symbols)),
            path,
            hint,
        }
    }

    /// The items of `share` in batches of [`MAX_SYMBOLS_PER_REQUEST`].
    ///
    /// # Errors
    ///
    /// As [`cut_share`].
    pub fn cut(&self, share: &Share) -> Result<Vec<Vec<VerifiedSymbolItem>>, ClientError> {
        let end = share
            .first_esi
            .checked_add(share.symbols)
            .ok_or(ClientError::ShareOutOfRange)?;
        if u64::from(end) > self.symbols.len() as u64 {
            return Err(ClientError::ShareOutOfRange);
        }
        let range = share.first_esi as usize..end as usize;
        let mine = self
            .symbols
            .get(range)
            .ok_or(ClientError::ShareOutOfRange)?;
        let mut batches = Vec::new();
        for some in mine.chunks(MAX_SYMBOLS_PER_REQUEST as usize) {
            let item = |symbol: &Symbol| {
                let at = self.tree.position(symbol.esi)?;
                let proof = self.tree.prove(share.segment, at, &symbol.data, 0)?;
                (symbol.segment == share.segment).then(|| VerifiedSymbolItem {
                    symbol: symbol.clone(),
                    proof: proof.with_segment_path(self.path.to_vec()),
                    hint: None,
                })
            };
            let mut items: Vec<VerifiedSymbolItem> = some
                .iter()
                .map(item)
                .collect::<Option<_>>()
                .ok_or(ClientError::ShareOutOfRange)?;
            if let Some(head) = items.first_mut() {
                head.hint = self.hint.cloned();
            }
            batches.push(items);
        }
        Ok(batches)
    }
}

/// How the chain codes a record registered now, from a `bud_storagePlan`
/// answer. A node older than rule 2 names no rule: it is on rule 1.
///
/// # Errors
///
/// [`ClientError::Answer`] for an answer without the fields a rule needs.
pub fn space_from_plan(answer: &Value) -> Result<SpacePlan, ClientError> {
    let full = answer
        .get("symbols_per_segment")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(ClientError::Answer("no `symbols_per_segment`"))?;
    if answer.get("placement_rule").and_then(Value::as_u64) != Some(u64::from(RULE_2)) {
        return Ok(SpacePlan::from(full));
    }
    let class = answer.get("class").cloned().unwrap_or(Value::Null);
    let placement = answer.get("placement").cloned().unwrap_or(Value::Null);
    Ok(SpacePlan {
        rule: RULE_2,
        class: serde_json::from_value(class)
            .map_err(|_| ClientError::Answer("an unknown `class`"))?,
        full,
        tail: TailSpace::Of(
            serde_json::from_value(placement)
                .map_err(|_| ClientError::Answer("an unreadable `placement`"))?,
        ),
        named: answer.get("named").and_then(Value::as_bool) == Some(true),
    })
}

/// Check fetched `symbols` against `record` and decode them: a public
/// object as it is, a sealed one with `key`. A forged symbol never reaches
/// the decoder; too few honest symbols fail the view.
///
/// # Errors
///
/// [`ClientError::KeyRequired`] for a sealed object without a key, and
/// [`ClientError::Pipeline`] when the symbols do not recover the object or
/// the key does not open it.
#[cfg(test)]
fn open_view<I>(
    record: &ObjectRecord,
    symbols: I,
    key: Option<&ContentKey>,
) -> Result<Vec<u8>, ClientError>
where
    I: IntoIterator<Item = Symbol>,
{
    let verified = verify_object_symbols(record, symbols)?;
    match record.content_id.kind {
        ContentIdKind::Public => Ok(view_public(record, verified)?),
        ContentIdKind::Sealed => {
            let key = key.ok_or(ClientError::KeyRequired)?;
            Ok(view_sealed(record, key, verified)?)
        }
    }
}

/// Code public `content` as a derivative of a base whose content the
/// client fetched: only the delta is stored, the record names `base_key`.
/// `None` when no delta pays ([`super::reference::delta_pays`]); the content
/// is then stored alone.
///
/// # Errors
///
/// As `prepare_upload`.
pub fn prepare_derived(
    content: &[u8],
    base: (&[u8], ObjectKey),
    symbols_per_segment: impl Into<SpacePlan>,
    limits: &BudLimits,
) -> Result<Option<PreparedUpload>, ClientError> {
    Ok(super::pipeline::prepare_derived_upload(
        content,
        base,
        &Profile::P0,
        limits,
        symbols_per_segment,
    )?)
}

/// Check fetched symbols of a public derivative against its record and
/// rebuild the content against its base's content, which the client viewed
/// first (a base stands alone, so this is at most two objects).
///
/// # Errors
///
/// [`ClientError`] when the symbols, the object or the base do not match.
pub fn open_view_derived<I>(
    record: &ObjectRecord,
    symbols: I,
    base_content: &[u8],
) -> Result<Vec<u8>, ClientError>
where
    I: IntoIterator<Item = Symbol>,
{
    let verified = verify_object_symbols(record, symbols)?;
    Ok(super::pipeline::view_derived(
        record,
        verified,
        base_content,
    )?)
}

/// [`open_view_derived`] against a base read by position whose content
/// digest the caller verified (a viewed base checks its record's content
/// id): only the ranges the derivative copies are read.
///
/// # Errors
///
/// As [`open_view_derived`].
pub fn open_view_derived_at<I>(
    record: &ObjectRecord,
    symbols: I,
    base: &mut dyn bud_codec::BaseAt,
    base_digest: [u8; 32],
) -> Result<Vec<u8>, ClientError>
where
    I: IntoIterator<Item = Symbol>,
{
    let verified = verify_object_symbols(record, symbols)?;
    Ok(super::pipeline::view_derived_at(
        record,
        verified,
        base,
        base_digest,
    )?)
}

/// What a grant opens and how long.
#[derive(Debug, Clone, Copy)]
pub struct GrantRequest<'a> {
    /// The NFT the grant hangs on (its 32-byte B.U.D. id).
    pub nft: NftId,
    /// A fresh nonce; with the NFT, it makes the unlinkable tag.
    pub grant_nonce: [u8; 32],
    /// The object it opens.
    pub object: ObjectKey,
    /// The object's content key.
    pub content_key: &'a ContentKey,
    /// The grantee's X-Wing receive key.
    pub receive_public: &'a [u8],
    /// Release policy bits (`ONCE`, `BOARD`, ...).
    pub policy: GrantPolicy,
    /// The last epoch it holds.
    pub expires_at_epoch: u64,
}

/// Build a grant: the 112-byte row and the capsule its `IssueViewGrant`
/// transaction carries. The revocation secret derives from the wallet's Data
/// Root, so the owner rederives it to revoke.
///
/// # Errors
///
/// [`ClientError::Grant`] if sealing the capsule or checking the row fails.
pub fn grant_row(
    root: &DataRoot,
    req: &GrantRequest<'_>,
    current_epoch: u64,
) -> Result<(GrantRow, Vec<u8>), ClientError> {
    let tag = compute_grant_tag(&req.nft, &req.grant_nonce);
    let capsule = Capsule::direct(req.receive_public, &tag, &req.object, req.content_key)
        .map_err(ClientError::Grant)?;
    let revoke_secret = root.revoke_secret(&req.nft, &req.grant_nonce);
    let terms = super::grants::GrantTerms {
        revoke_secret: &revoke_secret,
        capsule: &capsule,
        policy: req.policy,
        expires_at_epoch: req.expires_at_epoch,
        opens_at_epoch: 0,
    };
    build_grant(&req.nft, &req.grant_nonce, &terms, current_epoch).map_err(ClientError::Grant)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::BudParams;
    use crate::pipeline::committed_symbols;

    fn space() -> u32 {
        committed_symbols(&Profile::P0, &BudParams::default()).unwrap()
    }

    /// A door over its per-address budget answers a read with HTTP 429 and
    /// keeps the budget for a minute. That read is asked again, as one the
    /// holder's limit refused is, and the pauses add up past the minute: a
    /// large view reads tens of thousands of pages through one door.
    #[test]
    fn a_read_over_the_doors_budget_is_asked_again_past_its_minute() {
        assert!(is_rate_limited("RPC HTTP 429: \"Too many requests\""));
        assert!(is_rate_limited("JSON-RPC error: symbol rate limit reached"));
        assert!(!is_rate_limited("JSON-RPC error: invalid params"));
        assert!(!is_rate_limited("connection error (127.0.0.1:1): refused"));
        let waited: std::time::Duration = (0..RATE_LIMIT_RETRIES).map(rate_limit_pause).sum();
        assert!(
            waited > std::time::Duration::from_secs(60),
            "the retries of one read wait {waited:?} in all"
        );
        assert_eq!(rate_limit_pause(0), RATE_LIMIT_PAUSE);
        assert_eq!(rate_limit_pause(RATE_LIMIT_RETRIES), RATE_LIMIT_PAUSE_MAX);
    }

    /// A delivery cuts every holder's share of a segment. Each proof used
    /// to hash the segment's whole tree again, and each share hashed every
    /// symbol of the segment again: the 4 GiB nightly upload spent its time
    /// there. One cut hashes the segment once, and gives each share the
    /// same items a cut of that share alone gives.
    #[test]
    fn cutting_every_share_of_a_segment_hashes_the_segment_once() {
        let n = 400u32;
        let symbols: Vec<Symbol> = (0..n)
            .map(|esi| Symbol {
                segment: 0,
                esi,
                data: (0..128u32).map(|i| (i ^ esi) as u8).collect(),
            })
            .collect();
        let shares: Vec<Share> = (0..4u8)
            .map(|i| Share {
                mobile: false,
                segment: 0,
                first_esi: u32::from(i) * 100,
                symbols: 100,
                holder: [i; 32],
            })
            .collect();
        let before = crate::custody::space_hashes();
        let cut = Cutter::new(&symbols, &[], None);
        let cuts: Vec<Vec<Vec<VerifiedSymbolItem>>> = shares
            .iter()
            .map(|share| cut.cut(share).expect("the share is in range"))
            .collect();
        let spent = crate::custody::space_hashes() - before;
        assert!(
            spent < u64::from(n),
            "cutting {} shares of {n} symbols made {spent} segment-tree hashes; one tree takes {}",
            shares.len(),
            n - 1
        );
        let root = crate::custody::symbol_root(
            &symbols
                .iter()
                .map(|s| (s.esi, crate::custody::symbol_leaf(&s.data)))
                .collect::<Vec<_>>(),
        );
        for (share, batches) in shares.iter().zip(&cuts) {
            assert!(batches.iter().all(|b| b.len() <= 64));
            let esis: Vec<u32> = batches.iter().flatten().map(|i| i.symbol.esi).collect();
            let want: Vec<u32> = (share.first_esi..share.first_esi + share.symbols).collect();
            assert_eq!(esis, want);
            assert!(batches
                .iter()
                .flatten()
                .all(|item| item.proof.segment_root == root));
            assert_eq!(
                *batches,
                cut_share(&symbols, &[], None, share).expect("in range"),
                "a share cut from the segment is the share cut alone"
            );
        }
        let past = Share {
            first_esi: n - 10,
            symbols: 11,
            ..shares[0]
        };
        assert!(matches!(cut.cut(&past), Err(ClientError::ShareOutOfRange)));
    }

    #[test]
    fn a_one_segment_objects_root_is_claimed_with_an_empty_path() {
        // The one segment's root is the record's segments root, so its path
        // has no step; a holder that names it only in its items' proofs
        // still names a root the reader can prove.
        let root = [7u8; 32];
        let answer = serde_json::json!({
            "items": [{ "proof": { "segment_root": root, "segment_path": [] } }],
        });
        assert_eq!(roots_from_answer(&answer), vec![(root, Vec::new())]);
    }

    #[test]
    fn a_base_larger_than_memory_no_longer_exhausts_the_viewer() {
        // A base past the bound a viewer holds is read by position: only the
        // ranges a derivative copies leave it, whatever its length.
        struct Counted<'a> {
            base: &'a [u8],
            read: u64,
        }
        impl bud_codec::BaseAt for Counted<'_> {
            fn base_len(&self) -> u64 {
                self.base.len() as u64
            }
            fn read_base_at(
                &mut self,
                offset: u64,
                buf: &mut [u8],
            ) -> Result<(), bud_codec::CodecError> {
                self.read += buf.len() as u64;
                let mut at = self.base;
                at.read_base_at(offset, buf)
            }
        }
        assert!(derivative_base_in_memory(MAX_DERIVATIVE_BASE_BYTES));
        assert!(!derivative_base_in_memory(MAX_DERIVATIVE_BASE_BYTES + 1));
        let len = usize::try_from(MAX_DERIVATIVE_BASE_BYTES + (1 << 20)).unwrap();
        let mut base = vec![0u8; len];
        let mut x = 0x9e37_79b9_u32;
        for b in &mut base {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x.to_le_bytes()[0];
        }
        let mut content = base[len - (3 << 20)..len - (1 << 20)].to_vec();
        content[4096] ^= 0xFF;
        let payload =
            bud_codec::encode_with_base(bud_codec::codecs::VERSION_DELTA, &content, &base).unwrap();
        let mut counted = Counted {
            base: &base,
            read: 0,
        };
        let out = bud_codec::decode_with_base_at(
            bud_codec::codecs::VERSION_DELTA,
            &payload,
            &mut counted,
            content.len() as u64,
        )
        .unwrap();
        assert_eq!(out, content);
        assert!(
            counted.read <= content.len() as u64,
            "{} base bytes read for {} content bytes",
            counted.read,
            content.len()
        );
    }

    fn all_shares(prepared: &PreparedUpload, holders: u32) -> Vec<Share> {
        let mut out = Vec::new();
        for (segment, symbols) in prepared.segments.iter().enumerate() {
            let per = u32::try_from(symbols.len()).unwrap() / holders;
            for h in 0..holders {
                out.push(Share {
                    mobile: false,
                    segment: segment as u64,
                    first_esi: h * per,
                    symbols: per,
                    holder: [u8::try_from(h).unwrap(); 32],
                });
            }
        }
        out
    }

    /// A sealed object made with only the seed on one device is opened on
    /// another device from the delivered shares, the same bytes out.
    #[test]
    fn a_sealed_object_round_trips_through_delivered_shares_with_the_seed_alone() {
        let content: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let root = DataRoot::from_seed(&[5u8; 32]);
        let prepared = seal(&content, &root, (1, 0), space(), &BudLimits::default()).unwrap();
        assert_eq!(prepared.record.content_id.kind, ContentIdKind::Sealed);
        // The same file at the same path seals to the same object, so a
        // delivery resumes from the file; other content takes another salt.
        let again = seal(&content, &root, (1, 0), space(), &BudLimits::default()).unwrap();
        assert_eq!(again.record, prepared.record);
        let other = seal(&content[1..], &root, (1, 0), space(), &BudLimits::default()).unwrap();
        assert_ne!(other.record.commitment, prepared.record.commitment);
        // Streamed, the file seals to the same object.
        let slice = content.as_slice();
        let streamed = seal_stream(
            &slice,
            &root,
            (1, 0),
            space(),
            &BudLimits::default(),
            &std::env::temp_dir(),
            Padding::default(),
        )
        .unwrap();
        assert_eq!(streamed.record().unwrap().0, prepared.record);

        // Every share is cut with proofs that check against the record.
        let mut delivered = Vec::new();
        for share in all_shares(&prepared, 4) {
            for batch in share_items(&prepared, &share).unwrap() {
                assert!(batch.len() <= MAX_SYMBOLS_PER_REQUEST as usize);
                for item in batch {
                    assert_eq!(item.proof.esi, item.symbol.esi);
                    delivered.push(item.symbol);
                }
            }
        }

        let other_device = DataRoot::from_seed(&[5u8; 32]);
        let key = other_device.content_key(1, 0);
        assert_eq!(
            open_view(&prepared.record, delivered.clone(), Some(&key)).unwrap(),
            content
        );
        assert_eq!(
            open_view(&prepared.record, delivered.clone(), None),
            Err(ClientError::KeyRequired)
        );
        let wrong = other_device.content_key(1, 1);
        assert!(open_view(&prepared.record, delivered, Some(&wrong)).is_err());
    }

    #[test]
    fn a_public_object_opens_without_a_key_and_a_forged_symbol_is_dropped() {
        let content = b"public text that anyone may read".repeat(100);
        let prepared = prepare_upload(&content, None, space(), &BudLimits::default()).unwrap();
        let all: Vec<Symbol> = prepared.segments.iter().flatten().cloned().collect();
        let forge = |at: usize| {
            let mut symbols = all.clone();
            if let Some(byte) = symbols.get_mut(at).and_then(|s| s.data.first_mut()) {
                *byte ^= 0xFF;
            }
            symbols
        };
        // A forged symbol the decoder does not need is dropped by the check
        // against the committed space.
        let last = all.len() - 1;
        assert_eq!(
            open_view(&prepared.record, forge(last), None).unwrap(),
            content
        );
        // A forged symbol the decoder takes makes bytes that do not fold to
        // the record, and the view fails closed.
        assert_eq!(
            open_view(&prepared.record, forge(0), None),
            Err(ClientError::Pipeline(PipelineError::Unverified))
        );
        let past = Share {
            mobile: false,
            segment: 0,
            first_esi: space(),
            symbols: 1,
            holder: [1u8; 32],
        };
        assert_eq!(
            share_items(&prepared, &past),
            Err(ClientError::ShareOutOfRange)
        );
    }

    #[test]
    fn answers_are_read_into_records_shares_and_symbols() {
        let content = b"answer shapes".repeat(10);
        let prepared = prepare_upload(&content, None, space(), &BudLimits::default()).unwrap();
        let answer = serde_json::json!({
            "status": "live",
            "record": serde_json::to_value(&prepared.record).unwrap(),
        });
        assert_eq!(record_from_answer(&answer).unwrap(), prepared.record);
        assert!(record_from_answer(&serde_json::json!({"status": "replaced"})).is_err());

        let placement = serde_json::json!({
            "shares": [
                {"class": "Mobile", "first_esi": 9, "symbols": 3, "validator": hex::encode([2u8; 32])},
                {"class": "Full", "first_esi": 0, "symbols": 9, "validator": hex::encode([1u8; 32])},
            ]
        });
        let shares = shares_from_answer(0, &placement);
        assert_eq!(shares.len(), 2);
        assert!(!shares[0].mobile);
        assert_eq!(shares[1].first_esi, 9);

        let sym = &prepared.segments[0][0];
        let page = serde_json::json!({
            "symbols": [{"segment": sym.segment, "esi": sym.esi, "data_hex": hex::encode(&sym.data)}]
        });
        // An answer without paths carries unproven symbols only.
        let (proven, bare) = symbols_from_answer(&page);
        assert!(proven.is_empty());
        assert_eq!(bare, vec![sym.clone()]);

        // Roots: the holder's path and every proof's, each claim once.
        let share = Share {
            mobile: false,
            holder: [1u8; 32],
            segment: 0,
            first_esi: 0,
            symbols: 2,
        };
        let items = share_items(&prepared, &share).unwrap().remove(0);
        let root = prepared.segment_roots[0];
        let path = prepared.segment_path(0).unwrap();
        let proven = serde_json::json!({
            "items": items
                .iter()
                .map(|i| serde_json::json!({"symbol": i.symbol, "proof": i.proof}))
                .collect::<Vec<_>>(),
            "segment_path": {
                "segment_root": hex::encode(root),
                "steps": serde_json::to_value(&path).unwrap(),
            },
        });
        assert_eq!(roots_from_answer(&proven), vec![(root, path)]);
        assert!(roots_from_answer(&serde_json::json!({"items": []})).is_empty());
    }
}
