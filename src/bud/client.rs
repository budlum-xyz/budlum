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
use super::custody::{symbol_leaf, PathStep, SpaceTree};
use super::fountain::Symbol;
use super::grants::{
    build_grant, compute_grant_tag, Capsule, GrantBudError, GrantPolicy, GrantRow,
};
use super::limits::{BudLimits, Profile};
#[cfg(test)]
use super::pipeline::{
    prepare_public_upload, prepare_sealed_upload_csprng, view_public, view_sealed,
};
use super::pipeline::{
    prepare_sealed_object, prepare_sealed_upload, verify_object_symbols, ObjectRecord,
    PipelineError, PreparedUpload,
};
use super::registry::{Address, NftId, ObjectKey};
use super::stream::{view_stream, Reopen, SegmentFetch, StreamUpload};
use super::symbol_protocol::{
    build_symbol_range_response_in, SymbolRangeRequest, VerifiedSymbolItem, MAX_SYMBOLS_PER_REQUEST,
};
use super::tx::BudTx;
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

/// Whether a read failed for its rate, not for what it asked: worth asking
/// again after a pause.
fn rate_limited(err: &str) -> bool {
    err.contains("rate limit") || err.starts_with("RPC HTTP 429")
}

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
/// The placement read's error. A holder that does not answer is skipped;
/// too few symbols are found out by the decode.
pub fn fetch_segment_via(
    call: &dyn Fn(&str, Value) -> Result<Value, String>,
    object: &ObjectKey,
    seg: &super::segment::Segmentation,
    segment: u64,
) -> Result<SegmentFetch, String> {
    let object_hex = hex::encode(object);
    let need = seg
        .source_symbols(segment)
        .unwrap_or(0)
        .saturating_add(FETCH_SLACK);
    let placement = call(
        "bud_storageGetPlacement",
        serde_json::json!({ "object": object_hex, "segment": segment }),
    )?;
    let mut fetch = SegmentFetch::default();
    let mut got = 0u64;
    for share in shares_from_answer(segment, &placement) {
        let end = share.first_esi.saturating_add(share.symbols);
        let mut esi = share.first_esi;
        while esi < end && got < need {
            let count = (end - esi).min(64);
            let request = serde_json::json!({
                "holder": hex::encode(share.holder),
                "object": object_hex,
                "segment": share.segment,
                "first_esi": esi,
                "count": count,
            });
            let mut tries = 0;
            let answer = loop {
                match call("bud_storageGetSymbols", request.clone()) {
                    Err(e) if rate_limited(&e) && tries < RATE_LIMIT_RETRIES => {
                        std::thread::sleep(rate_limit_pause(tries));
                        tries += 1;
                    }
                    other => break other,
                }
            };
            let Ok(answer) = answer else {
                break;
            };
            for claim in roots_from_answer(&answer) {
                if !fetch.roots.contains(&claim) {
                    fetch.roots.push(claim);
                }
            }
            let batch = symbols_from_answer(&answer);
            if batch.is_empty() {
                break;
            }
            got = got.saturating_add(batch.len() as u64);
            fetch.symbols.extend(batch);
            esi = esi.saturating_add(count);
        }
        if got >= need {
            break;
        }
    }
    Ok(fetch)
}

/// The symbols of a `bud_storageGetSymbols` answer. They are checked later,
/// against the record, by `open_view`.
#[must_use]
fn symbols_from_answer(answer: &Value) -> Vec<Symbol> {
    answer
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
                .collect()
        })
        .unwrap_or_default()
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
    symbols_per_segment: u32,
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
    symbols_per_segment: u32,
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
    symbols_per_segment: u32,
    limits: &BudLimits,
    spool_dir: &std::path::Path,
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
/// object is the object [`seal`] makes of the same bytes.
///
/// # Errors
///
/// [`ClientError::Io`] when the source does not read, and as
/// [`prepare_upload_stream`].
pub fn seal_stream<'a>(
    source: &'a dyn Reopen,
    root: &DataRoot,
    (device, index): (u32, u64),
    symbols_per_segment: u32,
    limits: &BudLimits,
    spool_dir: &std::path::Path,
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
        salt,
        &Profile::P0,
        limits,
        symbols_per_segment,
        spool_dir,
    )?)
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
    symbols_per_segment: u32,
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
fn share_items(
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
    cut_share(&prepared.record.commitment, symbols, &path, share)
}

/// `share_items` for one segment a streaming upload hands over: its
/// committed symbols in ESI order and the path from its root to the
/// record's segments root.
///
/// One share alone: a caller that cuts every share of a segment builds one
/// [`SegmentCut`] and cuts each share from it.
///
/// # Errors
///
/// [`ClientError::ShareOutOfRange`] for a range past the segment's
/// committed space.
pub fn cut_share(
    object: &ObjectKey,
    symbols: &[Symbol],
    path: &[PathStep],
    share: &Share,
) -> Result<Vec<Vec<VerifiedSymbolItem>>, ClientError> {
    SegmentCut::new(object, symbols, path).share(share)
}

/// One segment's committed symbols with their leaves and segment tree,
/// hashed once, to cut every holder's share from. Cutting a share hashes
/// only the symbols it carries.
pub struct SegmentCut<'a> {
    object: ObjectKey,
    symbols: &'a [Symbol],
    path: &'a [PathStep],
    leaves: Vec<(u32, [u8; 32])>,
    tree: SpaceTree,
}

impl<'a> SegmentCut<'a> {
    /// The cut of `symbols`, the segment's committed symbols in ESI order,
    /// whose root `path` proves up to the record's segments root.
    #[must_use]
    pub fn new(object: &ObjectKey, symbols: &'a [Symbol], path: &'a [PathStep]) -> Self {
        let leaves: Vec<(u32, [u8; 32])> = symbols
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let tree = SpaceTree::new(&leaves);
        Self {
            object: *object,
            symbols,
            path,
            leaves,
            tree,
        }
    }

    /// The items of `share` in batches of at most
    /// [`MAX_SYMBOLS_PER_REQUEST`], as [`cut_share`].
    ///
    /// # Errors
    ///
    /// As [`cut_share`].
    pub fn share(&self, share: &Share) -> Result<Vec<Vec<VerifiedSymbolItem>>, ClientError> {
        let end = share
            .first_esi
            .checked_add(share.symbols)
            .ok_or(ClientError::ShareOutOfRange)?;
        if u64::from(end) > self.symbols.len() as u64 {
            return Err(ClientError::ShareOutOfRange);
        }
        let mut batches = Vec::new();
        let mut first = share.first_esi;
        while first < end {
            let count = (end - first).min(MAX_SYMBOLS_PER_REQUEST);
            let req = SymbolRangeRequest {
                object: self.object,
                segment: share.segment,
                first_esi: first,
                count,
            };
            let resp = build_symbol_range_response_in(
                &req,
                &self.leaves,
                &self.tree,
                self.path,
                self.symbols,
            )
            .map_err(|_| ClientError::ShareOutOfRange)?;
            if u64::from(count) != resp.items.len() as u64 {
                return Err(ClientError::ShareOutOfRange);
            }
            batches.push(resp.items);
            first = first.saturating_add(count);
        }
        Ok(batches)
    }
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
    symbols_per_segment: u32,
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

/// Build a grant: the 112-byte row and the `IssueViewGrant` transaction
/// that carries its capsule. The revocation secret derives from the
/// wallet's Data Root, so the owner rederives it to revoke.
///
/// # Errors
///
/// [`ClientError::Grant`] if sealing the capsule or checking the row fails.
pub fn grant(
    root: &DataRoot,
    req: &GrantRequest<'_>,
    current_epoch: u64,
) -> Result<(GrantRow, BudTx), ClientError> {
    let tag = compute_grant_tag(&req.nft, &req.grant_nonce);
    let capsule = Capsule::direct(req.receive_public, &tag, &req.object, req.content_key)
        .map_err(ClientError::Grant)?;
    let revoke_secret = root.revoke_secret(&req.nft, &req.grant_nonce);
    let terms = super::grants::GrantTerms {
        revoke_secret: &revoke_secret,
        capsule: &capsule,
        policy: req.policy,
        expires_at_epoch: req.expires_at_epoch,
    };
    let (row, capsule) = build_grant(&req.nft, &req.grant_nonce, &terms, current_epoch)
        .map_err(ClientError::Grant)?;
    Ok((
        row,
        BudTx::IssueViewGrant {
            nft: req.nft,
            grant_nonce: req.grant_nonce,
            row,
            capsule,
        },
    ))
}

/// The transaction revoking the grant `(nft, grant_nonce)`: it reveals the
/// secret the row's lock commits to.
#[must_use]
pub fn revoke(root: &DataRoot, nft: &NftId, grant_nonce: &[u8; 32]) -> BudTx {
    BudTx::RevokeViewGrant {
        grant_tag: compute_grant_tag(nft, grant_nonce),
        revoke_secret: root.revoke_secret(nft, grant_nonce),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::params::BudParams;
    use crate::bud::pipeline::committed_symbols;

    fn space() -> u32 {
        committed_symbols(&Profile::P0, &BudParams::default()).unwrap()
    }

    /// A door over its per-address budget answers a read with HTTP 429 and
    /// keeps the budget for a minute. That read is asked again, as one the
    /// holder's limit refused is, and the pauses add up past the minute: a
    /// large view reads tens of thousands of pages through one door.
    #[test]
    fn a_read_over_the_doors_budget_is_asked_again_past_its_minute() {
        assert!(rate_limited("RPC HTTP 429: \"Too many requests\""));
        assert!(rate_limited("JSON-RPC error: symbol rate limit reached"));
        assert!(!rate_limited("JSON-RPC error: invalid params"));
        assert!(!rate_limited("connection error (127.0.0.1:1): refused"));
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
        let object = [9u8; 32];
        let before = crate::bud::custody::space_hashes();
        let cut = SegmentCut::new(&object, &symbols, &[]);
        let cuts: Vec<Vec<Vec<VerifiedSymbolItem>>> = shares
            .iter()
            .map(|share| cut.share(share).expect("the share is in range"))
            .collect();
        let spent = crate::bud::custody::space_hashes() - before;
        assert!(
            spent < u64::from(n),
            "cutting {} shares of {n} symbols made {spent} segment-tree hashes; one tree takes {}",
            shares.len(),
            n - 1
        );
        let root = crate::bud::custody::symbol_root(
            &symbols
                .iter()
                .map(|s| (s.esi, symbol_leaf(&s.data)))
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
                cut_share(&object, &symbols, &[], share).expect("in range"),
                "a share cut from the segment is the share cut alone"
            );
        }
        let past = Share {
            first_esi: n - 10,
            symbols: 11,
            ..shares[0]
        };
        assert!(matches!(
            cut.share(&past),
            Err(ClientError::ShareOutOfRange)
        ));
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
        assert_eq!(symbols_from_answer(&page), vec![sym.clone()]);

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

    #[test]
    fn a_grant_row_and_its_revocation_derive_from_the_data_root() {
        let root = DataRoot::from_seed(&[3u8; 32]);
        let receiver = crate::crypto::hpke::HpkeKeyPair::from_seed(&[4u8; 32]).unwrap();
        let key = root.content_key(0, 7);
        let req = GrantRequest {
            nft: [9u8; 32],
            grant_nonce: [8u8; 32],
            object: [6u8; 32],
            content_key: &key,
            receive_public: receiver.public_key(),
            policy: GrantPolicy::default(),
            expires_at_epoch: 50,
        };
        let (row, tx) = grant(&root, &req, 10).unwrap();
        assert_eq!(row.grant_tag, compute_grant_tag(&[9u8; 32], &[8u8; 32]));
        assert!(matches!(tx, BudTx::IssueViewGrant { .. }));
        match revoke(&root, &[9u8; 32], &[8u8; 32]) {
            BudTx::RevokeViewGrant {
                grant_tag,
                revoke_secret,
            } => {
                assert_eq!(grant_tag, row.grant_tag);
                assert_eq!(
                    row.revoke_lock,
                    crate::bud::grants::revoke_lock(&grant_tag, &revoke_secret)
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
