//! B.U.D. upload sessions (`bud_storageUploadOpen`, `bud_storageUploadAppend`,
//! `bud_storageUploadFinish`), `/budlum/bud/upload/1` limits, pixel-verification
//! sampling rule, and a fail-closed bound on the still-eager upload path (Sections 6.4 & 6.21.1).
//! `src/bud/rpc.rs` and `src/bud/delivery.rs` run sessions through it.

use super::bof1::{Bof1Error, Flags, Object, CODEC_RAW};
use super::content_id::{ContentId, PublicHasher};
use super::custody::{segments_root, symbol_leaf, symbol_root};
use super::fountain::{FountainError, SegmentEncoder, Symbol};
use super::frame::BudFrame;
use super::limits::{BudLimits, LimitError, Profile};
use super::pipeline::{committed_symbols, ObjectRecord, PipelineError};
use super::placement::PlacementError;
use super::qr::BudQrError;
use super::registry::{Address, BudRegistry, ObjectKey};
use super::seal::{MIN_SEALED_BUCKET_BYTES, SEAL_AUTH_TAG_LEN, SEAL_SALT_LEN};
use super::segment::{commit_object, Segmentation};
use super::tx::BudTx;
use crate::core::hash::hash_fields_bytes;
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Maximum content bytes per upload session (16 GiB).
const MAX_UPLOAD_SESSION_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// The gateway session holds its whole input in memory, so it takes small
/// objects only and refuses larger ones rather than accepting the 16 GiB
/// protocol maximum and exhausting the node. Large content does not come
/// through a gateway: the client codes and seals it with
/// [`super::stream::StreamUpload`], one segment in memory, and hands each
/// holder its symbols.
pub const MAX_BUFFERED_UPLOAD_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum concurrent `/budlum/bud/upload/1` sessions per client IP.
const MAX_CONCURRENT_SESSIONS_PER_IP: usize = 2;

/// The part of a gateway's sessions one client site may hold: a quarter. An
/// IPv6 site is a `/48` and holds 65,536 client buckets, more than enough to
/// take every session at [`MAX_CONCURRENT_SESSIONS_PER_IP`] each.
const SITE_SESSION_SHARE: usize = 4;

/// A session that received no chunk for this long is over. Opening one costs
/// a single call, and an upload is at most [`MAX_BUFFERED_UPLOAD_BYTES`]: held
/// for the whole session lifetime, a few empty sessions closed the gateway to
/// everybody for hours.
const IDLE_SESSION_SECS: u64 = 600;

/// The site of a client bucket: the IPv6 `/48`. An IPv4 bucket is the mapped
/// address, and is its own site.
const fn site_of(ip_key: [u8; 16]) -> u128 {
    let bits = u128::from_be_bytes(ip_key);
    if bits >> 32 == 0xffff {
        bits
    } else {
        bits >> 80 << 80
    }
}

/// Threshold up to which 100% of frames undergo pixel QR verification (64 MiB).
const FULL_PIXEL_VERIFY_CEILING_BYTES: u64 = 64 * 1024 * 1024;

/// Minimum pixel-verified frames per segment above 64 MiB.
const LARGE_OBJECT_MIN_SAMPLE_PER_SEGMENT: usize = 32;

/// Closed BOF-1 flag bit 3 refused on testnet (`bud_closed_features_refuse`, T41).
#[cfg(test)]
const CLOSED_FLAG_BIT3: u8 = 0x08;

/// Errors refused by [`UploadSessionManager`].
///
/// Convenience: `src/bud/rpc.rs` turns it into the text of a refused
/// `bud_storageUpload*` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadError {
    /// Gateway has reached the chain's `sessions_per_gateway`.
    GatewayFull,
    /// Account has reached the chain's `sessions_per_account`.
    TooManyAccountSessions,
    /// Client IP has reached `MAX_CONCURRENT_SESSIONS_PER_IP` (2), or its
    /// IPv6 site a quarter of the gateway's sessions.
    TooManyIpSessions,
    /// Account exceeded the chain's `daily_upload_bytes_per_account`.
    DailyQuotaExceeded,
    /// The lifetime is shorter than the chain's floor: an object must live
    /// long enough to be placed and acknowledged.
    LifetimeTooShort {
        /// The shortest lifetime the chain admits, in epochs.
        min_epochs: u64,
    },
    /// The delivery queue holds as much as it may: no new session opens
    /// until queued shares reach their holders.
    DeliveryQueueFull,
    /// Content length exceeds `MAX_UPLOAD_SESSION_BYTES` (16 GiB) or genesis limits.
    Limit(LimitError),
    /// Eager upload pipeline cannot safely buffer this much input; use a streaming gateway.
    BufferedUploadTooLarge { len: u64, max: u64 },
    /// Session ID does not exist or already finished/expired.
    UnknownOrExpiredSession,
    /// Appended bytes differed from `declared_len` at finish, or overflowed `declared_len`.
    LengthMismatch { declared: u64, received: u64 },
    /// A flag the testnet refuses: the shared-context bit3, or an unknown
    /// bit.
    ClosedFeatureFlag(u8),
    ///BOF-1 or pipeline failure.
    Bof1(Bof1Error),
    /// Fountain coding failure.
    Fountain(FountainError),
    /// Pixel QR round-trip verification failed on frame `(segment, esi)`.
    PixelVerifyFailed { segment: u64, esi: u32 },
    /// Placement failed.
    Placement(PlacementError),
    /// Platform size conversion failed.
    TooLarge,
}

impl From<LimitError> for UploadError {
    fn from(e: LimitError) -> Self {
        Self::Limit(e)
    }
}

impl From<Bof1Error> for UploadError {
    fn from(e: Bof1Error) -> Self {
        Self::Bof1(e)
    }
}

impl From<FountainError> for UploadError {
    fn from(e: FountainError) -> Self {
        Self::Fountain(e)
    }
}

impl From<PlacementError> for UploadError {
    fn from(e: PlacementError) -> Self {
        Self::Placement(e)
    }
}

impl From<BudQrError> for UploadError {
    fn from(_: BudQrError) -> Self {
        Self::PixelVerifyFailed { segment: 0, esi: 0 }
    }
}

test_visible! {
    /// Whether raw BOF-1 flag byte `raw_flags` is admitted on testnet.
    ///
    /// `SEALED` bit0, `LIVE` bit1 (a live segment) and `HAS_BASE` bit2 are
    /// admitted. `HAS_CONTEXT` bit3 (a shared dictionary is a base, codec 12)
    /// and unknown high bits are refused.
    ///
    /// # Errors
    ///
    /// [`UploadError::ClosedFeatureFlag`] when `raw_flags` carries a closed or
    /// unknown bit.
    fn admit_testnet_flags(raw_flags: u8) -> Result<Flags, UploadError> {
        let flags =
            Flags::from_byte(raw_flags).map_err(|_| UploadError::ClosedFeatureFlag(raw_flags))?;
        if flags.has(Flags::HAS_CONTEXT) {
            return Err(UploadError::ClosedFeatureFlag(raw_flags));
        }
        Ok(flags)
    }
}

/// Deterministically choose which frame indices of a segment must undergo pixel
/// QR round-trip verification:
/// - `payload_len <= 64 MiB`: every frame (`0..frame_count`).
/// - `payload_len > 64 MiB`: at least `32` frames per segment AND at least `1%`
///   of `frame_count`, derived deterministically from `(commitment, segment)`.
#[must_use]
fn deterministic_pixel_sample_indices(
    payload_len: u64,
    commitment: &ObjectKey,
    segment: u64,
    frame_count: usize,
) -> Vec<usize> {
    if frame_count == 0 {
        return Vec::new();
    }
    if payload_len <= FULL_PIXEL_VERIFY_CEILING_BYTES {
        return (0..frame_count).collect();
    }
    let one_percent = frame_count.div_ceil(100);
    let target = LARGE_OBJECT_MIN_SAMPLE_PER_SEGMENT
        .max(one_percent)
        .min(frame_count);
    let mut picked = std::collections::BTreeSet::new();
    let mut counter = 0u64;
    while picked.len() < target {
        let h = hash_fields_bytes(&[
            b"BDLM_BUD_OBJECT_V1",
            commitment,
            &segment.to_le_bytes(),
            &counter.to_le_bytes(),
        ]);
        let mut b = [0u8; 8];
        if let Some(prefix) = h.get(..8) {
            b.copy_from_slice(prefix);
        }
        let idx = usize::try_from(u64::from_le_bytes(b) % (frame_count as u64)).unwrap_or(0);
        picked.insert(idx);
        counter = counter.saturating_add(1);
    }
    picked.into_iter().collect()
}

fn verify_pixel_samples<F>(
    payload_len: u64,
    commitment: &ObjectKey,
    segment: u64,
    segment_len: u32,
    source_symbols: u32,
    symbols: &[Symbol],
    mut round_trip: F,
) -> Result<usize, UploadError>
where
    F: FnMut(&BudFrame) -> Result<BudFrame, BudQrError>,
{
    let mut checked = 0;
    for idx in deterministic_pixel_sample_indices(payload_len, commitment, segment, symbols.len()) {
        let sym = symbols.get(idx).ok_or(UploadError::TooLarge)?.clone();
        let frame = BudFrame::from_symbol(sym, segment_len, source_symbols)
            .map_err(|_| UploadError::TooLarge)?;
        let back = round_trip(&frame).map_err(|_| UploadError::PixelVerifyFailed {
            segment: frame.segment,
            esi: frame.esi,
        })?;
        if back != frame {
            return Err(UploadError::PixelVerifyFailed {
                segment: frame.segment,
                esi: frame.esi,
            });
        }
        checked += 1;
    }
    Ok(checked)
}

/// Outcome of finishing an upload session (`bud_storageUploadFinish`).
#[derive(Debug, Clone)]
pub struct FinishedUploadSession {
    /// The account the session was opened for: the one that registers the
    /// object.
    pub account: Address,
    /// Deduplicated existing commitment (`Some(key)`) if Y3 matched an existing public object.
    pub deduplicated_existing: Option<ObjectKey>,
    /// Prepared `ObjectRecord` for `RegisterObject`.
    pub record: ObjectRecord,
    /// Unsigned `BudTx::RegisterObject` ready for client signature (Y15).
    pub unsigned_tx: BudTx,
    /// Per-segment symbols to push to holders via `/budlum/bud/custody/1`.
    pub segments: Vec<Vec<Symbol>>,
    /// The root of every segment, in segment order. Holders receive theirs
    /// with their share, and readers prove it against the record's
    /// `segments_root`; the chain keeps only that one root.
    pub segment_roots: Vec<[u8; 32]>,
    /// Largest segment slice plus materialized symbols (excludes input and A0 buffers).
    /// This is not a measurement of total process memory.
    pub peak_working_bytes: usize,
}

fn zeroize_and_release(buffer: &mut Vec<u8>) {
    let mut owned = std::mem::take(buffer);
    owned.zeroize();
}

struct ActiveUploadSession {
    account: Address,
    ip_key: [u8; 16],
    opened_at_sec: u64,
    last_chunk_sec: u64,
    declared_len: u64,
    received_len: u64,
    lifetime_epochs: u64,
    pre_sealed_object: bool,
    hasher: PublicHasher,
    buffer: Vec<u8>,
}

impl Drop for ActiveUploadSession {
    fn drop(&mut self) {
        // Wipe session content buffer on finish, cancel, or drop.
        self.buffer.zeroize();
    }
}

/// Node-local upload session manager enforcing upload limits.
#[derive(Default)]
pub struct UploadSessionManager {
    limits: BudLimits,
    /// The shortest lifetime the chain admits, in epochs
    /// ([`super::params::BudParams::min_lifetime_epochs`]).
    min_lifetime_epochs: u64,
    sessions: BTreeMap<u64, ActiveUploadSession>,
    daily_account_bytes: BTreeMap<(u64, Address), u64>,
}

impl UploadSessionManager {
    /// Create a session manager with explicit `limits`.
    #[must_use]
    pub const fn new(limits: BudLimits) -> Self {
        Self {
            limits,
            // A manager built without the chain's parameters admits any
            // positive lifetime; the node installs the chain's floor with
            // [`Self::set_params`] before it serves a session.
            min_lifetime_epochs: 1,
            sessions: BTreeMap::new(),
            daily_account_bytes: BTreeMap::new(),
        }
    }

    /// Follow the chain's whole parameter set: its limits and its lifetime
    /// floor.
    pub const fn set_params(&mut self, params: &super::params::BudParams) {
        self.limits = params.limits;
        self.min_lifetime_epochs = params.min_lifetime_epochs();
    }

    /// The limits the manager enforces.
    #[must_use]
    pub const fn limits(&self) -> &BudLimits {
        &self.limits
    }

    /// Purge sessions older than the chain's `upload_session_secs` or idle for
    /// `IDLE_SESSION_SECS`, and prune
    /// historical daily quota buckets so node RAM stays strictly bounded.
    pub fn purge_expired(&mut self, now_sec: u64) {
        let cur_day = now_sec / 86_400;
        let ttl = self.limits.upload_session_secs;
        self.daily_account_bytes
            .retain(|(bucket, _), _| *bucket >= cur_day);
        let expired: Vec<u64> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                now_sec.saturating_sub(s.opened_at_sec) > ttl
                    || now_sec.saturating_sub(s.last_chunk_sec) > IDLE_SESSION_SECS
            })
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(stale) = self.sessions.remove(&id) {
                let open_day = stale.opened_at_sec / 86_400;
                // Release unreceived bytes from the account's current-day quota while
                // keeping received bytes charged so abandoned streams still cost quota.
                let unreceived = stale.declared_len.saturating_sub(stale.received_len);
                if unreceived > 0 {
                    if let Some(used) = self.daily_account_bytes.get_mut(&(open_day, stale.account))
                    {
                        *used = used.saturating_sub(unreceived);
                    }
                }
            }
        }
    }

    /// An unused session id nobody can guess. The id is all that names a
    /// session in `append` and `finish`: numbered in order, any caller could
    /// write bytes into another uploader's object. It stays under 2^53, the
    /// largest integer every JSON client reads exactly.
    fn fresh_session_id(&self) -> u64 {
        loop {
            let id = rand_core::RngCore::next_u64(&mut rand_core::OsRng) >> 11;
            if id != 0 && !self.sessions.contains_key(&id) {
                return id;
            }
        }
    }

    /// `bud_storageUploadOpen`: open a streaming upload session (Y1).
    ///
    /// When `pre_sealed_object` is `true`, the client streams an already-sealed
    /// BOF-1 object built client-side (Y2/Y4/Y5 run on the client so the gateway
    /// never sees plaintext or content keys!).
    ///
    /// # Errors
    ///
    /// [`UploadError`] if any gateway, account, IP, daily, or content-size limit is exceeded.
    pub fn open_session(
        &mut self,
        client: (Address, [u8; 16]),
        declared_len: u64,
        raw_flags: u8,
        lifetime_epochs: u64,
        pre_sealed_object: bool,
        now_sec: u64,
    ) -> Result<u64, UploadError> {
        let (account, ip_key) = client;
        self.purge_expired(now_sec);
        let flags = admit_testnet_flags(raw_flags)?;
        if !pre_sealed_object && flags.has(Flags::SEALED) {
            return Err(UploadError::Bof1(Bof1Error::ContentMismatch));
        }
        if declared_len > MAX_UPLOAD_SESSION_BYTES {
            return Err(UploadError::Limit(LimitError::ObjectTooLarge {
                len: declared_len,
                max: MAX_UPLOAD_SESSION_BYTES,
            }));
        }
        self.limits.admit_object(declared_len)?;
        if declared_len > MAX_BUFFERED_UPLOAD_BYTES {
            return Err(UploadError::BufferedUploadTooLarge {
                len: declared_len,
                max: MAX_BUFFERED_UPLOAD_BYTES,
            });
        }
        if lifetime_epochs < self.min_lifetime_epochs {
            return Err(UploadError::LifetimeTooShort {
                min_epochs: self.min_lifetime_epochs,
            });
        }
        let gateway_cap = usize::try_from(self.limits.sessions_per_gateway).unwrap_or(usize::MAX);
        let account_cap = usize::try_from(self.limits.sessions_per_account).unwrap_or(usize::MAX);
        if self.sessions.len() >= gateway_cap {
            return Err(UploadError::GatewayFull);
        }
        let acc_open = self
            .sessions
            .values()
            .filter(|s| s.account == account)
            .count();
        if acc_open >= account_cap {
            return Err(UploadError::TooManyAccountSessions);
        }
        let ip_open = self
            .sessions
            .values()
            .filter(|s| s.ip_key == ip_key)
            .count();
        let site_open = self
            .sessions
            .values()
            .filter(|s| site_of(s.ip_key) == site_of(ip_key))
            .count();
        let site_cap = (gateway_cap / SITE_SESSION_SHARE).max(MAX_CONCURRENT_SESSIONS_PER_IP);
        if ip_open >= MAX_CONCURRENT_SESSIONS_PER_IP || site_open >= site_cap {
            return Err(UploadError::TooManyIpSessions);
        }
        let day_bucket = now_sec / 86_400;
        let used_today = self
            .daily_account_bytes
            .get(&(day_bucket, account))
            .copied()
            .unwrap_or(0);
        if used_today.saturating_add(declared_len) > self.limits.daily_upload_bytes_per_account {
            return Err(UploadError::DailyQuotaExceeded);
        }
        self.daily_account_bytes.insert(
            (day_bucket, account),
            used_today.saturating_add(declared_len),
        );

        let id = self.fresh_session_id();
        self.sessions.insert(
            id,
            ActiveUploadSession {
                account,
                ip_key,
                opened_at_sec: now_sec,
                last_chunk_sec: now_sec,
                declared_len,
                received_len: 0,
                lifetime_epochs,
                pre_sealed_object,
                hasher: PublicHasher::new(),
                buffer: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Open an upload session for `lifetime_days`, converted to epochs of the
    /// chain's epoch length (`params`). The chain's lifetime floor in epochs
    /// is the only bound; there is no upper bound.
    ///
    /// # Errors
    ///
    /// [`UploadError::LifetimeTooShort`] below the floor, or any refusal of
    /// [`Self::open_session`].
    pub fn open_session_for_days(
        &mut self,
        client: (Address, [u8; 16]),
        declared_len: u64,
        raw_flags: u8,
        lifetime_days: u32,
        pre_sealed_object: bool,
        (now_sec, params): (u64, &super::params::BudParams),
    ) -> Result<u64, UploadError> {
        self.set_params(params);
        let lifetime_epochs = params.lifetime_epochs(lifetime_days);
        self.open_session(
            client,
            declared_len,
            raw_flags,
            lifetime_epochs,
            pre_sealed_object,
            now_sec,
        )
    }

    /// `bud_storageUploadAppend`: stream a chunk into `session_id` (Y1/Y2).
    ///
    /// # Errors
    ///
    /// [`UploadError`] if the session is unknown/expired or `chunk` exceeds `declared_len`.
    pub fn append_chunk(
        &mut self,
        session_id: u64,
        chunk: &[u8],
        now_sec: u64,
    ) -> Result<u64, UploadError> {
        self.purge_expired(now_sec);
        let s = self
            .sessions
            .get_mut(&session_id)
            .ok_or(UploadError::UnknownOrExpiredSession)?;
        let next_len = s
            .received_len
            .checked_add(chunk.len() as u64)
            .ok_or(UploadError::TooLarge)?;
        if next_len > s.declared_len {
            return Err(UploadError::LengthMismatch {
                declared: s.declared_len,
                received: next_len,
            });
        }
        if !s.pre_sealed_object {
            s.hasher.update(chunk);
        }
        s.buffer.extend_from_slice(chunk);
        s.received_len = next_len;
        if !chunk.is_empty() {
            s.last_chunk_sec = now_sec;
        }
        Ok(s.received_len)
    }

    /// `bud_storageUploadFinish`: execute Y3 deduplication, A0/A1 BOF-1 framing,
    /// segment-by-segment RFC 6330 coding, pixel QR sample verification (rule 2),
    /// and Y14 zeroization. A0 still buffers the bounded input. Each segment
    /// commits the chain's repair space; the holders are drawn later by rule,
    /// so the registration transaction names none.
    ///
    /// # Errors
    ///
    /// [`UploadError`] if length mismatches, closed flags appear, the pixel
    /// check fails, or the repair space does not fit the protocol ceiling.
    /// PARTIAL: allowed - consumes and zeroizes the upload session buffer after verifying chunk completeness so whole-object plaintext is freed before fountain coding.
    pub fn finish_session(
        &mut self,
        session_id: u64,
        profile: &Profile,
        registry: &BudRegistry,
        now_sec: u64,
    ) -> Result<FinishedUploadSession, UploadError> {
        self.purge_expired(now_sec);
        {
            let session_ref = self
                .sessions
                .get(&session_id)
                .ok_or(UploadError::UnknownOrExpiredSession)?;
            if session_ref.received_len != session_ref.declared_len {
                return Err(UploadError::LengthMismatch {
                    declared: session_ref.declared_len,
                    received: session_ref.received_len,
                });
            }
        }
        let mut session = self
            .sessions
            .remove(&session_id)
            .ok_or(UploadError::UnknownOrExpiredSession)?;

        let (object, content_id) = if session.pre_sealed_object {
            let mut m = super::meter::Meter::for_object(session.buffer.len() as u64);
            let parsed = Object::decode(&session.buffer, &mut m).inspect_err(|_| {
                zeroize_and_release(&mut session.buffer);
            })?;
            parsed.validate_testnet().inspect_err(|_| {
                zeroize_and_release(&mut session.buffer);
            })?;
            let min_sealed_len = SEAL_SALT_LEN
                .saturating_add(usize::try_from(MIN_SEALED_BUCKET_BYTES).unwrap_or(64))
                .saturating_add(SEAL_AUTH_TAG_LEN);
            if !parsed.header.is_sealed()
                || parsed.header.content_len != 0
                || parsed.header.codec != CODEC_RAW
                || parsed.payload.len() < min_sealed_len
            {
                zeroize_and_release(&mut session.buffer);
                return Err(UploadError::Bof1(Bof1Error::ContentMismatch));
            }
            let cid = ContentId {
                kind: super::content_id::ContentIdKind::Sealed,
                digest: parsed.header.content_digest,
                len: 0,
            };
            (parsed, cid)
        } else {
            let cid = session.hasher.clone().finish();
            let selected = bud_codec::select(&session.buffer);
            let obj = Object::public_coded(selected.codec, selected.payload, &session.buffer)?;
            obj.validate_testnet()?;
            (obj, cid)
        };

        // Release the original upload allocation before BOF-1 encoding and
        // fountain coding: retaining its capacity after zeroization would keep
        // an additional whole-input buffer live during the most expensive step.
        zeroize_and_release(&mut session.buffer);

        let payload_len = object.payload.len() as u64;
        let codec = object.header.codec;
        let encoded_bytes = object.encode()?;
        drop(object);
        let commitment = commit_object(&encoded_bytes, profile).ok_or(UploadError::TooLarge)?;

        // Y2/Y3 deduplication requires that the existing confirmed public entry
        // binds to the exact BOF-1 object commitment, length, codec, and profile
        // derived from the uploaded plaintext so an unverified content-id
        // squatter in `public_index` can never be absorbed.
        if !session.pre_sealed_object && content_id.kind == super::content_id::ContentIdKind::Public
        {
            for key in registry.public_candidates(&content_id.digest).to_vec() {
                if let Some(existing) = registry.object(&key).filter(|entry| {
                    entry.record.content_id == content_id
                        && entry.record.commitment == commitment
                        && entry.record.object_len == encoded_bytes.len() as u64
                        && entry.record.codec == codec
                        && entry.record.profile == *profile
                        && entry.custody_stands()
                }) {
                    let record = existing.record.clone();
                    return Ok(FinishedUploadSession {
                        account: session.account,
                        deduplicated_existing: Some(key),
                        unsigned_tx: BudTx::RegisterObject {
                            record: record.clone(),
                            lifetime_epochs: session.lifetime_epochs,
                            gateway: None,
                        },
                        record,
                        segments: Vec::new(),
                        segment_roots: Vec::new(),
                        peak_working_bytes: 0,
                    });
                }
            }
        }
        let deduplicated_existing = None;
        let seg = Segmentation::new(encoded_bytes.len() as u64, profile)
            .ok_or(UploadError::Fountain(FountainError::InvalidProfile))?;
        let symbols_per_segment =
            committed_symbols(profile, registry.params()).map_err(|e| match e {
                PipelineError::TooManySymbols { .. } => UploadError::TooLarge,
                _ => UploadError::Fountain(FountainError::InvalidProfile),
            })?;

        let mut peak_working_bytes = 0usize;
        let mut segments = Vec::new();
        let mut segment_roots = Vec::new();

        // Segment-by-segment streaming loop: at most one segment's encoder + symbols live at once.
        for index in 0..seg.count() {
            let start = usize::try_from(seg.offset(index).ok_or(UploadError::TooLarge)?)
                .map_err(|_| UploadError::TooLarge)?;
            let len = usize::try_from(seg.len(index).ok_or(UploadError::TooLarge)?)
                .map_err(|_| UploadError::TooLarge)?;
            let end = start.checked_add(len).ok_or(UploadError::TooLarge)?;
            let slice = encoded_bytes.get(start..end).ok_or(UploadError::TooLarge)?;

            let enc = SegmentEncoder::new(index, slice, profile)?;
            let k = enc.k();
            if symbols_per_segment < k.saturating_add(2) {
                return Err(UploadError::Placement(PlacementError::SpaceTooSmall {
                    needed: u64::from(k.saturating_add(2)),
                    space: symbols_per_segment,
                }));
            }
            if symbols_per_segment > super::pipeline::MAX_SYMBOLS_PER_SEGMENT {
                return Err(UploadError::TooLarge);
            }
            let mut syms = enc.source_symbols();
            syms.extend(enc.repair_symbols(0, symbols_per_segment - k)?);
            let working = slice
                .len()
                .saturating_add(syms.len().saturating_mul(usize::from(profile.symbol_size)));
            peak_working_bytes = peak_working_bytes.max(working);

            // Verify every frame of a small object, or the deterministic sample
            // for each large-object segment, by its wire bytes: the frame
            // decodes back to itself. Rendering pixels is a compatibility
            // test, never work the upload path does before it is paid.
            let seg_len = u32::try_from(len).map_err(|_| UploadError::TooLarge)?;
            verify_pixel_samples(
                payload_len,
                &commitment,
                index,
                seg_len,
                k,
                &syms,
                |frame| {
                    let wire = frame.encode_wire();
                    let mut sample_meter =
                        super::meter::Meter::for_object((wire.len() as u64).saturating_add(128));
                    BudFrame::decode_wire(&wire, &mut sample_meter).map_err(BudQrError::Frame)
                },
            )?;

            let leaves: Vec<(u32, [u8; 32])> =
                syms.iter().map(|s| (s.esi, symbol_leaf(&s.data))).collect();
            segment_roots.push(symbol_root(&leaves));
            segments.push(syms);
        }

        let record = ObjectRecord {
            content_id,
            object_len: encoded_bytes.len() as u64,
            commitment,
            profile: *profile,
            codec,
            symbols_per_segment,
            segments_root: segments_root(&segment_roots),
            reference: Default::default(),
        };
        let unsigned_tx = BudTx::RegisterObject {
            record: record.clone(),
            lifetime_epochs: session.lifetime_epochs,
            gateway: None,
        };
        Ok(FinishedUploadSession {
            account: session.account,
            deduplicated_existing,
            record,
            unsigned_tx,
            segments,
            segment_roots,
            peak_working_bytes,
        })
    }
}

/// Target ceiling for a future two-segment streaming pipeline (not this eager upload path).
#[must_use]
#[cfg(test)]
const fn max_two_segment_memory_bytes(profile: &Profile) -> u64 {
    profile.segment_bytes().saturating_mul(2)
}

#[cfg(test)]
mod tests {
    use super::super::params::BudParams;
    use super::super::pipeline::prepare_public_upload;
    use super::super::registry::Registered;
    use super::*;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    /// The symbols a segment commits on a chain with default parameters.
    fn space() -> u32 {
        committed_symbols(&SMALL, &BudParams::default()).unwrap()
    }

    #[test]
    fn the_upload_manager_obeys_the_chain_limits() {
        let mut params = BudParams::TESTNET;
        params.limits.sessions_per_account = 1;
        params.limits.max_object_bytes = 1 << 20;
        let mut mgr = UploadSessionManager::new(BudLimits::TESTNET);
        mgr.set_params(&params);
        assert_eq!(mgr.limits(), &params.limits);
        let acc = [7u8; 32];
        let floor = params.min_lifetime_epochs();
        assert_eq!(
            mgr.open_session((acc, [1; 16]), 16, Flags::LIVE, floor - 1, false, 100),
            Err(UploadError::LifetimeTooShort { min_epochs: floor })
        );
        assert!(matches!(
            mgr.open_session((acc, [1; 16]), 2 << 20, Flags::LIVE, floor, false, 100),
            Err(UploadError::Limit(LimitError::ObjectTooLarge { .. }))
        ));
        assert!(mgr
            .open_session((acc, [1; 16]), 16, Flags::LIVE, floor, false, 100)
            .is_ok());
        assert!(
            mgr.open_session((acc, [2; 16]), 16, Flags::LIVE, floor, false, 100)
                .is_err(),
            "the chain allows one open session per account"
        );
    }

    #[test]
    fn bud_e2e_upload_session_limits_and_closed_features_refuse() {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let acc = [1u8; 32];

        // A live segment (bit1) opens a session; HAS_CONTEXT (bit3) and
        // unknown high bits are refused on testnet.
        assert!(mgr
            .open_session((acc, [1; 16]), 16, Flags::LIVE, 10, false, 100)
            .is_ok());
        assert_eq!(
            mgr.open_session((acc, [2; 16]), 16, CLOSED_FLAG_BIT3, 10, false, 100),
            Err(UploadError::ClosedFeatureFlag(CLOSED_FLAG_BIT3))
        );
        assert!(matches!(
            mgr.open_session((acc, [1; 16]), 16, 0x10, 10, false, 100),
            Err(UploadError::ClosedFeatureFlag(0x10))
        ));
        mgr = UploadSessionManager::new(BudLimits::default());

        // Per-IP cap = 2 concurrent sessions.
        let _s1 = mgr
            .open_session((acc, [9; 16]), 100, 0, 10, false, 100)
            .unwrap();
        let _s2 = mgr
            .open_session((acc, [9; 16]), 100, 0, 10, false, 100)
            .unwrap();
        assert_eq!(
            mgr.open_session((acc, [9; 16]), 100, 0, 10, false, 100),
            Err(UploadError::TooManyIpSessions)
        );

        // Per-account cap = 4 concurrent sessions across distinct IPs.
        let _s3 = mgr
            .open_session((acc, [8; 16]), 100, 0, 10, false, 100)
            .unwrap();
        let _s4 = mgr
            .open_session((acc, [7; 16]), 100, 0, 10, false, 100)
            .unwrap();
        assert_eq!(
            mgr.open_session((acc, [6; 16]), 100, 0, 10, false, 100),
            Err(UploadError::TooManyAccountSessions)
        );
    }

    /// One IPv6 site holds enough prefixes to take every session of a
    /// gateway, and an empty session costs one call.
    #[test]
    fn one_site_cannot_hold_a_gateways_sessions() {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let cap = usize::try_from(mgr.limits().sessions_per_gateway).unwrap();
        let open = |mgr: &mut UploadSessionManager, client: &str, account: u8, now| {
            let key = client.parse::<std::net::Ipv6Addr>().unwrap().octets();
            mgr.open_session(([account; 32], key), 100, 0, 10, false, now)
        };
        let mut last = 0;
        let held = (0..200u8)
            .filter(|n| {
                open(&mut mgr, &format!("2001:db8:cafe:{n:x}::"), *n, 1_000)
                    .map(|id| last = id)
                    .is_ok()
            })
            .count();
        assert_eq!(held, cap / SITE_SESSION_SHARE);
        assert!(open(&mut mgr, "2001:db8:beef::", 201, 1_000).is_ok());
        assert!(open(&mut mgr, "::ffff:192.0.2.1", 202, 1_000).is_ok());
        assert!(open(&mut mgr, "::ffff:192.0.2.2", 203, 1_000).is_ok());

        // The one session that still receives stays; the idle ones end.
        mgr.append_chunk(last, b"a", 1_500).unwrap();
        mgr.append_chunk(last, b"", 1_600).unwrap();
        mgr.purge_expired(1_000 + IDLE_SESSION_SECS + 1);
        assert_eq!(mgr.sessions.keys().copied().collect::<Vec<_>>(), [last]);
        mgr.purge_expired(1_500 + IDLE_SESSION_SECS + 1);
        assert!(mgr.sessions.is_empty(), "an empty chunk keeps nothing open");
    }

    #[test]
    fn buffered_upload_refuses_large_declarations_before_allocating() {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let client = ([3; 32], [4; 16]);
        assert_eq!(
            mgr.open_session(client, MAX_BUFFERED_UPLOAD_BYTES + 1, 0, 20, false, 500),
            Err(UploadError::BufferedUploadTooLarge {
                len: MAX_BUFFERED_UPLOAD_BYTES + 1,
                max: MAX_BUFFERED_UPLOAD_BYTES,
            })
        );
        assert!(mgr.sessions.is_empty());
        let sid = mgr.open_session(client, 1, 0, 20, false, 500).unwrap();
        assert_eq!(
            mgr.append_chunk(sid, b"ab", 501),
            Err(UploadError::LengthMismatch {
                declared: 1,
                received: 2,
            })
        );
        assert!(mgr.sessions.get(&sid).unwrap().buffer.is_empty());
    }

    #[test]
    fn releasing_buffer_drops_reserved_input_capacity_before_segment_encoding() {
        let mut input = Vec::with_capacity(4096);
        input.extend_from_slice(&[0xAA; 1024]);
        assert!(input.capacity() >= 4096);
        zeroize_and_release(&mut input);
        assert!(input.is_empty());
        assert_eq!(input.capacity(), 0);
    }

    #[test]
    fn pixel_verification_checks_every_small_frame_and_detects_late_corruption() {
        let syms: Vec<Symbol> = (0..17)
            .map(|esi| Symbol {
                segment: 3,
                esi,
                data: vec![esi as u8; 128],
            })
            .collect();
        let mut seen = Vec::new();
        assert_eq!(
            verify_pixel_samples(1024, &[7; 32], 3, 128 * 17, 17, &syms, |frame| {
                seen.push(frame.esi);
                Ok(frame.clone())
            }),
            Ok(17)
        );
        assert_eq!(seen, (0..17).collect::<Vec<_>>());

        let mut checked = 0;
        assert_eq!(
            verify_pixel_samples(1024, &[7; 32], 3, 128 * 17, 17, &syms, |frame| {
                checked += 1;
                let mut back = frame.clone();
                if checked == 10 {
                    back.data[0] ^= 1;
                }
                Ok(back)
            }),
            Err(UploadError::PixelVerifyFailed { segment: 3, esi: 9 })
        );
    }

    #[test]
    fn large_object_pixel_sample_covers_every_segment_and_one_percent() {
        let syms: Vec<Symbol> = (0..4000)
            .map(|esi| Symbol {
                segment: 2,
                esi,
                data: vec![0; 1],
            })
            .collect();
        let mut seen = Vec::new();
        let checked = verify_pixel_samples(
            FULL_PIXEL_VERIFY_CEILING_BYTES + 1,
            &[8; 32],
            2,
            4000,
            4000,
            &syms,
            |frame| {
                seen.push(frame.esi);
                Ok(frame.clone())
            },
        )
        .unwrap();
        assert_eq!(checked, 40);
        assert_eq!(seen.len(), 40);
        assert!(seen.iter().all(|esi| *esi < 4000));
    }

    #[test]
    fn repeated_public_upload_reuses_registered_symbols_without_encoding_again() {
        let content = b"the same public object submitted by another owner";
        let prepared =
            prepare_public_upload(content, &SMALL, &BudLimits::default(), space()).unwrap();
        let key = prepared.record.commitment;
        let mut reg = BudRegistry::with_full_custodians(4);
        assert_eq!(
            reg.register_object([1; 32], prepared.record.clone(), 0, 20),
            Ok(Registered::New(key))
        );
        reg.place_pending(0);
        reg.ack_all(&key);

        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let sid = mgr
            .open_session(([2; 32], [3; 16]), content.len() as u64, 0, 20, false, 500)
            .unwrap();
        for chunk in content.chunks(7) {
            mgr.append_chunk(sid, chunk, 501).unwrap();
        }
        // A new object would need both valid placement and candidates. Dedup
        // must return before any new symbols are encoded or placed.
        let finished = mgr.finish_session(sid, &SMALL, &reg, 502).unwrap();
        assert_eq!(finished.deduplicated_existing, Some(key));
        assert_eq!(finished.record, prepared.record);
        assert!(finished.segments.is_empty());
        assert_eq!(finished.peak_working_bytes, 0);
        let BudTx::RegisterObject {
            record,
            lifetime_epochs,
            gateway: None,
        } = finished.unsigned_tx
        else {
            panic!("deduplicated uploads must produce a registration transaction");
        };
        assert_eq!(
            reg.register_object([2; 32], record, 1, lifetime_epochs),
            Ok(Registered::Deduplicated(key))
        );
    }

    #[test]
    fn bud_buffered_upload_reports_actual_peak_and_session_finish() {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let reg = BudRegistry::with_full_custodians(4);
        let data: Vec<u8> = (0..1320u32)
            .flat_map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes())
            .collect();
        let sid = mgr
            .open_session(([2; 32], [3; 16]), data.len() as u64, 0, 20, false, 500)
            .unwrap();
        for chunk in data.chunks(257) {
            mgr.append_chunk(sid, chunk, 501).unwrap();
        }
        let finished = mgr.finish_session(sid, &SMALL, &reg, 502).unwrap();
        // This eager path is not yet two-segment streaming. The measurement
        // must not be silently clamped to the desired ceiling.
        assert!(
            (finished.peak_working_bytes as u64) > max_two_segment_memory_bytes(&SMALL),
            "the reported peak must include the full source and repair symbols"
        );
        assert!(finished.segments.len() >= 2);
        assert_eq!(finished.record.content_id, ContentId::public(&data));
        assert!(matches!(
            mgr.finish_session(sid, &SMALL, &reg, 502),
            Err(UploadError::UnknownOrExpiredSession)
        ));
    }

    #[test]
    fn an_empty_upload_is_explicit_and_an_early_stream_is_not_empty() {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let reg = BudRegistry::with_full_custodians(4);
        let client = ([7; 32], [4; 16]);

        let stopped = mgr.open_session(client, 1, 0, 20, false, 500).unwrap();
        assert!(matches!(
            mgr.finish_session(stopped, &SMALL, &reg, 501),
            Err(UploadError::LengthMismatch { .. })
        ));

        let empty = mgr.open_session(client, 0, 0, 20, false, 502).unwrap();
        let finished = mgr
            .finish_session(empty, &SMALL, &reg, 503)
            .expect("a declared zero-length upload is a deliberate empty object");
        assert_eq!(finished.record.content_id, ContentId::public(b""));

        // Expired partial sessions release unreceived quota and historical days are pruned.
        let partial = mgr
            .open_session(([8; 32], [5; 16]), 1024, 0, 20, false, 1_000)
            .unwrap();
        mgr.append_chunk(partial, &[0xAB; 256], 1_001).unwrap();
        mgr.purge_expired(1_000 + BudLimits::default().upload_session_secs + 1);
        assert_eq!(
            mgr.daily_account_bytes.get(&(0, [8; 32])).copied(),
            Some(256)
        );
        mgr.purge_expired(2 * 86_400);
        assert!(mgr.daily_account_bytes.is_empty());
    }

    #[test]
    fn pre_sealed_upload_rejects_public_or_truncated_bof1_and_accepts_real_sealed_bof1() {
        use super::super::content_id::ContentKey;
        use super::super::pipeline::view_sealed;
        use super::super::seal::seal_object;

        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let reg = BudRegistry::with_full_custodians(4);
        let client = ([9; 32], [5; 16]);

        // Contradictory flags (`SEALED` without `pre_sealed_object = true`) must fail closed.
        assert!(matches!(
            mgr.open_session(client, 32, Flags::SEALED, 20, false, 100),
            Err(UploadError::Bof1(Bof1Error::ContentMismatch))
        ));

        // Public BOF-1 object uploaded into a `pre_sealed_object = true` session must be rejected.
        let unsealed_bof1 = Object::raw_public(b"plaintext smuggled as sealed")
            .encode()
            .unwrap();
        let sid_bad = mgr
            .open_session(
                client,
                unsealed_bof1.len() as u64,
                Flags::SEALED,
                20,
                true,
                101,
            )
            .unwrap();
        mgr.append_chunk(sid_bad, &unsealed_bof1, 102).unwrap();
        assert!(matches!(
            mgr.finish_session(sid_bad, &SMALL, &reg, 103),
            Err(UploadError::Bof1(Bof1Error::ContentMismatch))
        ));

        // Truncated sealed BOF-1 payload below minimum salt + bucket + MAC size must fail.
        let mut short_sealed = Object::raw_public(b"x").encode().unwrap();
        short_sealed[3] |= Flags::SEALED;
        if let Ok(mut parsed) = Object::decode(
            &Object {
                header: super::super::bof1::Header {
                    flags: Flags::from_byte(Flags::SEALED).unwrap(),
                    profile: Profile::P0.id,
                    codec: CODEC_RAW,
                    dictionary: 0,
                    base: None,
                    content_len: 0,
                    content_digest: [0x22; 32],
                    payload_len: 8,
                    prev_object: None,
                    context_manifest: None,
                },
                payload: vec![0xAA; 8],
            }
            .encode()
            .unwrap(),
            &mut super::super::meter::Meter::for_object(1024),
        ) {
            parsed.payload = vec![0xAA; 8];
            let encoded_short = parsed.encode().unwrap();
            let sid_short = mgr
                .open_session(
                    client,
                    encoded_short.len() as u64,
                    Flags::SEALED,
                    20,
                    true,
                    104,
                )
                .unwrap();
            mgr.append_chunk(sid_short, &encoded_short, 105).unwrap();
            assert!(matches!(
                mgr.finish_session(sid_short, &SMALL, &reg, 106),
                Err(UploadError::Bof1(Bof1Error::ContentMismatch))
            ));
        }

        // Real client-side sealed BOF-1 object succeeds and decrypts via `view_sealed`.
        let key = ContentKey([0x44; 32]);
        let plaintext = b"client-side sealed pre-encoded payload".to_vec();
        let sealed = seal_object(&plaintext, &key, [0x17; SEAL_SALT_LEN]).unwrap();
        let sealed_bytes = sealed.encode().unwrap();
        let sid_ok = mgr
            .open_session(
                client,
                sealed_bytes.len() as u64,
                Flags::SEALED,
                20,
                true,
                107,
            )
            .unwrap();
        for chunk in sealed_bytes.chunks(31) {
            mgr.append_chunk(sid_ok, chunk, 108).unwrap();
        }
        let finished = mgr.finish_session(sid_ok, &SMALL, &reg, 109).unwrap();
        assert_eq!(
            finished.record.content_id.kind,
            super::super::content_id::ContentIdKind::Sealed
        );
        assert_eq!(finished.record.content_id.len, 0);
        let verified = crate::bud::pipeline::verify_object_symbols(
            &finished.record,
            finished.segments.into_iter().flatten(),
        )
        .unwrap();
        let recovered = view_sealed(&finished.record, &key, verified).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn public_dedup_ignores_lost_custody_entry() {
        let content = b"lost-share object must not short-circuit";
        let prepared =
            prepare_public_upload(content, &SMALL, &BudLimits::default(), space()).unwrap();
        let key = prepared.record.commitment;
        let mut reg = BudRegistry::with_full_custodians(4);
        assert_eq!(
            reg.register_object([1; 32], prepared.record, 1, 20),
            Ok(Registered::New(key))
        );
        reg.place_pending(1);
        reg.ack_all(&key);
        assert!(reg.object(&key).unwrap().custody_stands());
        // A holder declines the content: its shares are lost and renewed, so
        // the copy no longer stands and the upload must not deduplicate.
        reg.decline([10; 32], &ContentId::public(content), 5)
            .unwrap();
        assert!(!reg.object(&key).unwrap().custody_stands());
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let sid = mgr
            .open_session(([2; 32], [3; 16]), content.len() as u64, 0, 20, false, 500)
            .unwrap();
        mgr.append_chunk(sid, content, 501).unwrap();
        let finished = mgr.finish_session(sid, &SMALL, &reg, 502).unwrap();
        assert!(finished.deduplicated_existing.is_none());
        assert!(!finished.segments.is_empty());

        // A confirmed squatter entry in `public_index` whose `commitment` does
        // not match the canonical BOF-1 commitment of `content` must never be
        // absorbed as a deduplicated copy during `finish_session`.
        let mut squatter_reg = BudRegistry::with_full_custodians(4);
        let mut forged_record =
            prepare_public_upload(content, &SMALL, &BudLimits::default(), space())
                .unwrap()
                .record;
        let forged_key = [0xFE; 32];
        forged_record.commitment = forged_key;
        assert_eq!(
            squatter_reg.register_object([9; 32], forged_record, 1, 20),
            Ok(Registered::New(forged_key))
        );
        squatter_reg.place_pending(1);
        squatter_reg.ack_all(&forged_key);
        assert_eq!(
            squatter_reg.public_object(&ContentId::public(content).digest),
            Some(forged_key)
        );

        let sid_honest = mgr
            .open_session(([3; 32], [4; 16]), content.len() as u64, 0, 20, false, 503)
            .unwrap();
        mgr.append_chunk(sid_honest, content, 504).unwrap();
        let honest_finished = mgr
            .finish_session(sid_honest, &SMALL, &squatter_reg, 505)
            .unwrap();
        assert_eq!(
            honest_finished.deduplicated_existing, None,
            "upload session must not deduplicate against a squatter record with a mismatched commitment"
        );
        assert_eq!(honest_finished.record.commitment, key);
        assert!(!honest_finished.segments.is_empty());
    }

    /// A session's id is its only key, so one must not lead to the next.
    #[test]
    fn a_session_id_does_not_tell_the_next_one() {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let ids: Vec<u64> = (0..8u8)
            .map(|i| {
                mgr.open_session(([i; 32], [i; 16]), 16, 0, 10, false, 100)
                    .unwrap()
            })
            .collect();
        assert!(ids.iter().all(|id| *id < 1 << 53));
        assert!(ids.iter().all(|id| {
            !ids.contains(&id.wrapping_add(1))
                && mgr.append_chunk(id.wrapping_add(1), b"x", 101)
                    == Err(UploadError::UnknownOrExpiredSession)
        }));
    }
}
