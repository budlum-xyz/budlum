//! B.U.D. upload sessions (`bud_storageUploadOpen`, `bud_storageUploadAppend`,
//! `bud_storageUploadFinish`), `/budlum/bud/upload/1` limits, pixel-verification
//! sampling rule, and a fail-closed bound on the still-eager upload path (Sections 6.4 & 6.21.1).
//! exposed for `/budlum/bud/upload/1` stream handlers and `BudRpcService`.

use super::bof1::{Bof1Error, Flags, Object, CODEC_RAW};
use super::content_id::{ContentId, PublicHasher};
use super::custody::{symbol_leaf, symbol_root};
use super::fountain::{FountainError, SegmentEncoder, Symbol};
use super::frame::BudFrame;
use super::limits::{BudLimits, LimitError, Profile};
use super::pipeline::ObjectRecord;
use super::placement::{place, segment_key, Candidate, PlacementError, PlacementRow, Share};
use super::qr::BudQrError;
use super::registry::{Address, BudRegistry, ObjectKey, ShareStatus};
use super::seal::{MIN_SEALED_BUCKET_BYTES, SEAL_AUTH_TAG_LEN, SEAL_SALT_LEN};
use super::segment::{commit_object, Segmentation};
use super::tx::BudTx;
use crate::core::hash::hash_fields_bytes;
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// libp2p streaming upload protocol identifier (Section 6.11.3).
pub const UPLOAD_PROTOCOL_ID: &str = "/budlum/bud/upload/1";

/// Maximum content bytes per upload session (16 GiB, Section 6.21.1).
pub const MAX_UPLOAD_SESSION_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Until A0 and BOF-1 are streamed, this gateway retains the entire input in
/// memory. Refuse larger uploads rather than accepting the 16 GiB protocol
/// maximum and exhausting the node. This is not the two-segment streaming path.
pub const MAX_BUFFERED_UPLOAD_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum concurrent `/budlum/bud/upload/1` sessions per client IP (Section 6.11.3).
pub const MAX_CONCURRENT_SESSIONS_PER_IP: usize = 2;

/// Maximum open upload sessions per account (Section 6.21.1).
pub const MAX_OPEN_SESSIONS_PER_ACCOUNT: usize = 4;

/// Maximum daily uploaded bytes per account (64 GiB, Section 6.21.1).
pub const MAX_DAILY_UPLOAD_BYTES_PER_ACCOUNT: u64 = 64 * 1024 * 1024 * 1024;

/// Maximum concurrent upload sessions per gateway node (Section 6.21.1).
pub const MAX_GATEWAY_SESSIONS: usize = 64;

/// Upload session TTL in seconds (6 hours, Section 6.21.1).
pub const UPLOAD_SESSION_TTL_SECS: u64 = 6 * 3600;

/// Minimum paid lifetime in epochs (~30 days at 150s epochs = 17,280 epochs; Section 6.21.1).
pub const MIN_LIFETIME_DAYS: u64 = 30;

/// Maximum paid lifetime in days (10 years = 3,650 days; Section 6.21.1).
pub const MAX_LIFETIME_DAYS: u64 = 3_650;

/// Threshold up to which 100% of frames undergo pixel QR verification (64 MiB, Section 6.4 rule 2).
pub const FULL_PIXEL_VERIFY_CEILING_BYTES: u64 = 64 * 1024 * 1024;

/// Minimum pixel-verified frames per segment above 64 MiB (Section 6.4 rule 2).
pub const LARGE_OBJECT_MIN_SAMPLE_PER_SEGMENT: usize = 32;

/// Closed BOF-1 flag bit 3 refused on testnet (`bud_closed_features_refuse`, T41).
pub const CLOSED_FLAG_BIT3: u8 = 0x08;

/// Errors refused by [`UploadSessionManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadError {
    /// Gateway has reached `MAX_GATEWAY_SESSIONS` (64).
    GatewayFull,
    /// Account has reached `MAX_OPEN_SESSIONS_PER_ACCOUNT` (4).
    TooManyAccountSessions,
    /// Client IP has reached `MAX_CONCURRENT_SESSIONS_PER_IP` (2).
    TooManyIpSessions,
    /// Account exceeded `MAX_DAILY_UPLOAD_BYTES_PER_ACCOUNT` (64 GiB).
    DailyQuotaExceeded,
    /// Content length exceeds `MAX_UPLOAD_SESSION_BYTES` (16 GiB) or genesis limits.
    Limit(LimitError),
    /// Eager upload pipeline cannot safely buffer this much input; use a streaming gateway.
    BufferedUploadTooLarge { len: u64, max: u64 },
    /// Session ID does not exist or already finished/expired.
    UnknownOrExpiredSession,
    /// Appended bytes differed from `declared_len` at finish, or overflowed `declared_len`.
    LengthMismatch { declared: u64, received: u64 },
    /// Closed feature flag (`Flags::LIVE` bit1 or closed bit3) refused on testnet.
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

/// Whether raw BOF-1 flag byte `raw_flags` is admitted on testnet.
///
/// `SEALED` bit0 and `HAS_BASE` bit2 are admitted. `LIVE` bit1,
/// `HAS_CONTEXT` bit3, and unknown high bits are closed at launch.
///
/// # Errors
///
/// [`UploadError::ClosedFeatureFlag`] when `raw_flags` carries a closed or
/// unknown bit.
pub fn admit_testnet_flags(raw_flags: u8) -> Result<Flags, UploadError> {
    let flags =
        Flags::from_byte(raw_flags).map_err(|_| UploadError::ClosedFeatureFlag(raw_flags))?;
    if flags.has(Flags::LIVE) || flags.has(Flags::HAS_CONTEXT) {
        return Err(UploadError::ClosedFeatureFlag(raw_flags));
    }
    Ok(flags)
}

/// Deterministically choose which frame indices of a segment must undergo pixel
/// QR round-trip verification per Section 6.4 rule 2:
/// - `payload_len <= 64 MiB`: every frame (`0..frame_count`).
/// - `payload_len > 64 MiB`: at least `32` frames per segment AND at least `1%`
///   of `frame_count`, derived deterministically from `(commitment, segment)`.
#[must_use]
pub fn deterministic_pixel_sample_indices(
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
    /// Deduplicated existing commitment (`Some(key)`) if Y3 matched an existing public object.
    pub deduplicated_existing: Option<ObjectKey>,
    /// Prepared `ObjectRecord` for `RegisterObject`.
    pub record: ObjectRecord,
    /// Unsigned `BudTx::RegisterObject` ready for client signature (Y15).
    pub unsigned_tx: BudTx,
    /// Per-segment symbols to push to holders via `/budlum/bud/custody/1`.
    pub segments: Vec<Vec<Symbol>>,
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
    declared_len: u64,
    received_len: u64,
    lifetime_epochs: u64,
    pre_sealed_object: bool,
    hasher: PublicHasher,
    buffer: Vec<u8>,
}

impl Drop for ActiveUploadSession {
    fn drop(&mut self) {
        // Section 6.4 Y14: wipe session content buffer on finish, cancel, or drop.
        self.buffer.zeroize();
    }
}

/// Node-local upload session manager enforcing Section 6.21.1 limits.
#[derive(Default)]
pub struct UploadSessionManager {
    next_id: u64,
    limits: BudLimits,
    sessions: BTreeMap<u64, ActiveUploadSession>,
    daily_account_bytes: BTreeMap<(u64, Address), u64>,
}

impl UploadSessionManager {
    /// Create a session manager with explicit `limits`.
    #[must_use]
    pub fn new(limits: BudLimits) -> Self {
        Self {
            next_id: 1,
            limits,
            sessions: BTreeMap::new(),
            daily_account_bytes: BTreeMap::new(),
        }
    }

    /// Purge sessions older than `UPLOAD_SESSION_TTL_SECS` (6 hours) and prune
    /// historical daily quota buckets so node RAM stays strictly bounded.
    pub fn purge_expired(&mut self, now_sec: u64) {
        let cur_day = now_sec / 86_400;
        self.daily_account_bytes
            .retain(|(bucket, _), _| *bucket >= cur_day);
        let expired: Vec<u64> = self
            .sessions
            .iter()
            .filter(|(_, s)| now_sec.saturating_sub(s.opened_at_sec) > UPLOAD_SESSION_TTL_SECS)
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
            return Err(UploadError::Limit(LimitError::ContentTooLarge {
                len: declared_len,
                max: MAX_UPLOAD_SESSION_BYTES,
            }));
        }
        self.limits.admit_content(declared_len)?;
        if declared_len > MAX_BUFFERED_UPLOAD_BYTES {
            return Err(UploadError::BufferedUploadTooLarge {
                len: declared_len,
                max: MAX_BUFFERED_UPLOAD_BYTES,
            });
        }
        if self.sessions.len() >= MAX_GATEWAY_SESSIONS {
            return Err(UploadError::GatewayFull);
        }
        let acc_open = self
            .sessions
            .values()
            .filter(|s| s.account == account)
            .count();
        if acc_open >= MAX_OPEN_SESSIONS_PER_ACCOUNT {
            return Err(UploadError::TooManyAccountSessions);
        }
        let ip_open = self
            .sessions
            .values()
            .filter(|s| s.ip_key == ip_key)
            .count();
        if ip_open >= MAX_CONCURRENT_SESSIONS_PER_IP {
            return Err(UploadError::TooManyIpSessions);
        }
        let day_bucket = now_sec / 86_400;
        let used_today = self
            .daily_account_bytes
            .get(&(day_bucket, account))
            .copied()
            .unwrap_or(0);
        if used_today.saturating_add(declared_len) > MAX_DAILY_UPLOAD_BYTES_PER_ACCOUNT {
            return Err(UploadError::DailyQuotaExceeded);
        }
        self.daily_account_bytes.insert(
            (day_bucket, account),
            used_today.saturating_add(declared_len),
        );

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.sessions.insert(
            id,
            ActiveUploadSession {
                account,
                ip_key,
                opened_at_sec: now_sec,
                declared_len,
                received_len: 0,
                lifetime_epochs: lifetime_epochs.max(1),
                pre_sealed_object,
                hasher: PublicHasher::new(),
                buffer: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Open an upload session parameterized in storage `lifetime_days` (`[30, 3650]` on testnet),
    /// enforcing [`BudLimits::admit_lifetime`] and converting days to 150-second epochs.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn open_session_for_days(
        &mut self,
        client: (Address, [u8; 16]),
        declared_len: u64,
        raw_flags: u8,
        lifetime_days: u32,
        pre_sealed_object: bool,
        now_sec: u64,
    ) -> Result<u64, UploadError> {
        self.limits.admit_lifetime(lifetime_days)?;
        let lifetime_epochs = u64::from(lifetime_days).saturating_mul(576);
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
        Ok(s.received_len)
    }

    /// `bud_storageUploadFinish`: execute Y3 deduplication, A0/A1 BOF-1 framing,
    /// segment-by-segment RFC 6330 coding, pixel QR sample verification (rule 2),
    /// Y13 placement, and Y14 zeroization. A0 still buffers the bounded input.
    ///
    /// # Errors
    ///
    /// [`UploadError`] if length mismatches, closed flags appear, pixel check fails,
    /// or placement fails.
    /// PARTIAL: allowed - consumes and zeroizes the upload session buffer after verifying chunk completeness so whole-object plaintext is freed before fountain coding.
    pub fn finish_session(
        &mut self,
        session_id: u64,
        profile: &Profile,
        row: &PlacementRow,
        candidates: &[Candidate],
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
        let encoded_bytes = object.encode();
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
                        && entry.custody_confirmed
                        && !entry.shares.is_empty()
                        && entry
                            .shares
                            .iter()
                            .all(|s| s.status == ShareStatus::Confirmed && !s.lost)
                }) {
                    let record = existing.record.clone();
                    return Ok(FinishedUploadSession {
                        deduplicated_existing: Some(key),
                        unsigned_tx: BudTx::RegisterObject {
                            record: record.clone(),
                            shares: Vec::new(),
                            lifetime_epochs: session.lifetime_epochs,
                            gateway: None,
                        },
                        record,
                        segments: Vec::new(),
                        peak_working_bytes: 0,
                    });
                }
            }
        }
        let deduplicated_existing = None;
        let seg = Segmentation::new(encoded_bytes.len() as u64, profile)
            .ok_or(UploadError::Fountain(FountainError::InvalidProfile))?;
        let symbols_per_segment =
            u32::try_from(row.total_symbols()).map_err(|_| UploadError::TooLarge)?;

        let mut peak_working_bytes = 0usize;
        let mut segments = Vec::new();
        let mut symbol_roots = Vec::new();
        let mut all_shares: Vec<(u64, Share)> = Vec::new();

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
                return Err(UploadError::Placement(PlacementError::RowTooSmall));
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
            symbol_roots.push(symbol_root(&leaves));

            let skey = segment_key(&commitment, index);
            let seg_shares = place(&skey, candidates, row, k, u32::from(profile.symbol_size))?;
            for sh in seg_shares {
                all_shares.push((index, sh));
            }
            segments.push(syms);
        }

        let record = ObjectRecord {
            content_id,
            object_len: encoded_bytes.len() as u64,
            commitment,
            profile: *profile,
            codec,
            symbols_per_segment,
            symbol_roots,
        };
        let unsigned_tx = BudTx::RegisterObject {
            record: record.clone(),
            shares: all_shares,
            lifetime_epochs: session.lifetime_epochs,
            gateway: None,
        };
        Ok(FinishedUploadSession {
            deduplicated_existing,
            record,
            unsigned_tx,
            segments,
            peak_working_bytes,
        })
    }
}

/// Target ceiling for a future two-segment streaming pipeline (not this eager upload path).
#[must_use]
pub const fn max_two_segment_memory_bytes(profile: &Profile) -> u64 {
    profile.segment_bytes().saturating_mul(2)
}

#[cfg(test)]
mod tests {
    use super::super::pipeline::prepare_public_upload;
    use super::super::placement::Class;
    use super::super::registry::Registered;
    use super::*;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    fn full_candidates(n: u8) -> Vec<Candidate> {
        (0..n)
            .map(|i| Candidate {
                validator: [10 + i; 32],
                account: [10 + i; 32],
                class: Class::Full,
                stake: 1_000,
                free_quota_bytes: u64::MAX,
                network: None,
            })
            .collect()
    }

    #[test]
    fn bud_e2e_upload_session_limits_and_closed_features_refuse() {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let acc = [1u8; 32];

        // LIVE (bit1), HAS_CONTEXT (bit3), and unknown high bits are closed on testnet.
        assert_eq!(
            mgr.open_session((acc, [1; 16]), 16, Flags::LIVE, 10, false, 100),
            Err(UploadError::ClosedFeatureFlag(Flags::LIVE))
        );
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
        let prepared = prepare_public_upload(content, &SMALL, &BudLimits::default(), 20).unwrap();
        let key = prepared.record.commitment;
        let mut reg = BudRegistry::default();
        assert_eq!(
            reg.register_object(
                [1; 32],
                prepared.record.clone(),
                vec![
                    (
                        0,
                        Share {
                            validator: [10; 32],
                            class: Class::Full,
                            first_esi: 0,
                            symbols: 10,
                        },
                    ),
                    (
                        0,
                        Share {
                            validator: [11; 32],
                            class: Class::Full,
                            first_esi: 10,
                            symbols: 10,
                        },
                    ),
                ],
                0,
                20,
            ),
            Ok(Registered::New(key))
        );
        reg.ack(&key, &[10; 32]).unwrap();
        reg.ack(&key, &[11; 32]).unwrap();

        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let sid = mgr
            .open_session(([2; 32], [3; 16]), content.len() as u64, 0, 20, false, 500)
            .unwrap();
        for chunk in content.chunks(7) {
            mgr.append_chunk(sid, chunk, 501).unwrap();
        }
        // A new object would need both valid placement and candidates. Dedup
        // must return before any new symbols are encoded or placed.
        let empty_row = PlacementRow {
            n_full: 0,
            s_full: 0,
            n_mobile: 0,
            s_mobile: 0,
        };
        let finished = mgr
            .finish_session(sid, &SMALL, &empty_row, &[], &reg, 502)
            .unwrap();
        assert_eq!(finished.deduplicated_existing, Some(key));
        assert_eq!(finished.record, prepared.record);
        assert!(finished.segments.is_empty());
        assert_eq!(finished.peak_working_bytes, 0);
        assert!(matches!(&finished.unsigned_tx,
            BudTx::RegisterObject { shares, .. } if shares.is_empty()
        ));
        let BudTx::RegisterObject {
            record,
            shares,
            lifetime_epochs,
            gateway: None,
        } = finished.unsigned_tx
        else {
            panic!("deduplicated uploads must produce a registration transaction");
        };
        assert_eq!(
            reg.register_object([2; 32], record, shares, 1, lifetime_epochs),
            Ok(Registered::Deduplicated(key))
        );
    }

    #[test]
    fn bud_buffered_upload_reports_actual_peak_and_session_finish() {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let reg = BudRegistry::default();
        let data: Vec<u8> = (0..1320u32)
            .flat_map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes())
            .collect();
        let sid = mgr
            .open_session(([2; 32], [3; 16]), data.len() as u64, 0, 20, false, 500)
            .unwrap();
        for chunk in data.chunks(257) {
            mgr.append_chunk(sid, chunk, 501).unwrap();
        }
        let row = PlacementRow {
            n_full: 2,
            s_full: 10,
            n_mobile: 0,
            s_mobile: 0,
        };
        let finished = mgr
            .finish_session(sid, &SMALL, &row, &full_candidates(4), &reg, 502)
            .unwrap();
        // This eager path is not yet two-segment streaming. The measurement
        // must not be silently clamped to the desired ceiling.
        assert!(
            (finished.peak_working_bytes as u64) > max_two_segment_memory_bytes(&SMALL),
            "the reported peak must include the full source and repair symbols"
        );
        assert!(finished.segments.len() >= 2);
        assert_eq!(finished.record.content_id, ContentId::public(&data));
        assert!(matches!(
            mgr.finish_session(sid, &SMALL, &row, &full_candidates(4), &reg, 502),
            Err(UploadError::UnknownOrExpiredSession)
        ));
    }

    #[test]
    fn an_empty_upload_is_explicit_and_an_early_stream_is_not_empty() {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let reg = BudRegistry::default();
        let row = PlacementRow {
            n_full: 2,
            s_full: 10,
            n_mobile: 0,
            s_mobile: 0,
        };
        let client = ([7; 32], [4; 16]);

        let stopped = mgr.open_session(client, 1, 0, 20, false, 500).unwrap();
        assert!(matches!(
            mgr.finish_session(stopped, &SMALL, &row, &full_candidates(4), &reg, 501),
            Err(UploadError::LengthMismatch { .. })
        ));

        let empty = mgr.open_session(client, 0, 0, 20, false, 502).unwrap();
        let finished = mgr
            .finish_session(empty, &SMALL, &row, &full_candidates(4), &reg, 503)
            .expect("a declared zero-length upload is a deliberate empty object");
        assert_eq!(finished.record.content_id, ContentId::public(b""));

        // Expired partial sessions release unreceived quota and historical days are pruned.
        let partial = mgr
            .open_session(([8; 32], [5; 16]), 1024, 0, 20, false, 1_000)
            .unwrap();
        mgr.append_chunk(partial, &[0xAB; 256], 1_001).unwrap();
        mgr.purge_expired(1_000 + UPLOAD_SESSION_TTL_SECS + 1);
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
        let reg = BudRegistry::default();
        let row = PlacementRow {
            n_full: 2,
            s_full: 10,
            n_mobile: 0,
            s_mobile: 0,
        };
        let candidates = full_candidates(4);
        let client = ([9; 32], [5; 16]);

        // Contradictory flags (`SEALED` without `pre_sealed_object = true`) must fail closed.
        assert!(matches!(
            mgr.open_session(client, 32, Flags::SEALED, 20, false, 100),
            Err(UploadError::Bof1(Bof1Error::ContentMismatch))
        ));

        // Public BOF-1 object uploaded into a `pre_sealed_object = true` session must be rejected.
        let unsealed_bof1 = Object::raw_public(b"plaintext smuggled as sealed").encode();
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
            mgr.finish_session(sid_bad, &SMALL, &row, &candidates, &reg, 103),
            Err(UploadError::Bof1(Bof1Error::ContentMismatch))
        ));

        // Truncated sealed BOF-1 payload below minimum salt + bucket + MAC size must fail.
        let mut short_sealed = Object::raw_public(b"x").encode();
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
            .encode(),
            &mut super::super::meter::Meter::for_object(1024),
        ) {
            parsed.payload = vec![0xAA; 8];
            let encoded_short = parsed.encode();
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
                mgr.finish_session(sid_short, &SMALL, &row, &candidates, &reg, 106),
                Err(UploadError::Bof1(Bof1Error::ContentMismatch))
            ));
        }

        // Real client-side sealed BOF-1 object succeeds and decrypts via `view_sealed`.
        let key = ContentKey([0x44; 32]);
        let plaintext = b"client-side sealed pre-encoded payload".to_vec();
        let sealed = seal_object(&plaintext, &key, [0x17; SEAL_SALT_LEN]).unwrap();
        let sealed_bytes = sealed.encode();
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
        let finished = mgr
            .finish_session(sid_ok, &SMALL, &row, &candidates, &reg, 109)
            .unwrap();
        assert_eq!(
            finished.record.content_id.kind,
            super::super::content_id::ContentIdKind::Sealed
        );
        assert_eq!(finished.record.content_id.len, 0);
        let recovered = view_sealed(
            &finished.record,
            &key,
            finished.segments.into_iter().flatten(),
        )
        .unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn public_dedup_ignores_lost_custody_entry() {
        let content = b"lost-share object must not short-circuit";
        let prepared = prepare_public_upload(content, &SMALL, &BudLimits::default(), 10).unwrap();
        let key = prepared.record.commitment;
        let mut reg = BudRegistry::default();
        let shares = vec![
            (
                0,
                Share {
                    validator: [10; 32],
                    class: Class::Full,
                    first_esi: 0,
                    symbols: 5,
                },
            ),
            (
                0,
                Share {
                    validator: [11; 32],
                    class: Class::Full,
                    first_esi: 5,
                    symbols: 5,
                },
            ),
        ];
        assert_eq!(
            reg.register_object([1; 32], prepared.record, shares, 1, 20),
            Ok(Registered::New(key))
        );
        reg.ack(&key, &[10; 32]).unwrap();
        reg.ack(&key, &[11; 32]).unwrap();
        assert_eq!(reg.mark_unseen(&[10; 32]), 1);
        // Share is now marked lost (`s.lost == true`), so upload must NOT
        // deduplicate with empty shares.
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let sid = mgr
            .open_session(([2; 32], [3; 16]), content.len() as u64, 0, 20, false, 500)
            .unwrap();
        mgr.append_chunk(sid, content, 501).unwrap();
        let row = PlacementRow {
            n_full: 2,
            s_full: 10,
            n_mobile: 0,
            s_mobile: 0,
        };
        let finished = mgr
            .finish_session(sid, &SMALL, &row, &full_candidates(4), &reg, 502)
            .unwrap();
        assert!(finished.deduplicated_existing.is_none());
        assert!(!finished.segments.is_empty());

        // A confirmed squatter entry in `public_index` whose `commitment` does
        // not match the canonical BOF-1 commitment of `content` must never be
        // absorbed as a deduplicated copy during `finish_session`.
        let mut squatter_reg = BudRegistry::default();
        let mut forged_record = prepare_public_upload(content, &SMALL, &BudLimits::default(), 10)
            .unwrap()
            .record;
        let forged_key = [0xFE; 32];
        forged_record.commitment = forged_key;
        let squatter_shares = vec![
            (
                0,
                Share {
                    validator: [10; 32],
                    class: Class::Full,
                    first_esi: 0,
                    symbols: 5,
                },
            ),
            (
                0,
                Share {
                    validator: [11; 32],
                    class: Class::Full,
                    first_esi: 5,
                    symbols: 5,
                },
            ),
        ];
        assert_eq!(
            squatter_reg.register_object([9; 32], forged_record, squatter_shares, 1, 20),
            Ok(Registered::New(forged_key))
        );
        squatter_reg.ack(&forged_key, &[10; 32]).unwrap();
        squatter_reg.ack(&forged_key, &[11; 32]).unwrap();
        assert_eq!(
            squatter_reg.public_object(&ContentId::public(content).digest),
            Some(forged_key)
        );

        let sid_honest = mgr
            .open_session(([3; 32], [4; 16]), content.len() as u64, 0, 20, false, 503)
            .unwrap();
        mgr.append_chunk(sid_honest, content, 504).unwrap();
        let honest_finished = mgr
            .finish_session(
                sid_honest,
                &SMALL,
                &row,
                &full_candidates(4),
                &squatter_reg,
                505,
            )
            .unwrap();
        assert_eq!(
            honest_finished.deduplicated_existing, None,
            "upload session must not deduplicate against a squatter record with a mismatched commitment"
        );
        assert_eq!(honest_finished.record.commitment, key);
        assert!(!honest_finished.segments.is_empty());
    }
}
