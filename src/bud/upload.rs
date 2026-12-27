//! B.U.D. upload sessions (`bud_storageUploadOpen`, `bud_storageUploadAppend`,
//! `bud_storageUploadFinish`), `/budlum/bud/upload/1` limits, frame-check
//! sampling rule, and a fail-closed bound on the still-eager upload path (Sections 6.4 & 6.21.1).
//! `src/bud/rpc.rs` and `src/bud/delivery.rs` run sessions through it.

use super::bof1::{Bof1Error, Flags, Object, CODEC_RAW};
use super::content_id::{ContentId, PublicHasher};
use super::custody::segments_root;
use super::fountain::{FountainError, SegmentEncoder, Symbol};
use super::frame::BudFrame;
use super::gateway_spool::{GatewaySettings, SpoolDone, SpoolFile, SpoolJob, StoredObject};
use super::limits::{BudLimits, LimitError, Profile};
use super::pipeline::{code_committed, ObjectRecord, PipelineError, SpacePlan};
use super::placement::{Durability, PlacementError};
use super::qr::BudQrError;
use super::registry::{Address, BudRegistry, ObjectKey};
use super::seal::{MIN_SEALED_BUCKET_BYTES, SEAL_AUTH_TAG_LEN, SEAL_SALT_LEN};
use super::segment::{commit_object, Segmentation};
use super::tx::BudTx;
use crate::core::hash::hash_fields_bytes;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

/// What a session may upload without a ticket. Such content is held in
/// memory; anything longer goes to the spool
/// ([`super::gateway_spool`]) and is paid for by an upload ticket, so a
/// gateway never works for nothing. A gateway without a spool directory
/// takes nothing longer.
pub const MAX_BUFFERED_UPLOAD_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum concurrent `/budlum/bud/upload/1` sessions per client IP.
const MAX_CONCURRENT_SESSIONS_PER_IP: usize = 2;

/// The part of a gateway's sessions one client site may hold: a quarter. An
/// IPv6 site is a `/48` and holds 65,536 client buckets, more than enough to
/// take every session at [`MAX_CONCURRENT_SESSIONS_PER_IP`] each.
const SITE_SESSION_SHARE: usize = 4;

/// A session that received no chunk for this long is over. Opening one costs
/// a single call, and one no ticket pays for holds at most
/// [`MAX_BUFFERED_UPLOAD_BYTES`]: held for the whole session lifetime, a few
/// empty sessions closed the gateway to everybody for hours. A paid session
/// keeps the chain's own bound.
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

/// Threshold up to which 100% of frames have their wire bytes read back (64 MiB).
const FULL_FRAME_CHECK_CEILING_BYTES: u64 = 64 * 1024 * 1024;

/// Fewest checked frames per segment above 64 MiB.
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
    /// The gateway has as many open sessions as its operator allows.
    GatewayFull,
    /// The account has as many open sessions as the operator allows.
    TooManyAccountSessions,
    /// Client IP has reached `MAX_CONCURRENT_SESSIONS_PER_IP` (2), or its
    /// IPv6 site a quarter of the gateway's sessions.
    TooManyIpSessions,
    /// The account used up what the operator allows it in a day.
    DailyQuotaExceeded,
    /// Content above the free allowance needs an upload ticket.
    TicketNeeded {
        /// The most bytes taken without one.
        free: u64,
    },
    /// A chunk starts after the last byte the session holds.
    Gap {
        /// The bytes it holds.
        received: u64,
    },
    /// The spool did not take the bytes.
    Disk(String),
    /// The session's content is complete: nothing more is taken.
    Finished,
    /// The lifetime is shorter than the chain's floor: an object must live
    /// long enough to be placed and acknowledged.
    LifetimeTooShort {
        /// The shortest lifetime the chain admits, in epochs.
        min_epochs: u64,
    },
    /// The delivery queue holds as much as it may: no new session opens
    /// until queued shares reach their holders.
    DeliveryQueueFull,
    /// The content is longer than the gateway or the chain takes.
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
    /// The wire bytes of a frame did not read back as `(segment, esi)`.
    FrameCheckFailed { segment: u64, esi: u32 },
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

impl From<PipelineError> for UploadError {
    fn from(e: PipelineError) -> Self {
        match e {
            PipelineError::TooFewSymbols { want, k } => {
                Self::Placement(PlacementError::SpaceTooSmall {
                    needed: u64::from(k.saturating_add(2)),
                    space: want,
                })
            }
            PipelineError::TooManySymbols { .. } => Self::TooLarge,
            PipelineError::Fountain(e) => Self::Fountain(e),
            _ => Self::Fountain(FountainError::InvalidProfile),
        }
    }
}

impl From<PlacementError> for UploadError {
    fn from(e: PlacementError) -> Self {
        Self::Placement(e)
    }
}

impl From<BudQrError> for UploadError {
    fn from(_: BudQrError) -> Self {
        Self::FrameCheckFailed { segment: 0, esi: 0 }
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

/// Deterministically choose which frame indices of a segment must have
/// their wire bytes read back:
/// - `payload_len <= 64 MiB`: every frame (`0..frame_count`).
/// - `payload_len > 64 MiB`: at least `32` frames per segment AND at least `1%`
///   of `frame_count`, derived deterministically from `(commitment, segment)`.
#[must_use]
fn frame_sample_indices(
    payload_len: u64,
    commitment: &ObjectKey,
    segment: u64,
    frame_count: usize,
) -> Vec<usize> {
    if frame_count == 0 {
        return Vec::new();
    }
    if payload_len <= FULL_FRAME_CHECK_CEILING_BYTES {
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

fn check_frame_samples<F>(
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
    for idx in frame_sample_indices(payload_len, commitment, segment, symbols.len()) {
        let sym = symbols.get(idx).ok_or(UploadError::TooLarge)?.clone();
        let frame = BudFrame::from_symbol(sym, segment_len, source_symbols)
            .map_err(|_| UploadError::TooLarge)?;
        let back = round_trip(&frame).map_err(|_| UploadError::FrameCheckFailed {
            segment: frame.segment,
            esi: frame.esi,
        })?;
        if back != frame {
            return Err(UploadError::FrameCheckFailed {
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
    /// Per-segment symbols to push to holders via `/budlum/bud/custody/2`.
    pub segments: Vec<Vec<Symbol>>,
    /// The root of every segment, in segment order. Holders receive theirs
    /// with their share, and readers prove it against the record's
    /// `segments_root`; the chain keeps only that one root.
    pub segment_roots: Vec<[u8; 32]>,
    /// Largest segment slice plus materialized symbols (excludes input and A0 buffers).
    /// This is not a measurement of total process memory.
    pub peak_working_bytes: usize,
}

impl FinishedUploadSession {
    /// A coded volume, for the delivery queue: the desk registers it itself.
    #[must_use]
    pub(crate) fn volume(upload: super::pipeline::PreparedUpload, account: Address) -> Self {
        Self {
            account,
            deduplicated_existing: None,
            unsigned_tx: BudTx::RegisterObject {
                record: upload.record.clone(),
                lifetime_epochs: 0,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
            record: upload.record,
            segments: upload.segments,
            segment_roots: upload.segment_roots,
            peak_working_bytes: 0,
        }
    }
}

fn zeroize_and_release(buffer: &mut Vec<u8>) {
    let mut owned = std::mem::take(buffer);
    owned.zeroize();
}

/// Where a session keeps what it received.
enum Kept {
    Memory(Vec<u8>),
    Disk(SpoolFile),
}

/// How far a spooled session is.
enum Phase {
    /// It takes bytes.
    Open,
    /// It is complete and waits for the coder.
    Waiting,
    /// It is being coded.
    Coding,
    /// Its objects are ready to register.
    Coded(Vec<SessionObject>),
    /// It could not be coded.
    Failed(String),
}

impl Phase {
    const fn name(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Waiting | Self::Coding => "coding",
            Self::Coded(_) => "coded",
            Self::Failed(_) => "failed",
        }
    }
}

/// One object of a coded session, for its uploader to register.
#[derive(Debug, Clone)]
struct SessionObject {
    /// The record.
    pub record: ObjectRecord,
    /// 0 for a part or a whole content, else the map's level.
    pub level: u8,
    /// Its place among those of its level.
    pub index: u64,
    /// The content bytes it rebuilds: offset and length.
    pub content: (u64, u64),
    /// For a map: what it copies.
    pub bases: Vec<ObjectKey>,
    /// For a map: the bases that are the uploader's own, as places.
    pub parts: Vec<u16>,
    /// The chain holds it already: nothing to register.
    pub existing: bool,
}

struct ActiveUploadSession {
    account: Address,
    ip_key: [u8; 16],
    opened_at_sec: u64,
    touched_at_sec: u64,
    declared_len: u64,
    received_len: u64,
    lifetime_epochs: u64,
    class: Durability,
    pre_sealed_object: bool,
    hasher: PublicHasher,
    kept: Kept,
    phase: Phase,
    ticket: Option<[u8; 32]>,
}

impl Drop for ActiveUploadSession {
    fn drop(&mut self) {
        // Wipe session content buffer on finish, cancel, or drop.
        if let Kept::Memory(buffer) = &mut self.kept {
            buffer.zeroize();
        }
    }
}

/// Node-local upload session manager enforcing upload limits.
#[derive(Default)]
pub struct UploadSessionManager {
    limits: BudLimits,
    settings: GatewaySettings,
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
            settings: GatewaySettings::DEFAULT,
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

    /// Follow the operator's settings.
    pub fn set_settings(&mut self, settings: GatewaySettings) {
        self.settings = settings;
    }

    /// The operator's settings.
    #[must_use]
    pub const fn settings(&self) -> &GatewaySettings {
        &self.settings
    }

    /// The most bytes a session of this gateway takes.
    #[must_use]
    pub const fn max_session_bytes(&self) -> u64 {
        if self.settings.spool_dir.is_some() {
            self.settings.spool_max_bytes
        } else {
            MAX_BUFFERED_UPLOAD_BYTES
        }
    }

    /// Bytes spooled sessions hold or may still send.
    #[must_use]
    pub fn reserved_bytes(&self) -> u64 {
        self.sessions
            .values()
            .filter(|s| {
                matches!(s.kept, Kept::Disk(_))
                    && !matches!(s.phase, Phase::Coded(_) | Phase::Failed(_))
            })
            .map(|s| s.declared_len)
            .fold(0, u64::saturating_add)
    }

    /// The spooled files sessions still need.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.sessions
            .values()
            .filter_map(|s| match (&s.kept, &s.phase) {
                (_, Phase::Coded(_) | Phase::Failed(_)) | (Kept::Memory(_), _) => None,
                (Kept::Disk(file), _) => Some(file.name.as_str()),
            })
    }

    /// The tickets open sessions run on.
    pub fn tickets(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.sessions.values().filter_map(|s| s.ticket)
    }

    /// The ticket of session `sid`, and how many bytes of a chunk of `len`
    /// at `offset` it does not hold yet.
    ///
    /// # Errors
    ///
    /// As [`Self::append_at`], without the write.
    pub fn fresh(
        &self,
        sid: u64,
        offset: Option<u64>,
        len: u64,
    ) -> Result<(Option<[u8; 32]>, u64), UploadError> {
        let s = self
            .sessions
            .get(&sid)
            .ok_or(UploadError::UnknownOrExpiredSession)?;
        let start = offset.unwrap_or(s.received_len);
        if start > s.received_len {
            return Err(UploadError::Gap {
                received: s.received_len,
            });
        }
        let end = start.checked_add(len).ok_or(UploadError::TooLarge)?;
        if end > s.declared_len {
            return Err(UploadError::LengthMismatch {
                declared: s.declared_len,
                received: end,
            });
        }
        let fresh = end.saturating_sub(s.received_len);
        if fresh > 0 && !matches!(s.phase, Phase::Open) {
            return Err(UploadError::Finished);
        }
        Ok((s.ticket, fresh))
    }

    /// `bud_storageUploadStatus` of session `sid`: what it holds, and once
    /// it is coded, what to register.
    #[must_use]
    pub fn status(&self, sid: u64) -> Option<serde_json::Value> {
        let s = self.sessions.get(&sid)?;
        let objects: &[SessionObject] = match &s.phase {
            Phase::Coded(objects) => objects,
            _ => &[],
        };
        let reason = match &s.phase {
            Phase::Failed(why) => Some(why),
            _ => None,
        };
        let listed: Vec<serde_json::Value> = objects
            .iter()
            .map(|o| {
                serde_json::json!({
                    "object_commitment": hex::encode(o.record.commitment),
                    "content_digest": hex::encode(o.record.content_id.digest),
                    "object_len": o.record.object_len,
                    "record": &o.record,
                    "level": o.level,
                    "index": o.index,
                    "content_offset": o.content.0,
                    "content_len": o.content.1,
                    "bases": o.bases.iter().map(hex::encode).collect::<Vec<_>>(),
                    "parts": o.parts,
                    "registered": o.existing,
                })
            })
            .collect();
        Some(serde_json::json!({
            "session_id": sid,
            "declared_len": s.declared_len,
            "received_len": s.received_len,
            "status": s.phase.name(),
            "reason": reason,
            "objects": listed,
        }))
    }

    /// Whether session `sid` is spooled: its finish codes in the background.
    #[must_use]
    pub fn is_spooled(&self, sid: u64) -> bool {
        self.sessions
            .get(&sid)
            .is_some_and(|s| matches!(s.kept, Kept::Disk(_)))
    }

    /// `bud_storageUploadFinish` of a spooled session: it waits for the
    /// coder. Asking again changes nothing.
    ///
    /// # Errors
    ///
    /// [`UploadError::UnknownOrExpiredSession`], or
    /// [`UploadError::LengthMismatch`] while bytes are missing.
    pub fn close_spooled(&mut self, sid: u64, now_sec: u64) -> Result<(), UploadError> {
        let s = self
            .sessions
            .get_mut(&sid)
            .ok_or(UploadError::UnknownOrExpiredSession)?;
        if s.received_len != s.declared_len {
            return Err(UploadError::LengthMismatch {
                declared: s.declared_len,
                received: s.received_len,
            });
        }
        s.touched_at_sec = now_sec;
        if matches!(s.phase, Phase::Open) {
            s.phase = Phase::Waiting;
        }
        Ok(())
    }

    /// The next complete session to code.
    pub fn next_job(&mut self, params: &super::params::BudParams, epoch: u64) -> Option<SpoolJob> {
        let dir = self.settings.spool_dir.clone()?;
        let (sid, s) = self
            .sessions
            .iter_mut()
            .find(|(_, s)| matches!(s.phase, Phase::Waiting))?;
        let Kept::Disk(file) = &s.kept else {
            return None;
        };
        match SpacePlan::of(&Profile::P0, params, epoch, s.class) {
            Ok(plan) => {
                s.phase = Phase::Coding;
                Some(SpoolJob {
                    session: *sid,
                    dir,
                    file: file.name.clone(),
                    len: s.declared_len,
                    sealed: s.pre_sealed_object,
                    content_id: s.hasher.clone().finish(),
                    plan,
                    limits: params.limits,
                })
            }
            Err(e) => {
                s.phase = Phase::Failed(format!("{e:?}"));
                None
            }
        }
    }

    /// Take back what the coder made of a session. Returns the objects to
    /// deliver with the session's ticket; those the chain already holds are
    /// not among them.
    pub fn coded(
        &mut self,
        done: SpoolDone,
        registry: &BudRegistry,
        now_sec: u64,
    ) -> (Vec<StoredObject>, Address, Option<[u8; 32]>) {
        let Some(s) = self.sessions.get_mut(&done.session) else {
            return (Vec::new(), [0; 32], None);
        };
        s.touched_at_sec = now_sec;
        let objects = match done.result {
            Ok(objects) => objects,
            Err(why) => {
                s.phase = Phase::Failed(why);
                return (Vec::new(), s.account, None);
            }
        };
        let mut foreign: BTreeSet<ObjectKey> = BTreeSet::new();
        let mut deliver = Vec::new();
        let mut listed = Vec::new();
        for object in objects {
            let record = object.stored.record.clone();
            let live = registry
                .object(&record.commitment)
                .filter(|e| e.record == record && e.custody_stands());
            if live.is_some_and(|e| e.owner != s.account) {
                foreign.insert(record.commitment);
            }
            let existing = live.is_some();
            // A map's parts are the uploader's own objects only.
            let parts = object
                .parts
                .iter()
                .filter(|place| {
                    object
                        .bases
                        .get(usize::from(**place))
                        .is_some_and(|b| !foreign.contains(b))
                })
                .copied()
                .collect();
            if !existing {
                deliver.push(object.stored);
            }
            listed.push(SessionObject {
                record,
                level: object.level,
                index: object.index,
                content: object.content,
                bases: object.bases,
                parts,
                existing,
            });
        }
        s.phase = Phase::Coded(listed);
        (deliver, s.account, s.ticket)
    }

    /// The durability class session `sid` stores its object under; the
    /// strongest unless the uploader says otherwise.
    ///
    /// # Errors
    ///
    /// [`UploadError::UnknownOrExpiredSession`].
    pub fn set_class(&mut self, sid: u64, class: Durability) -> Result<(), UploadError> {
        self.sessions
            .get_mut(&sid)
            .map(|s| s.class = class)
            .ok_or(UploadError::UnknownOrExpiredSession)
    }

    /// The limits the manager enforces.
    #[must_use]
    pub const fn limits(&self) -> &BudLimits {
        &self.limits
    }

    /// Purge the sessions nobody pays for that are older than the chain's
    /// `upload_session_secs` or idle for `IDLE_SESSION_SECS`, and the paid or
    /// finished ones idle for `upload_session_secs`, and prune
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
                let idle = now_sec.saturating_sub(s.touched_at_sec);
                match s.phase {
                    Phase::Waiting | Phase::Coding => false,
                    Phase::Open if s.ticket.is_none() => {
                        idle > IDLE_SESSION_SECS || now_sec.saturating_sub(s.opened_at_sec) > ttl
                    }
                    _ => idle > ttl,
                }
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
    ///
    /// Convenience: the tests of `src/bud/delivery.rs` open a session with
    /// it; a gateway opens one for days.
    pub fn open_session(
        &mut self,
        client: (Address, [u8; 16]),
        declared_len: u64,
        raw_flags: u8,
        lifetime_epochs: u64,
        pre_sealed_object: bool,
        now_sec: u64,
    ) -> Result<u64, UploadError> {
        self.open_with_ticket(
            client,
            declared_len,
            raw_flags,
            lifetime_epochs,
            pre_sealed_object,
            (now_sec, None),
        )
    }

    /// [`Self::open_session`] on an upload ticket, whose terms the caller
    /// checked. Content above the free allowance needs one.
    ///
    /// # Errors
    ///
    /// As [`Self::open_session`], and [`UploadError::TicketNeeded`].
    pub fn open_with_ticket(
        &mut self,
        client: (Address, [u8; 16]),
        declared_len: u64,
        raw_flags: u8,
        lifetime_epochs: u64,
        pre_sealed_object: bool,
        (now_sec, ticket): (u64, Option<[u8; 32]>),
    ) -> Result<u64, UploadError> {
        let (account, ip_key) = client;
        self.purge_expired(now_sec);
        let flags = admit_testnet_flags(raw_flags)?;
        if !pre_sealed_object && flags.has(Flags::SEALED) {
            return Err(UploadError::Bof1(Bof1Error::ContentMismatch));
        }
        if pre_sealed_object {
            // Only its uploader can cut what the gateway cannot read.
            self.limits.admit_object(declared_len)?;
        }
        if declared_len > self.max_session_bytes() {
            return Err(UploadError::BufferedUploadTooLarge {
                len: declared_len,
                max: self.max_session_bytes(),
            });
        }
        let spooled = declared_len > MAX_BUFFERED_UPLOAD_BYTES;
        if spooled && ticket.is_none() {
            return Err(UploadError::TicketNeeded {
                free: MAX_BUFFERED_UPLOAD_BYTES,
            });
        }
        if lifetime_epochs < self.min_lifetime_epochs {
            return Err(UploadError::LifetimeTooShort {
                min_epochs: self.min_lifetime_epochs,
            });
        }
        let gateway_cap = usize::try_from(self.settings.sessions).unwrap_or(usize::MAX);
        let account_cap = usize::try_from(self.settings.sessions_per_account).unwrap_or(usize::MAX);
        // A coded session only answers for its status.
        let working =
            |s: &&ActiveUploadSession| !matches!(s.phase, Phase::Coded(_) | Phase::Failed(_));
        if self.sessions.values().filter(working).count() >= gateway_cap {
            return Err(UploadError::GatewayFull);
        }
        let acc_open = self
            .sessions
            .values()
            .filter(working)
            .filter(|s| s.account == account)
            .count();
        if acc_open >= account_cap {
            return Err(UploadError::TooManyAccountSessions);
        }
        let ip_open = self
            .sessions
            .values()
            .filter(working)
            .filter(|s| s.ip_key == ip_key)
            .count();
        let site_open = self
            .sessions
            .values()
            .filter(working)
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
        if self
            .settings
            .daily_bytes_per_account
            .is_some_and(|most| used_today.saturating_add(declared_len) > most)
        {
            return Err(UploadError::DailyQuotaExceeded);
        }
        let kept = match self.settings.spool_dir.as_deref().filter(|_| spooled) {
            Some(dir) => {
                Kept::Disk(SpoolFile::create(dir).map_err(|e| UploadError::Disk(e.to_string()))?)
            }
            None => Kept::Memory(Vec::new()),
        };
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
                touched_at_sec: now_sec,
                declared_len,
                received_len: 0,
                lifetime_epochs,
                class: Durability::Kale,
                pre_sealed_object,
                hasher: PublicHasher::new(),
                kept,
                phase: Phase::Open,
                ticket,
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
    ///
    /// Convenience: `src/bin/budlum-gateway.rs` and `tests/churn/main.rs`
    /// open a session with it.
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
    ///
    /// Convenience: `src/bin/budlum-gateway.rs` and `src/bin/bud.rs` upload
    /// with it in their tests; a gateway appends from a file.
    pub fn append_chunk(
        &mut self,
        session_id: u64,
        chunk: &[u8],
        now_sec: u64,
    ) -> Result<u64, UploadError> {
        self.append_at(session_id, None, chunk, now_sec)
    }

    /// Take `chunk`, which starts at byte `offset` of the content (the next
    /// byte without one). What the session already holds is skipped, so a
    /// chunk sent twice changes nothing. Each chunk extends the session.
    ///
    /// # Errors
    ///
    /// [`UploadError::Gap`] for a chunk past the next byte,
    /// [`UploadError::LengthMismatch`] past the declared length,
    /// [`UploadError::Finished`] for new bytes after the finish, or
    /// [`UploadError::Disk`].
    pub fn append_at(
        &mut self,
        session_id: u64,
        offset: Option<u64>,
        chunk: &[u8],
        now_sec: u64,
    ) -> Result<u64, UploadError> {
        self.purge_expired(now_sec);
        let (_, fresh) = self.fresh(session_id, offset, chunk.len() as u64)?;
        let s = self
            .sessions
            .get_mut(&session_id)
            .ok_or(UploadError::UnknownOrExpiredSession)?;
        let skip = usize::try_from((chunk.len() as u64).saturating_sub(fresh))
            .map_err(|_| UploadError::TooLarge)?;
        let new = chunk.get(skip..).unwrap_or_default();
        match &mut s.kept {
            Kept::Memory(buffer) => buffer.extend_from_slice(new),
            Kept::Disk(file) => file
                .write_at(s.received_len, new)
                .map_err(|e| UploadError::Disk(e.to_string()))?,
        }
        if !s.pre_sealed_object {
            s.hasher.update(new);
        }
        if !new.is_empty() {
            s.touched_at_sec = now_sec;
        }
        s.received_len = s.received_len.saturating_add(new.len() as u64);
        Ok(s.received_len)
    }

    /// `bud_storageUploadFinish`: execute Y3 deduplication, A0/A1 BOF-1 framing,
    /// segment-by-segment RFC 6330 coding, frame sample check (rule 2),
    /// and Y14 zeroization. A0 still buffers the bounded input. Each segment
    /// commits the chain's repair space; the holders are drawn later by rule,
    /// so the registration transaction names none.
    ///
    /// # Errors
    ///
    /// [`UploadError`] if length mismatches, closed flags appear, the frame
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
        let Kept::Memory(buffer) = &mut session.kept else {
            // A spooled session is coded by the worker.
            self.sessions.insert(session_id, session);
            return Err(UploadError::Finished);
        };
        let mut buffer = std::mem::take(buffer);

        let (object, content_id) = if session.pre_sealed_object {
            let mut m = super::meter::Meter::for_object(buffer.len() as u64);
            let parsed = Object::decode(&buffer, &mut m).inspect_err(|_| {
                zeroize_and_release(&mut buffer);
            })?;
            parsed.validate_testnet().inspect_err(|_| {
                zeroize_and_release(&mut buffer);
            })?;
            let min_sealed_len = SEAL_SALT_LEN
                .saturating_add(usize::try_from(MIN_SEALED_BUCKET_BYTES).unwrap_or(64))
                .saturating_add(SEAL_AUTH_TAG_LEN);
            if !parsed.header.is_sealed()
                || parsed.header.content_len != 0
                || parsed.header.codec != CODEC_RAW
                || parsed.payload.len() < min_sealed_len
            {
                zeroize_and_release(&mut buffer);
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
            let selected = bud_codec::select(&buffer);
            let obj = Object::public_coded(selected.codec, selected.payload, &buffer)?;
            obj.validate_testnet()?;
            (obj, cid)
        };

        // Release the original upload allocation before BOF-1 encoding and
        // fountain coding: retaining its capacity after zeroization would keep
        // an additional whole-input buffer live during the most expensive step.
        zeroize_and_release(&mut buffer);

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
                        && entry.record.class == session.class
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
                            max_fee: None,
                            ticket: None,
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
        let plan = SpacePlan::of(profile, registry.params(), registry.epoch(), session.class)?;
        let mut tail_symbols = 0;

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
            tail_symbols = plan.tail(k)?;
            let (syms, root) = code_committed(&enc, &plan)?;
            let working = slice
                .len()
                .saturating_add(syms.len().saturating_mul(usize::from(profile.symbol_size)));
            peak_working_bytes = peak_working_bytes.max(working);

            // Verify every frame of a small object, or the deterministic sample
            // for each large-object segment, by its wire bytes: the frame
            // decodes back to itself. Drawing the QR picture is a compatibility
            // test, never work the upload path does before it is paid.
            let seg_len = u32::try_from(len).map_err(|_| UploadError::TooLarge)?;
            check_frame_samples(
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

            segment_roots.push(root);
            segments.push(syms);
        }

        let record = ObjectRecord {
            content_id,
            object_len: encoded_bytes.len() as u64,
            commitment,
            profile: *profile,
            codec,
            symbols_per_segment: plan.full,
            segments_root: segments_root(&segment_roots),
            reference: Default::default(),
            class: plan.class,
            placement_rule: plan.rule,
            tail_symbols,
        };
        let unsigned_tx = BudTx::RegisterObject {
            record: record.clone(),
            lifetime_epochs: session.lifetime_epochs,
            gateway: None,
            max_fee: registry
                .registration_fee(&record, session.lifetime_epochs)
                .ok()
                .map(super::fees::fee_bound),
            ticket: None,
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
    use super::super::pipeline::{committed_symbols, prepare_public_upload};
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
        params.limits.max_object_bytes = 1 << 20;
        let mut mgr = UploadSessionManager::new(BudLimits::TESTNET);
        mgr.set_params(&params);
        mgr.set_settings(GatewaySettings {
            sessions_per_account: 1,
            ..GatewaySettings::default()
        });
        assert_eq!(mgr.limits(), &params.limits);
        let acc = [7u8; 32];
        let floor = params.min_lifetime_epochs();
        assert_eq!(
            mgr.open_session((acc, [1; 16]), 16, Flags::LIVE, floor - 1, false, 100),
            Err(UploadError::LifetimeTooShort { min_epochs: floor })
        );
        assert!(matches!(
            mgr.open_session((acc, [1; 16]), 2 << 20, Flags::SEALED, floor, true, 100),
            Err(UploadError::Limit(LimitError::ObjectTooLarge { .. }))
        ));
        assert!(mgr
            .open_session((acc, [1; 16]), 16, Flags::LIVE, floor, false, 100)
            .is_ok());
        assert!(
            mgr.open_session((acc, [2; 16]), 16, Flags::LIVE, floor, false, 100)
                .is_err(),
            "the operator allows one open session per account"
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
        let cap = usize::try_from(mgr.settings.sessions).unwrap();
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
        assert_eq!(mgr.sessions.get(&sid).unwrap().received_len, 0);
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
    fn the_frame_check_reads_every_small_frame_and_detects_late_corruption() {
        let syms: Vec<Symbol> = (0..17)
            .map(|esi| Symbol {
                segment: 3,
                esi,
                data: vec![esi as u8; 128],
            })
            .collect();
        let mut seen = Vec::new();
        assert_eq!(
            check_frame_samples(1024, &[7; 32], 3, 128 * 17, 17, &syms, |frame| {
                seen.push(frame.esi);
                Ok(frame.clone())
            }),
            Ok(17)
        );
        assert_eq!(seen, (0..17).collect::<Vec<_>>());

        let mut checked = 0;
        assert_eq!(
            check_frame_samples(1024, &[7; 32], 3, 128 * 17, 17, &syms, |frame| {
                checked += 1;
                let mut back = frame.clone();
                if checked == 10 {
                    back.data[0] ^= 1;
                }
                Ok(back)
            }),
            Err(UploadError::FrameCheckFailed { segment: 3, esi: 9 })
        );
    }

    #[test]
    fn large_object_frame_sample_covers_every_segment_and_one_percent() {
        let syms: Vec<Symbol> = (0..4000)
            .map(|esi| Symbol {
                segment: 2,
                esi,
                data: vec![0; 1],
            })
            .collect();
        let mut seen = Vec::new();
        let checked = check_frame_samples(
            FULL_FRAME_CHECK_CEILING_BYTES + 1,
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
            ..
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

        // The operator may bound a day; nothing else does.
        mgr.set_settings(GatewaySettings {
            daily_bytes_per_account: Some(1_100),
            ..GatewaySettings::default()
        });
        // Expired partial sessions release unreceived quota and historical days are pruned.
        let partial = mgr
            .open_session(([8; 32], [5; 16]), 1024, 0, 20, false, 1_000)
            .unwrap();
        mgr.append_chunk(partial, &[0xAB; 256], 1_001).unwrap();
        assert_eq!(
            mgr.open_session(([8; 32], [6; 16]), 100, 0, 20, false, 1_001),
            Err(UploadError::DailyQuotaExceeded)
        );
        mgr.purge_expired(1_001 + BudLimits::default().upload_session_secs + 1);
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
