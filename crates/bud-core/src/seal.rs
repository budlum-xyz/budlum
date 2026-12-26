//! Sealed B.U.D. objects: A0 before sealing, Padme length bucketing, a hidden
//! `content_len = 0` header, and chunked `XChaCha20-Poly1305` bound to a
//! salted, keyed [`ContentId`].
//!
//! `src/bud/wallet_data.rs` seals catalogs through it, and `src/bud/upload.rs`
//! sizes sealed uploads by its bucket rule.
//!
//! 1. Plaintext is compressed first (`bud_codec::select`, the A0 stage), then
//!    framed as
//!    `varint(real_content_len) || varint(inner_codec) || varint(compressed_len) || compressed`
//!    and zero-padded up to its Padme bucket length (`padme_padded_len`).
//! 2. Every object draws a 32-byte random salt. The AEAD key, the 19-byte
//!    nonce prefix and the key of the sealed content id all derive from
//!    `(content_key, salt)`, so sealing the same file twice shares no value:
//!    not the content digest, not the object commitment, not a manifest root.
//!    Uniqueness comes from the salt alone; no process keeps a ledger of past
//!    salts or keys.
//! 3. The padded inner buffer is cut into [`SEAL_CHUNK_LEN`] (64 KiB) chunks.
//!    Chunk `i` is sealed on its own with the nonce
//!    `prefix (19) || i as u32 big-endian (4) || last (1)` and the associated
//!    data `BDLM_BUD_SEAL_AAD_V1 || content_digest`, so a chunk authenticates
//!    and decrypts without the others ([`open_sealed_chunk`]), a stream opens
//!    chunk by chunk, and a truncated or reordered stream fails.
//! 4. The outer BOF-1 header sets `Flags::SEALED`, `content_len = 0`, and
//!    `codec = CODEC_RAW`, so neither the plaintext length nor the inner codec
//!    leaks to share-holding validators or chain records.

use super::bof1::{Bof1Error, CodecId, Flags, Header, Object, CODEC_RAW};
use super::content_id::{ContentId, ContentKey};
use super::limits::Profile;
use super::meter::{Meter, MeterError};
use super::varint;
use crate::hash::hash_fields_bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroize;

/// Domain tag for deriving the per-object XChaCha20-Poly1305 key.
const SEAL_KEY_TAG: &[u8] = b"BDLM_BUD_SEAL_KEY_V1";

/// Domain tag for deriving the per-object 19-byte nonce prefix.
const SEAL_NONCE_TAG: &[u8] = b"BDLM_BUD_SEAL_NONCE_V1";
const UNPADDED_SALT_TAG: &[u8] = b"BDLM_BUD_UNPADDED_SALT_V1";

/// Domain tag binding the sealed BOF-1 `content_digest` into AEAD associated data.
const SEAL_AAD_TAG: &[u8] = b"BDLM_BUD_SEAL_AAD_V1";

/// Domain tag for deriving the per-object key of the sealed content id.
const SEAL_ID_TAG: &[u8] = b"BDLM_BUD_SEAL_ID_V1";

/// Salt length at the head of the sealed BOF-1 payload: 256 random bits.
pub const SEAL_SALT_LEN: usize = 32;

/// Poly1305 authentication tag length.
pub const SEAL_AUTH_TAG_LEN: usize = 16;

/// Plaintext bytes in one sealed chunk.
pub const SEAL_CHUNK_LEN: usize = 64 * 1024;

/// Nonce prefix length: the 24-byte `XNonce` is the prefix, a 4-byte chunk
/// counter and a 1-byte last-chunk flag.
const SEAL_NONCE_PREFIX_LEN: usize = 19;

/// Minimum Padme bucket floor in bytes so tiny plaintexts share one bucket.
pub const MIN_SEALED_BUCKET_BYTES: u64 = 64;

/// Errors sealing or opening a B.U.D. sealed object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealBudError {
    /// Object is not marked `Flags::SEALED` or carries a non-zero header `content_len`.
    NotSealedObject,
    /// Sealed payload is shorter than salt + minimum bucket + Poly1305 tag.
    TruncatedPayload,
    /// AEAD encryption failed.
    EncryptFailed,
    /// AEAD authentication / decryption failed (wrong key, wrong grant, or tampered bytes).
    DecryptFailed,
    /// Inner framed plaintext inside the Padme bucket is malformed.
    MalformedInnerFrame,
    /// Inner codec failed to reconstruct the declared plaintext length.
    InnerCodecMismatch,
    /// Reconstructed plaintext failed keyed HMAC-SHA-256 `ContentId` verification.
    ContentIdMismatch,
    /// Sealed manifest metadata disagreed with the object or cipher profile.
    ManifestMismatch,
    /// The profile is not allowed for this use: field-native sealing never
    /// carries user content.
    ProfileRestricted,
    /// Consent proof was revoked, expired, unbound or not signed by the owner.
    ConsentDenied,
    /// Parser/decoder budget exceeded.
    Budget(MeterError),
    /// BOF-1 header error.
    Bof1(Bof1Error),
}

impl From<MeterError> for SealBudError {
    fn from(e: MeterError) -> Self {
        Self::Budget(e)
    }
}

impl From<Bof1Error> for SealBudError {
    fn from(e: Bof1Error) -> Self {
        Self::Bof1(e)
    }
}

/// Deterministic Padme bucket length (`>= raw_len`, `>= MIN_SEALED_BUCKET_BYTES`).
///
/// Rounds `raw_len` up so at most `O(log log L)` significant bits of length
/// remain visible, capping padding overhead below 12% across all sizes.
#[must_use]
pub fn padme_padded_len(raw_len: u64) -> u64 {
    let base = if raw_len < MIN_SEALED_BUCKET_BYTES {
        MIN_SEALED_BUCKET_BYTES
    } else {
        raw_len
    };
    if base <= 8 {
        return base;
    }
    let e = 63u32.saturating_sub(base.leading_zeros());
    let s = 64u32.saturating_sub(u64::from(e).leading_zeros());
    let last_bits = e.saturating_sub(s);
    if last_bits == 0 || last_bits >= 63 {
        return base;
    }
    let mask = (1u64 << last_bits) - 1;
    match base.checked_add(mask) {
        Some(sum) => sum & !mask,
        None => u64::MAX,
    }
}

/// How long a sealed object's inner frame is made. The network sees the
/// object's length: Padme rounds it, `None` leaves the real one in sight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Padding {
    /// Padded to its Padme bucket ([`padme_padded_len`]).
    #[default]
    Padme,
    /// Not padded: the object is its ciphertext and tags, marked by
    /// [`Flags::UNPADDED`].
    None,
}

impl Padding {
    /// The padding a header names.
    #[must_use]
    pub const fn of(flags: Flags) -> Self {
        if flags.has(Flags::UNPADDED) {
            Self::None
        } else {
            Self::Padme
        }
    }

    /// The header flag bits of an object sealed this way.
    #[must_use]
    pub const fn flag(self) -> u8 {
        match self {
            Self::Padme => 0,
            Self::None => Flags::UNPADDED,
        }
    }

    /// The length of an inner frame that holds `used` bytes.
    #[must_use]
    pub fn frame_len(self, used: u64) -> u64 {
        match self {
            Self::Padme => padme_padded_len(used),
            Self::None => used,
        }
    }

    /// Whether an inner frame of `total` bytes may hold `used`: a bucket
    /// for Padme, exactly them without padding.
    #[must_use]
    pub fn accepts(self, used: u64, total: u64) -> bool {
        used <= total
            && match self {
                Self::Padme => padme_padded_len(total) == total,
                Self::None => used == total,
            }
    }

    /// The seal salt under this padding, from the salt the content derives.
    /// The two frames of one content share every plaintext chunk but the
    /// last: under one salt the last chunk would seal two plaintexts with
    /// one nonce.
    #[must_use]
    pub fn salt(self, derived: [u8; SEAL_SALT_LEN]) -> [u8; SEAL_SALT_LEN] {
        match self {
            Self::Padme => derived,
            Self::None => hash_fields_bytes(&[UNPADDED_SALT_TAG, &derived]),
        }
    }
}

/// The per-object keys, all derived from `(content_key, salt)`.
struct ObjectKeys {
    aead_key: [u8; 32],
    nonce_prefix: [u8; SEAL_NONCE_PREFIX_LEN],
    id_key: ContentKey,
}

impl Drop for ObjectKeys {
    fn drop(&mut self) {
        self.aead_key.zeroize();
        self.nonce_prefix.zeroize();
        self.id_key.0.zeroize();
    }
}

fn object_keys(content_key: &ContentKey, salt: &[u8; SEAL_SALT_LEN]) -> ObjectKeys {
    let aead_key = hash_fields_bytes(&[SEAL_KEY_TAG, &content_key.0, salt]);
    let mut prefix_digest = hash_fields_bytes(&[SEAL_NONCE_TAG, &content_key.0, salt]);
    let mut nonce_prefix = [0u8; SEAL_NONCE_PREFIX_LEN];
    for (slot, byte) in nonce_prefix.iter_mut().zip(prefix_digest.iter()) {
        *slot = *byte;
    }
    prefix_digest.zeroize();
    ObjectKeys {
        aead_key,
        nonce_prefix,
        id_key: ContentKey(hash_fields_bytes(&[SEAL_ID_TAG, &content_key.0, salt])),
    }
}

fn chunk_nonce(prefix: &[u8; SEAL_NONCE_PREFIX_LEN], index: u32, last: bool) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    let bytes = prefix.iter().copied().chain(index.to_be_bytes());
    for (slot, byte) in nonce.iter_mut().zip(bytes) {
        *slot = byte;
    }
    nonce[23] = u8::from(last);
    nonce
}

fn sealed_aad(content_digest: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[SEAL_AAD_TAG, content_digest])
}

/// The sealed content id of `content` under `content_key` and the object's
/// `salt`: a keyed digest whose key changes with every salt, so the same file
/// sealed twice gets two unrelated ids.
#[must_use]
#[cfg(any(test, feature = "testing"))]
pub fn sealed_content_id(
    content_key: &ContentKey,
    salt: &[u8; SEAL_SALT_LEN],
    content: &[u8],
) -> ContentId {
    ContentId::sealed(&object_keys(content_key, salt).id_key, content)
}

/// Seal `inner` chunk by chunk under `keys`, every chunk bound to `aad`.
fn encrypt_chunks(
    keys: &ObjectKeys,
    aad: &[u8; 32],
    inner: &[u8],
) -> Result<Vec<u8>, SealBudError> {
    let cipher = XChaCha20Poly1305::new((&keys.aead_key).into());
    let count = inner.len().div_ceil(SEAL_CHUNK_LEN).max(1);
    let mut out = Vec::with_capacity(
        inner
            .len()
            .saturating_add(count.saturating_mul(SEAL_AUTH_TAG_LEN)),
    );
    for index in 0..count {
        let start = index.saturating_mul(SEAL_CHUNK_LEN);
        let end = start.saturating_add(SEAL_CHUNK_LEN).min(inner.len());
        let chunk = inner.get(start..end).ok_or(SealBudError::EncryptFailed)?;
        let counter = u32::try_from(index).map_err(|_| SealBudError::EncryptFailed)?;
        let mut nonce = chunk_nonce(&keys.nonce_prefix, counter, index + 1 == count);
        let sealed = cipher.encrypt(&XNonce::from(nonce), Payload { msg: chunk, aad });
        nonce.zeroize();
        out.extend_from_slice(&sealed.map_err(|_| SealBudError::EncryptFailed)?);
    }
    Ok(out)
}

/// Where chunk `index` lies in a chunk body of `body_len` bytes, and whether
/// it is the last one. `None` past the end or for a body that cannot hold a
/// chunk.
fn chunk_span(body_len: usize, index: usize) -> Option<(std::ops::Range<usize>, bool)> {
    let stride = SEAL_CHUNK_LEN + SEAL_AUTH_TAG_LEN;
    let count = body_len.div_ceil(stride);
    if index >= count {
        return None;
    }
    let start = index.checked_mul(stride)?;
    let end = start.saturating_add(stride).min(body_len);
    if end.saturating_sub(start) <= SEAL_AUTH_TAG_LEN {
        return None;
    }
    Some((start..end, index + 1 == count))
}

/// The number of chunks in a sealed payload of `payload_len` bytes.
#[must_use]
const fn sealed_chunk_count(payload_len: usize) -> usize {
    payload_len
        .saturating_sub(SEAL_SALT_LEN)
        .div_ceil(SEAL_CHUNK_LEN + SEAL_AUTH_TAG_LEN)
}

/// Chunk `index` of a sealed payload as stored: its sealed bytes and whether
/// it is the last chunk. A reader that fetched only these bytes and the salt
/// opens them with [`open_sealed_chunk`].
#[must_use]
fn sealed_chunk(payload: &[u8], index: usize) -> Option<(&[u8], bool)> {
    let body = payload.get(SEAL_SALT_LEN..)?;
    let (span, last) = chunk_span(body.len(), index)?;
    Some((body.get(span)?, last))
}

fn open_chunk_with(
    keys: &ObjectKeys,
    aad: &[u8; 32],
    index: usize,
    last: bool,
    sealed: &[u8],
) -> Result<Vec<u8>, SealBudError> {
    let counter = u32::try_from(index).map_err(|_| SealBudError::DecryptFailed)?;
    let cipher = XChaCha20Poly1305::new((&keys.aead_key).into());
    let mut nonce = chunk_nonce(&keys.nonce_prefix, counter, last);
    let opened = cipher.decrypt(&XNonce::from(nonce), Payload { msg: sealed, aad });
    nonce.zeroize();
    opened.map_err(|_| SealBudError::DecryptFailed)
}

/// Open chunk `index` of a sealed object on its own: `salt` is the head of
/// the payload, `content_digest` the object header's digest, `last` whether
/// it is the final chunk, and `sealed` the chunk's bytes with their tag. The
/// result is that chunk's slice of the padded inner frame
/// (`index * SEAL_CHUNK_LEN ..`), authenticated without the other chunks.
///
/// # Errors
///
/// [`SealBudError::DecryptFailed`] for a wrong key, index, position flag,
/// digest or tampered bytes.
pub fn open_sealed_chunk(
    content_key: &ContentKey,
    salt: &[u8; SEAL_SALT_LEN],
    content_digest: &[u8; 32],
    index: usize,
    last: bool,
    sealed: &[u8],
) -> Result<Vec<u8>, SealBudError> {
    let keys = object_keys(content_key, salt);
    open_chunk_with(&keys, &sealed_aad(content_digest), index, last, sealed)
}

/// The key of the sealed content id under `(content_key, salt)`: a
/// streaming sealer feeds the content through [`super::content_id::SealedHasher`]
/// under it before the first chunk is sealed.
#[must_use]
pub fn sealed_id_key(content_key: &ContentKey, salt: &[u8; SEAL_SALT_LEN]) -> ContentKey {
    ContentKey(object_keys(content_key, salt).id_key.0)
}

/// The head of a sealed object's inner frame: the content length, the
/// content codec and the length of its payload, each a varint. The payload
/// follows, then zeros up to the whole frame's [`Padding::frame_len`].
#[must_use]
pub fn sealed_inner_prefix(content_len: u64, codec: CodecId, payload_len: u64) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(20);
    varint::write(&mut prefix, content_len);
    varint::write(&mut prefix, u64::from(codec));
    varint::write(&mut prefix, payload_len);
    prefix
}

/// Read the head of an inner frame: the content length, the codec, the
/// payload length and how many bytes the head took. `None` until `bytes`
/// holds the whole head, or for a malformed one.
#[must_use]
pub fn parse_sealed_inner_prefix(bytes: &[u8]) -> Option<(u64, CodecId, u64, usize)> {
    let (content_len, used1) = varint::read(bytes, 9).ok()?;
    let (codec, used2) = varint::read(bytes.get(used1..)?, 2).ok()?;
    let (payload_len, used3) = varint::read(bytes.get(used1 + used2..)?, 9).ok()?;
    Some((
        content_len,
        CodecId::try_from(codec).ok()?,
        payload_len,
        used1 + used2 + used3,
    ))
}

/// The payload length of a sealed object whose inner frame is `inner_len`
/// bytes (already padded): the salt, then each 64 KiB chunk with
/// its tag.
#[must_use]
pub fn sealed_payload_len(inner_len: u64) -> u64 {
    let chunk = SEAL_CHUNK_LEN as u64;
    let count = inner_len.div_ceil(chunk).max(1);
    (SEAL_SALT_LEN as u64)
        .saturating_add(inner_len)
        .saturating_add(count.saturating_mul(SEAL_AUTH_TAG_LEN as u64))
}

/// Seals an inner frame chunk by chunk as it streams: the same bytes
/// [`seal_object`] writes, without the frame in memory.
pub struct ChunkSealer {
    keys: ObjectKeys,
    aad: [u8; 32],
    count: usize,
    next: usize,
}

impl ChunkSealer {
    /// A sealer for an inner frame of `inner_len` bytes (its Padme bucket)
    /// of the object whose header carries `content_digest`.
    ///
    /// # Errors
    ///
    /// [`SealBudError::EncryptFailed`] for a frame with more chunks than a
    /// 32-bit counter numbers.
    pub fn new(
        content_key: &ContentKey,
        salt: &[u8; SEAL_SALT_LEN],
        content_digest: &[u8; 32],
        inner_len: u64,
    ) -> Result<Self, SealBudError> {
        let count = usize::try_from(inner_len.div_ceil(SEAL_CHUNK_LEN as u64).max(1))
            .map_err(|_| SealBudError::EncryptFailed)?;
        u32::try_from(count).map_err(|_| SealBudError::EncryptFailed)?;
        Ok(Self {
            keys: object_keys(content_key, salt),
            aad: sealed_aad(content_digest),
            count,
            next: 0,
        })
    }

    /// The number of chunks the frame seals to.
    #[must_use]
    pub const fn chunk_count(&self) -> usize {
        self.count
    }

    /// Seal the next chunk of the frame: [`SEAL_CHUNK_LEN`] bytes, fewer
    /// only for the last.
    ///
    /// # Errors
    ///
    /// [`SealBudError::EncryptFailed`] past the last chunk or for a chunk of
    /// the wrong size.
    pub fn seal_next(&mut self, plain: &[u8]) -> Result<Vec<u8>, SealBudError> {
        let last = self.next + 1 == self.count;
        if self.next >= self.count
            || plain.len() > SEAL_CHUNK_LEN
            || (!last && plain.len() != SEAL_CHUNK_LEN)
        {
            return Err(SealBudError::EncryptFailed);
        }
        let counter = u32::try_from(self.next).map_err(|_| SealBudError::EncryptFailed)?;
        let cipher = XChaCha20Poly1305::new((&self.keys.aead_key).into());
        let mut nonce = chunk_nonce(&self.keys.nonce_prefix, counter, last);
        let sealed = cipher.encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plain,
                aad: &self.aad,
            },
        );
        nonce.zeroize();
        self.next += 1;
        sealed.map_err(|_| SealBudError::EncryptFailed)
    }
}

/// Compress `content`, pad the inner length-prefixed frame to its Padme bucket,
/// seal it in 64 KiB `XChaCha20-Poly1305` chunks under keys derived from
/// `(content_key, object_salt)`, and build a canonical sealed BOF-1 [`Object`]
/// with `header.content_len == 0`.
///
/// `object_salt` must be fresh random bytes for every object: it is the only
/// source of uniqueness.
///
/// # Errors
///
/// Returns [`SealBudError`] if AEAD encryption or flag construction fails.
pub fn seal_object(
    content: &[u8],
    content_key: &ContentKey,
    object_salt: [u8; SEAL_SALT_LEN],
) -> Result<Object, SealBudError> {
    seal_object_as(content, content_key, object_salt, Padding::Padme)
}

/// [`seal_object`] under a chosen [`Padding`].
///
/// # Errors
///
/// As [`seal_object`].
///
/// Convenience: `crates/bud-core/src/stream.rs` seals a stream's twin with
/// it.
pub(crate) fn seal_object_as(
    content: &[u8],
    content_key: &ContentKey,
    object_salt: [u8; SEAL_SALT_LEN],
    padding: Padding,
) -> Result<Object, SealBudError> {
    let keys = object_keys(content_key, &object_salt);
    let cid = ContentId::sealed(&keys.id_key, content);
    let mut inner = encode_inner_frame(&bud_codec::select(content), &cid, padding)?;
    let sealed = encrypt_chunks(&keys, &sealed_aad(&cid.digest), &inner);
    inner.zeroize();
    let ciphertext = sealed?;

    let mut payload = Vec::with_capacity(SEAL_SALT_LEN.saturating_add(ciphertext.len()));
    payload.extend_from_slice(&object_salt);
    payload.extend_from_slice(&ciphertext);

    let flags = Flags::from_byte(Flags::SEALED | padding.flag())?;
    Ok(Object {
        header: Header {
            flags,
            profile: Profile::P0.id,
            codec: CODEC_RAW,
            dictionary: 0,
            base: None,
            content_len: 0,
            content_digest: cid.digest,
            payload_len: payload.len() as u64,
            prev_object: None,
            context_manifest: None,
        },
        payload,
    })
}

/// [`seal_object`] with the raw codec inside and no codec choice: for
/// content already coded (a live call's media), where a choice only adds
/// latency. It opens with [`open_sealed_object`] like any sealed object.
///
/// # Errors
///
/// As [`seal_object`].
pub fn seal_object_raw(
    content: &[u8],
    content_key: &ContentKey,
    object_salt: [u8; SEAL_SALT_LEN],
) -> Result<Object, SealBudError> {
    let keys = object_keys(content_key, &object_salt);
    let cid = ContentId::sealed(&keys.id_key, content);
    let raw = bud_codec::Selected {
        codec: CODEC_RAW,
        payload: content.to_vec(),
    };
    let mut inner = encode_inner_frame(&raw, &cid, Padding::Padme)?;
    let sealed = encrypt_chunks(&keys, &sealed_aad(&cid.digest), &inner);
    inner.zeroize();
    let ciphertext = sealed?;
    let mut payload = Vec::with_capacity(SEAL_SALT_LEN.saturating_add(ciphertext.len()));
    payload.extend_from_slice(&object_salt);
    payload.extend_from_slice(&ciphertext);
    Ok(Object {
        header: Header {
            flags: Flags::from_byte(Flags::SEALED)?,
            profile: Profile::P0.id,
            codec: CODEC_RAW,
            dictionary: 0,
            base: None,
            content_len: 0,
            content_digest: cid.digest,
            payload_len: payload.len() as u64,
            prev_object: None,
            context_manifest: None,
        },
        payload,
    })
}

/// Convenience: the tests of `src/bud/seal.rs` compare with it.
pub fn sealed_salt(object: &Object) -> Result<[u8; SEAL_SALT_LEN], SealBudError> {
    let mut salt = [0u8; SEAL_SALT_LEN];
    salt.copy_from_slice(
        object
            .payload
            .get(..SEAL_SALT_LEN)
            .ok_or(SealBudError::TruncatedPayload)?,
    );
    Ok(salt)
}

/// Decrypt, unpad, decompress, and verify a sealed BOF-1 [`Object`] using
/// `content_key`, chunk by chunk.
///
/// # Errors
///
/// Returns [`SealBudError`] if `object` is not sealed, `content_key` is wrong,
/// a chunk or the AAD was tampered with, chunks are missing or reordered, or
/// the recovered plaintext fails its salted sealed content id.
pub fn open_sealed_object(
    object: &Object,
    content_key: &ContentKey,
    meter: &mut Meter,
) -> Result<Vec<u8>, SealBudError> {
    if !object.header.is_sealed()
        || object.header.content_len != 0
        || object.header.codec != CODEC_RAW
        || object.header.payload_len != object.payload.len() as u64
    {
        return Err(SealBudError::NotSealedObject);
    }
    let padding = Padding::of(object.header.flags);
    let min_frame = match padding {
        Padding::Padme => usize::try_from(MIN_SEALED_BUCKET_BYTES).unwrap_or(64),
        Padding::None => 1,
    };
    let min_len = SEAL_SALT_LEN
        .saturating_add(min_frame)
        .saturating_add(SEAL_AUTH_TAG_LEN);
    if object.payload.len() < min_len {
        return Err(SealBudError::TruncatedPayload);
    }
    meter.charge_bytes(object.payload.len() as u64)?;

    let salt = sealed_salt(object)?;
    let keys = object_keys(content_key, &salt);
    let aad = sealed_aad(&object.header.content_digest);
    let count = sealed_chunk_count(object.payload.len());
    let mut inner = Vec::with_capacity(object.payload.len());
    for index in 0..count {
        let Some((sealed, last)) = sealed_chunk(&object.payload, index) else {
            inner.zeroize();
            return Err(SealBudError::TruncatedPayload);
        };
        match open_chunk_with(&keys, &aad, index, last, sealed) {
            Ok(mut plain) => {
                inner.extend_from_slice(&plain);
                plain.zeroize();
            }
            Err(e) => {
                inner.zeroize();
                return Err(e);
            }
        }
    }
    let decoded = decode_inner_frame(
        &inner,
        object.header.content_digest,
        &keys.id_key,
        padding,
        meter,
    );
    inner.zeroize();
    decoded
}

pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (lhs, rhs)| acc | (lhs ^ rhs))
        == 0
}

#[cfg(any(test, feature = "testing"))]
pub fn encode_inner_padme(content: &[u8], cid: &ContentId) -> Result<Vec<u8>, SealBudError> {
    encode_inner_frame(&bud_codec::select(content), cid, Padding::Padme)
}

fn encode_inner_frame(
    selected: &bud_codec::Selected,
    cid: &ContentId,
    padding: Padding,
) -> Result<Vec<u8>, SealBudError> {
    let mut inner = Vec::with_capacity(selected.payload.len().saturating_add(32));
    varint::write(&mut inner, cid.len);
    varint::write(&mut inner, u64::from(selected.codec));
    varint::write(&mut inner, selected.payload.len() as u64);
    inner.extend_from_slice(&selected.payload);

    let bucket_len_u64 = padding.frame_len(inner.len() as u64);
    let bucket_len =
        usize::try_from(bucket_len_u64).map_err(|_| SealBudError::MalformedInnerFrame)?;
    if inner.len() < bucket_len {
        inner.resize(bucket_len, 0u8);
    }
    Ok(inner)
}

/// Convenience: the tests of `src/bud/seal.rs` open a frame with it.
pub fn decode_inner_frame(
    inner: &[u8],
    content_digest: [u8; 32],
    content_key: &ContentKey,
    padding: Padding,
    meter: &mut Meter,
) -> Result<Vec<u8>, SealBudError> {
    let (real_len, used1) =
        varint::read(inner, 9).map_err(|_| SealBudError::MalformedInnerFrame)?;
    let rest1 = inner
        .get(used1..)
        .ok_or(SealBudError::MalformedInnerFrame)?;
    let (codec_u64, used2) =
        varint::read(rest1, 2).map_err(|_| SealBudError::MalformedInnerFrame)?;
    let inner_codec =
        CodecId::try_from(codec_u64).map_err(|_| SealBudError::MalformedInnerFrame)?;
    let rest2 = rest1
        .get(used2..)
        .ok_or(SealBudError::MalformedInnerFrame)?;
    let (comp_len_u64, used3) =
        varint::read(rest2, 9).map_err(|_| SealBudError::MalformedInnerFrame)?;
    let comp_len = usize::try_from(comp_len_u64).map_err(|_| SealBudError::MalformedInnerFrame)?;
    let after_vars = rest2
        .get(used3..)
        .ok_or(SealBudError::MalformedInnerFrame)?;
    let compressed = after_vars
        .get(..comp_len)
        .ok_or(SealBudError::MalformedInnerFrame)?;
    let tail = after_vars
        .get(comp_len..)
        .ok_or(SealBudError::MalformedInnerFrame)?;
    let total = inner.len() as u64;
    if !padding.accepts(total - tail.len() as u64, total) || tail.iter().any(|b| *b != 0) {
        return Err(SealBudError::MalformedInnerFrame);
    }

    meter.charge_bytes(real_len)?;
    // Raw is the plaintext itself: no codec runs and no codec limit applies,
    // so sealed content of any size opens.
    let plaintext = if inner_codec == bud_codec::RAW {
        if compressed.len() as u64 != real_len {
            return Err(SealBudError::InnerCodecMismatch);
        }
        compressed.to_vec()
    } else {
        bud_codec::decode(inner_codec, compressed, real_len)
            .map_err(|_| SealBudError::InnerCodecMismatch)?
    };
    let check_id = ContentId {
        kind: super::content_id::ContentIdKind::Sealed,
        digest: content_digest,
        len: real_len,
    };
    if !check_id.matches_sealed(content_key, &plaintext) {
        return Err(SealBudError::ContentIdMismatch);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_header_hides_length_and_padme_buckets_nearby_sizes() {
        let key = ContentKey([0x42u8; 32]);
        let salt1 = [0x11u8; SEAL_SALT_LEN];
        let salt2 = [0x22u8; SEAL_SALT_LEN];

        let obj_a = seal_object(&[0xaa; 10], &key, salt1).unwrap();
        let obj_b = seal_object(&[0xbb; 25], &key, salt2).unwrap();
        assert_eq!(obj_a.header.content_len, 0);
        assert_eq!(obj_b.header.content_len, 0);
        // Both 10-byte and 25-byte incompressible plaintexts land in the 64-byte Padme floor bucket.
        assert_eq!(obj_a.header.payload_len, obj_b.header.payload_len);

        let mut m = Meter::for_object(1 << 20);
        assert_eq!(
            open_sealed_object(&obj_a, &key, &mut m).unwrap(),
            vec![0xaa; 10]
        );
        assert_eq!(
            open_sealed_object(&obj_b, &key, &mut m).unwrap(),
            vec![0xbb; 25]
        );
    }

    #[test]
    fn bud_sealed_needs_grant_and_bud_sealed_isolation() {
        let content = b"confidential medical record payload".repeat(20);
        let owner_a = ContentKey([1u8; 32]);
        let owner_b = ContentKey([2u8; 32]);
        let wrong_key = ContentKey([3u8; 32]);

        let sealed_a = seal_object(&content, &owner_a, [7u8; SEAL_SALT_LEN]).unwrap();
        let sealed_b = seal_object(&content, &owner_b, [8u8; SEAL_SALT_LEN]).unwrap();

        // T19: Two owners sealing identical bytes produce completely unrelated public headers.
        assert_ne!(
            sealed_a.header.content_digest,
            sealed_b.header.content_digest
        );
        assert_eq!(sealed_a.header.content_len, 0);
        assert_eq!(sealed_b.header.content_len, 0);

        // T11: Without the matching ContentKey (delivered only by grant), decryption fails.
        let mut m = Meter::for_object(1 << 20);
        assert_eq!(
            open_sealed_object(&sealed_a, &wrong_key, &mut m),
            Err(SealBudError::DecryptFailed)
        );
        assert_eq!(
            open_sealed_object(&sealed_a, &owner_a, &mut m).unwrap(),
            content
        );
    }

    /// Sealed content above the old 64 MiB codec ceiling opens: raw content
    /// skips the codec entirely, compressible content travels in the block
    /// frame.
    #[test]
    fn an_unpadded_sealed_object_is_its_ciphertext_and_tags() {
        let key = ContentKey([0x31; 32]);
        let salt = [0x32; SEAL_SALT_LEN];
        for content in [&b"x"[..], &[0u8; 100_000], b"a short note"] {
            let object = seal_object_as(content, &key, salt, Padding::None).unwrap();
            let selected = bud_codec::select(content);
            let head = sealed_inner_prefix(
                content.len() as u64,
                selected.codec,
                selected.payload.len() as u64,
            );
            let frame = head.len() + selected.payload.len();
            let tags = frame.div_ceil(SEAL_CHUNK_LEN) * SEAL_AUTH_TAG_LEN;
            assert_eq!(object.payload.len(), SEAL_SALT_LEN + frame + tags);
            let open = |o: &Object| open_sealed_object(o, &key, &mut Meter::new(1 << 24, 1 << 20));
            assert_eq!(open(&object).unwrap(), content);

            // A frame of either kind is refused under the other's flag.
            let mut dressed = object.clone();
            dressed.header.flags = Flags::from_byte(Flags::SEALED).unwrap();
            let padded = seal_object(content, &key, salt).unwrap();
            let mut bare = padded.clone();
            bare.header.flags = Flags::from_byte(Flags::SEALED | Flags::UNPADDED).unwrap();
            if padme_padded_len(frame as u64) != frame as u64 {
                assert!(open(&dressed).is_err());
                assert!(open(&bare).is_err());
            }
            assert_eq!(open(&padded).unwrap(), content);
        }
    }

    #[test]
    fn sealed_content_past_64_mib_opens_raw_and_framed() {
        let len = (64usize << 20) + 1;
        let key = ContentKey([9u8; 32]);
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let noise: Vec<u8> = (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let zeros = vec![0u8; len];
        for content in [noise, zeros] {
            let sealed = seal_object(&content, &key, [3u8; SEAL_SALT_LEN]).unwrap();
            let mut meter = Meter::new(4 * len as u64, 1 << 20);
            assert_eq!(
                open_sealed_object(&sealed, &key, &mut meter).unwrap(),
                content
            );
        }
    }

    #[test]
    fn bud_information_law_canary() {
        // High-entropy random-like bytes cannot compress smaller than input, and
        // a sealed object is always strictly larger than its random plaintext.
        let mut pseudo_random = Vec::with_capacity(4096);
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..512 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            pseudo_random.extend_from_slice(&state.to_le_bytes());
        }
        let pub_obj = Object::raw_public(&pseudo_random);
        assert!(pub_obj.encode().unwrap().len() >= pseudo_random.len());
        let sealed_obj =
            seal_object(&pseudo_random, &ContentKey([9u8; 32]), [5u8; SEAL_SALT_LEN]).unwrap();
        assert!(sealed_obj.encode().unwrap().len() >= pseudo_random.len());
    }

    /// Known answers computed outside this crate (an independent Python
    /// implementation of the key schedule, `HChaCha20` and `ChaCha20-Poly1305`):
    /// the per-object keys and the chunked body of a 70 000-byte inner frame,
    /// two chunks long.
    #[test]
    fn known_answer_vectors_for_the_key_schedule_and_the_chunked_body() {
        let keys = object_keys(&ContentKey([0x11; 32]), &[0x22; SEAL_SALT_LEN]);
        assert_eq!(
            hex::encode(keys.aead_key),
            "0b93730fcbcbe5134da7331b972893788cb0aa4eed6432885d6376d27aec6a3c"
        );
        assert_eq!(
            hex::encode(keys.nonce_prefix),
            "4dab5c0ed8c6d16b05ef372b1d82fe4de8b5dd"
        );
        assert_eq!(
            hex::encode(keys.id_key.0),
            "fdfe3544cf22b0e4be3aa9e78632a3b59d450c25bf207ec49e296d45fde097ac"
        );
        let aad = sealed_aad(&[0x33; 32]);
        assert_eq!(
            hex::encode(aad),
            "4910a62be4965738de5d9da871b7c70052d806f02eb8e323499ce234567002fa"
        );
        let inner: Vec<u8> = (0..70_000u32)
            .map(|i| (i.wrapping_mul(7).wrapping_add(3) & 0xff) as u8)
            .collect();
        let body = encrypt_chunks(&keys, &aad, &inner).unwrap();
        assert_eq!(body.len(), 70_032);
        assert_eq!(
            hex::encode(&body[SEAL_CHUNK_LEN..SEAL_CHUNK_LEN + SEAL_AUTH_TAG_LEN]),
            "4c95d3731687dae19715caf107fba830"
        );
        let next = SEAL_CHUNK_LEN + SEAL_AUTH_TAG_LEN;
        assert_eq!(
            hex::encode(&body[next..next + 16]),
            "a566feb39e1ff831ceef68766032433d"
        );
        use sha2::{Digest, Sha256};
        assert_eq!(
            hex::encode(Sha256::digest(&body)),
            "2046a6eedd24aea14580283d2fa446a1fdc0ddddeb9a389446977cde5a3a0eff"
        );
    }

    #[test]
    fn chunk_i_opens_without_the_others_and_a_cut_stream_fails() {
        // Incompressible, so the inner frame spans three chunks.
        let mut x: u64 = 0x0123_4567_89ab_cdef;
        let content: Vec<u8> = (0..150_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            })
            .collect();
        let key = ContentKey([0x2c; 32]);
        let salt = [0x3d; SEAL_SALT_LEN];
        let object = seal_object(&content, &key, salt).unwrap();
        assert_eq!(sealed_chunk_count(object.payload.len()), 3);
        let mut meter = Meter::for_object(1 << 22);
        let whole = open_sealed_object(&object, &key, &mut meter).unwrap();
        assert_eq!(whole, content);

        // Chunk 1 alone: only the salt, the header digest and its own bytes.
        let (sealed, last) = sealed_chunk(&object.payload, 1).unwrap();
        assert!(!last);
        let lone = sealed.to_vec();
        let opened =
            open_sealed_chunk(&key, &salt, &object.header.content_digest, 1, false, &lone).unwrap();
        assert_eq!(opened.len(), SEAL_CHUNK_LEN);
        let cid = sealed_content_id(&key, &salt, &content);
        let inner = encode_inner_padme(&content, &cid).unwrap();
        assert_eq!(opened, inner[SEAL_CHUNK_LEN..2 * SEAL_CHUNK_LEN]);

        // Wrong position, flag or digest fails.
        for (index, flag) in [(0, false), (1, true), (2, false)] {
            assert!(open_sealed_chunk(
                &key,
                &salt,
                &object.header.content_digest,
                index,
                flag,
                &lone
            )
            .is_err());
        }
        assert!(open_sealed_chunk(&key, &salt, &[0; 32], 1, false, &lone).is_err());

        // Dropping the last chunk makes the new last chunk fail its flag.
        let mut cut = object.clone();
        let keep = SEAL_SALT_LEN + 2 * (SEAL_CHUNK_LEN + SEAL_AUTH_TAG_LEN);
        cut.payload.truncate(keep);
        cut.header.payload_len = cut.payload.len() as u64;
        assert_eq!(
            open_sealed_object(&cut, &key, &mut meter),
            Err(SealBudError::DecryptFailed)
        );
    }
}
