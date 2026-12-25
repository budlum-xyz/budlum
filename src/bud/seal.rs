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
//!
//! [`CipherProfile::FieldNative`] is a profile restriction, not a feature: it
//! is never chosen for user content or a long-lived archive
//! (`seal_object_with_profile` refuses it) and only seals a witness that
//! stays inside a proof (`seal_proof_witness`).

use super::bof1::{Bof1Error, CodecId, Flags, Header, Object, CODEC_RAW};
use super::content_id::{ContentId, ContentKey};
use super::delete::DeletionSet;
use super::limits::Profile;
use super::meter::{Meter, MeterError};
use super::varint;
use crate::core::hash::hash_fields_bytes;
use crate::crypto::ctx::STORAGE_V2;
#[cfg(test)]
use bud_vm::field_sub_goldilocks;
#[cfg(test)]
use bud_vm::poseidon4_hash4;
#[cfg(test)]
use bud_vm::{field_add_goldilocks, GOLDILOCKS_P};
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

/// Domain tag for field-native Poseidon/Goldilocks keystream expansion.
#[cfg(test)]
const FIELD_KEY_STREAM_TAG: &[u8] = b"BDLM_BUD_FIELD_KEY_STREAM_V1";

/// Domain tag for field-native ciphertext MAC binding.
#[cfg(test)]
const FIELD_MAC_TAG: &[u8] = b"BDLM_BUD_FIELD_MAC_V1";

/// Domain tag for field-native nonce mixing.
#[cfg(test)]
const FIELD_NONCE_TAG: &[u8] = b"BDLM_BUD_FIELD_NONCE_V1";

/// Domain tag for sealed manifest ciphertext roots.
#[cfg(test)]
const FIELD_CIPHER_ROOT_TAG: &[u8] = b"BDLM_BUD_FIELD_CIPHER_ROOT_V1";

/// Domain tag for sealed manifest key commitments.
#[cfg(test)]
const FIELD_KEY_COMMIT_TAG: &[u8] = b"BDLM_BUD_FIELD_KEY_COMMIT_V1";

/// Domain tag for sealed manifest plaintext roots.
#[cfg(test)]
const PLAINTEXT_ROOT_TAG: &[u8] = b"BDLM_BUD_PLAINTEXT_ROOT_V1";

/// Domain tag for sealed manifest owner commitments.
const OWNER_COMMIT_TAG: &[u8] = b"BDLM_BUD_OWNER_COMMIT_V1";

/// Domain tag deriving the owner's consent signing seed from the owner secret.
const OWNER_CONSENT_KEY_TAG: &[u8] = b"BDLM_BUD_OWNER_CONSENT_KEY_V1";

/// Domain tag of the 256-bit consent binding the owner signs.
const CONSENT_BIND_TAG: &[u8] = b"BDLM_BUD_CONSENT_BIND_V2";

/// Encryption profile for B.U.D. sealed objects.
///
/// Convenience: the type of a `SealedObjectManifest` field; `src/ai/execution/blind_compute.rs`
/// carries the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum CipherProfile {
    /// Chunked `XChaCha20-Poly1305` + salted keyed `ContentId`: the only
    /// profile for user content and archives.
    Aead = 0,
    /// Goldilocks field-native Poseidon cipher, for a witness that stays
    /// inside a proof. Never selectable for user content.
    FieldNative = 1,
}

/// Object disclosure visibility level on chain.
///
/// Convenience: the type of a `SealedObjectManifest` field; `src/ai/execution/blind_compute.rs`
/// carries the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum ObjectVisibility {
    /// Encrypted object whose grant capsules remain hidden unless consented.
    Sealed = 0,
    /// Sealed object paired with owner-signed consent proofs.
    Consented = 1,
    /// Publicly readable object.
    Public = 2,
}

/// Manifest committing to ciphertext, plaintext, key and owner of one sealed
/// object. Every field has a verifier: `open_sealed_object_with_profile`
/// checks the version, suite, profile, chunk size, padded length, salt,
/// ciphertext root, key commitment, object commitment, visibility and,
/// after opening, the plaintext root; [`ConsentProof::verify`] checks the
/// owner commitment. Every commitment is salted with the object's salt, and
/// the plaintext root is keyed by the content key, so a manifest says nothing
/// to someone who holds the same file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SealedObjectManifest {
    /// Manifest format version (`SEAL_MANIFEST_VERSION`).
    pub version: u16,
    /// Hash suite identifier (`1` for AEAD/SHA-256, `2` for Goldilocks/Poseidon).
    pub hash_suite: u8,
    /// Cipher profile used to seal the payload.
    pub cipher_profile: CipherProfile,
    /// Chunk length in bytes: [`SEAL_CHUNK_LEN`] for the AEAD profile, `0`
    /// for a field-native witness.
    pub chunk_size: u32,
    /// Sealed payload byte length (salt, chunks and tags).
    pub padded_len: u64,
    /// The object's random salt (the first bytes of the payload).
    pub salt: [u8; SEAL_SALT_LEN],
    /// Root commitment over the outer sealed BOF-1 payload.
    pub ciphertext_root: [u8; 32],
    /// Plaintext commitment keyed by the content key and salted.
    pub plaintext_root: [u8; 32],
    /// Salted commitment over the symmetric object content key.
    pub key_commitment: [u8; 32],
    /// Keyed object commitment (`header.content_digest`).
    pub object_commitment: [u8; 32],
    /// Visibility class of the object.
    pub visibility: ObjectVisibility,
    /// Salted commitment over the owner's consent verification key.
    pub owner_commitment: [u8; 32],
}

/// The manifest format this module writes and reads.
#[cfg(test)]
const SEAL_MANIFEST_VERSION: u16 = 2;

/// Owner consent over one sealed object, for one grantee and one scope.
///
/// The binding is a full 256-bit hash over every field it names, and the
/// owner signs it with the disabled signature profile key whose salted commitment the
/// manifest carries. Holding the manifest is not enough to issue one, and no
/// truncated limb stands in for the binding.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ConsentProof {
    /// Unlinkable consent grant tag checked against `DeletionSet`.
    pub grant_tag: [u8; 32],
    /// Target sealed object commitment.
    pub object_commitment: [u8; 32],
    /// Target object plaintext root bound into compute requests.
    pub plaintext_root: [u8; 32],
    /// Key commitment authorizing use of the sealed object key.
    pub key_commitment: [u8; 32],
    /// Commitment to the authorized grantee / compute operator.
    pub grantee_commitment: [u8; 32],
    /// Scoped permission domain tag (e.g. model ID or modality scope digest).
    pub scope_tag: [u8; 32],
    /// Chain the consent is for.
    pub chain_id: u64,
    /// Epoch deadline after which consent expires.
    pub expires_at_epoch: u64,
    /// The 256-bit binding over all of the above, the manifest's owner
    /// commitment and its salt.
    pub binding: [u8; 32],
    /// The owner's disabled signature profile consent verification key.
    pub owner_public_key: Vec<u8>,
    /// The owner's disabled signature profile signature over `binding`.
    pub owner_signature: Vec<u8>,
}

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
#[cfg(test)]
fn sealed_content_id(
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
pub fn seal_object_as(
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

fn sealed_salt(object: &Object) -> Result<[u8; SEAL_SALT_LEN], SealBudError> {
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

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (lhs, rhs)| acc | (lhs ^ rhs))
        == 0
}

#[cfg(test)]
fn le_u64_from_chunk(chunk: &[u8]) -> u64 {
    chunk.iter().enumerate().fold(0u64, |acc, (idx, &byte)| {
        acc | (u64::from(byte) << (idx * 8))
    })
}

#[cfg(test)]
fn field_limbs_from_digest(digest: &[u8; 32]) -> (u64, u64) {
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    if let Some(first) = digest.get(..8) {
        lo.copy_from_slice(first);
    }
    if let Some(second) = digest.get(8..16) {
        hi.copy_from_slice(second);
    }
    (
        u64::from_le_bytes(lo) % GOLDILOCKS_P,
        u64::from_le_bytes(hi) % GOLDILOCKS_P,
    )
}

#[cfg(test)]
fn derive_field_keystream_word(
    content_key: &ContentKey,
    salt: &[u8; SEAL_SALT_LEN],
    word_index: u64,
) -> u64 {
    let mut k_digest = hash_fields_bytes(&[FIELD_KEY_STREAM_TAG, &content_key.0, salt]);
    let mut n_digest = hash_fields_bytes(&[FIELD_NONCE_TAG, salt, &word_index.to_le_bytes()]);
    let (k0, k1) = field_limbs_from_digest(&k_digest);
    let (n0, n1) = field_limbs_from_digest(&n_digest);
    k_digest.zeroize();
    n_digest.zeroize();
    poseidon4_hash4(k0, k1, n0, n1) % GOLDILOCKS_P
}

#[cfg(test)]
fn compute_field_mac(
    content_key: &ContentKey,
    salt: &[u8; SEAL_SALT_LEN],
    content_digest: &[u8; 32],
    ciphertext_words: &[u8],
) -> [u8; 32] {
    hash_fields_bytes(&[
        FIELD_MAC_TAG,
        &content_key.0,
        salt,
        content_digest,
        ciphertext_words,
    ])
}

/// The plaintext root of a sealed object: keyed by its content key and salted
/// with its salt, so only a key holder can recompute it and the same file
/// sealed twice gets two unrelated roots.
#[must_use]
#[cfg(test)]
fn sealed_plaintext_root(
    content_key: &ContentKey,
    salt: &[u8; SEAL_SALT_LEN],
    content: &[u8],
) -> [u8; 32] {
    hash_fields_bytes(&[PLAINTEXT_ROOT_TAG, &content_key.0, salt, content])
}

/// The salted commitment over a symmetric `ContentKey`.
#[must_use]
#[cfg(test)]
fn sealed_key_commitment(content_key: &ContentKey, salt: &[u8; SEAL_SALT_LEN]) -> [u8; 32] {
    hash_fields_bytes(&[FIELD_KEY_COMMIT_TAG, salt, &content_key.0])
}

/// The owner's consent service key, derived from the owner secret. It is a
/// stateless hash signature key (SLH-DSA-SHAKE-256s), so one owner can sign
/// any number of grants without a counter.
fn owner_consent_key(
    owner_secret: &[u8; 32],
) -> Result<crate::crypto::service_key::ServiceKey, SealBudError> {
    crate::crypto::service_key::ServiceKey::derive(owner_secret, OWNER_CONSENT_KEY_TAG)
        .map_err(|_| SealBudError::ConsentDenied)
}

/// The owner's consent verification key.
///
/// # Errors
///
/// [`SealBudError::ConsentDenied`] if the key cannot be derived.
fn owner_consent_public_key(owner_secret: &[u8; 32]) -> Result<Vec<u8>, SealBudError> {
    owner_consent_key(owner_secret).map(|k| k.public_key().to_vec())
}

/// The salted commitment over the owner's consent verification key.
#[must_use]
fn sealed_owner_commitment(owner_public_key: &[u8], salt: &[u8; SEAL_SALT_LEN]) -> [u8; 32] {
    hash_fields_bytes(&[OWNER_COMMIT_TAG, salt, owner_public_key])
}

#[cfg(test)]
fn encode_inner_padme(content: &[u8], cid: &ContentId) -> Result<Vec<u8>, SealBudError> {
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

fn decode_inner_frame(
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
fn seal_object_field_native(
    content: &[u8],
    content_key: &ContentKey,
    object_salt: [u8; SEAL_SALT_LEN],
) -> Result<Object, SealBudError> {
    let cid = sealed_content_id(content_key, &object_salt, content);
    let mut inner = encode_inner_padme(content, &cid)?;
    let inner_len_u64 = if let Ok(v) = u64::try_from(inner.len()) {
        v
    } else {
        inner.zeroize();
        return Err(SealBudError::EncryptFailed);
    };

    let mut ciphertext_words = Vec::with_capacity((1 + inner.len().div_ceil(7)) * 8);
    let len_ks = derive_field_keystream_word(content_key, &object_salt, 0);
    let enc_len = field_add_goldilocks(inner_len_u64 % GOLDILOCKS_P, len_ks);
    ciphertext_words.extend_from_slice(&enc_len.to_le_bytes());

    for (idx, chunk) in inner.chunks(7).enumerate() {
        let Ok(word_idx) = u64::try_from(idx + 1) else {
            inner.zeroize();
            return Err(SealBudError::EncryptFailed);
        };
        let ks = derive_field_keystream_word(content_key, &object_salt, word_idx);
        let plain_word = le_u64_from_chunk(chunk);
        let cipher_word = field_add_goldilocks(plain_word, ks);
        ciphertext_words.extend_from_slice(&cipher_word.to_le_bytes());
    }
    inner.zeroize();

    let mac = compute_field_mac(content_key, &object_salt, &cid.digest, &ciphertext_words);
    let mut payload = Vec::with_capacity(
        SEAL_SALT_LEN
            .saturating_add(ciphertext_words.len())
            .saturating_add(32),
    );
    payload.extend_from_slice(&object_salt);
    payload.extend_from_slice(&ciphertext_words);
    payload.extend_from_slice(&mac);

    let flags = Flags::from_byte(Flags::SEALED)?;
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

#[cfg(test)]
fn open_sealed_object_field_native(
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
    let min_field_len = SEAL_SALT_LEN.saturating_add(8).saturating_add(32);
    if object.payload.len() < min_field_len {
        return Err(SealBudError::TruncatedPayload);
    }
    meter.charge_bytes(object.payload.len() as u64)?;

    let salt_slice = object
        .payload
        .get(..SEAL_SALT_LEN)
        .ok_or(SealBudError::TruncatedPayload)?;
    let mac_offset = object
        .payload
        .len()
        .checked_sub(32)
        .ok_or(SealBudError::TruncatedPayload)?;
    let ciphertext_words = object
        .payload
        .get(SEAL_SALT_LEN..mac_offset)
        .ok_or(SealBudError::TruncatedPayload)?;
    let mac_slice = object
        .payload
        .get(mac_offset..)
        .ok_or(SealBudError::TruncatedPayload)?;

    let mut salt = [0u8; SEAL_SALT_LEN];
    salt.copy_from_slice(salt_slice);
    let mut actual_mac = [0u8; 32];
    actual_mac.copy_from_slice(mac_slice);

    let expected_mac = compute_field_mac(
        content_key,
        &salt,
        &object.header.content_digest,
        ciphertext_words,
    );
    if !ct_eq_32(&expected_mac, &actual_mac) {
        return Err(SealBudError::DecryptFailed);
    }

    if ciphertext_words.is_empty() || ciphertext_words.len() % 8 != 0 {
        return Err(SealBudError::MalformedInnerFrame);
    }

    let len_bytes_slice = ciphertext_words
        .get(..8)
        .ok_or(SealBudError::MalformedInnerFrame)?;
    let mut len_arr = [0u8; 8];
    len_arr.copy_from_slice(len_bytes_slice);
    let enc_len = u64::from_le_bytes(len_arr);
    if enc_len >= GOLDILOCKS_P {
        return Err(SealBudError::DecryptFailed);
    }
    let len_ks = derive_field_keystream_word(content_key, &salt, 0);
    let inner_len_u64 = field_sub_goldilocks(enc_len, len_ks);
    let inner_len =
        usize::try_from(inner_len_u64).map_err(|_| SealBudError::MalformedInnerFrame)?;

    let body_words = ciphertext_words
        .get(8..)
        .ok_or(SealBudError::MalformedInnerFrame)?;
    let expected_chunks = inner_len.div_ceil(7);
    let expected_body_len = expected_chunks
        .checked_mul(8)
        .ok_or(SealBudError::MalformedInnerFrame)?;
    if body_words.len() != expected_body_len {
        return Err(SealBudError::MalformedInnerFrame);
    }

    let mut decoded = Vec::with_capacity(body_words.len());
    for (idx, word_bytes) in body_words.as_chunks::<8>().0.iter().enumerate() {
        let cipher_word = u64::from_le_bytes(*word_bytes);
        if cipher_word >= GOLDILOCKS_P {
            decoded.zeroize();
            return Err(SealBudError::DecryptFailed);
        }
        let Ok(word_idx) = u64::try_from(idx + 1) else {
            decoded.zeroize();
            return Err(SealBudError::MalformedInnerFrame);
        };
        let ks = derive_field_keystream_word(content_key, &salt, word_idx);
        let plain_word = field_sub_goldilocks(cipher_word, ks);
        if plain_word >= (1u64 << 56) {
            decoded.zeroize();
            return Err(SealBudError::DecryptFailed);
        }
        let le = plain_word.to_le_bytes();
        if let Some(seven) = le.get(..7) {
            decoded.extend_from_slice(seven);
        }
    }

    let out = (|| -> Result<Vec<u8>, SealBudError> {
        let tail = decoded
            .get(inner_len..)
            .ok_or(SealBudError::MalformedInnerFrame)?;
        if tail.iter().any(|b| *b != 0) {
            return Err(SealBudError::MalformedInnerFrame);
        }
        let inner = decoded
            .get(..inner_len)
            .ok_or(SealBudError::MalformedInnerFrame)?;
        let keys = object_keys(content_key, &salt);
        decode_inner_frame(
            inner,
            object.header.content_digest,
            &keys.id_key,
            Padding::Padme,
            meter,
        )
    })();
    decoded.zeroize();
    out
}

#[cfg(test)]
fn build_manifest(
    object: &Object,
    content: &[u8],
    content_key: &ContentKey,
    owner_secret: &[u8; 32],
    visibility: ObjectVisibility,
    cipher_profile: CipherProfile,
    salt: &[u8; SEAL_SALT_LEN],
) -> Result<SealedObjectManifest, SealBudError> {
    let (hash_suite, chunk_size) = match cipher_profile {
        CipherProfile::Aead => (1u8, SEAL_CHUNK_LEN as u32),
        CipherProfile::FieldNative => (2u8, 0),
    };
    let owner_public_key = owner_consent_public_key(owner_secret)?;
    Ok(SealedObjectManifest {
        version: SEAL_MANIFEST_VERSION,
        hash_suite,
        cipher_profile,
        chunk_size,
        padded_len: object.header.payload_len,
        salt: *salt,
        ciphertext_root: hash_fields_bytes(&[FIELD_CIPHER_ROOT_TAG, &object.payload]),
        plaintext_root: sealed_plaintext_root(content_key, salt, content),
        key_commitment: sealed_key_commitment(content_key, salt),
        object_commitment: object.header.content_digest,
        visibility,
        owner_commitment: sealed_owner_commitment(&owner_public_key, salt),
    })
}

/// Seal user content and return the sealed BOF-1 [`Object`] alongside its
/// [`SealedObjectManifest`]. Only [`CipherProfile::Aead`] is accepted: user
/// content and archives are never sealed field-native.
///
/// # Errors
///
/// Returns [`SealBudError::ProfileRestricted`] for
/// [`CipherProfile::FieldNative`], [`SealBudError::ManifestMismatch`] if
/// `visibility` claims `Public`, or a sealing error.
#[cfg(test)]
fn seal_object_with_profile(
    content: &[u8],
    content_key: &ContentKey,
    owner_secret: &[u8; 32],
    visibility: ObjectVisibility,
    cipher_profile: CipherProfile,
    object_salt: [u8; SEAL_SALT_LEN],
) -> Result<(Object, SealedObjectManifest), SealBudError> {
    if cipher_profile != CipherProfile::Aead {
        return Err(SealBudError::ProfileRestricted);
    }
    if visibility == ObjectVisibility::Public {
        return Err(SealBudError::ManifestMismatch);
    }
    let object = seal_object(content, content_key, object_salt)?;
    let manifest = build_manifest(
        &object,
        content,
        content_key,
        owner_secret,
        visibility,
        cipher_profile,
        &object_salt,
    )?;
    Ok((object, manifest))
}

/// Seal a witness that stays inside a proof (a blind-compute dataset the
/// prover consumes in the field) under [`CipherProfile::FieldNative`]. This
/// is the only door to the field-native profile; it never carries user
/// content meant to be stored or viewed.
///
/// # Errors
///
/// Returns [`SealBudError::ManifestMismatch`] if `visibility` claims
/// `Public`, or a sealing error.
#[cfg(test)]
pub fn seal_proof_witness(
    witness: &[u8],
    content_key: &ContentKey,
    owner_secret: &[u8; 32],
    visibility: ObjectVisibility,
    object_salt: [u8; SEAL_SALT_LEN],
) -> Result<(Object, SealedObjectManifest), SealBudError> {
    if visibility == ObjectVisibility::Public {
        return Err(SealBudError::ManifestMismatch);
    }
    let object = seal_object_field_native(witness, content_key, object_salt)?;
    let manifest = build_manifest(
        &object,
        witness,
        content_key,
        owner_secret,
        visibility,
        CipherProfile::FieldNative,
        &object_salt,
    )?;
    Ok((object, manifest))
}

/// Open and authenticate a sealed BOF-1 [`Object`] against its [`SealedObjectManifest`].
///
/// # Errors
///
/// Returns [`SealBudError`] if manifest roots/commitments mismatch, AEAD or
/// field-native MAC authentication fails, or the sealed content id fails.
#[cfg(test)]
fn open_sealed_object_with_profile(
    object: &Object,
    manifest: &SealedObjectManifest,
    content_key: &ContentKey,
    meter: &mut Meter,
) -> Result<Vec<u8>, SealBudError> {
    let (expected_suite, expected_chunk) = match manifest.cipher_profile {
        CipherProfile::Aead => (1u8, SEAL_CHUNK_LEN as u32),
        CipherProfile::FieldNative => (2u8, 0),
    };
    let salt = sealed_salt(object)?;
    if manifest.version != SEAL_MANIFEST_VERSION
        || manifest.visibility == ObjectVisibility::Public
        || manifest.hash_suite != expected_suite
        || manifest.chunk_size != expected_chunk
        || manifest.padded_len != object.header.payload_len
        || object.header.payload_len != object.payload.len() as u64
        || !ct_eq_32(&manifest.salt, &salt)
        || !ct_eq_32(&manifest.object_commitment, &object.header.content_digest)
        || !ct_eq_32(
            &manifest.key_commitment,
            &sealed_key_commitment(content_key, &salt),
        )
    {
        return Err(SealBudError::ManifestMismatch);
    }
    let observed_cipher_root = hash_fields_bytes(&[FIELD_CIPHER_ROOT_TAG, &object.payload]);
    if !ct_eq_32(&manifest.ciphertext_root, &observed_cipher_root) {
        return Err(SealBudError::ManifestMismatch);
    }
    let plaintext = match manifest.cipher_profile {
        CipherProfile::Aead => open_sealed_object(object, content_key, meter)?,
        CipherProfile::FieldNative => open_sealed_object_field_native(object, content_key, meter)?,
    };
    let observed_plain_root = sealed_plaintext_root(content_key, &salt, &plaintext);
    if !ct_eq_32(&manifest.plaintext_root, &observed_plain_root) {
        return Err(SealBudError::ManifestMismatch);
    }
    Ok(plaintext)
}

/// The 256-bit consent binding over every field a consent names. The
/// plaintext root and key commitment are the manifest's: a consent naming
/// others is refused before its binding is computed.
fn consent_binding(
    chain_id: u64,
    grant_tag: &[u8; 32],
    manifest: &SealedObjectManifest,
    grantee_commitment: &[u8; 32],
    scope_tag: &[u8; 32],
    expires_at_epoch: u64,
) -> [u8; 32] {
    hash_fields_bytes(&[
        CONSENT_BIND_TAG,
        &chain_id.to_le_bytes(),
        grant_tag,
        &manifest.object_commitment,
        &manifest.plaintext_root,
        &manifest.key_commitment,
        &manifest.owner_commitment,
        &manifest.salt,
        grantee_commitment,
        scope_tag,
        &expires_at_epoch.to_le_bytes(),
    ])
}

impl ConsentProof {
    /// Issue owner consent over a [`SealedObjectManifest`]: the owner, holding
    /// the secret whose consent key the manifest commits to, signs the
    /// 256-bit binding.
    ///
    /// # Errors
    ///
    /// Returns [`SealBudError::ConsentDenied`] if `owner_secret` is not the
    /// manifest's owner or signing fails.
    pub fn issue(
        manifest: &SealedObjectManifest,
        owner_secret: &[u8; 32],
        grant_tag: [u8; 32],
        grantee_commitment: [u8; 32],
        scope_tag: [u8; 32],
        chain_id: u64,
        expires_at_epoch: u64,
    ) -> Result<Self, SealBudError> {
        let owner_public_key = owner_consent_public_key(owner_secret)?;
        if !ct_eq_32(
            &sealed_owner_commitment(&owner_public_key, &manifest.salt),
            &manifest.owner_commitment,
        ) {
            return Err(SealBudError::ConsentDenied);
        }
        let binding = consent_binding(
            chain_id,
            &grant_tag,
            manifest,
            &grantee_commitment,
            &scope_tag,
            expires_at_epoch,
        );
        let owner_signature = owner_consent_key(owner_secret)?
            .sign(STORAGE_V2, &binding)
            .map_err(|_| SealBudError::ConsentDenied)?;
        Ok(Self {
            grant_tag,
            object_commitment: manifest.object_commitment,
            plaintext_root: manifest.plaintext_root,
            key_commitment: manifest.key_commitment,
            grantee_commitment,
            scope_tag,
            chain_id,
            expires_at_epoch,
            binding,
            owner_public_key,
            owner_signature,
        })
    }

    /// Verify revocation (`DeletionSet`), expiry, every binding to `manifest`
    /// over the full 256 bits, the owner key against the manifest's salted
    /// owner commitment, and the owner's disabled signature profile signature.
    ///
    /// # Errors
    ///
    /// Returns [`SealBudError::ConsentDenied`] if revoked, expired, unbound or
    /// not signed by the manifest's owner.
    pub fn verify(
        &self,
        deletion_set: &DeletionSet,
        manifest: &SealedObjectManifest,
        current_epoch: u64,
        schemes: &crate::crypto::scheme::SchemeStatusRegistry,
    ) -> Result<(), SealBudError> {
        if deletion_set.is_revoked(&self.grant_tag, &self.object_commitment)
            || current_epoch > self.expires_at_epoch
            || !ct_eq_32(&self.object_commitment, &manifest.object_commitment)
            || !ct_eq_32(&self.plaintext_root, &manifest.plaintext_root)
            || !ct_eq_32(&self.key_commitment, &manifest.key_commitment)
            || !ct_eq_32(
                &sealed_owner_commitment(&self.owner_public_key, &manifest.salt),
                &manifest.owner_commitment,
            )
        {
            return Err(SealBudError::ConsentDenied);
        }
        let expected = consent_binding(
            self.chain_id,
            &self.grant_tag,
            manifest,
            &self.grantee_commitment,
            &self.scope_tag,
            self.expires_at_epoch,
        );
        if !ct_eq_32(&self.binding, &expected) {
            return Err(SealBudError::ConsentDenied);
        }
        crate::crypto::service_key::verify_in(
            schemes,
            &self.owner_public_key,
            STORAGE_V2,
            &self.binding,
            &self.owner_signature,
        )
        .map_err(|_| SealBudError::ConsentDenied)
    }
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
    fn the_same_file_sealed_twice_shares_no_field() {
        let content = b"one file, sealed twice by its owner".repeat(40);
        let key = ContentKey([0x5a; 32]);
        let owner = [0x6b; 32];
        let (a, ma) = seal_object_with_profile(
            &content,
            &key,
            &owner,
            ObjectVisibility::Sealed,
            CipherProfile::Aead,
            [0x01; SEAL_SALT_LEN],
        )
        .unwrap();
        let (b, mb) = seal_object_with_profile(
            &content,
            &key,
            &owner,
            ObjectVisibility::Sealed,
            CipherProfile::Aead,
            [0x02; SEAL_SALT_LEN],
        )
        .unwrap();
        let ea = a.encode().unwrap();
        let eb = b.encode().unwrap();
        let profile = Profile::P0;
        assert_ne!(a.header.content_digest, b.header.content_digest);
        assert_ne!(
            super::super::segment::commit_object(&ea, &profile),
            super::super::segment::commit_object(&eb, &profile)
        );
        assert_ne!(a.payload, b.payload);
        for (x, y) in [
            (ma.salt, mb.salt),
            (ma.ciphertext_root, mb.ciphertext_root),
            (ma.plaintext_root, mb.plaintext_root),
            (ma.key_commitment, mb.key_commitment),
            (ma.object_commitment, mb.object_commitment),
            (ma.owner_commitment, mb.owner_commitment),
        ] {
            assert_ne!(x, y);
        }
        // Someone holding the file cannot recompute the plaintext root
        // without the key.
        let no_key = sealed_plaintext_root(&ContentKey([0; 32]), &ma.salt, &content);
        assert_ne!(no_key, ma.plaintext_root);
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

    #[test]
    fn field_native_is_never_selectable_for_user_content() {
        let payload = b"user content never goes field-native";
        let key = ContentKey([0x55u8; 32]);
        let owner_secret = [0xAAu8; 32];
        assert_eq!(
            seal_object_with_profile(
                payload,
                &key,
                &owner_secret,
                ObjectVisibility::Sealed,
                CipherProfile::FieldNative,
                [0x33u8; SEAL_SALT_LEN],
            ),
            Err(SealBudError::ProfileRestricted)
        );
        // The proof-witness door opens field-native and round-trips.
        let (obj, manifest) = seal_proof_witness(
            payload,
            &key,
            &owner_secret,
            ObjectVisibility::Consented,
            [0x34u8; SEAL_SALT_LEN],
        )
        .unwrap();
        assert_eq!(manifest.cipher_profile, CipherProfile::FieldNative);
        let mut meter = Meter::for_object(1 << 20);
        assert_eq!(
            open_sealed_object_with_profile(&obj, &manifest, &key, &mut meter).unwrap(),
            payload
        );
    }

    #[test]
    fn sealed_profiles_round_trip_and_reject_tamper() {
        let payload =
            b"confidential field-native genomic sequence payload for zero-knowledge inference";
        let key = ContentKey([0x55u8; 32]);
        let wrong_key = ContentKey([0x56u8; 32]);
        let owner_secret = [0xAAu8; 32];
        let salt = [0x33u8; SEAL_SALT_LEN];

        let mut meter = Meter::for_object(1 << 20);
        assert_eq!(
            seal_object_with_profile(
                payload,
                &key,
                &owner_secret,
                ObjectVisibility::Public,
                CipherProfile::Aead,
                salt,
            ),
            Err(SealBudError::ManifestMismatch)
        );
        let (mut obj_bad_hdr, _) = seal_object_with_profile(
            payload,
            &key,
            &owner_secret,
            ObjectVisibility::Sealed,
            CipherProfile::Aead,
            salt,
        )
        .unwrap();
        obj_bad_hdr.header.payload_len = obj_bad_hdr.header.payload_len.saturating_add(1);
        assert_eq!(
            open_sealed_object(&obj_bad_hdr, &key, &mut meter),
            Err(SealBudError::NotSealedObject)
        );

        let sealed = [
            seal_object_with_profile(
                payload,
                &key,
                &owner_secret,
                ObjectVisibility::Consented,
                CipherProfile::Aead,
                salt,
            )
            .unwrap(),
            seal_proof_witness(
                payload,
                &key,
                &owner_secret,
                ObjectVisibility::Consented,
                salt,
            )
            .unwrap(),
        ];
        for (mut obj, manifest) in sealed {
            assert_eq!(obj.header.content_len, 0);
            let mut meter = Meter::for_object(1 << 20);
            let recovered =
                open_sealed_object_with_profile(&obj, &manifest, &key, &mut meter).unwrap();
            assert_eq!(recovered, payload);

            assert_eq!(
                open_sealed_object_with_profile(&obj, &manifest, &wrong_key, &mut meter),
                Err(SealBudError::ManifestMismatch)
            );

            // Corrupt 25% of payload body bytes and require fail-closed rejection.
            let body_start = SEAL_SALT_LEN;
            let body_len = obj.payload.len().saturating_sub(body_start);
            let step = (body_len / 4).max(1);
            for idx in (body_start..obj.payload.len()).step_by(step) {
                if let Some(byte) = obj.payload.get_mut(idx) {
                    *byte ^= 0xFF;
                }
            }
            assert!(open_sealed_object_with_profile(&obj, &manifest, &key, &mut meter).is_err());
        }
    }

    #[test]
    fn consent_binds_256_bits_and_only_the_owner_signs_it() {
        let payload = b"private telemetry batch for consented analytics";
        let key = ContentKey([0x71u8; 32]);
        let owner_secret = [0x81u8; 32];
        let (_obj, manifest) = seal_object_with_profile(
            payload,
            &key,
            &owner_secret,
            ObjectVisibility::Consented,
            CipherProfile::Aead,
            [0x19u8; SEAL_SALT_LEN],
        )
        .unwrap();

        let grant_tag = [0x44u8; 32];
        let grantee = [0x77u8; 32];
        let scope = [0x99u8; 32];
        // Someone holding only the manifest cannot issue consent.
        assert!(matches!(
            ConsentProof::issue(
                &manifest,
                &[0x82; 32],
                grant_tag,
                grantee,
                scope,
                45261,
                1_000
            ),
            Err(SealBudError::ConsentDenied)
        ));
        let consent = ConsentProof::issue(
            &manifest,
            &owner_secret,
            grant_tag,
            grantee,
            scope,
            45261,
            1_000,
        )
        .unwrap();
        let mut deletions = DeletionSet::default();
        assert_eq!(
            consent.verify(
                &deletions,
                &manifest,
                500,
                &crate::crypto::scheme::SchemeStatusRegistry::genesis()
            ),
            Ok(())
        );
        assert_eq!(
            consent.verify(
                &deletions,
                &manifest,
                1_001,
                &crate::crypto::scheme::SchemeStatusRegistry::genesis()
            ),
            Err(SealBudError::ConsentDenied)
        );

        // Every bit of the binding counts: one flipped bit in any field it
        // names, or in the binding itself, is refused.
        let mut tampered = Vec::new();
        for bit in [0usize, 63, 64, 127, 128, 255] {
            let mut c = consent.clone();
            c.binding[bit / 8] ^= 1 << (bit % 8);
            tampered.push(c);
        }
        let mut c = consent.clone();
        c.scope_tag[31] ^= 1;
        tampered.push(c);
        let mut c = consent.clone();
        c.grantee_commitment[0] ^= 0x80;
        tampered.push(c);
        let mut c = consent.clone();
        c.chain_id += 1;
        tampered.push(c);
        for c in &tampered {
            assert_eq!(
                c.verify(
                    &deletions,
                    &manifest,
                    500,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis()
                ),
                Err(SealBudError::ConsentDenied)
            );
        }

        // A key that is not the manifest's owner cannot stand in, even with a
        // valid signature of its own.
        let mut impostor = consent.clone();
        let other = owner_consent_public_key(&[0x82; 32]).unwrap();
        impostor.owner_public_key = other;
        assert_eq!(
            impostor.verify(
                &deletions,
                &manifest,
                500,
                &crate::crypto::scheme::SchemeStatusRegistry::genesis()
            ),
            Err(SealBudError::ConsentDenied)
        );

        deletions.tombstone_grant(grant_tag);
        assert_eq!(
            consent.verify(
                &deletions,
                &manifest,
                500,
                &crate::crypto::scheme::SchemeStatusRegistry::genesis()
            ),
            Err(SealBudError::ConsentDenied)
        );
    }
}
