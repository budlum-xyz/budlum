//! Sealed objects as the chain and the compute market see them: the manifest
//! a sealed object is offered under and the owner's signed consent.
//!
//! The sealing itself is `crates/bud-core/src/seal.rs`, re-exported here.
//! [`CipherProfile::FieldNative`] is a profile restriction, not a feature: it
//! is never chosen for user content or a long-lived archive
//! (`seal_object_with_profile` refuses it) and only seals a witness that
//! stays inside a proof (`seal_proof_witness`).

pub use bud_core::seal::*;

use super::delete::DeletionSet;
use crate::core::hash::hash_fields_bytes;
use crate::crypto::ctx::STORAGE_V2;
#[cfg(test)]
use {
    super::bof1::{Flags, Header, Object, CODEC_RAW},
    super::content_id::ContentKey,
    super::limits::Profile,
    super::meter::Meter,
    bud_vm::{field_add_goldilocks, field_sub_goldilocks, poseidon4_hash4, GOLDILOCKS_P},
    zeroize::Zeroize,
};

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
        decode_inner_frame(
            inner,
            object.header.content_digest,
            &sealed_id_key(content_key, &salt),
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
}
