//! The two hash families of locked dual finality.
//!
//! The signing lane (A) hashes with SHAKE-256: its BPQS-2 signatures, the
//! vote and proposal commitments and the commitment tree. The work lane (B)
//! hashes with SHA-256: its LMS signatures, the delay ladder and the digests
//! it signs. Every input starts with a length-prefixed domain tag and every
//! variable-length field a caller adds is length-prefixed by the caller.

use sha2::{Digest, Sha256};

/// SHAKE-256 (32 bytes) of a tagged input.
pub(crate) fn shake_tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let len = [tag.len() as u8];
    let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 2);
    all.push(&len);
    all.push(tag);
    all.extend_from_slice(parts);
    budlum_bpqs::shake256(&all)
}

/// SHA-256 of a tagged input.
pub(crate) fn sha_tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([tag.len() as u8]);
    hasher.update(tag);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// SHA-256 of raw bytes.
pub(crate) fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// SHAKE-256 (32 bytes) of raw bytes.
pub(crate) fn shake(bytes: &[u8]) -> [u8; 32] {
    budlum_bpqs::shake256(&[bytes])
}

/// A `u32` length prefix for a variable-length field.
pub(crate) fn len32(bytes: &[u8]) -> [u8; 4] {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes()
}
