//! B.U.D. content addressing, the browser side.
//!
//! The **same** definition as the public content id in `budlum-core`
//! (`crates/bud-core/src/content_id.rs`): the digest of a public object is the
//! plain SHA-256 of its bytes. The length travels next to the digest on the
//! chain; the browser compares the digest, which already commits to the
//! length.
//!
//! # Why a copy and not a dependency
//!
//! If the browser depended on `budlum-core` it would also pull in libp2p,
//! tokio, jsonrpsee and sled, and that graph is unwanted inside a browser's
//! trust boundary. The price is that the two copies can drift apart, and that
//! price is not left unpaid: the `explorer-name-rule-parity` gate measures in CI
//! that both definitions hash the bytes with plain SHA-256 and carry the same
//! pinned vector.
//! The copy is not free, it is measured.
//!
//! # Verification is an equality check, not a signature check
//!
//! If the hash of the fetched bytes equals the expected identity, the bytes are
//! correct. The browser never has to decide whom to trust: a node can at most
//! refuse to serve, it cannot lie.

use sha2::{Digest, Sha256};

/// Length-prefixed field hash, mirroring `budlum-core::core::hash::hash_fields_bytes`.
///
/// Without the length prefix `["a","bc"]` and `["ab","c"]` would hash the same
/// byte sequence and two different contents would share the same identity.
#[must_use]
pub fn hash_fields_bytes(fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.finalize().into()
}

/// The canonical content identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentId(pub [u8; 32]);

impl ContentId {
    /// The `ContentId` of a public byte string.
    #[must_use]
    pub fn of(chunk: &[u8]) -> Self {
        ContentId(Sha256::digest(chunk).into())
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Reads from a 64-character hex string.
    ///
    /// # Errors
    ///
    /// If the length is not 64, or the input is not hex.
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s).map_err(|e| e.to_string())?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| String::from("a ContentId has to be 32 bytes"))?;
        Ok(ContentId(arr))
    }
}

impl std::fmt::Display for ContentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

/// Identity comparison after an object's bytes have been fetched.
///
/// The comparison is not constant-time and does not need to be: both sides are
/// public. Nothing here is secret, so there is nothing to leak.
#[must_use]
///
/// Convenience: the one-line identity check for the fetch path that
/// compares a reassembled object to its address; in-tree callers
/// compare `ContentId`s directly today.
pub fn bytes_match(expected: ContentId, bytes: &[u8]) -> bool {
    ContentId::of(bytes) == expected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_id_is_deterministic() {
        assert_eq!(ContentId::of(b"hello world"), ContentId::of(b"hello world"));
    }

    #[test]
    fn different_bytes_different_id() {
        assert_ne!(ContentId::of(b"a"), ContentId::of(b"b"));
    }

    #[test]
    fn the_core_vector_is_pinned() {
        // This vector is the contract shared with `budlum-core`: the public
        // content id of b"budlum" is its SHA-256 digest. If it changes, one of
        // the two sides has drifted, and that is a bug, not an update.
        let id = ContentId::of(b"budlum");
        assert_eq!(
            id.to_string(),
            "12dae90bf731efb3199f0700c79c4c992a93273df5efbc9e5a6a29563ff917c1"
        );
        assert_eq!(id.0.len(), 32);
    }

    #[test]
    fn length_prefixed_fields_cannot_collide() {
        // `hash_fields_bytes` stays for the proofs that bind several fields:
        // the length prefix keeps ["a","bc"] and ["ab","c"] apart.
        assert_ne!(
            hash_fields_bytes(&[b"a", b"bc"]),
            hash_fields_bytes(&[b"ab", b"c"])
        );
    }

    #[test]
    fn hex_roundtrip() {
        let id = ContentId::of(b"x");
        assert_eq!(ContentId::from_hex(&id.to_string()).unwrap(), id);
        assert_eq!(ContentId::from_hex(&format!("0x{id}")).unwrap(), id);
        assert!(ContentId::from_hex("00").is_err());
    }
}
