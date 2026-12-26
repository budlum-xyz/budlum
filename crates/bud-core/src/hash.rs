use sha2::{Digest, Sha256};
#[must_use]
pub fn calculate_hash(data: &[u8]) -> String {
    hex::encode(calculate_hash_bytes(data))
}
#[must_use]
pub fn calculate_hash_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}
#[must_use]
pub fn hash_fields(fields: &[&[u8]]) -> String {
    hex::encode(hash_fields_bytes(fields))
}
#[must_use]
pub fn hash_fields_bytes(fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.finalize().into()
}

/// [`hash_fields_bytes`] over fields that arrive in pieces: a field is
/// opened with its whole length, then fed, so a file is hashed as one field
/// without being held. The same fields give the same digest.
#[derive(Clone, Default)]
pub struct FieldsHasher {
    hasher: Sha256,
    open: u64,
}

impl FieldsHasher {
    /// An empty preimage.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Absorb one whole field. `false` while an opened field is unfinished.
    pub fn field(&mut self, field: &[u8]) -> bool {
        if self.open != 0 {
            return false;
        }
        self.hasher.update((field.len() as u64).to_le_bytes());
        self.hasher.update(field);
        true
    }

    /// Open a field of `len` bytes, fed by [`Self::update`]. `false` while
    /// another opened field is unfinished.
    pub fn begin(&mut self, len: u64) -> bool {
        if self.open != 0 {
            return false;
        }
        self.hasher.update(len.to_le_bytes());
        self.open = len;
        true
    }

    /// Feed the opened field. `false`, absorbing nothing, for more bytes
    /// than it has left.
    pub fn update(&mut self, bytes: &[u8]) -> bool {
        let n = bytes.len() as u64;
        if n > self.open {
            return false;
        }
        self.hasher.update(bytes);
        self.open -= n;
        true
    }

    /// The digest, or `None` while an opened field is unfinished.
    #[must_use]
    pub fn finish(self) -> Option<[u8; 32]> {
        (self.open == 0).then(|| self.hasher.finalize().into())
    }
}

/// Encode an optional 32-byte root for a hash preimage so that `None` and
/// `Some([0; 32])` stay distinct: one presence byte, then the root or zeros.
///
/// Shared by the block and global-block header preimages, which used to
/// fold an absent root and a present all-zero root into the same 32 zero
/// bytes, so two distinct headers hashed (and signed) identically.
#[must_use]
pub fn presence_tagged(root: Option<[u8; 32]>) -> [u8; 33] {
    let mut tagged = [0u8; 33];
    if let (Some(root), [there, rest @ ..]) = (root, &mut tagged) {
        *there = 1;
        rest.copy_from_slice(&root);
    }
    tagged
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_calculate_hash() {
        let hash1 = calculate_hash(b"hello");
        let hash2 = calculate_hash(b"hello");
        let hash3 = calculate_hash(b"world");
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, hash3);
        assert_eq!(hash1.len(), 64);
    }
    #[test]
    fn test_hash_fields_bytes_prevents_collision() {
        let fields1 = vec![b"a".as_slice(), b"bc".as_slice()];
        let fields2 = vec![b"ab".as_slice(), b"c".as_slice()];
        let hash1 = hash_fields_bytes(&fields1);
        let hash2 = hash_fields_bytes(&fields2);
        assert_ne!(hash1, hash2);
    }
}

#[cfg(test)]
mod fields_hasher_tests {
    use super::*;

    #[test]
    fn a_field_fed_in_pieces_hashes_as_the_whole_field() {
        let content: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let mut h = FieldsHasher::new();
        assert!(h.field(b"tag"));
        assert!(h.begin(content.len() as u64));
        assert!(!h.field(b"early"));
        for piece in content.chunks(777) {
            assert!(h.update(piece));
        }
        assert!(!h.update(b"x"));
        assert_eq!(h.finish(), Some(hash_fields_bytes(&[b"tag", &content])));
        let mut open = FieldsHasher::new();
        assert!(open.begin(3));
        assert!(open.update(b"ab"));
        assert_eq!(open.finish(), None);
    }
}
