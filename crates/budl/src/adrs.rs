//! The 32-byte hash address of FIPS 205 section 4.2.
//!
//! Layout, big-endian throughout:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..4 | layer address |
//! | 4..16 | tree address |
//! | 16..20 | type |
//! | 20..24 | key pair address (WOTS types) or padding |
//! | 24..28 | chain address or tree height |
//! | 28..32 | hash address or tree index |
//!
//! The scheme fills the tree address with the era number (8 bytes) and the
//! profile id (4 bytes), so every chain step is separated by the public seed,
//! the era, the leaf, the chain index and the step index.

/// Address type: one WOTS+ chain step.
pub(crate) const WOTS_HASH: u32 = 0;
/// Address type: compression of the WOTS+ public key.
pub(crate) const WOTS_PK: u32 = 1;
/// Address type: an inner node of the Merkle tree.
pub(crate) const TREE: u32 = 2;
/// Address type: derivation of a WOTS+ chain secret.
pub(crate) const WOTS_PRF: u32 = 5;

/// A FIPS 205 hash address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Adrs([u8; 32]);

impl Adrs {
    /// The address of a tree with the given layer and 96-bit tree address.
    pub(crate) fn new(layer: u32, tree: [u8; 12]) -> Self {
        let mut bytes = [0u8; 32];
        bytes[0..4].copy_from_slice(&layer.to_be_bytes());
        bytes[4..16].copy_from_slice(&tree);
        Self(bytes)
    }

    /// The tree address the scheme uses: era (8 bytes) then profile id.
    pub(crate) fn tree_address(era: u32, profile_id: u32) -> [u8; 12] {
        let mut tree = [0u8; 12];
        tree[0..8].copy_from_slice(&u64::from(era).to_be_bytes());
        tree[8..12].copy_from_slice(&profile_id.to_be_bytes());
        tree
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn set_word(&mut self, offset: usize, value: u32) {
        self.0[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn word(&self, offset: usize) -> u32 {
        let mut w = [0u8; 4];
        w.copy_from_slice(&self.0[offset..offset + 4]);
        u32::from_be_bytes(w)
    }

    /// Set the type and clear the twelve type-specific bytes.
    pub(crate) fn set_type_and_clear(&mut self, ty: u32) {
        self.set_word(16, ty);
        self.0[20..32].fill(0);
    }

    pub(crate) fn set_key_pair(&mut self, leaf: u32) {
        self.set_word(20, leaf);
    }

    pub(crate) fn key_pair(&self) -> u32 {
        self.word(20)
    }

    pub(crate) fn set_chain(&mut self, chain: u32) {
        self.set_word(24, chain);
    }

    pub(crate) fn set_hash(&mut self, step: u32) {
        self.set_word(28, step);
    }

    pub(crate) fn set_tree_height(&mut self, height: u32) {
        self.set_word(24, height);
    }

    pub(crate) fn set_tree_index(&mut self, index: u32) {
        self.set_word(28, index);
    }
}

#[cfg(test)]
mod adrs_tests {
    use super::*;

    #[test]
    fn layout_matches_the_standard() {
        let mut a = Adrs::new(7, Adrs::tree_address(3, 0x0414));
        a.set_type_and_clear(WOTS_HASH);
        a.set_key_pair(9);
        a.set_chain(66);
        a.set_hash(14);
        let b = *a.bytes();
        assert_eq!(&b[0..4], &[0, 0, 0, 7]);
        assert_eq!(&b[4..12], &[0, 0, 0, 0, 0, 0, 0, 3]);
        assert_eq!(&b[12..16], &[0, 0, 0x04, 0x14]);
        assert_eq!(&b[16..20], &[0, 0, 0, 0]);
        assert_eq!(&b[20..24], &[0, 0, 0, 9]);
        assert_eq!(&b[24..28], &[0, 0, 0, 66]);
        assert_eq!(&b[28..32], &[0, 0, 0, 14]);
        a.set_type_and_clear(TREE);
        assert_eq!(&a.bytes()[20..32], &[0u8; 12]);
        assert_eq!(&a.bytes()[0..16], &b[0..16]);
    }
}
