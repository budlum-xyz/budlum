//! Parameters: FIPS 205 category 5 building blocks and the four tree heights.
//!
//! The Winternitz layer is the one of SLH-DSA-SHAKE-256s: `n = 32`,
//! `lg_w = 4`, `len1 = 64`, `len2 = 3`, `len = 67`. Only the height of the
//! single Merkle tree changes between profiles.
//!
//! WIRING: the signing lane of the node (`src/ldf`) drives this crate; items
//! only a test vector or an independent verifier reaches are public for them.

use crate::error::Error;

/// Hash output length in bytes.
pub const N: usize = 32;
/// log2 of the Winternitz parameter.
pub const LG_W: u32 = 4;
/// Winternitz parameter.
pub const W: u32 = 1 << LG_W;
/// Message digits.
pub const LEN1: usize = 64;
/// Checksum digits.
pub const LEN2: usize = 3;
/// Chains per one-time key.
pub const LEN: usize = LEN1 + LEN2;
/// Bytes of the era and leaf fields in front of a signature.
const HEADER: usize = 4 + 4;
/// Management leaves at the start of every tree.
pub const MANAGEMENT_LEAVES: u32 = 4;

/// One registered BPQS-2 profile: a scheme id and a tree height.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Profile {
    scheme_id: u16,
    tree_height: u32,
}

impl Profile {
    /// Validator profile, height 24 (scheme `0x0411`).
    pub const H24: Profile = Profile {
        scheme_id: 0x0411,
        tree_height: 24,
    };
    /// Validator profile, height 20 (scheme `0x0412`): first era and light validators.
    pub const H20: Profile = Profile {
        scheme_id: 0x0412,
        tree_height: 20,
    };
    /// Account profile, height 16 (scheme `0x0413`).
    pub const H16: Profile = Profile {
        scheme_id: 0x0413,
        tree_height: 16,
    };
    /// Account profile, height 12 (scheme `0x0414`), the account default.
    pub const H12: Profile = Profile {
        scheme_id: 0x0414,
        tree_height: 12,
    };

    /// The four registered profiles, in scheme id order.
    pub const REGISTERED: [Profile; 4] = [Self::H24, Self::H20, Self::H16, Self::H12];

    /// The profile a scheme id names. A scheme is named, never inferred
    /// from a length.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownProfile`] for any id that is not one of the four.
    pub fn from_scheme_id(id: u16) -> Result<Self, Error> {
        Self::REGISTERED
            .into_iter()
            .find(|p| p.scheme_id == id)
            .ok_or(Error::UnknownProfile(id))
    }

    /// A small profile for tests and measurements. It carries a scheme id in
    /// the private range `0xFFxx`, which the registry never accepts.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownProfile`] when the height is outside `3..=10`.
    pub fn test_only(tree_height: u32) -> Result<Self, Error> {
        if !(3..=10).contains(&tree_height) {
            return Err(Error::UnknownProfile(0xFF00));
        }
        let scheme_id = 0xFF00 | u16::try_from(tree_height).unwrap_or(0);
        Ok(Self {
            scheme_id,
            tree_height,
        })
    }

    /// The scheme id.
    pub fn scheme_id(self) -> u16 {
        self.scheme_id
    }

    /// The tree height.
    pub fn tree_height(self) -> u32 {
        self.tree_height
    }

    /// Leaves in one tree.
    pub fn leaves(self) -> u64 {
        1u64 << self.tree_height
    }

    /// Exact wire length of a signature.
    pub fn signature_len(self) -> usize {
        HEADER + N + LEN * N + N * self.tree_height as usize
    }

    /// The profile id written into the hash address.
    pub(crate) fn profile_id(self) -> u32 {
        u32::from(self.scheme_id)
    }
}

#[cfg(test)]
mod params_tests {
    use super::*;

    #[test]
    fn wire_lengths_are_exact() {
        assert_eq!(Profile::H12.signature_len(), 2_568);
        assert_eq!(Profile::H16.signature_len(), 2_696);
        assert_eq!(Profile::H20.signature_len(), 2_824);
        assert_eq!(Profile::H24.signature_len(), 2_952);
    }

    #[test]
    fn scheme_ids_round_trip_and_unknown_ids_refuse() {
        for p in Profile::REGISTERED {
            assert_eq!(Profile::from_scheme_id(p.scheme_id()), Ok(p));
        }
        assert_eq!(
            Profile::from_scheme_id(0x0401),
            Err(Error::UnknownProfile(0x0401))
        );
        let t = Profile::test_only(4).expect("small height");
        assert!(Profile::from_scheme_id(t.scheme_id()).is_err());
        assert!(Profile::test_only(11).is_err());
    }

    #[test]
    fn winternitz_layer_is_category_five() {
        assert_eq!(W, 16);
        assert_eq!(LEN, 67);
        assert_eq!(LEN1 * LG_W as usize, 8 * N);
    }
}
