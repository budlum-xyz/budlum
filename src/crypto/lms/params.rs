//! LMS and LM-OTS parameter sets (RFC 8554 section 4.1 and 5.1, SHA-256
//! with `m = n = 32`).
//!
//! The work lane registers one set, `LMS_SHA256_M32_H20` over
//! `LMOTS_SHA256_N32_W8` (scheme id `0x0210`). The other heights and
//! Winternitz widths exist so the verifier can read the RFC test vectors and
//! so tests can build small trees; the registry admits only the one set.
//!
//! WIRING: the registered set is read by `src/ldf/` (work-lane key
//! registration and rotation) in this package.

/// Hash output length in bytes (`n` and `m`).
pub const N: usize = 32;
/// Length of the key identifier `I`.
pub const I_LEN: usize = 16;
/// Length of an LMS public key: type, OTS type, `I`, root.
pub const PUBLIC_KEY_LEN: usize = 4 + 4 + I_LEN + N;

/// An LM-OTS parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OtsType {
    /// `LMOTS_SHA256_N32_W1`.
    W1,
    /// `LMOTS_SHA256_N32_W2`.
    W2,
    /// `LMOTS_SHA256_N32_W4`.
    W4,
    /// `LMOTS_SHA256_N32_W8`, the registered width.
    W8,
}

impl OtsType {
    /// The RFC 8554 type code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::W1 => 1,
            Self::W2 => 2,
            Self::W4 => 3,
            Self::W8 => 4,
        }
    }

    /// The parameter set of a type code.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::W1),
            2 => Some(Self::W2),
            3 => Some(Self::W4),
            4 => Some(Self::W8),
            _ => None,
        }
    }

    /// Winternitz width `w` in bits.
    #[must_use]
    pub const fn w(self) -> u32 {
        match self {
            Self::W1 => 1,
            Self::W2 => 2,
            Self::W4 => 4,
            Self::W8 => 8,
        }
    }

    /// Number of chains `p`.
    #[must_use]
    pub const fn p(self) -> usize {
        match self {
            Self::W1 => 265,
            Self::W2 => 133,
            Self::W4 => 67,
            Self::W8 => 34,
        }
    }

    /// Left shift of the checksum `ls`.
    #[must_use]
    pub const fn ls(self) -> u32 {
        match self {
            Self::W1 => 7,
            Self::W2 => 6,
            Self::W4 => 4,
            Self::W8 => 0,
        }
    }

    /// Length of an LM-OTS signature: type, `C`, `p` chain values.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        4 + N * (self.p() + 1)
    }
}

/// An LMS parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LmsType {
    /// `LMS_SHA256_M32_H5`.
    H5,
    /// `LMS_SHA256_M32_H10`.
    H10,
    /// `LMS_SHA256_M32_H15`.
    H15,
    /// `LMS_SHA256_M32_H20`, the registered height.
    H20,
    /// `LMS_SHA256_M32_H25`.
    H25,
}

impl LmsType {
    /// The RFC 8554 type code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::H5 => 5,
            Self::H10 => 6,
            Self::H15 => 7,
            Self::H20 => 8,
            Self::H25 => 9,
        }
    }

    /// The parameter set of a type code.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            5 => Some(Self::H5),
            6 => Some(Self::H10),
            7 => Some(Self::H15),
            8 => Some(Self::H20),
            9 => Some(Self::H25),
            _ => None,
        }
    }

    /// Tree height `h`.
    #[must_use]
    pub const fn h(self) -> u32 {
        match self {
            Self::H5 => 5,
            Self::H10 => 10,
            Self::H15 => 15,
            Self::H20 => 20,
            Self::H25 => 25,
        }
    }

    /// Number of leaves, `2^h`.
    #[must_use]
    pub const fn leaves(self) -> u32 {
        1u32 << self.h()
    }

    /// Length of an LMS signature under OTS type `ots`.
    #[must_use]
    pub const fn signature_len(self, ots: OtsType) -> usize {
        4 + ots.signature_len() + 4 + N * self.h() as usize
    }
}

/// The work lane's registered parameter set.
pub const WORK_LANE_LMS: LmsType = LmsType::H20;
/// The work lane's registered LM-OTS width.
pub const WORK_LANE_OTS: OtsType = OtsType::W8;

/// Share of the leaves after which a work-lane key must be rotated, in basis
/// points (90 percent).
pub const ROTATION_THRESHOLD_BPS: u64 = 9_000;

/// Whether a key whose next counter is `next_q` has crossed the rotation
/// threshold of its tree.
#[must_use]
pub const fn must_rotate(lms: LmsType, next_q: u32) -> bool {
    (next_q as u64) * 10_000 >= (lms.leaves() as u64) * ROTATION_THRESHOLD_BPS
}

#[cfg(test)]
mod params_tests {
    use super::*;

    #[test]
    fn the_registered_set_has_the_published_lengths() {
        assert_eq!(PUBLIC_KEY_LEN, 56);
        assert_eq!(WORK_LANE_OTS.signature_len(), 4 + 32 + 34 * 32);
        assert_eq!(WORK_LANE_LMS.signature_len(WORK_LANE_OTS), 1_772);
        assert_eq!(WORK_LANE_LMS.leaves(), 1 << 20);
    }

    #[test]
    fn type_codes_round_trip() {
        for t in [
            LmsType::H5,
            LmsType::H10,
            LmsType::H15,
            LmsType::H20,
            LmsType::H25,
        ] {
            assert_eq!(LmsType::from_code(t.code()), Some(t));
        }
        for t in [OtsType::W1, OtsType::W2, OtsType::W4, OtsType::W8] {
            assert_eq!(OtsType::from_code(t.code()), Some(t));
        }
        assert_eq!(LmsType::from_code(4), None);
        assert_eq!(OtsType::from_code(0), None);
    }

    #[test]
    fn rotation_starts_at_ninety_percent() {
        let leaves = LmsType::H20.leaves();
        let threshold = (u64::from(leaves) * 9 / 10) as u32;
        assert!(!must_rotate(LmsType::H20, threshold - 1));
        assert!(must_rotate(LmsType::H20, threshold + 1));
        assert!(!must_rotate(LmsType::H5, 28));
        assert!(must_rotate(LmsType::H5, 29));
    }
}
