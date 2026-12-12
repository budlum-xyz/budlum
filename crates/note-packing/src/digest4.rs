//! 256-bit four-limb Goldilocks digest (`Digest4`) and hash-tagged commitments
//! for `note-packing` V2. A V2 commitment is never a 64-bit single limb and
//! always names the hash it was computed with.

use crate::{is_canonical_field, NoteHash};

/// The hash function a V2 commitment was computed with, carried as its first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CommitmentHash {
    /// Goldilocks width-12 Poseidon (`POSEIDON_G12_V1`).
    PoseidonG12V1 = 0x01,
    /// NIST FIPS 202 SHA3-256 (`SHA3_256_V1`).
    Sha3_256V1 = 0x02,
    /// BLAKE3-256 (`BLAKE3_256_V1`).
    Blake3_256V1 = 0x03,
}

impl CommitmentHash {
    /// Wire byte for this hash.
    ///
    /// WIRING: exposed for BudZero V2 commitment encoders and wallet consent records.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// Decode a hash tag, refusing unknown or zero tag bytes.
    ///
    /// WIRING: exposed for BudZero V2 commitment decoders and wallet consent records.
    #[must_use]
    pub const fn from_byte(tag: u8) -> Option<Self> {
        match tag {
            0x01 => Some(Self::PoseidonG12V1),
            0x02 => Some(Self::Sha3_256V1),
            0x03 => Some(Self::Blake3_256V1),
            _ => None,
        }
    }
}

/// Four canonical Goldilocks field elements (`4 * 64 = 256` bits), replacing
/// 64-bit single-limb commitments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest4([u64; 4]);

impl Digest4 {
    /// Construct a `Digest4` iff every limb is strictly below `GOLDILOCKS_P`
    /// and at least one upper limb is non-zero when checked by callers that
    /// forbid 64-bit-only commitments.
    ///
    /// WIRING: exposed for V2 note, manifest, and consent commitment builders.
    #[must_use]
    pub const fn try_new(limbs: [u64; 4]) -> Option<Self> {
        if is_canonical_field(limbs[0])
            && is_canonical_field(limbs[1])
            && is_canonical_field(limbs[2])
            && is_canonical_field(limbs[3])
        {
            Some(Self(limbs))
        } else {
            None
        }
    }

    /// Return the four canonical Goldilocks limbs.
    ///
    /// WIRING: exposed for in-circuit public-input wiring and V2 state trees.
    #[must_use]
    pub const fn limbs(&self) -> [u64; 4] {
        self.0
    }

    /// True when exactly one limb is non-zero: a 64-bit value padded to a full
    /// digest, in whichever lane it sits (the legacy V1 shape put it in the
    /// first; a shifted copy must not slip past the V2 gates).
    ///
    /// WIRING: exposed for V2 commitment gates that reject 64-bit truncated digests.
    #[must_use]
    pub const fn is_single_limb_truncated(&self) -> bool {
        let mut nonzero = 0u8;
        let mut i = 0;
        while i < 4 {
            if self.0[i] != 0 {
                nonzero += 1;
            }
            i += 1;
        }
        nonzero == 1
    }

    /// Pack the four canonical limbs into 32 little-endian bytes (`NoteHash`).
    ///
    /// WIRING: exposed for V2 note commitment and Merkle root serialization.
    #[must_use]
    pub const fn to_bytes(&self) -> NoteHash {
        let mut out = [0u8; 32];
        let mut limb_idx = 0usize;
        while limb_idx < 4 {
            let le = self.0[limb_idx].to_le_bytes();
            let base = limb_idx * 8;
            let mut b = 0usize;
            while b < 8 {
                out[base + b] = le[b];
                b += 1;
            }
            limb_idx += 1;
        }
        out
    }

    /// Unpack 32 little-endian bytes into four canonical Goldilocks limbs,
    /// returning `None` if any 8-byte limb is `>= GOLDILOCKS_P`.
    ///
    /// WIRING: exposed for V2 commitment deserialization across chain and wallet.
    #[must_use]
    pub fn from_bytes_checked(bytes: &NoteHash) -> Option<Self> {
        let mut limbs = [0u64; 4];
        let mut idx = 0usize;
        while idx < 4 {
            let start = idx * 8;
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[start..start + 8]);
            limbs[idx] = u64::from_le_bytes(buf);
            idx += 1;
        }
        Self::try_new(limbs)
    }
}

/// 33-byte hash-tagged V2 commitment (`[hash_tag, digest[0..32]]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashTaggedCommitment {
    pub hash: CommitmentHash,
    pub digest: NoteHash,
}

impl HashTaggedCommitment {
    /// Build a Poseidon G12 V2 commitment from a canonical `Digest4`, refusing
    /// all-zero and 64-bit single-limb truncated digests.
    ///
    /// WIRING: exposed for V2 privacy note and consent commitment producers.
    #[must_use]
    pub const fn from_poseidon_digest4(d: Digest4) -> Option<Self> {
        if (d.0[0] == 0 && d.0[1] == 0 && d.0[2] == 0 && d.0[3] == 0)
            || d.is_single_limb_truncated()
        {
            return None;
        }
        Some(Self {
            hash: CommitmentHash::PoseidonG12V1,
            digest: d.to_bytes(),
        })
    }

    /// Encode as `[hash_tag, digest[0..32]]`.
    ///
    /// WIRING: exposed for V2 wire encoding.
    #[must_use]
    pub fn encode(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = self.hash.as_byte();
        out[1..].copy_from_slice(&self.digest);
        out
    }

    /// Decode `[hash_tag, digest[0..32]]`, refusing all-zero or 64-bit
    /// zero-padded V1 truncated commitments under every hash and validating
    /// canonical Goldilocks limbs when `hash == PoseidonG12V1`.
    ///
    /// WIRING: exposed for V2 wire decoding.
    #[must_use]
    pub fn decode(raw: &[u8; 33]) -> Option<Self> {
        let hash = CommitmentHash::from_byte(raw[0])?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw[1..]);
        // Refuse an all-zero commitment and a 64-bit commitment padded to
        // 32 bytes in any lane, not only the first, under every hash tag: a
        // digest with fewer than two non-zero lanes carries at most 64 bits.
        let nonzero_lanes = digest
            .chunks_exact(8)
            .filter(|lane| lane.iter().any(|&b| b != 0))
            .count();
        if nonzero_lanes < 2 {
            return None;
        }
        if matches!(hash, CommitmentHash::PoseidonG12V1) {
            let d4 = Digest4::from_bytes_checked(&digest)?;
            if d4.is_single_limb_truncated() {
                return None;
            }
        }
        Some(Self { hash, digest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GOLDILOCKS_P;

    #[test]
    fn digest4_round_trips_and_refuses_non_canonical_limbs() {
        let valid = Digest4::try_new([11, 22, 33, GOLDILOCKS_P - 1]).unwrap();
        let bytes = valid.to_bytes();
        assert_eq!(Digest4::from_bytes_checked(&bytes), Some(valid));

        assert!(Digest4::try_new([0, 0, 0, GOLDILOCKS_P]).is_none());
        let mut bad_bytes = bytes;
        bad_bytes[24..32].copy_from_slice(&GOLDILOCKS_P.to_le_bytes());
        assert_eq!(Digest4::from_bytes_checked(&bad_bytes), None);
    }

    #[test]
    fn hash_tagged_commitment_enforces_hash_and_no_64bit_truncation() {
        let truncated = Digest4::try_new([42, 0, 0, 0]).unwrap();
        assert!(truncated.is_single_limb_truncated());
        assert!(HashTaggedCommitment::from_poseidon_digest4(truncated).is_none());

        let full = Digest4::try_new([42, 7, 9, 13]).unwrap();
        let tagged = HashTaggedCommitment::from_poseidon_digest4(full).unwrap();
        let wire = tagged.encode();
        assert_eq!(wire[0], CommitmentHash::PoseidonG12V1.as_byte());
        assert_eq!(HashTaggedCommitment::decode(&wire), Some(tagged));

        let mut unknown_hash = wire;
        unknown_hash[0] = 0xFF;
        assert_eq!(HashTaggedCommitment::decode(&unknown_hash), None);
    }
}
