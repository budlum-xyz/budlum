//! Lane keys and lane signatures.
//!
//! Lane A (the stake lane) signs with BPQS over SHAKE-256 and lane B (the
//! work lane) signs with LMS over SHA-256 (`budlum_bpqs`). Both are hash
//! signatures in two different hash families: breaking one LDF attestation
//! needs a break of both SHAKE-256 and SHA-256 (the two independent
//! assumptions principle). There is no lattice signature on this path.

use budlum_bpqs::lms::{self, LmsHeight, LmsPublicKey, LmsSigner};
use budlum_bpqs::params::ParamsTestFast;
use budlum_bpqs::sign::{verify_at_height, BpqsPublicKey, BpqsSignature, BpqsSigner};
use budlum_bpqs::{CanonicalHash, EpochWindow, ParamsL5};
use serde::{Deserialize, Serialize};

use crate::core::hash::hash_fields_bytes;

/// One of the two local lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Lane {
    /// The stake lane: the PoS validators that propose and vote.
    A,
    /// The work lane: `WORK_VALIDATOR` members that lock and attest.
    B,
}

impl Lane {
    /// The byte that separates the lanes in every signed message.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::A => 0xA0,
            Self::B => 0xB0,
        }
    }
}

/// The BPQS parameter row of a lane A key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BpqsRow {
    /// The production row (`N = 32`, 2^16 epochs).
    L5,
    /// The 16-epoch test row. Refused by every network genesis.
    TestFast,
}

/// The public key of one lane member.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LaneKey {
    /// Lane A: a BPQS (SHAKE-256) epoch-tree root and its epoch window in
    /// blocks.
    Bpqs {
        /// The parameter row.
        row: BpqsRow,
        /// The epoch-tree root.
        root: [u8; 32],
        /// Blocks per BPQS epoch.
        window: u64,
    },
    /// Lane B: an LMS (SHA-256) public key in the RFC 8554 encoding.
    Lms {
        /// The 56-byte public key.
        public_key: Vec<u8>,
    },
}

/// Why a lane signature was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneSigError {
    /// The key belongs to the other lane.
    WrongLane,
    /// The key or the signature is malformed.
    Malformed(&'static str),
    /// The signature did not verify.
    Rejected,
}

/// The largest encoded lane key: an LMS public key with its prefixes.
pub const MAX_LANE_KEY_BYTES: usize = 128;

impl LaneKey {
    /// The canonical encoding a validator registration and the state carry.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        use bincode::Options;
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(self)
            .unwrap_or_default()
    }

    /// Decode a lane key.
    ///
    /// # Errors
    ///
    /// [`LaneSigError::Malformed`] when the bytes are not one lane key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LaneSigError> {
        use bincode::Options;
        if bytes.is_empty() || bytes.len() > MAX_LANE_KEY_BYTES {
            return Err(LaneSigError::Malformed("lane key length"));
        }
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_LANE_KEY_BYTES as u64)
            .deserialize(bytes)
            .map_err(|_| LaneSigError::Malformed("lane key"))
    }

    /// Whether `bytes` decode to one lane A (BPQS) key, the key a
    /// validator registers.
    #[must_use]
    pub fn is_lane_a(bytes: &[u8]) -> bool {
        Self::from_bytes(bytes).is_ok_and(|key| key.lane() == Lane::A)
    }

    /// The lane this key signs for.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        match self {
            Self::Bpqs { .. } => Lane::A,
            Self::Lms { .. } => Lane::B,
        }
    }

    /// Whether a network genesis may carry this key.
    #[must_use]
    pub fn is_production(&self) -> bool {
        match self {
            Self::Bpqs { row, .. } => *row == BpqsRow::L5,
            Self::Lms { public_key } => {
                LmsPublicKey::from_bytes(public_key).is_ok_and(|pk| pk.height != LmsHeight::H5)
            }
        }
    }

    /// The key's digest, the value its lane set commits.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        match self {
            Self::Bpqs { row, root, window } => hash_fields_bytes(&[
                b"BDLM_LANE_KEY_V1",
                &[Lane::A.tag(), *row as u8],
                root,
                &window.to_le_bytes(),
            ]),
            Self::Lms { public_key } => {
                hash_fields_bytes(&[b"BDLM_LANE_KEY_V1", &[Lane::B.tag()], public_key])
            }
        }
    }

    /// Verify `signature` over `message` for chain height `height`.
    ///
    /// Returns the LMS leaf for a lane B signature (the chain keeps each
    /// member's leaf counter and refuses a leaf that is not above the last
    /// one), and `None` for lane A, whose BPQS epoch is fixed by the height.
    ///
    /// # Errors
    ///
    /// [`LaneSigError`] when the signature does not verify.
    pub fn verify(
        &self,
        height: u64,
        message: &[u8],
        signature: &[u8],
    ) -> Result<Option<u32>, LaneSigError> {
        match self {
            Self::Bpqs { row, root, window } => {
                let window = EpochWindow(*window);
                match row {
                    BpqsRow::L5 => {
                        let pk = BpqsPublicKey::<ParamsL5>::from_parts(
                            *root,
                            window,
                            <ParamsL5 as budlum_bpqs::BpqsParams>::NAME,
                        );
                        let sig = BpqsSignature::<ParamsL5>::from_bytes(signature)
                            .map_err(|_| LaneSigError::Malformed("bpqs signature"))?;
                        verify_at_height::<CanonicalHash, ParamsL5>(&pk, height, message, &sig)
                            .map_err(|_| LaneSigError::Rejected)?;
                    }
                    BpqsRow::TestFast => {
                        let pk = BpqsPublicKey::<ParamsTestFast>::from_parts(
                            *root,
                            window,
                            <ParamsTestFast as budlum_bpqs::BpqsParams>::NAME,
                        );
                        let sig = BpqsSignature::<ParamsTestFast>::from_bytes(signature)
                            .map_err(|_| LaneSigError::Malformed("bpqs signature"))?;
                        verify_at_height::<CanonicalHash, ParamsTestFast>(
                            &pk, height, message, &sig,
                        )
                        .map_err(|_| LaneSigError::Rejected)?;
                    }
                }
                Ok(None)
            }
            Self::Lms { public_key } => {
                let pk = LmsPublicKey::from_bytes(public_key)
                    .map_err(|_| LaneSigError::Malformed("lms public key"))?;
                lms::verify(&pk, message, signature)
                    .map(Some)
                    .map_err(|e| match e {
                        lms::LmsError::BadEncoding => LaneSigError::Malformed("lms signature"),
                        _ => LaneSigError::Rejected,
                    })
            }
        }
    }
}

/// A lane member's signing key.
pub enum LaneSigner {
    /// Lane A, production row.
    BpqsL5(Box<BpqsSigner<ParamsL5, CanonicalHash>>),
    /// Lane A, test row.
    BpqsTestFast(Box<BpqsSigner<ParamsTestFast, CanonicalHash>>),
    /// Lane B.
    Lms(Box<LmsSigner>),
}

impl std::fmt::Debug for LaneSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaneSigner")
            .field("key", &self.key())
            .finish_non_exhaustive()
    }
}

impl LaneSigner {
    /// A lane A signer on the test row that has never signed. Its epoch
    /// window is `window` blocks: one signature per epoch.
    ///
    /// # Errors
    ///
    /// The BPQS key generation error, as text.
    pub fn bpqs_test(seed: [u8; 32], window: u64) -> Result<Self, String> {
        BpqsSigner::<ParamsTestFast, CanonicalHash>::fresh_device(seed, EpochWindow(window))
            .map(|s| Self::BpqsTestFast(Box::new(s)))
            .map_err(|e| format!("{e:?}"))
    }

    /// A lane A signer on the production row that has never signed.
    ///
    /// # Errors
    ///
    /// The BPQS key generation error, as text.
    pub fn bpqs_l5(seed: [u8; 32], window: u64) -> Result<Self, String> {
        BpqsSigner::<ParamsL5, CanonicalHash>::fresh_device(seed, EpochWindow(window))
            .map(|s| Self::BpqsL5(Box::new(s)))
            .map_err(|e| format!("{e:?}"))
    }

    /// The lane A signer of `row` derived from `seed`. Production keys come
    /// from [`BpqsRow::L5`]; the test row exists for tests only.
    ///
    /// # Errors
    ///
    /// The BPQS key generation error, as text.
    pub fn lane_a(row: BpqsRow, seed: [u8; 32], window: u64) -> Result<Self, String> {
        match row {
            BpqsRow::L5 => Self::bpqs_l5(seed, window),
            BpqsRow::TestFast => Self::bpqs_test(seed, window),
        }
    }

    /// A lane B signer that has never signed.
    #[must_use]
    pub fn lms(height: LmsHeight, seed: [u8; 32], identifier: [u8; 16]) -> Self {
        Self::Lms(Box::new(LmsSigner::new(height, seed, identifier)))
    }

    /// A lane B signer that continues at `next_leaf`: the leaves below it
    /// are spent.
    #[must_use]
    pub fn lms_resume(
        height: LmsHeight,
        seed: [u8; 32],
        identifier: [u8; 16],
        next_leaf: u32,
    ) -> Self {
        Self::Lms(Box::new(LmsSigner::resume(
            height, seed, identifier, next_leaf,
        )))
    }

    /// The next unused LMS leaf of a lane B signer; `None` for lane A.
    #[must_use]
    pub fn next_leaf(&self) -> Option<u32> {
        match self {
            Self::Lms(s) => Some(s.next_leaf()),
            _ => None,
        }
    }

    /// The public key.
    #[must_use]
    pub fn key(&self) -> LaneKey {
        match self {
            Self::BpqsL5(s) => LaneKey::Bpqs {
                row: BpqsRow::L5,
                root: s.public().root,
                window: s.public().window.0,
            },
            Self::BpqsTestFast(s) => LaneKey::Bpqs {
                row: BpqsRow::TestFast,
                root: s.public().root,
                window: s.public().window.0,
            },
            Self::Lms(s) => LaneKey::Lms {
                public_key: s.public().to_bytes().to_vec(),
            },
        }
    }

    /// Sign `message` at chain height `height` and spend the one-time key.
    ///
    /// # Errors
    ///
    /// The signer's refusal (spent epoch or spent tree), as text.
    pub fn sign(&mut self, height: u64, message: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::BpqsL5(s) => s
                .sign_at_height(height, message)
                .map(|sig| sig.to_bytes())
                .map_err(|e| format!("{e:?}")),
            Self::BpqsTestFast(s) => s
                .sign_at_height(height, message)
                .map(|sig| sig.to_bytes())
                .map_err(|e| format!("{e:?}")),
            Self::Lms(s) => s.sign(message).map_err(|e| format!("{e:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_lane_verifies_its_own_family_only() {
        let mut a = LaneSigner::bpqs_test([1; 32], 5).unwrap();
        let mut b = LaneSigner::lms(LmsHeight::H5, [2; 32], [3; 16]);
        let (ka, kb) = (a.key(), b.key());
        assert_eq!(ka.lane(), Lane::A);
        assert_eq!(kb.lane(), Lane::B);
        assert!(!ka.is_production());
        assert!(!kb.is_production());
        let sa = a.sign(10, b"subject").unwrap();
        let sb = b.sign(10, b"subject").unwrap();
        assert_eq!(ka.verify(10, b"subject", &sa), Ok(None));
        assert_eq!(kb.verify(10, b"subject", &sb), Ok(Some(0)));
        assert!(ka.verify(10, b"other", &sa).is_err());
        assert!(kb.verify(10, b"other", &sb).is_err());
        assert!(ka.verify(10, b"subject", &sb).is_err());
        assert!(kb.verify(10, b"subject", &sa).is_err());
        assert_ne!(ka.digest(), kb.digest());
        assert_eq!(LaneKey::from_bytes(&ka.to_bytes()), Ok(ka.clone()));
        assert_eq!(LaneKey::from_bytes(&kb.to_bytes()), Ok(kb));
        assert!(LaneKey::from_bytes(&[]).is_err());
        assert!(LaneKey::from_bytes(&[9; 40]).is_err());
    }
}
