//! Lane keys and lane signatures.
//!
//! Lane A (the stake lane) signs with BUDL-2 over SHAKE-256 and lane B (the
//! work lane) signs with LMS over SHA-256 (`budlum_budl`). A lane A key
//! covers one era of chain epochs (`era_start ..` one tree of leaves on): its
//! leaf map is fixed by the key, the chain keeps the highest epoch it
//! accepted from each member, and a member hands over to its next era's key
//! before the tree runs out. Both are hash
//! signatures in two different hash families: breaking one LDF attestation
//! needs a break of both SHAKE-256 and SHA-256 (the two independent
//! assumptions principle). There is no lattice signature on this path.

use budlum_budl::lms::{self, LmsHeight, LmsPublicKey, LmsSigner};
use budlum_budl::params::ParamsTestFast;
use budlum_budl::sign::{verify_at_height, BudlPublicKey, BudlSignature, BudlSigner};
use budlum_budl::{CanonicalHash, EpochWindow, LeafMap, ParamsL5};
use serde::{Deserialize, Serialize};

use crate::core::hash::hash_fields_bytes;
use crate::crypto::scheme::SchemeId;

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

/// The BUDL parameter row of a lane A key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BudlRow {
    /// The production row (`N = 32`, 2^16 epochs).
    L5,
    /// The 16-epoch test row. Refused by every network genesis.
    TestFast,
}

/// The public key of one lane member.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LaneKey {
    /// Lane A: a BUDL-2 (SHAKE-256) tree root, its epoch window in blocks
    /// and the chain epoch its leaf 0 signs.
    Budl {
        /// The parameter row.
        row: BudlRow,
        /// The epoch-tree root.
        root: [u8; 32],
        /// Blocks per BUDL epoch.
        window: u64,
        /// The chain epoch (`height / window`) leaf 0 signs: the start of
        /// the key's era.
        era_start: u64,
    },
    /// Lane B: an LMS (SHA-256) public key in the RFC 8554 encoding.
    Lms {
        /// The 56-byte public key.
        public_key: Vec<u8>,
    },
}

/// This type is exposed for callers of `from_bytes`, `verify`, which name it in their signatures.
///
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
const MAX_LANE_KEY_BYTES: usize = 128;

impl BudlRow {
    /// The leaves of one tree of the row: the chain epochs one era covers.
    #[must_use]
    pub const fn leaves(self) -> u64 {
        match self {
            Self::L5 => 1u64 << <ParamsL5 as budlum_budl::BudlParams>::T_LOG2,
            Self::TestFast => 1u64 << <ParamsTestFast as budlum_budl::BudlParams>::T_LOG2,
        }
    }

    /// The row's identifier in the scheme table.
    #[must_use]
    pub const fn scheme_id(self) -> SchemeId {
        match self {
            Self::L5 => SchemeId::BUDL2_L5,
            Self::TestFast => SchemeId::BUDL2_TEST,
        }
    }
}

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

    /// Whether `bytes` decode to one lane A (BUDL) key, the key a
    /// validator registers.
    #[must_use]
    pub fn is_lane_a(bytes: &[u8]) -> bool {
        Self::from_bytes(bytes).is_ok_and(|key| key.lane() == Lane::A)
    }

    /// The key's identifier in the scheme table.
    #[must_use]
    pub const fn scheme_id(&self) -> SchemeId {
        match self {
            Self::Budl { row, .. } => row.scheme_id(),
            Self::Lms { .. } => SchemeId::LMS_SHA256,
        }
    }

    /// The leaf map of a lane A key; `None` for lane B, whose leaves are a
    /// counter rather than a function of the height.
    #[must_use]
    pub const fn leaf_map(&self) -> Option<LeafMap> {
        match self {
            Self::Budl {
                row,
                window,
                era_start,
                ..
            } => Some(LeafMap {
                window: EpochWindow(*window),
                era_start: *era_start,
                leaves: row.leaves(),
            }),
            Self::Lms { .. } => None,
        }
    }

    /// The chain epoch a lane A signature at `height` spends; `None` for
    /// lane B and for a zero window.
    #[must_use]
    pub fn chain_epoch(&self, height: u64) -> Option<u64> {
        self.leaf_map().and_then(|map| map.chain_epoch(height).ok())
    }

    /// The lane this key signs for.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        match self {
            Self::Budl { .. } => Lane::A,
            Self::Lms { .. } => Lane::B,
        }
    }

    /// Whether a network genesis may carry this key.
    #[must_use]
    pub fn is_production(&self) -> bool {
        match self {
            Self::Budl { row, .. } => *row == BudlRow::L5,
            Self::Lms { public_key } => {
                LmsPublicKey::from_bytes(public_key).is_ok_and(|pk| pk.height != LmsHeight::H5)
            }
        }
    }

    /// The key's digest, the value its lane set commits.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        match self {
            Self::Budl {
                row,
                root,
                window,
                era_start,
            } => hash_fields_bytes(&[
                b"BDLM_LANE_KEY_V1",
                &[Lane::A.tag(), *row as u8],
                root,
                &window.to_le_bytes(),
                &era_start.to_le_bytes(),
            ]),
            Self::Lms { public_key } => {
                hash_fields_bytes(&[b"BDLM_LANE_KEY_V1", &[Lane::B.tag()], public_key])
            }
        }
    }

    /// Whether both records name one signing tree, whatever window or era
    /// each of them claims for it.
    #[must_use]
    pub fn same_signer(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Budl { root: a, .. }, Self::Budl { root: b, .. }) => a == b,
            (Self::Lms { public_key: a }, Self::Lms { public_key: b }) => a == b,
            _ => false,
        }
    }

    /// Verify `signature` over `message` for chain height `height`.
    ///
    /// Returns the LMS leaf for a lane B signature (the chain keeps each
    /// member's leaf counter and refuses a leaf that is not above the last
    /// one), and `None` for lane A, whose leaf is fixed by the height and
    /// the key's leaf map ([`LaneKey::chain_epoch`]).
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
            Self::Budl {
                row,
                root,
                window,
                era_start,
            } => {
                let window = EpochWindow(*window);
                match row {
                    BudlRow::L5 => {
                        let pk = BudlPublicKey::<ParamsL5>::from_parts_in_era(
                            *root,
                            window,
                            <ParamsL5 as budlum_budl::BudlParams>::NAME,
                            *era_start,
                        );
                        let sig = BudlSignature::<ParamsL5>::from_bytes(signature)
                            .map_err(|_| LaneSigError::Malformed("budl signature"))?;
                        verify_at_height::<CanonicalHash, ParamsL5>(&pk, height, message, &sig)
                            .map_err(|_| LaneSigError::Rejected)?;
                    }
                    BudlRow::TestFast => {
                        let pk = BudlPublicKey::<ParamsTestFast>::from_parts_in_era(
                            *root,
                            window,
                            <ParamsTestFast as budlum_budl::BudlParams>::NAME,
                            *era_start,
                        );
                        let sig = BudlSignature::<ParamsTestFast>::from_bytes(signature)
                            .map_err(|_| LaneSigError::Malformed("budl signature"))?;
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
    BudlL5(Box<BudlSigner<ParamsL5, CanonicalHash>>),
    /// Lane A, test row.
    BudlTestFast(Box<BudlSigner<ParamsTestFast, CanonicalHash>>),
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
    /// This function is exposed for the tests in `src/chain/blockchain.rs`, `src/consensus/ldf/certificate.rs` and 4 more.
    ///
    /// A lane A signer on the test row that has never signed. Its epoch
    /// window is `window` blocks: one signature per epoch.
    ///
    /// # Errors
    ///
    /// The BUDL key generation error, as text.
    pub fn budl_test(seed: [u8; 32], window: u64) -> Result<Self, String> {
        BudlSigner::<ParamsTestFast, CanonicalHash>::fresh_device(seed, EpochWindow(window))
            .map(|s| Self::BudlTestFast(Box::new(s)))
            .map_err(|e| format!("{e:?}"))
    }

    /// A lane A signer on the production row that has never signed.
    ///
    /// # Errors
    ///
    /// The BUDL key generation error, as text.
    fn budl_l5(seed: [u8; 32], window: u64) -> Result<Self, String> {
        BudlSigner::<ParamsL5, CanonicalHash>::fresh_device(seed, EpochWindow(window))
            .map(|s| Self::BudlL5(Box::new(s)))
            .map_err(|e| format!("{e:?}"))
    }

    /// The lane A signer of `row` derived from `seed`. Production keys come
    /// from [`BudlRow::L5`]; the test row exists for tests only.
    ///
    /// # Errors
    ///
    /// The BUDL key generation error, as text.
    pub fn lane_a(row: BudlRow, seed: [u8; 32], window: u64) -> Result<Self, String> {
        match row {
            BudlRow::L5 => Self::budl_l5(seed, window),
            BudlRow::TestFast => Self::budl_test(seed, window),
        }
    }

    /// The lane A signer of `row` for the era starting at chain epoch
    /// `era_start`, with the chain's leaf map as its quota log:
    /// `spent_through` is the highest leaf of this key the chain accepted.
    ///
    /// # Errors
    ///
    /// The BUDL key generation error, as text.
    pub fn lane_a_from_chain(
        row: BudlRow,
        seed: [u8; 32],
        window: u64,
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<Self, String> {
        let window = EpochWindow(window);
        match row {
            BudlRow::L5 => BudlSigner::<ParamsL5, CanonicalHash>::from_chain_log(
                seed,
                window,
                era_start,
                spent_through,
            )
            .map(|s| Self::BudlL5(Box::new(s))),
            BudlRow::TestFast => BudlSigner::<ParamsTestFast, CanonicalHash>::from_chain_log(
                seed,
                window,
                era_start,
                spent_through,
            )
            .map(|s| Self::BudlTestFast(Box::new(s))),
        }
        .map_err(|e| format!("{e:?}"))
    }

    /// The lane A signer of the registered `key` from its seed and its stored
    /// leaf row, without deriving the tree again. `spent_through` is as in
    /// [`Self::lane_a_from_chain`].
    ///
    /// # Errors
    ///
    /// A lane B key, or a row or a seed that does not belong to `key`.
    pub fn lane_a_from_row(
        key: &LaneKey,
        seed: [u8; 32],
        leaf_row: Vec<[u8; 32]>,
        spent_through: Option<u32>,
    ) -> Result<Self, String> {
        let LaneKey::Budl {
            row,
            root,
            window,
            era_start,
        } = key
        else {
            return Err("not a lane A key".into());
        };
        let window = EpochWindow(*window);
        match row {
            BudlRow::L5 => BudlSigner::<ParamsL5, CanonicalHash>::from_leaf_row(
                seed,
                &BudlPublicKey::from_parts_in_era(
                    *root,
                    window,
                    <ParamsL5 as budlum_budl::BudlParams>::NAME,
                    *era_start,
                ),
                leaf_row,
                spent_through,
            )
            .map(|s| Self::BudlL5(Box::new(s))),
            BudlRow::TestFast => BudlSigner::<ParamsTestFast, CanonicalHash>::from_leaf_row(
                seed,
                &BudlPublicKey::from_parts_in_era(
                    *root,
                    window,
                    <ParamsTestFast as budlum_budl::BudlParams>::NAME,
                    *era_start,
                ),
                leaf_row,
                spent_through,
            )
            .map(|s| Self::BudlTestFast(Box::new(s))),
        }
        .map_err(|e| format!("{e:?}"))
    }

    /// The leaf row of a lane A signer's tree: public data that
    /// [`Self::lane_a_from_row`] takes back. Empty for lane B.
    #[must_use]
    pub fn leaf_row(&self) -> &[[u8; 32]] {
        match self {
            Self::BudlL5(s) => s.leaf_row(),
            Self::BudlTestFast(s) => s.leaf_row(),
            Self::Lms(_) => &[],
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

    /// Make a lane B signer continue at `leaf`, unless it is above it
    /// already. A lane A signer is left alone: its leaf follows from the
    /// height.
    pub fn skip_to_leaf(&mut self, leaf: u32) {
        if let Self::Lms(s) = self {
            s.skip_to(leaf);
        }
    }

    /// `(left, total)` LMS leaves of a lane B signer; `None` for lane A.
    /// A leaf signs once, so `left` is the number of lane B signatures this
    /// key can still give before the member must register a new one.
    #[must_use]
    pub fn lms_leaves(&self) -> Option<(u32, u32)> {
        match self {
            Self::Lms(s) => Some((s.remaining(), s.public().height.leaves())),
            _ => None,
        }
    }

    /// The public key.
    #[must_use]
    pub fn key(&self) -> LaneKey {
        match self {
            Self::BudlL5(s) => LaneKey::Budl {
                row: BudlRow::L5,
                root: s.public().root,
                window: s.public().window.0,
                era_start: s.public().era_start,
            },
            Self::BudlTestFast(s) => LaneKey::Budl {
                row: BudlRow::TestFast,
                root: s.public().root,
                window: s.public().window.0,
                era_start: s.public().era_start,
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
            Self::BudlL5(s) => s
                .sign_at_height(height, message)
                .map(|sig| sig.to_bytes())
                .map_err(|e| format!("{e:?}")),
            Self::BudlTestFast(s) => s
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
        let mut a = LaneSigner::budl_test([1; 32], 5).unwrap();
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
        assert_eq!(LaneKey::from_bytes(&kb.to_bytes()), Ok(kb.clone()));
        assert!(LaneKey::from_bytes(&[]).is_err());
        assert!(LaneKey::from_bytes(&[9; 40]).is_err());
        assert_eq!(ka.scheme_id(), SchemeId::BUDL2_TEST);
        assert_eq!(kb.scheme_id(), SchemeId::LMS_SHA256);
    }

    #[test]
    fn a_lane_a_key_hands_over_to_its_next_era() {
        let leaves = BudlRow::TestFast.leaves();
        let mut era0 = LaneSigner::budl_test([1; 32], 5).unwrap();
        let mut era1 =
            LaneSigner::lane_a_from_chain(BudlRow::TestFast, [1; 32], 5, leaves, None).unwrap();
        let (k0, k1) = (era0.key(), era1.key());
        assert_eq!(k0.leaf_map().unwrap().era_end(), leaves);
        assert_eq!(k1.leaf_map().unwrap().era_start, leaves);
        assert_ne!(k0.digest(), k1.digest());
        // Each key signs its own era only.
        let last = (leaves - 1) * 5;
        let first = leaves * 5;
        let s0 = era0.sign(last, b"subject").unwrap();
        assert_eq!(k0.verify(last, b"subject", &s0), Ok(None));
        assert!(era0.sign(first, b"subject").is_err());
        let s1 = era1.sign(first, b"subject").unwrap();
        assert_eq!(k1.verify(first, b"subject", &s1), Ok(None));
        assert!(k0.verify(first, b"subject", &s1).is_err());
        assert_eq!(k1.chain_epoch(first), Some(leaves));
        // A restart resumes from the chain's leaf map above the leaf it holds.
        let mut restarted =
            LaneSigner::lane_a_from_chain(BudlRow::TestFast, [1; 32], 5, leaves, Some(0)).unwrap();
        assert_eq!(restarted.key(), k1);
        assert!(restarted.sign(first, b"other").is_err());
        assert!(restarted.sign(first + 5, b"next").is_ok());
    }

    #[test]
    fn overlapping_eras_sign_one_position_with_one_digest() {
        // Era 0 covers chain epochs 0..16, the handover key 10..26: both hold
        // the seed of epoch 12. One subject there signs the same Winternitz
        // digest under either key, so the overlap spends no one-time key twice.
        let mut old = LaneSigner::budl_test([4; 32], 5).unwrap();
        let mut new =
            LaneSigner::lane_a_from_chain(BudlRow::TestFast, [4; 32], 5, 10, None).unwrap();
        let a = old.sign(60, b"subject").unwrap();
        let b = new.sign(60, b"subject").unwrap();
        // Bytes 4..20 are the randomizer, then the Winternitz segments; only
        // the leaf index and the auth path differ.
        let chains = 20..20 + 67 * 32;
        assert_eq!(a[chains.clone()], b[chains]);
        assert_ne!(a[0..4], b[0..4]);
        assert_eq!(old.key().verify(60, b"subject", &a), Ok(None));
        assert_eq!(new.key().verify(60, b"subject", &b), Ok(None));
    }
}
