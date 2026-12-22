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

use budlum_budl::lms::{self, LmotsType, LmsHeight, LmsPublicKey, LmsSigner};
use budlum_budl::params::ParamsTestFast;
use budlum_budl::sign::{verify_in_slot_range, BudlPublicKey, BudlSignature, BudlSigner};
use budlum_budl::{
    BudlParams, CanonicalHash, EpochWindow, LeafMap, ParamsL5, ParamsL5W8, ParamsTestFastW8,
};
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
    /// The other lane.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    /// The byte that separates the lanes in every signed message.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::A => 0xA0,
            Self::B => 0xB0,
        }
    }
}

/// The role of a lane signature: which of the two leaves of a slot it
/// spends (`leaf = 2 * (slot - era_start) + role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LaneRole {
    /// Role 0, the block message: the proposer seal, the B lock, the spare
    /// proposer's seal.
    Block,
    /// Role 1, the finality message: a checkpoint attestation, a deep-lock
    /// bridge, a liveness beacon.
    Finality,
}

impl LaneRole {
    /// The role number the leaf rule adds.
    #[must_use]
    pub const fn index(self) -> u64 {
        match self {
            Self::Block => 0,
            Self::Finality => 1,
        }
    }
}

/// The roles of a lane key: two leaves per slot.
pub const LANE_ROLES: u64 = 2;

/// The slots one production lane era covers: 2^19 (a 2^20-leaf tree, two
/// leaves a slot).
pub const LANE_ERA_SLOTS: u64 = 1 << 19;

/// The BUDL parameter row of a lane key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BudlRow {
    /// The W=16 row (`N = 32`, 2^16 leaves). Reserved; a protocol decision
    /// may reopen it.
    L5,
    /// The 16-leaf W=16 test row. Refused by every network genesis.
    TestFast,
    /// The production row: hardened BUDL-2 level 5, W=256, 2^20 leaves.
    L5W8,
    /// The 16-leaf W=256 test row. Refused by every network genesis.
    TestFastW8,
}

/// The public key of one lane member.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LaneKey {
    /// A BUDL-2 (SHAKE-256) key: lane A's primary, lane B's spare.
    Budl {
        /// The parameter row.
        row: BudlRow,
        /// The signer parameter `P`: public, the same in every era of one
        /// signer.
        param: [u8; 16],
        /// The epoch-tree root.
        root: [u8; 32],
        /// Blocks per slot (one in production).
        window: u64,
        /// The slot the key's leaf 0 signs: the start of its era.
        era_start: u64,
    },
    /// An LMS (SHA-256) key: lane B's primary, lane A's spare.
    Lms {
        /// The 56-byte public key in the RFC 8554 encoding.
        public_key: Vec<u8>,
        /// The slot the key's leaf 0 signs. LMS eras never overlap.
        era_start: u64,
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
    /// The signature's leaf is not the one the slot rule gives: another
    /// role, or a slot outside the subject and the carrying block.
    WrongLeaf,
    /// The signature did not verify.
    Rejected,
}

/// The largest encoded lane key: an LMS public key with its prefixes.
const MAX_LANE_KEY_BYTES: usize = 128;

impl BudlRow {
    /// The leaves of one tree of the row.
    #[must_use]
    pub const fn leaves(self) -> u64 {
        1u64 << self.t_log2()
    }

    const fn t_log2(self) -> u32 {
        match self {
            Self::L5 => <ParamsL5 as BudlParams>::T_LOG2 as u32,
            Self::TestFast => <ParamsTestFast as BudlParams>::T_LOG2 as u32,
            Self::L5W8 => <ParamsL5W8 as BudlParams>::T_LOG2 as u32,
            Self::TestFastW8 => <ParamsTestFastW8 as BudlParams>::T_LOG2 as u32,
        }
    }

    /// The slots one era of the row covers.
    #[must_use]
    pub const fn era_slots(self) -> u64 {
        self.leaves() / LANE_ROLES
    }

    /// The row's identifier in the scheme table.
    #[must_use]
    pub const fn scheme_id(self) -> SchemeId {
        match self {
            Self::L5 => SchemeId::BUDL2_L5,
            Self::L5W8 => SchemeId::BUDL2_L5_W8,
            Self::TestFast | Self::TestFastW8 => SchemeId::BUDL2_TEST,
        }
    }

    /// Whether a network genesis may carry a key of the row.
    #[must_use]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::L5 | Self::L5W8)
    }
}

fn budl_public<P: BudlParams>(
    param: [u8; 16],
    root: [u8; 32],
    window: u64,
    era_start: u64,
) -> BudlPublicKey<P> {
    BudlPublicKey::<P>::from_parts_in_era(param, root, EpochWindow(window), P::NAME, era_start)
        .with_roles(LANE_ROLES)
}

fn budl_verify_range<P: BudlParams>(
    key: (&[u8; 16], &[u8; 32], u64, u64),
    role: LaneRole,
    slots: (u64, u64),
    message: &[u8],
    signature: &[u8],
) -> Result<(u64, u64), LaneSigError> {
    let (param, root, window, era_start) = key;
    let pk = budl_public::<P>(*param, *root, window, era_start);
    let sig = BudlSignature::<P>::from_bytes(signature)
        .map_err(|_| LaneSigError::Malformed("budl signature"))?;
    let leaf = u64::from(sig.epoch);
    let (_, leaf_role) = pk
        .leaf_map()
        .epoch_and_role_of(sig.epoch)
        .map_err(|_| LaneSigError::WrongLeaf)?;
    if leaf_role != role.index() {
        return Err(LaneSigError::WrongLeaf);
    }
    let slot = verify_in_slot_range::<CanonicalHash, P>(
        &pk,
        role.index(),
        slots.0,
        slots.1,
        message,
        &sig,
    )
    .map_err(|e| match e {
        budlum_budl::error::BudlError::Malformed(_) => LaneSigError::WrongLeaf,
        _ => LaneSigError::Rejected,
    })?;
    Ok((leaf, slot))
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
        let key: Self = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_LANE_KEY_BYTES as u64)
            .deserialize(bytes)
            .map_err(|_| LaneSigError::Malformed("lane key"))?;
        // One encoding per key: trailing bytes would give two lane-set
        // leaves for one signer.
        if key.to_bytes() != bytes {
            return Err(LaneSigError::Malformed("lane key encoding"));
        }
        Ok(key)
    }

    /// Whether `bytes` decode to one lane A primary (BUDL) key, the key a
    /// validator registers.
    #[must_use]
    pub fn is_lane_a(bytes: &[u8]) -> bool {
        Self::from_bytes(bytes).is_ok_and(|key| key.lane() == Lane::A)
    }

    /// The key's identifier in the scheme table.
    #[must_use]
    pub fn scheme_id(&self) -> SchemeId {
        match self {
            Self::Budl { row, .. } => row.scheme_id(),
            Self::Lms { public_key, .. } => match LmsPublicKey::from_bytes(public_key) {
                Ok(pk) if pk.ots == LmotsType::W8 && pk.height == LmsHeight::H10 => {
                    SchemeId::LMS_SHA256_W8_DEVICE
                }
                Ok(pk) if pk.ots == LmotsType::W8 => SchemeId::LMS_SHA256_W8,
                _ => SchemeId::LMS_SHA256,
            },
        }
    }

    /// The slot leaf 0 of the key signs.
    #[must_use]
    pub const fn era_start(&self) -> u64 {
        match self {
            Self::Budl { era_start, .. } | Self::Lms { era_start, .. } => *era_start,
        }
    }

    /// Blocks per slot of the key: the BUDL window, one for LMS.
    #[must_use]
    pub const fn window(&self) -> u64 {
        match self {
            Self::Budl { window, .. } => *window,
            Self::Lms { .. } => 1,
        }
    }

    /// The leaves of the key's tree.
    #[must_use]
    pub fn leaves(&self) -> u64 {
        match self {
            Self::Budl { row, .. } => row.leaves(),
            Self::Lms { public_key, .. } => {
                LmsPublicKey::from_bytes(public_key).map_or(0, |pk| u64::from(pk.height.leaves()))
            }
        }
    }

    /// The two-role slot leaf map of the key. Both families follow the
    /// same rule; a zero window has no map.
    #[must_use]
    pub fn leaf_map(&self) -> Option<LeafMap> {
        let window = self.window();
        if window == 0 {
            return None;
        }
        Some(LeafMap {
            window: EpochWindow(window),
            era_start: self.era_start(),
            leaves: self.leaves(),
            roles: LANE_ROLES,
        })
    }

    /// The slot of chain height `height` under this key's window; `None`
    /// for a zero window.
    #[must_use]
    pub fn chain_epoch(&self, height: u64) -> Option<u64> {
        self.leaf_map().and_then(|map| map.chain_epoch(height).ok())
    }

    /// The first slot past the key's era: where the next era's key starts.
    #[must_use]
    pub fn era_end(&self) -> u64 {
        self.leaf_map()
            .map_or(self.era_start(), |map| map.era_end())
    }

    /// The leaf that signs `role` at the slot of `height`, counted along the
    /// whole lane and not inside the key's tree: a slot has one leaf per
    /// role. The eras of one LMS signer do not overlap, so the count rises
    /// across its trees as it does inside one. `None` for a zero window.
    #[must_use]
    pub fn lane_leaf(&self, height: u64, role: LaneRole) -> Option<u64> {
        let slot = self.chain_epoch(height)?;
        Some(slot.saturating_mul(LANE_ROLES).saturating_add(role.index()))
    }

    /// The leaf of the key's own tree that stands for `lane_leaf` of the lane
    /// count ([`Self::lane_leaf`]); `None` for a leaf before the key's era.
    #[must_use]
    pub fn tree_leaf(&self, lane_leaf: u64) -> Option<u64> {
        lane_leaf.checked_sub(self.era_start().checked_mul(LANE_ROLES)?)
    }

    /// The digest of the key's tree, whatever era the key is registered for.
    /// An LMS tree is the same tree under any era start; a BUDL tree is derived
    /// for its era, so there the digest is the key's own.
    #[must_use]
    pub fn tree_digest(&self) -> [u8; 32] {
        match self {
            Self::Budl { .. } => self.digest(),
            Self::Lms { public_key, .. } => Self::Lms {
                public_key: public_key.clone(),
                era_start: 0,
            }
            .digest(),
        }
    }

    /// Whether the key may still sign at slot `slot`.
    #[must_use]
    pub fn covers_slot(&self, slot: u64) -> bool {
        slot >= self.era_start() && slot < self.era_end()
    }

    /// The lane whose primary key this family is: BUDL for A, LMS for B.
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
            Self::Budl { row, window, .. } => row.is_production() && *window == 1,
            Self::Lms { public_key, .. } => {
                LmsPublicKey::from_bytes(public_key).is_ok_and(|pk| pk.height == LmsHeight::H20)
            }
        }
    }

    /// The key's digest, the value its lane set commits.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        match self {
            Self::Budl {
                row,
                param,
                root,
                window,
                era_start,
            } => hash_fields_bytes(&[
                b"BDLM_LANE_KEY_V2",
                &[Lane::A.tag(), *row as u8],
                param,
                root,
                &window.to_le_bytes(),
                &era_start.to_le_bytes(),
            ]),
            Self::Lms {
                public_key,
                era_start,
            } => hash_fields_bytes(&[
                b"BDLM_LANE_KEY_V2",
                &[Lane::B.tag()],
                public_key,
                &era_start.to_le_bytes(),
            ]),
        }
    }

    /// Whether both records name one signer, whatever era each of them
    /// claims: one BUDL signer parameter, or one LMS identifier.
    #[must_use]
    pub fn same_signer(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Budl { param: a, .. }, Self::Budl { param: b, .. }) => a == b,
            (Self::Lms { public_key: a, .. }, Self::Lms { public_key: b, .. }) => {
                match (LmsPublicKey::from_bytes(a), LmsPublicKey::from_bytes(b)) {
                    (Ok(a), Ok(b)) => a.identifier == b.identifier,
                    _ => a == b,
                }
            }
            _ => false,
        }
    }

    /// Verify a finality-role signature made at the slot of `height`, and
    /// return its leaf.
    ///
    /// # Errors
    ///
    /// As [`LaneKey::verify_in_slots`].
    pub fn verify(
        &self,
        height: u64,
        message: &[u8],
        signature: &[u8],
    ) -> Result<u64, LaneSigError> {
        self.verify_role(LaneRole::Finality, height, message, signature)
    }

    /// Verify a signature of `role` made at the slot of `height`, and
    /// return its leaf. A seal and a lock are verified this way: their
    /// `slot(q)` is the block's own slot.
    ///
    /// # Errors
    ///
    /// As [`LaneKey::verify_in_slots`].
    pub fn verify_role(
        &self,
        role: LaneRole,
        height: u64,
        message: &[u8],
        signature: &[u8],
    ) -> Result<u64, LaneSigError> {
        let slot = self
            .chain_epoch(height)
            .ok_or(LaneSigError::Malformed("zero window"))?;
        self.verify_in_slots(role, slot, slot, message, signature)
            .map(|(leaf, _)| leaf)
    }

    /// Verify a signature of either role at any slot of the key's era, and
    /// return its leaf: what leaf-reuse evidence compares. Two different
    /// messages under one leaf give the one-time key away and are slashed.
    ///
    /// # Errors
    ///
    /// As [`LaneKey::verify_in_slots`], for both roles.
    pub fn verify_any_slot(&self, message: &[u8], signature: &[u8]) -> Result<u64, LaneSigError> {
        self.verify_in_slots(LaneRole::Block, 0, u64::MAX, message, signature)
            .or_else(|_| self.verify_in_slots(LaneRole::Finality, 0, u64::MAX, message, signature))
            .map(|(leaf, _)| leaf)
    }

    /// Verify a signature of `role` whose slot lies in
    /// `[min_slot, max_slot]` and return `(leaf, slot)`. This is the leaf
    /// rule: the verifier computes `slot(q) = era_start + (q - role) / 2`
    /// from the leaf the signature carries and requires the subject's slot
    /// `<= slot(q) <=` the carrying block's slot.
    ///
    /// # Errors
    ///
    /// [`LaneSigError::WrongLeaf`] for a leaf of another role or outside
    /// the range, [`LaneSigError::Malformed`] for bad bytes and
    /// [`LaneSigError::Rejected`] for a signature that does not verify.
    pub fn verify_in_slots(
        &self,
        role: LaneRole,
        min_slot: u64,
        max_slot: u64,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(u64, u64), LaneSigError> {
        match self {
            Self::Budl {
                row,
                param,
                root,
                window,
                era_start,
            } => {
                let key = (param, root, *window, *era_start);
                let range = (min_slot, max_slot);
                match row {
                    BudlRow::L5 => {
                        budl_verify_range::<ParamsL5>(key, role, range, message, signature)
                    }
                    BudlRow::TestFast => {
                        budl_verify_range::<ParamsTestFast>(key, role, range, message, signature)
                    }
                    BudlRow::L5W8 => {
                        budl_verify_range::<ParamsL5W8>(key, role, range, message, signature)
                    }
                    BudlRow::TestFastW8 => {
                        budl_verify_range::<ParamsTestFastW8>(key, role, range, message, signature)
                    }
                }
            }
            Self::Lms {
                public_key,
                era_start,
            } => {
                let pk = LmsPublicKey::from_bytes(public_key)
                    .map_err(|_| LaneSigError::Malformed("lms public key"))?;
                let q = lms::signature_leaf(signature)
                    .map_err(|_| LaneSigError::Malformed("lms signature"))?;
                if u64::from(q) % LANE_ROLES != role.index() {
                    return Err(LaneSigError::WrongLeaf);
                }
                let slot = era_start
                    .checked_add(u64::from(q) / LANE_ROLES)
                    .ok_or(LaneSigError::WrongLeaf)?;
                if slot < min_slot || slot > max_slot {
                    return Err(LaneSigError::WrongLeaf);
                }
                lms::verify(&pk, message, signature).map_err(|e| match e {
                    lms::LmsError::BadEncoding => LaneSigError::Malformed("lms signature"),
                    _ => LaneSigError::Rejected,
                })?;
                Ok((u64::from(q), slot))
            }
        }
    }
}

/// The signer parameter of the BUDL keys of `seed`: public, the same in every
/// era of one signer.
#[must_use]
pub(super) fn budl_param(seed: &[u8; 32]) -> [u8; 16] {
    budlum_budl::sign::signer_param::<CanonicalHash>(seed)
}

/// The leaves `range` of the lane A tree of `row` for the era starting at slot
/// `era_start`. The leaves are independent: a caller derives them in parts.
///
/// # Errors
///
/// A range or an era outside the tree, as text.
pub(super) fn budl_leaves(
    row: BudlRow,
    seed: [u8; 32],
    window: u64,
    era_start: u64,
    range: std::ops::Range<u32>,
) -> Result<Vec<[u8; 32]>, String> {
    let window = EpochWindow(window);
    macro_rules! leaves {
        ($params:ty) => {
            BudlSigner::<$params, CanonicalHash>::derive_leaves(
                seed, window, era_start, LANE_ROLES, range,
            )
        };
    }
    match row {
        BudlRow::L5 => leaves!(ParamsL5),
        BudlRow::TestFast => leaves!(ParamsTestFast),
        BudlRow::L5W8 => leaves!(ParamsL5W8),
        BudlRow::TestFastW8 => leaves!(ParamsTestFastW8),
    }
    .map_err(|e| format!("{e:?}"))
}

/// One BUDL lane signer, by row.
enum BudlLaneSigner {
    L5(Box<BudlSigner<ParamsL5, CanonicalHash>>),
    TestFast(Box<BudlSigner<ParamsTestFast, CanonicalHash>>),
    L5W8(Box<BudlSigner<ParamsL5W8, CanonicalHash>>),
    TestFastW8(Box<BudlSigner<ParamsTestFastW8, CanonicalHash>>),
}

macro_rules! with_budl {
    ($signer:expr, $s:ident => $body:expr) => {
        match $signer {
            BudlLaneSigner::L5($s) => $body,
            BudlLaneSigner::TestFast($s) => $body,
            BudlLaneSigner::L5W8($s) => $body,
            BudlLaneSigner::TestFastW8($s) => $body,
        }
    };
}

impl BudlLaneSigner {
    fn build(
        row: BudlRow,
        seed: [u8; 32],
        window: u64,
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<Self, String> {
        let window = EpochWindow(window);
        let err = |e: budlum_budl::error::BudlError| format!("{e:?}");
        Ok(match row {
            BudlRow::L5 => Self::L5(Box::new(
                BudlSigner::lane_key_in_window(seed, window, era_start, spent_through)
                    .map_err(err)?,
            )),
            BudlRow::TestFast => Self::TestFast(Box::new(
                BudlSigner::lane_key_in_window(seed, window, era_start, spent_through)
                    .map_err(err)?,
            )),
            BudlRow::L5W8 => Self::L5W8(Box::new(
                BudlSigner::lane_key_in_window(seed, window, era_start, spent_through)
                    .map_err(err)?,
            )),
            BudlRow::TestFastW8 => Self::TestFastW8(Box::new(
                BudlSigner::lane_key_in_window(seed, window, era_start, spent_through)
                    .map_err(err)?,
            )),
        })
    }

    /// The signer over a leaf row this process derived with [`budl_leaves`].
    fn from_derived(
        row: BudlRow,
        seed: [u8; 32],
        window: u64,
        era_start: u64,
        leaves: Vec<[u8; 32]>,
        spent: Option<u32>,
    ) -> Result<Self, String> {
        macro_rules! signer {
            ($variant:ident) => {
                BudlSigner::from_derived_leaves(
                    seed,
                    EpochWindow(window),
                    era_start,
                    LANE_ROLES,
                    leaves,
                    spent,
                )
                .map(|signer| Self::$variant(Box::new(signer)))
            };
        }
        match row {
            BudlRow::L5 => signer!(L5),
            BudlRow::TestFast => signer!(TestFast),
            BudlRow::L5W8 => signer!(L5W8),
            BudlRow::TestFastW8 => signer!(TestFastW8),
        }
        .map_err(|e| format!("{e:?}"))
    }

    fn from_row(
        row: BudlRow,
        key: (&[u8; 16], &[u8; 32], u64, u64),
        seed: [u8; 32],
        leaf_row: Vec<[u8; 32]>,
        spent_through: Option<u32>,
    ) -> Result<Self, String> {
        let (param, root, window, era_start) = key;
        let err = |e: budlum_budl::error::BudlError| format!("{e:?}");
        Ok(match row {
            BudlRow::L5 => Self::L5(Box::new(
                BudlSigner::from_leaf_row(
                    seed,
                    &budl_public(*param, *root, window, era_start),
                    leaf_row,
                    spent_through,
                )
                .map_err(err)?,
            )),
            BudlRow::TestFast => Self::TestFast(Box::new(
                BudlSigner::from_leaf_row(
                    seed,
                    &budl_public(*param, *root, window, era_start),
                    leaf_row,
                    spent_through,
                )
                .map_err(err)?,
            )),
            BudlRow::L5W8 => Self::L5W8(Box::new(
                BudlSigner::from_leaf_row(
                    seed,
                    &budl_public(*param, *root, window, era_start),
                    leaf_row,
                    spent_through,
                )
                .map_err(err)?,
            )),
            BudlRow::TestFastW8 => Self::TestFastW8(Box::new(
                BudlSigner::from_leaf_row(
                    seed,
                    &budl_public(*param, *root, window, era_start),
                    leaf_row,
                    spent_through,
                )
                .map_err(err)?,
            )),
        })
    }

    const fn row(&self) -> BudlRow {
        match self {
            Self::L5(_) => BudlRow::L5,
            Self::TestFast(_) => BudlRow::TestFast,
            Self::L5W8(_) => BudlRow::L5W8,
            Self::TestFastW8(_) => BudlRow::TestFastW8,
        }
    }

    fn key(&self) -> LaneKey {
        let row = self.row();
        with_budl!(self, s => LaneKey::Budl {
            row,
            param: s.public().param,
            root: s.public().root,
            window: s.public().window.0,
            era_start: s.public().era_start,
        })
    }

    fn leaf_row(&self) -> &[[u8; 32]] {
        with_budl!(self, s => s.leaf_row())
    }

    fn next_era(&self) -> Result<Self, String> {
        let err = |e: budlum_budl::error::BudlError| format!("{e:?}");
        Ok(match self {
            Self::L5(s) => Self::L5(Box::new(s.next_era().map_err(err)?)),
            Self::TestFast(s) => Self::TestFast(Box::new(s.next_era().map_err(err)?)),
            Self::L5W8(s) => Self::L5W8(Box::new(s.next_era().map_err(err)?)),
            Self::TestFastW8(s) => Self::TestFastW8(Box::new(s.next_era().map_err(err)?)),
        })
    }

    fn sign(&mut self, height: u64, role: LaneRole, message: &[u8]) -> Result<Vec<u8>, String> {
        with_budl!(self, s => s
            .sign_role(height, role.index(), message)
            .map(|sig| sig.to_bytes())
            .map_err(|e| format!("{e:?}")))
    }
}

/// A lane member's signing key: BUDL-2 or LMS, both on the slot leaf rule.
pub struct LaneSigner {
    inner: LaneSignerInner,
}

enum LaneSignerInner {
    Budl(BudlLaneSigner),
    Lms {
        signer: Box<LmsSigner>,
        era_start: u64,
    },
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
    /// A BUDL lane signer on the W=16 test row, era 0, that has never
    /// signed. Its slot is `window` blocks: two signatures per slot, one
    /// per role.
    ///
    /// # Errors
    ///
    /// The BUDL key generation error, as text.
    pub fn budl_test(seed: [u8; 32], window: u64) -> Result<Self, String> {
        Self::lane_a(BudlRow::TestFast, seed, window)
    }

    /// The BUDL lane signer of `row` derived from `seed`, era 0. Production
    /// keys come from [`BudlRow::L5W8`]; the test rows exist for tests only.
    ///
    /// # Errors
    ///
    /// The BUDL key generation error, as text.
    pub fn lane_a(row: BudlRow, seed: [u8; 32], window: u64) -> Result<Self, String> {
        Self::lane_a_from_chain(row, seed, window, 0, None)
    }

    /// The BUDL lane signer of `row` for the era starting at slot
    /// `era_start`; `spent_through` is the highest leaf the signer's
    /// crash-safe record holds, `None` when it holds none.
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
        Ok(Self {
            inner: LaneSignerInner::Budl(BudlLaneSigner::build(
                row,
                seed,
                window,
                era_start,
                spent_through,
            )?),
        })
    }

    /// The BUDL lane signer of the registered `key` from its seed and its
    /// stored leaf row, without deriving the tree again. `spent_through` is
    /// as in [`Self::lane_a_from_chain`].
    ///
    /// # Errors
    ///
    /// An LMS key, or a row or a seed that does not belong to `key`.
    pub fn lane_a_from_row(
        key: &LaneKey,
        seed: [u8; 32],
        leaf_row: Vec<[u8; 32]>,
        spent_through: Option<u32>,
    ) -> Result<Self, String> {
        let LaneKey::Budl {
            row,
            param,
            root,
            window,
            era_start,
        } = key
        else {
            return Err("not a BUDL lane key".into());
        };
        Ok(Self {
            inner: LaneSignerInner::Budl(BudlLaneSigner::from_row(
                *row,
                (param, root, *window, *era_start),
                seed,
                leaf_row,
                spent_through,
            )?),
        })
    }

    /// The lane A signer of `row` over a leaf row this process derived with
    /// [`budl_leaves`] from the same arguments.
    ///
    /// # Errors
    ///
    /// A row of the wrong length or another seed, or a spent era, as text.
    pub(super) fn lane_a_from_derived(
        row: BudlRow,
        seed: [u8; 32],
        (window, era_start): (u64, u64),
        leaves: Vec<[u8; 32]>,
        spent_through: Option<u32>,
    ) -> Result<Self, String> {
        BudlLaneSigner::from_derived(row, seed, window, era_start, leaves, spent_through).map(
            |signer| Self {
                inner: LaneSignerInner::Budl(signer),
            },
        )
    }

    /// The lane signer around an LMS signer whose leaf 0 signs slot
    /// `era_start`.
    pub(super) fn from_lms(signer: LmsSigner, era_start: u64) -> Self {
        Self {
            inner: LaneSignerInner::Lms {
                signer: Box::new(signer),
                era_start,
            },
        }
    }

    /// The leaf row of the signer's tree: public data that a
    /// [`super::leaf_rows::LeafRowCache`] stores and gives back.
    #[must_use]
    pub fn leaf_row(&self) -> &[[u8; 32]] {
        match &self.inner {
            LaneSignerInner::Budl(s) => s.leaf_row(),
            LaneSignerInner::Lms { signer, .. } => signer.leaf_row(),
        }
    }

    /// The signer of the next era of the same key (BUDL: the chain-derived
    /// next tree; LMS has no next tree from the same seed, so `None`).
    ///
    /// # Errors
    ///
    /// The BUDL key generation error, as text.
    pub fn next_era(&self) -> Result<Option<Self>, String> {
        match &self.inner {
            LaneSignerInner::Budl(s) => Ok(Some(Self {
                inner: LaneSignerInner::Budl(s.next_era()?),
            })),
            LaneSignerInner::Lms { .. } => Ok(None),
        }
    }

    /// An LMS W8 lane signer of era 0 that has never signed.
    #[must_use]
    pub fn lms(height: LmsHeight, seed: [u8; 32], identifier: [u8; 16]) -> Self {
        Self::lms_in_era(height, seed, identifier, 0, None)
    }

    /// An LMS W8 lane signer of the era starting at slot `era_start`.
    /// `spent_through` is the highest leaf the crash-safe record holds: the
    /// signer refuses it and every leaf below it. There is no counter: the
    /// leaf of each signature follows from its slot and role.
    ///
    /// exposed for: the lane key test battery and [`Self::lms`]; a node opens
    /// its lane B key through the stored leaf row (`LeafRowCache::lms`).
    #[must_use]
    pub fn lms_in_era(
        height: LmsHeight,
        seed: [u8; 32],
        identifier: [u8; 16],
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Self {
        let floor = spent_through.map_or(0, |leaf| leaf.saturating_add(1));
        Self {
            inner: LaneSignerInner::Lms {
                signer: Box::new(LmsSigner::resume_with(
                    LmotsType::W8,
                    height,
                    seed,
                    identifier,
                    floor,
                )),
                era_start,
            },
        }
    }

    /// The LMS tree of this signer; `None` for BUDL.
    #[must_use]
    pub fn into_lms(self) -> Option<LmsSigner> {
        match self.inner {
            LaneSignerInner::Lms { signer, .. } => Some(*signer),
            LaneSignerInner::Budl(_) => None,
        }
    }

    /// The lowest leaf an LMS signer may still sign; `None` for BUDL.
    #[must_use]
    pub fn next_leaf(&self) -> Option<u32> {
        match &self.inner {
            LaneSignerInner::Lms { signer, .. } => Some(signer.next_leaf()),
            LaneSignerInner::Budl(_) => None,
        }
    }

    /// Raise an LMS signer's floor to `leaf`, unless it is above it
    /// already. A BUDL signer is left alone: its seed chain moves itself.
    pub fn skip_to_leaf(&mut self, leaf: u32) {
        if let LaneSignerInner::Lms { signer, .. } = &mut self.inner {
            signer.skip_to(leaf);
        }
    }

    /// `(left, total)` leaves of an LMS signer; `None` for BUDL.
    #[must_use]
    pub fn lms_leaves(&self) -> Option<(u32, u32)> {
        match &self.inner {
            LaneSignerInner::Lms { signer, .. } => {
                Some((signer.remaining(), signer.public().height.leaves()))
            }
            LaneSignerInner::Budl(_) => None,
        }
    }

    /// The public key.
    #[must_use]
    pub fn key(&self) -> LaneKey {
        match &self.inner {
            LaneSignerInner::Budl(s) => s.key(),
            LaneSignerInner::Lms { signer, era_start } => LaneKey::Lms {
                public_key: signer.public().to_bytes().to_vec(),
                era_start: *era_start,
            },
        }
    }

    /// The leaf a signature of `role` at `height` spends under this key.
    ///
    /// # Errors
    ///
    /// A height outside the key's era.
    pub fn leaf_for(&self, height: u64, role: LaneRole) -> Result<u32, String> {
        let map = self.key().leaf_map().ok_or("zero window")?;
        map.leaf_for(height, role.index())
            .map_err(|e| format!("{e:?}"))
    }

    /// Sign a finality-role message at chain height `height`.
    ///
    /// # Errors
    ///
    /// As [`Self::sign_role`].
    pub fn sign(&mut self, height: u64, message: &[u8]) -> Result<Vec<u8>, String> {
        self.sign_role(height, LaneRole::Finality, message)
    }

    /// Sign `message` with the leaf of `role` at the slot of `height` and
    /// spend it. A second message of one role in one slot is refused: it
    /// would be a leaf reuse, which is slashed.
    ///
    /// # Errors
    ///
    /// The signer's refusal (spent leaf, a slot outside the era), as text.
    pub fn sign_role(
        &mut self,
        height: u64,
        role: LaneRole,
        message: &[u8],
    ) -> Result<Vec<u8>, String> {
        match &mut self.inner {
            LaneSignerInner::Budl(s) => s.sign(height, role, message),
            LaneSignerInner::Lms { signer, era_start } => {
                let slot_offset = height
                    .checked_sub(*era_start)
                    .ok_or_else(|| "height is before the key's era".to_string())?;
                let q = slot_offset
                    .checked_mul(LANE_ROLES)
                    .and_then(|q| q.checked_add(role.index()))
                    .and_then(|q| u32::try_from(q).ok())
                    .ok_or_else(|| "height is past the key's era".to_string())?;
                signer
                    .sign_leaf(q, 2, message)
                    .map_err(|e| format!("{e:?}"))
            }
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
        // Slot 2 of the BUDL key (window 5), slot 10 of the LMS key: the
        // finality leaf of each.
        assert_eq!(ka.verify(10, b"subject", &sa), Ok(5));
        assert_eq!(kb.verify(10, b"subject", &sb), Ok(21));
        assert!(ka.verify(10, b"other", &sa).is_err());
        assert!(kb.verify(10, b"other", &sb).is_err());
        assert!(ka.verify(10, b"subject", &sb).is_err());
        assert!(kb.verify(10, b"subject", &sa).is_err());
        assert_ne!(ka.digest(), kb.digest());
        assert_eq!(LaneKey::from_bytes(&ka.to_bytes()), Ok(ka.clone()));
        assert_eq!(LaneKey::from_bytes(&kb.to_bytes()), Ok(kb.clone()));
        assert!(LaneKey::from_bytes(&[]).is_err());
        assert!(LaneKey::from_bytes(&[9; 40]).is_err());
        let mut trailing = ka.to_bytes();
        trailing.push(0);
        assert!(LaneKey::from_bytes(&trailing).is_err());
        assert_eq!(ka.scheme_id(), SchemeId::BUDL2_TEST);
        assert_eq!(kb.scheme_id(), SchemeId::LMS_SHA256_W8);
    }

    #[test]
    fn leaf_is_twice_slot_offset_plus_role() {
        let mut a = LaneSigner::lane_a_from_chain(BudlRow::TestFast, [7; 32], 1, 3, None).unwrap();
        let mut b = LaneSigner::lms_in_era(LmsHeight::H5, [8; 32], [9; 16], 3, None);
        for signer in [&mut a, &mut b] {
            let key = signer.key();
            for (slot, role) in [
                (3u64, LaneRole::Block),
                (3, LaneRole::Finality),
                (5, LaneRole::Finality),
            ] {
                let sig = signer.sign_role(slot, role, b"m").unwrap();
                let leaf = key.verify_role(role, slot, b"m", &sig).unwrap();
                assert_eq!(leaf, 2 * (slot - 3) + role.index(), "{key:?}");
                assert_eq!(u64::from(signer.leaf_for(slot, role).unwrap()), leaf);
            }
        }
    }

    #[test]
    fn wrong_leaf_is_rejected() {
        let mut a = LaneSigner::budl_test([1; 32], 1).unwrap();
        let mut b = LaneSigner::lms(LmsHeight::H5, [2; 32], [3; 16]);
        for signer in [&mut a, &mut b] {
            let key = signer.key();
            let block = signer.sign_role(4, LaneRole::Block, b"seal").unwrap();
            // Another role, another slot, a slot before the subject or past
            // the carrying block: each is the wrong leaf.
            assert_eq!(
                key.verify_role(LaneRole::Finality, 4, b"seal", &block),
                Err(LaneSigError::WrongLeaf)
            );
            assert_eq!(
                key.verify_role(LaneRole::Block, 5, b"seal", &block),
                Err(LaneSigError::WrongLeaf)
            );
            assert_eq!(
                key.verify_in_slots(LaneRole::Block, 5, 9, b"seal", &block),
                Err(LaneSigError::WrongLeaf)
            );
            assert_eq!(
                key.verify_in_slots(LaneRole::Block, 0, 3, b"seal", &block),
                Err(LaneSigError::WrongLeaf)
            );
            assert_eq!(
                key.verify_in_slots(LaneRole::Block, 2, 6, b"seal", &block),
                Ok((8, 4))
            );
        }
    }

    #[test]
    fn one_slot_one_message_per_role() {
        let mut a = LaneSigner::budl_test([1; 32], 1).unwrap();
        let mut b = LaneSigner::lms(LmsHeight::H5, [2; 32], [3; 16]);
        for signer in [&mut a, &mut b] {
            assert!(signer.sign_role(2, LaneRole::Finality, b"one").is_ok());
            assert!(signer.sign_role(2, LaneRole::Block, b"seal").is_ok());
            assert!(signer.sign_role(2, LaneRole::Finality, b"two").is_err());
            assert!(signer.sign_role(2, LaneRole::Block, b"other").is_err());
            // A past slot never signs again.
            assert!(signer.sign_role(1, LaneRole::Block, b"late").is_err());
            assert!(signer.sign_role(3, LaneRole::Finality, b"two").is_ok());
        }
    }

    #[test]
    fn restart_waits_for_next_slot() {
        // The crash-safe record holds leaf 4 (slot 2, block role): a
        // restarted signer refuses slot 2 and signs from slot 3 on.
        let mut a =
            LaneSigner::lane_a_from_chain(BudlRow::TestFast, [1; 32], 1, 0, Some(4)).unwrap();
        let mut b = LaneSigner::lms_in_era(LmsHeight::H5, [2; 32], [3; 16], 0, Some(4));
        for signer in [&mut a, &mut b] {
            assert!(signer.sign_role(2, LaneRole::Block, b"x").is_err());
            assert!(signer.sign_role(1, LaneRole::Finality, b"x").is_err());
            assert!(signer.sign_role(3, LaneRole::Block, b"x").is_ok());
        }
    }

    #[test]
    fn a_lane_a_key_hands_over_to_its_next_era() {
        let slots = BudlRow::TestFast.era_slots();
        let mut era0 = LaneSigner::budl_test([1; 32], 5).unwrap();
        let mut era1 = era0.next_era().unwrap().unwrap();
        let (k0, k1) = (era0.key(), era1.key());
        assert_eq!(k0.era_end(), slots);
        assert_eq!(k1.era_start(), slots);
        assert!(k0.same_signer(&k1));
        assert_ne!(k0.digest(), k1.digest());
        // Each key signs its own era only.
        let last = (slots - 1) * 5;
        let first = slots * 5;
        let s0 = era0.sign(last, b"subject").unwrap();
        assert!(k0.verify(last, b"subject", &s0).is_ok());
        assert!(era0.sign(first, b"subject").is_err());
        let s1 = era1.sign(first, b"subject").unwrap();
        assert!(k1.verify(first, b"subject", &s1).is_ok());
        assert!(k0.verify(first, b"subject", &s1).is_err());
        assert_eq!(k1.chain_epoch(first), Some(slots));
        // The chain-derived era key equals the seed-derived one.
        let from_seed =
            LaneSigner::lane_a_from_chain(BudlRow::TestFast, [1; 32], 5, slots, None).unwrap();
        assert_eq!(from_seed.key(), k1);
    }

    #[test]
    fn budl_eras_may_overlap_lms_eras_may_not() {
        // BUDL: era 0 covers slots 0..8, the handover key 5..13; both hold
        // the seed of slot 6, so one subject there signs one Winternitz
        // digest under either key.
        let mut old = LaneSigner::budl_test([4; 32], 1).unwrap();
        let mut new =
            LaneSigner::lane_a_from_chain(BudlRow::TestFast, [4; 32], 1, 5, None).unwrap();
        let a = old.sign(6, b"subject").unwrap();
        let b = new.sign(6, b"subject").unwrap();
        let chains = 20..20 + 67 * 32;
        assert_eq!(a[chains.clone()], b[chains]);
        assert!(old.key().verify(6, b"subject", &a).is_ok());
        assert!(new.key().verify(6, b"subject", &b).is_ok());
        // LMS: an era is one tree from its own seed; slot 6 under a key of
        // era 5 is leaf 3, under era 0 leaf 13: two different one-time keys,
        // so the eras must not overlap (the handover rule refuses it).
        let lms0 = LaneSigner::lms_in_era(LmsHeight::H5, [5; 32], [6; 16], 0, None);
        let lms1 = LaneSigner::lms_in_era(LmsHeight::H5, [5; 32], [7; 16], 16, None);
        assert_eq!(lms0.key().era_end(), 16);
        assert!(!lms0.key().covers_slot(16));
        assert!(lms1.key().covers_slot(16));
        assert!(lms0.next_era().unwrap().is_none());
    }

    #[test]
    fn production_rows_are_w8() {
        assert!(BudlRow::L5W8.is_production());
        assert!(!BudlRow::TestFastW8.is_production());
        assert_eq!(BudlRow::L5W8.scheme_id(), SchemeId::BUDL2_L5_W8);
        assert_eq!(BudlRow::L5W8.era_slots(), LANE_ERA_SLOTS);
        let mut w8 = LaneSigner::lane_a(BudlRow::TestFastW8, [3; 32], 1).unwrap();
        let sig = w8.sign_role(1, LaneRole::Block, b"seal").unwrap();
        assert_eq!(
            w8.key().verify_role(LaneRole::Block, 1, b"seal", &sig),
            Ok(2)
        );
    }
}
