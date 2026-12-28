//! Account authorization policy V5: keys, the signed digest, the signing
//! modes of `TxV10`, the dead-leg rule and Address V5.
//!
//! An account is guarded by three families: a classical key (Ed25519), a
//! lattice key (ML-DSA-87) and a BUDL-2 device key per device (the hash
//! leg). A separate SLH-DSA-SHAKE-256s root key signs policy changes; a
//! recovery lock re-keys the account when even the root scheme is disabled.
//!
//! The chain keeps the policy in state ([`PolicyView`]); a witness carries
//! only signatures (and the lattice public key while the policy has not
//! pinned it). Every leg signs the same digest:
//!
//! ```text
//! suite = policy_version(1) ‖ C_scheme(2) ‖ L_scheme(2) ‖ H_row(2)
//!         ‖ device_tag(4) ‖ session_id(4)
//! M     = SHA3-256( lp("BDLM_AUTH_POLICY_MSG_V5") ‖ lp(ctx) ‖ lp(chain_id)
//!                   ‖ lp(address) ‖ lp(suite) ‖ lp(payload) )
//! ```
//!
//! The lattice leg also takes `ctx` as its FIPS 204 context. The suite binds
//! the scheme of every leg, so a signature made under one scheme set never
//! verifies under another (cross-scheme replay). The mode is not in the
//! digest: `FULL` and `STAMPED` sign one message.
//!
//! # The dead-leg rule
//!
//! ```text
//! live   = { leg in {C, L, H} : status(scheme(leg)) in {Active, Deprecated} }
//! valid <=> every leg in live verifies
//!       and every leg outside live is empty (any byte is a reject)
//!       and |live| >= 1
//! ```
//!
//! # Modes
//!
//! | Mode | Carries | Bytes (D3) |
//! | --- | --- | --- |
//! | `FULL`, pinned | Ed25519, ML-DSA, device | 5 580 |
//! | `FULL`, unpinned | the same and the ML-DSA public key | 8 172 |
//! | `SESSION` | Ed25519, device | 953 |
//! | `STAMPED` (in a block only) | Ed25519, device; ML-DSA by proof | 953 |
//!
//! The witness is `mode(1) ‖ classical(64) ‖ [lattice] ‖ [lattice key]
//! ‖ (device_tag(4) ‖ budl)×threshold`. Which parts are present follows from
//! the policy in state and the mode, never from a length.
//!
//! ```text
//! device   = SHA3-256(lp "BDLM_AUTH_DEVICE_V5" ‖ lp scheme ‖ lp P‖root[..N] ‖ lp era_start)
//! policy   = SHA3-256(lp "BDLM_AUTH_POLICY_V5" ‖ lp ed25519 ‖ lp SHA3-256(ml_dsa_pk)
//!                     ‖ lp root_digest ‖ lp device(first) ‖ lp recovery_lock)
//! address  = SHA3-256(lp "BDLM_ADDR_V5" ‖ lp policy)
//! ```
//!
//! This file has no dependency on the rest of the node. `crates/wallet-core`
//! mounts the same source, so a wallet and a node derive the same address and
//! verify the same signature.

use super::pq::{self, PqError};
use super::scheme::{SchemeId, SchemeStatusRegistry};
use budlum_budl::params::ParamsTestFast;
use budlum_budl::sign::{verify_at_height, BudlPublicKey, BudlSignature, BudlSigner};
use budlum_budl::{
    BudlParams, CanonicalHash, EpochWindow, ParamsL3DeviceW8, ParamsL5Device, ParamsL5DeviceW8,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// The domain tag of the address.
const ADDRESS_TAG: &[u8] = b"BDLM_ADDR_V5";
/// The domain tag of the policy commitment.
const POLICY_TAG: &[u8] = b"BDLM_AUTH_POLICY_V5";
/// The domain tag of a device key digest.
const DEVICE_TAG: &[u8] = b"BDLM_AUTH_DEVICE_V5";
/// The domain tag of the signed digest.
const MESSAGE_TAG: &[u8] = b"BDLM_AUTH_POLICY_MSG_V5";
/// The recovery secret tag (SHA-512).
const RECOVERY_SECRET_TAG: &[u8] = b"BDLM_RECOVERY_SECRET_V1";
/// The recovery lock tag (SHA-256).
const RECOVERY_LOCK_TAG: &[u8] = b"BDLM_RECOVERY_LOCK_V1";
/// The recovery commitment tag (SHA-256).
const RECOVERY_COMMIT_TAG: &[u8] = b"BDLM_RECOVERY_COMMIT_V1";

/// The policy version byte the suite names.
const POLICY_VERSION: u8 = 5;
/// The Ed25519 public key length.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// This constant is exposed for the `pq_measure` example, which prints the size table.
///
/// The Ed25519 signature length.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// The Ed25519 seed length.
pub const ED25519_SEED_LEN: usize = 32;
/// The ML-DSA-87 public key length.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// The ML-DSA-87 signature length.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
/// The encoded suite length.
const SUITE_LEN: usize = 15;
/// The most devices one policy lists.
pub const MAX_DEVICES: usize = 16;
/// The most sessions one policy keeps open.
pub const MAX_SESSIONS: usize = 4;
/// The tag of an account's first device unless the wallet names another.
///
/// exposed for: `benches/pq/block_verify_full_session.rs`.
pub const FIRST_DEVICE_TAG: u32 = 0;

/// The BUDL-2 parameter row of a device key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceRow {
    /// The W=16 level-5 device row (`BUDL2_L5_DEVICE`, 0x0412). Reserved; a
    /// protocol decision may open it.
    L5,
    /// The 16-leaf test row (`BUDL2_TEST`). A public network refuses it.
    TestFast,
    /// D5: hardened BUDL-2 level 5, W=256, 1 024 leaves, 1 428 B
    /// (`BUDL2_L5_DEVICE_W8`). For vaults and institutions.
    D5W8,
    /// D3: hardened BUDL-2 level 3, W=256, 1 024 leaves, 884 B
    /// (`BUDL2_L3_DEVICE_W8`). The default.
    D3W8,
}

impl DeviceRow {
    /// The scheme identifier of the row in the scheme table.
    #[must_use]
    pub const fn scheme_id(self) -> SchemeId {
        match self {
            Self::L5 => SchemeId::BUDL2_L5_DEVICE,
            Self::TestFast => SchemeId::BUDL2_TEST,
            Self::D5W8 => SchemeId::BUDL2_L5_DEVICE_W8,
            Self::D3W8 => SchemeId::BUDL2_L3_DEVICE_W8,
        }
    }

    /// The row of a scheme identifier.
    #[must_use]
    pub const fn from_scheme(id: SchemeId) -> Option<Self> {
        if id.0 == SchemeId::BUDL2_L5_DEVICE.0 {
            Some(Self::L5)
        } else if id.0 == SchemeId::BUDL2_TEST.0 {
            Some(Self::TestFast)
        } else if id.0 == SchemeId::BUDL2_L5_DEVICE_W8.0 {
            Some(Self::D5W8)
        } else if id.0 == SchemeId::BUDL2_L3_DEVICE_W8.0 {
            Some(Self::D3W8)
        } else {
            None
        }
    }

    /// The number of leaves one device tree carries.
    #[must_use]
    pub const fn leaves(self) -> u32 {
        match self {
            Self::L5 => 1u32 << ParamsL5Device::T_LOG2,
            Self::TestFast => 1u32 << ParamsTestFast::T_LOG2,
            Self::D5W8 => 1u32 << ParamsL5DeviceW8::T_LOG2,
            Self::D3W8 => 1u32 << ParamsL3DeviceW8::T_LOG2,
        }
    }

    /// The leaf reserved for the device handover: the last of the tree.
    #[must_use]
    pub const fn handover_leaf(self) -> u32 {
        self.leaves() - 1
    }

    /// The digest width `N` of the row.
    #[must_use]
    pub const fn n(self) -> usize {
        match self {
            Self::L5 => ParamsL5Device::N,
            Self::TestFast => ParamsTestFast::N,
            Self::D5W8 => ParamsL5DeviceW8::N,
            Self::D3W8 => ParamsL3DeviceW8::N,
        }
    }

    /// The public key length: `P ‖ root[..N]`.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        16 + self.n()
    }

    /// The encoded BUDL signature length of the row.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::L5 => BudlSignature::<ParamsL5Device>::encoded_len(),
            Self::TestFast => BudlSignature::<ParamsTestFast>::encoded_len(),
            Self::D5W8 => BudlSignature::<ParamsL5DeviceW8>::encoded_len(),
            Self::D3W8 => BudlSignature::<ParamsL3DeviceW8>::encoded_len(),
        }
    }

    /// Whether this is the test row, which every public network refuses.
    #[must_use]
    pub const fn is_test(self) -> bool {
        matches!(self, Self::TestFast)
    }
}

/// The BUDL-2 public key of one device, in one era of its seed chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceKey {
    /// The parameter row.
    pub row: DeviceRow,
    /// The BUDL-2 signer parameter `P`.
    pub param: [u8; 16],
    /// The leaf tree root (`N` bytes, zero padded).
    pub root: [u8; 32],
    /// The seed-chain position of leaf 0. A device handover moves it by one
    /// tree; `P` stays.
    pub era_start: u64,
}

impl DeviceKey {
    /// The public key bytes: `P ‖ root[..N]`.
    #[must_use]
    fn public_bytes(&self) -> Vec<u8> {
        let n = self.row.n();
        let mut out = Vec::with_capacity(16 + n);
        out.extend_from_slice(&self.param);
        out.extend_from_slice(self.root.get(..n).unwrap_or(&self.root));
        out
    }

    /// The digest a policy commitment names the device under.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        fields(&[
            DEVICE_TAG,
            &self.row.scheme_id().to_be_bytes(),
            &self.public_bytes(),
            &self.era_start.to_be_bytes(),
        ])
    }

    /// The encoding: scheme (2) ‖ `P ‖ root[..N]` ‖ era start (8).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.row.public_key_len() + 8);
        out.extend_from_slice(&self.row.scheme_id().to_be_bytes());
        out.extend_from_slice(&self.public_bytes());
        out.extend_from_slice(&self.era_start.to_be_bytes());
        out
    }

    /// Decode a device key.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Malformed`] for an unknown row or a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        let (scheme, rest) = bytes
            .split_first_chunk::<2>()
            .ok_or(PolicyError::Malformed("device key"))?;
        let row = DeviceRow::from_scheme(SchemeId(u16::from_be_bytes(*scheme)))
            .ok_or(PolicyError::Malformed("device row"))?;
        let n = row.n();
        if rest.len() != 16 + n + 8 {
            return Err(PolicyError::Malformed("device key length"));
        }
        let (param, rest) = rest.split_at(16);
        let (root_bytes, era) = rest.split_at(n);
        let mut root = [0u8; 32];
        root.get_mut(..n)
            .ok_or(PolicyError::Malformed("device root"))?
            .copy_from_slice(root_bytes);
        Ok(Self {
            row,
            param: <[u8; 16]>::try_from(param)
                .map_err(|_| PolicyError::Malformed("device param"))?,
            root,
            era_start: u64::from_be_bytes(
                <[u8; 8]>::try_from(era).map_err(|_| PolicyError::Malformed("device era"))?,
            ),
        })
    }

    /// The successor of this key after a device handover: the next tree of
    /// the same seed chain. `P` is unchanged, the era moves by one tree.
    #[must_use]
    pub fn successor(&self, successor_root: [u8; 32]) -> Self {
        Self {
            row: self.row,
            param: self.param,
            root: successor_root,
            era_start: self.era_start.saturating_add(u64::from(self.row.leaves())),
        }
    }

    /// The leaf a BUDL signature names in its header, without verifying it.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Malformed`] for a signature shorter than its header.
    pub fn signature_leaf(signature: &[u8]) -> Result<u32, PolicyError> {
        signature
            .first_chunk::<4>()
            .map(|b| u32::from_le_bytes(*b))
            .ok_or(PolicyError::Malformed("budl signature"))
    }

    /// Verify a BUDL signature of this device at `leaf`.
    ///
    /// # Errors
    ///
    /// [`PolicyError::BudlRejected`], [`PolicyError::LeafOutOfRange`] or
    /// [`PolicyError::Malformed`].
    pub fn verify(&self, leaf: u32, message: &[u8], signature: &[u8]) -> Result<(), PolicyError> {
        if leaf >= self.row.leaves() {
            return Err(PolicyError::LeafOutOfRange);
        }
        if signature.len() != self.row.signature_len() {
            return Err(PolicyError::Malformed("budl signature length"));
        }
        if Self::signature_leaf(signature)? != leaf {
            return Err(PolicyError::BudlRejected);
        }
        let height = self
            .era_start
            .checked_add(u64::from(leaf))
            .ok_or(PolicyError::LeafOutOfRange)?;
        match self.row {
            DeviceRow::L5 => verify_device::<ParamsL5Device>(self, height, message, signature),
            DeviceRow::TestFast => {
                verify_device::<ParamsTestFast>(self, height, message, signature)
            }
            DeviceRow::D5W8 => verify_device::<ParamsL5DeviceW8>(self, height, message, signature),
            DeviceRow::D3W8 => verify_device::<ParamsL3DeviceW8>(self, height, message, signature),
        }
    }
}

fn verify_device<P: BudlParams>(
    key: &DeviceKey,
    height: u64,
    message: &[u8],
    signature: &[u8],
) -> Result<(), PolicyError> {
    let pk = BudlPublicKey::<P>::from_parts_in_era(
        key.param,
        key.root,
        EpochWindow(1),
        P::NAME,
        key.era_start,
    );
    let sig = BudlSignature::<P>::from_bytes(signature)
        .map_err(|_| PolicyError::Malformed("budl signature"))?;
    verify_at_height::<CanonicalHash, P>(&pk, height, message, &sig)
        .map_err(|_| PolicyError::BudlRejected)
}

/// Why a policy key set or signature was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// An encoding is malformed.
    Malformed(&'static str),
    /// The context is empty or longer than FIPS 204 allows.
    BadContext,
    /// The context is outside the account-policy contexts.
    RoleNotPermitted,
    /// The Ed25519 key is malformed or weak.
    BadEd25519Key,
    /// The Ed25519 signature did not verify.
    Ed25519Rejected,
    /// The registry does not let Ed25519 verify.
    Ed25519NotVerifiable,
    /// The registry does not let the device row's BUDL-2 scheme verify.
    BudlNotVerifiable,
    /// A leg names a scheme this verifier has no implementation of.
    UnsupportedScheme(SchemeId),
    /// The lattice signature did not verify, or a length was wrong.
    MlDsa(PqError),
    /// The lattice public key does not match the policy's digest.
    LatticeKeyMismatch,
    /// The BUDL signature did not verify.
    BudlRejected,
    /// The leaf is past the device's tree.
    LeafOutOfRange,
    /// The leaf is below the device's `next_leaf`.
    LeafSpent {
        /// The lowest leaf the device may spend.
        next_leaf: u32,
        /// The leaf the signature spends.
        leaf: u32,
    },
    /// The last leaf of a device tree signs only its handover.
    HandoverLeafReserved,
    /// The device is not listed in the policy.
    UnknownDevice,
    /// One device signed twice for a threshold.
    DuplicateDevice,
    /// No leg of the policy is live: only `ROOT` and `RECOVERY` remain.
    NoLiveLeg,
    /// The mode is not allowed here.
    ModeNotAllowed(&'static str),
    /// A key could not be derived or a signature made.
    Signing(String),
}

impl core::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed {what}"),
            Self::BadContext => write!(f, "bad context"),
            Self::RoleNotPermitted => write!(f, "signature context is outside account policy"),
            Self::BadEd25519Key => write!(f, "bad Ed25519 key"),
            Self::Ed25519Rejected => write!(f, "Ed25519 signature rejected"),
            Self::Ed25519NotVerifiable => write!(f, "Ed25519 is not verifiable"),
            Self::BudlNotVerifiable => {
                write!(f, "the device row's BUDL-2 scheme is not verifiable")
            }
            Self::UnsupportedScheme(id) => write!(f, "no verifier for scheme {:#06x}", id.0),
            Self::MlDsa(e) => write!(f, "lattice leg: {e}"),
            Self::LatticeKeyMismatch => write!(f, "the lattice key is not the policy's"),
            Self::BudlRejected => write!(f, "BUDL signature rejected"),
            Self::LeafOutOfRange => write!(f, "leaf out of range"),
            Self::LeafSpent { next_leaf, leaf } => write!(
                f,
                "leaf {leaf} is spent: the device continues at {next_leaf}"
            ),
            Self::HandoverLeafReserved => {
                write!(f, "the last leaf of a device signs only its handover")
            }
            Self::UnknownDevice => write!(f, "the device is not listed in the policy"),
            Self::DuplicateDevice => write!(f, "one device signed twice"),
            Self::NoLiveLeg => write!(
                f,
                "no leg of the policy is live: only ROOT and RECOVERY are accepted"
            ),
            Self::ModeNotAllowed(why) => write!(f, "mode not allowed: {why}"),
            Self::Signing(e) => write!(f, "signing: {e}"),
        }
    }
}

impl std::error::Error for PolicyError {}

fn put(hasher: &mut Sha3_256, field: &[u8]) {
    // Every field is a tag, a key, a digest or a transaction hash: far below
    // u32::MAX.
    let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(field);
}

fn fields(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    for part in parts {
        put(&mut hasher, part);
    }
    hasher.finalize().into()
}

fn lp(out: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

/// The SHA3-256 digest of a public key.
#[must_use]
pub fn key_digest(key: &[u8]) -> [u8; 32] {
    Sha3_256::digest(key).into()
}

/// The commitment of a policy as it is opened.
#[must_use]
pub fn policy_commitment(
    ed25519: &[u8; ED25519_PUBLIC_KEY_LEN],
    ml_dsa_87_digest: &[u8; 32],
    root_digest: &[u8; 32],
    first_device: &[u8; 32],
    recovery_lock: &[u8; 32],
) -> [u8; 32] {
    fields(&[
        POLICY_TAG,
        ed25519,
        ml_dsa_87_digest,
        root_digest,
        first_device,
        recovery_lock,
    ])
}

/// The Address V5 of a policy commitment.
#[must_use]
pub fn address_v5(policy: &[u8; 32]) -> [u8; 32] {
    fields(&[ADDRESS_TAG, policy])
}

/// The recovery secret of a mnemonic's entropy:
/// `SHA-512(lp("BDLM_RECOVERY_SECRET_V1") ‖ entropy)[0..32]`.
#[must_use]
pub fn recovery_secret(mnemonic_entropy: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut pre = Zeroizing::new(Vec::with_capacity(64 + mnemonic_entropy.len()));
    lp(&mut pre, RECOVERY_SECRET_TAG);
    pre.extend_from_slice(mnemonic_entropy);
    let full = Zeroizing::new(<sha2::Sha512 as sha2::Digest>::digest(pre.as_slice()));
    let mut out = Zeroizing::new([0u8; 32]);
    for (o, b) in out.iter_mut().zip(full.iter()) {
        *o = *b;
    }
    out
}

/// The recovery lock of a secret: `SHA-256(lp("BDLM_RECOVERY_LOCK_V1") ‖ x)`.
/// It is of another hash family than the root key's.
#[must_use]
pub fn recovery_lock(secret: &[u8; 32]) -> [u8; 32] {
    let mut pre = Zeroizing::new(Vec::with_capacity(64));
    lp(&mut pre, RECOVERY_LOCK_TAG);
    pre.extend_from_slice(secret);
    <sha2::Sha256 as sha2::Digest>::digest(pre.as_slice()).into()
}

/// The recovery commitment:
/// `SHA-256(lp("BDLM_RECOVERY_COMMIT_V1") ‖ x ‖ new_policy_digest)`.
#[must_use]
pub fn recovery_commitment(secret: &[u8; 32], new_policy_digest: &[u8; 32]) -> [u8; 32] {
    let mut pre = Zeroizing::new(Vec::with_capacity(96));
    lp(&mut pre, RECOVERY_COMMIT_TAG);
    pre.extend_from_slice(secret);
    pre.extend_from_slice(new_policy_digest);
    <sha2::Sha256 as sha2::Digest>::digest(pre.as_slice()).into()
}

/// The suite every leg signs: it binds the scheme of each leg, the first
/// signing device and the session.
///
/// exposed for: the first argument of a policy message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    /// The classical leg's scheme.
    pub c_scheme: SchemeId,
    /// The lattice leg's scheme.
    pub l_scheme: SchemeId,
    /// The hash leg's row (the first signing device's scheme); zero when the
    /// witness carries no device.
    pub h_row: SchemeId,
    /// The first signing device's tag; zero when the witness carries no
    /// device.
    pub device_tag: u32,
    /// The session, zero for a full signature.
    pub session_id: u32,
}

impl Suite {
    /// `policy_version(1) ‖ C(2) ‖ L(2) ‖ H(2) ‖ device_tag(4) ‖ session_id(4)`.
    #[must_use]
    pub fn encode(&self) -> [u8; SUITE_LEN] {
        let mut out = [0u8; SUITE_LEN];
        let parts: [&[u8]; 6] = [
            &[POLICY_VERSION],
            &self.c_scheme.to_be_bytes(),
            &self.l_scheme.to_be_bytes(),
            &self.h_row.to_be_bytes(),
            &self.device_tag.to_be_bytes(),
            &self.session_id.to_be_bytes(),
        ];
        let mut at = 0usize;
        for part in parts {
            for b in part {
                if let Some(slot) = out.get_mut(at) {
                    *slot = *b;
                }
                at += 1;
            }
        }
        out
    }
}

/// The digest every leg signs.
#[must_use]
pub fn message(
    ctx: &[u8],
    chain_id: u64,
    address: &[u8; 32],
    suite: &Suite,
    payload: &[u8],
) -> [u8; 32] {
    fields(&[
        MESSAGE_TAG,
        ctx,
        &chain_id.to_be_bytes(),
        address,
        &suite.encode(),
        payload,
    ])
}

/// A signing mode of `TxV10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Mode {
    /// Every live leg.
    Full = 1,
    /// Ed25519 and one device, under an open session.
    Session = 2,
    /// A full signature whose lattice leg a block's stamp proves.
    Stamped = 3,
    /// The root key signs the whole transaction (a root change of the
    /// sender's own policy). The policy door checks it.
    Root = 4,
    /// The recovery secret opens the lock. The policy door checks it.
    Recovery = 5,
}

impl Mode {
    /// The wire byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        // The discriminant is the wire byte.
        self as u8
    }

    /// The mode of a wire byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Full),
            2 => Some(Self::Session),
            3 => Some(Self::Stamped),
            4 => Some(Self::Root),
            5 => Some(Self::Recovery),
            _ => None,
        }
    }
}

/// One device of a policy as the state holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceView {
    /// The device tag.
    pub tag: u32,
    /// The device key.
    pub key: DeviceKey,
    /// The lowest leaf the device may still spend.
    pub next_leaf: u32,
}

/// The policy as a verifier reads it from state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyView {
    /// The classical public key.
    pub classical: [u8; ED25519_PUBLIC_KEY_LEN],
    /// The classical leg's scheme.
    pub c_scheme: SchemeId,
    /// The SHA3-256 digest of the lattice public key.
    pub lattice_digest: [u8; 32],
    /// The lattice leg's scheme.
    pub l_scheme: SchemeId,
    /// The pinned lattice public key, when the policy pinned it.
    pub lattice_pinned: Option<Vec<u8>>,
    /// The devices.
    pub devices: Vec<DeviceView>,
    /// How many distinct devices the hash leg needs (at least one).
    pub threshold: u8,
}

/// Which legs of a policy are live under a registry.
///
/// exposed for: the return type of `PolicyView::live`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveLegs {
    /// The classical leg.
    pub classical: bool,
    /// The lattice leg.
    pub lattice: bool,
    /// The hash leg: some listed device row verifies.
    pub hash: bool,
}

impl LiveLegs {
    /// How many legs are live.
    #[must_use]
    pub fn count(&self) -> usize {
        usize::from(self.classical) + usize::from(self.lattice) + usize::from(self.hash)
    }
}

impl PolicyView {
    /// The device of `tag`.
    #[must_use]
    pub fn device(&self, tag: u32) -> Option<&DeviceView> {
        self.devices.iter().find(|d| d.tag == tag)
    }

    /// The live legs under `registry`.
    #[must_use]
    pub fn live(&self, registry: &SchemeStatusRegistry) -> LiveLegs {
        LiveLegs {
            classical: registry.scheme_verifies(self.c_scheme),
            lattice: registry.scheme_verifies(self.l_scheme),
            hash: self
                .devices
                .iter()
                .any(|d| registry.scheme_verifies(d.key.row.scheme_id())),
        }
    }

    /// The distinct devices the hash leg needs.
    #[must_use]
    pub fn threshold(&self) -> usize {
        usize::from(self.threshold.max(1))
    }
}

/// One device's signature in a witness.
///
/// exposed for: a field of `PolicyWitness`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSignature {
    /// The device tag.
    pub tag: u32,
    /// The BUDL-2 signature; its first four bytes name the leaf.
    pub signature: Vec<u8>,
}

/// A decoded `TxV10` witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyWitness {
    /// The mode.
    pub mode: Mode,
    /// The classical signature, when the classical leg is live.
    pub classical: Option<[u8; ED25519_SIGNATURE_LEN]>,
    /// The lattice signature, in a full signature with a live lattice leg.
    pub lattice: Option<Vec<u8>>,
    /// The lattice public key, when the policy has not pinned it.
    pub lattice_key: Option<Vec<u8>>,
    /// The device signatures.
    pub devices: Vec<DeviceSignature>,
}

/// Which parts a witness holds: read from the policy and the mode, never
/// from lengths.
///
/// exposed for: how `PolicyWitness` is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessLayout {
    /// A classical signature.
    pub classical: bool,
    /// The lattice signature length, zero when the witness has none.
    pub lattice: usize,
    /// The lattice key length, zero when the witness has none.
    pub lattice_key: usize,
    /// The number of device signatures.
    pub devices: usize,
}

impl PolicyWitness {
    /// The encoding: mode ‖ classical ‖ lattice ‖ lattice key ‖ (tag ‖ BUDL)*.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.mode.byte()];
        if let Some(ed) = &self.classical {
            out.extend_from_slice(ed);
        }
        if let Some(sig) = &self.lattice {
            out.extend_from_slice(sig);
        }
        if let Some(pk) = &self.lattice_key {
            out.extend_from_slice(pk);
        }
        for d in &self.devices {
            out.extend_from_slice(&d.tag.to_be_bytes());
            out.extend_from_slice(&d.signature);
        }
        out
    }

    /// The mode a witness names, without decoding the rest.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Malformed`] for an empty witness or an unknown mode.
    pub fn mode_of(bytes: &[u8]) -> Result<Mode, PolicyError> {
        bytes
            .first()
            .copied()
            .and_then(Mode::from_byte)
            .ok_or(PolicyError::Malformed("witness mode"))
    }

    /// Decode a witness under `layout`; `sig_len` gives the BUDL signature
    /// length of a device tag. Any byte the layout does not expect is a
    /// reject.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Malformed`] for a short, long or unknown witness, and
    /// [`PolicyError::UnknownDevice`] for a tag the policy does not list.
    pub fn decode(
        bytes: &[u8],
        layout: &WitnessLayout,
        sig_len: &dyn Fn(u32) -> Option<usize>,
    ) -> Result<Self, PolicyError> {
        let mode = Self::mode_of(bytes)?;
        let mut rest = bytes.get(1..).unwrap_or(&[]);
        let mut take = |n: usize| -> Result<Vec<u8>, PolicyError> {
            let (head, tail) = rest
                .split_at_checked(n)
                .ok_or(PolicyError::Malformed("witness length"))?;
            rest = tail;
            Ok(head.to_vec())
        };
        let classical = if layout.classical {
            Some(
                <[u8; ED25519_SIGNATURE_LEN]>::try_from(take(ED25519_SIGNATURE_LEN)?.as_slice())
                    .map_err(|_| PolicyError::Malformed("classical signature"))?,
            )
        } else {
            None
        };
        let lattice = if layout.lattice > 0 {
            Some(take(layout.lattice)?)
        } else {
            None
        };
        let lattice_key = if layout.lattice_key > 0 {
            Some(take(layout.lattice_key)?)
        } else {
            None
        };
        let mut devices = Vec::with_capacity(layout.devices);
        for _ in 0..layout.devices {
            let tag = u32::from_be_bytes(
                <[u8; 4]>::try_from(take(4)?.as_slice())
                    .map_err(|_| PolicyError::Malformed("device tag"))?,
            );
            let len = sig_len(tag).ok_or(PolicyError::UnknownDevice)?;
            devices.push(DeviceSignature {
                tag,
                signature: take(len)?,
            });
        }
        if !rest.is_empty() {
            return Err(PolicyError::Malformed("witness has bytes past its layout"));
        }
        Ok(Self {
            mode,
            classical,
            lattice,
            lattice_key,
            devices,
        })
    }
}

/// What a verification is asked to accept beyond the witness itself.
#[derive(Debug, Clone, Copy)]
pub struct VerifyRequest<'a> {
    /// The FIPS 204 context and the policy context.
    pub ctx: &'a [u8],
    /// The chain.
    pub chain_id: u64,
    /// The account.
    pub address: &'a [u8; 32],
    /// The payload (a transaction's signing hash, a statement digest).
    pub payload: &'a [u8],
    /// The open session this signature may use: `(session_id, device_tag)`.
    pub session: Option<(u32, u32)>,
    /// Whether a block's stamp proves the lattice leg of this witness.
    pub stamped: bool,
    /// The lattice public key an opening revealed.
    pub opening_lattice: Option<&'a [u8]>,
    /// The device whose handover this signature authorizes: only it may
    /// spend its last leaf.
    pub handover_tag: Option<u32>,
    /// Whether sessions may be used (the canary alarm is below `Restrict`).
    pub sessions_allowed: bool,
}

impl<'a> VerifyRequest<'a> {
    /// A request for a full signature over `payload`: no session, no stamp,
    /// no handover.
    #[must_use]
    pub fn full(ctx: &'a [u8], chain_id: u64, address: &'a [u8; 32], payload: &'a [u8]) -> Self {
        Self {
            ctx,
            chain_id,
            address,
            payload,
            session: None,
            stamped: false,
            opening_lattice: None,
            handover_tag: None,
            sessions_allowed: true,
        }
    }
}

/// The result of an accepted signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The mode.
    pub mode: Mode,
    /// The `(device tag, leaf)` each signing device spent.
    pub leaves: Vec<(u32, u32)>,
}

fn check_context(ctx: &[u8]) -> Result<(), PolicyError> {
    if ctx.is_empty() || ctx.len() > super::ctx::MAX_CONTEXT_LEN {
        return Err(PolicyError::BadContext);
    }
    if !super::ctx::ACCOUNT_POLICY.contains(&ctx) {
        return Err(PolicyError::RoleNotPermitted);
    }
    Ok(())
}

/// The lattice scheme's `(public key, signature)` lengths.
fn lattice_lengths(l_scheme: SchemeId) -> Result<(usize, usize), PolicyError> {
    l_scheme
        .info()
        .and_then(|info| Some((info.public_key_len?, info.signature_len?)))
        .ok_or(PolicyError::UnsupportedScheme(l_scheme))
}

/// The layout of a witness of `mode` under `view` and `registry`.
/// `opening` says the lattice key travels in the transaction's opening.
///
/// # Errors
///
/// [`PolicyError::NoLiveLeg`] when no leg is live, and
/// [`PolicyError::ModeNotAllowed`] for a session the legs do not allow.
pub fn layout(
    registry: &SchemeStatusRegistry,
    view: &PolicyView,
    mode: Mode,
    opening: bool,
) -> Result<WitnessLayout, PolicyError> {
    let live = view.live(registry);
    if live.count() == 0 {
        return Err(PolicyError::NoLiveLeg);
    }
    let devices = if live.hash { view.threshold() } else { 0 };
    Ok(match mode {
        Mode::Full => {
            let (pk_len, sig_len) = if live.lattice {
                lattice_lengths(view.l_scheme)?
            } else {
                (0, 0)
            };
            WitnessLayout {
                classical: live.classical,
                lattice: sig_len,
                lattice_key: if live.lattice && view.lattice_pinned.is_none() && !opening {
                    pk_len
                } else {
                    0
                },
                devices,
            }
        }
        Mode::Stamped => WitnessLayout {
            classical: live.classical,
            lattice: 0,
            lattice_key: 0,
            devices,
        },
        Mode::Root | Mode::Recovery => {
            return Err(PolicyError::ModeNotAllowed(
                "root and recovery witnesses are checked by the policy door",
            ))
        }
        Mode::Session => {
            // A session is two legs, the classical key and one device, and
            // only while at least two legs are live.
            if live.count() < 2 || !live.classical || !live.hash {
                return Err(PolicyError::ModeNotAllowed(
                    "a session needs two live legs, the classical key and a device",
                ));
            }
            if !registry.scheme_signs(view.c_scheme) {
                return Err(PolicyError::ModeNotAllowed(
                    "a session needs an Active classical scheme",
                ));
            }
            WitnessLayout {
                classical: true,
                lattice: 0,
                lattice_key: 0,
                devices: 1,
            }
        }
    })
}

/// Verify a `TxV10` witness against the policy in state.
///
/// Every live leg must verify; a dead leg must be absent (the layout leaves
/// no room for it, so any byte of it is a reject); at least one leg must be
/// live. Each leg is checked even when another already failed.
///
/// # Errors
///
/// The first refusal in leg order: context, mode, classical, lattice,
/// devices.
pub fn verify_v5(
    registry: &SchemeStatusRegistry,
    view: &PolicyView,
    req: &VerifyRequest<'_>,
    witness: &[u8],
) -> Result<Verified, PolicyError> {
    check_context(req.ctx)?;
    let mode = PolicyWitness::mode_of(witness)?;
    match mode {
        Mode::Session if req.session.is_none() => {
            return Err(PolicyError::ModeNotAllowed("no open session"))
        }
        Mode::Session if !req.sessions_allowed => {
            return Err(PolicyError::ModeNotAllowed(
                "sessions are suspended at the Restrict alarm level",
            ))
        }
        Mode::Stamped if !req.stamped => {
            return Err(PolicyError::ModeNotAllowed(
                "a stamped witness outside a stamped block",
            ))
        }
        Mode::Root | Mode::Recovery => {
            return Err(PolicyError::ModeNotAllowed(
                "root and recovery witnesses are checked by the policy door",
            ))
        }
        _ => {}
    }
    let layout = layout(registry, view, mode, req.opening_lattice.is_some())?;
    let sig_len = |tag: u32| view.device(tag).map(|d| d.key.row.signature_len());
    let decoded = PolicyWitness::decode(witness, &layout, &sig_len)?;
    // Guardrail 14 (`guard::check_dead_leg` in the node's constitution;
    // this file is also built into the wallet core, which has none): the
    // layout leaves a dead leg no room, so it is neither required nor
    // present. Checked again on what was decoded.
    let live = view.live(registry);
    for (alive, has_bytes) in [
        (live.classical, decoded.classical.is_some()),
        (live.lattice, decoded.lattice.is_some()),
        (live.hash, !decoded.devices.is_empty()),
    ] {
        if !alive && has_bytes {
            return Err(PolicyError::Malformed("a dead leg carries bytes"));
        }
    }
    let session_id = match (mode, req.session) {
        (Mode::Session, Some((id, tag))) => {
            if decoded.devices.first().map(|d| d.tag) != Some(tag) {
                return Err(PolicyError::ModeNotAllowed(
                    "the session belongs to another device",
                ));
            }
            id
        }
        _ => 0,
    };
    let first = decoded.devices.first().and_then(|d| view.device(d.tag));
    let suite = Suite {
        c_scheme: view.c_scheme,
        l_scheme: view.l_scheme,
        h_row: first.map_or(SchemeId(0), |d| d.key.row.scheme_id()),
        device_tag: first.map_or(0, |d| d.tag),
        session_id,
    };
    let digest = message(req.ctx, req.chain_id, req.address, &suite, req.payload);
    let classical = match decoded.classical {
        Some(sig) if view.c_scheme == SchemeId::ED25519 => {
            verify_ed25519(&view.classical, &digest, &sig)
        }
        Some(_) => Err(PolicyError::UnsupportedScheme(view.c_scheme)),
        None => Ok(()),
    };
    let lattice = match &decoded.lattice {
        Some(sig) => {
            let key = decoded
                .lattice_key
                .as_deref()
                .or(view.lattice_pinned.as_deref())
                .or(req.opening_lattice);
            match key {
                Some(key) if key_digest(key) == view.lattice_digest => {
                    verify_lattice(registry, view.l_scheme, key, &digest, req.ctx, sig)
                }
                Some(_) => Err(PolicyError::LatticeKeyMismatch),
                None => Err(PolicyError::Malformed("lattice public key")),
            }
        }
        None => Ok(()),
    };
    let mut leaves: Vec<(u32, u32)> = Vec::with_capacity(decoded.devices.len());
    let mut hash = Ok(());
    for d in &decoded.devices {
        let result = verify_one_device(registry, view, req, mode, &leaves, d, &digest);
        match result {
            Ok(leaf) => leaves.push((d.tag, leaf)),
            Err(e) => {
                if hash.is_ok() {
                    hash = Err(e);
                }
                leaves.push((d.tag, u32::MAX));
            }
        }
    }
    classical?;
    lattice?;
    hash?;
    Ok(Verified { mode, leaves })
}

fn verify_one_device(
    registry: &SchemeStatusRegistry,
    view: &PolicyView,
    req: &VerifyRequest<'_>,
    mode: Mode,
    seen: &[(u32, u32)],
    d: &DeviceSignature,
    digest: &[u8; 32],
) -> Result<u32, PolicyError> {
    if seen.iter().any(|(tag, _)| *tag == d.tag) {
        return Err(PolicyError::DuplicateDevice);
    }
    let device = view.device(d.tag).ok_or(PolicyError::UnknownDevice)?;
    let scheme = device.key.row.scheme_id();
    if !registry.scheme_verifies(scheme) {
        return Err(PolicyError::BudlNotVerifiable);
    }
    if mode == Mode::Session && !registry.scheme_signs(scheme) {
        return Err(PolicyError::ModeNotAllowed(
            "the session device's row is not Active",
        ));
    }
    let leaf = DeviceKey::signature_leaf(&d.signature)?;
    if leaf < device.next_leaf {
        return Err(PolicyError::LeafSpent {
            next_leaf: device.next_leaf,
            leaf,
        });
    }
    if leaf == device.key.row.handover_leaf() && req.handover_tag != Some(d.tag) {
        return Err(PolicyError::HandoverLeafReserved);
    }
    device.key.verify(leaf, digest, &d.signature)?;
    Ok(leaf)
}

fn verify_lattice(
    registry: &SchemeStatusRegistry,
    l_scheme: SchemeId,
    key: &[u8],
    digest: &[u8; 32],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), PolicyError> {
    if l_scheme == SchemeId::ML_DSA_87 {
        pq::verify_and_role_in(registry, key, digest, ctx, sig).map_err(PolicyError::MlDsa)
    } else {
        pq::verify_in(registry, l_scheme, key, digest, ctx, sig).map_err(PolicyError::MlDsa)
    }
}

fn verify_ed25519(
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LEN],
) -> Result<(), PolicyError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| PolicyError::BadEd25519Key)?;
    if key.is_weak() {
        return Err(PolicyError::BadEd25519Key);
    }
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| PolicyError::Ed25519Rejected)
}

/// The keys an account reveals once, with the transaction that opens its
/// policy: the policy commitment, and so the address, follow from them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyOpening {
    /// The Ed25519 public key.
    pub ed25519: [u8; ED25519_PUBLIC_KEY_LEN],
    /// The ML-DSA-87 public key.
    pub ml_dsa_87: Vec<u8>,
    /// The first device's tag.
    pub device_tag: u32,
    /// The first device.
    pub device: DeviceKey,
    /// The digest of the SLH-DSA-SHAKE-256s root key.
    pub root_digest: [u8; 32],
    /// The recovery lock.
    pub recovery_lock: [u8; 32],
}

impl PolicyOpening {
    /// The encoding: Ed25519 ‖ ML-DSA ‖ tag ‖ lp16(device) ‖ root digest ‖
    /// recovery lock.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let device = self.device.to_bytes();
        let mut out = Vec::with_capacity(32 + ML_DSA_87_PUBLIC_KEY_LEN + 4 + 2 + device.len() + 64);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.ml_dsa_87);
        out.extend_from_slice(&self.device_tag.to_be_bytes());
        out.extend_from_slice(&u16::try_from(device.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&device);
        out.extend_from_slice(&self.root_digest);
        out.extend_from_slice(&self.recovery_lock);
        out
    }

    /// Decode an opening.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Malformed`] for a wrong length.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyError> {
        let bad = || PolicyError::Malformed("policy opening");
        let (ed, rest) = bytes.split_at_checked(32).ok_or_else(bad)?;
        let (ml, rest) = rest
            .split_at_checked(ML_DSA_87_PUBLIC_KEY_LEN)
            .ok_or_else(bad)?;
        let (tag, rest) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
        let (dlen, rest) = rest.split_first_chunk::<2>().ok_or_else(bad)?;
        let (device, rest) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*dlen)))
            .ok_or_else(bad)?;
        let (root, lock) = rest.split_at_checked(32).ok_or_else(bad)?;
        Ok(Self {
            ed25519: <[u8; 32]>::try_from(ed).map_err(|_| bad())?,
            ml_dsa_87: ml.to_vec(),
            device_tag: u32::from_be_bytes(*tag),
            device: DeviceKey::from_bytes(device)?,
            root_digest: <[u8; 32]>::try_from(root).map_err(|_| bad())?,
            recovery_lock: <[u8; 32]>::try_from(lock).map_err(|_| bad())?,
        })
    }

    /// The digest of the ML-DSA-87 key.
    #[must_use]
    pub fn ml_dsa_87_digest(&self) -> [u8; 32] {
        key_digest(&self.ml_dsa_87)
    }

    /// The policy commitment these keys open.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        policy_commitment(
            &self.ed25519,
            &self.ml_dsa_87_digest(),
            &self.root_digest,
            &self.device.digest(),
            &self.recovery_lock,
        )
    }

    /// The address these keys open.
    #[must_use]
    pub fn address(&self) -> [u8; 32] {
        address_v5(&self.commitment())
    }

    /// The view of the policy the opening creates: genesis schemes, one
    /// device at leaf 0, threshold one, nothing pinned.
    #[must_use]
    pub fn view(&self) -> PolicyView {
        PolicyView {
            classical: self.ed25519,
            c_scheme: SchemeId::ED25519,
            lattice_digest: self.ml_dsa_87_digest(),
            l_scheme: SchemeId::ML_DSA_87,
            lattice_pinned: None,
            devices: vec![DeviceView {
                tag: self.device_tag,
                key: self.device,
                next_leaf: 0,
            }],
            threshold: 1,
        }
    }
}

/// Verify a statement against the policy an opening creates, with no chain
/// state: `FULL` mode over `payload` under `ctx`, bound to `chain_id` and to
/// the address the opening derives, which is returned. It stands for an
/// account whose policy is still the one it opened with; a verifier that
/// holds the chain state checks against that state instead.
///
/// # Errors
///
/// [`PolicyError`] for a malformed opening, another mode or a refused leg.
pub fn verify_opening_statement(
    registry: &SchemeStatusRegistry,
    opening: &[u8],
    ctx: &[u8],
    chain_id: u64,
    payload: &[u8],
    witness: &[u8],
) -> Result<[u8; 32], PolicyError> {
    let opening = PolicyOpening::decode(opening)?;
    if PolicyWitness::mode_of(witness)? != Mode::Full {
        return Err(PolicyError::ModeNotAllowed(
            "a statement is signed in FULL mode",
        ));
    }
    let address = opening.address();
    let mut req = VerifyRequest::full(ctx, chain_id, &address, payload);
    req.opening_lattice = Some(&opening.ml_dsa_87);
    verify_v5(registry, &opening.view(), &req, witness)?;
    Ok(address)
}

enum DeviceSigner {
    L5(Box<BudlSigner<ParamsL5Device, CanonicalHash>>),
    TestFast(Box<BudlSigner<ParamsTestFast, CanonicalHash>>),
    D5W8(Box<BudlSigner<ParamsL5DeviceW8, CanonicalHash>>),
    D3W8(Box<BudlSigner<ParamsL3DeviceW8, CanonicalHash>>),
}

fn budl_err(e: budlum_budl::error::BudlError) -> PolicyError {
    PolicyError::Signing(format!("{e:?}"))
}

impl DeviceSigner {
    fn build(
        row: DeviceRow,
        seed: [u8; 32],
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<Self, PolicyError> {
        let w = EpochWindow(1);
        Ok(match row {
            DeviceRow::L5 => Self::L5(Box::new(
                BudlSigner::from_chain_log(seed, w, era_start, spent_through).map_err(budl_err)?,
            )),
            DeviceRow::TestFast => Self::TestFast(Box::new(
                BudlSigner::from_chain_log(seed, w, era_start, spent_through).map_err(budl_err)?,
            )),
            DeviceRow::D5W8 => Self::D5W8(Box::new(
                BudlSigner::from_chain_log(seed, w, era_start, spent_through).map_err(budl_err)?,
            )),
            DeviceRow::D3W8 => Self::D3W8(Box::new(
                BudlSigner::from_chain_log(seed, w, era_start, spent_through).map_err(budl_err)?,
            )),
        })
    }

    fn key(&self) -> DeviceKey {
        let (row, param, root, era_start) = match self {
            Self::L5(s) => (
                DeviceRow::L5,
                s.public().param,
                s.public().root,
                s.public().era_start,
            ),
            Self::TestFast(s) => (
                DeviceRow::TestFast,
                s.public().param,
                s.public().root,
                s.public().era_start,
            ),
            Self::D5W8(s) => (
                DeviceRow::D5W8,
                s.public().param,
                s.public().root,
                s.public().era_start,
            ),
            Self::D3W8(s) => (
                DeviceRow::D3W8,
                s.public().param,
                s.public().root,
                s.public().era_start,
            ),
        };
        DeviceKey {
            row,
            param,
            root,
            era_start,
        }
    }

    fn next_era(&self) -> Result<Self, PolicyError> {
        Ok(match self {
            Self::L5(s) => Self::L5(Box::new(s.next_era().map_err(budl_err)?)),
            Self::TestFast(s) => Self::TestFast(Box::new(s.next_era().map_err(budl_err)?)),
            Self::D5W8(s) => Self::D5W8(Box::new(s.next_era().map_err(budl_err)?)),
            Self::D3W8(s) => Self::D3W8(Box::new(s.next_era().map_err(budl_err)?)),
        })
    }

    fn sign(&mut self, position: u64, message: &[u8]) -> Result<Vec<u8>, PolicyError> {
        match self {
            Self::L5(s) => s.sign_at_height(position, message).map(|g| g.to_bytes()),
            Self::TestFast(s) => s.sign_at_height(position, message).map(|g| g.to_bytes()),
            Self::D5W8(s) => s.sign_at_height(position, message).map(|g| g.to_bytes()),
            Self::D3W8(s) => s.sign_at_height(position, message).map(|g| g.to_bytes()),
        }
        .map_err(budl_err)
    }
}

/// The signing half of one device of a policy: the Ed25519 and ML-DSA-87
/// seeds the policy shares, and this device's BUDL key with its leaf state.
pub struct PolicySigner {
    ed_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    ml_dsa_seed: Zeroizing<[u8; pq::ML_DSA_SEED_LEN]>,
    device: DeviceSigner,
    /// The tag this device signs under.
    sign_tag: u32,
    opening: PolicyOpening,
    pinned: bool,
}

impl core::fmt::Debug for PolicySigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PolicySigner")
            .field("device", &self.opening.device)
            .finish_non_exhaustive()
    }
}

impl PolicySigner {
    /// A signer whose device key has signed nothing yet. The device is tag
    /// [`FIRST_DEVICE_TAG`] and the recovery lock is all zero; see
    /// [`Self::with_tag`] and [`Self::with_recovery_lock`].
    ///
    /// # Errors
    ///
    /// [`PolicyError::Signing`] when a key cannot be derived.
    pub fn fresh(
        ed_seed: &[u8; ED25519_SEED_LEN],
        ml_dsa_seed: &[u8; pq::ML_DSA_SEED_LEN],
        device_seed: [u8; 32],
        row: DeviceRow,
        root_digest: [u8; 32],
    ) -> Result<Self, PolicyError> {
        Self::resume_in_era(ed_seed, ml_dsa_seed, device_seed, row, root_digest, 0, 0)
    }

    /// A signer whose device key already spent every leaf below `next_leaf`.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Signing`] when a key cannot be derived or `next_leaf`
    /// is past the tree.
    pub fn resume(
        ed_seed: &[u8; ED25519_SEED_LEN],
        ml_dsa_seed: &[u8; pq::ML_DSA_SEED_LEN],
        device_seed: [u8; 32],
        row: DeviceRow,
        root_digest: [u8; 32],
        next_leaf: u32,
    ) -> Result<Self, PolicyError> {
        Self::resume_in_era(
            ed_seed,
            ml_dsa_seed,
            device_seed,
            row,
            root_digest,
            0,
            next_leaf,
        )
    }

    /// A signer of the device era starting at seed-chain position
    /// `era_start` (after handovers), resumed at `next_leaf` of that era.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Signing`] when a key cannot be derived, and
    /// [`PolicyError::LeafOutOfRange`] for a `next_leaf` past the tree.
    pub fn resume_in_era(
        ed_seed: &[u8; ED25519_SEED_LEN],
        ml_dsa_seed: &[u8; pq::ML_DSA_SEED_LEN],
        device_seed: [u8; 32],
        row: DeviceRow,
        root_digest: [u8; 32],
        era_start: u64,
        next_leaf: u32,
    ) -> Result<Self, PolicyError> {
        if next_leaf > row.leaves() {
            return Err(PolicyError::LeafOutOfRange);
        }
        let device = DeviceSigner::build(row, device_seed, era_start, next_leaf.checked_sub(1))?;
        let ml_dsa_87 = pq::and_role_ml_dsa_public_key(ml_dsa_seed)
            .map_err(|e| PolicyError::Signing(e.to_string()))?;
        let ed25519 = SigningKey::from_bytes(ed_seed).verifying_key().to_bytes();
        let key = device.key();
        Ok(Self {
            ed_seed: Zeroizing::new(*ed_seed),
            ml_dsa_seed: Zeroizing::new(*ml_dsa_seed),
            device,
            sign_tag: FIRST_DEVICE_TAG,
            opening: PolicyOpening {
                ed25519,
                ml_dsa_87,
                device_tag: FIRST_DEVICE_TAG,
                device: key,
                root_digest,
                recovery_lock: [0; 32],
            },
            pinned: false,
        })
    }

    /// The same signer under device tag `tag`, which is also the first
    /// device's tag in its opening.
    #[must_use]
    pub fn with_tag(mut self, tag: u32) -> Self {
        self.sign_tag = tag;
        self.opening.device_tag = tag;
        self
    }

    /// The same signer with recovery lock `lock` in its opening.
    #[must_use]
    pub fn with_recovery_lock(mut self, lock: [u8; 32]) -> Self {
        self.opening.recovery_lock = lock;
        self
    }

    /// The same signer with the opening's first device replaced: a later
    /// device of an account signs under its own key and tag but names the
    /// address the first device opened. Production signers take the address
    /// as an argument (`PolicyAccount::joined`); this is the tests' shortcut.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_first_device(mut self, tag: u32, device: DeviceKey) -> Self {
        self.opening.device_tag = tag;
        self.opening.device = device;
        self
    }

    /// Tell the signer whether the account's policy pinned its lattice key:
    /// a pinned policy takes no key in the witness.
    ///
    /// exposed for: the policy tests and `examples/pq_measure.rs`; no account
    /// pins its lattice key while the reserved row stays closed.
    pub fn set_pinned(&mut self, pinned: bool) {
        self.pinned = pinned;
    }

    /// The keys this signer reveals when it opens a policy.
    #[must_use]
    pub fn keys(&self) -> &PolicyOpening {
        &self.opening
    }

    /// The account address of this signer's opening.
    #[must_use]
    pub fn address(&self) -> [u8; 32] {
        self.opening.address()
    }

    /// The tag this device signs under.
    #[must_use]
    pub fn device_tag(&self) -> u32 {
        self.sign_tag
    }

    /// This device's own key (the tree it signs with now).
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.device.key()
    }

    /// The successor tree of this device: what a `DeviceHandover` names.
    ///
    /// # Errors
    ///
    /// The BUDL key generation error.
    pub fn successor(&self) -> Result<DeviceKey, PolicyError> {
        Ok(self.device.next_era()?.key())
    }

    /// Move this signer to its successor tree once the handover took effect.
    ///
    /// # Errors
    ///
    /// The BUDL key generation error.
    pub fn hand_over(&mut self) -> Result<(), PolicyError> {
        self.device = self.device.next_era()?;
        Ok(())
    }

    /// Sign `digest` with this device at `leaf` of its current tree.
    ///
    /// # Errors
    ///
    /// [`PolicyError::LeafOutOfRange`] or the BUDL signing error (a spent
    /// leaf among them).
    fn sign_device(&mut self, leaf: u32, digest: &[u8; 32]) -> Result<Vec<u8>, PolicyError> {
        let key = self.device.key();
        if leaf >= key.row.leaves() {
            return Err(PolicyError::LeafOutOfRange);
        }
        let position = key
            .era_start
            .checked_add(u64::from(leaf))
            .ok_or(PolicyError::LeafOutOfRange)?;
        self.device.sign(position, digest)
    }

    /// The suite of this signer's own device under `session_id`.
    #[must_use]
    pub fn suite(&self, session_id: u32) -> Suite {
        Suite {
            c_scheme: SchemeId::ED25519,
            l_scheme: SchemeId::ML_DSA_87,
            h_row: self.device.key().row.scheme_id(),
            device_tag: self.sign_tag,
            session_id,
        }
    }

    /// The `FULL` witness over `payload` under `ctx` for `address`, with
    /// device leaf `leaf`. `opening` says whether the transaction carries the
    /// opening (the account has no policy yet): the lattice key then travels
    /// in the opening, not in the witness.
    ///
    /// `rnd` is the hedging randomness of the ML-DSA-87 signature; all zero
    /// selects the deterministic variant.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] for a bad context, a spent or out-of-range leaf, or a
    /// failing component.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_full(
        &mut self,
        ctx: &[u8],
        chain_id: u64,
        address: &[u8; 32],
        payload: &[u8],
        leaf: u32,
        opening: bool,
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>, PolicyError> {
        check_context(ctx)?;
        let digest = message(ctx, chain_id, address, &self.suite(0), payload);
        let budl = self.sign_device(leaf, &digest)?;
        let lattice = pq::and_role_ml_dsa_sign(&self.ml_dsa_seed, &digest, ctx, rnd)
            .map_err(PolicyError::MlDsa)?;
        let classical = SigningKey::from_bytes(&self.ed_seed)
            .sign(&digest)
            .to_bytes();
        Ok(PolicyWitness {
            mode: Mode::Full,
            classical: Some(classical),
            lattice: Some(lattice),
            lattice_key: (!self.pinned && !opening).then(|| self.opening.ml_dsa_87.clone()),
            devices: vec![DeviceSignature {
                tag: self.sign_tag,
                signature: budl,
            }],
        }
        .encode())
    }

    /// The `SESSION` witness under open session `session_id` of this device.
    ///
    /// # Errors
    ///
    /// As [`Self::sign_full`].
    pub fn sign_session(
        &mut self,
        ctx: &[u8],
        chain_id: u64,
        address: &[u8; 32],
        payload: &[u8],
        leaf: u32,
        session_id: u32,
    ) -> Result<Vec<u8>, PolicyError> {
        check_context(ctx)?;
        let digest = message(ctx, chain_id, address, &self.suite(session_id), payload);
        let budl = self.sign_device(leaf, &digest)?;
        let classical = SigningKey::from_bytes(&self.ed_seed)
            .sign(&digest)
            .to_bytes();
        Ok(PolicyWitness {
            mode: Mode::Session,
            classical: Some(classical),
            lattice: None,
            lattice_key: None,
            devices: vec![DeviceSignature {
                tag: self.sign_tag,
                signature: budl,
            }],
        }
        .encode())
    }
}

/// The domain tag of the digest a `ROOT` witness signs.
const ROOT_TX_TAG: &[u8] = b"BDLM_AUTH_ROOT_TX_V1";

/// The digest a `ROOT` witness signs: the chain, the account and the
/// transaction's signing hash. The root key then authorizes the transaction
/// itself (its fee and nonce included), not only the change it carries.
#[must_use]
pub fn root_tx_digest(chain_id: u64, address: &[u8; 32], signing_hash: &[u8]) -> [u8; 32] {
    fields(&[ROOT_TX_TAG, &chain_id.to_be_bytes(), address, signing_hash])
}

/// Sign a policy change with the SLH-DSA-SHAKE-256s root key.
///
/// # Errors
///
/// [`PolicyError::Signing`] for a wrong seed length.
pub fn sign_root(root_seed: &[u8], change_digest: &[u8; 32]) -> Result<Vec<u8>, PolicyError> {
    pq::slh_dsa_sign(
        SchemeId::SLH_DSA_SHAKE_256S,
        root_seed,
        change_digest,
        super::ctx::AUTH_POLICY_V2,
        None,
    )
    .map_err(|e| PolicyError::Signing(e.to_string()))
}

/// Verify a root signature over a policy change.
///
/// # Errors
///
/// [`PolicyError::MlDsa`] carries the SLH-DSA refusal (the facade error type
/// is shared).
pub fn verify_root_in(
    registry: &SchemeStatusRegistry,
    root_key: &[u8],
    change_digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), PolicyError> {
    pq::verify_in(
        registry,
        SchemeId::SLH_DSA_SHAKE_256S,
        root_key,
        change_digest,
        super::ctx::AUTH_POLICY_V2,
        signature,
    )
    .map_err(PolicyError::MlDsa)
}

#[cfg(test)]
mod tests {
    use super::super::scheme::{SchemeStatus, TransitionSource};
    use super::*;

    const CTX: &[u8] = super::super::ctx::TX_V10;
    const CHAIN: u64 = 7;

    fn signer(device_seed: u8) -> PolicySigner {
        PolicySigner::fresh(
            &[1; 32],
            &[2; 32],
            [device_seed; 32],
            DeviceRow::TestFast,
            [9; 32],
        )
        .unwrap()
    }

    fn view_of(s: &PolicySigner) -> PolicyView {
        s.keys().view()
    }

    fn req<'a>(address: &'a [u8; 32], payload: &'a [u8]) -> VerifyRequest<'a> {
        VerifyRequest::full(CTX, CHAIN, address, payload)
    }

    fn genesis() -> SchemeStatusRegistry {
        SchemeStatusRegistry::genesis()
    }

    fn kill(reg: &mut SchemeStatusRegistry, id: SchemeId) {
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            reg.transition_scheme(id, to, TransitionSource::CanaryAlarm)
                .unwrap();
        }
    }

    fn full(s: &mut PolicySigner, address: &[u8; 32], payload: &[u8], leaf: u32) -> Vec<u8> {
        s.sign_full(CTX, CHAIN, address, payload, leaf, false, &[0; 32])
            .unwrap()
    }

    /// The mode bytes are the wire format: a cast and `byte` agree, and
    /// every byte reads back as its mode. A ROOT witness once went out as
    /// byte 3 (STAMPED) because the enum was cast before it had explicit
    /// discriminants.
    #[test]
    fn mode_bytes_are_frozen() {
        let modes = [
            (Mode::Full, 1),
            (Mode::Session, 2),
            (Mode::Stamped, 3),
            (Mode::Root, 4),
            (Mode::Recovery, 5),
        ];
        for (mode, byte) in modes {
            assert_eq!(mode.byte(), byte);
            assert_eq!(mode as u8, byte);
            assert_eq!(Mode::from_byte(byte), Some(mode));
        }
        assert_eq!(Mode::from_byte(0), None);
        assert_eq!(Mode::from_byte(6), None);
    }

    #[test]
    fn all_live_legs_must_verify() {
        let mut s = signer(3);
        let view = view_of(&s);
        let address = s.address();
        let w = full(&mut s, &address, b"payload", 0);
        let ok = verify_v5(&genesis(), &view, &req(&address, b"payload"), &w).unwrap();
        assert_eq!(ok.leaves, vec![(FIRST_DEVICE_TAG, 0)]);
        assert!(verify_v5(&genesis(), &view, &req(&address, b"other"), &w).is_err());
        let other = [0xEE; 32];
        assert!(verify_v5(&genesis(), &view, &req(&other, b"payload"), &w).is_err());
        let mut wrong_chain = req(&address, b"payload");
        wrong_chain.chain_id = CHAIN + 1;
        assert!(verify_v5(&genesis(), &view, &wrong_chain, &w).is_err());
        // One flipped byte in any leg is a reject.
        for at in [5usize, 70, 4700, w.len() - 10] {
            let mut bad = w.clone();
            bad[at] ^= 1;
            assert!(verify_v5(&genesis(), &view, &req(&address, b"payload"), &bad).is_err());
        }
        // A byte past the layout is a reject.
        let mut long = w;
        long.push(0);
        assert!(verify_v5(&genesis(), &view, &req(&address, b"payload"), &long).is_err());
    }

    #[test]
    fn tx_v10_full_pinned_is_5580_bytes() {
        assert_eq!(DeviceRow::D3W8.signature_len(), 884);
        assert_eq!(DeviceRow::D5W8.signature_len(), 1428);
        let d3 = 1 + ED25519_SIGNATURE_LEN + ML_DSA_87_SIGNATURE_LEN + 4 + 884;
        assert_eq!(d3, 5580);
        assert_eq!(d3 + ML_DSA_87_PUBLIC_KEY_LEN, 8172);
        let mut s = signer(3);
        s.set_pinned(true);
        let address = s.address();
        let pinned = full(&mut s, &address, b"p", 0);
        assert_eq!(
            pinned.len(),
            1 + 64 + 4627 + 4 + DeviceRow::TestFast.signature_len()
        );
        s.set_pinned(false);
        let unpinned = full(&mut s, &address, b"p", 1);
        assert_eq!(unpinned.len(), pinned.len() + 2592);
        // The pinned witness verifies against a pinned policy, the unpinned
        // one against an unpinned policy, and neither against the other.
        let mut view = view_of(&s);
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &unpinned).is_ok());
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &pinned).is_err());
        view.lattice_pinned = Some(s.keys().ml_dsa_87.clone());
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &pinned).is_ok());
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &unpinned).is_err());
    }

    #[test]
    fn tx_v10_session_is_953_bytes() {
        assert_eq!(1 + 64 + 4 + DeviceRow::D3W8.signature_len(), 953);
        let mut s = signer(4);
        let address = s.address();
        let w = s.sign_session(CTX, CHAIN, &address, b"p", 0, 1).unwrap();
        assert_eq!(w.len(), 1 + 64 + 4 + DeviceRow::TestFast.signature_len());
        let view = view_of(&s);
        let mut r = req(&address, b"p");
        r.session = Some((1, FIRST_DEVICE_TAG));
        assert!(verify_v5(&genesis(), &view, &r, &w).is_ok());
        // Without the open session, or under another session id, it fails.
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &w).is_err());
        r.session = Some((2, FIRST_DEVICE_TAG));
        assert!(verify_v5(&genesis(), &view, &r, &w).is_err());
        // A session of another device does not take this device's signature.
        r.session = Some((1, FIRST_DEVICE_TAG + 1));
        assert!(verify_v5(&genesis(), &view, &r, &w).is_err());
    }

    #[test]
    fn session_rejected_at_restrict() {
        let mut s = signer(4);
        let address = s.address();
        let w = s.sign_session(CTX, CHAIN, &address, b"p", 0, 1).unwrap();
        let mut r = req(&address, b"p");
        r.session = Some((1, FIRST_DEVICE_TAG));
        r.sessions_allowed = false;
        assert_eq!(
            verify_v5(&genesis(), &view_of(&s), &r, &w),
            Err(PolicyError::ModeNotAllowed(
                "sessions are suspended at the Restrict alarm level"
            ))
        );
    }

    #[test]
    fn stamped_only_inside_a_stamped_block() {
        let mut s = signer(5);
        let address = s.address();
        let view = view_of(&s);
        let w = full(&mut s, &address, b"p", 0);
        let lay = layout(&genesis(), &view, Mode::Full, false).unwrap();
        let mut decoded =
            PolicyWitness::decode(&w, &lay, &|_| Some(DeviceRow::TestFast.signature_len()))
                .unwrap();
        decoded.mode = Mode::Stamped;
        decoded.lattice = None;
        decoded.lattice_key = None;
        let stamped = decoded.encode();
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &stamped).is_err());
        let mut r = req(&address, b"p");
        r.stamped = true;
        // FULL and STAMPED sign one message: the same signatures verify.
        assert!(verify_v5(&genesis(), &view, &r, &stamped).is_ok());
    }

    #[test]
    fn dead_leg_is_skipped_and_must_be_empty() {
        let mut s = signer(5);
        let view = view_of(&s);
        let address = s.address();
        let mut reg = genesis();
        kill(&mut reg, SchemeId::ML_DSA_87);
        // The signer still produced a lattice leg: any byte of a dead leg is
        // a reject.
        let with_dead = full(&mut s, &address, b"p", 0);
        assert!(verify_v5(&reg, &view, &req(&address, b"p"), &with_dead).is_err());
        // The same signature without the dead leg verifies: the digest does
        // not name liveness.
        let lay = layout(&genesis(), &view, Mode::Full, false).unwrap();
        let decoded = PolicyWitness::decode(&with_dead, &lay, &|_| {
            Some(DeviceRow::TestFast.signature_len())
        })
        .unwrap();
        let mut skipped = decoded.clone();
        skipped.lattice = None;
        skipped.lattice_key = None;
        assert!(verify_v5(&reg, &view, &req(&address, b"p"), &skipped.encode()).is_ok());
        // A live leg cannot be dropped.
        let mut no_classical = decoded;
        no_classical.classical = None;
        assert!(verify_v5(
            &genesis(),
            &view,
            &req(&address, b"p"),
            &no_classical.encode()
        )
        .is_err());
    }

    #[test]
    fn single_live_leg_closes_sessions() {
        let mut s = signer(6);
        let view = view_of(&s);
        let address = s.address();
        let mut reg = genesis();
        kill(&mut reg, SchemeId::ML_DSA_87);
        let w = s.sign_session(CTX, CHAIN, &address, b"p", 0, 1).unwrap();
        let mut r = req(&address, b"p");
        r.session = Some((1, FIRST_DEVICE_TAG));
        // Two live legs: the session stands.
        assert!(verify_v5(&reg, &view, &r, &w).is_ok());
        kill(&mut reg, SchemeId::ED25519);
        assert_eq!(view.live(&reg).count(), 1);
        let w = s.sign_session(CTX, CHAIN, &address, b"p", 1, 1).unwrap();
        assert!(matches!(
            verify_v5(&reg, &view, &r, &w),
            Err(PolicyError::ModeNotAllowed(_))
        ));
    }

    #[test]
    fn no_live_leg_allows_only_root_and_recovery() {
        let mut s = signer(7);
        let view = view_of(&s);
        let address = s.address();
        let mut reg = genesis();
        kill(&mut reg, SchemeId::ML_DSA_87);
        kill(&mut reg, SchemeId::ED25519);
        kill(&mut reg, SchemeId::BUDL2_TEST);
        assert_eq!(view.live(&reg).count(), 0);
        let w = full(&mut s, &address, b"p", 0);
        assert_eq!(
            verify_v5(&reg, &view, &req(&address, b"p"), &w),
            Err(PolicyError::NoLiveLeg)
        );
        // The bare mode byte, every leg empty, is refused just the same.
        assert_eq!(
            verify_v5(&reg, &view, &req(&address, b"p"), &[Mode::Full.byte()]),
            Err(PolicyError::NoLiveLeg)
        );
    }

    #[test]
    fn suite_binding_rejects_cross_scheme_replay() {
        let mut s = signer(8);
        let address = s.address();
        let w = full(&mut s, &address, b"p", 0);
        // The same keys listed under another lattice scheme: the suite
        // differs, so nothing verifies.
        let mut view = view_of(&s);
        view.l_scheme = SchemeId::FN_DSA_1024;
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &w).is_err());
        let a = Suite {
            c_scheme: SchemeId::ED25519,
            l_scheme: SchemeId::ML_DSA_87,
            h_row: SchemeId::BUDL2_L3_DEVICE_W8,
            device_tag: 0,
            session_id: 0,
        };
        for b in [
            Suite {
                h_row: SchemeId::BUDL2_L5_DEVICE_W8,
                ..a
            },
            Suite {
                l_scheme: SchemeId::FN_DSA_1024,
                ..a
            },
            Suite { device_tag: 1, ..a },
            Suite { session_id: 1, ..a },
        ] {
            assert_ne!(
                message(CTX, CHAIN, &address, &a, b"p"),
                message(CTX, CHAIN, &address, &b, b"p")
            );
        }
    }

    #[test]
    fn device_leaf_must_increase() {
        let mut s = signer(9);
        let address = s.address();
        let mut view = view_of(&s);
        let w = full(&mut s, &address, b"p", 3);
        assert_eq!(
            verify_v5(&genesis(), &view, &req(&address, b"p"), &w)
                .unwrap()
                .leaves,
            vec![(FIRST_DEVICE_TAG, 3)]
        );
        view.devices[0].next_leaf = 4;
        assert_eq!(
            verify_v5(&genesis(), &view, &req(&address, b"p"), &w),
            Err(PolicyError::LeafSpent {
                next_leaf: 4,
                leaf: 3
            })
        );
        // The signer refuses a leaf below one it signed.
        assert!(s
            .sign_full(CTX, CHAIN, &address, b"q", 2, false, &[0; 32])
            .is_err());
    }

    #[test]
    fn leaf_1023_only_for_handover() {
        assert_eq!(DeviceRow::D3W8.handover_leaf(), 1023);
        assert_eq!(DeviceRow::D5W8.handover_leaf(), 1023);
        let last = DeviceRow::TestFast.handover_leaf();
        let mut s = signer(10);
        let address = s.address();
        let view = view_of(&s);
        let w = full(&mut s, &address, b"p", last);
        assert_eq!(
            verify_v5(&genesis(), &view, &req(&address, b"p"), &w),
            Err(PolicyError::HandoverLeafReserved)
        );
        let mut r = req(&address, b"p");
        r.handover_tag = Some(FIRST_DEVICE_TAG + 1);
        assert_eq!(
            verify_v5(&genesis(), &view, &r, &w),
            Err(PolicyError::HandoverLeafReserved)
        );
        r.handover_tag = Some(FIRST_DEVICE_TAG);
        assert!(verify_v5(&genesis(), &view, &r, &w).is_ok());
    }

    /// The root signs a policy change under its own context only: the
    /// signature verifies over that digest, not over another one, and a
    /// signature by the same key under another context is refused.
    #[test]
    fn the_root_signs_policy_changes_only_under_its_context() {
        let seed = [0x6E; 96];
        let root_key = pq::slh_dsa_public_key(SchemeId::SLH_DSA_SHAKE_256S, &seed).unwrap();
        let digest = [0x42; 32];
        let sig = sign_root(&seed, &digest).unwrap();
        assert!(verify_root_in(&genesis(), &root_key, &digest, &sig).is_ok());
        assert!(verify_root_in(&genesis(), &root_key, &[0x43; 32], &sig).is_err());
        let other = pq::slh_dsa_sign(
            SchemeId::SLH_DSA_SHAKE_256S,
            &seed,
            &digest,
            super::super::ctx::TX_V10,
            None,
        )
        .unwrap();
        assert!(verify_root_in(&genesis(), &root_key, &digest, &other).is_err());
        // A withdrawn root scheme verifies nothing.
        let mut reg = genesis();
        kill(&mut reg, SchemeId::SLH_DSA_SHAKE_256S);
        assert!(verify_root_in(&reg, &root_key, &digest, &sig).is_err());
    }

    /// Another device of the account holds the same policy keys (classical,
    /// lattice, root, recovery lock) and a device key of its own; each
    /// device's signature verifies under the policy that lists both.
    #[test]
    fn another_device_signs_for_the_same_policy_keys() {
        let mut first = signer(21);
        let (a, b) = (first.keys().clone(), signer(22).keys().clone());
        assert_eq!(a.ed25519, b.ed25519);
        assert_eq!(a.ml_dsa_87, b.ml_dsa_87);
        assert_eq!(a.root_digest, b.root_digest);
        assert_eq!(a.recovery_lock, b.recovery_lock);
        assert_ne!(a.device, b.device);
        let address = first.address();
        let tag = 1;
        let mut second = signer(22).with_tag(tag).with_first_device(0, a.device);
        assert_eq!(second.address(), address);
        let mut view = view_of(&first);
        view.devices.push(DeviceView {
            tag,
            key: b.device,
            next_leaf: 0,
        });
        let w1 = full(&mut first, &address, b"p", 0);
        let w2 = full(&mut second, &address, b"p", 0);
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &w1).is_ok());
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &w2).is_ok());
        // A third device the policy does not list is refused.
        let mut stranger = signer(23).with_tag(2).with_first_device(0, a.device);
        let w3 = full(&mut stranger, &address, b"p", 0);
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &w3).is_err());
    }

    #[test]
    fn device_successor_keeps_the_signer_parameter() {
        let mut s = signer(11);
        let first = s.device();
        let next = s.successor().unwrap();
        assert_eq!(next.param, first.param);
        assert_eq!(
            next.era_start,
            first.era_start + u64::from(DeviceRow::TestFast.leaves())
        );
        assert_eq!(first.successor(next.root), next);
        s.hand_over().unwrap();
        assert_eq!(s.device(), next);
        // The successor signs from its own leaf 0; the address stays.
        let address = s.address();
        let w = full(&mut s, &address, b"p", 0);
        let mut view = view_of(&s);
        view.devices[0].key = next;
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &w).is_ok());
    }

    #[test]
    fn threshold_needs_distinct_devices() {
        let mut a = signer(12);
        let mut b = signer(13).with_tag(1);
        let address = a.address();
        let mut view = view_of(&a);
        view.devices.push(DeviceView {
            tag: 1,
            key: b.device(),
            next_leaf: 0,
        });
        view.threshold = 2;
        let wa = full(&mut a, &address, b"p", 0);
        let lay = layout(&genesis(), &view_of(&a), Mode::Full, false).unwrap();
        let len = |_| Some(DeviceRow::TestFast.signature_len());
        let mut both = PolicyWitness::decode(&wa, &lay, &len).unwrap();
        // One device alone does not meet a threshold of two.
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &both.encode()).is_err());
        // The second device signs the digest of the suite the first names.
        let digest = message(CTX, CHAIN, &address, &a.suite(0), b"p");
        let sb = b.sign_device(0, &digest).unwrap();
        both.devices.push(DeviceSignature {
            tag: 1,
            signature: sb,
        });
        assert!(verify_v5(&genesis(), &view, &req(&address, b"p"), &both.encode()).is_ok());
        // The same device twice is refused.
        let mut twice = both;
        twice.devices[1] = twice.devices[0].clone();
        assert_eq!(
            verify_v5(&genesis(), &view, &req(&address, b"p"), &twice.encode()),
            Err(PolicyError::DuplicateDevice)
        );
    }

    #[test]
    fn encodings_round_trip_and_reject_other_lengths() {
        let s = signer(14);
        let opening = s.keys().clone();
        assert_eq!(
            PolicyOpening::decode(&opening.encode()),
            Ok(opening.clone())
        );
        let mut long = opening.encode();
        long.push(0);
        assert!(PolicyOpening::decode(&long).is_err());
        let key = opening.device;
        assert_eq!(DeviceKey::from_bytes(&key.to_bytes()), Ok(key));
        assert!(DeviceKey::from_bytes(&key.to_bytes()[1..]).is_err());
        assert_eq!(DeviceRow::D3W8.public_key_len(), 40);
        assert_eq!(DeviceRow::D5W8.public_key_len(), 48);
        for row in [
            DeviceRow::L5,
            DeviceRow::TestFast,
            DeviceRow::D5W8,
            DeviceRow::D3W8,
        ] {
            assert_eq!(DeviceRow::from_scheme(row.scheme_id()), Some(row));
        }
    }

    #[test]
    fn the_address_commits_to_every_opening_key() {
        let s = signer(15);
        let base = s.keys().clone();
        let a = base.address();
        let mut other = base.clone();
        other.recovery_lock = [1; 32];
        assert_ne!(other.address(), a);
        let mut other = base.clone();
        other.root_digest = [1; 32];
        assert_ne!(other.address(), a);
        let mut other = base.clone();
        other.ed25519 = [1; 32];
        assert_ne!(other.address(), a);
        let mut other = base;
        other.device.era_start += 1;
        assert_ne!(other.address(), a);
    }

    #[test]
    fn recovery_lock_is_sha2_of_the_secret() {
        let x = recovery_secret(&[7u8; 32]);
        let lock = recovery_lock(&x);
        assert_ne!(lock, [0; 32]);
        assert_ne!(recovery_lock(&recovery_secret(&[8u8; 32])), lock);
        assert_ne!(
            recovery_commitment(&x, &[1; 32]),
            recovery_commitment(&x, &[2; 32])
        );
    }

    #[test]
    fn mldsa87_policy_component_cannot_authorize_another_application_role() {
        let mut s = signer(16);
        let address = s.address();
        let w = full(&mut s, &address, b"p", 0);
        for outside in [super::super::ctx::POA_V2, super::super::ctx::EVIDENCE_V2] {
            assert_eq!(
                s.sign_full(outside, CHAIN, &address, b"p", 1, false, &[0; 32]),
                Err(PolicyError::RoleNotPermitted)
            );
            let r = VerifyRequest::full(outside, CHAIN, &address, b"p");
            assert_eq!(
                verify_v5(&genesis(), &view_of(&s), &r, &w),
                Err(PolicyError::RoleNotPermitted)
            );
        }
        // A signature under one account context is not one under another.
        let r = VerifyRequest::full(
            super::super::ctx::IDENTITY_ADDR_LINK_V1,
            CHAIN,
            &address,
            b"p",
        );
        assert!(verify_v5(&genesis(), &view_of(&s), &r, &w).is_err());
    }
}
