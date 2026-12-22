//! Account authorization policy keys, policy signatures and Address V4.
//!
//! Every account signs under one policy: an Ed25519 key, an ML-DSA-87 key and
//! a BUDL hash key per device, all three required (the AND rule across the
//! three domains). Within the hash domain any device key the policy lists is
//! enough, and each device has its own leaf counter. A separate
//! SLH-DSA-SHAKE-256s root key signs only policy changes and recovery.
//!
//! ```text
//! device   = SHA3-256(len "BDLM_AUTH_DEVICE_V4" || len u8 row || len root)
//! policy   = SHA3-256(len "BDLM_AUTH_POLICY_V4" || len ed25519_pk
//!                     || len SHA3-256(ml_dsa_87_pk) || len SHA3-256(root_pk)
//!                     || len device(first device))
//! address  = SHA3-256(len "BDLM_ADDRESS_V4" || len policy)
//! ```
//!
//! Every field is length prefixed (`u32` big endian). The address commits to
//! the policy the account was opened with; the chain keeps the current policy
//! in state, so a device added later or a key replaced by the root does not
//! move the address.
//!
//! A signature signs one representative of `(ctx, payload)` in each domain:
//! Ed25519 over it, ML-DSA-87 over it under the FIPS 204 context `ctx`, and
//! the device's BUDL key over it at height `leaf` (one leaf per signature,
//! the window is one). The representative is
//! `SHA3-256(len "BDLM_AUTH_POLICY_MSG_V4" || len ctx || len payload)`.
//!
//! This file has no dependency on the rest of the node. `crates/wallet-core`
//! mounts the same source, so a wallet and a node derive the same address and
//! verify the same signature.

use super::pq::{self, PqError};
use super::scheme::{SchemeId, SchemeStatusRegistry};
use budlum_budl::params::ParamsTestFast;
use budlum_budl::sign::{verify_at_height, BudlPublicKey, BudlSignature, BudlSigner};
use budlum_budl::{BudlParams, CanonicalHash, EpochWindow, ParamsL5Device};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// The domain tag of the address.
const ADDRESS_TAG: &[u8] = b"BDLM_ADDRESS_V4";
/// The domain tag of the policy commitment.
const POLICY_TAG: &[u8] = b"BDLM_AUTH_POLICY_V4";
/// The domain tag of a device key digest.
const DEVICE_TAG: &[u8] = b"BDLM_AUTH_DEVICE_V4";
/// The domain tag of the signed representative.
const MESSAGE_TAG: &[u8] = b"BDLM_AUTH_POLICY_MSG_V4";

/// The Ed25519 public key length.
const ED25519_PUBLIC_KEY_LEN: usize = 32;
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
/// The encoded device key length: row byte, signer parameter and root.
const DEVICE_KEY_LEN: usize = 49;
/// This constant is exposed for the `pq_measure` example, which prints the size table.
///
/// The encoded policy keys length.
pub const POLICY_KEYS_LEN: usize =
    1 + ED25519_PUBLIC_KEY_LEN + ML_DSA_87_PUBLIC_KEY_LEN + DEVICE_KEY_LEN + 32;
/// The version byte of both encodings.
const ENCODING_VERSION: u8 = 4;

/// The BUDL parameter row of a device key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceRow {
    /// The production device row (`ParamsL5Device`): the level-5
    /// Winternitz shape on 1024 leaves. A device whose leaves run out hands
    /// over to a fresh device key through the policy door.
    L5,
    /// The 16-leaf test row. A network genesis refuses it.
    TestFast,
}

impl DeviceRow {
    /// The wire byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::L5 => 1,
            Self::TestFast => 2,
        }
    }

    /// The row of a wire byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::L5),
            2 => Some(Self::TestFast),
            _ => None,
        }
    }

    /// The scheme identifier of the row in the scheme table.
    #[must_use]
    pub const fn scheme_id(self) -> SchemeId {
        match self {
            Self::L5 => SchemeId::BUDL2_L5_DEVICE,
            Self::TestFast => SchemeId::BUDL2_TEST,
        }
    }

    /// The number of leaves one device key carries.
    #[must_use]
    pub const fn leaves(self) -> u32 {
        match self {
            Self::L5 => 1u32 << ParamsL5Device::T_LOG2,
            Self::TestFast => 1u32 << ParamsTestFast::T_LOG2,
        }
    }

    /// The encoded BUDL signature length of the row.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::L5 => BudlSignature::<ParamsL5Device>::encoded_len(),
            Self::TestFast => BudlSignature::<ParamsTestFast>::encoded_len(),
        }
    }
}

/// The BUDL public key of one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceKey {
    /// The parameter row.
    pub row: DeviceRow,
    /// The BUDL-2 signer parameter `P`.
    pub param: [u8; 16],
    /// The leaf tree root.
    pub root: [u8; 32],
}

impl DeviceKey {
    /// The digest a policy lists the device under.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        fields(&[DEVICE_TAG, &[self.row.byte()], &self.param, &self.root])
    }

    /// The 49-byte encoding: row byte, signer parameter, root.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; DEVICE_KEY_LEN] {
        let mut out = [0u8; DEVICE_KEY_LEN];
        let (row, rest) = out.split_at_mut(1);
        let (param, root) = rest.split_at_mut(16);
        row.copy_from_slice(&[self.row.byte()]);
        param.copy_from_slice(&self.param);
        root.copy_from_slice(&self.root);
        out
    }

    /// Decode a device key.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Malformed`] for a wrong length or an unknown row.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        let bytes = <&[u8; DEVICE_KEY_LEN]>::try_from(bytes)
            .map_err(|_| PolicyError::Malformed("device key length"))?;
        let (row, rest) = bytes.split_at(1);
        let (param, root) = rest.split_at(16);
        let row = row
            .first()
            .copied()
            .and_then(DeviceRow::from_byte)
            .ok_or(PolicyError::Malformed("device row"))?;
        let param =
            <[u8; 16]>::try_from(param).map_err(|_| PolicyError::Malformed("device param"))?;
        let root = <[u8; 32]>::try_from(root).map_err(|_| PolicyError::Malformed("device root"))?;
        Ok(Self { row, param, root })
    }

    /// Verify a BUDL signature of this device at `leaf`.
    ///
    /// # Errors
    ///
    /// [`PolicyError::BudlRejected`] or [`PolicyError::Malformed`].
    pub fn verify(&self, leaf: u32, message: &[u8], signature: &[u8]) -> Result<(), PolicyError> {
        if leaf >= self.row.leaves() {
            return Err(PolicyError::LeafOutOfRange);
        }
        let window = EpochWindow(1);
        let height = u64::from(leaf);
        match self.row {
            DeviceRow::L5 => {
                let pk = BudlPublicKey::<ParamsL5Device>::from_parts(
                    self.param,
                    self.root,
                    window,
                    ParamsL5Device::NAME,
                );
                let sig = BudlSignature::<ParamsL5Device>::from_bytes(signature)
                    .map_err(|_| PolicyError::Malformed("budl signature"))?;
                verify_at_height::<CanonicalHash, ParamsL5Device>(&pk, height, message, &sig)
                    .map_err(|_| PolicyError::BudlRejected)
            }
            DeviceRow::TestFast => {
                let pk = BudlPublicKey::<ParamsTestFast>::from_parts(
                    self.param,
                    self.root,
                    window,
                    ParamsTestFast::NAME,
                );
                let sig = BudlSignature::<ParamsTestFast>::from_bytes(signature)
                    .map_err(|_| PolicyError::Malformed("budl signature"))?;
                verify_at_height::<CanonicalHash, ParamsTestFast>(&pk, height, message, &sig)
                    .map_err(|_| PolicyError::BudlRejected)
            }
        }
    }
}

/// Why a policy key set or signature was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// An encoding is malformed.
    Malformed(&'static str),
    /// The context is empty or longer than FIPS 204 allows.
    BadContext,
    /// ML-DSA-87 is used outside the account-policy transaction context.
    RoleNotPermitted,
    /// The Ed25519 key is malformed or weak.
    BadEd25519Key,
    /// The Ed25519 signature did not verify.
    Ed25519Rejected,
    /// The registry does not let Ed25519 verify.
    Ed25519NotVerifiable,
    /// The registry does not let the device row's BUDL-2 scheme verify.
    BudlNotVerifiable,
    /// The ML-DSA-87 signature did not verify, or a length was wrong.
    MlDsa(PqError),
    /// The BUDL signature did not verify.
    BudlRejected,
    /// The leaf is past the device's tree.
    LeafOutOfRange,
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
            Self::MlDsa(e) => write!(f, "ML-DSA-87: {e}"),
            Self::BudlRejected => write!(f, "BUDL signature rejected"),
            Self::LeafOutOfRange => write!(f, "leaf out of range"),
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
) -> [u8; 32] {
    fields(&[
        POLICY_TAG,
        ed25519,
        ml_dsa_87_digest,
        root_digest,
        first_device,
    ])
}

/// The Address V4 of a policy commitment.
#[must_use]
pub fn address_v4(policy: &[u8; 32]) -> [u8; 32] {
    fields(&[ADDRESS_TAG, policy])
}

/// The representative every domain signs.
#[must_use]
fn representative(ctx: &[u8], payload: &[u8]) -> [u8; 32] {
    fields(&[MESSAGE_TAG, ctx, payload])
}

/// The public keys one signature reveals, and the root key digest that
/// completes the opening commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyKeys {
    /// The Ed25519 public key.
    pub ed25519: [u8; ED25519_PUBLIC_KEY_LEN],
    /// The ML-DSA-87 public key.
    pub ml_dsa_87: Vec<u8>,
    /// The device that signs in the hash domain.
    pub device: DeviceKey,
    /// The digest of the SLH-DSA-SHAKE-256s root key.
    pub root_digest: [u8; 32],
}

impl PolicyKeys {
    /// The encoding: version, Ed25519 key, ML-DSA-87 key, device key, root
    /// digest. Every length is fixed.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(POLICY_KEYS_LEN);
        out.push(ENCODING_VERSION);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.ml_dsa_87);
        out.extend_from_slice(&self.device.to_bytes());
        out.extend_from_slice(&self.root_digest);
        out
    }

    /// Decode policy keys.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Malformed`] for a wrong version or length.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() != POLICY_KEYS_LEN {
            return Err(PolicyError::Malformed("policy keys length"));
        }
        let (version, rest) = bytes
            .split_first()
            .ok_or(PolicyError::Malformed("policy keys"))?;
        if *version != ENCODING_VERSION {
            return Err(PolicyError::Malformed("policy keys version"));
        }
        let (ed, rest) = rest.split_at(ED25519_PUBLIC_KEY_LEN);
        let (ml, rest) = rest.split_at(ML_DSA_87_PUBLIC_KEY_LEN);
        let (device, root) = rest.split_at(DEVICE_KEY_LEN);
        Ok(Self {
            ed25519: <[u8; 32]>::try_from(ed).map_err(|_| PolicyError::Malformed("ed25519 key"))?,
            ml_dsa_87: ml.to_vec(),
            device: DeviceKey::from_bytes(device)?,
            root_digest: <[u8; 32]>::try_from(root)
                .map_err(|_| PolicyError::Malformed("root digest"))?,
        })
    }

    /// The digest of the ML-DSA-87 key.
    #[must_use]
    pub fn ml_dsa_87_digest(&self) -> [u8; 32] {
        key_digest(&self.ml_dsa_87)
    }

    /// The address these keys open when the signing device is the first one.
    #[must_use]
    pub fn opening_address(&self) -> [u8; 32] {
        address_v4(&policy_commitment(
            &self.ed25519,
            &self.ml_dsa_87_digest(),
            &self.root_digest,
            &self.device.digest(),
        ))
    }
}

/// One signature in each of the three domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySignature {
    /// The Ed25519 signature.
    pub ed25519: [u8; ED25519_SIGNATURE_LEN],
    /// The ML-DSA-87 signature.
    pub ml_dsa_87: Vec<u8>,
    /// The device leaf the BUDL signature spends.
    pub leaf: u32,
    /// The BUDL signature.
    pub budl: Vec<u8>,
}

impl PolicySignature {
    /// The encoding: version, Ed25519 signature, ML-DSA-87 signature, leaf
    /// (`u32` big endian), BUDL signature.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + ED25519_SIGNATURE_LEN + ML_DSA_87_SIGNATURE_LEN + 4 + self.budl.len(),
        );
        out.push(ENCODING_VERSION);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.ml_dsa_87);
        out.extend_from_slice(&self.leaf.to_be_bytes());
        out.extend_from_slice(&self.budl);
        out
    }

    /// Decode a policy signature. The BUDL length is checked against the
    /// device row at verification.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Malformed`] for a wrong version or a short encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyError> {
        let head = 1 + ED25519_SIGNATURE_LEN + ML_DSA_87_SIGNATURE_LEN + 4;
        if bytes.len() <= head {
            return Err(PolicyError::Malformed("policy signature length"));
        }
        let (version, rest) = bytes
            .split_first()
            .ok_or(PolicyError::Malformed("policy signature"))?;
        if *version != ENCODING_VERSION {
            return Err(PolicyError::Malformed("policy signature version"));
        }
        let (ed, rest) = rest.split_at(ED25519_SIGNATURE_LEN);
        let (ml, rest) = rest.split_at(ML_DSA_87_SIGNATURE_LEN);
        let (leaf, budl) = rest.split_at(4);
        Ok(Self {
            ed25519: <[u8; 64]>::try_from(ed)
                .map_err(|_| PolicyError::Malformed("ed25519 signature"))?,
            ml_dsa_87: ml.to_vec(),
            leaf: u32::from_be_bytes(
                <[u8; 4]>::try_from(leaf).map_err(|_| PolicyError::Malformed("leaf"))?,
            ),
            budl: budl.to_vec(),
        })
    }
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

/// Verify a policy signature under the scheme statuses of a chain: every
/// domain must verify, and each is checked even when another already failed.
///
/// # Errors
///
/// The first refusal in domain order: Ed25519, ML-DSA-87, BUDL.
pub fn verify_in(
    registry: &SchemeStatusRegistry,
    keys: &PolicyKeys,
    ctx: &[u8],
    payload: &[u8],
    signature: &PolicySignature,
) -> Result<(), PolicyError> {
    check_context(ctx)?;
    let message = representative(ctx, payload);
    let ed = if registry.scheme_verifies(SchemeId::ED25519) {
        verify_ed25519(&keys.ed25519, &message, &signature.ed25519)
    } else {
        Err(PolicyError::Ed25519NotVerifiable)
    };
    let ml = pq::verify_and_role_in(
        registry,
        &keys.ml_dsa_87,
        &message,
        ctx,
        &signature.ml_dsa_87,
    )
    .map_err(PolicyError::MlDsa);
    let hash = if !registry.scheme_verifies(keys.device.row.scheme_id()) {
        Err(PolicyError::BudlNotVerifiable)
    } else if signature.budl.len() == keys.device.row.signature_len() {
        keys.device
            .verify(signature.leaf, &message, &signature.budl)
    } else {
        Err(PolicyError::Malformed("budl signature length"))
    };
    ed?;
    ml?;
    hash
}

/// Verify under the statuses of a fresh genesis.
///
/// # Errors
///
/// See [`verify_in`].
#[cfg(test)]
pub fn verify(
    keys: &PolicyKeys,
    ctx: &[u8],
    payload: &[u8],
    signature: &PolicySignature,
) -> Result<(), PolicyError> {
    verify_in(
        &SchemeStatusRegistry::genesis(),
        keys,
        ctx,
        payload,
        signature,
    )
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

enum DeviceSigner {
    L5(Box<BudlSigner<ParamsL5Device, CanonicalHash>>),
    TestFast(Box<BudlSigner<ParamsTestFast, CanonicalHash>>),
}

/// The signing half of one device of a policy: the Ed25519 and ML-DSA-87
/// seeds the policy shares, and this device's BUDL key with its leaf state.
pub struct PolicySigner {
    ed_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    ml_dsa_seed: Zeroizing<[u8; pq::ML_DSA_SEED_LEN]>,
    device: DeviceSigner,
    keys: PolicyKeys,
}

impl core::fmt::Debug for PolicySigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PolicySigner")
            .field("device", &self.keys.device)
            .finish_non_exhaustive()
    }
}

impl PolicySigner {
    /// A signer whose device key has signed nothing yet.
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
        Self::build(ed_seed, ml_dsa_seed, device_seed, row, root_digest, 0)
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
        Self::build(
            ed_seed,
            ml_dsa_seed,
            device_seed,
            row,
            root_digest,
            next_leaf,
        )
    }

    fn build(
        ed_seed: &[u8; ED25519_SEED_LEN],
        ml_dsa_seed: &[u8; pq::ML_DSA_SEED_LEN],
        device_seed: [u8; 32],
        row: DeviceRow,
        root_digest: [u8; 32],
        next_leaf: u32,
    ) -> Result<Self, PolicyError> {
        let window = EpochWindow(1);
        let err = |e: budlum_budl::error::BudlError| PolicyError::Signing(format!("{e:?}"));
        // The signer refuses any epoch at or below the highest one it has
        // minted, so naming the last spent leaf is the whole resume state.
        let spent = next_leaf.checked_sub(1).map(|leaf| (leaf, 1u32));
        let (device, root) = match row {
            DeviceRow::L5 => {
                let s = match spent {
                    None => BudlSigner::<ParamsL5Device, CanonicalHash>::fresh_device(
                        device_seed,
                        window,
                    ),
                    Some(entry) => BudlSigner::resume(device_seed, window, [entry]),
                }
                .map_err(err)?;
                let root = (s.public().param, s.public().root);
                (DeviceSigner::L5(Box::new(s)), root)
            }
            DeviceRow::TestFast => {
                let s = match spent {
                    None => BudlSigner::<ParamsTestFast, CanonicalHash>::fresh_device(
                        device_seed,
                        window,
                    ),
                    Some(entry) => BudlSigner::resume(device_seed, window, [entry]),
                }
                .map_err(err)?;
                let root = (s.public().param, s.public().root);
                (DeviceSigner::TestFast(Box::new(s)), root)
            }
        };
        let ml_dsa_87 = pq::and_role_ml_dsa_public_key(ml_dsa_seed)
            .map_err(|e| PolicyError::Signing(e.to_string()))?;
        let ed25519 = SigningKey::from_bytes(ed_seed).verifying_key().to_bytes();
        Ok(Self {
            ed_seed: Zeroizing::new(*ed_seed),
            ml_dsa_seed: Zeroizing::new(*ml_dsa_seed),
            device,
            keys: PolicyKeys {
                ed25519,
                ml_dsa_87,
                device: DeviceKey {
                    row,
                    param: root.0,
                    root: root.1,
                },
                root_digest,
            },
        })
    }

    /// The public keys a signature of this signer reveals.
    #[must_use]
    pub fn keys(&self) -> &PolicyKeys {
        &self.keys
    }

    /// Sign `payload` under `ctx` with the device leaf `leaf`, spending it.
    ///
    /// `rnd` is the hedging randomness of the ML-DSA-87 signature; all zero
    /// selects the deterministic variant.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] for a bad context, a spent or out-of-range leaf, or a
    /// failing component.
    pub fn sign(
        &mut self,
        ctx: &[u8],
        payload: &[u8],
        leaf: u32,
        rnd: &[u8; 32],
    ) -> Result<PolicySignature, PolicyError> {
        check_context(ctx)?;
        if leaf >= self.keys.device.row.leaves() {
            return Err(PolicyError::LeafOutOfRange);
        }
        let message = representative(ctx, payload);
        let height = u64::from(leaf);
        let budl = match &mut self.device {
            DeviceSigner::L5(s) => s.sign_at_height(height, &message).map(|sig| sig.to_bytes()),
            DeviceSigner::TestFast(s) => {
                s.sign_at_height(height, &message).map(|sig| sig.to_bytes())
            }
        }
        .map_err(|e| PolicyError::Signing(format!("{e:?}")))?;
        let ml_dsa_87 = pq::and_role_ml_dsa_sign(&self.ml_dsa_seed, &message, ctx, rnd)
            .map_err(PolicyError::MlDsa)?;
        let ed25519 = SigningKey::from_bytes(&self.ed_seed)
            .sign(&message)
            .to_bytes();
        Ok(PolicySignature {
            ed25519,
            ml_dsa_87,
            leaf,
            budl,
        })
    }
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
    use super::*;

    const CTX: &[u8] = super::super::ctx::TX_V10;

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

    #[test]
    fn all_three_domains_must_verify() {
        let mut s = signer(3);
        let keys = s.keys().clone();
        let sig = s.sign(CTX, b"payload", 0, &[0; 32]).unwrap();
        assert_eq!(verify(&keys, CTX, b"payload", &sig), Ok(()));
        assert!(verify(&keys, CTX, b"other", &sig).is_err());

        let mut bad = sig.clone();
        bad.ed25519[0] ^= 1;
        assert_eq!(
            verify(&keys, CTX, b"payload", &bad),
            Err(PolicyError::Ed25519Rejected)
        );
        let mut bad = sig.clone();
        bad.ml_dsa_87[7] ^= 1;
        assert!(matches!(
            verify(&keys, CTX, b"payload", &bad),
            Err(PolicyError::MlDsa(_))
        ));
        let mut bad = sig.clone();
        bad.leaf = 1;
        assert_eq!(
            verify(&keys, CTX, b"payload", &bad),
            Err(PolicyError::BudlRejected)
        );
        let mut bad = sig;
        bad.budl[40] ^= 1;
        assert_eq!(
            verify(&keys, CTX, b"payload", &bad),
            Err(PolicyError::BudlRejected)
        );
    }

    #[test]
    fn a_device_never_signs_a_leaf_twice_or_below_its_last() {
        let mut s = signer(4);
        s.sign(CTX, b"a", 2, &[0; 32]).unwrap();
        assert!(s.sign(CTX, b"b", 2, &[0; 32]).is_err());
        assert!(s.sign(CTX, b"b", 1, &[0; 32]).is_err());
        assert!(s.sign(CTX, b"b", 3, &[0; 32]).is_ok());
        assert_eq!(
            s.sign(CTX, b"c", DeviceRow::TestFast.leaves(), &[0; 32]),
            Err(PolicyError::LeafOutOfRange)
        );
        let mut resumed =
            PolicySigner::resume(&[1; 32], &[2; 32], [4; 32], DeviceRow::TestFast, [9; 32], 4)
                .unwrap();
        assert_eq!(resumed.keys(), s.keys());
        assert!(resumed.sign(CTX, b"d", 3, &[0; 32]).is_err());
        assert!(resumed.sign(CTX, b"d", 4, &[0; 32]).is_ok());
    }

    #[test]
    fn another_device_signs_for_the_same_policy_keys() {
        let mut a = signer(5);
        let mut b = signer(6);
        assert_eq!(a.keys().ed25519, b.keys().ed25519);
        assert_eq!(a.keys().ml_dsa_87, b.keys().ml_dsa_87);
        assert_ne!(a.keys().device, b.keys().device);
        let sa = a.sign(CTX, b"m", 0, &[0; 32]).unwrap();
        let sb = b.sign(CTX, b"m", 0, &[0; 32]).unwrap();
        assert_eq!(verify(a.keys(), CTX, b"m", &sa), Ok(()));
        assert_eq!(verify(b.keys(), CTX, b"m", &sb), Ok(()));
        assert_eq!(
            verify(a.keys(), CTX, b"m", &sb),
            Err(PolicyError::BudlRejected)
        );
    }

    #[test]
    fn encodings_round_trip_and_reject_other_lengths() {
        let mut s = signer(7);
        let keys = s.keys().clone();
        let sig = s.sign(CTX, b"m", 0, &[0; 32]).unwrap();
        assert_eq!(PolicyKeys::decode(&keys.encode()), Ok(keys.clone()));
        assert_eq!(PolicySignature::decode(&sig.encode()), Ok(sig.clone()));
        let mut long = keys.encode();
        long.push(0);
        assert!(PolicyKeys::decode(&long).is_err());
        let mut versioned = sig.encode();
        versioned[0] = 3;
        assert!(PolicySignature::decode(&versioned).is_err());
        assert!(DeviceKey::from_bytes(&[9; DEVICE_KEY_LEN]).is_err());
    }

    #[test]
    fn the_address_commits_to_every_opening_key() {
        let keys = signer(8).keys().clone();
        let base = keys.opening_address();
        let mut other = keys.clone();
        other.root_digest = [8; 32];
        assert_ne!(other.opening_address(), base);
        let mut other = keys.clone();
        other.device.root[0] ^= 1;
        assert_ne!(other.opening_address(), base);
        let mut other = keys.clone();
        other.ed25519 = signer(8).keys().ed25519;
        assert_eq!(other.opening_address(), base);
        assert_ne!(address_v4(&[0; 32]), address_v4(&[1; 32]));
    }

    /// The ML-DSA-87 half of an account policy signs only the account
    /// policy's contexts: the authority pair role of a proof-of-authority
    /// domain and a block are refused before any key is used, and a signature
    /// under one account context is not a signature under another.
    #[test]
    fn mldsa87_policy_component_cannot_authorize_another_application_role() {
        let mut signer = signer(9);
        let keys = signer.keys().clone();
        let tx_signature = signer.sign(CTX, b"tx", 0, &[0; 32]).unwrap();
        assert_eq!(verify(&keys, CTX, b"tx", &tx_signature), Ok(()));
        for outside in [super::super::ctx::POA_V2, super::super::ctx::BLOCK_V6] {
            assert_eq!(
                signer.sign(outside, b"payload", 1, &[0; 32]),
                Err(PolicyError::RoleNotPermitted)
            );
            assert_eq!(
                verify(&keys, outside, b"tx", &tx_signature),
                Err(PolicyError::RoleNotPermitted)
            );
        }
        assert!(verify(
            &keys,
            super::super::ctx::IDENTITY_ADDR_LINK_V1,
            b"tx",
            &tx_signature
        )
        .is_err());
    }

    #[test]
    fn the_root_signs_policy_changes_only_under_its_context() {
        let seed = [3u8; 96];
        let root = pq::slh_dsa_public_key(SchemeId::SLH_DSA_SHAKE_256S, &seed).unwrap();
        let sig = sign_root(&seed, &[1; 32]).unwrap();
        let reg = SchemeStatusRegistry::genesis();
        assert_eq!(verify_root_in(&reg, &root, &[1; 32], &sig), Ok(()));
        assert!(verify_root_in(&reg, &root, &[2; 32], &sig).is_err());
    }
}
