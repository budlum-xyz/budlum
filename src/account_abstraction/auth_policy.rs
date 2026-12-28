//! Account policies V5: the state behind every `TxV10` transaction.
//!
//! The state holds each account's policy (`crate::crypto::auth_policy` has
//! the keys, the digest and the dead-leg rule): the classical key and its
//! scheme, the lattice key digest and its scheme, the pinned lattice key if
//! any, up to sixteen devices with their leaf counters, the root key digest,
//! the recovery lock, the device threshold and up to four open sessions.
//! Mempool and block validation read the keys from here; a witness carries
//! signatures only.
//!
//! The first transaction of an account opens its policy: it carries the
//! opening keys, which must derive the sender address (Address V5).
//!
//! # Authorities
//!
//! | Authority | Changes |
//! | --- | --- |
//! | Root key (`ROOT` witness, or a root signature in the change) | `AddDevice`, `RemoveDevice`, `ReplaceKeys`, `ReplaceRoot`, `SetRecoveryLock`, `SetThreshold` |
//! | The account's own `FULL` signature | `OpenSession`, `CloseSession`, `PinLatticeKey`, `UnpinLatticeKey`, `DeviceHandover` |
//! | Recovery lock, only while the root scheme is `Disabled` | `RecoveryCommit`, `RecoveryReveal` |
//!
//! A root change may be carried by any sender (the root signature then
//! signs [`AuthPolicyTx::change_digest`], which binds the chain, the account
//! and the policy version) or by the account itself in `ROOT` mode, where the
//! root key signs the transaction. An account that lost every device
//! recovers through its root key alone.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::address::Address;
use crate::core::chunk_map::ChunkMap;
use crate::core::hash::hash_fields_bytes;
use crate::core::module_tree::{keyed_leaf, root_of_leaves};
use crate::core::shared::Shared;
use crate::core::transaction::TransactionType;
use crate::crypto::auth_policy::{
    self as policy_keys, DeviceKey, DeviceRow, DeviceView, Mode, PolicyError, PolicyView,
    VerifyRequest, MAX_DEVICES, MAX_SESSIONS,
};
use crate::crypto::scheme::{AccountFamily, SchemeId, SchemeStatus, SchemeStatusRegistry};

/// The SLH-DSA-SHAKE-256s public key length.
const ROOT_KEY_LEN: usize = 64;
/// The SLH-DSA-SHAKE-256s signature length a `ROOT` witness carries.
pub const ROOT_SIGNATURE_LEN: usize = 29_792;
/// The blocks a recovery commitment must age before its reveal.
const RECOVERY_MIN_AGE: u64 = 1_200;
/// The blocks after which a recovery commitment expires.
const RECOVERY_COMMIT_TTL: u64 = 14_400;
/// The longest session on mainnet: 24 hours of 6-second blocks.
const SESSION_MAX_BLOCKS_MAINNET: u64 = 14_400;
/// The longest session on every other network.
const SESSION_MAX_BLOCKS_OTHER: u64 = 28_800;

const ROOT_TAG: &[u8] = b"BDLM_AUTH_POLICY_ROOT_V6";
const CHANGE_TAG: &[u8] = b"BDLM_AUTH_POLICY_CHANGE_V2";
const RECOVERED_POLICY_TAG: &[u8] = b"BDLM_RECOVERED_POLICY_V1";

/// A device key as the state stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// The scheme identifier of the device row.
    pub scheme: u16,
    /// The BUDL-2 signer parameter.
    pub param: [u8; 16],
    /// The leaf tree root (`N` bytes, zero padded).
    pub root: [u8; 32],
    /// The seed-chain position of leaf 0.
    pub era_start: u64,
}

impl DeviceRecord {
    /// The record of a device key.
    #[must_use]
    pub const fn of(key: &DeviceKey) -> Self {
        Self {
            scheme: key.row.scheme_id().0,
            param: key.param,
            root: key.root,
            era_start: key.era_start,
        }
    }

    /// The device key.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError::UnknownRow`] for a scheme no device row has, and
    /// for a root with bytes set past the row's `N`.
    pub fn key(&self) -> Result<DeviceKey, AuthPolicyError> {
        let row =
            DeviceRow::from_scheme(SchemeId(self.scheme)).ok_or(AuthPolicyError::UnknownRow)?;
        if self.root.iter().skip(row.n()).any(|b| *b != 0) {
            return Err(AuthPolicyError::UnknownRow);
        }
        Ok(DeviceKey {
            row,
            param: self.param,
            root: self.root,
            era_start: self.era_start,
        })
    }
}

/// One device of a policy and its leaf counter.
///
/// exposed for: the type of a policy row's device list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceState {
    /// The device tag.
    pub tag: u32,
    /// The device key.
    pub device: DeviceRecord,
    /// The lowest leaf this device may still spend.
    pub next_leaf: u32,
}

/// An open session: a bounded authority one device uses with two legs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// The session identifier the suite names.
    pub id: u32,
    /// The device the session belongs to.
    pub device_tag: u32,
    /// The last height the session signs at.
    pub expires_height: u64,
    /// The value plus fees the session may still spend.
    pub budget: u64,
    /// The classes the session may carry ([`SessionClass`] bits).
    pub classes: u32,
}

/// The policy of one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPolicy {
    /// The classical public key.
    pub classical: [u8; 32],
    /// The classical leg's scheme.
    pub c_scheme: u16,
    /// The digest of the lattice public key.
    pub lattice_digest: [u8; 32],
    /// The lattice leg's scheme.
    pub l_scheme: u16,
    /// The pinned lattice public key.
    pub lattice_pinned: Option<Vec<u8>>,
    /// The devices, ordered by tag.
    pub devices: Vec<DeviceState>,
    /// The digest of the SLH-DSA-SHAKE-256s root key.
    pub root_digest: [u8; 32],
    /// The recovery lock; all zero when the account has none.
    pub recovery_lock: [u8; 32],
    /// The distinct devices a signature needs.
    pub threshold: u8,
    /// The open sessions.
    pub sessions: Vec<Session>,
    /// The identifier the next session takes.
    pub next_session_id: u32,
    /// The number of changes applied: a root signature names it.
    pub version: u64,
    /// The digest of the device the policy was opened with. The Address V5
    /// commits to it, so a wallet restored from its words (which make a new
    /// device) reads it here to name its account.
    pub opening_device: [u8; 32],
    /// The first unspent leaf of every device tree the policy let go of, by
    /// the tree's root. A leaf signs once: a tree that comes back goes on
    /// where it stopped, whoever kept a copy of its key.
    #[serde(with = "crate::core::map_keys", default)]
    pub left_trees: BTreeMap<[u8; 32], u32>,
}

impl AccountPolicy {
    fn of_opening(opening: &policy_keys::PolicyOpening) -> Self {
        Self {
            classical: opening.ed25519,
            c_scheme: SchemeId::ED25519.0,
            lattice_digest: opening.ml_dsa_87_digest(),
            l_scheme: SchemeId::ML_DSA_87.0,
            lattice_pinned: None,
            devices: vec![DeviceState {
                tag: opening.device_tag,
                device: DeviceRecord::of(&opening.device),
                next_leaf: 0,
            }],
            root_digest: opening.root_digest,
            recovery_lock: opening.recovery_lock,
            threshold: 1,
            sessions: Vec::new(),
            next_session_id: 1,
            version: 0,
            opening_device: opening.device.digest(),
            left_trees: BTreeMap::new(),
        }
    }

    /// The policy `account` begins with when `opening` and `root_digest` are
    /// the keys its address was made of.
    fn of_named_keys(
        account: &Address,
        opening: &PolicyOpening,
        root_digest: [u8; 32],
        public: bool,
    ) -> Result<Self, AuthPolicyError> {
        let first = opening.first_device.key()?;
        check_row(first.row, public)?;
        let address = policy_keys::address_v5(&policy_keys::policy_commitment(
            &opening.ed25519,
            &opening.ml_dsa_87_digest,
            &root_digest,
            &first.digest(),
            &opening.recovery_lock,
        ));
        if Address::from(address) != *account {
            return Err(AuthPolicyError::OpeningMismatch);
        }
        Ok(Self {
            classical: opening.ed25519,
            c_scheme: SchemeId::ED25519.0,
            lattice_digest: opening.ml_dsa_87_digest,
            l_scheme: SchemeId::ML_DSA_87.0,
            lattice_pinned: None,
            devices: vec![DeviceState {
                tag: opening.device_tag,
                device: opening.first_device,
                next_leaf: 0,
            }],
            root_digest,
            recovery_lock: opening.recovery_lock,
            threshold: 1,
            sessions: Vec::new(),
            next_session_id: 1,
            version: 0,
            opening_device: first.digest(),
            left_trees: BTreeMap::new(),
        })
    }

    /// The view a verifier reads.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError::UnknownRow`] for a device record no row decodes.
    pub fn view(&self) -> Result<PolicyView, AuthPolicyError> {
        let devices = self
            .devices
            .iter()
            .map(|d| {
                Ok(DeviceView {
                    tag: d.tag,
                    key: d.device.key()?,
                    next_leaf: d.next_leaf,
                })
            })
            .collect::<Result<Vec<_>, AuthPolicyError>>()?;
        Ok(PolicyView {
            classical: self.classical,
            c_scheme: SchemeId(self.c_scheme),
            lattice_digest: self.lattice_digest,
            l_scheme: SchemeId(self.l_scheme),
            lattice_pinned: self.lattice_pinned.clone(),
            devices,
            threshold: self.threshold,
        })
    }

    /// Whether a listed device signs with the tree of `root`.
    fn lists_tree(&self, root: &[u8; 32]) -> bool {
        self.devices.iter().any(|d| d.device.root == *root)
    }

    /// Remember how far the tree of a device that leaves was spent.
    fn leave_tree(&mut self, state: &DeviceState) {
        if state.next_leaf > 0 {
            self.left_trees.insert(state.device.root, state.next_leaf);
        }
    }

    /// The leaf the tree of `root` goes on with.
    fn take_tree(&mut self, root: &[u8; 32]) -> u32 {
        self.left_trees.remove(root).unwrap_or(0)
    }

    fn device_mut(&mut self, tag: u32) -> Option<&mut DeviceState> {
        self.devices.iter_mut().find(|d| d.tag == tag)
    }

    /// The session of `device_tag` still open at `height`.
    #[must_use]
    pub fn session_of(&self, device_tag: u32, height: u64) -> Option<&Session> {
        self.sessions
            .iter()
            .find(|s| s.device_tag == device_tag && height <= s.expires_height)
    }
}

/// The opening keys of a policy, for a root change to an account that never
/// transacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOpening {
    /// The Ed25519 public key.
    pub ed25519: [u8; 32],
    /// The digest of the ML-DSA-87 public key.
    pub ml_dsa_87_digest: [u8; 32],
    /// The first device's tag.
    pub device_tag: u32,
    /// The first device.
    pub first_device: DeviceRecord,
    /// The recovery lock.
    pub recovery_lock: [u8; 32],
}

/// The policy a recovery installs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredPolicy {
    /// The classical scheme.
    pub c_scheme: u16,
    /// The classical public key.
    pub classical: [u8; 32],
    /// The lattice scheme.
    pub l_scheme: u16,
    /// The digest of the lattice public key.
    pub lattice_digest: [u8; 32],
    /// The digest of the new root key.
    pub root_digest: [u8; 32],
    /// The new recovery lock: a recovery opens its lock once.
    pub recovery_lock: [u8; 32],
    /// The tag of the one device the account restarts with.
    pub device_tag: u32,
    /// That device.
    pub device: DeviceRecord,
    /// The highest fee a `RECOVERY` transaction carrying this policy may
    /// pay: a reveal seen in the pool cannot be re-sent at another fee.
    pub max_fee: u64,
}

impl RecoveredPolicy {
    /// The digest a recovery commitment names.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            RECOVERED_POLICY_TAG,
            &self.c_scheme.to_be_bytes(),
            &self.classical,
            &self.l_scheme.to_be_bytes(),
            &self.lattice_digest,
            &self.root_digest,
            &self.recovery_lock,
            &self.device_tag.to_be_bytes(),
            &self.device.scheme.to_be_bytes(),
            &self.device.param,
            &self.device.root,
            &self.device.era_start.to_be_bytes(),
            &self.max_fee.to_be_bytes(),
        ])
    }
}

/// One change to a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyChange {
    /// List a new device (root).
    AddDevice {
        /// The new device's tag.
        tag: u32,
        /// The new device.
        device: DeviceRecord,
    },
    /// Drop a device (root). The last device stays.
    RemoveDevice {
        /// The device's tag.
        tag: u32,
    },
    /// Install keys of any `Active` scheme of the slot's family (root).
    ReplaceKeys {
        /// The new classical scheme and key.
        classical: Option<(u16, [u8; 32])>,
        /// The new lattice scheme and key digest.
        lattice: Option<(u16, [u8; 32])>,
    },
    /// Replace the root key (root).
    ReplaceRoot {
        /// The digest of the new root key.
        root_digest: [u8; 32],
    },
    /// Replace the recovery lock (root).
    SetRecoveryLock {
        /// The new lock; all zero removes it.
        lock: [u8; 32],
    },
    /// Set how many distinct devices a signature needs (root).
    SetThreshold {
        /// The threshold, from one to the number of devices.
        threshold: u8,
    },
    /// Open a session (`FULL`).
    OpenSession {
        /// The device that signs under the session.
        device_tag: u32,
        /// The last height the session signs at.
        expires_height: u64,
        /// The value plus fees the session may spend.
        budget: u64,
        /// The classes it may carry.
        classes: u32,
    },
    /// Close a session (`FULL`).
    CloseSession {
        /// The session.
        session_id: u32,
    },
    /// Write the lattice public key to state (`FULL`).
    PinLatticeKey {
        /// The key; its digest is the policy's.
        key: Vec<u8>,
    },
    /// Drop the pinned lattice key (`FULL`).
    UnpinLatticeKey,
    /// Hand a device over to the next tree of its seed chain (`FULL`,
    /// signed by that device).
    DeviceHandover {
        /// The device.
        device_tag: u32,
        /// The root of its successor tree.
        successor_root: [u8; 32],
    },
    /// Commit to a recovery (only while the root scheme is `Disabled`).
    RecoveryCommit {
        /// `recovery_commitment(x, new_policy.digest())`.
        commitment: [u8; 32],
    },
    /// Reveal a recovery committed at least `RECOVERY_MIN_AGE` blocks
    /// before (only while the root scheme is `Disabled`).
    RecoveryReveal {
        /// The recovery secret `x`.
        secret: [u8; 32],
        /// The policy it installs.
        new_policy: RecoveredPolicy,
    },
}

/// Which authority a change needs.
///
/// exposed for: the return type of `PolicyChange::kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// The root key.
    Root,
    /// The account's own full signature.
    Full,
    /// The recovery lock.
    Recovery,
}

impl PolicyChange {
    /// The authority this change needs.
    #[must_use]
    pub const fn kind(&self) -> ChangeKind {
        match self {
            Self::AddDevice { .. }
            | Self::RemoveDevice { .. }
            | Self::ReplaceKeys { .. }
            | Self::ReplaceRoot { .. }
            | Self::SetRecoveryLock { .. }
            | Self::SetThreshold { .. } => ChangeKind::Root,
            Self::OpenSession { .. }
            | Self::CloseSession { .. }
            | Self::PinLatticeKey { .. }
            | Self::UnpinLatticeKey
            | Self::DeviceHandover { .. } => ChangeKind::Full,
            Self::RecoveryCommit { .. } | Self::RecoveryReveal { .. } => ChangeKind::Recovery,
        }
    }
}

/// The policy door's payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPolicyTx {
    /// The account whose policy changes.
    pub account: Address,
    /// The opening keys, when a root change names an account with no policy.
    pub opening: Option<PolicyOpening>,
    /// The change.
    pub change: PolicyChange,
    /// The root public key, for a root change.
    pub root_key: Vec<u8>,
    /// The root key's signature over [`AuthPolicyTx::change_digest`]; empty
    /// when the account carries the change in `ROOT` mode or the change
    /// needs no root.
    pub root_signature: Vec<u8>,
}

impl AuthPolicyTx {
    /// The digest the root key signs: the chain, the account, the policy
    /// version the change applies to, the opening and the change.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError::Unencodable`]: a change that does not encode has no
    /// digest, so nothing signs or accepts it.
    pub fn change_digest(&self, chain_id: u64, version: u64) -> Result<[u8; 32], AuthPolicyError> {
        let opening =
            bincode::serialize(&self.opening).map_err(|_| AuthPolicyError::Unencodable)?;
        let change = bincode::serialize(&self.change).map_err(|_| AuthPolicyError::Unencodable)?;
        Ok(hash_fields_bytes(&[
            CHANGE_TAG,
            &chain_id.to_le_bytes(),
            self.account.as_bytes(),
            &version.to_le_bytes(),
            &opening,
            &change,
        ]))
    }
}

/// A session class: what a session may carry. Every other transaction type
/// needs a full signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SessionClass {
    /// Plain transfers.
    Transfer = 1 << 0,
    /// Contract calls.
    ContractCall = 1 << 1,
    /// Name service operations.
    Bns = 1 << 2,
    /// NFT operations.
    Nft = 1 << 3,
    /// Data market operations.
    Data = 1 << 4,
    /// AI inference and agent payments.
    Ai = 1 << 5,
}

/// Every class bit a session may open.
const SESSION_CLASS_MASK: u32 = (1 << 6) - 1;

/// The class of a transaction type under a session, `None` for a type no
/// session may ever carry. The types that are never openable
/// (policy, lanes, validators, consensus keys, HCLE, stake, role and AI
/// operator bonds, vaults, bridges, identity, `PoA` onboarding, votes) are
/// listed first; every type not in a class falls with them.
#[must_use]
pub fn session_class(tx_type: &TransactionType) -> Option<SessionClass> {
    use TransactionType as T;
    match tx_type {
        T::AuthPolicy(_)
        | T::Lane(_)
        | T::Validator(_)
        | T::RegisterConsensusKeys { .. }
        | T::RegisterHcle { .. }
        | T::Stake
        | T::Unstake
        | T::RoleBond { .. }
        | T::RoleUnbond { .. }
        | T::RoleWithdraw { .. }
        | T::AiOperatorBond
        | T::AiOperatorUnbond
        | T::AiOperatorWithdraw
        | T::Vault(_)
        | T::Bridge(_)
        | T::BridgeBurn { .. }
        | T::Identity(_)
        | T::PoaOnboarding(_)
        | T::Vote => None,
        T::Transfer => Some(SessionClass::Transfer),
        T::ContractCall => Some(SessionClass::ContractCall),
        T::BnsCreateOffer
        | T::BnsCancelOffer
        | T::BnsBuyName
        | T::BnsSetAddress
        | T::BnsSetPrimary
        | T::BnsSetRecords
        | T::BnsSetContent
        | T::BnsRegisterSubdomain
        | T::BnsRemoveSubdomain
        | T::BnsSetSubdomainContent
        | T::BnsSetStorage
        | T::BnsRenew
        | T::BnsTransfer => Some(SessionClass::Bns),
        T::NftMint
        | T::NftTransfer
        | T::NftBurn
        | T::NftBoost { .. }
        | T::NftUpdateLight { .. }
        | T::NftTag { .. } => Some(SessionClass::Nft),
        T::AiOfferData { .. } | T::AiPurchaseData { .. } => Some(SessionClass::Data),
        data if data.is_data_asset_operation() => Some(SessionClass::Data),
        T::AiInferenceRequest { .. }
        | T::AiRequestCancel { .. }
        | T::AiFeeReclaim { .. }
        | T::AiAgentPayment { .. }
        | T::AiAgentPaymentRelease { .. }
        | T::AiAgentPaymentReclaim { .. } => Some(SessionClass::Ai),
        _ => None,
    }
}

/// The value a transaction of `tx_type` states inside its own body, apart
/// from the header amount: a session pays it from its budget too. A price
/// that only the state knows is charged when the transaction has run
/// ([`AuthPolicyRegistry::charge_session`]).
const fn stated_value(tx_type: &TransactionType) -> u64 {
    match tx_type {
        TransactionType::NftBoost { amount, .. } => *amount,
        TransactionType::AiInferenceRequest(request) => request.max_fee,
        TransactionType::AiAgentPayment(payment) => payment.amount,
        _ => 0,
    }
}

/// Why a policy check or change was refused.
///
/// exposed for: the error of every door of the registry; callers print it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPolicyError {
    /// The opening keys do not derive the sender address.
    OpeningMismatch,
    /// The account has a policy and the transaction carries an opening.
    AlreadyOpen,
    /// The account has no policy and nothing opens one.
    NoPolicy,
    /// The root key digest is not the policy's.
    RootMismatch,
    /// The device is not listed.
    UnknownDevice,
    /// The device row names no parameter row.
    UnknownRow,
    /// A public network refuses the test row.
    TestRowOnPublicNetwork,
    /// The signature was refused.
    Signature(PolicyError),
    /// The root key or its signature is refused.
    RootSignature(String),
    /// The device tag or key is already listed.
    DuplicateDevice,
    /// The policy lists `MAX_DEVICES` devices.
    TooManyDevices,
    /// The last device cannot be removed, or removing it leaves fewer
    /// devices than the threshold.
    LastDevice,
    /// The threshold is zero or above the number of devices.
    BadThreshold,
    /// The scheme is not an `Active` scheme of the slot's family.
    SchemeNotAllowed(SchemeId),
    /// The change needs another authority.
    WrongAuthority(&'static str),
    /// A session rule refused the transaction or the change.
    Session(&'static str),
    /// The lattice key does not match the policy's digest.
    LatticeKeyMismatch,
    /// A recovery rule refused the change.
    Recovery(&'static str),
    /// The policy version, a device counter or a session identifier is
    /// exhausted.
    Exhausted,
    /// The change has no encoding, so no digest to sign.
    Unencodable,
}

impl core::fmt::Display for AuthPolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OpeningMismatch => write!(f, "the opening keys do not derive the sender address"),
            Self::AlreadyOpen => write!(f, "the account already has a policy"),
            Self::NoPolicy => write!(f, "the account has no policy and nothing opens one"),
            Self::RootMismatch => write!(f, "the root key is not the policy's"),
            Self::UnknownDevice => write!(f, "the device is not listed in the policy"),
            Self::UnknownRow => write!(f, "unknown device row"),
            Self::TestRowOnPublicNetwork => {
                write!(f, "a public network refuses the test device row")
            }
            Self::Signature(e) => write!(f, "policy signature refused: {e}"),
            Self::RootSignature(e) => write!(f, "root signature refused: {e}"),
            Self::DuplicateDevice => write!(f, "the device is already listed"),
            Self::TooManyDevices => write!(f, "the policy lists the most devices it may"),
            Self::LastDevice => write!(f, "the device cannot be removed: the threshold needs it"),
            Self::Unencodable => write!(f, "the policy change does not encode"),
            Self::BadThreshold => write!(f, "the threshold must be between one and the devices"),
            Self::SchemeNotAllowed(id) => {
                write!(
                    f,
                    "scheme {:#06x} is not an Active scheme of the slot",
                    id.0
                )
            }
            Self::WrongAuthority(why) => write!(f, "wrong authority: {why}"),
            Self::Session(why) => write!(f, "session: {why}"),
            Self::LatticeKeyMismatch => write!(f, "the lattice key is not the policy's"),
            Self::Recovery(why) => write!(f, "recovery: {why}"),
            Self::Exhausted => write!(f, "a policy counter is exhausted"),
        }
    }
}

impl std::error::Error for AuthPolicyError {}

impl From<PolicyError> for AuthPolicyError {
    fn from(e: PolicyError) -> Self {
        Self::Signature(e)
    }
}

/// Whether a chain is a public network, which refuses the test device row.
#[must_use]
pub fn is_public_network(chain_id: u64) -> bool {
    matches!(
        crate::core::chain_config::Network::from_chain_id(chain_id),
        Some(
            crate::core::chain_config::Network::Mainnet
                | crate::core::chain_config::Network::Testnet
        )
    )
}

/// The longest session a chain opens.
#[must_use]
pub fn session_max_blocks(chain_id: u64) -> u64 {
    if crate::core::chain_config::Network::from_chain_id(chain_id)
        == Some(crate::core::chain_config::Network::Mainnet)
    {
        SESSION_MAX_BLOCKS_MAINNET
    } else {
        SESSION_MAX_BLOCKS_OTHER
    }
}

fn check_row(row: DeviceRow, public: bool) -> Result<(), AuthPolicyError> {
    if public && row.is_test() {
        return Err(AuthPolicyError::TestRowOnPublicNetwork);
    }
    Ok(())
}

/// What a transaction asks the policy to authorize.
#[derive(Debug, Clone, Copy)]
pub struct TxAuth<'a> {
    /// The sender.
    pub from: &'a Address,
    /// The chain.
    pub chain_id: u64,
    /// The transaction's signing hash.
    pub signing_hash: &'a [u8; 32],
    /// The opening the transaction carries (empty once the policy is open).
    pub opening: &'a [u8],
    /// The witness.
    pub witness: &'a [u8],
    /// The transaction type.
    pub tx_type: &'a TransactionType,
    /// The value the transaction sends.
    pub amount: u64,
    /// The fee it pays.
    pub fee: u64,
    /// The height the transaction executes at.
    pub height: u64,
    /// Whether the quantum alarm stands at `Restrict` or above.
    pub alarm_restrict: bool,
    /// Whether the transaction sits in a stamped block.
    pub stamped: bool,
}

/// How a transaction was authorized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authority {
    /// The account's policy legs signed it.
    Policy {
        /// The mode.
        mode: Mode,
        /// The `(device tag, leaf)` each signing device spent.
        leaves: Vec<(u32, u32)>,
        /// The session it used.
        session: Option<u32>,
    },
    /// The account's root key signed it.
    Root,
    /// The account's recovery secret opened it.
    Recovery,
}

/// An authorized transaction, ready to be committed to state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    /// The authority.
    pub authority: Authority,
    /// The opening that creates the policy, on the account's first
    /// transaction.
    pub opening: Option<policy_keys::PolicyOpening>,
    /// What a session pays from its budget.
    pub spend: u64,
}

/// The state of a policy change: who carried it and how.
#[derive(Debug, Clone, Copy)]
pub struct ChangeContext<'a> {
    /// The chain.
    pub chain_id: u64,
    /// The sender.
    pub from: &'a Address,
    /// How the carrying transaction was authorized.
    pub authority: &'a Authority,
    /// The height it executes at.
    pub height: u64,
    /// Whether the quantum alarm stands at `Restrict` or above.
    pub alarm_restrict: bool,
    /// The fee the carrying transaction pays.
    pub fee: u64,
}

/// Every account policy, and the recovery commitments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPolicyRegistry {
    /// Copies of the registry share the rows, and a row keeps its leaf of the
    /// root: a block pays for the policies it touches, not for all of them.
    policies: ChunkMap<Address, Shared<AccountPolicy>>,
    /// Recovery commitments by their own digest, with the height each was
    /// accepted at. Nobody can displace another's.
    #[serde(with = "crate::core::map_keys")]
    recovery_commits: BTreeMap<[u8; 32], u64>,
}

/// The leaf of one policy in [`AuthPolicyRegistry::root`].
fn policy_leaf(account: &Address, policy: &AccountPolicy) -> [u8; 32] {
    let row =
        bincode::serialize(policy).unwrap_or_else(|_| b"budlum/serialize-failed/policy".to_vec());
    let key = [b"policy/".as_slice(), account.as_bytes()].concat();
    keyed_leaf(ROOT_TAG, &key, &hash_fields_bytes(&[ROOT_TAG, &row]))
}

/// The policy change a transaction carries for its own sender, if any.
fn own_change<'a>(from: &Address, tx_type: &'a TransactionType) -> Option<&'a AuthPolicyTx> {
    match tx_type {
        TransactionType::AuthPolicy(change) if change.account == *from => Some(change),
        _ => None,
    }
}

impl AuthPolicyRegistry {
    /// The policy of `account`.
    #[must_use]
    pub fn policy(&self, account: &Address) -> Option<&AccountPolicy> {
        self.policies.get(account).map(|policy| &**policy)
    }

    /// What the registry says about `account` once a waiting transaction with
    /// the opening `opening` has run: the policy it opens, and nothing else.
    ///
    /// # Errors
    ///
    /// Bytes that are no opening, and [`AuthPolicyError::OpeningMismatch`]
    /// when the opening does not derive the account.
    pub(crate) fn opened_by(account: &Address, opening: &[u8]) -> Result<Self, AuthPolicyError> {
        let opening = policy_keys::PolicyOpening::decode(opening)?;
        if Address::from(opening.address()) != *account {
            return Err(AuthPolicyError::OpeningMismatch);
        }
        Ok(Self {
            policies: ChunkMap::from_iter([(*account, AccountPolicy::of_opening(&opening).into())]),
            recovery_commits: BTreeMap::new(),
        })
    }

    /// The view of `account`'s policy, or of the policy `opening` creates
    /// when the account has none.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError::AlreadyOpen`] for an opening on an open account,
    /// [`AuthPolicyError::NoPolicy`] for none on an unopened account,
    /// [`AuthPolicyError::OpeningMismatch`] when the opening does not derive
    /// the account, and [`AuthPolicyError::TestRowOnPublicNetwork`].
    pub fn resolve(
        &self,
        account: &Address,
        opening: &[u8],
        chain_id: u64,
    ) -> Result<(PolicyView, Option<policy_keys::PolicyOpening>), AuthPolicyError> {
        let public = is_public_network(chain_id);
        let resolved = match (self.policies.get(account), opening.is_empty()) {
            (Some(_), false) => return Err(AuthPolicyError::AlreadyOpen),
            (None, true) => return Err(AuthPolicyError::NoPolicy),
            (Some(policy), true) => (policy.view()?, None),
            (None, false) => {
                let opening = policy_keys::PolicyOpening::decode(opening)?;
                if Address::from(opening.address()) != *account {
                    return Err(AuthPolicyError::OpeningMismatch);
                }
                (opening.view(), Some(opening))
            }
        };
        for device in &resolved.0.devices {
            check_row(device.key.row, public)?;
        }
        Ok(resolved)
    }

    /// Check a `TxV10` witness against the state without changing it.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError`] for every refusal: the opening, the mode, a
    /// session rule, the signature.
    pub fn check_tx(
        &self,
        registry: &SchemeStatusRegistry,
        auth: &TxAuth<'_>,
    ) -> Result<Authorized, AuthPolicyError> {
        let mode = policy_keys::PolicyWitness::mode_of(auth.witness)?;
        match mode {
            Mode::Root => return self.check_root_mode(registry, auth),
            Mode::Recovery => return self.check_recovery_mode(registry, auth),
            Mode::Full | Mode::Session | Mode::Stamped => {}
        }
        let (view, opening) = self.resolve(auth.from, auth.opening, auth.chain_id)?;
        let mut spend = 0;
        let session = if mode == Mode::Session {
            let policy = self
                .policies
                .get(auth.from)
                .ok_or(AuthPolicyError::Session(
                    "an unopened account has no session",
                ))?;
            // SESSION is mode ‖ classical(64) ‖ tag(4) ‖ device signature.
            let tag = auth
                .witness
                .get(65..69)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_be_bytes)
                .ok_or(AuthPolicyError::Session("malformed session witness"))?;
            let session = policy
                .session_of(tag, auth.height)
                .ok_or(AuthPolicyError::Session("no open session for the device"))?;
            let class = session_class(auth.tx_type).ok_or(AuthPolicyError::Session(
                "a session never carries this type",
            ))?;
            if session.classes & (class as u32) == 0 {
                return Err(AuthPolicyError::Session(
                    "the session does not open this class",
                ));
            }
            spend = auth
                .amount
                .max(stated_value(auth.tx_type))
                .checked_add(auth.fee)
                .ok_or(AuthPolicyError::Session("value and fee overflow"))?;
            if spend > session.budget {
                return Err(AuthPolicyError::Session("the session budget is spent"));
            }
            Some((session.id, session.device_tag))
        } else {
            None
        };
        let handover_tag = own_change(auth.from, auth.tx_type).and_then(|c| match c.change {
            PolicyChange::DeviceHandover { device_tag, .. } => Some(device_tag),
            _ => None,
        });
        let address = auth.from.as_bytes();
        let req = VerifyRequest {
            ctx: crate::crypto::ctx::TX_V10,
            chain_id: auth.chain_id,
            address,
            payload: auth.signing_hash,
            session,
            stamped: auth.stamped,
            opening_lattice: opening.as_ref().map(|o| o.ml_dsa_87.as_slice()),
            handover_tag,
            sessions_allowed: !auth.alarm_restrict,
        };
        let verified = policy_keys::verify_v5(registry, &view, &req, auth.witness)?;
        Ok(Authorized {
            authority: Authority::Policy {
                mode: verified.mode,
                leaves: verified.leaves,
                session: session.map(|(id, _)| id),
            },
            opening,
            spend,
        })
    }

    fn check_root_mode(
        &self,
        registry: &SchemeStatusRegistry,
        auth: &TxAuth<'_>,
    ) -> Result<Authorized, AuthPolicyError> {
        let change = own_change(auth.from, auth.tx_type).ok_or(AuthPolicyError::WrongAuthority(
            "a ROOT witness carries a root change of its own account",
        ))?;
        if change.change.kind() != ChangeKind::Root || !change.root_signature.is_empty() {
            return Err(AuthPolicyError::WrongAuthority(
                "a ROOT witness carries a root change with no inner root signature",
            ));
        }
        if !auth.opening.is_empty() {
            return Err(AuthPolicyError::WrongAuthority(
                "a ROOT transaction opens a policy through the change's opening",
            ));
        }
        let root_digest = match (self.policies.get(auth.from), &change.opening) {
            (Some(policy), None) => policy.root_digest,
            // Anyone holds some root key. The opening has to name this one for
            // this address here, at the pool's door: refused only once applied,
            // a stranger's transaction would sit on the account's nonce.
            (None, Some(opening)) => {
                let root_digest = policy_keys::key_digest(&change.root_key);
                let public = is_public_network(auth.chain_id);
                AccountPolicy::of_named_keys(auth.from, opening, root_digest, public)?;
                root_digest
            }
            (Some(_), Some(_)) => return Err(AuthPolicyError::AlreadyOpen),
            (None, None) => return Err(AuthPolicyError::NoPolicy),
        };
        if change.root_key.len() != ROOT_KEY_LEN
            || policy_keys::key_digest(&change.root_key) != root_digest
        {
            return Err(AuthPolicyError::RootMismatch);
        }
        let signature = auth.witness.get(1..).unwrap_or(&[]);
        if signature.len() != ROOT_SIGNATURE_LEN {
            return Err(AuthPolicyError::RootSignature("root witness length".into()));
        }
        let digest =
            policy_keys::root_tx_digest(auth.chain_id, auth.from.as_bytes(), auth.signing_hash);
        policy_keys::verify_root_in(registry, &change.root_key, &digest, signature)
            .map_err(|e| AuthPolicyError::RootSignature(e.to_string()))?;
        Ok(Authorized {
            authority: Authority::Root,
            opening: None,
            spend: 0,
        })
    }

    fn check_recovery_mode(
        &self,
        registry: &SchemeStatusRegistry,
        auth: &TxAuth<'_>,
    ) -> Result<Authorized, AuthPolicyError> {
        let change = own_change(auth.from, auth.tx_type).ok_or(AuthPolicyError::WrongAuthority(
            "a RECOVERY witness carries a reveal of its own account",
        ))?;
        let PolicyChange::RecoveryReveal { secret, new_policy } = &change.change else {
            return Err(AuthPolicyError::WrongAuthority(
                "a RECOVERY witness carries a recovery reveal",
            ));
        };
        if !auth.opening.is_empty() || auth.witness.get(1..) != Some(secret.as_slice()) {
            return Err(AuthPolicyError::Recovery(
                "the witness is the secret the reveal names",
            ));
        }
        if auth.fee > new_policy.max_fee || auth.amount != 0 {
            return Err(AuthPolicyError::Recovery(
                "the reveal pays more than its committed fee",
            ));
        }
        self.check_reveal(registry, &change.account, secret, new_policy, auth.height)?;
        Ok(Authorized {
            authority: Authority::Recovery,
            opening: None,
            spend: 0,
        })
    }

    /// Commit an authorized transaction: open the policy on the account's
    /// first transaction, move each signing device past its leaf and charge
    /// the session.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError::Exhausted`] for a counter at its end.
    pub fn commit_tx(
        &mut self,
        from: &Address,
        authorized: &Authorized,
    ) -> Result<(), AuthPolicyError> {
        if let Some(opening) = &authorized.opening {
            if self.policies.contains_key(from) {
                return Err(AuthPolicyError::AlreadyOpen);
            }
            self.policies
                .insert(*from, AccountPolicy::of_opening(opening).into());
        }
        let Authority::Policy {
            leaves, session, ..
        } = &authorized.authority
        else {
            return Ok(());
        };
        let policy = self
            .policies
            .get_mut(from)
            .ok_or(AuthPolicyError::NoPolicy)?;
        for (tag, leaf) in leaves {
            let device = policy
                .device_mut(*tag)
                .ok_or(AuthPolicyError::UnknownDevice)?;
            device.next_leaf = leaf.checked_add(1).ok_or(AuthPolicyError::Exhausted)?;
        }
        if let Some(id) = session {
            let session = policy
                .sessions
                .iter_mut()
                .find(|s| s.id == *id)
                .ok_or(AuthPolicyError::Session("the session closed"))?;
            session.budget = session
                .budget
                .checked_sub(authorized.spend)
                .ok_or(AuthPolicyError::Session("the session budget is spent"))?;
        }
        Ok(())
    }

    /// Charge the session `id` of `from` for `taken`, what its transaction
    /// took from the account once it had run, of which `paid` was charged
    /// when it was authorized. A purchase names an offer and a contract call
    /// may open an escrow, so what they cost is known only here.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError::Session`] when the budget does not cover it.
    pub(crate) fn charge_session(
        &mut self,
        from: &Address,
        id: u32,
        taken: u64,
        paid: u64,
    ) -> Result<(), AuthPolicyError> {
        let Some(rest) = taken.checked_sub(paid).filter(|rest| *rest > 0) else {
            return Ok(());
        };
        let session = self
            .policies
            .get_mut(from)
            .and_then(|policy| policy.sessions.iter_mut().find(|s| s.id == id))
            .ok_or(AuthPolicyError::Session("the session closed"))?;
        session.budget = session
            .budget
            .checked_sub(rest)
            .ok_or(AuthPolicyError::Session("the session budget is spent"))?;
        Ok(())
    }

    /// Check and commit a transaction.
    ///
    /// # Errors
    ///
    /// See [`Self::check_tx`] and [`Self::commit_tx`].
    pub fn authorize_tx(
        &mut self,
        registry: &SchemeStatusRegistry,
        auth: &TxAuth<'_>,
    ) -> Result<Authorized, AuthPolicyError> {
        let authorized = self.check_tx(registry, auth)?;
        self.commit_tx(auth.from, &authorized)?;
        Ok(authorized)
    }

    /// Verify a statement of `account` signed off the transaction path (an
    /// offline voucher, a data purchase, a key link, a UEL envelope): a
    /// `FULL` signature over `payload` under `ctx`, against the policy in
    /// state. `opening` may carry the account's opening keys: they open the
    /// policy of an account that has none, and on an open account they must
    /// still derive it and only carry the lattice key (the state's digest
    /// checks it). Nothing changes here; [`Self::commit_tx`] spends the
    /// leaves when the caller's door spends them.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError`] for an opening mismatch, a mode other than
    /// `FULL`, or a refused signature.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_statement(
        &self,
        registry: &SchemeStatusRegistry,
        account: &Address,
        opening: &[u8],
        ctx: &[u8],
        chain_id: u64,
        payload: &[u8],
        witness: &[u8],
    ) -> Result<Authorized, AuthPolicyError> {
        let (view, carried, creates) = self.statement_view(account, opening, chain_id, witness)?;
        let mut req = VerifyRequest::full(ctx, chain_id, account.as_bytes(), payload);
        req.opening_lattice = carried.as_ref().map(|o| o.ml_dsa_87.as_slice());
        let verified = policy_keys::verify_v5(registry, &view, &req, witness)?;
        Ok(Authorized {
            authority: Authority::Policy {
                mode: verified.mode,
                leaves: verified.leaves,
                session: None,
            },
            opening: if creates { carried } else { None },
            spend: 0,
        })
    }

    /// Verify a statement that stands after its account signed on: a
    /// presentation a reader checks again tomorrow. It is
    /// [`Self::verify_statement`] without the rule that a device spends its
    /// leaves in order, so a door that has to take a statement once only
    /// must not use it. A device that was removed or handed over to its next
    /// tree speaks for nothing here either. `said` is a request for a full
    /// signature ([`VerifyRequest::full`]).
    ///
    /// # Errors
    ///
    /// As [`Self::verify_statement`].
    pub fn verify_standing_statement(
        &self,
        registry: &SchemeStatusRegistry,
        said: &VerifyRequest<'_>,
        opening: &[u8],
        witness: &[u8],
    ) -> Result<(), AuthPolicyError> {
        let account = Address::from(*said.address);
        let (mut view, carried, _) =
            self.statement_view(&account, opening, said.chain_id, witness)?;
        for device in &mut view.devices {
            device.next_leaf = 0;
        }
        let mut req = VerifyRequest::full(said.ctx, said.chain_id, said.address, said.payload);
        req.opening_lattice = carried.as_ref().map(|o| o.ml_dsa_87.as_slice());
        policy_keys::verify_v5(registry, &view, &req, witness)?;
        Ok(())
    }

    /// The policy a statement of `account` is checked against, the opening
    /// it carries, and whether that opening opens the account.
    fn statement_view(
        &self,
        account: &Address,
        opening: &[u8],
        chain_id: u64,
        witness: &[u8],
    ) -> Result<(PolicyView, Option<policy_keys::PolicyOpening>, bool), AuthPolicyError> {
        if policy_keys::PolicyWitness::mode_of(witness)? != Mode::Full {
            return Err(AuthPolicyError::WrongAuthority(
                "a statement is signed in FULL mode",
            ));
        }
        if opening.is_empty() || !self.policies.contains_key(account) {
            let (view, created) = self.resolve(account, opening, chain_id)?;
            return Ok((view, created, true));
        }
        let carried = policy_keys::PolicyOpening::decode(opening)?;
        if Address::from(carried.address()) != *account {
            return Err(AuthPolicyError::OpeningMismatch);
        }
        let (view, _) = self.resolve(account, &[], chain_id)?;
        Ok((view, Some(carried), false))
    }

    fn check_reveal(
        &self,
        registry: &SchemeStatusRegistry,
        account: &Address,
        secret: &[u8; 32],
        new_policy: &RecoveredPolicy,
        height: u64,
    ) -> Result<(), AuthPolicyError> {
        if registry.scheme_status(SchemeId::SLH_DSA_SHAKE_256S) != Some(SchemeStatus::Disabled) {
            return Err(AuthPolicyError::Recovery(
                "recovery is accepted only while the root scheme is Disabled",
            ));
        }
        let policy = self
            .policies
            .get(account)
            .ok_or(AuthPolicyError::NoPolicy)?;
        if policy.recovery_lock == [0; 32]
            || policy_keys::recovery_lock(secret) != policy.recovery_lock
        {
            return Err(AuthPolicyError::Recovery(
                "the secret does not open the lock",
            ));
        }
        if new_policy.recovery_lock == policy.recovery_lock || new_policy.recovery_lock == [0; 32] {
            return Err(AuthPolicyError::Recovery("a recovery must set a new lock"));
        }
        let commitment = policy_keys::recovery_commitment(secret, &new_policy.digest());
        let at = self
            .recovery_commits
            .get(&commitment)
            .ok_or(AuthPolicyError::Recovery("no commitment names this reveal"))?;
        let age = height.saturating_sub(*at);
        if *at >= height || age < RECOVERY_MIN_AGE {
            return Err(AuthPolicyError::Recovery(
                "the commitment is younger than the reveal delay",
            ));
        }
        if age >= RECOVERY_COMMIT_TTL {
            return Err(AuthPolicyError::Recovery("the commitment expired"));
        }
        Ok(())
    }

    fn check_scheme(
        registry: &SchemeStatusRegistry,
        family: AccountFamily,
        scheme: u16,
    ) -> Result<(), AuthPolicyError> {
        let id = SchemeId(scheme);
        if id.account_family() != Some(family) || !registry.scheme_signs(id) {
            return Err(AuthPolicyError::SchemeNotAllowed(id));
        }
        Ok(())
    }

    /// Apply one policy change.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError`] when the authority does not fit the change, a
    /// signature does not verify, or the change does not fit the policy.
    pub fn apply(
        &mut self,
        registry: &SchemeStatusRegistry,
        ctx: &ChangeContext<'_>,
        tx: &AuthPolicyTx,
    ) -> Result<(), AuthPolicyError> {
        match tx.change.kind() {
            ChangeKind::Root => self.apply_root(registry, ctx, tx),
            ChangeKind::Full => self.apply_full(registry, ctx, tx),
            ChangeKind::Recovery => self.apply_recovery(registry, ctx, tx),
        }
    }

    fn apply_root(
        &mut self,
        registry: &SchemeStatusRegistry,
        ctx: &ChangeContext<'_>,
        tx: &AuthPolicyTx,
    ) -> Result<(), AuthPolicyError> {
        let public = is_public_network(ctx.chain_id);
        if tx.root_key.len() != ROOT_KEY_LEN {
            return Err(AuthPolicyError::RootSignature("root key length".into()));
        }
        let root_digest = policy_keys::key_digest(&tx.root_key);
        let mut policy = match (self.policies.get(&tx.account), &tx.opening) {
            (Some(_), Some(_)) => return Err(AuthPolicyError::AlreadyOpen),
            (None, None) => return Err(AuthPolicyError::NoPolicy),
            (Some(policy), None) => {
                if policy.root_digest != root_digest {
                    return Err(AuthPolicyError::RootMismatch);
                }
                AccountPolicy::clone(policy)
            }
            (None, Some(opening)) => {
                AccountPolicy::of_named_keys(&tx.account, opening, root_digest, public)?
            }
        };
        let own_root = *ctx.authority == Authority::Root && *ctx.from == tx.account;
        if own_root {
            // The ROOT witness already verified the root key over the whole
            // transaction; the change carries no second signature.
            if !tx.root_signature.is_empty() {
                return Err(AuthPolicyError::WrongAuthority(
                    "a ROOT transaction carries no inner root signature",
                ));
            }
        } else {
            let digest = tx.change_digest(ctx.chain_id, policy.version)?;
            policy_keys::verify_root_in(registry, &tx.root_key, &digest, &tx.root_signature)
                .map_err(|e| AuthPolicyError::RootSignature(e.to_string()))?;
        }
        match &tx.change {
            PolicyChange::AddDevice { tag, device } => {
                let key = device.key()?;
                check_row(key.row, public)?;
                if !registry.scheme_signs(key.row.scheme_id()) {
                    return Err(AuthPolicyError::SchemeNotAllowed(key.row.scheme_id()));
                }
                if policy.devices.iter().any(|d| d.tag == *tag) || policy.lists_tree(&device.root) {
                    return Err(AuthPolicyError::DuplicateDevice);
                }
                if policy.devices.len() >= MAX_DEVICES {
                    return Err(AuthPolicyError::TooManyDevices);
                }
                let next_leaf = policy.take_tree(&device.root);
                policy.devices.push(DeviceState {
                    tag: *tag,
                    device: *device,
                    next_leaf,
                });
                policy.devices.sort_by_key(|d| d.tag);
            }
            PolicyChange::RemoveDevice { tag } => {
                let leaving = policy
                    .devices
                    .iter()
                    .find(|d| d.tag == *tag)
                    .copied()
                    .ok_or(AuthPolicyError::UnknownDevice)?;
                if policy.devices.len() <= usize::from(policy.threshold.max(1)) {
                    return Err(AuthPolicyError::LastDevice);
                }
                policy.leave_tree(&leaving);
                policy.devices.retain(|d| d.tag != *tag);
                policy.sessions.retain(|s| s.device_tag != *tag);
            }
            PolicyChange::ReplaceKeys { classical, lattice } => {
                if classical.is_none() && lattice.is_none() {
                    return Err(AuthPolicyError::WrongAuthority(
                        "ReplaceKeys replaces nothing",
                    ));
                }
                if let Some((scheme, key)) = classical {
                    Self::check_scheme(registry, AccountFamily::Classical, *scheme)?;
                    policy.c_scheme = *scheme;
                    policy.classical = *key;
                }
                if let Some((scheme, digest)) = lattice {
                    Self::check_scheme(registry, AccountFamily::Lattice, *scheme)?;
                    policy.l_scheme = *scheme;
                    policy.lattice_digest = *digest;
                    policy.lattice_pinned = None;
                }
                // New keys: every session the old keys opened ends.
                policy.sessions.clear();
            }
            PolicyChange::ReplaceRoot { root_digest } => policy.root_digest = *root_digest,
            PolicyChange::SetRecoveryLock { lock } => policy.recovery_lock = *lock,
            PolicyChange::SetThreshold { threshold } => {
                if *threshold == 0 || usize::from(*threshold) > policy.devices.len() {
                    return Err(AuthPolicyError::BadThreshold);
                }
                // Fewer devices opened the sessions that stand than a signature
                // asks for from here on. The owner raises the threshold when it
                // no longer trusts one device alone, so what one device alone
                // opened ends with it.
                if *threshold > policy.threshold {
                    policy.sessions.clear();
                }
                policy.threshold = *threshold;
            }
            _ => return Err(AuthPolicyError::WrongAuthority("not a root change")),
        }
        policy.version = policy
            .version
            .checked_add(1)
            .ok_or(AuthPolicyError::Exhausted)?;
        self.policies.insert(tx.account, policy.into());
        Ok(())
    }

    fn apply_full(
        &mut self,
        registry: &SchemeStatusRegistry,
        ctx: &ChangeContext<'_>,
        tx: &AuthPolicyTx,
    ) -> Result<(), AuthPolicyError> {
        let signers: Vec<u32> = match ctx.authority {
            Authority::Policy {
                mode: Mode::Full | Mode::Stamped,
                leaves,
                ..
            } if *ctx.from == tx.account => leaves.iter().map(|(tag, _)| *tag).collect(),
            _ => {
                return Err(AuthPolicyError::WrongAuthority(
                    "the account's own FULL signature makes this change",
                ))
            }
        };
        if tx.opening.is_some() || !tx.root_key.is_empty() || !tx.root_signature.is_empty() {
            return Err(AuthPolicyError::WrongAuthority(
                "a FULL change carries no opening and no root",
            ));
        }
        let mut policy = self
            .policies
            .get(&tx.account)
            .map(|policy| AccountPolicy::clone(policy))
            .ok_or(AuthPolicyError::NoPolicy)?;
        match &tx.change {
            PolicyChange::OpenSession {
                device_tag,
                expires_height,
                budget,
                classes,
            } => {
                if ctx.alarm_restrict {
                    return Err(AuthPolicyError::Session(
                        "no session opens at the Restrict alarm level",
                    ));
                }
                let view = policy.view()?;
                // A session is two live legs: the same rule the SESSION
                // witness meets.
                policy_keys::layout(registry, &view, Mode::Session, false)?;
                let device = view
                    .device(*device_tag)
                    .ok_or(AuthPolicyError::UnknownDevice)?;
                if !registry.scheme_signs(device.key.row.scheme_id()) {
                    return Err(AuthPolicyError::Session("the device row is not Active"));
                }
                if *expires_height <= ctx.height
                    || *expires_height - ctx.height > session_max_blocks(ctx.chain_id)
                {
                    return Err(AuthPolicyError::Session("a session lasts at most a day"));
                }
                if *classes == 0 || classes & !SESSION_CLASS_MASK != 0 {
                    return Err(AuthPolicyError::Session("unknown session class"));
                }
                // Expired sessions and this device's open one make room.
                policy
                    .sessions
                    .retain(|s| s.expires_height >= ctx.height && s.device_tag != *device_tag);
                if policy.sessions.len() >= MAX_SESSIONS {
                    return Err(AuthPolicyError::Session(
                        "the policy holds four open sessions",
                    ));
                }
                let id = policy.next_session_id.max(1);
                policy.next_session_id = id.checked_add(1).ok_or(AuthPolicyError::Exhausted)?;
                policy.sessions.push(Session {
                    id,
                    device_tag: *device_tag,
                    expires_height: *expires_height,
                    budget: *budget,
                    classes: *classes,
                });
            }
            PolicyChange::CloseSession { session_id } => {
                let before = policy.sessions.len();
                policy.sessions.retain(|s| s.id != *session_id);
                if policy.sessions.len() == before {
                    return Err(AuthPolicyError::Session("no such session"));
                }
            }
            PolicyChange::PinLatticeKey { key } => {
                let expected = SchemeId(policy.l_scheme)
                    .info()
                    .and_then(|info| info.public_key_len);
                if Some(key.len()) != expected
                    || policy_keys::key_digest(key) != policy.lattice_digest
                {
                    return Err(AuthPolicyError::LatticeKeyMismatch);
                }
                policy.lattice_pinned = Some(key.clone());
            }
            PolicyChange::UnpinLatticeKey => {
                if policy.lattice_pinned.take().is_none() {
                    return Err(AuthPolicyError::LatticeKeyMismatch);
                }
            }
            PolicyChange::DeviceHandover {
                device_tag,
                successor_root,
            } => {
                if !signers.contains(device_tag) {
                    return Err(AuthPolicyError::WrongAuthority(
                        "a device signs its own handover",
                    ));
                }
                if policy.lists_tree(successor_root) {
                    return Err(AuthPolicyError::DuplicateDevice);
                }
                let state = *policy
                    .device_mut(*device_tag)
                    .ok_or(AuthPolicyError::UnknownDevice)?;
                let successor = state.device.key()?.successor(*successor_root);
                if successor_root
                    .iter()
                    .skip(successor.row.n())
                    .any(|b| *b != 0)
                {
                    return Err(AuthPolicyError::UnknownRow);
                }
                policy.leave_tree(&state);
                let next_leaf = policy.take_tree(successor_root);
                if let Some(state) = policy.device_mut(*device_tag) {
                    state.device = DeviceRecord::of(&successor);
                    state.next_leaf = next_leaf;
                }
            }
            _ => return Err(AuthPolicyError::WrongAuthority("not a FULL change")),
        }
        policy.version = policy
            .version
            .checked_add(1)
            .ok_or(AuthPolicyError::Exhausted)?;
        self.policies.insert(tx.account, policy.into());
        Ok(())
    }

    fn apply_recovery(
        &mut self,
        registry: &SchemeStatusRegistry,
        ctx: &ChangeContext<'_>,
        tx: &AuthPolicyTx,
    ) -> Result<(), AuthPolicyError> {
        if tx.opening.is_some() || !tx.root_key.is_empty() || !tx.root_signature.is_empty() {
            return Err(AuthPolicyError::WrongAuthority(
                "a recovery change carries no opening and no root",
            ));
        }
        if registry.scheme_status(SchemeId::SLH_DSA_SHAKE_256S) != Some(SchemeStatus::Disabled) {
            return Err(AuthPolicyError::Recovery(
                "recovery is accepted only while the root scheme is Disabled",
            ));
        }
        match &tx.change {
            PolicyChange::RecoveryCommit { commitment } => {
                // Expired commitments leave the table; a live one stays put.
                self.recovery_commits
                    .retain(|_, at| ctx.height.saturating_sub(*at) < RECOVERY_COMMIT_TTL);
                if self.recovery_commits.contains_key(commitment) {
                    return Err(AuthPolicyError::Recovery("the commitment already stands"));
                }
                self.recovery_commits.insert(*commitment, ctx.height);
                Ok(())
            }
            PolicyChange::RecoveryReveal { secret, new_policy } => {
                if *ctx.authority == Authority::Recovery
                    && (*ctx.from != tx.account || ctx.fee > new_policy.max_fee)
                {
                    return Err(AuthPolicyError::Recovery(
                        "the reveal pays more than its committed fee",
                    ));
                }
                self.check_reveal(registry, &tx.account, secret, new_policy, ctx.height)?;
                let device = new_policy.device.key()?;
                check_row(device.row, is_public_network(ctx.chain_id))?;
                Self::check_scheme(registry, AccountFamily::Classical, new_policy.c_scheme)?;
                Self::check_scheme(registry, AccountFamily::Lattice, new_policy.l_scheme)?;
                if !registry.scheme_signs(device.row.scheme_id()) {
                    return Err(AuthPolicyError::SchemeNotAllowed(device.row.scheme_id()));
                }
                let commitment = policy_keys::recovery_commitment(secret, &new_policy.digest());
                self.recovery_commits.remove(&commitment);
                let policy = self
                    .policies
                    .get_mut(&tx.account)
                    .ok_or(AuthPolicyError::NoPolicy)?;
                policy.classical = new_policy.classical;
                policy.c_scheme = new_policy.c_scheme;
                policy.lattice_digest = new_policy.lattice_digest;
                policy.l_scheme = new_policy.l_scheme;
                policy.lattice_pinned = None;
                for state in std::mem::take(&mut policy.devices) {
                    policy.leave_tree(&state);
                }
                let next_leaf = policy.take_tree(&new_policy.device.root);
                policy.devices = vec![DeviceState {
                    tag: new_policy.device_tag,
                    device: new_policy.device,
                    next_leaf,
                }];
                policy.root_digest = new_policy.root_digest;
                policy.recovery_lock = new_policy.recovery_lock;
                policy.threshold = 1;
                policy.sessions.clear();
                policy.version = policy
                    .version
                    .checked_add(1)
                    .ok_or(AuthPolicyError::Exhausted)?;
                Ok(())
            }
            _ => Err(AuthPolicyError::WrongAuthority("not a recovery change")),
        }
    }

    /// The `auth_policy` leaf of the Module Root Tree: a keyed tree with one
    /// leaf per policy and one over every recovery commitment.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut leaves = self
            .policies
            .par_map(|account, policy| policy.root_of(|policy| policy_leaf(account, policy)));
        // `policy/` sorts before `recovery`.
        let commits = hash_fields_bytes(&[ROOT_TAG, &self.commits_bytes()]);
        leaves.push(keyed_leaf(ROOT_TAG, b"recovery", &commits));
        root_of_leaves(ROOT_TAG, leaves)
    }

    /// The recovery commitments as bincode writes them (a `u64` count, then
    /// each commitment and its height), written by hand so the encoding
    /// cannot fail; `commits_bytes_are_bincode` holds the two together.
    fn commits_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.recovery_commits.len() * 40);
        out.extend_from_slice(&(self.recovery_commits.len() as u64).to_le_bytes());
        for (commitment, height) in &self.recovery_commits {
            out.extend_from_slice(commitment);
            out.extend_from_slice(&height.to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::auth_policy::{PolicySigner, ED25519_SEED_LEN};
    use crate::crypto::scheme::TransitionSource;

    const DEVNET: u64 = 45262;
    const TESTNET: u64 = 45261;
    const ROOT_SEED: [u8; 96] = [7; 96];

    fn root_key() -> Vec<u8> {
        crate::crypto::pq::slh_dsa_public_key(SchemeId::SLH_DSA_SHAKE_256S, &ROOT_SEED).unwrap()
    }

    fn device(seed: u8) -> PolicySigner {
        let ed: [u8; ED25519_SEED_LEN] = [1; 32];
        PolicySigner::fresh(
            &ed,
            &[2; 32],
            [seed; 32],
            DeviceRow::TestFast,
            policy_keys::key_digest(&root_key()),
        )
        .unwrap()
        .with_recovery_lock(policy_keys::recovery_lock(&[0x5E; 32]))
    }

    fn genesis() -> SchemeStatusRegistry {
        SchemeStatusRegistry::genesis()
    }

    fn signed(account: Address, change: PolicyChange, version: u64) -> AuthPolicyTx {
        signed_by(&ROOT_SEED, account, change, version)
    }

    fn signed_by(
        root_seed: &[u8],
        account: Address,
        change: PolicyChange,
        version: u64,
    ) -> AuthPolicyTx {
        let mut tx = AuthPolicyTx {
            account,
            opening: None,
            change,
            root_key: crate::crypto::pq::slh_dsa_public_key(
                SchemeId::SLH_DSA_SHAKE_256S,
                root_seed,
            )
            .unwrap(),
            root_signature: Vec::new(),
        };
        tx.root_signature =
            policy_keys::sign_root(root_seed, &tx.change_digest(DEVNET, version).unwrap()).unwrap();
        tx
    }

    fn own(account: Address, change: PolicyChange) -> AuthPolicyTx {
        AuthPolicyTx {
            account,
            opening: None,
            change,
            root_key: Vec::new(),
            root_signature: Vec::new(),
        }
    }

    struct Tx {
        tx_type: TransactionType,
        amount: u64,
        fee: u64,
        hash: [u8; 32],
        opening: Vec<u8>,
        witness: Vec<u8>,
    }

    impl Tx {
        fn auth<'a>(&'a self, from: &'a Address, height: u64) -> TxAuth<'a> {
            TxAuth {
                from,
                chain_id: DEVNET,
                signing_hash: &self.hash,
                opening: &self.opening,
                witness: &self.witness,
                tx_type: &self.tx_type,
                amount: self.amount,
                fee: self.fee,
                height,
                alarm_restrict: false,
                stamped: false,
            }
        }
    }

    fn full_tx(
        s: &mut PolicySigner,
        opening: bool,
        tx_type: TransactionType,
        hash: u8,
        leaf: u32,
    ) -> Tx {
        let from = Address::from(s.address());
        let payload = [hash; 32];
        let witness = s
            .sign_full(
                crate::crypto::ctx::TX_V10,
                DEVNET,
                from.as_bytes(),
                &payload,
                leaf,
                opening,
                &[0; 32],
            )
            .unwrap();
        Tx {
            tx_type,
            amount: 0,
            fee: 1,
            hash: payload,
            opening: if opening {
                s.keys().encode()
            } else {
                Vec::new()
            },
            witness,
        }
    }

    fn session_tx(
        s: &mut PolicySigner,
        session: u32,
        tx_type: TransactionType,
        amount: u64,
        leaf: u32,
    ) -> Tx {
        let from = Address::from(s.address());
        let payload = [leaf as u8 ^ 0xA5; 32];
        let witness = s
            .sign_session(
                crate::crypto::ctx::TX_V10,
                DEVNET,
                from.as_bytes(),
                &payload,
                leaf,
                session,
            )
            .unwrap();
        Tx {
            tx_type,
            amount,
            fee: 1,
            hash: payload,
            opening: Vec::new(),
            witness,
        }
    }

    /// Run a transaction the way the executor does: authorize, then apply
    /// the change it carries.
    fn run(
        reg: &mut AuthPolicyRegistry,
        schemes: &SchemeStatusRegistry,
        tx: &Tx,
        from: &Address,
        height: u64,
    ) -> Result<(), AuthPolicyError> {
        let auth = tx.auth(from, height);
        let authorized = reg.check_tx(schemes, &auth)?;
        let mut next = reg.clone();
        next.commit_tx(from, &authorized)?;
        if let TransactionType::AuthPolicy(change) = &tx.tx_type {
            let ctx = ChangeContext {
                chain_id: DEVNET,
                from,
                authority: &authorized.authority,
                height,
                alarm_restrict: false,
                fee: tx.fee,
            };
            next.apply(schemes, &ctx, change)?;
        }
        *reg = next;
        Ok(())
    }

    fn opened(seed: u8) -> (AuthPolicyRegistry, PolicySigner, Address) {
        let mut reg = AuthPolicyRegistry::default();
        let mut s = device(seed);
        let from = Address::from(s.address());
        let tx = full_tx(&mut s, true, TransactionType::Transfer, 1, 0);
        run(&mut reg, &genesis(), &tx, &from, 10).unwrap();
        (reg, s, from)
    }

    #[test]
    fn commits_bytes_are_bincode() {
        let mut reg = AuthPolicyRegistry::default();
        assert_eq!(
            reg.commits_bytes(),
            bincode::serialize(&reg.recovery_commits).unwrap()
        );
        reg.recovery_commits.insert([0x0A; 32], 7);
        reg.recovery_commits.insert([0x01; 32], u64::MAX);
        assert_eq!(
            reg.commits_bytes(),
            bincode::serialize(&reg.recovery_commits).unwrap()
        );
    }

    /// The rows keep their leaves between two roots, so a row that changes
    /// has to drop its own, and the root is the one a fresh copy gives.
    #[test]
    fn the_root_follows_every_change_of_every_row() {
        fn fresh(reg: &AuthPolicyRegistry) -> [u8; 32] {
            let bytes = bincode::serialize(reg).unwrap();
            bincode::deserialize::<AuthPolicyRegistry>(&bytes)
                .unwrap()
                .root()
        }
        let (opened, _, account) = opened(3);
        let row = opened.policy(&account).unwrap().clone();
        let mut reg = AuthPolicyRegistry::default();
        let mut seen = std::collections::BTreeSet::from([reg.root()]);
        for n in 0..600u32 {
            let mut key = [0; 32];
            key[28..].copy_from_slice(&n.wrapping_mul(0x9E37_79B9).to_be_bytes());
            reg.policies.insert(Address::from(key), row.clone().into());
            assert!(seen.insert(reg.root()), "row {n} is not in the root");
        }
        assert_eq!(reg.root(), fresh(&reg));

        let before = reg.root();
        let copy = reg.clone();
        let accounts: Vec<Address> = reg.policies.keys().copied().collect();
        for at in [0, 255, 256, 599] {
            let authorized = Authorized {
                authority: Authority::Policy {
                    mode: Mode::Full,
                    leaves: vec![(row.devices[0].tag, 9)],
                    session: None,
                },
                opening: None,
                spend: 0,
            };
            reg.commit_tx(&accounts[at], &authorized).unwrap();
            assert!(seen.insert(reg.root()), "account {at}");
            assert_eq!(reg.root(), fresh(&reg), "account {at}");
        }
        assert_eq!((copy.root(), fresh(&copy)), (before, before));
        assert!(copy.policies.chunks_apart(&reg.policies) <= 4);

        reg.recovery_commits.insert([1; 32], 5);
        assert!(seen.insert(reg.root()), "a commitment is in the root");
    }

    #[test]
    fn the_first_transaction_opens_the_policy_and_leaves_move_on() {
        let mut reg = AuthPolicyRegistry::default();
        let mut s = device(10);
        let from = Address::from(s.address());
        // Without its opening the first transaction has no policy to meet.
        let bare = full_tx(&mut s, false, TransactionType::Transfer, 1, 0);
        assert_eq!(
            reg.check_tx(&genesis(), &bare.auth(&from, 1)),
            Err(AuthPolicyError::NoPolicy)
        );
        let tx = full_tx(&mut s, true, TransactionType::Transfer, 2, 1);
        // The opening of another account does not open this one.
        let other = Address::from([9; 32]);
        assert_eq!(
            reg.check_tx(&genesis(), &tx.auth(&other, 1)),
            Err(AuthPolicyError::OpeningMismatch)
        );
        run(&mut reg, &genesis(), &tx, &from, 1).unwrap();
        assert_eq!(reg.policy(&from).unwrap().devices[0].next_leaf, 2);
        // The opening a second time is refused, and so is the spent leaf.
        assert_eq!(
            reg.check_tx(&genesis(), &tx.auth(&from, 2)),
            Err(AuthPolicyError::AlreadyOpen)
        );
        let next = full_tx(&mut s, false, TransactionType::Transfer, 3, 2);
        run(&mut reg, &genesis(), &next, &from, 2).unwrap();
        assert!(run(&mut reg, &genesis(), &next, &from, 3).is_err());
        assert_ne!(reg.root(), AuthPolicyRegistry::default().root());
    }

    #[test]
    fn session_respects_budget_expiry_and_classes() {
        let (mut reg, mut s, from) = opened(20);
        let open = own(
            from,
            PolicyChange::OpenSession {
                device_tag: 0,
                expires_height: 100,
                budget: 50,
                classes: SessionClass::Transfer as u32,
            },
        );
        let tx = full_tx(
            &mut s,
            false,
            TransactionType::AuthPolicy(Box::new(open)),
            2,
            1,
        );
        run(&mut reg, &genesis(), &tx, &from, 11).unwrap();
        let id = reg.policy(&from).unwrap().sessions[0].id;
        // Within budget and class.
        let t = session_tx(&mut s, id, TransactionType::Transfer, 29, 2);
        run(&mut reg, &genesis(), &t, &from, 12).unwrap();
        assert_eq!(reg.policy(&from).unwrap().sessions[0].budget, 20);
        // Over budget: 20 left, 20 + 1 asked.
        let t = session_tx(&mut s, id, TransactionType::Transfer, 20, 3);
        assert_eq!(
            run(&mut reg, &genesis(), &t, &from, 13),
            Err(AuthPolicyError::Session("the session budget is spent"))
        );
        // A class the session did not open.
        let t = session_tx(&mut s, id, TransactionType::NftBurn, 0, 4);
        assert_eq!(
            run(&mut reg, &genesis(), &t, &from, 13),
            Err(AuthPolicyError::Session(
                "the session does not open this class"
            ))
        );
        // Past its height.
        let t = session_tx(&mut s, id, TransactionType::Transfer, 1, 5);
        assert_eq!(
            run(&mut reg, &genesis(), &t, &from, 101),
            Err(AuthPolicyError::Session("no open session for the device"))
        );
        // Longer than a day, or with an unknown class, it never opens.
        for (expires, classes) in [(11 + SESSION_MAX_BLOCKS_OTHER + 1, 1), (50, 1 << 9)] {
            let open = own(
                from,
                PolicyChange::OpenSession {
                    device_tag: 0,
                    expires_height: expires,
                    budget: 1,
                    classes,
                },
            );
            let leaf = if classes == 1 { 6 } else { 7 };
            let tx = full_tx(
                &mut s,
                false,
                TransactionType::AuthPolicy(Box::new(open)),
                7,
                leaf,
            );
            assert!(matches!(
                run(&mut reg, &genesis(), &tx, &from, 11),
                Err(AuthPolicyError::Session(_))
            ));
        }
        // A session cannot open a session.
        let open = own(
            from,
            PolicyChange::OpenSession {
                device_tag: 0,
                expires_height: 50,
                budget: 1,
                classes: 1,
            },
        );
        let t = session_tx(
            &mut s,
            id,
            TransactionType::AuthPolicy(Box::new(open)),
            0,
            8,
        );
        assert!(run(&mut reg, &genesis(), &t, &from, 12).is_err());
    }

    #[test]
    fn a_raised_threshold_ends_the_sessions_one_device_opened() {
        let (mut reg, mut s, from) = opened(24);
        let second = device(25);
        let schemes = genesis();
        let by_root = |reg: &mut AuthPolicyRegistry, change| {
            let version = reg.policy(&from).unwrap().version;
            let carried = ChangeContext {
                chain_id: DEVNET,
                from: &Address::from([9; 32]),
                authority: &Authority::Policy {
                    mode: Mode::Full,
                    leaves: Vec::new(),
                    session: None,
                },
                height: 11,
                alarm_restrict: false,
                fee: 1,
            };
            reg.apply(&schemes, &carried, &signed(from, change, version))
        };
        let added = PolicyChange::AddDevice {
            tag: 1,
            device: DeviceRecord::of(&second.keys().device),
        };
        by_root(&mut reg, added).unwrap();
        let open = own(
            from,
            PolicyChange::OpenSession {
                device_tag: 0,
                expires_height: 100,
                budget: 50,
                classes: SessionClass::Transfer as u32,
            },
        );
        let open = TransactionType::AuthPolicy(Box::new(open));
        let tx = full_tx(&mut s, false, open, 2, 1);
        run(&mut reg, &schemes, &tx, &from, 11).unwrap();
        let id = reg.policy(&from).unwrap().sessions[0].id;
        by_root(&mut reg, PolicyChange::SetThreshold { threshold: 1 }).unwrap();
        assert_eq!(reg.policy(&from).unwrap().sessions.len(), 1);

        by_root(&mut reg, PolicyChange::SetThreshold { threshold: 2 }).unwrap();
        let t = session_tx(&mut s, id, TransactionType::Transfer, 1, 2);
        assert_eq!(
            run(&mut reg, &schemes, &t, &from, 12),
            Err(AuthPolicyError::Session("no open session for the device"))
        );
    }

    /// A session's budget counted the header amount and the fee alone, while a
    /// boost, an agent payment, an inference request and a purchase take
    /// their value from the body or from the state: a session of fifty units
    /// could empty the account.
    #[test]
    fn a_session_pays_for_everything_its_transaction_takes() {
        use crate::core::account::AccountState;
        use crate::core::transaction::{Transaction, SIGNATURE_VERSION_V10};

        const FUNDS: u64 = 1_000_000;
        let (mut reg, mut s, from) = opened(23);
        let open = own(
            from,
            PolicyChange::OpenSession {
                device_tag: 0,
                expires_height: 100,
                budget: 50,
                classes: SessionClass::Data as u32
                    | SessionClass::Nft as u32
                    | SessionClass::Ai as u32,
            },
        );
        let tx = full_tx(
            &mut s,
            false,
            TransactionType::AuthPolicy(Box::new(open)),
            2,
            1,
        );
        run(&mut reg, &genesis(), &tx, &from, 11).unwrap();
        let id = reg.policy(&from).unwrap().sessions[0].id;

        // A value in the body is refused before anything runs.
        let boost = TransactionType::NftBoost {
            nft_id: 1,
            amount: 50,
        };
        let pay = TransactionType::AiAgentPayment(crate::ai::types::AiAgentPayment {
            payment_id: [1; 32],
            from_agent: from,
            to_agent: Address::from([9; 32]),
            amount: 50,
            request_id: None,
            require_proof: false,
            submitted_at_block: 12,
            expiry_block: 90,
        });
        for (leaf, tx_type) in [(2, boost), (3, pay)] {
            let t = session_tx(&mut s, id, tx_type, 0, leaf);
            assert_eq!(
                reg.check_tx(&genesis(), &t.auth(&from, 12)),
                Err(AuthPolicyError::Session("the session budget is spent"))
            );
        }

        // A price only the state knows is charged when the purchase has run.
        let seller = Address::from([8; 32]);
        let mut state = AccountState::new();
        state.current_block_height = 12;
        state.auth_policies = reg.into();
        state.add_balance(&from, FUNDS);
        let mut buy = |state: &mut AccountState, price: u64, leaf: u32| {
            let cid = crate::bud::ContentId::public(&leaf.to_le_bytes());
            let offer_id = state
                .marketplace
                .create_offer(seller, cid, price, 12)
                .unwrap();
            let mut tx = Transaction::new_with_chain_id(
                from,
                Address::zero(),
                0,
                1,
                state.get_nonce(&from),
                Vec::new(),
                DEVNET,
                TransactionType::AiPurchaseData { offer_id },
            );
            tx.signature_version = SIGNATURE_VERSION_V10;
            let hash = tx.signing_hash();
            tx.signature = Some(
                s.sign_session(
                    crate::crypto::ctx::TX_V10,
                    DEVNET,
                    from.as_bytes(),
                    &hash,
                    leaf,
                    id,
                )
                .unwrap(),
            );
            crate::execution::executor::Executor::apply_transaction_checked(state, &tx)
        };
        let refused = buy(&mut state.clone(), 50, 4).unwrap_err().to_string();
        assert!(refused.contains("session budget"), "{refused}");
        buy(&mut state, 29, 5).unwrap();
        assert_eq!(state.get_balance(&from), FUNDS - 30);
        assert_eq!(
            state.auth_policies.policy(&from).unwrap().sessions[0].budget,
            20
        );
    }

    #[test]
    fn session_rejected_at_restrict() {
        let (mut reg, mut s, from) = opened(21);
        let open = own(
            from,
            PolicyChange::OpenSession {
                device_tag: 0,
                expires_height: 100,
                budget: 50,
                classes: SESSION_CLASS_MASK,
            },
        );
        let tx = full_tx(
            &mut s,
            false,
            TransactionType::AuthPolicy(Box::new(open)),
            2,
            1,
        );
        run(&mut reg, &genesis(), &tx, &from, 11).unwrap();
        let id = reg.policy(&from).unwrap().sessions[0].id;
        let t = session_tx(&mut s, id, TransactionType::Transfer, 1, 2);
        let mut auth = t.auth(&from, 12);
        auth.alarm_restrict = true;
        assert!(matches!(
            reg.check_tx(&genesis(), &auth),
            Err(AuthPolicyError::Signature(PolicyError::ModeNotAllowed(_)))
        ));
        auth.alarm_restrict = false;
        assert!(reg.check_tx(&genesis(), &auth).is_ok());
    }

    #[test]
    fn denylisted_types_never_in_session() {
        use crate::core::transaction::TransactionType as T;
        for denied in [
            T::Stake,
            T::Unstake,
            T::AuthPolicy(Box::new(own(
                Address::zero(),
                PolicyChange::UnpinLatticeKey,
            ))),
        ] {
            assert_eq!(session_class(&denied), None, "{denied:?}");
        }
        assert_eq!(session_class(&T::Transfer), Some(SessionClass::Transfer));
        let (mut reg, mut s, from) = opened(22);
        let open = own(
            from,
            PolicyChange::OpenSession {
                device_tag: 0,
                expires_height: 100,
                budget: 1_000,
                classes: SESSION_CLASS_MASK,
            },
        );
        let tx = full_tx(
            &mut s,
            false,
            TransactionType::AuthPolicy(Box::new(open)),
            2,
            1,
        );
        run(&mut reg, &genesis(), &tx, &from, 11).unwrap();
        let id = reg.policy(&from).unwrap().sessions[0].id;
        let t = session_tx(&mut s, id, TransactionType::Stake, 1, 2);
        assert_eq!(
            run(&mut reg, &genesis(), &t, &from, 12),
            Err(AuthPolicyError::Session(
                "a session never carries this type"
            ))
        );
    }

    #[test]
    fn device_handover_needs_no_root() {
        let (mut reg, mut s, from) = opened(23);
        let successor = s.successor().unwrap();
        let last = DeviceRow::TestFast.handover_leaf();
        let change = own(
            from,
            PolicyChange::DeviceHandover {
                device_tag: 0,
                successor_root: successor.root,
            },
        );
        // The handover spends the reserved last leaf; no root key is needed.
        let tx = full_tx(
            &mut s,
            false,
            TransactionType::AuthPolicy(Box::new(change)),
            2,
            last,
        );
        run(&mut reg, &genesis(), &tx, &from, 11).unwrap();
        let state = reg.policy(&from).unwrap().devices[0];
        assert_eq!(state.device, DeviceRecord::of(&successor));
        assert_eq!(state.next_leaf, 0);
        // The successor signs from leaf 0; the address stays.
        s.hand_over().unwrap();
        let t = full_tx(&mut s, false, TransactionType::Transfer, 3, 0);
        run(&mut reg, &genesis(), &t, &from, 12).unwrap();
    }

    #[test]
    fn restore_cannot_recreate_device_key() {
        // The device seed takes a nonce made on the device and never backed
        // up; a restore from the mnemonic alone makes another device key.
        let root = crate::crypto::key_derivation::RootSecret::derive(&[3u8; 32], "").unwrap();
        let first = root
            .policy_device(0, 0, 0, &[0xD1; 32], DeviceRow::TestFast, 0)
            .unwrap();
        let restored = root
            .policy_device(0, 0, 0, &[0xD2; 32], DeviceRow::TestFast, 0)
            .unwrap();
        assert_ne!(first.device(), restored.device());
        assert_eq!(first.keys().ed25519, restored.keys().ed25519);
        assert_eq!(first.keys().ml_dsa_87, restored.keys().ml_dsa_87);
        // The restored device joins through the root and the lost one leaves.
        let first_key = first.device();
        let mut reg = AuthPolicyRegistry::default();
        let mut opener = first;
        let from = Address::from(opener.address());
        let tx = full_tx(&mut opener, true, TransactionType::Transfer, 1, 0);
        run(&mut reg, &genesis(), &tx, &from, 1).unwrap();
        // The words give the account's root key.
        let root_seed = root.seed_slh_dsa_256s(0, 0);
        let signed = |change, version| signed_by(root_seed.as_slice(), from, change, version);
        let add = signed(
            PolicyChange::AddDevice {
                tag: 1,
                device: DeviceRecord::of(&restored.device()),
            },
            0,
        );
        let carrier = Address::from([0xCA; 32]);
        let ctx = ChangeContext {
            chain_id: DEVNET,
            from: &carrier,
            authority: &Authority::Recovery,
            height: 2,
            alarm_restrict: false,
            fee: 1,
        };
        reg.apply(&genesis(), &ctx, &add).unwrap();
        reg.apply(
            &genesis(),
            &ctx,
            &signed(PolicyChange::RemoveDevice { tag: 0 }, 1),
        )
        .unwrap();
        let mut restored = restored.with_tag(1).with_first_device(0, first_key);
        let t = full_tx(&mut restored, false, TransactionType::Transfer, 2, 0);
        run(&mut reg, &genesis(), &t, &from, 3).unwrap();
        // The last device stays.
        assert_eq!(
            reg.apply(
                &genesis(),
                &ctx,
                &signed(PolicyChange::RemoveDevice { tag: 1 }, 2)
            ),
            Err(AuthPolicyError::LastDevice)
        );
    }

    /// A wallet that restores an old key file goes by the chain's counter. A
    /// device dropped and listed again must not start over at leaf zero, or
    /// that wallet signs with one-time keys a second time.
    #[test]
    fn a_device_that_comes_back_goes_on_at_its_next_leaf() {
        let (mut reg, mut s, from) = opened(28);
        let tx = full_tx(&mut s, false, TransactionType::Transfer, 9, 5);
        run(&mut reg, &genesis(), &tx, &from, 11).unwrap();
        let own_tree = DeviceRecord::of(&s.device());
        let carrier = Address::from([0xCA; 32]);
        let ctx = ChangeContext {
            chain_id: DEVNET,
            from: &carrier,
            authority: &Authority::Recovery,
            height: 12,
            alarm_restrict: false,
            fee: 1,
        };
        let add = |tag, device| PolicyChange::AddDevice { tag, device };
        let mut version = reg.policy(&from).unwrap().version;
        let mut change = |reg: &mut AuthPolicyRegistry, change| {
            let done = reg.apply(&genesis(), &ctx, &signed(from, change, version));
            version += u64::from(done.is_ok());
            done
        };
        // The same tree under another era start is the same one-time keys.
        let mut renamed = own_tree;
        renamed.era_start = 7;
        assert_eq!(
            change(&mut reg, add(1, renamed)),
            Err(AuthPolicyError::DuplicateDevice)
        );
        let other = DeviceRecord::of(&device(29).device());
        change(&mut reg, add(1, other)).unwrap();
        change(&mut reg, PolicyChange::RemoveDevice { tag: 0 }).unwrap();
        change(&mut reg, add(2, own_tree)).unwrap();
        let listed = |reg: &AuthPolicyRegistry, tag| {
            let policy = reg.policy(&from).unwrap();
            policy
                .devices
                .iter()
                .find(|d| d.tag == tag)
                .unwrap()
                .next_leaf
        };
        assert_eq!(listed(&reg, 2), 6);
        // A device that never signed starts at its first leaf.
        assert_eq!(listed(&reg, 1), 0);
        assert!(reg.policy(&from).unwrap().left_trees.is_empty());
    }

    #[test]
    fn a_root_change_needs_the_policy_root_and_applies_once() {
        let (mut reg, _s, from) = opened(24);
        let carrier = Address::from([0xCA; 32]);
        let ctx = ChangeContext {
            chain_id: DEVNET,
            from: &carrier,
            authority: &Authority::Recovery,
            height: 2,
            alarm_restrict: false,
            fee: 1,
        };
        let change = signed(from, PolicyChange::SetThreshold { threshold: 1 }, 0);
        let mut forged = change.clone();
        forged.root_signature[10] ^= 1;
        assert!(matches!(
            reg.apply(&genesis(), &ctx, &forged),
            Err(AuthPolicyError::RootSignature(_))
        ));
        let mut other_root = change.clone();
        other_root.root_key = vec![9; ROOT_KEY_LEN];
        assert_eq!(
            reg.apply(&genesis(), &ctx, &other_root),
            Err(AuthPolicyError::RootMismatch)
        );
        reg.apply(&genesis(), &ctx, &change).unwrap();
        // Signed for version 0, it does not apply at version 1.
        assert!(reg.apply(&genesis(), &ctx, &change).is_err());
        // A threshold above the devices is refused.
        assert_eq!(
            reg.apply(
                &genesis(),
                &ctx,
                &signed(from, PolicyChange::SetThreshold { threshold: 2 }, 1)
            ),
            Err(AuthPolicyError::BadThreshold)
        );
    }

    #[test]
    fn a_root_witness_signs_the_whole_transaction() {
        let (mut reg, _s, from) = opened(25);
        let change = own(
            from,
            PolicyChange::ReplaceRoot {
                root_digest: [4; 32],
            },
        );
        let mut change = change;
        change.root_key = root_key();
        let hash = [0x77; 32];
        let digest = policy_keys::root_tx_digest(DEVNET, from.as_bytes(), &hash);
        let mut witness = vec![Mode::Root.byte()];
        witness.extend(policy_keys::sign_root(&ROOT_SEED, &digest).unwrap());
        let tx = Tx {
            tx_type: TransactionType::AuthPolicy(Box::new(change)),
            amount: 0,
            fee: 1,
            hash,
            opening: Vec::new(),
            witness,
        };
        run(&mut reg, &genesis(), &tx, &from, 11).unwrap();
        assert_eq!(reg.policy(&from).unwrap().root_digest, [4; 32]);
        // The same root signature does not authorize another transaction.
        let mut other = tx;
        other.hash = [0x78; 32];
        assert!(run(&mut reg, &genesis(), &other, &from, 12).is_err());
    }

    /// A root change may be the first transaction of an account, so it brings
    /// the keys. The pool asks `check_tx` alone: a stranger's root key has to
    /// be refused there, or their transaction takes the account's next nonce.
    #[test]
    fn a_first_root_change_is_refused_before_it_applies_when_the_keys_are_not_the_accounts() {
        let s = device(27);
        let from = Address::from(s.address());
        let opening = PolicyOpening {
            ed25519: s.keys().ed25519,
            ml_dsa_87_digest: s.keys().ml_dsa_87_digest(),
            device_tag: 0,
            first_device: DeviceRecord::of(&s.device()),
            recovery_lock: policy_keys::recovery_lock(&[0x5E; 32]),
        };
        let first_by = |seed: &[u8; 96], account: Address| {
            let mut change = own(
                account,
                PolicyChange::ReplaceRoot {
                    root_digest: [4; 32],
                },
            );
            change.opening = Some(opening.clone());
            change.root_key =
                crate::crypto::pq::slh_dsa_public_key(SchemeId::SLH_DSA_SHAKE_256S, seed).unwrap();
            let hash = [0x7A; 32];
            let digest = policy_keys::root_tx_digest(DEVNET, account.as_bytes(), &hash);
            let mut witness = vec![Mode::Root.byte()];
            witness.extend(policy_keys::sign_root(seed, &digest).unwrap());
            Tx {
                tx_type: TransactionType::AuthPolicy(Box::new(change)),
                amount: 0,
                fee: 1,
                hash,
                opening: Vec::new(),
                witness,
            }
        };
        let mut reg = AuthPolicyRegistry::default();
        let stranger = first_by(&[8; 96], from);
        let unrelated = first_by(&ROOT_SEED, Address::from([0x33; 32]));
        for (tx, account) in [(&stranger, from), (&unrelated, Address::from([0x33; 32]))] {
            assert_eq!(
                reg.check_tx(&genesis(), &tx.auth(&account, 1)),
                Err(AuthPolicyError::OpeningMismatch)
            );
        }
        run(&mut reg, &genesis(), &first_by(&ROOT_SEED, from), &from, 1).unwrap();
        assert_eq!(reg.policy(&from).unwrap().root_digest, [4; 32]);
    }

    #[test]
    fn an_account_without_a_live_leg_is_reached_by_root_and_recovery_alone() {
        let (mut reg, mut s, from) = opened(26);
        let mut schemes = genesis();
        for id in [SchemeId::ML_DSA_87, SchemeId::ED25519, SchemeId::BUDL2_TEST] {
            for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
                schemes
                    .transition_scheme(id, to, TransitionSource::CanaryAlarm)
                    .unwrap();
            }
        }
        let t = full_tx(&mut s, false, TransactionType::Transfer, 3, 1);
        assert_eq!(
            run(&mut reg, &schemes, &t, &from, 11),
            Err(AuthPolicyError::Signature(PolicyError::NoLiveLeg))
        );
        // The root still re-keys the account.
        let mut change = own(
            from,
            PolicyChange::ReplaceRoot {
                root_digest: [5; 32],
            },
        );
        change.root_key = root_key();
        let hash = [0x79; 32];
        let digest = policy_keys::root_tx_digest(DEVNET, from.as_bytes(), &hash);
        let mut witness = vec![Mode::Root.byte()];
        witness.extend(policy_keys::sign_root(&ROOT_SEED, &digest).unwrap());
        let tx = Tx {
            tx_type: TransactionType::AuthPolicy(Box::new(change)),
            amount: 0,
            fee: 1,
            hash,
            opening: Vec::new(),
            witness,
        };
        run(&mut reg, &schemes, &tx, &from, 12).unwrap();
    }

    fn recovered(seed: u8) -> RecoveredPolicy {
        let s = device(seed);
        RecoveredPolicy {
            c_scheme: SchemeId::ED25519.0,
            classical: s.keys().ed25519,
            l_scheme: SchemeId::ML_DSA_87.0,
            lattice_digest: s.keys().ml_dsa_87_digest(),
            root_digest: [0xAB; 32],
            recovery_lock: policy_keys::recovery_lock(&[0x6F; 32]),
            device_tag: 3,
            device: DeviceRecord::of(&s.device()),
            max_fee: 10,
        }
    }

    fn reveal_tx(from: Address, secret: [u8; 32], new_policy: RecoveredPolicy, fee: u64) -> Tx {
        let change = own(from, PolicyChange::RecoveryReveal { secret, new_policy });
        let mut witness = vec![Mode::Recovery.byte()];
        witness.extend_from_slice(&secret);
        Tx {
            tx_type: TransactionType::AuthPolicy(Box::new(change)),
            amount: 0,
            fee,
            hash: [0x99; 32],
            opening: Vec::new(),
            witness,
        }
    }

    fn root_disabled() -> SchemeStatusRegistry {
        let mut schemes = genesis();
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            schemes
                .transition_scheme(
                    SchemeId::SLH_DSA_SHAKE_256S,
                    to,
                    TransitionSource::CanaryAlarm,
                )
                .unwrap();
        }
        schemes
    }

    #[test]
    fn recovery_only_when_root_disabled() {
        let (mut reg, _s, from) = opened(27);
        let secret = [0x5E; 32];
        let new_policy = recovered(28);
        let commitment = policy_keys::recovery_commitment(&secret, &new_policy.digest());
        let commit = own(from, PolicyChange::RecoveryCommit { commitment });
        let carrier = Address::from([0xCA; 32]);
        let authority = Authority::Policy {
            mode: Mode::Full,
            leaves: Vec::new(),
            session: None,
        };
        let ctx = |height| ChangeContext {
            chain_id: DEVNET,
            from: &carrier,
            authority: &authority,
            height,
            alarm_restrict: false,
            fee: 1,
        };
        // While the root scheme is live, recovery adds no surface.
        assert!(matches!(
            reg.apply(&genesis(), &ctx(20), &commit),
            Err(AuthPolicyError::Recovery(_))
        ));
        let schemes = root_disabled();
        reg.apply(&schemes, &ctx(20), &commit).unwrap();
        // Nobody displaces a standing commitment.
        assert!(reg.apply(&schemes, &ctx(21), &commit).is_err());
        let at = 20 + RECOVERY_MIN_AGE;
        // A wrong secret does not open the lock.
        let bad = reveal_tx(from, [0x5F; 32], new_policy.clone(), 1);
        assert!(run(&mut reg, &schemes, &bad, &from, at).is_err());
        // A reveal paying more than its committed fee is refused.
        let greedy = reveal_tx(from, secret, new_policy.clone(), 11);
        assert!(run(&mut reg, &schemes, &greedy, &from, at).is_err());
        let ok = reveal_tx(from, secret, new_policy.clone(), 1);
        run(&mut reg, &schemes, &ok, &from, at).unwrap();
        let policy = reg.policy(&from).unwrap();
        assert_eq!(policy.root_digest, [0xAB; 32]);
        assert_eq!(policy.recovery_lock, new_policy.recovery_lock);
        assert_eq!(policy.devices.len(), 1);
        // The lock opened once: the same secret does nothing more.
        assert!(run(&mut reg, &schemes, &ok, &from, at + 1).is_err());
    }

    #[test]
    fn recovery_reveal_needs_older_commit() {
        let (mut reg, _s, from) = opened(29);
        let secret = [0x5E; 32];
        let new_policy = recovered(30);
        let commitment = policy_keys::recovery_commitment(&secret, &new_policy.digest());
        let carrier = Address::from([0xCA; 32]);
        let authority = Authority::Policy {
            mode: Mode::Full,
            leaves: Vec::new(),
            session: None,
        };
        let schemes = root_disabled();
        let ok = reveal_tx(from, secret, new_policy, 1);
        // No commitment at all.
        assert!(run(&mut reg, &schemes, &ok, &from, 5_000).is_err());
        let ctx = ChangeContext {
            chain_id: DEVNET,
            from: &carrier,
            authority: &authority,
            height: 5_000,
            alarm_restrict: false,
            fee: 1,
        };
        reg.apply(
            &schemes,
            &ctx,
            &own(from, PolicyChange::RecoveryCommit { commitment }),
        )
        .unwrap();
        // Too young, then fine, then expired.
        assert!(run(
            &mut reg.clone(),
            &schemes,
            &ok,
            &from,
            5_000 + RECOVERY_MIN_AGE - 1
        )
        .is_err());
        assert!(run(
            &mut reg.clone(),
            &schemes,
            &ok,
            &from,
            5_000 + RECOVERY_COMMIT_TTL
        )
        .is_err());
        assert!(run(&mut reg, &schemes, &ok, &from, 5_000 + RECOVERY_MIN_AGE).is_ok());
    }

    #[test]
    fn replace_keys_accepts_any_active_scheme_of_family() {
        let (mut reg, _s, from) = opened(31);
        let carrier = Address::from([0xCA; 32]);
        let ctx = ChangeContext {
            chain_id: DEVNET,
            from: &carrier,
            authority: &Authority::Recovery,
            height: 2,
            alarm_restrict: false,
            fee: 1,
        };
        // FN-DSA is Reserved: refused until a decision activates it.
        let fn_dsa = signed(
            from,
            PolicyChange::ReplaceKeys {
                classical: None,
                lattice: Some((SchemeId::FN_DSA_1024.0, [8; 32])),
            },
            0,
        );
        assert_eq!(
            reg.apply(&genesis(), &ctx, &fn_dsa),
            Err(AuthPolicyError::SchemeNotAllowed(SchemeId::FN_DSA_1024))
        );
        // A scheme of another family never fits the slot.
        let wrong = signed(
            from,
            PolicyChange::ReplaceKeys {
                classical: None,
                lattice: Some((SchemeId::ED25519.0, [8; 32])),
            },
            0,
        );
        assert_eq!(
            reg.apply(&genesis(), &ctx, &wrong),
            Err(AuthPolicyError::SchemeNotAllowed(SchemeId::ED25519))
        );
        let mut schemes = genesis();
        schemes
            .transition_scheme(
                SchemeId::FN_DSA_1024,
                SchemeStatus::Active,
                TransitionSource::ProtocolDecision,
            )
            .unwrap();
        reg.apply(&schemes, &ctx, &fn_dsa).unwrap();
        let policy = reg.policy(&from).unwrap();
        assert_eq!(policy.l_scheme, SchemeId::FN_DSA_1024.0);
        assert_eq!(policy.lattice_digest, [8; 32]);
    }

    #[test]
    fn a_public_network_refuses_the_test_device_row() {
        let reg = AuthPolicyRegistry::default();
        let s = device(40);
        let from = Address::from(s.address());
        assert_eq!(
            reg.resolve(&from, &s.keys().encode(), TESTNET).map(|_| ()),
            Err(AuthPolicyError::TestRowOnPublicNetwork)
        );
        assert!(is_public_network(45260));
        assert!(!is_public_network(DEVNET));
    }

    #[test]
    fn pinning_needs_the_policy_lattice_key() {
        let (mut reg, mut s, from) = opened(32);
        let wrong = own(from, PolicyChange::PinLatticeKey { key: vec![0; 2592] });
        let tx = full_tx(
            &mut s,
            false,
            TransactionType::AuthPolicy(Box::new(wrong)),
            2,
            1,
        );
        assert_eq!(
            run(&mut reg, &genesis(), &tx, &from, 11),
            Err(AuthPolicyError::LatticeKeyMismatch)
        );
        let pin = own(
            from,
            PolicyChange::PinLatticeKey {
                key: s.keys().ml_dsa_87.clone(),
            },
        );
        let tx = full_tx(
            &mut s,
            false,
            TransactionType::AuthPolicy(Box::new(pin)),
            3,
            2,
        );
        run(&mut reg, &genesis(), &tx, &from, 11).unwrap();
        // A pinned policy takes a witness with no lattice key.
        s.set_pinned(true);
        let t = full_tx(&mut s, false, TransactionType::Transfer, 4, 3);
        run(&mut reg, &genesis(), &t, &from, 12).unwrap();
    }
}
