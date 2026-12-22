//! Account policies: the state behind every policy-signed transaction.
//!
//! An account's policy names its Ed25519 key, its ML-DSA-87 key, its
//! SLH-DSA-SHAKE-256s root key and the BUDL key of every device it uses
//! (`crate::crypto::auth_policy`). A transaction signed under the policy
//! (signature version 9) is accepted only when
//!
//! - its Ed25519 and ML-DSA-87 keys are the policy's,
//! - its device key is one the policy lists, and
//! - the leaf it spends is at or above that device's counter.
//!
//! The counter then moves past the leaf. Every device has its own counter, so
//! two devices never wait on each other and a leaf is never spent twice on
//! chain.
//!
//! The first transaction of an account opens its policy: the keys it reveals,
//! with the root key digest, must derive the sender address (Address V4), and
//! the signing device becomes the first device.
//!
//! # The door
//!
//! [`AuthPolicyTx`] changes a policy: add or remove a device, replace the
//! Ed25519 and ML-DSA-87 keys, or replace the root key. Only the root key
//! authorizes a change, over a digest that binds the chain, the account and
//! the policy version, so a change applies once. Any sender may carry it and
//! pay its fee: an account that lost every device recovers through its root
//! key alone. A change may also open the policy of an account that never
//! transacted, by naming the opening keys.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::crypto::auth_policy::{self as policy_keys, DeviceKey, DeviceRow, PolicyKeys};
use crate::crypto::scheme::SchemeStatusRegistry;

/// The most devices one policy lists.
const MAX_DEVICES: usize = 16;

/// The SLH-DSA-SHAKE-256s public key length.
const ROOT_KEY_LEN: usize = 64;

const ROOT_TAG: &[u8] = b"BDLM_AUTH_POLICY_ROOT_V1";
const CHANGE_TAG: &[u8] = b"BDLM_AUTH_POLICY_CHANGE_V1";

/// A device key as the state stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// The parameter row byte (`DeviceRow::byte`).
    pub row: u8,
    /// The BUDL-2 signer parameter.
    pub param: [u8; 16],
    /// The leaf tree root.
    pub root: [u8; 32],
}

impl DeviceRecord {
    /// The record of a device key.
    #[must_use]
    pub const fn of(key: &DeviceKey) -> Self {
        Self {
            row: key.row.byte(),
            param: key.param,
            root: key.root,
        }
    }

    /// The device key.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError::UnknownRow`] for a row byte no parameter row has.
    pub fn key(&self) -> Result<DeviceKey, AuthPolicyError> {
        let row = DeviceRow::from_byte(self.row).ok_or(AuthPolicyError::UnknownRow)?;
        Ok(DeviceKey {
            row,
            param: self.param,
            root: self.root,
        })
    }
}

/// This type is exposed for readers of the `devices` field(s) that carry it.
///
/// One device of a policy and its leaf counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceState {
    /// The device key.
    pub device: DeviceRecord,
    /// The lowest leaf this device may still spend.
    pub next_leaf: u32,
}

/// The policy of one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPolicy {
    /// The Ed25519 public key.
    pub ed25519: [u8; 32],
    /// The digest of the ML-DSA-87 public key.
    pub ml_dsa_87_digest: [u8; 32],
    /// The digest of the SLH-DSA-SHAKE-256s root key.
    pub root_digest: [u8; 32],
    /// The devices, by device key digest.
    #[serde(with = "crate::core::map_keys")]
    pub devices: BTreeMap<[u8; 32], DeviceState>,
    /// The number of changes applied: a root signature names it.
    pub version: u64,
}

/// This type is exposed for the tests in `src/tests/auth_policy_door.rs`.
///
/// The opening keys of a policy, for a change to an account that never
/// transacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOpening {
    /// The Ed25519 public key.
    pub ed25519: [u8; 32],
    /// The digest of the ML-DSA-87 public key.
    pub ml_dsa_87_digest: [u8; 32],
    /// The first device.
    pub first_device: DeviceRecord,
}

/// One change to a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyChange {
    /// List a new device.
    AddDevice(DeviceRecord),
    /// Drop a device, by key digest. The last device stays.
    RemoveDevice([u8; 32]),
    /// Replace the Ed25519 and ML-DSA-87 keys.
    ReplaceKeys {
        /// The new Ed25519 public key.
        ed25519: [u8; 32],
        /// The digest of the new ML-DSA-87 public key.
        ml_dsa_87_digest: [u8; 32],
    },
    /// Replace the root key.
    ReplaceRoot {
        /// The digest of the new root key.
        root_digest: [u8; 32],
    },
}

/// The policy door's payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPolicyTx {
    /// The account whose policy changes.
    pub account: Address,
    /// The opening keys, when the account has no policy yet.
    pub opening: Option<PolicyOpening>,
    /// The change.
    pub change: PolicyChange,
    /// The root public key.
    pub root_key: Vec<u8>,
    /// The root key's signature over [`AuthPolicyTx::change_digest`].
    pub root_signature: Vec<u8>,
}

impl AuthPolicyTx {
    /// The digest the root key signs: the chain, the account, the policy
    /// version the change applies to, the opening and the change.
    #[must_use]
    pub fn change_digest(&self, chain_id: u64, version: u64) -> [u8; 32] {
        let opening = bincode::serialize(&self.opening).unwrap_or_default();
        let change = bincode::serialize(&self.change).unwrap_or_default();
        hash_fields_bytes(&[
            CHANGE_TAG,
            &chain_id.to_le_bytes(),
            self.account.as_bytes(),
            &version.to_le_bytes(),
            &opening,
            &change,
        ])
    }
}

/// This type is exposed for callers of `apply`, `authorize`, `check`, which name it in their signatures.
///
/// Why a policy check or change was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPolicyError {
    /// The revealed keys do not derive the sender address.
    OpeningMismatch,
    /// The Ed25519 or ML-DSA-87 key is not the policy's.
    KeysMismatch,
    /// The root key digest is not the policy's.
    RootMismatch,
    /// The device is not listed.
    UnknownDevice,
    /// The leaf is below the device's counter.
    LeafSpent {
        /// The lowest leaf the device may spend.
        next_leaf: u32,
        /// The leaf the signature spends.
        leaf: u32,
    },
    /// The device row byte names no parameter row.
    UnknownRow,
    /// A public network refuses the test row.
    TestRowOnPublicNetwork,
    /// The account has no policy and the change names no opening.
    NoPolicy,
    /// The account has a policy and the change names an opening.
    AlreadyOpen,
    /// The root key or its signature is refused.
    RootSignature(String),
    /// The device is already listed.
    DuplicateDevice,
    /// The policy lists `MAX_DEVICES` devices.
    TooManyDevices,
    /// The last device cannot be removed.
    LastDevice,
    /// The policy version or a device counter is exhausted.
    Exhausted,
}

impl core::fmt::Display for AuthPolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OpeningMismatch => write!(f, "the policy keys do not derive the sender address"),
            Self::KeysMismatch => write!(f, "the Ed25519 or ML-DSA-87 key is not the policy's"),
            Self::RootMismatch => write!(f, "the root key is not the policy's"),
            Self::UnknownDevice => write!(f, "the device is not listed in the policy"),
            Self::LeafSpent { next_leaf, leaf } => {
                write!(
                    f,
                    "leaf {leaf} is spent: the device continues at {next_leaf}"
                )
            }
            Self::UnknownRow => write!(f, "unknown device row"),
            Self::TestRowOnPublicNetwork => {
                write!(f, "a public network refuses the test device row")
            }
            Self::NoPolicy => write!(f, "the account has no policy and the change opens none"),
            Self::AlreadyOpen => write!(f, "the account already has a policy"),
            Self::RootSignature(e) => write!(f, "root signature refused: {e}"),
            Self::DuplicateDevice => write!(f, "the device is already listed"),
            Self::TooManyDevices => write!(f, "the policy lists the most devices it may"),
            Self::LastDevice => write!(f, "the last device cannot be removed"),
            Self::Exhausted => write!(f, "the policy version or the device leaves are exhausted"),
        }
    }
}

impl std::error::Error for AuthPolicyError {}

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

fn check_row(row: DeviceRow, public: bool) -> Result<(), AuthPolicyError> {
    if public && row == DeviceRow::TestFast {
        return Err(AuthPolicyError::TestRowOnPublicNetwork);
    }
    Ok(())
}

/// Every account policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPolicyRegistry {
    policies: BTreeMap<Address, AccountPolicy>,
}

impl AuthPolicyRegistry {
    /// The policy of `account`.
    #[must_use]
    pub fn policy(&self, account: &Address) -> Option<&AccountPolicy> {
        self.policies.get(account)
    }

    /// Check a policy signature's keys and leaf against the state without
    /// changing it.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError`] when the keys do not belong to `from`, the device
    /// is not listed or the leaf is spent.
    pub fn check(
        &self,
        from: &Address,
        keys: &PolicyKeys,
        leaf: u32,
        chain_id: u64,
    ) -> Result<(), AuthPolicyError> {
        match self.device_of(from, keys, chain_id)? {
            Some(device) if leaf < device.next_leaf => Err(AuthPolicyError::LeafSpent {
                next_leaf: device.next_leaf,
                leaf,
            }),
            _ => Ok(()),
        }
    }

    /// Check that `keys` are keys of `from`'s policy, for a statement the
    /// owner signs off the transaction path. A statement does not move the
    /// device counter, so its leaf is not ordered against the account's
    /// transactions; the wallet's own counter is what keeps a leaf from being
    /// signed twice.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError`] when the keys do not belong to `from` or the device
    /// is not listed.
    pub fn check_keys(
        &self,
        from: &Address,
        keys: &PolicyKeys,
        chain_id: u64,
    ) -> Result<(), AuthPolicyError> {
        self.device_of(from, keys, chain_id).map(|_| ())
    }

    /// The listed device that `keys` name, `None` for an account whose policy
    /// these keys open.
    fn device_of(
        &self,
        from: &Address,
        keys: &PolicyKeys,
        chain_id: u64,
    ) -> Result<Option<&DeviceState>, AuthPolicyError> {
        check_row(keys.device.row, is_public_network(chain_id))?;
        let Some(policy) = self.policies.get(from) else {
            if Address::from(keys.opening_address()) != *from {
                return Err(AuthPolicyError::OpeningMismatch);
            }
            return Ok(None);
        };
        if keys.ed25519 != policy.ed25519 || keys.ml_dsa_87_digest() != policy.ml_dsa_87_digest {
            return Err(AuthPolicyError::KeysMismatch);
        }
        if keys.root_digest != policy.root_digest {
            return Err(AuthPolicyError::RootMismatch);
        }
        policy
            .devices
            .get(&keys.device.digest())
            .map(Some)
            .ok_or(AuthPolicyError::UnknownDevice)
    }

    /// Check a policy signature and spend its leaf: open the policy on the
    /// account's first transaction, and move the device's counter past the
    /// leaf.
    ///
    /// # Errors
    ///
    /// See [`AuthPolicyRegistry::check`]; [`AuthPolicyError::Exhausted`] for
    /// a leaf at `u32::MAX`.
    pub fn authorize(
        &mut self,
        from: &Address,
        keys: &PolicyKeys,
        leaf: u32,
        chain_id: u64,
    ) -> Result<(), AuthPolicyError> {
        self.check(from, keys, leaf, chain_id)?;
        let next_leaf = leaf.checked_add(1).ok_or(AuthPolicyError::Exhausted)?;
        let digest = keys.device.digest();
        let policy = self.policies.entry(*from).or_insert_with(|| AccountPolicy {
            ed25519: keys.ed25519,
            ml_dsa_87_digest: keys.ml_dsa_87_digest(),
            root_digest: keys.root_digest,
            devices: BTreeMap::new(),
            version: 0,
        });
        policy.devices.insert(
            digest,
            DeviceState {
                device: DeviceRecord::of(&keys.device),
                next_leaf,
            },
        );
        Ok(())
    }

    /// Apply one root-signed policy change.
    ///
    /// # Errors
    ///
    /// [`AuthPolicyError`] when the root key is not the policy's, its
    /// signature does not verify, or the change does not fit the policy.
    pub fn apply(
        &mut self,
        registry: &SchemeStatusRegistry,
        chain_id: u64,
        tx: &AuthPolicyTx,
    ) -> Result<(), AuthPolicyError> {
        let public = is_public_network(chain_id);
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
                policy.clone()
            }
            (None, Some(opening)) => {
                let first = opening.first_device.key()?;
                check_row(first.row, public)?;
                let address = policy_keys::address_v4(&policy_keys::policy_commitment(
                    &opening.ed25519,
                    &opening.ml_dsa_87_digest,
                    &root_digest,
                    &first.digest(),
                ));
                if Address::from(address) != tx.account {
                    return Err(AuthPolicyError::OpeningMismatch);
                }
                let mut devices = BTreeMap::new();
                devices.insert(
                    first.digest(),
                    DeviceState {
                        device: opening.first_device,
                        next_leaf: 0,
                    },
                );
                AccountPolicy {
                    ed25519: opening.ed25519,
                    ml_dsa_87_digest: opening.ml_dsa_87_digest,
                    root_digest,
                    devices,
                    version: 0,
                }
            }
        };
        let digest = tx.change_digest(chain_id, policy.version);
        policy_keys::verify_root_in(registry, &tx.root_key, &digest, &tx.root_signature)
            .map_err(|e| AuthPolicyError::RootSignature(e.to_string()))?;
        match &tx.change {
            PolicyChange::AddDevice(record) => {
                let key = record.key()?;
                check_row(key.row, public)?;
                if policy.devices.contains_key(&key.digest()) {
                    return Err(AuthPolicyError::DuplicateDevice);
                }
                if policy.devices.len() >= MAX_DEVICES {
                    return Err(AuthPolicyError::TooManyDevices);
                }
                policy.devices.insert(
                    key.digest(),
                    DeviceState {
                        device: *record,
                        next_leaf: 0,
                    },
                );
            }
            PolicyChange::RemoveDevice(digest) => {
                if !policy.devices.contains_key(digest) {
                    return Err(AuthPolicyError::UnknownDevice);
                }
                if policy.devices.len() == 1 {
                    return Err(AuthPolicyError::LastDevice);
                }
                policy.devices.remove(digest);
            }
            PolicyChange::ReplaceKeys {
                ed25519,
                ml_dsa_87_digest,
            } => {
                policy.ed25519 = *ed25519;
                policy.ml_dsa_87_digest = *ml_dsa_87_digest;
            }
            PolicyChange::ReplaceRoot { root_digest } => {
                policy.root_digest = *root_digest;
            }
        }
        policy.version = policy
            .version
            .checked_add(1)
            .ok_or(AuthPolicyError::Exhausted)?;
        self.policies.insert(tx.account, policy);
        Ok(())
    }

    /// The `auth_policy_v1` leaf of the Module Root Tree.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let body = bincode::serialize(&self.policies).unwrap_or_default();
        hash_fields_bytes(&[ROOT_TAG, &body])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::auth_policy::{PolicySigner, ED25519_SEED_LEN};
    use crate::crypto::scheme::SchemeId;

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
    }

    fn signed(
        account: Address,
        opening: Option<PolicyOpening>,
        change: PolicyChange,
        version: u64,
    ) -> AuthPolicyTx {
        let mut tx = AuthPolicyTx {
            account,
            opening,
            change,
            root_key: root_key(),
            root_signature: Vec::new(),
        };
        tx.root_signature =
            policy_keys::sign_root(&ROOT_SEED, &tx.change_digest(DEVNET, version)).unwrap();
        tx
    }

    #[test]
    fn the_first_signature_opens_the_policy_and_each_device_keeps_its_own_counter() {
        let mut reg = AuthPolicyRegistry::default();
        let first = device(10);
        let second = device(11);
        let from = Address::from(first.keys().opening_address());

        assert_eq!(
            reg.check(&from, second.keys(), 0, DEVNET),
            Err(AuthPolicyError::OpeningMismatch)
        );
        reg.authorize(&from, first.keys(), 0, DEVNET).unwrap();
        assert_eq!(
            reg.check(&from, first.keys(), 0, DEVNET),
            Err(AuthPolicyError::LeafSpent {
                next_leaf: 1,
                leaf: 0
            })
        );
        assert_eq!(
            reg.check(&from, second.keys(), 0, DEVNET),
            Err(AuthPolicyError::UnknownDevice)
        );

        let add = signed(
            from,
            None,
            PolicyChange::AddDevice(DeviceRecord::of(&second.keys().device)),
            0,
        );
        reg.apply(&SchemeStatusRegistry::genesis(), DEVNET, &add)
            .unwrap();
        // The second device starts at leaf 0 while the first is at 1.
        reg.authorize(&from, second.keys(), 0, DEVNET).unwrap();
        reg.authorize(&from, first.keys(), 5, DEVNET).unwrap();
        assert_eq!(
            reg.check(&from, first.keys(), 4, DEVNET),
            Err(AuthPolicyError::LeafSpent {
                next_leaf: 6,
                leaf: 4
            })
        );
        assert!(reg.check(&from, second.keys(), 1, DEVNET).is_ok());

        // A change signed for version 0 does not apply twice.
        assert!(reg
            .apply(&SchemeStatusRegistry::genesis(), DEVNET, &add)
            .is_err());
        assert_ne!(reg.root(), AuthPolicyRegistry::default().root());
    }

    #[test]
    fn the_root_recovers_an_account_that_lost_its_device() {
        let mut reg = AuthPolicyRegistry::default();
        let lost = device(20);
        let fresh = device(21);
        let from = Address::from(lost.keys().opening_address());
        let opening = PolicyOpening {
            ed25519: lost.keys().ed25519,
            ml_dsa_87_digest: lost.keys().ml_dsa_87_digest(),
            first_device: DeviceRecord::of(&lost.keys().device),
        };
        // The account never transacted: the change opens its policy.
        let add = signed(
            from,
            Some(opening.clone()),
            PolicyChange::AddDevice(DeviceRecord::of(&fresh.keys().device)),
            0,
        );
        reg.apply(&SchemeStatusRegistry::genesis(), DEVNET, &add)
            .unwrap();
        let remove = signed(
            from,
            None,
            PolicyChange::RemoveDevice(lost.keys().device.digest()),
            1,
        );
        reg.apply(&SchemeStatusRegistry::genesis(), DEVNET, &remove)
            .unwrap();
        assert_eq!(
            reg.check(&from, lost.keys(), 0, DEVNET),
            Err(AuthPolicyError::UnknownDevice)
        );
        assert!(reg.check(&from, fresh.keys(), 0, DEVNET).is_ok());
        let last = signed(
            from,
            None,
            PolicyChange::RemoveDevice(fresh.keys().device.digest()),
            2,
        );
        assert_eq!(
            reg.apply(&SchemeStatusRegistry::genesis(), DEVNET, &last),
            Err(AuthPolicyError::LastDevice)
        );
        // An opening for an account that already has a policy is refused.
        let again = signed(
            from,
            Some(opening),
            PolicyChange::ReplaceRoot {
                root_digest: [0; 32],
            },
            2,
        );
        assert_eq!(
            reg.apply(&SchemeStatusRegistry::genesis(), DEVNET, &again),
            Err(AuthPolicyError::AlreadyOpen)
        );
    }

    #[test]
    fn a_change_needs_the_root_key_of_the_policy() {
        let mut reg = AuthPolicyRegistry::default();
        let first = device(30);
        let from = Address::from(first.keys().opening_address());
        reg.authorize(&from, first.keys(), 0, DEVNET).unwrap();
        let mut forged = signed(
            from,
            None,
            PolicyChange::ReplaceKeys {
                ed25519: [3; 32],
                ml_dsa_87_digest: [4; 32],
            },
            0,
        );
        forged.root_signature[10] ^= 1;
        assert!(matches!(
            reg.apply(&SchemeStatusRegistry::genesis(), DEVNET, &forged),
            Err(AuthPolicyError::RootSignature(_))
        ));
        let mut other_root = forged.clone();
        other_root.root_key = vec![9; ROOT_KEY_LEN];
        assert_eq!(
            reg.apply(&SchemeStatusRegistry::genesis(), DEVNET, &other_root),
            Err(AuthPolicyError::RootMismatch)
        );
    }

    #[test]
    fn a_public_network_refuses_the_test_device_row() {
        let reg = AuthPolicyRegistry::default();
        let first = device(40);
        let from = Address::from(first.keys().opening_address());
        assert_eq!(
            reg.check(&from, first.keys(), 0, TESTNET),
            Err(AuthPolicyError::TestRowOnPublicNetwork)
        );
        assert!(is_public_network(45260));
        assert!(!is_public_network(DEVNET));
    }
}
