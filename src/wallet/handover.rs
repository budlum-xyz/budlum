//! The wallet of a program that signs for months.
//!
//! A device's hash key signs 1024 transactions. A person adds the next device
//! by hand (`bud wallet device add`); the faucet, a domain producer or the
//! custody worker of a node would stop: a producer that carries a block every
//! 15 seconds spends its device within five hours.
//!
//! A [`ServiceKey`] hands over by itself. While it still has
//! `HANDOVER_LEAVES` leaves it
//!
//! 1. draws the number of its next device and a fresh device nonce and
//!    writes both into the key file,
//! 2. has the account's root key list that device,
//! 3. moves the key file to it once the chain lists it, and
//! 4. has the root key drop the old device.
//!
//! Each step starts from what the key file and the chain say, so a program
//! that stopped in between goes on with the step it was at. The caller sends
//! the policy changes like any other transaction of the account.
//!
//! The device number is drawn at random from numbers no person types, and the
//! new device's hash key is salted with a nonce made here: no other key file
//! of the account can hold the same key and spend its leaves a second time.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{
    generate_device_nonce, open_key_file_with_entropy, policy_account_from_entropy, KeyFile,
    SigningKey,
};
use crate::account_abstraction::auth_policy::{
    AccountPolicy, AuthPolicyTx, DeviceRecord, PolicyChange,
};
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType};
use crate::crypto::auth_policy::{sign_root, DeviceKey};

/// The leaves a device has left when its handover starts. The change that
/// lists the next device costs one; the others sign the program's own
/// transactions until it lands.
const HANDOVER_LEAVES: u32 = 64;
/// How long a change may take to land before it is made again.
const CHANGE_LANDS_WITHIN: Duration = Duration::from_secs(120);
/// Leaves skipped above the chain's counter when a key file is behind it:
/// signatures made since that never reached the chain.
const UNSEEN_LEAVES: u32 = 32;
/// The lowest device number a handover draws.
const FIRST_DRAWN_DEVICE: u32 = 1 << 16;

/// A device the chain lists: the digest of its hash key and the lowest leaf
/// it may still spend.
///
/// exposed for: the argument of the handover check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedDevice {
    digest: [u8; 32],
    next_leaf: u32,
}

/// The devices the chain lists for an account by tag, and the version of the
/// policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListedDevices {
    version: u64,
    devices: BTreeMap<u32, ListedDevice>,
}

impl ListedDevices {
    /// The devices of a policy as the chain state holds it. An account that
    /// never sent a transaction has none.
    #[must_use]
    pub fn of(policy: Option<&AccountPolicy>) -> Self {
        policy.map_or_else(Self::default, |policy| Self {
            version: policy.version,
            devices: policy
                .devices
                .iter()
                .map(|state| {
                    (
                        state.tag,
                        ListedDevice {
                            digest: state.device.key().map_or([0; 32], |key| key.digest()),
                            next_leaf: state.next_leaf,
                        },
                    )
                })
                .collect(),
        })
    }

    /// Read the answer of `bud_getAuthPolicy`.
    ///
    /// # Errors
    ///
    /// An answer without a version, or a device entry that does not read.
    pub fn from_json(answer: &serde_json::Value) -> Result<Self, String> {
        if answer.is_null() {
            return Ok(Self::default());
        }
        let number = |value: &serde_json::Value, field: &str| {
            value
                .get(field)
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| format!("the account policy has no {field}"))
        };
        let mut devices = BTreeMap::new();
        for entry in answer
            .get("devices")
            .and_then(serde_json::Value::as_array)
            .ok_or("the account policy has no devices")?
        {
            let digest = entry
                .get("digest")
                .and_then(serde_json::Value::as_str)
                .and_then(|text| hex::decode(text).ok())
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or("the account policy names a device without a digest")?;
            let tag = u32::try_from(number(entry, "tag")?)
                .map_err(|_| "a device's tag is out of range")?;
            let next_leaf = u32::try_from(number(entry, "next_leaf")?)
                .map_err(|_| "a device's leaf counter is out of range")?;
            devices.insert(tag, ListedDevice { digest, next_leaf });
        }
        Ok(Self {
            version: number(answer, "version")?,
            devices,
        })
    }
}

impl SigningKey {
    /// Bring the key file up to the leaves the chain has seen from its device,
    /// and move it to the next tree of its seed chain once the chain carried
    /// its handover.
    ///
    /// A key file restored from the 24 words or from a backup counts from an
    /// earlier leaf. Signing on from there would use one-time keys a second
    /// time, for transactions the chain refuses.
    ///
    /// # Errors
    ///
    /// A device the account's policy does not list (any more), or a key file
    /// that cannot be read or written.
    pub fn catch_up(&self, listed: &ListedDevices) -> Result<(), String> {
        let Self::Policy(key) = self;
        // Without a policy nothing opened the account yet.
        if listed.devices.is_empty() {
            return Ok(());
        }
        key.state()?.opened = true;
        let current = key.device();
        let seen = match listed.devices.get(&key.device_index) {
            Some(listed) if listed.digest == current.digest() => listed.next_leaf,
            Some(listed) if Some(listed.digest) == key.successor_digest()? => {
                // The handover landed. Past the first tree the address is named
                // by the opening device's digest: in the first tree of the
                // device that opened the account, that is this tree.
                key.advance_era(current.digest())?;
                return self.catch_up_leaves(listed.next_leaf);
            }
            Some(_) => {
                return Err(format!(
                    "the chain lists device {} of this account with another hash key: the key \
                     file is not that device's (a restore makes a new device). List this one \
                     under a free number with `bud wallet device add`",
                    key.device_index
                ))
            }
            None => {
                return Err(format!(
                    "the chain does not list device {} of this account: the key file is an old \
                     copy, or the device was dropped. List a device with `bud wallet device add`",
                    key.device_index
                ))
            }
        };
        self.catch_up_leaves(seen)
    }

    /// Move the leaf counter above `seen`, the chain's counter of this
    /// device's current tree.
    fn catch_up_leaves(&self, seen: u32) -> Result<(), String> {
        let Self::Policy(key) = self;
        let mut state = key.state()?;
        let Some(path) = &key.key_file else {
            state.next_leaf = state.next_leaf.max(seen);
            return Ok(());
        };
        let _lock = super::KeyFileLock::acquire(path)?;
        let mut file = KeyFile::read(path)?;
        if file.device != key.device_index
            || file.era_start != state.era_start
            || seen <= file.next_leaf
        {
            return Ok(());
        }
        file.next_leaf = seen.saturating_add(UNSEEN_LEAVES);
        file.write_replacing(path)?;
        state.next_leaf = file.next_leaf;
        Ok(())
    }
}

impl SigningKey {
    /// The device handover this key asks for next, as
    /// [`super::PolicyKey::handover_change`] gives it.
    ///
    /// # Errors
    ///
    /// As [`super::PolicyKey::handover_change`].
    pub fn handover_change(&self) -> Result<Option<TransactionType>, String> {
        let Self::Policy(key) = self;
        key.handover_change()
    }
}

/// A wallet key that lists its next device before its hash key is spent.
pub struct ServiceKey {
    key: SigningKey,
    entropy: zeroize::Zeroizing<[u8; 32]>,
    path: PathBuf,
    /// When the last change was handed to the caller.
    asked: Option<Instant>,
    /// The hash key of the device the handover waits for: deriving one takes
    /// about a second.
    other: Option<(u32, [u8; 32], DeviceKey)>,
}

impl ServiceKey {
    /// Open the key file at `path` as [`super::open_key_file`] does.
    ///
    /// # Errors
    ///
    /// As [`super::open_key_file`].
    pub fn open(path: &Path, password_file: Option<&Path>) -> Result<Self, String> {
        let (key, entropy) = open_key_file_with_entropy(path, password_file)?;
        Ok(Self {
            key,
            entropy,
            path: path.to_path_buf(),
            asked: None,
            other: None,
        })
    }

    /// The account the key signs for. A handover does not change it.
    #[must_use]
    pub fn address(&self) -> Address {
        self.key.address()
    }

    /// Sign `tx` as [`SigningKey::sign`] does.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::sign`].
    pub fn sign(&self, tx: &mut Transaction) -> Result<(), String> {
        self.key.sign(tx)
    }

    /// Bring the key file up to the chain, as [`SigningKey::catch_up`] does. A
    /// program calls it once, before its first signature.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::catch_up`].
    pub fn catch_up(&self, listed: &ListedDevices) -> Result<(), String> {
        self.key.catch_up(listed)
    }

    fn device(&self) -> (u32, DeviceKey) {
        let SigningKey::Policy(key) = &self.key;
        (key.device_index, key.device())
    }

    /// The key file, which has to name the device this key signs as.
    fn file(&self) -> Result<KeyFile, String> {
        let file = KeyFile::read(&self.path)?;
        self.own(&file)?;
        Ok(file)
    }

    fn own(&self, file: &KeyFile) -> Result<(), String> {
        if Address::from_hex(&file.address).ok() == Some(self.address())
            && file.device == self.device().0
        {
            return Ok(());
        }
        Err(format!(
            "{} now names account {} device {}, not the ones this key signs as",
            self.path.display(),
            file.address,
            file.device
        ))
    }

    /// The signatures the current device has left. The last leaf belongs to
    /// the device handover and signs no ordinary transaction.
    fn signatures_left(&self) -> Result<u32, String> {
        let spent = self.file()?.next_leaf;
        Ok(self.device().1.row.handover_leaf().saturating_sub(spent))
    }

    /// Whether [`ServiceKey::handover`] has something to do. Reads the key
    /// file only; a program asks before each transaction it signs and fetches
    /// the account's policy when the answer is yes.
    ///
    /// # Errors
    ///
    /// An unreadable key file or one of another device.
    pub fn handover_due(&self) -> Result<bool, String> {
        let file = self.file()?;
        Ok(file.successor.is_some()
            || file.predecessor.is_some()
            || self.signatures_left()? <= HANDOVER_LEAVES)
    }

    /// Take the handover one step further. `listed` is the account's policy
    /// on the chain. The answer is a policy change to send as the account's
    /// next transaction, or `None` when there is nothing to send now.
    ///
    /// # Errors
    ///
    /// A key file that cannot be read or written, a key that does not derive,
    /// or a key file older than the chain's view of it.
    pub fn handover(
        &mut self,
        listed: &ListedDevices,
        chain_id: u64,
    ) -> Result<Option<TransactionType>, String> {
        let mut file = self.file()?;
        if file.successor.is_none()
            && file.predecessor.is_none()
            && self.signatures_left()? <= HANDOVER_LEAVES
        {
            use rand::RngExt as _;
            let drawn = rand::rng().random_range(FIRST_DRAWN_DEVICE..=u32::MAX);
            let nonce = hex::encode(generate_device_nonce());
            file = self.write(|file| {
                file.successor = Some(drawn);
                file.successor_nonce = Some(nonce);
            })?;
        }
        if let Some(successor) = file.successor {
            let nonce = successor_nonce(&file)?;
            let next = self.derive(successor, &nonce)?;
            match listed.devices.get(&successor) {
                None => {
                    return self.change(
                        PolicyChange::AddDevice {
                            tag: successor,
                            device: DeviceRecord::of(&next),
                        },
                        listed.version,
                        chain_id,
                    )
                }
                Some(device) if device.digest != next.digest() => {
                    return Err(format!(
                        "the chain lists device {successor} with another hash key; {} is left \
                         as it is. List a fresh device with `bud wallet device add`",
                        self.path.display()
                    ))
                }
                Some(ListedDevice { next_leaf: 0, .. }) => file = self.move_to(successor, nonce)?,
                Some(_) => {
                    return Err(format!(
                        "the chain has seen signatures of device {successor}, which {} has not \
                         moved to yet: the file is an old copy. Use the newest one, or list a \
                         fresh device with `bud wallet device add`",
                        self.path.display()
                    ))
                }
            }
        }
        if let Some(predecessor) = file.predecessor {
            if listed.devices.contains_key(&predecessor) {
                return self.change(
                    PolicyChange::RemoveDevice { tag: predecessor },
                    listed.version,
                    chain_id,
                );
            }
            self.write(|file| file.predecessor = None)?;
            self.other = None;
        }
        self.asked = None;
        Ok(None)
    }

    /// The hash key of device `number` under device nonce `nonce`.
    fn derive(&mut self, number: u32, nonce: &[u8; 32]) -> Result<DeviceKey, String> {
        if let Some((known, known_nonce, key)) = self.other {
            if known == number && known_nonce == *nonce {
                return Ok(key);
            }
        }
        let account = policy_account_from_entropy(&self.entropy, number, nonce, 0)
            .map_err(|e| e.to_string())?;
        let key = account.signer.device();
        self.other = Some((number, *nonce, key));
        Ok(key)
    }

    /// `change`, signed by the root key, unless the last one may still land.
    fn change(
        &mut self,
        change: PolicyChange,
        version: u64,
        chain_id: u64,
    ) -> Result<Option<TransactionType>, String> {
        if self
            .asked
            .is_some_and(|asked| asked.elapsed() < CHANGE_LANDS_WITHIN)
        {
            return Ok(None);
        }
        let account = self
            .file()?
            .policy_account(&self.entropy, 0)
            .map_err(|e| e.to_string())?;
        let mut tx = AuthPolicyTx {
            account: self.address(),
            opening: None,
            change,
            root_key: account.root_public_key.clone(),
            root_signature: Vec::new(),
        };
        tx.root_signature = sign_root(
            account.root_seed.as_slice(),
            &tx.change_digest(chain_id, version)
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("root signature: {e}"))?;
        self.asked = Some(Instant::now());
        Ok(Some(TransactionType::AuthPolicy(Box::new(tx))))
    }

    /// Rewrite the key file under its sign-once lock.
    fn write(&self, edit: impl FnOnce(&mut KeyFile)) -> Result<KeyFile, String> {
        let _lock = super::KeyFileLock::acquire(&self.path)?;
        let mut file = self.file()?;
        edit(&mut file);
        file.write_replacing(&self.path)?;
        Ok(file)
    }

    /// Sign as device `successor` (salted with `nonce`) from its first leaf
    /// on. The file then names the account through the device that opened
    /// it.
    fn move_to(&mut self, successor: u32, nonce: [u8; 32]) -> Result<KeyFile, String> {
        let old = self.device().0;
        let opening = self
            .file()?
            .policy_account(&self.entropy, 0)
            .map_err(|e| e.to_string())?
            .first_device;
        let file = self.write(|file| {
            file.device = successor;
            file.device_nonce = hex::encode(nonce);
            file.opening_device = Some(hex::encode(opening));
            file.next_leaf = 0;
            file.successor = None;
            file.successor_nonce = None;
            file.predecessor = Some(old);
        })?;
        self.key = SigningKey::from_key_file(&file, &self.entropy, &self.path)?;
        self.asked = None;
        Ok(file)
    }
}

/// The device nonce a key file noted for its successor.
fn successor_nonce(file: &KeyFile) -> Result<[u8; 32], String> {
    file.successor_nonce
        .as_deref()
        .and_then(|text| hex::decode(text).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| String::from("the key file names a successor without its device nonce"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_abstraction::auth_policy::{AuthPolicyRegistry, ChangeContext};
    use crate::crypto::scheme::SchemeStatusRegistry;

    const CHAIN: u64 = 45_261;

    /// The policy state of a chain, and the account's next nonce.
    struct Hub(AuthPolicyRegistry, u64);

    impl Hub {
        fn new() -> Self {
            Self(AuthPolicyRegistry::default(), 0)
        }

        /// A transaction of the account, signed with the next nonce.
        fn signed(&mut self, key: &ServiceKey, tx_type: TransactionType) -> Transaction {
            let mut tx = Transaction::new_with_chain_id(
                key.address(),
                Address::zero(),
                0,
                1,
                self.1,
                Vec::new(),
                CHAIN,
                tx_type,
            );
            key.sign(&mut tx).expect("signs");
            tx
        }

        /// Admit `tx` as a block does: the signature opens the policy and
        /// spends its leaf, then a policy change applies.
        fn carry(&mut self, tx: &Transaction) {
            let registry = SchemeStatusRegistry::genesis();
            let authorized = tx
                .authorize_policy(&mut self.0, &registry, 1, false)
                .expect("authorized");
            if let TransactionType::AuthPolicy(change) = &tx.tx_type {
                let ctx = ChangeContext {
                    chain_id: CHAIN,
                    from: &tx.from,
                    authority: &authorized.authority,
                    height: 1,
                    alarm_restrict: false,
                    fee: tx.fee,
                };
                self.0.apply(&registry, &ctx, change).expect("applies");
            }
            self.1 += 1;
        }

        fn send(&mut self, key: &ServiceKey, tx_type: TransactionType) -> Transaction {
            let tx = self.signed(key, tx_type);
            self.carry(&tx);
            tx
        }

        fn listed(&self, account: &Address) -> ListedDevices {
            ListedDevices::of(self.0.policy(account))
        }
    }

    /// The leaf a policy signature spends: the BUDL signature ends the
    /// witness and names its leaf first, little endian.
    fn leaf_of(tx: &Transaction) -> u32 {
        let witness = tx.signature.as_deref().expect("signed");
        let budl = &witness[witness.len() - super::super::WALLET_DEVICE_ROW.signature_len()..];
        u32::from_le_bytes(budl[..4].try_into().expect("four bytes"))
    }

    fn key_file(dir: &Path, next_leaf: u32) -> (PathBuf, PathBuf) {
        let path = dir.join("service.key");
        let mut file = KeyFile::seal(&[0x21; 32], "password1234", 2).expect("seals");
        file.next_leaf = next_leaf;
        file.replace(&path).expect("writes");
        let password = dir.join("password");
        crate::crypto::key_file::write_atomic_owner_only(&password, b"password1234\n")
            .expect("writes");
        (path, password)
    }

    /// The whole handover, with the program restarted between any two steps.
    #[test]
    fn a_service_signs_on_after_its_device_is_spent() {
        let dir = tempfile::tempdir().expect("temp dir");
        let last = super::super::WALLET_DEVICE_ROW.handover_leaf();
        let (path, password) = key_file(dir.path(), last - HANDOVER_LEAVES - 1);
        let open = || ServiceKey::open(&path, Some(&password)).expect("opens");
        let mut hub = Hub::new();

        let mut key = open();
        assert_eq!(key.signatures_left(), Ok(HANDOVER_LEAVES + 1));
        assert_eq!(key.handover_due(), Ok(false));
        hub.send(&key, TransactionType::Transfer);
        assert_eq!(key.handover_due(), Ok(true));

        let listed = hub.listed(&key.address());
        let add = key.handover(&listed, CHAIN).expect("steps").expect("sends");
        assert!(matches!(
            &add,
            TransactionType::AuthPolicy(tx) if matches!(tx.change, PolicyChange::AddDevice { .. })
        ));
        assert!(
            key.handover(&listed, CHAIN).expect("steps").is_none(),
            "one change at a time"
        );
        // Until it lands the old device signs on.
        hub.send(&key, TransactionType::Transfer);

        // The next device survives a restart: the change that was sent and
        // the one made again list the same device.
        let mut key = open();
        let again = key.handover(&listed, CHAIN).expect("steps").expect("sends");
        assert_eq!(add, again);
        hub.send(&key, again);

        let mut key = open();
        let old = key.device();
        let drop = key
            .handover(&hub.listed(&key.address()), CHAIN)
            .expect("steps")
            .expect("sends");
        assert_ne!(key.device().0, old.0);
        assert!(key.device().0 >= FIRST_DRAWN_DEVICE);
        assert!(matches!(
            &drop,
            TransactionType::AuthPolicy(tx)
                if tx.change == PolicyChange::RemoveDevice { tag: old.0 }
        ));
        let address = key.address();
        let carried = hub.send(&key, drop);
        assert_eq!(
            leaf_of(&carried),
            0,
            "the new device starts at its first leaf"
        );

        let mut key = open();
        assert_eq!(key.address(), address, "a handover keeps the account");
        assert_ne!(key.device().0, old.0, "the key file moved with it");
        assert_eq!(
            key.handover_due(),
            Ok(true),
            "the old device is still noted"
        );
        let listed = hub.listed(&key.address());
        assert_eq!(listed.devices.len(), 1);
        assert_eq!(key.handover(&listed, CHAIN), Ok(None));
        assert_eq!(key.handover_due(), Ok(false));
        assert_eq!(key.signatures_left(), Ok(last - 1));
        hub.send(&key, TransactionType::Transfer);
    }

    /// Another sender's transaction may open an account's policy (a sponsored
    /// envelope, a root change) and leaves its nonce at zero. The wallet sent
    /// the opening keys with nonce zero all the same, and the chain refused
    /// every transaction of the account as already open.
    #[test]
    fn an_account_opened_by_another_sender_still_sends_its_first_transaction() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, password) = key_file(dir.path(), 0);
        let mut hub = Hub::new();
        let key = ServiceKey::open(&path, Some(&password)).expect("opens");
        hub.send(&key, TransactionType::Transfer);
        hub.1 = 0;
        let key = ServiceKey::open(&path, Some(&password)).expect("opens");
        key.catch_up(&hub.listed(&key.address())).expect("listed");
        let tx = hub.send(&key, TransactionType::Transfer);
        assert_eq!(tx.nonce, 0);
        assert!(tx.signer_public_key.is_empty());
    }

    /// A backup of the key file brings back the keys, not the leaves spent
    /// since it was made.
    #[test]
    fn a_wallet_restored_from_a_backup_signs_above_the_spent_leaves() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, password) = key_file(dir.path(), 0);
        let backup = dir.path().join("backup.key");
        std::fs::copy(&path, &backup).expect("copies");
        let mut hub = Hub::new();
        let key = ServiceKey::open(&path, Some(&password)).expect("opens");
        key.catch_up(&hub.listed(&key.address()))
            .expect("a new account");
        for _ in 0..3 {
            hub.send(&key, TransactionType::Transfer);
        }
        let listed = hub.listed(&key.address());

        let key = ServiceKey::open(&backup, Some(&password)).expect("opens");
        key.catch_up(&listed).expect("catches up");
        let tx = hub.signed(&key, TransactionType::Transfer);
        assert_eq!(
            leaf_of(&tx),
            3 + UNSEEN_LEAVES,
            "above everything the chain or another copy may have used"
        );
        hub.carry(&tx);
        // Being level or ahead moves nothing.
        key.catch_up(&hub.listed(&key.address())).expect("level");
        let last = super::super::WALLET_DEVICE_ROW.handover_leaf();
        assert_eq!(key.signatures_left(), Ok(last - 3 - UNSEEN_LEAVES - 1));

        let dropped = ListedDevices {
            version: 2,
            devices: BTreeMap::from([(
                9,
                ListedDevice {
                    digest: [9; 32],
                    next_leaf: 0,
                },
            )]),
        };
        assert!(key
            .catch_up(&dropped)
            .expect_err("refused")
            .contains("does not list device 0"));
        // The 24 words alone make a new device (a fresh nonce): its key is
        // not the one the chain lists under the same number.
        let other = ListedDevices {
            version: 2,
            devices: BTreeMap::from([(
                0,
                ListedDevice {
                    digest: [9; 32],
                    next_leaf: 4,
                },
            )]),
        };
        assert!(key
            .catch_up(&other)
            .expect_err("refused")
            .contains("another hash key"));
    }

    /// A restored backup must not start the next device at leaf 0 again.
    #[test]
    fn an_old_copy_of_the_key_file_does_not_move_to_a_used_device() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, password) = key_file(dir.path(), 1020);
        let mut key = ServiceKey::open(&path, Some(&password)).expect("opens");
        key.handover(&ListedDevices::default(), CHAIN)
            .expect("steps")
            .expect("sends");
        let file = KeyFile::read(&path).expect("reads");
        let successor = file.successor.expect("is noted");
        let nonce = successor_nonce(&file).expect("is noted");
        let digest = key.derive(successor, &nonce).expect("derives").digest();
        let listed = ListedDevices {
            version: 1,
            devices: BTreeMap::from([(
                successor,
                ListedDevice {
                    digest,
                    next_leaf: 3,
                },
            )]),
        };
        let error = key.handover(&listed, CHAIN).expect_err("refused");
        assert!(error.contains("old copy"), "{error}");
    }

    fn open_key(path: &Path, password: &Path) -> SigningKey {
        super::super::open_key_file(path, Some(password)).expect("opens")
    }

    fn transfer(key: &SigningKey, nonce: u64) -> Transaction {
        let mut tx = Transaction::new_with_chain_id(
            key.address(),
            Address::from([0x77; 32]),
            1,
            1,
            nonce,
            Vec::new(),
            CHAIN,
            TransactionType::Transfer,
        );
        key.sign(&mut tx).expect("signs");
        tx
    }

    /// The leaf counter is on disk before the signature leaves the key.
    #[test]
    fn counter_persisted_before_signature_release() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, password) = key_file(dir.path(), 0);
        let key = open_key(&path, &password);
        for expected in 0..3 {
            let tx = transfer(&key, u64::from(expected));
            assert_eq!(leaf_of(&tx), expected);
            assert_eq!(
                KeyFile::read(&path).expect("reads").next_leaf,
                expected + 1,
                "the file counts the leaf the released signature used"
            );
        }
    }

    /// A crash after the counter is written and before the signature exists
    /// burns that leaf: the next signature never uses it.
    #[test]
    fn crash_between_persist_and_sign_burns_leaf() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, password) = key_file(dir.path(), 0);
        let file = KeyFile::read(&path).expect("reads");
        let address = Address::from_hex(&file.address).expect("address");
        // The reservation of a signature that never came out.
        let burned = super::super::reserve_leaf(&path, &address, 0, &file.device_nonce, 0, 1023)
            .expect("reserves");
        assert_eq!(burned, 0);
        let key = open_key(&path, &password);
        assert_eq!(leaf_of(&transfer(&key, 0)), 1, "leaf 0 stays burned");
    }

    /// On start a key signs above both its own counter and the chain's.
    #[test]
    fn startup_takes_max_of_local_and_chain() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, password) = key_file(dir.path(), 7);
        let key = open_key(&path, &password);
        let SigningKey::Policy(policy) = &key;
        let digest = policy.device().digest();
        let chain_at = |next_leaf| ListedDevices {
            version: 1,
            devices: BTreeMap::from([(0, ListedDevice { digest, next_leaf })]),
        };
        // The chain is behind the file: the file's counter stands.
        key.catch_up(&chain_at(2)).expect("level");
        assert_eq!(leaf_of(&transfer(&key, 0)), 7);
        // The chain is ahead: the key signs above it.
        key.catch_up(&chain_at(40)).expect("catches up");
        let leaf = leaf_of(&transfer(&key, 1));
        assert!(leaf >= 40, "{leaf}");
        assert_eq!(KeyFile::read(&path).expect("reads").next_leaf, leaf + 1);
    }

    /// A counter that does not read, or reads past the tree, signs nothing.
    #[test]
    fn corrupt_counter_refuses_to_sign() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, password) = key_file(dir.path(), 0);
        let key = open_key(&path, &password);

        let mut file = KeyFile::read(&path).expect("reads");
        file.next_leaf = super::super::WALLET_DEVICE_ROW.leaves() + 5;
        file.write_replacing(&path).expect("writes");
        let mut tx = Transaction::new_with_chain_id(
            key.address(),
            Address::from([0x77; 32]),
            1,
            1,
            0,
            Vec::new(),
            CHAIN,
            TransactionType::Transfer,
        );
        assert!(key.sign(&mut tx).is_err(), "a counter past the tree");
        assert!(tx.signature.is_none());

        std::fs::write(&path, b"{ not a key file").expect("writes");
        assert!(key.sign(&mut tx).is_err(), "a counter that does not read");
        assert!(tx.signature.is_none());
    }

    /// Past leaf 900 a device asks for its own handover, signs it with its
    /// handover leaf alone (no root key), and once the chain carries it signs
    /// on from the first leaf of its next tree, under the same address.
    #[test]
    fn a_device_hands_itself_over_past_leaf_900() {
        let dir = tempfile::tempdir().expect("temp dir");
        let from = super::super::handover_from_leaf(super::super::WALLET_DEVICE_ROW);
        assert_eq!(from, 900);
        let (path, password) = key_file(dir.path(), from - 1);
        let key = open_key(&path, &password);
        let address = key.address();
        let mut hub = Hub::new();
        let carry = |hub: &mut Hub, tx: &Transaction| hub.carry(tx);

        assert!(key.handover_change().expect("asks").is_none(), "below 900");
        let first = transfer(&key, hub.1);
        carry(&mut hub, &first);
        let change = key
            .handover_change()
            .expect("asks")
            .expect("from leaf 900 on");
        let mut handover = Transaction::new_with_chain_id(
            address,
            Address::zero(),
            0,
            1,
            hub.1,
            Vec::new(),
            CHAIN,
            change,
        );
        key.sign(&mut handover).expect("signs");
        assert_eq!(
            leaf_of(&handover),
            super::super::WALLET_DEVICE_ROW.handover_leaf()
        );
        assert!(KeyFile::read(&path).expect("reads").handover_signed);
        // The handover leaf signs once.
        let mut again = handover.clone();
        again.fee = 2;
        assert!(key.sign(&mut again).is_err());
        assert!(key.handover_change().expect("asks").is_none());
        carry(&mut hub, &handover);

        key.catch_up(&ListedDevices::of(hub.0.policy(&address)))
            .expect("moves to the next tree");
        let file = KeyFile::read(&path).expect("reads");
        assert_eq!(
            file.era_start,
            u64::from(super::super::WALLET_DEVICE_ROW.leaves())
        );
        assert_eq!((file.next_leaf, file.handover_signed), (0, false));
        let next = transfer(&key, hub.1);
        assert_eq!(leaf_of(&next), 0);
        carry(&mut hub, &next);

        // The file opens again on the new tree and names the same account.
        let reopened = open_key(&path, &password);
        assert_eq!(reopened.address(), address);
        let last = transfer(&reopened, hub.1);
        carry(&mut hub, &last);
    }

    #[test]
    fn the_policy_a_node_answers_reads_back() {
        let answer = serde_json::json!({
            "version": 4,
            "devices": [{ "tag": 7, "digest": "ab".repeat(32), "scheme": 1, "next_leaf": 9 }],
        });
        assert_eq!(
            ListedDevices::from_json(&answer),
            Ok(ListedDevices {
                version: 4,
                devices: BTreeMap::from([(
                    7,
                    ListedDevice {
                        digest: [0xab; 32],
                        next_leaf: 9,
                    },
                )]),
            })
        );
        assert_eq!(
            ListedDevices::from_json(&serde_json::Value::Null),
            Ok(ListedDevices::default())
        );
        for broken in [
            serde_json::json!({ "version": 1 }),
            serde_json::json!({ "devices": [] }),
            serde_json::json!({ "version": 1, "devices": [{ "digest": "ab", "tag": 1, "next_leaf": 1 }] }),
            serde_json::json!({ "version": 1, "devices": [{ "digest": "ab".repeat(32), "next_leaf": 1 }] }),
        ] {
            assert!(ListedDevices::from_json(&broken).is_err(), "{broken}");
        }
    }
}
