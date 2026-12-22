//! The wallet of a program that signs for months.
//!
//! A device's hash key signs 1024 transactions. A person adds the next device
//! by hand (`bud wallet device add`); the faucet, a domain producer or the
//! custody worker of a node would stop: a producer that carries a block every
//! 15 seconds spends its device within five hours.
//!
//! A [`ServiceKey`] hands over by itself. While it still has
//! [`HANDOVER_LEAVES`] leaves it
//!
//! 1. draws the number of its next device and writes it into the key file,
//! 2. has the account's root key list that device,
//! 3. moves the key file to it once the chain lists it, and
//! 4. has the root key drop the old device.
//!
//! Each step starts from what the key file and the chain say, so a program
//! that stopped in between goes on with the step it was at. The caller sends
//! the policy changes like any other transaction of the account.
//!
//! The device number is drawn at random from numbers no person types: one that
//! another key file of the account has used would spend that device's leaves a
//! second time.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{open_key_file_with_entropy, policy_account_from_entropy, KeyFile, SigningKey};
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

/// The devices the chain lists for an account, each with the lowest leaf it
/// may still spend, and the version of the policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListedDevices {
    version: u64,
    next_leaf: BTreeMap<[u8; 32], u32>,
}

impl ListedDevices {
    /// The devices of a policy as the chain state holds it. An account that
    /// never sent a transaction has none.
    #[must_use]
    pub fn of(policy: Option<&AccountPolicy>) -> Self {
        policy.map_or_else(Self::default, |policy| Self {
            version: policy.version,
            next_leaf: policy
                .devices
                .iter()
                .map(|(digest, state)| (*digest, state.next_leaf))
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
        let mut next_leaf = BTreeMap::new();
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
            let leaf = u32::try_from(number(entry, "next_leaf")?)
                .map_err(|_| "a device's leaf counter is out of range")?;
            next_leaf.insert(digest, leaf);
        }
        Ok(Self {
            version: number(answer, "version")?,
            next_leaf,
        })
    }
}

impl SigningKey {
    /// Bring the key file up to the leaves the chain has seen from its device.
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
        // Without a policy the account never sent a transaction.
        if listed.next_leaf.is_empty() {
            return Ok(());
        }
        let Some(&seen) = listed.next_leaf.get(&key.device.digest()) else {
            return Err(format!(
                "the chain does not list device {} of this account: the key file is an old copy, \
                 or the device was dropped. List a device with `bud wallet device add`",
                key.device_index
            ));
        };
        let mut state = key
            .state
            .lock()
            .map_err(|_| String::from("the signing key lock is poisoned"))?;
        let Some(path) = &key.key_file else {
            state.next_leaf = state.next_leaf.max(seen);
            return Ok(());
        };
        let _lock = super::KeyFileLock::acquire(path)?;
        let mut file = KeyFile::read(path)?;
        if file.device != key.device_index || seen <= file.next_leaf {
            return Ok(());
        }
        file.next_leaf = seen.saturating_add(UNSEEN_LEAVES);
        file.write_replacing(path)?;
        state.next_leaf = file.next_leaf;
        Ok(())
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
    other: Option<(u32, DeviceKey)>,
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
        (key.device_index, key.device)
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

    /// The signatures the current device has left.
    fn signatures_left(&self) -> Result<u32, String> {
        let spent = self.file()?.next_leaf;
        Ok(self.device().1.row.leaves().saturating_sub(spent))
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
            file = self.write(|file| file.successor = Some(drawn))?;
        }
        if let Some(successor) = file.successor {
            let next = self.derive(successor)?;
            match listed.next_leaf.get(&next.digest()) {
                None => {
                    return self.change(
                        PolicyChange::AddDevice(DeviceRecord::of(&next)),
                        listed.version,
                        chain_id,
                    )
                }
                Some(0) => file = self.move_to(successor)?,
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
            let digest = self.derive(predecessor)?.digest();
            if listed.next_leaf.contains_key(&digest) {
                return self.change(PolicyChange::RemoveDevice(digest), listed.version, chain_id);
            }
            self.write(|file| file.predecessor = None)?;
            self.other = None;
        }
        self.asked = None;
        Ok(None)
    }

    /// The hash key of device `number`.
    fn derive(&mut self, number: u32) -> Result<DeviceKey, String> {
        if let Some((known, key)) = self.other {
            if known == number {
                return Ok(key);
            }
        }
        let account =
            policy_account_from_entropy(&self.entropy, number, 0).map_err(|e| e.to_string())?;
        let key = account.signer.keys().device;
        self.other = Some((number, key));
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
        let account = policy_account_from_entropy(&self.entropy, self.device().0, 0)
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
            &tx.change_digest(chain_id, version),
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

    /// Sign as device `successor` from its first leaf on.
    fn move_to(&mut self, successor: u32) -> Result<KeyFile, String> {
        let old = self.device().0;
        let file = self.write(|file| {
            file.device = successor;
            file.next_leaf = 0;
            file.successor = None;
            file.predecessor = Some(old);
        })?;
        self.key = SigningKey::from_key_file(&file, &self.entropy, &self.path)?;
        self.asked = None;
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_abstraction::auth_policy::AuthPolicyRegistry;
    use crate::crypto::scheme::SchemeStatusRegistry;

    const CHAIN: u64 = 45_261;

    struct Hub(AuthPolicyRegistry);

    impl Hub {
        /// Admit `tx` as a block does: the signature opens the policy and
        /// spends its leaf, then a policy change applies.
        fn carry(&mut self, tx: &Transaction) {
            let registry = SchemeStatusRegistry::genesis();
            let (witness, leaf) = tx.policy_witness().expect("a policy signature");
            self.0
                .authorize(&tx.from, &witness, leaf, CHAIN)
                .expect("authorized");
            if let TransactionType::AuthPolicy(change) = &tx.tx_type {
                self.0.apply(&registry, CHAIN, change).expect("applies");
            }
        }

        fn listed(&self, account: &Address) -> ListedDevices {
            ListedDevices::of(self.0.policy(account))
        }
    }

    fn signed(key: &ServiceKey, tx_type: TransactionType) -> Transaction {
        let mut tx = Transaction::new_with_chain_id(
            key.address(),
            Address::zero(),
            0,
            1,
            0,
            Vec::new(),
            CHAIN,
            tx_type,
        );
        key.sign(&mut tx).expect("signs");
        tx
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
        let (path, password) = key_file(dir.path(), 1024 - HANDOVER_LEAVES - 1);
        let open = || ServiceKey::open(&path, Some(&password)).expect("opens");
        let mut hub = Hub(AuthPolicyRegistry::default());

        let mut key = open();
        assert_eq!(key.signatures_left(), Ok(HANDOVER_LEAVES + 1));
        assert_eq!(key.handover_due(), Ok(false));
        hub.carry(&signed(&key, TransactionType::Transfer));
        assert_eq!(key.handover_due(), Ok(true));

        let listed = hub.listed(&key.address());
        let add = key.handover(&listed, CHAIN).expect("steps").expect("sends");
        assert!(matches!(
            &add,
            TransactionType::AuthPolicy(tx) if matches!(tx.change, PolicyChange::AddDevice(_))
        ));
        assert!(
            key.handover(&listed, CHAIN).expect("steps").is_none(),
            "one change at a time"
        );
        // Until it lands the old device signs on.
        hub.carry(&signed(&key, TransactionType::Transfer));

        // The number of the next device survives a restart: the change that
        // was sent and the one made again list the same device.
        let mut key = open();
        let again = key.handover(&listed, CHAIN).expect("steps").expect("sends");
        assert_eq!(add, again);
        hub.carry(&signed(&key, again));

        let mut key = open();
        let old = key.device();
        let drop = key
            .handover(&hub.listed(&key.address()), CHAIN)
            .expect("steps")
            .expect("sends");
        assert_ne!(key.device(), old);
        assert!(key.device().0 >= FIRST_DRAWN_DEVICE);
        assert!(matches!(
            &drop,
            TransactionType::AuthPolicy(tx)
                if tx.change == PolicyChange::RemoveDevice(old.1.digest())
        ));
        hub.carry(&signed(&key, drop));

        let mut key = open();
        assert_ne!(key.device(), old, "the key file moved with it");
        assert_eq!(
            key.handover_due(),
            Ok(true),
            "the old device is still noted"
        );
        let listed = hub.listed(&key.address());
        assert_eq!(listed.next_leaf.len(), 1);
        assert_eq!(key.handover(&listed, CHAIN), Ok(None));
        assert_eq!(key.handover_due(), Ok(false));
        assert_eq!(key.signatures_left(), Ok(1023));
        hub.carry(&signed(&key, TransactionType::Transfer));
    }

    /// The 24 words bring back the keys, not the leaves they spent.
    #[test]
    fn a_wallet_restored_from_its_words_signs_above_the_spent_leaves() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, password) = key_file(dir.path(), 0);
        let mut hub = Hub(AuthPolicyRegistry::default());
        let key = ServiceKey::open(&path, Some(&password)).expect("opens");
        key.catch_up(&hub.listed(&key.address()))
            .expect("a new account");
        for _ in 0..3 {
            hub.carry(&signed(&key, TransactionType::Transfer));
        }
        let listed = hub.listed(&key.address());

        let restored = tempfile::tempdir().expect("temp dir");
        let (path, password) = key_file(restored.path(), 0);
        let key = ServiceKey::open(&path, Some(&password)).expect("opens");
        key.catch_up(&listed).expect("catches up");
        let tx = signed(&key, TransactionType::Transfer);
        assert_eq!(
            tx.policy_witness().expect("signed").1,
            3 + UNSEEN_LEAVES,
            "above everything the chain or another copy may have used"
        );
        hub.carry(&tx);
        // Being level or ahead moves nothing.
        key.catch_up(&hub.listed(&key.address())).expect("level");
        assert_eq!(key.signatures_left(), Ok(1024 - 3 - UNSEEN_LEAVES - 1));

        let dropped = ListedDevices {
            version: 2,
            next_leaf: BTreeMap::from([([9; 32], 0)]),
        };
        assert!(key
            .catch_up(&dropped)
            .expect_err("refused")
            .contains("does not list device 0"));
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
        let successor = KeyFile::read(&path)
            .expect("reads")
            .successor
            .expect("is noted");
        let digest = key.derive(successor).expect("derives").digest();
        let listed = ListedDevices {
            version: 1,
            next_leaf: BTreeMap::from([(digest, 3)]),
        };
        let error = key.handover(&listed, CHAIN).expect_err("refused");
        assert!(error.contains("old copy"), "{error}");
    }

    #[test]
    fn the_policy_a_node_answers_reads_back() {
        let answer = serde_json::json!({
            "version": 4,
            "devices": [{ "digest": "ab".repeat(32), "row": 1, "root": "00", "next_leaf": 9 }],
        });
        assert_eq!(
            ListedDevices::from_json(&answer),
            Ok(ListedDevices {
                version: 4,
                next_leaf: BTreeMap::from([([0xab; 32], 9)]),
            })
        );
        assert_eq!(
            ListedDevices::from_json(&serde_json::Value::Null),
            Ok(ListedDevices::default())
        );
        for broken in [
            serde_json::json!({ "version": 1 }),
            serde_json::json!({ "devices": [] }),
            serde_json::json!({ "version": 1, "devices": [{ "digest": "ab", "next_leaf": 1 }] }),
        ] {
            assert!(ListedDevices::from_json(&broken).is_err(), "{broken}");
        }
    }
}
