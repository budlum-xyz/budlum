//! The command-line wallet.
//!
//! A new key file is version 4: its address is the Address V5 of the account
//! policy of account 0, index 0 (`crate::crypto::auth_policy`), and it signs
//! policy transactions (`TxV10`) with the Ed25519 key, the ML-DSA-87 key and
//! the BUDL-2 key of the device the file names. Every device has its own key
//! file, its own hash key and its own device nonce: the nonce is made on the
//! device, kept in its key file and never in the 24 words, so a restore from
//! the words makes a new device (listed by the root key) and never a copy of
//! one whose leaves may be spent. The root key that adds and removes devices
//! is derived from the entropy only when a policy change is signed.
//!
//! A device spends one leaf of its hash key per signature. The key file is
//! its own sign-once store: the next leaf is written into the file, durably
//! and by an atomic replace, before a signature is made, so a crash or a
//! second process never signs the same leaf twice. The read, the advance and
//! the write happen under an exclusive lock on a sibling `<file>.lock`, so
//! two processes that sign with one key file at the same moment are served
//! one after the other and never both read the same counter. No writer ever
//! moves the counter of a key file back: a re-seal carries the larger of the
//! two counters.
//!
//! Legacy version 1 files named a raw ML-DSA-87 V5 address and are refused;
//! that profile is outside `AuthPolicy`. Version 2 named an Address V3 and
//! version 3 an Address V4; neither exists any more. Only version 4 policy
//! files can be opened for signing.
//!
//! - A 24-word BIP39 mnemonic (256 bits of entropy). A 12-word phrase is
//!   refused here as on mainnet: the testnet is the mainnet rehearsal.
//! - The account-policy keys are derived by `crypto::key_derivation` and
//!   signed only through the `TxV10` policy path. This wallet does not derive
//!   standalone ML-DSA-87 V5 keys.
//! - The key file holds the entropy sealed with a password: PBKDF2-HMAC-SHA256
//!   derives the key, XChaCha20-Poly1305 seals. A wrong password fails the
//!   authentication tag; nothing is ever written in the clear.

use crate::core::address::Address;
use crate::crypto::hmac::{hmac_sha256, pbkdf2_sha256, sha256};
use serde::{Deserialize, Serialize};

pub mod handover;
pub mod identity_profile;

/// The reason a block would refuse to execute a transaction, from the answer
/// of `bud_txPrecheck`. A client asks before it sends: the pool takes such a
/// transaction, no block ever does, and nothing else says why.
#[must_use]
pub fn execution_refusal(verdict: &serde_json::Value) -> Option<&str> {
    verdict
        .get("reasons")?
        .as_array()?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .find_map(|reason| reason.strip_prefix("refused: "))
}

#[path = "../../crates/wallet-core/src/bip39_wordlist.rs"]
mod bip39_wordlist;

/// Words in a mnemonic: 256 bits of entropy and an 8-bit checksum.
pub(crate) const MNEMONIC_WORDS: usize = 24;
/// PBKDF2 iterations for a new key file (OWASP 2023 figure for SHA-256).
pub const DEFAULT_KDF_ITERATIONS: u32 = 600_000;
/// Maximum PBKDF2 iteration count. Values above this are a
/// `DoS` vector (tens of seconds per open on constrained hardware).
///
/// WIRING: enforced by the key-file open path in this module; the constant is
/// part of the public wallet-policy surface for operators tuning KDF params.
pub const MAX_KDF_ITERATIONS: u32 = 10_000_000;
/// Expected salt length in bytes (128-bit).
const SALT_LEN: usize = 16;
/// Expected nonce length in bytes (`XChaCha20` nonce).
const NONCE_LEN: usize = 24;
/// Minimum ciphertext length: at least the Poly1305 tag (16 bytes).
const MIN_CIPHERTEXT_LEN: usize = 16;
const SEALED_ENTROPY_CIPHERTEXT_LEN: usize = 32 + MIN_CIPHERTEXT_LEN;
/// The key-file format this module writes: the address is the Address V5 of
/// the policy of account 0, index 0, derived from the entropy with an empty
/// derivation password, the file's device nonce and, for a device that
/// joined the account, the digest of the device that opened it.
const KEY_FILE_VERSION: u32 = 4;
/// The retired format whose address was an Address V4.
const RETIRED_ADDRESS_V4_KEY_FILE_VERSION: u32 = 3;
/// The retired format whose address was a raw ML-DSA-87 V5 address. It is
/// recognized only so open can return an explicit refusal.
const LEGACY_KEY_FILE_VERSION: u32 = 1;
/// The retired format whose address was an Address V3.
const RETIRED_ADDRESS_V3_KEY_FILE_VERSION: u32 = 2;
const KDF_NAME: &str = "pbkdf2-hmac-sha256";
/// A key file a device passkey unlocks: the key is the HMAC-SHA256 of the
/// file's salt under the passkey's `WebAuthn` PRF output. The passkey only
/// unlocks the entropy; every chain signature is still the account policy's.
const PASSKEY_KDF_NAME: &str = "webauthn-prf-hmac-sha256";
/// The domain tag of the passkey key derivation.
const PASSKEY_KDF_TAG: &[u8] = b"BUDLUM_PASSKEY_WALLET_V1";
const CIPHER_NAME: &str = "xchacha20poly1305";

/// Accept a node's chain-id answer only when it is the replay domain the
/// operator named before contacting that node.
///
/// A seed controls the same address on every Budlum network. Treating
/// `bud_chainId` as signing policy therefore lets a substituted RPC endpoint
/// choose the network on which the resulting signature is valid. Every CLI
/// signing through an RPC endpoint uses this one comparison.
///
/// # Errors
///
/// Returns a refusal naming both ids when the node serves another network.
pub fn bind_signing_chain_id(node_chain_id: u64, requested: u64) -> Result<u64, String> {
    if requested == 0 || node_chain_id == 0 {
        return Err("chain id 0 names no network and is never a signing domain".to_string());
    }
    if node_chain_id != requested {
        return Err(format!(
            "the node serves chain id {node_chain_id}, but --signing-chain-id {requested} was \
             given; refusing to sign for a network you did not name"
        ));
    }
    Ok(requested)
}

/// Why a wallet operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WalletError {
    #[error("a mnemonic has 24 words; this one has {0} (12-word phrases are refused)")]
    WordCount(usize),
    /// The 1-based position of the word, never the word itself: a mistyped
    /// word is still most of a secret word, and an error ends up in logs.
    #[error("word {0} of the mnemonic is not a BIP39 English word")]
    UnknownWord(usize),
    #[error("the mnemonic checksum does not match: a word is wrong or out of order")]
    Checksum,
    #[error(
        "the key file is not a version {KEY_FILE_VERSION} {KDF_NAME}/{CIPHER_NAME} wallet: {0}"
    )]
    Format(String),
    #[error("the password does not open this key file")]
    WrongPassword,
    #[error("the key file names address {0}, but its key derives another")]
    AddressMismatch(String),
    #[error("the legacy raw ML-DSA-87 wallet profile is outside AuthPolicy and is disabled")]
    LegacyProfileDisabled,
}

/// The 24 words of `entropy`.
#[must_use]
pub fn mnemonic_from_entropy(entropy: &[u8; 32]) -> String {
    let [checksum, ..] = sha256(&[entropy]);
    // 264 bits: the entropy, then the checksum byte (8 bits for 256 bits).
    let mut bits = Vec::with_capacity(264);
    for byte in entropy.iter().chain(std::iter::once(&checksum)) {
        for shift in (0..8).rev() {
            bits.push((byte >> shift) & 1);
        }
    }
    bits.chunks(11)
        .map(|chunk| {
            let index = chunk
                .iter()
                .fold(0usize, |acc, bit| (acc << 1) | usize::from(*bit));
            bip39_wordlist::index_to_word(index).unwrap_or("?")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The entropy of a 24-word mnemonic, checksum verified.
///
/// # Errors
///
/// Another word count (12-word phrases included), an unknown word, or a
/// checksum mismatch.
pub fn entropy_from_mnemonic(mnemonic: &str) -> Result<[u8; 32], WalletError> {
    use unicode_normalization::UnicodeNormalization;
    let normalized: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(mnemonic.nfkd().collect());
    let words: Vec<&str> = normalized.split_whitespace().collect();
    if words.len() != MNEMONIC_WORDS {
        return Err(WalletError::WordCount(words.len()));
    }
    // Every intermediate below holds the entropy bit for bit; each is wiped
    // when it drops, on the error paths too.
    let mut bits = zeroize::Zeroizing::new(Vec::with_capacity(264));
    for (position, word) in words.iter().enumerate() {
        let lower = zeroize::Zeroizing::new(word.to_ascii_lowercase());
        let index = bip39_wordlist::word_to_index(&lower)
            .ok_or(WalletError::UnknownWord(position.saturating_add(1)))?;
        for shift in (0..11).rev() {
            bits.push(u8::from((index >> shift) & 1 == 1));
        }
    }
    let mut bytes = zeroize::Zeroizing::new([0u8; 33]);
    for (byte, chunk) in bytes.iter_mut().zip(bits.chunks(8)) {
        *byte = chunk.iter().fold(0u8, |acc, bit| (acc << 1) | bit);
    }
    let [entropy @ .., checksum] = *bytes;
    let entropy = zeroize::Zeroizing::new(entropy);
    let [expected, ..] = sha256(&[entropy.as_slice()]);
    if expected != checksum {
        return Err(WalletError::Checksum);
    }
    Ok(*entropy)
}

/// The device row a wallet's hash key uses: BUDL-2 L3 with the W8 chains.
///
/// exposed for: the faucet tests, which read a witness by its length.
pub const WALLET_DEVICE_ROW: crate::crypto::auth_policy::DeviceRow =
    crate::crypto::auth_policy::DeviceRow::D3W8;

/// Device `device` of the policy account `(0, 0)` of `entropy` with the empty
/// derivation password and the device's own nonce, its signer resumed at
/// `next_leaf`. The account named is the one this device opens.
///
/// # Errors
///
/// [`WalletError::Format`] when a key component cannot be derived.
pub fn policy_account_from_entropy(
    entropy: &[u8; 32],
    device: u32,
    device_nonce: &[u8; 32],
    next_leaf: u32,
) -> Result<crate::crypto::key_derivation::PolicyAccount, WalletError> {
    policy_account_in_era(entropy, device, device_nonce, 0, next_leaf)
}

/// As [`policy_account_from_entropy`], the device signing with the tree that
/// starts at seed-chain position `era_start` (after its handovers).
///
/// # Errors
///
/// [`WalletError::Format`] when a key component cannot be derived.
fn policy_account_in_era(
    entropy: &[u8; 32],
    device: u32,
    device_nonce: &[u8; 32],
    era_start: u64,
    next_leaf: u32,
) -> Result<crate::crypto::key_derivation::PolicyAccount, WalletError> {
    crate::crypto::key_derivation::RootSecret::derive(entropy, "")
        .and_then(|root| {
            root.policy_account_in_era(
                0,
                0,
                device,
                device_nonce,
                WALLET_DEVICE_ROW,
                era_start,
                next_leaf,
            )
        })
        .map_err(|e| WalletError::Format(format!("key derivation: {e}")))
}

/// The leaf from which a device asks the chain to hand it over to the next
/// tree of its seed chain: 900 of a 1024-leaf tree, the same share of a
/// smaller one.
#[must_use]
const fn handover_from_leaf(row: crate::crypto::auth_policy::DeviceRow) -> u32 {
    // 900 / 1024 = 225 / 256; a tree has at most 2^20 leaves.
    row.leaves() / 256 * 225 + row.leaves() % 256 * 225 / 256
}

/// A fresh device nonce from the operating system's generator. It is made
/// on the device, kept in its key file and never in the 24 words.
#[must_use]
pub fn generate_device_nonce() -> [u8; 32] {
    generate_entropy()
}

/// An exclusive lock on the sign-once store of the key file at `path`,
/// held across the read, the advance and the write of its leaf counter.
///
/// The lock is taken on a sibling `<file>.lock`, never on the key file: the
/// key file is replaced by a rename on every write, and a lock on the inode
/// that was renamed away would not exclude a process that opened the new
/// one. The lock file stays empty and is never removed, so every process
/// that signs with the key file meets the same inode. The operating system
/// releases the lock when the handle closes, a crash included, so a stale
/// lock cannot wedge the wallet.
struct KeyFileLock {
    _file: std::fs::File,
}

impl KeyFileLock {
    fn acquire(path: &std::path::Path) -> Result<Self, String> {
        let mut name = path.as_os_str().to_owned();
        name.push(".lock");
        let lock_path = std::path::PathBuf::from(name);
        if std::fs::symlink_metadata(&lock_path).is_ok_and(|meta| !meta.file_type().is_file()) {
            return Err(format!(
                "{} is not a regular file; refusing to sign without the sign-once lock",
                lock_path.display()
            ));
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(&lock_path).map_err(|e| {
            format!(
                "cannot open the sign-once lock {}: {e}",
                lock_path.display()
            )
        })?;
        file.lock().map_err(|e| {
            format!(
                "cannot lock {} ({e}); refusing to sign without the sign-once lock",
                lock_path.display()
            )
        })?;
        Ok(Self { _file: file })
    }
}

/// Reserve the next leaf in the key file at `path`: the larger of
/// `at_least` and the counter the file holds, refused at `limit` (the
/// device's leaf count). The leaf after it is written into the file before
/// the leaf is returned, so it is never handed out again.
///
/// The whole read-advance-write runs under [`KeyFileLock`]. Without it two
/// processes that sign at the same moment both read counter `n`, both write
/// `n + 1` and both sign with leaf `n`: a one-time Winternitz leaf used for
/// two messages.
///
/// The file must still name the account and the device the key signs as. A
/// key file swapped for another device's would otherwise lend this key that
/// device's counter.
///
/// # Errors
///
/// An unreadable file, a file that now names another account or device, a
/// spent tree, a lock that cannot be taken, or a write that did not
/// complete: the caller must not sign then.
#[cfg(test)]
fn reserve_leaf(
    path: &std::path::Path,
    address: &Address,
    device: u32,
    device_nonce: &str,
    at_least: u32,
    limit: u32,
) -> Result<u32, String> {
    let id = KeyIdentity {
        address,
        device,
        device_nonce,
        era_start: 0,
    };
    reserve_leaf_of(path, &id, at_least, limit)
}

/// What a key file must name for a key to sign with it: the account, the
/// device, its nonce and the tree it signs with.
struct KeyIdentity<'a> {
    address: &'a Address,
    device: u32,
    device_nonce: &'a str,
    era_start: u64,
}

impl KeyIdentity<'_> {
    /// The file read under the lock, refused unless it names this key.
    fn check(&self, path: &std::path::Path, file: &KeyFile) -> Result<(), String> {
        if Address::from_hex(&file.address).ok().as_ref() != Some(self.address)
            || file.device != self.device
            || file.device_nonce != self.device_nonce
        {
            return Err(format!(
                "{} now names account {} device {}, not the account and device this key signs \
                 as; refusing to sign",
                path.display(),
                file.address,
                file.device
            ));
        }
        if file.era_start != self.era_start {
            return Err(format!(
                "{} signs with another tree of device {} now (a handover moved it); open it \
                 again",
                path.display(),
                file.device
            ));
        }
        Ok(())
    }
}

/// Record leaf `max(file counter, at_least)` spent in the key file at
/// `path` and return it: the counter is on disk before any signature with
/// the leaf exists, so a crash burns a leaf and never reuses one.
fn reserve_leaf_of(
    path: &std::path::Path,
    id: &KeyIdentity<'_>,
    at_least: u32,
    limit: u32,
) -> Result<u32, String> {
    let _lock = KeyFileLock::acquire(path)?;
    let mut file = KeyFile::read(path)?;
    id.check(path, &file)?;
    if file.next_leaf > WALLET_DEVICE_ROW.leaves() {
        return Err(format!(
            "{} holds a leaf counter past its device tree; refusing to sign",
            path.display()
        ));
    }
    let leaf = file.next_leaf.max(at_least);
    if leaf >= limit {
        return Err(
            "this device's hash key is spent: add a fresh device with `bud wallet device add`"
                .into(),
        );
    }
    file.next_leaf = leaf
        .checked_add(1)
        .ok_or_else(|| String::from("leaf counter overflow"))?;
    file.write_replacing(path)?;
    Ok(leaf)
}

/// Record the handover leaf of the key's tree spent in the key file at
/// `path`, before the handover is signed. It signs once: a second request
/// is refused, whatever it would carry.
fn reserve_handover_leaf(path: &std::path::Path, id: &KeyIdentity<'_>) -> Result<(), String> {
    let _lock = KeyFileLock::acquire(path)?;
    let mut file = KeyFile::read(path)?;
    id.check(path, &file)?;
    if file.handover_signed {
        return Err(HANDOVER_SPENT.into());
    }
    file.handover_signed = true;
    file.write_replacing(path)
}

/// Hedging randomness for one ML-DSA-87 signature.
fn hedge() -> [u8; 32] {
    use rand::Rng;
    let mut rnd = [0u8; 32];
    rand::rng().fill_bytes(&mut rnd);
    rnd
}

/// This type is exposed for the `bud identity` commands, which put it into
/// the transaction they build.
///
/// A statement an account signed for somebody else's transaction, in the
/// parts its door checks (`SubjectConsent`, `GuardianApproval`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedStatement {
    /// The account that speaks.
    pub account: Address,
    /// Its opening keys, empty once the chain holds its policy.
    pub public_key: Vec<u8>,
    /// Its `FULL` witness.
    pub signature: Vec<u8>,
}

/// The refusal of a second handover from one tree.
const HANDOVER_SPENT: &str = "this device's handover leaf is spent: wait until the chain hands \
     the device over, or list a fresh device with `bud wallet device add`";

/// This type is exposed for holders of `SigningKey::Policy`, which carries it.
///
/// One device of a policy account, ready to sign: its signer and the next
/// leaf, behind a lock so a shared key never hands one leaf to two
/// signatures.
pub struct PolicyKey {
    address: Address,
    /// Whether this device opened the account: it carries the opening keys
    /// on the account's first transaction (nonce 0).
    opener: bool,
    /// The device number `d` the key derives from: a key file must name it.
    device_index: u32,
    /// The device nonce (hex) the key derives from: a key file must hold it.
    device_nonce: String,
    state: std::sync::Mutex<PolicyKeyState>,
    key_file: Option<std::path::PathBuf>,
}

struct PolicyKeyState {
    signer: crate::crypto::auth_policy::PolicySigner,
    next_leaf: u32,
    /// The device's hash key: the tree it signs with now.
    device: crate::crypto::auth_policy::DeviceKey,
    /// The seed-chain position of that tree's first leaf.
    era_start: u64,
    /// Whether the tree's handover leaf is spent.
    handover_signed: bool,
    /// Whether the chain is known to hold the account's policy: another
    /// sender's transaction may open it while the account's nonce is zero.
    opened: bool,
}

impl PolicyKey {
    /// A key over `account`, continuing at `next_leaf`. With a key file
    /// (its path and the device nonce it must hold), every signature first
    /// writes the leaf after it into the file.
    #[must_use]
    pub fn new(
        account: crate::crypto::key_derivation::PolicyAccount,
        next_leaf: u32,
        key_file: Option<(std::path::PathBuf, String)>,
    ) -> Self {
        let (key_file, device_nonce) = match key_file {
            Some((path, nonce)) => (Some(path), nonce),
            None => (None, String::new()),
        };
        let device = account.signer.device();
        Self {
            address: Address::from(account.address),
            opener: account.is_opener(),
            device_index: account.device,
            device_nonce,
            state: std::sync::Mutex::new(PolicyKeyState {
                era_start: device.era_start,
                device,
                signer: account.signer,
                next_leaf,
                handover_signed: false,
                opened: false,
            }),
            key_file,
        }
    }

    /// The same key with the handover leaf of its tree already spent, as
    /// its key file records.
    #[must_use]
    fn with_handover_signed(self, signed: bool) -> Self {
        if let Ok(mut state) = self.state.lock() {
            state.handover_signed = signed;
        }
        self
    }

    fn state(&self) -> Result<std::sync::MutexGuard<'_, PolicyKeyState>, String> {
        self.state
            .lock()
            .map_err(|_| String::from("the signing key lock is poisoned"))
    }

    fn identity<'a>(&'a self, era_start: u64) -> KeyIdentity<'a> {
        KeyIdentity {
            address: &self.address,
            device: self.device_index,
            device_nonce: &self.device_nonce,
            era_start,
        }
    }

    /// The device number, which is also the device's tag.
    #[must_use]
    pub fn device_index(&self) -> u32 {
        self.device_index
    }

    /// The key file this key records its leaves in, if any.
    #[must_use]
    pub fn key_file(&self) -> Option<&std::path::Path> {
        self.key_file.as_deref()
    }

    /// The account address (Address V5).
    #[must_use]
    pub fn address(&self) -> Address {
        self.address
    }

    /// The device's hash key: the tree it signs with now.
    ///
    /// # Panics
    ///
    /// Never: a poisoned lock still holds the key.
    #[must_use]
    pub fn device(&self) -> crate::crypto::auth_policy::DeviceKey {
        match self.state.lock() {
            Ok(state) => state.device,
            Err(poisoned) => poisoned.into_inner().device,
        }
    }

    /// The policy change that hands this device over to the next tree of its
    /// seed chain, once the device has signed past
    /// `handover_from_leaf` and its handover leaf is unspent. A wallet
    /// sends it as the account's next transaction; the device signs it with
    /// its handover leaf and needs no root key.
    ///
    /// # Errors
    ///
    /// A poisoned lock or a successor tree that cannot be derived.
    pub fn handover_change(
        &self,
    ) -> Result<Option<crate::core::transaction::TransactionType>, String> {
        use crate::account_abstraction::auth_policy::{AuthPolicyTx, PolicyChange};
        let state = self.state()?;
        if state.handover_signed || state.next_leaf < handover_from_leaf(state.device.row) {
            return Ok(None);
        }
        let successor = state.signer.successor().map_err(|e| e.to_string())?;
        Ok(Some(crate::core::transaction::TransactionType::AuthPolicy(
            Box::new(AuthPolicyTx {
                account: self.address,
                opening: None,
                change: PolicyChange::DeviceHandover {
                    device_tag: self.device_index,
                    successor_root: successor.root,
                },
                root_key: Vec::new(),
                root_signature: Vec::new(),
            }),
        )))
    }

    /// The digest of the tree this device moves to on its handover, once
    /// the handover is signed.
    fn successor_digest(&self) -> Result<Option<[u8; 32]>, String> {
        let state = self.state()?;
        if !state.handover_signed {
            return Ok(None);
        }
        Ok(Some(
            state
                .signer
                .successor()
                .map_err(|e| e.to_string())?
                .digest(),
        ))
    }

    /// Move to the next tree of the seed chain once the chain lists it: the
    /// key file first (its tree, a counter at zero, the opening named by
    /// digest), then the signer.
    fn advance_era(&self, opening: [u8; 32]) -> Result<(), String> {
        let mut state = self.state()?;
        let leaves = u64::from(state.device.row.leaves());
        let next_era = state
            .era_start
            .checked_add(leaves)
            .ok_or("the device's seed chain is exhausted")?;
        if let Some(path) = &self.key_file {
            let _lock = KeyFileLock::acquire(path)?;
            let mut file = KeyFile::read(path)?;
            self.identity(state.era_start).check(path, &file)?;
            file.era_start = next_era;
            file.next_leaf = 0;
            file.handover_signed = false;
            if file.opening_device.is_none() {
                file.opening_device = Some(hex::encode(opening));
            }
            file.write_replacing(path)?;
        }
        state.signer.hand_over().map_err(|e| e.to_string())?;
        state.device = state.signer.device();
        state.era_start = next_era;
        state.next_leaf = 0;
        state.handover_signed = false;
        Ok(())
    }

    /// Sign `tx` with the next leaf, after the key file has recorded it
    /// spent.
    ///
    /// # Errors
    ///
    /// A key file that cannot be written, a spent tree, or a component that
    /// cannot sign.
    pub fn sign(&self, tx: &mut crate::core::transaction::Transaction) -> Result<(), String> {
        // The account's first transaction opens its policy: only the device
        // that opened the account can carry the opening.
        // An account whose policy somebody else's transaction opened (a
        // sponsored envelope, a root change) carries none, or the chain
        // refuses it as already open.
        let mut state = self.state()?;
        let opening = tx.nonce == 0 && !state.opened;
        if opening && !self.opener {
            return Err(
                "this device joined an account that has not sent its first transaction; \
                 sign it with the device that opened the account"
                    .into(),
            );
        }
        let handover = self.is_own_handover(tx, &state)?;
        let leaf = if handover {
            // The handover leaf signs once, recorded before it signs.
            if state.handover_signed {
                return Err(HANDOVER_SPENT.into());
            }
            if let Some(path) = &self.key_file {
                reserve_handover_leaf(path, &self.identity(state.era_start))?;
            }
            state.handover_signed = true;
            state.device.row.handover_leaf()
        } else {
            self.spend_leaf(&mut state)?
        };
        let rnd = hedge();
        tx.from = self.address;
        tx.sign_v10(&mut state.signer, leaf, opening, &rnd)
    }

    /// Sign `tx` in `SESSION` mode under the account's open session
    /// `session_id`: Ed25519 and this device's hash key, no lattice
    /// signature. The leaf is recorded before it signs, as in
    /// [`Self::sign`]. The chain holds the session's budget, expiry and
    /// classes; a transaction outside them is refused there.
    ///
    /// # Errors
    ///
    /// The account's first transaction (it opens the policy and needs a
    /// `FULL` signature), a policy change (never in a session), a key file
    /// that cannot be written, a spent tree, or a component that cannot sign.
    pub fn sign_in_session(
        &self,
        tx: &mut crate::core::transaction::Transaction,
        session_id: u32,
    ) -> Result<(), String> {
        let mut state = self.state()?;
        if tx.nonce == 0 && !state.opened {
            return Err("the account's first transaction opens its policy: sign it in full".into());
        }
        if crate::account_abstraction::auth_policy::session_class(&tx.tx_type).is_none() {
            return Err("this transaction type is never carried by a session".into());
        }
        let leaf = self.spend_leaf(&mut state)?;
        tx.from = self.address;
        tx.sign_v10_session(&mut state.signer, leaf, session_id)
    }

    /// Spend the next leaf of the device's tree: the key file records it
    /// before anything is signed. The tree's last leaf is the device
    /// handover's and is never handed out here.
    fn spend_leaf(&self, state: &mut PolicyKeyState) -> Result<u32, String> {
        let limit = state.device.row.handover_leaf();
        let leaf = match &self.key_file {
            Some(path) => reserve_leaf_of(
                path,
                &self.identity(state.era_start),
                state.next_leaf,
                limit,
            )?,
            None if state.next_leaf < limit => state.next_leaf,
            None => return Err(
                "this device's hash key is spent: add a fresh device with `bud wallet device add`"
                    .into(),
            ),
        };
        state.next_leaf = leaf
            .checked_add(1)
            .ok_or_else(|| String::from("leaf counter overflow"))?;
        Ok(leaf)
    }

    /// Sign `payload` under the context `ctx` as a statement of this account
    /// that somebody else's transaction carries (a consent, a guardian's
    /// approval): the counterpart of `AuthPolicyRegistry::verify_statement`.
    /// `opens` says that the account has no policy on the chain yet; the
    /// statement then carries the opening keys. The leaf is recorded before
    /// it signs, as in [`Self::sign`].
    ///
    /// # Errors
    ///
    /// A device that joined an account which is not open yet, a key file that
    /// cannot be written, a spent tree, or a component that cannot sign.
    pub fn sign_statement(
        &self,
        ctx: &[u8],
        chain_id: u64,
        payload: &[u8],
        opens: bool,
    ) -> Result<SignedStatement, String> {
        if opens && !self.opener {
            return Err(
                "this device joined an account that has not sent its first transaction; sign \
                 the statement with the device that opened the account"
                    .into(),
            );
        }
        let mut state = self.state()?;
        let leaf = self.spend_leaf(&mut state)?;
        let public_key = if opens {
            state.signer.keys().encode()
        } else {
            Vec::new()
        };
        let signature = state
            .signer
            .sign_full(
                ctx,
                chain_id,
                self.address.as_bytes(),
                payload,
                leaf,
                opens,
                &hedge(),
            )
            .map_err(|e| e.to_string())?;
        Ok(SignedStatement {
            account: self.address,
            public_key,
            signature,
        })
    }

    /// Whether `tx` hands this device over. A handover of this device that
    /// names another successor tree is refused: the leaf would sign it.
    fn is_own_handover(
        &self,
        tx: &crate::core::transaction::Transaction,
        state: &PolicyKeyState,
    ) -> Result<bool, String> {
        use crate::account_abstraction::auth_policy::PolicyChange;
        let crate::core::transaction::TransactionType::AuthPolicy(change) = &tx.tx_type else {
            return Ok(false);
        };
        let PolicyChange::DeviceHandover {
            device_tag,
            successor_root,
        } = &change.change
        else {
            return Ok(false);
        };
        if *device_tag != self.device_index {
            return Ok(false);
        }
        let successor = state.signer.successor().map_err(|e| e.to_string())?;
        if successor.root != *successor_root {
            return Err("the handover names a tree this device does not move to".into());
        }
        Ok(true)
    }
}

/// Fresh entropy from the operating system's generator.
#[must_use]
pub fn generate_entropy() -> [u8; 32] {
    use rand::Rng;
    let mut entropy = [0u8; 32];
    rand::rng().fill_bytes(&mut entropy);
    entropy
}

/// Open a sealed key file the way every command-line tool does: the
/// password from the first line of `password_file` (which must not be
/// readable by others) or else from `BUD_WALLET_PASSWORD`. A password never
/// travels on the command line.
///
/// # Errors
///
/// An unreadable or malformed file, a missing or short password, or a wrong
/// password.
pub fn open_key_file(
    key_file: &std::path::Path,
    password_file: Option<&std::path::Path>,
) -> Result<SigningKey, String> {
    open_key_file_with_entropy(key_file, password_file).map(|(key, _)| key)
}

/// Open a sealed key file as [`open_key_file`] does, a passkey file
/// included, and also return the 32-byte entropy its words encode (the Data
/// Root of the wallet's stored objects derives from it).
///
/// # Errors
///
/// As [`open_key_file`].
pub fn open_key_file_with_entropy(
    key_file: &std::path::Path,
    password_file: Option<&std::path::Path>,
) -> Result<(SigningKey, zeroize::Zeroizing<[u8; 32]>), String> {
    // The sealed entropy is one offline password guess away from the whole
    // account: a key file another user can read is refused, as a node key
    // file is (`crypto::key_file::require_owner_only`).
    crate::crypto::key_file::require_owner_only(key_file).map_err(|e| e.to_string())?;
    let raw = std::fs::read_to_string(key_file)
        .map_err(|e| format!("cannot read {}: {e}", key_file.display()))?;
    let file: KeyFile = serde_json::from_str(&raw)
        .map_err(|e| format!("{} is not a wallet key file: {e}", key_file.display()))?;
    if file.is_passkey() {
        let prf = zeroize::Zeroizing::new(passkey_prf_from_env()?);
        let entropy =
            zeroize::Zeroizing::new(file.open_with_passkey(&prf).map_err(|e| e.to_string())?);
        let key = SigningKey::from_key_file(&file, &entropy, key_file)?;
        return Ok((key, entropy));
    }
    let password = zeroize::Zeroizing::new(match password_file {
        Some(path) => {
            // A symbolic link or a file another user can read is refused,
            // the same rule as the passkey PRF file.
            crate::crypto::key_file::require_owner_only(path).map_err(|e| e.to_string())?;
            let text = zeroize::Zeroizing::new(
                std::fs::read_to_string(path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
            );
            text.lines().next().unwrap_or_default().to_string()
        }
        None => std::env::var("BUD_WALLET_PASSWORD").map_err(|_| {
            String::from(
                "no wallet password: pass --password-file <path> or set BUD_WALLET_PASSWORD",
            )
        })?,
    });
    if password.chars().count() < 8 {
        return Err("the wallet password must have at least 8 characters".into());
    }
    let entropy = zeroize::Zeroizing::new(file.open(&password).map_err(|e| e.to_string())?);
    let key = SigningKey::from_key_file(&file, &entropy, key_file)?;
    Ok((key, entropy))
}

/// The environment variable naming an owner-only file that holds a device
/// passkey's `WebAuthn` PRF output (64 hex characters): what the platform
/// authenticator hands the wallet app after the user's gesture.
pub const PASSKEY_PRF_FILE_ENV: &str = "BUD_WALLET_PASSKEY_PRF_FILE";

/// Read a passkey PRF output from the owner-only file `path`.
///
/// # Errors
///
/// An unreadable or group-readable file, or one that does not hold 32 bytes
/// of hex.
pub fn read_passkey_prf(path: &std::path::Path) -> Result<[u8; 32], String> {
    crate::crypto::key_file::require_owner_only(path).map_err(|e| e.to_string())?;
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
    );
    let bytes = zeroize::Zeroizing::new(
        hex::decode(text.trim().trim_start_matches("0x"))
            .map_err(|_| format!("{} does not hold hex", path.display()))?,
    );
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("{} does not hold a 32-byte PRF output", path.display()))
}

fn passkey_prf_from_env() -> Result<[u8; 32], String> {
    let path = std::env::var(PASSKEY_PRF_FILE_ENV).map_err(|_| {
        format!(
            "this wallet opens with its passkey: set {PASSKEY_PRF_FILE_ENV} to the PRF output file"
        )
    })?;
    read_passkey_prf(std::path::Path::new(&path))
}

fn hex32(text: &str, field: &str) -> Result<[u8; 32], WalletError> {
    hex::decode(text)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| WalletError::Format(format!("{field} is not 32 bytes of hex")))
}

/// The key a tool signs its transactions with.
///
/// Every key file signs with the account-policy (V10) signer: a legacy raw
/// ML-DSA-87 file is refused when it is opened.
pub enum SigningKey {
    /// A device of a policy account.
    Policy(Box<PolicyKey>),
}

impl SigningKey {
    /// The key of `entropy`: device 0 of the policy account `(0, 0)` from its
    /// first leaf with no sign-once store, under the all-zero device nonce
    /// (a key with no file has nowhere to keep one).
    ///
    /// exposed for: the tests in `tests/wallet_sealing_hardening.rs`.
    ///
    /// # Errors
    ///
    /// [`WalletError::Format`] when a key component cannot be derived.
    pub fn from_entropy(entropy: &[u8; 32]) -> Result<Self, WalletError> {
        let account = policy_account_from_entropy(entropy, 0, &[0; 32], 0)?;
        Ok(Self::Policy(Box::new(PolicyKey::new(account, 0, None))))
    }

    /// The key of an opened key file: the device it names, resumed at the
    /// leaf the file holds. Every signature records its leaf in the file at
    /// `key_file` first.
    ///
    /// # Errors
    ///
    /// A key component that cannot be derived.
    pub fn from_key_file(
        file: &KeyFile,
        entropy: &[u8; 32],
        key_file: &std::path::Path,
    ) -> Result<Self, String> {
        if file.is_legacy() {
            return Err(WalletError::LegacyProfileDisabled.to_string());
        }
        let account = file
            .policy_account(entropy, file.next_leaf)
            .map_err(|e| e.to_string())?;
        Ok(Self::Policy(Box::new(
            PolicyKey::new(
                account,
                file.next_leaf,
                Some((key_file.to_path_buf(), file.device_nonce.clone())),
            )
            .with_handover_signed(file.handover_signed),
        )))
    }

    /// The sender address the key signs for.
    #[must_use]
    pub fn address(&self) -> Address {
        match self {
            Self::Policy(key) => key.address(),
        }
    }

    /// Sign `tx` as its sender under the account's open session
    /// `session_id` ([`PolicyKey::sign_in_session`]).
    ///
    /// # Errors
    ///
    /// A zero chain id, another sender, or the policy signer's refusal.
    pub fn sign_in_session(
        &self,
        tx: &mut crate::core::transaction::Transaction,
        session_id: u32,
    ) -> Result<(), String> {
        if tx.chain_id == 0 {
            return Err("refusing to sign transaction with chain_id 0".into());
        }
        if tx.from != self.address() {
            return Err(format!(
                "transaction sender {} does not match wallet address {}",
                tx.from.to_hex(),
                self.address().to_hex()
            ));
        }
        match self {
            Self::Policy(key) => key.sign_in_session(tx, session_id),
        }
    }

    /// Sign a statement of this account under `ctx`
    /// ([`PolicyKey::sign_statement`]).
    ///
    /// # Errors
    ///
    /// A zero chain id or the policy signer's refusal.
    pub fn sign_statement(
        &self,
        ctx: &[u8],
        chain_id: u64,
        payload: &[u8],
        opens: bool,
    ) -> Result<SignedStatement, String> {
        if chain_id == 0 {
            return Err("refusing to sign a statement for chain_id 0".into());
        }
        match self {
            Self::Policy(key) => key.sign_statement(ctx, chain_id, payload, opens),
        }
    }

    /// Sign `tx` as its sender with the account-policy (V10) key.
    ///
    /// # Errors
    ///
    /// The policy signer's refusal (a spent tree or a store that cannot be
    /// written).
    pub fn sign(&self, tx: &mut crate::core::transaction::Transaction) -> Result<(), String> {
        if tx.chain_id == 0 {
            return Err("refusing to sign transaction with chain_id 0".into());
        }
        if tx.from != self.address() {
            return Err(format!(
                "transaction sender {} does not match wallet address {}",
                tx.from.to_hex(),
                self.address().to_hex()
            ));
        }
        match self {
            Self::Policy(key) => key.sign(tx),
        }
    }

    /// Sign the digest of an upload ticket's total
    /// (`crate::bud::registry::TicketClaim::digest`): the opening keys and
    /// the signature, as `CloseUploadTicket` carries them. `opens` is for an
    /// account whose policy no transaction has opened yet.
    ///
    /// # Errors
    ///
    /// As [`Self::sign_statement`].
    pub fn sign_ticket(
        &self,
        chain_id: u64,
        digest: &[u8; 32],
        opens: bool,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        self.sign_statement(
            crate::crypto::ctx::UPLOAD_TICKET_V1,
            chain_id,
            digest,
            opens,
        )
        .map(|said| (said.public_key, said.signature))
    }
}

/// A password-sealed wallet on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyFile {
    pub version: u32,
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub cipher: String,
    pub nonce: String,
    pub ciphertext: String,
    /// The account the sealed key opens, so a reader can show it without
    /// the password. Checked against the key on every open.
    pub address: String,
    /// The device of the account policy this file signs as. Every device has
    /// its own hash key, so two devices never spend one leaf.
    #[serde(default)]
    pub device: u32,
    /// The next unused leaf of the device's hash key. The stateful counter
    /// lives in the key file itself and is written before every signature.
    #[serde(default)]
    pub next_leaf: u32,
    /// The device nonce (hex, 32 bytes): made on this device when the file
    /// was sealed, salting its hash key. It is not in the 24 words, so a
    /// restore makes a new device and never a copy of one whose leaves may
    /// be spent.
    #[serde(default)]
    pub device_nonce: String,
    /// The digest (hex) of the device that opened the account, when this
    /// device joined an account another device opened; absent when this
    /// device opened it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening_device: Option<String>,
    /// The device a running handover ([`handover`]) moves this file to. Noted
    /// before the chain is asked to list it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor: Option<u32>,
    /// The device nonce (hex) of [`KeyFile::successor`], made on this device
    /// when the successor was drawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_nonce: Option<String>,
    /// The device the file moved away from, until the chain dropped it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<u32>,
    /// The seed-chain position of the first leaf of the tree the device signs
    /// with: zero until its first handover (`PolicyChange::DeviceHandover`).
    #[serde(default)]
    pub era_start: u64,
    /// Whether the handover leaf of that tree is spent. Written before the
    /// handover is signed; it signs once.
    #[serde(default)]
    pub handover_signed: bool,
}

impl KeyFile {
    /// Seal `entropy` under `password`.
    ///
    /// # Errors
    ///
    /// Only if the cipher refuses its own key, which it does not for a
    /// 32-byte key.
    pub fn seal(entropy: &[u8; 32], password: &str, iterations: u32) -> Result<Self, WalletError> {
        Self::seal_device(entropy, password, iterations, 0, None)
    }

    /// Seal `entropy` under `password` for a new device `device` with a
    /// fresh device nonce. `opening_device` is the digest of the device
    /// that opened the account, when this device joins it; `None` makes
    /// this device the one that opens the account.
    ///
    /// # Errors
    ///
    /// As [`KeyFile::seal`], or a key component that cannot be derived.
    pub fn seal_device(
        entropy: &[u8; 32],
        password: &str,
        iterations: u32,
        device: u32,
        opening_device: Option<[u8; 32]>,
    ) -> Result<Self, WalletError> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        if password.chars().count() < 8 {
            return Err(WalletError::Format(
                "wallet password must have at least 8 characters".into(),
            ));
        }
        if iterations == 0 || iterations > MAX_KDF_ITERATIONS {
            return Err(WalletError::Format(format!(
                "PBKDF2 iterations {iterations} outside 1..={MAX_KDF_ITERATIONS}"
            )));
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        {
            use rand::Rng;
            let mut rng = rand::rng();
            rng.fill_bytes(&mut salt);
            rng.fill_bytes(&mut nonce);
        }
        let key = zeroize::Zeroizing::new(pbkdf2_sha256(password.as_bytes(), &salt, iterations));
        let cipher = XChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|_| WalletError::Format("cipher key".into()))?;
        let nonce_value =
            XNonce::try_from(nonce.as_slice()).map_err(|_| WalletError::Format("nonce".into()))?;
        let ciphertext = cipher
            .encrypt(&nonce_value, entropy.as_slice())
            .map_err(|_| WalletError::Format("encryption".into()))?;
        Self {
            version: KEY_FILE_VERSION,
            kdf: KDF_NAME.into(),
            iterations,
            salt: hex::encode(salt),
            cipher: CIPHER_NAME.into(),
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(ciphertext),
            address: String::new(),
            device,
            next_leaf: 0,
            device_nonce: hex::encode(generate_device_nonce()),
            opening_device: opening_device.map(hex::encode),
            successor: None,
            successor_nonce: None,
            predecessor: None,
            era_start: 0,
            handover_signed: false,
        }
        .named(entropy)
    }

    /// Read the key file at `path`.
    ///
    /// # Errors
    ///
    /// An unreadable file or one that is not a key file.
    pub fn read(path: &std::path::Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("{} is not a wallet key file: {e}", path.display()))
    }

    /// Replace the key file at `path` with this one, crash-safe and under
    /// the sign-once lock: a sibling file (owner-only, created fresh, never
    /// one that was already there) is written and synced, then renamed over
    /// `path`, so the file on disk is always either the old or the new one
    /// whole.
    ///
    /// The leaf counter never moves back. When the file at `path` names the
    /// same account and device, the larger of its counter and this one's is
    /// written: a re-seal (a passkey, a new password) built from a copy read
    /// before another process signed would otherwise hand that process's
    /// leaves out a second time. A handover that process started goes on, and
    /// a file it moved to another device is left alone.
    ///
    /// # Errors
    ///
    /// A lock that cannot be taken, a file at `path` that cannot be read
    /// (its counter could not be honoured) or that signs as another device of
    /// the same account, or any write, sync or rename failure.
    pub fn replace(&self, path: &std::path::Path) -> Result<(), String> {
        let _lock = KeyFileLock::acquire(path)?;
        let mut merged = self.clone();
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let current = Self::read(path)?;
                if current.address.eq_ignore_ascii_case(&self.address) {
                    if current.device != self.device || current.device_nonce != self.device_nonce {
                        return Err(format!(
                            "{} signs as device {} of this account, not {}; it is left as it is",
                            path.display(),
                            current.device,
                            self.device
                        ));
                    }
                    // A tree further along the seed chain wins whole: the
                    // older one's leaves are gone with it.
                    if current.era_start > merged.era_start {
                        merged.era_start = current.era_start;
                        merged.next_leaf = current.next_leaf;
                        merged.handover_signed = current.handover_signed;
                        merged.opening_device.clone_from(&current.opening_device);
                    } else if current.era_start == merged.era_start {
                        merged.next_leaf = merged.next_leaf.max(current.next_leaf);
                        merged.handover_signed |= current.handover_signed;
                    }
                    merged.successor = current.successor;
                    merged.successor_nonce = current.successor_nonce;
                    merged.predecessor = current.predecessor;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot inspect {}: {e}", path.display())),
        }
        merged.write_replacing(path)
    }

    /// Write this file over `path` atomically and owner-only. The caller
    /// holds the [`KeyFileLock`] of `path`.
    fn write_replacing(&self, path: &std::path::Path) -> Result<(), String> {
        let mut json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        json.push('\n');
        crate::crypto::key_file::write_atomic_owner_only(path, json.as_bytes())
            .map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            if let Ok(dir) = std::fs::File::open(dir) {
                // A directory sync makes the rename durable where the
                // platform supports it; where it does not, the rename alone
                // still never leaves a torn file.
                drop(dir.sync_all());
            }
        }
        Ok(())
    }

    /// This file with the address its keys name.
    fn named(mut self, entropy: &[u8; 32]) -> Result<Self, WalletError> {
        self.address = Address::from(self.policy_account(entropy, 0)?.address).to_hex();
        Ok(self)
    }

    /// The device nonce this file holds.
    ///
    /// # Errors
    ///
    /// [`WalletError::Format`] when it is missing or not 32 bytes of hex.
    pub fn device_nonce(&self) -> Result<[u8; 32], WalletError> {
        hex32(&self.device_nonce, "device nonce")
    }

    /// The digest of the device that opened the account, `None` when this
    /// device opened it.
    ///
    /// # Errors
    ///
    /// [`WalletError::Format`] when it is not 32 bytes of hex.
    pub fn opening_device(&self) -> Result<Option<[u8; 32]>, WalletError> {
        self.opening_device
            .as_deref()
            .map(|text| hex32(text, "opening device"))
            .transpose()
    }

    /// The policy account this file's device signs for, its signer resumed
    /// at `next_leaf`.
    ///
    /// # Errors
    ///
    /// A malformed nonce or opening device, or a key component that cannot
    /// be derived.
    pub fn policy_account(
        &self,
        entropy: &[u8; 32],
        next_leaf: u32,
    ) -> Result<crate::crypto::key_derivation::PolicyAccount, WalletError> {
        let account = policy_account_in_era(
            entropy,
            self.device,
            &self.device_nonce()?,
            self.era_start,
            next_leaf,
        )?;
        Ok(match self.opening_device()? {
            Some(first) => account.joined(first),
            None => account,
        })
    }

    /// Whether this file holds a legacy V5 wallet (address of the ML-DSA-87
    /// key alone) rather than a policy wallet.
    #[must_use]
    pub fn is_legacy(&self) -> bool {
        self.version == LEGACY_KEY_FILE_VERSION
    }

    /// Open the key file with `password` and return its entropy.
    ///
    /// # Errors
    ///
    /// A file of another format, a wrong password, or an address that the
    /// sealed key does not derive.
    pub fn open(&self, password: &str) -> Result<[u8; 32], WalletError> {
        if self.version == RETIRED_ADDRESS_V3_KEY_FILE_VERSION {
            return Err(WalletError::Format(
                "version 2 named an Address V3, which no longer exists; restore the recovery \
                 phrase into a new key file"
                    .into(),
            ));
        }
        if self.version == RETIRED_ADDRESS_V4_KEY_FILE_VERSION {
            return Err(WalletError::Format(
                "version 3 named an Address V4, which no longer exists; restore the recovery \
                 phrase into a new key file"
                    .into(),
            ));
        }
        if self.version == LEGACY_KEY_FILE_VERSION {
            return Err(WalletError::LegacyProfileDisabled);
        }
        if self.kdf == PASSKEY_KDF_NAME {
            return Err(WalletError::Format(
                "this key file opens with its passkey, not a password".into(),
            ));
        }
        if self.version != KEY_FILE_VERSION || self.kdf != KDF_NAME || self.cipher != CIPHER_NAME {
            return Err(WalletError::Format(format!(
                "version {} {}/{}",
                self.version, self.kdf, self.cipher
            )));
        }
        // PBKDF2 iteration floor and ceiling.
        if self.iterations == 0 || self.iterations > MAX_KDF_ITERATIONS {
            return Err(WalletError::Format(format!(
                "PBKDF2 iterations {} outside 1..={MAX_KDF_ITERATIONS}",
                self.iterations
            )));
        }
        let decode = |field: &str, text: &str| {
            hex::decode(text).map_err(|_| WalletError::Format(format!("{field} is not hex")))
        };
        let salt = decode("salt", &self.salt)?;
        let nonce = decode("nonce", &self.nonce)?;
        let ciphertext = decode("ciphertext", &self.ciphertext)?;
        // exact envelope length validation.
        if salt.len() != SALT_LEN {
            return Err(WalletError::Format(format!(
                "salt length {} != expected {SALT_LEN}",
                salt.len()
            )));
        }
        if nonce.len() != NONCE_LEN {
            return Err(WalletError::Format(format!(
                "nonce length {} != expected {NONCE_LEN}",
                nonce.len()
            )));
        }
        // A password-sealed file holds exactly 32 bytes of entropy plus the
        // AEAD tag; any other length is not a file this wallet wrote.
        if ciphertext.len() != SEALED_ENTROPY_CIPHERTEXT_LEN {
            return Err(WalletError::Format(format!(
                "ciphertext length {} != expected {SEALED_ENTROPY_CIPHERTEXT_LEN}",
                ciphertext.len()
            )));
        }
        let key =
            zeroize::Zeroizing::new(pbkdf2_sha256(password.as_bytes(), &salt, self.iterations));
        self.decrypt_entropy(&key)
    }

    /// Seal `entropy` so the device passkey whose `WebAuthn` PRF output is
    /// `prf_output` unlocks it ("Sign in with Budlum"). The passkey is a
    /// classical key held by the device authenticator; it signs nothing on
    /// the chain and only opens the file, whose entropy derives the account
    /// policy (Ed25519, ML-DSA-87 and this device's BUDL-2 key).
    ///
    /// # Errors
    ///
    /// A key component that cannot be derived, or a cipher failure.
    pub fn seal_with_passkey(
        entropy: &[u8; 32],
        prf_output: &[u8; 32],
        from: &Self,
    ) -> Result<Self, WalletError> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        {
            use rand::Rng;
            let mut rng = rand::rng();
            rng.fill_bytes(&mut salt);
            rng.fill_bytes(&mut nonce);
        }
        let key = zeroize::Zeroizing::new(hmac_sha256(prf_output, &[PASSKEY_KDF_TAG, &salt]));
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|_| WalletError::Format("cipher key".into()))?;
        let nonce_value =
            XNonce::try_from(nonce.as_slice()).map_err(|_| WalletError::Format("nonce".into()))?;
        let ciphertext = cipher
            .encrypt(&nonce_value, entropy.as_slice())
            .map_err(|_| WalletError::Format("encryption".into()))?;
        Self {
            version: KEY_FILE_VERSION,
            kdf: PASSKEY_KDF_NAME.into(),
            iterations: 1,
            salt: hex::encode(salt),
            cipher: CIPHER_NAME.into(),
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(ciphertext),
            address: String::new(),
            device: from.device,
            next_leaf: from.next_leaf,
            device_nonce: from.device_nonce.clone(),
            opening_device: from.opening_device.clone(),
            successor: from.successor,
            successor_nonce: from.successor_nonce.clone(),
            predecessor: from.predecessor,
            era_start: from.era_start,
            handover_signed: from.handover_signed,
        }
        .named(entropy)
    }

    /// Whether a passkey, not a password, opens this file.
    #[must_use]
    pub fn is_passkey(&self) -> bool {
        self.kdf == PASSKEY_KDF_NAME
    }

    /// Open a passkey-sealed key file with the passkey's PRF output.
    ///
    /// # Errors
    ///
    /// A file a password opens, a malformed envelope, a PRF output of
    /// another passkey (the tag fails), or an address the entropy does not
    /// derive.
    fn open_with_passkey(&self, prf_output: &[u8; 32]) -> Result<[u8; 32], WalletError> {
        if self.kdf != PASSKEY_KDF_NAME
            || self.version != KEY_FILE_VERSION
            || self.cipher != CIPHER_NAME
        {
            return Err(WalletError::Format(format!(
                "version {} {}/{} is not a passkey key file",
                self.version, self.kdf, self.cipher
            )));
        }
        let salt =
            hex::decode(&self.salt).map_err(|_| WalletError::Format("salt is not hex".into()))?;
        if salt.len() != SALT_LEN {
            return Err(WalletError::Format(format!(
                "salt length {} != expected {SALT_LEN}",
                salt.len()
            )));
        }
        let key = zeroize::Zeroizing::new(hmac_sha256(prf_output, &[PASSKEY_KDF_TAG, &salt]));
        self.decrypt_entropy(&key)
    }

    /// Decrypt the sealed entropy under `key` and check it derives the
    /// address the file names.
    fn decrypt_entropy(&self, key: &[u8; 32]) -> Result<[u8; 32], WalletError> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        let nonce =
            hex::decode(&self.nonce).map_err(|_| WalletError::Format("nonce is not hex".into()))?;
        let ciphertext = hex::decode(&self.ciphertext)
            .map_err(|_| WalletError::Format("ciphertext is not hex".into()))?;
        if nonce.len() != NONCE_LEN || ciphertext.len() < MIN_CIPHERTEXT_LEN {
            return Err(WalletError::Format(
                "nonce or ciphertext has the wrong length".into(),
            ));
        }
        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| WalletError::Format("cipher key".into()))?;
        let nonce_value = XNonce::try_from(nonce.as_slice())
            .map_err(|_| WalletError::Format("nonce length".into()))?;
        let plain = zeroize::Zeroizing::new(
            cipher
                .decrypt(&nonce_value, ciphertext.as_slice())
                .map_err(|_| WalletError::WrongPassword)?,
        );
        let entropy = <[u8; 32]>::try_from(plain.as_slice())
            .map_err(|_| WalletError::Format("sealed entropy length".into()))?;
        let address = Address::from(self.policy_account(&entropy, 0)?.address);
        if Address::from_hex(&self.address).ok() != Some(address) {
            return Err(WalletError::AddressMismatch(self.address.clone()));
        }
        Ok(entropy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tag and the leaf of the one device signature that ends a V10
    /// witness of the wallet's device row.
    fn device_leaf(tx: &crate::core::transaction::Transaction) -> (u32, u32) {
        let w = tx.signature.as_deref().expect("witness");
        let sig = &w[w.len() - WALLET_DEVICE_ROW.signature_len()..];
        let tag = &w[w.len() - sig.len() - 4..w.len() - sig.len()];
        (
            u32::from_be_bytes(tag.try_into().expect("tag")),
            u32::from_le_bytes(sig[..4].try_into().expect("leaf")),
        )
    }

    #[test]
    fn rpc_chain_id_is_a_claim_not_signing_policy() {
        assert_eq!(bind_signing_chain_id(45_261, 45_261), Ok(45_261));
        let error = bind_signing_chain_id(45_260, 45_261).unwrap_err();
        assert!(error.contains("--signing-chain-id 45261"), "{error}");
    }

    #[test]
    fn a_passkey_unlocks_its_wallet_and_nothing_else() {
        let entropy = [0x42u8; 32];
        let prf = [0x07u8; 32];
        let password_file = KeyFile::seal(&entropy, "a long password", 2).unwrap();
        let file = KeyFile::seal_with_passkey(&entropy, &prf, &password_file).unwrap();
        assert!(file.is_passkey());
        assert_eq!(file.device, 0);
        assert_eq!(file.device_nonce, password_file.device_nonce);
        assert_eq!(file.open_with_passkey(&prf).unwrap(), entropy);
        assert!(file.open_with_passkey(&[0x08u8; 32]).is_err());
        // A password never opens a passkey file, nor a passkey a password file.
        assert!(file.open("a long password").is_err());
        assert!(password_file.open_with_passkey(&prf).is_err());
        // Both forms name the same account: the passkey changes the lock,
        // not the keys the account policy signs with.
        assert_eq!(file.address, password_file.address);
    }

    #[test]
    fn mnemonics_match_the_bip39_vectors_and_round_trip() {
        let zero = [0u8; 32];
        let phrase = mnemonic_from_entropy(&zero);
        assert_eq!(phrase, format!("{}art", "abandon ".repeat(23)));
        assert_eq!(entropy_from_mnemonic(&phrase), Ok(zero));
        let legal = [0x7f; 32];
        assert_eq!(
            mnemonic_from_entropy(&legal),
            "legal winner thank year wave sausage worth useful legal winner thank year wave \
             sausage worth useful legal winner thank year wave sausage worth title"
        );
        let random = generate_entropy();
        assert_eq!(
            entropy_from_mnemonic(&mnemonic_from_entropy(&random)),
            Ok(random)
        );
    }

    #[test]
    fn a_twelve_word_or_damaged_phrase_is_refused() {
        let twelve = format!("{}about", "abandon ".repeat(11));
        assert_eq!(
            entropy_from_mnemonic(&twelve),
            Err(WalletError::WordCount(12))
        );
        let swapped = format!("art {}", "abandon ".repeat(23));
        assert_eq!(
            entropy_from_mnemonic(swapped.trim()),
            Err(WalletError::Checksum)
        );
        let unknown = format!("{}zzzz", "abandon ".repeat(23));
        assert_eq!(
            entropy_from_mnemonic(&unknown),
            Err(WalletError::UnknownWord(24))
        );
        // The refusal names the position, never the mistyped secret word.
        let message = WalletError::UnknownWord(24).to_string();
        assert!(message.contains("word 24"), "{message}");
        assert!(!message.contains("zzzz"), "{message}");
    }

    /// A statement verifies against the account's policy before and after its
    /// first transaction, spends one recorded leaf each time, and speaks for
    /// no other payload, chain or context.
    #[test]
    fn a_signed_statement_verifies_and_spends_its_leaf() {
        use crate::account_abstraction::auth_policy::AuthPolicyRegistry;
        const CHAIN: u64 = 45_262;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("wallet.json");
        let entropy = [0x5Cu8; 32];
        let file = KeyFile::seal(&entropy, "password1234", 2).expect("seals");
        file.replace(&path).expect("writes");
        let key = SigningKey::from_key_file(&file, &entropy, &path).expect("opens");
        let schemes = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let mut policies = AuthPolicyRegistry::default();
        let ctx = crate::crypto::ctx::IDENTITY_V2;
        let verify =
            |policies: &AuthPolicyRegistry, said: &SignedStatement, chain, payload: &[u8]| {
                policies.verify_statement(
                    &schemes,
                    &said.account,
                    &said.public_key,
                    ctx,
                    chain,
                    payload,
                    &said.signature,
                )
            };

        let first = key
            .sign_statement(ctx, CHAIN, b"yes", true)
            .expect("the opener speaks before its first transaction");
        assert_eq!(first.account, key.address());
        assert!(!first.public_key.is_empty());
        let opened = verify(&policies, &first, CHAIN, b"yes").expect("verifies");
        assert!(verify(&policies, &first, CHAIN, b"no").is_err());
        assert!(verify(&policies, &first, CHAIN + 1, b"yes").is_err());
        assert_eq!(KeyFile::read(&path).expect("reads").next_leaf, 1);

        policies
            .commit_tx(&first.account, &opened)
            .expect("the policy opens");
        // What a door takes once is spent now; what stands is still said.
        assert!(verify(&policies, &first, CHAIN, b"yes").is_err());
        let stands = |payload: &[u8]| {
            let said = crate::crypto::auth_policy::VerifyRequest::full(
                ctx,
                CHAIN,
                first.account.as_bytes(),
                payload,
            );
            policies.verify_standing_statement(&schemes, &said, &first.public_key, &first.signature)
        };
        stands(b"yes").expect("stands");
        assert!(stands(b"no").is_err());
        let second = key
            .sign_statement(ctx, CHAIN, b"yes", false)
            .expect("an open account speaks with its witness alone");
        assert!(second.public_key.is_empty());
        verify(&policies, &second, CHAIN, b"yes").expect("verifies against the policy in state");
        assert_eq!(KeyFile::read(&path).expect("reads").next_leaf, 2);
        assert!(key.sign_statement(ctx, 0, b"yes", false).is_err());
    }

    /// Eight threads, each with its own handle on the lock file (as eight
    /// processes would have), reserve 128 leaves from one key file: every
    /// leaf is handed out exactly once and the file ends at the last one.
    #[test]
    fn concurrent_signers_never_reserve_one_leaf_twice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("wallet.json");
        let file = KeyFile::seal(&[0x35u8; 32], "password1234", 2).expect("seals");
        file.replace(&path).expect("writes");
        let address = Address::from_hex(&file.address).expect("address");
        let leaves = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..16 {
                        let leaf = reserve_leaf(&path, &address, 0, &file.device_nonce, 0, 1024)
                            .expect("reserves");
                        leaves.lock().expect("leaves").push(leaf);
                    }
                });
            }
        });
        let mut leaves = leaves.into_inner().expect("leaves");
        leaves.sort_unstable();
        assert_eq!(leaves, (0..128).collect::<Vec<u32>>());
        assert_eq!(KeyFile::read(&path).expect("reads").next_leaf, 128);
    }

    /// A re-seal built from a copy read before five signatures keeps those
    /// five leaves spent, and a file of another device does not replace the
    /// file that knows about them.
    #[test]
    fn a_reseal_never_moves_the_leaf_counter_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("wallet.json");
        let entropy = [0x36u8; 32];
        let stale = KeyFile::seal(&entropy, "password1234", 2).expect("seals");
        stale.replace(&path).expect("writes");
        let address = Address::from_hex(&stale.address).expect("address");
        for expected in 0..5 {
            assert_eq!(
                reserve_leaf(&path, &address, 0, &stale.device_nonce, 0, 1024).expect("reserves"),
                expected
            );
        }
        let resealed = KeyFile::seal_with_passkey(&entropy, &[0x09u8; 32], &stale).expect("seals");
        assert_eq!(resealed.next_leaf, 0);
        resealed.replace(&path).expect("replaces");
        let stored = KeyFile::read(&path).expect("reads");
        assert!(stored.is_passkey());
        assert_eq!(stored.next_leaf, 5, "the five spent leaves stay spent");

        // Writing another device over it would forget those five leaves.
        let opener = stale
            .policy_account(&entropy, 0)
            .expect("derives")
            .first_device;
        let phone =
            KeyFile::seal_device(&entropy, "password1234", 2, 1, Some(opener)).expect("seals");
        assert_eq!(phone.address, stale.address);
        assert!(phone.replace(&path).is_err());
        assert_eq!(KeyFile::read(&path).expect("reads"), stored);
    }

    /// A key file swapped for another device's file is refused: the key
    /// would otherwise spend its own leaves by that device's counter.
    #[test]
    fn a_key_file_naming_another_device_is_refused_before_a_leaf_is_reserved() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("wallet.json");
        let phone = KeyFile::seal_device(&[0x37u8; 32], "password1234", 2, 1, None).expect("seals");
        phone.replace(&path).expect("writes");
        let address = Address::from_hex(&phone.address).expect("address");
        let nonce = phone.device_nonce;
        assert!(reserve_leaf(&path, &address, 0, &nonce, 0, 1024).is_err());
        assert!(reserve_leaf(&path, &Address::from([0x01u8; 32]), 1, &nonce, 0, 1024).is_err());
        // A restored device has a new nonce: it never inherits the counter.
        assert!(reserve_leaf(&path, &address, 1, &"00".repeat(32), 0, 1024).is_err());
        assert_eq!(reserve_leaf(&path, &address, 1, &nonce, 0, 1024), Ok(0));
        assert_eq!(KeyFile::read(&path).expect("reads").next_leaf, 1);
    }

    /// The opener refuses a key file another user can read, and a password
    /// file that is a symbolic link.
    #[cfg(unix)]
    #[test]
    fn a_key_file_others_can_read_or_a_linked_password_file_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("wallet.json");
        let password = dir.path().join("password");
        KeyFile::seal(&[0x38u8; 32], "password1234", 2)
            .expect("seals")
            .replace(&path)
            .expect("writes");
        std::fs::write(&password, "password1234\n").expect("writes");
        std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(open_key_file(&path, Some(&password)).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(open_key_file(&path, Some(&password)).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let link = dir.path().join("password-link");
        std::os::unix::fs::symlink(&password, &link).expect("symlink");
        assert!(open_key_file(&path, Some(&link)).is_err());
    }

    #[test]
    fn wallet_refuses_12_word_seed() {
        let twelve = format!("{}about", "abandon ".repeat(11));
        assert_eq!(
            entropy_from_mnemonic(&twelve),
            Err(WalletError::WordCount(12))
        );
    }

    #[test]
    fn wallet_mnemonic_is_nfkd_normalised() {
        // Construct a valid 24-word mnemonic containing compatibility forms
        // (`\u{FF41}bandon` -> `abandon` under NFKD, separated by ideographic
        // spaces `\u{3000}` and mixed case) and assert it derives the identical
        // 32-byte entropy as the canonical ASCII phrase.
        let zero = [0u8; 32];
        let canonical = mnemonic_from_entropy(&zero);
        let compat = canonical
            .replacen("abandon", "\u{FF41}Bandon", 3)
            .replace(' ', "\u{3000}");
        assert_eq!(entropy_from_mnemonic(&compat), Ok(zero));
    }

    #[test]
    fn a_key_file_opens_with_its_password_only() {
        let entropy = generate_entropy();
        let file = KeyFile::seal(&entropy, "correct horse", 2).expect("seals");
        assert_eq!(file.open("correct horse"), Ok(entropy));
        assert_eq!(file.open("wrong"), Err(WalletError::WrongPassword));
        assert_eq!(
            Address::from_hex(&file.address).ok(),
            Some(Address::from(
                policy_account_from_entropy(&entropy, 0, &file.device_nonce().unwrap(), 0)
                    .expect("derives")
                    .address
            ))
        );
        assert!(!file.is_legacy());
        let mut tampered = file.clone();
        tampered.address = "11".repeat(32);
        assert!(matches!(
            tampered.open("correct horse"),
            Err(WalletError::AddressMismatch(_))
        ));
        assert!(!serde_json::to_string(&file)
            .expect("serializes")
            .contains(&hex::encode(entropy)));
        // Each seal makes a new device: the words alone never rebuild one.
        let again = KeyFile::seal(&entropy, "correct horse", 2).expect("seals");
        assert_ne!(again.device_nonce, file.device_nonce);
        assert_ne!(again.address, file.address);
    }

    /// The policy (version 10) transfer signing hash, pinned. `crates/wallet-core`
    /// asserts the same value (`the_v10_signing_hash_matches_the_node_vector`).
    #[test]
    fn the_v10_transfer_signing_hash_matches_the_published_vector() {
        use crate::core::transaction::{Transaction, TransactionType, SIGNATURE_VERSION_V10};
        let mut tx = Transaction::new_with_chain_id(
            Address::from([0x11; 32]),
            Address::from([0x22; 32]),
            1_000_000,
            1_000,
            3,
            Vec::new(),
            45_261,
            TransactionType::Transfer,
        );
        tx.max_fee = 1_000;
        tx.priority_fee = 0;
        tx.timestamp = 1_800_000_000_000;
        tx.signature_version = SIGNATURE_VERSION_V10;
        tx.authorization = None;
        assert_eq!(
            hex::encode(tx.signing_hash()),
            "9502699a0c6d2855a86e3157a661bd70b834987dfa2812e0ed910b1672767101"
        );
    }

    #[test]
    fn a_key_file_signs_each_leaf_once_and_records_it_first() {
        use crate::core::transaction::{Transaction, TransactionType};
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("wallet.json");
        let entropy = [0x33u8; 32];
        let file = KeyFile::seal(&entropy, "password1234", 2).expect("seals");
        file.replace(&path).expect("writes");
        let key = SigningKey::from_key_file(&file, &entropy, &path).expect("opens");
        // The wallet signs only as its own sender.
        let mut tx = Transaction::new_with_chain_id(
            key.address(),
            Address::from([2u8; 32]),
            5,
            1,
            0,
            Vec::new(),
            45_262,
            TransactionType::Transfer,
        );
        key.sign(&mut tx).expect("signs");
        assert!(tx.verify());
        assert_eq!(tx.from, key.address());
        assert_eq!(device_leaf(&tx), (0, 0));
        assert!(!tx.signer_public_key.is_empty(), "nonce 0 opens the policy");
        let stored = KeyFile::read(&path).expect("reads");
        assert_eq!(stored.next_leaf, 1);
        assert_eq!(stored.open("password1234").expect("still opens"), entropy);

        // A second process that opened the file before the first signed
        // continues past the counter the file holds now.
        let again = SigningKey::from_key_file(&file, &entropy, &path).expect("opens");
        let mut next = tx.clone();
        next.nonce = 1;
        again.sign(&mut next).expect("signs");
        assert_eq!(device_leaf(&next), (0, 1));
        assert!(next.signer_public_key.is_empty());
        assert_eq!(KeyFile::read(&path).expect("reads").next_leaf, 2);
        assert!(!dir.path().join("wallet.json.tmp").exists());

        // Another device of the same account has its own key and counter,
        // and names the same account.
        let opener = file
            .policy_account(&entropy, 0)
            .expect("derives")
            .first_device;
        let second =
            KeyFile::seal_device(&entropy, "password1234", 2, 1, Some(opener)).expect("seals");
        assert_eq!(second.address, file.address);
        let other_path = dir.path().join("phone.json");
        second.replace(&other_path).expect("writes");
        let phone = SigningKey::from_key_file(&second, &entropy, &other_path).expect("opens");
        // A joined device cannot open the account.
        let mut opening = tx.clone();
        assert!(phone.sign(&mut opening).is_err());
        let mut from_phone = next.clone();
        from_phone.nonce = 2;
        phone.sign(&mut from_phone).expect("signs");
        assert_eq!(device_leaf(&from_phone), (1, 0));
    }

    #[test]
    fn a_version_2_or_3_key_file_is_refused_with_a_restore_hint() {
        let entropy = [0x44u8; 32];
        for version in [2, 3] {
            let mut file = KeyFile::seal(&entropy, "password1234", 2).expect("seals");
            file.version = version;
            assert!(matches!(
                file.open("password1234"),
                Err(WalletError::Format(msg)) if msg.contains("recovery")
            ));
        }
    }

    #[test]
    fn a_legacy_v5_key_file_is_refused() {
        let entropy = [7u8; 32];
        let mut legacy = KeyFile::seal(&entropy, "password1234", 1).expect("seals policy file");
        legacy.version = LEGACY_KEY_FILE_VERSION;
        assert!(legacy.is_legacy());
        assert_eq!(
            legacy.open("password1234"),
            Err(WalletError::LegacyProfileDisabled)
        );
        assert!(matches!(
            SigningKey::from_key_file(&legacy, &entropy, std::path::Path::new("legacy.json")),
            Err(message) if message.contains("outside AuthPolicy")
        ));
    }

    #[test]
    fn open_rejects_zero_iterations() {
        let entropy = generate_entropy();
        let mut file = KeyFile::seal(&entropy, "password1234", 100).expect("seals");
        file.iterations = 0;
        assert!(matches!(
            file.open("password1234"),
            Err(WalletError::Format(msg)) if msg.contains("iterations")
        ));
    }

    #[test]
    fn open_rejects_iterations_above_ceiling() {
        let entropy = generate_entropy();
        let mut file = KeyFile::seal(&entropy, "password1234", 100).expect("seals");
        file.iterations = MAX_KDF_ITERATIONS + 1;
        assert!(matches!(
            file.open("password1234"),
            Err(WalletError::Format(msg)) if msg.contains("iterations")
        ));
    }

    #[test]
    fn open_rejects_wrong_salt_length() {
        let entropy = generate_entropy();
        let mut file = KeyFile::seal(&entropy, "password1234", 100).expect("seals");
        file.salt = "aabb".to_string(); // 2 bytes instead of 16
        assert!(matches!(
            file.open("password1234"),
            Err(WalletError::Format(msg)) if msg.contains("salt")
        ));
    }

    #[test]
    fn open_rejects_wrong_nonce_length() {
        let entropy = generate_entropy();
        let mut file = KeyFile::seal(&entropy, "password1234", 100).expect("seals");
        file.nonce = "aabb".to_string(); // 2 bytes instead of 24
        assert!(matches!(
            file.open("password1234"),
            Err(WalletError::Format(msg)) if msg.contains("nonce")
        ));
    }

    #[test]
    fn open_rejects_short_ciphertext() {
        let entropy = generate_entropy();
        let mut file = KeyFile::seal(&entropy, "password1234", 100).expect("seals");
        file.ciphertext = "aa".to_string(); // 1 byte, below MIN_CIPHERTEXT_LEN
        assert!(matches!(
            file.open("password1234"),
            Err(WalletError::Format(msg)) if msg.contains("ciphertext")
        ));
    }
}
