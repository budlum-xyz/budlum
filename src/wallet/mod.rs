//! The command-line wallet.
//!
//! A new key file is version 2: its address is the Address V3 of account 0,
//! index 0 and it signs V7 composite
//! transactions. A version 1 file (the V5, ML-DSA-87 only address) is still
//! opened for devnet and cannot sign on mainnet. The text below describes the
//! entropy and the key file, which both versions share; the ML-DSA-87 seed
//! rule it names is the version 1 (V5) derivation.
//!
//! - A 24-word BIP39 mnemonic (256 bits of entropy). A 12-word phrase is
//!   refused here as on mainnet: the testnet is the mainnet rehearsal.
//! - The ML-DSA-87 key is derived from the entropy exactly as
//!   `crates/wallet-core` derives it: `SHA3-256("BUDLUM_MLDSA87_SEED_V1" ‖
//!   entropy)` is the FIPS 204 `KeyGen_internal` seed
//!   ([`WalletKeyPair::from_seed`]). The BIP39 word list is wallet-core's own
//!   file, so a phrase made by either opens the same account in the other.
//! - The key file holds the entropy sealed with a password: PBKDF2-HMAC-SHA256
//!   derives the key, XChaCha20-Poly1305 seals. A wrong password fails the
//!   authentication tag; nothing is ever written in the clear.

use crate::core::address::Address;
use crate::crypto::primitives::WalletKeyPair;
use serde::{Deserialize, Serialize};

pub mod identity_profile;

#[path = "../../crates/wallet-core/src/bip39_wordlist.rs"]
mod bip39_wordlist;

/// Words in a mnemonic: 256 bits of entropy and an 8-bit checksum.
/// exposed for: wallet surface - the grant/reveal doors' readers land with the custody path.
pub const MNEMONIC_WORDS: usize = 24;
/// PBKDF2 iterations for a new key file (OWASP 2023 figure for SHA-256).
pub const DEFAULT_KDF_ITERATIONS: u32 = crate::crypto::password_seal::DEFAULT_KDF_ITERATIONS;
/// Maximum PBKDF2 iteration count. Values above this are a
/// `DoS` vector (tens of seconds per open on constrained hardware).
///
/// WIRING: enforced by the key-file open path in this module; the constant is
/// part of the public wallet-policy surface for operators tuning KDF params.
pub const MAX_KDF_ITERATIONS: u32 = crate::crypto::password_seal::MAX_KDF_ITERATIONS;
/// The key-file format this module writes: the address is the Address V3 of
/// account 0, index 0, derived from the entropy with an empty
/// derivation password.
const KEY_FILE_VERSION: u32 = 2;
/// The earlier format, whose address is the V5 (ML-DSA-87 only) address. It is
/// still opened so a devnet wallet keeps working; it cannot sign on mainnet.
const LEGACY_KEY_FILE_VERSION: u32 = 1;
const KDF_NAME: &str = crate::crypto::password_seal::KDF_NAME;
const CIPHER_NAME: &str = crate::crypto::password_seal::CIPHER_NAME;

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
    #[error("'{0}' is not a BIP39 English word")]
    UnknownWord(String),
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
}

/// SHA-256 of the concatenated parts.
fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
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
    let mut bits = Vec::with_capacity(264);
    for word in &words {
        let index = bip39_wordlist::word_to_index(&word.to_ascii_lowercase())
            .ok_or_else(|| WalletError::UnknownWord((*word).to_string()))?;
        for shift in (0..11).rev() {
            bits.push(u8::from((index >> shift) & 1 == 1));
        }
    }
    let mut bytes = [0u8; 33];
    for (byte, chunk) in bytes.iter_mut().zip(bits.chunks(8)) {
        *byte = chunk.iter().fold(0u8, |acc, bit| (acc << 1) | bit);
    }
    let [entropy @ .., checksum] = bytes;
    let [expected, ..] = sha256(&[&entropy]);
    if expected != checksum {
        return Err(WalletError::Checksum);
    }
    Ok(entropy)
}

/// The ML-DSA-87 key of `entropy`, as wallet-core derives it.
#[must_use]
/// exposed for: wallet surface - the grant/reveal doors' readers land with the custody path.
pub fn keypair_from_entropy(entropy: &[u8; 32]) -> WalletKeyPair {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(b"BUDLUM_MLDSA87_SEED_V1");
    hasher.update(entropy);
    let digest = hasher.finalize();
    // The derived seed is wiped when it goes out of scope.
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&digest);
    WalletKeyPair::from_seed(&seed)
}

/// The V3 account `(account, index)` of `entropy` with an empty derivation
/// password: the composite keys, the recovery seed and the Address V3.
///
/// # Errors
///
/// [`WalletError::Format`] when a key component cannot be derived.
/// exposed for: wallet surface - the grant/reveal doors' readers land with the custody path.
pub fn user_account_from_entropy(
    entropy: &[u8; 32],
    account: u32,
    index: u32,
) -> Result<crate::crypto::key_derivation::UserAccount, WalletError> {
    crate::crypto::key_derivation::RootSecret::derive(entropy, "")
        .and_then(|root| root.user_account(account, index))
        .map_err(|e| WalletError::Format(format!("key derivation: {e}")))
}

/// The version-2 account `account` of `entropy` and its version-4 address.
///
/// The first policy is the default profile: Ed25519, ML-DSA-87 and the
/// BUDL h12 key of device 0, with an SLH-DSA-SHAKE-256s root. `root_entropy` is a
/// separate root seed; without one the account carries
/// [`crate::crypto::key_derivation::RootSource::warning`], which the wallet
/// shows before it creates the account.
///
/// # Errors
///
/// [`WalletError::Format`] when a key component cannot be derived.
/// exposed for: wallet surface - the account path of `BDLM/TX/V9` reads it when it lands on the executor.
pub fn policy_account_from_entropy(
    entropy: &[u8; 32],
    root_entropy: Option<&[u8; 32]>,
    account: u32,
) -> Result<crate::crypto::key_derivation::PolicyAccount, WalletError> {
    use crate::crypto::key_derivation::{PolicyProfile, WalletV2};
    let wallet = WalletV2::derive(entropy, "", root_entropy.map(|r| (r.as_slice(), "")))
        .map_err(|e| WalletError::Format(format!("key derivation: {e}")))?;
    let device =
        budlum_budl::EraKey::generate(budlum_budl::Profile::H12, &wallet.era_budl(account, 0), 0)
            .public_key()
            .to_bytes()
            .to_vec();
    let profile = PolicyProfile::Default {
        devices: vec![(crate::crypto::scheme::SchemeId::BUDL_L5_H12.0, device)],
    };
    wallet
        .policy_account(account, &profile)
        .map_err(|e| WalletError::Format(format!("key derivation: {e}")))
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
    let password = match password_file {
        Some(path) => crate::crypto::password_seal::read_password_file(path)?,
        None => zeroize::Zeroizing::new(std::env::var("BUD_WALLET_PASSWORD").map_err(|_| {
            String::from(
                "no wallet password: pass --password-file <path> or set BUD_WALLET_PASSWORD",
            )
        })?),
    };
    crate::crypto::password_seal::check_password(&password)?;
    let raw = std::fs::read_to_string(key_file)
        .map_err(|e| format!("cannot read {}: {e}", key_file.display()))?;
    let file: KeyFile = serde_json::from_str(&raw)
        .map_err(|e| format!("{} is not a wallet key file: {e}", key_file.display()))?;
    let entropy = file.open(&password).map_err(|e| e.to_string())?;
    SigningKey::from_entropy(&entropy, file.is_legacy()).map_err(|e| e.to_string())
}

/// The key a tool signs its transactions with.
///
/// A V3 wallet signs V7 composite transactions, the only user form a
/// mainnet node admits. A legacy file opens to the V5 ML-DSA-87 key,
/// which devnet and testnet still accept.
pub enum SigningKey {
    /// A V3 account (V7 composite).
    V3(Box<crate::crypto::key_derivation::UserAccount>),
    /// A legacy V5 key.
    V5(WalletKeyPair),
}

impl SigningKey {
    /// The key of `entropy`: the V3 account `(0, 0)`, or the V5 key when the
    /// file is a legacy one.
    ///
    /// # Errors
    ///
    /// [`WalletError::Format`] when a V3 key component cannot be derived.
    pub fn from_entropy(entropy: &[u8; 32], legacy: bool) -> Result<Self, WalletError> {
        if legacy {
            return Ok(Self::V5(keypair_from_entropy(entropy)));
        }
        Ok(Self::V3(Box::new(user_account_from_entropy(
            entropy, 0, 0,
        )?)))
    }

    /// The sender address the key signs for.
    #[must_use]
    pub fn address(&self) -> Address {
        match self {
            Self::V3(account) => Address::from(account.address),
            Self::V5(key) => key.address(),
        }
    }

    /// Sign `tx` as its sender: V7 for a V3 account, V5 for a legacy key.
    ///
    /// # Errors
    ///
    /// The composite signer's refusal (a scheme the registry does not allow).
    pub fn sign(&self, tx: &mut crate::core::transaction::Transaction) -> Result<(), String> {
        match self {
            Self::V3(account) => {
                use rand::Rng;
                let mut rnd = [0u8; 32];
                rand::rng().fill_bytes(&mut rnd);
                tx.sign_v7(
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                    &account.signing,
                    &account.recovery_public_key,
                    &rnd,
                )
            }
            Self::V5(key) => {
                tx.sign_v5(key);
                Ok(())
            }
        }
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
}

impl KeyFile {
    /// Seal `entropy` under `password`.
    ///
    /// # Errors
    ///
    /// Only if the cipher refuses its own key, which it does not for a
    /// 32-byte key.
    pub fn seal(entropy: &[u8; 32], password: &str, iterations: u32) -> Result<Self, WalletError> {
        let sealed = crate::crypto::password_seal::seal(entropy, password, iterations.max(1))
            .map_err(|e| WalletError::Format(e.to_string()))?;
        Ok(Self {
            version: KEY_FILE_VERSION,
            kdf: KDF_NAME.into(),
            iterations: sealed.iterations,
            salt: hex::encode(sealed.salt),
            cipher: CIPHER_NAME.into(),
            nonce: hex::encode(sealed.nonce),
            ciphertext: hex::encode(sealed.ciphertext),
            address: Address::from(user_account_from_entropy(entropy, 0, 0)?.address).to_hex(),
        })
    }

    /// Whether this file holds a legacy V5 wallet (address of the ML-DSA-87
    /// key alone) rather than a V3 wallet.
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
        if (self.version != KEY_FILE_VERSION && self.version != LEGACY_KEY_FILE_VERSION)
            || self.kdf != KDF_NAME
            || self.cipher != CIPHER_NAME
        {
            return Err(WalletError::Format(format!(
                "version {} {}/{}",
                self.version, self.kdf, self.cipher
            )));
        }
        let decode = |field: &str, text: &str| {
            hex::decode(text).map_err(|_| WalletError::Format(format!("{field} is not hex")))
        };
        let salt = decode("salt", &self.salt)?;
        let nonce = decode("nonce", &self.nonce)?;
        let ciphertext = decode("ciphertext", &self.ciphertext)?;
        let plain = crate::crypto::password_seal::open(
            self.iterations,
            &salt,
            &nonce,
            &ciphertext,
            password,
        )
        .map_err(|e| match e {
            crate::crypto::password_seal::SealError::WrongPassword => WalletError::WrongPassword,
            crate::crypto::password_seal::SealError::Format(reason) => WalletError::Format(reason),
        })?;
        let entropy = <[u8; 32]>::try_from(plain.as_slice())
            .map_err(|_| WalletError::Format("sealed entropy length".into()))?;
        let address = if self.is_legacy() {
            keypair_from_entropy(&entropy).address()
        } else {
            Address::from(user_account_from_entropy(&entropy, 0, 0)?.address)
        };
        if Address::from_hex(&self.address).ok() != Some(address) {
            return Err(WalletError::AddressMismatch(self.address.clone()));
        }
        Ok(entropy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_chain_id_is_a_claim_not_signing_policy() {
        assert_eq!(bind_signing_chain_id(45_261, 45_261), Ok(45_261));
        let error = bind_signing_chain_id(45_260, 45_261).unwrap_err();
        assert!(error.contains("--signing-chain-id 45261"), "{error}");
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
        assert!(matches!(
            entropy_from_mnemonic(&unknown),
            Err(WalletError::UnknownWord(_))
        ));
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
                user_account_from_entropy(&entropy, 0, 0)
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
    }

    /// The V5 transfer signing hash, pinned. `crates/wallet-core`
    /// (`transfer::UnsignedTransfer`) asserts the same value, so the browser
    /// and mobile wallets sign exactly what the node verifies.
    #[test]
    fn the_v5_transfer_signing_hash_matches_the_published_vector() {
        use crate::core::transaction::{Transaction, TransactionType, SIGNATURE_VERSION_V5};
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
        tx.signature_version = SIGNATURE_VERSION_V5;
        tx.authorization = None;
        assert_eq!(
            hex::encode(tx.signing_hash()),
            "fb982bceadd9bbd150970eda0e6103abcbba874b3d3622452d8e6a0bb1c22d8e"
        );
    }

    /// The V7 composite transfer signing hash, pinned. `crates/wallet-core`
    /// asserts the same value (`the_v7_signing_hash_matches_the_node_vector`).
    #[test]
    fn the_v7_transfer_signing_hash_matches_the_published_vector() {
        use crate::core::transaction::{Transaction, TransactionType, SIGNATURE_VERSION_V7};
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
        tx.signature_version = SIGNATURE_VERSION_V7;
        tx.authorization = None;
        assert_eq!(
            hex::encode(tx.signing_hash()),
            "616f18ed47f2a635b224c368855a4e21a8fe6231b7353c6465ac32ce964de3f7"
        );
    }

    #[test]
    fn a_signed_v5_transfer_verifies() {
        use crate::core::transaction::{Transaction, TransactionType};
        let key = keypair_from_entropy(&[7u8; 32]);
        let mut tx = Transaction::new_with_chain_id(
            key.address(),
            Address::from([2u8; 32]),
            5,
            1,
            0,
            Vec::new(),
            45261,
            TransactionType::Transfer,
        );
        tx.sign_v5(&key);
        assert!(tx.verify());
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
