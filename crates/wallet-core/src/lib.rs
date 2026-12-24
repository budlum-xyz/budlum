// Unsafe lock: this crate is at 0 unsafe today. The moment an `unsafe` block
// enters, compilation FAILS (regression gate). Same policy as the main crate.
#![forbid(unsafe_code)]
//! Budlum Wallet Core: BIP39 mnemonics and account-policy signing.
//!
//! An account signs under its account policy: an Ed25519 key, an ML-DSA-87
//! key and a per-device hash key, all three over the same message
//! ([`crypto::auth_policy`], the node's own file mounted by path). The wallet
//! is [`wallet_v3::WalletV3`]; a transfer is signed with
//! [`transfer::signed_transfer_v10_json`] and verified by the node with the same
//! policy code. There is no standalone single-key signature in this crate.
//!
//! **Permissionless relayer rule (see README):** this crate is a WALLET,
//! not a RELAYER. Signed transactions are handed to any node; wallet-core
//! contains no relayer registration, stake or whitelist code.
//!
//! ## Usage
//!
//! ```rust
//! use budlum_wallet_core::wallet_v3::WalletV3;
//!
//! // Fixed entropy is suitable only for deterministic examples and tests.
//! let wallet = WalletV3::from_entropy(&[1u8; 32], "").unwrap();
//! assert_eq!(wallet.mnemonic().split_whitespace().count(), 24);
//! assert_eq!(wallet.address_list(0, 1, &[7u8; 32]).unwrap().len(), 1);
//! ```

#[cfg(test)]
mod api_surface_tests;
/// A `.bud` site's app bundle, verified against a header the page trusts.
pub mod app_bundle;
mod bip39_wordlist;
/// `.bud` recipient validation and Merkle state-proof verification.
pub mod bns;
/// Wallet-side blinded consent confirmation screen, Padme buckets, and Shamir escrow.
pub mod consent_screen;
/// The cryptographic core shared with the node: scheme registry, FIPS 204 and
/// FIPS 205 context strings, the dual-verifier facade and the account policy
/// keys. The files are the node's own (`src/crypto`), mounted by path.
pub mod crypto;
/// B.U.D. data keys under the Data Root, the same bytes the node derives.
pub mod data_root;
/// The walk from a stored trust to the checkpoint a node proves names at.
pub mod follow;
/// Dual-lane finality checkpoints and deep locks, verified without a node.
pub mod ldf;
mod privacy_crypto;
/// JSON-RPC bodies and answers for the node's public listener.
#[cfg(feature = "rpc")]
pub mod rpc;
/// The policy (`TxV10`) transfer.
pub mod transfer;
/// Pre-sign stale simulation guard, agent spending caps, and sender-bound proof nullifiers.
pub mod tx_safety;
/// The V3 wallet: 24 words, SHAKE256 branches, Address V5.
pub mod wallet_v3;

pub use privacy_crypto::{
    address_to_recipient_tag, field_from_hash, hash_from_field, is_packed, poseidon4_hash,
    privacy_commit, privacy_nullifier, DOMAIN_NULLIFIER,
};

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Wallet error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    /// Invalid mnemonic (word count, checksum).
    InvalidMnemonic(String),
    /// Invalid entropy size.
    InvalidEntropy(usize),
    /// The mnemonic word count is not one of the supported BIP39 sizes.
    InvalidWordCount(usize),
    /// Invalid seed.
    InvalidSeed,
    /// Invalid multisig policy.
    InvalidMultisigPolicy(String),
    /// Invalid social recovery policy.
    InvalidRecoveryPolicy(String),
    /// Invalid social recovery proposal.
    InvalidRecoveryProposal(String),
    /// Production entropy (CSPRNG) unavailable, fail-closed.
    ProductionEntropyUnavailable(String),
    /// Note privacy / private transfer builder error.
    InvalidPrivateTransfer(String),
    /// TEE opt-in is on but no runtime is available - fail-closed (no silent plaintext).
    TeeUnavailable(String),
    /// ML-DSA signing was refused because this legacy wallet is outside its approved role.
    SigningRefused(crypto::pq::PqError),
    /// A private transfer was requested while note privacy is off.
    NotePrivacyDisabled,
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalletError::InvalidMnemonic(m) => write!(f, "invalid mnemonic: {m}"),
            WalletError::InvalidEntropy(n) => {
                write!(f, "invalid entropy size: {n} bytes (expected 16 or 32)")
            }
            WalletError::InvalidWordCount(n) => {
                write!(f, "invalid mnemonic word count: {n} (expected 24)")
            }
            WalletError::InvalidSeed => write!(f, "invalid seed"),
            WalletError::InvalidMultisigPolicy(m) => write!(f, "invalid multisig policy: {m}"),
            WalletError::InvalidRecoveryPolicy(m) => write!(f, "invalid recovery policy: {m}"),
            WalletError::InvalidRecoveryProposal(m) => {
                write!(f, "invalid recovery proposal: {m}")
            }
            WalletError::ProductionEntropyUnavailable(m) => {
                write!(f, "production entropy unavailable: {m}")
            }
            WalletError::InvalidPrivateTransfer(m) => {
                write!(f, "invalid private transfer: {m}")
            }
            WalletError::TeeUnavailable(m) => write!(f, "TEE unavailable: {m}"),
            WalletError::SigningRefused(e) => write!(f, "wallet signing refused: {e}"),
            WalletError::NotePrivacyDisabled => write!(
                f,
                "note privacy disabled - enable WalletPrivacyConfig::note_privacy_enabled"
            ),
        }
    }
}

impl std::error::Error for WalletError {}

/// BIP39 mnemonic → entropy (entropy → checksum → mnemonic).
/// SHA256 checksum: the first (entropy_bits / 32) bits are appended as checksum.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String, WalletError> {
    let entropy_len = entropy.len();
    if entropy_len != 16 && entropy_len != 32 {
        return Err(WalletError::InvalidEntropy(entropy_len));
    }

    let entropy_bits = entropy_len * 8;
    let checksum_bits = entropy_bits / 32;
    let total_bits = entropy_bits + checksum_bits;
    let word_count = total_bits / 11;

    // SHA256 hash for checksum
    let hash = Sha256::digest(entropy);
    let checksum_byte = hash[0];

    // Build bit array: entropy bits + checksum bits
    let mut bits: Vec<u8> = Vec::with_capacity(total_bits);
    for byte in entropy {
        for i in (0u8..8).rev() {
            bits.push((*byte >> i) & 1u8);
        }
    }
    // Append checksum bits (first `checksum_bits` MSBs of hash)
    for i in (0u8..checksum_bits as u8).rev() {
        bits.push((checksum_byte >> (8 - checksum_bits + i as usize)) & 1u8);
    }

    // Convert 11-bit groups to word indices
    let mut words = Vec::with_capacity(word_count);
    for i in 0..word_count {
        let mut index = 0u16;
        for j in 0..11 {
            index = (index << 1) | (bits[i * 11 + j] as u16);
        }
        let word = bip39_wordlist::index_to_word(index as usize).ok_or_else(|| {
            WalletError::InvalidMnemonic(format!("word index {index} out of range"))
        })?;
        words.push(word);
    }
    // The bits are the entropy, one byte per bit.
    bits.zeroize();

    Ok(words.join(" "))
}

/// Normalize a BIP39 mnemonic with Unicode NFKD, ASCII lowercasing, and
/// canonical single-space word separation.
/// exposed for: the wallet crate's SDK and V3 surfaces.
#[must_use]
pub fn normalize_mnemonic_nfkd(mnemonic: &str) -> zeroize::Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    let mut decomposed: zeroize::Zeroizing<String> =
        zeroize::Zeroizing::new(mnemonic.nfkd().collect());
    // Built in place: a lowercase copy per word would leave each secret
    // word behind in freed memory.
    let mut canonical = zeroize::Zeroizing::new(String::with_capacity(decomposed.len()));
    for word in decomposed.split_whitespace() {
        if !canonical.is_empty() {
            canonical.push(' ');
        }
        canonical.extend(word.chars().map(|c| c.to_ascii_lowercase()));
    }
    decomposed.zeroize();
    canonical
}

/// BIP39 mnemonic → entropy (reverse: checksum validation + entropy extraction).
pub fn mnemonic_to_entropy(mnemonic: &str) -> Result<Vec<u8>, WalletError> {
    let normalized = normalize_mnemonic_nfkd(mnemonic);
    let words: Vec<&str> = normalized.split_whitespace().collect();
    if words.len() != 12 && words.len() != 24 {
        return Err(WalletError::InvalidMnemonic(format!(
            "expected 12 or 24 words, got {}",
            words.len()
        )));
    }

    let entropy_bits = words.len() * 32 / 3; // 128 or 256
    let checksum_bits = entropy_bits / 32; // 4 or 8
    let total_bits = entropy_bits + checksum_bits;

    // Convert words to indices. The bits are the entropy, one byte per bit:
    // they are wiped on drop, the refusals below included.
    let mut bits: zeroize::Zeroizing<Vec<u8>> =
        zeroize::Zeroizing::new(Vec::with_capacity(total_bits));
    for (position, word) in words.iter().enumerate() {
        // The refusal names the position, never the word: a mistyped word
        // is most of a secret word, and an error text ends up in logs.
        let idx = bip39_wordlist::word_to_index(word).ok_or_else(|| {
            WalletError::InvalidMnemonic(format!(
                "word {} is not a BIP39 English word",
                position + 1
            ))
        })?;
        for i in (0u8..11).rev() {
            bits.push(((idx >> i) & 1) as u8);
        }
    }

    // Extract entropy and checksum
    let mut entropy = Vec::with_capacity(entropy_bits / 8);
    for i in 0..(entropy_bits / 8) {
        let mut byte = 0u8;
        for j in 0..8 {
            byte = (byte << 1) | bits[i * 8 + j];
        }
        entropy.push(byte);
    }

    // Extract checksum
    let mut checksum = 0u8;
    for j in 0..checksum_bits {
        checksum = (checksum << 1) | bits[entropy_bits + j];
    }
    // Zeroizing a Vec empties it, so the bits are wiped after the last read.
    bits.zeroize();

    // Verify checksum
    let hash = Sha256::digest(&entropy);
    let expected_checksum = hash[0] >> (8 - checksum_bits);
    if checksum != expected_checksum {
        entropy.zeroize();
        return Err(WalletError::InvalidMnemonic(
            "checksum mismatch - invalid mnemonic".into(),
        ));
    }

    Ok(entropy)
}

/// Mobile/browser binding ABI marker.
const WALLET_BINDING_STUB_VERSION: &str = "binding-stub-v1";

/// What the mobile and browser bindings can actually do today.
///
/// The two flags used to be hard-coded `true`, which read as "mobile and
/// browser are wired up". Measured, neither was: the `uniffi_bindings` module
/// contains one function that returns this same struct, `wasm_bindings` is
/// identical, there is no `.udl` file anywhere in the tree, and
/// `#[wasm_bindgen]` appears on nothing. No wallet operation is exposed to
/// either host. The struct was describing the presence of a module, not the
/// presence of a binding.
///
/// That distinction matters because this is a capability descriptor. Something
/// reading `uniffi_mobile == true` would reasonably conclude it can call the
/// wallet from Kotlin or Swift, and it cannot. A flag that is always true
/// carries no information and a caller cannot tell the difference between "not
/// implemented" and "implemented and reporting itself".
///
/// The flags now say what is true: the feature gates compile, and no operation
/// crosses them. `bindings_are_wired` is the field to flip when a `.udl` or a
/// `#[wasm_bindgen]` export actually lands, and the gate on binding claims
/// fails if it is flipped without one.
///
/// This type is exposed for the callers of `binding_capabilities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletBindingCapabilities {
    pub stub_version: String,
    /// The `uniffi` feature exists and compiles. It exports no wallet call.
    pub uniffi_feature_compiles: bool,
    /// The `wasm` feature exists and compiles. It exports no wallet call.
    pub wasm_feature_compiles: bool,
    /// True only when a real binding surface exists: a UniFFI interface
    /// definition, or a `#[wasm_bindgen]` export of a wallet operation.
    pub bindings_are_wired: bool,
    pub exports_seed_material: bool,
}

impl WalletBindingCapabilities {
    #[must_use]
    pub fn current() -> Self {
        Self {
            stub_version: WALLET_BINDING_STUB_VERSION.to_string(),
            uniffi_feature_compiles: true,
            wasm_feature_compiles: true,
            // The browser surface is wired (`wasm_bindings::BrowserWallet`);
            // the mobile one is not: no `.udl` and no UniFFI export yet. The
            // flag claims both, so it stays false until UniFFI lands, and
            // the gate refuses it true before then.
            bindings_are_wired: false,
            exports_seed_material: false,
        }
    }
}

#[cfg(feature = "uniffi")]
pub mod uniffi_bindings {
    use super::WalletBindingCapabilities;

    /// Convenience: exposed for the host.
    #[must_use]
    pub fn binding_capabilities() -> WalletBindingCapabilities {
        WalletBindingCapabilities::current()
    }

    /// Verify a `bud_bnsProof` answer against the headers the host has
    /// verified, and return what it proves as JSON.
    ///
    /// # Errors
    ///
    /// Every refusal of [`crate::bns::verify_bns_proof`].
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn verify_bns_proof(
        name: &str,
        proof_json: &str,
        headers: &crate::bns::BnsHeaderBook,
    ) -> Result<String, String> {
        crate::bns::verify_bns_proof(name, proof_json, headers).map(|v| v.to_json())
    }

    /// Resolve `name` from the `bud_bnsGetProof` answers of the configured
    /// nodes, and return what the freshest verified answer proves as JSON.
    ///
    /// # Errors
    ///
    /// Every refusal of [`crate::bns::resolve_bns`].
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn resolve_bns(
        name: &str,
        answers: &[String],
        headers: &crate::bns::BnsHeaderBook,
    ) -> Result<String, String> {
        crate::bns::resolve_bns(name, answers, headers).map(|v| v.to_json())
    }

    /// Verify a `bud_getLdfCheckpointProof` answer against the stored trust
    /// and return the checkpoint as JSON.
    ///
    /// # Errors
    ///
    /// Every refusal of [`crate::ldf::verify_ldf_checkpoint_json`].
    pub fn verify_ldf_checkpoint(trust_json: &str, proof_json: &str) -> Result<String, String> {
        crate::ldf::verify_ldf_checkpoint_json(trust_json, proof_json)
    }

    /// Verify a checkpoint, move the trust with it and return the trust to
    /// store in place of the old one.
    ///
    /// # Errors
    ///
    /// Every refusal of [`crate::ldf::follow_checkpoint_json`].
    pub fn follow_checkpoint(trust_json: &str, proof_json: &str) -> Result<String, String> {
        crate::ldf::follow_checkpoint_json(trust_json, proof_json)
    }

    /// Follow a deep lock and return the trust to store in place of the old
    /// one.
    ///
    /// # Errors
    ///
    /// Every refusal of [`crate::ldf::follow_deep_lock_json`].
    pub fn follow_deep_lock(trust_json: &str, proof_json: &str) -> Result<String, String> {
        crate::ldf::follow_deep_lock_json(trust_json, proof_json)
    }
}

#[cfg(feature = "wasm")]
pub mod wasm_bindings {
    use super::WalletBindingCapabilities;
    use wasm_bindgen::prelude::*;

    /// Convenience: exposed for the host.
    #[must_use]
    pub fn binding_capabilities() -> WalletBindingCapabilities {
        WalletBindingCapabilities::current()
    }

    /// This type is exposed for callers of `new`, which name it in their signatures.
    ///
    /// A browser wallet: one account-policy account of a V3 wallet, signing
    /// policy (`TxV10`) transfers with its three keys.
    #[wasm_bindgen]
    pub struct BrowserWallet {
        account: crate::crypto::key_derivation::PolicyAccount,
    }

    #[wasm_bindgen]
    impl BrowserWallet {
        /// Open account `account`, index `index` of the wallet the mnemonic
        /// and password restore, as device `device` holds it: its device
        /// nonce (`device_nonce_hex`, 32 bytes the page made on this device
        /// and keeps, never in the words), the digest of the device that
        /// opened the account (`opening_device_hex`, empty when this device
        /// opened it), its device key resumed at `next_leaf`: the larger of
        /// the counter the page keeps and the device's `next_leaf` in
        /// `bud_getAuthPolicy`. A leaf signs once.
        ///
        /// # Errors
        ///
        /// An invalid mnemonic, a nonce or opening digest that is not 32
        /// bytes of hex, or a key that cannot be derived.
        #[wasm_bindgen(constructor)]
        #[allow(clippy::too_many_arguments)]
        pub fn new(
            mnemonic: &str,
            password: &str,
            account: u32,
            index: u32,
            device: u32,
            device_nonce_hex: &str,
            opening_device_hex: &str,
            next_leaf: u32,
        ) -> Result<BrowserWallet, JsError> {
            let bytes32 = |hex_text: &str, what: &str| {
                hex::decode(hex_text.trim_start_matches("0x"))
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
                    .ok_or_else(|| JsError::new(&format!("the {what} is not 32 bytes of hex")))
            };
            let nonce = bytes32(device_nonce_hex, "device nonce")?;
            let wallet = crate::wallet_v3::WalletV3::from_mnemonic(mnemonic, password)
                .map_err(|e| JsError::new(&e.to_string()))?;
            let mut account = wallet
                .account(account, index, device, &nonce, next_leaf)
                .map_err(|e| JsError::new(&e.to_string()))?;
            if !opening_device_hex.is_empty() {
                account = account.joined(bytes32(opening_device_hex, "opening device")?);
            }
            Ok(Self { account })
        }

        /// The account's Address V5, 64 hex characters.
        #[must_use]
        pub fn address(&self) -> String {
            hex::encode(self.account.address)
        }

        /// Sign a transfer under the account policy with device leaf `leaf`
        /// and 32 bytes of fresh randomness (`rnd_hex`), and return the JSON
        /// `bud_sendRawTransaction` takes. The page records `leaf + 1` as the
        /// next leaf before it sends the JSON.
        ///
        /// # Errors
        ///
        /// A recipient or randomness that is not 32 bytes of hex, or a
        /// signing refusal.
        ///
        /// This method is exposed for JavaScript: `#[wasm_bindgen]` exports
        /// only public methods.
        #[allow(clippy::too_many_arguments)]
        pub fn sign_transfer(
            &mut self,
            to_hex: &str,
            amount: u64,
            fee: u64,
            nonce: u64,
            chain_id: u64,
            timestamp_ms: u64,
            leaf: u32,
            rnd_hex: &str,
        ) -> Result<String, JsError> {
            let bytes32 = |hex_text: &str, what: &str| {
                hex::decode(hex_text.trim_start_matches("0x"))
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
                    .ok_or_else(|| JsError::new(&format!("the {what} is not 32 bytes of hex")))
            };
            let to = bytes32(to_hex, "recipient")?;
            let rnd = bytes32(rnd_hex, "randomness")?;
            let transfer = super::transfer::UnsignedTransfer {
                from: self.account.address,
                to,
                amount,
                fee,
                max_fee: fee,
                priority_fee: 0,
                nonce,
                timestamp_ms: u128::from(timestamp_ms),
                chain_id,
            };
            super::transfer::signed_transfer_v10_json(&mut self.account, &transfer, leaf, &rnd)
                .map_err(|e| JsError::new(&e))
        }
    }

    /// The headers a page has verified with its own light client. A `.bud`
    /// proof is checked against these and nothing else.
    #[wasm_bindgen]
    #[derive(Default)]
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub struct BrowserHeaderBook {
        inner: crate::bns::BnsHeaderBook,
    }

    #[wasm_bindgen]
    impl BrowserHeaderBook {
        /// An empty book.
        #[wasm_bindgen(constructor)]
        #[must_use]
        /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
        pub fn new() -> Self {
            Self::default()
        }

        /// Add a header the page has verified: its height, the `.bud`
        /// registry root it commits to as 32 bytes of hex, and its epoch.
        ///
        /// # Errors
        ///
        /// A root that is not 32 bytes of hex.
        /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
        pub fn trust(
            &mut self,
            height: u64,
            bns_root_hex: &str,
            epoch: u64,
        ) -> Result<(), JsError> {
            let clean = bns_root_hex.strip_prefix("0x").unwrap_or(bns_root_hex);
            let bytes = hex::decode(clean).map_err(|_| JsError::new("root is not hex"))?;
            let bns_root = <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| JsError::new("root is not 32 bytes"))?;
            self.inner.trust(crate::bns::TrustedBnsHeader {
                height,
                bns_root,
                epoch,
            });
            Ok(())
        }
    }

    /// One walk from the trust a page stores to the checkpoint a node proves
    /// names at. The page sends every `request()` body to the node and hands
    /// the answer to `answer()` until `request()` is undefined, stores
    /// `trust()` and calls `trust_header()`.
    /// exposed for: the browser extension (`browser-extension/light_client.js`).
    #[wasm_bindgen]
    pub struct BrowserHeaderFollower {
        inner: crate::follow::HeaderFollower,
    }

    #[wasm_bindgen]
    impl BrowserHeaderFollower {
        /// Start from the stored trust and the node's `bud_getModuleProof`
        /// answer for `bns_v1`.
        ///
        /// # Errors
        ///
        /// Every refusal of [`crate::follow::HeaderFollower::new`].
        #[wasm_bindgen(constructor)]
        pub fn new(
            trust_json: &str,
            module_answer: &str,
        ) -> Result<BrowserHeaderFollower, JsError> {
            crate::follow::HeaderFollower::new(trust_json, module_answer)
                .map(|inner| Self { inner })
                .map_err(|e| JsError::new(&e))
        }

        /// The JSON-RPC body to send next; undefined when the walk is over.
        #[must_use]
        pub fn request(&self) -> Option<String> {
            self.inner.request()
        }

        /// Take the node's answer to the last request.
        ///
        /// # Errors
        ///
        /// Every refusal of [`crate::follow::HeaderFollower::answer`].
        pub fn answer(&mut self, answer: &str) -> Result<(), JsError> {
            self.inner.answer(answer).map_err(|e| JsError::new(&e))
        }

        /// The trust to store in place of the old one.
        ///
        /// # Errors
        ///
        /// The trust does not encode.
        pub fn trust(&self) -> Result<String, JsError> {
            self.inner.trust_json().map_err(|e| JsError::new(&e))
        }

        /// Put the verified registry root into `headers` and return its
        /// height, the one to ask name proofs at.
        /// exposed for: the browser extension (`browser-extension/light_client.js`).
        ///
        /// # Errors
        ///
        /// Every refusal of [`crate::follow::HeaderFollower::header`].
        pub fn trust_header(&self, headers: &mut BrowserHeaderBook) -> Result<u64, JsError> {
            let header = self.inner.header().map_err(|e| JsError::new(&e))?;
            headers.inner.trust(header);
            Ok(header.height)
        }
    }

    /// Verify a `bud_bnsProof` answer against `headers` and return what it
    /// proves as JSON: `{"held": false, "height"}` or the record of the name.
    ///
    /// # Errors
    ///
    /// Every refusal of [`crate::bns::verify_bns_proof`].
    #[wasm_bindgen]
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn verify_bns_proof(
        name: &str,
        proof_json: &str,
        headers: &BrowserHeaderBook,
    ) -> Result<String, JsError> {
        crate::bns::verify_bns_proof(name, proof_json, &headers.inner)
            .map(|v| v.to_json())
            .map_err(|e| JsError::new(&e))
    }

    /// Resolve `name` from the `bud_bnsGetProof` answers the page fetched
    /// from its configured nodes. Returns the same JSON as
    /// [`verify_bns_proof`], for the freshest answer that verifies.
    ///
    /// # Errors
    ///
    /// Every refusal of [`crate::bns::resolve_bns`].
    #[wasm_bindgen]
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn resolve_bns(
        name: &str,
        answers: Vec<String>,
        headers: &BrowserHeaderBook,
    ) -> Result<String, JsError> {
        crate::bns::resolve_bns(name, &answers, &headers.inner)
            .map(|v| v.to_json())
            .map_err(|e| JsError::new(&e))
    }

    /// Verify the app bundle of `name` (`bud_bnsGetAppBundle`) and its
    /// proof (`bud_bnsProof`) against `headers`. Returns the bundle's
    /// digest, the manifest object and the policy as JSON; a page compares
    /// the digest with the gateway's `x-bud-app-bundle` header.
    ///
    /// # Errors
    ///
    /// Every refusal of [`crate::app_bundle::verify_app_bundle`].
    ///
    /// Convenience: a `#[wasm_bindgen]` export a browser page calls as
    /// `verify_app_bundle`; the Rust name keeps it apart from the verifier
    /// it wraps.
    #[wasm_bindgen(js_name = verify_app_bundle)]
    pub fn verify_site_app_bundle(
        name: &str,
        bundle_json: &str,
        proof_json: &str,
        headers: &BrowserHeaderBook,
    ) -> Result<String, JsError> {
        crate::app_bundle::verify_app_bundle(name, bundle_json, proof_json, &headers.inner)
            .map(|v| v.to_json())
            .map_err(|e| JsError::new(&e))
    }

    /// The `bud_sendRawTransaction` body of a signed transaction.
    #[wasm_bindgen]
    #[must_use]
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn send_raw_transaction_body(signed_json: &str) -> String {
        super::rpc::send_raw_transaction(signed_json)
    }

    /// The `bud_getNonce` body of an address.
    #[wasm_bindgen]
    #[must_use]
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn get_nonce_body(address_hex: &str) -> String {
        super::rpc::get_nonce(address_hex)
    }

    /// The `bud_chainId` body.
    #[wasm_bindgen]
    #[must_use]
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn chain_id_body() -> String {
        super::rpc::chain_id()
    }

    /// The number in a node answer (`0x` quantity or decimal).
    ///
    /// # Errors
    ///
    /// The node's error, or a result that is not a number.
    #[wasm_bindgen]
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn quantity_result(answer: &str) -> Result<u64, JsError> {
        super::rpc::quantity_result(answer).map_err(|e| JsError::new(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_size_preserves_mnemonic_word_count() {
        assert_eq!(
            entropy_to_mnemonic(&[3u8; 16]).unwrap().split(' ').count(),
            12
        );
        assert_eq!(
            entropy_to_mnemonic(&[3u8; 32]).unwrap().split(' ').count(),
            24
        );
        for len in [0, 15, 20, 31, 33] {
            assert_eq!(
                entropy_to_mnemonic(&vec![3u8; len]),
                Err(WalletError::InvalidEntropy(len))
            );
        }
    }

    #[test]
    fn mnemonic_checksum_validation_rejects_invalid() {
        let entropy = [0x5Au8; 32];
        let phrase = entropy_to_mnemonic(&entropy).unwrap();
        assert_eq!(mnemonic_to_entropy(&phrase).unwrap(), entropy.to_vec());
        let mut words: Vec<&str> = phrase.split(' ').collect();
        let last = words.len() - 1;
        words[last] = if words[last] == "abandon" {
            "ability"
        } else {
            "abandon"
        };
        assert!(matches!(
            mnemonic_to_entropy(&words.join(" ")),
            Err(WalletError::InvalidMnemonic(_))
        ));
        assert!(mnemonic_to_entropy("abandon abandon").is_err());
    }

    #[test]
    fn binding_capabilities_do_not_claim_a_wiring_that_is_absent() {
        let capabilities = WalletBindingCapabilities::current();
        assert!(!capabilities.bindings_are_wired);
        assert!(!capabilities.exports_seed_material);
        assert_eq!(capabilities.stub_version, WALLET_BINDING_STUB_VERSION);
    }

    #[cfg(feature = "uniffi")]
    #[test]
    fn binding_uniffi_feature_exports_capabilities() {
        assert_eq!(
            uniffi_bindings::binding_capabilities(),
            WalletBindingCapabilities::current()
        );
    }

    #[cfg(feature = "wasm")]
    #[test]
    fn binding_wasm_feature_exports_capabilities() {
        assert_eq!(
            wasm_bindings::binding_capabilities(),
            WalletBindingCapabilities::current()
        );
    }

    /// A V3 wallet signs a policy transfer the node's own policy verifier
    /// accepts, and a changed byte is refused: the signature is real.
    #[test]
    fn a_policy_transfer_signs_and_verifies_with_the_node_policy_code() {
        let wallet = wallet_v3::WalletV3::from_entropy(&[9u8; 32], "").unwrap();
        let mut account = wallet.account(0, 0, 0, &[1; 32], 0).unwrap();
        let transfer = transfer::UnsignedTransfer {
            from: account.address,
            to: [0x22; 32],
            amount: 5,
            fee: 1,
            max_fee: 1,
            priority_fee: 0,
            nonce: 0,
            timestamp_ms: 1,
            chain_id: 45_261,
        };
        let hash = transfer.signing_hash_v10();
        let address = account.address;
        let witness = account
            .signer
            .sign_full(
                crypto::ctx::TX_V10,
                45_261,
                &address,
                &hash,
                0,
                true,
                &[7u8; 32],
            )
            .unwrap();
        let opening = account.signer.keys().clone();
        let registry = crypto::scheme::SchemeStatusRegistry::genesis();
        let check = |payload: &[u8; 32]| {
            let mut req = crypto::auth_policy::VerifyRequest::full(
                crypto::ctx::TX_V10,
                45_261,
                &address,
                payload,
            );
            req.opening_lattice = Some(&opening.ml_dsa_87);
            crypto::auth_policy::verify_v5(&registry, &opening.view(), &req, &witness)
        };
        assert!(check(&hash).is_ok());
        let mut other = hash;
        other[0] ^= 1;
        assert!(check(&other).is_err());
    }
}
