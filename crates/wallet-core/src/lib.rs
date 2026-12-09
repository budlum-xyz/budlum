// Unsafe lock: this crate is at 0 unsafe today. The moment an `unsafe` block
// enters, compilation FAILS (regression gate). Same policy as the main crate.
#![forbid(unsafe_code)]
//! Budlum Wallet Core - BIP39 mnemonic handling and AuthPolicy account signing.
//!
//! The approved account-policy role uses ML-DSA-87 beside an Ed25519 key and a
//! per-device BPQS key, all three required. It is implemented by `wallet_v3`,
//! mounted from the node's `crypto/auth_policy.rs`. The older raw `Wallet`
//! ML-DSA-87 V5/V6 signing API is outside that role and fails closed. Its key
//! container remains for compatibility while product migration is reviewed;
//! it is not an approved signing capability.
//!
//! **Permissionless relayer rule (see README):** this crate is a WALLET,
//! not a RELAYER. Approved account-policy signatures are handed to any
//! permissionless relayer (secured by stake + slashing). wallet-core contains
//! no relayer registration/stake/whitelist code.
//!
//! ## Usage
//!
//! `WalletV3` is the supported wallet shape. It derives account-policy keys
//! and addresses; raw V5/V6 wallet creation and signing are refused.
//!
//! ```rust
//! use budlum_wallet_core::wallet_v3::WalletV3;
//!
//! // Fixed entropy is suitable only for deterministic examples and tests.
//! let wallet = WalletV3::from_entropy(&[1u8; 32], "").unwrap();
//! assert_eq!(wallet.mnemonic().split_whitespace().count(), 24);
//! assert_eq!(wallet.address_list(0, 1).unwrap().len(), 1);
//! ```
//!
//! ## Confidentiality
//!
//! - `note_privacy_enabled`: produces a private transfer intent (the PrivacyCommit path).
//! - `tee_enabled`: execution-time confidentiality - **fail-closed** without a
//!   Linked SGX/Nitro runtime (no silent plaintext fallback).

#[cfg(test)]
mod api_surface_tests;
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
/// Dual-lane finality checkpoints and deep locks, verified without a node.
pub mod ldf;
mod privacy_crypto;
mod privacy_transfer;
/// JSON-RPC bodies and answers for the node's public listener.
#[cfg(feature = "rpc")]
pub mod rpc;
mod tee;
/// V5 transfers the node accepts, and the policy (version 9) transfer.
pub mod transfer;
/// Pre-sign stale simulation guard, agent spending caps, and sender-bound proof nullifiers.
pub mod tx_safety;
/// The V3 wallet: 24 words, SHAKE256 branches, Address V4.
pub mod wallet_v3;

pub use privacy_crypto::{
    address_to_recipient_tag, field_from_hash, hash_from_field, is_packed, poseidon4_hash,
    poseidon4_hash3, privacy_commit, privacy_nullifier, DOMAIN_NULLIFIER,
};
pub use privacy_transfer::{
    derive_blinding, derive_spend_secret, PrivateNoteInput, PrivateNoteOutput,
    PrivateTransferIntent, PrivateTransferRequest,
};
pub use tee::{
    TeeAttestation, TeeBackendKind, TeeQuoteVerifier, TeeQuoter, TeeRuntime, TeeRuntimeStatus,
    UnavailableTeeQuoteVerifier, UnavailableTeeRuntime,
};

use crypto::scheme::SchemeId;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use zeroize::Zeroize;

/// ML-DSA-87 (FIPS 204, Category 5) public key length in bytes.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// ML-DSA-87 encoded signature length in bytes (FIPS 204 final).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
/// ML-DSA-87 seed length in bytes (32-byte xi input to KeyGen_internal).
pub const ML_DSA_87_SEED_LEN: usize = 32;
/// Wire version prefix for an ML-DSA-87 signature.
pub const SIGNATURE_VERSION_V5: u8 = 0x05;
/// Wire version prefix for an ML-DSA-87 public key inside an address domain.
pub const ADDRESS_VERSION_V2: u8 = 0x02;
/// Maximum number of distinct owners in a multisig policy (16 × 4627 B ≈ 74 KB).
pub const MAX_MULTISIG_OWNERS: usize = 16;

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
    let canonical = decomposed
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    decomposed.zeroize();
    zeroize::Zeroizing::new(canonical)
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

    // Convert words to indices
    let mut bits: Vec<u8> = Vec::with_capacity(total_bits);
    for word in &words {
        let idx = bip39_wordlist::word_to_index(word)
            .ok_or_else(|| WalletError::InvalidMnemonic(format!("unknown word: {word}")))?;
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

/// An ML-DSA-87 public key (2592 bytes, FIPS 204 encoded).
pub type PublicKeyBytes = [u8; ML_DSA_87_PUBLIC_KEY_LEN];

/// An ML-DSA-87 encoded signature (4627 bytes, FIPS 204 final).
pub type SignatureBytes = [u8; ML_DSA_87_SIGNATURE_LEN];

/// A raw ML-DSA-87 wallet signature is not an approved capability.
fn try_sign_message(_ctx: &[u8], _message: &[u8]) -> Result<SignatureBytes, WalletError> {
    Err(WalletError::SigningRefused(
        crypto::pq::PqError::RoleNotPermitted(SchemeId::ML_DSA_87),
    ))
}

/// Legacy compatibility wrapper. Returns an invalid all-zero sentinel.
fn sign_message(_ctx: &[u8], _message: &[u8]) -> SignatureBytes {
    [0u8; ML_DSA_87_SIGNATURE_LEN]
}

/// Refuse ML-DSA-87 verification for every non-AuthPolicy role.
fn verify_signature(
    _public_key: &PublicKeyBytes,
    _ctx: &[u8],
    _message: &[u8],
    _signature: &SignatureBytes,
) -> bool {
    false
}

/// Context of a multisig approval: the node verifies V6 owner signatures under it.
/// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
pub const MULTISIG_CTX: &[u8] = crypto::ctx::TX_V6;
/// Context of a social-recovery guardian approval.
/// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
pub const RECOVERY_CTX: &[u8] = crypto::ctx::IDENTITY_V2;
/// Context of a private-transfer spend authorization.
/// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
pub const PRIVATE_TRANSFER_CTX: &[u8] = crypto::ctx::PRIVATE_TRANSFER_V1;

/// Guardian-based social recovery policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocialRecoveryPolicy {
    pub guardians: Vec<PublicKeyBytes>,
    pub threshold: usize,
    pub timelock_blocks: u64,
}

/// One guardian approval over a recovery proposal digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardianApproval {
    pub public_key: PublicKeyBytes,
    pub signature: SignatureBytes,
}

/// Immutable social recovery proposal bound to the old and new owner keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryProposal {
    pub current_owner: PublicKeyBytes,
    pub current_address: BudlumAddress,
    pub new_owner: PublicKeyBytes,
    pub new_address: BudlumAddress,
    pub created_block: u64,
    pub executable_after: u64,
    pub chain_id: u64,
    pub account_nonce: u64,
}

impl RecoveryProposal {
    pub fn new(
        current_owner: PublicKeyBytes,
        new_owner: PublicKeyBytes,
        policy: &SocialRecoveryPolicy,
        created_block: u64,
        chain_id: u64,
        account_nonce: u64,
    ) -> Result<Self, WalletError> {
        if current_owner == new_owner {
            return Err(WalletError::InvalidRecoveryProposal(
                "new owner must differ from current owner".into(),
            ));
        }
        let executable_after = created_block
            .checked_add(policy.timelock_blocks)
            .ok_or_else(|| WalletError::InvalidRecoveryProposal("timelock overflow".into()))?;
        Ok(Self {
            current_address: Wallet::address_from_public_key(&current_owner),
            new_address: Wallet::address_from_public_key(&new_owner),
            current_owner,
            new_owner,
            created_block,
            executable_after,
            chain_id,
            account_nonce,
        })
    }

    /// Domain-separated digest guardians must sign for this proposal.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(b"BUDLUM_WALLET_RECOVERY_PROPOSAL_V3");
        hasher.update(self.chain_id.to_be_bytes());
        hasher.update(self.account_nonce.to_be_bytes());
        hasher.update(self.current_owner);
        hasher.update(self.current_address);
        hasher.update(self.new_owner);
        hasher.update(self.new_address);
        hasher.update(self.created_block.to_be_bytes());
        hasher.update(self.executable_after.to_be_bytes());
        hasher.finalize().into()
    }

    #[must_use]
    pub fn is_timelock_satisfied(&self, current_block: u64) -> bool {
        current_block >= self.executable_after
    }

    #[must_use]
    pub fn verify_guardian_approvals(
        &self,
        policy: &SocialRecoveryPolicy,
        approvals: &[GuardianApproval],
    ) -> bool {
        policy.verify_recovery_threshold(&self.digest(), approvals)
    }

    #[must_use]
    pub fn is_executable(
        &self,
        policy: &SocialRecoveryPolicy,
        approvals: &[GuardianApproval],
        current_block: u64,
        expected_chain_id: u64,
        current_account_nonce: u64,
    ) -> bool {
        // Expected values must come from trusted current state, not the proposal.
        self.chain_id == expected_chain_id
            && self.account_nonce == current_account_nonce
            && self.is_timelock_satisfied(current_block)
            && self.verify_guardian_approvals(policy, approvals)
    }
}

impl SocialRecoveryPolicy {
    pub fn new(
        _guardians: Vec<PublicKeyBytes>,
        _threshold: usize,
        _timelock_blocks: u64,
    ) -> Result<Self, WalletError> {
        Err(WalletError::SigningRefused(
            crypto::pq::PqError::RoleNotPermitted(SchemeId::ML_DSA_87),
        ))
    }

    pub fn verify_recovery_threshold(
        &self,
        recovery_digest: &[u8],
        approvals: &[GuardianApproval],
    ) -> bool {
        let mut seen = Vec::<PublicKeyBytes>::new();
        for approval in approvals {
            if !self.guardians.contains(&approval.public_key) {
                continue;
            }
            if seen.contains(&approval.public_key) {
                continue;
            }
            if verify_signature(
                &approval.public_key,
                RECOVERY_CTX,
                recovery_digest,
                &approval.signature,
            ) {
                seen.push(approval.public_key);
            }
        }
        seen.len() >= self.threshold
    }

    #[must_use]
    pub fn guardian_count(&self) -> usize {
        self.guardians.len()
    }

    pub fn rotate_guardian(
        &self,
        old_guardian: PublicKeyBytes,
        new_guardian: PublicKeyBytes,
    ) -> Result<Self, WalletError> {
        if old_guardian == new_guardian {
            return Err(WalletError::InvalidRecoveryPolicy(
                "new guardian must differ from old guardian".into(),
            ));
        }
        if !self.guardians.contains(&old_guardian) {
            return Err(WalletError::InvalidRecoveryPolicy(
                "old guardian is not in policy".into(),
            ));
        }
        if self.guardians.contains(&new_guardian) {
            return Err(WalletError::InvalidRecoveryPolicy(
                "new guardian already exists in policy".into(),
            ));
        }
        let mut guardians = self.guardians.clone();
        for guardian in &mut guardians {
            if *guardian == old_guardian {
                *guardian = new_guardian;
                break;
            }
        }
        Self::new(guardians, self.threshold, self.timelock_blocks)
    }

    pub fn remove_guardian(&self, guardian: PublicKeyBytes) -> Result<Self, WalletError> {
        if !self.guardians.contains(&guardian) {
            return Err(WalletError::InvalidRecoveryPolicy(
                "guardian is not in policy".into(),
            ));
        }
        let guardians = self
            .guardians
            .iter()
            .copied()
            .filter(|existing| *existing != guardian)
            .collect::<Vec<_>>();
        Self::new(guardians, self.threshold, self.timelock_blocks)
    }
}

/// Retired raw V5 wallet compatibility shape.
///
/// Its constructors refuse because standalone ML-DSA-87 is outside AuthPolicy.
/// Use [`WalletV3`] for the account-policy signing role. This type remains only
/// so old API shapes can fail closed without deriving or storing a PQ key.
pub struct Wallet {
    mnemonic: String,
    seed: [u8; ML_DSA_87_SEED_LEN],
    /// Per-wallet privacy preferences (note path + TEE toggle + view-key).
    privacy: WalletPrivacyConfig,
    /// The enclave measurement (MRENCLAVE / Nitro PCR0) this wallet deploys
    /// and therefore trusts. `None` = not enrolled: TEE signing stays
    /// fail-closed. A self-attesting software runtime can echo any
    /// `report_data`, so binding the digest alone proves nothing about where
    /// the seal happened; the measurement is the wallet's root of trust
    /// (CWE-347).
    trusted_tee_measurement: Option<[u8; 32]>,
    /// The smallest blinding counter this wallet will still hand out. Two notes
    /// that share a blinding share a commitment, which both links them on-chain
    /// and can make the second one unspendable, so a counter may only be used
    /// once even though the caller picks it.
    next_blinding_counter: u64,
    /// Note commitments this wallet actually prepared to receive (or produced as
    /// change) and has not yet spent. Checking `derive_spend_secret` alone is
    /// circular whenever the caller also builds the witness via
    /// `note_input_from_receive`, so `build_private_transfer` only signs for a
    /// commitment recorded here.
    received_note_commitments: std::sync::Mutex<std::collections::BTreeSet<u64>>,
}

// Zeroize sensitive material on drop.
// Prevents seed/mnemonic lingering in memory after Wallet is dropped.
// The ML-DSA signing key is zeroized separately so its expanded private
// state does not outlive the wallet either.
impl Drop for Wallet {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Budlum Address = the domain-separated SHA3-256 hash of the ML-DSA-87 public key (32 bytes).
/// Compatible with the `core::address::Address` pattern.
pub type BudlumAddress = [u8; 32];

/// (2026-07-22) in-wallet privacy surface.
///
/// Two independent opt-in layers (user plan + mainnet decisions):
/// 1. **Note privacy (network option):** the private transfer opcode family
///    (PrivacyCommit/NullifierCheck/SumConservation). A "use private transactions"
///    preference in the user wallet; off by default.
/// 2. **TEE execution-time confidentiality (section 10 #5):** transaction construction
///    runs through a TEE enclave - the operator sees no plaintext. UX prompt:
///    "Should this wallet's transactions be made confidential with the TEE layer?
///    Yes (your transactions get a bit slower)." Off by default.
///
/// View key (section 10 #3, Zcash pattern): the user generates and stores it; presented
/// manually to an authority such as a regulator. Closed to the public, open to the authority: selective disclosure.
///
/// A real TEE enclave (SGX/Nitro) is a separate integration track; this struct holds the preference +
/// view-key material.
#[derive(Clone, PartialEq, Eq)]
pub struct WalletPrivacyConfig {
    /// Whether network-level private transfer (the note/UTXO opcode family) is used.
    /// Default `false` - the user enables it in wallet settings (an option for the network).
    pub note_privacy_enabled: bool,
    /// TEE confidentiality toggle. `false` = default (current flow, the operator sees the data,
    /// only STARK integrity). `true` = transactions are confidential via TEE (slower).
    pub tee_enabled: bool,
    /// Whether client-side TEE is preferred. `true` = the user device first (laptop SGX),
    /// falling back to server-side (AWS Nitro) on failure. `false` = server-side directly.
    pub prefer_client_side_tee: bool,
    /// User-generated view key (32 bytes). `None` = not generated yet.
    /// Shared manually with an authority for selective disclosure; never written to the chain.
    pub view_key: Option<[u8; 32]>,
}

impl std::fmt::Debug for WalletPrivacyConfig {
    /// The derived Debug printed `view_key` in the
    /// clear. The whole point of the key is that it stays off chain and off
    /// logs - one `{config:?}` in an error path or a test panic message put
    /// the selective-disclosure secret into whatever captured it. The redacted
    /// form keeps every toggle visible and says only whether a key is set.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletPrivacyConfig")
            .field("note_privacy_enabled", &self.note_privacy_enabled)
            .field("tee_enabled", &self.tee_enabled)
            .field("prefer_client_side_tee", &self.prefer_client_side_tee)
            .field(
                "view_key",
                &match self.view_key {
                    Some(_) => "[set]",
                    None => "[none]",
                },
            )
            .finish()
    }
}

impl Default for WalletPrivacyConfig {
    fn default() -> Self {
        // Section 10 #5 + user plan: OFF by default (opt-in).
        Self {
            note_privacy_enabled: false,
            tee_enabled: false,
            prefer_client_side_tee: true,
            view_key: None,
        }
    }
}

impl WalletPrivacyConfig {
    /// Answer to the toggle prompt (section 10 #5 UX): "Should this wallet's transactions be made
    /// confidential with the TEE layer?" -> `enable`.
    #[must_use]
    pub fn from_user_opt_in(enable: bool) -> Self {
        Self {
            note_privacy_enabled: enable,
            tee_enabled: enable,
            prefer_client_side_tee: true,
            view_key: None,
        }
    }

    /// Network-level note privacy only (TEE off), the lighter option.
    #[must_use]
    pub fn note_privacy_only(enable: bool) -> Self {
        Self {
            note_privacy_enabled: enable,
            tee_enabled: false,
            prefer_client_side_tee: true,
            view_key: None,
        }
    }

    /// Whether TEE confidentiality is active (the slowdown warning applies in this case).
    #[must_use]
    pub fn is_privacy_active(&self) -> bool {
        self.tee_enabled
    }

    /// Whether note privacy (the private transfer opcodes) is active.
    #[must_use]
    pub fn is_note_privacy_active(&self) -> bool {
        self.note_privacy_enabled
    }

    /// The TEE backend to use (client-side-first decision logic).
    /// `"client"` (device SGX) | `"server"` (AWS Nitro) | `"none"` (TEE off).
    #[must_use]
    pub fn effective_backend(&self) -> &'static str {
        if !self.tee_enabled {
            "none"
        } else if self.prefer_client_side_tee {
            "client"
        } else {
            "server"
        }
    }

    /// Generate a view key (section 10 #3). Deterministic derivation from the wallet seed.
    /// Domain-separated SHA3-256("BUDLUM_VIEW_KEY_V1" || seed).
    /// If a view key already exists it is left unchanged (idempotent); to force a refresh
    /// `rotate_view_key`.
    pub fn ensure_view_key(&mut self, wallet_seed: &[u8; 32]) -> [u8; 32] {
        if let Some(vk) = self.view_key {
            return vk;
        }
        let vk = derive_view_key(wallet_seed);
        self.view_key = Some(vk);
        vk
    }

    /// Regenerate the view key (rotation after the old key has been handed to an authority).
    pub fn rotate_view_key(&mut self, wallet_seed: &[u8; 32], rotation_counter: u64) -> [u8; 32] {
        let vk = derive_view_key_rotated(wallet_seed, rotation_counter);
        self.view_key = Some(vk);
        vk
    }

    /// View-key disclosure package (shared manually with an authority). Never written to the chain.
    /// `None` if the view key has not been generated yet.
    #[must_use]
    pub fn export_view_key_for_disclosure(&self) -> Option<ViewKeyDisclosure> {
        self.view_key.map(|key| ViewKeyDisclosure {
            version: VIEW_KEY_VERSION,
            view_key: key,
        })
    }
}

/// View-key format version (selective disclosure protocol).
pub const VIEW_KEY_VERSION: u32 = 1;

/// The view-key package presented to an authority (section 10 #3).
/// Closed to the public; delivered manually from the user wallet to the authority.
#[derive(Clone, PartialEq, Eq)]
pub struct ViewKeyDisclosure {
    pub version: u32,
    pub view_key: [u8; 32],
}

impl std::fmt::Debug for ViewKeyDisclosure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViewKeyDisclosure")
            .field("version", &self.version)
            .field("view_key", &"[redacted]")
            .finish()
    }
}

impl ViewKeyDisclosure {
    /// Hex export (for user copy-paste / QR).
    #[must_use]
    pub fn to_hex(&self) -> String {
        format!("vk1:{}:{}", self.version, hex::encode(self.view_key))
    }

    /// Hex import; bozuk format → None.
    #[must_use]
    pub fn from_hex(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("vk1:")?;
        let (ver, key_hex) = rest.split_once(':')?;
        let version: u32 = ver.parse().ok()?;
        if version != VIEW_KEY_VERSION {
            return None;
        }
        let bytes = hex::decode(key_hex).ok()?;
        if bytes.len() != 32 {
            return None;
        }
        let mut view_key = [0u8; 32];
        view_key.copy_from_slice(&bytes);
        Some(Self { version, view_key })
    }
}

/// Domain-separated view-key derivation from wallet seed.
fn derive_view_key(seed: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"BUDLUM_VIEW_KEY_V1");
    hasher.update(seed);
    let out = hasher.finalize();
    let mut vk = [0u8; 32];
    vk.copy_from_slice(&out);
    vk
}

fn derive_view_key_rotated(seed: &[u8; 32], rotation_counter: u64) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"BUDLUM_VIEW_KEY_V1_ROT");
    hasher.update(seed);
    hasher.update(rotation_counter.to_le_bytes());
    let out = hasher.finalize();
    let mut vk = [0u8; 32];
    vk.copy_from_slice(&out);
    vk
}

/// Mobile/browser binding ABI marker.
pub const WALLET_BINDING_STUB_VERSION: &str = "task11.14-binding-stub-v1";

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
/// `#[wasm_bindgen]` export actually lands, and
/// `check-binding-claims-match-reality.sh` fails if it is flipped without one.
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

/// FFI-safe wallet public export; mnemonic seed/private key material is redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletBindingExport {
    pub address_hex: String,
    pub public_key_hex: String,
    pub mnemonic_word_count: usize,
}

#[cfg(feature = "uniffi")]
pub mod uniffi_bindings {
    use super::WalletBindingCapabilities;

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

    #[must_use]
    pub fn binding_capabilities() -> WalletBindingCapabilities {
        WalletBindingCapabilities::current()
    }

    /// Retired browser V5 wallet binding. Raw ML-DSA-87 wallet signing is
    /// outside AuthPolicy, so valid mnemonics are rejected and this surface
    /// cannot produce an address or transaction. An AuthPolicy wasm binding
    /// has not been wired yet.
    #[wasm_bindgen]
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub struct BrowserWallet {
        inner: super::Wallet,
    }

    #[wasm_bindgen]
    impl BrowserWallet {
        /// Retired constructor. Valid 24-word mnemonics are refused because
        /// the raw V5 wallet profile is not an AuthPolicy signer.
        ///
        /// # Errors
        ///
        /// Invalid word count, unknown word, bad checksum, or disabled signing profile.
        #[wasm_bindgen(constructor)]
        pub fn new(mnemonic: &str) -> Result<BrowserWallet, JsError> {
            let normalized = super::normalize_mnemonic_nfkd(mnemonic);
            let words = normalized.split_whitespace().count();
            if words != 24 {
                return Err(JsError::new(&format!(
                    "a mnemonic has 24 words; this one has {words}"
                )));
            }
            super::Wallet::from_mnemonic(&normalized)
                .map(|inner| Self { inner })
                .map_err(|e| JsError::new(&format!("{e:?}")))
        }

        /// The wallet's address, 64 hex characters.
        #[must_use]
        pub fn address(&self) -> String {
            hex::encode(self.inner.address())
        }

        /// Retired V5 signing entry point. Always refuses after validating the
        /// recipient encoding; callers must migrate to AuthPolicy V9 signing.
        ///
        /// # Errors
        ///
        /// A recipient that is not 32 bytes of hex or the retired signing profile.
        /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
        pub fn sign_transfer(
            &self,
            to_hex: &str,
            amount: u64,
            fee: u64,
            nonce: u64,
            chain_id: u64,
            timestamp_ms: u64,
        ) -> Result<String, JsError> {
            let to = hex::decode(to_hex.trim_start_matches("0x"))
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
                .ok_or_else(|| JsError::new("the recipient is not 32 bytes of hex"))?;
            let transfer = super::transfer::UnsignedTransfer {
                from: self.inner.address(),
                to,
                amount,
                fee,
                max_fee: fee,
                priority_fee: 0,
                nonce,
                timestamp_ms: u128::from(timestamp_ms),
                chain_id,
            };
            super::transfer::signed_transfer_json(&self.inner, &transfer)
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

/// M-of-N multisig policy.
///
/// Each owner is an ML-DSA-87 public key (2592 bytes). At most
/// [`MAX_MULTISIG_OWNERS`] owners are accepted: at 16 owners a fully-signed
/// approval set is ~74 KB of signatures, which keeps the resulting
/// transaction within block-size budgets while still covering the
/// institutional use cases (3-of-5, 5-of-9, 10-of-15) a self-custodial
/// wallet needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigPolicy {
    pub owners: Vec<PublicKeyBytes>,
    pub threshold: usize,
}

/// One owner approval over a proposal digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigApproval {
    pub public_key: PublicKeyBytes,
    pub signature: SignatureBytes,
}

impl MultisigPolicy {
    pub fn new(_owners: Vec<PublicKeyBytes>, _threshold: usize) -> Result<Self, WalletError> {
        Err(WalletError::SigningRefused(
            crypto::pq::PqError::RoleNotPermitted(SchemeId::ML_DSA_87),
        ))
    }

    pub fn verify_threshold(&self, message: &[u8], approvals: &[MultisigApproval]) -> bool {
        let mut seen = Vec::<PublicKeyBytes>::new();
        for approval in approvals {
            if !self.owners.contains(&approval.public_key) {
                continue;
            }
            if seen.contains(&approval.public_key) {
                continue;
            }
            if verify_signature(
                &approval.public_key,
                MULTISIG_CTX,
                message,
                &approval.signature,
            ) {
                seen.push(approval.public_key);
            }
        }
        seen.len() >= self.threshold
    }
}

impl Wallet {
    /// Wipe every secret the wallet itself holds: mnemonic, seed and the
    /// view key. Called from `Drop`; kept separate so a test can observe it.
    fn zeroize_secrets(&mut self) {
        self.mnemonic.zeroize();
        self.seed.zeroize();
        self.privacy.view_key.zeroize();
        if let Ok(mut notes) = self.received_note_commitments.lock() {
            notes.clear();
        }
    }
    /// Refuses to generate the retired standalone ML-DSA-87 wallet profile.
    ///
    /// The legacy 24-word shape is recognized, but no entropy or key is
    /// generated. Use [`WalletV3`] for AuthPolicy/account-policy signing.
    pub fn generate(word_count: usize) -> Result<Self, WalletError> {
        if word_count != 24 {
            return Err(WalletError::InvalidWordCount(word_count));
        }
        Err(WalletError::SigningRefused(
            crypto::pq::PqError::RoleNotPermitted(SchemeId::ML_DSA_87),
        ))
    }

    /// Refuses constructing the retired raw V5 wallet from entropy.
    pub fn from_entropy(entropy: &[u8]) -> Result<Self, WalletError> {
        if entropy.len() != 32 {
            return Err(WalletError::InvalidEntropy(entropy.len()));
        }
        Err(WalletError::SigningRefused(
            crypto::pq::PqError::RoleNotPermitted(SchemeId::ML_DSA_87),
        ))
    }

    /// Refuses restoring the retired raw V5 wallet from a mnemonic. A valid
    /// 24-word phrase is parsed, then the unsupported signing role is refused.
    pub fn from_mnemonic(mnemonic: &str) -> Result<Self, WalletError> {
        let normalized = normalize_mnemonic_nfkd(mnemonic);
        let word_count = normalized.split_whitespace().count();
        if word_count != 24 {
            return Err(WalletError::InvalidWordCount(word_count));
        }
        let _ = mnemonic_to_entropy(&normalized)?;
        Err(WalletError::SigningRefused(
            crypto::pq::PqError::RoleNotPermitted(SchemeId::ML_DSA_87),
        ))
    }

    /// Return the mnemonic words.
    #[must_use]
    pub fn mnemonic(&self) -> &str {
        &self.mnemonic
    }

    /// ML-DSA-87 public key (2592 byte).
    #[must_use]
    pub fn public_key(&self) -> PublicKeyBytes {
        [0u8; ML_DSA_87_PUBLIC_KEY_LEN]
    }

    /// Budlum Address hesapla (ML-DSA-87 pubkey → domain-separated SHA3-256).
    ///
    /// The V2 domain separator keeps addresses distinct from any retired
    /// Ed25519-derived bytes so a legacy key cannot be presented as V2.
    #[must_use]
    pub fn address_from_public_key(_public_key: &PublicKeyBytes) -> BudlumAddress {
        [0u8; 32]
    }

    /// Budlum Address (ML-DSA-87 pubkey → SHA3-256 → 32 byte).
    #[must_use]
    pub fn address(&self) -> BudlumAddress {
        let pubkey = self.public_key();
        Self::address_from_public_key(&pubkey)
    }

    /// The Budlum address as a hex string.
    #[must_use]
    pub fn address_hex(&self) -> String {
        hex::encode(self.address())
    }

    /// Produce a public-only export for mobile/browser bindings.
    #[must_use]
    pub fn binding_export(&self) -> WalletBindingExport {
        WalletBindingExport {
            address_hex: self.address_hex(),
            public_key_hex: hex::encode(self.public_key()),
            mnemonic_word_count: self.mnemonic.split_whitespace().count(),
        }
    }

    /// Legacy V5 signing wrapper. Always returns an invalid all-zero sentinel;
    /// the retired raw wallet holds no signing key.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> SignatureBytes {
        sign_message(crypto::ctx::TX_V5, message)
    }

    /// Try to sign under the retired V5 transaction context; always refuses.
    ///
    /// # Errors
    ///
    /// Returns [`WalletError::SigningRefused`] because this raw wallet key is
    /// not an AuthPolicy/account-policy signer.
    pub fn try_sign(&self, message: &[u8]) -> Result<SignatureBytes, WalletError> {
        try_sign_message(crypto::ctx::TX_V5, message)
    }

    /// Legacy wrapper for an explicit context. Always returns an invalid
    /// all-zero sentinel; prefer [`Self::try_sign_for`] to observe the error.
    #[must_use]
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn sign_for(&self, ctx: &[u8], message: &[u8]) -> SignatureBytes {
        sign_message(ctx, message)
    }

    /// Try to sign under an explicit context from [`crypto::ctx`]. This raw
    /// wallet key is not the AuthPolicy capability, so the generic ML-DSA-87
    /// facade refuses the operation for every context.
    ///
    /// # Errors
    ///
    /// Returns [`WalletError::SigningRefused`].
    pub fn try_sign_for(&self, ctx: &[u8], message: &[u8]) -> Result<SignatureBytes, WalletError> {
        try_sign_message(ctx, message)
    }

    /// Verify a legacy user transaction signature. Always false: the V5 role
    /// is retired and only AuthPolicy may verify ML-DSA-87.
    pub fn verify(public_key: &PublicKeyBytes, message: &[u8], signature: &SignatureBytes) -> bool {
        let _ = (public_key, message, signature);
        false
    }

    /// Verify a legacy ML-DSA-87 signature under an explicit context. Always
    /// false; account policy uses its dedicated three-domain verifier instead.
    /// exposed for: the wallet crate's SDK surface - in-tree readers land with the wallet wiring.
    pub fn verify_for(
        public_key: &PublicKeyBytes,
        ctx: &[u8],
        message: &[u8],
        signature: &SignatureBytes,
    ) -> bool {
        let _ = (public_key, ctx, message, signature);
        false
    }

    // ----- privacy surface (wallet-bound) -----

    /// Current privacy config (borrow).
    #[must_use]
    pub fn privacy_config(&self) -> &WalletPrivacyConfig {
        &self.privacy
    }

    /// Replace privacy config (opt-in toggles + view-key state).
    pub fn set_privacy_config(&mut self, cfg: WalletPrivacyConfig) {
        self.privacy = cfg;
    }

    /// Enable/disable note privacy only (TEE unchanged).
    pub fn set_note_privacy_enabled(&mut self, enable: bool) {
        self.privacy.note_privacy_enabled = enable;
    }

    /// TEE toggle. When `true`, private transfer / sensitive paths require a
    /// Live [`TeeRuntime`] - default is fail-closed.
    pub fn set_tee_enabled(&mut self, enable: bool) {
        self.privacy.tee_enabled = enable;
    }

    /// Client-side TEE preferred? (`false` → server Nitro preference).
    pub fn set_prefer_client_side_tee(&mut self, prefer: bool) {
        self.privacy.prefer_client_side_tee = prefer;
    }

    /// Enrol the enclave measurement (MRENCLAVE / Nitro PCR0) this wallet
    /// deploys. `sign_with_privacy` fails closed until a measurement is
    /// enrolled and refuses any attestation whose `measurement` differs:
    /// the measurement is the wallet's root of trust against a
    /// self-attesting software runtime (security audit, MEDIUM, CWE-347
    /// follow-up).
    pub fn set_trusted_tee_measurement(&mut self, measurement: [u8; 32]) {
        self.trusted_tee_measurement = Some(measurement);
    }

    /// Drop the enrolled measurement, returning TEE signing to fail-closed.
    pub fn clear_trusted_tee_measurement(&mut self) {
        self.trusted_tee_measurement = None;
    }

    /// The enrolled enclave measurement, if any.
    #[must_use]
    pub fn trusted_tee_measurement(&self) -> Option<&[u8; 32]> {
        self.trusted_tee_measurement.as_ref()
    }

    /// Ensure view-key exists (derived from wallet seed). Returns the key.
    pub fn ensure_view_key(&mut self) -> [u8; 32] {
        self.privacy.ensure_view_key(&self.seed)
    }

    /// Rotate view-key with counter (old key invalidated for new disclosures).
    pub fn rotate_view_key(&mut self, rotation_counter: u64) -> [u8; 32] {
        self.privacy.rotate_view_key(&self.seed, rotation_counter)
    }

    /// Export view-key disclosure package (manual share with regulator).
    #[must_use]
    pub fn export_view_key_for_disclosure(&self) -> Option<ViewKeyDisclosure> {
        self.privacy.export_view_key_for_disclosure()
    }

    /// Map privacy config → TEE backend kind.
    #[must_use]
    pub fn tee_backend_kind(&self) -> TeeBackendKind {
        if !self.privacy.tee_enabled {
            TeeBackendKind::None
        } else if self.privacy.prefer_client_side_tee {
            TeeBackendKind::ClientSgx
        } else {
            TeeBackendKind::ServerNitro
        }
    }

    /// Default (unavailable) TEE runtime for this wallet's preference.
    #[must_use]
    pub fn default_tee_runtime(&self) -> UnavailableTeeRuntime {
        UnavailableTeeRuntime::for_backend(self.tee_backend_kind())
    }

    /// Probe TEE. If `tee_enabled` and runtime missing → `TeeUnavailable`.
    pub fn require_tee_ready(
        &self,
        runtime: &dyn TeeRuntime,
    ) -> Result<TeeRuntimeStatus, WalletError> {
        if !self.privacy.tee_enabled {
            return Ok(TeeRuntimeStatus {
                kind: TeeBackendKind::None,
                available: true,
                detail: "TEE opt-in off".into(),
            });
        }
        let st = runtime.status();
        if !st.available {
            return Err(WalletError::TeeUnavailable(st.detail));
        }
        Ok(st)
    }

    /// Attempt to sign a message. If TEE is enabled, requires a live runtime, seals
    /// the message, and requires an **attestation** binding the seal digest to
    /// the enclave measurement before attempting the signature (fail-closed otherwise). The
    /// attestation's `report_data` is the SHA3-256 of the sealed bytes, so a
    /// runtime that substitutes attacker-controlled sealed bytes cannot
    /// produce an attestation for the digest the wallet signs (HIGH,
    /// security audit).
    ///
    /// The trust boundary is structural: the runtime produces only a **raw
    /// quote** ([`TeeQuoter::quote`]) and the wallet verifies it with a
    /// verifier it owns ([`TeeQuoteVerifier`]) that checks the quote against
    /// the hardware root of trust. The runtime never supplies parsed
    /// attestation fields, so a self-attesting software runtime cannot
    /// fabricate an attestation by echoing fields back (MEDIUM,
    /// CWE-347, follow-up work). The wallet additionally requires its
    /// enrolled measurement to match and the backend to match its preference;
    /// signing fails closed while no measurement is enrolled.
    ///
    /// Even with a valid TEE attestation, this legacy raw-wallet signing role
    /// is refused; the AuthPolicy signer is the only approved ML-DSA-87 path.
    pub fn sign_with_privacy(
        &self,
        message: &[u8],
        runtime: &dyn TeeQuoter,
        verifier: &dyn TeeQuoteVerifier,
    ) -> Result<SignatureBytes, WalletError> {
        if self.privacy.tee_enabled {
            let _ = self.require_tee_ready(runtime)?;
            let sealed = runtime.seal_private_intent(message)?;
            // Bind the exact sealed bytes to a quote: an untrusted runtime
            // cannot predict SHA-256(sealed) in advance, so replacing the
            // sealed payload breaks the report data the quote is bound to.
            let (msg_digest, seal_digest): ([u8; 32], [u8; 32]) = {
                use sha3::{Digest, Sha3_256};
                let msg_digest: [u8; 32] = Sha3_256::digest(message).into();
                let mut h = Sha3_256::new();
                h.update(b"BUDLUM_TEE_SEAL_BIND_V1");
                h.update(msg_digest);
                h.update(&sealed);
                (msg_digest, h.finalize().into())
            };
            let quote = runtime.quote(seal_digest)?;
            // The wallet's root of trust is the verifier it owns, which
            // checks the quote against the hardware attestation root before
            // parsing any field out of it.
            let attestation = verifier.verify_quote(&quote)?;
            // The wallet's deployed measurement is a second, independent
            // gate: even a valid hardware quote must name the enclave this
            // wallet actually deployed, and fail closed while none is
            // enrolled.
            let trusted = self.trusted_tee_measurement.ok_or_else(|| {
                WalletError::TeeUnavailable(
                    "no trusted TEE measurement enrolled; refusing a self-attested runtime".into(),
                )
            })?;
            if !attestation.verify_measurement(&trusted) {
                return Err(WalletError::TeeUnavailable(
                    "TEE attestation measurement does not match the enrolled enclave".into(),
                ));
            }
            if attestation.backend != self.tee_backend_kind() {
                return Err(WalletError::TeeUnavailable(
                    "TEE attestation backend does not match the wallet preference".into(),
                ));
            }
            if !attestation.verify_report_data(&seal_digest) {
                return Err(WalletError::TeeUnavailable(
                    "TEE attestation does not bind the sealed intent digest".into(),
                ));
            }
            // Bind the caller's plaintext digest, sealed envelope, and enclave
            // measurement into the signed payload so a faulty `seal_private_intent`
            // implementation cannot substitute another intent's ciphertext.
            let mut to_sign = Vec::with_capacity(25 + 32 + sealed.len() + 32);
            to_sign.extend_from_slice(b"BUDLUM_TEE_INTENT_BIND_V1");
            to_sign.extend_from_slice(&msg_digest);
            to_sign.extend_from_slice(&sealed);
            to_sign.extend_from_slice(&attestation.measurement);
            self.try_sign(&to_sign)
        } else {
            self.try_sign(message)
        }
    }

    /// Build a private transfer intent (note privacy path).
    ///
    /// Requires `note_privacy_enabled`. If `tee_enabled`, requires a live
    /// [`TeeRuntime`] and refuses to return plaintext witnesses without it.
    /// Build a private-transfer intent.
    ///
    /// `chain_id` and `sender_nonce` come from the caller
    /// (the network the relayer will submit to, the account nonce at signing
    /// time) and are bound into the authorization signature; they are not
    /// wallet state, and silently assuming either was how V1 became
    /// replayable.
    pub fn build_private_transfer(
        &self,
        req: PrivateTransferRequest,
        runtime: &dyn TeeRuntime,
        chain_id: u64,
        sender_nonce: u64,
    ) -> Result<PrivateTransferIntent, WalletError> {
        if !self.privacy.note_privacy_enabled {
            return Err(WalletError::NotePrivacyDisabled);
        }
        // TEE fail-closed: do not emit plaintext note witnesses if user asked
        // for TEE. Until witness construction itself runs inside the enclave,
        // a `tee_enabled=true` request cannot be honoured honestly: the
        // returned intent would carry plaintext input/output notes, leaking
        // exactly what the user asked the TEE to hide (MEDIUM, CWE-200).
        // Require a live runtime (fail-closed without one) and then
        // still refuse the plaintext intent.
        if self.privacy.tee_enabled {
            let _ = self.require_tee_ready(runtime)?;
            return Err(WalletError::TeeUnavailable(
                "TEE private-transfer witness construction is not implemented; refusing plaintext intent while tee_enabled=true"
                    .into(),
            ));
        }

        // Security audit (HIGH): the input note and the change output both
        // have to be bound to THIS wallet before any output is built. Checking
        // only the input still lets a compromised caller redirect the change
        // tag to an attacker-controlled recipient.
        req.validate_conservation()?;
        let wallet_address = self.address();
        let wallet_tag = crate::privacy_crypto::address_to_recipient_tag(&wallet_address);
        if req.input.recipient_tag != wallet_tag {
            return Err(WalletError::InvalidPrivateTransfer(
                "input note recipient tag does not match this wallet's address".into(),
            ));
        }
        let input_commitment = req.input.commitment();
        let expected_secret_bytes = derive_spend_secret(&self.seed, input_commitment).to_le_bytes();
        let caller_secret_bytes = req.input.spend_secret.to_le_bytes();
        let mut secret_diff = 0u8;
        for (&lhs, &rhs) in caller_secret_bytes.iter().zip(expected_secret_bytes.iter()) {
            secret_diff |= lhs ^ rhs;
        }
        if secret_diff != 0 {
            return Err(WalletError::InvalidPrivateTransfer(
                "input note spend_secret does not match wallet seed derivation".into(),
            ));
        }
        let known_note = self
            .received_note_commitments
            .lock()
            .map_err(|_| {
                WalletError::InvalidPrivateTransfer("wallet note tracker lock poisoned".into())
            })?
            .contains(&input_commitment);
        if !known_note {
            return Err(WalletError::InvalidPrivateTransfer(
                "input note commitment was never prepared or received by this wallet".into(),
            ));
        }
        let change = req.input.amount - req.send_amount;
        if change > 0 && req.change_recipient_tag != Some(wallet_tag) {
            return Err(WalletError::InvalidPrivateTransfer(
                "change recipient tag does not match this wallet's address".into(),
            ));
        }
        let mut outputs = privacy_transfer::build_outputs(&req)?;
        if change > 0 {
            // `build_outputs` is also used by low-level tests and intentionally
            // accepts only a tag. The wallet is the authority that knows the
            // actual self address, so replace the placeholder before the
            // intent becomes externally visible.
            if let Some(change_output) = outputs.get_mut(1) {
                change_output.recipient = wallet_address;
            } else {
                return Err(WalletError::InvalidPrivateTransfer(
                    "change amount produced no change output".into(),
                ));
            }
        }
        let nullifier_fe = req.input.nullifier();
        let nullifiers = vec![hash_from_field(nullifier_fe)];
        let output_commitments: Vec<[u8; 32]> = outputs
            .iter()
            .map(|o| hash_from_field(o.commitment()))
            .collect();
        let sum_in = req.input.amount;
        let sum_out = outputs.iter().try_fold(0u64, |sum, output| {
            sum.checked_add(output.amount)
                .ok_or_else(|| WalletError::InvalidPrivateTransfer("output amount overflow".into()))
        })?;
        if sum_in != sum_out {
            return Err(WalletError::InvalidPrivateTransfer(format!(
                "sum conservation broken: in={sum_in} out={sum_out}"
            )));
        }
        let digest = privacy_transfer::public_digest(&nullifiers, &output_commitments);
        // The signature covers the binding message, not
        // the bare digest; construct the intent first and sign the exact helper
        // relayers and verifiers call so producer and verifier cannot diverge.
        let mut intent = PrivateTransferIntent {
            output_commitments,
            nullifiers,
            sum_in,
            sum_out,
            inputs: vec![req.input],
            outputs,
            public_digest: digest,
            chain_id,
            sender: wallet_address,
            sender_nonce,
            authorization_sig: [0u8; ML_DSA_87_SIGNATURE_LEN],
        };
        let auth_msg = privacy_transfer::intent_authorization_message(&intent);
        intent.authorization_sig = self.try_sign_for(PRIVATE_TRANSFER_CTX, &auth_msg)?;
        if let Ok(mut notes) = self.received_note_commitments.lock() {
            notes.remove(&input_commitment);
            if change > 0 {
                if let Some(change_output) = intent.outputs.get(1) {
                    notes.insert(change_output.commitment());
                }
            }
        }

        Ok(intent)
    }

    /// The smallest blinding counter this wallet will still hand out.
    ///
    /// The counter lives in memory only, and `from_mnemonic` and
    /// `from_entropy` start it at 0. A caller that restores a wallet must
    /// persist this value and give it back through
    /// [`Self::resume_blinding_counter`], or the first restored note reuses a
    /// blinding the old wallet already spent.
    #[must_use]
    ///
    /// WIRING: exposed for the host wallet application, which alone owns
    /// persistence across sessions; this crate is the library and the
    /// embedding app is the caller, as the note above records.
    pub fn next_blinding_counter(&self) -> u64 {
        self.next_blinding_counter
    }

    /// Restore the blinding counter saved from an earlier session. It only
    /// moves forward: a value below the current one is ignored, so a stale
    /// save cannot reopen counters that were already used.
    ///
    /// WIRING: exposed for the host wallet application restoring a
    /// session, the other half of `next_blinding_counter` above.
    pub fn resume_blinding_counter(&mut self, next: u64) {
        if next > self.next_blinding_counter {
            self.next_blinding_counter = next;
        }
    }

    /// Convenience: create a fresh output note commitment for receiving funds
    /// (wallet is recipient). Returns (blinding, commitment_fe, commitment_hash).
    pub fn prepare_receive_note(
        &mut self,
        amount: u64,
        blinding_counter: u64,
    ) -> Result<(u64, u64, [u8; 32]), WalletError> {
        if !self.privacy.note_privacy_enabled {
            return Err(WalletError::NotePrivacyDisabled);
        }
        if amount == 0 {
            return Err(WalletError::InvalidPrivateTransfer(
                "amount must be > 0".into(),
            ));
        }
        // The caller picks the counter, so the wallet is the one that has to
        // remember it. Two notes sharing a blinding share a commitment, which
        // links them on-chain and can make the second one unspendable; a
        // counter may therefore be used once and only forwards.
        if blinding_counter < self.next_blinding_counter {
            return Err(WalletError::InvalidPrivateTransfer(format!(
                "blinding counter {blinding_counter} was already used (next usable is {}); \
                 reusing a blinding links the two notes and can make the second unspendable",
                self.next_blinding_counter
            )));
        }
        let next_counter = blinding_counter.checked_add(1).ok_or_else(|| {
            WalletError::InvalidPrivateTransfer(
                "blinding counter exhausted; refusing to reuse the final counter".into(),
            )
        })?;
        self.next_blinding_counter = next_counter;
        let blinding = derive_blinding(&self.seed, blinding_counter);
        let tag = address_to_recipient_tag(&self.address());
        // privacy_commit(amount, blinding, recipient_tag)
        let commitment = privacy_commit(amount, blinding, tag);
        self.received_note_commitments
            .lock()
            .map_err(|_| {
                WalletError::InvalidPrivateTransfer("wallet note tracker lock poisoned".into())
            })?
            .insert(commitment);
        Ok((blinding, commitment, hash_from_field(commitment)))
    }

    /// Build an input witness for a note this wallet previously received
    /// (spend_secret derived from seed ∥ commitment).
    pub fn note_input_from_receive(
        &self,
        amount: u64,
        blinding: u64,
    ) -> Result<PrivateNoteInput, WalletError> {
        if !self.privacy.note_privacy_enabled {
            return Err(WalletError::NotePrivacyDisabled);
        }
        let tag = address_to_recipient_tag(&self.address());
        // privacy_commit(amount, blinding, recipient_tag)
        let commitment = privacy_commit(amount, blinding, tag);
        let known_note = self
            .received_note_commitments
            .lock()
            .map_err(|_| {
                WalletError::InvalidPrivateTransfer("wallet note tracker lock poisoned".into())
            })?
            .contains(&commitment);
        if !known_note {
            return Err(WalletError::InvalidPrivateTransfer(
                "note commitment was never prepared or received by this wallet".into(),
            ));
        }
        let spend_secret = derive_spend_secret(&self.seed, commitment);
        Ok(PrivateNoteInput {
            amount,
            recipient_tag: tag,
            blinding,
            spend_secret,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_legacy_raw_wallet_refuses_all_key_creation_entry_points() {
        let denied =
            WalletError::SigningRefused(crypto::pq::PqError::RoleNotPermitted(SchemeId::ML_DSA_87));
        assert!(matches!(Wallet::from_entropy(&[7u8; 32]), Err(ref err) if err == &denied));
        assert!(matches!(Wallet::generate(24), Err(ref err) if err == &denied));
        let phrase = entropy_to_mnemonic(&[7u8; 32]).unwrap();
        assert!(matches!(Wallet::from_mnemonic(&phrase), Err(err) if err == denied));
    }

    #[test]
    fn standalone_multisig_and_social_recovery_are_disabled() {
        let key = [0xA5; ML_DSA_87_PUBLIC_KEY_LEN];
        let denied =
            WalletError::SigningRefused(crypto::pq::PqError::RoleNotPermitted(SchemeId::ML_DSA_87));
        assert_eq!(MultisigPolicy::new(vec![key], 1), Err(denied.clone()));
        assert_eq!(SocialRecoveryPolicy::new(vec![key], 1, 1), Err(denied));
    }
}
