//! Key derivation.
//!
//! A wallet holds 256 bits of entropy (24 words) and an optional password. One
//! root secret is derived from both, and every key branch is derived from the
//! root with SHAKE256 under its own tag:
//!
//! ```text
//! E                = SHAKE256("BDLM_KDF_ROOT_V1"       || entropy || NFKD(password), 64)
//! xi_mldsa87(a, i) = SHAKE256("BDLM_KDF_MLDSA87_V1"    || E || u32 a || u32 i, 32)
//! seed_ed(a, i)    = SHAKE256("BDLM_KDF_ED25519_V1"    || E || u32 a || u32 i, 32)
//! seed_slh(a, i)   = SHAKE256("BDLM_KDF_SLHDSA256S_V1" || E || u32 a || u32 i, 96)
//! seed_xwing(a, i) = SHAKE256("BDLM_KDF_XWING_V1"      || E || u32 a || u32 i, 32)
//! seed_dev(a, i, d) = SHAKE256("BDLM_KDF_BUDL_DEVICE_V2" || E || u32 a || u32 i || u32 d || nonce, 32)
//! rec(a, i, g)     = SHAKE256("BDLM_KDF_RECOVERY_V1"   || E || u32 a || u32 i || u32 g, 64)
//! ```
//!
//! An account signs under its policy (`super::auth_policy`): the Ed25519 and
//! ML-DSA-87 keys of `(a, i)`, the BUDL key of device `d`, and the SLH-DSA
//! root key of `(a, i)`. Every device has its own hash key, salted with a
//! 32-byte nonce made on the device and never backed up: a restore from the
//! mnemonic makes a new device and adds it through the root. The address
//! commits to the device the policy was opened with, and to the recovery
//! lock `recovery_lock(recovery_secret(rec(a, i, 0)))`.
//!
//! `a` is the account and `i` the index (both `u32`, big endian). No branch is
//! derived from the secret key of another branch, so one leaked branch seed
//! does not reveal a sibling. Entropy is exactly 32 bytes: the preimage has no
//! length field, and a 12 word phrase (16 bytes) has no derivation here, which
//! is how the mainnet rule "12 words are rejected" is enforced. The password
//! is NFKD normalized and defaults to empty.
//!
//! A watch-only wallet derives no public key: it exports an address list.
//!
//! This file has no dependency on the rest of the node. `crates/wallet-core`
//! mounts the same source.

use super::auth_policy::{self, DeviceRow, PolicyError, PolicySigner, ED25519_SEED_LEN};
use super::pq::{self, PqError};
use super::scheme::SchemeId;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// The entropy length of a V3 wallet: 24 words.
pub const ENTROPY_LEN: usize = 32;

/// The length of the root secret `E`.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const ROOT_LEN: usize = 64;

/// The SLH-DSA-SHAKE-256s seed length (three `n = 32` values).
///
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const SLH_SEED_LEN: usize = 96;

/// Tag of the root secret.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const ROOT_TAG: &[u8] = b"BDLM_KDF_ROOT_V1";
/// Tag of the ML-DSA-87 branch.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const MLDSA87_TAG: &[u8] = b"BDLM_KDF_MLDSA87_V1";
/// Tag of the Ed25519 branch.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const ED25519_TAG: &[u8] = b"BDLM_KDF_ED25519_V1";
/// Tag of the SLH-DSA-SHAKE-256s branch.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const SLHDSA256S_TAG: &[u8] = b"BDLM_KDF_SLHDSA256S_V1";
/// Tag of the X-Wing branch.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const XWING_TAG: &[u8] = b"BDLM_KDF_XWING_V1";

/// The tag of a device's BUDL seed.
const BUDL_DEVICE_TAG: &[u8] = b"BDLM_KDF_BUDL_DEVICE_V2";
/// The tag of an account's recovery input.
const RECOVERY_TAG: &[u8] = b"BDLM_KDF_RECOVERY_V1";

/// The longest passphrase [`RootSecret::derive`] accepts, in bytes.
const MAX_PASSPHRASE_BYTES: usize = 1_024;

/// Why a derivation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub enum KdfError {
    /// The entropy is not 32 bytes (24 words).
    EntropyLength(usize),
    /// A post-quantum component failed.
    Pq(PqError),
    /// A policy key failed.
    Policy(PolicyError),
    /// The passphrase holds a NUL byte or is longer than
    /// `MAX_PASSPHRASE_BYTES`.
    Passphrase,
}

impl core::fmt::Display for KdfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EntropyLength(n) => {
                write!(f, "entropy must be {ENTROPY_LEN} bytes (24 words), got {n}")
            }
            Self::Pq(e) => write!(f, "{e}"),
            Self::Policy(e) => write!(f, "{e}"),
            Self::Passphrase => write!(
                f,
                "the passphrase must hold no NUL byte and at most {MAX_PASSPHRASE_BYTES} bytes"
            ),
        }
    }
}

impl std::error::Error for KdfError {}

impl From<PqError> for KdfError {
    fn from(e: PqError) -> Self {
        Self::Pq(e)
    }
}
impl From<PolicyError> for KdfError {
    fn from(e: PolicyError) -> Self {
        Self::Policy(e)
    }
}

/// The root secret `E`, wiped on drop.
pub struct RootSecret(Zeroizing<[u8; ROOT_LEN]>);

fn shake<const N: usize>(parts: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut xof = Shake256::default();
    for part in parts {
        xof.update(part);
    }
    let mut out = Zeroizing::new([0u8; N]);
    xof.finalize_xof().read(out.as_mut_slice());
    out
}

impl RootSecret {
    /// Derive `E` from the entropy and the (possibly empty) password.
    ///
    /// # Errors
    ///
    /// [`KdfError::EntropyLength`] unless the entropy is 32 bytes.
    pub fn derive(entropy: &[u8], password: &str) -> Result<Self, KdfError> {
        if entropy.len() != ENTROPY_LEN {
            return Err(KdfError::EntropyLength(entropy.len()));
        }
        // A NUL byte truncates the passphrase at any C or FFI boundary, so a
        // wallet on the other side would derive a different root; and the
        // bound stops NFKD expansion of an arbitrarily long input.
        if password.len() > MAX_PASSPHRASE_BYTES || password.contains('\0') {
            return Err(KdfError::Passphrase);
        }
        let normalized: Zeroizing<String> = Zeroizing::new(password.nfkd().collect());
        Ok(Self(shake::<ROOT_LEN>(&[
            ROOT_TAG,
            entropy,
            normalized.as_bytes(),
        ])))
    }

    /// The raw root bytes (wallet storage and tests only).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ROOT_LEN] {
        &self.0
    }

    fn branch<const N: usize>(&self, tag: &[u8], account: u32, index: u32) -> Zeroizing<[u8; N]> {
        shake::<N>(&[
            tag,
            self.0.as_slice(),
            &account.to_be_bytes(),
            &index.to_be_bytes(),
        ])
    }

    /// The ML-DSA-87 seed `xi` of `(account, index)`.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub fn xi_mldsa87(&self, account: u32, index: u32) -> Zeroizing<[u8; 32]> {
        self.branch::<32>(MLDSA87_TAG, account, index)
    }

    /// The Ed25519 seed of `(account, index)`.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub fn seed_ed25519(&self, account: u32, index: u32) -> Zeroizing<[u8; ED25519_SEED_LEN]> {
        self.branch::<ED25519_SEED_LEN>(ED25519_TAG, account, index)
    }

    /// The SLH-DSA-SHAKE-256s seed of `(account, index)`.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub fn seed_slh_dsa_256s(&self, account: u32, index: u32) -> Zeroizing<[u8; SLH_SEED_LEN]> {
        self.branch::<SLH_SEED_LEN>(SLHDSA256S_TAG, account, index)
    }

    /// The X-Wing seed of `(account, index)`.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub fn seed_xwing(&self, account: u32, index: u32) -> Zeroizing<[u8; 32]> {
        self.branch::<32>(XWING_TAG, account, index)
    }

    /// The BUDL seed of device `device` of `(account, index)`, salted with
    /// the device's own nonce: 32 random bytes made on the device and never
    /// backed up. A restore from the mnemonic therefore cannot rebuild a
    /// device key whose leaves may already be spent; it makes a new device.
    #[must_use]
    fn seed_budl_device(
        &self,
        account: u32,
        index: u32,
        device: u32,
        device_nonce: &[u8; 32],
    ) -> Zeroizing<[u8; 32]> {
        shake::<32>(&[
            BUDL_DEVICE_TAG,
            self.0.as_slice(),
            &account.to_be_bytes(),
            &index.to_be_bytes(),
            &device.to_be_bytes(),
            device_nonce,
        ])
    }

    /// The recovery secret `x` of `(account, index)` at lock generation
    /// `generation`. Each recovery opens its lock once and must set the next
    /// generation's lock. The input the directive calls the mnemonic entropy
    /// is taken per account from the root, so revealing one account's secret
    /// opens no other account's lock.
    #[must_use]
    pub fn recovery_secret(
        &self,
        account: u32,
        index: u32,
        generation: u32,
    ) -> Zeroizing<[u8; 32]> {
        let input = shake::<64>(&[
            RECOVERY_TAG,
            self.0.as_slice(),
            &account.to_be_bytes(),
            &index.to_be_bytes(),
            &generation.to_be_bytes(),
        ]);
        auth_policy::recovery_secret(input.as_slice())
    }

    /// The signer of device `device` of `(account, index)`, resumed at
    /// `next_leaf`, tagged `device` and opening its own policy: its opening
    /// names the root key and the generation-0 recovery lock of the account.
    ///
    /// # Errors
    ///
    /// [`KdfError`] when a component cannot be derived.
    pub fn policy_device(
        &self,
        account: u32,
        index: u32,
        device: u32,
        device_nonce: &[u8; 32],
        row: DeviceRow,
        next_leaf: u32,
    ) -> Result<PolicySigner, KdfError> {
        self.policy_device_in_era(account, index, device, device_nonce, row, 0, next_leaf)
    }

    /// As [`Self::policy_device`], for the device tree that starts at
    /// seed-chain position `era_start`: the tree a device signs with after
    /// its handovers (`PolicyChange::DeviceHandover`).
    ///
    /// # Errors
    ///
    /// [`KdfError`] when a component cannot be derived.
    #[allow(clippy::too_many_arguments)]
    pub fn policy_device_in_era(
        &self,
        account: u32,
        index: u32,
        device: u32,
        device_nonce: &[u8; 32],
        row: DeviceRow,
        era_start: u64,
        next_leaf: u32,
    ) -> Result<PolicySigner, KdfError> {
        let root_seed = self.seed_slh_dsa_256s(account, index);
        let root_public_key =
            pq::slh_dsa_public_key(SchemeId::SLH_DSA_SHAKE_256S, root_seed.as_slice())?;
        let lock = auth_policy::recovery_lock(&self.recovery_secret(account, index, 0));
        Ok(PolicySigner::resume_in_era(
            &self.seed_ed25519(account, index),
            &self.xi_mldsa87(account, index),
            *self.seed_budl_device(account, index, device, device_nonce),
            row,
            auth_policy::key_digest(&root_public_key),
            era_start,
            next_leaf,
        )?
        .with_tag(device)
        .with_recovery_lock(lock))
    }

    /// The policy keys, the root key and the Address V5 of `(account,
    /// index)` as device `device` holds them, its signer resumed at
    /// `next_leaf`. The account is the one this device opens; a device that
    /// joins an account another device opened names it with
    /// [`PolicyAccount::join`].
    ///
    /// # Errors
    ///
    /// [`KdfError`] when a component cannot be derived.
    pub fn policy_account(
        &self,
        account: u32,
        index: u32,
        device: u32,
        device_nonce: &[u8; 32],
        row: DeviceRow,
        next_leaf: u32,
    ) -> Result<PolicyAccount, KdfError> {
        self.policy_account_in_era(account, index, device, device_nonce, row, 0, next_leaf)
    }

    /// As [`Self::policy_account`], the device signing with the tree that
    /// starts at seed-chain position `era_start`. Past the first tree the
    /// address no longer follows from this device's own key: the caller
    /// names it with [`PolicyAccount::joined`] and the opening digest.
    ///
    /// # Errors
    ///
    /// [`KdfError`] when a component cannot be derived.
    #[allow(clippy::too_many_arguments)]
    pub fn policy_account_in_era(
        &self,
        account: u32,
        index: u32,
        device: u32,
        device_nonce: &[u8; 32],
        row: DeviceRow,
        era_start: u64,
        next_leaf: u32,
    ) -> Result<PolicyAccount, KdfError> {
        let root_seed = self.seed_slh_dsa_256s(account, index);
        let root_public_key =
            pq::slh_dsa_public_key(SchemeId::SLH_DSA_SHAKE_256S, root_seed.as_slice())?;
        let signer = self.policy_device_in_era(
            account,
            index,
            device,
            device_nonce,
            row,
            era_start,
            next_leaf,
        )?;
        let first_device = signer.keys().device.digest();
        let address = signer.address();
        Ok(PolicyAccount {
            account,
            index,
            device,
            signer,
            root_seed,
            root_public_key,
            first_device,
            address,
        })
    }
}

/// The policy keys of one device of `(account, index)`.
pub struct PolicyAccount {
    /// The account number `a`.
    pub account: u32,
    /// The index `i`.
    pub index: u32,
    /// The device number `d`, also its tag.
    pub device: u32,
    /// The device's signer: the shared Ed25519 and ML-DSA-87 keys and the
    /// device's own BUDL key.
    pub signer: PolicySigner,
    /// The SLH-DSA-SHAKE-256s root seed. Kept apart: it signs only policy
    /// changes and recovery.
    pub root_seed: Zeroizing<[u8; SLH_SEED_LEN]>,
    /// The root public key.
    pub root_public_key: Vec<u8>,
    /// The digest of the device the policy was opened with.
    pub first_device: [u8; 32],
    /// The Address V5.
    pub address: [u8; 32],
}

impl PolicyAccount {
    /// The same device as a member of the account another device opened,
    /// the one whose key digest is `first_device`: it signs under its own
    /// key and tag, and names that account's address. A joined device never
    /// signs an opening.
    #[must_use]
    pub fn joined(mut self, first_device: [u8; 32]) -> Self {
        let keys = self.signer.keys();
        self.address = auth_policy::address_v5(&auth_policy::policy_commitment(
            &keys.ed25519,
            &keys.ml_dsa_87_digest(),
            &keys.root_digest,
            &first_device,
            &keys.recovery_lock,
        ));
        self.first_device = first_device;
        self
    }

    /// Whether this device opened the account: only it may carry the
    /// opening on the account's first transaction.
    #[must_use]
    pub fn is_opener(&self) -> bool {
        self.signer.keys().device.digest() == self.first_device
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(password: &str) -> RootSecret {
        RootSecret::derive(&[0x42; 32], password).unwrap()
    }

    #[test]
    fn root_is_the_documented_shake256() {
        let mut xof = Shake256::default();
        xof.update(b"BDLM_KDF_ROOT_V1");
        xof.update(&[0x42; 32]);
        xof.update(b"pw");
        let mut expected = [0u8; 64];
        xof.finalize_xof().read(&mut expected);
        assert_eq!(root("pw").as_bytes(), &expected);
    }

    #[test]
    fn branches_follow_the_documented_layout() {
        let r = root("");
        let mut xof = Shake256::default();
        xof.update(b"BDLM_KDF_SLHDSA256S_V1");
        xof.update(r.as_bytes());
        xof.update(&3u32.to_be_bytes());
        xof.update(&9u32.to_be_bytes());
        let mut expected = [0u8; 96];
        xof.finalize_xof().read(&mut expected);
        assert_eq!(*r.seed_slh_dsa_256s(3, 9), expected);
    }

    #[test]
    fn branches_account_and_index_are_separated() {
        let r = root("");
        let all = [
            r.xi_mldsa87(0, 0).to_vec(),
            r.seed_ed25519(0, 0).to_vec(),
            r.seed_xwing(0, 0).to_vec(),
            r.seed_slh_dsa_256s(0, 0)[..32].to_vec(),
            r.xi_mldsa87(1, 0).to_vec(),
            r.xi_mldsa87(0, 1).to_vec(),
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn password_changes_everything_and_is_nfkd_normalized() {
        assert_ne!(root("").as_bytes(), root("x").as_bytes());
        // U+00EF and "i" + U+0308 are canonically equivalent; U+FB01 (fi
        // ligature) decomposes under NFKD only.
        assert_eq!(
            root("na\u{ef}ve").as_bytes(),
            root("nai\u{308}ve").as_bytes()
        );
        assert_eq!(root("\u{fb01}").as_bytes(), root("fi").as_bytes());
    }

    #[test]
    fn only_256_bit_entropy_derives() {
        for n in [0usize, 16, 24, 31, 33, 64] {
            assert_eq!(
                RootSecret::derive(&vec![1; n], "").err(),
                Some(KdfError::EntropyLength(n))
            );
        }
    }

    #[test]
    fn every_device_of_an_account_names_the_same_address() {
        let r = root("");
        let first = r
            .policy_account(0, 0, 0, &[1; 32], DeviceRow::TestFast, 0)
            .unwrap();
        let second = r
            .policy_account(0, 0, 1, &[2; 32], DeviceRow::TestFast, 0)
            .unwrap()
            .joined(first.first_device);
        assert_eq!(first.address, second.address);
        assert_eq!(first.first_device, second.first_device);
        assert_ne!(first.signer.device(), second.signer.device());
        assert_eq!(second.signer.device_tag(), 1);
        assert_eq!(first.signer.address(), first.address);
        assert!(first.is_opener());
        assert!(!second.is_opener());
        let other = r
            .policy_account(0, 1, 0, &[1; 32], DeviceRow::TestFast, 0)
            .unwrap();
        assert_ne!(other.address, first.address);
    }

    #[test]
    fn the_device_nonce_salts_the_device_key_only() {
        let r = root("");
        let a = r
            .policy_device(0, 0, 0, &[1; 32], DeviceRow::TestFast, 0)
            .unwrap();
        let b = r
            .policy_device(0, 0, 0, &[2; 32], DeviceRow::TestFast, 0)
            .unwrap();
        assert_ne!(a.device(), b.device());
        assert_eq!(a.keys().ed25519, b.keys().ed25519);
        assert_eq!(a.keys().ml_dsa_87, b.keys().ml_dsa_87);
        assert_eq!(a.keys().root_digest, b.keys().root_digest);
        assert_eq!(a.keys().recovery_lock, b.keys().recovery_lock);
        // Each account and each generation has its own recovery secret.
        assert_ne!(*r.recovery_secret(0, 0, 0), *r.recovery_secret(0, 0, 1));
        assert_ne!(*r.recovery_secret(0, 0, 0), *r.recovery_secret(0, 1, 0));
    }

    #[test]
    fn a_nul_or_oversized_passphrase_is_refused() {
        assert!(matches!(
            RootSecret::derive(&[0x42; 32], "pass\0word"),
            Err(KdfError::Passphrase)
        ));
        let huge = "a".repeat(MAX_PASSPHRASE_BYTES + 1);
        assert!(matches!(
            RootSecret::derive(&[0x42; 32], &huge),
            Err(KdfError::Passphrase)
        ));
        let longest = "a".repeat(MAX_PASSPHRASE_BYTES);
        assert!(RootSecret::derive(&[0x42; 32], &longest).is_ok());
    }
}
