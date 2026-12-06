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
//! ```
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
//! Derivation version 2 serves the account policy and the version-4 address
//! (`crate::crypto::auth_policy`). It takes the transaction keys and the root
//! key from two root secrets, so the root can come from a separate seed:
//!
//! ```text
//! T              = SHAKE256("BDLM_KDF_ROOT_V2"     || entropy      || NFKD(password), 64)
//! R              = SHAKE256("BDLM_KDF_ROOT_KEY_V2" || root_entropy || NFKD(root_password), 64)
//! seed_ed(a)     = SHAKE256("BDLM_KDF_ED25519_V1"    || T || u32 a || u32 0, 32)
//! xi_mldsa87(a)  = SHAKE256("BDLM_KDF_MLDSA87_V1"    || T || u32 a || u32 0, 32)
//! era_bpqs2(a,d) = SHAKE256("BDLM_KDF_BPQS2_V1"      || T || u32 a || u32 d, 32)
//! seed_tx_slh(a) = SHAKE256("BDLM_KDF_SLHDSA256S_V1" || T || u32 a || u32 1, 96)
//! seed_root(a)   = SHAKE256("BDLM_KDF_SLHDSA256S_V1" || R || u32 a || u32 0, 96)
//! ```
//!
//! `d` is the device: every device has its own BPQS-2 key, never a copy.
//! With a separate root seed (another 24 words or another device) a thief of
//! the transaction phrase cannot take the account over: the root alone
//! recovers it. One seed may serve both (`root_entropy = entropy`); the tags
//! still separate the two secrets, but the wallet must say that this gives
//! no protection against theft ([`RootSource::warning`]).
//!
//! The version-4 address is SHA3-256 under `BDLM_ADDRESS_V4` of the digest
//! of the account's first policy. The digest rule is mirrored here byte for
//! byte, so a wallet needs no node code; the node test
//! `the_wallet_mirror_derives_the_policy_address` keeps the two in step.
//!
//! This file has no dependency on the rest of the node. `crates/wallet-core`
//! mounts the same source.

use super::address_v3::{self, AddressV3Error};
use super::composite::{CompositeError, CompositeKeypair, CompositePublicKey, ED25519_SEED_LEN};
use super::pq::{self, PqError};
use super::scheme::{SchemeId, SuiteId};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// The entropy length of a V3 wallet: 24 words.
pub const ENTROPY_LEN: usize = 32;

/// The length of the root secret `E`.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const ROOT_LEN: usize = 64;

/// The SLH-DSA-SHAKE-256s seed length (three `n = 32` values).
///
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const SLH_SEED_LEN: usize = 96;

/// Tag of the root secret.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const ROOT_TAG: &[u8] = b"BDLM_KDF_ROOT_V1";
/// Tag of the ML-DSA-87 branch.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const MLDSA87_TAG: &[u8] = b"BDLM_KDF_MLDSA87_V1";
/// Tag of the Ed25519 branch.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const ED25519_TAG: &[u8] = b"BDLM_KDF_ED25519_V1";
/// Tag of the SLH-DSA-SHAKE-256s branch.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const SLHDSA256S_TAG: &[u8] = b"BDLM_KDF_SLHDSA256S_V1";
/// Tag of the transaction root secret of derivation version 2.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const ROOT_V2_TAG: &[u8] = b"BDLM_KDF_ROOT_V2";
/// Tag of the root-key secret of derivation version 2.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const ROOT_KEY_V2_TAG: &[u8] = b"BDLM_KDF_ROOT_KEY_V2";
/// Tag of the BPQS-2 era master of a device.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const BPQS2_TAG: &[u8] = b"BDLM_KDF_BPQS2_V1";
/// Tag of the policy digest (mirrors `auth_policy::TAG_POLICY`).
const POLICY_TAG: &[u8] = b"BDLM_AUTH_POLICY_V1";
/// Tag of the version-4 address (mirrors `auth_policy::TAG_ADDRESS`).
const ADDRESS_V4_TAG: &[u8] = b"BDLM_ADDRESS_V4";
/// The policy format version a first policy carries.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const POLICY_VERSION: u32 = 1;
/// Tag of the X-Wing branch.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub const XWING_TAG: &[u8] = b"BDLM_KDF_XWING_V1";

/// Why a derivation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub enum KdfError {
    /// The entropy is not 32 bytes (24 words).
    EntropyLength(usize),
    /// The suite is not one a user can own (it needs a recovery scheme).
    Suite(SuiteId),
    /// A post-quantum component failed.
    Pq(PqError),
    /// The composite key pair failed.
    Composite(CompositeError),
    /// The address derivation failed.
    Address(AddressV3Error),
    /// A default-profile policy needs at least one BPQS-2 device key.
    NoDeviceKey,
    /// A device key names a scheme outside the BPQS-2 family.
    DeviceScheme(u16),
}

impl core::fmt::Display for KdfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EntropyLength(n) => {
                write!(f, "entropy must be {ENTROPY_LEN} bytes (24 words), got {n}")
            }
            Self::Suite(s) => write!(f, "suite {:#06x} is not a user suite", s.0),
            Self::Pq(e) => write!(f, "{e}"),
            Self::Composite(e) => write!(f, "{e}"),
            Self::Address(e) => write!(f, "{e}"),
            Self::NoDeviceKey => write!(f, "the default profile needs a BPQS-2 device key"),
            Self::DeviceScheme(s) => write!(f, "scheme {s:#06x} is not a BPQS-2 profile"),
        }
    }
}

impl std::error::Error for KdfError {}

impl From<PqError> for KdfError {
    fn from(e: PqError) -> Self {
        Self::Pq(e)
    }
}
impl From<CompositeError> for KdfError {
    fn from(e: CompositeError) -> Self {
        Self::Composite(e)
    }
}
impl From<AddressV3Error> for KdfError {
    fn from(e: AddressV3Error) -> Self {
        Self::Address(e)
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
        Self::derive_tagged(ROOT_TAG, entropy, password)
    }

    fn derive_tagged(tag: &[u8], entropy: &[u8], password: &str) -> Result<Self, KdfError> {
        if entropy.len() != ENTROPY_LEN {
            return Err(KdfError::EntropyLength(entropy.len()));
        }
        let normalized: Zeroizing<String> = Zeroizing::new(password.nfkd().collect());
        Ok(Self(shake::<ROOT_LEN>(&[
            tag,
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
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
    pub fn xi_mldsa87(&self, account: u32, index: u32) -> Zeroizing<[u8; 32]> {
        self.branch::<32>(MLDSA87_TAG, account, index)
    }

    /// The Ed25519 seed of `(account, index)`.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
    pub fn seed_ed25519(&self, account: u32, index: u32) -> Zeroizing<[u8; ED25519_SEED_LEN]> {
        self.branch::<ED25519_SEED_LEN>(ED25519_TAG, account, index)
    }

    /// The SLH-DSA-SHAKE-256s seed of `(account, index)`.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
    pub fn seed_slh_dsa_256s(&self, account: u32, index: u32) -> Zeroizing<[u8; SLH_SEED_LEN]> {
        self.branch::<SLH_SEED_LEN>(SLHDSA256S_TAG, account, index)
    }

    /// The X-Wing seed of `(account, index)`.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
    pub fn seed_xwing(&self, account: u32, index: u32) -> Zeroizing<[u8; 32]> {
        self.branch::<32>(XWING_TAG, account, index)
    }

    /// The signing key pair, the recovery seed and the address of `(account,
    /// index)` under the user suite.
    ///
    /// # Errors
    ///
    /// [`KdfError`] when a component cannot be derived.
    pub fn user_account(&self, account: u32, index: u32) -> Result<UserAccount, KdfError> {
        let suite = SuiteId::USER;
        let signing = CompositeKeypair::from_seeds(
            suite,
            self.xi_mldsa87(account, index).as_slice(),
            &self.seed_ed25519(account, index),
        )?;
        let recovery_seed = self.seed_slh_dsa_256s(account, index);
        let public = signing.public_key()?;
        let recovery_public_key =
            pq::slh_dsa_public_key(SchemeId::SLH_DSA_SHAKE_256S, recovery_seed.as_slice())?;
        let address = address_v3::address_v3(suite, &public.pq, &public.ed, &recovery_public_key)?;
        Ok(UserAccount {
            account,
            index,
            signing,
            public,
            recovery_seed,
            recovery_public_key,
            address,
        })
    }
}

/// Where the root key of a version-2 wallet comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub enum RootSource {
    /// The same 24 words as the transaction keys.
    SameSeed,
    /// A separate seed: other words or another device.
    SeparateSeed,
}

impl RootSource {
    /// Whether losing the transaction phrase leaves the account safe.
    #[must_use]
    /// exposed for: the wallet's signing doors - the account path of `BDLM/TX/V9` lands on the executor first (wiring pending).
    pub const fn protects_against_theft(self) -> bool {
        matches!(self, Self::SeparateSeed)
    }

    /// What the wallet must show before it creates a single-seed account.
    #[must_use]
    pub const fn warning(self) -> Option<&'static str> {
        match self {
            Self::SameSeed => Some(
                "the root key comes from the same words as the transaction keys: \
                 whoever learns those words controls the account, including its \
                 recovery. Derive the root from a separate seed to protect against theft.",
            ),
            Self::SeparateSeed => None,
        }
    }
}

/// The policy profile of a version-2 account (KUANTUM 9.3).
#[derive(Debug, Clone, PartialEq, Eq)]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub enum PolicyProfile {
    /// Ed25519, ML-DSA-87 and one BPQS-2 key per device sign transactions;
    /// SLH-DSA-SHAKE-256s is the root. Each device key is `(scheme, public
    /// key)`, built from [`WalletV2::era_bpqs2`].
    Default {
        /// The device keys, in device order.
        devices: Vec<(u16, Vec<u8>)>,
    },
    /// Ed25519, ML-DSA-87 and SLH-DSA-SHAKE-256s sign transactions, and a
    /// separate SLH-DSA-SHAKE-256s key is the root: no signing state.
    Stateless,
}

/// Whether two byte strings are equal, in time that depends only on their
/// lengths: the inputs are seeds and passwords.
fn constant_time_same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    diff == 0
}

/// The two root secrets of a version-2 wallet.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub struct WalletV2 {
    transaction: RootSecret,
    root: RootSecret,
    source: RootSource,
}

impl WalletV2 {
    /// Derive the two secrets. `root_seed` is the separate root seed and its
    /// password; `None`, or the same bytes and password as the transaction
    /// seed, is a single-seed wallet.
    ///
    /// # Errors
    ///
    /// [`KdfError::EntropyLength`] unless every entropy is 32 bytes.
    pub fn derive(
        entropy: &[u8],
        password: &str,
        root_seed: Option<(&[u8], &str)>,
    ) -> Result<Self, KdfError> {
        let (root_entropy, root_password) = root_seed.unwrap_or((entropy, password));
        let source = if constant_time_same(root_entropy, entropy)
            && constant_time_same(root_password.as_bytes(), password.as_bytes())
        {
            RootSource::SameSeed
        } else {
            RootSource::SeparateSeed
        };
        Ok(Self {
            transaction: RootSecret::derive_tagged(ROOT_V2_TAG, entropy, password)?,
            root: RootSecret::derive_tagged(ROOT_KEY_V2_TAG, root_entropy, root_password)?,
            source,
        })
    }

    /// Where the root key comes from.
    #[must_use]
    pub const fn source(&self) -> RootSource {
        self.source
    }

    /// The Ed25519 transaction seed of `account`.
    #[must_use]
    pub fn seed_ed25519(&self, account: u32) -> Zeroizing<[u8; ED25519_SEED_LEN]> {
        self.transaction.seed_ed25519(account, 0)
    }

    /// The ML-DSA-87 transaction seed of `account`.
    #[must_use]
    pub fn xi_mldsa87(&self, account: u32) -> Zeroizing<[u8; 32]> {
        self.transaction.xi_mldsa87(account, 0)
    }

    /// The BPQS-2 era master of `device` of `account`.
    #[must_use]
    pub fn era_bpqs2(&self, account: u32, device: u32) -> Zeroizing<[u8; 32]> {
        self.transaction.branch::<32>(BPQS2_TAG, account, device)
    }

    /// The SLH-DSA-SHAKE-256s transaction seed of a stateless `account`.
    #[must_use]
    /// exposed for: the wallet's signing doors - the account path of `BDLM/TX/V9` lands on the executor first (wiring pending).
    pub fn seed_transaction_slh(&self, account: u32) -> Zeroizing<[u8; SLH_SEED_LEN]> {
        self.transaction.seed_slh_dsa_256s(account, 1)
    }

    /// The SLH-DSA-SHAKE-256s root seed of `account`. Kept cold: it signs
    /// only policy changes and recoveries.
    #[must_use]
    /// exposed for: the wallet's signing doors - the account path of `BDLM/TX/V9` lands on the executor first (wiring pending).
    pub fn seed_root(&self, account: u32) -> Zeroizing<[u8; SLH_SEED_LEN]> {
        self.root.seed_slh_dsa_256s(account, 0)
    }

    /// The public keys, the first policy and the version-4 address of
    /// `account` under `profile`.
    ///
    /// # Errors
    ///
    /// [`KdfError`] when a key cannot be derived or a device key is missing
    /// or not a BPQS-2 profile.
    pub fn policy_account(
        &self,
        account: u32,
        profile: &PolicyProfile,
    ) -> Result<PolicyAccount, KdfError> {
        let ed = ed25519_dalek::SigningKey::from_bytes(&self.seed_ed25519(account))
            .verifying_key()
            .to_bytes()
            .to_vec();
        let mldsa = pq::ml_dsa_public_key(SchemeId::ML_DSA_87, &self.xi_mldsa87(account))?;
        let root = pq::slh_dsa_public_key(
            SchemeId::SLH_DSA_SHAKE_256S,
            self.seed_root(account).as_slice(),
        )?;
        let mut keys = vec![
            (SchemeId::ED25519.0, ed, PolicyRole::Transaction),
            (SchemeId::ML_DSA_87.0, mldsa, PolicyRole::Transaction),
        ];
        match profile {
            PolicyProfile::Default { devices } => {
                if devices.is_empty() {
                    return Err(KdfError::NoDeviceKey);
                }
                for (scheme, public_key) in devices {
                    if !(SchemeId::BPQS2_L5_H16.0..=SchemeId::BPQS2_L5_H12.0).contains(scheme) {
                        return Err(KdfError::DeviceScheme(*scheme));
                    }
                    keys.push((*scheme, public_key.clone(), PolicyRole::Transaction));
                }
            }
            PolicyProfile::Stateless => {
                let slh = pq::slh_dsa_public_key(
                    SchemeId::SLH_DSA_SHAKE_256S,
                    self.seed_transaction_slh(account).as_slice(),
                )?;
                keys.push((SchemeId::SLH_DSA_SHAKE_256S.0, slh, PolicyRole::Transaction));
            }
        }
        keys.push((SchemeId::SLH_DSA_SHAKE_256S.0, root, PolicyRole::Root));
        let entries: Vec<(u16, [u8; 32], PolicyRole)> = keys
            .iter()
            .map(|(scheme, pk, role)| (*scheme, policy_key_digest(*scheme, pk), *role))
            .collect();
        let policy_digest = policy_digest(POLICY_VERSION, &entries);
        Ok(PolicyAccount {
            account,
            public_keys: keys,
            entries,
            policy_digest,
            address: address_v4(&policy_digest),
            root_source: self.source,
        })
    }
}

/// The role of a key in a first policy (mirrors `auth_policy::KeyRole`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
///
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub enum PolicyRole {
    /// Signs transactions.
    Transaction,
    /// Signs only policy changes and recoveries.
    Root,
}

impl PolicyRole {
    const fn byte(self) -> u8 {
        match self {
            Self::Transaction => 1,
            Self::Root => 2,
        }
    }
}

fn sha3_tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    Digest::update(&mut h, [u8::try_from(tag.len()).unwrap_or(u8::MAX)]);
    Digest::update(&mut h, tag);
    for part in parts {
        Digest::update(&mut h, part);
    }
    h.finalize().into()
}

/// The digest of a public key under a scheme in a policy (mirrors
/// `auth_policy::key_digest`).
#[must_use]
///
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub fn policy_key_digest(scheme: u16, public_key: &[u8]) -> [u8; 32] {
    let len = u32::try_from(public_key.len()).unwrap_or(u32::MAX);
    sha3_tagged(
        POLICY_TAG,
        &[
            b"key",
            &scheme.to_be_bytes(),
            &len.to_be_bytes(),
            public_key,
        ],
    )
}

/// The digest of a policy (mirrors `AuthPolicy::digest`).
#[must_use]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub fn policy_digest(version: u32, entries: &[(u16, [u8; 32], PolicyRole)]) -> [u8; 32] {
    let mut body = Vec::with_capacity(8 + entries.len() * 35);
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(
        &u32::try_from(entries.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for (scheme, digest, role) in entries {
        body.extend_from_slice(&scheme.to_be_bytes());
        body.extend_from_slice(digest);
        body.push(role.byte());
    }
    sha3_tagged(POLICY_TAG, &[b"policy", &body])
}

/// The version-4 address of an account whose first policy has
/// `policy_digest` (mirrors `AuthPolicy::address_v4`).
#[must_use]
///
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub fn address_v4(policy_digest: &[u8; 32]) -> [u8; 32] {
    sha3_tagged(ADDRESS_V4_TAG, &[policy_digest])
}

/// The public side of a version-2 account.
#[derive(Debug, Clone, PartialEq, Eq)]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the key-config doors (wiring pending).
pub struct PolicyAccount {
    /// The account number `a`.
    pub account: u32,
    /// `(scheme, public key, role)` of every policy key, in policy order.
    pub public_keys: Vec<(u16, Vec<u8>, PolicyRole)>,
    /// `(scheme, key digest, role)`: the entries of the first policy.
    pub entries: Vec<(u16, [u8; 32], PolicyRole)>,
    /// The first policy's digest.
    pub policy_digest: [u8; 32],
    /// The version-4 address. It never changes when keys rotate.
    pub address: [u8; 32],
    /// Where the root key came from.
    pub root_source: RootSource,
}

/// The keys and the address of one `(account, index)`.
pub struct UserAccount {
    /// The account number `a`.
    pub account: u32,
    /// The index `i`.
    pub index: u32,
    /// The composite signing key pair (ML-DSA-87 and Ed25519).
    pub signing: CompositeKeypair,
    /// The composite public key.
    pub public: CompositePublicKey,
    /// The SLH-DSA-SHAKE-256s recovery seed. Kept cold: it signs only in the
    /// recovery path.
    pub recovery_seed: Zeroizing<[u8; SLH_SEED_LEN]>,
    /// The recovery public key.
    pub recovery_public_key: Vec<u8>,
    /// The V3 address.
    pub address: [u8; 32],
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
    fn a_separate_root_seed_changes_only_the_root_key() {
        let single = WalletV2::derive(&[0x42; 32], "", None).unwrap();
        let separate = WalletV2::derive(&[0x42; 32], "", Some((&[0x43; 32], ""))).unwrap();
        assert_eq!(single.source(), RootSource::SameSeed);
        assert!(single.source().warning().is_some());
        assert!(!single.source().protects_against_theft());
        assert_eq!(separate.source(), RootSource::SeparateSeed);
        assert!(separate.source().warning().is_none());
        assert_eq!(
            WalletV2::derive(&[0x42; 32], "", Some((&[0x42; 32], "")))
                .unwrap()
                .source(),
            RootSource::SameSeed
        );
        assert_eq!(*single.seed_ed25519(0), *separate.seed_ed25519(0));
        assert_eq!(*single.xi_mldsa87(0), *separate.xi_mldsa87(0));
        assert_eq!(*single.era_bpqs2(0, 1), *separate.era_bpqs2(0, 1));
        assert_ne!(*single.seed_root(0), *separate.seed_root(0));
        // Version 2 never reuses a version-1 secret, and the root secret of
        // a single-seed wallet is still not the transaction secret.
        let v1 = root("");
        assert_ne!(*single.seed_ed25519(0), *v1.seed_ed25519(0, 0));
        assert_ne!(*single.seed_root(0), *single.seed_transaction_slh(0));
        assert_ne!(*single.era_bpqs2(0, 0), *single.era_bpqs2(0, 1));
        assert!(matches!(
            WalletV2::derive(&[0x42; 32], "", Some((&[1; 16], ""))),
            Err(KdfError::EntropyLength(16))
        ));
    }

    #[test]
    fn the_policy_address_follows_the_first_policy() {
        let wallet = WalletV2::derive(&[0x42; 32], "", Some((&[0x43; 32], ""))).unwrap();
        let device = (SchemeId::BPQS2_L5_H12.0, vec![9u8; 64]);
        let profile = PolicyProfile::Default {
            devices: vec![device],
        };
        let a = wallet.policy_account(0, &profile).unwrap();
        assert_eq!(a, wallet.policy_account(0, &profile).unwrap());
        assert_eq!(a.entries.len(), 4);
        assert_eq!(a.entries.last().map(|e| e.2), Some(PolicyRole::Root));
        assert_eq!(
            a.address,
            address_v4(&policy_digest(POLICY_VERSION, &a.entries))
        );
        assert_ne!(
            a.address,
            wallet.policy_account(1, &profile).unwrap().address
        );
        let stateless = wallet.policy_account(0, &PolicyProfile::Stateless).unwrap();
        assert_ne!(stateless.address, a.address);
        assert_eq!(
            wallet.policy_account(0, &PolicyProfile::Default { devices: vec![] }),
            Err(KdfError::NoDeviceKey)
        );
        assert_eq!(
            wallet.policy_account(
                0,
                &PolicyProfile::Default {
                    devices: vec![(SchemeId::ED25519.0, vec![1; 32])]
                }
            ),
            Err(KdfError::DeviceScheme(SchemeId::ED25519.0))
        );
    }

    #[test]
    fn user_account_is_deterministic_and_matches_the_address_rule() {
        let r = root("");
        let a = r.user_account(0, 0).unwrap();
        let b = r.user_account(0, 0).unwrap();
        assert_eq!(a.address, b.address);
        assert_eq!(a.public, b.public);
        assert_eq!(
            a.address,
            address_v3::address_v3(
                SuiteId::USER,
                &a.public.pq,
                &a.public.ed,
                &a.recovery_public_key
            )
            .unwrap()
        );
        assert_ne!(a.address, r.user_account(0, 1).unwrap().address);
        assert_ne!(a.address, r.user_account(1, 0).unwrap().address);
        assert_ne!(a.address, root("pw").user_account(0, 0).unwrap().address);
    }
}
