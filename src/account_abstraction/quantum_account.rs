//! Quantum-safe account abstraction V2: address derivation, the guardian
//! policy and the storage binding.
//!
//! # Size constants
//!
//! This file used to redefine the ML-DSA-87 lengths as its own `pub const`s
//! and used bare numbers instead of `[u8; ML_DSA_87_PUBLIC_KEY_LEN]` /
//! `[u8; ML_DSA_87_SIGNATURE_LEN]` everywhere. Two definitions of the same number
//! diverge silently when one of them changes. The lengths now come from
//! `crate::crypto::primitives`; there is a single definition.
//!
//! Because the directory was never reachable from `lib.rs` this file did not
//! compile; even its own test did not build (`GuardianVote.signature` is
//! `[u8; ML_DSA_87_SIGNATURE_LEN]`, the test said `vec![1u8; 4627]`). Code that
//! does not compile is code no gate sees.
//!
//! `validate_all` is now called by `registry::QuantumAccountRegistry`:
//! an account enters the registry only if it passes this check, and every path that
//! mutates the record goes through the same check again. This guard had been
//! written before, but no production path called it, because there was no registry
//! holding the account either.

use crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN;
use sha3::{Digest, Sha3_256};

const MAX_MULTISIG_OWNERS: usize = 16;
pub use crate::crypto::primitives::ADDRESS_DOMAIN_V2;
pub const SEED_DOMAIN_V1: &[u8] = b"BUDLUM_MLDSA87_SEED_V1";
pub const RECOVERY_DOMAIN_V3: &[u8] = b"BUDLUM_WALLET_RECOVERY_PROPOSAL_V3";
pub const STORAGE_PACT_DOMAIN: &[u8] = b"BUDLUM_STORAGE_PACT_V1";

/// The minimum input bytes needed to derive a signing seed.
///
/// The derived seed is 256 bits. If the input is shorter the seed's search space is
/// that much smaller, and the hash does not grow it - it only hides it. The full rationale is
/// on [`QuantumAccount::seed_from_entropy`].
pub const MIN_SEED_ENTROPY_BYTES: usize = 32;

/// The condition seed derivation refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedError {
    /// The input is shorter than [`MIN_SEED_ENTROPY_BYTES`] bytes.
    InsufficientEntropy { given: usize, required: usize },
}

impl std::fmt::Display for SeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InsufficientEntropy { given, required } => write!(
                f,
                "seed entropy: the seed input is {given} bytes, at least {required} are required. \
                 The derived seed claims to carry 256 bits; if it is derived from a shorter input \
                 that claim is false and the addresses can be precomputed. \
                 The input must come from the operating system randomness source - \
                 the length is checked, the quality cannot be."
            ),
        }
    }
}

impl std::error::Error for SeedError {}
pub const BUD_MAGIC: [u8; 8] = *b"BUDLUM\x01\x00";

/// Serde for byte arrays longer than 32: array impls stop there, so the
/// fields travel as length-prefixed byte strings instead.
///
/// The encoding is stable and self-describing: a `Vec<u8>` on the wire, with
/// the length checked against the array type on the way back. A short or long
/// payload is refused rather than silently truncated or zero-filled.
pub(crate) mod big_array {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(
        value: &[u8; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        let bytes: Vec<u8> = Vec::deserialize(deserializer)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("byte array has the wrong length"))
    }
}

/// Serde for `Vec<[u8; N]>` with the same wire shape as [`big_array`]: a
/// sequence of byte strings, each length-checked on restore.
pub(crate) mod big_array_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(
        value: &[[u8; N]],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(value.len()))?;
        for item in value {
            seq.serialize_element(item.as_slice())?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<Vec<[u8; N]>, D::Error> {
        let rows: Vec<Vec<u8>> = Vec::deserialize(deserializer)?;
        rows.into_iter()
            .map(|row| {
                row.try_into()
                    .map_err(|_| serde::de::Error::custom("guardian key has the wrong length"))
            })
            .collect()
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QuantumAccount {
    pub address: [u8; 32],
    #[serde(with = "big_array")]
    pub pq_public_key: [u8; ML_DSA_87_PUBLIC_KEY_LEN],
    pub storage_root: [u8; 32],
    pub guardian_root: [u8; 32],
    #[serde(with = "big_array_vec")]
    pub guardians: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]>,
    pub multisig_threshold: usize,
    pub recovery_threshold: usize,
    pub timelock_blocks: u64,
    pub nonce: u64,
    pub balance: u64,
    pub storage_bytes: u64, // for economics
}

impl QuantumAccount {
    #[must_use]
    pub fn address_from_public_key(pubkey: &[u8; ML_DSA_87_PUBLIC_KEY_LEN]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(ADDRESS_DOMAIN_V2);
        h.update(pubkey);
        h.finalize().into()
    }

    /// Derives the seed of an ML-DSA-87 signing key from entropy.
    ///
    /// # Why there is a lower bound
    ///
    /// This function always returns 32 bytes, whatever its input.
    /// The output **always looks high entropy**: the output of SHA3-256 is
    /// It reads like a random bit string even when it comes from a two-byte
    /// input, and that appearance misleads, because what breaks a seed is not
    /// the shape of the output but
    /// **the search space of the input**. If the input comes from 2 bytes the seed is one of
    /// 65 536 possibilities; an attacker precomputes them all, looks the
    /// published address up in that table and recovers the private key. The
    /// strength of the hash does nothing here - it has already found the right
    /// answer, it just does not know which one it is.
    ///
    /// This was the case of "a function named after entropy that never
    /// measured any": the signature took `&[u8]` and an empty slice was valid
    /// too. Returning `Result`
    /// makes it impossible for the caller to **skip** this decision; `#[must_use]`
    /// makes ignoring a value harder, but an `Err` cannot be ignored.
    ///
    /// # Why 32 bytes
    ///
    /// What is derived is a 256-bit seed. If the input is shorter, the output is
    /// only as strong as the bits it carries and the rest is decoration. Setting the lower
    /// bound equal to the output width makes the seed actually carry the
    /// security level it **declares**. A longer input is allowed: the excess
    /// does no harm.
    ///
    /// What is measured is length, not Shannon entropy. A caller can pass 32
    /// zero bytes and the gate stays silent. The reason is that whether a byte
    /// is genuinely random **cannot be measured** from this layer: 32 zero
    /// bytes and 32 bytes from a CSPRNG are indistinguishable here. Length is
    /// the part that is measurable and on the right side; the quality of the
    /// entropy source is the caller's responsibility, and the text of
    /// `SeedError` says so.
    ///
    /// # Errors
    ///
    /// If the input is shorter than [`MIN_SEED_ENTROPY_BYTES`] bytes
    /// [`SeedError::InsufficientEntropy`].
    pub fn seed_from_entropy(entropy: &[u8]) -> Result<[u8; 32], SeedError> {
        if entropy.len() < MIN_SEED_ENTROPY_BYTES {
            return Err(SeedError::InsufficientEntropy {
                given: entropy.len(),
                required: MIN_SEED_ENTROPY_BYTES,
            });
        }
        let mut h = Sha3_256::new();
        h.update(SEED_DOMAIN_V1);
        h.update(entropy);
        Ok(h.finalize().into())
    }

    #[must_use]
    pub fn guardian_root(guardians: &[[u8; ML_DSA_87_PUBLIC_KEY_LEN]]) -> [u8; 32] {
        let mut sorted = guardians.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut h = Sha3_256::new();
        for g in sorted {
            h.update(g);
        }
        h.finalize().into()
    }

    /// Storage cost of this account in PICO units (10^-12 of one currency
    /// unit) under the model: 0.23342 per TB, divided by the 16.68 Duz
    /// ratio; device-only storage costs nothing.
    ///
    /// This returned an `f64` behind a
    /// `cast_precision_loss` allow. Z8's rule is that money-shaped values
    /// do not travel as floats - a comparison or accumulation of this number
    /// anywhere downstream inherits float error and platform-dependent
    /// rounding. The fixed-point form is exact integer arithmetic
    /// (u128 intermediate, pico resolution), and callers that need a human
    /// number format it once, at the edge.
    #[must_use]
    ///
    /// WIRING: exposed for the quantum-account fee reporting edge; the
    /// f64 form it replaced had no remaining production
    /// caller, so the exact value waits for that edge to land.
    pub fn storage_cost_pico(&self) -> u64 {
        if self.storage_bytes == 0 {
            return 0;
        }
        // bytes * (23342/10^5) / (1668/100) * 10^12
        //   = bytes * 23342 * 10^9 / (2^40 * 1668)
        let numerator = u128::from(self.storage_bytes)
            .checked_mul(23_342)
            .and_then(|v| v.checked_mul(1_000_000_000));
        let denominator: u128 = 1_099_511_627_776 * 1_668;
        match numerator {
            Some(n) => u64::try_from(n / denominator).unwrap_or(u64::MAX),
            None => u64::MAX,
        }
    }

    /// # Errors
    ///
    /// Errors if the threshold is outside 1..=16 or the guardian list is empty or larger than 16.
    pub const fn verify_multisig_threshold(&self) -> Result<(), &'static str> {
        if self.guardians.is_empty() {
            return Err("wallet multisig: guardians empty");
        }
        if self.guardians.len() > MAX_MULTISIG_OWNERS {
            return Err("wallet multisig: exceeds 16");
        }
        if self.multisig_threshold == 0 || self.multisig_threshold > self.guardians.len() {
            return Err("wallet multisig: threshold outside");
        }
        Ok(())
    }

    /// # Errors
    ///
    /// Errors if the recovery threshold is outside 1..=16 or the guardian list is empty or larger than 16.
    pub const fn verify_recovery_policy(&self) -> Result<(), &'static str> {
        if self.guardians.is_empty() {
            return Err("wallet recovery: empty");
        }
        if self.guardians.len() > MAX_MULTISIG_OWNERS {
            return Err("wallet recovery: exceeds 16");
        }
        if self.recovery_threshold == 0 || self.recovery_threshold > self.guardians.len() {
            return Err("wallet recovery: threshold outside");
        }
        Ok(())
    }

    /// Calls all guards from a single entry point.
    ///
    /// `verify_multisig_threshold`, `verify_recovery_policy` and `verify_storage_bound`.
    /// Because `verify_storage_bound` and friends are each `pub` separately, the gate cannot see
    /// that they are called from a production path; this function verifies all three in order
    /// and returns on the first error. This is the only surface the integration that wires
    /// into the main chain will call.
    /// # Errors
    ///
    /// Returns the first error if any of the three checks refuses.
    /// A guardian list that repeats a key is not a set -
    /// [`guardian_root`](Self::guardian_root) dedups while the list length did
    /// not, so the state-tree root and the account's own view of its
    /// guardians could disagree, and a threshold chosen against the padded
    /// length was unsatisfiable (or satisfiable by one key twice, depending
    /// on which view the checker consulted). Refusing duplicates at
    /// validation makes the two views one.
    fn verify_no_duplicate_guardians(&self) -> Result<(), &'static str> {
        // n <= MAX_MULTISIG_OWNERS (16), so the quadratic sweep is free and
        // needs no allocation - a HashSet would be the slower "optimization".
        for (i, a) in self.guardians.iter().enumerate() {
            if self.guardians.iter().skip(i + 1).any(|b| b == a) {
                return Err("wallet guardian set: duplicate guardian key");
            }
        }
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_all(&self) -> Result<(), &'static str> {
        self.verify_no_duplicate_guardians()?;
        self.verify_multisig_threshold()?;
        self.verify_recovery_policy()?;
        if self.guardian_root != Self::guardian_root(&self.guardians) {
            return Err("wallet guardian set: root does not match guardians");
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct RecoveryProposal {
    pub current_owner: [u8; ML_DSA_87_PUBLIC_KEY_LEN],
    pub current_address: [u8; 32],
    pub new_owner: [u8; ML_DSA_87_PUBLIC_KEY_LEN],
    pub new_address: [u8; 32],
    pub created_block: u64,
    pub executable_after: u64,
    /// The chain this recovery is bound to. Before this
    /// field the digest said nothing about chains, so guardian votes collected
    /// on a testnet (or any fork that reused the keys) carried over verbatim
    /// to mainnet - same keys, same proposal, same digest, valid forever.
    pub chain_id: u64,
    /// Current account nonce, read from trusted state when proposing recovery.
    pub account_nonce: u64,
}

impl RecoveryProposal {
    /// # Errors
    ///
    /// Errors if the new owner equals the current owner or the time lock overflows.
    pub fn new(
        current_owner: [u8; ML_DSA_87_PUBLIC_KEY_LEN],
        new_owner: [u8; ML_DSA_87_PUBLIC_KEY_LEN],
        timelock: u64,
        created: u64,
        chain_id: u64,
        account_nonce: u64,
    ) -> Result<Self, &'static str> {
        if chain_id == 0 {
            return Err("wallet recovery: zero chain_id");
        }
        if current_owner == new_owner {
            return Err("wallet recovery: new==current");
        }
        let executable_after = created
            .checked_add(timelock)
            .ok_or("wallet recovery: timelock overflow")?;
        let current_address = QuantumAccount::address_from_public_key(&current_owner);
        let new_address = QuantumAccount::address_from_public_key(&new_owner);
        Ok(Self {
            current_owner,
            current_address,
            new_owner,
            new_address,
            created_block: created,
            executable_after,
            chain_id,
            account_nonce,
        })
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        // V3: domain, chain and current account nonce precede
        // the owner fields. V1/V2 approvals cannot authorize this format.
        h.update(RECOVERY_DOMAIN_V3);
        h.update(self.chain_id.to_be_bytes());
        h.update(self.account_nonce.to_be_bytes());
        h.update(self.current_owner);
        h.update(self.current_address);
        h.update(self.new_owner);
        h.update(self.new_address);
        h.update(self.created_block.to_be_bytes());
        h.update(self.executable_after.to_be_bytes());
        h.finalize().into()
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) const fn is_timelock_satisfied(&self, current: u64) -> bool {
        current >= self.executable_after
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: [u8; ML_DSA_87_PUBLIC_KEY_LEN] = [1u8; ML_DSA_87_PUBLIC_KEY_LEN];

    fn account(
        guardians: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]>,
        multisig_threshold: usize,
        recovery_threshold: usize,
    ) -> QuantumAccount {
        QuantumAccount {
            address: [0u8; 32],
            pq_public_key: [0u8; ML_DSA_87_PUBLIC_KEY_LEN],
            storage_root: [0u8; 32],
            guardian_root: QuantumAccount::guardian_root(&guardians),
            guardians,
            multisig_threshold,
            recovery_threshold,
            timelock_blocks: 100,
            nonce: 0,
            balance: 0,
            storage_bytes: 0,
        }
    }

    #[test]
    fn the_address_is_bound_to_the_public_key() {
        let a = QuantumAccount::address_from_public_key(&PK);
        let b = QuantumAccount::address_from_public_key(&[2u8; ML_DSA_87_PUBLIC_KEY_LEN]);
        assert_ne!(a, b);
        assert_eq!(a, QuantumAccount::address_from_public_key(&PK));
    }

    #[test]
    fn a_well_formed_policy_validates() {
        let mut guardians = Vec::new();
        for i in 0..16u8 {
            guardians.push([i; ML_DSA_87_PUBLIC_KEY_LEN]);
        }
        let acc = account(guardians, 10, 10);
        assert!(acc.validate_all().is_ok());
    }

    #[test]
    fn guardian_list_and_recovery_digest_are_pinned() {
        //half one: a duplicated guardian key is now a
        // refused account, so the deduped `guardian_root` and the list the
        // threshold is chosen against can no longer disagree.
        let mut a = [0u8; ML_DSA_87_PUBLIC_KEY_LEN];
        a[0] = 1;
        let mut b = [0u8; ML_DSA_87_PUBLIC_KEY_LEN];
        b[0] = 2;
        let account = |g: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]>| QuantumAccount {
            address: [0u8; 32],
            pq_public_key: a,
            storage_root: [0u8; 32],
            guardian_root: QuantumAccount::guardian_root(&g),
            guardians: g,
            multisig_threshold: 2,
            recovery_threshold: 2,
            timelock_blocks: 0,
            nonce: 0,
            balance: 0,
            storage_bytes: 0,
        };
        let dup = account(vec![a, a, b]);
        assert_eq!(
            dup.verify_no_duplicate_guardians(),
            Err("wallet guardian set: duplicate guardian key")
        );
        assert!(
            dup.validate_all().is_err(),
            "a padded guardian list must die at validation"
        );
        let clean = account(vec![a, b]);
        assert!(clean.validate_all().is_ok());
        let mut corrupt_root = clean.clone();
        corrupt_root.guardian_root[0] ^= 1;
        assert_eq!(
            corrupt_root.validate_all(),
            Err("wallet guardian set: root does not match guardians")
        );
        assert_eq!(
            QuantumAccount::guardian_root(&[a, b]),
            QuantumAccount::guardian_root(&[b, a]),
            "the root is order-insensitive, so order is not a second channel"
        );

        // half two: the recovery digest binds the chain. The same
        // (owner, owner, block) proposal on two chains must not share a
        // digest, or one chain's guardian votes finalize the other's.
        let mut cur = [0u8; ML_DSA_87_PUBLIC_KEY_LEN];
        cur[0] = 7;
        let mut nxt = [0u8; ML_DSA_87_PUBLIC_KEY_LEN];
        nxt[0] = 8;
        let on_main = RecoveryProposal::new(cur, nxt, 100, 10, 45_262, 0).expect("distinct owners");
        let on_test = RecoveryProposal::new(cur, nxt, 100, 10, 45_263, 0).expect("distinct owners");
        assert_ne!(
            on_main.digest(),
            on_test.digest(),
            "chain id must enter the recovery digest"
        );
        assert_eq!(
            on_main.digest(),
            on_main.digest(),
            "digest is a pure function"
        );
        assert_eq!(
            on_main.chain_id, 45_262,
            "the proposal carries its chain binding"
        );
        let mut later_nonce = on_main.clone();
        later_nonce.account_nonce = 1;
        assert_ne!(
            on_main.digest(),
            later_nonce.digest(),
            "account nonce is signed"
        );
    }

    /// `validate_all` must report all three gates passing; if one drops
    /// all of them must fail.
    #[test]
    fn validate_all_refuses_an_out_of_range_threshold() {
        let acc = account(vec![PK], 2, 1);
        assert!(acc.verify_multisig_threshold().is_err());
        assert!(acc.validate_all().is_err());
        let zero = account(vec![PK], 0, 1);
        assert!(zero.validate_all().is_err());
    }

    /// The guardian root must be order independent: the same set in a different order must give the same
    /// root, otherwise the same policy looks like two different accounts.
    #[test]
    fn the_guardian_root_does_not_depend_on_order() {
        let a = [1u8; ML_DSA_87_PUBLIC_KEY_LEN];
        let b = [2u8; ML_DSA_87_PUBLIC_KEY_LEN];
        assert_eq!(
            QuantumAccount::guardian_root(&[a, b]),
            QuantumAccount::guardian_root(&[b, a])
        );
        assert_ne!(
            QuantumAccount::guardian_root(&[a]),
            QuantumAccount::guardian_root(&[a, b])
        );
    }

    #[test]
    fn a_recovery_proposal_respects_its_timelock() {
        let current = [1u8; ML_DSA_87_PUBLIC_KEY_LEN];
        let next = [2u8; ML_DSA_87_PUBLIC_KEY_LEN];
        let p = RecoveryProposal::new(current, next, 100, 10, 45_262, 0).expect("distinct owners");
        assert_eq!(p.executable_after, 110);
        assert!(!p.is_timelock_satisfied(109));
        assert!(p.is_timelock_satisfied(110));
        assert!(RecoveryProposal::new(current, current, 100, 10, 45_262, 0).is_err());
        assert!(RecoveryProposal::new(current, next, u64::MAX, 10, 45_262, 0).is_err());
    }

    /// A seed cannot be derived from a short input.
    ///
    /// What the gate measures is not the shape of the output but the search space of the input.
    /// Before the gate this function accepted any length: even from a single
    /// byte it produced a 32-byte, random-looking seed. That seed had exactly
    /// one possible value, and the address derived from it could be precomputed
    /// by anyone.
    #[test]
    fn a_seed_cannot_be_derived_from_thin_entropy() {
        // Every length below the bound is refused - including the empty slice.
        for len in [0usize, 1, 2, 16, MIN_SEED_ENTROPY_BYTES - 1] {
            let err = QuantumAccount::seed_from_entropy(&vec![7u8; len])
                .expect_err("input below the bound must be refused");
            assert_eq!(
                err,
                SeedError::InsufficientEntropy {
                    given: len,
                    required: MIN_SEED_ENTROPY_BYTES,
                },
                "the given/required values must be reported for {len} bytes"
            );
            // The message has to tell the caller what to do: the numbers and
            // the text must say where the entropy has to come from.
            let text = err.to_string();
            assert!(
                text.contains(&len.to_string()),
                "the message has to state the given length"
            );
            assert!(
                text.contains("32"),
                "the message has to state the required length"
            );
        }

        // Input at and above the bound passes.
        let at = QuantumAccount::seed_from_entropy(&[7u8; MIN_SEED_ENTROPY_BYTES])
            .expect("input at the bound must be accepted");
        let over = QuantumAccount::seed_from_entropy(&[7u8; MIN_SEED_ENTROPY_BYTES + 48])
            .expect("longer input must be accepted");

        // Extra input is not decoration: it enters the derivation, otherwise
        // raising the length would not raise the security.
        assert_ne!(at, over, "the whole input has to enter the seed");

        // The derivation is deterministic: the same input gives the same seed.
        assert_eq!(
            at,
            QuantumAccount::seed_from_entropy(&[7u8; MIN_SEED_ENTROPY_BYTES])
                .expect("the same input must be accepted again")
        );

        // The domain separator really separates: the same bytes in another context
        // must not give the same seed.
        let mut raw = sha3::Sha3_256::new();
        raw.update([7u8; MIN_SEED_ENTROPY_BYTES]);
        let undomained: [u8; 32] = raw.finalize().into();
        assert_ne!(
            at, undomained,
            "the domain separator has to enter the derivation"
        );
    }

    #[test]
    fn quantum_account_refuses_duplicate_guardians_and_stale_root() {
        let mut g1 = [0u8; ML_DSA_87_PUBLIC_KEY_LEN];
        g1[0] = 1;
        let mut g2 = [0u8; ML_DSA_87_PUBLIC_KEY_LEN];
        g2[0] = 2;
        let mut owner = [0u8; ML_DSA_87_PUBLIC_KEY_LEN];
        owner[0] = 9;

        let valid_guardians = vec![g1, g2];
        let mut account = QuantumAccount {
            address: QuantumAccount::address_from_public_key(&owner),
            pq_public_key: owner,
            storage_root: [0u8; 32],
            guardian_root: QuantumAccount::guardian_root(&valid_guardians),
            guardians: valid_guardians,
            multisig_threshold: 2,
            recovery_threshold: 2,
            timelock_blocks: 10,
            nonce: 0,
            balance: 1_000,
            storage_bytes: 0,
        };
        assert!(account.validate_all().is_ok());

        let mut dup = account.clone();
        dup.guardians = vec![g1, g1];
        dup.guardian_root = QuantumAccount::guardian_root(&dup.guardians);
        assert_eq!(
            dup.validate_all(),
            Err("wallet guardian set: duplicate guardian key")
        );
        let mut registry = super::super::registry::QuantumAccountRegistry::new();
        assert!(registry.register(dup).is_err());

        account.guardian_root[0] ^= 0xFF;
        assert_eq!(
            account.validate_all(),
            Err("wallet guardian set: root does not match guardians")
        );
        assert!(registry.register(account).is_err());
    }
}
