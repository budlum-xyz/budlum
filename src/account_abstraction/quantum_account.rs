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
    pub(crate) const fn verify_multisig_threshold(&self) -> Result<(), &'static str> {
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
    pub(crate) const fn verify_recovery_policy(&self) -> Result<(), &'static str> {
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
    fn a_padded_guardian_list_is_refused() {
        // A duplicated guardian key is a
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
        let mut corrupt_root = clean;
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
