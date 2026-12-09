//! Retired standalone ML-DSA-87 threshold authorization profile.
//!
//! ML-DSA-87 is approved only as the ML component of the existing
//! AuthPolicy/account-policy signature. This module's V6 multi-key profile is
//! outside that role and is deliberately disabled. The shape types remain for
//! decoding old data, but constructors and verification fail closed.

use crate::crypto::primitives::{ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN};

/// The largest number of owners an account can carry.
///
/// Verification cost is directly proportional to the owner count: each
/// signature is one ML-DSA-87 verification. The upper bound limits the work a
/// single transaction can load onto a node.
pub const MAX_THRESHOLD_OWNERS: usize = 16;

/// Why a threshold configuration or a verification was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThresholdError {
    /// The owner list is empty.
    NoOwners,
    /// The owner count is above [`MAX_THRESHOLD_OWNERS`].
    TooManyOwners { count: usize },
    /// The owner list holds the same key more than once.
    DuplicateOwner,
    /// The threshold is zero: a policy that asks for no signature at all.
    ZeroThreshold,
    /// The threshold exceeds the owner count and can never be met.
    ThresholdAboveOwnerCount { threshold: usize, owners: usize },
    /// The number of valid signatures stayed below the threshold.
    ThresholdNotMet { valid: usize, threshold: usize },
    /// The standalone ML-DSA-87 threshold profile is outside AuthPolicy.
    ProfileDisabled,
    /// The signature belongs to a key that is not in the owner list.
    UnknownSigner { index: usize },
    /// The same owner sent more than one signature.
    RepeatedSigner { index: usize },
    /// The signature did not pass ML-DSA-87 verification.
    InvalidSignature { index: usize },
}

impl core::fmt::Display for ThresholdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoOwners => write!(f, "threshold mldsa: owner set is empty"),
            Self::TooManyOwners { count } => write!(
                f,
                "threshold mldsa: {count} owners exceeds the {MAX_THRESHOLD_OWNERS} allowed"
            ),
            Self::DuplicateOwner => {
                write!(f, "threshold mldsa: the owner set repeats a key")
            }
            Self::ZeroThreshold => write!(f, "threshold mldsa: threshold is zero"),
            Self::ThresholdAboveOwnerCount { threshold, owners } => write!(
                f,
                "threshold mldsa: threshold {threshold} exceeds {owners} owners and can never be met"
            ),
            Self::ThresholdNotMet { valid, threshold } => write!(
                f,
                "threshold mldsa: {valid} valid signatures below the threshold of {threshold}"
            ),
            Self::ProfileDisabled => write!(
                f,
                "standalone ML-DSA-87 threshold authorization is outside AuthPolicy"
            ),
            Self::UnknownSigner { index } => write!(
                f,
                "threshold mldsa: signature {index} is from a key outside the owner set"
            ),
            Self::RepeatedSigner { index } => write!(
                f,
                "threshold mldsa: signature {index} repeats an owner that already signed"
            ),
            Self::InvalidSignature { index } => {
                write!(f, "threshold mldsa: signature {index} does not verify")
            }
        }
    }
}

impl std::error::Error for ThresholdError {}

/// A signature an owner produced over a message.
#[derive(Debug, Clone)]
pub struct OwnerSignature {
    /// The signer's ML-DSA-87 public key.
    pub public_key: [u8; ML_DSA_87_PUBLIC_KEY_LEN],
    /// The FIPS 204 ML-DSA-87 signature.
    pub signature: [u8; ML_DSA_87_SIGNATURE_LEN],
}

/// A `t-of-n` multisig policy.
///
/// This is not threshold signing: `t` separate signatures are verified one by
/// one. The name says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigPolicy {
    owners: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]>,
    threshold: usize,
}

impl MultisigPolicy {
    /// Refuses construction: standalone ML-DSA-87 threshold signing is not an
    /// approved role. The legacy owner and threshold arguments are ignored.
    ///
    /// # Errors
    ///
    /// Always [`ThresholdError::ProfileDisabled`].
    pub fn new(
        _owners: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]>,
        _threshold: usize,
    ) -> Result<Self, ThresholdError> {
        Err(ThresholdError::ProfileDisabled)
    }

    #[must_use]
    pub const fn threshold(&self) -> usize {
        self.threshold
    }

    #[must_use]
    pub fn owners(&self) -> &[[u8; ML_DSA_87_PUBLIC_KEY_LEN]] {
        &self.owners
    }

    /// Refuses the retired standalone threshold profile.
    ///
    /// # Errors
    ///
    /// Always [`ThresholdError::ProfileDisabled`].
    pub fn verify(
        &self,
        _message: &[u8],
        _signatures: &[OwnerSignature],
    ) -> Result<(), ThresholdError> {
        Err(ThresholdError::ProfileDisabled)
    }

    /// Refuses the retired profile regardless of registry status.
    ///
    /// # Errors
    ///
    /// Always [`ThresholdError::ProfileDisabled`].
    pub fn verify_in(
        &self,
        _registry: &crate::crypto::scheme::SchemeStatusRegistry,
        _message: &[u8],
        _signatures: &[OwnerSignature],
    ) -> Result<(), ThresholdError> {
        Err(ThresholdError::ProfileDisabled)
    }
}

/// A message and the signatures that authorize it.
#[derive(Debug, Clone)]
pub struct MultisigAuthorization {
    pub signatures: Vec<OwnerSignature>,
}

impl MultisigAuthorization {
    /// # Errors
    ///
    /// Every error [`MultisigPolicy::verify`] returns.
    pub fn authorize(&self, policy: &MultisigPolicy, message: &[u8]) -> Result<(), ThresholdError> {
        policy.verify(message, &self.signatures)
    }
}

/// The gate surface: the single entry point the production path calls.
pub struct ThresholdGates;

impl ThresholdGates {
    /// # Errors
    ///
    /// Every error [`MultisigPolicy::verify`] returns.
    pub fn kq_threshold_mldsa_sig(
        policy: &MultisigPolicy,
        message: &[u8],
        auth: &MultisigAuthorization,
    ) -> Result<(), ThresholdError> {
        auth.authorize(policy, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_threshold_profile_is_disabled() {
        let owners = vec![[0xA5; ML_DSA_87_PUBLIC_KEY_LEN]];
        assert_eq!(
            MultisigPolicy::new(owners, 1),
            Err(ThresholdError::ProfileDisabled)
        );
    }
}
