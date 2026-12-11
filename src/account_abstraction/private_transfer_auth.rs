//! Private transfer authorization: nullifier and commitment checks behind a closed door.
//!
//! # What this module used to be
//!
//! All three verifications came out empty:
//!
//! * `verify_auth_sig` only checked `self.authorization_sig.len() != 4627`.
//!   Since the field is `[u8; 4627]`, that condition was always false at
//!   compile time and the function could return nothing but `Ok(())`. The
//!   signature was never verified and was bound to no key at all.
//! * `verify_commitment` only computed `SHA3-256(payload)`. Because the
//!   commitment covered neither the amount, nor the nullifier, nor the account,
//!   a different transfer carrying the same payload produced the same
//!   commitment.
//! * `verify_nullifier` was correct, but meant nothing on its own while
//!   `verify_auth_sig` was empty: who authorized the spend was unknown.
//!
//! The directory was never reached from `lib.rs`, so these three gaps did not
//! even compile.
//!
//! # What it is now: closed
//!
//! An unmasked private transfer never opens. The authorization this module
//! once checked was a standalone ML-DSA-87 signature, a role ML-DSA-87 no
//! longer has (it signs only as one part of an account policy), and a
//! transfer whose amount and nullifier sit in the clear is not private
//! whatever signs it. [`PrivateTransferGates::kq_private`] therefore refuses
//! every transfer with [`PrivateTransferError::Closed`] until real
//! zero-knowledge masking exists. What stays are the two library checks a
//! masked design will reuse: the blinded commitment and the spent-nullifier
//! set.
//!
//! WIRING: closed - an unmasked private transfer never opens; the gate
//! refuses every transfer, and the production private-transfer path
//! (`TransactionType::PrivateTransferSubmit` in the executor) does not call
//! this module.

use sha3::{Digest, Sha3_256};
use std::collections::BTreeSet;

/// Domain separator for the commitment.
pub const PRIVATE_TRANSFER_COMMITMENT_DOMAIN: &[u8] = b"BUDLUM_PRIVATE_TRANSFER_COMMITMENT_V1";

/// Why a private transfer was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateTransferError {
    /// The nullifier was already spent: a double spend.
    NullifierAlreadySpent,
    /// The commitment does not match the declared fields.
    CommitmentMismatch,
    /// The amount is zero.
    ZeroAmount,
    /// Unmasked private transfers are closed.
    Closed,
}

impl core::fmt::Display for PrivateTransferError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NullifierAlreadySpent => {
                write!(f, "wallet private: nullifier was already spent")
            }
            Self::CommitmentMismatch => write!(
                f,
                "wallet private: commitment does not match the declared transfer"
            ),
            Self::ZeroAmount => write!(f, "wallet private: amount is zero"),
            Self::Closed => write!(
                f,
                "wallet private: unmasked private transfers are closed until zero-knowledge \
                 masking exists"
            ),
        }
    }
}

impl std::error::Error for PrivateTransferError {}

/// The transfer's commitment: nullifier, amount and blinding together.
///
/// Without the blinding the commitment would be guessable: if the amount comes
/// from a narrow set (1, 10, 100, and so on) an attacker could compute every
/// possible commitment and read the amount back out.
#[must_use]
pub fn transfer_commitment(nullifier: &[u8; 32], amount: u64, blinding: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(PRIVATE_TRANSFER_COMMITMENT_DOMAIN);
    h.update(nullifier);
    h.update(amount.to_be_bytes());
    h.update(blinding);
    h.finalize().into()
}

/// One private transfer as the closed door sees it.
#[derive(Debug, Clone)]
pub struct PrivateTransferAuth {
    pub nullifier: [u8; 32],
    pub commitment: [u8; 32],
    pub amount: u64,
}

impl PrivateTransferAuth {
    /// Is the nullifier in the spent set?
    ///
    /// # Errors
    ///
    /// [`PrivateTransferError::NullifierAlreadySpent`].
    pub fn verify_nullifier(&self, spent: &BTreeSet<[u8; 32]>) -> Result<(), PrivateTransferError> {
        if spent.contains(&self.nullifier) {
            return Err(PrivateTransferError::NullifierAlreadySpent);
        }
        Ok(())
    }

    /// Does the commitment still hold when recomputed from the declared
    /// nullifier and amount?
    ///
    /// # Errors
    ///
    /// [`PrivateTransferError::ZeroAmount`], [`PrivateTransferError::CommitmentMismatch`].
    pub fn verify_commitment(&self, blinding: &[u8; 32]) -> Result<(), PrivateTransferError> {
        if self.amount == 0 {
            return Err(PrivateTransferError::ZeroAmount);
        }
        if *blinding == [0u8; 32] || self.nullifier == [0u8; 32] {
            return Err(PrivateTransferError::CommitmentMismatch);
        }
        if transfer_commitment(&self.nullifier, self.amount, blinding) != self.commitment {
            return Err(PrivateTransferError::CommitmentMismatch);
        }
        Ok(())
    }
}

/// The gate surface: the single entry point a production path should call.
pub struct PrivateTransferGates;

impl PrivateTransferGates {
    /// Refuse the transfer: unmasked private transfers are closed. The
    /// commitment and the nullifier are still checked first, so a malformed
    /// or double-spending transfer reports what is wrong with it.
    ///
    /// # Errors
    ///
    /// The commitment and nullifier refusals of [`PrivateTransferAuth`],
    /// else [`PrivateTransferError::Closed`], always.
    pub fn kq_private(
        auth: &PrivateTransferAuth,
        spent: &BTreeSet<[u8; 32]>,
        blinding: &[u8; 32],
    ) -> Result<(), PrivateTransferError> {
        auth.verify_commitment(blinding)?;
        auth.verify_nullifier(spent)?;
        Err(PrivateTransferError::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transfer(nullifier: [u8; 32], amount: u64, blinding: &[u8; 32]) -> PrivateTransferAuth {
        PrivateTransferAuth {
            nullifier,
            commitment: transfer_commitment(&nullifier, amount, blinding),
            amount,
        }
    }

    /// A well-formed, unspent transfer still does not pass: the door is
    /// closed until masking exists.
    #[test]
    fn a_well_formed_unmasked_transfer_is_refused_as_closed() {
        let blinding = [9u8; 32];
        let auth = transfer([1u8; 32], 100, &blinding);
        assert_eq!(
            PrivateTransferGates::kq_private(&auth, &BTreeSet::new(), &blinding),
            Err(PrivateTransferError::Closed)
        );
    }

    #[test]
    fn a_spent_nullifier_is_refused() {
        let blinding = [9u8; 32];
        let auth = transfer([1u8; 32], 100, &blinding);
        let mut spent = BTreeSet::new();
        spent.insert([1u8; 32]);
        assert_eq!(
            PrivateTransferGates::kq_private(&auth, &spent, &blinding),
            Err(PrivateTransferError::NullifierAlreadySpent)
        );
    }

    /// The commitment covers the amount: raising it after the fact breaks
    /// the commitment.
    #[test]
    fn raising_the_amount_after_committing_is_refused() {
        let blinding = [9u8; 32];
        let mut auth = transfer([1u8; 32], 1, &blinding);
        auth.amount = 1000;
        assert_eq!(
            auth.verify_commitment(&blinding),
            Err(PrivateTransferError::CommitmentMismatch)
        );
    }

    #[test]
    fn private_transfer_refuses_zero_nullifier_and_zero_blinding() {
        let auth = transfer([0u8; 32], 100, &[9u8; 32]);
        assert_eq!(
            auth.verify_commitment(&[9u8; 32]),
            Err(PrivateTransferError::CommitmentMismatch)
        );
        let auth = transfer([1u8; 32], 100, &[0u8; 32]);
        assert_eq!(
            auth.verify_commitment(&[0u8; 32]),
            Err(PrivateTransferError::CommitmentMismatch)
        );
    }

    #[test]
    fn a_zero_amount_is_refused() {
        let blinding = [9u8; 32];
        let auth = transfer([1u8; 32], 0, &blinding);
        assert_eq!(
            auth.verify_commitment(&blinding),
            Err(PrivateTransferError::ZeroAmount)
        );
    }

    /// Without a blinding the commitment would be guessable; a different
    /// blinding must produce a different commitment.
    #[test]
    fn the_blinding_factor_changes_the_commitment() {
        let a = transfer_commitment(&[1u8; 32], 100, &[1u8; 32]);
        let b = transfer_commitment(&[1u8; 32], 100, &[2u8; 32]);
        assert_ne!(a, b);
    }
}
