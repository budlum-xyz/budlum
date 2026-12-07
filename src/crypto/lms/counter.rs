//! The on-chain counter rule and double-use evidence of work-lane LMS keys.
//!
//! Rule 1: the state keeps, per work-lane validator, the next counter `q`.
//! An accepted signature carries a `q` at or above it, and acceptance moves
//! it to `q + 1`. A leaf can therefore not be accepted twice on one fork.
//!
//! Rule 2: two valid signatures under one key and one `q` over different
//! messages are double-use evidence, whichever forks they came from.
//!
//! WIRING: applied by the work-lane key registry in `src/ldf/` in this
//! package.

use serde::{Deserialize, Serialize};

use super::params::must_rotate;
use super::tree::{signature_counter, verify, PublicKey};
use super::LmsError;

/// The chain's view of one work-lane key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterState {
    /// The next counter an accepted signature may carry.
    pub next_q: u32,
}

impl CounterState {
    /// A fresh key: no leaf used.
    #[must_use]
    pub const fn fresh() -> Self {
        Self { next_q: 0 }
    }

    /// Verify `sig` over `msg` under `pk` and apply the counter rule.
    ///
    /// # Errors
    ///
    /// [`LmsError::CounterReused`] for a counter below the next one, and the
    /// errors of [`verify`]. The state is unchanged on any error.
    pub fn accept(&mut self, pk: &PublicKey, msg: &[u8], sig: &[u8]) -> Result<u32, LmsError> {
        let q = signature_counter(sig)?;
        if q < self.next_q {
            return Err(LmsError::CounterReused {
                q,
                next: self.next_q,
            });
        }
        verify(pk, msg, sig)?;
        self.next_q = q + 1;
        Ok(q)
    }

    /// Whether the key behind this state must be rotated.
    #[must_use]
    pub fn must_rotate(&self, pk: &PublicKey) -> bool {
        must_rotate(pk.lms, self.next_q)
    }
}

/// Two signatures under one key and one counter over different messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoubleUseEvidence {
    /// The 56-byte public key.
    pub public_key: Vec<u8>,
    /// The first message.
    pub message_a: Vec<u8>,
    /// Its signature.
    pub signature_a: Vec<u8>,
    /// The second message.
    pub message_b: Vec<u8>,
    /// Its signature.
    pub signature_b: Vec<u8>,
}

impl DoubleUseEvidence {
    /// Check the evidence and return the doubly used counter.
    ///
    /// # Errors
    ///
    /// [`LmsError::NotEvidence`] when the messages are equal or the counters
    /// differ, and the errors of [`verify`] when either signature fails.
    pub fn check(&self) -> Result<u32, LmsError> {
        if self.message_a == self.message_b {
            return Err(LmsError::NotEvidence("the two messages are equal"));
        }
        let pk = PublicKey::from_bytes(&self.public_key)?;
        let qa = signature_counter(&self.signature_a)?;
        let qb = signature_counter(&self.signature_b)?;
        if qa != qb {
            return Err(LmsError::NotEvidence("the counters differ"));
        }
        verify(&pk, &self.message_a, &self.signature_a)?;
        verify(&pk, &self.message_b, &self.signature_b)?;
        Ok(qa)
    }
}
