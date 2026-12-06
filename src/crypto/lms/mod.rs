//! LMS (RFC 8554, NIST SP 800-208): the stateful hash-based signature of the
//! work lane, `LMS_SHA256_M32_H20` over `LMOTS_SHA256_N32_W8`.
//!
//! The work lane signs block locks and checkpoint attestations with LMS. Its
//! value is that it sits in a different hash family (SHA-256) and on a
//! different verification path than the signing lane's BPQS-2 (SHAKE-256),
//! so it is verified natively and never moved into a proof.
//!
//! * [`params`]: the parameter sets and the rotation threshold.
//! * [`tree`]: key generation from a forward-secure seed chain, signing and
//!   RFC 8554 Algorithm 6a verification. The wire format is the RFC's.
//! * [`counter`]: the on-chain counter rule and double-use evidence.
//! * [`signer`]: the node-side signer, one encrypted key file with the
//!   stateful counter written and synced before every release.
//!
//! WIRING: called from `src/ldf/` (block lock and attestation signatures,
//! the work-lane key registry and its counter state) in this package.

pub mod counter;
pub mod ots;
pub mod params;
pub mod signer;
pub mod tree;

#[cfg(test)]
mod tests;

use core::fmt;

/// Why an LMS operation refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LmsError {
    /// The bytes do not parse under the expected parameter sets.
    Malformed(&'static str),
    /// The recomputed root differs from the public key.
    BadSignature,
    /// The counter is past the end of the tree.
    CounterExhausted,
    /// The leaf is below the forward-secure ratchet.
    LeafErased(u32),
    /// The counter is below the chain's next counter for this key.
    CounterReused {
        /// The counter in the signature.
        q: u32,
        /// The next counter the chain accepts.
        next: u32,
    },
    /// The pair is not double-use evidence.
    NotEvidence(&'static str),
    /// The key file records a lower counter than the chain.
    StoreBehindChain {
        /// The next counter in the key file.
        local: u32,
        /// The next counter on the chain.
        chain: u32,
    },
    /// A fresh signature failed its own verification.
    SelfCheckFailed,
    /// The key file could not be read or written.
    Store(String),
}

impl fmt::Display for LmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed LMS input: {why}"),
            Self::BadSignature => write!(f, "LMS signature does not verify"),
            Self::CounterExhausted => write!(f, "LMS counter past the end of the tree"),
            Self::LeafErased(q) => write!(f, "LMS leaf {q} is below the ratchet"),
            Self::CounterReused { q, next } => {
                write!(f, "LMS counter {q} is below the next counter {next}")
            }
            Self::NotEvidence(why) => write!(f, "not double-use evidence: {why}"),
            Self::StoreBehindChain { local, chain } => write!(
                f,
                "LMS key file counter {local} is behind the chain counter {chain}"
            ),
            Self::SelfCheckFailed => write!(f, "fresh LMS signature failed its own check"),
            Self::Store(e) => write!(f, "LMS key file: {e}"),
        }
    }
}

impl std::error::Error for LmsError {}
