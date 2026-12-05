//! Errors. Every refusal is typed, so a caller can tell a malformed
//! signature from a leaf that does not match the map.

use core::fmt;

/// Why a BPQS-2 operation refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The scheme id names no BPQS-2 profile.
    UnknownProfile(u16),
    /// The byte string has the wrong length for the profile.
    WrongLength {
        /// Length the profile requires.
        expected: usize,
        /// Length that was supplied.
        got: usize,
    },
    /// The signature carries a different era than the context expects.
    WrongEra {
        /// Era the verifier expected.
        expected: u32,
        /// Era in the signature.
        got: u32,
    },
    /// The signature carries a different leaf than the leaf map assigns.
    WrongLeaf {
        /// Leaf the map assigns.
        expected: u32,
        /// Leaf in the signature.
        got: u32,
    },
    /// The leaf is outside the tree.
    LeafOutOfRange(u64),
    /// The recomputed root differs from the public key.
    BadSignature,
    /// The context string is longer than 255 bytes.
    ContextTooLong(usize),
    /// The leaf was already used for a different message. Signing refuses.
    LeafAlreadyUsed {
        /// Era of the used leaf.
        era: u32,
        /// The used leaf.
        leaf: u32,
    },
    /// The leaf is below the forward-secure ratchet: its seed was deleted.
    SeedErased(u32),
    /// The key store is behind the chain: a restored backup or a second
    /// signer. Starting would risk signing a used leaf twice.
    StoreBehindChain {
        /// Highest leaf the local store has recorded.
        local: Option<u32>,
        /// Highest leaf the chain has seen used.
        chain: u32,
    },
    /// The freshly produced signature did not verify (fault injection).
    SelfCheckFailed,
    /// The durable store could not be written or read.
    Store(String),
    /// A leaf-map input was out of range (height below the era start,
    /// attempt above 1, counter past the era).
    LeafMap(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownProfile(id) => write!(f, "scheme id {id:#06x} is no BPQS-2 profile"),
            Error::WrongLength { expected, got } => {
                write!(f, "wrong length: expected {expected} bytes, got {got}")
            }
            Error::WrongEra { expected, got } => {
                write!(f, "wrong era: expected {expected}, got {got}")
            }
            Error::WrongLeaf { expected, got } => {
                write!(f, "wrong leaf: expected {expected}, got {got}")
            }
            Error::LeafOutOfRange(l) => write!(f, "leaf {l} is outside the tree"),
            Error::BadSignature => write!(f, "signature does not verify"),
            Error::ContextTooLong(n) => write!(f, "context of {n} bytes exceeds 255"),
            Error::LeafAlreadyUsed { era, leaf } => {
                write!(
                    f,
                    "leaf {leaf} of era {era} already signed a different message"
                )
            }
            Error::SeedErased(l) => write!(f, "seed of leaf {l} was erased by the ratchet"),
            Error::StoreBehindChain { local, chain } => write!(
                f,
                "key store high-water {local:?} is behind the chain's last used leaf {chain}"
            ),
            Error::SelfCheckFailed => write!(f, "fresh signature failed its own verification"),
            Error::Store(e) => write!(f, "key store: {e}"),
            Error::LeafMap(why) => write!(f, "leaf map: {why}"),
        }
    }
}

impl std::error::Error for Error {}
