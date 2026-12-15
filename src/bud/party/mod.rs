//! Party custody: messages and calls kept by their parties alone.
//!
//! A session is 2 to 8 validators. Each party's node holds the session's
//! sealed objects; the network stores none of them, draws no placement and
//! charges no storage fee. Media bytes never enter a block: what the chain
//! may carry is the parties' identities, an optional record of the heads
//! they agreed on, and an NFT bound to it.
//!
//! - [`session`]: who the parties are, the session id, the session secret
//!   each party receives in an X-Wing capsule and the keys derived from it.
//! - [`chain`]: each sender's chain of sealed live objects, linked by
//!   `prev_object`, and its head.
//! - [`wire`]: the requests and answers of `/budlum/bud/party/1`, in a
//!   canonical bounded encoding.
//! - [`archive`]: one file carrying every link of a session byte for byte,
//!   verified against the heads it was made from.
//! - [`store`]: the node's party store as a trait over a key-value space,
//!   and the rules a push is accepted under.
//!
//! The module is pure: the network, the disk and the validator directory are
//! traits, so a phone core can link it as source. There is no forward
//! secrecy: the parties keep the history, so they keep the session secret.

pub mod archive;
pub mod chain;
pub mod session;
pub mod store;
pub mod wire;

use super::registry::Address;

/// The fewest parties a session has.
pub const MIN_PARTIES: usize = 2;

/// The most parties any session has, whatever the chain's parameters say.
pub const MAX_PARTIES_CEILING: usize = 8;

/// The largest link: one sealed live object, encoded.
pub const MAX_LINK_BYTES: u64 = 4 << 20;

/// The most links one `Fetch` answers.
pub const MAX_FETCH_LINKS: u32 = 16;

/// The links a sender pushes before it waits for receipts.
pub const UNACKED_WINDOW: u64 = 32;

/// The validator directory as the party code reads it: the transport key
/// of a registered validator.
pub trait PeerDirectory {
    /// The 32-byte Ed25519 transport key `address` registered, if it is a
    /// validator.
    fn peer_key(&self, address: &Address) -> Option<[u8; 32]>;
}

/// Why a party operation is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartyError {
    /// The parties are not 2 to the maximum, sorted and distinct.
    Parties(&'static str),
    /// A party is not in the validator directory.
    NotValidator(Address),
    /// A link is not a sealed live object, or too large.
    BadLink(&'static str),
    /// A link's `prev_object` is not the head it should follow.
    BrokenChain {
        /// The head the link should follow.
        expected: [u8; 32],
    },
    /// A link's sequence number is not the next one.
    WrongSeq {
        /// The next sequence number.
        expected: u64,
    },
    /// A capsule or a link did not open.
    Open(&'static str),
    /// A message did not decode.
    Wire(&'static str),
    /// An archive did not parse or verify.
    Archive(&'static str),
    /// The store refused.
    Store(&'static str),
}

impl std::fmt::Display for PartyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parties(why) => write!(f, "parties: {why}"),
            Self::NotValidator(a) => write!(f, "{} is not a validator", hex::encode(a)),
            Self::BadLink(why) => write!(f, "link: {why}"),
            Self::BrokenChain { expected } => {
                write!(f, "the link does not follow {}", hex::encode(expected))
            }
            Self::WrongSeq { expected } => write!(f, "the next link is {expected}"),
            Self::Open(why) => write!(f, "does not open: {why}"),
            Self::Wire(why) => write!(f, "wire: {why}"),
            Self::Archive(why) => write!(f, "archive: {why}"),
            Self::Store(why) => write!(f, "store: {why}"),
        }
    }
}

impl std::error::Error for PartyError {}
