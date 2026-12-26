//! B.U.D. on the owner's device.
//!
//! [`put`] codes a file, seals it when asked, has the wallet register it and
//! hands every holder its share. [`get`] and [`read_range`] read an object
//! back and hold every byte to what the chain names. The gateway in between
//! carries symbols: it sees no key, and nothing it answers is trusted.
//!
//! Content is read in passes from a [`bud_core::stream::Reopen`] and its
//! coded payload waits in a [`bud_core::stream::Scratch`], so one segment is
//! in memory however long the file is. What the device gives (requests, the
//! wallet, a clock) is behind [`Host`]: a page answers with `fetch`, a phone
//! with threads ([`blocking`]).

mod film;
mod get;
mod host;
#[cfg(feature = "machine")]
pub mod machine;
mod put;
#[cfg(all(feature = "wasm", target_family = "wasm"))]
mod web;

#[cfg(not(target_family = "wasm"))]
pub mod blocking;

pub use get::{get, read_range};
pub use host::{Call, Host, Progress, Registration, Stage, Traces};
pub use put::{put, Lean, PutOptions, Seal, Stored};

/// Why a client step failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The gateway or the wallet refused, or did not answer.
    #[error("{0}")]
    Host(String),
    /// An answer lacks what a step needs.
    #[error("{0}")]
    Answer(#[from] bud_core::client::ClientError),
    /// The content does not code, or what was fetched is not the object.
    #[error("{0:?}")]
    Object(bud_core::pipeline::PipelineError),
    /// Bytes that do not fit what the chain names.
    #[error("{0}")]
    Content(String),
    /// Content longer than one object of this chain.
    #[error("the content is {len} bytes and one object holds {max}: open an upload session at a gateway")]
    TooLong {
        /// The content's length.
        len: u64,
        /// The chain's object ceiling.
        max: u64,
    },
    /// The network has too few holders to take a registration.
    #[error("the network holds {have} Full custodians of the {need} a registration needs")]
    TooFewHolders {
        /// Holders there are.
        have: u64,
        /// Holders a registration needs.
        need: u64,
    },
    /// The placement was not drawn in time; the object is registered and
    /// [`put`] with [`PutOptions::registered`] finishes it.
    #[error("the placement of {0} is not drawn yet")]
    NotPlaced(String),
}

impl From<bud_core::pipeline::PipelineError> for Error {
    fn from(e: bud_core::pipeline::PipelineError) -> Self {
        Self::Object(e)
    }
}
