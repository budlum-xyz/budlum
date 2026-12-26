//! A circle: a small network made of keys alone.
//!
//! It has no server, no administrator and no address, and nothing outside
//! shows that it is there. [`tree`] agrees on keys, [`circle`] keeps the
//! journal and the volumes, [`share`] gives files from one circle to
//! another, [`recovery`] brings a person back who lost every device,
//! [`link`] gives one file to somebody without a wallet, [`nft`] hands a
//! sealed NFT on and [`report`] shows one file and no other.

pub mod circle;
pub mod inheritance;
pub mod keep;
pub mod link;
pub mod memory;
pub mod nft;
pub mod recovery;
pub mod report;
pub mod share;
pub mod shelf;
pub mod tree;

pub use bud_core::sealed_volume::Hash;
pub use circle::{Circle, CircleError};
pub(crate) use recovery::passphrase_key as recovery_key;
