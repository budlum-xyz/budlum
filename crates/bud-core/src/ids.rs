//! The 32-byte names the chain and its clients share.

/// An object is named by its commitment.
pub type ObjectKey = [u8; 32];
/// A validator or account address.
pub type Address = [u8; 32];
/// An NFT id.
pub type NftId = [u8; 32];
