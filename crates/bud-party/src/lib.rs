//! Party custody on the network.
//!
//! A session's parties are nodes and phones, and both run what is here:
//!
//! - [`service`]: the store over a key-value space, the answers to
//!   `/budlum/bud/party/1` and the delivery of every link to every other
//!   party. The validator directory and the way out are a trait
//!   ([`service::PartyNet`]).
//! - [`codec`]: the protocol's messages, each bounded before it is read.
//! - [`relay`]: where two parties nobody can dial meet, without telling
//!   each other: both read the relays from the validator directory and rank
//!   them the same way.
//! - [`file_store`]: a key-value space in a folder, for a phone.
//! - [`phone`]: a phone's own connection, which speaks this protocol and
//!   nothing else.
//!
//! The sessions, chains and messages themselves are `bud_core::party`.

pub mod codec;
pub mod file_store;
pub mod phone;
pub mod relay;
pub mod service;

/// The libp2p identity of a registered Ed25519 transport key.
///
/// # Errors
///
/// A zero key, or one that is no Ed25519 public key.
pub fn ed25519_key_to_peer_id(key: &[u8; 32]) -> Result<libp2p::PeerId, String> {
    use libp2p::identity;
    if *key == [0u8; 32] {
        return Err(String::from("validator peer_id is zero"));
    }
    let pk = identity::ed25519::PublicKey::try_from_bytes(key)
        .map_err(|e| format!("invalid validator Ed25519 peer key: {e}"))?;
    Ok(libp2p::PeerId::from(identity::PublicKey::from(pk)))
}
