//! The Garden invite: a record one member signs, carried in a link and a QR.
//!
//! The record names the Garden's chain id and genesis digest, the inviter,
//! when it expires, how many joins it admits and the peer addresses a joiner
//! dials. It travels in the fragment of
//! `https://budlum.com/garden/#join=<record>`, so it never reaches a server.
//!
//! Every member invites: the founder's invite is checked exactly like anyone
//! else's. The chain checks the signature against the inviter's membership at
//! the moment of the join, so an invite from someone who has left is refused,
//! and a refusal always names its reason ([`InviteRefusal`]).
//!
//! The wire form is decoded with hard bounds before any allocation follows a
//! length read from the input ([`GardenInvite::from_record`]).

use crate::core::hash::hash_fields_bytes;
use crate::crypto::primitives::{verify_signature, KeyPair};

const TAG_INVITE: &[u8] = b"BDLM_GARDEN_INVITE_V2";

/// Most peer addresses one invite carries.
pub const MAX_PEERS: usize = 8;
/// Longest peer address, in bytes.
pub const MAX_PEER_BYTES: usize = 256;
/// Longest encoded record a decoder reads, in characters.
pub const MAX_RECORD_CHARS: usize = 4096;
/// An Ed25519 signature.
pub const SIGNATURE_BYTES: usize = 64;
/// The longest lifetime an invite may state, in seconds (30 days).
pub const MAX_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;

/// A signed Garden invite.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GardenInvite {
    /// The Garden chain id.
    pub chain_id: u64,
    /// The digest of the Garden genesis ([`super::GardenGenesis::digest`]).
    pub genesis: [u8; 32],
    /// The inviting member: its address is its Ed25519 public key.
    pub inviter: [u8; 32],
    /// Seconds after which the invite admits nobody.
    pub expires_unix_secs: u64,
    /// How many joins the invite admits.
    pub max_uses: u32,
    /// Makes two invites with the same fields distinct.
    pub nonce: [u8; 16],
    /// Peer multiaddresses a joiner dials: direct, local or relayed.
    pub peers: Vec<String>,
    /// The inviter's signature over [`GardenInvite::signing_message`].
    pub signature: Vec<u8>,
}

/// Why an invite is refused. The code is stable; the web shows the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteRefusal {
    /// The record does not decode or breaks a bound.
    Malformed,
    /// The invite is for another chain.
    WrongChain,
    /// The genesis the joiner received is not the one the invite names.
    WrongGenesis,
    /// The invite has expired.
    Expired,
    /// Every use of the invite has been taken.
    UsedUp,
    /// The inviter is not a member (any more).
    InviterNotMember,
    /// The signature does not verify under the inviter's key.
    BadSignature,
}

impl InviteRefusal {
    /// The stable code the node and the web share.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "garden_invite_malformed",
            Self::WrongChain => "garden_invite_wrong_chain",
            Self::WrongGenesis => "garden_invite_wrong_genesis",
            Self::Expired => "garden_invite_expired",
            Self::UsedUp => "garden_invite_used_up",
            Self::InviterNotMember => "garden_invite_inviter_not_member",
            Self::BadSignature => "garden_invite_bad_signature",
        }
    }

    /// A sentence a person can read.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "the invite record is damaged",
            Self::WrongChain => "the invite is for another Garden",
            Self::WrongGenesis => "the Garden this invite names has a different genesis",
            Self::Expired => "the invite has expired",
            Self::UsedUp => "the invite has been used as many times as it allows",
            Self::InviterNotMember => "the person who signed the invite is no longer a member",
            Self::BadSignature => "the invite signature does not verify",
        }
    }
}

impl std::fmt::Display for InviteRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.reason())
    }
}

impl std::error::Error for InviteRefusal {}

/// What the chain knows when it checks an invite.
#[derive(Debug, Clone, Copy)]
pub struct InviteContext {
    /// The chain the join is executed on.
    pub chain_id: u64,
    /// The block time, in seconds.
    pub now_unix_secs: u64,
    /// Whether the inviter is a member now.
    pub inviter_is_member: bool,
    /// How many joins this invite has already admitted.
    pub uses: u64,
}

impl GardenInvite {
    /// The fields the signature covers.
    #[must_use]
    pub fn signing_message(&self) -> [u8; 32] {
        let mut fields: Vec<&[u8]> = Vec::with_capacity(8 + self.peers.len());
        let chain = self.chain_id.to_le_bytes();
        let expires = self.expires_unix_secs.to_le_bytes();
        let uses = self.max_uses.to_le_bytes();
        let count = (self.peers.len() as u64).to_le_bytes();
        fields.push(TAG_INVITE);
        fields.push(&chain);
        fields.push(&self.genesis);
        fields.push(&self.inviter);
        fields.push(&expires);
        fields.push(&uses);
        fields.push(&self.nonce);
        fields.push(&count);
        for peer in &self.peers {
            fields.push(peer.as_bytes());
        }
        hash_fields_bytes(&fields)
    }

    /// The invite's identity: the use counter is kept under it.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        self.signing_message()
    }

    /// Sign a new invite with the member key `key`.
    #[must_use]
    pub fn sign(
        key: &KeyPair,
        chain_id: u64,
        genesis: [u8; 32],
        expires_unix_secs: u64,
        max_uses: u32,
        nonce: [u8; 16],
        peers: Vec<String>,
    ) -> Self {
        let mut invite = Self {
            chain_id,
            genesis,
            inviter: key.public_key_bytes(),
            expires_unix_secs,
            max_uses,
            nonce,
            peers,
            signature: Vec::new(),
        };
        invite.signature = key.sign(&invite.signing_message()).to_vec();
        invite
    }

    /// Stateless bounds, checked before anything reads the record further.
    ///
    /// # Errors
    ///
    /// [`InviteRefusal::Malformed`] for any broken bound.
    pub fn check_shape(&self) -> Result<(), InviteRefusal> {
        if self.peers.len() > MAX_PEERS
            || self
                .peers
                .iter()
                .any(|p| p.is_empty() || p.len() > MAX_PEER_BYTES)
            || self.signature.len() != SIGNATURE_BYTES
            || self.max_uses == 0
            || !super::is_garden_chain_id(self.chain_id)
        {
            return Err(InviteRefusal::Malformed);
        }
        Ok(())
    }

    /// The full check the chain runs when a join carries this invite.
    ///
    /// # Errors
    ///
    /// The first [`InviteRefusal`] that applies, in a fixed order.
    pub fn verify(&self, ctx: &InviteContext) -> Result<(), InviteRefusal> {
        self.check_shape()?;
        if self.chain_id != ctx.chain_id {
            return Err(InviteRefusal::WrongChain);
        }
        verify_signature(&self.signing_message(), &self.signature, &self.inviter)
            .map_err(|_| InviteRefusal::BadSignature)?;
        if !ctx.inviter_is_member {
            return Err(InviteRefusal::InviterNotMember);
        }
        if ctx.now_unix_secs >= self.expires_unix_secs {
            return Err(InviteRefusal::Expired);
        }
        // An invite lives at most `MAX_LIFETIME_SECS`: one dated further out
        // would be a standing key to the garden, so the chain refuses it.
        if self.expires_unix_secs - ctx.now_unix_secs > MAX_LIFETIME_SECS {
            return Err(InviteRefusal::Malformed);
        }
        if ctx.uses >= u64::from(self.max_uses) {
            return Err(InviteRefusal::UsedUp);
        }
        Ok(())
    }

    /// The check a joiner runs on the genesis a member hands it.
    ///
    /// # Errors
    ///
    /// [`InviteRefusal::WrongGenesis`] when the digests differ.
    pub fn check_genesis(&self, genesis: &super::GardenGenesis) -> Result<(), InviteRefusal> {
        if genesis.chain_id != self.chain_id {
            return Err(InviteRefusal::WrongChain);
        }
        if genesis.digest() != self.genesis {
            return Err(InviteRefusal::WrongGenesis);
        }
        Ok(())
    }

    /// The record that travels in a link fragment and a QR: the postcard
    /// encoding, in unpadded URL-safe base64.
    ///
    /// # Errors
    ///
    /// [`InviteRefusal::Malformed`] when the invite breaks a bound.
    pub fn to_record(&self) -> Result<String, InviteRefusal> {
        self.check_shape()?;
        let bytes = postcard::to_allocvec(self).map_err(|_| InviteRefusal::Malformed)?;
        Ok(base64url_encode(&bytes))
    }

    /// Decode a record. The input is bounded before decoding, and the
    /// decoded invite is shape-checked before it is returned.
    ///
    /// # Errors
    ///
    /// [`InviteRefusal::Malformed`] for anything that is not a valid record.
    pub fn from_record(record: &str) -> Result<Self, InviteRefusal> {
        if record.is_empty() || record.len() > MAX_RECORD_CHARS {
            return Err(InviteRefusal::Malformed);
        }
        let bytes = base64url_decode(record).ok_or(InviteRefusal::Malformed)?;
        let (invite, rest): (Self, &[u8]) =
            postcard::take_from_bytes(&bytes).map_err(|_| InviteRefusal::Malformed)?;
        if !rest.is_empty() {
            return Err(InviteRefusal::Malformed);
        }
        invite.check_shape()?;
        Ok(invite)
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let take = chunk.len() + 1;
        for i in 0..take {
            let index = ((n >> (18 - 6 * i)) & 0x3f) as usize;
            if let Some(c) = ALPHABET.get(index) {
                out.push(char::from(*c));
            }
        }
    }
    out
}

fn base64url_value(c: u8) -> Option<u32> {
    ALPHABET
        .iter()
        .position(|a| *a == c)
        .and_then(|p| u32::try_from(p).ok())
}

fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for (i, c) in chunk.iter().enumerate() {
            n |= base64url_value(*c)? << (18 - 6 * i);
        }
        let produced = chunk.len() - 1;
        for i in 0..produced {
            out.push(((n >> (16 - 8 * i)) & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_round_trips_every_length() {
        for len in 0..40usize {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 % 251) as u8).collect();
            let text = base64url_encode(&bytes);
            assert_eq!(base64url_decode(&text).unwrap(), bytes);
        }
        assert!(base64url_decode("A").is_none());
        assert!(base64url_decode("AA=A").is_none());
    }
}
