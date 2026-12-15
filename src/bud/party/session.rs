//! A party session: its parties, its id, its secret and the keys derived
//! from it.
//!
//! `session_id = H("BDLM_BUD_PARTY_SESSION_V1", party count, parties,
//! nonce)`. The opener draws a 32-byte session secret and sends it to every
//! other party in an X-Wing capsule sealed to that party's receive key, the
//! session id as associated data. A sender's key is
//! `H("BDLM_BUD_PARTY_KEY_V1", secret, session_id, sender)` and the content
//! key of its link `seq` is `H("BDLM_BUD_PARTY_LINK_KEY_V1", sender key,
//! seq)`. The secret is kept with the history: there is no forward secrecy.

use super::{PartyError, PeerDirectory, MAX_PARTIES_CEILING, MIN_PARTIES};
use crate::bud::content_id::ContentKey;
use crate::bud::registry::Address;
use crate::core::hash::hash_fields_bytes;
use crate::crypto::hpke::{HpkeEnvelope, HpkeKeyPair};
use zeroize::Zeroizing;

/// The session id tag.
pub const PARTY_SESSION_TAG: &[u8] = b"BDLM_BUD_PARTY_SESSION_V1";

/// The sender key tag.
pub const PARTY_KEY_TAG: &[u8] = b"BDLM_BUD_PARTY_KEY_V1";

/// The link content key tag.
pub const PARTY_LINK_KEY_TAG: &[u8] = b"BDLM_BUD_PARTY_LINK_KEY_V1";

/// The capsule's HPKE `info`.
pub const PARTY_CAPSULE_TAG: &[u8] = b"BDLM_BUD_PARTY_CAPSULE_V1";

/// What a session carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PartyKind {
    /// Messages: a file cut into links (a voice message is one).
    Message,
    /// A call: short links pushed continuously.
    Call,
}

impl PartyKind {
    /// The kind's wire byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Message => 0,
            Self::Call => 1,
        }
    }

    /// The kind a wire byte names.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Message),
            1 => Some(Self::Call),
            _ => None,
        }
    }
}

/// The id of the session of `parties` opened with `nonce`.
#[must_use]
pub fn session_id(parties: &[Address], nonce: &[u8; 32]) -> [u8; 32] {
    let count = parties.len() as u64;
    let joined: Vec<u8> = parties.iter().flat_map(|p| p.iter().copied()).collect();
    hash_fields_bytes(&[PARTY_SESSION_TAG, &count.to_le_bytes(), &joined, nonce])
}

/// Check that `parties` are `MIN_PARTIES..=max_parties` addresses, sorted
/// and distinct.
///
/// # Errors
///
/// [`PartyError::Parties`] naming the rule that fails.
pub fn check_parties(parties: &[Address], max_parties: usize) -> Result<(), PartyError> {
    let max = max_parties.min(MAX_PARTIES_CEILING);
    if parties.len() < MIN_PARTIES {
        return Err(PartyError::Parties("fewer than two"));
    }
    if parties.len() > max {
        return Err(PartyError::Parties("more than the maximum"));
    }
    if parties.windows(2).any(|w| w.first() >= w.get(1)) {
        return Err(PartyError::Parties("not sorted and distinct"));
    }
    Ok(())
}

/// A session: its parties, its nonce and its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartySession {
    parties: Vec<Address>,
    nonce: [u8; 32],
    id: [u8; 32],
    kind: PartyKind,
}

impl PartySession {
    /// A session of `parties` with `nonce`, every party a validator in
    /// `directory`.
    ///
    /// # Errors
    ///
    /// [`PartyError::Parties`] for parties out of rule, and
    /// [`PartyError::NotValidator`] for a party the directory does not
    /// hold: no session opens with an address outside it.
    pub fn new(
        parties: Vec<Address>,
        nonce: [u8; 32],
        kind: PartyKind,
        max_parties: usize,
        directory: &dyn PeerDirectory,
    ) -> Result<Self, PartyError> {
        check_parties(&parties, max_parties)?;
        if let Some(missing) = parties.iter().find(|p| directory.peer_key(p).is_none()) {
            return Err(PartyError::NotValidator(*missing));
        }
        let id = session_id(&parties, &nonce);
        Ok(Self {
            parties,
            nonce,
            id,
            kind,
        })
    }

    /// The session id.
    #[must_use]
    pub const fn id(&self) -> &[u8; 32] {
        &self.id
    }

    /// The parties, sorted.
    #[must_use]
    pub fn parties(&self) -> &[Address] {
        &self.parties
    }

    /// The nonce the session was opened with.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }

    /// The session's kind.
    #[must_use]
    pub const fn kind(&self) -> PartyKind {
        self.kind
    }

    /// Whether `address` is a party.
    #[must_use]
    pub fn is_party(&self, address: &Address) -> bool {
        self.parties.binary_search(address).is_ok()
    }

    /// The parties other than `me`.
    #[must_use]
    pub fn others(&self, me: &Address) -> Vec<Address> {
        self.parties.iter().filter(|p| *p != me).copied().collect()
    }
}

/// A session secret, wiped on drop.
#[derive(Clone)]
pub struct SessionSecret(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for SessionSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionSecret(..)")
    }
}

impl SessionSecret {
    /// A secret from its bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// A fresh random secret.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
        Self::from_bytes(bytes)
    }

    /// The secret's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key `sender` seals its links under in session `session_id`.
    #[must_use]
    pub fn sender_key(&self, session_id: &[u8; 32], sender: &Address) -> SenderKey {
        SenderKey(Zeroizing::new(hash_fields_bytes(&[
            PARTY_KEY_TAG,
            self.0.as_slice(),
            session_id,
            sender,
        ])))
    }

    /// The capsule carrying this secret to the holder of `receive_key`,
    /// bound to `session_id`.
    ///
    /// # Errors
    ///
    /// [`PartyError::Open`] for a receive key that is not an X-Wing key.
    pub fn capsule_for(
        &self,
        receive_key: &[u8],
        session_id: &[u8; 32],
    ) -> Result<Vec<u8>, PartyError> {
        HpkeEnvelope::seal(
            receive_key,
            PARTY_CAPSULE_TAG,
            session_id,
            self.0.as_slice(),
        )
        .map(|e| e.to_bytes())
        .map_err(|_| PartyError::Open("receive key"))
    }

    /// The secret a capsule carries to `keys`, bound to `session_id`.
    ///
    /// # Errors
    ///
    /// [`PartyError::Open`] for a capsule sealed to another key, for another
    /// session, or changed.
    pub fn open_capsule(
        keys: &HpkeKeyPair,
        session_id: &[u8; 32],
        capsule: &[u8],
    ) -> Result<Self, PartyError> {
        let envelope =
            HpkeEnvelope::from_bytes(capsule).map_err(|_| PartyError::Open("capsule"))?;
        let plain = Zeroizing::new(
            keys.open(PARTY_CAPSULE_TAG, session_id, &envelope)
                .map_err(|_| PartyError::Open("capsule"))?,
        );
        let bytes: [u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| PartyError::Open("capsule length"))?;
        Ok(Self::from_bytes(bytes))
    }
}

/// A sender's key, wiped on drop.
#[derive(Clone)]
pub struct SenderKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for SenderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SenderKey(..)")
    }
}

impl SenderKey {
    /// The content key of link `seq`.
    #[must_use]
    pub fn link_key(&self, seq: u64) -> ContentKey {
        ContentKey(hash_fields_bytes(&[
            PARTY_LINK_KEY_TAG,
            self.0.as_slice(),
            &seq.to_le_bytes(),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Dir(BTreeMap<Address, [u8; 32]>);

    impl PeerDirectory for Dir {
        fn peer_key(&self, address: &Address) -> Option<[u8; 32]> {
            self.0.get(address).copied()
        }
    }

    fn dir(addrs: &[Address]) -> Dir {
        Dir(addrs.iter().map(|a| (*a, [a[0]; 32])).collect())
    }

    #[test]
    fn a_session_id_binds_its_parties_and_nonce() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let nonce = [7u8; 32];
        let id = session_id(&[a, b], &nonce);
        assert_ne!(id, session_id(&[a, c], &nonce), "another party");
        assert_ne!(id, session_id(&[a, b, c], &nonce), "one more party");
        assert_ne!(id, session_id(&[a, b], &[8u8; 32]), "another nonce");
        let s = PartySession::new(vec![a, b], nonce, PartyKind::Message, 8, &dir(&[a, b])).unwrap();
        assert_eq!(s.id(), &id);
        assert!(s.is_party(&a) && !s.is_party(&c));
        assert_eq!(s.others(&a), vec![b]);

        // Parties are 2 to the maximum, sorted and distinct, and every one
        // a validator.
        let d = dir(&[a, b, c]);
        assert!(PartySession::new(vec![a], nonce, PartyKind::Call, 8, &d).is_err());
        assert!(PartySession::new(vec![b, a], nonce, PartyKind::Call, 8, &d).is_err());
        assert!(PartySession::new(vec![a, a], nonce, PartyKind::Call, 8, &d).is_err());
        assert!(PartySession::new(vec![a, b, c], nonce, PartyKind::Call, 2, &d).is_err());
        assert_eq!(
            PartySession::new(vec![a, [9u8; 32]], nonce, PartyKind::Call, 8, &d),
            Err(PartyError::NotValidator([9u8; 32]))
        );
        let many: Vec<Address> = (1..=9u8).map(|i| [i; 32]).collect();
        assert!(check_parties(&many, 64).is_err(), "eight is the ceiling");
    }

    #[test]
    fn the_session_secret_reaches_only_its_receiver_for_its_session() {
        let receiver = HpkeKeyPair::from_seed(&[4u8; 32]).unwrap();
        let other = HpkeKeyPair::from_seed(&[5u8; 32]).unwrap();
        let secret = SessionSecret::generate();
        let id = [1u8; 32];
        let capsule = secret.capsule_for(receiver.public_key(), &id).unwrap();
        let opened = SessionSecret::open_capsule(&receiver, &id, &capsule).unwrap();
        assert_eq!(opened.as_bytes(), secret.as_bytes());
        assert!(SessionSecret::open_capsule(&other, &id, &capsule).is_err());
        assert!(SessionSecret::open_capsule(&receiver, &[2u8; 32], &capsule).is_err());
        // Each sender and each link has its own key.
        let ka = secret.sender_key(&id, &[1u8; 32]);
        let kb = secret.sender_key(&id, &[2u8; 32]);
        assert_ne!(ka.link_key(0).0, kb.link_key(0).0);
        assert_ne!(ka.link_key(0).0, ka.link_key(1).0);
    }
}
