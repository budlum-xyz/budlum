//! A sender's chain of links.
//!
//! Every link is a sealed, live BOF-1 object of at most [`MAX_LINK_BYTES`]
//! whose `prev_object` is the commitment of the link before it; the first
//! link follows `H("BDLM_BUD_PARTY_CHAIN_V1", session_id, sender)`. A
//! link's commitment is the ordinary object commitment under P0. A call's
//! links carry their media raw (it is already coded, and a choice only adds
//! latency); a message's links take the codec choice of any sealed object.
//!
//! A sender's head is three values: the last link's commitment, the links
//! and their bytes. A session's summary is every sender's head.

use super::session::SenderKey;
use super::{PartyError, MAX_LINK_BYTES};
use crate::bud::bof1::{Flags, Object};
use crate::bud::limits::Profile;
use crate::bud::meter::Meter;
use crate::bud::registry::Address;
use crate::bud::seal::{open_sealed_object, seal_object, seal_object_raw, SEAL_SALT_LEN};
use crate::bud::segment::commit_object;
use crate::core::hash::hash_fields_bytes;

/// The chain origin tag.
pub const PARTY_CHAIN_TAG: &[u8] = b"BDLM_BUD_PARTY_CHAIN_V1";

/// What the first link of `sender`'s chain in `session_id` follows.
#[must_use]
pub fn chain_origin(session_id: &[u8; 32], sender: &Address) -> [u8; 32] {
    hash_fields_bytes(&[PARTY_CHAIN_TAG, session_id, sender])
}

/// A sender's head: the last link's commitment, the links and their bytes.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct PartyHead {
    /// The last link's commitment, or the chain origin before any link.
    pub head: [u8; 32],
    /// Links in the chain.
    pub objects: u64,
    /// Encoded bytes of every link.
    pub bytes: u64,
}

impl PartyHead {
    /// The head of an empty chain of `sender` in `session_id`.
    #[must_use]
    pub fn origin(session_id: &[u8; 32], sender: &Address) -> Self {
        Self {
            head: chain_origin(session_id, sender),
            objects: 0,
            bytes: 0,
        }
    }

    /// The sequence number of the next link.
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.objects
    }

    /// The head after `link` (encoded), which must follow this one.
    ///
    /// # Errors
    ///
    /// As [`check_link`].
    pub fn advance(&self, link: &[u8]) -> Result<(Self, [u8; 32]), PartyError> {
        let commitment = check_link(link, &self.head)?;
        Ok((
            Self {
                head: commitment,
                objects: self.objects.saturating_add(1),
                bytes: self.bytes.saturating_add(link.len() as u64),
            },
            commitment,
        ))
    }
}

/// How a link's content is coded inside its seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkCodec {
    /// Raw: a call's media.
    Raw,
    /// The shortest verified codec: a message.
    Chosen,
}

/// Seal `content` as link `seq` of a chain whose head is `prev`, under
/// `key`, with a fresh `salt`: the encoded link and its commitment.
///
/// # Errors
///
/// [`PartyError::BadLink`] for a link longer than [`MAX_LINK_BYTES`] or a
/// seal that fails.
pub fn seal_link(
    content: &[u8],
    key: &SenderKey,
    seq: u64,
    prev: &[u8; 32],
    salt: [u8; SEAL_SALT_LEN],
    codec: LinkCodec,
) -> Result<(Vec<u8>, [u8; 32]), PartyError> {
    let link_key = key.link_key(seq);
    let mut object = match codec {
        LinkCodec::Raw => seal_object_raw(content, &link_key, salt),
        LinkCodec::Chosen => seal_object(content, &link_key, salt),
    }
    .map_err(|_| PartyError::BadLink("seal"))?;
    object.header.flags =
        Flags::from_byte(Flags::SEALED | Flags::LIVE).map_err(|_| PartyError::BadLink("flags"))?;
    object.header.prev_object = Some(*prev);
    let bytes = object.encode().map_err(|_| PartyError::BadLink("encode"))?;
    if bytes.len() as u64 > MAX_LINK_BYTES {
        return Err(PartyError::BadLink("longer than a link may be"));
    }
    let commitment = commit_object(&bytes, &Profile::P0).ok_or(PartyError::BadLink("commit"))?;
    Ok((bytes, commitment))
}

/// The commitment of the encoded `link`, if it is a sealed live object of
/// at most [`MAX_LINK_BYTES`] under P0 that follows `prev`.
///
/// # Errors
///
/// [`PartyError::BadLink`] for an object that is not one, and
/// [`PartyError::BrokenChain`] for one that follows another head.
pub fn check_link(link: &[u8], prev: &[u8; 32]) -> Result<[u8; 32], PartyError> {
    let object = decode_link(link)?;
    if object.header.prev_object != Some(*prev) {
        return Err(PartyError::BrokenChain { expected: *prev });
    }
    commit_object(link, &Profile::P0).ok_or(PartyError::BadLink("commit"))
}

fn decode_link(link: &[u8]) -> Result<Object, PartyError> {
    if link.len() as u64 > MAX_LINK_BYTES {
        return Err(PartyError::BadLink("longer than a link may be"));
    }
    let mut meter = Meter::for_object(MAX_LINK_BYTES);
    let object = Object::decode(link, &mut meter).map_err(|_| PartyError::BadLink("object"))?;
    let flags = object.header.flags;
    if !flags.has(Flags::SEALED) || !flags.has(Flags::LIVE) {
        return Err(PartyError::BadLink("not sealed and live"));
    }
    if object.header.profile != Profile::P0.id {
        return Err(PartyError::BadLink("profile"));
    }
    Ok(object)
}

/// The content of the encoded link `seq`, opened with its sender's key.
///
/// # Errors
///
/// [`PartyError::BadLink`] for a link that is not one, and
/// [`PartyError::Open`] for one sealed under another key.
pub fn open_link(link: &[u8], key: &SenderKey, seq: u64) -> Result<Vec<u8>, PartyError> {
    let object = decode_link(link)?;
    let mut meter = Meter::for_object(MAX_LINK_BYTES.saturating_mul(2));
    open_sealed_object(&object, &key.link_key(seq), &mut meter)
        .map_err(|_| PartyError::Open("link"))
}

#[cfg(test)]
mod tests {
    use super::super::session::SessionSecret;
    use super::*;

    fn chain(n: u64, secret: &SessionSecret, sender: &Address) -> (Vec<Vec<u8>>, PartyHead) {
        let id = [1u8; 32];
        let key = secret.sender_key(&id, sender);
        let mut head = PartyHead::origin(&id, sender);
        let mut links = Vec::new();
        for seq in 0..n {
            let content = vec![u8::try_from(seq).unwrap(); 1000 + seq as usize];
            let (link, commitment) = seal_link(
                &content,
                &key,
                seq,
                &head.head,
                [seq as u8; 32],
                LinkCodec::Raw,
            )
            .unwrap();
            let (next, c) = head.advance(&link).unwrap();
            assert_eq!(c, commitment);
            head = next;
            links.push(link);
        }
        (links, head)
    }

    #[test]
    fn a_party_chain_links_every_object_to_the_one_before() {
        let secret = SessionSecret::from_bytes([3u8; 32]);
        let sender = [4u8; 32];
        let id = [1u8; 32];
        let (links, head) = chain(4, &secret, &sender);
        assert_eq!(head.objects, 4);
        assert_eq!(
            head.bytes,
            links.iter().map(|l| l.len() as u64).sum::<u64>()
        );
        let mut prev = chain_origin(&id, &sender);
        for link in &links {
            let mut meter = Meter::for_object(MAX_LINK_BYTES);
            let object = Object::decode(link, &mut meter).unwrap();
            assert!(object.header.is_sealed());
            assert!(object.header.flags.has(Flags::LIVE));
            assert_eq!(object.header.prev_object, Some(prev));
            prev = commit_object(link, &Profile::P0).unwrap();
        }
        assert_eq!(prev, head.head);
        // Another sender's chain starts elsewhere.
        assert_ne!(chain_origin(&id, &sender), chain_origin(&id, &[5u8; 32]));
    }

    #[test]
    fn a_sealed_live_object_opens_only_with_its_sender_key() {
        let secret = SessionSecret::from_bytes([3u8; 32]);
        let id = [1u8; 32];
        let (a, b) = ([4u8; 32], [5u8; 32]);
        let (links, _) = chain(2, &secret, &a);
        let ka = secret.sender_key(&id, &a);
        assert_eq!(open_link(&links[1], &ka, 1).unwrap(), vec![1u8; 1001]);
        assert!(open_link(&links[1], &ka, 0).is_err(), "another link's key");
        assert!(open_link(&links[1], &secret.sender_key(&id, &b), 1).is_err());
        let other = SessionSecret::from_bytes([9u8; 32]);
        assert!(open_link(&links[1], &other.sender_key(&id, &a), 1).is_err());
        // A message link takes the codec choice and opens the same way.
        let text = b"a message ".repeat(200);
        let (link, _) = seal_link(&text, &ka, 7, &[0u8; 32], [1u8; 32], LinkCodec::Chosen).unwrap();
        assert_eq!(open_link(&link, &ka, 7).unwrap(), text);
    }

    #[test]
    fn a_reordered_or_dropped_link_breaks_the_chain() {
        let secret = SessionSecret::from_bytes([3u8; 32]);
        let sender = [4u8; 32];
        let id = [1u8; 32];
        let (links, _) = chain(3, &secret, &sender);
        let origin = PartyHead::origin(&id, &sender);
        // Dropped: the second link does not follow the origin.
        assert!(matches!(
            origin.advance(&links[1]),
            Err(PartyError::BrokenChain { .. })
        ));
        // Reordered: after the first, the third does not follow.
        let (one, _) = origin.advance(&links[0]).unwrap();
        assert!(one.advance(&links[2]).is_err());
        // A public object is not a link.
        let public = Object::raw_public(b"public").encode().unwrap();
        assert!(matches!(
            origin.advance(&public),
            Err(PartyError::BadLink(_))
        ));
        // Too long a link is refused before it is read.
        let long = vec![0u8; usize::try_from(MAX_LINK_BYTES).unwrap() + 1];
        assert!(check_link(&long, &origin.head).is_err());
    }
}
