//! A session's archive: every link, byte for byte, in one file.
//!
//! ```text
//! "BUDPARTY1"  session_id[32]  party count u8  parties[32 each]
//! per party, in party order:
//!     link count u64 LE
//!     per link: seq u64 LE, length u32 LE, link bytes
//! ```
//!
//! Reading an archive recomputes every link's commitment and follows every
//! chain from its origin, so an archive is checked against the heads it was
//! made from, not trusted for them.
//!
//! WIRING: library - `crates/bud-party` keeps a party with it on a phone and on
//! the command line.

use super::chain::PartyHead;
use super::session::{check_parties, session_id};
use super::{PartyError, MAX_LINK_BYTES, MAX_PARTIES_CEILING};
use crate::ids::Address;
use std::io::{Read, Write};

/// The archive's magic.
const ARCHIVE_MAGIC: &[u8; 9] = b"BUDPARTY1";

/// What an archive holds: the session, its parties and every sender's
/// links in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartyArchive {
    /// The session id.
    pub session_id: [u8; 32],
    /// The nonce the session was opened with, so its id is checked.
    pub nonce: [u8; 32],
    /// The parties, sorted.
    pub parties: Vec<Address>,
    /// Each party's links, in party order.
    pub links: Vec<Vec<Vec<u8>>>,
}

fn io(_: std::io::Error) -> PartyError {
    PartyError::Archive("read or write")
}

impl PartyArchive {
    /// Write the archive.
    ///
    /// # Errors
    ///
    /// [`PartyError::Archive`] for a write that fails or a shape that does
    /// not match its parties.
    pub fn write_to(&self, out: &mut dyn Write) -> Result<(), PartyError> {
        if self.links.len() != self.parties.len() {
            return Err(PartyError::Archive("one chain a party"));
        }
        let count = u8::try_from(self.parties.len()).map_err(|_| PartyError::Archive("parties"))?;
        out.write_all(ARCHIVE_MAGIC).map_err(io)?;
        out.write_all(&self.session_id).map_err(io)?;
        out.write_all(&self.nonce).map_err(io)?;
        out.write_all(&[count]).map_err(io)?;
        for party in &self.parties {
            out.write_all(party).map_err(io)?;
        }
        for chain in &self.links {
            out.write_all(&(chain.len() as u64).to_le_bytes())
                .map_err(io)?;
            for (seq, link) in chain.iter().enumerate() {
                let len = u32::try_from(link.len()).map_err(|_| PartyError::Archive("link"))?;
                out.write_all(&(seq as u64).to_le_bytes()).map_err(io)?;
                out.write_all(&len.to_le_bytes()).map_err(io)?;
                out.write_all(link).map_err(io)?;
            }
        }
        Ok(())
    }

    /// Read an archive. Links are read as bytes; [`Self::verify`] checks
    /// them.
    ///
    /// # Errors
    ///
    /// [`PartyError::Archive`] for a magic, a party list, a sequence number
    /// or a length out of rule, a truncated input or bytes after the end.
    pub fn read_from(input: &mut dyn Read) -> Result<Self, PartyError> {
        let mut magic = [0u8; 9];
        input.read_exact(&mut magic).map_err(io)?;
        if &magic != ARCHIVE_MAGIC {
            return Err(PartyError::Archive("magic"));
        }
        let mut id = [0u8; 32];
        input.read_exact(&mut id).map_err(io)?;
        let mut nonce = [0u8; 32];
        input.read_exact(&mut nonce).map_err(io)?;
        let mut count = [0u8; 1];
        input.read_exact(&mut count).map_err(io)?;
        let mut parties = Vec::new();
        for _ in 0..u8::from_le_bytes(count) {
            let mut p = [0u8; 32];
            input.read_exact(&mut p).map_err(io)?;
            parties.push(p);
        }
        check_parties(&parties, MAX_PARTIES_CEILING).map_err(|_| PartyError::Archive("parties"))?;
        if session_id(&parties, &nonce) != id {
            return Err(PartyError::Archive("session id"));
        }
        let mut links = Vec::with_capacity(parties.len());
        for _ in &parties {
            let mut n = [0u8; 8];
            input.read_exact(&mut n).map_err(io)?;
            let n = u64::from_le_bytes(n);
            let mut chain = Vec::new();
            for expected in 0..n {
                let mut head = [0u8; 12];
                input.read_exact(&mut head).map_err(io)?;
                let (seq, len) = head.split_at(8);
                let seq =
                    u64::from_le_bytes(seq.try_into().map_err(|_| PartyError::Archive("seq"))?);
                let len =
                    u32::from_le_bytes(len.try_into().map_err(|_| PartyError::Archive("len"))?);
                if seq != expected {
                    return Err(PartyError::Archive("sequence"));
                }
                if u64::from(len) > MAX_LINK_BYTES {
                    return Err(PartyError::Archive("link longer than a link may be"));
                }
                let mut link = vec![0u8; len as usize];
                input.read_exact(&mut link).map_err(io)?;
                chain.push(link);
            }
            links.push(chain);
        }
        let mut rest = [0u8; 1];
        if input.read(&mut rest).map_err(io)? != 0 {
            return Err(PartyError::Archive("bytes after the end"));
        }
        Ok(Self {
            session_id: id,
            nonce,
            parties,
            links,
        })
    }

    /// The heads the archive's links make, every chain followed from its
    /// origin.
    ///
    /// # Errors
    ///
    /// The first link that is not one or does not follow its chain.
    pub fn heads(&self) -> Result<Vec<PartyHead>, PartyError> {
        self.parties
            .iter()
            .zip(&self.links)
            .map(|(party, chain)| {
                chain
                    .iter()
                    .try_fold(PartyHead::origin(&self.session_id, party), |head, link| {
                        head.advance(link).map(|(next, _)| next)
                    })
            })
            .collect()
    }

    /// Check the archive against `heads`, one a party in party order.
    ///
    /// # Errors
    ///
    /// [`PartyError::Archive`] for heads the links do not make, and the
    /// link error of a chain that breaks.
    pub fn verify(&self, heads: &[PartyHead]) -> Result<(), PartyError> {
        if self.heads()? == heads {
            Ok(())
        } else {
            Err(PartyError::Archive("the links make other heads"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::chain::{seal_link, LinkCodec};
    use super::super::session::SessionSecret;
    use super::*;

    fn archive() -> (PartyArchive, Vec<PartyHead>) {
        let parties = vec![[1u8; 32], [2u8; 32]];
        let nonce = [6u8; 32];
        let id = session_id(&parties, &nonce);
        let secret = SessionSecret::from_bytes([3u8; 32]);
        let mut heads = Vec::new();
        let mut links = Vec::new();
        for (i, party) in parties.iter().enumerate() {
            let key = secret.sender_key(&id, party);
            let mut head = PartyHead::origin(&id, party);
            let mut chain = Vec::new();
            for seq in 0..(i as u64 + 2) {
                let (link, _) = seal_link(
                    format!("party {i} link {seq}").as_bytes(),
                    &key,
                    seq,
                    &head.head,
                    [seq as u8; 32],
                    LinkCodec::Chosen,
                )
                .unwrap();
                head = head.advance(&link).unwrap().0;
                chain.push(link);
            }
            heads.push(head);
            links.push(chain);
        }
        (
            PartyArchive {
                session_id: id,
                nonce,
                parties,
                links,
            },
            heads,
        )
    }

    #[test]
    fn an_archive_verifies_against_the_heads_it_was_made_from() {
        let (a, heads) = archive();
        let mut bytes = Vec::new();
        a.write_to(&mut bytes).unwrap();
        assert!(bytes.starts_with(ARCHIVE_MAGIC));
        let back = PartyArchive::read_from(&mut bytes.as_slice()).unwrap();
        assert_eq!(back, a);
        back.verify(&heads).unwrap();

        // Other heads, a changed byte, a dropped link and a trailing byte are
        // all refused.
        let mut other = heads.clone();
        other[0].objects += 1;
        assert!(back.verify(&other).is_err());
        let mut bent = bytes.clone();
        let at = bent.len() - 10;
        bent[at] ^= 1;
        let bent = PartyArchive::read_from(&mut bent.as_slice()).unwrap();
        assert!(bent.verify(&heads).is_err());
        let mut dropped = a.clone();
        dropped.links[1].remove(0);
        assert!(dropped.verify(&heads).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(PartyArchive::read_from(&mut trailing.as_slice()).is_err());
        let mut wrong_id = bytes;
        wrong_id[9] ^= 1;
        assert!(PartyArchive::read_from(&mut wrong_id.as_slice()).is_err());
    }
}
