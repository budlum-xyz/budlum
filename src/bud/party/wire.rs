//! The requests and answers of `/budlum/bud/party/1`, in a canonical
//! encoding: one tag byte, fixed-width little-endian integers, 32-byte
//! fields as they are, byte strings and lists behind a `u32` count, nothing
//! after the end. Every count is bounded before anything is allocated, so a
//! peer cannot make a reader allocate more than the message it sent.
//!
//! Answers travel on the same authenticated stream as their request and
//! carry no signature of their own.

use super::chain::PartyHead;
use super::session::PartyKind;
use super::{PartyError, MAX_FETCH_LINKS, MAX_LINK_BYTES, MAX_PARTIES_CEILING};
use crate::bud::registry::Address;

/// The protocol id.
pub const PARTY_PROTOCOL: &str = "/budlum/bud/party/1";

/// The longest receive key or capsule: an X-Wing key with its suite.
pub const MAX_KEY_BYTES: usize = 2_048;

/// The longest request: one link and its framing.
pub const MAX_PARTY_REQUEST_BYTES: usize = MAX_LINK_BYTES as usize + 1_024;

/// The longest answer: a fetch's links and their framing.
pub const MAX_PARTY_RESPONSE_BYTES: usize =
    MAX_FETCH_LINKS as usize * (MAX_LINK_BYTES as usize + 16) + 1_024;

/// Why a `Hello` is declined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclineReason {
    /// The session id is not the one its parties and nonce make.
    BadSession,
    /// The sender is not the validator it claims to be, or not a party.
    NotParty,
    /// The user or the operator does not take sessions from this peer.
    Refused,
    /// Too many sessions or hellos from this peer.
    RateLimited,
}

/// Why a push is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// No such session here.
    UnknownSession,
    /// The sender is not the peer's address, or not a party.
    NotParty,
    /// Not a sealed live link that follows the stored head.
    BadLink,
    /// The store is full.
    StoreFull,
    /// The session is over its rate.
    RateLimited,
}

/// A request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartyRequest {
    /// Open a session with the receiving party.
    Hello {
        /// The session id.
        session_id: [u8; 32],
        /// The parties, sorted.
        parties: Vec<Address>,
        /// The nonce the id was made with.
        nonce: [u8; 32],
        /// Messages or a call.
        kind: PartyKind,
        /// The opener's X-Wing receive key.
        receive_key: Vec<u8>,
    },
    /// The session secret, sealed to the receiver: only the opener sends it.
    Key {
        /// The session id.
        session_id: [u8; 32],
        /// The capsule.
        capsule: Vec<u8>,
    },
    /// One link of `sender`'s chain.
    Push {
        /// The session id.
        session_id: [u8; 32],
        /// The sender: the pushing peer's own address.
        sender: Address,
        /// The link's sequence number.
        seq: u64,
        /// The encoded link.
        object: Vec<u8>,
    },
    /// Links of `sender`'s chain the asker lost.
    Fetch {
        /// The session id.
        session_id: [u8; 32],
        /// Whose chain.
        sender: Address,
        /// The first link.
        from_seq: u64,
        /// At most [`MAX_FETCH_LINKS`].
        count: u32,
    },
    /// The asker's heads, one a party in party order.
    Close {
        /// The session id.
        session_id: [u8; 32],
        /// The heads.
        heads: Vec<PartyHead>,
    },
}

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartyResponse {
    /// The session is taken; the receiver's receive key.
    HelloAck {
        /// The receiver's X-Wing receive key.
        receive_key: Vec<u8>,
    },
    /// The session is declined.
    Decline {
        /// Why.
        reason: DeclineReason,
    },
    /// Taken.
    Ok,
    /// The link is stored.
    Receipt {
        /// Its sequence number.
        seq: u64,
        /// Its commitment.
        commitment: [u8; 32],
    },
    /// The link is not the next one.
    Nack {
        /// The next one.
        expected_seq: u64,
    },
    /// The link is refused.
    Reject {
        /// Why.
        reason: RejectReason,
    },
    /// The links asked for, from `from_seq`, as many as there are.
    Objects {
        /// The first link's sequence number.
        from_seq: u64,
        /// The encoded links.
        objects: Vec<Vec<u8>>,
    },
    /// The answerer's heads.
    CloseAck {
        /// The heads.
        heads: Vec<PartyHead>,
    },
}

struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn fixed(&mut self, v: &[u8; 32]) {
        self.0.extend_from_slice(v);
    }
    fn bytes(&mut self, v: &[u8]) {
        self.u32(u32::try_from(v.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(v);
    }
    fn heads(&mut self, heads: &[PartyHead]) {
        self.u32(u32::try_from(heads.len()).unwrap_or(u32::MAX));
        for h in heads {
            self.fixed(&h.head);
            self.u64(h.objects);
            self.u64(h.bytes);
        }
    }
}

struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn take(&mut self, n: usize) -> Result<&'a [u8], PartyError> {
        if self.input.len() < n {
            return Err(PartyError::Wire("truncated"));
        }
        let (head, rest) = self.input.split_at(n);
        self.input = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, PartyError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(PartyError::Wire("truncated"))
    }
    fn u32(&mut self) -> Result<u32, PartyError> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| PartyError::Wire("u32"))?,
        ))
    }
    fn u64(&mut self) -> Result<u64, PartyError> {
        Ok(u64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| PartyError::Wire("u64"))?,
        ))
    }
    fn fixed(&mut self) -> Result<[u8; 32], PartyError> {
        self.take(32)?
            .try_into()
            .map_err(|_| PartyError::Wire("field"))
    }
    fn bytes(&mut self, max: usize) -> Result<Vec<u8>, PartyError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(PartyError::Wire("too long"));
        }
        Ok(self.take(n)?.to_vec())
    }
    fn count(&mut self, max: usize) -> Result<usize, PartyError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(PartyError::Wire("too many"));
        }
        Ok(n)
    }
    fn heads(&mut self) -> Result<Vec<PartyHead>, PartyError> {
        let n = self.count(MAX_PARTIES_CEILING)?;
        (0..n)
            .map(|_| {
                Ok(PartyHead {
                    head: self.fixed()?,
                    objects: self.u64()?,
                    bytes: self.u64()?,
                })
            })
            .collect()
    }
    const fn end(&self) -> Result<(), PartyError> {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(PartyError::Wire("bytes after the end"))
        }
    }
}

const fn decline_byte(r: DeclineReason) -> u8 {
    match r {
        DeclineReason::BadSession => 0,
        DeclineReason::NotParty => 1,
        DeclineReason::Refused => 2,
        DeclineReason::RateLimited => 3,
    }
}

const fn decline_of(b: u8) -> Result<DeclineReason, PartyError> {
    Ok(match b {
        0 => DeclineReason::BadSession,
        1 => DeclineReason::NotParty,
        2 => DeclineReason::Refused,
        3 => DeclineReason::RateLimited,
        _ => return Err(PartyError::Wire("decline reason")),
    })
}

const fn reject_byte(r: RejectReason) -> u8 {
    match r {
        RejectReason::UnknownSession => 0,
        RejectReason::NotParty => 1,
        RejectReason::BadLink => 2,
        RejectReason::StoreFull => 3,
        RejectReason::RateLimited => 4,
    }
}

const fn reject_of(b: u8) -> Result<RejectReason, PartyError> {
    Ok(match b {
        0 => RejectReason::UnknownSession,
        1 => RejectReason::NotParty,
        2 => RejectReason::BadLink,
        3 => RejectReason::StoreFull,
        4 => RejectReason::RateLimited,
        _ => return Err(PartyError::Wire("reject reason")),
    })
}

impl PartyRequest {
    /// The canonical bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        match self {
            Self::Hello {
                session_id,
                parties,
                nonce,
                kind,
                receive_key,
            } => {
                w.u8(0);
                w.fixed(session_id);
                w.u32(u32::try_from(parties.len()).unwrap_or(u32::MAX));
                for p in parties {
                    w.fixed(p);
                }
                w.fixed(nonce);
                w.u8(kind.to_byte());
                w.bytes(receive_key);
            }
            Self::Key {
                session_id,
                capsule,
            } => {
                w.u8(1);
                w.fixed(session_id);
                w.bytes(capsule);
            }
            Self::Push {
                session_id,
                sender,
                seq,
                object,
            } => {
                w.u8(2);
                w.fixed(session_id);
                w.fixed(sender);
                w.u64(*seq);
                w.bytes(object);
            }
            Self::Fetch {
                session_id,
                sender,
                from_seq,
                count,
            } => {
                w.u8(3);
                w.fixed(session_id);
                w.fixed(sender);
                w.u64(*from_seq);
                w.u32(*count);
            }
            Self::Close { session_id, heads } => {
                w.u8(4);
                w.fixed(session_id);
                w.heads(heads);
            }
        }
        w.0
    }

    /// The request `bytes` encode, canonically and whole.
    ///
    /// # Errors
    ///
    /// [`PartyError::Wire`] for an unknown tag, a count over its bound, a
    /// truncated input or bytes after the end.
    pub fn decode(bytes: &[u8]) -> Result<Self, PartyError> {
        if bytes.len() > MAX_PARTY_REQUEST_BYTES {
            return Err(PartyError::Wire("request too long"));
        }
        let mut r = Reader { input: bytes };
        let out = match r.u8()? {
            0 => {
                let session_id = r.fixed()?;
                let n = r.count(MAX_PARTIES_CEILING)?;
                let parties = (0..n).map(|_| r.fixed()).collect::<Result<Vec<_>, _>>()?;
                let nonce = r.fixed()?;
                let kind = PartyKind::from_byte(r.u8()?).ok_or(PartyError::Wire("kind"))?;
                let receive_key = r.bytes(MAX_KEY_BYTES)?;
                Self::Hello {
                    session_id,
                    parties,
                    nonce,
                    kind,
                    receive_key,
                }
            }
            1 => Self::Key {
                session_id: r.fixed()?,
                capsule: r.bytes(MAX_KEY_BYTES)?,
            },
            2 => Self::Push {
                session_id: r.fixed()?,
                sender: r.fixed()?,
                seq: r.u64()?,
                object: r.bytes(MAX_LINK_BYTES as usize)?,
            },
            3 => {
                let session_id = r.fixed()?;
                let sender = r.fixed()?;
                let from_seq = r.u64()?;
                let count = r.u32()?;
                if count == 0 || count > MAX_FETCH_LINKS {
                    return Err(PartyError::Wire("fetch count"));
                }
                Self::Fetch {
                    session_id,
                    sender,
                    from_seq,
                    count,
                }
            }
            4 => Self::Close {
                session_id: r.fixed()?,
                heads: r.heads()?,
            },
            _ => return Err(PartyError::Wire("request tag")),
        };
        r.end()?;
        Ok(out)
    }
}

impl PartyResponse {
    /// The canonical bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        match self {
            Self::HelloAck { receive_key } => {
                w.u8(0);
                w.bytes(receive_key);
            }
            Self::Decline { reason } => {
                w.u8(1);
                w.u8(decline_byte(*reason));
            }
            Self::Ok => w.u8(2),
            Self::Receipt { seq, commitment } => {
                w.u8(3);
                w.u64(*seq);
                w.fixed(commitment);
            }
            Self::Nack { expected_seq } => {
                w.u8(4);
                w.u64(*expected_seq);
            }
            Self::Reject { reason } => {
                w.u8(5);
                w.u8(reject_byte(*reason));
            }
            Self::Objects { from_seq, objects } => {
                w.u8(6);
                w.u64(*from_seq);
                w.u32(u32::try_from(objects.len()).unwrap_or(u32::MAX));
                for o in objects {
                    w.bytes(o);
                }
            }
            Self::CloseAck { heads } => {
                w.u8(7);
                w.heads(heads);
            }
        }
        w.0
    }

    /// The answer `bytes` encode, canonically and whole.
    ///
    /// # Errors
    ///
    /// As [`PartyRequest::decode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, PartyError> {
        if bytes.len() > MAX_PARTY_RESPONSE_BYTES {
            return Err(PartyError::Wire("answer too long"));
        }
        let mut r = Reader { input: bytes };
        let out = match r.u8()? {
            0 => Self::HelloAck {
                receive_key: r.bytes(MAX_KEY_BYTES)?,
            },
            1 => Self::Decline {
                reason: decline_of(r.u8()?)?,
            },
            2 => Self::Ok,
            3 => Self::Receipt {
                seq: r.u64()?,
                commitment: r.fixed()?,
            },
            4 => Self::Nack {
                expected_seq: r.u64()?,
            },
            5 => Self::Reject {
                reason: reject_of(r.u8()?)?,
            },
            6 => {
                let from_seq = r.u64()?;
                let n = r.count(MAX_FETCH_LINKS as usize)?;
                let objects = (0..n)
                    .map(|_| r.bytes(MAX_LINK_BYTES as usize))
                    .collect::<Result<Vec<_>, _>>()?;
                Self::Objects { from_seq, objects }
            }
            7 => Self::CloseAck { heads: r.heads()? },
            _ => return Err(PartyError::Wire("answer tag")),
        };
        r.end()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requests() -> Vec<PartyRequest> {
        vec![
            PartyRequest::Hello {
                session_id: [1; 32],
                parties: vec![[2; 32], [3; 32]],
                nonce: [4; 32],
                kind: PartyKind::Call,
                receive_key: vec![5; 1216],
            },
            PartyRequest::Key {
                session_id: [1; 32],
                capsule: vec![6; 1200],
            },
            PartyRequest::Push {
                session_id: [1; 32],
                sender: [2; 32],
                seq: 9,
                object: vec![7; 100],
            },
            PartyRequest::Fetch {
                session_id: [1; 32],
                sender: [3; 32],
                from_seq: 4,
                count: 16,
            },
            PartyRequest::Close {
                session_id: [1; 32],
                heads: vec![PartyHead {
                    head: [8; 32],
                    objects: 3,
                    bytes: 9000,
                }],
            },
        ]
    }

    fn responses() -> Vec<PartyResponse> {
        vec![
            PartyResponse::HelloAck {
                receive_key: vec![5; 1216],
            },
            PartyResponse::Decline {
                reason: DeclineReason::NotParty,
            },
            PartyResponse::Ok,
            PartyResponse::Receipt {
                seq: 2,
                commitment: [9; 32],
            },
            PartyResponse::Nack { expected_seq: 4 },
            PartyResponse::Reject {
                reason: RejectReason::StoreFull,
            },
            PartyResponse::Objects {
                from_seq: 1,
                objects: vec![vec![1; 10], vec![2; 20]],
            },
            PartyResponse::CloseAck { heads: vec![] },
        ]
    }

    #[test]
    fn every_party_message_round_trips_and_nothing_else_decodes() {
        for req in requests() {
            let bytes = req.encode();
            assert_eq!(PartyRequest::decode(&bytes).unwrap(), req);
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(PartyRequest::decode(&trailing).is_err());
            for cut in 0..bytes.len() {
                assert!(PartyRequest::decode(&bytes[..cut]).is_err(), "{cut}");
            }
        }
        for resp in responses() {
            let bytes = resp.encode();
            assert_eq!(PartyResponse::decode(&bytes).unwrap(), resp);
            assert!(PartyResponse::decode(&bytes[..bytes.len() - 1]).is_err());
        }
        // Counts are bounded before anything is allocated.
        let mut huge = vec![2u8];
        huge.extend_from_slice(&[0; 72]);
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(PartyRequest::decode(&huge).is_err());
        let fetch_too_many = PartyRequest::Fetch {
            session_id: [1; 32],
            sender: [3; 32],
            from_seq: 0,
            count: MAX_FETCH_LINKS + 1,
        };
        assert!(PartyRequest::decode(&fetch_too_many.encode()).is_err());
        assert!(PartyRequest::decode(&[9]).is_err());
        assert!(PartyResponse::decode(&[1, 9]).is_err());
    }
}
