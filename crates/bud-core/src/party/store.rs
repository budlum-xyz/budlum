//! A node's party store: the sessions it is a party to, every chain's head
//! and links, what is still to be delivered, and the rules a push is taken
//! under. The key-value space is a trait; the node backs it with its
//! database under the `BUD_PARTY:` prefix.
//!
//! A node holds no byte of a session it is not a party to: a session is
//! stored only when this node is among its parties, and a push for any other
//! is refused before it is read. Deleting is local and removes this node's
//! copy alone.

use super::chain::{seal_link, LinkCodec, PartyHead};
use super::session::{PartyKind, PartySession, SenderKey, SessionSecret};
use super::wire::{PartyResponse, RejectReason};
use super::{PartyError, MAX_FETCH_LINKS};
use crate::hash::hash_fields_bytes;
use crate::ids::Address;
use crate::seal::SEAL_SALT_LEN;

/// The store key tag: the key a node keeps session secrets under, from its
/// wallet's data root.
pub const PARTY_STORE_KEY_TAG: &[u8] = b"BDLM_BUD_PARTY_STORE_KEY_V1";

/// The prefix of every party key in the node's database.
const KEY_PREFIX: &[u8] = b"BUD_PARTY:";

/// [`KEY_PREFIX`], for the tests that read the node's database.
#[cfg(any(test, feature = "testing"))]
pub const PARTY_PREFIX: &[u8] = KEY_PREFIX;

/// The default store bound, in bytes (64 GiB).
pub const DEFAULT_STORE_MAX_BYTES: u64 = 64 << 30;

/// The key-value space the store lives in.
pub trait PartyKv {
    /// The value under `key`.
    fn get(&self, key: &[u8]) -> Option<Vec<u8>>;
    /// Put `value` under `key`.
    ///
    /// # Errors
    ///
    /// The backing store's refusal.
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), PartyError>;
    /// Remove `key`.
    ///
    /// # Errors
    ///
    /// The backing store's refusal.
    fn delete(&mut self, key: &[u8]) -> Result<(), PartyError>;
    /// Every key under `prefix`, in order.
    fn keys(&self, prefix: &[u8]) -> Vec<Vec<u8>>;
}

impl<T: PartyKv + ?Sized> PartyKv for Box<T> {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        (**self).get(key)
    }
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), PartyError> {
        (**self).put(key, value)
    }
    fn delete(&mut self, key: &[u8]) -> Result<(), PartyError> {
        (**self).delete(key)
    }
    fn keys(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        (**self).keys(prefix)
    }
}

/// An in-memory key-value space for the tests.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Default, Clone)]
pub struct MemoryKv(pub std::collections::BTreeMap<Vec<u8>, Vec<u8>>);

#[cfg(any(test, feature = "testing"))]
impl PartyKv for MemoryKv {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key).cloned()
    }
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), PartyError> {
        self.0.insert(key.to_vec(), value.to_vec());
        Ok(())
    }
    fn delete(&mut self, key: &[u8]) -> Result<(), PartyError> {
        self.0.remove(key);
        Ok(())
    }
    fn keys(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.0
            .range(prefix.to_vec()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, _)| k.clone())
            .collect()
    }
}

/// Where a session stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SessionState {
    /// Links flow.
    Open,
    /// Closed with every party's heads the same.
    Closed,
    /// Closed with heads that disagree.
    Mismatch,
}

/// A stored session.
///
/// Convenience: the answer of `PartyStore::session`, which `src/network/party.rs` reads.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredSession {
    /// The parties, sorted.
    pub parties: Vec<Address>,
    /// The nonce.
    pub nonce: [u8; 32],
    /// Messages or a call: 0 or 1.
    pub kind: u8,
    /// Who opened it.
    pub opener: Address,
    /// Where it stands.
    pub state: SessionState,
    /// The session secret under the store key, once known.
    pub secret: Option<[u8; 32]>,
}

/// The store key of a node whose wallet data root is `data_root`.
#[must_use]
pub fn store_key(data_root: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[PARTY_STORE_KEY_TAG, data_root])
}

fn mask(store_key: &[u8; 32], session_id: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[PARTY_STORE_KEY_TAG, store_key, session_id])
}

fn xor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
        *o = x ^ y;
    }
    out
}

fn key(parts: &[&[u8]]) -> Vec<u8> {
    let mut k = KEY_PREFIX.to_vec();
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

/// The party store of the node whose address is `me`.
pub struct PartyStore<K: PartyKv> {
    kv: K,
    me: Address,
    store_key: [u8; 32],
    max_bytes: u64,
}

impl<K: PartyKv> PartyStore<K> {
    /// The store of `me` over `kv`, keeping secrets under `store_key` and at
    /// most `max_bytes` of links.
    pub const fn new(kv: K, me: Address, store_key: [u8; 32], max_bytes: u64) -> Self {
        Self {
            kv,
            me,
            store_key,
            max_bytes,
        }
    }

    /// The node's address.
    #[must_use]
    pub const fn me(&self) -> &Address {
        &self.me
    }

    /// The key-value space.
    pub const fn kv(&self) -> &K {
        &self.kv
    }

    /// The bytes of links held.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.kv
            .get(&key(&[b"b"]))
            .and_then(|v| v.try_into().ok())
            .map_or(0, u64::from_le_bytes)
    }

    fn add_used(&mut self, delta: i128) -> Result<(), PartyError> {
        let now = i128::from(self.used_bytes()).saturating_add(delta).max(0);
        let now = u64::try_from(now).unwrap_or(u64::MAX);
        self.kv.put(&key(&[b"b"]), &now.to_le_bytes())
    }

    /// Store `session`, opened by `opener`, with its secret if known. A
    /// session this node is not a party to is refused.
    ///
    /// # Errors
    ///
    /// [`PartyError::Store`] for a session without this node, or a write
    /// that fails.
    pub fn open(
        &mut self,
        session: &PartySession,
        opener: &Address,
        secret: Option<&SessionSecret>,
    ) -> Result<(), PartyError> {
        if !session.is_party(&self.me) || !session.is_party(opener) {
            return Err(PartyError::Store("this node is not a party"));
        }
        let id = session.id();
        if let Some(mut stored) = self.session(id) {
            // A repeated hello keeps what is stored; a secret fills in.
            if stored.secret.is_none() {
                stored.secret = secret.map(|s| xor(s.as_bytes(), &mask(&self.store_key, id)));
                self.put_session(id, &stored)?;
            }
            return Ok(());
        }
        let stored = StoredSession {
            parties: session.parties().to_vec(),
            nonce: *session.nonce(),
            kind: session.kind().to_byte(),
            opener: *opener,
            state: SessionState::Open,
            secret: secret.map(|s| xor(s.as_bytes(), &mask(&self.store_key, id))),
        };
        self.put_session(id, &stored)?;
        for party in session.parties() {
            self.put_head(id, party, &PartyHead::origin(id, party))?;
        }
        Ok(())
    }

    /// Set the session secret a capsule brought. The first one stays: every
    /// stored link is sealed under it, and an opener that could send another
    /// would take the whole session away from the party that kept it.
    ///
    /// # Errors
    ///
    /// [`PartyError::Store`] for an unknown session, or one that holds
    /// another secret.
    pub fn set_secret(
        &mut self,
        session_id: &[u8; 32],
        secret: &SessionSecret,
    ) -> Result<(), PartyError> {
        let mut stored = self
            .session(session_id)
            .ok_or(PartyError::Store("no such session"))?;
        let masked = xor(secret.as_bytes(), &mask(&self.store_key, session_id));
        match stored.secret {
            Some(held) if held == masked => Ok(()),
            Some(_) => Err(PartyError::Store("the session has another secret")),
            None => {
                stored.secret = Some(masked);
                self.put_session(session_id, &stored)
            }
        }
    }

    fn put_session(&mut self, id: &[u8; 32], s: &StoredSession) -> Result<(), PartyError> {
        let bytes = serde_json::to_vec(s).map_err(|_| PartyError::Store("encode"))?;
        self.kv.put(&key(&[b"s", id]), &bytes)
    }

    /// The stored session `id`.
    #[must_use]
    pub fn session(&self, id: &[u8; 32]) -> Option<StoredSession> {
        self.kv
            .get(&key(&[b"s", id]))
            .and_then(|b| serde_json::from_slice(&b).ok())
    }

    /// Every stored session id, in order.
    #[must_use]
    pub fn sessions(&self) -> Vec<[u8; 32]> {
        self.kv
            .keys(&key(&[b"s"]))
            .iter()
            .filter_map(|k| k.get(KEY_PREFIX.len() + 1..)?.try_into().ok())
            .collect()
    }

    /// The sessions `opener` opened here: those still open, and all of them.
    #[must_use]
    pub fn held_by(&self, opener: &Address) -> (usize, usize) {
        self.sessions()
            .iter()
            .filter_map(|id| self.session(id))
            .filter(|s| s.opener == *opener)
            .fold((0, 0), |(open, all), s| {
                (
                    open.saturating_add(usize::from(s.state == SessionState::Open)),
                    all.saturating_add(1),
                )
            })
    }

    /// The session secret of `id`, if this node holds it.
    #[must_use]
    pub fn secret(&self, id: &[u8; 32]) -> Option<SessionSecret> {
        let masked = self.session(id)?.secret?;
        Some(SessionSecret::from_bytes(xor(
            &masked,
            &mask(&self.store_key, id),
        )))
    }

    /// This node's sender key in session `id`.
    #[must_use]
    fn my_key(&self, id: &[u8; 32]) -> Option<SenderKey> {
        Some(self.secret(id)?.sender_key(id, &self.me))
    }

    fn put_head(
        &mut self,
        id: &[u8; 32],
        sender: &Address,
        h: &PartyHead,
    ) -> Result<(), PartyError> {
        let mut v = h.head.to_vec();
        v.extend_from_slice(&h.objects.to_le_bytes());
        v.extend_from_slice(&h.bytes.to_le_bytes());
        self.kv.put(&key(&[b"h", id, sender]), &v)
    }

    /// The head of `sender`'s chain in session `id`.
    #[must_use]
    pub fn head(&self, id: &[u8; 32], sender: &Address) -> Option<PartyHead> {
        let v = self.kv.get(&key(&[b"h", id, sender]))?;
        Some(PartyHead {
            head: v.get(..32)?.try_into().ok()?,
            objects: u64::from_le_bytes(v.get(32..40)?.try_into().ok()?),
            bytes: u64::from_le_bytes(v.get(40..48)?.try_into().ok()?),
        })
    }

    /// Every party's head in session `id`, in party order.
    #[must_use]
    pub fn heads(&self, id: &[u8; 32]) -> Option<Vec<PartyHead>> {
        self.session(id)?
            .parties
            .iter()
            .map(|p| self.head(id, p))
            .collect()
    }

    /// Link `seq` of `sender`'s chain in session `id`.
    #[must_use]
    pub fn link(&self, id: &[u8; 32], sender: &Address, seq: u64) -> Option<Vec<u8>> {
        self.kv.get(&key(&[b"l", id, sender, &seq.to_be_bytes()]))
    }

    /// Append `link` to `sender`'s chain if it follows the stored head:
    /// the link's commitment.
    fn append(
        &mut self,
        id: &[u8; 32],
        sender: &Address,
        link: &[u8],
    ) -> Result<[u8; 32], PartyError> {
        let head = self
            .head(id, sender)
            .ok_or(PartyError::Store("no such chain"))?;
        let (next, commitment) = head.advance(link)?;
        if self.used_bytes().saturating_add(link.len() as u64) > self.max_bytes {
            return Err(PartyError::Store("full"));
        }
        self.kv
            .put(&key(&[b"l", id, sender, &head.objects.to_be_bytes()]), link)?;
        self.put_head(id, sender, &next)?;
        self.add_used(i128::from(u32::try_from(link.len()).unwrap_or(u32::MAX)))?;
        Ok(commitment)
    }

    /// Seal `content` as this node's next link in session `id`, store it and
    /// queue it for every other party: its sequence number and commitment.
    ///
    /// # Errors
    ///
    /// [`PartyError::Store`] for an unknown session or a missing secret, and
    /// the link's error.
    pub fn send(
        &mut self,
        id: &[u8; 32],
        content: &[u8],
        codec: LinkCodec,
        salt: [u8; SEAL_SALT_LEN],
    ) -> Result<(u64, [u8; 32]), PartyError> {
        let session = self
            .session(id)
            .ok_or(PartyError::Store("no such session"))?;
        if session.state != SessionState::Open {
            return Err(PartyError::Store("the session is closed"));
        }
        let key_ = self
            .my_key(id)
            .ok_or(PartyError::Store("no session secret"))?;
        let me = self.me;
        let head = self
            .head(id, &me)
            .ok_or(PartyError::Store("no such chain"))?;
        let seq = head.next_seq();
        let (link, _) = seal_link(content, &key_, seq, &head.head, salt, codec)?;
        let commitment = self.append(id, &me, &link)?;
        for to in session.parties.iter().filter(|p| **p != me) {
            self.kv
                .put(&key(&[b"d", to, id, &seq.to_be_bytes()]), &[])?;
        }
        Ok((seq, commitment))
    }

    /// The answer to a push of link `seq` of `sender`'s chain from the peer
    /// whose authenticated address is `peer`.
    pub fn accept_push(
        &mut self,
        peer: &Address,
        id: &[u8; 32],
        sender: &Address,
        seq: u64,
        link: &[u8],
    ) -> PartyResponse {
        let Some(session) = self.session(id) else {
            return PartyResponse::Reject {
                reason: RejectReason::UnknownSession,
            };
        };
        if sender != peer || sender == &self.me || session.parties.binary_search(sender).is_err() {
            return PartyResponse::Reject {
                reason: RejectReason::NotParty,
            };
        }
        let Some(head) = self.head(id, sender) else {
            return PartyResponse::Reject {
                reason: RejectReason::UnknownSession,
            };
        };
        if seq < head.objects {
            // A repeated push of a stored link is answered again.
            return match self.link(id, sender, seq) {
                Some(stored) if stored == link => {
                    match crate::segment::commit_object(link, &crate::limits::Profile::P0) {
                        Some(commitment) => PartyResponse::Receipt { seq, commitment },
                        None => PartyResponse::Reject {
                            reason: RejectReason::BadLink,
                        },
                    }
                }
                _ => PartyResponse::Nack {
                    expected_seq: head.objects,
                },
            };
        }
        if seq > head.objects {
            return PartyResponse::Nack {
                expected_seq: head.objects,
            };
        }
        let taken = self.append(id, sender, link).and_then(|commitment| {
            // A closed session says every head agreed. A link that comes
            // after that is kept, and the claim is not: closing again
            // settles it.
            if session.state == SessionState::Closed {
                let mut session = session;
                session.state = SessionState::Mismatch;
                self.put_session(id, &session)?;
            }
            Ok(commitment)
        });
        match taken {
            Ok(commitment) => PartyResponse::Receipt { seq, commitment },
            Err(PartyError::Store("full")) => PartyResponse::Reject {
                reason: RejectReason::StoreFull,
            },
            Err(_) => PartyResponse::Reject {
                reason: RejectReason::BadLink,
            },
        }
    }

    /// The answer to a fetch from `asker` of `sender`'s links.
    #[must_use]
    pub fn answer_fetch(
        &self,
        asker: &Address,
        id: &[u8; 32],
        sender: &Address,
        from_seq: u64,
        count: u32,
    ) -> PartyResponse {
        let Some(session) = self.session(id) else {
            return PartyResponse::Reject {
                reason: RejectReason::UnknownSession,
            };
        };
        if session.parties.binary_search(asker).is_err() {
            return PartyResponse::Reject {
                reason: RejectReason::NotParty,
            };
        }
        let objects = (from_seq..from_seq.saturating_add(u64::from(count.min(MAX_FETCH_LINKS))))
            .map_while(|seq| self.link(id, sender, seq))
            .collect();
        PartyResponse::Objects { from_seq, objects }
    }

    /// Take links fetched back from another party into `sender`'s chain,
    /// from the stored head on: each must follow the one before. Returns how
    /// many were taken.
    ///
    /// # Errors
    ///
    /// The first link that does not follow.
    pub fn refill(
        &mut self,
        id: &[u8; 32],
        sender: &Address,
        from_seq: u64,
        links: &[Vec<u8>],
    ) -> Result<u64, PartyError> {
        let mut taken = 0u64;
        for (i, link) in links.iter().enumerate() {
            let seq = from_seq.saturating_add(i as u64);
            let head = self
                .head(id, sender)
                .ok_or(PartyError::Store("no such chain"))?;
            if seq < head.objects {
                continue;
            }
            if seq > head.objects {
                return Err(PartyError::WrongSeq {
                    expected: head.objects,
                });
            }
            self.append(id, sender, link)?;
            taken += 1;
        }
        Ok(taken)
    }

    /// Forget every link and head of `id` and start its chains again from
    /// their origins: what a node whose disk lost them does before it
    /// refills from another party.
    ///
    /// # Errors
    ///
    /// A write that fails.
    pub fn forget_links(&mut self, id: &[u8; 32]) -> Result<(), PartyError> {
        let Some(session) = self.session(id) else {
            return Ok(());
        };
        let mut freed = 0i128;
        for k in self.kv.keys(&key(&[b"l", id])) {
            freed += self.kv.get(&k).map_or(0, |v| v.len() as i128);
            self.kv.delete(&k)?;
        }
        for p in &session.parties {
            self.put_head(id, p, &PartyHead::origin(id, p))?;
        }
        self.add_used(-freed)
    }

    /// The links still to be delivered to `to`: session and sequence
    /// number, in order.
    #[must_use]
    pub fn pending(&self, to: &Address) -> Vec<([u8; 32], u64)> {
        self.kv
            .keys(&key(&[b"d", to]))
            .iter()
            .filter_map(|k| {
                let rest = k.get(KEY_PREFIX.len() + 1 + 32..)?;
                let id: [u8; 32] = rest.get(..32)?.try_into().ok()?;
                let seq = u64::from_be_bytes(rest.get(32..40)?.try_into().ok()?);
                Some((id, seq))
            })
            .collect()
    }

    /// Mark link `seq` of this node's chain in `id` delivered to `to`.
    ///
    /// # Errors
    ///
    /// A write that fails.
    pub fn delivered(&mut self, to: &Address, id: &[u8; 32], seq: u64) -> Result<(), PartyError> {
        self.kv.delete(&key(&[b"d", to, id, &seq.to_be_bytes()]))
    }

    /// Queue link `seq` of this node's chain in `id` for `to` again: `to`
    /// lost it.
    ///
    /// # Errors
    ///
    /// A write that fails.
    pub fn requeue(&mut self, to: &Address, id: &[u8; 32], seq: u64) -> Result<(), PartyError> {
        self.kv.put(&key(&[b"d", to, id, &seq.to_be_bytes()]), &[])
    }

    /// Close session `id` against another party's heads: `Closed` when they
    /// are this node's, `Mismatch` otherwise. Returns this node's heads.
    ///
    /// # Errors
    ///
    /// [`PartyError::Store`] for an unknown session.
    pub fn close(
        &mut self,
        id: &[u8; 32],
        theirs: &[PartyHead],
    ) -> Result<(SessionState, Vec<PartyHead>), PartyError> {
        let mut session = self
            .session(id)
            .ok_or(PartyError::Store("no such session"))?;
        let mine = self.heads(id).ok_or(PartyError::Store("no heads"))?;
        session.state = if mine == theirs {
            SessionState::Closed
        } else {
            SessionState::Mismatch
        };
        self.put_session(id, &session)?;
        Ok((session.state, mine))
    }

    /// Remove this node's copy of session `id`: links, heads, queue and
    /// record. The other parties keep theirs.
    ///
    /// # Errors
    ///
    /// A write that fails.
    pub fn delete(&mut self, id: &[u8; 32]) -> Result<(), PartyError> {
        let Some(session) = self.session(id) else {
            return Ok(());
        };
        self.forget_links(id)?;
        for p in &session.parties {
            self.kv.delete(&key(&[b"h", id, p]))?;
            self.kv.delete(&key(&[b"k", id, p]))?;
            self.kv.delete(&key(&[b"r", id, p]))?;
            for (sid, seq) in self.pending(p) {
                if sid == *id {
                    self.delivered(p, id, seq)?;
                }
            }
        }
        self.kv.delete(&key(&[b"s", id]))
    }

    /// Queue the hello and the key of session `id` for `to`: the opener's
    /// work until `to` has taken both.
    ///
    /// # Errors
    ///
    /// A write that fails.
    pub fn queue_hello(&mut self, id: &[u8; 32], to: &Address) -> Result<(), PartyError> {
        self.kv.put(&key(&[b"k", id, to]), &[])
    }

    /// The hellos still to be taken: session and party, in order.
    #[must_use]
    pub fn hellos(&self) -> Vec<([u8; 32], Address)> {
        self.kv
            .keys(&key(&[b"k"]))
            .iter()
            .filter_map(|k| {
                let rest = k.get(KEY_PREFIX.len() + 1..)?;
                Some((
                    rest.get(..32)?.try_into().ok()?,
                    rest.get(32..64)?.try_into().ok()?,
                ))
            })
            .collect()
    }

    /// Whether `to` has still to take the hello of session `id`.
    #[must_use]
    pub fn hello_pending(&self, id: &[u8; 32], to: &Address) -> bool {
        self.kv.get(&key(&[b"k", id, to])).is_some()
    }

    /// `to` took the hello and the key of session `id`.
    ///
    /// # Errors
    ///
    /// A write that fails.
    pub fn hello_done(&mut self, id: &[u8; 32], to: &Address) -> Result<(), PartyError> {
        self.kv.delete(&key(&[b"k", id, to]))
    }

    /// The first link of `sender`'s chain in `id` this node has not read.
    #[must_use]
    pub fn cursor(&self, id: &[u8; 32], sender: &Address) -> u64 {
        self.kv
            .get(&key(&[b"r", id, sender]))
            .and_then(|v| v.try_into().ok())
            .map_or(0, u64::from_le_bytes)
    }

    /// Move the read cursor of `sender`'s chain in `id` to `seq`.
    ///
    /// # Errors
    ///
    /// A write that fails.
    pub fn set_cursor(
        &mut self,
        id: &[u8; 32],
        sender: &Address,
        seq: u64,
    ) -> Result<(), PartyError> {
        self.kv.put(&key(&[b"r", id, sender]), &seq.to_le_bytes())
    }

    /// Whether this node holds any byte of session `id`.
    #[must_use]
    pub fn holds(&self, id: &[u8; 32]) -> bool {
        self.session(id).is_some() || !self.kv.keys(&key(&[b"l", id])).is_empty()
    }
}

/// The session a stored record describes.
///
/// # Errors
///
/// [`PartyError::Parties`] for a stored record out of rule.
pub fn session_of(stored: &StoredSession) -> Result<([u8; 32], PartyKind), PartyError> {
    super::session::check_parties(&stored.parties, super::MAX_PARTIES_CEILING)?;
    Ok((
        super::session::session_id(&stored.parties, &stored.nonce),
        PartyKind::from_byte(stored.kind).ok_or(PartyError::Store("kind"))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::chain::open_link;
    use super::super::PeerDirectory;
    use super::*;

    struct AllValidators;
    impl PeerDirectory for AllValidators {
        fn peer_key(&self, a: &Address) -> Option<[u8; 32]> {
            Some(*a)
        }
    }

    fn pair(
        max: u64,
    ) -> (
        PartyStore<MemoryKv>,
        PartyStore<MemoryKv>,
        PartySession,
        SessionSecret,
    ) {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let s =
            PartySession::new(vec![a, b], [5; 32], PartyKind::Message, 8, &AllValidators).unwrap();
        let secret = SessionSecret::from_bytes([7; 32]);
        let mut sa = PartyStore::new(MemoryKv::default(), a, [10; 32], max);
        let mut sb = PartyStore::new(MemoryKv::default(), b, [11; 32], max);
        sa.open(&s, &a, Some(&secret)).unwrap();
        sb.open(&s, &a, Some(&secret)).unwrap();
        (sa, sb, s, secret)
    }

    #[test]
    fn a_push_is_taken_once_in_order_from_its_sender_alone() {
        let (mut sa, mut sb, s, secret) = pair(1 << 30);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let id = *s.id();
        assert_eq!(sa.secret(&id).unwrap().as_bytes(), secret.as_bytes());
        let (seq, commitment) = sa.send(&id, b"hello", LinkCodec::Chosen, [1; 32]).unwrap();
        assert_eq!(sa.pending(&b), vec![(id, 0)]);
        let link = sa.link(&id, &a, seq).unwrap();
        // From a peer that is not the sender: refused.
        assert_eq!(
            sb.accept_push(&[3u8; 32], &id, &a, 0, &link),
            PartyResponse::Reject {
                reason: RejectReason::NotParty
            }
        );
        // Out of order: the next one is named.
        assert_eq!(
            sb.accept_push(&a, &id, &a, 1, &link),
            PartyResponse::Nack { expected_seq: 0 }
        );
        let receipt = PartyResponse::Receipt { seq: 0, commitment };
        assert_eq!(sb.accept_push(&a, &id, &a, 0, &link), receipt);
        // A repeated push does no harm and is answered again.
        assert_eq!(sb.accept_push(&a, &id, &a, 0, &link), receipt);
        assert_eq!(sb.heads(&id), sa.heads(&id));
        let key = secret.sender_key(&id, &a);
        assert_eq!(
            open_link(&sb.link(&id, &a, 0).unwrap(), &key, 0).unwrap(),
            b"hello"
        );
        sa.delivered(&b, &id, 0).unwrap();
        assert!(sa.pending(&b).is_empty());
        // A session this node is not part of is refused, and nothing of it is stored.
        assert_eq!(
            sb.accept_push(&a, &[9u8; 32], &a, 0, &link),
            PartyResponse::Reject {
                reason: RejectReason::UnknownSession
            }
        );
        assert!(!sb.holds(&[9u8; 32]));
        let mut outsider = PartyStore::new(MemoryKv::default(), [3u8; 32], [12; 32], 1 << 30);
        assert!(outsider.open(&s, &a, Some(&secret)).is_err());
        assert!(!outsider.holds(&id));
    }

    #[test]
    fn a_second_secret_does_not_replace_the_first() {
        let (_, mut sb, s, secret) = pair(1 << 30);
        assert!(sb.set_secret(s.id(), &secret).is_ok());
        assert!(sb
            .set_secret(s.id(), &SessionSecret::from_bytes([9; 32]))
            .is_err());
        assert_eq!(sb.secret(s.id()).unwrap().as_bytes(), secret.as_bytes());
    }

    #[test]
    fn a_full_store_refuses_a_push_and_keeps_its_head() {
        let (mut sa, mut sb, s, _) = pair(100);
        let a = [1u8; 32];
        let id = *s.id();
        // The sender's own store is full too: it refuses to seal past it.
        assert!(sa.send(&id, &[7u8; 500], LinkCodec::Raw, [1; 32]).is_err());
        let mut sender = PartyStore::new(MemoryKv::default(), a, [10; 32], 1 << 30);
        sender
            .open(&s, &a, Some(&SessionSecret::from_bytes([7; 32])))
            .unwrap();
        sender
            .send(&id, &[7u8; 500], LinkCodec::Raw, [1; 32])
            .unwrap();
        let link = sender.link(&id, &a, 0).unwrap();
        let before = sb.heads(&id);
        assert_eq!(
            sb.accept_push(&a, &id, &a, 0, &link),
            PartyResponse::Reject {
                reason: RejectReason::StoreFull
            }
        );
        assert_eq!(sb.heads(&id), before);
    }

    #[test]
    fn a_lost_chain_refills_from_another_party_and_close_compares_heads() {
        let (mut sa, mut sb, s, _) = pair(1 << 30);
        let a = [1u8; 32];
        let id = *s.id();
        for i in 0..3u8 {
            sa.send(&id, &[i; 100], LinkCodec::Raw, [i; 32]).unwrap();
            let link = sa.link(&id, &a, u64::from(i)).unwrap();
            sb.accept_push(&a, &id, &a, u64::from(i), &link);
        }
        sa.forget_links(&id).unwrap();
        assert_eq!(sa.used_bytes(), 0);
        let PartyResponse::Objects { from_seq, objects } = sb.answer_fetch(&a, &id, &a, 0, 16)
        else {
            panic!("objects")
        };
        assert_eq!(objects.len(), 3);
        assert_eq!(sa.refill(&id, &a, from_seq, &objects).unwrap(), 3);
        let heads = sb.heads(&id).unwrap();
        assert_eq!(sa.close(&id, &heads).unwrap().0, SessionState::Closed);
        let mut other = heads.clone();
        other[0].objects += 1;
        assert_eq!(sb.close(&id, &other).unwrap().0, SessionState::Mismatch);
        // Deleting removes this node's copy alone.
        sa.delete(&id).unwrap();
        assert!(!sa.holds(&id));
        assert!(sb.holds(&id));
        // A non-party cannot fetch.
        assert!(matches!(
            sb.answer_fetch(&[3u8; 32], &id, &a, 0, 1),
            PartyResponse::Reject { .. }
        ));
    }

    /// `Closed` says every party holds the same links. A link taken after it
    /// ends that, and a closed session still counts for its opener.
    #[test]
    fn a_link_after_the_close_is_kept_and_unsettles_it() {
        let (mut sa, mut sb, s, _) = pair(1 << 30);
        let a = [1u8; 32];
        let id = *s.id();
        assert_eq!(sb.held_by(&a), (1, 1));
        let agreed = sa.heads(&id).unwrap();
        assert_eq!(sb.close(&id, &agreed).unwrap().0, SessionState::Closed);
        assert_eq!(sb.held_by(&a), (0, 1));
        // A sent this one before it knew of the close.
        sa.send(&id, b"late", LinkCodec::Raw, [1; 32]).unwrap();
        let link = sa.link(&id, &a, 0).unwrap();
        assert!(matches!(
            sb.accept_push(&a, &id, &a, 0, &link),
            PartyResponse::Receipt { seq: 0, .. }
        ));
        assert_eq!(sb.session(&id).unwrap().state, SessionState::Mismatch);
        let agreed = sa.heads(&id).unwrap();
        assert_eq!(sb.close(&id, &agreed).unwrap().0, SessionState::Closed);
        // The same link again changes nothing.
        sb.accept_push(&a, &id, &a, 0, &link);
        assert_eq!(sb.session(&id).unwrap().state, SessionState::Closed);
    }
}
