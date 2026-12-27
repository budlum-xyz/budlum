//! The hour seal: data moves without a signature and without a transaction
//! fee, and one seal an hour proves all of it.
//!
//! - [`Chain`], [`Authority`]: the right to speak is a hash chain. A word
//!   binds a message to a mark that only the key after it can make; the next
//!   word gives that key away. A word is 75 bytes, where the signature of an
//!   account and its keys are 9 870.
//! - [`Owner`]: a lane, a sealed volume or a relay's meter, as the network
//!   holds it. A blind ticket opens it; there is no account behind it.
//! - [`Tree`]: the one tree of this module: the pieces of a device's hour,
//!   the devices of a shared lane, the words of a block, the blocks of an
//!   hour, the hours of the network.
//! - [`Receipt`]: one piece, proved from one certified root.
//!
//! Every hash is [`crate::hash::hash_fields_bytes`]. No clock, no floating
//! point, no randomness: the caller hands every random byte and every hour
//! in. Integers are little-endian and every message has one exact length.

use crate::hash::hash_fields_bytes as h;
use crate::ticket::{Purpose, Ticket};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// A 32-byte digest.
pub type Hash = [u8; 32];

/// Why a message or a receipt was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A message of another length or an unknown kind.
    #[error("not a lane message")]
    Shape,
    /// A key that does not lead back to the key the state holds.
    #[error("the key does not lead back to the owner's")]
    Key,
    /// A key at or before the state's or too far after it, or an act its
    /// owner cannot do now.
    #[error("the owner cannot say this now")]
    Order,
    /// An act nobody gave a word for.
    #[error("no word was given for this act")]
    Word,
    /// An act before its word is final.
    #[error("the word before this act is not final")]
    NotFinal,
    /// More words than an hour holds.
    #[error("the owner has said all this hour takes")]
    Rate,
    /// A claim on a chain that pays nobody, or past its end.
    #[error("the meter pays nothing for this key")]
    Meter,
    /// A proof that does not lead to the root.
    #[error("the proof does not lead to the root")]
    Proof,
}

// ---------------------------------------------------------------- hash chain

/// Steps of every meter; a ticket's bytes over this is the unit of one step.
pub const METER_STEPS: u16 = 64;
/// Key 1 of a meter names its relay; keys 2 to 65 pay.
pub const METER_KEYS: u16 = METER_STEPS + 1;
/// Keys of a volume's owner: register, move, delete, and lost words.
pub const VOLUME_KEYS: u16 = 64;
/// Keys of a lane: 90 days of 24 hours, and as many for lost words.
pub const LANE_KEYS: u16 = 2 * 90 * 24;
/// The longest walk one message may ask of a validator.
const MAX_GAP: u16 = 64;
/// Words the network takes from one owner in one hour.
pub const HOUR_WORDS: u8 = 4;
/// The hours a lane and a meter live.
pub const LIFE: u32 = 90 * 24;

/// The name of a chain: what it is for, on which network, and a random value.
#[must_use]
pub fn chain_name(chain_id: u64, purpose: Purpose, nonce: &[u8; 16]) -> Hash {
    let purpose = [purpose as u8];
    h(&[
        b"BDLM_LANE_NAME_V1",
        &chain_id.to_le_bytes(),
        &purpose,
        nonce,
    ])
}

/// Key `i` from key `i + 1`. The name and the place are in the hash, so work
/// against one key of one chain helps against no other.
#[must_use]
pub fn link(name: &Hash, i: u16, next: &Hash) -> Hash {
    h(&[b"BDLM_LANE_LINK_V1", name, &i.to_le_bytes(), next])
}

/// The keys of a chain, kept by its owner. `key(0)` is the public anchor.
/// A key leaves the device only through [`Chain::show`].
pub struct Chain {
    /// Its name.
    pub name: Hash,
    keys: Vec<Hash>,
}

impl Drop for Chain {
    fn drop(&mut self) {
        self.keys.iter_mut().for_each(Zeroize::zeroize);
    }
}

impl Chain {
    /// The keys of a chain of this name from its owner's seed.
    #[must_use]
    pub fn new(name: Hash, seed: &Hash, len: u16) -> Self {
        let mut key = h(&[b"BDLM_LANE_SEED_V1", &name, seed]);
        let mut keys = Vec::with_capacity(usize::from(len) + 1);
        keys.push(key);
        for i in (0..len).rev() {
            key = link(&name, i, &key);
            keys.push(key);
        }
        keys.reverse();
        Self { name, keys }
    }
    /// Key `i`, for its owner alone.
    #[must_use]
    pub fn key(&self, i: u16) -> Option<Hash> {
        self.keys.get(usize::from(i)).copied()
    }
    /// The last place it has a key for.
    #[must_use]
    pub fn last(&self) -> u16 {
        u16::try_from(self.keys.len().saturating_sub(1)).unwrap_or(u16::MAX)
    }
    /// Key `i`, to be sent. `final_at` is the place a final block holds for
    /// this chain, whoever's word stands there. One key more, and a stranger
    /// could still write the place between them: this rule is what makes the
    /// chain a signature. Only a bound meter needs no wait, since nobody can
    /// speak for it any more.
    #[must_use]
    pub fn show(&self, i: u16, final_at: u16) -> Option<Hash> {
        if i > final_at.saturating_add(1) {
            None
        } else {
            self.key(i)
        }
    }
    /// The mark on `message` in the word that carries key `at`.
    #[must_use]
    pub fn mark(&self, at: u16, message: &[u8]) -> Option<Hash> {
        let next = at.checked_add(1)?;
        Some(mark(&self.name, next, &self.key(next)?, message))
    }
    /// The digest of that word.
    #[must_use]
    pub fn digest(&self, at: u16, message: &[u8]) -> Option<Hash> {
        Some(word_digest(message, &self.mark(at, message)?))
    }
}

/// The owner's mark on a message. Only who knows the key at `next_at` can
/// make it, and it gives nothing of that key away.
#[must_use]
pub fn mark(name: &Hash, next_at: u16, next_key: &Hash, message: &[u8]) -> Hash {
    h(&[
        b"BDLM_LANE_MARK_V1",
        name,
        &next_at.to_le_bytes(),
        next_key,
        message,
    ])
}
/// What a word carries. With the message and its mark anybody sees at once
/// what the word holds; that its owner said it shows when the key is out.
#[must_use]
pub fn word_digest(message: &[u8], mark: &Hash) -> Hash {
    h(&[b"BDLM_LANE_WORD_V1", message, mark])
}

/// What the network keeps of a chain: its name, the newest key it has seen
/// and its place, and the digest of the last word with the height it came at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authority {
    /// The chain's name.
    pub name: Hash,
    /// The place of the newest key.
    pub at: u16,
    /// The newest key.
    pub key: Hash,
    /// The digest of the last word and the height of its block.
    pub word: Option<(Hash, u64)>,
}

impl Authority {
    fn walk(&self, at: u16, key: &Hash) -> Result<(), Refusal> {
        if at <= self.at || at - self.at > MAX_GAP {
            return Err(Refusal::Order);
        }
        let mut k = *key;
        for i in (self.at..at).rev() {
            k = link(&self.name, i, &k);
        }
        if k == self.key {
            Ok(())
        } else {
            Err(Refusal::Key)
        }
    }
    /// Takes a word. It replaces the one before it: only the owner has the
    /// next key, so a stranger can spoil a word on its way, never write one.
    fn say(&mut self, at: u16, key: &Hash, digest: Hash, height: u64) -> Result<(), Refusal> {
        self.walk(at, key)?;
        (self.at, self.key, self.word) = (at, *key, Some((digest, height)));
        Ok(())
    }
    /// Opens the last word. `final_height` is the last final block the parent
    /// of this block knows.
    fn open(
        &mut self,
        at: u16,
        key: &Hash,
        message: &[u8],
        final_height: u64,
    ) -> Result<(), Refusal> {
        let (digest, height) = self.word.ok_or(Refusal::Word)?;
        if height > final_height {
            return Err(Refusal::NotFinal);
        }
        self.walk(at, key)?;
        if word_digest(message, &mark(&self.name, at, key, message)) != digest {
            return Err(Refusal::Word);
        }
        (self.at, self.key, self.word) = (at, *key, None);
        Ok(())
    }
}

// ------------------------------------------------------------------ messages

/// What only the network adds to a volume's record: everything else follows
/// from the class (length, profile, codec 0, no reference, 90 days).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeRecord {
    /// The sealed content digest in the object's header.
    pub content_id: Hash,
    /// The object's commitment.
    pub commitment: Hash,
    /// The root its segments and their placement hang from.
    pub segments_root: Hash,
    /// What the volume's NFT carries.
    pub meta_commitment: Hash,
    /// The circle's tag for it.
    pub tag: Hash,
}

/// What an owner may do. None of it needs an account, a balance or a
/// signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Records a volume.
    Register(VolumeRecord),
    /// The digest of the next state of a sealed NFT.
    Move(Hash),
    /// Gives the volume up before its 90 days end.
    Delete,
    /// Names the relay a meter pays.
    Bind(Hash),
}

/// A message of a lane section, as its owner sends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Vec<u8>", try_from = "Vec<u8>")]
pub enum Message {
    /// 75 bytes: kind, owner, place, key, digest. The hour seal of a lane, or
    /// the word before an act.
    Word {
        /// The owner's number.
        owner: u64,
        /// The place of the key in its chain.
        at: u16,
        /// The key of that place.
        key: Hash,
        /// The digest of a word.
        digest: Hash,
    },
    /// 133 bytes: kind, class, season, nonce, anchor, digest of the first
    /// word, ticket (members, signature). The ticket names `owner_id`, so
    /// nobody else can open anything with it.
    Open {
        /// The class of the ticket.
        class: u8,
        /// The season of the ticket.
        season: u16,
        /// What the chain is named by.
        nonce: [u8; 16],
        /// The key of place 0.
        anchor: Hash,
        /// The digest of a word.
        digest: Hash,
        /// The board members that signed.
        members: u8,
        /// The signature.
        ticket: [u8; 48],
    },
    /// 43 bytes and the act: 204 to register, 76 to move or to bind, 44 to
    /// delete.
    Act {
        /// The owner's number.
        owner: u64,
        /// The place of the key in its chain.
        at: u16,
        /// The key of that place.
        key: Hash,
        /// What is done.
        act: Act,
    },
    /// 43 bytes: the newest key a relay holds of a meter. The payment goes to
    /// the relay the meter names, whoever sends this.
    Claim {
        /// The owner's number.
        owner: u64,
        /// The place of the key in its chain.
        at: u16,
        /// The key of that place.
        key: Hash,
    },
    /// 60 bytes: a volume's next 90 days, with a ticket of its own class that
    /// names `renewal_id`. Whoever holds such a ticket may send it.
    Renew {
        /// The owner's number.
        owner: u64,
        /// The season of the ticket.
        season: u16,
        /// The board members that signed.
        members: u8,
        /// The signature.
        ticket: [u8; 48],
    },
}

impl From<Message> for Vec<u8> {
    fn from(message: Message) -> Self {
        message.encode()
    }
}

impl TryFrom<Vec<u8>> for Message {
    type Error = Refusal;
    fn try_from(bytes: Vec<u8>) -> Result<Self, Refusal> {
        Self::decode(&bytes)
    }
}

/// Who a ticket is written to, in place of an address.
#[must_use]
pub fn owner_id(name: &Hash, anchor: &Hash) -> Hash {
    h(&[b"BDLM_LANE_OWNER_V1", name, anchor])
}
/// What a ticket names to renew a volume that has had `periods` of 90 days,
/// so the same ticket never renews twice.
#[must_use]
pub fn renewal_id(name: &Hash, periods: u16) -> Hash {
    h(&[b"BDLM_LANE_RENEW_V1", name, &periods.to_le_bytes()])
}

impl Act {
    /// Its bytes: what the word before it is given for.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Register(r) => [
                [1u8].as_slice(),
                &r.content_id,
                &r.commitment,
                &r.segments_root,
                &r.meta_commitment,
                &r.tag,
            ]
            .concat(),
            Self::Move(next) => [[2u8].as_slice(), next].concat(),
            Self::Delete => vec![3],
            Self::Bind(relay) => [[4u8].as_slice(), relay].concat(),
        }
    }
    /// The act these bytes are.
    ///
    /// # Errors
    ///
    /// [`Refusal::Shape`] for anything that is not one, whole.
    pub fn decode(b: &[u8]) -> Result<Self, Refusal> {
        let (kind, mut rest) = b.split_first().ok_or(Refusal::Shape)?;
        let r = &mut rest;
        let act = match kind {
            1 => Self::Register(VolumeRecord {
                content_id: take(r)?,
                commitment: take(r)?,
                segments_root: take(r)?,
                meta_commitment: take(r)?,
                tag: take(r)?,
            }),
            2 => Self::Move(take(r)?),
            3 => Self::Delete,
            4 => Self::Bind(take(r)?),
            _ => return Err(Refusal::Shape),
        };
        whole(rest, act)
    }
}

/// `value`, when nothing is left after it.
const fn whole<T: Copy>(rest: &[u8], value: T) -> Result<T, Refusal> {
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(Refusal::Shape)
    }
}

impl Message {
    /// The longest one.
    pub const MAX_BYTES: usize = 204;

    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let head = |kind: u8, owner: &u64, at: &u16, key: &Hash| {
            [
                [kind].as_slice(),
                &owner.to_le_bytes(),
                &at.to_le_bytes(),
                key,
            ]
            .concat()
        };
        match self {
            Self::Word {
                owner,
                at,
                key,
                digest,
            } => [head(1, owner, at, key), digest.to_vec()].concat(),
            Self::Open {
                class,
                season,
                nonce,
                anchor,
                digest,
                members,
                ticket,
            } => [
                [2, *class].as_slice(),
                &season.to_le_bytes(),
                nonce,
                anchor,
                digest,
                &[*members],
                ticket,
            ]
            .concat(),
            Self::Act {
                owner,
                at,
                key,
                act,
            } => [head(3, owner, at, key), act.encode()].concat(),
            Self::Claim { owner, at, key } => head(4, owner, at, key),
            Self::Renew {
                owner,
                season,
                members,
                ticket,
            } => [
                [5].as_slice(),
                &owner.to_le_bytes(),
                &season.to_le_bytes(),
                &[*members],
                ticket,
            ]
            .concat(),
        }
    }
    /// The message these bytes are; it has one encoding.
    ///
    /// # Errors
    ///
    /// [`Refusal::Shape`] for anything that is not one, whole.
    pub fn decode(b: &[u8]) -> Result<Self, Refusal> {
        let (kind, mut rest) = b.split_first().ok_or(Refusal::Shape)?;
        let r = &mut rest;
        let number = |r: &mut &[u8]| take(r).map(u64::from_le_bytes);
        let short = |r: &mut &[u8]| take(r).map(u16::from_le_bytes);
        let byte = |r: &mut &[u8]| take::<1>(r).map(|[b]| b);
        let message = match kind {
            1 => Self::Word {
                owner: number(r)?,
                at: short(r)?,
                key: take(r)?,
                digest: take(r)?,
            },
            2 => Self::Open {
                class: byte(r)?,
                season: short(r)?,
                nonce: take(r)?,
                anchor: take(r)?,
                digest: take(r)?,
                members: byte(r)?,
                ticket: take(r)?,
            },
            3 => {
                let (owner, at, key) = (number(r)?, short(r)?, take(r)?);
                let act = Act::decode(rest)?;
                return Ok(Self::Act {
                    owner,
                    at,
                    key,
                    act,
                });
            }
            4 => Self::Claim {
                owner: number(r)?,
                at: short(r)?,
                key: take(r)?,
            },
            5 => Self::Renew {
                owner: number(r)?,
                season: short(r)?,
                members: byte(r)?,
                ticket: take(r)?,
            },
            _ => return Err(Refusal::Shape),
        };
        whole(rest, message)
    }
    /// Whether it stands in a block's witness and is pruned with it. The
    /// others change what lasts and stand in the body.
    #[must_use]
    pub const fn is_word(&self) -> bool {
        matches!(self, Self::Word { .. })
    }
    /// The message as a leaf of the list its block carries.
    #[must_use]
    pub fn leaf(&self) -> Hash {
        h(&[b"BDLM_LANE_MESSAGE_V1", &self.encode()])
    }
}

// ------------------------------------------- lanes, volumes, meters: one rule

/// A chain a ticket has opened, as the network holds it. What it may do
/// follows from the ticket: a lane only speaks, a volume acts, a meter names
/// its relay and pays it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    /// Its chain of keys.
    pub authority: Authority,
    /// What opened it.
    pub ticket: Ticket,
    /// The hour it opened.
    pub opened: u32,
    /// The hour of the last word.
    pub hour: u32,
    /// How many words that hour has had.
    pub words: u8,
    /// How many times 90 days are paid.
    pub periods: u16,
    /// The volume it recorded.
    pub record: Option<VolumeRecord>,
    /// The state a sealed NFT moved to.
    pub moved: Option<Hash>,
    /// The relay a meter pays.
    pub relay: Option<Hash>,
    /// Set by a delete; a closed owner never speaks again.
    pub closed: bool,
}

impl Owner {
    /// Opens with its first word given: the ticket was checked against
    /// `owner_id` before this is called.
    #[must_use]
    pub const fn open(
        ticket: Ticket,
        name: Hash,
        anchor: Hash,
        digest: Hash,
        height: u64,
        now: u32,
    ) -> Self {
        let authority = Authority {
            name,
            at: 0,
            key: anchor,
            word: Some((digest, height)),
        };
        Self {
            authority,
            ticket,
            opened: now,
            hour: now,
            words: 1,
            periods: 1,
            record: None,
            moved: None,
            relay: None,
            closed: false,
        }
    }
    /// The hour the network forgets a lane or a meter; the owner of a volume
    /// stays with its record.
    #[must_use]
    pub const fn ends(&self) -> Option<u32> {
        match self.ticket.purpose() {
            Purpose::Volume => None,
            Purpose::Lane | Purpose::Meter => Some(self.opened.saturating_add(LIFE)),
        }
    }
    /// A lane's hour seal, or the word before a volume's act. A refused
    /// message changes nothing.
    ///
    /// # Errors
    ///
    /// [`Refusal`] says why it cannot be said now.
    pub fn word(
        &mut self,
        at: u16,
        key: &Hash,
        digest: Hash,
        height: u64,
        now: u32,
    ) -> Result<(), Refusal> {
        if self.closed || self.relay.is_some() {
            return Err(Refusal::Order);
        }
        let words = if now == self.hour { self.words } else { 0 };
        if words >= HOUR_WORDS {
            return Err(Refusal::Rate);
        }
        self.authority.say(at, key, digest, height)?;
        (self.hour, self.words) = (now, words + 1);
        Ok(())
    }
    /// One record, one move, one relay. A move needs no record: every NFT in
    /// a volume has an owner of its own (Ek C), and an S ticket opens it on
    /// the day it moves.
    ///
    /// # Errors
    ///
    /// [`Refusal`] says why it cannot be done now.
    pub fn act(
        &mut self,
        at: u16,
        key: &Hash,
        act: &Act,
        final_height: u64,
    ) -> Result<(), Refusal> {
        let volume = self.ticket.purpose() == Purpose::Volume;
        let meter = self.ticket.purpose() == Purpose::Meter;
        let allowed = match act {
            Act::Register(_) => volume && self.record.is_none(),
            Act::Move(_) => volume && self.moved.is_none(),
            Act::Delete => self.record.is_some(),
            Act::Bind(_) => meter && self.relay.is_none(),
        };
        if self.closed || !allowed {
            return Err(Refusal::Order);
        }
        self.authority.open(at, key, &act.encode(), final_height)?;
        match act {
            Act::Register(r) => self.record = Some(*r),
            Act::Move(next) => self.moved = Some(*next),
            Act::Delete => (self.record, self.closed) = (None, true),
            Act::Bind(relay) => self.relay = Some(*relay),
        }
        Ok(())
    }
    /// Adds 90 days to a volume. The ticket was checked against
    /// `renewal_id(name, periods)` before this is called.
    ///
    /// # Errors
    ///
    /// [`Refusal::Order`] for a closed owner or one with no volume.
    pub fn renew(&mut self) -> Result<(), Refusal> {
        if self.closed || self.record.is_none() {
            return Err(Refusal::Order);
        }
        self.periods = self.periods.checked_add(1).ok_or(Refusal::Order)?;
        Ok(())
    }
    /// Takes a meter's newest key and returns the bytes it adds. The relay
    /// runs the same rule before it carries the next unit.
    ///
    /// # Errors
    ///
    /// [`Refusal`] for a chain that pays nobody, a key past its end or one
    /// that is not newer.
    pub fn claim(&mut self, at: u16, key: &Hash) -> Result<u64, Refusal> {
        if self.relay.is_none() || at > METER_KEYS {
            return Err(Refusal::Meter);
        }
        let from = self.authority.at;
        self.authority.walk(at, key)?;
        (self.authority.at, self.authority.key) = (at, *key);
        Ok(u64::from(at - from) * (self.ticket.bytes() / u64::from(METER_STEPS)))
    }
}

// ----------------------------------------------------------------- the tree

/// A second of a call.
pub const LEAF_CALL_SECOND: u8 = 1;
/// An envelope: a message, a notice, a small record.
pub const LEAF_ENVELOPE: u8 = 2;
/// An object.
pub const LEAF_OBJECT: u8 = 3;
/// An application's record.
pub const LEAF_APP: u8 = 4;

/// A piece of a device's hour: its kind, the stream it belongs to, its place
/// in the hour, its bytes, and the digest of the sealed bytes that left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    /// One of the `LEAF_*` kinds.
    pub kind: u8,
    /// The stream it belongs to.
    pub stream: [u8; 16],
    /// Its place in the hour.
    pub place: u64,
    /// Its bytes.
    pub bytes: u64,
    /// The digest of the sealed bytes that left.
    pub digest: Hash,
}

impl Piece {
    /// Its leaf.
    #[must_use]
    pub fn leaf(&self) -> Hash {
        let (place, bytes) = (self.place.to_le_bytes(), self.bytes.to_le_bytes());
        h(&[
            b"BDLM_HOUR_PIECE_V1",
            &[self.kind],
            &self.stream,
            &place,
            &bytes,
            &self.digest,
        ])
    }
}
/// A block of the network's hour: its hash and the root of its messages.
#[must_use]
pub fn block_leaf(height: u64, block: &Hash, lane_root: &Hash) -> Hash {
    h(&[
        b"BDLM_HOUR_BLOCK_V1",
        &height.to_le_bytes(),
        block,
        lane_root,
    ])
}
/// The hash above two others in every tree of this module.
#[must_use]
pub fn node(l: &Hash, r: &Hash) -> Hash {
    h(&[b"BDLM_HOUR_NODE_V1", l, r])
}
/// The root of a list. `under` is the public name of the list, or for a
/// device's hour [`under`] of its secret; the length is in it, so no list has
/// the root of another.
fn root_of(under: &Hash, leaves: u64, peaks: &[Hash]) -> Hash {
    let bag = peaks.iter().rev().fold([0; 32], |bag, p| node(p, &bag));
    h(&[b"BDLM_HOUR_ROOT_V1", under, &leaves.to_le_bytes(), &bag])
}

/// A list that only grows, kept in at most 64 hashes (a Merkle mountain
/// range).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tree {
    /// How many it lists.
    pub leaves: u64,
    peaks: Vec<Hash>,
}

impl Tree {
    /// The tree of a whole list.
    #[must_use]
    pub fn of(leaves: &[Hash]) -> Self {
        let mut tree = Self::default();
        leaves.iter().for_each(|leaf| tree.push(*leaf));
        tree
    }
    /// Lists one more.
    pub fn push(&mut self, leaf: Hash) {
        let mut top = leaf;
        // One peak stands for every bit set in the count.
        for _ in 0..self.leaves.trailing_ones() {
            if let Some(peak) = self.peaks.pop() {
                top = node(&peak, &top);
            }
        }
        self.peaks.push(top);
        self.leaves += 1;
    }
    /// Its root under a name.
    #[must_use]
    pub fn root(&self, under: &Hash) -> Hash {
        root_of(under, self.leaves, &self.peaks)
    }
}

/// What a device's hour is listed under. A receipt shows this and never the
/// secret, so whoever reads it cannot tell a filling leaf from a piece.
#[must_use]
pub fn under(secret: &Hash) -> Hash {
    h(&[b"BDLM_HOUR_UNDER_V1", secret])
}
/// Fills a device's hour up to a power of two with leaves that look like
/// pieces, so a receipt gives away only the size class of the hour.
pub fn pad(leaves: &mut Vec<Hash>, secret: &Hash) {
    for i in leaves.len()..leaves.len().next_power_of_two() {
        leaves.push(h(&[b"BDLM_HOUR_PAD_V1", secret, &(i as u64).to_le_bytes()]));
    }
}

/// The way from a leaf to the root of its list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    /// The leaf's place, from 0.
    pub place: u64,
    /// How many the list has.
    pub leaves: u64,
    /// The hashes beside the leaf's way up, then the other peaks.
    pub hashes: Vec<Hash>,
}

impl Proof {
    /// For whoever holds every leaf of the list.
    #[must_use]
    pub fn of(all: &[Hash], place: u64) -> Option<Self> {
        let leaves = all.len() as u64;
        let (start, before, height) = stand(place, leaves).ok()?;
        let (mut rest, mut path, mut peaks) = (all, Vec::new(), Vec::new());
        let sizes = (0..64u32).rev().filter(|b| (leaves >> b) & 1 == 1);
        for (at, bit) in sizes.enumerate() {
            let (mountain, after) = rest.split_at_checked(1usize.checked_shl(bit)?)?;
            rest = after;
            let mut row = mountain.to_vec();
            let mut mine = (at == before).then_some(place - start);
            while row.len() > 1 {
                if let Some(i) = mine.as_mut() {
                    path.push(*row.get(usize::try_from(*i ^ 1).ok()?)?);
                    *i >>= 1;
                }
                row = row
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[l, r]| node(l, r))
                    .collect();
            }
            if at != before {
                peaks.extend(row);
            }
        }
        debug_assert_eq!(path.len(), height);
        Some(Self {
            place,
            leaves,
            hashes: [path, peaks].concat(),
        })
    }
    /// The only root this leaf and this way lead to.
    ///
    /// # Errors
    ///
    /// [`Refusal::Proof`] for a way of another length than its place asks.
    pub fn root(&self, under: &Hash, leaf: &Hash) -> Result<Hash, Refusal> {
        let (start, before, height) = stand(self.place, self.leaves)?;
        if self.hashes.len() != height + self.leaves.count_ones() as usize - 1 {
            return Err(Refusal::Proof);
        }
        let (path, others) = self.hashes.split_at_checked(height).ok_or(Refusal::Proof)?;
        let (mut k, mut i) = (*leaf, self.place - start);
        for s in path {
            k = if i & 1 == 0 { node(&k, s) } else { node(s, &k) };
            i >>= 1;
        }
        let (left, right) = others.split_at_checked(before).ok_or(Refusal::Proof)?;
        Ok(root_of(under, self.leaves, &[left, &[k], right].concat()))
    }
    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [
            self.place.to_le_bytes().as_slice(),
            &self.leaves.to_le_bytes(),
            self.hashes.as_flattened(),
        ]
        .concat()
    }
    /// The number of hashes follows from the place, so it is not written.
    ///
    /// # Errors
    ///
    /// [`Refusal::Shape`] for too few bytes, and [`Refusal::Proof`] for a
    /// place its list does not have.
    pub fn read(b: &mut &[u8]) -> Result<Self, Refusal> {
        let (place, leaves) = (u64::from_le_bytes(take(b)?), u64::from_le_bytes(take(b)?));
        let n = stand(place, leaves)?.2 + leaves.count_ones() as usize - 1;
        let hashes = (0..n).map(|_| take(b)).collect::<Result<_, _>>()?;
        Ok(Self {
            place,
            leaves,
            hashes,
        })
    }
}

/// The mountain leaf `place` stands on, in a list of `leaves`: where it
/// starts, how many stand before it, and its height.
fn stand(place: u64, leaves: u64) -> Result<(u64, usize, usize), Refusal> {
    let (mut start, mut before) = (0u64, 0usize);
    for b in (0..64).rev().filter(|b| (leaves >> b) & 1 == 1) {
        if place - start < 1 << b {
            return Ok((start, before, b));
        }
        start += 1 << b;
        before += 1;
    }
    Err(Refusal::Proof)
}

fn byte(b: &mut &[u8]) -> Result<u8, Refusal> {
    take::<1>(b).map(|[byte]| byte)
}

fn take<const N: usize>(b: &mut &[u8]) -> Result<[u8; N], Refusal> {
    let (head, rest) = b.split_first_chunk().ok_or(Refusal::Shape)?;
    *b = rest;
    Ok(*head)
}

// ------------------------------------------------- the network's hour, receipt

/// The name the blocks of an hour are listed under.
#[must_use]
pub fn hour_name(chain_id: u64, hour: u32) -> Hash {
    h(&[
        b"BDLM_NETWORK_HOUR_V1",
        &chain_id.to_le_bytes(),
        &hour.to_le_bytes(),
    ])
}
/// The name the hours of the network are listed under. Hour `n` is leaf `n`:
/// its root is the seal of every block of that hour.
#[must_use]
pub fn hours_name(chain_id: u64) -> Hash {
    h(&[b"BDLM_NETWORK_HOURS_V1", &chain_id.to_le_bytes()])
}
/// The name the messages of a block are listed under.
pub const MESSAGES: Hash = [0; 32];

/// One piece, proved from the root of the network's hours that any later
/// certified header carries. It is whole as soon as the hour is closed: no
/// key is in it. Its file is 2 538 bytes for a second of a call sent over a
/// shared lane, so one QR code holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The piece.
    pub piece: Piece,
    /// What the device's hour is listed under.
    pub under: Hash,
    /// The piece in it.
    pub in_device: Proof,
    /// The name of a shared lane and the device in it; `None` when the lane
    /// is the device's own.
    pub in_lane: Option<(Hash, Proof)>,
    /// The word; the first one of a lane is its `Open`.
    pub word: Message,
    /// Its mark.
    pub mark: Hash,
    /// The word in its block.
    pub in_block: Proof,
    /// The block's height.
    pub height: u64,
    /// The block's hash.
    pub block: Hash,
    /// The block in its hour.
    pub in_hour: Proof,
    /// The hour in the network.
    pub in_network: Proof,
}

/// The digest an envelope or a file is listed under.
#[must_use]
pub fn piece_digest(sealed: &[u8]) -> Hash {
    h(&[b"BDLM_LINE_PIECE_V1", sealed])
}

impl Receipt {
    /// Which hour of the network the piece existed by. The caller compares
    /// `piece.digest` with the bytes in hand; nothing else is taken on trust.
    ///
    /// # Errors
    ///
    /// [`Refusal`] when a step does not lead to the next.
    pub fn verify(&self, chain_id: u64, hours_root: &Hash) -> Result<u32, Refusal> {
        let (Message::Word { digest, .. } | Message::Open { digest, .. }) = self.word else {
            return Err(Refusal::Shape);
        };
        let mut root = self.in_device.root(&self.under, &self.piece.leaf())?;
        if let Some((lane, p)) = &self.in_lane {
            root = p.root(lane, &root)?;
        }
        if word_digest(&root, &self.mark) != digest {
            return Err(Refusal::Word);
        }
        let messages = self.in_block.root(&MESSAGES, &self.word.leaf())?;
        let hour = u32::try_from(self.in_network.place).map_err(|_| Refusal::Proof)?;
        let blocks = self.in_hour.root(
            &hour_name(chain_id, hour),
            &block_leaf(self.height, &self.block, &messages),
        )?;
        let all = self.in_network.root(&hours_name(chain_id), &blocks)?;
        if all == *hours_root {
            Ok(hour)
        } else {
            Err(Refusal::Proof)
        }
    }
    /// `BRC1`, then every field in order.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (p, word) = (&self.piece, self.word.encode());
        let shared = self
            .in_lane
            .as_ref()
            .map(|(lane, p)| [lane.as_slice(), &p.encode()].concat());
        [
            b"BRC1".as_slice(),
            &[p.kind],
            &p.stream,
            &p.place.to_le_bytes(),
            &p.bytes.to_le_bytes(),
            &p.digest,
            &self.under,
            &self.in_device.encode(),
            &[u8::from(shared.is_some())],
            &shared.unwrap_or_default(),
            &[word.len() as u8],
            &word,
            &self.mark,
            &self.in_block.encode(),
            &self.height.to_le_bytes(),
            &self.block,
            &self.in_hour.encode(),
            &self.in_network.encode(),
        ]
        .concat()
    }
    /// The receipt these bytes are; it has one encoding.
    ///
    /// # Errors
    ///
    /// [`Refusal`] for anything that is not one, whole.
    pub fn decode(mut b: &[u8]) -> Result<Self, Refusal> {
        let b = &mut b;
        if &take::<4>(b)? != b"BRC1" {
            return Err(Refusal::Shape);
        }
        let r = Self {
            piece: Piece {
                kind: byte(b)?,
                stream: take(b)?,
                place: u64::from_le_bytes(take(b)?),
                bytes: u64::from_le_bytes(take(b)?),
                digest: take(b)?,
            },
            under: take(b)?,
            in_device: Proof::read(b)?,
            in_lane: match byte(b)? {
                0 => None,
                1 => Some((take(b)?, Proof::read(b)?)),
                _ => return Err(Refusal::Shape),
            },
            word: {
                let n = usize::from(byte(b)?);
                let (word, rest) = b.split_at_checked(n).ok_or(Refusal::Shape)?;
                *b = rest;
                Message::decode(word)?
            },
            mark: take(b)?,
            in_block: Proof::read(b)?,
            height: u64::from_le_bytes(take(b)?),
            block: take(b)?,
            in_hour: Proof::read(b)?,
            in_network: Proof::read(b)?,
        };
        if b.is_empty() {
            Ok(r)
        } else {
            Err(Refusal::Shape)
        }
    }
}

#[cfg(test)]
#[path = "lane_tests.rs"]
mod tests;
