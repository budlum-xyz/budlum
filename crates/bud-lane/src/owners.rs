//! One-time owners: each lane, volume, moved NFT and meter has a chain of
//! keys of its own, derived from one root the wallet's words give back.
//!
//! A key leaves the device only when the place before it stands in a final
//! block ([`bud_core::lane::Chain::show`]); [`Owners`] keeps what it needs to
//! hold to that across a restart. Losing this file loses no volume: every
//! seed comes from the root and a number.

use crate::Hash;
use bud_core::lane::{
    chain_name, owner_id, renewal_id, word_digest, Act, Chain, Message, LANE_KEYS, METER_KEYS,
    VOLUME_KEYS,
};
use bud_core::sealed_volume::owner_seed;
use bud_core::ticket::{Purpose, Signed, Ticket};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Why an owner cannot speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OwnerError {
    /// No owner of this number is kept here.
    #[error("this device keeps no such owner")]
    Unknown,
    /// Its ticket has not been shown to the network, or it is shown already.
    #[error("the owner is not open yet, or is open already")]
    NotOpen,
    /// The place before the next key is not in a final block.
    #[error("the last word is not final yet")]
    Wait,
    /// The chain of keys is used up.
    #[error("the owner has no key left")]
    Spent,
    /// A meter's step, asked of another chain or before it is bound.
    #[error("only a bound meter pays")]
    NotMeter,
}

/// What the network answers about an owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// Its number there.
    pub number: u64,
    /// The place of the newest key.
    pub at: u16,
    /// The digest of the word that stands and the height of its block.
    pub word: Option<(Hash, u64)>,
    /// The newest height, and the newest final one the device checked.
    pub height: u64,
    /// The newest final height the device checked itself.
    pub final_height: u64,
}

/// One owner as its device keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    nonce: [u8; 16],
    /// What its ticket was sold as.
    pub ticket: Ticket,
    /// Its number on the chain.
    pub number: Option<u64>,
    /// The newest place this device gave a key of.
    at: u16,
    /// The place the network has, and the height it was first seen at.
    seen: Option<(u16, u64)>,
    /// The newest place known to stand in a final block.
    final_at: Option<u16>,
    /// What the last word is for.
    word: Option<Vec<u8>>,
    /// The relay a meter is bound to.
    pub relay: Option<Hash>,
}

/// The owners of one person on one network.
#[derive(Clone, Serialize, Deserialize)]
pub struct Owners {
    chain_id: u64,
    root: Zeroizing<Hash>,
    next: u64,
    held: BTreeMap<u64, Held>,
}

impl core::fmt::Debug for Owners {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Owners({} held)", self.held.len())
    }
}

const fn keys_of(ticket: Ticket) -> u16 {
    match ticket.purpose() {
        Purpose::Lane => LANE_KEYS,
        Purpose::Volume => VOLUME_KEYS,
        // The key after the last step seals it.
        Purpose::Meter => METER_KEYS + 1,
    }
}

impl Owners {
    /// The owners under `root`, none drawn yet. A device that shares the
    /// root with others starts at a number of its own (`from`).
    #[must_use]
    pub fn new(chain_id: u64, root: Hash, from: u64) -> Self {
        Self {
            chain_id,
            root: Zeroizing::new(root),
            next: from,
            held: BTreeMap::new(),
        }
    }

    /// The network they are of.
    #[must_use]
    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// A new owner for a ticket of this kind.
    pub fn draw(&mut self, ticket: Ticket) -> u64 {
        let n = self.next;
        self.next = self.next.saturating_add(1);
        let held = Held {
            nonce: rand::random(),
            ticket,
            number: None,
            at: 0,
            seen: None,
            final_at: None,
            word: None,
            relay: None,
        };
        self.held.insert(n, held);
        n
    }

    fn chain_of(&self, n: u64, held: &Held) -> Chain {
        let name = chain_name(self.chain_id, held.ticket.purpose(), &held.nonce);
        let seed = Zeroizing::new(owner_seed(&self.root, n));
        Chain::new(name, &seed, keys_of(held.ticket))
    }

    /// The keys of owner `n`.
    ///
    /// # Errors
    ///
    /// [`OwnerError::Unknown`].
    pub fn chain(&self, n: u64) -> Result<Chain, OwnerError> {
        let held = self.held.get(&n).ok_or(OwnerError::Unknown)?;
        Ok(self.chain_of(n, held))
    }

    /// Owner `n` as it is kept.
    #[must_use]
    pub fn get(&self, n: u64) -> Option<&Held> {
        self.held.get(&n)
    }

    /// Every owner kept, by number.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &Held)> {
        self.held.iter().map(|(n, held)| (*n, held))
    }

    /// Forgets an owner that has nothing left to say.
    pub fn drop_owner(&mut self, n: u64) {
        self.held.remove(&n);
    }

    /// Whom its ticket names.
    ///
    /// # Errors
    ///
    /// [`OwnerError::Unknown`].
    pub fn id(&self, n: u64) -> Result<Hash, OwnerError> {
        let chain = self.chain(n)?;
        let anchor = chain.key(0).ok_or(OwnerError::Spent)?;
        Ok(owner_id(&chain.name, &anchor))
    }

    /// Whom a ticket names that adds 90 days to its volume, which has had
    /// `periods` of them.
    ///
    /// # Errors
    ///
    /// [`OwnerError::Unknown`].
    pub fn renewal(&self, n: u64, periods: u16) -> Result<Hash, OwnerError> {
        Ok(renewal_id(&self.chain(n)?.name, periods))
    }

    /// Opens owner `n` with its ticket and gives its first word, for
    /// `message`.
    ///
    /// # Errors
    ///
    /// [`OwnerError::NotOpen`] when the network has it already.
    pub fn open(
        &mut self,
        n: u64,
        (season, signed): (u16, &Signed),
        message: &[u8],
    ) -> Result<Message, OwnerError> {
        let chain = self.chain(n)?;
        let held = self.held.get_mut(&n).ok_or(OwnerError::Unknown)?;
        if held.number.is_some() {
            return Err(OwnerError::NotOpen);
        }
        let digest = chain.digest(0, message).ok_or(OwnerError::Spent)?;
        held.word = Some(message.to_vec());
        Ok(Message::Open {
            class: held.ticket.class(),
            season,
            nonce: held.nonce,
            anchor: chain.key(0).ok_or(OwnerError::Spent)?,
            digest,
            members: signed.members,
            ticket: signed.signature,
        })
    }

    /// Takes in what the network answers about owner `n`. Returns whether
    /// the word that stands is this device's: a stranger may have spoiled it
    /// on its way, and then it is said again with the next key.
    ///
    /// # Errors
    ///
    /// [`OwnerError::Unknown`].
    pub fn see(&mut self, n: u64, seen: &Seen) -> Result<bool, OwnerError> {
        let chain = self.chain(n)?;
        let held = self.held.get_mut(&n).ok_or(OwnerError::Unknown)?;
        held.number = Some(seen.number);
        held.at = held.at.max(seen.at);
        // An act leaves no height behind, so its place counts from the height
        // this device first saw it at.
        let first = match (seen.word, held.seen) {
            (Some((_, height)), _) => height,
            (None, Some((at, height))) if at == seen.at => height,
            (None, _) => seen.height,
        };
        held.seen = Some((seen.at, first));
        if first <= seen.final_height {
            held.final_at = Some(held.final_at.map_or(seen.at, |at| at.max(seen.at)));
        }
        Ok(match (&held.word, seen.word) {
            (Some(message), Some((digest, _))) => chain.digest(seen.at, message) == Some(digest),
            (None, None) => true,
            _ => false,
        })
    }

    /// The next key of `n` and its place, if it may leave.
    fn next_key(&self, n: u64) -> Result<(u64, u16, Hash), OwnerError> {
        let held = self.held.get(&n).ok_or(OwnerError::Unknown)?;
        let number = held.number.ok_or(OwnerError::NotOpen)?;
        let final_at = held.final_at.ok_or(OwnerError::Wait)?;
        let chain = self.chain_of(n, held);
        let at = final_at.checked_add(1).ok_or(OwnerError::Spent)?;
        // The place is given twice when the first sending was lost.
        if at < held.at {
            return Err(OwnerError::Wait);
        }
        if at >= chain.last() {
            return Err(OwnerError::Spent);
        }
        let key = chain.show(at, final_at).ok_or(OwnerError::Wait)?;
        Ok((number, at, key))
    }

    /// The next word of owner `n`, for `message`: the hour of a lane, or
    /// what a volume or a meter will do.
    ///
    /// # Errors
    ///
    /// [`OwnerError::Wait`] before the last place is final.
    pub fn word(&mut self, n: u64, message: &[u8]) -> Result<Message, OwnerError> {
        let (owner, at, key) = self.next_key(n)?;
        let digest = self
            .chain(n)?
            .digest(at, message)
            .ok_or(OwnerError::Spent)?;
        let held = self.held.get_mut(&n).ok_or(OwnerError::Unknown)?;
        (held.at, held.word) = (at, Some(message.to_vec()));
        Ok(Message::Word {
            owner,
            at,
            key,
            digest,
        })
    }

    /// Does what the last word of `n` was given for.
    ///
    /// # Errors
    ///
    /// [`OwnerError::NotOpen`] when it was given for no act, and
    /// [`OwnerError::Wait`] before it is final.
    pub fn act(&mut self, n: u64) -> Result<Message, OwnerError> {
        let (owner, at, key) = self.next_key(n)?;
        let held = self.held.get_mut(&n).ok_or(OwnerError::Unknown)?;
        let act = held
            .word
            .as_deref()
            .and_then(|m| Act::decode(m).ok())
            .ok_or(OwnerError::NotOpen)?;
        held.at = at;
        if let Act::Bind(relay) = act {
            held.relay = Some(relay);
        }
        Ok(Message::Act {
            owner,
            at,
            key,
            act,
        })
    }

    /// The act went into a block: the word that asked for it is over.
    pub fn done(&mut self, n: u64) {
        if let Some(held) = self.held.get_mut(&n) {
            held.word = None;
        }
    }

    /// The mark of the word of `n` that carried `message` at place `at`: a
    /// receipt shows it.
    ///
    /// # Errors
    ///
    /// [`OwnerError::Unknown`] and [`OwnerError::Spent`].
    pub fn mark(&self, n: u64, at: u16, message: &[u8]) -> Result<Hash, OwnerError> {
        self.chain(n)?.mark(at, message).ok_or(OwnerError::Spent)
    }

    /// The key of a bound meter's `step`, from 1: it pays every step up to
    /// it. Nobody can speak for a bound meter, so it waits for nothing.
    ///
    /// # Errors
    ///
    /// [`OwnerError::NotMeter`] before the meter names its relay, and
    /// [`OwnerError::Spent`] past its last step.
    pub fn pay(&self, n: u64, step: u16) -> Result<(u16, Hash), OwnerError> {
        let held = self.held.get(&n).ok_or(OwnerError::Unknown)?;
        if held.relay.is_none() || held.ticket.purpose() != Purpose::Meter {
            return Err(OwnerError::NotMeter);
        }
        // Key 1 named the relay.
        let at = step
            .checked_add(1)
            .filter(|at| step > 0 && *at <= METER_KEYS)
            .ok_or(OwnerError::Spent)?;
        let key = self.chain_of(n, held).key(at).ok_or(OwnerError::Spent)?;
        Ok((at, key))
    }
}

/// Whether `word` holds `message`, told by its mark alone.
#[must_use]
pub fn holds(word: &Message, message: &[u8], mark: &Hash) -> bool {
    match word {
        Message::Word { digest, .. } | Message::Open { digest, .. } => {
            word_digest(message, mark) == *digest
        }
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bud_core::lane::Owner;

    const SIGNED: Signed = Signed {
        members: 31,
        signature: [7; 48],
    };

    /// Takes a message as the chain would, final two blocks later.
    fn step(on: &mut Option<Owner>, message: &Message, height: u64) {
        match message {
            Message::Open {
                class,
                nonce,
                anchor,
                digest,
                ..
            } => {
                let ticket = Ticket::decode(*class).unwrap();
                let name = chain_name(9, ticket.purpose(), nonce);
                *on = Some(Owner::open(ticket, name, *anchor, *digest, height, 0));
            }
            Message::Word {
                at, key, digest, ..
            } => {
                let hour = u32::try_from(height).unwrap();
                on.as_mut()
                    .unwrap()
                    .word(*at, key, *digest, height, hour)
                    .unwrap();
            }
            Message::Act { at, key, act, .. } => {
                on.as_mut().unwrap().act(*at, key, act, height - 2).unwrap();
            }
            _ => unreachable!(),
        }
    }

    fn seen(on: &Option<Owner>, height: u64) -> Seen {
        let o = on.as_ref().unwrap();
        Seen {
            number: 5,
            at: o.authority.at,
            word: o.authority.word,
            height,
            final_height: height - 2,
        }
    }

    #[test]
    fn a_volume_is_opened_moved_and_deleted_by_its_own_device() {
        let mut owners = Owners::new(9, [1; 32], 0);
        let n = owners.draw(Ticket::S);
        let register = Act::Register(bud_core::lane::VolumeRecord {
            content_id: [1; 32],
            commitment: [2; 32],
            segments_root: [3; 32],
            meta_commitment: [4; 32],
            tag: [5; 32],
        });
        let mut on = None;
        let mut height = 10;
        let first = owners.open(n, (1, &SIGNED), &register.encode()).unwrap();
        step(&mut on, &first, height);
        // Its word is not final: nothing leaves.
        assert!(owners.see(n, &seen(&on, height)).unwrap());
        assert_eq!(owners.act(n), Err(OwnerError::Wait));
        for next in [Some(Act::Move([8; 32])), Some(Act::Delete), None] {
            height += 2;
            assert!(owners.see(n, &seen(&on, height)).unwrap());
            let act = owners.act(n).unwrap();
            step(&mut on, &act, height);
            owners.done(n);
            assert!(owners.see(n, &seen(&on, height)).unwrap());
            let Some(next) = next else { break };
            assert_eq!(owners.word(n, &next.encode()), Err(OwnerError::Wait));
            height += 2;
            owners.see(n, &seen(&on, height)).unwrap();
            let word = owners.word(n, &next.encode()).unwrap();
            step(&mut on, &word, height);
        }
        assert!(on.unwrap().closed);
    }

    #[test]
    fn a_spoiled_word_is_said_again_and_a_restart_forgets_nothing() {
        let mut owners = Owners::new(9, [1; 32], 40);
        let n = owners.draw(Ticket::Lane);
        assert_eq!(n, 40);
        let mut on = None;
        let open = owners.open(n, (1, &SIGNED), b"hour one").unwrap();
        step(&mut on, &open, 10);
        owners.see(n, &seen(&on, 12)).unwrap();
        let mut word = owners.word(n, b"hour two").unwrap();
        // The file is read back between the word and its block.
        let kept = serde_json::to_string(&owners).unwrap();
        let mut owners: Owners = serde_json::from_str(&kept).unwrap();
        if let Message::Word { digest, .. } = &mut word {
            *digest = [0; 32];
        }
        step(&mut on, &word, 13);
        assert!(!owners.see(n, &seen(&on, 15)).unwrap(), "a stranger's word");
        let again = owners.word(n, b"hour two").unwrap();
        step(&mut on, &again, 16);
        assert!(owners.see(n, &seen(&on, 16)).unwrap());
        let mark = owners.mark(n, 2, b"hour two").unwrap();
        assert!(holds(&again, b"hour two", &mark));
        assert!(!holds(&again, b"hour three", &mark));
    }

    #[test]
    fn a_meter_pays_only_once_it_names_its_relay() {
        let mut owners = Owners::new(9, [1; 32], 0);
        let n = owners.draw(Ticket::Carry64M);
        assert_eq!(owners.pay(n, 1), Err(OwnerError::NotMeter));
        let mut on = None;
        let open = owners
            .open(n, (1, &SIGNED), &Act::Bind([6; 32]).encode())
            .unwrap();
        step(&mut on, &open, 10);
        owners.see(n, &seen(&on, 12)).unwrap();
        let act = owners.act(n).unwrap();
        step(&mut on, &act, 12);
        let mut chain = on.unwrap();
        let mut bytes = 0;
        for i in [1, 2, 64] {
            let (at, key) = owners.pay(n, i).unwrap();
            bytes += chain.claim(at, &key).unwrap();
        }
        assert_eq!(bytes, Ticket::Carry64M.bytes());
        assert_eq!(owners.pay(n, 65), Err(OwnerError::Spent));
        assert_eq!(owners.pay(n, 0), Err(OwnerError::Spent));
    }
}
