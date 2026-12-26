//! Lane messages that wait for a block.
//!
//! A node checks a message before it keeps or relays it: a word against the
//! owner's key, which is one hash, and an act or a claim the same way. A
//! ticket takes a pairing, so tickets are gathered and checked many at a
//! time; until then they go nowhere. A peer that sends a key off its chain,
//! or a ticket no board signed, sent it knowingly: it had to pass the same
//! check before relaying it.

use super::{LaneError, Message, Place, Refusal, BODY_SHARE_BYTES, WORD_BUDGET_BYTES, WORD_BYTES};
use crate::bud::ticket::Shown;
use crate::core::account::AccountState;
use crate::execution::lanes::{check_message, LaneOffer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Words a node keeps, one an owner.
pub const MAX_WORDS: usize = 200_000;
/// Other messages it keeps.
pub const MAX_BODY: usize = 50_000;
/// Tickets that wait for their check.
pub const MAX_UNCHECKED: usize = 4_096;
/// Messages one gossip message holds.
pub const BATCH: usize = 1_024;

/// Who sent a message: a peer's number, or this node's own door.
pub type Source = Option<libp2p::PeerId>;

/// What became of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// Kept, and relayed next.
    Kept,
    /// Already here.
    Known,
    /// Its ticket is checked with others first.
    Waits,
    /// Refused.
    Refused(LaneError),
}

impl Admission {
    /// Whether only somebody who skipped the check would have sent it.
    #[must_use]
    pub const fn is_false(&self) -> bool {
        matches!(
            self,
            Self::Refused(LaneError::Refused(Refusal::Key | Refusal::Shape) | LaneError::Ticket)
        )
    }
}

/// The messages this node holds.
#[derive(Debug, Default)]
pub struct LanePool {
    words: BTreeMap<u64, Message>,
    /// By what a second one would clash with: an owner's place or a name.
    body: BTreeMap<Slot, Message>,
    unchecked: Vec<(Message, Shown, Source)>,
    names: BTreeSet<[u8; 32]>,
    outbox: VecDeque<Message>,
    /// The height the kept messages were last checked for.
    at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Act(u64),
    Claim(u64),
    Ticket([u8; 32]),
}

/// What a round of checks leaves to do.
#[derive(Debug, Default)]
pub struct Checked {
    /// To relay now.
    pub relay: Vec<Message>,
    /// Peers that sent a false ticket.
    pub false_peers: BTreeSet<libp2p::PeerId>,
}

impl LanePool {
    /// Takes a message that could stand in the block at `place`.
    pub fn submit(
        &mut self,
        state: &AccountState,
        message: &Message,
        place: &Place,
        from: Source,
    ) -> Admission {
        self.renew(state, place);
        if let Message::Word { owner, at, .. } = message {
            if let Some(Message::Word { at: held, .. }) = self.words.get(owner) {
                if held >= at {
                    return Admission::Known;
                }
            } else if self.words.len() >= MAX_WORDS {
                return Admission::Refused(LaneError::Full);
            }
        }
        let slot = match message {
            Message::Act { owner, .. } => Some(Slot::Act(*owner)),
            Message::Claim { owner, .. } => Some(Slot::Claim(*owner)),
            _ => None,
        };
        // A later claim pays for the ones before it.
        let newer = |held: &Message| matches!((held, message), (Message::Claim { at: held, .. }, Message::Claim { at, .. }) if at > held);
        if let Some(held) = slot.and_then(|slot| self.body.get(&slot)) {
            if !newer(held) {
                return Admission::Known;
            }
        } else if !message.is_word() && self.body.len() >= MAX_BODY {
            return Admission::Refused(LaneError::Full);
        }
        match check_message(state, message, place) {
            Err(e) => return Admission::Refused(e),
            Ok(Some(shown)) => {
                if self.names.contains(&shown.names) {
                    return Admission::Known;
                }
                if self.unchecked.len() >= MAX_UNCHECKED {
                    return Admission::Refused(LaneError::Full);
                }
                // Not under its name yet: a false copy would keep the true
                // one out.
                if self.unchecked.iter().any(|(m, _, _)| m == message) {
                    return Admission::Known;
                }
                self.unchecked.push((*message, shown, from));
                return Admission::Waits;
            }
            Ok(None) => {}
        }
        match (message, slot) {
            (Message::Word { owner, .. }, _) => {
                self.words.insert(*owner, *message);
            }
            (_, Some(slot)) => {
                self.body.insert(slot, *message);
            }
            _ => return Admission::Refused(Refusal::Shape.into()),
        }
        self.outbox.push_back(*message);
        Admission::Kept
    }

    /// Checks the gathered tickets and hands out what may be relayed.
    pub fn check(&mut self, state: &AccountState, place: &Place) -> Checked {
        self.renew(state, place);
        let mut out = Checked::default();
        if !self.unchecked.is_empty() {
            let gathered = std::mem::take(&mut self.unchecked);
            let shown: Vec<Shown> = gathered.iter().map(|(_, s, _)| *s).collect();
            let wrong = if state.bud.check_tickets(place.chain_id, &shown).is_ok() {
                BTreeSet::new()
            } else {
                state.bud.wrong_tickets(place.chain_id, &shown)
            };
            for (at, (message, shown, from)) in gathered.into_iter().enumerate() {
                if wrong.contains(&at) {
                    // A board whose keys this node lacks yet is not a lie.
                    if state.bud.has_ticket_keys(&shown) {
                        out.false_peers.extend(from);
                    }
                } else if self.names.insert(shown.names) {
                    self.body.insert(Slot::Ticket(shown.names), message);
                    self.outbox.push_back(message);
                }
            }
        }
        let count = self.outbox.len().min(BATCH);
        out.relay = self.outbox.drain(..count).collect();
        out
    }

    /// What a producer may put into the block after `state`.
    pub fn offer(&mut self, state: &AccountState, place: &Place) -> LaneOffer {
        // A ticket that arrived since the last round stands in the next
        // block; the section checks all of them once more in any case.
        self.renew(state, place);
        let (mut body, mut room) = (Vec::new(), BODY_SHARE_BYTES);
        for message in self.body.values() {
            let Some(left) = room.checked_sub(1 + message.encode().len()) else {
                break;
            };
            room = left;
            body.push(*message);
        }
        let mut words: Vec<(u8, &Message)> = self
            .words
            .iter()
            .map(|(owner, word)| (state.lanes.said(*owner), word))
            .collect();
        words.sort_by_key(|(said, _)| *said);
        // A few more than fit: one that an act of the block closed is left
        // out.
        let most = WORD_BUDGET_BYTES / WORD_BYTES + 1_024;
        LaneOffer {
            body,
            words: words.into_iter().take(most).map(|(_, w)| *w).collect(),
            room: BODY_SHARE_BYTES,
        }
    }

    /// How many words, other messages and unchecked tickets wait.
    #[must_use]
    pub fn sizes(&self) -> (usize, usize, usize) {
        (self.words.len(), self.body.len(), self.unchecked.len())
    }

    /// After a block, what no longer stands goes.
    fn renew(&mut self, state: &AccountState, place: &Place) {
        if self.at == place.height {
            return;
        }
        self.at = place.height;
        // An owner that used its hour is heard in the next one.
        let waits = |e: &LaneError| matches!(e, LaneError::Refused(Refusal::Rate));
        let stands =
            |m: &Message| check_message(state, m, place).map_or_else(|e| waits(&e), |_| true);
        self.words.retain(|_, m| stands(m));
        self.body.retain(|_, m| stands(m));
        let body = &self.body;
        self.names.retain(|n| body.contains_key(&Slot::Ticket(*n)));
    }
}
