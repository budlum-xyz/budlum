//! Lanes, volume owners and meters on the chain.
//!
//! The rules of one owner are `crates/bud-core/src/lane.rs`. Here is what
//! the network keeps of all of them ([`LaneBook`]) and how a block carries
//! their messages ([`LaneSection`]).
//!
//! A block lists the messages that change what lasts in its body: acts,
//! claims, openings, renewals. The words, one an hour from every lane, stand
//! beside the witnesses and are pruned with them. What a word changes, the
//! newest key of its owner, is therefore under a root of its own: the state
//! root of a block follows from its body alone, and a block without its
//! words is replayed to the same state.
//!
//! The words' own effect is not lost. The newest block whose words a node
//! gave up carries the owners as that block left them, and its header names
//! their root.

pub mod book;
pub mod hour;
pub mod pool;
pub mod rpc;

pub use book::{LaneBook, Seat};
pub use bud_core::lane::*;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The bytes of words one block carries.
pub const WORD_BUDGET_BYTES: usize = 1_000_000;
/// The bytes of lane messages a producer keeps free in the body when they
/// wait: half of it.
pub const BODY_SHARE_BYTES: usize = 500_000;

/// What a header says of its block's lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneRoots {
    /// Every message of the block, the body's first and then the words.
    pub lane_root: Hash,
    /// The messages of the body alone: checked when the words are gone.
    pub body_root: Hash,
    /// The closed hours of the network.
    pub hours_root: Hash,
    /// The owners after the block, and the running hour.
    pub state_root: Hash,
}

impl LaneRoots {
    /// The bytes that enter the block hash and the proposal commitment.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        [
            self.lane_root,
            self.body_root,
            self.hours_root,
            self.state_root,
        ]
        .concat()
    }

    /// The roots these bytes are.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let [lane_root, body_root, hours_root, state_root] =
            <[Hash; 4]>::try_from(bytes.as_chunks::<32>().0).ok()?;
        (bytes.len() == 128).then_some(Self {
            lane_root,
            body_root,
            hours_root,
            state_root,
        })
    }
}

/// Where a block stands.
#[derive(Debug, Clone, Copy)]
pub struct Place {
    /// The network.
    pub chain_id: u64,
    /// The block's height.
    pub height: u64,
    /// The hash of its parent.
    pub parent: Hash,
    /// The last final height its parent's state knows.
    pub final_height: u64,
}

impl Place {
    /// The hour of the block.
    #[must_use]
    pub fn hour(&self) -> u32 {
        hour::hour_of(
            self.height,
            crate::core::chain_config::slot_ms_for_chain_id(self.chain_id),
        )
    }
}

/// Why a block's messages were refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LaneError {
    /// The lists are not in their one order or size.
    #[error("lane section: {0}")]
    Section(&'static str),
    /// The owner's own rule.
    #[error("lane message: {0}")]
    Refused(#[from] Refusal),
    /// No such owner.
    #[error("no such owner")]
    Unknown,
    /// What the storage registry says.
    #[error("lane message: {0}")]
    Registry(String),
    /// A ticket the board did not sign.
    #[error("a ticket of the block is not one")]
    Ticket,
    /// No room in this node's pool.
    #[error("the lane pool is full")]
    Full,
    /// This node lacks the owners' newest keys.
    #[error("the owners' newest keys are missing")]
    Stale,
}

/// The messages of one block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneSection {
    /// Acts, claims, openings, renewals: in this order.
    pub body: Vec<Message>,
    /// The words; `None` once they are pruned. A block that had none keeps
    /// its empty list.
    pub words: Option<Vec<Message>>,
    /// The owners after the block, on the newest pruned one.
    pub owners: Option<LaneBook>,
}

/// Where a message stands in the body; `None` for a word.
const fn rank(message: &Message) -> Option<u8> {
    match message {
        Message::Act { .. } => Some(0),
        Message::Claim { .. } => Some(1),
        Message::Open { .. } => Some(2),
        Message::Renew { .. } => Some(3),
        Message::Word { .. } => None,
    }
}

/// The bytes of messages, each behind a byte that says how long it is.
#[must_use]
pub fn bytes_of(messages: &[Message]) -> usize {
    messages.iter().map(|m| 1 + m.encode().len()).sum()
}

impl LaneSection {
    /// A section of these messages, put in order.
    #[must_use]
    pub fn new(mut body: Vec<Message>, words: Vec<Message>) -> Self {
        body.sort_by_key(rank);
        Self {
            body,
            words: Some(words),
            owners: None,
        }
    }

    /// Whether its words are gone.
    #[must_use]
    pub const fn is_pruned(&self) -> bool {
        self.words.is_none()
    }

    /// Whether a node gave up a part of it, or put its owners beside it: no
    /// block that is built or relayed is so.
    #[must_use]
    pub const fn is_cut(&self) -> bool {
        self.words.is_none() || self.owners.is_some()
    }

    /// The bytes its body takes of the block's body budget.
    #[must_use]
    pub fn body_bytes(&self) -> usize {
        bytes_of(&self.body)
    }

    /// The bytes its words take on the wire.
    #[must_use]
    pub fn word_wire_bytes(&self) -> usize {
        self.words.as_ref().map_or(0, |w| 4 + bytes_of(w))
    }

    /// The section on the wire: the body, then the words, each message
    /// behind the byte of its length. The owners never travel with a block.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = write_list(&self.body);
        if let Some(words) = &self.words {
            out.extend(write_list(words));
        }
        out
    }

    /// The section these bytes are; it has one encoding.
    ///
    /// # Errors
    ///
    /// [`LaneError`] for anything else, and for more than a block carries.
    pub fn from_wire(mut bytes: &[u8]) -> Result<Self, LaneError> {
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(LaneError::Section("larger than a block carries"));
        }
        let body = read_list(&mut bytes)?;
        // A pruned section ends after its body.
        let words = if bytes.is_empty() {
            None
        } else {
            Some(read_list(&mut bytes)?)
        };
        if !bytes.is_empty() {
            return Err(Refusal::Shape.into());
        }
        Ok(Self {
            body,
            words,
            owners: None,
        })
    }

    /// Whether the block had no words at all.
    #[must_use]
    pub fn words_are_empty(&self) -> bool {
        self.words.as_ref().is_some_and(Vec::is_empty)
    }

    /// The root of the body's messages.
    #[must_use]
    pub fn body_root(&self) -> Hash {
        leaves(&self.body).root(&MESSAGES)
    }

    /// The root of every message; `None` once the words are gone.
    #[must_use]
    pub fn lane_root(&self) -> Option<Hash> {
        let mut tree = leaves(&self.body);
        for word in self.words.as_ref()? {
            tree.push(word.leaf());
        }
        Some(tree.root(&MESSAGES))
    }

    /// Whether the lists are what `roots` says. A pruned one answers for its
    /// body.
    #[must_use]
    pub fn matches(&self, roots: &LaneRoots) -> bool {
        self.body_root() == roots.body_root
            && self.lane_root().is_none_or(|root| root == roots.lane_root)
    }

    /// The order and the size every block keeps, whatever the messages say.
    ///
    /// # Errors
    ///
    /// [`LaneError::Section`].
    pub fn check_shape(&self) -> Result<(), LaneError> {
        let ranks: Option<Vec<u8>> = self.body.iter().map(rank).collect();
        if !ranks
            .ok_or(LaneError::Section("a word in the body"))?
            .is_sorted()
        {
            return Err(LaneError::Section("the body is out of order"));
        }
        let Some(words) = &self.words else {
            return Ok(());
        };
        if self.owners.is_some() && !words.is_empty() {
            return Err(LaneError::Section("owners beside the words"));
        }
        let mut spoke = BTreeSet::new();
        for word in words {
            let Message::Word { owner, .. } = word else {
                return Err(LaneError::Section("no word in the words"));
            };
            if !spoke.insert(*owner) {
                return Err(LaneError::Section("an owner speaks twice in a block"));
            }
        }
        if words.len() * WORD_BYTES > WORD_BUDGET_BYTES {
            return Err(LaneError::Section("more words than a block carries"));
        }
        Ok(())
    }

    /// The section without its words, and the owners when it is the newest
    /// pruned one.
    #[must_use]
    pub fn pruned(&self, owners: Option<LaneBook>) -> Self {
        Self {
            body: self.body.clone(),
            words: self.words_are_empty().then(Vec::new),
            owners,
        }
    }

    /// The way from message `place`, counted through the body and then the
    /// words, to the block's root.
    #[must_use]
    pub fn proof(&self, place: u64) -> Option<(Message, Proof)> {
        let all: Vec<&Message> = self.body.iter().chain(self.words.as_ref()?).collect();
        let message = **all.get(usize::try_from(place).ok()?)?;
        let leaves: Vec<Hash> = all.iter().map(|m| m.leaf()).collect();
        Some((message, Proof::of(&leaves, place)?))
    }
}

/// The bytes the words of a full block take on the wire.
pub const WORD_WIRE_BYTES: usize = WORD_BUDGET_BYTES / WORD_BYTES * (WORD_BYTES + 1) + 4;
/// The most bytes a section takes on the wire.
pub const MAX_WIRE_BYTES: usize = crate::consensus::budget::BODY_BUDGET_BYTES + 4 + WORD_WIRE_BYTES;
/// The bytes of a word.
pub const WORD_BYTES: usize = 75;

/// The bytes of a list: its count, then every message behind its length.
#[must_use]
pub fn write_list(messages: &[Message]) -> Vec<u8> {
    let count = u32::try_from(messages.len()).unwrap_or(u32::MAX);
    let mut out = count.to_le_bytes().to_vec();
    for message in messages {
        let bytes = message.encode();
        out.push(u8::try_from(bytes.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(&bytes);
    }
    out
}

/// The list these bytes are, whole.
///
/// # Errors
///
/// [`LaneError`] for anything else, and for more than a relayed one holds.
pub fn whole_list(mut bytes: &[u8]) -> Result<Vec<Message>, LaneError> {
    let list = read_list(&mut bytes)?;
    if bytes.is_empty() && list.len() <= pool::BATCH {
        Ok(list)
    } else {
        Err(Refusal::Shape.into())
    }
}

fn read_list(bytes: &mut &[u8]) -> Result<Vec<Message>, LaneError> {
    let (count, rest) = bytes.split_first_chunk::<4>().ok_or(Refusal::Shape)?;
    *bytes = rest;
    let mut out = Vec::new();
    for _ in 0..u32::from_le_bytes(*count) {
        let (len, rest) = bytes.split_first().ok_or(Refusal::Shape)?;
        let (message, rest) = rest
            .split_at_checked(usize::from(*len))
            .ok_or(Refusal::Shape)?;
        out.push(Message::decode(message)?);
        *bytes = rest;
    }
    Ok(out)
}

fn leaves(messages: &[Message]) -> Tree {
    let mut tree = Tree::default();
    messages.iter().for_each(|m| tree.push(m.leaf()));
    tree
}
