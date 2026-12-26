//! The hours of a device: what left it, listed under one root an hour.
//!
//! The leaves stay thirty days. A person who wants to keep the proof of one
//! piece takes its receipt out before that.

use crate::shared::Place;
use crate::Hash;
use bud_core::lane::{pad, under, Message, Piece, Proof, Receipt, Tree};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The hours a device keeps the leaves of.
///
/// Convenience: the hours a device keeps its lists; its tests read it.
pub(crate) const KEPT_HOURS: u32 = 30 * 24;
/// The most pieces of one hour. A call lists one a second.
const MAX_PIECES: usize = 1 << 20;

#[derive(Clone, Serialize, Deserialize)]
struct Leaf {
    kind: u8,
    stream: [u8; 16],
    bytes: u64,
    digest: Hash,
}

/// Who said the word over an hour, and what shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Said {
    /// The shared lane's name and the way to this device in it; `None` for
    /// the device's own lane.
    pub in_lane: Option<(Hash, Proof)>,
    /// The word.
    pub word: Message,
    /// Its mark.
    pub mark: Hash,
}

impl From<Place> for Said {
    fn from(place: Place) -> Self {
        Self {
            in_lane: Some((place.lane, place.way)),
            word: place.word,
            mark: place.mark,
        }
    }
}

/// The network's half of a receipt, as a node answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkWay {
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

#[derive(Clone, Serialize, Deserialize)]
struct Hour {
    secret: Hash,
    leaves: Vec<Leaf>,
    root: Option<Hash>,
    said: Option<Said>,
}

/// The hours of one device.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Hours {
    all: BTreeMap<u32, Hour>,
}

impl Hour {
    fn new() -> Self {
        Self {
            secret: rand::random(),
            leaves: Vec::new(),
            root: None,
            said: None,
        }
    }

    fn piece(&self, place: u64) -> Option<Piece> {
        let leaf = self.leaves.get(usize::try_from(place).ok()?)?;
        Some(Piece {
            kind: leaf.kind,
            stream: leaf.stream,
            place,
            bytes: leaf.bytes,
            digest: leaf.digest,
        })
    }

    fn hashes(&self) -> Vec<Hash> {
        let mut all: Vec<Hash> = (0..self.leaves.len() as u64)
            .filter_map(|place| self.piece(place))
            .map(|piece| piece.leaf())
            .collect();
        pad(&mut all, &self.secret);
        all
    }
}

impl Hours {
    /// Lists a piece that left in `hour`; its place there. `None` when the
    /// hour is closed or full: the piece then must not leave.
    pub fn list(
        &mut self,
        hour: u32,
        kind: u8,
        stream: [u8; 16],
        bytes: u64,
        digest: Hash,
    ) -> Option<u64> {
        let hour = self.all.entry(hour).or_insert_with(Hour::new);
        if hour.root.is_some() || hour.leaves.len() >= MAX_PIECES {
            return None;
        }
        hour.leaves.push(Leaf {
            kind,
            stream,
            bytes,
            digest,
        });
        Some(hour.leaves.len() as u64 - 1)
    }

    /// Closes `hour` and returns what the word is said over. An hour in which
    /// nothing left gives a random root: whoever takes it cannot tell.
    /// Asking again gives the same root.
    pub fn close(&mut self, hour: u32) -> Hash {
        let from = hour.saturating_sub(KEPT_HOURS);
        self.all.retain(|h, _| *h >= from);
        let hour = self.all.entry(hour).or_insert_with(Hour::new);
        if let Some(root) = hour.root {
            return root;
        }
        let root = if hour.leaves.is_empty() {
            rand::random()
        } else {
            Tree::of(&hour.hashes()).root(&under(&hour.secret))
        };
        hour.root = Some(root);
        root
    }

    /// The hours before `now` that still take pieces.
    #[must_use]
    pub fn open_before(&self, now: u32) -> Vec<u32> {
        let open = self.all.range(..now).filter(|(_, h)| h.root.is_none());
        open.map(|(at, _)| *at).collect()
    }

    /// The closed hours nobody has said a word over yet.
    pub fn unsaid(&self) -> impl Iterator<Item = (u32, Hash)> + '_ {
        self.all
            .iter()
            .filter(|(_, h)| h.said.is_none())
            .filter_map(|(at, h)| Some((*at, h.root?)))
    }

    /// Keeps who said the word over `hour`.
    pub fn said(&mut self, hour: u32, said: Said) {
        if let Some(hour) = self.all.get_mut(&hour) {
            hour.said = Some(said);
        }
    }

    /// The word over `hour`, once it is said.
    #[must_use]
    pub fn word(&self, hour: u32) -> Option<&Said> {
        self.all.get(&hour)?.said.as_ref()
    }

    /// Whether `hour` still takes pieces.
    #[must_use]
    pub fn is_open(&self, hour: u32) -> bool {
        self.all.get(&hour).is_none_or(|h| h.root.is_none())
    }

    /// The pieces of `hour`.
    #[must_use]
    pub fn pieces(&self, hour: u32) -> Vec<Piece> {
        self.all.get(&hour).map_or_else(Vec::new, |h| {
            (0..h.leaves.len() as u64)
                .filter_map(|p| h.piece(p))
                .collect()
        })
    }

    /// The bytes that left since `hour`.
    #[must_use]
    pub fn bytes_since(&self, hour: u32) -> u64 {
        let leaves = self.all.range(hour..).flat_map(|(_, h)| &h.leaves);
        leaves.map(|l| l.bytes).sum()
    }

    /// Where the piece of these bytes is listed.
    #[must_use]
    pub fn find(&self, digest: &Hash) -> Option<(u32, u64)> {
        self.all.iter().rev().find_map(|(hour, h)| {
            let at = h.leaves.iter().position(|l| l.digest == *digest)?;
            Some((*hour, at as u64))
        })
    }

    /// The receipt of piece `place` of `hour`, once its word is said and the
    /// network's hour is closed. It names no secret of the device.
    #[must_use]
    pub fn receipt(&self, hour: u32, place: u64, way: NetworkWay) -> Option<Receipt> {
        let hour = self.all.get(&hour)?;
        let said = hour.said.as_ref()?;
        Some(Receipt {
            piece: hour.piece(place)?,
            under: under(&hour.secret),
            in_device: Proof::of(&hour.hashes(), place)?,
            in_lane: said.in_lane.clone(),
            word: said.word,
            mark: said.mark,
            in_block: way.in_block,
            height: way.height,
            block: way.block,
            in_hour: way.in_hour,
            in_network: way.in_network,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_hour_looks_like_a_busy_one() {
        let mut hours = Hours::default();
        for i in 0..5u8 {
            hours.list(7, 2, [1; 16], 10, [i; 32]).unwrap();
        }
        let (busy, silent) = (hours.close(7), hours.close(8));
        assert_ne!(busy, silent);
        assert_ne!(silent, [0; 32]);
        // Both go the same way, and neither changes once it is given.
        assert_eq!(hours.close(7), busy);
        assert_eq!(hours.close(8), silent);
        assert_eq!(hours.unsaid().count(), 2);
        assert!(hours.list(7, 2, [1; 16], 10, [9; 32]).is_none());
        // Two devices with one content have two roots.
        let mut other = Hours::default();
        for i in 0..5u8 {
            other.list(7, 2, [1; 16], 10, [i; 32]).unwrap();
        }
        assert_ne!(other.close(7), busy);
    }

    #[test]
    fn leaves_are_kept_thirty_days() {
        let mut hours = Hours::default();
        hours.list(1, 3, [0; 16], 1, [1; 32]).unwrap();
        hours.close(1);
        hours.close(1 + KEPT_HOURS);
        assert!(hours.find(&[1; 32]).is_some());
        hours.close(2 + KEPT_HOURS);
        assert!(hours.find(&[1; 32]).is_none());
    }
}
