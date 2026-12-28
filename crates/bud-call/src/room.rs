//! A relay's rooms: it passes sealed units to the others of a room.
//!
//! Up to four devices send to each other themselves. In a larger call, or
//! where two cannot meet, each sends once and the relay makes the copies.
//! Every copy is counted on the meter of the one who sent it.

use crate::CallError;
use std::collections::BTreeMap;

/// Members one room holds.
const MAX_SEATS: usize = 64;
/// Rooms one relay holds.
const MAX_ROOMS: usize = 4_096;
/// How long a seat stands without a word, milliseconds.
const SEAT_MS: u64 = 15_000;
/// Members that still send to each other themselves.
///
/// WIRING: an app asks for a relay when a call grows past it.
pub const MESH: usize = 4;

struct Seat {
    meter: u64,
    at: u64,
}

/// The rooms of a relay; `P` names a connected peer.
pub struct Rooms<P> {
    rooms: BTreeMap<[u8; 32], BTreeMap<P, Seat>>,
}

impl<P: Ord + Clone> Default for Rooms<P> {
    fn default() -> Self {
        Self {
            rooms: BTreeMap::new(),
        }
    }
}

/// Where a unit goes and who pays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copies<P> {
    /// The meter of the sender.
    pub meter: u64,
    /// The peers that get a copy.
    pub to: Vec<P>,
}

impl<P: Ord + Clone> Rooms<P> {
    /// Seats `peer` in `room`, or keeps its seat.
    ///
    /// # Errors
    ///
    /// [`CallError::Full`].
    pub fn join(&mut self, room: [u8; 32], peer: P, meter: u64, now: u64) -> Result<(), CallError> {
        self.sweep(now);
        if !self.rooms.contains_key(&room) && self.rooms.len() >= MAX_ROOMS {
            return Err(CallError::Full);
        }
        let seats = self.rooms.entry(room).or_default();
        if !seats.contains_key(&peer) && seats.len() >= MAX_SEATS {
            return Err(CallError::Full);
        }
        seats.insert(peer, Seat { meter, at: now });
        Ok(())
    }

    /// `peer` leaves `room`.
    pub fn leave(&mut self, room: &[u8; 32], peer: &P) {
        if let Some(seats) = self.rooms.get_mut(room) {
            seats.remove(peer);
            if seats.is_empty() {
                self.rooms.remove(room);
            }
        }
    }

    /// Whom a unit from `peer` goes to.
    ///
    /// # Errors
    ///
    /// [`CallError::NoSeat`] for one that does not sit in the room.
    pub fn pass(&mut self, room: &[u8; 32], peer: &P, now: u64) -> Result<Copies<P>, CallError> {
        let seats = self.rooms.get_mut(room).ok_or(CallError::NoSeat)?;
        let seat = seats.get_mut(peer).ok_or(CallError::NoSeat)?;
        seat.at = now;
        let meter = seat.meter;
        let to = seats
            .iter()
            .filter(|(p, s)| *p != peer && now.saturating_sub(s.at) < SEAT_MS)
            .map(|(p, _)| p.clone())
            .collect();
        Ok(Copies { meter, to })
    }

    fn sweep(&mut self, now: u64) {
        self.rooms.retain(|_, seats| {
            seats.retain(|_, seat| now.saturating_sub(seat.at) < SEAT_MS);
            !seats.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listen::Listener;
    use crate::talk::{CallSecret, Talker};
    use crate::wire::{Line, Unit};
    use bud_core::call::VOICE;

    /// Past the size a call sends itself, a relay still reaches everybody.
    #[test]
    fn a_relay_serves_a_call_larger_than_a_mesh() {
        let mut relay: Rooms<usize> = Rooms::default();
        for peer in 0..=MESH {
            relay.join([7; 32], peer, 40, 0).unwrap();
        }
        assert_eq!(relay.pass(&[7; 32], &0, 10).unwrap().to.len(), MESH);
    }

    #[test]
    fn a_relay_forwards_and_cannot_open() {
        let secret = || CallSecret::new(&[1; 32], &[2; 16]);
        let room = secret().room();
        let mut relay: Rooms<u8> = Rooms::default();
        for peer in 0..3 {
            relay.join(room, peer, 40 + u64::from(peer), 0).unwrap();
        }
        let sound = [0x5a; VOICE];
        let unit = Talker::new(&secret(), 0).voice(&sound).unwrap().encode();
        let line = Line::Pass {
            room,
            unit: unit.clone(),
        };
        let Line::Pass { room: seen, unit } = Line::decode(&line.encode()).unwrap() else {
            panic!("a unit")
        };
        let copies = relay.pass(&seen, &0, 10).unwrap();
        assert_eq!((copies.meter, &copies.to[..]), (40, &[1, 2][..]));
        // All it holds is the room's name and this.
        assert!(!unit.windows(16).any(|w| w == &sound[..16]));
        let guess = CallSecret::new(&seen, &[2; 16]);
        let read = Unit::decode(&unit).unwrap();
        assert!(Listener::new(guess, vec![0]).take(&read, 1).is_err());
        assert!(Listener::new(secret(), vec![0]).take(&read, 1).is_ok());
        // A stranger who finds the relay sits in no room of it.
        assert_eq!(relay.pass(&room, &9, 10), Err(CallError::NoSeat));
        // One that went silent gets nothing more.
        relay.join(room, 0, 40, SEAT_MS + 5).unwrap();
        assert!(relay.pass(&room, &0, SEAT_MS + 5).unwrap().to.is_empty());
    }
}
