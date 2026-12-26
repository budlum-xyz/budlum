//! Packets of other programs between the devices of a circle, sealed as the
//! packets of a call are.
//!
//! Each packet opens on its own. It carries the moment it left, so that a
//! recorded one cannot be played to a device that forgot its session.

use crate::talk::CallSecret;
use crate::wire::Unit;
use crate::CallError;
use bud_core::call::{join_video, split_video, CallStream};
use std::collections::BTreeMap;

pub(crate) const TUNNEL_STREAM: u8 = 3;
/// The longest packet: what IPv6 passes everywhere, and room for more.
pub const LONGEST: usize = 16 * 1_024;
/// A packet older or newer than this is not taken, milliseconds. The clocks
/// of two devices may differ by as much.
pub const FRESH_MS: u64 = 60_000;
/// Sessions of one sender a device remembers.
const SESSIONS: usize = 4;

/// One device's end of a tunnel or of a live stream.
pub struct End {
    secret: CallSecret,
    seat: u16,
    session: [u8; 8],
    out: CallStream,
    next: u32,
    from: BTreeMap<u16, Vec<([u8; 8], CallStream)>>,
}

impl End {
    /// An end at `seat`, the device's number in its circle.
    #[must_use]
    pub fn new(secret: CallSecret, seat: u16) -> Self {
        let session = rand::random();
        let out = secret.stream(seat, &session, TUNNEL_STREAM);
        Self {
            secret,
            seat,
            session,
            out,
            next: 0,
            from: BTreeMap::new(),
        }
    }

    /// The room both ends meet in.
    #[must_use]
    pub fn room(&self) -> [u8; 32] {
        self.secret.room()
    }

    /// Seals `packet` at `now`, in milliseconds.
    ///
    /// # Errors
    ///
    /// [`CallError::Shape`] for one that is too long, [`CallError::Spent`]
    /// when the numbers are used up.
    pub fn seal(&mut self, packet: &[u8], now: u64) -> Result<Unit, CallError> {
        if packet.len() > LONGEST {
            return Err(CallError::Shape);
        }
        let whole = [&now.to_le_bytes()[..], packet].concat();
        let mut packets = Vec::new();
        for part in split_video(&whole).ok_or(CallError::Shape)? {
            let number = self.next;
            self.next = number.checked_add(1).ok_or(CallError::Spent)?;
            packets.push(self.out.seal(number, &part)?);
        }
        Ok(Unit {
            seat: self.seat,
            session: self.session,
            packets,
        })
    }

    /// Opens what another device sealed: its seat and its packet.
    ///
    /// # Errors
    ///
    /// [`CallError`] for one that does not open, came before, or is stale.
    pub fn open(&mut self, unit: &Unit, now: u64) -> Result<(u16, Vec<u8>), CallError> {
        if unit.seat == self.seat {
            return Err(CallError::Shape);
        }
        let known = self.from.get_mut(&unit.seat).and_then(|all| {
            let at = all.iter().position(|(s, _)| *s == unit.session)?;
            all.get_mut(at)
        });
        let mut fresh = None;
        let stream = match known {
            Some((_, stream)) => stream,
            None => fresh.insert(self.secret.stream(unit.seat, &unit.session, TUNNEL_STREAM)),
        };
        let mut plain = Vec::with_capacity(unit.packets.len());
        for packet in &unit.packets {
            plain.push(stream.open(packet)?.1);
        }
        let whole = join_video(&plain)?;
        let (at, packet) = whole.split_first_chunk().ok_or(CallError::Shape)?;
        if u64::from_le_bytes(*at).abs_diff(now) > FRESH_MS {
            return Err(CallError::Shape);
        }
        let packet = packet.to_vec();
        // Only a session that opened takes a place.
        if let Some(stream) = fresh {
            let all = self.from.entry(unit.seat).or_default();
            if all.len() >= SESSIONS {
                all.remove(0);
            }
            all.push((unit.session, stream));
        }
        Ok((unit.seat, packet))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn end(seat: u16) -> End {
        End::new(CallSecret::new(&[1; 32], &[2; 16]), seat)
    }

    #[test]
    fn a_packet_passes_once_and_only_while_it_is_fresh() {
        let (mut a, mut b) = (end(1), end(2));
        let sent = a.seal(&[7; 1_500], 1_000_000).unwrap();
        let sent = Unit::decode(&sent.encode()).unwrap();
        assert_eq!(b.open(&sent, 1_000_500).unwrap(), (1, vec![7; 1_500]));
        assert!(b.open(&sent, 1_000_600).is_err());
        // A device that started again does not take the recording either.
        assert!(end(2).open(&sent, 1_000_000 + FRESH_MS + 1).is_err());
        assert!(End::new(CallSecret::new(&[9; 32], &[2; 16]), 2)
            .open(&sent, 1_000_500)
            .is_err());
        assert!(a.seal(&vec![0; LONGEST + 1], 0).is_err());
    }
}
