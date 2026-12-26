//! What a call puts on a stream.
//!
//! Every voice packet and every picture has a stream of its own, so a
//! picture that is lost keeps nothing waiting. The head names the seat of
//! the sender and a random session; the rest is sealed.

use crate::CallError;
use bud_core::call::{OVERHEAD, VIDEO, VIDEO_STEP, VOICE};

/// The most bytes of one unit: a key picture of a large camera.
pub const MAX_UNIT: usize = 2 << 20;
/// The head of a unit.
pub const HEAD: usize = 10;
/// A sealed voice packet.
pub const SEALED_VOICE: usize = VOICE + OVERHEAD;
const SEALED_VIDEO: usize = VIDEO + OVERHEAD;

/// One voice packet, one picture, one report or one packet of a tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// The sender's seat in its circle.
    pub seat: u16,
    /// Drawn when the sender started: with a new one it never seals two
    /// packets under one key and number.
    pub session: [u8; 8],
    /// The sealed packets.
    pub packets: Vec<Vec<u8>>,
}

impl Unit {
    /// Its bytes on the stream.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.seat.to_le_bytes().to_vec();
        out.extend_from_slice(&self.session);
        for packet in &self.packets {
            out.extend_from_slice(packet);
        }
        out
    }

    /// Reads a unit. The lengths of its packets follow from their kind.
    ///
    /// # Errors
    ///
    /// [`CallError::Shape`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CallError> {
        if bytes.len() > MAX_UNIT {
            return Err(CallError::Shape);
        }
        let (seat, rest) = bytes.split_first_chunk::<2>().ok_or(CallError::Shape)?;
        let (session, sealed) = rest.split_first_chunk::<8>().ok_or(CallError::Shape)?;
        let packets = match sealed.first() {
            Some(0) if sealed.len() == SEALED_VOICE => vec![sealed.to_vec()],
            Some(1 | 3) => sealed.chunks(SEALED_VIDEO).map(<[u8]>::to_vec).collect(),
            Some(2) if sealed.len() > OVERHEAD && sealed.len() <= SEALED_VIDEO => {
                vec![sealed.to_vec()]
            }
            _ => return Err(CallError::Shape),
        };
        let kind = sealed.first().copied();
        if matches!(kind, Some(1 | 3))
            && packets.iter().any(|p| {
                p.first().copied() != kind
                    || p.len() <= OVERHEAD
                    || (p.len() - OVERHEAD) % VIDEO_STEP != 0
            })
        {
            return Err(CallError::Shape);
        }
        Ok(Self {
            seat: u16::from_le_bytes(*seat),
            session: *session,
            packets,
        })
    }

    /// Whether it carries voice.
    #[must_use]
    pub fn is_voice(&self) -> bool {
        self.packets.first().and_then(|p| p.first()) == Some(&0)
    }
}

/// What a device says to a relay, and the relay to the other devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// Sit down in a room; the meter pays for what the device sends. Said
    /// again every few seconds to keep the seat.
    Join {
        /// The room's name, which only the circle can make.
        room: [u8; 32],
        /// The meter's number on the chain.
        meter: u64,
    },
    /// Leave it.
    Leave {
        /// The room.
        room: [u8; 32],
    },
    /// Pass a unit on to the others of the room.
    Pass {
        /// The room.
        room: [u8; 32],
        /// The unit's bytes, unread.
        unit: Vec<u8>,
    },
}

/// The longest message to a relay.
pub const MAX_LINE: usize = MAX_UNIT + 33;

impl Line {
    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Join { room, meter } => [&[1][..], room, &meter.to_le_bytes()].concat(),
            Self::Leave { room } => [&[2][..], room].concat(),
            Self::Pass { room, unit } => [&[3][..], room, unit].concat(),
        }
    }

    /// Reads one.
    ///
    /// # Errors
    ///
    /// [`CallError::Shape`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CallError> {
        let (tag, rest) = bytes.split_first().ok_or(CallError::Shape)?;
        let (room, rest) = rest.split_first_chunk::<32>().ok_or(CallError::Shape)?;
        let room = *room;
        match (tag, rest) {
            (1, meter) => Ok(Self::Join {
                room,
                meter: u64::from_le_bytes(meter.try_into().map_err(|_| CallError::Shape)?),
            }),
            (2, []) => Ok(Self::Leave { room }),
            (3, unit) if unit.len() > HEAD && unit.len() <= MAX_UNIT => Ok(Self::Pass {
                room,
                unit: unit.to_vec(),
            }),
            _ => Err(CallError::Shape),
        }
    }
}
