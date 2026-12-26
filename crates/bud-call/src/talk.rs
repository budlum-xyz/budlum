//! The secret of a call and what one device sends with it.

use crate::wire::Unit;
use crate::CallError;
use bud_core::call::{split_video, CallStream, VOICE};
use bud_core::hash::hash_fields_bytes as h;
use zeroize::Zeroizing;

pub(crate) const VOICE_STREAM: u8 = 0;
pub(crate) const VIDEO_STREAM: u8 = 1;
pub(crate) const CONTROL_STREAM: u8 = 2;

/// The secret of one call in one epoch of its circle. When somebody joins or
/// leaves, the circle's next epoch gives the next one; it is wiped when the
/// call ends.
pub struct CallSecret(Zeroizing<[u8; 32]>);

impl CallSecret {
    /// The secret of call `id` under the circle's call key of this epoch
    /// (the exporter `budlum/circle/call/v1`).
    #[must_use]
    pub fn new(circle_call_key: &[u8; 32], id: &[u8; 16]) -> Self {
        Self(Zeroizing::new(h(&[
            b"BDLM_CALL_SECRET_V1",
            circle_call_key,
            id,
        ])))
    }

    /// The name of the room at a relay. It changes with the epoch: who left
    /// does not know where the others are.
    #[must_use]
    pub fn room(&self) -> [u8; 32] {
        h(&[b"BDLM_CALL_ROOM_V1", &*self.0])
    }

    pub(crate) fn stream(&self, seat: u16, session: &[u8; 8], stream: u8) -> CallStream {
        let sender = h(&[b"BDLM_CALL_SENDER_V1", &seat.to_le_bytes(), session]);
        CallStream::new(&self.0, &sender, stream)
    }
}

/// A picture as the encoder gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Its place among the pictures sent.
    pub index: u32,
    /// Whether it stands alone.
    pub key: bool,
    /// Milliseconds since the sender started.
    pub at_ms: u32,
    /// The encoder's bytes, untouched.
    pub bytes: Vec<u8>,
}

impl Picture {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = vec![u8::from(self.key)];
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&self.at_ms.to_le_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CallError> {
        let (head, media) = bytes.split_first_chunk::<9>().ok_or(CallError::Shape)?;
        let [key @ (0 | 1), i0, i1, i2, i3, t0, t1, t2, t3] = *head else {
            return Err(CallError::Shape);
        };
        Ok(Self {
            index: u32::from_le_bytes([i0, i1, i2, i3]),
            key: key == 1,
            at_ms: u32::from_le_bytes([t0, t1, t2, t3]),
            bytes: media.to_vec(),
        })
    }
}

/// What a receiver tells the sender four times a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Report {
    /// Of the last pictures, how many of a thousand did not come.
    pub lost_per_mille: u16,
    /// How much longer than the fastest packet the slow ones took,
    /// milliseconds.
    pub late_ms: u16,
    /// Bytes a second that came.
    pub bytes_a_second: u32,
    /// The receiver waits for a key picture.
    pub wants_key: bool,
}

impl Report {
    pub(crate) fn encode(&self) -> [u8; 9] {
        let [l0, l1] = self.lost_per_mille.to_le_bytes();
        let [d0, d1] = self.late_ms.to_le_bytes();
        let [b0, b1, b2, b3] = self.bytes_a_second.to_le_bytes();
        [l0, l1, d0, d1, b0, b1, b2, b3, u8::from(self.wants_key)]
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CallError> {
        let [l0, l1, d0, d1, b0, b1, b2, b3, key @ (0 | 1)] = *bytes else {
            return Err(CallError::Shape);
        };
        Ok(Self {
            lost_per_mille: u16::from_le_bytes([l0, l1]).min(1_000),
            late_ms: u16::from_le_bytes([d0, d1]),
            bytes_a_second: u32::from_le_bytes([b0, b1, b2, b3]),
            wants_key: key == 1,
        })
    }
}

/// The sending half of a call.
pub struct Talker {
    seat: u16,
    session: [u8; 8],
    voice: CallStream,
    video: CallStream,
    control: CallStream,
    next: [u32; 3],
    pictures: u32,
}

impl Talker {
    /// Starts to send from `seat`, the member's place in the circle.
    #[must_use]
    pub fn new(secret: &CallSecret, seat: u16) -> Self {
        let session: [u8; 8] = rand::random();
        Self {
            seat,
            session,
            voice: secret.stream(seat, &session, VOICE_STREAM),
            video: secret.stream(seat, &session, VIDEO_STREAM),
            control: secret.stream(seat, &session, CONTROL_STREAM),
            next: [0; 3],
            pictures: 0,
        }
    }

    fn number(&mut self, stream: u8) -> Result<u32, CallError> {
        let next = self
            .next
            .get_mut(usize::from(stream))
            .ok_or(CallError::Shape)?;
        let number = *next;
        *next = number.checked_add(1).ok_or(CallError::Spent)?;
        Ok(number)
    }

    const fn unit(&self, packets: Vec<Vec<u8>>) -> Unit {
        Unit {
            seat: self.seat,
            session: self.session,
            packets,
        }
    }

    /// Seals 60 ms of voice.
    ///
    /// # Errors
    ///
    /// [`CallError::Spent`] and a cipher's refusal.
    pub fn voice(&mut self, packet: &[u8; VOICE]) -> Result<Unit, CallError> {
        let number = self.number(VOICE_STREAM)?;
        let sealed = self.voice.seal(number, packet)?;
        Ok(self.unit(vec![sealed]))
    }

    /// Seals a picture as the encoder gave it. Its index counts the pictures
    /// that were sent, not those the line dropped before.
    ///
    /// # Errors
    ///
    /// [`CallError::Spent`], [`CallError::Shape`] for a picture that is too
    /// large, and a cipher's refusal.
    pub fn picture(&mut self, key: bool, at_ms: u32, bytes: &[u8]) -> Result<Unit, CallError> {
        let picture = Picture {
            index: self.pictures,
            key,
            at_ms,
            bytes: bytes.to_vec(),
        };
        if bytes.len() > crate::wire::MAX_UNIT / 2 {
            return Err(CallError::Shape);
        }
        self.pictures = self.pictures.checked_add(1).ok_or(CallError::Spent)?;
        let plain = split_video(&picture.encode()).ok_or(CallError::Shape)?;
        let mut packets = Vec::with_capacity(plain.len());
        for part in &plain {
            let number = self.number(VIDEO_STREAM)?;
            packets.push(self.video.seal(number, part)?);
        }
        Ok(self.unit(packets))
    }

    /// Seals a report on what came from `about`.
    ///
    /// # Errors
    ///
    /// [`CallError::Spent`] and a cipher's refusal.
    pub fn report(&mut self, about: u16, report: &Report) -> Result<Unit, CallError> {
        let number = self.number(CONTROL_STREAM)?;
        let plain = [&about.to_le_bytes()[..], &report.encode()].concat();
        let sealed = self.control.seal(number, &plain)?;
        Ok(self.unit(vec![sealed]))
    }
}
