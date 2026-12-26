//! A voice message: the packets of a call, one after the other.
//!
//! The packets are the first digital form of the voice. Nothing encodes them
//! again: what was sent, what is kept and what is heard are the same bytes.
//! Music does not come this way; it is recorded as plain sound and goes
//! through the machine, which gives every sample back.

use crate::listen::VOICE_MS;
use crate::CallError;
use bud_core::call::VOICE;

/// The head: version, kilohertz, milliseconds and bytes of a packet, each a
/// little-endian `u16`.
pub const HEAD: usize = 8;
const VERSION: u16 = 1;
const KHZ: u16 = 48;
/// The longest message: two hours.
pub const MAX_PACKETS: usize = 120_000;
/// Samples the decoder drops at the start: what libopus and the browsers
/// look ahead at 48 kHz.
const PRE_SKIP: u16 = 312;

/// A voice message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VoiceMessage {
    /// 60 ms of Opus each, at a constant 32 kb/s.
    pub packets: Vec<[u8; VOICE]>,
}

impl VoiceMessage {
    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEAD + self.packets.len() * VOICE);
        for field in [VERSION, KHZ, VOICE_MS as u16, VOICE as u16] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        for packet in &self.packets {
            out.extend_from_slice(packet);
        }
        out
    }

    /// Reads one.
    ///
    /// # Errors
    ///
    /// [`CallError::Shape`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CallError> {
        let (head, rest) = bytes.split_first_chunk::<HEAD>().ok_or(CallError::Shape)?;
        let known = Self::default().encode();
        let (packets, left) = rest.as_chunks::<VOICE>();
        if known != head || !left.is_empty() || packets.is_empty() || packets.len() > MAX_PACKETS {
            return Err(CallError::Shape);
        }
        Ok(Self {
            packets: packets.to_vec(),
        })
    }

    /// Its length in milliseconds.
    #[must_use]
    pub fn millis(&self) -> u64 {
        self.packets.len() as u64 * VOICE_MS
    }

    /// The same packets in an Ogg Opus file, for any player. `serial` names
    /// the stream in the file.
    #[must_use]
    pub fn to_ogg(&self, serial: u32) -> Vec<u8> {
        let mut head = b"OpusHead\x01\x01".to_vec();
        head.extend_from_slice(&PRE_SKIP.to_le_bytes());
        head.extend_from_slice(&(u32::from(KHZ) * 1_000).to_le_bytes());
        head.extend_from_slice(&[0, 0, 0]);
        let mut tags = b"OpusTags".to_vec();
        tags.extend_from_slice(&6u32.to_le_bytes());
        tags.extend_from_slice(b"Budlum");
        tags.extend_from_slice(&0u32.to_le_bytes());

        let mut out = page(2, 0, serial, 0, &[&head]);
        out.extend_from_slice(&page(0, 0, serial, 1, &[&tags]));
        // A second of packets a page; each packet is one segment.
        const A_PAGE: usize = 16;
        let samples = u64::from(KHZ) * VOICE_MS;
        let pages = self.packets.len().div_ceil(A_PAGE);
        let mut done = 0u64;
        for (n, packets) in self.packets.chunks(A_PAGE).enumerate() {
            done += packets.len() as u64;
            let last = if n + 1 == pages { 4 } else { 0 };
            let parts: Vec<&[u8]> = packets.iter().map(<[u8; VOICE]>::as_slice).collect();
            let number = u32::try_from(n).unwrap_or(u32::MAX).saturating_add(2);
            out.extend_from_slice(&page(last, done * samples, serial, number, &parts));
        }
        out
    }
}

/// One Ogg page of packets shorter than 255 bytes.
fn page(flags: u8, granule: u64, serial: u32, number: u32, packets: &[&[u8]]) -> Vec<u8> {
    let mut out = b"OggS\x00".to_vec();
    out.push(flags);
    out.extend_from_slice(&granule.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&number.to_le_bytes());
    let sum_at = out.len();
    out.extend_from_slice(&[0; 4]);
    out.push(u8::try_from(packets.len()).unwrap_or(u8::MAX));
    out.extend(
        packets
            .iter()
            .map(|p| u8::try_from(p.len()).unwrap_or(u8::MAX)),
    );
    for packet in packets {
        out.extend_from_slice(packet);
    }
    let sum = checksum(&out).to_le_bytes();
    if let Some(at) = out.get_mut(sum_at..sum_at + 4) {
        at.copy_from_slice(&sum);
    }
    out
}

/// The CRC of an Ogg page.
fn checksum(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |sum, byte| {
        (0..8).fold(sum ^ (u32::from(*byte) << 24), |s, _| {
            if s >> 31 == 1 {
                (s << 1) ^ 0x04c1_1db7
            } else {
                s << 1
            }
        })
    })
}

/// How a recording is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// A person who speaks: the packets of a call.
    Packets,
    /// Music, a room, a street: every sample as it was, in a WAV file that
    /// the machine shortens.
    Samples,
}

/// 16-bit samples as a WAV file, the form a music recording is kept in.
#[must_use]
pub fn wav(samples: &[i16], channels: u16, rate: u32) -> Vec<u8> {
    let data = u32::try_from(samples.len() * 2).unwrap_or(u32::MAX);
    let block = channels.saturating_mul(2);
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&data.saturating_add(36).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&rate.saturating_mul(u32::from(block)).to_le_bytes());
    out.extend_from_slice(&block.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data.to_le_bytes());
    out.extend(samples.iter().flat_map(|s| s.to_le_bytes()));
    out
}

#[cfg(feature = "opus")]
pub use encoder::Encoder;

#[cfg(feature = "opus")]
#[allow(unsafe_code)]
mod encoder {
    use super::{CallError, VOICE};
    use core::ptr::NonNull;

    /// Samples of one packet: 60 ms of one channel at 48 kHz.
    pub const SAMPLES: usize = 2_880;

    /// Opus at a constant 32 kb/s, one channel. Its own networks that make
    /// sound up are not in the build.
    pub struct Encoder(NonNull<opusic_sys::OpusEncoder>);

    // SAFETY: the state is a plain block of memory that only its owner uses.
    unsafe impl Send for Encoder {}

    impl Drop for Encoder {
        fn drop(&mut self) {
            // SAFETY: created by `opus_encoder_create` and freed once.
            unsafe { opusic_sys::opus_encoder_destroy(self.0.as_ptr()) }
        }
    }

    impl Encoder {
        /// An encoder that has heard nothing.
        ///
        /// # Errors
        ///
        /// [`CallError::Encoder`] with the library's number.
        pub fn new() -> Result<Self, CallError> {
            let mut error = 0;
            // SAFETY: plain numbers, and a pointer to a local for the error.
            let state = unsafe {
                opusic_sys::opus_encoder_create(
                    48_000,
                    1,
                    opusic_sys::OPUS_APPLICATION_VOIP,
                    &raw mut error,
                )
            };
            let state = NonNull::new(state)
                .filter(|_| error == 0)
                .ok_or(CallError::Encoder(error))?;
            let mut encoder = Self(state);
            for (request, value) in [
                (opusic_sys::OPUS_SET_BITRATE_REQUEST, 32_000),
                (opusic_sys::OPUS_SET_VBR_REQUEST, 0),
                (opusic_sys::OPUS_SET_COMPLEXITY_REQUEST, 9),
                (
                    opusic_sys::OPUS_SET_SIGNAL_REQUEST,
                    opusic_sys::OPUS_SIGNAL_VOICE,
                ),
            ] {
                encoder.set(request, value)?;
            }
            Ok(encoder)
        }

        fn set(&mut self, request: i32, value: i32) -> Result<(), CallError> {
            // SAFETY: each request takes one `i32`.
            let answer = unsafe { opusic_sys::opus_encoder_ctl(self.0.as_ptr(), request, value) };
            if answer == 0 {
                Ok(())
            } else {
                Err(CallError::Encoder(answer))
            }
        }

        /// The packet of 60 ms.
        ///
        /// # Errors
        ///
        /// [`CallError::Encoder`], also for a packet of another length.
        pub fn packet(&mut self, samples: &[i16; SAMPLES]) -> Result<[u8; VOICE], CallError> {
            let mut out = [0; VOICE];
            // SAFETY: both buffers have the lengths that are given.
            let len = unsafe {
                opusic_sys::opus_encode(
                    self.0.as_ptr(),
                    samples.as_ptr(),
                    SAMPLES as i32,
                    out.as_mut_ptr(),
                    VOICE as i32,
                )
            };
            if len == VOICE as i32 {
                Ok(out)
            } else {
                Err(CallError::Encoder(len))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn message(packets: usize) -> VoiceMessage {
        VoiceMessage {
            packets: (0..packets).map(|i| [i as u8; VOICE]).collect(),
        }
    }

    #[test]
    fn a_thirty_second_voice_message_is_one_hundred_twenty_thousand_bytes() {
        let message = message(500);
        assert_eq!(message.millis(), 30_000);
        let bytes = message.encode();
        assert_eq!(bytes.len(), 120_000 + HEAD);
        assert_eq!(VoiceMessage::decode(&bytes), Ok(message));
        assert!(VoiceMessage::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(VoiceMessage::decode(&bytes[..HEAD]).is_err());
        let mut other = bytes;
        other[2] = 16;
        assert!(VoiceMessage::decode(&other).is_err());
    }

    #[test]
    fn a_voice_message_exports_as_ogg_opus() {
        let message = message(40);
        let ogg = message.to_ogg(7);
        let (mut at, mut pages, mut sound) = (0, Vec::new(), Vec::new());
        while at < ogg.len() {
            assert_eq!(&ogg[at..at + 5], b"OggS\0");
            let segments = ogg[at + 26] as usize;
            let table = &ogg[at + 27..at + 27 + segments];
            let body: usize = table.iter().map(|b| *b as usize).sum();
            let end = at + 27 + segments + body;
            let mut page = ogg[at..end].to_vec();
            let sum = u32::from_le_bytes(page[22..26].try_into().unwrap());
            page[22..26].fill(0);
            assert_eq!(sum, checksum(&page));
            let granule = u64::from_le_bytes(page[6..14].try_into().unwrap());
            pages.push((page[5], granule));
            if pages.len() > 2 {
                sound.extend_from_slice(&ogg[at + 27 + segments..end]);
            }
            at = end;
        }
        assert_eq!(pages.first(), Some(&(2, 0)));
        assert_eq!(pages.last(), Some(&(4, 40 * 2_880)));
        assert_eq!(sound, message.packets.concat(), "the packets are untouched");
        // The checksum of a page every reader knows how to make.
        assert_eq!(checksum(b"123456789"), 0x89a1_897f);
    }

    #[cfg(feature = "opus")]
    #[test]
    fn silence_and_speech_have_the_same_length() {
        let mut encoder = Encoder::new().unwrap();
        let quiet = [0i16; 2_880];
        let mut loud = [0i16; 2_880];
        for (i, s) in loud.iter_mut().enumerate() {
            // A vowel: a buzz of 120 Hz with its overtones.
            *s = (((i * 120) % 48_000) as i32 * 20_000 / 48_000 - 10_000) as i16;
        }
        for i in 0..50 {
            let packet = encoder.packet(if i % 3 == 0 { &quiet } else { &loud });
            assert_eq!(packet.unwrap().len(), VOICE);
        }
    }

    #[test]
    fn the_page_never_restarts_a_recorder() {
        let page = include_str!("../web/voice.js");
        // One encoder, configured once; and never the browser's own recorder,
        // whose files begin anew each time.
        assert_eq!(page.matches("new AudioEncoder").count(), 1);
        assert_eq!(page.matches(".configure(").count(), 1);
        assert!(!page.contains("new MediaRecorder"));
        for fixed in ["48000", "60000", "32000", "constant"] {
            assert!(page.contains(fixed), "{fixed}");
        }
    }
}
