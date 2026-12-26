//! Sealed packets of a call, a voice note and a tunnel. Every voice packet
//! has one length, so its size says nothing of what is said; a video frame
//! shows its size in steps of 256 bytes.
//!
//! WIRING: library - `crates/bud-call` seals calls, voice messages and tunnels
//! with it on a device; a node only carries what is sealed.

use crate::hash::hash_fields_bytes as h;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroize;

const KEY_TAG: &[u8] = b"BDLM_BUD_CALL_KEY_V1";
const NONCE_TAG: &[u8] = b"BDLM_BUD_CALL_NONCE_V1";

/// 60 ms of Opus at a constant 32 kb/s: every voice packet has this length.
pub const VOICE: usize = 240;
/// The longest plaintext of a video packet.
pub const VIDEO: usize = 1_024;
/// The step frames are padded to.
pub const VIDEO_STEP: usize = 256;
/// The bytes a packet adds to its plaintext.
pub const OVERHEAD: usize = 21;

/// Why a packet was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PacketError {
    /// Shorter than its head, or of another stream.
    #[error("not a packet of this stream")]
    Shape,
    /// It did not open.
    #[error("the packet does not open")]
    Seal,
    /// It came before, or too late to tell.
    #[error("the packet was seen before")]
    Replay,
    /// A frame's padding is not zero, or its length is wrong.
    #[error("not the packets of one frame")]
    Padding,
}

/// One sender's stream of a call: 0 voice, 1 video, 2 control, 3 tunnel.
pub struct CallStream {
    stream: u8,
    key: [u8; 32],
    nonce: [u8; 32],
    /// The highest number seen and a window of the 64 before it.
    seen: Option<(u32, u64)>,
}

impl Drop for CallStream {
    fn drop(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
    }
}

impl CallStream {
    /// The stream `stream` of `sender`, a name of 32 bytes, in a call.
    #[must_use]
    pub fn new(call_secret: &[u8; 32], sender: &[u8; 32], stream: u8) -> Self {
        Self {
            stream,
            key: h(&[KEY_TAG, call_secret, sender, &[stream]]),
            nonce: h(&[NONCE_TAG, call_secret, sender, &[stream]]),
            seen: None,
        }
    }

    fn cipher(&self, number: u32) -> (XChaCha20Poly1305, XNonce) {
        let nonce = crate::sealed_volume::chunk_nonce(&self.nonce, number, false);
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        (cipher, XNonce::from(nonce))
    }

    /// `stream || number || ciphertext || tag`: [`OVERHEAD`] bytes over the
    /// plaintext. A number is used once.
    ///
    /// # Errors
    ///
    /// [`PacketError::Seal`] when the cipher refuses.
    pub fn seal(&self, number: u32, plain: &[u8]) -> Result<Vec<u8>, PacketError> {
        let mut out = vec![self.stream];
        out.extend_from_slice(&number.to_be_bytes());
        let (cipher, nonce) = self.cipher(number);
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plain,
                    aad: &out,
                },
            )
            .map_err(|_| PacketError::Seal)?;
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Late and reordered packets pass once; a replay never does.
    ///
    /// # Errors
    ///
    /// [`PacketError`] for a packet of another stream, one that came before,
    /// and one that does not open.
    pub fn open(&mut self, packet: &[u8]) -> Result<(u32, Vec<u8>), PacketError> {
        let (head, sealed) = packet.split_first_chunk::<5>().ok_or(PacketError::Shape)?;
        let [stream, number @ ..] = *head;
        if stream != self.stream {
            return Err(PacketError::Shape);
        }
        let number = u32::from_be_bytes(number);
        let next = match self.seen {
            None => (number, 0),
            Some((top, window)) if number > top => {
                let ahead = number - top;
                let moved = window.checked_shl(ahead).unwrap_or(0);
                let mark = 1u64.checked_shl(ahead - 1).unwrap_or(0);
                (number, moved | mark)
            }
            Some((top, window)) => {
                let behind = top - number;
                if behind == 0 || behind > 64 || (window >> (behind - 1)) & 1 == 1 {
                    return Err(PacketError::Replay);
                }
                (top, window | 1 << (behind - 1))
            }
        };
        let (cipher, nonce) = self.cipher(number);
        let plain = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: sealed,
                    aad: head,
                },
            )
            .map_err(|_| PacketError::Seal)?;
        self.seen = Some(next);
        Ok((number, plain))
    }
}

/// A video frame as packets: its `u32` length, the frame, zeros to the next
/// [`VIDEO_STEP`] bytes. `None` for a frame of 4 GiB.
#[must_use]
pub fn split_video(frame: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut all = u32::try_from(frame.len()).ok()?.to_le_bytes().to_vec();
    all.extend_from_slice(frame);
    all.resize(all.len().next_multiple_of(VIDEO_STEP), 0);
    Some(all.chunks(VIDEO).map(<[u8]>::to_vec).collect())
}

/// The frame back from its packets, in order.
///
/// # Errors
///
/// [`PacketError::Padding`] for packets that are not those of one frame.
pub fn join_video(packets: &[Vec<u8>]) -> Result<Vec<u8>, PacketError> {
    let all = packets.concat();
    let (len, rest) = all.split_first_chunk::<4>().ok_or(PacketError::Padding)?;
    let len = u32::from_le_bytes(*len) as usize;
    let (frame, zeros) = rest.split_at_checked(len).ok_or(PacketError::Padding)?;
    if zeros.len() < VIDEO_STEP && zeros.iter().all(|b| *b == 0) {
        Ok(frame.to_vec())
    } else {
        Err(PacketError::Padding)
    }
}
