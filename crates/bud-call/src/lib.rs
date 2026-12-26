//! A call between the devices of a circle.
//!
//! A call is a live QR film: one key picture, then only what changed. The
//! camera's encoder makes the difference as the picture is born and nothing
//! encodes it again, so what one device sends is what the others show and
//! what a recording keeps. A packet that is lost costs its picture and never
//! the one after it.
//!
//! No validator is asked. Two devices that cannot reach each other go over a
//! relay ([`room`]), which passes sealed packets on and opens none.

pub mod listen;
pub mod rate;
pub mod room;
pub mod talk;
pub mod tunnel;
pub mod voice;
pub mod wire;

/// The protocol of a call between two peers.
pub const CALL_PROTOCOL: &str = "/budlum/call/1";
/// Milliseconds after which a packet is not worth sending any more.
pub const STALE_MS: u64 = 400;

/// Why a packet, a picture or a voice message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// Not in the shape it should have.
    #[error("not a packet of this call")]
    Shape,
    /// It does not open, or came before.
    #[error("the packet: {0}")]
    Packet(#[from] bud_core::call::PacketError),
    /// Every number of a stream has been used: the call takes a new epoch.
    #[error("the stream has no number left")]
    Spent,
    /// The relay does not carry it.
    #[error("the relay does not know this seat")]
    NoSeat,
    /// The room is full.
    #[error("the room is full")]
    Full,
    /// The encoder failed.
    #[error("the voice encoder failed ({0})")]
    Encoder(i32),
}
