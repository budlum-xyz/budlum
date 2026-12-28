//! `/budlum/call/1`: a node copies the sealed packets of a call to the
//! others in its room and is paid by the byte. Two devices that reach each
//! other speak the same protocol without a node.

use crate::network::bud_protocol::read_bounded_bytes;
use bud_call::room::{Copies, Rooms};
use bud_call::wire::{Line, MAX_LINE};
use futures::prelude::*;
use libp2p::{request_response, PeerId, StreamProtocol};
use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// The codec of a call: one [`Line`] on a stream of its own, and one byte
/// back that says whether it was taken.
#[derive(Debug, Clone, Default)]
pub struct CallCodec;

impl request_response::Codec for CallCodec {
    type Protocol = StreamProtocol;
    type Request = Line;
    type Response = bool;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Line>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_bounded_bytes(io, MAX_LINE).await?;
        Line::decode(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<bool>
    where
        T: AsyncRead + Unpin + Send,
    {
        Ok(read_bounded_bytes(io, 1).await? == [1])
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        line: Line,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&line.encode()).await?;
        io.close().await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        taken: bool,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&[u8::from(taken)]).await?;
        io.close().await
    }
}

/// The calls this node copies for.
pub struct CallDesk {
    rooms: Mutex<Rooms<PeerId>>,
    since: Instant,
}

impl Default for CallDesk {
    fn default() -> Self {
        Self {
            rooms: Mutex::new(Rooms::default()),
            since: Instant::now(),
        }
    }
}

/// What becomes of a line from a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    /// Refused.
    No,
    /// The device has a seat, or left it.
    Seated,
    /// Copies to these peers, paid by the meter.
    Copy(Copies<PeerId>),
}

impl CallDesk {
    /// Takes a line of `peer`.
    #[must_use]
    pub fn take(&self, peer: PeerId, line: &Line) -> Taken {
        let now = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut rooms = self.rooms.lock().unwrap_or_else(PoisonError::into_inner);
        match line {
            Line::Join { room, meter } => rooms
                .join(*room, peer, *meter, now)
                .map_or(Taken::No, |()| Taken::Seated),
            Line::Leave { room } => {
                rooms.leave(room, &peer);
                Taken::Seated
            }
            Line::Pass { room, .. } => rooms.pass(room, &peer, now).map_or(Taken::No, Taken::Copy),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_copies_only_for_those_who_sit_in_the_room() {
        let desk = CallDesk::default();
        let (a, b) = (PeerId::random(), PeerId::random());
        let pass = Line::Pass {
            room: [1; 32],
            unit: vec![0; 40],
        };
        assert_eq!(desk.take(a, &pass), Taken::No);
        for (peer, meter) in [(a, 3), (b, 4)] {
            let join = Line::Join {
                room: [1; 32],
                meter,
            };
            assert_eq!(desk.take(peer, &join), Taken::Seated);
        }
        let copies = Copies {
            meter: 3,
            to: vec![b],
        };
        assert_eq!(desk.take(a, &pass), Taken::Copy(copies));
        let _ = desk.take(b, &Line::Leave { room: [1; 32] });
        let Taken::Copy(copies) = desk.take(a, &pass) else {
            panic!("a still sits")
        };
        assert!(copies.to.is_empty());
    }
}
