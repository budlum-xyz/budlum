//! What a gateway holds of the live streams it hands out, and the language
//! two nodes ask each other for them in (`/budlum/bud/live/1`).
//!
//! A [`LiveHub`] keeps the newest [`WINDOW`] slices of each stream and
//! nothing of its viewers but where each was last seen: a viewer asks for
//! what follows the slice it has, so a slow one costs nothing and skips to
//! the oldest slice still held. The number of streams, the bytes of all of
//! them and the viewers of one are bounded; the viewers that come over RPC
//! and those that come from other nodes have separate room, so neither
//! crowds the other out. A viewer that stops asking gives its place back.
//!
//! A stream enters a hub by its publisher (`bud_livePush`) or from another
//! node that has it (`bud_liveFollow`), so a stream spreads from gateway to
//! gateway, each with its own bounded viewers. Every slice must follow the
//! one before it ([`super::live`]), and none enters below the activation
//! height ([`LiveGateway`]).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::live::{
    read_slice, LiveActivation, LiveError, Slice, ACTIVATION, LIVE_SEGMENT_MS,
    MAX_JOIN_LATENCY_SEGMENTS, MAX_LIVE_SEGMENT_BYTES,
};
use super::registry::ObjectKey;

/// The protocol id.
pub const LIVE_PROTOCOL: &str = "/budlum/bud/live/1";

/// The slices of a stream a hub keeps.
pub const WINDOW: usize = 8;

/// The streams a hub hands out at once.
pub const MAX_LIVE_STREAMS: usize = 16;

/// The bytes of all slices a hub keeps.
const MAX_HUB_BYTES: usize = 256 << 20;

/// The viewers of one stream at one gateway, of each kind ([`Viewer`]).
const MAX_LIVE_SUBSCRIBERS: usize = 1_024;

/// A viewer silent for this long has left.
const VIEWER_IDLE: Duration = Duration::from_secs(30);

/// A node asks no more often than this.
const PEER_PACE: Duration = Duration::from_millis(100);

/// A stream that moved last this long ago is over.
pub const STREAM_IDLE: Duration = Duration::from_mins(5);

/// The most bytes of slices one answer carries.
const MAX_BATCH_BYTES: usize = MAX_LIVE_SEGMENT_BYTES;

/// The longest request on the wire.
pub const MAX_LIVE_REQUEST_BYTES: usize = 41;

/// The longest answer on the wire.
pub const MAX_LIVE_RESPONSE_BYTES: usize = MAX_BATCH_BYTES + 1_024;

/// The door every live slice passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LiveGateway {
    activation: LiveActivation,
}

impl LiveGateway {
    /// The door of a chain that opens live slices by `activation`.
    #[must_use]
    pub const fn new(activation: LiveActivation) -> Self {
        Self { activation }
    }

    /// Read a slice at `height`.
    ///
    /// # Errors
    ///
    /// [`LiveRefusal::Closed`] below the activation height, and
    /// [`LiveRefusal::Slice`] for what is not a public live object.
    pub fn admit(&self, bytes: &[u8], height: u64) -> Result<Slice, LiveRefusal> {
        if !self.activation.is_open_at(height) {
            return Err(LiveRefusal::Closed);
        }
        read_slice(bytes).map_err(LiveRefusal::Slice)
    }
}

/// Why a hub refused.
#[derive(Debug, Clone, PartialEq)]
pub enum LiveRefusal {
    /// Live slices are not open at this height.
    Closed,
    /// The bytes are not a slice, or not the next one.
    Slice(LiveError),
    /// No such stream here.
    Unknown,
    /// The stream ended, and takes no more slices.
    Ended,
    /// The newest slice is too old to start at.
    Stale,
    /// The stream has all the viewers this gateway takes.
    Full,
    /// The node asked a moment ago.
    Soon,
    /// The hub holds all the streams it takes.
    Busy,
}

impl std::fmt::Display for LiveRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => write!(f, "live streams are not open at this height"),
            Self::Slice(e) => write!(f, "{e}"),
            Self::Unknown => write!(f, "this node has no such stream"),
            Self::Ended => write!(f, "the stream has ended"),
            Self::Stale => write!(f, "the stream's newest slice is too old to join at"),
            Self::Full => write!(f, "the stream has all the viewers this gateway takes"),
            Self::Soon => write!(f, "asked again too soon"),
            Self::Busy => write!(f, "this node hands out all the streams it takes"),
        }
    }
}

impl std::error::Error for LiveRefusal {}

/// Who watches.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Viewer {
    /// Another node, by its libp2p identity.
    Peer(Vec<u8>),
    /// An RPC client, by the token it picked.
    Client([u8; 16]),
}

/// What follows the slice a viewer has.
///
/// Convenience: what a viewer is given, inside `LiveResponse`, which
/// `src/network/live.rs` sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveBatch {
    /// The place of the first of `slices` in the stream.
    pub first: u64,
    /// The objects of the slices, oldest first.
    pub slices: Vec<Arc<[u8]>>,
    /// Once the stream ended and the viewer has all of it: the content it
    /// became.
    pub end: Option<ObjectKey>,
}

#[derive(Debug)]
struct Stream {
    /// Where the oldest slice held stands in the stream.
    first: u64,
    slices: VecDeque<Arc<[u8]>>,
    head: [u8; 32],
    moved: Instant,
    end: Option<ObjectKey>,
    viewers: BTreeMap<Viewer, Instant>,
}

impl Stream {
    fn next(&self) -> u64 {
        self.first.saturating_add(self.slices.len() as u64)
    }

    fn bytes(&self) -> usize {
        self.slices.iter().map(|s| s.len()).sum()
    }

    /// Give `viewer` a place, or keep the one it has.
    fn seat(&mut self, viewer: Viewer, now: Instant) -> Result<(), LiveRefusal> {
        let peer = matches!(viewer, Viewer::Peer(_));
        if let Some(seen) = self.viewers.get_mut(&viewer) {
            if peer && now.saturating_duration_since(*seen) < PEER_PACE {
                return Err(LiveRefusal::Soon);
            }
            *seen = now;
            return Ok(());
        }
        self.viewers
            .retain(|_, seen| now.saturating_duration_since(*seen) < VIEWER_IDLE);
        let alike = |v: &&Viewer| matches!(v, Viewer::Peer(_)) == peer;
        if self.viewers.keys().filter(alike).count() >= MAX_LIVE_SUBSCRIBERS {
            return Err(LiveRefusal::Full);
        }
        self.viewers.insert(viewer, now);
        Ok(())
    }
}

/// The live streams a node hands out.
#[derive(Debug)]
pub struct LiveHub {
    gateway: LiveGateway,
    streams: Mutex<BTreeMap<[u8; 32], Stream>>,
}

impl Default for LiveHub {
    fn default() -> Self {
        Self::new(ACTIVATION)
    }
}

impl LiveHub {
    /// An empty hub of a chain that opens live slices by `activation`.
    #[must_use]
    pub const fn new(activation: LiveActivation) -> Self {
        Self {
            gateway: LiveGateway::new(activation),
            streams: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<[u8; 32], Stream>> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the slice at place `index` of `stream`. The publisher starts at
    /// 0; a node that follows another starts at any place (`relayed`).
    ///
    /// # Errors
    ///
    /// The door's refusals, a slice that is not the next, a stream that
    /// ended and a hub that is full.
    pub fn push(
        &self,
        stream: [u8; 32],
        index: u64,
        bytes: Vec<u8>,
        (height, relayed): (u64, bool),
        now: Instant,
    ) -> Result<(), LiveRefusal> {
        let slice = self.gateway.admit(&bytes, height)?;
        let mut streams = self.lock();
        streams.retain(|_, s| now.saturating_duration_since(s.moved) < STREAM_IDLE);
        let others: usize = streams
            .iter()
            .filter(|(id, _)| **id != stream)
            .map(|(_, s)| s.bytes())
            .sum();
        let len = bytes.len();
        let out_of_order = LiveRefusal::Slice(LiveError::ChainBroken);
        match streams.get_mut(&stream) {
            Some(held) => {
                if held.end.is_some() {
                    return Err(LiveRefusal::Ended);
                }
                // A follower that fell behind the window starts over.
                let restart = relayed && index > held.next();
                if !restart && (index != held.next() || slice.prev != held.head) {
                    return Err(out_of_order);
                }
                if restart {
                    held.slices.clear();
                    held.first = index;
                }
                while held.slices.len() >= WINDOW
                    || (!held.slices.is_empty()
                        && others.saturating_add(held.bytes()).saturating_add(len) > MAX_HUB_BYTES)
                {
                    held.slices.pop_front();
                    held.first = held.first.saturating_add(1);
                }
                if others.saturating_add(len) > MAX_HUB_BYTES {
                    return Err(LiveRefusal::Busy);
                }
                held.slices.push_back(bytes.into());
                held.head = slice.commitment;
                held.moved = now;
            }
            None => {
                if (index != 0 && !relayed) || (index == 0 && slice.prev != stream) {
                    return Err(out_of_order);
                }
                if streams.len() >= MAX_LIVE_STREAMS || others.saturating_add(len) > MAX_HUB_BYTES {
                    return Err(LiveRefusal::Busy);
                }
                streams.insert(
                    stream,
                    Stream {
                        first: index,
                        slices: VecDeque::from([Arc::from(bytes)]),
                        head: slice.commitment,
                        moved: now,
                        end: None,
                        viewers: BTreeMap::new(),
                    },
                );
            }
        }
        Ok(())
    }

    /// End `stream`: it became the content `content`.
    ///
    /// # Errors
    ///
    /// [`LiveRefusal::Unknown`].
    pub fn end(
        &self,
        stream: &[u8; 32],
        content: ObjectKey,
        now: Instant,
    ) -> Result<(), LiveRefusal> {
        let mut streams = self.lock();
        let held = streams.get_mut(stream).ok_or(LiveRefusal::Unknown)?;
        held.end = Some(content);
        held.moved = now;
        Ok(())
    }

    /// What follows the slice at `after`; the newest one for a viewer that
    /// has none.
    ///
    /// # Errors
    ///
    /// [`LiveRefusal::Unknown`], [`LiveRefusal::Full`], and
    /// [`LiveRefusal::Stale`] for a viewer that would start at an old slice.
    pub fn next(
        &self,
        stream: &[u8; 32],
        viewer: Viewer,
        after: Option<u64>,
        now: Instant,
    ) -> Result<LiveBatch, LiveRefusal> {
        let mut streams = self.lock();
        let held = streams.get_mut(stream).ok_or(LiveRefusal::Unknown)?;
        let age = now.saturating_duration_since(held.moved);
        if age >= STREAM_IDLE {
            streams.remove(stream);
            return Err(LiveRefusal::Unknown);
        }
        let fresh = Duration::from_millis(LIVE_SEGMENT_MS * MAX_JOIN_LATENCY_SEGMENTS);
        if after.is_none() && held.end.is_none() && age > fresh {
            return Err(LiveRefusal::Stale);
        }
        held.seat(viewer, now)?;
        let next = held.next();
        let first = after
            .map_or(next.saturating_sub(1), |a| a.saturating_add(1))
            .clamp(held.first, next);
        let skip = usize::try_from(first - held.first).unwrap_or(usize::MAX);
        let mut slices: Vec<Arc<[u8]>> = Vec::new();
        let mut room = MAX_BATCH_BYTES;
        for slice in held.slices.iter().skip(skip) {
            let Some(left) = room.checked_sub(slice.len()) else {
                break;
            };
            room = left;
            slices.push(Arc::clone(slice));
        }
        let all = first.saturating_add(slices.len() as u64) == next;
        Ok(LiveBatch {
            first,
            slices,
            end: held.end.filter(|_| all),
        })
    }

    /// The viewers of `stream` seen lately.
    #[must_use]
    pub fn viewers(&self, stream: &[u8; 32], now: Instant) -> usize {
        self.lock().get(stream).map_or(0, |s| {
            s.viewers
                .values()
                .filter(|seen| now.saturating_duration_since(**seen) < VIEWER_IDLE)
                .count()
        })
    }
}

/// A node asks another for what follows the slice it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveRequest {
    /// The stream.
    pub stream: [u8; 32],
    /// The newest slice the asker has.
    pub after: Option<u64>,
}

/// The answer. A refusal is one byte: the asker needs to know whether to
/// come back, not why in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveResponse {
    /// Slices.
    Batch(LiveBatch),
    /// Not here, or no longer.
    Gone,
    /// Not now: full or stale.
    Later,
}

impl LiveRequest {
    /// The canonical bytes: the stream, a byte saying whether a place
    /// follows, the place.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.stream.to_vec();
        out.push(u8::from(self.after.is_some()));
        if let Some(after) = self.after {
            out.extend_from_slice(&after.to_le_bytes());
        }
        out
    }

    /// Read [`Self::encode`]'s bytes; `None` for any others.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (stream, rest) = bytes.split_first_chunk::<32>()?;
        let after = match rest.split_first()? {
            (0, []) => None,
            (1, place) => Some(u64::from_le_bytes(place.try_into().ok()?)),
            _ => return None,
        };
        Some(Self {
            stream: *stream,
            after,
        })
    }
}

impl LiveResponse {
    /// The canonical bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let batch = match self {
            Self::Gone => return vec![0],
            Self::Later => return vec![1],
            Self::Batch(batch) => batch,
        };
        let mut out = vec![2];
        out.extend_from_slice(&batch.first.to_le_bytes());
        out.push(u8::from(batch.end.is_some()));
        out.extend_from_slice(batch.end.as_ref().map_or(&[], |e| e.as_slice()));
        for slice in &batch.slices {
            let len = u32::try_from(slice.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(slice);
        }
        out
    }

    /// Read [`Self::encode`]'s bytes; `None` for any others.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let rest = match bytes.split_first()? {
            (0, []) => return Some(Self::Gone),
            (1, []) => return Some(Self::Later),
            (2, rest) => rest,
            _ => return None,
        };
        let (first, rest) = rest.split_first_chunk::<8>()?;
        let (end, mut rest) = match rest.split_first()? {
            (0, rest) => (None, rest),
            (1, rest) => {
                let (end, rest) = rest.split_first_chunk::<32>()?;
                (Some(*end), rest)
            }
            _ => return None,
        };
        let mut slices = Vec::new();
        while !rest.is_empty() {
            if slices.len() >= WINDOW {
                return None;
            }
            let (len, tail) = rest.split_first_chunk::<4>()?;
            let len = usize::try_from(u32::from_le_bytes(*len)).ok()?;
            if len > MAX_LIVE_SEGMENT_BYTES {
                return None;
            }
            let (slice, tail) = tail.split_at_checked(len)?;
            slices.push(Arc::from(slice));
            rest = tail;
        }
        Some(Self::Batch(LiveBatch {
            first: u64::from_le_bytes(*first),
            slices,
            end,
        }))
    }
}

impl From<Result<LiveBatch, LiveRefusal>> for LiveResponse {
    fn from(answer: Result<LiveBatch, LiveRefusal>) -> Self {
        match answer {
            Ok(batch) => Self::Batch(batch),
            Err(LiveRefusal::Full | LiveRefusal::Stale | LiveRefusal::Soon) => Self::Later,
            Err(_) => Self::Gone,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::limits::BudLimits;
    use super::super::live::{stream_id, LiveStream};
    use super::super::pipeline::SpacePlan;
    use super::*;

    const ID_NONCE: [u8; 32] = [9; 32];

    fn slices(n: u8) -> ([u8; 32], Vec<Vec<u8>>) {
        let id = stream_id(&[7; 32], &ID_NONCE);
        let mut stream = LiveStream::begin(id);
        let out = (0..n)
            .map(|i| {
                let up = stream
                    .push(&[i; 600], &BudLimits::TESTNET, SpacePlan::from(64))
                    .unwrap();
                let mut bytes: Vec<u8> = Vec::new();
                for symbol in &up.segments[0] {
                    bytes.extend_from_slice(&symbol.data);
                }
                bytes.truncate(up.record.object_len as usize);
                bytes
            })
            .collect();
        (id, out)
    }

    fn client(n: u16) -> Viewer {
        let mut id = [0; 16];
        id[..2].copy_from_slice(&n.to_le_bytes());
        Viewer::Client(id)
    }

    #[test]
    fn a_live_stream_reaches_a_bounded_set_of_viewers() {
        let hub = LiveHub::default();
        let (id, slices) = slices(12);
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        assert_eq!(
            hub.next(&id, client(0), None, start),
            Err(LiveRefusal::Unknown)
        );
        hub.push(id, 0, slices[0].clone(), (0, false), start)
            .unwrap();
        // Every viewer that fits reads the same bytes.
        for n in 0..MAX_LIVE_SUBSCRIBERS as u16 {
            let batch = hub.next(&id, client(n), None, start).unwrap();
            assert_eq!((batch.first, batch.slices.len()), (0, 1));
            assert_eq!(batch.slices[0][..], slices[0][..]);
        }
        let late = client(u16::MAX);
        assert_eq!(
            hub.next(&id, late.clone(), None, start),
            Err(LiveRefusal::Full)
        );
        assert_eq!(hub.viewers(&id, start), MAX_LIVE_SUBSCRIBERS);
        // Other nodes have room of their own, and one inside keeps its place.
        assert!(hub.next(&id, Viewer::Peer(vec![1]), None, start).is_ok());
        assert_eq!(
            hub.next(&id, Viewer::Peer(vec![1]), None, start),
            Err(LiveRefusal::Soon)
        );
        assert!(hub.next(&id, client(3), Some(0), start).is_ok());

        // One a slice for the first; the second only at the end.
        for (i, slice) in slices.iter().enumerate().skip(1) {
            let now = at(2 * i as u64);
            hub.push(id, i as u64, slice.clone(), (0, false), now)
                .unwrap();
            let batch = hub.next(&id, client(1), Some(i as u64 - 1), now).unwrap();
            assert_eq!((batch.first, batch.slices.len()), (i as u64, 1));
            assert_eq!(batch.slices[0][..], slice[..]);
        }
        let batch = hub.next(&id, client(2), Some(0), at(22)).unwrap();
        assert_eq!(batch.first, 12 - WINDOW as u64);
        assert_eq!(batch.slices.len(), WINDOW);
        // The silent ones left after a while and made room.
        assert!(hub.next(&id, late, None, at(24)).is_err());
        assert!(hub.next(&id, client(5_000), Some(11), at(35)).is_ok());
        assert!(hub.viewers(&id, at(35)) < 5);

        // Nobody starts at an old slice, and an ended stream says so once
        // its viewer has all of it.
        assert_eq!(
            hub.next(&id, client(9), None, at(40)),
            Err(LiveRefusal::Stale)
        );
        hub.end(&id, [3; 32], at(40)).unwrap();
        let batch = hub.next(&id, client(1), Some(10), at(41)).unwrap();
        assert_eq!((batch.slices.len(), batch.end), (1, Some([3; 32])));
        assert_eq!(
            hub.push(id, 12, slices[11].clone(), (0, false), at(41)),
            Err(LiveRefusal::Ended)
        );
        assert_eq!(
            hub.next(&id, client(1), Some(11), at(400)),
            Err(LiveRefusal::Unknown)
        );
    }

    #[test]
    fn a_hub_takes_only_the_next_slice_of_a_chain() {
        let hub = LiveHub::default();
        let (id, slices) = slices(12);
        let now = Instant::now();
        let broken = Err(LiveRefusal::Slice(LiveError::ChainBroken));
        assert_eq!(hub.push(id, 1, slices[1].clone(), (0, false), now), broken);
        assert_eq!(
            hub.push([1; 32], 0, slices[0].clone(), (0, false), now),
            broken
        );
        hub.push(id, 0, slices[0].clone(), (0, false), now).unwrap();
        assert_eq!(hub.push(id, 1, slices[2].clone(), (0, false), now), broken);
        assert_eq!(hub.push(id, 2, slices[2].clone(), (0, false), now), broken);
        assert!(hub.push(id, 1, vec![1; 40], (0, false), now).is_err());
        hub.push(id, 1, slices[1].clone(), (0, false), now).unwrap();

        // A follower begins anywhere, and starts over when it fell behind.
        let far = LiveHub::default();
        far.push(id, 2, slices[2].clone(), (0, true), now).unwrap();
        far.push(id, 3, slices[3].clone(), (0, true), now).unwrap();
        far.push(id, 9, slices[9].clone(), (0, true), now).unwrap();
        let batch = far.next(&id, client(1), Some(3), now).unwrap();
        assert_eq!((batch.first, batch.slices.len()), (9, 1));

        // A chain with no activation height, or one not reached, takes none.
        for height in [None, Some(10)] {
            let closed = LiveHub::new(LiveActivation { height });
            assert_eq!(
                closed.push(id, 0, slices[0].clone(), (9, false), now),
                Err(LiveRefusal::Closed)
            );
        }
        let open = LiveHub::new(LiveActivation { height: Some(10) });
        assert!(open
            .push(id, 0, slices[0].clone(), (10, false), now)
            .is_ok());

        // Streams are bounded, and one nobody feeds makes room.
        for n in 0..MAX_LIVE_STREAMS as u8 {
            let _ = far.push([n; 32], 5, slices[5].clone(), (0, true), now);
        }
        assert_eq!(
            far.push([0xEE; 32], 5, slices[5].clone(), (0, true), now),
            Err(LiveRefusal::Busy)
        );
        let later = now + STREAM_IDLE;
        assert!(far
            .push([0xEE; 32], 5, slices[5].clone(), (0, true), later)
            .is_ok());
    }

    #[test]
    fn a_live_message_has_one_spelling() {
        for after in [None, Some(0), Some(u64::MAX)] {
            let ask = LiveRequest {
                stream: [4; 32],
                after,
            };
            let bytes = ask.encode();
            assert!(bytes.len() <= MAX_LIVE_REQUEST_BYTES);
            assert_eq!(LiveRequest::decode(&bytes), Some(ask));
            assert_eq!(LiveRequest::decode(&bytes[..bytes.len() - 1]), None);
        }
        let batch = LiveBatch {
            first: 7,
            slices: vec![Arc::from([1u8, 2].as_slice()), Arc::from([].as_slice())],
            end: Some([5; 32]),
        };
        for answer in [
            LiveResponse::Gone,
            LiveResponse::Later,
            LiveResponse::Batch(batch),
        ] {
            let mut bytes = answer.encode();
            assert_eq!(LiveResponse::decode(&bytes), Some(answer));
            bytes.push(0);
            assert_eq!(LiveResponse::decode(&bytes), None);
        }
        let long = [vec![2; 1], vec![0; 9], vec![0xFF; 4]].concat();
        assert_eq!(LiveResponse::decode(&long), None);
    }
}
