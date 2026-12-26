//! Live streams: one publisher, many viewers.
//!
//! A stream is cut into slices of [`LIVE_SEGMENT_MS`]. Each slice is its own
//! public BOF-1 object with the live flag (bit1), and its `prev_object` names
//! the slice before it; the first names the stream id, which the publisher's
//! account and a nonce make. The publisher registers and pays every slice as
//! it goes, so a slice whose object the publisher's account does not hold is
//! nobody's word but the sender's.
//!
//! A slice stands alone: whoever joins starts at the newest one. When the
//! stream ends, a reference map over every slice makes it one ordinary
//! content (`LiveStream::finish`), read, renewed, sold and played like any
//! other. A map holds 1 024 slices; a longer stream gets maps of maps.
//!
//! The gateway side, which hands the slices out, is [`super::live_broadcast`].
//! Two-party calls run through `src/network/party.rs` instead.

use super::bof1::{Bof1Error, Flags, Object};
use super::composite::{map_over, CompositeError, MapChild, MAP_FANOUT};
use super::content_id::{ContentId, PublicHasher};
use super::limits::{BudLimits, Profile};
use super::meter::Meter;
use super::pipeline::{
    prepare_live_upload, prepare_public_map, PipelineError, PreparedUpload, SpacePlan,
};
use super::registry::ObjectKey;
use super::segment::{commit_object, ObjectCommitment};
use crate::core::hash::hash_fields_bytes;

/// The length of a slice in milliseconds. A starting value.
pub const LIVE_SEGMENT_MS: u64 = 2_000;

/// The newest slice may be this many slices old when a viewer joins.
pub const MAX_JOIN_LATENCY_SEGMENTS: u64 = 2;

/// The most bytes of a slice's object. A slice that fills up before its time
/// is cut there.
pub const MAX_LIVE_SEGMENT_BYTES: usize = 4 << 20;

/// The most content of a slice: the rest is its object's framing.
pub const MAX_LIVE_SEGMENT_CONTENT: usize = MAX_LIVE_SEGMENT_BYTES - 4_096;

/// The stream id domain separation tag.
const LIVE_STREAM_TAG: &[u8] = b"BDLM_BUD_LIVE_STREAM_V1";

/// When live slices open. `None`: closed on this chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveActivation {
    /// The activation height; `None` refuses every live slice.
    pub height: Option<u64>,
}

impl LiveActivation {
    /// Whether live slices are open at `height`.
    #[must_use]
    pub fn is_open_at(&self, height: u64) -> bool {
        self.height.is_some_and(|h| height >= h)
    }
}

/// Public-testnet launch configuration: open from the first block.
pub const ACTIVATION: LiveActivation = LiveActivation { height: Some(0) };

/// Why a live stream refused a step.
#[derive(Debug, Clone, PartialEq)]
pub enum LiveError {
    /// A slice with no bytes is not a slice.
    EmptySegment,
    /// The slice's object is over [`MAX_LIVE_SEGMENT_BYTES`].
    SegmentTooLong,
    /// The stream holds no slice.
    EmptyStream,
    /// The object is not a public live object.
    NotLive,
    /// The object does not name the slice before it.
    ChainBroken,
    /// The commitment of an object could not be computed.
    CommitFailed,
    /// The object does not parse.
    Object(Bof1Error),
    /// The slice could not be coded.
    Coding(PipelineError),
    /// The closing maps could not be written.
    Map(CompositeError),
}

impl std::fmt::Display for LiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptySegment => write!(f, "the slice is empty"),
            Self::SegmentTooLong => write!(f, "the slice is over {MAX_LIVE_SEGMENT_BYTES} bytes"),
            Self::EmptyStream => write!(f, "the stream has no slice"),
            Self::NotLive => write!(f, "not a public live object"),
            Self::ChainBroken => write!(f, "the slice does not follow the one before it"),
            Self::CommitFailed => write!(f, "the object has no commitment"),
            Self::Object(e) => write!(f, "the object does not parse: {e:?}"),
            Self::Coding(e) => write!(f, "coding: {e:?}"),
            Self::Map(e) => write!(f, "mapping: {e}"),
        }
    }
}

impl std::error::Error for LiveError {}

/// The id of the stream `owner` opened with `nonce`: what its first slice
/// names, and what viewers ask for.
#[must_use]
pub fn stream_id(owner: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[LIVE_STREAM_TAG, owner, nonce])
}

/// A slice read back: what it follows, what it is and what it plays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slice {
    /// The slice before it, or the stream id.
    pub prev: [u8; 32],
    /// Its own commitment.
    pub commitment: ObjectCommitment,
    /// The object.
    pub object: Object,
}

/// Read the bytes of a slice's object.
///
/// # Errors
///
/// Anything but one well-formed public live object of at most
/// [`MAX_LIVE_SEGMENT_BYTES`].
pub fn read_slice(bytes: &[u8]) -> Result<Slice, LiveError> {
    if bytes.len() > MAX_LIVE_SEGMENT_BYTES {
        return Err(LiveError::SegmentTooLong);
    }
    let mut meter = Meter::for_object(MAX_LIVE_SEGMENT_BYTES as u64);
    let object = Object::decode(bytes, &mut meter).map_err(LiveError::Object)?;
    object.validate_testnet().map_err(LiveError::Object)?;
    let h = &object.header;
    let prev = match h.prev_object {
        Some(prev) if h.flags.has(Flags::LIVE) && !h.is_sealed() && h.base.is_none() => prev,
        _ => return Err(LiveError::NotLive),
    };
    let commitment = commit_object(bytes, &Profile::P0).ok_or(LiveError::CommitFailed)?;
    Ok(Slice {
        prev,
        commitment,
        object,
    })
}

/// The publisher's side of one stream. It holds no slice's bytes: what it
/// needs of them at the end is their commitments and digests.
#[derive(Clone)]
pub struct LiveStream {
    head: [u8; 32],
    slices: Vec<MapChild>,
    whole: PublicHasher,
    group: PublicHasher,
    groups: Vec<ContentId>,
}

/// A map to register, bases first.
///
/// Convenience: what `finish` returns; `src/bin/budlum-gateway.rs` publishes
/// it.
#[derive(Debug, Clone)]
pub struct LiveMap {
    /// The map's object and record.
    pub upload: PreparedUpload,
    /// Its bases, strictly ascending.
    pub bases: Vec<ObjectKey>,
    /// Its parts, as places in `bases`.
    pub parts: Vec<u16>,
}

impl LiveStream {
    /// Open the stream `stream` ([`stream_id`]).
    #[must_use]
    pub fn begin(stream: [u8; 32]) -> Self {
        Self {
            head: stream,
            slices: Vec::new(),
            whole: PublicHasher::new(),
            group: PublicHasher::new(),
            groups: Vec::new(),
        }
    }

    /// How many slices the stream has.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.slices.len()
    }

    /// Whether no slice was cut yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.slices.is_empty()
    }

    /// Code `content` as the next slice.
    ///
    /// # Errors
    ///
    /// An empty slice, one too long, and the coder's refusal. The stream
    /// stands where it was.
    pub fn push(
        &mut self,
        content: &[u8],
        limits: &BudLimits,
        space: SpacePlan,
    ) -> Result<PreparedUpload, LiveError> {
        if content.is_empty() {
            return Err(LiveError::EmptySegment);
        }
        if content.len() > MAX_LIVE_SEGMENT_CONTENT {
            return Err(LiveError::SegmentTooLong);
        }
        let upload =
            prepare_live_upload(content, self.head, limits, space).map_err(LiveError::Coding)?;
        self.head = upload.record.commitment;
        self.slices.push(MapChild {
            key: self.head,
            digest: upload.record.content_id.digest,
            len: content.len() as u64,
            own: true,
        });
        self.whole.update(content);
        self.group.update(content);
        if (self.slices.len() as u64).is_multiple_of(MAP_FANOUT) {
            self.groups.push(std::mem::take(&mut self.group).finish());
        }
        Ok(upload)
    }

    /// End the stream: the maps that make it one content, in the order they
    /// are registered. The last is the content.
    ///
    /// # Errors
    ///
    /// [`LiveError::EmptyStream`], and a stream longer than two levels of
    /// maps hold (24 days).
    pub fn finish(mut self, space: SpacePlan) -> Result<Vec<LiveMap>, LiveError> {
        let last = self.slices.len() as u64 % MAP_FANOUT;
        if last != 0 {
            self.groups.push(self.group.finish());
        }
        let whole = self.whole.finish();
        let fanout = usize::try_from(MAP_FANOUT).unwrap_or(1_024);
        let mut maps = Vec::new();
        let mut level = self.slices;
        if level.len() > fanout {
            let mut next = Vec::new();
            for (children, id) in level.chunks(fanout).zip(&self.groups) {
                let map = lay(children, *id, space)?;
                next.push(MapChild {
                    key: map.upload.record.commitment,
                    digest: id.digest,
                    len: id.len,
                    own: true,
                });
                maps.push(map);
            }
            level = next;
        }
        if level.is_empty() {
            return Err(LiveError::EmptyStream);
        }
        maps.push(lay(&level, whole, space)?);
        Ok(maps)
    }
}

fn lay(children: &[MapChild], id: ContentId, space: SpacePlan) -> Result<LiveMap, LiveError> {
    let plan = map_over(children).map_err(LiveError::Map)?;
    let upload = prepare_public_map(plan.payload, id, &plan.bases, &Profile::P0, space)
        .map_err(LiveError::Coding)?;
    Ok(LiveMap {
        upload,
        bases: plan.bases,
        parts: plan.parts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::composite::rebuild_public_map;
    use bud_codec::{BaseReader, CodecError};
    use std::collections::BTreeMap;

    const LIMITS: BudLimits = BudLimits::TESTNET;

    /// The bytes of a small object: its source symbols come first.
    fn bytes_of(up: &PreparedUpload) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for symbol in &up.segments[0] {
            out.extend_from_slice(&symbol.data);
        }
        out.truncate(up.record.object_len as usize);
        out
    }

    struct Whole(Vec<Vec<u8>>);

    impl BaseReader for Whole {
        fn read(&mut self, base: u64, offset: u64, buf: &mut [u8]) -> Result<(), CodecError> {
            let from = offset as usize;
            buf.copy_from_slice(&self.0[base as usize][from..from + buf.len()]);
            Ok(())
        }
    }

    #[test]
    fn every_slice_names_the_one_before_it() {
        let id = stream_id(&[7; 32], &[9; 32]);
        assert_ne!(id, stream_id(&[7; 32], &[8; 32]));
        let mut stream = LiveStream::begin(id);
        let space = SpacePlan::from(64);
        assert_eq!(
            stream.push(b"", &LIMITS, space).unwrap_err(),
            LiveError::EmptySegment
        );
        assert_eq!(
            stream
                .push(&vec![1; MAX_LIVE_SEGMENT_CONTENT + 1], &LIMITS, space)
                .unwrap_err(),
            LiveError::SegmentTooLong
        );
        let mut prev = id;
        for n in 0..3u8 {
            let up = stream.push(&[n; 500], &LIMITS, space).unwrap();
            let slice = read_slice(&bytes_of(&up)).unwrap();
            assert_eq!(slice.prev, prev);
            assert_eq!(slice.commitment, up.record.commitment);
            assert_eq!(slice.object.public_content().unwrap(), [n; 500]);
            prev = slice.commitment;
        }
        // The same bytes again are another slice.
        let again = stream.push(&[2; 500], &LIMITS, space).unwrap();
        assert_ne!(again.record.commitment, prev);
        // An object that is not live, and one that was changed, are none.
        let plain = Object::raw_public(b"plain").encode().unwrap();
        assert_eq!(read_slice(&plain).unwrap_err(), LiveError::NotLive);
        let mut bytes = bytes_of(&again);
        bytes.push(0);
        assert!(read_slice(&bytes).is_err());
        assert_eq!(
            LiveStream::begin(id).finish(space).unwrap_err(),
            LiveError::EmptyStream
        );
    }

    #[test]
    fn a_stream_past_one_map_ends_under_maps_of_maps() {
        let space = SpacePlan::from(64);
        let mut stream = LiveStream::begin([5; 32]);
        let mut whole = Vec::new();
        let mut parts: BTreeMap<ObjectKey, Vec<u8>> = BTreeMap::new();
        for n in 0..1_030u32 {
            let content = n.to_le_bytes();
            let up = stream.push(&content, &LIMITS, space).unwrap();
            parts.insert(up.record.commitment, content.to_vec());
            whole.extend_from_slice(&content);
        }
        let maps = stream.finish(space).unwrap();
        assert_eq!(maps.len(), 3);
        for map in &maps {
            let record = &map.upload.record;
            let bases: Vec<Vec<u8>> = map.bases.iter().map(|b| parts[b].clone()).collect();
            let mut out = Vec::new();
            rebuild_public_map(
                std::io::Cursor::new(bytes_of(&map.upload)),
                &record.content_id.digest,
                &mut Whole(bases),
                &mut out,
            )
            .unwrap();
            parts.insert(record.commitment, out);
        }
        let top = maps.last().unwrap().upload.record.commitment;
        assert_eq!(parts[&top], whole);
    }
}
