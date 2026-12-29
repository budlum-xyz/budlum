//! An object rebuilt from its logical frames in any order, one segment at a
//! time.
//!
//! Frames arrive off a file, a picture or a screen, in any order and with
//! gaps or repeats. Each frame names its segment, the segment's length, its
//! ESI and `k`; the assembler collects distinct ESIs per segment and decodes
//! a segment as soon as its symbols allow (`k` source symbols, or a few more
//! when repair symbols stand in). A decoded segment is written at its place
//! in a target file and forgotten. At most `MAX_OPEN_SEGMENTS` segments are
//! open at a time: frames of any other segment are turned away until one
//! closes, and the stream is played again for them.
//!
//! The segments are candidates until the end: the target's bytes are then
//! streamed through the object commitment under the record's profile, so a
//! frame cut under another symbol size (the optical profile) rebuilds the
//! same object. Memory is the open segments' decoders, never the object.

use super::fountain::verify::CandidateDecoder;
use super::fountain::Symbol;
use super::frame::BudFrame;
use super::limits::Profile;
use super::meter::Meter;
use super::segment::{ObjectCommitment, SegmentStreamCommitter, Segmentation};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom, Write};

/// The most segments decoding at once.
const MAX_OPEN_SEGMENTS: usize = 4;
/// The most lost frames an error names.
const NAMED_FRAMES: usize = 16;

/// What became of one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// Its symbol went to its segment's decoder.
    Kept,
    /// Its symbol completed its segment, now written.
    SegmentDone(u64),
    /// Its ESI was already held for its segment.
    Duplicate,
    /// Its segment is already written.
    Closed,
    /// Its segment is not open and `MAX_OPEN_SEGMENTS` are: play it again.
    Deferred,
    /// Its geometry disagrees with the stream's: not a frame of this object.
    Foreign,
}

/// Why the object was not rebuilt.
///
/// Convenience: the refusal of `FrameAssembler`, which `src/bin/support/storage_qr.rs` drives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssembleError {
    /// The framing profile cannot code.
    BadProfile,
    /// Segment `0` .. this one never decoded.
    MissingSegment(u64),
    /// Too few frames of a segment came.
    MissingFrames {
        /// The segment.
        segment: u64,
        /// Its source frames that did not come, the first few.
        lost: Vec<u32>,
        /// How many more it needs, of any of its frames.
        need: u32,
    },
    /// The rebuilt bytes are not the object the commitment names.
    CommitmentMismatch,
    /// The target file failed.
    Io(String),
}

impl std::fmt::Display for AssembleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadProfile => write!(f, "the framing profile cannot code"),
            Self::MissingSegment(i) => write!(f, "segment {i} is missing"),
            Self::MissingFrames {
                segment,
                lost,
                need,
            } => write!(
                f,
                "segment {segment} lacks {need} more frames: any of its own, or its source \
                 frames {lost:?}"
            ),
            Self::CommitmentMismatch => {
                write!(
                    f,
                    "the frames rebuild another object than the commitment names"
                )
            }
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AssembleError {}

fn io_err(e: &std::io::Error) -> AssembleError {
    AssembleError::Io(e.to_string())
}

struct OpenSegment {
    len: u32,
    esis: BTreeSet<u32>,
    decoder: CandidateDecoder,
    meter: Meter,
}

/// Frames in, an object file out.
pub struct FrameAssembler<T: Read + Write + Seek> {
    framing: Profile,
    known: Option<Segmentation>,
    max_segments: u64,
    open: BTreeMap<u64, OpenSegment>,
    done: BTreeMap<u64, u32>,
    target: T,
    frames_seen: u64,
}

impl<T: Read + Write + Seek> FrameAssembler<T> {
    /// An assembler for frames cut under `framing`, writing into `target`
    /// (an empty file). `object_len` is the record's when it is known;
    /// without it (a frame file read offline) the length follows from the
    /// segments themselves, and no segment past `max_object_bytes` is
    /// opened.
    ///
    /// # Errors
    ///
    /// [`AssembleError::BadProfile`] for a framing profile that cannot code.
    pub fn new(
        framing: Profile,
        object_len: Option<u64>,
        max_object_bytes: u64,
        target: T,
    ) -> Result<Self, AssembleError> {
        if !framing.is_valid() {
            return Err(AssembleError::BadProfile);
        }
        let known = match object_len {
            Some(len) => Some(Segmentation::new(len, &framing).ok_or(AssembleError::BadProfile)?),
            None => None,
        };
        let max_segments = known.as_ref().map_or_else(
            || max_object_bytes.div_ceil(framing.segment_bytes()).max(1),
            Segmentation::count,
        );
        Ok(Self {
            framing,
            known,
            max_segments,
            open: BTreeMap::new(),
            done: BTreeMap::new(),
            target,
            frames_seen: 0,
        })
    }

    /// Frames offered so far.
    #[must_use]
    pub const fn frames_seen(&self) -> u64 {
        self.frames_seen
    }

    /// Segments written so far.
    #[must_use]
    pub fn segments_done(&self) -> u64 {
        self.done.len() as u64
    }

    /// Whether every segment of a known length is written.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.known
            .as_ref()
            .is_some_and(|seg| self.done.len() as u64 == seg.count())
    }

    /// The length segment `index` has under the framing, when a frame may
    /// name it.
    fn expected_len(&self, index: u64, claimed: u32) -> Option<u32> {
        if index >= self.max_segments {
            return None;
        }
        let full = self.framing.segment_bytes();
        match &self.known {
            Some(seg) => u32::try_from(seg.len(index)?).ok(),
            None => (claimed > 0 && u64::from(claimed) <= full).then_some(claimed),
        }
    }

    /// Offer one frame.
    ///
    /// # Errors
    ///
    /// [`AssembleError::Io`] when a decoded segment cannot be written.
    pub fn push(&mut self, frame: BudFrame) -> Result<Taken, AssembleError> {
        self.frames_seen = self.frames_seen.saturating_add(1);
        let index = frame.segment;
        if self.done.contains_key(&index) {
            return Ok(Taken::Closed);
        }
        if frame.data.len() != usize::from(self.framing.symbol_size) {
            return Ok(Taken::Foreign);
        }
        let Some(len) = self.expected_len(index, frame.segment_len) else {
            return Ok(Taken::Foreign);
        };
        let k = u64::from(len)
            .div_ceil(u64::from(self.framing.symbol_size))
            .max(1);
        if frame.segment_len != len || u64::from(frame.source_symbols) != k {
            return Ok(Taken::Foreign);
        }
        if let Some(open) = self.open.get(&index) {
            if open.len != len {
                return Ok(Taken::Foreign);
            }
            if open.esis.contains(&frame.esi) {
                return Ok(Taken::Duplicate);
            }
        } else {
            if self.open.len() >= MAX_OPEN_SEGMENTS {
                return Ok(Taken::Deferred);
            }
            let Ok(decoder) = CandidateDecoder::new(index, u64::from(len), &self.framing) else {
                return Ok(Taken::Foreign);
            };
            // The decoder holds the padded segment and up to `k` + 1 024
            // symbols: the meter bounds what one segment may take.
            let budget = self.framing.segment_bytes().saturating_mul(2);
            self.open.insert(
                index,
                OpenSegment {
                    len,
                    esis: BTreeSet::new(),
                    decoder,
                    meter: Meter::new(budget, budget),
                },
            );
        }
        let Some(open) = self.open.get_mut(&index) else {
            return Ok(Taken::Foreign);
        };
        let esi = frame.esi;
        let symbol = Symbol {
            segment: index,
            esi,
            data: frame.data,
        };
        match open.decoder.push(symbol, &mut open.meter) {
            Ok(false) => {
                open.esis.insert(esi);
                Ok(Taken::Kept)
            }
            Ok(true) => self.close(index),
            // A decoder that refuses more (its cap or its meter) starts over:
            // the stream plays again.
            Err(_) => {
                self.open.remove(&index);
                Ok(Taken::Foreign)
            }
        }
    }

    fn close(&mut self, index: u64) -> Result<Taken, AssembleError> {
        let Some(open) = self.open.remove(&index) else {
            return Ok(Taken::Foreign);
        };
        let len = open.len;
        let Some(candidate) = open.decoder.into_candidate() else {
            return Ok(Taken::Foreign);
        };
        let offset = index
            .checked_mul(self.framing.segment_bytes())
            .ok_or(AssembleError::MissingSegment(index))?;
        self.target
            .seek(SeekFrom::Start(offset))
            .map_err(|e| io_err(&e))?;
        self.target
            .write_all(&candidate.into_bytes())
            .map_err(|e| io_err(&e))?;
        self.done.insert(index, len);
        Ok(Taken::SegmentDone(index))
    }

    /// The object length the written segments make, when they are every
    /// segment of the object.
    /// What segment `index` still needs.
    fn missing(&self, index: u64) -> AssembleError {
        let Some(open) = self.open.get(&index) else {
            return AssembleError::MissingSegment(index);
        };
        let source = open
            .len
            .div_ceil(u32::from(self.framing.symbol_size))
            .max(1);
        let have = u32::try_from(open.esis.len()).unwrap_or(u32::MAX);
        AssembleError::MissingFrames {
            segment: index,
            lost: (0..source)
                .filter(|esi| !open.esis.contains(esi))
                .take(NAMED_FRAMES)
                .collect(),
            need: source.saturating_sub(have).max(1),
        }
    }

    fn object_len(&self) -> Result<u64, AssembleError> {
        if let Some(seg) = &self.known {
            for index in 0..seg.count() {
                if !self.done.contains_key(&index) {
                    return Err(self.missing(index));
                }
            }
            return Ok(seg.object_len());
        }
        let full = self.framing.segment_bytes();
        let mut total = 0u64;
        let last = self.done.len() as u64;
        for (expect, (index, len)) in (0u64..).zip(self.done.iter()) {
            if *index != expect {
                return Err(self.missing(expect));
            }
            // Every segment but the last is full.
            if expect + 1 < last && u64::from(*len) != full {
                return Err(AssembleError::MissingSegment(expect + 1));
            }
            total = total.saturating_add(u64::from(*len));
        }
        // A segment that began and did not close is part of the object.
        if let Some(index) = self.open.keys().next() {
            return Err(self.missing(*index));
        }
        if last == 0 {
            return Err(AssembleError::MissingSegment(0));
        }
        Ok(total)
    }

    /// Hold the written object to `commitment` under the record's `profile`
    /// and hand back the target, rewound, and the object length.
    ///
    /// # Errors
    ///
    /// [`AssembleError::MissingSegment`] for a segment never decoded,
    /// [`AssembleError::CommitmentMismatch`] for bytes that are another
    /// object, and the target's error.
    pub fn finish(
        self,
        commitment: &ObjectCommitment,
        profile: &Profile,
    ) -> Result<(T, u64), AssembleError> {
        let (target, object_len, got) = self.finish_unnamed(profile)?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            got.as_slice(),
            commitment.as_slice(),
        )) {
            return Err(AssembleError::CommitmentMismatch);
        }
        Ok((target, object_len))
    }

    /// Close an object nobody named: the target rewound, its length and the
    /// commitment its bytes make under `profile`.
    ///
    /// # Errors
    ///
    /// As [`Self::finish`], without the mismatch.
    pub fn finish_unnamed(
        mut self,
        profile: &Profile,
    ) -> Result<(T, u64, ObjectCommitment), AssembleError> {
        let object_len = self.object_len()?;
        let mut committer =
            SegmentStreamCommitter::new(object_len, profile).ok_or(AssembleError::BadProfile)?;
        self.target
            .seek(SeekFrom::Start(0))
            .map_err(|e| io_err(&e))?;
        let mut left = object_len;
        let mut buf = vec![0u8; 1 << 20];
        while left > 0 {
            let take = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
            let chunk = buf
                .get_mut(..take)
                .ok_or(AssembleError::CommitmentMismatch)?;
            self.target.read_exact(chunk).map_err(|e| io_err(&e))?;
            committer
                .push(chunk)
                .map_err(|_| AssembleError::CommitmentMismatch)?;
            left -= take as u64;
        }
        let got = committer
            .finish()
            .map_err(|_| AssembleError::CommitmentMismatch)?;
        self.target
            .seek(SeekFrom::Start(0))
            .map_err(|e| io_err(&e))?;
        Ok((self.target, object_len, got))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::frame::frames_for_object_bytes;
    use crate::bud::segment::commit_object;
    use std::io::Cursor;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 64,
        fps: 10,
        k_max: 8,
    };

    fn object(len: u64) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 253) as u8).collect()
    }

    /// A deterministic shuffle: no randomness in a test.
    fn shuffled(mut frames: Vec<BudFrame>) -> Vec<BudFrame> {
        let n = frames.len();
        for i in 0..n {
            let j = (i * 7919 + 13) % n;
            frames.swap(i, j);
        }
        frames
    }

    /// Play `frames` again and again until nothing is deferred.
    fn play(asm: &mut FrameAssembler<Cursor<Vec<u8>>>, frames: &[BudFrame]) {
        for _ in 0..64 {
            let mut deferred = false;
            for f in frames {
                if asm.push(f.clone()).unwrap() == Taken::Deferred {
                    deferred = true;
                }
            }
            if !deferred {
                return;
            }
        }
        panic!("the stream never drained");
    }

    #[test]
    fn a_film_with_a_hole_says_which_frames_are_missing() {
        let bytes = object(SMALL.segment_bytes() * 2 + 100);
        let mut frames = frames_for_object_bytes(&bytes, &SMALL, 0).unwrap();
        frames.retain(|f| f.segment != 1 || !matches!(f.esi, 2 | 5));
        for object_len in [Some(bytes.len() as u64), None] {
            let mut asm =
                FrameAssembler::new(SMALL, object_len, 1 << 20, Cursor::new(Vec::new())).unwrap();
            play(&mut asm, &frames);
            let said = asm.finish_unnamed(&SMALL).err().unwrap();
            assert_eq!(
                said,
                AssembleError::MissingFrames {
                    segment: 1,
                    lost: vec![2, 5],
                    need: 2
                }
            );
        }
    }

    #[test]
    fn frames_in_any_order_rebuild_the_object() {
        let bytes = object(SMALL.segment_bytes() * 9 + 77);
        let commitment = commit_object(&bytes, &SMALL).unwrap();
        let mut frames = shuffled(frames_for_object_bytes(&bytes, &SMALL, 3).unwrap());
        // Drop some source frames: repairs stand in for them.
        frames.retain(|f| !(f.esi == 1 && f.segment % 2 == 0));
        // Repeat some: repeats are ignored.
        let repeats: Vec<BudFrame> = frames.iter().take(5).cloned().collect();
        frames.extend(repeats);

        for object_len in [Some(bytes.len() as u64), None] {
            let mut asm =
                FrameAssembler::new(SMALL, object_len, 1 << 20, Cursor::new(Vec::new())).unwrap();
            play(&mut asm, &frames);
            assert!(asm.open.len() <= MAX_OPEN_SEGMENTS);
            let (out, len) = asm.finish(&commitment, &SMALL).unwrap();
            assert_eq!(len, bytes.len() as u64);
            assert_eq!(out.into_inner(), bytes);
        }

        // Another commitment is refused.
        let mut asm = FrameAssembler::new(SMALL, None, 1 << 20, Cursor::new(Vec::new())).unwrap();
        play(&mut asm, &frames);
        let mut unnamed =
            FrameAssembler::new(SMALL, None, 1 << 20, Cursor::new(Vec::new())).unwrap();
        play(&mut unnamed, &frames);
        let (_, len, got) = unnamed.finish_unnamed(&SMALL).unwrap();
        assert_eq!((len, got), (bytes.len() as u64, commitment));
        assert_eq!(
            asm.finish(&[9u8; 32], &SMALL).err(),
            Some(AssembleError::CommitmentMismatch)
        );
    }

    #[test]
    fn no_more_than_four_segments_decode_at_once() {
        let bytes = object(SMALL.segment_bytes() * 6);
        let frames = frames_for_object_bytes(&bytes, &SMALL, 0).unwrap();
        let mut asm = FrameAssembler::new(SMALL, None, 1 << 20, Cursor::new(Vec::new())).unwrap();
        // One frame of each segment: four open, the rest deferred.
        let firsts: Vec<&BudFrame> = frames.iter().filter(|f| f.esi == 0).collect();
        let taken: Vec<Taken> = firsts
            .iter()
            .map(|f| asm.push((*f).clone()).unwrap())
            .collect();
        assert_eq!(&taken[..4], &[Taken::Kept; 4]);
        assert_eq!(&taken[4..], &[Taken::Deferred; 2]);
        assert_eq!(asm.push(firsts[0].clone()).unwrap(), Taken::Duplicate);
    }

    #[test]
    fn a_missing_segment_is_named_and_a_foreign_frame_is_turned_away() {
        let bytes = object(SMALL.segment_bytes() * 3 + 5);
        let commitment = commit_object(&bytes, &SMALL).unwrap();
        let frames = frames_for_object_bytes(&bytes, &SMALL, 0).unwrap();
        let mut asm = FrameAssembler::new(
            SMALL,
            Some(bytes.len() as u64),
            1 << 20,
            Cursor::new(Vec::new()),
        )
        .unwrap();
        let mut odd = frames[0].clone();
        odd.segment_len -= 1;
        assert_eq!(asm.push(odd).unwrap(), Taken::Foreign);
        let mut far = frames[0].clone();
        far.segment = 99;
        assert_eq!(asm.push(far).unwrap(), Taken::Foreign);
        for f in frames.iter().filter(|f| f.segment != 2) {
            asm.push(f.clone()).unwrap();
        }
        assert_eq!(
            asm.finish(&commitment, &SMALL).err(),
            Some(AssembleError::MissingSegment(2))
        );
    }
}
