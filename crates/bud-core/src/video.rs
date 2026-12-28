//! B.U.D. video commitment over logical frames.
//!
//! Construction:
//! 1. Each segment folds its ordered logical frame digests via `fold_frame_digests`.
//! 2. Segment results chain sequentially into one 32-byte video commitment.
//! 3. The video commitment is never stored inside a BOF-1 object; it is derived
//!    deterministically from `(Object, Profile)`.
//! 4. PNG, BDLV, and H.264 presentation bytes never enter the video commitment.

use super::bof1::Object;
use super::frame::{stream_object_frames, BudFrame, FrameWireError};
use super::limits::Profile;
use crate::hash::hash_fields_bytes;
use std::io::Read;

/// Domain-separation tag for per-segment logical frame folding.
const BUD_VIDEO_SEG_TAG: &[u8] = b"BDLM_BUD_VIDEO_SEG_V1";

/// Domain-separation tag for chaining segment video digests into the stream commitment.
const BUD_VIDEO_TAG: &[u8] = b"BDLM_BUD_VIDEO_V1";

/// Fold the ordered logical frame digests of `segment` into one segment digest.
#[must_use]
fn fold_frame_digests(segment: u64, frame_digests: &[[u8; 32]]) -> [u8; 32] {
    let mut acc = hash_fields_bytes(&[
        BUD_VIDEO_SEG_TAG,
        b"init",
        &segment.to_le_bytes(),
        &(frame_digests.len() as u64).to_le_bytes(),
    ]);
    for (idx, digest) in frame_digests.iter().enumerate() {
        acc = hash_fields_bytes(&[BUD_VIDEO_SEG_TAG, &acc, &(idx as u64).to_le_bytes(), digest]);
    }
    acc
}

/// Chain ordered per-segment folded digests into one 32-byte video commitment.
#[must_use]
fn chain_segment_video_digests(segment_digests: &[[u8; 32]]) -> [u8; 32] {
    let mut acc = hash_fields_bytes(&[
        BUD_VIDEO_TAG,
        b"init",
        &(segment_digests.len() as u64).to_le_bytes(),
    ]);
    for (seg, digest) in segment_digests.iter().enumerate() {
        acc = hash_fields_bytes(&[BUD_VIDEO_TAG, &acc, &(seg as u64).to_le_bytes(), digest]);
    }
    acc
}

/// The video commitment folded frame by frame.
///
/// Each segment's frame digests are held until the next segment starts, so memory is one segment's
/// digests (32 bytes a frame) whatever the object's length. The result is
/// `fold_frame_digests` and `chain_segment_video_digests` over the same
/// frames, independent of layout and container.
#[derive(Debug, Clone, Default)]
pub struct VideoFolder {
    current: Option<u64>,
    frames: Vec<[u8; 32]>,
    segments: Vec<[u8; 32]>,
}

impl VideoFolder {
    /// An empty folder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Fold the next frame in stream order.
    ///
    /// # Errors
    ///
    /// [`FrameWireError::BadGeometry`] when the first frame is not of
    /// segment 0 or a frame skips or goes back a segment.
    pub fn push(&mut self, frame: &BudFrame) -> Result<(), FrameWireError> {
        match self.current {
            None if frame.segment == 0 => self.current = Some(0),
            Some(cur) if cur == frame.segment => {}
            Some(cur) if cur.checked_add(1) == Some(frame.segment) => {
                self.segments.push(fold_frame_digests(cur, &self.frames));
                self.frames.clear();
                self.current = Some(frame.segment);
            }
            _ => return Err(FrameWireError::BadGeometry),
        }
        self.frames.push(frame.digest());
        Ok(())
    }

    /// The video commitment of the frames folded.
    ///
    /// # Errors
    ///
    /// [`FrameWireError::BadGeometry`] when no frame was folded.
    pub fn finish(mut self) -> Result<[u8; 32], FrameWireError> {
        let cur = self.current.ok_or(FrameWireError::BadGeometry)?;
        self.segments.push(fold_frame_digests(cur, &self.frames));
        Ok(chain_segment_video_digests(&self.segments))
    }
}

/// Compute the video commitment over an ordered slice of [`BudFrame`]s.
///
/// # Errors
///
/// Returns [`FrameWireError::BadGeometry`] if `frames` is empty or segment
/// indices are not contiguous starting at `0`.
#[cfg(any(test, feature = "testing"))]
pub fn video_commitment_from_frames(frames: &[BudFrame]) -> Result<[u8; 32], FrameWireError> {
    let mut folder = VideoFolder::new();
    for frame in frames {
        folder.push(frame)?;
    }
    folder.finish()
}

/// The video commitment of an object of `object_len` bytes read from
/// `reader`, framed and folded one segment at a time.
///
/// # Errors
///
/// As [`stream_object_frames`].
fn video_commitment_of_reader(
    reader: &mut dyn Read,
    object_len: u64,
    profile: &Profile,
    repair_per_segment: u32,
) -> Result<[u8; 32], FrameWireError> {
    let mut folder = VideoFolder::new();
    stream_object_frames(reader, object_len, profile, repair_per_segment, |frame| {
        folder.push(&frame)
    })?;
    folder.finish()
}

/// The canonical video commitment of `object` under `profile`, with
/// `repair_per_segment` derived repair frames per segment.
///
/// # Errors
///
/// Returns [`FrameWireError`] if `profile` cannot frame `object`.
pub fn video_commitment(
    object: &Object,
    profile: &Profile,
    repair_per_segment: u32,
) -> Result<[u8; 32], FrameWireError> {
    let bytes = object
        .encode()
        .map_err(|_| FrameWireError::InconsistentObject)?;
    let mut reader = bytes.as_slice();
    video_commitment_of_reader(&mut reader, bytes.len() as u64, profile, repair_per_segment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_commitment_is_deterministic_and_sensitive_to_every_frame() {
        let obj = Object::raw_public(&b"logical frame commitment".repeat(200));
        let c1 = video_commitment(&obj, &Profile::P0, 2).unwrap();
        let c2 = video_commitment(&obj, &Profile::P0, 2).unwrap();
        assert_eq!(c1, c2);

        let other = Object::raw_public(&b"logical frame commitmenu".repeat(200));
        assert_ne!(c1, video_commitment(&other, &Profile::P0, 2).unwrap());
    }

    #[test]
    fn the_video_commitment_is_the_same_streamed_and_whole() {
        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 64,
            fps: 10,
            k_max: 8,
        };
        let object: Vec<u8> = (0u32..1_900).map(|i| (i * 13 % 241) as u8).collect();
        let frames = super::super::frame::frames_for_object_bytes(&object, &profile, 3).unwrap();
        // The whole form: every frame digest in memory, folded per segment.
        let mut per_segment: std::collections::BTreeMap<u64, Vec<[u8; 32]>> =
            std::collections::BTreeMap::new();
        for f in &frames {
            per_segment.entry(f.segment).or_default().push(f.digest());
        }
        let segment_digests: Vec<[u8; 32]> = per_segment
            .iter()
            .map(|(seg, digests)| fold_frame_digests(*seg, digests))
            .collect();
        let whole = chain_segment_video_digests(&segment_digests);
        assert!(segment_digests.len() > 1);

        let mut reader = object.as_slice();
        let streamed =
            video_commitment_of_reader(&mut reader, object.len() as u64, &profile, 3).unwrap();
        assert_eq!(streamed, whole);
        assert_eq!(video_commitment_from_frames(&frames).unwrap(), whole);

        // A frame out of stream order is refused, not folded.
        let mut folder = VideoFolder::new();
        assert!(folder.push(&frames[frames.len() - 1]).is_err());
    }
}
