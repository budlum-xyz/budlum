//! Segmentation and the object commitment.
//!
//! The object bytes are cut into segments of `k_max x symbol_size` bytes; the
//! last segment is shorter. Each segment is one RFC 6330 source block and is
//! coded on its own, so no per-object source-block ceiling applies. All
//! lengths and offsets are `u64`, so an object above 4 GiB has no truncation
//! point.
//!
//! * Segment digest: `SHA-256` over the length-prefixed fields
//!   `BDLM_BUD_SEGMENT_V1`, the segment index (`u64` little-endian) and the
//!   segment bytes.
//! * Object commitment: a binary Merkle tree over the segment digests. A node
//!   is `SHA-256(len-prefixed BDLM_BUD_OBJECT_V1, 0x01, left, right)`; an odd
//!   node moves up unchanged (it is never paired with itself). The commitment
//!   is the length-prefixed hash of the tag, `0x00`, the segment count and the
//!   tree root, so two objects with a different segment count never share a
//!   commitment.
//!
//! Segment digests are not written in the object: they are computed from it.

use super::limits::Profile;
use crate::hash::hash_fields_bytes;

/// The segment digest tag.
const SEGMENT_TAG: &[u8] = b"BDLM_BUD_SEGMENT_V1";
/// The object commitment tag.
const OBJECT_TAG: &[u8] = b"BDLM_BUD_OBJECT_V1";

/// The 32-byte object commitment.
pub type ObjectCommitment = [u8; 32];

/// The segment layout of one object under one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segmentation {
    object_len: u64,
    segment_bytes: u64,
    symbol_size: u64,
}

impl Segmentation {
    /// The layout of an object of `object_len` bytes. `None` for an invalid
    /// profile.
    #[must_use]
    pub const fn new(object_len: u64, profile: &Profile) -> Option<Self> {
        if !profile.is_valid() {
            return None;
        }
        Some(Self {
            object_len,
            segment_bytes: profile.segment_bytes(),
            symbol_size: profile.symbol_size as u64,
        })
    }

    /// The object length.
    #[must_use]
    pub const fn object_len(&self) -> u64 {
        self.object_len
    }

    /// Bytes of a whole segment.
    #[must_use]
    pub const fn segment_bytes(&self) -> u64 {
        self.segment_bytes
    }

    /// The number of segments; an empty object still has one (empty) segment.
    #[must_use]
    pub const fn count(&self) -> u64 {
        if self.object_len == 0 {
            1
        } else {
            self.object_len.div_ceil(self.segment_bytes)
        }
    }

    /// Byte offset of segment `index` in the object.
    #[must_use]
    pub const fn offset(&self, index: u64) -> Option<u64> {
        if index >= self.count() {
            return None;
        }
        Some(index * self.segment_bytes)
    }

    /// Length of segment `index` in bytes.
    #[must_use]
    pub const fn len(&self, index: u64) -> Option<u64> {
        let Some(offset) = self.offset(index) else {
            return None;
        };
        let rest = self.object_len - offset;
        Some(if rest < self.segment_bytes {
            rest
        } else {
            self.segment_bytes
        })
    }

    /// Byte range `offset..offset + len` of segment `index` in the object.
    #[must_use]
    #[cfg(any(test, feature = "testing"))]
    pub const fn byte_range(&self, index: u64) -> Option<std::ops::Range<u64>> {
        let Some(start) = self.offset(index) else {
            return None;
        };
        let Some(len) = self.len(index) else {
            return None;
        };
        Some(start..(start + len))
    }

    /// Source symbols of segment `index` (`k`). At least one, so an empty
    /// segment still codes to a padded symbol.
    #[must_use]
    pub const fn source_symbols(&self, index: u64) -> Option<u64> {
        let Some(len) = self.len(index) else {
            return None;
        };
        let k = len.div_ceil(self.symbol_size);
        Some(if k == 0 { 1 } else { k })
    }

    /// The number of segments that carry the most source symbols: every
    /// segment but the last, and the last too when it is full. A layout has
    /// at most two distinct `k` values, so any per-segment sum is a closed
    /// form over this count and [`Self::last_source_symbols`].
    #[must_use]
    pub const fn full_segments(&self) -> u64 {
        let count = self.count();
        if self.object_len != 0 && self.object_len.is_multiple_of(self.segment_bytes) {
            count
        } else {
            count - 1
        }
    }

    /// Source symbols of a full segment (`k_max`).
    #[must_use]
    pub const fn max_source_symbols_per_segment(&self) -> u64 {
        let k = self.segment_bytes / self.symbol_size;
        if k == 0 {
            1
        } else {
            k
        }
    }

    /// Source symbols of the last segment.
    #[must_use]
    pub const fn last_source_symbols(&self) -> u64 {
        match self.source_symbols(self.count() - 1) {
            Some(k) => k,
            None => 1,
        }
    }

    /// The largest `k` of any segment, without walking the segments.
    #[must_use]
    pub const fn widest_source_symbols(&self) -> u64 {
        if self.count() > 1 {
            self.max_source_symbols_per_segment()
        } else {
            self.last_source_symbols()
        }
    }

    /// Total source symbols of the object (the frame count of the logical
    /// path without repair).
    #[must_use]
    #[cfg(any(test, feature = "testing"))]
    pub const fn total_source_symbols(&self) -> u64 {
        if self.object_len == 0 {
            1
        } else {
            self.object_len.div_ceil(self.symbol_size)
        }
    }
}

/// The digest of segment `index` with bytes `bytes`.
#[must_use]
pub fn segment_digest(index: u64, bytes: &[u8]) -> [u8; 32] {
    hash_fields_bytes(&[SEGMENT_TAG, &index.to_le_bytes(), bytes])
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[OBJECT_TAG, &[0x01], left, right])
}

/// The object commitment over the segment digests, in segment order.
#[must_use]
pub fn object_commitment(digests: &[[u8; 32]]) -> ObjectCommitment {
    let mut level: Vec<[u8; 32]> = digests.to_vec();
    while level.len() > 1 {
        level = fold_level(&level);
    }
    let root = level.first().copied().unwrap_or([0u8; 32]);
    seal_root(digests.len() as u64, &root)
}

/// One level up: pairs are hashed, an odd last node moves up as it is.
fn fold_level(level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [l, r] => node(l, r),
            [one] => *one,
            _ => [0u8; 32],
        })
        .collect()
}

fn seal_root(count: u64, root: &[u8; 32]) -> ObjectCommitment {
    hash_fields_bytes(&[OBJECT_TAG, &[0x00], &count.to_le_bytes(), root])
}

/// A segment's digest with its path to the object commitment. A holder gets
/// it with its share and returns it with its symbols. It only saves work:
/// the reader folds the path to the commitment the chain holds and compares
/// the digest with the bytes it decoded.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SegmentHint {
    /// [`segment_digest`] of the segment.
    pub digest: [u8; 32],
    /// The sibling at every level that has one, from the leaf up. The side
    /// follows from the segment's index.
    pub path: Vec<[u8; 32]>,
}

impl SegmentHint {
    /// The hint of segment `index` of an object with these `digests`.
    #[must_use]
    pub fn of(digests: &[[u8; 32]], index: u64) -> Option<Self> {
        let mut at = usize::try_from(index).ok()?;
        let digest = *digests.get(at)?;
        let mut path = Vec::new();
        let mut level = digests.to_vec();
        while level.len() > 1 {
            if let Some(sibling) = level.get(at ^ 1) {
                path.push(*sibling);
            }
            level = fold_level(&level);
            at /= 2;
        }
        Some(Self { digest, path })
    }

    /// Whether the hint leads to `commitment` as segment `index` of `count`.
    #[must_use]
    pub fn proves(&self, commitment: &ObjectCommitment, index: u64, count: u64) -> bool {
        if index >= count {
            return false;
        }
        let (mut at, mut width, mut hash) = (index, count, self.digest);
        let mut steps = self.path.iter();
        while width > 1 {
            if at ^ 1 < width {
                let Some(sibling) = steps.next() else {
                    return false;
                };
                hash = if at.is_multiple_of(2) {
                    node(&hash, sibling)
                } else {
                    node(sibling, &hash)
                };
            }
            at /= 2;
            width = width.div_ceil(2);
        }
        steps.next().is_none() && seal_root(count, &hash) == *commitment
    }
}

/// The commitment of an object held in memory.
#[must_use]
pub fn commit_object(object: &[u8], profile: &Profile) -> Option<ObjectCommitment> {
    let mut stream = SegmentStreamCommitter::new(object.len() as u64, profile)?;
    stream.push(object).ok()?;
    stream.finish().ok()
}

/// Refusal reasons for [`SegmentStreamCommitter`].
///
///
/// Convenience: the error of `SegmentStreamCommitter`, which `crates/bud-core/src/stream.rs` drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamCommitError {
    /// More bytes were pushed than declared in `expected_len`.
    LengthExceeded {
        /// Declared byte length of the object.
        expected: u64,
        /// Byte count attempted after adding the chunk.
        attempted: u64,
    },
    /// `finish` was called before `expected_len` bytes arrived.
    IncompleteObject {
        /// Declared byte length of the object.
        expected: u64,
        /// Bytes received so far.
        received: u64,
    },
}

/// Streaming B.U.D. segment committer holding at most one active segment
/// buffer in memory (`<= profile.segment_bytes()`, well below the two-segment
/// ceiling).
///
#[derive(Debug, Clone)]
pub struct SegmentStreamCommitter {
    layout: Segmentation,
    segment_cap: usize,
    received: u64,
    next_segment: u64,
    buffer: Vec<u8>,
    peak_buffered: usize,
    digests: Vec<[u8; 32]>,
}

impl SegmentStreamCommitter {
    /// Create a streaming committer for an object of `expected_len` bytes.
    ///
    #[must_use]
    pub fn new(expected_len: u64, profile: &Profile) -> Option<Self> {
        let layout = Segmentation::new(expected_len, profile)?;
        let segment_cap = usize::try_from(profile.segment_bytes()).ok()?;
        let initial_cap = usize::try_from(expected_len.min(profile.segment_bytes())).unwrap_or(0);
        Some(Self {
            layout,
            segment_cap,
            received: 0,
            next_segment: 0,
            buffer: Vec::with_capacity(initial_cap),
            peak_buffered: 0,
            digests: Vec::new(),
        })
    }

    /// Push the next contiguous byte chunk into the current segment buffer,
    /// hashing and flushing any completed segment immediately.
    ///
    /// # Errors
    ///
    /// Returns [`StreamCommitError::LengthExceeded`] if `chunk` pushes total
    /// bytes past the declared `expected_len`.
    ///
    pub fn push(&mut self, mut chunk: &[u8]) -> Result<(), StreamCommitError> {
        let attempted = self.received.saturating_add(chunk.len() as u64);
        if attempted > self.layout.object_len() {
            return Err(StreamCommitError::LengthExceeded {
                expected: self.layout.object_len(),
                attempted,
            });
        }
        while !chunk.is_empty() {
            let room = self.segment_cap - self.buffer.len();
            let take = room.min(chunk.len());
            let Some((head, tail)) = chunk.split_at_checked(take) else {
                break;
            };
            self.buffer.extend_from_slice(head);
            chunk = tail;
            self.received += take as u64;
            if self.buffer.len() > self.peak_buffered {
                self.peak_buffered = self.buffer.len();
            }
            if self.buffer.len() == self.segment_cap {
                self.digests
                    .push(segment_digest(self.next_segment, &self.buffer));
                self.buffer.clear();
                self.next_segment += 1;
            }
        }
        Ok(())
    }

    /// Peak bytes held in the segment buffer across the lifetime of this stream.
    ///
    #[must_use]
    #[cfg(test)]
    const fn peak_buffered_bytes(&self) -> usize {
        self.peak_buffered
    }

    /// Finalize the trailing segment (or the single empty segment when
    /// `expected_len == 0`) and compute the canonical [`ObjectCommitment`].
    ///
    /// # Errors
    ///
    /// Returns [`StreamCommitError::IncompleteObject`] if fewer than
    /// `expected_len` bytes were pushed.
    ///
    pub fn finish(self) -> Result<ObjectCommitment, StreamCommitError> {
        self.finish_with_digests().map(|(commitment, _)| commitment)
    }

    /// [`Self::finish`] with the segment digests, in segment order: what
    /// [`SegmentHint::of`] cuts the hints from.
    ///
    /// # Errors
    ///
    /// As [`Self::finish`].
    pub fn finish_with_digests(
        mut self,
    ) -> Result<(ObjectCommitment, Vec<[u8; 32]>), StreamCommitError> {
        if self.received != self.layout.object_len() {
            return Err(StreamCommitError::IncompleteObject {
                expected: self.layout.object_len(),
                received: self.received,
            });
        }
        if self.layout.object_len() == 0 || !self.buffer.is_empty() {
            self.digests
                .push(segment_digest(self.next_segment, &self.buffer));
            self.buffer.clear();
        }
        Ok((object_commitment(&self.digests), self.digests))
    }
}

/// The symbols each segment of an object commits: one number for the full
/// segments, one for the last, whose source symbols may be fewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spaces {
    /// Every segment but the last.
    pub full: u32,
    /// The last segment.
    pub tail: u32,
}

impl Spaces {
    /// The space of segment `index` of `count`.
    #[must_use]
    pub const fn at(&self, index: u64, count: u64) -> u32 {
        if index.saturating_add(1) >= count {
            self.tail
        } else {
            self.full
        }
    }

    /// The larger of the two.
    #[must_use]
    pub const fn widest(&self) -> u32 {
        if self.full > self.tail {
            self.full
        } else {
            self.tail
        }
    }
}

impl From<u32> for Spaces {
    fn from(space: u32) -> Self {
        Self {
            full: space,
            tail: space,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 16,
        fps: 10,
        k_max: 4,
    };

    #[test]
    fn segment_offsets_are_u64() {
        let p = Profile::P0;
        // Sixteen GiB plus one byte: well past u32 and the 256-block ceiling.
        let len = 16 * super::super::limits::GIB + 1;
        let s = Segmentation::new(len, &p).unwrap();
        let n = s.count();
        assert!(n > 256, "no per-object source block ceiling: {n}");
        let last = n - 1;
        assert!(s.offset(last).unwrap() > u64::from(u32::MAX));
        let total: u64 = (0..n).map(|i| s.len(i).unwrap()).sum();
        assert_eq!(total, len);
        assert_eq!(s.len(last), Some(len - last * p.segment_bytes()));
        assert_eq!(s.offset(n), None);
    }

    #[test]
    fn small_layout() {
        let s = Segmentation::new(100, &SMALL).unwrap();
        // 64-byte segments: 64 + 36.
        assert_eq!(s.count(), 2);
        assert_eq!((s.len(0), s.len(1)), (Some(64), Some(36)));
        assert_eq!(
            (s.source_symbols(0), s.source_symbols(1)),
            (Some(4), Some(3))
        );
        assert_eq!(s.total_source_symbols(), 7);
        let empty = Segmentation::new(0, &SMALL).unwrap();
        assert_eq!((empty.count(), empty.source_symbols(0)), (1, Some(1)));
    }

    #[test]
    fn segment_digest_binds_index_and_bytes() {
        assert_ne!(segment_digest(0, b"x"), segment_digest(1, b"x"));
        assert_ne!(segment_digest(0, b"x"), segment_digest(0, b"y"));
    }

    #[test]
    fn a_segment_hint_leads_to_the_commitment_and_to_no_other_place() {
        for count in 1u64..=9 {
            let digests: Vec<[u8; 32]> = (0..count).map(|i| segment_digest(i, &[7; 3])).collect();
            let commitment = object_commitment(&digests);
            for index in 0..count {
                let hint = SegmentHint::of(&digests, index).unwrap();
                assert!(hint.proves(&commitment, index, count), "{index} of {count}");
                assert!(!hint.proves(&commitment, index, count + 1));
                assert!(!hint.proves(&commitment, index + 1, count));
                assert!(!hint.proves(&[0; 32], index, count));
                let mut other = hint.clone();
                other.digest[0] ^= 1;
                assert!(!other.proves(&commitment, index, count));
                let mut long = hint.clone();
                long.path.push([0; 32]);
                assert!(!long.proves(&commitment, index, count));
                let mut short = hint;
                if short.path.pop().is_some() {
                    assert!(!short.proves(&commitment, index, count));
                }
            }
            assert!(SegmentHint::of(&digests, count).is_none());
        }
    }

    #[test]
    fn commitment_binds_order_count_and_content() {
        let a = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let b = [[2u8; 32], [1u8; 32], [3u8; 32]];
        assert_ne!(object_commitment(&a), object_commitment(&b));
        // An odd node is not paired with itself: [x, y, z] != [x, y, z, z].
        let dup = [[1u8; 32], [2u8; 32], [3u8; 32], [3u8; 32]];
        assert_ne!(object_commitment(&a), object_commitment(&dup));
        // One segment: the commitment is not the bare digest.
        assert_ne!(object_commitment(&[[9u8; 32]]), [9u8; 32]);
        let obj: Vec<u8> = (0..200u8).collect();
        let c1 = commit_object(&obj, &SMALL).unwrap();
        let mut tampered = obj.clone();
        tampered[150] ^= 1;
        assert_ne!(c1, commit_object(&tampered, &SMALL).unwrap());
    }

    #[test]
    fn stream_committer_matches_in_memory_and_crosses_old_ceilings() {
        // Streaming across prime-sized chunk boundaries produces the exact
        // same ObjectCommitment while holding at most one segment in memory.
        let obj: Vec<u8> = (0..1027usize).map(|i| (i * 37 + 11) as u8).collect();
        let expected = commit_object(&obj, &SMALL).unwrap();
        let mut stream = SegmentStreamCommitter::new(obj.len() as u64, &SMALL).unwrap();
        for chunk in obj.chunks(13) {
            stream.push(chunk).unwrap();
        }
        assert!(stream.peak_buffered_bytes() <= SMALL.segment_bytes() as usize);
        assert_eq!(stream.finish().unwrap(), expected);

        // Old legacy ceilings (1 MiB preview, 64 MiB bundle, 50_000 frames,
        // u32::MAX byte offset) are all ordinary in-range layouts under P0.
        let p0 = Profile::P0;
        for len in [
            (1024 * 1024) + 1,
            64 * (1024 * 1024) + 1,
            4 * super::super::limits::GIB + 1,
            crate::limits::BudLimits::default().max_object_bytes,
        ] {
            let layout = Segmentation::new(len, &p0).unwrap();
            let last = layout.count() - 1;
            let end = layout.offset(last).unwrap() + layout.len(last).unwrap();
            assert_eq!(end, len);
        }
        let four_gib_plus_one = Segmentation::new(4 * super::super::limits::GIB + 1, &p0).unwrap();
        assert!(four_gib_plus_one.total_source_symbols() > 50_000);
        let beyond_u32 =
            Segmentation::new(4 * super::super::limits::GIB + p0.segment_bytes() + 1, &p0).unwrap();
        let last_offset = beyond_u32.offset(beyond_u32.count() - 1).unwrap();
        assert!(last_offset > u64::from(u32::MAX));
    }

    #[test]
    #[ignore = "nightly T3: streams 64 MiB + 1 B and 4 GiB + 1 B under bounded segment buffer"]
    fn bud_old_ceilings_are_gone() {
        let p0 = Profile::P0;
        let two_segments = 2 * usize::try_from(p0.segment_bytes()).unwrap();
        let chunk = vec![0x5Au8; 1024 * 1024];
        for target_len in [64 * (1024 * 1024) + 1, 4 * super::super::limits::GIB + 1] {
            let mut stream = SegmentStreamCommitter::new(target_len, &p0).unwrap();
            let mut rem = target_len;
            while rem > 0 {
                let n = usize::try_from(rem.min(chunk.len() as u64)).unwrap();
                stream.push(&chunk[..n]).unwrap();
                rem -= n as u64;
            }
            assert!(
                stream.peak_buffered_bytes() <= two_segments,
                "peak segment buffer {} exceeded two-segment cap {}",
                stream.peak_buffered_bytes(),
                two_segments
            );
            let commitment = stream.finish().unwrap();
            assert_ne!(commitment, [0u8; 32]);
        }
    }

    #[test]
    #[ignore = "nightly T4: streams a 16 GiB object under bounded segment buffer"]
    fn bud_sixteen_gib_object() {
        let p0 = Profile::P0;
        let target_len = crate::limits::BudLimits::default().max_object_bytes;
        assert_eq!(target_len, 16 * super::super::limits::GIB);
        let two_segments = 2 * usize::try_from(p0.segment_bytes()).unwrap();
        let chunk = vec![0xA3u8; 4 * 1024 * 1024];
        let mut stream = SegmentStreamCommitter::new(target_len, &p0).unwrap();
        let mut rem = target_len;
        while rem > 0 {
            let n = usize::try_from(rem.min(chunk.len() as u64)).unwrap();
            stream.push(&chunk[..n]).unwrap();
            rem -= n as u64;
        }
        assert!(stream.peak_buffered_bytes() <= two_segments);
        let commitment = stream.finish().unwrap();
        assert_ne!(commitment, [0u8; 32]);
    }
}
