//! The roots a reader checks an object's symbols against.

use super::custody::{verify_segment_root, PathStep};
use super::pipeline::ObjectRecord;
use super::segment::{Segmentation, Spaces};

/// A symbol space opened for a segment after the committed one ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SegmentSpace {
    /// Segment index.
    pub segment: u64,
    /// The root over the space's symbols.
    pub root: [u8; 32],
    /// First ESI of the space.
    pub first_esi: u32,
    /// Symbols in the space.
    pub count: u32,
}

/// A resolved symbol root: the root symbols of `segment` from `first_esi`
/// on are checked against, with the number of symbols under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SymbolRoot {
    /// Segment index.
    pub segment: u64,
    /// The root.
    pub root: [u8; 32],
    /// First ESI under the root.
    pub first_esi: u32,
    /// Symbols under the root.
    pub count: u32,
}

/// What a reader needs to check any symbol of an object against consensus:
/// the record's segments root, and the spaces the chain opened later. The
/// per-segment root of the committed space is not on chain: the holder sends
/// it with its path to the segments root.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectRoots {
    /// The record's segments root.
    pub segments_root: [u8; 32],
    /// Segments of the object.
    pub segments: u64,
    /// Committed symbols per segment.
    pub symbols_per_segment: u32,
    /// Committed symbols of the last segment; zero when it commits what the
    /// others do.
    #[serde(default)]
    pub tail_symbols: u32,
    /// Spaces opened later, in order.
    pub spaces: Vec<SegmentSpace>,
}

impl ObjectRoots {
    /// The committed symbols of `segment`.
    #[must_use]
    pub const fn space_of(&self, segment: u64) -> u32 {
        let full = self.symbols_per_segment;
        let tail = if self.tail_symbols == 0 {
            full
        } else {
            self.tail_symbols
        };
        Spaces { full, tail }.at(segment, self.segments)
    }

    /// The roots the record alone proves: a reader without the chain's
    /// state checks the committed space, and not a space opened later.
    #[must_use]
    pub fn of_record(record: &ObjectRecord) -> Self {
        Self {
            segments_root: record.segments_root,
            segments: Segmentation::new(record.object_len, &record.profile)
                .map_or(0, |s| s.count()),
            symbols_per_segment: record.symbols_per_segment,
            tail_symbols: record.tail_symbols,
            spaces: Vec::new(),
        }
    }

    /// The root `esi` of `segment` is checked against. For the committed
    /// space, `segment_root` must be proven by `segment_path` against the
    /// segments root; for a later space, the stored root is used and the
    /// path must be empty.
    #[must_use]
    pub fn resolve(
        &self,
        segment: u64,
        esi: u32,
        segment_root: &[u8; 32],
        segment_path: &[PathStep],
    ) -> Option<SymbolRoot> {
        if segment >= self.segments {
            return None;
        }
        let space = self.space_of(segment);
        if esi < space {
            return verify_segment_root(
                &self.segments_root,
                self.segments,
                segment,
                segment_root,
                segment_path,
            )
            .then_some(SymbolRoot {
                segment,
                root: *segment_root,
                first_esi: 0,
                count: space,
            });
        }
        self.spaces
            .iter()
            .find(|s| {
                s.segment == segment
                    && esi >= s.first_esi
                    && u64::from(esi) < u64::from(s.first_esi) + u64::from(s.count)
            })
            .filter(|_| segment_path.is_empty())
            .map(|s| SymbolRoot {
                segment,
                root: s.root,
                first_esi: s.first_esi,
                count: s.count,
            })
    }
}
