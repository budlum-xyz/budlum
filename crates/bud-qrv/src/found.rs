//! What a content leaves behind for later ones to find it by, and which of
//! the contents at hand to lay a new one beside first.

use crate::map::{traces, Traces};
use crate::unpack::{self, Look};
use crate::video::MOST_REFERENCES;

/// Traces one answer carries: a node keeps the smallest 1 024 of a content
/// and is asked with 4 096.
const MOST_TRACES: usize = 4_096;
/// Photographs inside a package that leave a look.
const MOST_LOOKS: usize = 4;

/// The traces of a content and of what its packages hold, and the looks of
/// its photographs.
#[derive(Debug, Clone, Default)]
pub struct LeftBehind {
    traces: Vec<u64>,
    looks: Vec<Look>,
}

impl LeftBehind {
    /// What `content` leaves.
    #[must_use]
    pub fn of(content: &[u8]) -> Self {
        let mut left = traces(content);
        let shelf = unpack::shelf(content);
        if shelf != content {
            left.extend(traces(&shelf));
        }
        left.sort_unstable();
        left.dedup();
        left.truncate(MOST_TRACES);
        let looks = unpack::look(content)
            .map_or_else(|| unpack::looks(content, MOST_LOOKS), |own| vec![own]);
        Self {
            traces: left,
            looks,
        }
    }

    /// The traces, 16 hex digits each: the smallest first.
    #[must_use]
    pub fn traces(&self) -> Vec<String> {
        self.traces.iter().map(|t| format!("{t:016x}")).collect()
    }

    /// The looks, 528 hex digits each.
    #[must_use]
    pub fn looks(&self) -> Vec<String> {
        let hex = |l: &Look| l.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        self.looks.iter().map(hex).collect()
    }
}

/// The contents of `known` in the order a new one is laid beside them: the
/// nearest to `content` by their traces first, at most as many as one video
/// names.
#[must_use]
pub fn nearest_first<'a, T: AsRef<[u8]>>(content: &[u8], known: &'a [T]) -> Vec<&'a [u8]> {
    let order = order(content, known);
    order.iter().map(|i| known[*i].as_ref()).collect()
}

/// [`nearest_first`] as places in `known`.
#[must_use]
pub fn order<T: AsRef<[u8]>>(content: &[u8], known: &[T]) -> Vec<usize> {
    let mut all = Traces::default();
    for (k, i) in known.iter().zip(0u32..) {
        all.add(i, &traces(k.as_ref()));
    }
    let mut order = all.nearest(content);
    order.extend(0..known.len() as u32);
    let mut out: Vec<usize> = Vec::new();
    for i in order.into_iter().map(|i| i as usize) {
        if !out.contains(&i) && out.len() < MOST_REFERENCES {
            out.push(i);
        }
    }
    out
}
