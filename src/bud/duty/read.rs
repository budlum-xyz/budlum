//! What a node reads to open a public object: the object, and what it leans
//! on first. A committee member opens a proposed video this way
//! ([`crate::network::film_duty`]).

use super::super::pipeline::ObjectRecord;
use super::super::registry::{Address, BudRegistry, ObjectKey};
use super::super::segment::Segmentation;
use super::group::MemberSource;
use super::repair::segment_sources;
use std::collections::BTreeSet;

/// The most objects one content is opened from.
const MAX_OPENED: usize = 1_024;

/// One object to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadObject {
    /// Its key and record.
    pub object: (ObjectKey, ObjectRecord),
    /// What it leans on, each earlier in the list.
    pub bases: Vec<ObjectKey>,
    /// Its segments, in order, with their live shares.
    pub segments: Vec<MemberSource>,
}

/// The objects `key` is opened from, in the order they are opened, `key`
/// last. `reader`'s own shares are read first. `None` when one of them is
/// gone or there are too many.
#[must_use]
pub fn read_plan(
    registry: &BudRegistry,
    key: &ObjectKey,
    reader: &Address,
) -> Option<Vec<ReadObject>> {
    let mut out = Vec::new();
    let mut done: BTreeSet<ObjectKey> = BTreeSet::new();
    // An object is met twice: before what it leans on, and after.
    let mut stack = vec![(*key, false)];
    while let Some((at, below_read)) = stack.pop() {
        if done.contains(&at) {
            continue;
        }
        let bases = registry.stands_on(&at);
        if !below_read && !bases.is_empty() {
            if stack.len() > MAX_OPENED {
                return None;
            }
            stack.push((at, true));
            stack.extend(bases.iter().map(|b| (*b, false)));
            continue;
        }
        let view = registry.object_view(&at)?;
        let count = Segmentation::new(view.record.object_len, &view.record.profile)?.count();
        let segments = (0..count)
            .map(|segment| {
                let mut sources = segment_sources(&view, segment, reader);
                sources.sort_by_key(|s| s.first_esi);
                MemberSource {
                    parity: false,
                    segment,
                    sources,
                }
            })
            .collect();
        if out.len() >= MAX_OPENED {
            return None;
        }
        done.insert(at);
        out.push(ReadObject {
            object: (at, view.record.clone()),
            bases,
            segments,
        });
    }
    Some(out)
}
