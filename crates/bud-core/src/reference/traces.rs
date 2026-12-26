//! What a content leaves behind for later ones to find it by, and the index
//! of it.
//!
//! A trace is the smallest hash of the sixteen-byte windows of one scene; a
//! look is a photograph as 16 by 16 greys and its sides. The machine
//! (`bud-qrv traces`) or the machine of a page computes them where the
//! content is open: a node never opens an object, so it cannot. They reach
//! a node by `bud_storageOfferTraces`, and nothing trusts them: an answer
//! only names objects to look at, and the writer keeps what makes its video
//! shorter. The index is one node's own and no part of the state.
//!
//! A content keeps at most [`KEPT`] traces, always its smallest, and a
//! question sends its smallest too, so two contents that share scenes share
//! traces whatever their lengths.
//!
//! Only public content is ever asked about: a sealed one is looked up in the
//! wallet's own ledger, on the device.

use super::ObjectKey;
use bud_codec::jpeg::copy::Look;
use std::collections::{BTreeMap, VecDeque};

/// Traces one content keeps in the index.
const KEPT: usize = 1_024;
/// Traces one question sends.
pub const ASKED: usize = 4_096;
/// Looks one content leaves, and one question sends.
pub const LOOKS: usize = 4;
/// Contents that may leave one trace: one more says nothing.
const SHARED: usize = 8;
/// Traces of all contents together; the oldest content goes first.
const MOST_TRACES: usize = 1 << 21;
/// Looks of all contents together: each question compares with every one.
const MOST_LOOKS: usize = 1 << 14;
/// How far, in sixteenths of a grey step a place, a copy may look from its
/// original: twenty steps.
const STRANGER: u32 = 320;

/// The smallest `most` of `traces`, each once.
///
/// Convenience: the traces kept of a long content; the tests of
/// `crates/bud-core/src/reference/traces.rs` call it too.
#[must_use]
pub(crate) fn smallest(mut traces: Vec<u64>, most: usize) -> Vec<u64> {
    traces.sort_unstable();
    traces.dedup();
    traces.truncate(most);
    traces
}

/// The index of one node, or of one wallet over its own contents.
#[derive(Debug, Clone, Default)]
pub struct TraceIndex {
    who: BTreeMap<u64, Vec<ObjectKey>>,
    left: BTreeMap<ObjectKey, (Vec<u64>, Vec<Look>)>,
    order: VecDeque<ObjectKey>,
    traces: usize,
    looks: usize,
}

impl TraceIndex {
    /// Whether the index knows `object`.
    #[must_use]
    pub fn holds(&self, object: &ObjectKey) -> bool {
        self.left.contains_key(object)
    }

    /// Take what a content left. The first offer of an object stands.
    /// Returns whether it was new.
    pub fn add(&mut self, object: ObjectKey, traces: Vec<u64>, mut looks: Vec<Look>) -> bool {
        let traces = smallest(traces, KEPT);
        looks.truncate(LOOKS);
        if self.holds(&object) || traces.is_empty() && looks.is_empty() {
            return false;
        }
        for t in &traces {
            let who = self.who.entry(*t).or_default();
            if who.len() < SHARED {
                who.push(object);
            }
        }
        self.traces += traces.len();
        self.looks += looks.len();
        self.left.insert(object, (traces, looks));
        self.order.push_back(object);
        while self.traces > MOST_TRACES || self.looks > MOST_LOOKS {
            let Some(oldest) = self.order.front().copied() else {
                break;
            };
            self.remove(&oldest);
        }
        true
    }

    /// Forget a content.
    pub fn remove(&mut self, object: &ObjectKey) {
        let Some((traces, looks)) = self.left.remove(object) else {
            return;
        };
        self.traces -= traces.len();
        self.looks -= looks.len();
        for t in traces {
            if let Some(who) = self.who.get_mut(&t) {
                who.retain(|k| k != object);
                if who.is_empty() {
                    self.who.remove(&t);
                }
            }
        }
        self.order.retain(|k| k != object);
    }

    /// The contents near one that leaves `traces` and `looks`, the nearest
    /// first: photographs a copy may have been made from, then whoever
    /// shares the most traces. One that shares neither a hundredth of the
    /// question nor a tenth of its own is no neighbour.
    #[must_use]
    pub fn near(&self, traces: Vec<u64>, looks: &[Look]) -> Vec<ObjectKey> {
        let traces = smallest(traces, ASKED);
        let mut out: Vec<ObjectKey> = Vec::new();
        for look in looks.iter().take(LOOKS) {
            let mut near: Vec<(u32, u64, ObjectKey)> = self
                .left
                .iter()
                .flat_map(|(key, (_, own))| own.iter().map(move |l| (key, l)))
                .filter_map(|(key, l)| {
                    let (far, _) = l.far(look).filter(|f| f.0 <= STRANGER)?;
                    Some((far, u64::from(l.w) * u64::from(l.h), *key))
                })
                .collect();
            // Of those equally near the largest.
            near.sort_by_key(|(far, size, key)| (*far, u64::MAX - *size, *key));
            for (_, _, key) in near.into_iter().take(2) {
                if !out.contains(&key) {
                    out.push(key);
                }
            }
        }
        let mut count: BTreeMap<ObjectKey, usize> = BTreeMap::new();
        for key in traces.iter().filter_map(|t| self.who.get(t)).flatten() {
            *count.entry(*key).or_default() += 1;
        }
        let mut shared: Vec<(usize, ObjectKey)> = count
            .into_iter()
            .filter(|(key, n)| {
                let own = self.left.get(key).map_or(0, |(t, _)| t.len());
                n * 100 >= traces.len() || n * 10 >= own
            })
            .map(|(key, n)| (n, key))
            .collect();
        shared.sort_by_key(|(n, key)| (usize::MAX - *n, *key));
        for (_, key) in shared {
            if !out.contains(&key) {
                out.push(key);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> ObjectKey {
        [n; 32]
    }

    #[test]
    fn the_one_that_shares_most_comes_first() {
        let mut index = TraceIndex::default();
        assert!(index.add(key(1), (0..100).collect(), Vec::new()));
        assert!(index.add(key(2), (50..150).collect(), Vec::new()));
        assert!(index.add(key(3), (1_000..1_100).collect(), Vec::new()));
        assert!(!index.add(key(1), (5..9).collect(), Vec::new()));
        assert_eq!(index.near((40..150).collect(), &[]), [key(2), key(1)]);
        index.remove(&key(2));
        assert_eq!(index.near((40..150).collect(), &[]), [key(1)]);
        assert!(index.near(vec![7_777], &[]).is_empty());
    }

    #[test]
    fn a_trace_everyone_leaves_names_no_ninth_content() {
        let mut index = TraceIndex::default();
        for n in 0..20 {
            index.add(key(n), vec![7], Vec::new());
        }
        assert_eq!(index.near(vec![7], &[]).len(), SHARED);
    }

    #[test]
    fn long_and_short_contents_keep_the_same_smallest() {
        let long: Vec<u64> = (0..100_000).rev().collect();
        assert_eq!(smallest(long, KEPT), (0..KEPT as u64).collect::<Vec<_>>());
    }
}
