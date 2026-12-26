//! How long a source lives.
//!
//! A video opens only with what it leans on, so a source must not go before
//! those that lean on it are whole again. The chain sees to that for public
//! objects: it knows the edges and hands a source over instead of deleting
//! it. What is sealed names its sources inside the seal, so there the owner's
//! device keeps the order, with this book:
//!
//! - before a source goes, what leans on it is written again without it;
//! - before a member leaves its owner, it is written to stand alone;
//! - a source is renewed with the longest-lived of what leans on it;
//! - a public source that ends within [`COPY_DAYS`] days is copied;
//! - once in [`LOOK_DAYS`] days the device samples the shares of its sources
//!   and uploads again what a holder does not have.

use crate::client::{share_requests, symbols_from_answer, Share};
use crate::hash::hash_fields_bytes;
use crate::ids::ObjectKey;
use crate::pipeline::ObjectRecord;
use crate::roots::ObjectRoots;
use crate::symbol_items::verify_item;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Days before its end a public source is copied.
pub const COPY_DAYS: u64 = 30;
/// Days between two looks at the shares of a source.
pub const LOOK_DAYS: u64 = 30;

type Digest = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    sources: Vec<Digest>,
    ends: u64,
    /// Somebody else's public object: it ends when its owner lets it.
    foreign: bool,
}

/// What leans on what in one wallet, by the digest of the stored bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Leaning {
    lines: BTreeMap<Digest, Line>,
}

impl Leaning {
    /// A content of the wallet that ends at epoch `ends`.
    pub fn holds(&mut self, stored: Digest, sources: Vec<Digest>, ends: u64) {
        let line = Line {
            sources,
            ends,
            foreign: false,
        };
        self.lines.insert(stored, line);
    }

    /// A public object of somebody else the wallet's contents may lean on.
    pub fn sees(&mut self, stored: Digest, ends: u64) {
        let line = Line {
            sources: Vec::new(),
            ends,
            foreign: true,
        };
        self.lines.entry(stored).or_insert(line);
    }

    /// Whether `stored` opens with nothing but itself.
    #[must_use]
    pub fn is_whole(&self, stored: &Digest) -> bool {
        self.lines.get(stored).is_none_or(|l| l.sources.is_empty())
    }

    /// What is written again before `gone` goes: everything that names it.
    /// What leans on those keeps its bytes, for their contents stay.
    #[must_use]
    pub fn before_it_goes(&self, gone: &Digest) -> Vec<Digest> {
        self.lines
            .iter()
            .filter(|(_, l)| l.sources.contains(gone))
            .map(|(k, _)| *k)
            .collect()
    }

    /// Everything played before `stored`, near and far.
    #[must_use]
    pub fn beneath(&self, stored: &Digest) -> BTreeSet<Digest> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![*stored];
        while let Some(k) = stack.pop() {
            for s in self.lines.get(&k).into_iter().flat_map(|l| &l.sources) {
                if seen.insert(*s) {
                    stack.push(*s);
                }
            }
        }
        seen
    }

    /// What is renewed with `stored` when it is to live until `until`: the
    /// wallet's own sources of it that end before.
    #[must_use]
    pub fn renewed_with(&self, stored: &Digest, until: u64) -> Vec<Digest> {
        self.beneath(stored)
            .into_iter()
            .filter(|k| {
                self.lines
                    .get(k)
                    .is_some_and(|l| !l.foreign && l.ends < until)
            })
            .collect()
    }

    /// The public sources to copy now: they end within `within` epochs of
    /// `now`, and something of the wallet that leans on them does not.
    #[must_use]
    pub fn to_copy(&self, now: u64, within: u64) -> Vec<Digest> {
        let soon = now.saturating_add(within);
        let mut out = BTreeSet::new();
        for (key, line) in self.lines.iter().filter(|(_, l)| !l.foreign) {
            for source in self.beneath(key) {
                let ends = self
                    .lines
                    .get(&source)
                    .filter(|s| s.foreign)
                    .map(|s| s.ends);
                if ends.is_some_and(|e| e <= soon && e < line.ends) {
                    out.insert(source);
                }
            }
        }
        out.into_iter().collect()
    }
}

/// The shares of one segment whose holders do not answer for them: each is
/// asked for one symbol `seed` picks, and the symbol is held to the record.
///
/// `ask` sends a `bud_storageGetSymbols` request and gives its answer.
pub fn unanswered(
    (object, record): (&ObjectKey, &ObjectRecord),
    segment: u64,
    shares: &[Share],
    seed: &[u8; 32],
    ask: &mut dyn FnMut(&Value) -> Option<Value>,
) -> Vec<Share> {
    let roots = ObjectRoots::of_record(record);
    shares
        .iter()
        .filter(|share| {
            let draw = hash_fields_bytes(&[
                b"BDLM_BUD_SOURCE_SAMPLE_V1",
                seed,
                object,
                &segment.to_le_bytes(),
                &share.holder,
                &share.first_esi.to_le_bytes(),
            ]);
            let draw = u32::from_le_bytes([draw[0], draw[1], draw[2], draw[3]]);
            let one = Share {
                first_esi: share.first_esi + draw % share.symbols.max(1),
                symbols: 1,
                ..(*share).clone()
            };
            let held = share_requests(object, &one)
                .next()
                .and_then(|request| ask(&request))
                .is_some_and(|answer| {
                    symbols_from_answer(&answer).0.iter().any(|item| {
                        item.symbol.esi == one.first_esi
                            && verify_item(&roots, record.profile.symbol_size, segment, item)
                                .is_ok()
                    })
                });
            !held
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::share_items;
    use crate::limits::{BudLimits, Profile};
    use crate::params::BudParams;
    use crate::pipeline::{prepare_public_upload, SpacePlan};
    use crate::placement::Durability;
    use crate::wallet_data::{Catalog, CatalogEntry, CatalogOp, EntryVisibility};

    const A: Digest = [1; 32];
    const B: Digest = [2; 32];
    const C: Digest = [3; 32];
    const PUBLIC: Digest = [9; 32];

    /// C is played with B, B with A.
    fn row() -> Leaning {
        let mut l = Leaning::default();
        l.holds(A, vec![], 100);
        l.holds(B, vec![A], 300);
        l.holds(C, vec![B], 200);
        l
    }

    #[test]
    fn a_source_does_not_leave_before_its_dependents_are_whole() {
        let mut l = row();
        assert_eq!(l.before_it_goes(&A), vec![B]);
        assert_eq!(l.before_it_goes(&B), vec![C]);
        assert!(l.before_it_goes(&C).is_empty(), "nothing waits for it");
        // B is written again without A: A goes, and C still opens over B,
        // whose content did not change.
        l.holds(B, vec![], 300);
        assert!(l.before_it_goes(&A).is_empty());
        assert_eq!(l.beneath(&C), BTreeSet::from([B]));
        // A source lives as long as the longest-lived above it.
        let l = row();
        assert_eq!(l.renewed_with(&B, 300), vec![A]);
        assert_eq!(l.renewed_with(&C, 200), vec![A]);
        assert!(l.renewed_with(&C, 100).is_empty());
    }

    fn entry(object: Digest, index: u64) -> CatalogEntry {
        CatalogEntry {
            device: 1,
            index,
            object,
            name: format!("n{index}"),
            kind: "image/png".into(),
            visibility: EntryVisibility::Sealed,
            len: 10,
            nft: None,
        }
    }

    #[test]
    fn a_transferred_nft_opens_with_nothing_but_itself() {
        let mut cat = Catalog::new();
        let leans = |object, name, sources| CatalogOp::Leans {
            object,
            name: [name; 8],
            sources,
        };
        for op in [
            CatalogOp::Add(entry(A, 0)),
            leans(A, 1, vec![]),
            CatalogOp::Add(entry(B, 1)),
            leans(B, 2, vec![A]),
        ] {
            cat.append(1, op).unwrap();
        }
        let edges = |cat: &Catalog| {
            let mut l = Leaning::default();
            for (k, (_, sources)) in cat.view().leaning {
                l.holds(k, sources, 0);
            }
            l
        };
        assert!(!edges(&cat).is_whole(&B), "it waits to be written alone");
        // It is written alone before it goes: under the same key, and over
        // nothing.
        let alone = CatalogEntry {
            object: C,
            ..entry(B, 1)
        };
        let moved = CatalogOp::Move { from: B, to: alone };
        cat.append(1, moved).unwrap();
        assert!(!edges(&cat).is_whole(&C), "a move alone changes no video");
        cat.append(1, leans(C, 2, vec![])).unwrap();
        assert!(edges(&cat).is_whole(&C));
        assert!(edges(&cat).before_it_goes(&A).is_empty());
        // Taking the step back finds what the old video leaned on, and
        // refuses once that is gone.
        assert_eq!(cat.leaned(&B).unwrap().unwrap().1, vec![A]);
        cat.append(1, CatalogOp::Remove { object: A }).unwrap();
        assert!(cat.leaned(&B).is_err());
        // A source written again is the source of what leaned on it.
        let mut cat = Catalog::new();
        for op in [
            CatalogOp::Add(entry(A, 0)),
            leans(A, 1, vec![]),
            CatalogOp::Add(entry(B, 1)),
            leans(B, 2, vec![A]),
            CatalogOp::Move {
                from: A,
                to: CatalogEntry {
                    object: C,
                    ..entry(A, 0)
                },
            },
        ] {
            cat.append(1, op).unwrap();
        }
        assert_eq!(cat.view().leaning.get(&B).unwrap().1, vec![C]);
    }

    #[test]
    fn a_lost_scene_of_a_source_is_uploaded_again() {
        let plan = SpacePlan::of(&Profile::P0, &BudParams::NEW_CHAIN, 0, Durability::Kale).unwrap();
        let content: Vec<u8> = (0..60_000u32).map(|i| (i * i >> 5) as u8).collect();
        let up = prepare_public_upload(&content, &Profile::P0, &BudLimits::TESTNET, plan).unwrap();
        let object = up.record.commitment;
        let count = up.segments[0].len() as u32;
        let share = |holder: u8, first_esi, symbols| Share {
            mobile: false,
            segment: 0,
            first_esi,
            symbols,
            holder: [holder; 32],
        };
        let shares = [share(1, 0, 4), share(2, 4, 4), share(3, 8, count - 8)];
        let answer = |share: &Share, esi: u64| {
            let items: Vec<_> = share_items(&up, share).unwrap().concat();
            let one: Vec<_> = items
                .into_iter()
                .filter(|i| u64::from(i.symbol.esi) == esi)
                .collect();
            serde_json::json!({ "items": one })
        };
        for seed in 0..8u8 {
            let mut asked = 0;
            let lost = unanswered(
                (&object, &up.record),
                0,
                &shares,
                &[seed; 32],
                &mut |request| {
                    asked += 1;
                    let holder = request["holder"].as_str().unwrap();
                    let esi = request["first_esi"].as_u64().unwrap();
                    assert_eq!(request["count"], 1, "one symbol a share");
                    match shares.iter().find(|s| hex::encode(s.holder) == holder) {
                        // The second holder lost its share, the third
                        // answers with bytes that are not the symbol.
                        Some(s) if s.holder[0] == 1 => Some(answer(s, esi)),
                        Some(s) if s.holder[0] == 3 => {
                            let mut a = answer(s, esi).to_string();
                            let at = a.find("\"data").map(|i| i + 12).unwrap();
                            let flipped = if a.as_bytes()[at] == b'1' { "2" } else { "1" };
                            a.replace_range(at..=at, flipped);
                            serde_json::from_str(&a).ok()
                        }
                        _ => None,
                    }
                },
            );
            assert_eq!(asked, 3);
            assert_eq!(lost, shares[1..].to_vec());
        }
        // What is handed out again is what the record binds.
        let again = share_items(&up, &shares[1]).unwrap().concat();
        let roots = ObjectRoots::of_record(&up.record);
        assert_eq!(again.len(), 4);
        for item in &again {
            verify_item(&roots, up.record.profile.symbol_size, 0, item).unwrap();
        }
    }

    #[test]
    fn an_ending_public_source_is_copied_thirty_days_before() {
        let mut l = Leaning::default();
        let within = COPY_DAYS * 24;
        l.sees(PUBLIC, 5_000);
        l.holds(B, vec![PUBLIC], 9_000);
        l.holds(C, vec![B], 9_000);
        assert!(l.to_copy(5_000 - within - 1, within).is_empty());
        assert_eq!(l.to_copy(5_000 - within, within), vec![PUBLIC]);
        // Nothing outlives it: it is left to end.
        let mut l = Leaning::default();
        l.sees(PUBLIC, 5_000);
        l.holds(B, vec![PUBLIC], 4_999);
        assert!(l.to_copy(4_990, within).is_empty());
        // The copy stands in its place.
        l.holds(B, vec![A], 9_000);
        l.holds(A, vec![], 9_000);
        assert!(l.to_copy(4_990, within).is_empty());
    }
}
