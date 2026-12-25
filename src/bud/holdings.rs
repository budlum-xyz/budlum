//! The custody state of one object, and the shares it implies.
//!
//! The chain does not keep a row per (segment, holder). An object keeps:
//!
//! * where its placement was drawn: the epoch, the epoch seed and the digest
//!   of the directory snapshot ([`Placement`]);
//! * one acknowledgment bit per snapshot holder;
//! * the exceptions: holders that missed audits ([`HolderFlag::Suspect`]),
//!   are lost ([`HolderFlag::Lost`]) or were lost and replaced everywhere
//!   ([`HolderFlag::Gone`]), the open audit of each audited holder,
//!   the shares renewed after a loss ([`Renewal`]), and the symbol spaces
//!   opened after the first ran out ([`SegmentSpace`]).
//!
//! Every share is recomputed from that by the placement rule
//! ([`View::live_shares`]). A healthy object therefore costs a constant
//! record, a bitmap and nothing else, however many segments and holders it
//! has.

use super::custody::{
    sub_block_count, verify_segment_root, Audit, CustodyProof, PathStep, ProofContext, ShareRef,
};
use super::params::BudParams;
use super::pipeline::ObjectRecord;
use super::placement::{
    fault_base, place_segment, uneven_shares, Class, Directory, PlacementError, Rule,
    SegmentPlacement, Share, Uneven,
};
use super::segment::{Segmentation, Spaces};
use std::collections::{BTreeMap, BTreeSet};

/// A custodian or account address.
pub type Address = [u8; 32];

/// The state of a holder's shares in one object, where it is not healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HolderFlag {
    /// Audits missed since `since`. The shares still count; one valid proof
    /// clears the flag.
    Suspect {
        /// Epoch of the first miss in the row.
        since: u64,
        /// Misses in the row.
        misses: u64,
    },
    /// Unseen past the class loss time, released, declined or never
    /// acknowledged: the shares are being renewed elsewhere. A reclaim before
    /// a renewal is acknowledged takes the share back.
    Lost {
        /// Epoch the loss became final.
        since: u64,
    },
    /// Lost, and every share it had renewed and acknowledged elsewhere: no
    /// live share of the object is its own. Kept so the object's later renewals go
    /// to validators in good standing first; acknowledging a renewal it is
    /// assigned anyway clears it.
    Gone {
        /// Epoch the loss became final.
        since: u64,
    },
    /// Rule 2: leaving on its own word. The shares stand, are audited and
    /// are paid for until their new holders acknowledge; the leaver hands
    /// the symbols over.
    Releasing {
        /// Epoch of the release.
        since: u64,
        /// Audits missed since, if any: past the class loss time the leaver
        /// is lost as anyone.
        unseen: Option<u64>,
    },
}

/// What the chain reports for one holder of one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ShareHealth {
    /// Assigned, not acknowledged.
    Pending,
    /// Acknowledged and answering.
    Healthy,
    /// Missed audits; still counted.
    Suspect,
    /// Lost; being renewed.
    Lost,
    /// Lost and replaced everywhere; no live share is its own.
    Gone,
    /// Leaving: its shares stand until their new holders acknowledge.
    Releasing,
}

/// An audit waiting for its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OpenAudit {
    /// What the holder must prove.
    pub audit: Audit,
    /// The last epoch a proof is accepted.
    pub deadline: u64,
}

/// Where an object's placement was drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Placement {
    /// The epoch whose seed placed the object.
    pub epoch: u64,
    /// That epoch's seed.
    pub seed: [u8; 32],
    /// Digest of the directory snapshot the placement read.
    pub directory: [u8; 32],
}

/// A share moved to a new holder with fresh symbols after a loss. No symbol
/// travels on chain: the assigned repairer rebuilds the segment off chain
/// and sends the new holder the fresh symbols with their Merkle paths; the
/// new holder checks each against the committed root and acknowledges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Renewal {
    /// Segment index.
    pub segment: u64,
    /// The holder whose share this one replaces.
    pub replaces: Address,
    /// The new share: holder, class and a fresh ESI range.
    pub share: Share,
    /// The holder that rebuilds the segment and sends the symbols.
    pub repairer: Address,
    /// When the new holder was assigned.
    pub assigned_epoch: u64,
    /// Whether the new holder acknowledged. Until then the replaced share
    /// still stands.
    pub acked: bool,
    /// Rule 2: the new holder takes the very symbols the lost one had, so
    /// the segment never runs out of symbols to place.
    #[serde(default)]
    pub same_symbols: bool,
}

impl Renewal {
    /// Whether this renewal takes the place of `share`, a share of the same
    /// segment: the replaced holder's under rule 1, whoever holds the same
    /// symbols under rule 2.
    #[must_use]
    pub fn stands_for(&self, share: &Share) -> bool {
        if self.same_symbols {
            share.first_esi == self.share.first_esi
        } else {
            share.validator == self.replaces
        }
    }
}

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

    /// The roots of `record` with the spaces of `custody`.
    #[must_use]
    pub fn of(record: &ObjectRecord, custody: &Custody) -> Self {
        Self {
            spaces: custody.spaces.clone(),
            ..Self::of_record(record)
        }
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

/// The custody state of one object: a few fixed fields, a bitmap and the
/// exceptions.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Custody {
    /// The epoch the placement is drawn in.
    pub due_epoch: u64,
    /// The drawn placement; `None` until `due_epoch`.
    pub placement: Option<Placement>,
    /// One bit per snapshot holder: acknowledged its first-placement shares.
    pub acks: Vec<u8>,
    /// Holders that are not healthy.
    #[serde(with = "crate::core::map_keys")]
    pub flags: BTreeMap<Address, HolderFlag>,
    /// Open audits, one per holder at most.
    #[serde(with = "crate::core::map_keys")]
    pub audits: BTreeMap<Address, OpenAudit>,
    /// Renewed shares, in the order they were assigned.
    pub renewals: Vec<Renewal>,
    /// Per segment, the next fresh ESI once repairs have moved it.
    pub cursors: BTreeMap<u64, u32>,
    /// Spaces opened after the committed one ran out.
    pub spaces: Vec<SegmentSpace>,
    /// Segments whose space ran out and wait for a new one.
    pub exhausted: BTreeSet<u64>,
    /// Rule 2: the numbers this object is placed by, fixed when it is drawn.
    /// A governed change of the parameters places later objects differently
    /// and never moves the shares of this one.
    #[serde(default)]
    pub uneven: Option<Uneven>,
    /// Rule 2: the acknowledgments of the epoch that placed the object are
    /// in. A first holder without a flag then has its shares, so no bit per
    /// holder is kept.
    #[serde(default)]
    pub settled: bool,
    /// Rule 2: the bytes of holders that are not paid for them now.
    #[serde(default, with = "crate::core::map_keys")]
    pub withheld: BTreeMap<Address, u64>,
    /// Rule 2: what a lost holder earned here since its last answered audit,
    /// for whoever repairs its shares.
    #[serde(default, with = "crate::core::map_keys")]
    pub forfeits: BTreeMap<Address, u64>,
}

impl Custody {
    /// The custody of an object registered to be placed in `due_epoch`.
    #[must_use]
    pub fn new(due_epoch: u64) -> Self {
        Self {
            due_epoch,
            ..Self::default()
        }
    }

    /// The flag of `holder`, if it is not healthy.
    #[must_use]
    pub fn flag(&self, holder: &Address) -> Option<HolderFlag> {
        self.flags.get(holder).copied()
    }

    /// Whether `holder` is lost in this object.
    #[must_use]
    pub fn is_lost(&self, holder: &Address) -> bool {
        matches!(self.flags.get(holder), Some(HolderFlag::Lost { .. }))
    }

    /// Whether `holder` was lost in this object and replaced everywhere.
    #[must_use]
    pub fn is_gone(&self, holder: &Address) -> bool {
        matches!(self.flags.get(holder), Some(HolderFlag::Gone { .. }))
    }

    /// Whether `holder` still answers for its symbols: healthy, or leaving
    /// in good order.
    #[must_use]
    pub fn serves(&self, holder: &Address) -> bool {
        matches!(
            self.flags.get(holder),
            None | Some(HolderFlag::Releasing { unseen: None, .. })
        )
    }

    /// Whether `holder` missed audits in this object.
    #[must_use]
    pub fn is_suspect(&self, holder: &Address) -> bool {
        matches!(self.flags.get(holder), Some(HolderFlag::Suspect { .. }))
    }

    /// The acknowledgment bit of snapshot index `index`.
    #[must_use]
    pub fn acked(&self, index: usize) -> bool {
        self.acks
            .get(index / 8)
            .is_some_and(|b| b & (1 << (index % 8)) != 0)
    }

    /// Set the acknowledgment bit of snapshot index `index`.
    pub fn set_acked(&mut self, index: usize) {
        let byte = index / 8;
        if self.acks.len() <= byte {
            self.acks.resize(byte + 1, 0);
        }
        if let Some(b) = self.acks.get_mut(byte) {
            *b |= 1 << (index % 8);
        }
    }

    /// This function is exposed for the tests in `src/bud/registry.rs`.
    ///
    /// Bytes of the fixed part and the bitmap: what a healthy object costs.
    #[must_use]
    pub const fn base_bytes(&self) -> usize {
        // due epoch, placement (epoch, seed, directory), bitmap.
        8 + 8 + 32 + 32 + self.acks.len()
    }
}

/// One share as it stands now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveShare {
    /// Segment index.
    pub segment: u64,
    /// Holder, class and ESI range.
    pub share: Share,
    /// The renewal the share comes from (index into [`Custody::renewals`]);
    /// `None` for a first-placement share.
    pub renewal: Option<usize>,
    /// Whether the holder acknowledged it.
    pub acked: bool,
}

/// Everything needed to expand an object's custody into its shares.
#[derive(Debug, Clone, Copy)]
pub struct View<'a> {
    /// The record.
    pub record: &'a ObjectRecord,
    /// The custody state.
    pub custody: &'a Custody,
    /// The directory snapshot the placement read.
    pub directory: &'a Directory,
    /// The chain parameters.
    pub params: &'a BudParams,
    /// Holders lost in every object, by the epoch of the loss.
    pub lost_holders: &'a BTreeMap<Address, u64>,
}

impl View<'_> {
    const fn seg(&self) -> Option<Segmentation> {
        Segmentation::new(self.record.object_len, &self.record.profile)
    }

    /// Number of segments.
    #[must_use]
    pub fn segments(&self) -> u64 {
        self.seg().map_or(0, |s| s.count())
    }

    /// Source symbols of `segment`.
    #[must_use]
    pub fn k(&self, segment: u64) -> Option<u32> {
        self.seg()?
            .source_symbols(segment)
            .and_then(|k| u32::try_from(k).ok())
    }

    /// The placement rule over the committed space of `segment`.
    #[must_use]
    pub fn rule(&self, segment: u64) -> Rule {
        let space = self.record.space_of(segment);
        match self.custody.uneven {
            Some(uneven) => Rule::uneven(uneven, space),
            None => Rule::new(&self.params.placement, space),
        }
    }

    /// Whether `holder` is lost here: in this object, or in every one.
    #[must_use]
    pub fn lost(&self, holder: &Address) -> bool {
        self.custody.is_lost(holder)
            || (self.custody.uneven.is_some() && self.lost_holders.contains_key(holder))
    }

    /// Whether `holder` acknowledged its first-placement shares.
    #[must_use]
    pub fn first_acked(&self, holder: &Address) -> bool {
        self.directory.index_of(holder).is_some_and(|i| {
            if self.custody.uneven.is_some() {
                self.custody.settled && !self.custody.is_lost(holder)
            } else {
                self.custody.acked(i)
            }
        })
    }

    fn seed(&self) -> Option<[u8; 32]> {
        self.custody.placement.map(|p| p.seed)
    }

    /// The first placement of `segment`.
    ///
    /// # Errors
    ///
    /// The placement error, or [`PlacementError::EmptySegment`] when the
    /// object is not placed yet or the segment does not exist.
    pub fn first_placement(&self, segment: u64) -> Result<SegmentPlacement, PlacementError> {
        let seed = self.seed().ok_or(PlacementError::EmptySegment)?;
        let k = self.k(segment).ok_or(PlacementError::EmptySegment)?;
        place_segment(
            &seed,
            &self.record.commitment,
            segment,
            k,
            self.directory,
            &self.rule(segment),
        )
    }

    /// Symbols per holder in `segment` when every snapshot holder holds a
    /// share of it: the common case, answered without ranking anyone.
    fn everyone_holds(&self, segment: u64) -> Option<u32> {
        let k = self.k(segment)?;
        let rule = self.rule(segment);
        let full = u32::try_from(self.directory.full_count()).ok()?;
        let mobile = u32::try_from(self.directory.holders().len()).ok()? - full;
        if full < rule.min_full.max(4) || full > rule.max_full {
            return None;
        }
        if let Some(kept) = rule.uneven {
            // Uneven shares differ by holder, and Mobile shares have a room
            // of their own: only an even split over Full holders alone is
            // the same for everyone.
            let u = uneven_shares(full, k, kept.faults);
            let symbols = u.each + u.one_more / full;
            return (full == kept.full && mobile == 0 && u.one_more % full == 0 && symbols > 0)
                .then_some(symbols);
        }
        let (_, s) = fault_base(full, k);
        let base = u64::from(full) * u64::from(s);
        let half = u64::from(rule.space) / 2;
        if base > half {
            return None;
        }
        let room = (half - base) / u64::from(s.max(1));
        (u64::from(mobile) <= room.min(u64::from(rule.max_mobile))).then_some(s)
    }

    /// The live shares of `segment`: the first placement, with every share an
    /// acknowledged renewal replaced swapped for the renewal.
    #[must_use]
    pub fn live_shares(&self, segment: u64) -> Vec<LiveShare> {
        let Ok(first) = self.first_placement(segment) else {
            return Vec::new();
        };
        let mut shares: Vec<LiveShare> = first
            .shares
            .into_iter()
            .map(|share| LiveShare {
                segment,
                share,
                renewal: None,
                acked: self.first_acked(&share.validator),
            })
            .collect();
        for (i, r) in self.custody.renewals.iter().enumerate() {
            if r.segment != segment || !r.acked {
                continue;
            }
            shares.retain(|s| !r.stands_for(&s.share));
            shares.push(LiveShare {
                segment,
                share: r.share,
                renewal: Some(i),
                acked: true,
            });
        }
        shares
    }

    /// Whether `holder` may keep symbol `esi` of `segment`: a live share
    /// covers it, or a renewal assigned to `holder` and not yet acknowledged
    /// does. A new holder stores the rebuilt symbols before it acknowledges,
    /// so its share must admit them while the replaced one still stands.
    #[must_use]
    pub fn admits_symbol(&self, holder: &Address, segment: u64, esi: u32) -> bool {
        let covers = |share: &Share| {
            share.validator == *holder
                && esi >= share.first_esi
                && u64::from(esi) < u64::from(share.first_esi) + u64::from(share.symbols)
        };
        self.live_shares(segment).iter().any(|s| covers(&s.share))
            || self
                .custody
                .renewals
                .iter()
                .any(|r| r.segment == segment && !r.acked && covers(&r.share))
    }

    /// This function is exposed for `BudRegistry::holder_shares` in `src/bud/registry.rs`
    /// (both files define the name, so the idle scan cannot attribute the call)
    /// and for the tests in `src/bud/symbol_protocol.rs`.
    ///
    /// Every live share of `holder`, across segments.
    #[must_use]
    pub fn holder_shares(&self, holder: &Address) -> Vec<LiveShare> {
        (0..self.segments())
            .flat_map(|segment| {
                self.live_shares(segment)
                    .into_iter()
                    .filter(|s| s.share.validator == *holder)
            })
            .collect()
    }

    /// Live symbols per holder over the whole object, with each holder's
    /// class: the first placement minus what acknowledged renewals replaced,
    /// plus those renewals.
    #[must_use]
    pub fn holder_symbols(&self) -> BTreeMap<Address, (Class, u64)> {
        let mut out: BTreeMap<Address, (Class, u64)> = BTreeMap::new();
        let mut replaced: BTreeMap<u64, BTreeSet<Address>> = BTreeMap::new();
        for r in self.custody.renewals.iter().filter(|r| r.acked) {
            replaced.entry(r.segment).or_default().insert(r.replaces);
        }
        // Every segment but the last carries the same `k`, so when the whole
        // directory holds every segment and no renewal replaced anyone, the
        // per-holder sum is a product: the work does not grow with the
        // segment count.
        let n = self.segments();
        if replaced.is_empty() && n > 0 {
            if let (Some(first), Some(last)) = (self.everyone_holds(0), self.everyone_holds(n - 1))
            {
                let per = u64::from(first)
                    .saturating_mul(n - 1)
                    .saturating_add(u64::from(last));
                for h in self.directory.holders() {
                    out.insert(h.address, (h.class, per));
                }
                return out;
            }
        }
        for segment in 0..self.segments() {
            let gone = replaced.get(&segment);
            if let (Some(s), None) = (self.everyone_holds(segment), gone) {
                for h in self.directory.holders() {
                    let e = out.entry(h.address).or_insert((h.class, 0));
                    e.1 = e.1.saturating_add(u64::from(s));
                }
                continue;
            }
            for share in self.live_shares(segment) {
                let e = out
                    .entry(share.share.validator)
                    .or_insert((share.share.class, 0));
                e.1 = e.1.saturating_add(u64::from(share.share.symbols));
            }
        }
        out
    }

    /// The holders of the first placement: every snapshot holder that holds
    /// a share of at least one segment.
    #[must_use]
    pub fn first_holders(&self) -> BTreeSet<Address> {
        let all_hold = (0..self.segments()).all(|s| self.everyone_holds(s).is_some());
        if all_hold {
            return self.directory.holders().iter().map(|h| h.address).collect();
        }
        let mut out = BTreeSet::new();
        for segment in 0..self.segments() {
            if let Ok(p) = self.first_placement(segment) {
                out.extend(p.shares.iter().map(|s| s.validator));
            }
        }
        out
    }

    /// The reader's roots of this object.
    #[must_use]
    pub fn roots(&self) -> ObjectRoots {
        ObjectRoots::of(self.record, self.custody)
    }

    /// The root `esi` of `segment` is under: `None` for the committed space
    /// (proven against the record's segments root), or a space the chain
    /// opened later. With the first ESI and the symbol count of that root.
    #[must_use]
    fn root_of(&self, segment: u64, esi: u32) -> Option<(Option<[u8; 32]>, u32, u32)> {
        let space = self.record.space_of(segment);
        if esi < space {
            return Some((None, 0, space));
        }
        self.custody
            .spaces
            .iter()
            .find(|s| {
                s.segment == segment
                    && esi >= s.first_esi
                    && u64::from(esi) < u64::from(s.first_esi) + u64::from(s.count)
            })
            .map(|s| (Some(s.root), s.first_esi, s.count))
    }

    /// The share as the audit draw sees it: positions under its root.
    #[must_use]
    pub fn share_ref(&self, share: &LiveShare) -> Option<ShareRef> {
        let (_, first, _) = self.root_of(share.segment, share.share.first_esi)?;
        Some(ShareRef {
            segment: share.segment,
            holder: share.share.validator,
            first_position: u64::from(share.share.first_esi - first),
            symbols: u64::from(share.share.symbols),
        })
    }

    /// Whether `proof` answers `audit` under the right root: the segment root
    /// proven against the record's segments root, or a stored space root.
    #[must_use]
    pub fn verify(&self, audit: &Audit, proof: &CustodyProof) -> bool {
        let Some((space_root, first, count)) = self.root_of(proof.segment, proof.esi) else {
            return false;
        };
        if u64::from(proof.esi - first) != proof.position {
            return false;
        }
        let root = if let Some(root) = space_root {
            if root != proof.segment_root || !proof.segment_path.is_empty() {
                return false;
            }
            root
        } else {
            if !verify_segment_root(
                &self.record.segments_root,
                self.segments(),
                proof.segment,
                &proof.segment_root,
                &proof.segment_path,
            ) {
                return false;
            }
            proof.segment_root
        };
        let ctx = ProofContext {
            symbol_root: root,
            symbol_count: u64::from(count),
            sub_blocks: sub_block_count(usize::from(self.record.profile.symbol_size)),
        };
        proof.verify(audit, &ctx).is_ok()
    }

    /// The health of `holder` in this object.
    #[must_use]
    pub fn health(&self, holder: &Address) -> ShareHealth {
        match self.custody.flag(holder) {
            Some(HolderFlag::Lost { .. }) => ShareHealth::Lost,
            Some(HolderFlag::Gone { .. }) => ShareHealth::Gone,
            _ if self.lost(holder) => ShareHealth::Lost,
            Some(
                HolderFlag::Suspect { .. }
                | HolderFlag::Releasing {
                    unseen: Some(_), ..
                },
            ) => ShareHealth::Suspect,
            Some(HolderFlag::Releasing { unseen: None, .. }) => ShareHealth::Releasing,
            None => {
                let first = self.first_acked(holder);
                let renewed = self
                    .custody
                    .renewals
                    .iter()
                    .any(|r| r.share.validator == *holder && r.acked);
                if first || renewed {
                    ShareHealth::Healthy
                } else {
                    ShareHealth::Pending
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::placement::Holder;

    #[test]
    fn the_bitmap_sets_and_reads_one_bit_per_holder() {
        let mut c = Custody::new(3);
        assert!(!c.acked(0));
        c.set_acked(0);
        c.set_acked(9);
        assert!(c.acked(0) && c.acked(9) && !c.acked(8) && !c.acked(100));
        assert_eq!(c.acks.len(), 2);
        assert_eq!(c.base_bytes(), 8 + 8 + 32 + 32 + 2);
        let h = [1u8; 32];
        c.flags.insert(h, HolderFlag::Lost { since: 4 });
        assert!(c.is_lost(&h) && !c.is_suspect(&h));
    }

    #[test]
    fn a_directory_snapshot_digest_covers_every_holder_field() {
        let h = Holder {
            address: [1; 32],
            class: Class::Full,
            quota_bytes: 10,
            domain: 0,
        };
        let a = Directory::new(vec![h]);
        let b = Directory::new(vec![Holder {
            quota_bytes: 11,
            ..h
        }]);
        let c = Directory::new(vec![Holder { domain: 1, ..h }]);
        let d = Directory::new(vec![Holder {
            class: Class::Mobile,
            ..h
        }]);
        assert_ne!(a.digest(), b.digest());
        assert_ne!(a.digest(), c.digest());
        assert_ne!(a.digest(), d.digest());
    }
}
