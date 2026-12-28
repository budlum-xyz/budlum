//! Custody rule 2 at any number of objects: what the chain keeps by holder
//! instead of by object.
//!
//! Rule 1 walks the object table every epoch. Rule 2 keeps, beside the
//! objects, one [`CustodyBook`]:
//!
//! * the audit index, from which each epoch draws a fixed number of segments
//!   in proportion to the symbols they place, and the audits open on them;
//! * a score for every audited holder, and the holders whose score lost them
//!   every share they have;
//! * the epoch acknowledgments: one transaction a holder for everything an
//!   epoch placed;
//! * the reward stream: what all objects together unlock an epoch, and the
//!   bytes each holder is paid for.
//!
//! So an epoch step costs what happened in the epoch, and an object at rest
//! costs nothing. The records of rule 1 keep their own path; the two never
//! mix on one object, because an object keeps the rule it was placed by.

use super::super::custody::{Audit, CustodyProof};
use super::super::fees::PRESENCE_PPM_SCALE;
use super::super::holdings::{HolderFlag, LiveShare, OpenAudit, View};
use super::super::placement::{Class, Uneven};
use super::{
    hash_fields_bytes, sub_block_count, Address, BudRegistry, ObjectEntry, ObjectKey, RegistryError,
};
use std::collections::{BTreeMap, BTreeSet};

const DRAW_TAG: &[u8] = b"BDLM_BUD_AUDIT_DRAW_V2";
const RETURN_TAG: &[u8] = b"BDLM_BUD_RETURN_DRAW_V1";
const BOOK_TAG: &[u8] = b"BDLM_BUD_CUSTODY_BOOK_V1";

/// Draws one audited segment may take before the epoch opens one fewer.
const SEGMENT_TRIES: u32 = 8;
/// Draws spent looking for segments an escalated holder keeps.
const ESCALATION_TRIES: u32 = 64;
/// Draws spent looking for the shares a returning holder proves.
const RETURN_TRIES: u32 = 512;
/// Segments whose audit was asked for and paid, waiting for the next epoch.
const MAX_REQUESTS: usize = 4_096;
/// Audits asked for in one epoch of one object: nobody fills the epoch over
/// one object of their own.
const MAX_REQUESTS_PER_OBJECT: usize = 64;
/// The most objects an epoch acknowledgment may leave out.
pub const MAX_ACK_EXCEPTIONS: usize = 1_024;

const PPM: u64 = 1_000_000;

/// An audit opened on a drawn segment.
///
/// Convenience: a row of the audits `sampled_audits_for` reads in
/// `src/bud/registry.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SampledAudit {
    /// The object.
    pub object: ObjectKey,
    /// The holder that answers.
    pub holder: Address,
    /// What it proves.
    pub audit: Audit,
    /// The epoch it was opened in: a holder that misses it is unseen since.
    pub opened: u64,
}

/// A holder's answered audits over the score window, in two slices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Score {
    slice: u64,
    now: (u32, u32),
    before: (u32, u32),
}

impl Score {
    /// Move to `slice`: what is older than the slice before it is forgotten.
    const fn slide(&mut self, slice: u64) {
        if slice > self.slice {
            self.before = if slice == self.slice + 1 {
                self.now
            } else {
                (0, 0)
            };
            self.now = (0, 0);
            self.slice = slice;
        }
    }

    /// Audits asked and answered as of `slice`.
    #[must_use]
    pub const fn at(mut self, slice: u64) -> (u32, u32) {
        self.slide(slice);
        (
            self.now.0.saturating_add(self.before.0),
            self.now.1.saturating_add(self.before.1),
        )
    }

    const fn count(&mut self, slice: u64, answered: bool) {
        self.slide(slice);
        self.now.0 = self.now.0.saturating_add(1);
        self.now.1 = self.now.1.saturating_add(answered as u32);
    }
}

/// Where the sweep over the objects of lost holders stands.
///
/// Convenience: a field of the `book` of `src/bud/registry.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Sweep {
    /// The last object visited; `None` at the start.
    pub after: Option<ObjectKey>,
    /// A holder was lost after the pass began, so another follows.
    pub again: bool,
}

/// What rule 2 keeps beside the objects. All of it is consensus state.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CustodyBook {
    /// Objects by size class: class `c` holds those of `2^c` to `2^(c+1) - 1`
    /// segments. The order inside a class is part of the state, since draws
    /// read it.
    pub(super) audit_index: Vec<Vec<ObjectKey>>,
    /// Open audits by `(deadline, number)`.
    #[serde(with = "crate::core::map_keys")]
    pub(super) audits: BTreeMap<(u64, u32), SampledAudit>,
    /// Audits asked for, opened with the next epoch's seed.
    pub(super) requests: BTreeSet<(ObjectKey, u64)>,
    #[serde(with = "crate::core::map_keys")]
    pub(super) scores: BTreeMap<Address, Score>,
    /// Holders lost in every object, with the epoch of the loss.
    #[serde(with = "crate::core::map_keys")]
    pub(super) lost: BTreeMap<Address, u64>,
    pub(super) sweep: Option<Sweep>,
    /// Objects the sweep takes before its own order.
    pub(super) front: BTreeSet<ObjectKey>,
    /// The last object whose waiting renewals an epoch step looked at.
    pub(super) renewed_to: Option<ObjectKey>,
    /// `(holder, epoch)` to the objects of that epoch it does not have.
    #[serde(with = "crate::core::map_keys")]
    pub(super) epoch_acks: BTreeMap<([u8; 32], u64), Vec<ObjectKey>>,
    /// Atoms every object together unlocks an epoch.
    pub(super) rate: u64,
    /// What leaves the rate after the epoch it is keyed by.
    pub(super) rate_ends: BTreeMap<u64, u64>,
    /// Atoms the next epoch pays on top of the rate: remainders, requested
    /// audits, penalties.
    pub(super) extra: u64,
    /// Bytes each holder is paid for.
    #[serde(with = "crate::core::map_keys")]
    pub(super) held: BTreeMap<Address, u64>,
    /// Bytes whose holders are not paid for them now.
    pub(super) withheld_total: u64,
    /// Rewards that wait for the holder's next answered audit.
    #[serde(with = "crate::core::map_keys")]
    pub(super) accrued: BTreeMap<Address, u64>,
    /// How full the network was when the epoch opened, in ppm of what Full
    /// holders offer: every fee of the epoch is priced by it.
    pub(super) filled_ppm: u32,
}

impl CustodyBook {
    /// The digest the registry root folds. An empty book folds nothing.
    pub(super) fn digest(&self) -> [u8; 32] {
        // No field fails to encode. If one ever did, the root would still
        // tell two books apart.
        let bytes = bincode::serialize(self).unwrap_or_else(|_| format!("{self:?}").into_bytes());
        hash_fields_bytes(&[BOOK_TAG, &bytes])
    }

    fn put(map: &mut BTreeMap<Address, u64>, holder: Address, amount: u64) {
        if amount > 0 {
            let at = map.entry(holder).or_insert(0);
            *at = at.saturating_add(amount);
        }
    }

    fn cut(map: &mut BTreeMap<Address, u64>, holder: &Address, amount: u64) {
        if let Some(at) = map.get_mut(holder) {
            *at = at.saturating_sub(amount);
            if *at == 0 {
                map.remove(holder);
            }
        }
    }

    /// The weight of the audit index: an object of class `c` counts
    /// `2^(c+1)`, the most segments it may have.
    fn weight(&self) -> u128 {
        self.audit_index
            .iter()
            .enumerate()
            .map(|(c, list)| (list.len() as u128) << (c + 1))
            .fold(0, u128::saturating_add)
    }

    /// The object at `at` of the weighted index, with its class.
    fn object_at(&self, mut at: u128) -> Option<(ObjectKey, u32)> {
        for (c, list) in self.audit_index.iter().enumerate() {
            let class = (list.len() as u128) << (c + 1);
            if at < class {
                let place = usize::try_from(at >> (c + 1)).ok()?;
                return Some((*list.get(place)?, u32::try_from(c).ok()?));
            }
            at -= class;
        }
        None
    }
}

/// The node-local places of the book's rows: rebuilt from the book and the
/// objects, never part of the state root.
#[derive(Debug, Clone, Default)]
pub(super) struct BookPlaces {
    /// Objects placed by rule 1, which the per-object steps still walk.
    pub(super) rule_1: BTreeSet<ObjectKey>,
    /// An object's `(class, place)` in the audit index.
    slot: BTreeMap<ObjectKey, (usize, usize)>,
    /// The open audits of each holder.
    by_holder: BTreeMap<Address, BTreeSet<(u64, u32)>>,
    /// Objects placed in an epoch and not settled.
    placed_in: BTreeMap<u64, BTreeSet<ObjectKey>>,
    /// Objects with a lost or leaving holder, or a renewal waiting.
    pub(super) unsettled: BTreeSet<ObjectKey>,
    /// Holders missing audits, by the epoch they are lost at.
    loss_due: BTreeMap<u64, BTreeSet<(ObjectKey, Address)>>,
    /// Live objects by the directory snapshot that placed them.
    snapshot_uses: BTreeMap<[u8; 32], u64>,
}

fn draw(tag: &[u8], seed: &[u8; 32], fields: &[&[u8]]) -> u64 {
    let mut all: Vec<&[u8]> = vec![tag, seed];
    all.extend_from_slice(fields);
    let h = hash_fields_bytes(&all);
    let mut b = [0u8; 8];
    b.copy_from_slice(h.get(..8).unwrap_or(&[0; 8]));
    u64::from_le_bytes(b)
}

fn class_of(segments: u64) -> usize {
    usize::try_from(segments.max(1).ilog2()).unwrap_or(0)
}

/// `part` of `whole` of `amount`, rounded down.
fn share_of(amount: u64, part: u64, whole: u64) -> u64 {
    if whole == 0 {
        return 0;
    }
    let part = part.min(whole);
    u64::try_from(u128::from(amount) * u128::from(part) / u128::from(whole)).unwrap_or(amount)
}

/// Whether `flag` stops the pay of its holder.
const fn unpaid(flag: Option<&HolderFlag>) -> bool {
    !matches!(
        flag,
        None | Some(HolderFlag::Releasing { unseen: None, .. })
    )
}

const fn waits(flag: &HolderFlag) -> bool {
    matches!(flag, HolderFlag::Lost { .. } | HolderFlag::Releasing { .. })
}

impl BudRegistry {
    // ---- node-local places -------------------------------------------------

    /// Rebuild the local places from the state.
    pub(super) fn rebuild_places(&mut self) {
        let mut p = BookPlaces::default();
        for (c, list) in self.book.audit_index.iter().enumerate() {
            for (i, key) in list.iter().enumerate() {
                p.slot.insert(*key, (c, i));
            }
        }
        for (at, a) in &self.book.audits {
            p.by_holder.entry(a.holder).or_default().insert(*at);
        }
        for (key, obj) in self.objects.iter() {
            if let Some(placement) = obj.custody.placement {
                *p.snapshot_uses.entry(placement.directory).or_insert(0) += 1;
                if obj.custody.uneven.is_some() && !obj.custody.settled {
                    p.placed_in.entry(placement.epoch).or_default().insert(*key);
                }
            }
            if obj.custody.uneven.is_none() {
                p.rule_1.insert(*key);
            }
        }
        self.local.places = p;
        let keys: Vec<ObjectKey> = self.objects.keys().copied().collect();
        for key in keys {
            self.note_unsettled(&key);
            let suspects: Vec<Address> = self
                .objects
                .get(&key)
                .filter(|o| o.custody.uneven.is_some())
                .map(|o| o.custody.flags.keys().copied().collect())
                .unwrap_or_default();
            for h in suspects {
                self.note_loss_due(&key, &h);
            }
        }
    }

    /// Keep `key` among the objects with renewals to look at, or take it out.
    pub(super) fn note_unsettled(&mut self, key: &ObjectKey) {
        let open = self.objects.get(key).is_some_and(|o| {
            o.custody.uneven.is_some()
                && (o.custody.flags.values().any(waits)
                    || o.custody.renewals.iter().any(|r| !r.acked))
        });
        if open {
            self.local.places.unsettled.insert(*key);
        } else {
            self.local.places.unsettled.remove(key);
        }
    }

    fn note_loss_due(&mut self, key: &ObjectKey, holder: &Address) {
        let due = {
            let Some(obj) = self.objects.get(key) else {
                return;
            };
            let since = match obj.custody.flags.get(holder) {
                Some(
                    HolderFlag::Suspect { since, .. }
                    | HolderFlag::Releasing {
                        unseen: Some(since),
                        ..
                    },
                ) => *since,
                _ => return,
            };
            let audit = self.params.audit_epochs();
            let class = self
                .view(obj)
                .map_or(Class::Full, |v| Self::holder_class(&v, holder));
            since.saturating_add(match class {
                Class::Full => audit.full_loss,
                Class::Mobile => audit.mobile_loss,
            })
        };
        self.local
            .places
            .loss_due
            .entry(due)
            .or_default()
            .insert((*key, *holder));
    }

    pub(super) fn note_placed(&mut self, key: &ObjectKey, epoch: u64, directory: [u8; 32]) {
        *self
            .local
            .places
            .snapshot_uses
            .entry(directory)
            .or_insert(0) += 1;
        if self
            .objects
            .get(key)
            .is_some_and(|o| o.custody.uneven.is_some())
        {
            self.local
                .places
                .placed_in
                .entry(epoch)
                .or_default()
                .insert(*key);
        }
    }

    /// Forget directory snapshots no live object was placed under.
    pub(super) fn prune_snapshots(&mut self) {
        let uses = &self.local.places.snapshot_uses;
        self.snapshots.retain(|d, _| uses.contains_key(d));
    }

    /// `entry` left the object table: take it out of every count.
    pub(super) fn forget_object(&mut self, key: &ObjectKey, entry: &ObjectEntry) {
        self.local.places.rule_1.remove(key);
        self.local.places.unsettled.remove(key);
        self.book.front.remove(key);
        if let Some(p) = entry.custody.placement {
            if let Some(n) = self.local.places.snapshot_uses.get_mut(&p.directory) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.local.places.snapshot_uses.remove(&p.directory);
                }
            }
            if let Some(set) = self.local.places.placed_in.get_mut(&p.epoch) {
                set.remove(key);
            }
        }
        if entry.custody.uneven.is_none() {
            return;
        }
        self.unindex(key);
        if entry.custody.settled {
            let held = self.held_in(entry);
            for (h, bytes) in held {
                match entry.custody.withheld.get(&h) {
                    Some(b) => {
                        self.book.withheld_total = self.book.withheld_total.saturating_sub(*b);
                    }
                    None => CustodyBook::cut(&mut self.book.held, &h, bytes),
                }
            }
        }
        let forfeits = entry
            .custody
            .forfeits
            .values()
            .fold(0u64, |a, b| a.saturating_add(*b));
        self.pay_pool(forfeits);
    }

    // ---- the audit index ---------------------------------------------------

    fn index(&mut self, key: &ObjectKey) {
        if self.local.places.slot.contains_key(key) {
            return;
        }
        let Some(segments) = self.object_view(key).map(|v| v.segments()) else {
            return;
        };
        let c = class_of(segments);
        if self.book.audit_index.len() <= c {
            self.book.audit_index.resize(c + 1, Vec::new());
        }
        if let Some(list) = self.book.audit_index.get_mut(c) {
            self.local.places.slot.insert(*key, (c, list.len()));
            list.push(*key);
        }
    }

    fn unindex(&mut self, key: &ObjectKey) {
        let Some((c, i)) = self.local.places.slot.remove(key) else {
            return;
        };
        let Some(list) = self.book.audit_index.get_mut(c) else {
            return;
        };
        if i < list.len() {
            list.swap_remove(i);
        }
        if let Some(moved) = list.get(i) {
            self.local.places.slot.insert(*moved, (c, i));
        }
        while self.book.audit_index.last().is_some_and(Vec::is_empty) {
            self.book.audit_index.pop();
        }
    }

    /// One try at drawing a segment: an object by its class weight, kept with
    /// the chance its segment count has in the class, a segment of it, and
    /// the last segment kept with the share of a full one's symbols it
    /// places. So every placed symbol is as likely as any other.
    fn try_segment(&self, seed: &[u8; 32], what: &[u8], attempt: u32) -> Option<(ObjectKey, u64)> {
        let weight = self.book.weight();
        if weight == 0 {
            return None;
        }
        let at = attempt.to_le_bytes();
        let pick = |n: u8| draw(DRAW_TAG, seed, &[what, &at, &[n]]);
        let wide = (u128::from(pick(0)) << 64) | u128::from(pick(1));
        let (key, class) = self.book.object_at(wide % weight)?;
        let obj = self.objects.get(&key)?;
        let view = self.view(obj)?;
        let segments = view.segments();
        // The place inside the class width names the segment and rejects at
        // once: a place past the last segment is a miss.
        let segment = pick(2) % (2u64 << class);
        if segment >= segments {
            return None;
        }
        if segment + 1 == segments && segments > 1 {
            let u = obj.custody.uneven?;
            let full = placed_symbols(&view, &u, 0);
            let tail = placed_symbols(&view, &u, segment);
            if pick(3) % full.max(1) >= tail {
                return None;
            }
        }
        Some((key, segment))
    }

    // ---- open audits -------------------------------------------------------

    fn open_sampled(&mut self, row: SampledAudit, window: u64) {
        let deadline = row.opened.saturating_add(window);
        let number = self
            .book
            .audits
            .range((deadline, 0)..=(deadline, u32::MAX))
            .next_back()
            .map_or(0, |((_, n), _)| n.saturating_add(1));
        self.book.audits.insert((deadline, number), row);
        self.local
            .places
            .by_holder
            .entry(row.holder)
            .or_default()
            .insert((deadline, number));
    }

    fn close_sampled(&mut self, at: (u64, u32)) -> Option<SampledAudit> {
        let row = self.book.audits.remove(&at)?;
        if let Some(set) = self.local.places.by_holder.get_mut(&row.holder) {
            set.remove(&at);
            if set.is_empty() {
                self.local.places.by_holder.remove(&row.holder);
            }
        }
        Some(row)
    }

    fn audit_open_on(&self, key: &ObjectKey, segment: u64, holder: &Address) -> bool {
        self.local
            .places
            .by_holder
            .get(holder)
            .into_iter()
            .flatten()
            .filter_map(|at| self.book.audits.get(at))
            .any(|a| a.object == *key && a.audit.segment == segment)
    }

    /// Open an audit of `share` with this epoch's seed, unless its holder is
    /// lost, has not acknowledged it, or already answers for that segment.
    fn audit_share(&mut self, key: &ObjectKey, share: &LiveShare, epoch: u64) -> bool {
        let holder = share.share.validator;
        let row = {
            let Some(obj) = self.objects.get(key) else {
                return false;
            };
            let Some(view) = self.view(obj) else {
                return false;
            };
            if !share.acked || view.lost(&holder) || self.audit_open_on(key, share.segment, &holder)
            {
                return false;
            }
            let Some(r) = view.share_ref(share).filter(|r| r.symbols > 0) else {
                return false;
            };
            let subs = sub_block_count(usize::from(obj.record.profile.symbol_size));
            let segment = share.segment.to_le_bytes();
            let first = share.share.first_esi.to_le_bytes();
            let pick = |n: u8| {
                draw(
                    DRAW_TAG,
                    &self.epoch_seed,
                    &[b"symbol", key, &segment, &first, &holder, &[n]],
                )
            };
            SampledAudit {
                object: *key,
                holder,
                audit: Audit {
                    segment: share.segment,
                    position: r.first_position + pick(0) % r.symbols,
                    sub_block: pick(1) % subs.max(1),
                },
                opened: epoch,
            }
        };
        let audit = self.params.audit_epochs();
        let window = match share.share.class {
            Class::Full => audit.full_window,
            Class::Mobile => audit.mobile_window,
        };
        self.open_sampled(row, window);
        true
    }

    /// Audit every Full holder of a segment and, when `sample` says so, only
    /// that share of its Mobile holders.
    fn audit_segment(
        &mut self,
        key: &ObjectKey,
        segment: u64,
        sample: Option<u32>,
        epoch: u64,
    ) -> usize {
        let Some((shares, lost, faults)) = self.objects.get(key).and_then(|o| {
            let view = self.view(o)?;
            let shares = view.live_shares(segment);
            let lost = shares
                .iter()
                .filter(|s| {
                    // One already on its way elsewhere needs no second
                    // visit: it would keep others from their first.
                    let moving = o.custody.renewals.iter().any(|r| {
                        !r.acked && r.segment == segment && r.replaces == s.share.validator
                    });
                    view.lost(&s.share.validator) && !moving
                })
                .count();
            Some((shares, lost, o.custody.uneven.map_or(0, |u| u.faults)))
        }) else {
            return 0;
        };
        // More than half of what the segment can lose is gone: its object
        // does not wait for the sweep's order.
        if u64::try_from(lost).unwrap_or(u64::MAX).saturating_mul(2) > u64::from(faults) {
            self.book.front.insert(*key);
        }
        let at = segment.to_le_bytes();
        let mut opened = 0;
        for share in shares {
            if let (Class::Mobile, Some(ppm)) = (share.share.class, sample) {
                let pick = draw(
                    DRAW_TAG,
                    &self.epoch_seed,
                    &[b"mobile", key, &at, &share.share.validator],
                );
                if pick % PPM >= u64::from(ppm) {
                    continue;
                }
            }
            opened += usize::from(self.audit_share(key, &share, epoch));
        }
        opened
    }

    /// Draw this epoch's audits. Their number follows the sampled segments
    /// and the holders that miss audits, never the number of objects.
    /// Returns how many opened.
    pub(super) fn sample_audits(&mut self, epoch: u64, recheck: &[(ObjectKey, u64, Address)]) {
        let audit = self.params.audit;
        let seed = self.epoch_seed;
        for n in 0..audit.segments_per_epoch {
            let what = [b"segment".as_slice(), &n.to_le_bytes()].concat();
            let hit = (0..SEGMENT_TRIES).find_map(|t| self.try_segment(&seed, &what, t));
            if let Some((key, segment)) = hit {
                self.audit_segment(&key, segment, Some(audit.mobile_sample_ppm), epoch);
            }
        }
        for (key, segment) in std::mem::take(&mut self.book.requests) {
            self.audit_segment(&key, segment, None, epoch);
        }
        // A holder that missed an audit answers for the same share again at
        // once: at any number of objects it clears itself, or is lost, on
        // that share.
        for (key, segment, holder) in recheck {
            self.audit_holder(key, *segment, holder, epoch);
        }
        let slice = epoch / self.params.score_slice_epochs();
        let shaky: Vec<Address> = self
            .book
            .scores
            .iter()
            .filter(|(h, s)| {
                let (asked, answered) = s.at(slice);
                answered < asked && !self.book.lost.contains_key(*h)
            })
            .map(|(h, _)| *h)
            .collect();
        for holder in shaky {
            let what = [b"escalate".as_slice(), &holder].concat();
            let mut opened = 0;
            for t in 0..ESCALATION_TRIES {
                if opened >= audit.escalation_audits {
                    break;
                }
                if let Some((key, segment)) = self.try_segment(&seed, &what, t) {
                    opened += u32::from(self.audit_holder(&key, segment, &holder, epoch));
                }
            }
        }
    }

    fn audit_holder(
        &mut self,
        key: &ObjectKey,
        segment: u64,
        holder: &Address,
        epoch: u64,
    ) -> bool {
        let share = self.object_view(key).and_then(|v| {
            v.live_shares(segment)
                .into_iter()
                .find(|s| s.share.validator == *holder)
        });
        share.is_some_and(|s| self.audit_share(key, &s, epoch))
    }

    /// `RequestAudit`: every holder of `segment` answers for it, with the
    /// seed of the next epoch, which nobody knows when the request is made.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadRecord`] when the object is not placed under rule
    /// 2, the segment does not exist, or the audit was already asked for.
    pub fn request_audit(&mut self, key: &ObjectKey, segment: u64) -> Result<(), RegistryError> {
        let fee = self.request_fee(key, segment)?;
        if self.book.requests.contains(&(*key, segment)) {
            return Err(RegistryError::BadRecord("this audit is already asked for"));
        }
        let of_object = self
            .book
            .requests
            .range((*key, 0)..=(*key, u64::MAX))
            .count();
        if self.book.requests.len() >= MAX_REQUESTS || of_object >= MAX_REQUESTS_PER_OBJECT {
            return Err(RegistryError::BadRecord("the epoch takes no more requests"));
        }
        self.book.requests.insert((*key, segment));
        self.book.extra = self.book.extra.saturating_add(fee);
        Ok(())
    }

    /// What a requested audit of `segment` costs: the fee of one audit for
    /// each of its holders.
    ///
    /// # Errors
    ///
    /// As [`Self::request_audit`].
    pub fn request_fee(&self, key: &ObjectKey, segment: u64) -> Result<u64, RegistryError> {
        let obj = self.objects.get(key).ok_or(RegistryError::UnknownObject)?;
        if !obj.custody.settled {
            return Err(RegistryError::BadRecord(
                "only an acknowledged rule 2 object takes an audit request",
            ));
        }
        let view = self
            .view(obj)
            .filter(|v| segment < v.segments())
            .ok_or(RegistryError::BadRecord("no such segment"))?;
        let holders = u64::try_from(view.live_shares(segment).len()).unwrap_or(u64::MAX);
        Ok(self.params.audit.request_fee.saturating_mul(holders))
    }

    /// Whether `holder` keeps an acknowledged share of `segment`: one whose
    /// share moved on answers nothing for it.
    fn keeps_acked(view: &View<'_>, holder: &Address, segment: u64) -> bool {
        view.live_shares(segment)
            .iter()
            .any(|s| s.acked && s.share.validator == *holder)
    }

    /// The open audits `holder` can still answer under rule 2. One of a share
    /// that moved on since is left out: it would fail the holder's whole
    /// message.
    pub(super) fn sampled_audits_for(&self, holder: &Address) -> Vec<(ObjectKey, Audit, u64)> {
        self.local
            .places
            .by_holder
            .get(holder)
            .into_iter()
            .flatten()
            .filter_map(|at| self.book.audits.get(at).map(|a| (a.object, a.audit, at.0)))
            .filter(|(key, audit, _)| {
                self.object_view(key)
                    .is_some_and(|view| Self::keeps_acked(&view, holder, audit.segment))
            })
            .collect()
    }

    /// `CustodyAnswers`: check the proof of each `(object, segment)` against
    /// its open audit; the good ones close it. All or nothing. Without
    /// `proofs` the answers of a finalized block whose witness was pruned
    /// are replayed. Returns the number answered.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadProof`] for an answer without an open audit of
    /// the holder, an order that is not strictly ascending, or a proof that
    /// does not verify. The registry is unchanged.
    pub fn answer_audits(
        &mut self,
        holder: &Address,
        answers: &[(ObjectKey, u64)],
        proofs: Option<&[CustodyProof]>,
        epoch: u64,
    ) -> Result<usize, RegistryError> {
        let ordered = answers.windows(2).all(|w| matches!(w, [a, b] if a < b));
        if answers.is_empty()
            || !ordered
            || proofs.is_some_and(|proofs| proofs.len() != answers.len())
        {
            return Err(RegistryError::BadProof);
        }
        let mut hits = Vec::with_capacity(answers.len());
        for (i, (key, segment)) in answers.iter().enumerate() {
            let (at, open) = self
                .sampled_audit(holder, key, *segment)
                .filter(|(_, a)| epoch <= a.deadline)
                .ok_or(RegistryError::BadProof)?;
            let view = self.object_view(key).ok_or(RegistryError::UnknownObject)?;
            let owns = Self::keeps_acked(&view, holder, *segment);
            let good = proofs.is_none_or(|p| {
                p.get(i)
                    .is_some_and(|proof| view.verify(&open.audit, proof))
            });
            if !owns || !good {
                return Err(RegistryError::BadProof);
            }
            hits.push(at);
        }
        for at in &hits {
            self.answered(*at, epoch);
        }
        Ok(hits.len())
    }

    /// The open audit of `segment` of `key` that `holder` answers.
    fn sampled_audit(
        &self,
        holder: &Address,
        key: &ObjectKey,
        segment: u64,
    ) -> Option<((u64, u32), OpenAudit)> {
        self.local
            .places
            .by_holder
            .get(holder)?
            .iter()
            .find_map(|at| {
                let a = self.book.audits.get(at)?;
                (a.object == *key && a.audit.segment == segment).then_some((
                    *at,
                    OpenAudit {
                        audit: a.audit,
                        deadline: at.0,
                    },
                ))
            })
    }

    /// `holder` answered the audit at `at`: its score counts it, its rewards
    /// that waited are its own, and a missed audit of that object is made up.
    fn answered(&mut self, at: (u64, u32), epoch: u64) {
        let Some(row) = self.close_sampled(at) else {
            return;
        };
        let slice = epoch / self.params.score_slice_epochs();
        self.book
            .scores
            .entry(row.holder)
            .or_default()
            .count(slice, true);
        if let Some(amount) = self.book.accrued.remove(&row.holder) {
            self.vest(row.holder, amount);
        }
        let flag = self
            .objects
            .get(&row.object)
            .and_then(|o| o.custody.flag(&row.holder));
        match flag {
            Some(HolderFlag::Suspect { .. }) => self.set_flag(&row.object, row.holder, None),
            Some(HolderFlag::Releasing {
                since,
                unseen: Some(_),
            }) => self.set_flag(
                &row.object,
                row.holder,
                Some(HolderFlag::Releasing {
                    since,
                    unseen: None,
                }),
            ),
            _ => {}
        }
    }

    /// Close the audits whose window ended before `epoch`: each is a miss of
    /// its holder in that object and in its score, and a score below the
    /// floor loses the holder everywhere. Returns the shares to ask for
    /// again.
    pub(super) fn close_sampled_windows(&mut self, epoch: u64) -> Vec<(ObjectKey, u64, Address)> {
        let ended: Vec<(u64, u32)> = self
            .book
            .audits
            .range(..(epoch, 0))
            .map(|(at, _)| *at)
            .collect();
        let slice = epoch / self.params.score_slice_epochs();
        let mut again = Vec::new();
        let mut missed: BTreeSet<Address> = BTreeSet::new();
        for at in ended {
            let Some(row) = self.close_sampled(at) else {
                continue;
            };
            let (key, holder) = (row.object, row.holder);
            // An audit of a share that moved on or of an object that ended
            // asks nobody anything.
            let Some(obj) = self.objects.get(&key) else {
                continue;
            };
            let holds = self.view(obj).is_some_and(|v| {
                !v.lost(&holder)
                    && v.live_shares(row.audit.segment)
                        .iter()
                        .any(|s| s.share.validator == holder)
            });
            if !holds {
                continue;
            }
            let next = match obj.custody.flags.get(&holder) {
                Some(HolderFlag::Releasing { since, unseen }) => HolderFlag::Releasing {
                    since: *since,
                    unseen: Some(unseen.unwrap_or(row.opened)),
                },
                Some(HolderFlag::Suspect { since, misses }) => HolderFlag::Suspect {
                    since: *since,
                    misses: misses.saturating_add(1),
                },
                _ => HolderFlag::Suspect {
                    since: row.opened,
                    misses: 1,
                },
            };
            self.set_flag(&key, holder, Some(next));
            self.book
                .scores
                .entry(holder)
                .or_default()
                .count(slice, false);
            missed.insert(holder);
            again.push((key, row.audit.segment, holder));
        }
        let audit = self.params.audit;
        for holder in missed {
            let (asked, answered) = self
                .book
                .scores
                .get(&holder)
                .map_or((0, 0), |s| s.at(slice));
            if asked >= audit.score_min_asked
                && u64::from(answered) * PPM < u64::from(audit.score_floor_ppm) * u64::from(asked)
            {
                self.lose_holder(holder, epoch);
            }
        }
        // A score nobody added to for a whole window says nothing.
        self.book
            .scores
            .retain(|_, s| slice <= s.slice.saturating_add(1));
        again
    }

    /// `holder` keeps too little of what it says: it is lost in every
    /// object, at once and without visiting one.
    fn lose_holder(&mut self, holder: Address, epoch: u64) {
        if self.book.lost.contains_key(&holder) {
            return;
        }
        self.book.lost.insert(holder, epoch);
        let open: Vec<(u64, u32)> = self
            .local
            .places
            .by_holder
            .get(&holder)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        for at in open {
            self.close_sampled(at);
        }
        match &mut self.book.sweep {
            Some(s) => s.again = true,
            None => {
                self.book.sweep = Some(Sweep {
                    after: None,
                    again: false,
                });
            }
        }
    }

    /// Whether `holder` is lost in every object.
    #[must_use]
    pub fn is_lost_everywhere(&self, holder: &Address) -> bool {
        self.book.lost.contains_key(holder)
    }

    /// Write down the losses whose time came: holders that missed an audit
    /// and answered none of that object since.
    pub(super) fn lose_the_unseen(&mut self, epoch: u64) {
        while let Some(entry) = self.local.places.loss_due.first_entry() {
            if *entry.key() > epoch {
                break;
            }
            let due = *entry.key();
            for (key, holder) in entry.remove() {
                // The entry may be old: the holder answered since.
                let still = self.objects.get(&key).is_some_and(|o| {
                    let since = match o.custody.flags.get(&holder) {
                        Some(
                            HolderFlag::Suspect { since, .. }
                            | HolderFlag::Releasing {
                                unseen: Some(since),
                                ..
                            },
                        ) => *since,
                        _ => return false,
                    };
                    let audit = self.params.audit_epochs();
                    let class = self
                        .view(o)
                        .map_or(Class::Full, |v| Self::holder_class(&v, &holder));
                    let limit = match class {
                        Class::Full => audit.full_loss,
                        Class::Mobile => audit.mobile_loss,
                    };
                    since.saturating_add(limit) <= due.max(epoch)
                });
                if still {
                    self.set_flag(&key, holder, Some(HolderFlag::Lost { since: epoch }));
                }
            }
        }
    }

    // ---- the sweep ---------------------------------------------------------

    /// Take the objects of holders lost everywhere in turn, a bounded number
    /// an epoch, and renew the shares they had. Objects past half their
    /// tolerance come first.
    pub(super) fn sweep_lost(&mut self, epoch: u64) {
        let budget = usize::try_from(self.params.repair.sweep_objects_per_epoch).unwrap_or(1);
        let mut visit: Vec<ObjectKey> = Vec::new();
        while visit.len() < budget {
            let Some(key) = self.book.front.pop_first() else {
                break;
            };
            visit.push(key);
        }
        if let Some(sweep) = self.book.sweep {
            let left = budget.saturating_sub(visit.len());
            let next: Vec<ObjectKey> = self
                .objects
                .iter_from(&sweep.after.unwrap_or_default())
                .map(|(key, _)| *key)
                .filter(|key| sweep.after != Some(*key))
                .take(left)
                .collect();
            if next.len() < left {
                self.book.sweep = sweep.again.then_some(Sweep {
                    after: None,
                    again: false,
                });
            } else if let Some(last) = next.last() {
                self.book.sweep = Some(Sweep {
                    after: Some(*last),
                    ..sweep
                });
            }
            visit.extend(next);
        }
        for key in visit {
            self.write_down_lost(&key);
            self.renew_object(&key, epoch);
        }
    }

    /// Flag in `key` every holder lost everywhere that still has a share.
    fn write_down_lost(&mut self, key: &ObjectKey) {
        if self.book.lost.is_empty() {
            return;
        }
        let flags: Vec<(Address, u64)> = {
            let Some(obj) = self.objects.get(key).filter(|o| o.custody.settled) else {
                return;
            };
            let Some(view) = self.view(obj) else {
                return;
            };
            self.book
                .lost
                .iter()
                .filter(|(h, _)| {
                    !matches!(
                        obj.custody.flags.get(*h),
                        Some(HolderFlag::Lost { .. } | HolderFlag::Gone { .. })
                    )
                })
                .filter(|(h, _)| {
                    view.directory.index_of(h).is_some()
                        || obj
                            .custody
                            .renewals
                            .iter()
                            .any(|r| r.share.validator == **h)
                })
                .filter(|(h, _)| !view.holder_shares(h).is_empty())
                .map(|(h, since)| (*h, *since))
                .collect()
        };
        for (h, since) in flags {
            self.set_flag(key, h, Some(HolderFlag::Lost { since }));
        }
    }

    /// Look again at the objects with a renewal waiting or a holder leaving:
    /// a bounded number an epoch, in turn.
    pub(super) fn renew_waiting(&mut self, epoch: u64) {
        use std::ops::Bound;
        let n = usize::try_from(self.params.repair.sweep_objects_per_epoch).unwrap_or(1);
        let open = &self.local.places.unsettled;
        let from = self
            .book
            .renewed_to
            .map_or(Bound::Unbounded, Bound::Excluded);
        let mut keys: Vec<ObjectKey> = open
            .range((from, Bound::Unbounded))
            .take(n)
            .copied()
            .collect();
        if keys.len() < n {
            let rest = n - keys.len();
            let seen: BTreeSet<ObjectKey> = keys.iter().copied().collect();
            keys.extend(open.iter().filter(|k| !seen.contains(*k)).take(rest));
        }
        self.book.renewed_to = if keys.len() < n {
            None
        } else {
            keys.last().copied()
        };
        for key in keys {
            self.renew_object(&key, epoch);
        }
    }

    /// The shares a holder lost everywhere proves to come back: drawn from
    /// the audit index with this epoch's seed, so nobody knew them before
    /// the epoch opened.
    #[must_use]
    pub fn return_challenges(&self, holder: &Address) -> Vec<(ObjectKey, Audit)> {
        let want = usize::try_from(self.params.audit.reclaim_challenges).unwrap_or(1);
        let mut out: Vec<(ObjectKey, Audit)> = Vec::new();
        if !self.is_lost_everywhere(holder) {
            return out;
        }
        for t in 0..RETURN_TRIES {
            if out.len() >= want {
                break;
            }
            let what = [b"return".as_slice(), holder].concat();
            let Some((key, segment)) = self.try_segment(&self.epoch_seed, &what, t) else {
                continue;
            };
            let Some(obj) = self.objects.get(&key) else {
                continue;
            };
            let Some(view) = self.view(obj) else {
                continue;
            };
            let Some(r) = view
                .live_shares(segment)
                .iter()
                .find(|s| s.share.validator == *holder)
                .and_then(|s| view.share_ref(s))
                .filter(|r| r.symbols > 0)
            else {
                continue;
            };
            let subs = sub_block_count(usize::from(obj.record.profile.symbol_size));
            let at = t.to_le_bytes();
            let pick = |n: u8| draw(RETURN_TAG, &self.epoch_seed, &[holder, &at, &[n]]);
            out.push((
                key,
                Audit {
                    segment,
                    position: r.first_position + pick(0) % r.symbols,
                    sub_block: pick(1) % subs.max(1),
                },
            ));
        }
        out
    }

    /// `ReclaimHolder`: a holder lost everywhere proves shares the seed drew
    /// and comes back. Every share whose renewal is not acknowledged is its
    /// own again; the others stay where they went. A holder with nothing
    /// left proves nothing and starts over. Returns the shares proven.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadRepair`] when the holder is not lost everywhere,
    /// or none of its shares was drawn this epoch;
    /// [`RegistryError::BadProof`] when an answer is missing or wrong.
    pub fn reclaim_holder(
        &mut self,
        holder: &Address,
        proofs: Option<&[CustodyProof]>,
    ) -> Result<usize, RegistryError> {
        let Some(since) = self.book.lost.get(holder).copied() else {
            return Err(RegistryError::BadRepair("only a lost holder reclaims"));
        };
        let challenges = self.return_challenges(holder);
        if challenges.is_empty() && !self.owes_nothing(holder) {
            return Err(RegistryError::BadRepair(
                "no share of the holder was drawn this epoch",
            ));
        }
        // `None` replays a finalized block whose witness was pruned.
        if let Some(proofs) = proofs {
            let good = challenges.len() == proofs.len()
                && challenges.iter().zip(proofs).all(|((key, audit), proof)| {
                    self.object_view(key)
                        .is_some_and(|view| view.verify(audit, proof))
                });
            if !good {
                return Err(RegistryError::BadProof);
            }
        }
        self.book.lost.remove(holder);
        self.book.scores.remove(holder);
        let back: Vec<ObjectKey> = self
            .local
            .places
            .unsettled
            .iter()
            .filter(|k| {
                self.objects
                    .get(*k)
                    .is_some_and(|o| o.custody.flag(holder) == Some(HolderFlag::Lost { since }))
            })
            .copied()
            .collect();
        for key in back {
            self.take_back(&key, holder);
        }
        Ok(challenges.len())
    }

    /// Whether every share the lost `holder` had went to somebody else.
    #[must_use]
    pub fn owes_nothing(&self, holder: &Address) -> bool {
        self.book.sweep.is_none()
            && !self.book.held.contains_key(holder)
            && !self.waiting_on(holder)
    }

    fn waiting_on(&self, holder: &Address) -> bool {
        self.local.places.unsettled.iter().any(|k| {
            self.objects
                .get(k)
                .is_some_and(|o| o.custody.is_lost(holder))
        })
    }

    /// The lost `holder` keeps its shares of `key` after all: drop the
    /// renewals nobody acknowledged. The fresh symbols they had taken are free
    /// again: left spent, a holder could go and come back until the segment
    /// has none.
    pub(super) fn take_back(&mut self, key: &ObjectKey, holder: &Address) {
        self.set_flag(key, *holder, None);
        if let Some(obj) = self.objects.get_mut(key) {
            let custody = &mut obj.custody;
            let freed: BTreeSet<u64> = custody
                .renewals
                .iter()
                .filter(|r| !r.acked && !r.same_symbols && r.replaces == *holder)
                .map(|r| r.segment)
                .collect();
            custody
                .renewals
                .retain(|r| r.acked || r.replaces != *holder);
            for segment in freed {
                custody.exhausted.remove(&segment);
                let end = custody
                    .renewals
                    .iter()
                    .filter(|r| r.segment == segment && !r.same_symbols)
                    .map(|r| r.share.first_esi.saturating_add(r.share.symbols))
                    .max();
                match end {
                    Some(end) => custody.cursors.insert(segment, end),
                    None => custody.cursors.remove(&segment),
                };
            }
        }
        self.note_unsettled(key);
    }

    // ---- flags and pay -----------------------------------------------------

    /// The bytes each holder's live, acknowledged shares of `obj` take.
    fn held_in(&self, obj: &ObjectEntry) -> BTreeMap<Address, u64> {
        let size = u64::from(obj.record.profile.symbol_size);
        self.view(obj)
            .map(|v| {
                v.holder_symbols()
                    .into_iter()
                    .map(|(h, (_, symbols))| (h, symbols.saturating_mul(size)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Change the flag of `holder` in `key`, and with it what the holder is
    /// paid for. Every flag of a rule 2 object goes through here. A loss
    /// forfeits what the holder earned there since its last answered audit.
    pub(super) fn set_flag(&mut self, key: &ObjectKey, holder: Address, flag: Option<HolderFlag>) {
        self.flag_only(key, holder, flag);
        if matches!(flag, Some(HolderFlag::Lost { .. })) {
            self.forfeit(key, holder);
        }
    }

    fn flag_only(&mut self, key: &ObjectKey, holder: Address, flag: Option<HolderFlag>) {
        let Some(obj) = self.objects.get_mut(key) else {
            return;
        };
        match flag {
            Some(f) => {
                obj.custody.flags.insert(holder, f);
            }
            None => {
                obj.custody.flags.remove(&holder);
            }
        }
        if matches!(
            flag,
            Some(HolderFlag::Lost { .. } | HolderFlag::Gone { .. })
        ) {
            obj.custody.audits.remove(&holder);
        }
        if obj.custody.uneven.is_none() {
            return;
        }
        self.pay_by_flag(key, holder);
        if flag.is_none() {
            let back = self
                .objects
                .get_mut(key)
                .and_then(|o| o.custody.forfeits.remove(&holder));
            if let Some(amount) = back {
                CustodyBook::put(&mut self.book.accrued, holder, amount);
            }
        }
        self.note_unsettled(key);
        self.note_loss_due(key, &holder);
    }

    /// Move the bytes of `holder` in `key` between paid and withheld, to
    /// what its flag says.
    fn pay_by_flag(&mut self, key: &ObjectKey, holder: Address) {
        let (stop, bytes) = {
            let Some(obj) = self.objects.get(key).filter(|o| o.custody.settled) else {
                return;
            };
            let stop = unpaid(obj.custody.flags.get(&holder));
            match (stop, obj.custody.withheld.get(&holder)) {
                (true, None) => {
                    let size = u64::from(obj.record.profile.symbol_size);
                    let symbols = self
                        .view(obj)
                        .map(|v| {
                            v.holder_shares(&holder)
                                .iter()
                                .fold(0u64, |a, s| a.saturating_add(u64::from(s.share.symbols)))
                        })
                        .unwrap_or(0);
                    (true, symbols.saturating_mul(size))
                }
                (false, Some(b)) => (false, *b),
                _ => return,
            }
        };
        let Some(obj) = self.objects.get_mut(key) else {
            return;
        };
        if stop {
            if bytes == 0 {
                return;
            }
            obj.custody.withheld.insert(holder, bytes);
            CustodyBook::cut(&mut self.book.held, &holder, bytes);
            self.book.withheld_total = self.book.withheld_total.saturating_add(bytes);
        } else {
            obj.custody.withheld.remove(&holder);
            CustodyBook::put(&mut self.book.held, holder, bytes);
            self.book.withheld_total = self.book.withheld_total.saturating_sub(bytes);
        }
    }

    /// `holder` was lost in `key`: what it earned there since it last
    /// answered an audit waits for the repairer. A holder's rewards are kept
    /// in one sum, so the object's part is its part of the holder's bytes.
    fn forfeit(&mut self, key: &ObjectKey, holder: Address) {
        let Some(bytes) = self
            .objects
            .get(key)
            .and_then(|o| o.custody.withheld.get(&holder).copied())
        else {
            return;
        };
        let waiting = self.book.accrued.get(&holder).copied().unwrap_or(0);
        let all = self
            .book
            .held
            .get(&holder)
            .copied()
            .unwrap_or(0)
            .saturating_add(bytes);
        let part = share_of(waiting, bytes, all);
        if part == 0 {
            return;
        }
        let penalty = share_of(part, u64::from(self.params.audit.loss_penalty_ppm), PPM)
            .min(waiting.saturating_sub(part));
        CustodyBook::cut(
            &mut self.book.accrued,
            &holder,
            part.saturating_add(penalty),
        );
        self.book.extra = self.book.extra.saturating_add(penalty);
        if let Some(obj) = self.objects.get_mut(key) {
            let f = obj.custody.forfeits.entry(holder).or_insert(0);
            *f = f.saturating_add(part);
        }
    }

    /// A share of `bytes` in `key` went from `from` to `to`, rebuilt or
    /// handed over by `repairer`: the pay follows it, and so does what a
    /// lost `from` forfeited, to the repairer.
    pub(super) fn move_share(
        &mut self,
        key: &ObjectKey,
        (from, to, repairer): (Address, Address, Address),
        bytes: u64,
    ) {
        let Some(entry) = self
            .objects
            .get_mut(key)
            .filter(|o| o.custody.uneven.is_some() && o.custody.settled)
        else {
            return;
        };
        let obj: &mut ObjectEntry = &mut *entry;
        let mut earned = 0;
        if let Some(b) = obj.custody.withheld.get_mut(&from) {
            let moved = bytes.min(*b);
            if let Some(f) = obj.custody.forfeits.get_mut(&from) {
                earned = share_of(*f, moved, *b);
                *f -= earned;
                if *f == 0 {
                    obj.custody.forfeits.remove(&from);
                }
            }
            *b -= moved;
            if *b == 0 {
                obj.custody.withheld.remove(&from);
            }
            self.book.withheld_total = self.book.withheld_total.saturating_sub(moved);
        } else {
            CustodyBook::cut(&mut self.book.held, &from, bytes);
        }
        if let Some(b) = obj.custody.withheld.get_mut(&to) {
            *b = b.saturating_add(bytes);
            self.book.withheld_total = self.book.withheld_total.saturating_add(bytes);
        } else {
            CustodyBook::put(&mut self.book.held, to, bytes);
        }
        self.vest(repairer, earned);
    }

    /// `amount` is `holder`'s: it enters its credit and is paid out with the
    /// epoch step.
    pub(super) fn vest(&mut self, holder: Address, amount: u64) {
        CustodyBook::put(&mut self.custody_credits, holder, amount);
    }

    /// `amount` an owner paid ahead goes back to it with the epoch step.
    pub(super) fn give_back(&mut self, owner: Address, amount: u64) {
        CustodyBook::put(&mut self.custody_credits, owner, amount);
    }

    pub(super) fn pay_pool(&mut self, amount: u64) {
        self.forfeited_pool_total = self.forfeited_pool_total.saturating_add(amount);
    }

    // ---- the reward stream -------------------------------------------------

    /// Epochs an object ending at `ends` is still paid for.
    const fn epochs_left(&self, ends: u64) -> u64 {
        ends.saturating_sub(self.epoch)
    }

    /// What `entry` has not unlocked yet.
    #[must_use]
    pub fn unspent(&self, entry: &ObjectEntry) -> u64 {
        entry.endowment.remaining_balance.saturating_add(
            entry
                .endowment
                .rate
                .saturating_mul(self.epochs_left(entry.expires_at)),
        )
    }

    fn stream(&mut self, rate: u64, ends: u64, open: bool) {
        if rate == 0 || ends <= self.epoch {
            return;
        }
        let at = self.book.rate_ends.entry(ends).or_insert(0);
        if open {
            self.book.rate = self.book.rate.saturating_add(rate);
            *at = at.saturating_add(rate);
        } else {
            self.book.rate = self.book.rate.saturating_sub(rate);
            *at = at.saturating_sub(rate);
            if *at == 0 {
                self.book.rate_ends.remove(&ends);
            }
        }
    }

    /// Put a rule 2 object's unspent endowment on the stream, over the
    /// epochs it is paid for. What does not divide unlocks first.
    pub(super) fn open_stream(&mut self, key: &ObjectKey) {
        let Some(obj) = self
            .objects
            .get_mut(key)
            .filter(|o| o.custody.uneven.is_some())
        else {
            return;
        };
        let ends = obj.expires_at;
        let left = ends.saturating_sub(self.epoch);
        let amount = std::mem::take(&mut obj.endowment.remaining_balance);
        let (rate, rest) = match (amount.checked_div(left), amount.checked_rem(left)) {
            (Some(rate), Some(rest)) => (rate, rest),
            _ => (0, amount),
        };
        obj.endowment.rate = rate;
        self.book.extra = self.book.extra.saturating_add(rest);
        self.stream(rate, ends, true);
    }

    /// Take a rule 2 object off the stream: its unspent endowment is a
    /// balance again, to add to, to give back or to spread anew.
    pub(super) fn close_stream(&mut self, key: &ObjectKey) {
        let Some(obj) = self.objects.get(key) else {
            return;
        };
        if obj.custody.uneven.is_none() {
            return;
        }
        let (rate, ends, left) = (obj.endowment.rate, obj.expires_at, self.unspent(obj));
        self.stream(rate, ends, false);
        if let Some(obj) = self.objects.get_mut(key) {
            obj.endowment.rate = 0;
            obj.endowment.remaining_balance = left;
        }
    }

    /// Pay this epoch's unlock: every holder by the bytes it keeps, its
    /// presence and its score. What nobody earned goes to the Network
    /// Security Pool. A share paid to a holder waits until the holder
    /// answers its next audit.
    pub(super) fn pay_stream(&mut self, epoch: u64) {
        let unlock = self
            .book
            .rate
            .saturating_add(std::mem::take(&mut self.book.extra));
        if let Some(ended) = self.book.rate_ends.remove(&epoch) {
            self.book.rate = self.book.rate.saturating_sub(ended);
        }
        if unlock == 0 {
            return;
        }
        let all = self
            .book
            .held
            .values()
            .fold(self.book.withheld_total, |a, b| a.saturating_add(*b));
        if all == 0 {
            // Nothing is acknowledged yet: the first holders are paid for
            // the wait as well.
            self.book.extra = unlock;
            return;
        }
        let slice = epoch / self.params.score_slice_epochs();
        let weight = u64::from(self.params.audit.miss_weight);
        let mut paid = 0u64;
        let mut payouts: Vec<(Address, u64)> = Vec::new();
        for (holder, bytes) in &self.book.held {
            if self.book.lost.contains_key(holder) {
                continue;
            }
            let (asked, answered) = self.book.scores.get(holder).map_or((0, 0), |s| s.at(slice));
            let missed = share_of(
                PPM,
                u64::from(asked - answered.min(asked)),
                u64::from(asked),
            );
            let kept = PPM.saturating_sub(missed.saturating_mul(weight));
            let present = self
                .presence_ppm
                .get(holder)
                .copied()
                .unwrap_or(PRESENCE_PPM_SCALE);
            let amount = share_of(
                share_of(
                    share_of(unlock, *bytes, all),
                    u64::from(present),
                    u64::from(PRESENCE_PPM_SCALE),
                ),
                kept,
                PPM,
            );
            paid = paid.saturating_add(amount);
            payouts.push((*holder, amount));
        }
        for (holder, amount) in payouts {
            CustodyBook::put(&mut self.book.accrued, holder, amount);
        }
        self.pay_pool(unlock.saturating_sub(paid));
    }

    /// The rewards vested since the last call and the atoms due to the
    /// Network Security Pool: the account step moves them out of the Custody
    /// Endowment.
    pub fn take_payouts(&mut self) -> (BTreeMap<Address, u64>, u64) {
        (
            std::mem::take(&mut self.custody_credits),
            std::mem::take(&mut self.forfeited_pool_total),
        )
    }

    // ---- epoch acknowledgments ---------------------------------------------

    /// `CustodyAckEpoch`: `holder` has every first share `epoch` placed on
    /// it, but for the objects in `except`. A later one replaces it, when
    /// the holder received more since. Returns the objects acknowledged.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadAckBatch`] for an epoch that waits for no
    /// acknowledgment of the holder, a list that is not strictly ascending,
    /// is too long or names another epoch's object, or a repetition.
    pub fn ack_epoch(
        &mut self,
        holder: &Address,
        epoch: u64,
        except: Vec<ObjectKey>,
    ) -> Result<usize, RegistryError> {
        if except.len() > MAX_ACK_EXCEPTIONS {
            return Err(RegistryError::BadAckBatch("more exceptions than one takes"));
        }
        if except.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
            return Err(RegistryError::BadAckBatch(
                "the objects are not strictly ascending",
            ));
        }
        let placed = self
            .local
            .places
            .placed_in
            .get(&epoch)
            .filter(|set| !set.is_empty())
            .ok_or(RegistryError::BadAckBatch("the epoch waits for no one"))?;
        if except.iter().any(|k| !placed.contains(k)) {
            return Err(RegistryError::BadAckBatch("not an object of that epoch"));
        }
        if !self.in_directory_of(epoch, holder) {
            return Err(RegistryError::NotAuthorized);
        }
        if self.book.epoch_acks.get(&(*holder, epoch)) == Some(&except) {
            return Err(RegistryError::BadAckBatch("already acknowledged"));
        }
        let n = placed.len() - except.len();
        self.book.epoch_acks.insert((*holder, epoch), except);
        self.settle_epoch(epoch, false);
        Ok(n)
    }

    /// Whether `holder` was in the directory that placed `epoch`'s objects.
    /// One epoch places with one directory.
    fn in_directory_of(&self, epoch: u64, holder: &Address) -> bool {
        self.placing_directory(epoch)
            .is_some_and(|d| d.index_of(holder).is_some())
    }

    fn placing_directory(&self, epoch: u64) -> Option<&super::super::placement::Directory> {
        let key = self.local.places.placed_in.get(&epoch)?.first()?;
        let p = self.objects.get(key)?.custody.placement?;
        self.snapshots.get(&p.directory)
    }

    /// Settle what `epoch` placed: with every holder's word in, or at the
    /// deadline (`last`), when a holder that said nothing, or left the
    /// object out, is lost in it.
    fn settle_epoch(&mut self, epoch: u64, last: bool) {
        let holders: Vec<Address> = self
            .placing_directory(epoch)
            .map(|d| d.holders().iter().map(|h| h.address).collect())
            .unwrap_or_default();
        let all_in = holders
            .iter()
            .all(|h| self.book.epoch_acks.contains_key(&(*h, epoch)));
        if !last && !all_in {
            return;
        }
        let keys: Vec<ObjectKey> = self
            .local
            .places
            .placed_in
            .get(&epoch)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        // Who lacks which object, read once for the epoch.
        let mut without: BTreeMap<ObjectKey, BTreeSet<Address>> = BTreeMap::new();
        let mut silent: BTreeSet<Address> = BTreeSet::new();
        for h in &holders {
            match self.book.epoch_acks.get(&(*h, epoch)) {
                Some(except) => {
                    for k in except {
                        without.entry(*k).or_default().insert(*h);
                    }
                }
                None => {
                    silent.insert(*h);
                }
            }
        }
        for key in keys {
            let lacking = without.remove(&key).unwrap_or_default();
            if !last && !lacking.is_empty() {
                continue;
            }
            self.settle_object(&key, &silent, &lacking);
            if let Some(set) = self.local.places.placed_in.get_mut(&epoch) {
                set.remove(&key);
            }
        }
        if self
            .local
            .places
            .placed_in
            .get(&epoch)
            .is_none_or(BTreeSet::is_empty)
        {
            self.local.places.placed_in.remove(&epoch);
            self.book.epoch_acks.retain(|(_, e), _| *e != epoch);
        }
    }

    fn settle_object(
        &mut self,
        key: &ObjectKey,
        silent: &BTreeSet<Address>,
        lacking: &BTreeSet<Address>,
    ) {
        let epoch = self.epoch;
        let Some(obj) = self.objects.get_mut(key) else {
            return;
        };
        obj.custody.settled = true;
        let held = self
            .objects
            .get(key)
            .map(|o| self.held_in(o))
            .unwrap_or_default();
        for (h, bytes) in &held {
            CustodyBook::put(&mut self.book.held, *h, *bytes);
        }
        let flagged: Vec<Address> = self
            .objects
            .get(key)
            .map(|o| o.custody.flags.keys().copied().collect())
            .unwrap_or_default();
        for h in flagged {
            self.pay_by_flag(key, h);
        }
        let renewed: BTreeSet<Address> = self
            .objects
            .get(key)
            .map(|o| {
                o.custody
                    .renewals
                    .iter()
                    .filter(|r| r.acked)
                    .map(|r| r.share.validator)
                    .collect()
            })
            .unwrap_or_default();
        for h in held.keys() {
            let lacks = silent.contains(h) || lacking.contains(h);
            let flagged = self
                .objects
                .get(key)
                .is_some_and(|o| o.custody.flag(h).is_some());
            if lacks && !flagged && !renewed.contains(h) {
                // It never had the share, so it earned nothing there.
                self.flag_only(key, *h, Some(HolderFlag::Lost { since: epoch }));
            }
        }
        self.index(key);
        self.confirm(key);
    }

    /// Settle every epoch whose acknowledgments had their time.
    pub(super) fn settle_due(&mut self, epoch: u64) {
        let deadline = self.params.ack_deadline_epochs();
        let due: Vec<u64> = self
            .local
            .places
            .placed_in
            .keys()
            .copied()
            .take_while(|e| epoch.saturating_sub(*e) >= deadline)
            .collect();
        for e in due {
            self.settle_epoch(e, true);
        }
    }

    /// The epochs that wait for `holder`'s acknowledgment, with the objects
    /// they placed and what it said last. For the duty planner.
    #[must_use]
    pub fn epochs_to_ack(
        &self,
        holder: &Address,
    ) -> Vec<(u64, Vec<ObjectKey>, Option<Vec<ObjectKey>>)> {
        self.local
            .places
            .placed_in
            .iter()
            .filter(|(e, set)| !set.is_empty() && self.in_directory_of(**e, holder))
            .map(|(e, set)| {
                (
                    *e,
                    set.iter().copied().collect(),
                    self.book.epoch_acks.get(&(*holder, *e)).cloned(),
                )
            })
            .collect()
    }

    /// The rule 2 numbers a node reports: open audits, holders lost
    /// everywhere, and the atoms unlocked an epoch.
    #[must_use]
    pub fn book_json(&self) -> serde_json::Value {
        let slice = self.epoch / self.params.score_slice_epochs();
        serde_json::json!({
            "open_audits": self.book.audits.len(),
            "audited_objects": self.book.audit_index.iter().map(Vec::len).sum::<usize>(),
            "reward_rate": self.book.rate,
            "sweeping": self.book.sweep.is_some(),
            "lost_holders": self.book.lost.iter().map(|(h, since)| serde_json::json!({
                "holder": hex::encode(h),
                "since": since,
            })).collect::<Vec<_>>(),
            "scores": self.book.scores.iter().map(|(h, s)| {
                let (asked, answered) = s.at(slice);
                serde_json::json!({
                    "holder": hex::encode(h),
                    "asked": asked,
                    "answered": answered,
                })
            }).collect::<Vec<_>>(),
        })
    }
}

/// Symbols the first placement of `segment` puts on Full holders.
fn placed_symbols(view: &View<'_>, uneven: &Uneven, segment: u64) -> u64 {
    view.k(segment).map_or(0, |k| uneven.symbols(k))
}

#[cfg(test)]
#[path = "book_tests.rs"]
mod tests;
