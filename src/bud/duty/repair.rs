//! The repair a named repairer runs: what it needs from the chain
//! ([`repair_job`]), how many live symbols it gathers
//! ([`RepairJob::needed_symbols`]), and the rebuilt share it sends the new
//! holder ([`rebuild_renewal`]).
//!
//! Every live symbol is checked against the object's consensus roots before
//! it is used, the segment is decoded and must code back to its committed
//! root, and every fresh symbol leaves with its proof to the root the
//! renewal's range is under. A repairer that cannot decode sends nothing.

use super::super::custody::{symbol_leaf, verify_segment_root, SymbolTree};
use super::super::fountain::verify::{self, VerifiedSymbol};
use super::super::holdings::{ObjectRoots, Renewal, View};
use super::super::limits::Profile;
use super::super::registry::{Address, BudRegistry, ObjectKey};
use super::super::repair::RepairError;
use super::super::segment::{SegmentHint, Segmentation};
use super::super::symbol_protocol::{verify_item, VerifiedSymbolItem};
use super::group::GroupJob;

/// A live share the repairer can read symbols from.
///
/// Convenience: an entry of `RepairJob::sources`, which `src/network/custody_duty.rs` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceShare {
    /// The holder.
    pub holder: Address,
    /// Its first ESI.
    pub first_esi: u32,
    /// Its symbols.
    pub symbols: u32,
}

/// One renewal to rebuild, with what the chain says about its object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairJob {
    /// The object.
    pub object: ObjectKey,
    /// Whether its content is sealed: a log does not name it then.
    pub sealed: bool,
    /// The segment.
    pub segment: u64,
    /// The segment's length in bytes.
    pub segment_len: u64,
    /// The object's profile.
    pub profile: Profile,
    /// The roots every symbol is checked against.
    pub roots: ObjectRoots,
    /// The new holder.
    pub target: Address,
    /// The fresh range the new holder takes.
    pub fresh: std::ops::Range<u32>,
    /// Acknowledged live shares of the segment, the repairer's own first.
    pub sources: Vec<SourceShare>,
    /// The segment's group of the outer code, when its own shares are too
    /// few to decode it and the object has parity.
    pub group: Option<GroupJob>,
}

impl RepairJob {
    /// What a log calls the object: a line with a sealed one's name would
    /// say when this node dealt with it.
    #[must_use]
    pub fn name(&self) -> String {
        if self.sealed {
            String::from("a sealed object")
        } else {
            hex::encode(self.object)
        }
    }

    /// Live symbols to gather before decoding: the segment's source symbols
    /// and two more, as the decoder succeeds with near certainty from them.
    #[must_use]
    pub fn needed_symbols(&self) -> u32 {
        let k = self
            .segment_len
            .div_ceil(u64::from(self.profile.symbol_size.max(1)))
            .max(1);
        u32::try_from(k.saturating_add(2)).unwrap_or(u32::MAX)
    }
}

/// The job for `renewal` of `object`, run by `repairer`. `None` when the
/// object or the segment is gone, the renewal is already acknowledged, or
/// no other acknowledged share remains to read from, in the segment or in
/// its outer group.
#[must_use]
pub fn repair_job(
    registry: &BudRegistry,
    object: &ObjectKey,
    renewal: &Renewal,
    repairer: &Address,
) -> Option<RepairJob> {
    if renewal.acked {
        return None;
    }
    let obj = registry.object(object)?;
    let view = registry.object_view(object)?;
    let segment_len =
        Segmentation::new(obj.record.object_len, &obj.record.profile)?.len(renewal.segment)?;
    let mut sources = segment_sources(&view, renewal.segment, repairer);
    sources.retain(|s| s.holder != renewal.share.validator);
    let end = renewal.share.first_esi.checked_add(renewal.share.symbols)?;
    let mut job = RepairJob {
        object: *object,
        sealed: obj.record.content_id.kind == super::super::content_id::ContentIdKind::Sealed,
        segment: renewal.segment,
        segment_len,
        profile: obj.record.profile,
        roots: view.roots(),
        target: renewal.share.validator,
        fresh: renewal.share.first_esi..end,
        sources,
        group: None,
    };
    // A lost holder may still answer, so it is asked, but not counted on.
    let sound: Vec<&SourceShare> = job
        .sources
        .iter()
        .filter(|s| !view.lost(&s.holder))
        .collect();
    let held: u64 = sound.iter().map(|s| u64::from(s.symbols)).sum();
    let handed = sound.iter().any(|s| {
        s.first_esi <= job.fresh.start && s.first_esi.saturating_add(s.symbols) >= job.fresh.end
    });
    if held < u64::from(job.needed_symbols()) && !handed {
        job.group = GroupJob::of(registry, object, renewal.segment, repairer);
        if job.group.is_none() && job.sources.is_empty() {
            return None;
        }
    }
    Some(job)
}

/// The acknowledged live shares of `segment`, `repairer`'s own first.
pub(super) fn segment_sources(
    view: &View<'_>,
    segment: u64,
    repairer: &Address,
) -> Vec<SourceShare> {
    let mut sources: Vec<SourceShare> = view
        .live_shares(segment)
        .iter()
        .filter(|s| s.acked)
        .map(|s| SourceShare {
            holder: s.share.validator,
            first_esi: s.share.first_esi,
            symbols: s.share.symbols,
        })
        .collect();
    sources.sort_by_key(|s| (s.holder != *repairer, s.holder, s.first_esi));
    sources
}

/// The new holder's share taken straight from `live`, when every symbol of
/// it is there and checks against the job's roots: a holder leaving in good
/// order hands its share over without decoding anything.
fn handed_over(job: &RepairJob, live: &[VerifiedSymbolItem]) -> Option<Vec<VerifiedSymbolItem>> {
    let mut out: Vec<VerifiedSymbolItem> = Vec::with_capacity(job.fresh.len());
    for esi in job.fresh.clone() {
        let item = live.iter().find(|i| i.symbol.esi == esi)?;
        verify_item(&job.roots, job.profile.symbol_size, job.segment, item).ok()?;
        out.push(item.clone());
    }
    (!out.is_empty()).then_some(out)
}

/// The first ESI of a space, its symbols and the tree over them.
type Space = (u32, Vec<VerifiedSymbol>, SymbolTree);

/// One segment decoded from live symbols, its committed root proven: every
/// renewal of the segment is served from it, so losing several holders
/// costs one decoding.
pub struct RebuiltSegment {
    segment: verify::VerifiedSegment,
    root: [u8; 32],
    path: Vec<super::super::custody::PathStep>,
    /// The segment's digest hint, when a source kept one.
    hint: Option<SegmentHint>,
    /// The symbols and leaves of the last space asked for, by first ESI.
    space: Option<Space>,
}

impl RebuiltSegment {
    /// The segment `bytes` that came back through its outer group: they
    /// must code to a root that `path` leads to the job's commitment.
    ///
    /// # Errors
    ///
    /// [`RepairError::RootMismatch`] when they do not.
    pub(super) fn from_bytes(
        job: &RepairJob,
        bytes: Vec<u8>,
        path: impl FnOnce(&[u8; 32]) -> Option<Vec<super::super::custody::PathStep>>,
    ) -> Result<Self, RepairError> {
        let space = job.roots.space_of(job.segment);
        let segment =
            verify::verify_segment_bytes(job.segment, bytes, &job.profile, space, &|_| true)
                .ok_or(RepairError::SegmentUnrecoverable)?;
        let root = *segment.root();
        let path = path(&root).ok_or(RepairError::RootMismatch)?;
        let proven = verify_segment_root(
            &job.roots.segments_root,
            job.roots.segments,
            job.segment,
            &root,
            &path,
        );
        if !proven {
            return Err(RepairError::RootMismatch);
        }
        Ok(Self {
            segment,
            root,
            path,
            hint: None,
            space: None,
        })
    }

    /// The segment's bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.segment.bytes()
    }

    /// Decode `job`'s segment from `live` items: every item is checked
    /// against the job's roots (unchecked ones are dropped) and the segment
    /// must code to its committed root.
    ///
    /// # Errors
    ///
    /// [`RepairError::SegmentUnrecoverable`] when the checked symbols do not
    /// decode or none proves the committed root, and
    /// [`RepairError::RootMismatch`] when the decoded segment does not code
    /// to it.
    pub fn decode(job: &RepairJob, live: &[VerifiedSymbolItem]) -> Result<Self, RepairError> {
        let symbol_size = job.profile.symbol_size;
        let space = job.roots.space_of(job.segment);
        let mut committed = None;
        let mut symbols = Vec::with_capacity(live.len());
        for item in live {
            if verify_item(&job.roots, symbol_size, job.segment, item).is_err() {
                continue;
            }
            if committed.is_none() && item.symbol.esi < space {
                committed = Some((item.proof.segment_root, item.proof.segment_path.clone()));
            }
            symbols.push(item.symbol.clone());
        }
        let (root, path) = committed.ok_or(RepairError::SegmentUnrecoverable)?;
        let decoded = std::cell::Cell::new(false);
        let root_ok = |r: &[u8; 32]| {
            decoded.set(true);
            *r == root
        };
        let segment = verify::verify_segment(
            job.segment,
            job.segment_len,
            &job.profile,
            space,
            &root_ok,
            &symbols,
        )
        .ok_or(if decoded.get() {
            RepairError::RootMismatch
        } else {
            RepairError::SegmentUnrecoverable
        })?;
        let hint = live
            .iter()
            .filter_map(|item| item.hint.as_ref())
            .find(|h| h.proves(&job.object, job.segment, job.roots.segments))
            .cloned();
        Ok(Self {
            segment,
            root,
            path,
            hint,
            space: None,
        })
    }

    /// The share of `job`, a renewal of this segment: each symbol with its
    /// sub-block 0 proof under the root its range is in.
    ///
    /// # Errors
    ///
    /// [`RepairError::InvalidFreshEsi`] when the range is under no root and
    /// [`RepairError::RootMismatch`] when its space does not code to it.
    pub fn share(&mut self, job: &RepairJob) -> Result<Vec<VerifiedSymbolItem>, RepairError> {
        let target = job
            .roots
            .resolve(job.segment, job.fresh.start, &self.root, &self.path)
            .ok_or(RepairError::InvalidFreshEsi)?;
        let target_end = u64::from(target.first_esi) + u64::from(target.count);
        if job.fresh.start >= job.fresh.end || u64::from(job.fresh.end) > target_end {
            return Err(RepairError::InvalidFreshEsi);
        }
        if self
            .space
            .as_ref()
            .is_none_or(|(at, _, _)| *at != target.first_esi)
        {
            let space = self.segment.derive(target.first_esi, target.count)?;
            let placed: Vec<(u32, [u8; 32])> = space
                .iter()
                .map(|s| {
                    let s = s.symbol();
                    (s.esi, symbol_leaf(&s.data))
                })
                .collect();
            let tree = SymbolTree::new(&placed);
            if tree.root() != target.root {
                return Err(RepairError::RootMismatch);
            }
            self.space = Some((target.first_esi, space, tree));
        }
        let (_, space, tree) = self.space.as_ref().ok_or(RepairError::InvalidFreshEsi)?;
        let mut out = Vec::with_capacity(job.fresh.len());
        for esi in job.fresh.clone() {
            let position = usize::try_from(esi - target.first_esi)
                .map_err(|_| RepairError::InvalidFreshEsi)?;
            let symbol = space
                .get(position)
                .map(|s| s.symbol().clone())
                .ok_or(RepairError::InvalidFreshEsi)?;
            let proof = tree
                .prove(job.segment, position, &symbol.data, 0)
                .ok_or(RepairError::InvalidFreshEsi)?;
            let proof = if target.first_esi == 0 {
                proof.with_segment_path(self.path.clone())
            } else {
                proof
            };
            let hint = out.is_empty().then(|| self.hint.clone()).flatten();
            out.push(VerifiedSymbolItem {
                symbol,
                proof,
                hint,
            });
        }
        Ok(out)
    }
}

/// The new holder's share for `job` from `live` items: handed over whole
/// when they carry it, rebuilt from the decoded segment otherwise. `segment`
/// keeps the decoded segment for the next renewal of the same one.
///
/// # Errors
///
/// As [`RebuiltSegment::decode`] and [`RebuiltSegment::share`].
pub fn rebuild_renewal(
    job: &RepairJob,
    live: &[VerifiedSymbolItem],
    segment: &mut Option<RebuiltSegment>,
) -> Result<Vec<VerifiedSymbolItem>, RepairError> {
    if let Some(items) = handed_over(job, live) {
        return Ok(items);
    }
    let rebuilt = match segment {
        Some(rebuilt) => rebuilt,
        None => segment.insert(RebuiltSegment::decode(job, live)?),
    };
    rebuilt.share(job)
}
