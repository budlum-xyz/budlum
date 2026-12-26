//! The repair a named repairer runs: what it needs from the chain
//! ([`repair_job`]), how many live symbols it gathers
//! ([`RepairJob::needed_symbols`]), and the rebuilt share it sends the new
//! holder ([`rebuild_renewal`]).
//!
//! Every live symbol is checked against the object's consensus roots before
//! it is used, the segment is decoded and must code back to its committed
//! root, and every fresh symbol leaves with its proof to the root the
//! renewal's range is under. A repairer that cannot decode sends nothing.

use super::super::custody::{symbol_leaf, SpaceTree};
use super::super::fountain::verify::{self, VerifiedSymbol};
use super::super::holdings::{ObjectRoots, Renewal};
use super::super::limits::Profile;
use super::super::registry::{Address, BudRegistry, ObjectKey};
use super::super::repair::RepairError;
use super::super::segment::Segmentation;
use super::super::symbol_protocol::{verify_item, VerifiedSymbolItem};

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
}

impl RepairJob {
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
/// no other acknowledged share remains to read from.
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
    let mut sources: Vec<SourceShare> = view
        .live_shares(renewal.segment)
        .iter()
        .filter(|s| s.acked && s.share.validator != renewal.share.validator)
        .map(|s| SourceShare {
            holder: s.share.validator,
            first_esi: s.share.first_esi,
            symbols: s.share.symbols,
        })
        .collect();
    sources.sort_by_key(|s| (s.holder != *repairer, s.holder, s.first_esi));
    if sources.is_empty() {
        return None;
    }
    let end = renewal.share.first_esi.checked_add(renewal.share.symbols)?;
    Some(RepairJob {
        object: *object,
        segment: renewal.segment,
        segment_len,
        profile: obj.record.profile,
        roots: view.roots(),
        target: renewal.share.validator,
        fresh: renewal.share.first_esi..end,
        sources,
    })
}

/// Rebuild the new holder's share from `live` items: every item is checked
/// against the job's roots (unchecked ones are dropped), the segment is
/// decoded and must code to its committed root, and each fresh symbol is
/// returned with its sub-block 0 proof under the root its range is in.
///
/// # Errors
///
/// [`RepairError::SegmentUnrecoverable`] when the checked symbols do not
/// decode or none proves the committed root, [`RepairError::RootMismatch`]
/// when the decoded segment does not code to it, and
/// [`RepairError::InvalidFreshEsi`] when the fresh range is under no root.
pub fn rebuild_renewal(
    job: &RepairJob,
    live: &[VerifiedSymbolItem],
) -> Result<Vec<VerifiedSymbolItem>, RepairError> {
    let symbol_size = job.profile.symbol_size;
    let spp = job.roots.symbols_per_segment;
    let mut committed = None;
    let mut symbols = Vec::with_capacity(live.len());
    for item in live {
        if verify_item(&job.roots, symbol_size, job.segment, item).is_err() {
            continue;
        }
        if committed.is_none() && item.symbol.esi < spp {
            committed = Some((item.proof.segment_root, item.proof.segment_path.clone()));
        }
        symbols.push(item.symbol.clone());
    }
    let (segment_root, segment_path) = committed.ok_or(RepairError::SegmentUnrecoverable)?;
    let decoded = std::cell::Cell::new(false);
    let root_ok = |root: &[u8; 32]| {
        decoded.set(true);
        *root == segment_root
    };
    let rebuilt = verify::verify_segment(
        job.segment,
        job.segment_len,
        &job.profile,
        spp,
        &root_ok,
        &symbols,
    )
    .ok_or(if decoded.get() {
        RepairError::RootMismatch
    } else {
        RepairError::SegmentUnrecoverable
    })?;
    let target = job
        .roots
        .resolve(job.segment, job.fresh.start, &segment_root, &segment_path)
        .ok_or(RepairError::InvalidFreshEsi)?;
    let target_end = u64::from(target.first_esi) + u64::from(target.count);
    if job.fresh.start >= job.fresh.end || u64::from(job.fresh.end) > target_end {
        return Err(RepairError::InvalidFreshEsi);
    }
    let space: Vec<VerifiedSymbol> = rebuilt.derive(target.first_esi, target.count)?;
    let placed: Vec<(u32, [u8; 32])> = space
        .iter()
        .map(|s| {
            let s = s.symbol();
            (s.esi, symbol_leaf(&s.data))
        })
        .collect();
    // One tree for the space: every fresh symbol's proof reads its path
    // from it, where a proof built alone hashed the whole space again.
    let tree = SpaceTree::new(&placed);
    if tree.root() != target.root {
        return Err(RepairError::RootMismatch);
    }
    let in_committed = target.first_esi == 0;
    let mut out = Vec::with_capacity(job.fresh.len());
    for esi in job.fresh.clone() {
        let position =
            usize::try_from(esi - target.first_esi).map_err(|_| RepairError::InvalidFreshEsi)?;
        let symbol = space
            .get(position)
            .map(|s| s.symbol().clone())
            .ok_or(RepairError::InvalidFreshEsi)?;
        let proof = tree
            .prove(job.segment, position, &symbol.data, 0)
            .ok_or(RepairError::InvalidFreshEsi)?;
        let proof = if in_committed {
            proof.with_segment_path(segment_path.clone())
        } else {
            proof
        };
        out.push(VerifiedSymbolItem { symbol, proof });
    }
    Ok(out)
}
