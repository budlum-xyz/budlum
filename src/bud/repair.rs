//! Repair: who rebuilds a lost share, and how the new holder checks it.
//!
//! When a holder's loss becomes final the chain itself names the new holder
//! and a fresh ESI range from the segment's committed space (the registry
//! renewal). No symbol travels on chain. The assigned repairer
//! ([`assign_repairer`], the rendezvous order of the segment's healthy Full
//! holders, handing over every [`REPAIR_HANDOVER_BLOCKS`] blocks) rebuilds the
//! segment off chain from any `k + 2` live symbols, regenerates the fresh
//! symbols and their Merkle paths to the committed segment root
//! ([`build_segment_repair`]), and sends them to the new holder. The new
//! holder checks every symbol against the segment root it can prove against
//! the record ([`verify_renewal_symbol`]) and acknowledges.
//!
//! A random 1% of repairs are audited against the rebuilt segment
//! ([`should_audit_repair_batch`], [`verify_repaired_symbol`]); a mismatch
//! proves a bad repair and slashes 1% of the repairer's stake.
//!
//! WIRING: library - verify_renewal_symbol: the check a new holder runs on a renewal symbol before it acknowledges; holders run it, the chain only records the acknowledgement.

use super::custody::{prove_symbol_root_path, symbol_leaf, verify_symbol_root_path, PathStep};
use super::fountain::verify::{self, VerifiedSymbol};
use super::fountain::{FountainError, SegmentEncoder, Symbol};
use super::limits::Profile;
use super::registry::{Address, ObjectKey};
use crate::core::hash::hash_fields_bytes;

/// Domain tag for rendezvous repairer assignment and the repair-audit draw.
pub const REPAIR_TAG: &[u8] = b"BDLM_BUD_REPAIR_V1";

/// Blocks an assigned repairer has before the duty hands over to the next.
pub const REPAIR_HANDOVER_BLOCKS: u64 = 20;

/// Per-epoch probability in parts per million that a repair batch is audited against source symbols (1%).
pub const REPAIR_AUDIT_PPM: u32 = 10_000;

/// Proven bad-repair slash in basis points of validator stake (1% = 100 bps).
pub const BAD_REPAIR_SLASH_BPS: u64 = 100;

/// Errors building or checking a segment repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairError {
    /// No eligible Full validator candidate was available.
    NoEligibleRepairer,
    /// Insufficient live symbols to reconstruct the segment.
    SegmentUnrecoverable,
    /// The fresh range is empty, below `k` or outside the committed space.
    InvalidFreshEsi,
    /// The rebuilt segment does not hash to the committed segment root.
    RootMismatch,
    /// Underlying fountain coding error.
    Fountain(FountainError),
}

impl From<FountainError> for RepairError {
    fn from(e: FountainError) -> Self {
        Self::Fountain(e)
    }
}

/// What a repairer sends a new holder: the fresh symbols of its share, each
/// with its path to the committed segment root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalPackage {
    /// Segment index.
    pub segment: u64,
    /// The committed segment root the symbols are under.
    pub segment_root: [u8; 32],
    /// Symbols in the committed space.
    pub space: u32,
    /// `(symbol, path to the segment root)` in ESI order.
    pub symbols: Vec<(Symbol, Vec<PathStep>)>,
}

/// Deterministic rendezvous key for assigning a segment repair task.
#[must_use]
pub fn repair_task_key(object: &ObjectKey, segment: u64) -> [u8; 32] {
    hash_fields_bytes(&[REPAIR_TAG, object, &segment.to_le_bytes()])
}

/// The repairer of `(object, segment)` among the segment's healthy Full
/// holders, `elapsed_blocks` after the renewal was assigned: the rendezvous
/// order of the task key, advancing every [`REPAIR_HANDOVER_BLOCKS`].
#[must_use]
pub fn assign_repairer(
    object: &ObjectKey,
    segment: u64,
    holders: &[Address],
    elapsed_blocks: u64,
) -> Option<Address> {
    let key = repair_task_key(object, segment);
    let mut ordered: Vec<([u8; 32], Address)> = holders
        .iter()
        .map(|h| (hash_fields_bytes(&[REPAIR_TAG, &key, h]), *h))
        .collect();
    ordered.sort_unstable();
    ordered.dedup_by(|a, b| a.1 == b.1);
    let len = u64::try_from(ordered.len()).ok().filter(|l| *l > 0)?;
    let slot = usize::try_from((elapsed_blocks / REPAIR_HANDOVER_BLOCKS) % len).ok()?;
    ordered.get(slot).map(|(_, h)| *h)
}

/// Rebuild `segment` from live symbols and produce the fresh symbols
/// `fresh` of its committed space, each with its path
/// to the segment root. The rebuilt space must hash to `segment_root`, so a
/// repairer fed bad symbols finds out before it sends anything.
///
/// # Errors
///
/// [`RepairError`] when the segment does not rebuild, the range is outside
/// the space, or the rebuilt space does not match the committed root.
pub fn build_segment_repair<I>(
    segment: u64,
    segment_len: u64,
    profile: &Profile,
    space: u32,
    segment_root: &[u8; 32],
    fresh: std::ops::Range<u32>,
    live_symbols: I,
) -> Result<RenewalPackage, RepairError>
where
    I: IntoIterator<Item = Symbol>,
{
    let std::ops::Range {
        start: first_esi,
        end,
    } = fresh;
    if first_esi >= end || end > space || space > super::pipeline::MAX_SYMBOLS_PER_SEGMENT {
        return Err(RepairError::InvalidFreshEsi);
    }
    let count = end - first_esi;
    if !profile.is_valid() {
        return Err(RepairError::Fountain(FountainError::InvalidProfile));
    }
    let k = segment_len.div_ceil(u64::from(profile.symbol_size)).max(1);
    if u64::from(first_esi) < k || u64::from(space) < k {
        return Err(RepairError::InvalidFreshEsi);
    }
    let max_live = usize::try_from(super::pipeline::MAX_SYMBOLS_PER_SEGMENT).unwrap_or(16_384);
    let live: Vec<Symbol> = live_symbols.into_iter().take(max_live).collect();
    // The live symbols are checked by what they recover: the rebuilt space
    // must code to the committed segment root.
    let decoded = std::cell::Cell::new(false);
    let root_ok = |root: &[u8; 32]| {
        decoded.set(true);
        root == segment_root
    };
    let rebuilt = verify::verify_segment(segment, segment_len, profile, space, &root_ok, &live)
        .ok_or(if decoded.get() {
            RepairError::RootMismatch
        } else {
            RepairError::SegmentUnrecoverable
        })?;
    let all: Vec<Symbol> = rebuilt
        .committed()
        .into_iter()
        .map(VerifiedSymbol::into_symbol)
        .collect();
    let leaves = rebuilt.leaves();
    let mut symbols = Vec::with_capacity(count as usize);
    for esi in first_esi..end {
        let position = esi as usize;
        let symbol = all
            .get(position)
            .cloned()
            .ok_or(RepairError::InvalidFreshEsi)?;
        let path = prove_symbol_root_path(&leaves, position).ok_or(RepairError::InvalidFreshEsi)?;
        symbols.push((symbol, path));
    }
    Ok(RenewalPackage {
        segment,
        segment_root: *segment_root,
        space,
        symbols,
    })
}

/// Whether a symbol a new holder received is the committed symbol at its
/// ESI: its path leads to `segment_root` over a space of `space` symbols.
#[must_use]
pub fn verify_renewal_symbol(
    segment_root: &[u8; 32],
    space: u32,
    symbol: &Symbol,
    path: &[PathStep],
) -> bool {
    symbol.esi < space
        && verify_symbol_root_path(
            *segment_root,
            u64::from(space),
            u64::from(symbol.esi),
            symbol.esi,
            symbol_leaf(&symbol.data),
            path,
        )
}

/// Deterministic 1%-per-epoch draw deciding whether a repair batch is audited
/// against reconstructed source symbols (Section 6.10.8).
#[must_use]
pub fn should_audit_repair_batch(epoch_seed: &[u8; 32], object: &ObjectKey, segment: u64) -> bool {
    let h = hash_fields_bytes(&[REPAIR_TAG, epoch_seed, object, &segment.to_le_bytes()]);
    let mut b = [0u8; 4];
    if let Some(prefix) = h.get(..4) {
        b.copy_from_slice(prefix);
    }
    let roll = u32::from_le_bytes(b) % 1_000_000;
    roll < REPAIR_AUDIT_PPM
}

/// Verify a claimed repaired symbol (`claimed`) by regenerating its exact ESI
/// from the reconstructed `segment_bytes`. Returns `false` on a fraudulent repair.
///
/// # Errors
///
/// [`RepairError::Fountain`] if `profile` or `claimed.esi` is invalid.
pub fn verify_repaired_symbol(
    segment: u64,
    segment_bytes: &[u8],
    profile: &Profile,
    claimed: &Symbol,
) -> Result<bool, RepairError> {
    if claimed.segment != segment {
        return Ok(false);
    }
    let enc = SegmentEncoder::new(segment, segment_bytes, profile)?;
    let k = enc.k();
    if claimed.esi < k {
        return Err(RepairError::InvalidFreshEsi);
    }
    let expected = enc.repair_symbols(claimed.esi - k, 1)?;
    Ok(expected.first().is_some_and(|s| s.data == claimed.data))
}

/// Calculate the 1% stake slash (`stake / 100`) imposed on a validator that
/// submits a fraudulent repair (`bud_bad_repair_is_slashed`, Section 6.10.8).
#[must_use]
pub const fn bad_repair_slash_amount(repairer_stake: u64) -> u64 {
    ((repairer_stake as u128 * BAD_REPAIR_SLASH_BPS as u128) / 10_000) as u64
}

/// Blocks an assigned Full validator has to submit `RecordRepair` before
/// Instant Task Handover transfers the task to the next candidate (Section 7.6: 20 blocks).
pub const REPAIR_TASK_HANDOVER_BLOCKS: u64 = 20;

/// Scheduled segment repair duty tracked for 20-block Instant Task Handover (Section 7.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledRepairDuty {
    pub object: ObjectKey,
    pub segment: u64,
    pub assignee: [u8; 32],
    pub assigned_height: u64,
    pub started: bool,
}

/// Hand over a scheduled repair duty to the next Full candidate if `RecordRepair`
/// was not initiated within `REPAIR_TASK_HANDOVER_BLOCKS` blocks (Section 7.6).
#[must_use]
pub fn handover_expired_repair_duty(
    duty: &ScheduledRepairDuty,
    current_height: u64,
    ordered_full_candidates: &[[u8; 32]],
) -> Option<ScheduledRepairDuty> {
    if duty.started
        || current_height.saturating_sub(duty.assigned_height) < REPAIR_TASK_HANDOVER_BLOCKS
    {
        return None;
    }
    let len = ordered_full_candidates.len();
    if len == 0 {
        return None;
    }
    let next_assignee = if let Some(pos) = ordered_full_candidates
        .iter()
        .position(|v| *v == duty.assignee)
    {
        (1..len)
            .filter_map(|offset| ordered_full_candidates.get((pos + offset) % len).copied())
            .find(|v| *v != duty.assignee)?
    } else {
        ordered_full_candidates
            .iter()
            .copied()
            .find(|v| *v != duty.assignee)?
    };
    Some(ScheduledRepairDuty {
        object: duty.object,
        segment: duty.segment,
        assignee: next_assignee,
        assigned_height: current_height,
        started: false,
    })
}

/// Deterministic lazy repair scheduler used by duty-handover simulations.
pub mod scheduler;
pub use scheduler::{RepairScheduler, RepairTask};

#[cfg(test)]
mod tests {
    use super::super::custody::symbol_root;
    use super::*;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 64,
        fps: 10,
        k_max: 16,
    };

    #[test]
    fn handover_advances_every_twenty_blocks() {
        let holders: Vec<Address> = (1..=4u8).map(|i| [i; 32]).collect();
        let first = assign_repairer(&[9; 32], 0, &holders, 0).unwrap();
        let block_19 = assign_repairer(&[9; 32], 0, &holders, 19).unwrap();
        let block_20 = assign_repairer(&[9; 32], 0, &holders, 20).unwrap();
        assert_eq!(first, block_19);
        assert_ne!(first, block_20);
        assert!(assign_repairer(&[9; 32], 0, &[], 0).is_none());
    }

    #[test]
    fn a_renewal_is_rebuilt_off_chain_and_checked_against_the_committed_root() {
        let seg_bytes = b"segment payload reconstructed by an honest repairer".repeat(12);
        let enc = SegmentEncoder::new(0, &seg_bytes, &SMALL).unwrap();
        let k = enc.k();
        let space = 4 * k;
        let mut all = enc.source_symbols();
        all.extend(enc.repair_symbols(0, space - k).unwrap());
        let leaves: Vec<(u32, [u8; 32])> =
            all.iter().map(|s| (s.esi, symbol_leaf(&s.data))).collect();
        let root = symbol_root(&leaves);
        // Any k + 2 symbols of the first placement rebuild it.
        let live: Vec<Symbol> = all.iter().skip(1).take(k as usize + 2).cloned().collect();
        let package = build_segment_repair(
            0,
            seg_bytes.len() as u64,
            &SMALL,
            space,
            &root,
            2 * k..2 * k + 5,
            live.clone(),
        )
        .unwrap();
        assert_eq!(package.symbols.len(), 5);
        for (symbol, path) in &package.symbols {
            assert!(verify_renewal_symbol(&root, space, symbol, path));
            assert!(verify_repaired_symbol(0, &seg_bytes, &SMALL, symbol).unwrap());
            let mut forged = symbol.clone();
            forged.data[0] ^= 0xFF;
            assert!(!verify_renewal_symbol(&root, space, &forged, path));
            assert!(!verify_repaired_symbol(0, &seg_bytes, &SMALL, &forged).unwrap());
        }
        // A wrong root, a range past the space and too few symbols are refused.
        assert_eq!(
            build_segment_repair(
                0,
                seg_bytes.len() as u64,
                &SMALL,
                space,
                &[1; 32],
                2 * k..2 * k + 5,
                live.clone()
            ),
            Err(RepairError::RootMismatch)
        );
        assert_eq!(
            build_segment_repair(
                0,
                seg_bytes.len() as u64,
                &SMALL,
                space,
                &root,
                space - 2..space + 3,
                live
            ),
            Err(RepairError::InvalidFreshEsi)
        );
        assert_eq!(
            build_segment_repair(
                0,
                seg_bytes.len() as u64,
                &SMALL,
                space,
                &root,
                2 * k..2 * k + 5,
                all.iter().take(2).cloned()
            ),
            Err(RepairError::SegmentUnrecoverable)
        );
        assert_eq!(bad_repair_slash_amount(500_000), 5_000);
        let large_stake = u64::MAX / 10;
        assert_eq!(bad_repair_slash_amount(large_stake), large_stake / 100);
    }

    #[test]
    fn handover_expired_repair_duty_cycles_past_two_offline_candidates_without_ping_pong() {
        let c1 = [1u8; 32];
        let c2 = [2u8; 32];
        let c3 = [3u8; 32];
        let candidates = [c1, c2, c3];
        let duty0 = ScheduledRepairDuty {
            object: [0xAB; 32],
            segment: 0,
            assignee: c1,
            assigned_height: 100,
            started: false,
        };
        let duty1 = handover_expired_repair_duty(&duty0, 120, &candidates).unwrap();
        assert_eq!(duty1.assignee, c2);
        // When `c2` also times out, handover must advance to `c3` instead of ping-ponging back to `c1`.
        let duty2 = handover_expired_repair_duty(&duty1, 140, &candidates).unwrap();
        assert_eq!(
            duty2.assignee, c3,
            "second handover must reach third candidate rather than ping-ponging back to c1"
        );
        let duty3 = handover_expired_repair_duty(&duty2, 160, &candidates).unwrap();
        assert_eq!(duty3.assignee, c1);

        // Duplicate entries in `ordered_full_candidates` must still advance to the next distinct validator.
        let with_dups = [c1, c1, c2, c2, c3];
        let after_dup = handover_expired_repair_duty(&duty0, 120, &with_dups).unwrap();
        assert_eq!(after_dup.assignee, c2);
        let after_dup2 = handover_expired_repair_duty(&after_dup, 140, &with_dups).unwrap();
        assert_eq!(after_dup2.assignee, c3);
    }
}
