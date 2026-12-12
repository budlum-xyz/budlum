//! Choosing between two proofs of two chains that share an anchor.
//!
//! A verifier that holds one proof and is offered another keeps the chain
//! with more work after the point where the two chains part. It never keeps
//! the chain with more headers: headers are cheap, work is not.
//!
//! The work of a part of a proof is measured the way succinct proofs of work
//! measure it: for each level `mu`, the headers at level `mu` or above count
//! `2^mu` each, and a level above one counts only once it carries at least
//! `m` headers, so a handful of lucky headers cannot outweigh a sustained
//! chain. The part weighs as much as its best level.

use std::collections::BTreeSet;

use crate::{Hash32, NipopowProof, PowHeader, SecurityParams, TrustedAnchor};

/// Which of two proofs a verifier keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preferred {
    /// The proof the verifier already holds.
    Incumbent,
    /// The proof that was offered against it.
    Challenger,
    /// Neither proof verifies.
    Neither,
}

/// Choose between the proof a verifier holds and one offered against it,
/// both checked against the same trusted anchor and parameters.
///
/// A proof that does not verify never wins. Of two verifying proofs, the
/// challenger wins only with strictly more work after the last header both
/// proofs carry, so a tie keeps what the verifier already holds.
///
/// Public: exposed for light clients that hold a proof and are offered another;
/// the node itself does not link this crate.
#[must_use]
pub fn prefer(
    incumbent: &NipopowProof,
    challenger: &NipopowProof,
    anchor: &TrustedAnchor,
    params: &SecurityParams,
) -> Preferred {
    match (
        incumbent.verify(anchor, params),
        challenger.verify(anchor, params),
    ) {
        (false, false) => return Preferred::Neither,
        (true, false) => return Preferred::Incumbent,
        (false, true) => return Preferred::Challenger,
        (true, true) => {}
    }
    let fork = fork_height(incumbent, challenger);
    let held = work_after(incumbent, fork, params);
    let offered = work_after(challenger, fork, params);
    if offered > held {
        Preferred::Challenger
    } else {
        Preferred::Incumbent
    }
}

fn headers(proof: &NipopowProof) -> impl Iterator<Item = &PowHeader> {
    proof.prefix.iter().chain(proof.suffix.iter())
}

/// Height of the last header both proofs carry, or `None` when the only
/// thing they share is the anchor below every header.
fn fork_height(a: &NipopowProof, b: &NipopowProof) -> Option<u64> {
    let in_a: BTreeSet<Hash32> = headers(a).map(|h| h.id).collect();
    headers(b)
        .filter(|h| in_a.contains(&h.id))
        .map(|h| h.height)
        .max()
}

/// Work a proof shows above `fork`, measured at its best level.
fn work_after(proof: &NipopowProof, fork: Option<u64>, params: &SecurityParams) -> u128 {
    let above: Vec<&PowHeader> = headers(proof)
        .filter(|h| fork.is_none_or(|f| h.height > f))
        .collect();
    let mut best = 0u128;
    for mu in 1..=params.max_level() {
        let count = above.iter().filter(|h| h.level >= mu).count();
        // The lowest level always counts: every header is at level one or
        // above, so it is the chain itself, not a sample of lucky headers.
        if count == 0 || (mu > 1 && count < params.m()) {
            continue;
        }
        let weight = 1u128.checked_shl(u32::from(mu)).unwrap_or(u128::MAX);
        let count = u128::try_from(count).unwrap_or(u128::MAX);
        best = best.max(count.saturating_mul(weight));
    }
    best
}
