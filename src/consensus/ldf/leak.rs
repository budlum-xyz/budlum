//! The leak: how a lane that cannot reach its quorum recovers.
//!
//! When a lane's signers stay below two thirds, no LDF certificate forms and
//! finality stops (transactions go on, provisional blocks are accepted).
//! After [`super::params::LdfParams::leak_start_checkpoints`] checkpoints
//! without a certificate, the weight of the members that did not take part
//! starts to melt: it falls linearly over the next
//! [`LEAK_SPAN_CHECKPOINTS`] checkpoints to zero. Once the members that are
//! present hold two thirds of what remains, a certificate forms again and a
//! catch-up lock closes the provisional run. The same leak applies to lane A
//! and to lane B. There is no recovery lane.

use std::collections::BTreeSet;

use super::lanes::LaneSet;
use super::params::LdfParams;

/// This constant is exposed for the tests in `src/consensus/ldf/certificate.rs`, `src/tests/ldf_scenarios.rs`.
///
/// Checkpoints over which an absent member's weight melts to zero.
pub const LEAK_SPAN_CHECKPOINTS: u64 = 64;

/// The lane `set` after `missed` checkpoints without a certificate, with the
/// weight of every member not in `present` melted. A member that melts to
/// zero leaves the set.
#[must_use]
pub fn apply_leak(
    set: &LaneSet,
    present: &BTreeSet<[u8; 32]>,
    missed: u64,
    params: &LdfParams,
) -> LaneSet {
    let over = missed.saturating_sub(params.leak_start_checkpoints);
    if over == 0 {
        return set.clone();
    }
    let melted = over.min(LEAK_SPAN_CHECKPOINTS);
    let mut out = LaneSet::new(set.lane);
    for (id, member) in &set.members {
        let mut m = member.clone();
        if !present.contains(id) {
            let cut =
                m.weight.saturating_mul(u128::from(melted)) / u128::from(LEAK_SPAN_CHECKPOINTS);
            m.weight = m.weight.saturating_sub(cut);
        }
        if m.weight > 0 {
            out.members.insert(*id, m);
        }
    }
    out
}

/// The first `missed` count at which the members in `present` reach two
/// thirds of the leaked set, if they ever do.
#[must_use]
#[cfg(test)]
pub(crate) fn quorum_returns_at(
    set: &LaneSet,
    present: &BTreeSet<[u8; 32]>,
    params: &LdfParams,
) -> Option<u64> {
    let last = params.leak_start_checkpoints + LEAK_SPAN_CHECKPOINTS;
    (0..=last).find(|missed| {
        let leaked = apply_leak(set, present, *missed, params);
        leaked.reaches_two_thirds(leaked.weight_of(present.iter()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::lanes::LaneMember;
    use crate::consensus::ldf::sig::{BudlRow, Lane, LaneKey};

    fn set() -> LaneSet {
        let mut s = LaneSet::new(Lane::A);
        for i in 1..=3u8 {
            s.insert(LaneMember {
                id: [i; 32],
                weight: 64,
                key: LaneKey::Budl {
                    row: BudlRow::TestFast,
                    param: [i; 16],
                    root: [i; 32],
                    window: 5,
                    era_start: 0,
                },
                export_key: Vec::new(),
                standby: None,
            })
            .unwrap();
        }
        s
    }

    #[test]
    fn nothing_melts_before_the_start_and_absent_weight_melts_after() {
        let p = LdfParams::testnet();
        let s = set();
        let present: BTreeSet<[u8; 32]> = [[1u8; 32]].into_iter().collect();
        assert_eq!(apply_leak(&s, &present, p.leak_start_checkpoints, &p), s);
        let half = apply_leak(&s, &present, p.leak_start_checkpoints + 32, &p);
        assert_eq!(half.get(&[1; 32]).unwrap().weight, 64);
        assert_eq!(half.get(&[2; 32]).unwrap().weight, 32);
        let gone = apply_leak(&s, &present, p.leak_start_checkpoints + 64, &p);
        assert_eq!(gone.len(), 1);
    }

    #[test]
    fn the_quorum_of_the_present_members_returns() {
        let p = LdfParams::testnet();
        let s = set();
        let present: BTreeSet<[u8; 32]> = [[1u8; 32]].into_iter().collect();
        let at = quorum_returns_at(&s, &present, &p).unwrap();
        assert!(at > p.leak_start_checkpoints);
        let all: BTreeSet<[u8; 32]> = s.members.keys().copied().collect();
        assert_eq!(quorum_returns_at(&s, &all, &p), Some(0));
    }
}
