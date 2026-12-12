//! Slot validity: whether an accepted attestation is still true.
//!
//! An attestation that was final when it was accepted can be contradicted
//! later without anyone filing a challenge: the next accepted attestation of
//! the same domain and evidence version descends from a different parent.
//! [`crate::cross_domain::external::falsity`] turns that witness into a
//! slash when a challenger brings it. This module answers the read-side
//! question with the same witness: a slot whose adjacent successor was built
//! on another block is [`SlotStatus::Superseded`] and is not read as live,
//! whether or not anyone has been slashed for it yet.
//!
//! Only an adjacent successor speaks. A block two heights up names its own
//! parent, not this slot, so it says nothing about this slot either way.
//! When two adjacent successors disagree, one building on this slot and one
//! elsewhere, the external chain equivocated and the slot is held rather
//! than ruled: [`SlotStatus::HeldForEquivocation`].
//!
//! WIRING: wired - `DomainRegistration::slot_status` and
//! `DomainRegistration::contradicted_slots` read the parents the intake
//! records on acceptance, and `bud_getExternalDomainStatus` reports each
//! contradicted slot.

use serde::{Deserialize, Serialize};

/// What an accepted slot reads as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotStatus {
    /// No adjacent successor contradicts the slot.
    Live,
    /// An adjacent successor descends from `parent`, not from this slot.
    Superseded { at_height: u64, parent: [u8; 32] },
    /// Adjacent successors disagree about this slot; neither is ruled.
    HeldForEquivocation { at_height: u64 },
}

impl SlotStatus {
    /// Whether the slot may be read as a live statement about its chain.
    #[must_use]
    pub const fn is_live(self) -> bool {
        matches!(self, Self::Live)
    }

    /// The label RPC carries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Superseded { .. } => "superseded",
            Self::HeldForEquivocation { .. } => "held-for-equivocation",
        }
    }
}

/// Rule on a slot at `height` that attested `block`, given the parents its
/// accepted successors bind, as `(height, parent)` for one evidence version.
///
/// A slot that binds no block cannot be contradicted by ancestry and reads
/// live. A successor whose height is not exactly `height + 1` is ignored.
#[must_use]
pub fn status_of<I>(height: u64, block: Option<[u8; 32]>, successors: I) -> SlotStatus
where
    I: IntoIterator<Item = (u64, [u8; 32])>,
{
    let Some(block) = block else {
        return SlotStatus::Live;
    };
    let Some(next) = height.checked_add(1) else {
        return SlotStatus::Live;
    };
    let mut confirms = false;
    let mut elsewhere: Option<[u8; 32]> = None;
    for (at, parent) in successors {
        if at != next {
            continue;
        }
        if parent == block {
            confirms = true;
        } else {
            elsewhere = Some(elsewhere.map_or(parent, |p| p.min(parent)));
        }
    }
    match (confirms, elsewhere) {
        (true, Some(_)) => SlotStatus::HeldForEquivocation { at_height: next },
        (false, Some(parent)) => SlotStatus::Superseded {
            at_height: next,
            parent,
        },
        _ => SlotStatus::Live,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 32] = [0xAA; 32];
    const B: [u8; 32] = [0xBB; 32];

    #[test]
    fn a_slot_with_no_successor_is_live() {
        assert_eq!(status_of(10, Some(A), []), SlotStatus::Live);
    }

    #[test]
    fn a_successor_built_on_the_slot_keeps_it_live() {
        assert_eq!(status_of(10, Some(A), [(11, A)]), SlotStatus::Live);
    }

    #[test]
    fn a_successor_built_elsewhere_supersedes_the_slot() {
        assert_eq!(
            status_of(10, Some(A), [(11, B)]),
            SlotStatus::Superseded {
                at_height: 11,
                parent: B
            }
        );
        assert!(!status_of(10, Some(A), [(11, B)]).is_live());
    }

    #[test]
    fn disagreeing_successors_hold_the_slot() {
        assert_eq!(
            status_of(10, Some(A), [(11, B), (11, A)]),
            SlotStatus::HeldForEquivocation { at_height: 11 }
        );
    }

    #[test]
    fn only_an_adjacent_successor_speaks() {
        assert_eq!(status_of(10, Some(A), [(12, B), (9, B)]), SlotStatus::Live);
        assert_eq!(status_of(u64::MAX, Some(A), [(0, B)]), SlotStatus::Live);
    }

    #[test]
    fn a_slot_that_binds_no_block_reads_live() {
        assert_eq!(status_of(10, None, [(11, B)]), SlotStatus::Live);
    }

    #[test]
    fn the_verdict_does_not_depend_on_successor_order() {
        let c = [0xCC; 32];
        assert_eq!(
            status_of(10, Some(A), [(11, B), (11, c)]),
            status_of(10, Some(A), [(11, c), (11, B)])
        );
    }
}
