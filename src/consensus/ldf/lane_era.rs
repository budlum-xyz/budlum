//! When a validator's lane A key hands over to its next era.
//!
//! A lane A tree covers one era of slots and signs nothing past it, and the
//! keys of a genesis all start at slot 0, so they all end together: a network
//! whose validators do not hand over in time loses its finality at one height.
//! The plan here is read from the key and the chain alone. It gives one start
//! for the next era that does not move from checkpoint to checkpoint, because
//! the tree behind it takes minutes to an hour to derive, and leaves the old
//! key enough slots to sign until the set that names the new one is final.

use std::ops::RangeInclusive;

use budlum_budl::LeafMap;

/// Epochs the old key still covers when the next one starts. A lane set
/// changes at an epoch boundary once the checkpoint that committed it is
/// final, so the old key signs on while finality is late.
const OVERLAP_EPOCHS: u64 = 64;

/// The part of an era, counted from its end, in which the next key is made
/// and registered: one sixteenth, about 27 hours on testnet. A work-lane
/// member without a registered next era is told from there on.
pub const NOTICE_DIVISOR: u64 = 16;

/// Slots a node gives itself to derive the next tree: a validator that comes
/// late and still has to send the handover, and a work-lane node before the
/// era of a registered key begins. The two trees of an era take about half an
/// hour on one core with AVX2.
pub const LATE_ROOM_SLOTS: u64 = 1_200;

/// How far ahead the next era of a key may start when that is past the end of
/// the current one. A validator whose era ended while it was away names the
/// first era it can derive; anything later would only keep its seat silent.
pub const LATE_HANDOVER_SLOTS: u64 = 4_096;

/// The next era of a lane A key whose handover is due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraPlan {
    /// The slot the next era should start at.
    pub start: u64,
    /// The starts the chain still takes. A key already derived, or being
    /// derived, for one of them is used instead of a new one.
    pub usable: RangeInclusive<u64>,
}

/// The first slot past `now` a next era may start at, up to the last one.
#[must_use]
pub fn usable_starts(map: &LeafMap, now: u64) -> RangeInclusive<u64> {
    now.saturating_add(1)..=map.era_end().max(now.saturating_add(LATE_HANDOVER_SLOTS))
}

/// The first slot of the era a signer registers when it joins at slot `now`.
///
/// Its key file comes with the tree of the chain's first era, `era_slots`
/// long. That one is taken while half of it is left; a key of an era that is
/// over signs nothing, and one that is nearly over hands over at once.
#[must_use]
pub const fn joining_era(era_slots: u64, now: u64) -> u64 {
    if now < era_slots / 2 {
        0
    } else {
        now
    }
}

/// The handover plan of the key behind `map` at slot `now`, on a chain with
/// `epoch_slots` slots an epoch, or `None` while it is too early.
#[must_use]
pub fn plan(map: &LeafMap, epoch_slots: u64, now: u64) -> Option<EraPlan> {
    let epoch = epoch_slots.max(1);
    let usable = usable_starts(map, now);
    let planned = map
        .era_end()
        .saturating_sub(epoch.saturating_mul(OVERLAP_EPOCHS))
        / epoch
        * epoch;
    if planned <= map.era_start {
        // The era of a test row is shorter than the overlap: the next one
        // starts where this one ends, inside an epoch. The set of that epoch
        // is committed one slot before the epoch begins and has to name the
        // next key, so the handover goes out a quarter of an era before that.
        let start = map.era_end().max(now.saturating_add(1));
        let epoch_of_end = map.era_end() / epoch * epoch;
        let opens = epoch_of_end.saturating_sub(map.era_epochs() / 4 + 1);
        return (now >= opens).then_some(EraPlan { start, usable });
    }
    let opens = map
        .era_end()
        .saturating_sub(map.era_epochs() / NOTICE_DIVISOR)
        .min(planned.saturating_sub(LATE_ROOM_SLOTS));
    if now < opens {
        return None;
    }
    let ready = now.saturating_add(LATE_ROOM_SLOTS);
    let start = if ready <= planned {
        planned
    } else {
        ready.div_ceil(epoch).saturating_mul(epoch)
    };
    Some(EraPlan { start, usable })
}

/// Whether so little of the way to `plan.start` is left that the operator has
/// to look at it: the handover should have been on the chain long before.
#[must_use]
pub fn is_urgent(plan: &EraPlan, epoch_slots: u64, now: u64) -> bool {
    plan.start.saturating_sub(now) <= epoch_slots.saturating_mul(8).max(LATE_ROOM_SLOTS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::sig::LANE_ERA_SLOTS;

    const EPOCH: u64 = 50;

    fn production(era_start: u64) -> LeafMap {
        LeafMap::slots(era_start, 2 * LANE_ERA_SLOTS)
    }

    /// Asking for another start at every checkpoint threw every running
    /// derivation away and started the next one: none finished, and the node
    /// ended its era with one abandoned thread for each checkpoint.
    #[test]
    fn the_planned_start_does_not_move_while_the_tree_is_derived() {
        for era_start in [0, 50, 521_050] {
            let map = production(era_start);
            let opens = map.era_end() - LANE_ERA_SLOTS / 16;
            assert_eq!(plan(&map, EPOCH, opens - 1), None);
            let first = plan(&map, EPOCH, opens).expect("due");
            assert_eq!(first.start % EPOCH, 0);
            let overlap = map.era_end() - first.start;
            assert!((64 * EPOCH..65 * EPOCH).contains(&overlap), "{overlap}");
            for now in (opens..=first.start - LATE_ROOM_SLOTS).step_by(5) {
                assert_eq!(plan(&map, EPOCH, now).expect("due").start, first.start);
            }
        }
    }

    #[test]
    fn a_late_validator_gets_a_start_it_can_reach_and_the_chain_takes() {
        let map = production(0);
        for now in [
            map.era_end() - 64 * EPOCH,
            map.era_end() - 100,
            map.era_end() - 1,
            map.era_end(),
            map.era_end() + 9 * EPOCH + 3,
        ] {
            let plan = plan(&map, EPOCH, now).expect("due");
            assert!(plan.start >= now + LATE_ROOM_SLOTS, "{now}: {plan:?}");
            assert!(plan.usable.contains(&plan.start), "{now}: {plan:?}");
            assert_eq!(plan.start % EPOCH, 0);
            assert!(!plan.usable.contains(&now));
        }
    }

    #[test]
    fn an_era_shorter_than_an_epoch_hands_over_at_its_end() {
        let map = LeafMap {
            window: budlum_budl::EpochWindow(5),
            era_start: 8,
            leaves: 16,
            roles: 2,
        };
        // The set of the epoch from slot 10 on is committed at slot 9; two
        // slots before that the key of the era from slot 16 on is due.
        assert_eq!(plan(&map, 10, 6), None);
        assert_eq!(plan(&map, 10, 7).expect("due").start, 16);
        assert_eq!(plan(&map, 10, 15).expect("due").start, 16);
        assert_eq!(plan(&map, 10, 20).expect("due").start, 21);
    }

    #[test]
    fn a_handover_is_urgent_only_close_to_its_start() {
        let map = production(0);
        let due = plan(&map, EPOCH, map.era_end() - LANE_ERA_SLOTS / 16).expect("due");
        assert!(!is_urgent(&due, EPOCH, due.start - 5_000));
        assert!(is_urgent(&due, EPOCH, due.start - 100));
    }
}
