use crate::core::address::Address;
use crate::domain::types::DomainId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Minimum blocks before a settled bridge row can be dropped.
///
/// Must be >= the maximum reorg depth for the chain's consensus. The bridge
/// derives its settled-row retention from this depth, so the two horizons
/// cannot drift apart by an edit to one of them.
pub const FINALITY_PRUNE_DEPTH: u64 = 1000;

/// Maximum forward jump accepted in a single [`ReplayNonceStore::mark_processed_at`]
/// transition. Bounds how many skipped nonces one out-of-order message can burn
/// so a single forged or corrupted jump cannot advance the high-water mark to
/// `u64::MAX` and permanently brick the sender's channel.
///
/// Convenience: exposed so relayers and callers can check the forward-gap
/// ceiling against their own batching window.
pub const MAX_NONCE_GAP: u64 = 65_536;

/// Hard ceiling on distinct `(source_domain, target_domain, sender)` replay
/// channels hashed into [`ReplayNonceStore::root`].
const MAX_PROCESSED_CHANNELS: usize = 65_536;

/// Replay protection for cross-domain messages, held as one high-water mark
/// per (source, target, sender) direction.
///
/// The store used to remember every processed message id in a set (plus a
/// height per id). Replay memory was therefore proportional to traffic, and
/// the interim fix bounded it with a cap that evicted the oldest rows - a
/// bound that paid for itself by opening a replay window measured in
/// whatever the eviction horizon was.
///
/// The high-water mark removes the trade-off instead of negotiating it.
/// Message nonces are assigned sequentially per direction and sender by
/// [`ReplayNonceStore::next_nonce`], so "this direction already processed
/// nonce `n`" is exactly "the high water is at or past `n`": one row per
/// sender and direction, whatever the traffic.
///
/// A row that nothing moved for the bridge's retention is dropped
/// ([`ReplayNonceStore::prune`]). Without that every sender the bridge ever
/// had stayed a leaf of the root, and the ceiling on marks, once reached,
/// shut out every new sender for ever. Neither drop reopens anything:
///
/// * A message moves value once because its transfer does: a mint takes a
///   row that is `Locked`, an unlock one that is `Burned`, and neither
///   status comes back. The mark refuses a repeat before that is asked.
/// * A sender whose counter was dropped goes on from the highest nonce any
///   dropped counter of that direction had, so no message id comes twice.
///
/// Gap semantics: accepting nonce `n` advances the mark past every
/// unprocessed `n' < n`, and a delayed pre-gap message is then refused. Its
/// transfer stays `Locked` and the expiry sweep refunds the owner, so the
/// sender loses nothing; the strict alternative - accepting only
/// `high_water + 1` - would let one abandoned lock wedge every later mint
/// of the same sender forever.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReplayNonceStore {
    /// The next nonce per direction and sender, with the height of the
    /// first sweep after it was given out; 0 until that sweep.
    #[serde(with = "crate::core::map_keys")]
    outbound_nonces: BTreeMap<(DomainId, DomainId, Address), (u64, u64)>,
    /// Where a sender without a counter begins, per direction: the highest
    /// next nonce of a dropped counter.
    #[serde(with = "crate::core::map_keys")]
    floors: BTreeMap<(DomainId, DomainId), u64>,
    /// The highest processed message nonce per direction and sender, with
    /// the block height at which the mark was last advanced. The height is
    /// committed in [`ReplayNonceStore::root`], so two nodes that process
    /// the same message at different heights carry different roots - the
    /// mark moves inside block execution, and until it does the height is
    /// part of the honest record.
    #[serde(with = "crate::core::map_keys")]
    processed_high_water: BTreeMap<(DomainId, DomainId, Address), (u64, u64)>,
}

/// One counter as it stood before a message took a nonce of it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Counter {
    key: (DomainId, DomainId, Address),
    row: Option<(u64, u64)>,
}

/// There is no reader for the store shape that ended after
/// `processed_messages` + `processed_at_height`, and none for the shorter
/// per-message row before it.
///
/// One existed (`LegacyReplayNonceStoreV1`): it decoded the shorter row and
/// filled the heights with nothing. `root()` committed those heights, so a
/// node that loaded the shorter row committed a different global header
/// than a peer holding the same ids with their heights. No network has
/// launched, so no such row exists to be loyal to; the loader in
/// `storage/db.rs` refuses a row the current shape does not decode, and
/// says why, instead of quietly diverging.
impl ReplayNonceStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            outbound_nonces: BTreeMap::new(),
            floors: BTreeMap::new(),
            processed_high_water: BTreeMap::new(),
        }
    }

    /// Drops the counters and marks nothing moved for `retention` blocks,
    /// and dates the counters used since the last sweep.
    pub(crate) fn prune(&mut self, height: u64, retention: u64) {
        let cutoff = height.saturating_sub(retention);
        let floors = &mut self.floors;
        self.outbound_nonces.retain(|(source, target, _), row| {
            if row.1 == 0 {
                row.1 = height;
            }
            let kept = row.1 >= cutoff;
            if !kept {
                let floor = floors.entry((*source, *target)).or_default();
                *floor = (*floor).max(row.0);
            }
            kept
        });
        self.processed_high_water
            .retain(|_, (_, moved)| *moved >= cutoff);
    }

    /// The counter of a direction and sender, to put back when the message
    /// it was read for is refused.
    pub(crate) fn counter(
        &self,
        source_domain: DomainId,
        target_domain: DomainId,
        sender: Address,
    ) -> Counter {
        let key = (source_domain, target_domain, sender);
        Counter {
            key,
            row: self.outbound_nonces.get(&key).copied(),
        }
    }

    pub(crate) fn put_back(&mut self, counter: Counter) {
        match counter.row {
            Some(row) => self.outbound_nonces.insert(counter.key, row),
            None => self.outbound_nonces.remove(&counter.key),
        };
    }

    pub fn next_nonce(
        &mut self,
        source_domain: DomainId,
        target_domain: DomainId,
        sender: Address,
    ) -> u64 {
        let nonce = self.peek_nonce(source_domain, target_domain, sender);
        self.outbound_nonces.insert(
            (source_domain, target_domain, sender),
            (nonce.saturating_add(1), 0),
        );
        nonce
    }

    /// The nonce [`Self::next_nonce`] would take, without taking it.
    pub(crate) fn peek_nonce(
        &self,
        source_domain: DomainId,
        target_domain: DomainId,
        sender: Address,
    ) -> u64 {
        self.outbound_nonces
            .get(&(source_domain, target_domain, sender))
            .map_or_else(
                || {
                    let floor = self.floors.get(&(source_domain, target_domain));
                    floor.copied().unwrap_or(0)
                },
                |(next, _)| *next,
            )
    }

    /// Has this direction already processed `nonce` for `sender`?
    #[must_use]
    pub fn is_processed(
        &self,
        source_domain: DomainId,
        target_domain: DomainId,
        sender: &Address,
        nonce: u64,
    ) -> bool {
        self.processed_high_water
            .get(&(source_domain, target_domain, *sender))
            .is_some_and(|(high_water, _)| nonce <= *high_water)
    }

    /// Advance the per-direction high-water mark to `nonce`.
    ///
    /// Refuses any nonce at or below the current mark: an exact repeat is a
    /// replay, and a nonce the mark already passed is spent (see the gap
    /// semantics on the struct). The height is recorded next to the mark and
    /// committed in [`ReplayNonceStore::root`].
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn mark_processed_at(
        &mut self,
        source_domain: DomainId,
        target_domain: DomainId,
        sender: &Address,
        nonce: u64,
        current_height: u64,
    ) -> Result<(), String> {
        self.check_processed_at(source_domain, target_domain, sender, nonce, current_height)?;
        self.processed_high_water.insert(
            (source_domain, target_domain, *sender),
            (nonce, current_height),
        );
        Ok(())
    }

    /// Whether [`Self::mark_processed_at`] would take `nonce`.
    pub(crate) fn check_processed_at(
        &self,
        source_domain: DomainId,
        target_domain: DomainId,
        sender: &Address,
        nonce: u64,
        current_height: u64,
    ) -> Result<(), String> {
        if source_domain == target_domain {
            return Err(format!(
                "Cross-domain replay channel source and target domains must differ (both={source_domain})"
            ));
        }
        if nonce == u64::MAX {
            return Err("Cross-domain message nonce u64::MAX is reserved".into());
        }
        let key = (source_domain, target_domain, *sender);
        // The gap bound is against a nonce nobody gave out. One this store
        // gave out itself is honest however far it lies, and stays so after
        // its counter was dropped into the floor.
        let next = self.outbound_nonces.get(&key).map_or(0, |(next, _)| *next);
        let floor = self.floors.get(&(source_domain, target_domain));
        let issued = nonce < next.max(floor.copied().unwrap_or(0));
        if let Some((high_water, prev_height)) = self.processed_high_water.get(&key) {
            if current_height < *prev_height {
                return Err(format!(
                    "Cross-domain replay height {current_height} precedes previous high-water height {prev_height}"
                ));
            }
            if nonce <= *high_water {
                return Err("Cross-domain message was already processed".into());
            }
            if !issued && nonce - *high_water > MAX_NONCE_GAP {
                let gap = nonce - *high_water;
                return Err(format!(
                    "Cross-domain nonce gap {gap} exceeds {MAX_NONCE_GAP}"
                ));
            }
        } else {
            if !issued && nonce > MAX_NONCE_GAP {
                return Err(format!(
                    "Cross-domain initial nonce {nonce} exceeds {MAX_NONCE_GAP}"
                ));
            }
            if self.processed_high_water.len() >= MAX_PROCESSED_CHANNELS {
                return Err(format!(
                    "Cross-domain replay channel table is full (max {MAX_PROCESSED_CHANNELS})"
                ));
            }
        }
        Ok(())
    }

    /// Number of distinct (direction, sender) rows the replay memory holds.
    /// Bounded by the senders of the last weeks, never by traffic.
    #[must_use]
    pub fn processed_count(&self) -> usize {
        self.processed_high_water.len()
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut leaves = Vec::new();

        for ((source, target, sender), (next, height)) in &self.outbound_nonces {
            leaves.push(crate::core::hash::hash_fields_bytes(&[
                b"BDLM_NONCE_LEAF_V1",
                &source.to_le_bytes(),
                &target.to_le_bytes(),
                sender.as_bytes(),
                &next.to_le_bytes(),
                &height.to_le_bytes(),
            ]));
        }

        for ((source, target), next) in &self.floors {
            leaves.push(crate::core::hash::hash_fields_bytes(&[
                b"BDLM_NONCE_FLOOR_LEAF_V1",
                &source.to_le_bytes(),
                &target.to_le_bytes(),
                &next.to_le_bytes(),
            ]));
        }

        for ((source, target, sender), (high_water, height)) in &self.processed_high_water {
            leaves.push(crate::core::hash::hash_fields_bytes(&[
                b"BDLM_PROCESSED_HIGH_WATER_LEAF_V1",
                &source.to_le_bytes(),
                &target.to_le_bytes(),
                sender.as_bytes(),
                &high_water.to_le_bytes(),
                &height.to_le_bytes(),
            ]));
        }

        crate::settlement::commitment_tree::merkle_root(&leaves)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    #[test]
    fn the_first_nonce_zero_is_accepted_then_refused_as_a_replay() {
        let mut store = ReplayNonceStore::new();
        let s = sender(7);
        assert!(!store.is_processed(1, 2, &s, 0));
        assert!(store.mark_processed_at(1, 2, &s, 0, 1).is_ok());
        assert!(store.is_processed(1, 2, &s, 0));
        assert_eq!(
            store.mark_processed_at(1, 2, &s, 0, 2),
            Err("Cross-domain message was already processed".to_string())
        );
    }

    #[test]
    fn any_nonce_at_or_below_the_high_water_is_refused() {
        let mut store = ReplayNonceStore::new();
        let s = sender(7);
        store.mark_processed_at(1, 2, &s, 3, 10).unwrap();
        for spent in [0u64, 1, 2, 3] {
            assert!(store.mark_processed_at(1, 2, &s, spent, 11).is_err());
            assert!(store.is_processed(1, 2, &s, spent));
        }
        assert!(store.mark_processed_at(1, 2, &s, 4, 12).is_ok());
    }

    #[test]
    fn a_gap_advances_the_high_water_past_the_missing_nonces() {
        let mut store = ReplayNonceStore::new();
        let s = sender(7);
        assert!(store.mark_processed_at(1, 2, &s, 5, 100).is_ok());
        assert!(
            store.mark_processed_at(1, 2, &s, 4, 101).is_err(),
            "a nonce the high water already passed is spent, replay or not"
        );
        assert!(
            !store.is_processed(1, 2, &s, 6),
            "a nonce above the high water is still new"
        );
    }

    #[test]
    fn senders_and_directions_are_independent() {
        let mut store = ReplayNonceStore::new();
        let a = sender(1);
        let b = sender(2);
        store.mark_processed_at(1, 2, &a, 0, 1).unwrap();
        // Same nonce, different sender: an independent row.
        assert!(store.mark_processed_at(1, 2, &b, 0, 1).is_ok());
        // Same sender, different direction: an independent row.
        assert!(store.mark_processed_at(1, 3, &a, 0, 1).is_ok());
        assert!(store.mark_processed_at(2, 1, &a, 0, 1).is_ok());
        assert_eq!(store.processed_count(), 4);
        assert!(store.is_processed(1, 2, &a, 0));
        assert!(!store.is_processed(1, 2, &a, 1));
    }

    #[test]
    fn the_row_count_is_bounded_by_distinct_senders() {
        let mut store = ReplayNonceStore::new();
        let s = sender(7);
        for nonce in 0..50u64 {
            assert!(store.mark_processed_at(1, 2, &s, nonce, 10 + nonce).is_ok());
        }
        assert_eq!(
            store.processed_count(),
            1,
            "one sender is one row, whatever the traffic"
        );
        assert!(store.mark_processed_at(1, 2, &sender(8), 0, 60).is_ok());
        assert_eq!(store.processed_count(), 2);
    }

    #[test]
    fn a_full_table_of_marks_empties_and_takes_new_senders() {
        let mut store = ReplayNonceStore::new();
        for n in 0..MAX_PROCESSED_CHANNELS as u64 {
            let mut who = [1u8; 32];
            who[..8].copy_from_slice(&n.to_le_bytes());
            store
                .mark_processed_at(1, 2, &Address::from(who), 0, 5)
                .unwrap();
        }
        let late = sender(9);
        assert!(store.mark_processed_at(1, 2, &late, 0, 6).is_err());
        store.prune(105, 100);
        assert!(store.mark_processed_at(1, 2, &late, 0, 105).is_err());
        store.prune(106, 100);
        assert_eq!(store.processed_count(), 0);
        assert!(store.mark_processed_at(1, 2, &late, 0, 106).is_ok());
    }

    #[test]
    fn a_dropped_counter_never_gives_a_nonce_twice() {
        let (quiet, busy) = (sender(1), sender(2));
        let mut store = ReplayNonceStore::new();
        for _ in 0..3 {
            let _ = store.next_nonce(1, 2, quiet);
        }
        store.prune(10, 100);
        let _ = store.next_nonce(1, 2, busy);
        store.prune(110, 100);
        assert_eq!(store.outbound_nonces.len(), 2, "still within its time");
        store.prune(111, 100);
        assert_eq!(store.outbound_nonces.len(), 1);
        assert_eq!(store.next_nonce(1, 2, quiet), 3);
        assert_eq!(store.next_nonce(1, 2, sender(3)), 3, "nor to another");
        assert_eq!(store.next_nonce(1, 2, busy), 1);
        assert_eq!(store.next_nonce(2, 1, quiet), 0, "another direction");
        // What the store gave out is taken however far it lies.
        store.floors.insert((1, 2), 10 * MAX_NONCE_GAP);
        let far = store.next_nonce(1, 2, sender(4));
        assert!(store.mark_processed_at(1, 2, &sender(5), far, 1).is_err());
        // Also when the counter it came from was dropped before the mint.
        store.prune(200, 100);
        store.prune(301, 100);
        assert!(store.outbound_nonces.is_empty());
        assert!(store.mark_processed_at(1, 2, &sender(4), far, 301).is_ok());
    }

    #[test]
    fn a_refused_message_puts_its_counter_back() {
        let mut store = ReplayNonceStore::new();
        let empty = store.root();
        let before = store.counter(1, 2, sender(1));
        let _ = store.next_nonce(1, 2, sender(1));
        store.put_back(before);
        assert_eq!(store.root(), empty);
        let _ = store.next_nonce(1, 2, sender(1));
        let one = store.root();
        let before = store.counter(1, 2, sender(1));
        let _ = store.next_nonce(1, 2, sender(1));
        store.put_back(before);
        assert_eq!(store.root(), one);
    }

    #[test]
    fn heights_stay_committed_in_the_replay_root() {
        let s = sender(7);
        let mut first = ReplayNonceStore::new();
        first.mark_processed_at(1, 2, &s, 3, 7).unwrap();
        let mut second = ReplayNonceStore::new();
        second.mark_processed_at(1, 2, &s, 3, 8).unwrap();
        assert_ne!(
            first.root(),
            second.root(),
            "the same mark advanced at different heights must not share a root"
        );
        let mut third = ReplayNonceStore::new();
        third.mark_processed_at(1, 2, &s, 3, 7).unwrap();
        assert_eq!(first.root(), third.root());
    }

    #[test]
    fn the_high_water_survives_the_persisted_encoding() {
        let mut store = ReplayNonceStore::new();
        let s = sender(7);
        store.mark_processed_at(1, 2, &s, 3, 123).unwrap();
        let _ = store.next_nonce(1, 2, s);
        let bytes = bincode::serialize(&store).expect("the store serializes");
        let reloaded: ReplayNonceStore =
            bincode::deserialize(&bytes).expect("the store deserializes");
        assert!(reloaded.is_processed(1, 2, &s, 3));
        assert!(!reloaded.is_processed(1, 2, &s, 4));
        assert_eq!(reloaded.processed_count(), 1);
        assert_eq!(
            reloaded.root(),
            store.root(),
            "the reloaded store must reproduce the committed root bit for bit"
        );
    }

    /// The row shape that remembered every processed message id (with or
    /// without its heights) is refused.
    ///
    /// A per-message row decoded through a legacy shape put a different
    /// `replay_nonce_root` into this node's global header than its peers
    /// computed. A shorter row now fails to decode, and the loader reports
    /// it, instead of loading a store whose committed root nobody else can
    /// reproduce.
    #[test]
    fn a_row_from_the_per_message_shape_is_refused() {
        use crate::cross_domain::message::MessageId;
        use std::collections::BTreeSet;

        #[derive(serde::Serialize)]
        struct PerMessageRow {
            #[serde(with = "crate::core::map_keys")]
            outbound_nonces: BTreeMap<(DomainId, DomainId, Address), u64>,
            processed_messages: BTreeSet<MessageId>,
        }

        let mut old = PerMessageRow {
            outbound_nonces: BTreeMap::new(),
            processed_messages: BTreeSet::new(),
        };
        old.outbound_nonces
            .insert((1, 2, Address::from([9u8; 32])), 7);
        old.processed_messages.insert([3u8; 32]);
        let bytes = bincode::serialize(&old).expect("old row serializes");

        assert!(
            bincode::deserialize::<ReplayNonceStore>(&bytes).is_err(),
            "the current shape must not silently accept the per-message row"
        );
    }

    #[test]
    fn replay_nonce_store_refuses_u64_max_and_unbounded_jumps() {
        let mut store = ReplayNonceStore::new();
        let s = sender(9);
        assert!(store.mark_processed_at(1, 2, &s, u64::MAX, 1).is_err());
        assert!(store
            .mark_processed_at(1, 2, &s, MAX_NONCE_GAP + 1, 1)
            .is_err());
        assert!(!store.is_processed(1, 2, &s, 0));
        assert!(store.mark_processed_at(1, 2, &s, 0, 1).is_ok());
        assert!(store
            .mark_processed_at(1, 2, &s, MAX_NONCE_GAP + 1, 2)
            .is_err());
        assert!(store.mark_processed_at(1, 2, &s, 1, 2).is_ok());
    }
}
