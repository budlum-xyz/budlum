use crate::core::address::Address;
use crate::core::chunk_map::ChunkMap;
use crate::core::shared::Shared;
use crate::domain::types::DomainId;
use serde::{Deserialize, Serialize};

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
pub(crate) const MAX_NONCE_GAP: u64 = 65_536;

/// Rows of the table past which no mint opens another channel. From half of it
/// on a new lock must carry ever more ([`ReplayNonceStore::channel_floor`]). The
/// way home is not bound by it: units that were let in come back whatever the
/// table holds.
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
/// nonce `n`" is exactly "the high water is at or past `n`". One row per
/// bridging sender bounds the memory by the number of distinct senders. The
/// mark only moves forward, and it leaves the store
/// (`ReplayNonceStore::drop_outlived`) only when every message it stands
/// before has expired: no traffic can push a live one out.
///
/// Gap semantics: accepting nonce `n` advances the mark past every
/// unprocessed `n' < n`, and a delayed pre-gap message is then refused. Its
/// transfer stays `Locked` and the expiry sweep refunds the owner, so the
/// sender loses nothing; the strict alternative - accepting only
/// `high_water + 1` - would let one abandoned lock wedge every later mint
/// of the same sender forever.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReplayNonceStore {
    #[serde(with = "crate::core::map_keys::chunked")]
    outbound_nonces: ChunkMap<(DomainId, DomainId, Address), u64>,
    /// The highest processed message nonce per direction and sender, with
    /// the block height at which the mark was last advanced. The height is
    /// committed in [`ReplayNonceStore::root`], so two nodes that process
    /// the same message at different heights carry different roots - the
    /// mark moves inside block execution, and until it does the height is
    /// part of the honest record.
    #[serde(with = "crate::core::map_keys::chunked")]
    processed_high_water: ChunkMap<(DomainId, DomainId, Address), (u64, u64)>,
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
        Self::default()
    }

    pub fn next_nonce(
        &mut self,
        source_domain: DomainId,
        target_domain: DomainId,
        sender: Address,
    ) -> u64 {
        let key = (source_domain, target_domain, sender);
        let nonce = self.outbound_nonces.get(&key).copied().unwrap_or(0);
        self.outbound_nonces.insert(key, nonce.saturating_add(1));
        nonce
    }

    /// Take back the nonce [`Self::next_nonce`] just handed out for
    /// `(source, target, sender, nonce)`, when the step that asked for it is
    /// refused and undone as a whole. Only the last nonce of the channel can
    /// go back, so no nonce a message carries is ever handed out again.
    pub(crate) fn take_back(
        &mut self,
        (source, target, sender, nonce): (DomainId, DomainId, Address, u64),
    ) {
        let key = (source, target, sender);
        if self.outbound_nonces.get(&key) != Some(&nonce.saturating_add(1)) {
            return;
        }
        if nonce == 0 {
            self.outbound_nonces.remove(&key);
        } else {
            self.outbound_nonces.insert(key, nonce);
        }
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
        let key = (source_domain, target_domain, *sender);
        if self.processed_high_water.len() >= MAX_PROCESSED_CHANNELS
            && !self.processed_high_water.contains_key(&key)
        {
            return Err(format!(
                "Cross-domain replay channel table is full (max {MAX_PROCESSED_CHANNELS})"
            ));
        }
        self.mark_returned_at(source_domain, target_domain, sender, nonce, current_height)
    }

    /// [`Self::mark_processed_at`] for a burn on its way home. It opens its
    /// channel in a full table too: one return channel stands per transfer that
    /// came in, and a sender who filled the table must not hold back units that
    /// are already on the way out.
    ///
    /// # Errors
    ///
    /// The refusal of [`Self::check_processed_at`].
    pub(crate) fn mark_returned_at(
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

    /// The least amount a new lock must carry for the room its mint takes in
    /// this table: nothing while there is plenty.
    pub(crate) fn channel_floor(&self) -> u64 {
        crate::tokenomics::pool_deposit::crowding_floor(
            self.processed_high_water.len(),
            MAX_PROCESSED_CHANNELS,
        )
    }

    /// Whether [`Self::mark_returned_at`] would take the nonce, without
    /// writing: a caller that has something else to do first asks here, so
    /// the mark cannot refuse a step that is already half done.
    ///
    /// # Errors
    ///
    /// The refusal the mark would give.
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
        if let Some((high_water, prev_height)) = self.processed_high_water.get(&key) {
            if current_height < *prev_height {
                return Err(format!(
                    "Cross-domain replay height {current_height} precedes previous high-water height {prev_height}"
                ));
            }
            if nonce <= *high_water {
                return Err("Cross-domain message was already processed".into());
            }
            if nonce - *high_water > MAX_NONCE_GAP {
                let gap = nonce - *high_water;
                return Err(format!(
                    "Cross-domain nonce gap {gap} exceeds {MAX_NONCE_GAP}"
                ));
            }
        } else if nonce > MAX_NONCE_GAP {
            return Err(format!(
                "Cross-domain initial nonce {nonce} exceeds {MAX_NONCE_GAP}"
            ));
        }
        Ok(())
    }

    /// Drop the marks that guard nothing any more at `current_height`.
    ///
    /// A mark set at height `h` stands before messages numbered at or below
    /// it, all handed out by then, and a bridge message lives at most
    /// `lifetime` blocks. Past that every one of them is refused as expired
    /// and its transfer has left the state the message moves, so the mark is
    /// memory of something that cannot come back. Kept for ever, the marks of
    /// `MAX_PROCESSED_CHANNELS` senders would close the mint to everyone who
    /// comes after them.
    ///
    /// A mark past half of [`MAX_NONCE_GAP`] stays: a channel without a mark
    /// may only begin inside the gap, and its next nonce would be outside.
    ///
    /// The rows that go are written, nothing else: a pass that drops none
    /// leaves the table and its root as they are.
    pub(crate) fn drop_outlived(store: &mut Shared<Self>, current_height: u64, lifetime: u64) {
        let outlived: Vec<_> = store
            .processed_high_water
            .iter()
            .filter(|(_, (high_water, height))| {
                *high_water <= MAX_NONCE_GAP / 2 && height.saturating_add(lifetime) < current_height
            })
            .map(|(channel, _)| *channel)
            .collect();
        for channel in outlived {
            store.processed_high_water.remove(&channel);
        }
    }

    /// Whether no channel was ever used.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.outbound_nonces.is_empty() && self.processed_high_water.is_empty()
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut leaves = Vec::new();

        for ((source, target, sender), nonce) in self.outbound_nonces.iter() {
            leaves.push(crate::core::hash::hash_fields_bytes(&[
                b"BDLM_NONCE_LEAF_V1",
                &source.to_le_bytes(),
                &target.to_le_bytes(),
                sender.as_bytes(),
                &nonce.to_le_bytes(),
            ]));
        }

        for ((source, target, sender), (high_water, height)) in self.processed_high_water.iter() {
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
impl ReplayNonceStore {
    /// Number of distinct (direction, sender) rows the replay memory holds.
    /// Bounded by the number of distinct bridging senders, never by traffic.
    #[must_use]
    pub(crate) fn processed_count(&self) -> usize {
        self.processed_high_water.len()
    }

    pub(crate) fn processed_chunks_apart(&self, other: &Self) -> usize {
        self.processed_high_water
            .chunks_apart(&other.processed_high_water)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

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

    /// The last nonce goes back when its step is undone, and only the last:
    /// a nonce some message still carries is never handed out twice.
    #[test]
    fn only_the_last_nonce_of_a_channel_is_taken_back() {
        let mut store = ReplayNonceStore::new();
        let s = sender(7);
        let empty = store.root();
        assert_eq!(store.next_nonce(1, 2, s), 0);
        store.take_back((1, 2, s, 0));
        assert_eq!(store.root(), empty);

        assert_eq!(store.next_nonce(1, 2, s), 0);
        let after_one = store.root();
        assert_eq!(store.next_nonce(1, 2, s), 1);
        store.take_back((1, 2, s, 0));
        assert_ne!(store.root(), after_one, "nonce 1 is still out");
        store.take_back((1, 2, s, 1));
        assert_eq!(store.root(), after_one);
        assert_eq!(store.next_nonce(1, 2, s), 1);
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

    /// The table took one row per sender for ever: 65 536 dust transfers
    /// closed the bridge to every later sender.
    #[test]
    fn a_full_table_opens_again_once_its_messages_have_expired() {
        let numbered = |n: usize| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&n.to_le_bytes());
            Address::from(bytes)
        };
        let mut store = Shared::from(ReplayNonceStore::new());
        for n in 0..MAX_PROCESSED_CHANNELS {
            store
                .mark_processed_at(1, 2, &numbered(n), 0, 10)
                .expect("room");
        }
        let late = numbered(MAX_PROCESSED_CHANNELS);
        ReplayNonceStore::drop_outlived(&mut store, 110, 100);
        store
            .mark_processed_at(1, 2, &late, 0, 110)
            .expect_err("every mark still stands before a live message");
        assert!(store.is_processed(1, 2, &numbered(0), 0));
        // Units that came in go home through a full table.
        store
            .mark_returned_at(2, 1, &numbered(0), 0, 110)
            .expect("the way home is open");
        store
            .mark_returned_at(2, 1, &numbered(0), 0, 110)
            .expect_err("a burn comes home once");

        ReplayNonceStore::drop_outlived(&mut store, 111, 100);
        assert_eq!(
            store.processed_count(),
            1,
            "only the burn of height 110 is remembered"
        );
        store
            .mark_processed_at(1, 2, &late, 0, 111)
            .expect("the table opened");
    }

    #[test]
    fn a_crowding_table_asks_ever_more_of_the_next_lock() {
        let mut store = ReplayNonceStore::new();
        let mut floors = std::collections::BTreeSet::new();
        for n in 0..MAX_PROCESSED_CHANNELS {
            let floor = store.channel_floor();
            assert_eq!(floor == 0, n < MAX_PROCESSED_CHANNELS / 2, "at row {n}");
            floors.insert(floor);
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&n.to_le_bytes());
            store
                .mark_processed_at(1, 2, &Address::from(bytes), 0, 10)
                .expect("room");
        }
        assert_eq!(floors.len(), 9, "eight steps after the free half");
        assert!(store.channel_floor() >= *floors.last().expect("steps"));
    }

    #[test]
    fn a_mark_the_next_nonce_needs_is_kept() {
        let mut store = Shared::from(ReplayNonceStore::new());
        let (busy, quiet) = (sender(1), sender(2));
        for nonce in [MAX_NONCE_GAP / 2, MAX_NONCE_GAP] {
            store.mark_processed_at(1, 2, &busy, nonce, 1).unwrap();
        }
        store
            .mark_processed_at(1, 2, &quiet, MAX_NONCE_GAP / 2, 1)
            .unwrap();
        ReplayNonceStore::drop_outlived(&mut store, 1_000_000, 100);
        store
            .mark_processed_at(1, 2, &busy, MAX_NONCE_GAP + 1, 1_000_000)
            .expect("the channel goes on");
        store
            .mark_processed_at(1, 2, &quiet, MAX_NONCE_GAP / 2 + 1, 1_000_000)
            .expect("the channel goes on");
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
