//! Gossip Message Deduplication & Peer Scoring.
//!
//! Prevents processing the same gossip message twice (reduces CPU/IO waste)
//! And tracks per-peer message quality for scoring.
//!
//! ## Deduplication
//! Uses a bounded LRU-like ring buffer of recently seen message hashes.
//! Messages older than `dedup_window` entries are evicted automatically.
//! This prevents both accidental duplicates and deliberate replay attacks.
//!
//! ## Peer Scoring
//! Each peer gets a score based on:
//! - Valid messages delivered (+1 per valid message)
//! - Duplicate messages sent (-0.5 per duplicate)
//! - Timely messages (+0.5 for messages within propagation window)
//!
//! A peer that authors its duplicates is banned at `MIN_PEER_SCORE`, a relay
//! only at `MAX_DUPLICATE_COUNT`. Invalid messages are charged by
//! `PeerManager`, not here.

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};

/// Default deduplication window size (number of recent message hashes to keep).
pub(crate) const DEFAULT_DEDUP_WINDOW: usize = 10_000;

/// Hard upper bound on `window_size` to prevent OOM pre-allocation.
const MAX_DEDUP_WINDOW: usize = 1_000_000;

/// Maximum number of peers whose scores are retained.
///
/// # Why the score table needs a ceiling
///
/// The dedup window is bounded and the score table was not. A `PeerId` is a
/// public key, so producing a fresh one costs a key generation and nothing
/// else; a peer that connects, sends one message and disconnects leaves a
/// `PeerScore` behind, and the map had no path that ever removed it.
/// `remove_peer` existed and was called from nowhere, which is why the tree's
/// idle-code baseline lists it: the eviction was written and never wired.
///
/// The ceiling is set well above `node::MAX_PEERS` because the table is
/// deliberately allowed to outlive a connection. A peer that misbehaves,
/// disconnects and reconnects must not arrive with a clean score, or
/// disconnecting becomes the cheapest way to launder a ban. So the record
/// survives the connection and is dropped only under pressure, oldest close
/// first.
const MAX_SCORED_PEERS: usize = 4_096;

/// The score at which a peer that authors its duplicates is banned.
pub(crate) const MIN_PEER_SCORE: f64 = -10.0;

/// Maximum peer score (cap to prevent unbounded growth).
pub(crate) const MAX_PEER_SCORE: f64 = 100.0;

/// Score increment for a valid message.
pub(crate) const SCORE_VALID_MESSAGE: f64 = 1.0;

/// Score decrement for a duplicate message.
pub(crate) const SCORE_DUPLICATE: f64 = -0.5;

/// Score increment for a timely message (within propagation window).
pub(crate) const SCORE_TIMELY: f64 = 0.5;

/// Propagation window in milliseconds - messages within this window
/// Are considered "timely" and earn bonus score.
pub(crate) const PROPAGATION_WINDOW_MS: u128 = 5_000; // 5 seconds

/// Maximum number of duplicate messages a single peer may send before it is
/// Flagged for automatic banning. A peer that produces an excessive message
/// rate is auto-banned, not merely scored. This is the duplicate-flood half of
/// that threshold; the score half is `MIN_PEER_SCORE`.
pub(crate) const MAX_DUPLICATE_COUNT: u64 = 1_000;

/// Score the duplicate penalty regains per second. A relay is charged for
/// a duplicate it cannot tell apart from a fresh message, so the charge
/// must fade: slow replays then never add up to a ban, a flood still does.
/// It is exposed for: `local_txs`, whose repeats stay below it.
pub(crate) const DUPLICATE_RECOVERY_PER_SEC: f64 = 0.05;

/// Result of a deduplication check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupResult {
    /// Message is new - should be processed.
    New,
    /// Message was already seen - should be skipped.
    Duplicate,
}

/// Per-peer scoring information.
#[derive(Debug, Clone)]
pub(crate) struct PeerScore {
    pub score: f64,
    pub valid_count: u64,
    pub duplicate_count: u64,
    pub timely_count: u64,
    pub last_message_at: u64, // timestamp in ms
    /// Part of `score` that duplicate charges still hold. Fades with time.
    duplicate_penalty: f64,
    last_duplicate_at: Option<std::time::Instant>,
}

impl PeerScore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            score: 0.0,
            valid_count: 0,
            duplicate_count: 0,
            timely_count: 0,
            last_message_at: 0,
            duplicate_penalty: 0.0,
            last_duplicate_at: None,
        }
    }

    /// Give back the part of the duplicate charge that has faded, and let
    /// the duplicate counter drain by one per second.
    fn recover_duplicates(&mut self, now: std::time::Instant) {
        if let Some(last) = self.last_duplicate_at {
            let secs = now.saturating_duration_since(last).as_secs_f64();
            if secs.is_finite() && secs >= 0.0 {
                let back = (secs * DUPLICATE_RECOVERY_PER_SEC).min(self.duplicate_penalty);
                self.score = (self.score + back).clamp(-100.0, MAX_PEER_SCORE);
                self.duplicate_penalty = (self.duplicate_penalty - back).max(0.0);
                self.duplicate_count = self.duplicate_count.saturating_sub(secs as u64);
            }
        }
        self.last_duplicate_at = Some(now);
    }

    fn is_auto_banned(&self) -> bool {
        self.duplicate_count >= MAX_DUPLICATE_COUNT || self.score <= MIN_PEER_SCORE
    }
}

impl Default for PeerScore {
    fn default() -> Self {
        Self::new()
    }
}

/// Gossip deduplication and peer scoring engine.
pub struct GossipDedup {
    /// Set of recently seen message hashes for O(1) membership tests.
    ///
    /// Previously this was a `VecDeque` queried with `contains`, which is an
    /// O(n) linear scan (up to `window_size` = `10_000` entries) on *every*
    /// Incoming gossip message - itself a CPU-DoS vector under high load.
    /// Membership is now a `HashSet` lookup.
    seen_set: HashSet<[u8; 32]>,
    /// Insertion-order ring buffer used purely for LRU eviction so `seen_set`
    /// Stays bounded at `window_size` entries.
    seen_order: VecDeque<[u8; 32]>,
    /// Maximum number of entries in the dedup window.
    window_size: usize,
    /// Per-peer scores.
    ///
    /// Bounded by [`MAX_SCORED_PEERS`]. See that constant for why the bound
    /// exists and why a disconnect alone does not drop an entry.
    peer_scores: HashMap<libp2p::PeerId, PeerScore>,
    /// Peers whose connection has closed, in the order they closed.
    ///
    /// A disconnected peer's score is kept - dropping it would let a
    /// misbehaving peer clear its record by reconnecting - but it is the first
    /// thing evicted when the table is full. Held separately from
    /// `peer_scores` so the eviction order does not depend on hash iteration
    /// order, which differs between processes.
    disconnected_order: VecDeque<libp2p::PeerId>,
}

impl GossipDedup {
    #[must_use]
    pub fn new(window_size: usize) -> Self {
        // A zero window would never evict: the set would grow without bound and the
        // utilization ratio would divide by zero. Cap upper bound to prevent OOM.
        let window_size = window_size.clamp(1, MAX_DEDUP_WINDOW);
        let init_cap = window_size.min(DEFAULT_DEDUP_WINDOW);
        Self {
            seen_set: HashSet::with_capacity(init_cap),
            seen_order: VecDeque::with_capacity(init_cap),
            window_size,
            peer_scores: HashMap::new(),
            disconnected_order: VecDeque::new(),
        }
    }

    /// Check if a message has been seen before and record it.
    ///
    /// Returns `DedupResult::New` if the message is fresh (should be processed),
    /// Or `DedupResult::Duplicate` if it was already seen (should be skipped).
    pub fn check_and_record(&mut self, message_bytes: &[u8], peer: &libp2p::PeerId) -> DedupResult {
        let hash = hash_message(message_bytes);

        if self.seen_set.contains(&hash) {
            // Duplicate - record on peer score. Only charge `duplicate_penalty`
            // for the actual clamped delta applied to `score`, so flooding
            // duplicates at the -100.0 floor can never accumulate phantom
            // recovery credit that launders invalid-message penalties or farms
            // positive reputation.
            let score = self.peer_scores.entry(*peer).or_default();
            score.recover_duplicates(std::time::Instant::now());
            let before = score.score;
            score.score = (score.score + SCORE_DUPLICATE).clamp(-100.0, MAX_PEER_SCORE);
            let actual_penalty = (before - score.score).max(0.0);
            score.duplicate_penalty += actual_penalty;
            score.duplicate_count = score.duplicate_count.saturating_add(1);
            self.enforce_score_ceiling();
            return DedupResult::Duplicate;
        }

        // New message - add to seen set (bounded by LRU eviction)
        if self.seen_order.len() >= self.window_size {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen_set.remove(&old);
            }
        }
        self.seen_set.insert(hash);
        self.seen_order.push_back(hash);

        DedupResult::New
    }

    /// Forget a message recorded by [`Self::check_and_record`].
    ///
    /// Used when the message was dropped for a reason that says nothing about
    /// its content, such as a sender that has not finished the handshake. The
    /// same bytes must stay processable when an honest peer delivers them.
    pub fn forget(&mut self, message_bytes: &[u8]) {
        let hash = hash_message(message_bytes);
        if self.seen_set.remove(&hash) {
            self.seen_order.retain(|seen| *seen != hash);
        }
    }

    /// Record a valid message from a peer (called after successful processing).
    pub fn record_valid(&mut self, peer: &libp2p::PeerId, timestamp_ms: u64) {
        let score = self.peer_scores.entry(*peer).or_default();
        score.score += SCORE_VALID_MESSAGE;
        score.valid_count = score.valid_count.saturating_add(1);

        // Timely bonus requires a monotonic timestamp within the propagation window.
        if score.last_message_at > 0 && timestamp_ms >= score.last_message_at {
            let gap = timestamp_ms - score.last_message_at;
            if gap <= PROPAGATION_WINDOW_MS as u64 {
                score.score += SCORE_TIMELY;
                score.timely_count = score.timely_count.saturating_add(1);
            }
        }
        score.last_message_at = score.last_message_at.max(timestamp_ms);
        score.score = score.score.clamp(-100.0, MAX_PEER_SCORE);
        self.enforce_score_ceiling();
    }

    /// Returns `true` if an authoring peer must be auto-banned: its score has
    /// dropped to or below `MIN_PEER_SCORE` **or** it has sent more than
    /// `MAX_DUPLICATE_COUNT` duplicate messages (a replay/duplicate flood).
    #[cfg(test)]
    fn peer_should_be_banned(&self, peer: &libp2p::PeerId) -> bool {
        self.peer_should_be_banned_from(peer, true)
    }

    /// Returns `true` if `peer` must be auto-banned, accounting for whether
    /// the duplicate frame was authored by `peer` or forwarded through the
    /// gossipsub mesh. An honest mesh relayer routinely delivers redundant
    /// copies of third-party transactions and finality votes before `IDONTWANT`
    /// converges; only a sustained replay flood (`MAX_DUPLICATE_COUNT`) may
    /// auto-ban a relayer. Invalid messages are not counted here: they are
    /// charged to their sender by `PeerManager`.
    pub(crate) fn peer_should_be_banned_from(
        &self,
        peer: &libp2p::PeerId,
        authored_by_peer: bool,
    ) -> bool {
        match self.peer_scores.get(peer) {
            Some(s) => {
                s.duplicate_count >= MAX_DUPLICATE_COUNT
                    || (authored_by_peer && s.score <= MIN_PEER_SCORE)
            }
            None => false,
        }
    }

    /// Remove a peer's score outright.
    ///
    /// Used when the record must genuinely go - a clear, or a peer that was
    /// never scored. On an ordinary disconnect call
    /// [`Self::note_peer_disconnected`] instead, which keeps the record and
    /// only marks it evictable.
    pub fn remove_peer(&mut self, peer: &libp2p::PeerId) {
        self.peer_scores.remove(peer);
        self.disconnected_order.retain(|p| p != peer);
    }

    /// Mark a peer as disconnected.
    ///
    /// The score is deliberately **not** deleted. Deleting it on disconnect
    /// would make reconnecting the cheapest way to clear a bad record: a peer
    /// one message away from the ban threshold drops the connection, comes
    /// back at zero, and repeats. The entry instead joins the eviction queue,
    /// so it survives until the table is under pressure.
    ///
    /// Idempotent: a peer that closes several connections is queued once.
    pub fn note_peer_disconnected(&mut self, peer: &libp2p::PeerId) {
        if !self.peer_scores.contains_key(peer) {
            return;
        }
        if !self.disconnected_order.iter().any(|p| p == peer) {
            self.disconnected_order.push_back(*peer);
        }
    }

    /// Note that a peer connected, so its record is no longer evictable.
    pub fn note_peer_connected(&mut self, peer: &libp2p::PeerId) {
        self.disconnected_order.retain(|p| p != peer);
    }

    /// How many peers currently hold a score.
    #[must_use]
    pub fn scored_peer_count(&self) -> usize {
        self.peer_scores.len()
    }

    /// Mean gossip score across scored peers, rounded toward zero as `i64`.
    ///
    /// Returns 0 when the table is empty so a cold node does not look like a
    /// mass ban. Used by the `peer_connection_quality` gauge.
    #[must_use]
    pub fn mean_peer_score_i64(&self) -> i64 {
        if self.peer_scores.is_empty() {
            return 0;
        }
        let sum: f64 = self.peer_scores.values().map(|s| s.score).sum();
        let mean = sum / self.peer_scores.len() as f64;
        if mean >= i64::MAX as f64 {
            i64::MAX
        } else if mean <= i64::MIN as f64 {
            i64::MIN
        } else {
            mean as i64
        }
    }

    /// Drop records until the table is within [`MAX_SCORED_PEERS`].
    ///
    /// Disconnected peers go first, oldest close first. Only if that is not
    /// enough - every scored peer is currently connected, which means the
    /// ceiling is below the connection limit and is misconfigured - does it
    /// touch a connected peer, and then it takes the **highest** score, because
    /// the record worth keeping is the one that would ban somebody.
    fn enforce_score_ceiling(&mut self) {
        while self.peer_scores.len() > MAX_SCORED_PEERS {
            let evict_idx = self
                .disconnected_order
                .iter()
                .position(|p| self.peer_scores.get(p).is_none_or(|s| !s.is_auto_banned()))
                .or_else(|| (!self.disconnected_order.is_empty()).then_some(0));
            if let Some(idx) = evict_idx {
                if let Some(peer) = self.disconnected_order.remove(idx) {
                    self.peer_scores.remove(&peer);
                    continue;
                }
            }
            let Some(victim) = self
                .peer_scores
                .iter()
                .max_by(|a, b| {
                    a.1.score
                        .partial_cmp(&b.1.score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.0.cmp(b.0))
                })
                .map(|(id, _)| *id)
            else {
                break;
            };
            self.peer_scores.remove(&victim);
        }
    }

    /// Clear all state (e.g. on restart).
    pub fn clear(&mut self) {
        self.seen_set.clear();
        self.seen_order.clear();
        self.peer_scores.clear();
        self.disconnected_order.clear();
    }
}

impl Default for GossipDedup {
    fn default() -> Self {
        Self::new(DEFAULT_DEDUP_WINDOW)
    }
}

fn hash_message(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_GOSSIP_MSG_V1");
    hasher.update(data);
    hasher.finalize().into()
}

#[cfg(test)]
impl GossipDedup {
    /// Get the score for a peer.
    #[must_use]
    fn peer_score(&self, peer: &libp2p::PeerId) -> f64 {
        self.peer_scores.get(peer).map_or(0.0, |s| s.score)
    }

    /// Lower a peer's score by hand, as a run of duplicates would.
    fn lower_score(&mut self, peer: &libp2p::PeerId, by: f64) {
        let score = self.peer_scores.entry(*peer).or_default();
        score.score = (score.score - by).clamp(-100.0, MAX_PEER_SCORE);
        self.enforce_score_ceiling();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forgotten_message_is_new_again() {
        let mut dedup = GossipDedup::new(64);
        let peer = libp2p::PeerId::random();
        assert!(matches!(
            dedup.check_and_record(b"block bytes", &peer),
            DedupResult::New
        ));
        dedup.forget(b"block bytes");
        assert!(matches!(
            dedup.check_and_record(b"block bytes", &peer),
            DedupResult::New
        ));
    }

    /// A relay that forwards one old message every minute must not drift
    /// to a ban, because the duplicate charge fades.
    #[test]
    fn slow_duplicate_replays_do_not_ban_the_relay() {
        let mut dedup = GossipDedup::new(64);
        let relay = libp2p::PeerId::random();
        let _ = dedup.check_and_record(b"old message", &relay);
        for _ in 0..100 {
            if let Some(s) = dedup.peer_scores.get_mut(&relay) {
                s.last_duplicate_at =
                    std::time::Instant::now().checked_sub(std::time::Duration::from_secs(60));
            }
            assert_eq!(
                dedup.check_and_record(b"old message", &relay),
                DedupResult::Duplicate
            );
        }
        assert!(!dedup.peer_should_be_banned(&relay));
    }

    /// A distinct peer id per message must not grow the score table without
    /// bound.
    ///
    /// A `PeerId` is a public key, so the attacker's cost per entry is one key
    /// generation. Before the ceiling the table had no eviction path at all:
    /// `remove_peer` was written and called from nowhere, which is why the
    /// idle-code baseline lists it.
    #[test]
    fn peer_id_churn_cannot_grow_the_score_table_without_bound() {
        let mut dedup = GossipDedup::new(64);
        for n in 0..(MAX_SCORED_PEERS + 500) {
            let peer = libp2p::PeerId::random();
            dedup.lower_score(&peer, 5.0);
            // Every one of them then goes away, as a churning attacker's would.
            dedup.note_peer_disconnected(&peer);
            assert!(
                dedup.scored_peer_count() <= MAX_SCORED_PEERS,
                "the table reached {} entries after {n} peers",
                dedup.scored_peer_count()
            );
        }
        assert!(dedup.scored_peer_count() <= MAX_SCORED_PEERS);
    }

    /// Disconnecting does not clear a bad record.
    ///
    /// This is the half that makes the eviction safe. If a disconnect deleted
    /// the score, a peer one message from the ban threshold would reconnect at
    /// zero, and dropping the connection would be the cheapest ban laundry
    /// available.
    #[test]
    fn a_disconnect_does_not_launder_a_bad_score() {
        let mut dedup = GossipDedup::new(64);
        let peer = libp2p::PeerId::random();
        for _ in 0..5 {
            dedup.lower_score(&peer, 5.0);
        }
        let before = dedup.peer_score(&peer);
        assert!(before < 0.0, "the setup did not produce a bad score");

        dedup.note_peer_disconnected(&peer);
        assert_eq!(
            dedup.peer_score(&peer),
            before,
            "the score was cleared by a disconnect"
        );
        assert!(dedup.peer_should_be_banned(&peer) || before > MIN_PEER_SCORE);
    }

    /// A connected peer is not evicted while a disconnected record is
    /// available.
    ///
    /// The resident is given a HIGH score on purpose. The fallback path -
    /// the one that runs when the eviction queue is empty - drops the highest
    /// score first, so a resident scored like the churn would survive by the
    /// id tie-break and the test would pass without the queue existing at all.
    /// That is what the first version of this test did: deleting the queue
    /// left it green. Scoring the resident above the churn makes it the
    /// fallback's first victim, so only the queue can save it.
    #[test]
    fn eviction_prefers_disconnected_peers() {
        let mut dedup = GossipDedup::new(64);
        let resident = libp2p::PeerId::random();
        for _ in 0..20 {
            dedup.record_valid(&resident, 0);
        }
        dedup.note_peer_connected(&resident);
        assert!(
            dedup.peer_score(&resident) > 0.0,
            "the resident must outscore the churn for this test to mean anything"
        );

        for _ in 0..(MAX_SCORED_PEERS + 10) {
            let churn = libp2p::PeerId::random();
            dedup.lower_score(&churn, 5.0);
            dedup.note_peer_disconnected(&churn);
        }

        assert!(
            dedup.peer_scores.contains_key(&resident),
            "the connected peer was evicted while disconnected records remained"
        );
    }

    /// Reconnecting takes a record back out of the eviction queue.
    #[test]
    fn reconnecting_protects_the_record_again() {
        let mut dedup = GossipDedup::new(64);
        let peer = libp2p::PeerId::random();
        dedup.lower_score(&peer, 5.0);
        dedup.note_peer_disconnected(&peer);
        dedup.note_peer_connected(&peer);

        for _ in 0..(MAX_SCORED_PEERS + 10) {
            let churn = libp2p::PeerId::random();
            dedup.lower_score(&churn, 5.0);
            dedup.note_peer_disconnected(&churn);
        }
        assert!(
            dedup.peer_scores.contains_key(&peer),
            "a reconnected peer stayed in the eviction queue"
        );
    }

    /// Marking an unknown peer disconnected does not create a record.
    #[test]
    fn a_never_scored_peer_is_not_queued() {
        let mut dedup = GossipDedup::new(64);
        dedup.note_peer_disconnected(&libp2p::PeerId::random());
        assert_eq!(dedup.scored_peer_count(), 0);
    }

    /// `clear` empties the eviction queue too.
    ///
    /// A queue holding ids whose scores are gone would evict nothing on the
    /// next pass and let the table run past its ceiling.
    #[test]
    fn clear_empties_the_eviction_queue() {
        let mut dedup = GossipDedup::new(64);
        let peer = libp2p::PeerId::random();
        dedup.lower_score(&peer, 5.0);
        dedup.note_peer_disconnected(&peer);
        dedup.clear();
        assert_eq!(dedup.scored_peer_count(), 0);

        for _ in 0..(MAX_SCORED_PEERS + 5) {
            let churn = libp2p::PeerId::random();
            dedup.lower_score(&churn, 5.0);
            dedup.note_peer_disconnected(&churn);
        }
        assert!(dedup.scored_peer_count() <= MAX_SCORED_PEERS);
    }

    fn peer(_b: u8) -> libp2p::PeerId {
        let key = libp2p::identity::Keypair::generate_ed25519();
        key.public().to_peer_id()
    }

    #[test]
    fn first_message_is_new() {
        let mut dedup = GossipDedup::new(100);
        let p = peer(1);
        assert_eq!(dedup.check_and_record(b"hello", &p), DedupResult::New);
    }

    #[test]
    fn duplicate_message_detected() {
        let mut dedup = GossipDedup::new(100);
        let p = peer(1);
        assert_eq!(dedup.check_and_record(b"hello", &p), DedupResult::New);
        assert_eq!(dedup.check_and_record(b"hello", &p), DedupResult::Duplicate);
    }

    #[test]
    fn different_messages_are_not_duplicates() {
        let mut dedup = GossipDedup::new(100);
        let p = peer(1);
        assert_eq!(dedup.check_and_record(b"hello", &p), DedupResult::New);
        assert_eq!(dedup.check_and_record(b"world", &p), DedupResult::New);
    }

    #[test]
    fn window_eviction_allows_reprocessing() {
        let mut dedup = GossipDedup::new(3);
        let p = peer(1);

        dedup.check_and_record(b"a", &p);
        dedup.check_and_record(b"b", &p);
        dedup.check_and_record(b"c", &p);
        // Window full. Next insert evicts "a".
        dedup.check_and_record(b"d", &p);

        // "a" was evicted, so it's "new" again.
        assert_eq!(dedup.check_and_record(b"a", &p), DedupResult::New);
    }

    #[test]
    fn duplicate_increments_peer_duplicate_count() {
        let mut dedup = GossipDedup::new(100);
        let p = peer(1);

        dedup.check_and_record(b"hello", &p);
        dedup.check_and_record(b"hello", &p); // duplicate
        dedup.check_and_record(b"hello", &p); // duplicate

        let score = &dedup.peer_scores[&p];
        assert_eq!(score.duplicate_count, 2);
        assert!(score.score < 0.0); // negative from duplicates
    }

    #[test]
    fn valid_message_improves_score() {
        let mut dedup = GossipDedup::new(100);
        let p = peer(1);

        dedup.check_and_record(b"hello", &p);
        dedup.record_valid(&p, 1000);
        dedup.check_and_record(b"world", &p);
        dedup.record_valid(&p, 2000);

        assert!(dedup.peer_score(&p) > 0.0);
    }

    #[test]
    fn timely_message_gets_bonus() {
        let mut dedup = GossipDedup::new(100);
        let p = peer(1);

        dedup.check_and_record(b"a", &p);
        dedup.record_valid(&p, 1000);

        dedup.check_and_record(b"b", &p);
        dedup.record_valid(&p, 2000); // within 5s window

        let score = &dedup.peer_scores[&p];
        assert_eq!(score.timely_count, 1);
        assert!(score.score > 2.0); // 2 valid + 1 timely bonus
    }

    #[test]
    fn a_zero_window_is_clamped_and_stays_bounded() {
        let mut dedup = GossipDedup::new(0);
        let p = libp2p::PeerId::random();
        for i in 0..50u8 {
            dedup.check_and_record(&[i], &p);
        }
        assert_eq!(dedup.seen_set.len(), 1);
        assert_eq!(dedup.seen_order.len(), 1);
    }

    #[test]
    fn excessive_duplicate_flood_flags_peer_for_ban() {
        let mut dedup = GossipDedup::new(10_000);
        let p = peer(1);
        // First insert is "New"; every subsequent identical message is a
        // Duplicate. Exceed MAX_DUPLICATE_COUNT so the peer is auto-banned.
        for _ in 0..=MAX_DUPLICATE_COUNT {
            dedup.check_and_record(b"spam", &p);
        }
        assert!(
            dedup.peer_should_be_banned(&p),
            "peer flooding duplicates must be auto-banned"
        );
        assert!(
            dedup.peer_should_be_banned_from(&p, false),
            "sustained duplicate flood above MAX_DUPLICATE_COUNT must also ban relayers"
        );
    }

    #[test]
    fn relayed_mesh_duplicates_do_not_ban_honest_relayer() {
        let mut dedup = GossipDedup::new(10_000);
        let fast_hop = peer(1);
        let second_hop = peer(2);
        for i in 0..40u32 {
            let msg = i.to_le_bytes();
            assert_eq!(dedup.check_and_record(&msg, &fast_hop), DedupResult::New);
            assert_eq!(
                dedup.check_and_record(&msg, &second_hop),
                DedupResult::Duplicate
            );
        }
        assert!(
            !dedup.peer_should_be_banned_from(&second_hop, false),
            "second-hop mesh relayer forwarding 40 redundant txs must not be auto-banned"
        );
        assert!(
            dedup.peer_should_be_banned_from(&second_hop, true),
            "self-authored duplicate spam still trips MIN_PEER_SCORE"
        );
    }

    #[test]
    fn healthy_peer_is_not_banned() {
        let mut dedup = GossipDedup::new(10_000);
        let p = peer(1);
        for i in 0..50u8 {
            dedup.check_and_record(&[i], &p);
        }
        assert!(!dedup.peer_should_be_banned(&p));
    }

    #[test]
    fn membership_is_unique_after_eviction_reinsert() {
        // Regression for the O(1) HashSet-backed membership: re-inserting an
        // Evicted hash must be detected as "New" exactly once, and a hash still
        // Inside the window must always be "Duplicate".
        let mut dedup = GossipDedup::new(2);
        let p = peer(1);
        assert_eq!(dedup.check_and_record(b"a", &p), DedupResult::New);
        assert_eq!(dedup.check_and_record(b"b", &p), DedupResult::New);
        // Window full (a, b). Insert "c" -> evicts the oldest entry, "a".
        assert_eq!(dedup.check_and_record(b"c", &p), DedupResult::New);
        // Window is now (b, c). "a" was evicted -> New again, and inserting it
        // Evicts the next-oldest entry, "b". window becomes (c, a).
        assert_eq!(dedup.check_and_record(b"a", &p), DedupResult::New);
        // Still inside the window -> Duplicate, and a duplicate never evicts.
        assert_eq!(dedup.check_and_record(b"c", &p), DedupResult::Duplicate);
        assert_eq!(dedup.check_and_record(b"a", &p), DedupResult::Duplicate);
        // "b" was evicted by the "a" re-insert above -> New again.
        assert_eq!(dedup.check_and_record(b"b", &p), DedupResult::New);
    }

    #[test]
    fn gossip_dedup_rejects_ban_laundering_and_score_farming_via_clamped_duplicate_flood() {
        let mut dedup = GossipDedup::new(100);
        let attacker = peer(10);
        let spammer = peer(11);
        assert_eq!(dedup.check_and_record(b"seed", &attacker), DedupResult::New);

        // Push attacker to the -100.0 floor before any duplicate.
        for _ in 0..20 {
            dedup.lower_score(&attacker, 5.0);
        }
        assert!(dedup.peer_should_be_banned(&attacker));

        // Flood duplicates while already floored at -100.0; this must NOT inflate
        // recoverable duplicate_penalty beyond actual score deductions.
        for _ in 0..400 {
            assert_eq!(
                dedup.check_and_record(b"seed", &attacker),
                DedupResult::Duplicate
            );
        }
        if let Some(s) = dedup.peer_scores.get_mut(&attacker) {
            s.last_duplicate_at =
                std::time::Instant::now().checked_sub(std::time::Duration::from_secs(10_000));
        }
        let _ = dedup.check_and_record(b"seed", &attacker);
        assert_ne!(
            dedup.peer_score(&attacker).partial_cmp(&MIN_PEER_SCORE),
            Some(std::cmp::Ordering::Greater),
            "clamped duplicate flood laundered the ban to score {}",
            dedup.peer_score(&attacker)
        );
        assert!(dedup.peer_should_be_banned(&attacker));

        // Even a peer with ZERO valid messages must never farm positive reputation
        // by flooding duplicates past the floor and waiting for decay.
        for _ in 0..400 {
            assert_eq!(
                dedup.check_and_record(b"seed", &spammer),
                DedupResult::Duplicate
            );
        }
        if let Some(s) = dedup.peer_scores.get_mut(&spammer) {
            s.last_duplicate_at =
                std::time::Instant::now().checked_sub(std::time::Duration::from_secs(10_000));
        }
        let _ = dedup.check_and_record(b"seed", &spammer);
        assert_ne!(
            dedup.peer_score(&spammer).partial_cmp(&0.0),
            Some(std::cmp::Ordering::Greater),
            "duplicate-only spammer farmed positive score {}",
            dedup.peer_score(&spammer)
        );
    }

    #[test]
    fn gossip_dedup_rejects_backward_timestamp_timely_bonus_forgery() {
        let mut dedup = GossipDedup::new(100);
        let p = peer(12);
        dedup.record_valid(&p, 10_000);
        // Stale/backward timestamps must not earn SCORE_TIMELY or roll back last_message_at.
        dedup.record_valid(&p, 1_000);
        dedup.record_valid(&p, 0);

        let s = &dedup.peer_scores[&p];
        assert!(
            !(s.timely_count > 0),
            "backward timestamp earned timely bonus"
        );
        assert_eq!(
            s.last_message_at, 10_000,
            "stale timestamp rolled back last_message_at"
        );
    }

    #[test]
    fn gossip_dedup_preserves_disconnected_banned_peer_under_benign_sybil_churn() {
        let mut dedup = GossipDedup::new(64);
        let banned = peer(13);
        for _ in 0..10 {
            dedup.lower_score(&banned, 5.0);
        }
        assert!(dedup.peer_should_be_banned(&banned));
        dedup.note_peer_disconnected(&banned);

        // Flood table with benign disconnected peers: benign entries must evict
        // before an actively banned disconnected offender.
        for _ in 0..(MAX_SCORED_PEERS + 50) {
            let sybil = libp2p::PeerId::random();
            dedup.record_valid(&sybil, 1_000);
            dedup.note_peer_disconnected(&sybil);
        }
        assert!(
            dedup.scored_peer_count() <= MAX_SCORED_PEERS,
            "score table must still honor ceiling"
        );
        assert!(
            dedup.peer_scores.contains_key(&banned),
            "benign Sybil churn evicted a disconnected banned peer"
        );
        assert!(dedup.peer_should_be_banned(&banned));
    }
}
