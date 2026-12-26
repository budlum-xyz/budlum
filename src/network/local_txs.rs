//! The transactions this node took at its own door and no block holds yet.
//!
//! Gossip is one attempt. A transaction published while no peer listens, or
//! while the peers that heard it lost it, stays in this node's pool alone:
//! the sender has a hash, the producers never see the transaction, and the
//! sender's retry is refused as an underpriced replacement of it. The node
//! that said yes therefore keeps offering it until its own pool lets it go.

use crate::core::address::Address;
use crate::core::transaction::Transaction;
use crate::mempool::pool::fee_rate;
use crate::network::peer_manager::{transaction_units, TX_UNITS_BURST, TX_UNITS_PER_SEC};
use crate::network::protocol::NetworkMessage;
use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// The first wait before a transaction the mesh took is offered again.
///
/// Gossipsub drops the bytes it carried in the last minute as a duplicate, so
/// a shorter wait would publish nothing. Each further wait is twice as long.
const REPUBLISH: Duration = Duration::from_secs(65);
/// The longest wait between two offers.
const REPUBLISH_MAX: Duration = Duration::from_mins(20);
/// The least time between two repeats, whatever their number.
///
/// A peer that has the transaction charges its author for the repeat and bans
/// an author whose repeats outrun the rate the charge fades at, one in ten
/// seconds (`gossip_dedup`).
const REPEAT_PAUSE: Duration = Duration::from_secs(12);
/// The most transactions kept, and their most bytes.
const MAX_KEPT: usize = 1_024;
const MAX_KEPT_BYTES: usize = 16 * 1024 * 1024;
/// The transaction units offered in one second, and at once.
///
/// Every peer bans a node that outruns the budget it has there. What it is
/// offered at an even pace can reach a peer in one piece after a pause of the
/// line; a quarter of the budget at once and three quarters of its rate leave
/// room for a pause of five seconds.
const UNITS_PER_SEC: f64 = TX_UNITS_PER_SEC * 0.75;
const UNITS_BURST: f64 = TX_UNITS_BURST * 0.25;

/// A transaction as the mesh carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Offer {
    pub hash: String,
    pub message: Vec<u8>,
}

#[derive(Debug)]
struct Kept {
    offer: Offer,
    from: Address,
    nonce: u64,
    /// What the transaction bids for each of its bytes, as the pool counts it.
    bid: u128,
    /// Whether the mesh took it once: a further offer is a repeat.
    taken: bool,
    due: Instant,
    wait: Duration,
}

impl Kept {
    fn units(&self) -> f64 {
        transaction_units(self.offer.message.len())
    }
}

/// See the module text. When the bounds are met an entry loses its further
/// offers, not its place in the pool: the oldest the mesh has taken, or else
/// the one that bids least.
#[derive(Debug, Default)]
pub(crate) struct LocalTxs {
    /// Oldest first.
    kept: VecDeque<Kept>,
    bytes: usize,
    repeated: Option<Instant>,
    /// The units spent of the burst, and when they were last counted down.
    spent: f64,
    counted: Option<Instant>,
}

impl LocalTxs {
    /// Keep `tx`, due at once. One already kept becomes due again.
    pub fn note(&mut self, tx: Transaction, now: Instant) {
        if let Some(kept) = self.find(&tx.hash) {
            kept.due = now;
            return;
        }
        let (hash, from, nonce, fee) = (tx.hash.clone(), tx.from, tx.nonce, tx.fee);
        let message = NetworkMessage::Transaction(tx).to_bytes();
        let size = message.len();
        let bid = fee_rate(fee, size);
        if size > MAX_KEPT_BYTES {
            return;
        }
        while self.kept.len() >= MAX_KEPT || self.bytes.saturating_add(size) > MAX_KEPT_BYTES {
            let Some(at) = self.least(bid) else {
                return;
            };
            self.remove(at);
        }
        self.bytes = self.bytes.saturating_add(size);
        self.kept.push_back(Kept {
            offer: Offer { hash, message },
            from,
            nonce,
            bid,
            taken: false,
            due: now,
            wait: REPUBLISH,
        });
    }

    /// The entry that gives way to a transaction that bids `bid`: none when
    /// all of them bid as much. An account's last transaction goes before its
    /// earlier ones, which peers must have first.
    fn least(&self, bid: u128) -> Option<usize> {
        if let Some(at) = self.kept.iter().position(|kept| kept.taken) {
            return Some(at);
        }
        let least = self.kept.iter().min_by_key(|kept| kept.bid)?;
        if least.bid >= bid {
            return None;
        }
        self.kept
            .iter()
            .enumerate()
            .filter(|(_, kept)| kept.from == least.from)
            .max_by_key(|(_, kept)| kept.nonce)
            .map(|(at, _)| at)
    }

    /// The transactions to offer now, as many as the peers take: first those
    /// the mesh never took, the best bid before the others and an account's
    /// in the order of their nonces, and one repeat every [`REPEAT_PAUSE`].
    pub fn due(&mut self, now: Instant) -> Vec<Offer> {
        let passed = self
            .counted
            .replace(now)
            .map_or(Duration::ZERO, |last| now.saturating_duration_since(last));
        self.spent = (self.spent - passed.as_secs_f64() * UNITS_PER_SEC).max(0.0);
        let mut left = UNITS_BURST - self.spent;

        let mut waiting: BTreeMap<Address, Vec<(usize, &Kept)>> = BTreeMap::new();
        for (at, kept) in self.kept.iter().enumerate() {
            if !kept.taken && kept.due <= now {
                waiting.entry(kept.from).or_default().push((at, kept));
            }
        }
        for own in waiting.values_mut() {
            own.sort_by_key(|(_, kept)| Reverse(kept.nonce));
        }
        let mut offers = Vec::new();
        while let Some(own) = waiting
            .values_mut()
            .filter(|own| !own.is_empty())
            .max_by_key(|own| own.last().map(|(at, kept)| (kept.bid, Reverse(*at))))
        {
            let Some((_, next)) = own.pop().filter(|(_, next)| next.units() <= left) else {
                // It waits for the next beat, and what bids less behind it.
                return offers;
            };
            left -= next.units();
            offers.push(next.offer.clone());
        }
        let may_repeat = self
            .repeated
            .is_none_or(|last| now.saturating_duration_since(last) >= REPEAT_PAUSE);
        let repeat = self
            .kept
            .iter()
            .find(|kept| kept.taken && kept.due <= now)
            .filter(|kept| may_repeat && kept.units() <= left);
        offers.extend(repeat.map(|kept| kept.offer.clone()));
        offers
    }

    /// The mesh took the transaction `hash`: the next offer waits.
    pub fn sent(&mut self, hash: &str, now: Instant) {
        let Some(kept) = self.find(hash) else {
            return;
        };
        kept.due = now.checked_add(kept.wait).unwrap_or(now);
        kept.wait = kept.wait.saturating_mul(2).min(REPUBLISH_MAX);
        let units = kept.units();
        let repeat = std::mem::replace(&mut kept.taken, true);
        self.spent += units;
        if repeat {
            self.repeated = Some(now);
        }
    }

    /// The pool let `hash` go: it is in a block, expired or replaced.
    pub fn forget(&mut self, hash: &str) {
        if let Some(at) = self.kept.iter().position(|kept| kept.offer.hash == hash) {
            self.remove(at);
        }
    }

    fn remove(&mut self, at: usize) {
        if let Some(gone) = self.kept.remove(at) {
            self.bytes = self.bytes.saturating_sub(gone.offer.message.len());
        }
    }

    fn find(&mut self, hash: &str) -> Option<&mut Kept> {
        self.kept.iter_mut().find(|kept| kept.offer.hash == hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bids(from: u8, nonce: u64, fee: u64, data: usize) -> Transaction {
        let mut tx = Transaction::new(
            Address::from([from; 32]),
            Address::from([2; 32]),
            1,
            vec![7; data],
        );
        tx.nonce = nonce;
        tx.fee = fee;
        tx.timestamp = 0;
        tx.hash = tx.calculate_hash();
        tx
    }

    fn tx(nonce: u64, data: usize) -> Transaction {
        bids(1, nonce, 1, data)
    }

    /// Offer what is due and take it as sent.
    fn offer(kept: &mut LocalTxs, now: Instant) -> Vec<Offer> {
        let offers = kept.due(now);
        for offer in &offers {
            kept.sent(&offer.hash, now);
        }
        offers
    }

    #[test]
    fn a_transaction_the_mesh_did_not_take_stays_due() {
        let (mut kept, now) = (LocalTxs::default(), Instant::now());
        kept.note(tx(0, 0), now);
        assert_eq!(kept.due(now).len(), 1);
        assert_eq!(kept.due(now).len(), 1, "asking sends nothing");
    }

    #[test]
    fn a_transaction_the_mesh_took_is_offered_again_ever_later() {
        assert!(REPUBLISH > libp2p::gossipsub::Config::default().duplicate_cache_time());
        let (mut kept, mut now) = (LocalTxs::default(), Instant::now());
        let sent = tx(0, 0);
        kept.note(sent.clone(), now);
        let mut wait = REPUBLISH;
        for _ in 0..8 {
            kept.sent(&sent.hash, now);
            assert!(kept.due(now + wait - Duration::from_secs(1)).is_empty());
            now += wait;
            assert_eq!(kept.due(now).len(), 1);
            wait = (wait * 2).min(REPUBLISH_MAX);
        }
        assert_eq!(wait, REPUBLISH_MAX);
        // The sender hands it in once more: due at once, and kept once.
        kept.sent(&sent.hash, now);
        kept.note(sent, now);
        assert!(kept.due(now).is_empty(), "one repeat at a time");
        assert_eq!(kept.due(now + REPEAT_PAUSE).len(), 1);
    }

    /// Many transactions wait in every pool. Repeating them all at once would
    /// read as a flood and get this node banned by the peers that have them.
    #[test]
    fn the_repeats_never_add_up_to_a_ban() {
        use crate::network::gossip_dedup::{DUPLICATE_RECOVERY_PER_SEC, SCORE_DUPLICATE};
        assert!(-SCORE_DUPLICATE < DUPLICATE_RECOVERY_PER_SEC * REPEAT_PAUSE.as_secs_f64());
        let (mut kept, start) = (LocalTxs::default(), Instant::now());
        for nonce in 0..500 {
            kept.note(tx(nonce, 0), start);
        }
        let offers: usize = (0..600)
            .map(|second| offer(&mut kept, start + Duration::from_secs(second)).len())
            .sum();
        // 535 seconds pass after the first wait.
        assert_eq!(
            offers as u64,
            500 + 535_u64.div_ceil(REPEAT_PAUSE.as_secs())
        );
    }

    /// Hundreds of users pay through one node at once. All at once, their
    /// payments would outrun the budget every peer has for the node, and the
    /// peers would ban it.
    #[test]
    fn a_burst_leaves_no_faster_than_the_peers_take_it() {
        let (mut kept, start) = (LocalTxs::default(), Instant::now());
        for nonce in 0..400 {
            kept.note(tx(nonce, if nonce % 50 == 7 { 150_000 } else { 0 }), start);
        }
        // The line pauses again and again: what left in five seconds arrives
        // at the end of the fifth.
        let (mut budget, mut arriving, mut total) = (TX_UNITS_BURST, 0.0, 0);
        for beat in 0..600_u64 {
            let offers = offer(&mut kept, start + Duration::from_millis(beat * 100));
            total += offers.len();
            arriving += offers
                .iter()
                .map(|offer| transaction_units(offer.message.len()))
                .sum::<f64>();
            budget = (budget + TX_UNITS_PER_SEC / 10.0).min(TX_UNITS_BURST);
            if beat % 50 == 49 {
                assert!(arriving <= budget, "{arriving} units meet {budget}");
                budget -= arriving;
                arriving = 0.0;
            }
        }
        assert_eq!(total, 400, "all of them leave within a minute");
    }

    #[test]
    fn the_best_bid_leaves_first_and_an_accounts_own_in_their_order() {
        let (mut kept, now) = (LocalTxs::default(), Instant::now());
        let (cheap, dear) = (bids(1, 0, 10, 0), bids(1, 1, 90, 0));
        let (middle, late) = (bids(3, 7, 50, 0), bids(4, 7, 50, 0));
        for tx in [&dear, &cheap, &middle, &late] {
            kept.note(tx.clone(), now);
        }
        let order: Vec<String> = kept.due(now).into_iter().map(|tx| tx.hash).collect();
        assert_eq!(order, [middle.hash, late.hash, cheap.hash, dear.hash]);
    }

    #[test]
    fn what_the_pool_let_go_is_not_offered() {
        let (mut kept, now) = (LocalTxs::default(), Instant::now());
        let (first, second) = (tx(0, 0), tx(1, 0));
        kept.note(first.clone(), now);
        kept.note(second.clone(), now);
        kept.forget(&first.hash);
        kept.forget(&first.hash);
        let due: Vec<String> = kept.due(now).into_iter().map(|tx| tx.hash).collect();
        assert_eq!(due, std::slice::from_ref(&second.hash));
        kept.forget(&second.hash);
        assert_eq!((kept.kept.len(), kept.bytes), (0, 0));
    }

    /// A store full of bids nobody has heard yet turns down one that bids no
    /// more, and lets the least of them go for one that bids more.
    #[test]
    fn a_full_store_keeps_the_better_bids() {
        let (mut kept, now) = (LocalTxs::default(), Instant::now());
        for nonce in 0..MAX_KEPT as u64 {
            kept.note(bids(1, nonce, 10, 0), now);
        }
        let holds = |kept: &LocalTxs, tx: &Transaction| {
            kept.kept.iter().any(|kept| kept.offer.hash == tx.hash)
        };
        let last = MAX_KEPT as u64;
        let (equal, better) = (bids(3, last, 10, 0), bids(4, last, 11, 0));
        kept.note(equal.clone(), now);
        assert!(!holds(&kept, &equal));
        kept.note(better.clone(), now);
        assert!(holds(&kept, &better) && kept.kept.len() == MAX_KEPT);
        assert!(!holds(&kept, &bids(1, last - 1, 10, 0)));
        assert_eq!(kept.due(now)[0].hash, better.hash);
        // One the mesh has is the first to go, whoever asks.
        kept.sent(&better.hash, now);
        kept.note(equal.clone(), now);
        assert!(holds(&kept, &equal) && !holds(&kept, &better));
    }

    #[test]
    fn the_store_is_bounded_by_bytes() {
        let (mut kept, now) = (LocalTxs::default(), Instant::now());
        for nonce in 0..200 {
            kept.note(bids(1, nonce, 1 + nonce, 100_000), now);
        }
        assert!(kept.bytes <= MAX_KEPT_BYTES && kept.kept.len() < 200);
        assert_eq!(
            kept.bytes,
            kept.kept
                .iter()
                .map(|kept| kept.offer.message.len())
                .sum::<usize>()
        );
    }
}
