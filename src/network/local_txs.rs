//! The transactions this node took at its own door and no block holds yet.
//!
//! Gossip is one attempt. A transaction published while no peer listens, or
//! while the peers that heard it lost it, stays in this node's pool alone:
//! the sender has a hash, the producers never see the transaction, and the
//! sender's retry is refused as an underpriced replacement of it. The node
//! that said yes therefore keeps offering it until its own pool lets it go.

use crate::core::transaction::Transaction;
use crate::network::protocol::NetworkMessage;
use std::collections::VecDeque;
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

/// A transaction as the mesh carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Offer {
    pub hash: String,
    pub message: Vec<u8>,
}

#[derive(Debug)]
struct Kept {
    offer: Offer,
    /// Whether the mesh took it once: a further offer is a repeat.
    taken: bool,
    due: Instant,
    wait: Duration,
}

/// See the module text. The oldest entry leaves when the bounds are met: it
/// loses its further offers, not its place in the pool.
#[derive(Debug, Default)]
pub(crate) struct LocalTxs {
    kept: VecDeque<Kept>,
    bytes: usize,
    repeated: Option<Instant>,
}

impl LocalTxs {
    /// Keep `tx`, due at once. One already kept becomes due again.
    pub fn note(&mut self, tx: Transaction, now: Instant) {
        if let Some(kept) = self.find(&tx.hash) {
            kept.due = now;
            return;
        }
        let offer = Offer {
            hash: tx.hash.clone(),
            message: NetworkMessage::Transaction(tx).to_bytes(),
        };
        let size = offer.message.len();
        if size > MAX_KEPT_BYTES {
            return;
        }
        while self.kept.len() >= MAX_KEPT || self.bytes.saturating_add(size) > MAX_KEPT_BYTES {
            let Some(oldest) = self.kept.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(oldest.offer.message.len());
        }
        self.bytes = self.bytes.saturating_add(size);
        self.kept.push_back(Kept {
            offer,
            taken: false,
            due: now,
            wait: REPUBLISH,
        });
    }

    /// The transactions to offer now, oldest first: up to `limit` the mesh
    /// never took, and one repeat every [`REPEAT_PAUSE`].
    pub fn due(&self, now: Instant, limit: usize) -> Vec<Offer> {
        let due = |taken: bool| {
            self.kept
                .iter()
                .filter(move |kept| kept.taken == taken && kept.due <= now)
                .map(|kept| kept.offer.clone())
        };
        let may_repeat = self
            .repeated
            .is_none_or(|last| now.saturating_duration_since(last) >= REPEAT_PAUSE);
        due(false)
            .take(limit)
            .chain(due(true).take(usize::from(may_repeat)))
            .collect()
    }

    /// The mesh took the transaction `hash`: the next offer waits.
    pub fn sent(&mut self, hash: &str, now: Instant) {
        if let Some(kept) = self.find(hash) {
            kept.due = now.checked_add(kept.wait).unwrap_or(now);
            kept.wait = kept.wait.saturating_mul(2).min(REPUBLISH_MAX);
            if std::mem::replace(&mut kept.taken, true) {
                self.repeated = Some(now);
            }
        }
    }

    /// The pool let `hash` go: it is in a block, expired or replaced.
    pub fn forget(&mut self, hash: &str) {
        if let Some(at) = self.kept.iter().position(|kept| kept.offer.hash == hash) {
            if let Some(gone) = self.kept.remove(at) {
                self.bytes = self.bytes.saturating_sub(gone.offer.message.len());
            }
        }
    }

    fn find(&mut self, hash: &str) -> Option<&mut Kept> {
        self.kept.iter_mut().find(|kept| kept.offer.hash == hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::address::Address;

    fn tx(nonce: u64, data: usize) -> Transaction {
        let mut tx = Transaction::new(
            Address::from([1; 32]),
            Address::from([2; 32]),
            1,
            vec![7; data],
        );
        tx.nonce = nonce;
        tx.timestamp = 0;
        tx.hash = tx.calculate_hash();
        tx
    }

    #[test]
    fn a_transaction_the_mesh_did_not_take_stays_due() {
        let (mut kept, now) = (LocalTxs::default(), Instant::now());
        kept.note(tx(0, 0), now);
        assert_eq!(kept.due(now, 8).len(), 1);
        assert_eq!(kept.due(now, 8).len(), 1, "asking sends nothing");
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
            assert!(kept.due(now + wait - Duration::from_secs(1), 8).is_empty());
            now += wait;
            assert_eq!(kept.due(now, 8).len(), 1);
            wait = (wait * 2).min(REPUBLISH_MAX);
        }
        assert_eq!(wait, REPUBLISH_MAX);
        // The sender hands it in once more: due at once, and kept once.
        kept.sent(&sent.hash, now);
        kept.note(sent, now);
        assert!(kept.due(now, 8).is_empty(), "one repeat at a time");
        assert_eq!(kept.due(now + REPEAT_PAUSE, 8).len(), 1);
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
        let mut offers = 0;
        for second in 0..600 {
            let now = start + Duration::from_secs(second);
            for offer in kept.due(now, 1_000) {
                kept.sent(&offer.hash, now);
                offers += 1;
            }
        }
        // 535 seconds pass after the first wait.
        assert_eq!(offers, 500 + 535_u64.div_ceil(REPEAT_PAUSE.as_secs()));
    }

    #[test]
    fn what_the_pool_let_go_is_not_offered() {
        let (mut kept, now) = (LocalTxs::default(), Instant::now());
        let (first, second) = (tx(0, 0), tx(1, 0));
        kept.note(first.clone(), now);
        kept.note(second.clone(), now);
        kept.forget(&first.hash);
        kept.forget(&first.hash);
        let due: Vec<String> = kept.due(now, 8).into_iter().map(|tx| tx.hash).collect();
        assert_eq!(due, std::slice::from_ref(&second.hash));
        kept.forget(&second.hash);
        assert_eq!((kept.kept.len(), kept.bytes), (0, 0));
    }

    #[test]
    fn the_store_is_bounded_by_count_and_by_bytes() {
        let (mut kept, now) = (LocalTxs::default(), Instant::now());
        for nonce in 0..1_100 {
            kept.note(tx(nonce, 0), now);
        }
        assert_eq!(kept.kept.len(), MAX_KEPT);
        assert_eq!(
            kept.due(now, 1)[0].hash,
            tx(76, 0).hash,
            "the oldest left first"
        );
        let mut kept = LocalTxs::default();
        for nonce in 0..200 {
            kept.note(tx(nonce, 100_000), now);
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
