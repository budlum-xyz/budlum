use crate::core::address::Address;
use crate::core::transaction::Transaction;
use crate::mempool::duty_lane::{self, DutyRefusal};
use std::collections::{BTreeMap, BTreeSet, HashMap};

// (2026-07-21) consensus determinism: transactions sharing a fee arrived in
// HashSet iteration order (process-random), so the block body order that runs
// `get_sorted_transactions` -> `collect_block_transactions` could differ from
// node to node (a different block hash on a same-fee tie, and a potential
// split). The tie-break is canonical now: lexicographic tx.hash order through
// `BTreeSet<String>` - fee DESC, hash ASC. Changing this rule changes
// consensus behaviour: it is documented and tested
// (`test_same_fee_canonical_order_by_hash`).

/// The bytes a full mempool is allowed to hold.
///
/// # Why a byte budget exists beside the entry count
///
/// `max_size` bounds how many transactions the pool holds and says nothing
/// about how large they are. `network::protocol::MAX_TX_SIZE` bounds one
/// transaction at 100 KiB. Multiplied out, the default pool of 20 000 entries
/// admits 1.95 GiB of transaction bodies, which is more resident memory than
/// this repository's own build host has (measured: 1984 MiB). The two limits
/// were each defensible alone and their product was not bounded by anything.
///
/// The attack does not need many peers or an unusual transaction. Signatures
/// are verified before admission, so the flooder pays signing cost, but every
/// transaction is otherwise ordinary: 100 KiB of `data`, a fee above the
/// floor, a fresh nonce. Two hundred senders at the per-sender cap of 100
/// reach the ceiling. Nothing on the path refuses them, because nothing on the
/// path adds up their sizes.
///
/// # Why 256 MiB
///
/// It is chosen against the block the pool feeds rather than against a round
/// number: `MAX_TRANSACTIONS_PER_BLOCK` is 5000, so at the transport ceiling a
/// single block's worth of worst-case transactions is 488 MiB, and holding
/// several blocks' worth of *worst-case* bodies is not a service the pool owes
/// anyone. At realistic transaction sizes 256 MiB is far more than 20 000
/// entries, so the entry count stays the binding limit in normal operation and
/// this budget only engages under the flood it exists for.
pub const DEFAULT_MAX_POOL_BYTES: usize = 256 * 1024 * 1024;

/// The duty lane's block share under the default block budget.
///
/// The share is 20 percent of a block's bytes
/// (TESTNET-DEFAULT), and the share is derived from `consensus::MAX_BLOCK_SIZE`
/// rather than written as a number beside it: a block budget that changes
/// changes the share with it.
pub const DEFAULT_DUTY_BLOCK_BYTES: usize =
    duty_lane::block_share_bytes(crate::consensus::MAX_BLOCK_SIZE);

/// How many blocks of the duty lane's share the pool holds.
///
/// This is a bound on the wait, not a memory figure. The lane's block share is
/// what one block can clear, so four blocks is the point past which a waiting
/// batch would sit longer than the window it belongs to, and holding more of
/// them only spends pool bytes on duty work no block could carry in time.
const DUTY_LANE_POOL_BLOCKS: usize = 4;

#[derive(Debug, Clone)]
pub struct MempoolConfig {
    pub max_size: usize,

    pub max_per_sender: usize,

    pub min_fee: u64,

    pub tx_ttl_secs: u64,

    pub rbf_bump_percent: u64,

    /// The resident byte ceiling for admitted transaction bodies.
    ///
    /// Counted over the same measure the transport uses to refuse an oversized
    /// transaction, so a transaction that passed `validate_tx_size` is charged
    /// the number that check read. Two different measures of "size" on the
    /// admission path is how a bound gets enforced against the wrong quantity.
    pub max_pool_bytes: usize,

    /// The bytes of a block the duty lane may fill.
    ///
    /// The Mobile validator duty lane is bounded by this
    /// share of the block (20 percent, TESTNET-DEFAULT), measured the way the
    /// block validator measures a block. It is a field rather than a constant
    /// so a test can size a block in a few hundred bytes and watch the share
    /// hold, and so governance can move the share with the block budget.
    pub duty_block_bytes: usize,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_size: 20000,
            max_per_sender: 100,
            min_fee: 1,
            tx_ttl_secs: 3600,
            rbf_bump_percent: 10,
            max_pool_bytes: DEFAULT_MAX_POOL_BYTES,
            duty_block_bytes: DEFAULT_DUTY_BLOCK_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum MempoolError {
    PoolFull,
    /// The pool is under its entry count but at its byte budget.
    ///
    /// Distinct from `PoolFull` because the operator response differs: a full
    /// pool by count means raise `max_size` or the fee floor, a full pool by
    /// bytes means the pool is being fed large bodies and raising `max_size`
    /// would make it worse.
    PoolBytesFull,
    DuplicateTransaction,
    FeeTooLow,
    SenderLimitReached,
    InvalidNonce,
    TransactionExpired,
    RbfFeeTooLow,
    /// A duty transaction the mobile duty lane will not take.
    ///
    /// Distinct from `FeeTooLow` and from `SenderLimitReached` because the
    /// response differs: the lane's limit is a window, so the client waits for
    /// the next window or replaces the batch it already sent, and paying a
    /// higher fee or freeing a sender slot changes nothing.
    DutyLaneRefused(DutyRefusal),
    InvalidTransaction(String),
}

/// A bundle member the pool refused, and where in the bundle it was.
///
/// The index is what the caller needs: the caller's bundle is unchanged by the
/// refusal, and telling it *which* member the pool objected to is the
/// difference between a client that can fix its bundle and one that retries the
/// same body forever.
#[derive(Debug, Clone, PartialEq)]
pub struct BundleRefusal {
    pub index: usize,
    pub cause: MempoolError,
}

impl std::fmt::Display for BundleRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "member {} refused: {:?}", self.index, self.cause)
    }
}

/// What the pool records about a duty batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DutyBatch {
    /// The window the batch belongs to.
    ///
    /// Recorded at admission rather than recomputed later: the rate limit is
    /// "one batch per validator per window", and a batch admitted one second
    /// before a window boundary must still hold its own window, or the same
    /// validator could send a second one immediately after the boundary and
    /// occupy two slots with one action.
    window: u64,
    /// The bytes the batch costs a block, by the block validator's measure.
    ///
    /// Computed once, like `charged`: the lane's byte ceiling and its block
    /// share are both read from the pool often enough that re-serializing
    /// every pending batch on each read would put a JSON encode on the block
    /// production path.
    block_bytes: usize,
}

#[derive(Debug, Clone)]
struct PendingTx {
    tx: Transaction,
    added_at: u128,
    /// The bytes this entry was admitted against, computed once. The size is
    /// fixed for the life of the entry, and re-encoding it on every eviction
    /// scan let one refused submission drive a protobuf encode over every
    /// cheaper entry in the pool.
    charged: usize,
    /// The duty batch this entry is, when it is one.
    duty: Option<DutyBatch>,
    /// How many blocks built here refused to execute it.
    refusals: u32,
    /// The first block height it is offered to again after a refusal.
    offered_from: u64,
}

impl PendingTx {
    fn rate(&self) -> u128 {
        fee_rate(self.tx.fee, self.charged)
    }
}

/// How often a block built here refuses to execute a transaction before the
/// pool gives it up. The wait doubles after each refusal, so the last one is
/// 127 blocks after the first.
const MAX_REFUSALS: u32 = 8;

/// How long a pending transaction may wait before block selection puts it
/// ahead of the fee order: four slots.
const OVERDUE_INCLUSION_MS: u64 = 4 * crate::core::chain_config::SLOT_MS;

/// Overdue transactions take at most `1 / OVERDUE_RESERVE_DIVISOR` of a
/// block, by count and by bytes, so the rest stays a fee market.
const OVERDUE_RESERVE_DIVISOR: usize = 4;

/// What a bundle admission removed from the pool, and which hashes it put in.
///
/// Only entries that were in the pool before the bundle started are recorded.
/// A member that a later member of the same bundle evicted or replaced is not
/// one of them: the rollback takes the members back out, so restoring such a
/// member would leave part of a refused bundle in the pool, and when the
/// member had taken the slot of a pre-existing entry it would put two entries
/// back into the slot one of them had held. A pool at its entry ceiling then
/// ends the rollback above `max_size`.
#[derive(Clone, Default)]
struct BundleJournal {
    /// Pre-existing entries removed while the bundle was being admitted, in
    /// removal order.
    removed: Vec<PendingTx>,
    /// Hashes the bundle admitted so far.
    members: std::collections::HashSet<String>,
}

impl BundleJournal {
    /// Record a removed entry unless the bundle itself admitted it.
    fn record(&mut self, pending: PendingTx) {
        if !self.members.contains(&pending.tx.hash) {
            self.removed.push(pending);
        }
    }
}

#[derive(Clone)]
pub struct Mempool {
    config: MempoolConfig,

    transactions: HashMap<String, PendingTx>,

    by_sender: HashMap<Address, BTreeMap<u64, String>>,

    /// The hashes by what they pay for each byte ([`fee_rate`]).
    by_fee: BTreeMap<u128, BTreeSet<String>>,

    /// The running total of admitted transaction bytes.
    ///
    /// Kept as a counter rather than recomputed on each admission: summing the
    /// pool per insert is O(n) on the hot path, and a re-encode per entry is
    /// worse than the flood it would be defending against. Every mutation of
    /// `transactions` adjusts this in the same statement block, and
    /// `resident_bytes_are_exact` re-derives it from scratch to prove the two
    /// have not drifted.
    resident_bytes: usize,

    /// The scheme statuses admission verifies under. The chain copies its
    /// state registry in through [`Mempool::sync_scheme_registry`] before it
    /// admits, so a family the chain disabled is refused at the pool door in
    /// the same block it stops verifying in the executor.
    scheme_registry: crate::crypto::scheme::SchemeStatusRegistry,

    /// Authorizations this pool already verified under the current registry. A transaction that
    /// comes back (re-gossip, a block replay) is not verified twice.
    authority_cache: crate::mempool::authority_cache::AuthorityCache,

    /// Registered active validators permitted to use the zero-fee duty lane.
    /// Fail-closed (empty by default): an unregistered account cannot bypass
    /// the fee floor or lock the duty lane by crafting a duty-shaped payload.
    duty_validators: std::collections::HashSet<Address>,
    /// Those of them that are Full validators and may hold several batches.
    full_validators: std::collections::HashSet<Address>,

    /// Entries this pool removed while a bundle was being admitted.
    ///
    /// Admission is not free of side effects on other people's transactions: a
    /// full pool evicts a cheaper one, and a replacement drops the transaction
    /// it replaces. A bundle is all or none, so a member refused half way
    /// through has to put every one of those back; a rollback that only removes
    /// the members already admitted leaves the evictions and the replacement
    /// behind, which is a free deletion primitive for whoever can submit a
    /// bundle that fails at its last member. The journal is `None` outside
    /// bundle admission, so ordinary admission pays nothing for it.
    journal: Option<BundleJournal>,

    /// Transactions that had to make room for another sender's since the
    /// start.
    evicted: u64,

    /// Transactions dropped since the start because they waited past the time
    /// to live.
    expired: u64,
}

/// How many bytes one transaction occupies, by the transport's own measure.
///
/// Reuses the protobuf `encoded_len` that `validate_tx_size` refuses on, so a
/// transaction charged here is charged the number it was admitted against.
/// The serialization is discarded; only the length is wanted.
#[must_use]
pub fn charged_bytes(tx: &Transaction) -> usize {
    use prost::Message;
    let proto = crate::network::proto_conversions::pb::ProtoTransaction::from(tx);
    proto.encoded_len()
}

/// What `fee` pays for each of `bytes`, in 2^-32 atoms.
///
/// A block runs out of bytes long before it runs out of transactions, so the
/// bytes are what a bid is for: by the fee alone, a few transactions of the
/// largest size would outbid a whole block of ordinary ones at the price of
/// one.
pub(crate) fn fee_rate(fee: u64, bytes: usize) -> u128 {
    (u128::from(fee) << 32) / (bytes.max(1) as u128)
}

/// The most heir relays the pool holds that pay less than the minimum fee.
const MAX_PENDING_FREE_HEIR_TXS: usize = 8;
/// Maximum pending zero-fee `HomeStipendCall` transactions admitted in the
/// mempool at once so freshly-generated classical keys cannot flood free slots.
const MAX_PENDING_ZERO_FEE_STIPEND_TXS: usize = 64;

fn uol_home_stipend_identity(tx: &Transaction) -> Option<(u32, &[u8])> {
    let crate::core::transaction::TransactionType::Settlement(
        crate::settlement::domains::SettlementTx::ObjectLayer(uol),
    ) = &tx.tx_type
    else {
        return None;
    };
    let crate::object_layer::ObjectLayerTx::HomeStipendCall { domain, auth, .. } = uol.as_ref()
    else {
        return None;
    };
    Some((*domain, auth.home_address.as_slice()))
}

fn is_uol_home_stipend_tx(tx: &Transaction) -> bool {
    let crate::core::transaction::TransactionType::Settlement(
        crate::settlement::domains::SettlementTx::ObjectLayer(uol),
    ) = &tx.tx_type
    else {
        return false;
    };
    let crate::object_layer::ObjectLayerTx::HomeStipendCall {
        domain,
        auth,
        action,
    } = uol.as_ref()
    else {
        return false;
    };
    if auth.requested_stipend_attos == 0
        || auth.requested_stipend_attos > crate::object_layer::MAX_HOME_STIPEND_ATTOS
        || u128::from(tx.fee) > auth.requested_stipend_attos
        || auth.home_address.is_empty()
        || auth.home_address.len() > crate::object_layer::MAX_ESCAPE_ADDRESS_BYTES
        || !matches!(
            action.as_ref(),
            crate::object_layer::ObjectLayerTx::Call { .. }
                | crate::object_layer::ObjectLayerTx::Offer { .. }
                | crate::object_layer::ObjectLayerTx::Accept { .. }
                | crate::object_layer::ObjectLayerTx::CancelOffer { .. }
                | crate::object_layer::ObjectLayerTx::Depart { .. }
                | crate::object_layer::ObjectLayerTx::GuestPlace { .. }
        )
    {
        return false;
    }
    let Ok(action_digest) = crate::object_layer::tx::home_stipend_action_digest(action) else {
        return false;
    };
    crate::execution::coordinator::foreign::verify_home_key_stipend_auth(
        auth,
        tx.chain_id,
        *domain,
        &action_digest,
        crate::execution::coordinator::foreign::QuantumAlertLevel::Level0Open,
    )
    .is_ok()
}

impl Mempool {
    #[must_use]
    pub fn new(config: MempoolConfig) -> Self {
        Self {
            config,
            transactions: HashMap::new(),
            by_sender: HashMap::new(),
            by_fee: BTreeMap::new(),
            resident_bytes: 0,
            scheme_registry: crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            authority_cache: crate::mempool::authority_cache::AuthorityCache::default(),
            duty_validators: std::collections::HashSet::new(),
            full_validators: std::collections::HashSet::new(),
            journal: None,
            evicted: 0,
            expired: 0,
        }
    }

    /// Transactions that had to make room for another sender's, and
    /// transactions that waited past the time to live, since the start.
    #[must_use]
    pub(crate) const fn dropped(&self) -> (u64, u64) {
        (self.evicted, self.expired)
    }

    /// Adopt the chain-state scheme registry for admission checks.
    pub fn sync_scheme_registry(&mut self, registry: &crate::crypto::scheme::SchemeStatusRegistry) {
        if self.scheme_registry != *registry {
            self.scheme_registry = registry.clone();
        }
    }

    /// Adopt the set of active registered validators permitted to submit
    /// zero-fee batches into the validator duty lane.
    pub fn sync_duty_validators<I: IntoIterator<Item = Address>>(&mut self, validators: I) {
        self.duty_validators = validators.into_iter().collect();
        self.full_validators.clear();
    }

    /// Name the Full validators among the duty signers: each may hold
    /// [`duty_lane::FULL_BATCHES_PER_WINDOW`] batches in a window.
    pub fn sync_full_validators<I: IntoIterator<Item = Address>>(&mut self, validators: I) {
        self.full_validators = validators.into_iter().collect();
    }

    /// The bytes currently held.
    #[must_use]
    pub const fn resident_bytes(&self) -> usize {
        self.resident_bytes
    }

    /// The byte ceiling in force.
    #[must_use]
    pub const fn max_pool_bytes(&self) -> usize {
        self.config.max_pool_bytes
    }

    /// Admit a transaction into the pool at a caller-supplied time.
    ///
    /// [`Self::add_transaction`] is this door with the wall clock, and it is
    /// the door every producer of transactions uses. The time is a parameter
    /// because the duty lane's limit is a window: a test
    /// that had to reach a real window boundary would wait ten minutes, and a
    /// test that raced one would pass or fail on the second it ran.
    ///
    /// Convenience: [`Self::add_transaction`] calls this door with
    /// `SystemTime::now`, so every admitted transaction already passes
    /// through it. The time parameter is the only difference between the two,
    /// and the wall clock is read in one place so no caller can choose a
    /// window by choosing a door.
    ///
    /// # Errors
    ///
    /// The refusal the pool found, by the same rules as
    /// [`Self::add_transaction`], plus `DutyLaneRefused` for a duty batch the
    /// lane will not take.
    pub fn admit_at(&mut self, tx: Transaction, now_ms: u128) -> Result<(), MempoolError> {
        // The cheap rejections run first. `Transaction::verify` can cost an
        // ML-DSA verification, so a duplicate or a below-floor flood must be
        // refused by a map lookup and an integer compare before it can make
        // the node spend that CPU (audit).
        if self.transactions.contains_key(&tx.hash) {
            return Err(MempoolError::DuplicateTransaction);
        }

        // The duty lane is free, ONLY for
        // registered active validators synced via `sync_duty_validators`. An
        // unregistered account crafting a duty-shaped transaction does not get
        // free admission and must pay at least `min_fee` like any other sender.
        let duty =
            (duty_lane::is_duty(&tx) && self.duty_validators.contains(&tx.from)).then(|| {
                DutyBatch {
                    window: duty_lane::window_at(now_ms),
                    block_bytes: duty_lane::block_bytes(&tx),
                }
            });

        let free_stipend =
            tx.fee < self.config.min_fee && duty.is_none() && is_uol_home_stipend_tx(&tx);
        if free_stipend {
            let mut pending_stipends = 0usize;
            let incoming_id = uol_home_stipend_identity(&tx);
            for existing in self.transactions.values() {
                if existing.tx.fee < self.config.min_fee {
                    if let Some(existing_id) = uol_home_stipend_identity(&existing.tx) {
                        pending_stipends = pending_stipends.saturating_add(1);
                        if incoming_id == Some(existing_id)
                            || pending_stipends >= MAX_PENDING_ZERO_FEE_STIPEND_TXS
                        {
                            return Err(MempoolError::FeeTooLow);
                        }
                    }
                }
            }
        }
        // A free heir relay: at most one per sender and a handful in all. A
        // relayer that finds the seats taken pays the ordinary fee.
        let free_heir = tx.fee < self.config.min_fee && tx.relays_the_heir();
        if free_heir {
            let mut pending = 0usize;
            for existing in self.transactions.values() {
                if existing.tx.fee < self.config.min_fee && existing.tx.relays_the_heir() {
                    pending = pending.saturating_add(1);
                    if existing.tx.from == tx.from || pending >= MAX_PENDING_FREE_HEIR_TXS {
                        return Err(MempoolError::FeeTooLow);
                    }
                }
            }
        }
        if duty.is_none() && !free_stipend && !free_heir && tx.fee < self.config.min_fee {
            return Err(MempoolError::FeeTooLow);
        }

        // Verify transaction signature BEFORE
        // Accepting into mempool. Without this, an attacker can flood the
        // Mempool with invalid-signature transactions that propagate via
        // Gossip, wasting every node's CPU on signature verification.
        //
        // `Transaction::verify` already accepts the canonical genesis
        // transaction (zero address, zero fields, no signature) and rejects
        // every other zero-address sender, so no special case is needed
        // here. A blanket zero-address exemption would let an attacker mint
        // unsigned transactions from 0x00..00.
        //
        // The custody proofs ride in the witness: neither the hash nor the
        // signature covers them, only the digest in the body. They are held
        // to it before the cache is asked, or a transaction that was accepted
        // once would come back with other proofs and skip the check.
        if !tx.custody_proofs_are_bound() {
            return Err(MempoolError::InvalidTransaction(
                "the custody proofs are not the ones the body commits to".into(),
            ));
        }
        let registry_commitment = self.scheme_registry.commitment();
        // The authorization is part of the cache key. Folded into empty bytes on
        // an encode failure, two transactions that differ only in it would share
        // one verified entry, and the second would skip its own check.
        let authorization = bincode::serialize(&tx.authorization).map_err(|e| {
            MempoolError::InvalidTransaction(format!("authorization does not encode: {e}"))
        })?;
        // An absent signature and an empty one, or an absent claim and an
        // all-zero one, are different transactions to `verify_in`, so they
        // must be different cache keys too.
        let sig_present = [u8::from(tx.signature.is_some())];
        let claim_present = [u8::from(tx.auth_claim.is_some())];
        let claim_bytes = tx.auth_claim.unwrap_or([0u8; 32]);
        let digest = crate::mempool::authority_cache::authorization_digest(&[
            tx.hash.as_bytes(),
            &tx.signing_hash(),
            &sig_present,
            tx.signature.as_deref().unwrap_or_default(),
            &tx.signer_public_key,
            &authorization,
            &claim_present,
            &claim_bytes,
        ]);
        if !self.authority_cache.contains(&digest, &registry_commitment) {
            if !tx.verify_in(&self.scheme_registry) {
                return Err(MempoolError::InvalidTransaction(
                    "Invalid transaction signature".into(),
                ));
            }
            self.authority_cache
                .insert_accepted(digest, registry_commitment);
        }

        // Eviction is a side effect on somebody else's transaction, so it may
        // not run until this transaction is known to be admissible. The old
        // order evicted first and validated second: a submission that was then
        // refused by the RBF rule or the per-sender cap still left the victim
        // deleted. That is a free deletion primitive - the attacker pays no
        // fee, occupies no slot, and repeats. The eviction call therefore
        // moves below every rejection path.
        //
        // A replacement (same sender, same nonce) frees its own slot and needs
        // no eviction at all, so a full pool must not refuse it.
        let sender_count = self
            .by_sender
            .get(&tx.from)
            .map_or(0, std::collections::BTreeMap::len);
        let existing_hash = self.find_tx_by_sender_nonce(&tx.from, tx.nonce);

        if let Some(existing_hash) = existing_hash.as_ref() {
            // `find_tx_by_sender_nonce` returned this hash from the same map,
            // so the lookup succeeds. Handled rather than unwrapped because
            // this is the transaction-admission path: a panic here is a node
            // that any peer can stop by sending a transaction.
            let Some(existing) = self.transactions.get(existing_hash) else {
                return Err(MempoolError::InvalidTransaction(
                    "replacement target vanished from the pool".to_string(),
                ));
            };
            // The RBF bump must always be POSITIVE. With integer division the
            // bump rounded down to 0 on small fees (fee=1, 10 percent -> bump
            // 0), which allowed unlimited replace-churn at the same fee (a
            // cheap DoS vector). Now: bump = max(1, ceil(fee * pct / 100)),
            // and the replacement fee MUST exceed the old fee. The
            // intermediate computation uses u128 against overflow.
            //
            // A duty batch is exempt: it is free, so a bump rule would make
            // every replacement of it impossible, and the lane's window limit
            // is what stops churn. Replacing the pending batch is the client's
            // repair path when a phone collected one more audit before the
            // window closed.
            // Only a duty batch replacing an existing duty batch at the same
            // nonce is exempt from the RBF fee bump. A duty batch replacing a
            // paying non-duty transaction must still honour the RBF fee bump so
            // validators cannot cancel pending fee-paying transactions for free.
            if (duty.is_none() || existing.duty.is_none())
                && tx.fee < self.fee_over(existing.tx.fee)
            {
                return Err(MempoolError::RbfFeeTooLow);
            }
        } else if duty.is_none() && sender_count >= self.config.max_per_sender {
            return Err(MempoolError::SenderLimitReached);
        }

        // The duty lane's limits. Every refusal here has no side effects, for
        // the reason the eviction comment gives above: a refusal that has
        // already deleted somebody else's transaction is a free deletion
        // primitive. The one removal this step can make, taking a batch back
        // from a signer that holds more of a full lane than the incoming one
        // would, is provisional and is undone by every refusal below it.
        //
        // The lane is measured over the entries in the pool, not over a
        // counter. A counter has to be told about every path that removes an
        // entry (eviction, replacement, expiry, drain, and the bundle rollback
        // that puts an evicted entry back without admitting it), and one
        // missed path turns the ceiling into a slow leak. The scan is bounded
        // by the entry cap and runs only for a duty transaction, which the
        // window limit already makes rare.
        let incoming = charged_bytes(&tx);
        let held = self.transactions.len();
        let mut duty_victims: Vec<PendingTx> = Vec::new();
        if let Some(batch) = duty.as_ref() {
            let open = self.open_duty_batches(&tx.from, batch.window);
            let allowed = duty_lane::batches_per_window(self.full_validators.contains(&tx.from));
            if let Some(open_nonce) = open.last().copied() {
                if open.len() >= allowed && !open.contains(&tx.nonce) {
                    return Err(MempoolError::DutyLaneRefused(
                        DutyRefusal::SecondBatchInWindow {
                            window: batch.window,
                            open_nonce,
                        },
                    ));
                }
            }
            // The lane is measured over the block measure throughout, not over
            // `incoming`: this ceiling bounds bytes that a block will have to
            // carry, and `incoming` is the transport measure the pool-wide
            // budget uses. Two measures on one limit is how a bound ends up
            // enforced against a quantity nothing else looks at.
            let replaced = existing_hash
                .as_ref()
                .and_then(|hash| self.transactions.get(hash))
                .and_then(|entry| entry.duty)
                .map_or(0, |replaced| replaced.block_bytes);
            let lane_bytes = self
                .duty_lane_bytes()
                .saturating_sub(replaced)
                .saturating_add(batch.block_bytes);
            let cap = self.duty_lane_cap();
            // A batch larger than the lane's share of one block is one that
            // `get_sorted_transactions` can never hand to a producer. Admitted,
            // it would hold lane bytes until its TTL and carry nothing.
            let share = self.config.duty_block_bytes;
            if batch.block_bytes > share {
                return Err(MempoolError::DutyLaneRefused(
                    DutyRefusal::BatchExceedsBlockShare {
                        batch_bytes: batch.block_bytes,
                        share,
                    },
                ));
            }
            if lane_bytes > cap {
                // The ceiling is shared, so it must not be whoever came first
                // that keeps it. A signer that would hold fewer batches and
                // fewer bytes than a multi-batch hoarder takes an excess batch
                // from that hoarder without ever deleting another validator's
                // single live duty batch.
                let (held_batches, held_bytes) = self.duty_lane_holding_of(&tx.from);
                let signer_bytes = held_bytes
                    .saturating_sub(replaced)
                    .saturating_add(batch.block_bytes);
                let newcomer_batches = if replaced > 0 {
                    held_batches.max(1)
                } else {
                    held_batches.saturating_add(1)
                };
                let Some(victims) = self.evict_duty_from_heavier_signers(
                    &tx.from,
                    signer_bytes,
                    newcomer_batches,
                    lane_bytes - cap,
                ) else {
                    return Err(MempoolError::DutyLaneRefused(DutyRefusal::LaneBytesFull {
                        lane_bytes,
                        cap,
                    }));
                };
                duty_victims = victims;
            }
        }

        let count_victim =
            if existing_hash.is_none() && self.transactions.len() >= self.config.max_size {
                // A duty batch pays no fee by design and cannot outbid paying
                // entries; the duty lane's own ceiling and per-window limit
                // bound what it can consume, so it takes its slot from the
                // cheapest non-duty entry while paying entries stay fee-ordered.
                // When every slot is held by duty batches, a signer holding
                // strictly fewer batches reclaims one excess trailing batch from
                // the heaviest multi-batch duty hoarder without ever evicting
                // another validator's single live duty batch.
                let victim = if duty.is_some() {
                    self.evict_cheapest_non_duty(&tx).or_else(|| {
                        let (held_batches, _) = self.duty_lane_holding_of(&tx.from);
                        let newcomer_batches = held_batches.saturating_add(1);
                        self.evict_one_excess_duty_slot(&tx.from, newcomer_batches)
                    })
                } else {
                    self.evict_lowest_fee_silent(&tx, fee_rate(tx.fee, incoming))
                };
                let Some(victim) = victim else {
                    for victim in duty_victims {
                        self.restore_entry(victim);
                    }
                    return Err(MempoolError::PoolFull);
                };
                Some(victim)
            } else {
                None
            };

        // The byte budget is charged AFTER the count check and BEFORE the
        // replacement is removed, and both orderings matter.
        //
        // After the count check, so a pool that is full by count refuses with
        // `PoolFull` rather than by whichever limit happens to be read first;
        // the two errors tell an operator different things.
        //
        // Before the removal, so a refusal leaves the pool untouched. If the
        // byte check refuses, any provisional count-victim removed above is
        // restored immediately before returning `PoolBytesFull` so a huge
        // low-total-bytes-failing submission can never delete another sender's
        // pending transaction for free.
        let freed = existing_hash
            .as_ref()
            .and_then(|h| self.transactions.get(h))
            .map_or(0, |entry| entry.charged);
        let projected = self
            .resident_bytes
            .saturating_sub(freed)
            .saturating_add(incoming);
        if projected > self.config.max_pool_bytes
            && !self.evict_until_bytes_fit(
                &tx,
                fee_rate(tx.fee, incoming),
                projected - self.config.max_pool_bytes,
                duty.is_some(),
            )
        {
            if let Some(victim) = count_victim {
                self.restore_entry(victim);
            }
            for victim in duty_victims {
                self.restore_entry(victim);
            }
            return Err(MempoolError::PoolBytesFull);
        }

        if let Some(journal) = self.journal.as_mut() {
            for victim in count_victim.into_iter().chain(duty_victims) {
                journal.record(victim);
            }
        }

        let made_room = held.saturating_sub(self.transactions.len());
        self.evicted = self
            .evicted
            .saturating_add(u64::try_from(made_room).unwrap_or(u64::MAX));

        if let Some(existing_hash) = existing_hash {
            self.remove_transaction(&existing_hash);
        }

        self.by_sender
            .entry(tx.from)
            .or_default()
            .insert(tx.nonce, tx.hash.clone());
        self.by_fee
            .entry(fee_rate(tx.fee, incoming))
            .or_default()
            .insert(tx.hash.clone());

        self.resident_bytes = self.resident_bytes.saturating_add(incoming);
        self.transactions.insert(
            tx.hash.clone(),
            PendingTx {
                tx,
                added_at: now_ms,
                charged: incoming,
                duty,
                refusals: 0,
                offered_from: 0,
            },
        );

        Ok(())
    }

    /// Admit a transaction into the pool at the current wall-clock time.
    ///
    /// # Errors
    ///
    /// The refusal the pool found: a duplicate, a fee below the floor, a full
    /// pool by count or by bytes, a refused replacement, a refused duty
    /// batch, or an invalid signature.
    pub fn add_transaction(&mut self, tx: Transaction) -> Result<(), MempoolError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        self.admit_at(tx, now_ms)
    }

    pub fn remove_transaction(&mut self, hash: &str) -> Option<Transaction> {
        if let Some(pending) = self.transactions.remove(hash) {
            self.resident_bytes = self.resident_bytes.saturating_sub(pending.charged);
            if let Some(sender_txs) = self.by_sender.get_mut(&pending.tx.from) {
                sender_txs.remove(&pending.tx.nonce);
                if sender_txs.is_empty() {
                    self.by_sender.remove(&pending.tx.from);
                }
            }

            let rate = pending.rate();
            if let Some(fee_txs) = self.by_fee.get_mut(&rate) {
                fee_txs.remove(hash);
                if fee_txs.is_empty() {
                    self.by_fee.remove(&rate);
                }
            }
            if let Some(journal) = self.journal.as_mut() {
                journal.record(pending.clone());
            }
            return Some(pending.tx);
        }
        None
    }

    /// Remove every pending transaction `dead` says can never execute, and
    /// return them. A transaction that will never execute holds its sender's
    /// nonce slot until its TTL: every later transaction of the sender at
    /// that nonce is a replacement the RBF rule refuses, and every one above
    /// it waits behind a gap.
    pub fn remove_dead(&mut self, mut dead: impl FnMut(&Transaction) -> bool) -> Vec<Transaction> {
        let hashes: Vec<String> = self
            .transactions
            .iter()
            .filter(|(_, pending)| dead(&pending.tx))
            .map(|(hash, _)| hash.clone())
            .collect();
        hashes
            .iter()
            .filter_map(|hash| self.remove_transaction(hash))
            .collect()
    }

    /// Admit a bundle's members all or none.
    ///
    /// Each member goes through the ordinary admission door, so the same
    /// checks apply in the same order. What differs is the failure path: the
    /// pool records every entry it removed on the way (evictions, replacements)
    /// and, when a member is refused, takes the admitted members back out and
    /// puts the recorded entries back. The pool is therefore in exactly the
    /// state it was in before the call - not merely free of the bundle, which
    /// is what the previous remove-only rollback achieved while leaving the
    /// evicted victims deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn add_transaction_bundle(&mut self, txs: Vec<Transaction>) -> Result<(), BundleRefusal> {
        if self.journal.is_some() {
            // Nested admission would journal the inner call's removals into
            // the outer one and restore them twice. Nothing calls this
            // re-entrantly; refusing is cheaper than a corrupted pool.
            return Err(BundleRefusal {
                index: 0,
                cause: MempoolError::InvalidTransaction("nested bundle admission".to_string()),
            });
        }
        self.journal = Some(BundleJournal::default());
        let evicted = self.evicted;
        let mut admitted: Vec<String> = Vec::new();
        for (index, tx) in txs.into_iter().enumerate() {
            let hash = tx.hash.clone();
            if let Err(cause) = self.add_transaction(tx) {
                // The journal is taken first: the removals below take the
                // admitted members back out and must not be recorded as
                // evictions of their own.
                let journal = self.journal.take().unwrap_or_default();
                for hash in admitted.iter().rev() {
                    self.remove_transaction(hash);
                }
                // Reverse order, so an entry recorded after another is put
                // back first: the last removal is the one that freed the space
                // for the removals before it. Only pre-existing entries are in
                // the journal, so no member of the refused bundle comes back.
                for pending in journal.removed.into_iter().rev() {
                    self.restore_entry(pending);
                }
                self.evicted = evicted;
                return Err(BundleRefusal { index, cause });
            }
            if let Some(journal) = self.journal.as_mut() {
                journal.members.insert(hash.clone());
            }
            admitted.push(hash);
        }
        self.journal = None;
        Ok(())
    }

    /// Put back an entry that was in this pool before, without admitting it.
    ///
    /// Used only by a bundle rollback, where the entry passed admission once
    /// already and the pool's counters were charged for it once already.
    fn restore_entry(&mut self, pending: PendingTx) {
        self.by_sender
            .entry(pending.tx.from)
            .or_default()
            .insert(pending.tx.nonce, pending.tx.hash.clone());
        self.by_fee
            .entry(pending.rate())
            .or_default()
            .insert(pending.tx.hash.clone());
        self.resident_bytes = self.resident_bytes.saturating_add(pending.charged);
        self.transactions.insert(pending.tx.hash.clone(), pending);
    }

    /// The transactions a block should carry, by fee for each byte, honouring the duty lane's
    /// share of the block.
    ///
    /// The duty lane may fill at most `duty_block_bytes` of the block.
    /// A duty batch past the share is skipped, not
    /// dropped: it waits in the pool for the next block, which is where the
    /// producer's own byte budget would have put it. Skipping it here rather
    /// than leaving it to the producer means the share holds even when the
    /// block has room: without this, a window's worth of free batches would
    /// fill a quiet block and the fee-paying transactions that arrived in the
    /// same slot would wait behind them.
    ///
    /// The measure is [`duty_lane::block_bytes`], the one the block validator
    /// uses, so the share is a fraction of the quantity that is actually
    /// bounded.
    ///
    /// Overdue transactions go first. A transaction that has waited
    /// `OVERDUE_INCLUSION_MS` or longer is put ahead of the fee order,
    /// oldest first, within a quarter of the block (by count and by bytes):
    /// a stream of higher bids can delay a transaction, but it cannot keep it
    /// out of every block while the producer follows this order. The rest of
    /// the block stays a fee market.
    ///
    /// exposed for: the pool tests; a producer asks for
    /// [`Self::block_candidates`].
    #[must_use]
    pub fn get_sorted_transactions(&self, limit: usize) -> Vec<Transaction> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        self.sorted_transactions_at(limit, now_ms, u64::MAX, &std::collections::HashSet::new())
    }

    /// As [`Self::get_sorted_transactions`], for the block at `height`: what a
    /// block built here refused to execute is left out until its wait is over
    /// ([`Self::hold_back`]), so it takes neither a fee-order place nor the
    /// overdue reserve from the others.
    ///
    /// `ready` answers for one sender: given its pending transactions in nonce
    /// order, how many from the first on the state can take one after the
    /// other. The rest is left out too, and so is everything behind a held
    /// back transaction. Such a transaction pays nothing whatever it bids, so
    /// offered by its bid it would keep the ones that do pay out of the list.
    #[must_use]
    pub fn block_candidates(
        &self,
        limit: usize,
        height: u64,
        ready: impl Fn(&Address, &[&Transaction]) -> usize,
    ) -> Vec<Transaction> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let mut waiting = std::collections::HashSet::new();
        for (sender, nonces) in &self.by_sender {
            let pending: Vec<&PendingTx> = nonces
                .values()
                .filter_map(|hash| self.transactions.get(hash))
                .collect();
            let open = pending
                .iter()
                .take_while(|entry| entry.offered_from <= height)
                .count();
            let chain: Vec<&Transaction> =
                pending.iter().take(open).map(|entry| &entry.tx).collect();
            let runs = ready(sender, &chain).min(open);
            waiting.extend(pending.iter().skip(runs).map(|e| e.tx.hash.as_str()));
        }
        self.sorted_transactions_at(limit, now_ms, height, &waiting)
    }

    /// Remove what `keep` does not cover: given one sender's pending
    /// transactions in nonce order, it answers how many from the first on
    /// stay. Returns the removed ones.
    pub fn truncate_senders(
        &mut self,
        keep: impl Fn(&Address, &[&Transaction]) -> usize,
    ) -> Vec<Transaction> {
        let mut dead: Vec<String> = Vec::new();
        for (sender, nonces) in &self.by_sender {
            let pending: Vec<&Transaction> = nonces
                .values()
                .filter_map(|hash| self.transactions.get(hash))
                .map(|entry| &entry.tx)
                .collect();
            let kept = keep(sender, &pending);
            dead.extend(pending.iter().skip(kept).map(|tx| tx.hash.clone()));
        }
        dead.iter()
            .filter_map(|hash| self.remove_transaction(hash))
            .collect()
    }

    /// Note that the block at `height` refused to execute a transaction. It is
    /// offered again after 1, 2, 4... blocks, and dropped at refusal number
    /// `MAX_REFUSALS`. Returns whether it was dropped.
    pub fn hold_back(&mut self, hash: &str, height: u64) -> bool {
        let Some(pending) = self.transactions.get_mut(hash) else {
            return false;
        };
        let wait = 1u64.checked_shl(pending.refusals).unwrap_or(u64::MAX);
        pending.refusals = pending.refusals.saturating_add(1);
        pending.offered_from = height.saturating_add(wait);
        if pending.refusals < MAX_REFUSALS {
            return false;
        }
        self.remove_transaction(hash).is_some()
    }

    /// `waiting` holds the hashes left out whatever they bid.
    fn sorted_transactions_at(
        &self,
        limit: usize,
        now_ms: u128,
        height: u64,
        waiting: &std::collections::HashSet<&str>,
    ) -> Vec<Transaction> {
        let mut result = Vec::with_capacity(limit);
        let mut taken = std::collections::HashSet::new();
        let duty_cap = self.config.duty_block_bytes;
        let mut duty_bytes: usize = 0;
        let admit = |pending: &PendingTx, duty_bytes: &mut usize| -> bool {
            if let Some(batch) = pending.duty {
                let next = duty_bytes.saturating_add(batch.block_bytes);
                if next > duty_cap {
                    return false;
                }
                *duty_bytes = next;
            }
            true
        };

        let mut overdue: Vec<&PendingTx> = self
            .transactions
            .values()
            .filter(|pending| {
                pending.offered_from <= height
                    && !waiting.contains(pending.tx.hash.as_str())
                    && now_ms.saturating_sub(pending.added_at) >= u128::from(OVERDUE_INCLUSION_MS)
            })
            .collect();
        overdue.sort_by(|a, b| {
            a.added_at
                .cmp(&b.added_at)
                .then_with(|| a.tx.hash.cmp(&b.tx.hash))
        });
        let count_reserve = limit / OVERDUE_RESERVE_DIVISOR;
        let byte_reserve = crate::consensus::MAX_BLOCK_SIZE / OVERDUE_RESERVE_DIVISOR;
        let mut reserve_bytes: usize = 0;
        for pending in overdue {
            if result.len() >= count_reserve {
                break;
            }
            let next = reserve_bytes.saturating_add(pending.charged);
            if next > byte_reserve || !admit(pending, &mut duty_bytes) {
                continue;
            }
            reserve_bytes = next;
            taken.insert(pending.tx.hash.as_str());
            result.push(pending.tx.clone());
        }

        for (_, hashes) in self.by_fee.iter().rev() {
            for hash in hashes {
                if result.len() >= limit {
                    return result;
                }
                if taken.contains(hash.as_str()) || waiting.contains(hash.as_str()) {
                    continue;
                }
                let Some(pending) = self
                    .transactions
                    .get(hash)
                    .filter(|pending| pending.offered_from <= height)
                else {
                    continue;
                };
                if !admit(pending, &mut duty_bytes) {
                    continue;
                }
                result.push(pending.tx.clone());
            }
        }
        result
    }

    /// Every pending transaction, by the same fee order, with no block share
    /// applied.
    ///
    /// This is not the block door and must not be used as one: it exists for
    /// the caller that rebuilds the pool rather than fills a block (the reorg
    /// path empties the pool and re-admits what this returns). Reading that
    /// snapshot through [`Self::get_sorted_transactions`] would apply the duty
    /// lane's share to a copy of the pool, and every duty batch past the share
    /// would be dropped from the rebuilt pool instead of waiting for a block.
    #[must_use]
    pub fn all_pending_transactions(&self, limit: usize) -> Vec<Transaction> {
        let mut result = Vec::with_capacity(limit);

        for hashes in self.by_fee.values().rev() {
            for hash in hashes {
                if result.len() >= limit {
                    return result;
                }
                if let Some(pending) = self.transactions.get(hash) {
                    result.push(pending.tx.clone());
                }
            }
        }
        result
    }

    pub fn cleanup_expired(&mut self) -> usize {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();

        let ttl_ms = u128::from(self.config.tx_ttl_secs) * 1000;
        let expired: Vec<String> = self
            .transactions
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.added_at) > ttl_ms)
            .map(|(h, _)| h.clone())
            .collect();

        let count = expired.len();
        for hash in expired {
            self.remove_transaction(&hash);
        }
        self.expired = self
            .expired
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        count
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    /// How many distinct sender addresses currently hold at least one
    /// transaction in the pool.
    ///
    /// Distinct from [`Self::len`]: the entry count can be large while a
    /// handful of addresses dominate, and the reverse is also true. Operators
    /// watching only the entry count cannot see sender concentration.
    #[must_use]
    pub fn sender_count(&self) -> usize {
        self.by_sender.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    #[must_use]
    pub fn get(&self, hash: &str) -> Option<&Transaction> {
        self.transactions.get(hash).map(|p| &p.tx)
    }

    /// The transaction of `sender` with the nonce `nonce`, when it is held.
    #[must_use]
    pub fn sender_transaction(&self, sender: &Address, nonce: u64) -> Option<&Transaction> {
        let hash = self.by_sender.get(sender)?.get(&nonce)?;
        self.transactions.get(hash).map(|pending| &pending.tx)
    }

    #[must_use]
    pub fn sender_transactions(&self, sender: &Address) -> Vec<Transaction> {
        self.by_sender
            .get(sender)
            .map(|nonces| {
                nonces
                    .values()
                    .filter_map(|hash| {
                        self.transactions
                            .get(hash)
                            .map(|pending| pending.tx.clone())
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The least fee that replaces a transaction that pays `fee`.
    fn fee_over(&self, fee: u64) -> u64 {
        let bump = (u128::from(fee) * u128::from(self.config.rbf_bump_percent)).div_ceil(100);
        fee.saturating_add(u64::try_from(bump.max(1)).unwrap_or(u64::MAX))
    }

    /// What it costs `sender` to send something else at each nonce it has a
    /// transaction at here, and whether a duty stands there: another duty
    /// takes its place for nothing more.
    #[must_use]
    pub fn replacement_fees(&self, sender: &Address) -> BTreeMap<u64, (u64, bool)> {
        let own = self.by_sender.get(sender).into_iter().flatten();
        own.filter_map(|(nonce, hash)| {
            let pending = self.transactions.get(hash)?;
            let duty = pending.duty.is_some();
            Some((*nonce, (self.fee_over(pending.tx.fee), duty)))
        })
        .collect()
    }

    pub fn drain(&mut self) -> Vec<Transaction> {
        let txs: Vec<Transaction> = self.transactions.values().map(|p| p.tx.clone()).collect();
        self.transactions.clear();
        self.by_sender.clear();
        self.by_fee.clear();
        // The counter is debited only by `remove_transaction`, which cannot
        // run for entries this call already dropped. Without the reset the
        // stale total grows with every drain until an empty pool refuses
        // every admission with `PoolBytesFull`.
        self.resident_bytes = 0;
        txs
    }

    fn find_tx_by_sender_nonce(&self, sender: &Address, nonce: u64) -> Option<String> {
        self.by_sender
            .get(sender)
            .and_then(|nonces| nonces.get(&nonce).cloned())
    }

    /// The nonces of the validator's pending duty batches in `window`,
    /// ascending.
    ///
    /// Walked over the sender's own entries rather than kept as a side index:
    /// a validator holds a handful of transactions and a few batches, so
    /// the walk is short, and an index would need the same removal bookkeeping
    /// the lane byte total avoids.
    fn open_duty_batches(&self, operator: &Address, window: u64) -> Vec<u64> {
        self.by_sender
            .get(operator)
            .into_iter()
            .flatten()
            .filter(|(_, hash)| {
                self.transactions
                    .get(*hash)
                    .and_then(|entry| entry.duty)
                    .is_some_and(|held| held.window == window)
            })
            .map(|(nonce, _)| *nonce)
            .collect()
    }

    /// The bytes the pool's duty lane holds, over the block measure.
    fn duty_lane_bytes(&self) -> usize {
        self.transactions
            .values()
            .filter_map(|entry| entry.duty)
            .map(|batch| batch.block_bytes)
            .sum()
    }

    /// The count and bytes of duty-lane batches one signer holds, over the block measure.
    fn duty_lane_holding_of(&self, signer: &Address) -> (usize, usize) {
        self.by_sender.get(signer).map_or((0, 0), |nonces| {
            nonces
                .values()
                .filter_map(|hash| self.transactions.get(hash))
                .filter_map(|entry| entry.duty)
                .fold((0usize, 0usize), |(count, bytes), batch| {
                    (
                        count.saturating_add(1),
                        bytes.saturating_add(batch.block_bytes),
                    )
                })
        })
    }

    /// Free `needed` bytes of a full duty lane for a batch of `signer`, which
    /// would hold `newcomer_batches` batches and `signer_bytes` bytes once admitted.
    ///
    /// Room may only be reclaimed from another signer that holds BOTH strictly
    /// more batches (`holding.batches.len() > newcomer_batches`, which also
    /// guarantees `holding.batches.len() >= 2` so no validator's single live
    /// duty batch is ever deleted) AND strictly more lane bytes
    /// (`holding.bytes > signer_bytes`).
    ///
    /// The choice is deterministic: the heaviest qualifying signer, ties on the
    /// smallest address, and that signer's highest nonce first, because removing
    /// the last batch of a sender strands nothing queued behind it.
    ///
    /// Returns `None` without having removed anything when the bytes cannot
    /// be freed under that rule. The removed entries are returned so the
    /// caller can put them back if the admission is refused further down.
    fn evict_duty_from_heavier_signers(
        &mut self,
        signer: &Address,
        signer_bytes: usize,
        newcomer_batches: usize,
        needed: usize,
    ) -> Option<Vec<PendingTx>> {
        /// The lane batches one signer holds: their bytes, and each batch
        /// by nonce with its hash and its bytes.
        #[derive(Default)]
        struct Holding {
            bytes: usize,
            batches: BTreeMap<u64, (String, usize)>,
        }
        let mut held: BTreeMap<[u8; 32], Holding> = BTreeMap::new();
        for entry in self.transactions.values() {
            let Some(batch) = entry.duty else {
                continue;
            };
            if entry.tx.from == *signer {
                continue;
            }
            let holding = held.entry(entry.tx.from.0).or_default();
            holding.bytes = holding.bytes.saturating_add(batch.block_bytes);
            holding
                .batches
                .insert(entry.tx.nonce, (entry.tx.hash.clone(), batch.block_bytes));
        }
        let mut plan: Vec<String> = Vec::new();
        let mut freed = 0usize;
        while freed < needed {
            // `max_by_key` keeps the last maximum, and the map is in address
            // order, so the reversed walk leaves the smallest address. Only
            // signers holding strictly more batches (at least 2, never a single
            // live batch) AND strictly more bytes than the newcomer may yield.
            let (heaviest, _) = held
                .iter()
                .rev()
                .filter(|(_, holding)| {
                    holding.batches.len() > newcomer_batches && holding.bytes > signer_bytes
                })
                .max_by_key(|(_, holding)| holding.bytes)
                .map(|(address, holding)| (*address, holding.bytes))?;
            let holding = held.get_mut(&heaviest)?;
            let (_, (hash, batch_bytes)) = holding.batches.pop_last()?;
            holding.bytes = holding.bytes.saturating_sub(batch_bytes);
            if holding.batches.is_empty() {
                held.remove(&heaviest);
            }
            freed = freed.saturating_add(batch_bytes);
            plan.push(hash);
        }
        Some(
            plan.iter()
                .filter_map(|hash| self.remove_entry_silent(hash))
                .collect(),
        )
    }

    /// Reclaim a single count slot from a signer holding strictly more duty
    /// batches than `newcomer_batches` when the pool hits `max_size` with zero
    /// non-duty entries available.
    ///
    /// Never touches any signer holding at most one batch (since
    /// `newcomer_batches >= 1`), ranks candidates deterministically by
    /// `(batch_count, lane_bytes)` with smallest-address tie-break, and pops the
    /// victim's highest-nonce batch so lower-nonce batches are never stranded.
    fn evict_one_excess_duty_slot(
        &mut self,
        signer: &Address,
        newcomer_batches: usize,
    ) -> Option<PendingTx> {
        #[derive(Default)]
        struct CountHolding {
            bytes: usize,
            batches: BTreeMap<u64, String>,
        }
        let mut held: BTreeMap<[u8; 32], CountHolding> = BTreeMap::new();
        for entry in self.transactions.values() {
            let Some(batch) = entry.duty else {
                continue;
            };
            if entry.tx.from == *signer {
                continue;
            }
            let holding = held.entry(entry.tx.from.0).or_default();
            holding.bytes = holding.bytes.saturating_add(batch.block_bytes);
            holding
                .batches
                .insert(entry.tx.nonce, entry.tx.hash.clone());
        }
        let victim_hash = held
            .iter()
            .rev()
            .filter(|(_, holding)| holding.batches.len() > newcomer_batches)
            .max_by_key(|(_, holding)| (holding.batches.len(), holding.bytes))
            .and_then(|(_, holding)| holding.batches.last_key_value())
            .map(|(_, hash)| hash.clone())?;
        self.remove_entry_silent(&victim_hash)
    }

    /// The bytes the lane may hold in the pool.
    ///
    /// Derived from the block share rather than configured beside it: the pool
    /// holds a few blocks of what a block can carry, and a second number would
    /// be one more quantity to keep in step with the share.
    fn duty_lane_cap(&self) -> usize {
        self.config
            .duty_block_bytes
            .saturating_mul(DUTY_LANE_POOL_BLOCKS)
    }

    /// Drop the lowest-fee transaction to make room, if the incoming one
    /// outbids it.
    ///
    /// The victim is chosen deterministically, and never from the sender being
    /// admitted.
    ///
    /// Both properties were missing. `hashes.iter().next()` takes an arbitrary
    /// element of a `HashSet`, so two nodes with the same mempool could evict
    /// different transactions - and a test written against it failed roughly
    /// one run in five. Worse, the victim could belong to the sender being
    /// admitted: `add_transaction` then saw a count that eviction had just
    /// decremented, and a sender sitting at `max_per_sender` bought itself
    /// another slot by outbidding its own transaction.
    ///
    /// Skipping the sender's own entries makes the cap mean what it says: to
    /// get a slot when the pool is full, you have to outbid *somebody else*.
    fn remove_entry_silent(&mut self, hash: &str) -> Option<PendingTx> {
        let pending = self.transactions.remove(hash)?;
        self.resident_bytes = self.resident_bytes.saturating_sub(pending.charged);
        if let Some(sender_txs) = self.by_sender.get_mut(&pending.tx.from) {
            sender_txs.remove(&pending.tx.nonce);
            if sender_txs.is_empty() {
                self.by_sender.remove(&pending.tx.from);
            }
        }
        let rate = pending.rate();
        if let Some(fee_txs) = self.by_fee.get_mut(&rate) {
            fee_txs.remove(hash);
            if fee_txs.is_empty() {
                self.by_fee.remove(&rate);
            }
        }
        Some(pending)
    }

    fn evict_lowest_fee_silent(
        &mut self,
        new_tx: &Transaction,
        new_rate: u128,
    ) -> Option<PendingTx> {
        for (&rate, hashes) in &self.by_fee {
            if new_rate <= rate {
                // `by_fee` is ordered, so nothing further down can be cheaper.
                break;
            }
            // Deterministic choice among equal fees: the smallest hash. Two
            // nodes with the same mempool must evict the same transaction.
            // A duty batch pays no fee by design, so it is never a fee victim:
            // otherwise every paying submission deletes validator duty batches.
            let victim = hashes
                .iter()
                .filter(|h| {
                    self.transactions.get(*h).is_some_and(|entry| {
                        // A duty batch is free, so it can never be outbid: a
                        // paying admission takes its slot from another paying
                        // entry instead of starving custody duties.
                        entry.duty.is_none() && entry.tx.from != new_tx.from
                    })
                })
                .min()
                .cloned();
            if let Some(hash) = victim {
                return self.remove_entry_silent(&hash);
            }
        }
        None
    }

    /// Drop the cheapest entry that is not a duty batch, whatever its fee, so a
    /// fee-0 duty batch can take a slot from a pool full of paying entries.
    ///
    /// The duty lane's own byte ceiling and one-batch-per-window rule bound
    /// what those admissions can consume, so this cannot clear the pool the
    /// way an unbounded fee bid could.
    fn evict_cheapest_non_duty(&mut self, new_tx: &Transaction) -> Option<PendingTx> {
        for hashes in self.by_fee.values() {
            let victim = hashes
                .iter()
                .filter(|h| {
                    self.transactions
                        .get(*h)
                        .is_some_and(|entry| entry.tx.from != new_tx.from && entry.duty.is_none())
                })
                .min()
                .cloned();
            if let Some(hash) = victim {
                return self.remove_entry_silent(&hash);
            }
        }
        None
    }

    /// Evict cheaper transactions until `needed` bytes have been freed.
    ///
    /// The same rule as [`Self::evict_lowest_fee_silent`], applied repeatedly:
    /// ordinary submissions evict only transactions strictly cheaper than the
    /// incoming one, while a fee-0 duty batch (`is_duty == true`) may reclaim
    /// bytes from the cheapest non-duty paying entries (bounded by the duty
    /// lane's own ceiling). Duty batches are never evicted by this path, the
    /// incoming sender may not evict itself, and ties break on the smallest
    /// hash so two nodes with the same pool evict the same transactions.
    ///
    /// Returns `false` without having evicted anything when the budget cannot
    /// be reached. That is the important half: a partial eviction that then
    /// refuses the transaction would be the free-deletion primitive again,
    /// this time paid for in bytes. So the victims are chosen first and
    /// removed only once the sum is known to be enough.
    /// (accepted with the bound written down): this sweep
    /// is O(pool entries) in the worst case - it walks `by_fee` until the
    /// byte budget is met. The bound that makes that acceptable is the entry
    /// cap (`20_000`), and the sweep only runs when an admission is about to
    /// be refused for bytes, so the cost is paid on the path that was about
    /// to reject anyway. An index on charged-bytes-per-fee would replace one
    /// linear scan with maintained bookkeeping on EVERY admission - trading
    /// a rare worst case for a common per-insert cost, which is the worse
    /// trade for a pool this size. Revisit only if the entry cap grows an
    /// order of magnitude.
    fn evict_until_bytes_fit(
        &mut self,
        new_tx: &Transaction,
        new_rate: u128,
        needed: usize,
        is_duty: bool,
    ) -> bool {
        let mut victims: Vec<String> = Vec::new();
        let mut freed = 0usize;
        'outer: for (&rate, hashes) in &self.by_fee {
            if !is_duty && new_rate <= rate {
                // `by_fee` is ordered, so nothing further down can be cheaper.
                break;
            }
            for hash in hashes {
                let Some(entry) = self.transactions.get(hash) else {
                    continue;
                };
                // A duty batch is never a byte-eviction victim for the same
                // reason it is never a count victim: it pays no fee by design.
                if entry.tx.from == new_tx.from || entry.duty.is_some() {
                    continue;
                }
                freed = freed.saturating_add(entry.charged);
                victims.push(hash.clone());
                if freed >= needed {
                    break 'outer;
                }
            }
        }
        if freed < needed {
            return false;
        }
        for hash in victims {
            self.remove_transaction(&hash);
        }
        true
    }

    pub fn set_min_fee(&mut self, min_fee: u64) {
        self.config.min_fee = min_fee;
    }
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new(MempoolConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_tx_from_seed(seed_byte: u8, nonce: u64, fee: u64) -> Transaction {
        // Deterministic test keypair from single byte seed (avoids hard-coded crypto literal).
        let seed = [seed_byte; 32];
        let keypair = crate::crypto::primitives::KeyPair::from_seed(&seed).unwrap();
        let from = crate::core::address::Address::from(keypair.public_key_bytes());
        let mut tx = Transaction::new(from, crate::core::address::Address::zero(), 100, vec![]);
        tx.nonce = nonce;
        tx.fee = fee;
        tx.hash = tx.calculate_hash();
        tx.sign(&keypair);
        tx
    }

    /// Build a signed transaction carrying `payload` bytes of `data`.
    fn create_test_tx_sized(seed_byte: u8, nonce: u64, fee: u64, payload: usize) -> Transaction {
        let seed = [seed_byte; 32];
        let keypair = crate::crypto::primitives::KeyPair::from_seed(&seed).unwrap();
        let from = crate::core::address::Address::from(keypair.public_key_bytes());
        let mut tx = Transaction::new(
            from,
            crate::core::address::Address::zero(),
            100,
            vec![0xAB; payload],
        );
        tx.nonce = nonce;
        tx.fee = fee;
        tx.hash = tx.calculate_hash();
        tx.sign(&keypair);
        tx
    }

    /// A low-fee transaction outbid in every block still lands once it is
    /// overdue, ahead of higher bids, and the overdue share is bounded.
    #[test]
    fn an_overdue_transaction_is_selected_ahead_of_higher_bids() {
        let mut pool = Mempool::new(MempoolConfig::default());
        let starved = create_test_tx_from_seed(1, 0, 1);
        pool.add_transaction(starved.clone()).expect("admit");
        for seed in 2..12u8 {
            pool.add_transaction(create_test_tx_from_seed(seed, 0, 1_000))
                .expect("admit");
        }
        let none = std::collections::HashSet::new();
        let start = pool.transactions[&starved.hash].added_at;
        // The bids arrived a slot after the low one.
        for pending in pool.transactions.values_mut() {
            if pending.tx.hash != starved.hash {
                pending.added_at = start + u128::from(crate::core::chain_config::SLOT_MS);
            }
        }
        // Fresh: the fee order leaves the low bid out of a four-slot block.
        let fresh = pool.sorted_transactions_at(4, start, 1, &none);
        assert!(fresh.iter().all(|tx| tx.hash != starved.hash));
        // Overdue: it goes first.
        let late = start + u128::from(OVERDUE_INCLUSION_MS);
        let overdue = pool.sorted_transactions_at(4, late, 1, &none);
        assert_eq!(
            overdue.first().map(|tx| tx.hash.as_str()),
            Some(starved.hash.as_str())
        );
        assert_eq!(overdue.len(), 4);
        // Everything overdue: still a quarter at most comes from the reserve,
        // and nothing is selected twice.
        for pending in pool.transactions.values_mut() {
            pending.added_at = start;
        }
        let all = pool.sorted_transactions_at(8, late, 1, &none);
        let unique: std::collections::HashSet<_> = all.iter().map(|tx| &tx.hash).collect();
        assert_eq!(unique.len(), all.len());
        assert_eq!(all.len(), 8);
        let reserve = 8 / OVERDUE_RESERVE_DIVISOR;
        assert!(
            all[reserve..].iter().all(|tx| tx.fee == 1_000),
            "past the reserve the block is in fee order"
        );
    }

    /// A transaction no block can execute waits longer after each refusal,
    /// gives its place to the others meanwhile, and leaves the pool in the
    /// end, which frees its sender's nonce.
    #[test]
    fn a_refused_transaction_waits_longer_each_time_and_leaves_in_the_end() {
        let mut pool = Mempool::new(MempoolConfig::default());
        let refused = create_test_tx_from_seed(1, 0, 90);
        let other = create_test_tx_from_seed(2, 0, 10);
        pool.add_transaction(refused.clone()).unwrap();
        pool.add_transaction(other.clone()).unwrap();
        let offered = |pool: &Mempool, height| -> Vec<String> {
            pool.block_candidates(8, height, |_, chain| chain.len())
                .into_iter()
                .map(|tx| tx.hash)
                .collect()
        };

        let mut height = 100;
        for refusal in 1..=MAX_REFUSALS {
            assert_eq!(offered(&pool, height), [&*refused.hash, &*other.hash]);
            let dropped = pool.hold_back(&refused.hash, height);
            assert_eq!(dropped, refusal == MAX_REFUSALS);
            let wait = 1 << (refusal - 1);
            assert_eq!(offered(&pool, height + wait - 1), [&*other.hash]);
            height += wait;
        }
        assert_eq!(offered(&pool, height), [&*other.hash]);
        assert!(pool.get(&refused.hash).is_none());
        assert!(!pool.hold_back(&refused.hash, height));
        pool.add_transaction(create_test_tx_from_seed(1, 0, 20))
            .expect("the sender's nonce is free again");
    }

    /// A bundle refused at its last member leaves the pool exactly as it was.
    ///
    /// The member before it passed admission by evicting a cheaper transaction.
    /// A rollback that only removes the admitted members leaves that eviction
    /// behind: the sender of the refused bundle paid no fee, ended with nothing
    /// in the pool, and deleted somebody else's transaction. Repeating it with
    /// a fresh last member empties the pool for the price of the signatures.
    #[test]
    fn a_bundle_refused_at_its_last_member_restores_the_evicted_victim() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 1,
            min_fee: 1,
            ..MempoolConfig::default()
        });
        let victim = create_test_tx_from_seed(1, 0, 10);
        let victim_bytes = charged_bytes(&victim);
        pool.add_transaction(victim.clone())
            .expect("the victim fits");

        // The first member is admissible: it outbids the victim, which the
        // full pool evicts. The second is refused by the fee floor.
        let accepted = create_test_tx_from_seed(2, 0, 100);
        let refused = create_test_tx_from_seed(3, 0, 0);
        let err = pool
            .add_transaction_bundle(vec![accepted.clone(), refused])
            .expect_err("a below-floor member refuses the whole bundle");
        assert_eq!(err.index, 1, "the refusal names the member that failed");
        assert_eq!(err.cause, MempoolError::FeeTooLow);

        assert!(
            pool.transactions.contains_key(&victim.hash),
            "the evicted victim is back"
        );
        assert!(
            !pool.transactions.contains_key(&accepted.hash),
            "the admitted member is gone"
        );
        assert_eq!(pool.transactions.len(), 1);
        assert_eq!(
            pool.resident_bytes, victim_bytes,
            "the byte counter matches"
        );
        assert_eq!(pool.dropped(), (0, 0), "nobody left in the end");
    }

    /// A replacement made by an earlier member is undone with the rest.
    #[test]
    fn a_bundle_refused_at_its_last_member_restores_the_replaced_transaction() {
        let mut pool = Mempool::default();
        let original = create_test_tx_from_seed(1, 0, 10);
        pool.add_transaction(original.clone()).expect("admitted");

        let replacement = create_test_tx_from_seed(1, 0, 100);
        let refused = create_test_tx_from_seed(2, 0, 0);
        let err = pool
            .add_transaction_bundle(vec![replacement.clone(), refused])
            .expect_err("the bundle fails at its second member");

        assert_eq!(err.index, 1);
        assert!(
            pool.transactions.contains_key(&original.hash),
            "the replaced transaction is back"
        );
        assert!(!pool.transactions.contains_key(&replacement.hash));
        assert_eq!(pool.transactions.len(), 1);
    }

    /// A refused bundle does not leave one of its own members in the pool.
    ///
    /// The first member evicts a cheaper transaction from a full pool, and the
    /// second member evicts the first. Before the journal kept only
    /// pre-existing entries, the rollback put both the first member and the
    /// original victim back: a member of a refused bundle stayed in the pool,
    /// and the pool ended one entry above its own `max_size`.
    #[test]
    fn a_refused_bundle_restores_the_pool_even_when_a_member_evicted_another() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 2,
            min_fee: 1,
            ..MempoolConfig::default()
        });
        let cheap = create_test_tx_from_seed(1, 0, 10);
        let dear = create_test_tx_from_seed(2, 0, 50);
        pool.add_transaction(cheap.clone()).expect("fits");
        pool.add_transaction(dear.clone()).expect("fits");
        let before = charged_bytes(&cheap) + charged_bytes(&dear);

        // Evicts `cheap`, the only entry it outbids.
        let first = create_test_tx_from_seed(3, 0, 20);
        // Outbids `first` but not `dear`, so it evicts `first`.
        let second = create_test_tx_from_seed(4, 0, 30);
        // Below the floor: the whole bundle is refused here.
        let refused = create_test_tx_from_seed(5, 0, 0);
        let err = pool
            .add_transaction_bundle(vec![first.clone(), second.clone(), refused])
            .expect_err("the bundle fails at its third member");
        assert_eq!(err.index, 2);

        assert!(
            pool.transactions.contains_key(&cheap.hash),
            "victim is back"
        );
        assert!(pool.transactions.contains_key(&dear.hash));
        assert!(
            !pool.transactions.contains_key(&first.hash),
            "no member of a refused bundle stays in the pool"
        );
        assert!(!pool.transactions.contains_key(&second.hash));
        assert_eq!(pool.transactions.len(), 2, "the pool is within max_size");
        assert_eq!(pool.resident_bytes, before, "the byte counter matches");
        let indexed: usize = pool.by_sender.values().map(BTreeMap::len).sum();
        assert_eq!(indexed, 2, "every entry is indexed by sender exactly once");
        let by_fee: usize = pool.by_fee.values().map(BTreeSet::len).sum();
        assert_eq!(by_fee, 2, "every entry is indexed by fee exactly once");
    }

    /// A member that re-admits, under the same hash, an entry an earlier
    /// member evicted does not make the rollback lose that entry.
    ///
    /// The journal decides at removal time whether an entry was there before
    /// the bundle. Deciding at rollback time, by skipping every hash the bundle
    /// admitted, would drop `small` for good here: it was evicted as a
    /// pre-existing entry and then admitted again as a member.
    #[test]
    fn a_refused_bundle_keeps_an_entry_a_member_resubmitted() {
        let small = create_test_tx_sized(1, 0, 5, 0);
        let large = create_test_tx_sized(2, 0, 60, 1_000);
        let evictor = create_test_tx_sized(3, 0, 600, 5_000);
        let refused = create_test_tx_from_seed(4, 0, 0);
        // Room for `evictor` beside `small`, not beside `large`: admitting
        // `evictor` evicts both, cheapest first, and `small` then fits again.
        let mut pool = Mempool::new(MempoolConfig {
            min_fee: 1,
            max_pool_bytes: charged_bytes(&evictor) + charged_bytes(&small),
            ..MempoolConfig::default()
        });
        pool.add_transaction(small.clone()).expect("fits");
        pool.add_transaction(large.clone()).expect("fits");
        let before = charged_bytes(&small) + charged_bytes(&large);

        let err = pool
            .add_transaction_bundle(vec![evictor.clone(), small.clone(), refused])
            .expect_err("the bundle fails at its third member");
        assert_eq!(err.index, 2, "`small` was admitted again as a member");

        assert!(pool.transactions.contains_key(&small.hash));
        assert!(pool.transactions.contains_key(&large.hash));
        assert!(!pool.transactions.contains_key(&evictor.hash));
        assert_eq!(pool.transactions.len(), 2);
        assert_eq!(pool.resident_bytes, before);
    }

    /// A bundle whose every member is admissible admits every member.
    #[test]
    fn an_admissible_bundle_admits_every_member() {
        let mut pool = Mempool::default();
        let first = create_test_tx_from_seed(1, 0, 10);
        let second = create_test_tx_from_seed(2, 0, 10);
        pool.add_transaction_bundle(vec![first.clone(), second.clone()])
            .expect("both members are admissible");
        assert!(pool.transactions.contains_key(&first.hash));
        assert!(pool.transactions.contains_key(&second.hash));
        assert_eq!(pool.transactions.len(), 2);
        assert_eq!(
            pool.resident_bytes,
            charged_bytes(&first) + charged_bytes(&second)
        );
        assert!(pool.journal.is_none(), "the journal is released on success");
    }

    /// The byte budget refuses a flood the entry count would admit.
    ///
    /// Memory bounded admission invariant: every transaction here is
    /// individually legal - correctly signed, under the transport's 100 KiB
    /// ceiling, above the fee floor, a fresh nonce - and the pool is nowhere
    /// near `max_size`. Without the budget the pool grows to the product of
    /// the two limits, which on the default configuration is 1.95 GiB.
    #[test]
    fn a_flood_of_legal_transactions_is_refused_by_bytes_not_by_count() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 10_000,
            max_per_sender: 100,
            min_fee: 1,
            // 200 KiB: two 64 KiB bodies fit, the third does not.
            max_pool_bytes: 200 * 1024,
            ..Default::default()
        });

        let mut admitted = 0usize;
        let mut refused_by_bytes = false;
        for nonce in 0..8u64 {
            match pool.add_transaction(create_test_tx_sized(9, nonce, 10, 64 * 1024)) {
                Ok(()) => admitted += 1,
                Err(MempoolError::PoolBytesFull) => {
                    refused_by_bytes = true;
                    break;
                }
                Err(other) => panic!("refused for the wrong reason: {other:?}"),
            }
        }

        assert!(
            refused_by_bytes,
            "the pool admitted {admitted} large transactions without reaching its byte budget"
        );
        assert!(
            pool.len() < 10_000,
            "the entry count was never the binding limit, so it must not be what refused"
        );
        assert!(
            pool.resident_bytes() <= pool.max_pool_bytes(),
            "resident {} exceeds the budget {}",
            pool.resident_bytes(),
            pool.max_pool_bytes()
        );
    }

    /// A pool full by count still reports `PoolFull`, not `PoolBytesFull`.
    ///
    /// The two errors tell an operator to do opposite things, so the check
    /// order has to be stable. A generous byte budget with a tiny entry count
    /// must still fail on the count.
    #[test]
    fn a_pool_full_by_count_reports_the_count_error() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 2,
            max_per_sender: 100,
            min_fee: 1,
            max_pool_bytes: 64 * 1024 * 1024,
            ..Default::default()
        });
        pool.add_transaction(create_test_tx_sized(1, 0, 10, 16))
            .unwrap();
        pool.add_transaction(create_test_tx_sized(2, 0, 10, 16))
            .unwrap();
        // Same fee as the residents, so it cannot evict either of them.
        assert_eq!(
            pool.add_transaction(create_test_tx_sized(3, 0, 10, 16)),
            Err(MempoolError::PoolFull)
        );
    }

    /// The counter matches a fresh sum of the pool at every step.
    ///
    /// The counter is incremental because summing per insert is O(n) on the
    /// admission path. Incremental counters drift: an early draft charged on
    /// insert and forgot the eviction path, and the pool reported bytes it no
    /// longer held until it refused everything. Re-deriving the total is the
    /// only thing that catches that class.
    #[test]
    fn resident_bytes_are_exact() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 100,
            max_per_sender: 100,
            min_fee: 1,
            max_pool_bytes: 8 * 1024 * 1024,
            ..Default::default()
        });

        let recompute = |p: &Mempool| -> usize {
            p.transactions
                .values()
                .map(|e| charged_bytes(&e.tx))
                .sum::<usize>()
        };

        let mut hashes = Vec::new();
        for seed in 1..=5u8 {
            let tx = create_test_tx_sized(seed, 0, 10, usize::from(seed) * 512);
            hashes.push(tx.hash.clone());
            pool.add_transaction(tx).unwrap();
            assert_eq!(pool.resident_bytes(), recompute(&pool), "after an insert");
        }

        for hash in &hashes {
            pool.remove_transaction(hash);
            assert_eq!(pool.resident_bytes(), recompute(&pool), "after a removal");
        }
        assert_eq!(pool.resident_bytes(), 0, "an emptied pool holds no bytes");
    }

    /// A drained pool holds no bytes and still admits transactions.
    #[test]
    fn a_drained_pool_forgets_its_bytes() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 100,
            max_per_sender: 100,
            min_fee: 1,
            max_pool_bytes: 80 * 1024,
            ..Default::default()
        });
        pool.add_transaction(create_test_tx_sized(1, 0, 10, 32 * 1024))
            .unwrap();
        pool.add_transaction(create_test_tx_sized(2, 0, 10, 32 * 1024))
            .unwrap();
        assert_eq!(pool.drain().len(), 2);
        assert_eq!(
            pool.resident_bytes(),
            0,
            "a drained pool still charges bytes"
        );
        pool.add_transaction(create_test_tx_sized(3, 0, 10, 32 * 1024))
            .expect("a drained pool must still admit transactions");
    }

    /// A replacement is charged the difference, not the whole body.
    ///
    /// RBF frees the slot it takes. Charging the replacement without crediting
    /// the transaction it replaces would make a sequence of legal fee bumps
    /// look like a flood, and the pool would refuse its own replacement rule.
    #[test]
    fn a_replacement_is_charged_only_the_difference() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 100,
            max_per_sender: 100,
            min_fee: 1,
            // Room for one 32 KiB body and very little else.
            max_pool_bytes: 40 * 1024,
            ..Default::default()
        });

        pool.add_transaction(create_test_tx_sized(4, 0, 10, 32 * 1024))
            .unwrap();
        let before = pool.resident_bytes();

        // Same sender, same nonce, higher fee: a replacement.
        pool.add_transaction(create_test_tx_sized(4, 0, 100, 32 * 1024))
            .expect("a fee bump must not be refused for bytes it is about to free");

        assert_eq!(pool.len(), 1, "the replacement did not replace");
        assert_eq!(
            pool.resident_bytes(),
            before,
            "a same-size replacement changed the resident total"
        );
    }

    /// A refused admission leaves the pool exactly as it was.
    ///
    /// The eviction ordering above the byte check exists because a refusal
    /// that had already deleted somebody else's transaction is a free deletion
    /// primitive: the attacker pays no fee and occupies no slot. The byte
    /// budget must not reintroduce it.
    #[test]
    fn a_byte_refusal_deletes_nothing() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 2,
            max_per_sender: 100,
            min_fee: 1,
            max_pool_bytes: 80 * 1024,
            ..Default::default()
        });

        // One cheaper and one expensive resident fill both count and byte headroom.
        pool.add_transaction(create_test_tx_sized(1, 0, 10, 32 * 1024))
            .unwrap();
        pool.add_transaction(create_test_tx_sized(2, 0, 1_000, 32 * 1024))
            .unwrap();
        let before_len = pool.len();
        let before_bytes = pool.resident_bytes();

        // Newcomer beats the cheaper resident's fee (50 > 10), so a count eviction
        // running first would delete resident 1 before bytes are refused. Deciding
        // bytes first guarantees neither resident is deleted on PoolBytesFull.
        assert_eq!(
            pool.add_transaction(create_test_tx_sized(3, 0, 50, 50 * 1024)),
            Err(MempoolError::PoolBytesFull)
        );
        assert_eq!(pool.len(), before_len, "a refusal evicted a resident");
        assert_eq!(pool.resident_bytes(), before_bytes);
    }

    /// A block holds few transactions of the largest size. Bidding with them
    /// takes what the bytes cost, not what one ordinary transaction pays.
    #[test]
    fn a_large_transaction_outbids_by_the_byte() {
        let mut pool = Mempool::default();
        let giant = create_test_tx_sized(1, 0, 1_000, 100_000);
        let small = create_test_tx_sized(2, 0, 200, 0);
        let rich = create_test_tx_sized(3, 0, 1_000_000, 100_000);
        for tx in [&giant, &small, &rich] {
            pool.add_transaction(tx.clone()).unwrap();
        }
        let order: Vec<_> = pool
            .get_sorted_transactions(3)
            .into_iter()
            .map(|tx| tx.hash)
            .collect();
        assert_eq!(order, [rich.hash, small.hash.clone(), giant.hash.clone()]);

        // A pool out of slots gives up the cheapest by the byte too.
        let mut full = Mempool::new(MempoolConfig {
            max_size: 1,
            ..MempoolConfig::default()
        });
        full.add_transaction(giant).unwrap();
        full.add_transaction(small.clone()).unwrap();
        assert_eq!(full.get_sorted_transactions(2)[0].hash, small.hash);
    }

    /// A richer transaction evicts cheaper ones until its bytes fit.
    ///
    /// The count-based eviction frees one slot because one slot is what a
    /// count needs. Bytes are not one-for-one: a large newcomer may need
    /// several small victims, and stopping after the first would refuse a
    /// transaction the pool had room for.
    #[test]
    fn a_richer_transaction_evicts_until_its_bytes_fit() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 100,
            max_per_sender: 100,
            min_fee: 1,
            max_pool_bytes: 70 * 1024,
            ..Default::default()
        });

        // Four cheap 16 KiB residents, from four distinct senders.
        for seed in 1..=4u8 {
            pool.add_transaction(create_test_tx_sized(seed, 0, 5, 16 * 1024))
                .unwrap();
        }
        assert_eq!(pool.len(), 4);

        // A rich 48 KiB newcomer needs three of them gone.
        pool.add_transaction(create_test_tx_sized(9, 0, 500, 48 * 1024))
            .expect("a fee-beating transaction must be able to make room");

        assert!(
            pool.resident_bytes() <= pool.max_pool_bytes(),
            "the pool overshot its budget after eviction"
        );
        assert!(
            pool.get_sorted_transactions(10)
                .iter()
                .any(|t| t.fee == 500),
            "the rich transaction was not admitted"
        );
        // Three made room. A replacement of its own is no eviction, and a
        // refusal has none.
        assert_eq!(pool.dropped(), (3, 0));
        pool.add_transaction(create_test_tx_sized(9, 0, 900, 48 * 1024))
            .unwrap();
        pool.add_transaction(create_test_tx_sized(8, 0, 1, 48 * 1024))
            .unwrap_err();
        assert_eq!(pool.dropped(), (3, 0));
    }

    #[test]
    fn test_add_and_get() {
        let mut pool = Mempool::default();
        let tx = create_test_tx_from_seed(1, 0, 10);
        assert!(pool.add_transaction(tx.clone()).is_ok());
        assert_eq!(pool.len(), 1);
        assert!(pool.get(&tx.hash).is_some());
    }

    #[test]
    fn cleanup_tolerates_wall_clock_rollback() {
        let mut pool = Mempool::default();
        let tx = create_test_tx_from_seed(1, 0, 10);
        let hash = tx.hash.clone();
        pool.add_transaction(tx).unwrap();
        pool.transactions.get_mut(&hash).unwrap().added_at = u128::MAX;

        assert_eq!(pool.cleanup_expired(), 0);
        assert!(pool.get(&hash).is_some());
    }

    #[test]
    fn test_duplicate_rejection() {
        let mut pool = Mempool::default();
        let tx = create_test_tx_from_seed(1, 0, 10);
        pool.add_transaction(tx.clone()).unwrap();
        assert_eq!(
            pool.add_transaction(tx),
            Err(MempoolError::DuplicateTransaction)
        );
    }

    /// Cheap checks run before the signature check (audit): an
    /// unsigned transaction below the fee floor is refused as `FeeTooLow`,
    /// which proves `verify` did not run first.
    #[test]
    fn cheap_checks_run_before_signature_verification() {
        let mut pool = Mempool::default();
        let mut tx = create_test_tx_from_seed(1, 0, 0);
        tx.signature = None;
        assert!(!tx.verify());
        assert_eq!(pool.add_transaction(tx), Err(MempoolError::FeeTooLow));

        let good = create_test_tx_from_seed(2, 0, 10);
        pool.add_transaction(good.clone()).unwrap();
        let mut forged = good;
        forged.signature = None;
        assert_eq!(
            pool.add_transaction(forged),
            Err(MempoolError::DuplicateTransaction)
        );

        let mut bad = create_test_tx_from_seed(3, 0, 10);
        bad.signature = None;
        assert!(matches!(
            pool.add_transaction(bad),
            Err(MempoolError::InvalidTransaction(_))
        ));
    }

    #[test]
    fn test_fee_too_low() {
        let mut pool = Mempool::default();
        let tx = create_test_tx_from_seed(1, 0, 0);
        assert_eq!(pool.add_transaction(tx), Err(MempoolError::FeeTooLow));
    }

    #[test]
    fn test_sender_limit() {
        let config = MempoolConfig {
            max_per_sender: 2,
            ..Default::default()
        };
        let mut pool = Mempool::new(config);

        let alice_seed = 1u8;
        pool.add_transaction(create_test_tx_from_seed(alice_seed, 0, 10))
            .unwrap();
        pool.add_transaction(create_test_tx_from_seed(alice_seed, 1, 10))
            .unwrap();
        assert_eq!(
            pool.add_transaction(create_test_tx_from_seed(alice_seed, 2, 10)),
            Err(MempoolError::SenderLimitReached)
        );
    }

    #[test]
    fn test_sorted_by_fee() {
        let mut pool = Mempool::default();
        pool.add_transaction(create_test_tx_from_seed(1, 0, 5))
            .unwrap();
        pool.add_transaction(create_test_tx_from_seed(2, 0, 20))
            .unwrap();
        pool.add_transaction(create_test_tx_from_seed(3, 0, 10))
            .unwrap();

        let sorted = pool.get_sorted_transactions(10);
        assert_eq!(sorted[0].fee, 20);
        assert_eq!(sorted[1].fee, 10);
        assert_eq!(sorted[2].fee, 5);
    }

    #[test]
    fn test_rbf() {
        let mut pool = Mempool::default();
        let alice_seed = 1u8;
        let tx1 = create_test_tx_from_seed(alice_seed, 0, 10);
        pool.add_transaction(tx1).unwrap();

        // Same sender+nonce, higher fee - RBF replace.
        let tx2 = create_test_tx_from_seed(alice_seed, 0, 15);
        assert!(pool.add_transaction(tx2).is_ok());
        assert_eq!(pool.len(), 1);
    }

    /// The same-fee tie-break is canonical (tx.hash ASC). A different
    /// insertion order MUST NOT change the result - the old `HashSet` path, with
    /// its process-random iteration, would differ between the two pools in
    /// this test (flaky, and a nondeterministic block body order in
    /// production).
    #[test]
    fn test_same_fee_canonical_order_by_hash() {
        // Three different senders with same fee - canonical order by tx.hash.
        let tx_a = create_test_tx_from_seed(1, 0, 10);
        let tx_b = create_test_tx_from_seed(2, 0, 10);
        let tx_c = create_test_tx_from_seed(3, 0, 10);

        let mut hashes = vec![tx_a.hash.clone(), tx_b.hash.clone(), tx_c.hash.clone()];
        hashes.sort();
        // Verify all hashes are distinct
        assert_eq!(hashes.len(), 3);

        let mut pool1 = Mempool::default();
        pool1.add_transaction(tx_c.clone()).unwrap();
        pool1.add_transaction(tx_a.clone()).unwrap();
        pool1.add_transaction(tx_b.clone()).unwrap();
        let order1: Vec<String> = pool1
            .get_sorted_transactions(10)
            .iter()
            .map(|t| t.hash.clone())
            .collect();
        assert_eq!(order1, hashes);

        // A different insertion order, the same canonical output.
        let mut pool2 = Mempool::default();
        pool2.add_transaction(tx_b).unwrap();
        pool2.add_transaction(tx_c).unwrap();
        pool2.add_transaction(tx_a).unwrap();
        let order2: Vec<String> = pool2
            .get_sorted_transactions(10)
            .iter()
            .map(|t| t.hash.clone())
            .collect();
        assert_eq!(order1, order2);
    }

    /// An RBF replacement always needs a strictly positive fee bump.
    /// The old path: fee=1, 10 percent -> bump=0 -> replacement at the same
    /// fee (the churn vector).
    #[test]
    fn test_rbf_requires_strict_positive_bump() {
        let mut pool = Mempool::default();
        let alice_seed = 1u8;
        let tx1 = create_test_tx_from_seed(alice_seed, 0, 1);
        pool.add_transaction(tx1).unwrap();

        // Replacement at the same fee is REFUSED. Use nonce 1 to get a
        // different hash, then come back to nonce 0 and test the fee bump
        // check.
        // Tx2: same sender, same nonce (0), same fee (1), different data → different hash.
        let seed = [alice_seed; 32];
        let keypair = crate::crypto::primitives::KeyPair::from_seed(&seed).unwrap();
        let from = crate::core::address::Address::from(keypair.public_key_bytes());

        let mut tx2 = Transaction::new(
            from,
            crate::core::address::Address::zero(),
            100,
            b"v2".to_vec(),
        );
        tx2.nonce = 0;
        tx2.fee = 1;
        tx2.hash = tx2.calculate_hash();
        tx2.sign(&keypair);
        assert_eq!(pool.add_transaction(tx2), Err(MempoolError::RbfFeeTooLow));

        // Fee=2 (10% ⇒ ceil(0.1)=1 ⇒ min 2) ACCEPTED.
        let mut tx3 = Transaction::new(
            from,
            crate::core::address::Address::zero(),
            100,
            b"v3".to_vec(),
        );
        tx3.nonce = 0;
        tx3.fee = 2;
        tx3.hash = tx3.calculate_hash();
        tx3.sign(&keypair);
        assert!(pool.add_transaction(tx3).is_ok());
        assert_eq!(pool.len(), 1);

        // Fee=100 (10% ⇒ bump=10 ⇒ min 110): 109 REFUSED, 110 ACCEPTED.
        let mut tx4 = Transaction::new(
            from,
            crate::core::address::Address::zero(),
            100,
            b"v4".to_vec(),
        );
        tx4.nonce = 1;
        tx4.fee = 100;
        tx4.hash = tx4.calculate_hash();
        tx4.sign(&keypair);
        pool.add_transaction(tx4).unwrap();

        let mut tx5 = Transaction::new(
            from,
            crate::core::address::Address::zero(),
            100,
            b"v5".to_vec(),
        );
        tx5.nonce = 1;
        tx5.fee = 109;
        tx5.hash = tx5.calculate_hash();
        tx5.sign(&keypair);
        assert_eq!(pool.add_transaction(tx5), Err(MempoolError::RbfFeeTooLow));

        let mut tx6 = Transaction::new(
            from,
            crate::core::address::Address::zero(),
            100,
            b"v6".to_vec(),
        );
        tx6.nonce = 1;
        tx6.fee = 110;
        tx6.hash = tx6.calculate_hash();
        tx6.sign(&keypair);
        assert!(pool.add_transaction(tx6).is_ok());
    }

    #[test]
    fn test_cleanup_expired() {
        let config = MempoolConfig {
            tx_ttl_secs: 1,
            ..Default::default()
        };
        let mut pool = Mempool::new(config);

        let tx = create_test_tx_from_seed(1, 0, 10);
        pool.add_transaction(tx).unwrap();
        assert_eq!(pool.len(), 1);

        std::thread::sleep(std::time::Duration::from_secs(2));

        let removed = pool.cleanup_expired();
        assert_eq!(removed, 1);
        assert_eq!(pool.dropped(), (0, 1));
        assert_eq!(pool.len(), 0);
        assert!(pool.is_empty());
    }

    /// Eviction must not let a sender exceed its own cap.
    ///
    /// `evict_lowest_fee` picks the globally lowest-fee transaction with no
    /// regard for whose it is, so it can drop one belonging to the very sender
    /// being admitted. The count used to be read *before* that ran, so the cap
    /// was compared against a number eviction had already invalidated.
    ///
    /// Measured with a canary before the fix, at `max_per_sender = 2`:
    ///
    ///     A holds 2, pool is full, A submits a third at a higher fee -> Ok(())
    ///
    /// The per-sender cap exists so one account cannot occupy the pool, and it
    /// stopped holding exactly when the pool was full and contention mattered.
    #[test]
    fn a_full_pool_does_not_let_a_sender_past_its_own_cap() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 4,
            max_per_sender: 2,
            min_fee: 0,
            ..MempoolConfig::default()
        });

        let kp_a = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        let kp_b = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        let a = crate::core::address::Address::from(kp_a.public_key_bytes());

        let mk = |kp: &crate::crypto::primitives::KeyPair, nonce: u64, fee: u64| {
            let from = crate::core::address::Address::from(kp.public_key_bytes());
            let mut tx = Transaction::new_with_chain_id(
                from,
                crate::core::address::Address::zero(),
                1,
                fee,
                nonce,
                vec![],
                crate::core::transaction::DEFAULT_CHAIN_ID,
                crate::core::transaction::TransactionType::Transfer,
            );
            tx.sign(kp);
            tx.hash = tx.calculate_hash();
            tx
        };

        // A fills its cap; B fills the rest, so the pool is full.
        for n in 0..2u64 {
            pool.add_transaction(mk(&kp_a, n, 1)).expect("A within cap");
        }
        for n in 0..2u64 {
            pool.add_transaction(mk(&kp_b, n, 1)).expect("B within cap");
        }
        assert_eq!(pool.transactions.len(), 4, "pool should be full");
        assert_eq!(
            pool.by_sender
                .get(&a)
                .map_or(0, std::collections::BTreeMap::len),
            2
        );

        // A is at its cap. A high fee may win eviction, but it must not buy a
        // third slot for a sender that already holds two.
        let err = pool
            .add_transaction(mk(&kp_a, 2, 99))
            .expect_err("a sender at its cap must be refused even with a high fee");
        assert!(
            matches!(err, MempoolError::SenderLimitReached),
            "unexpected error: {err:?}"
        );
        assert!(
            pool.by_sender
                .get(&a)
                .map_or(0, std::collections::BTreeMap::len)
                <= 2,
            "A holds more than max_per_sender after a rejected admission"
        );
    }

    /// A refused transaction must not delete somebody else's transaction.
    ///
    /// Eviction used to run before the per-sender cap and the RBF rule were
    /// checked, so a submission that was then rejected still left the victim
    /// gone. The attacker paid nothing, occupied no slot, and could repeat:
    /// a free deletion primitive against other users' pending transactions.
    ///
    /// The two rejection paths are tested separately because they leave the
    /// function at different points.
    #[test]
    fn a_rejected_transaction_evicts_nobody() {
        let mk = |kp: &crate::crypto::primitives::KeyPair, nonce: u64, fee: u64| {
            let from = crate::core::address::Address::from(kp.public_key_bytes());
            let mut tx = Transaction::new_with_chain_id(
                from,
                crate::core::address::Address::zero(),
                1,
                fee,
                nonce,
                vec![],
                crate::core::transaction::DEFAULT_CHAIN_ID,
                crate::core::transaction::TransactionType::Transfer,
            );
            tx.sign(kp);
            tx.hash = tx.calculate_hash();
            tx
        };

        // Path 1: refused by the per-sender cap.
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 4,
            max_per_sender: 2,
            min_fee: 0,
            ..MempoolConfig::default()
        });
        let kp_a = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        let kp_b = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        for n in 0..2u64 {
            pool.add_transaction(mk(&kp_a, n, 1)).expect("A within cap");
        }
        for n in 0..2u64 {
            pool.add_transaction(mk(&kp_b, n, 1)).expect("B within cap");
        }
        let before: std::collections::BTreeSet<String> =
            pool.transactions.keys().cloned().collect();
        let err = pool
            .add_transaction(mk(&kp_a, 2, 99))
            .expect_err("a sender at its cap must be refused");
        assert!(matches!(err, MempoolError::SenderLimitReached));
        let after: std::collections::BTreeSet<String> = pool.transactions.keys().cloned().collect();
        assert_eq!(
            before, after,
            "a cap-rejected submission removed a transaction from the pool"
        );

        // Path 2: refused by the RBF bump rule. Same sender and nonce as an
        // entry already held, so this one reaches the replacement branch.
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 3,
            max_per_sender: 5,
            min_fee: 0,
            rbf_bump_percent: 10,
            ..MempoolConfig::default()
        });
        let kp_c = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        let kp_d = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        pool.add_transaction(mk(&kp_c, 0, 100)).expect("C admitted");
        pool.add_transaction(mk(&kp_d, 0, 1)).expect("D admitted");
        pool.add_transaction(mk(&kp_d, 1, 1)).expect("D admitted");
        assert_eq!(pool.transactions.len(), 3, "pool should be full");
        let before: std::collections::BTreeSet<String> =
            pool.transactions.keys().cloned().collect();
        // Same nonce as C's entry, fee above D's cheap entries but below the
        // required bump over C's own 100.
        let err = pool
            .add_transaction(mk(&kp_c, 0, 50))
            .expect_err("an under-bumped replacement must be refused");
        assert!(matches!(err, MempoolError::RbfFeeTooLow));
        let after: std::collections::BTreeSet<String> = pool.transactions.keys().cloned().collect();
        assert_eq!(
            before, after,
            "an RBF-rejected submission removed a transaction from the pool"
        );
    }

    /// A replacement must still be admitted when the pool is full.
    ///
    /// Deferring eviction is only correct if the replacement path never needs
    /// it: the incoming transaction frees the slot it takes. A full pool that
    /// refused replacements would freeze every pending nonce in place.
    #[test]
    fn a_full_pool_still_accepts_a_replacement() {
        let mk = |kp: &crate::crypto::primitives::KeyPair, nonce: u64, fee: u64| {
            let from = crate::core::address::Address::from(kp.public_key_bytes());
            let mut tx = Transaction::new_with_chain_id(
                from,
                crate::core::address::Address::zero(),
                1,
                fee,
                nonce,
                vec![],
                crate::core::transaction::DEFAULT_CHAIN_ID,
                crate::core::transaction::TransactionType::Transfer,
            );
            tx.sign(kp);
            tx.hash = tx.calculate_hash();
            tx
        };
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 2,
            max_per_sender: 5,
            min_fee: 0,
            rbf_bump_percent: 10,
            ..MempoolConfig::default()
        });
        let kp_a = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        let kp_b = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        pool.add_transaction(mk(&kp_a, 0, 10)).expect("A admitted");
        pool.add_transaction(mk(&kp_b, 0, 10)).expect("B admitted");
        assert_eq!(pool.transactions.len(), 2, "pool should be full");

        pool.add_transaction(mk(&kp_a, 0, 100))
            .expect("a properly bumped replacement must be accepted in a full pool");
        assert_eq!(pool.transactions.len(), 2, "replacement changed the size");
        let b = crate::core::address::Address::from(kp_b.public_key_bytes());
        assert_eq!(
            pool.by_sender
                .get(&b)
                .map_or(0, std::collections::BTreeMap::len),
            1,
            "the replacement evicted an unrelated sender"
        );
    }

    /// The cap still admits a sender that has room, even when eviction runs.
    ///
    /// Otherwise the fix above would be a gate that rejects everything.
    #[test]
    fn eviction_still_admits_a_sender_with_room() {
        let mut pool = Mempool::new(MempoolConfig {
            max_size: 3,
            max_per_sender: 5,
            min_fee: 0,
            ..MempoolConfig::default()
        });

        let kp_a = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        let kp_b = crate::crypto::primitives::KeyPair::generate().expect("keypair");

        let mk = |kp: &crate::crypto::primitives::KeyPair, nonce: u64, fee: u64| {
            let from = crate::core::address::Address::from(kp.public_key_bytes());
            let mut tx = Transaction::new_with_chain_id(
                from,
                crate::core::address::Address::zero(),
                1,
                fee,
                nonce,
                vec![],
                crate::core::transaction::DEFAULT_CHAIN_ID,
                crate::core::transaction::TransactionType::Transfer,
            );
            tx.sign(kp);
            tx.hash = tx.calculate_hash();
            tx
        };

        for n in 0..3u64 {
            pool.add_transaction(mk(&kp_b, n, 1)).expect("B fills pool");
        }
        // A has room under its own cap and outbids the floor.
        pool.add_transaction(mk(&kp_a, 0, 50))
            .expect("a sender with room must still get in by outbidding");
        assert_eq!(pool.transactions.len(), 3, "pool stays at max_size");
    }

    /// Two nodes with the same mempool must evict the same transaction.
    ///
    /// `hashes.iter().next()` returned an arbitrary element of a `HashSet`, so
    /// the victim depended on hash iteration order. Nothing in consensus reads
    /// the mempool directly, so this was not a fork, but it made block
    /// contents depend on allocator state, and it made
    /// `a_full_pool_does_not_let_a_sender_past_its_own_cap` fail about one run
    /// in five, which is how it was found.
    #[test]
    fn eviction_picks_the_lowest_hash_among_equal_fees() {
        let kps: Vec<crate::crypto::primitives::KeyPair> = (0..3)
            .map(|_| crate::crypto::primitives::KeyPair::generate().expect("keypair"))
            .collect();
        let bidder = crate::crypto::primitives::KeyPair::generate().expect("keypair");

        let mk = |kp: &crate::crypto::primitives::KeyPair, nonce: u64, fee: u64| {
            let from = crate::core::address::Address::from(kp.public_key_bytes());
            let mut tx = Transaction::new_with_chain_id(
                from,
                crate::core::address::Address::zero(),
                1,
                fee,
                nonce,
                vec![],
                crate::core::transaction::DEFAULT_CHAIN_ID,
                crate::core::transaction::TransactionType::Transfer,
            );
            tx.sign(kp);
            tx.hash = tx.calculate_hash();
            tx
        };

        let mut pool = Mempool::new(MempoolConfig {
            max_size: 3,
            max_per_sender: 5,
            min_fee: 0,
            ..MempoolConfig::default()
        });

        // Three transactions at the same fee. The tie-break must be the
        // smallest hash, not whatever the set yields first.
        let mut seeded: Vec<String> = Vec::new();
        for kp in &kps {
            let tx = mk(kp, 0, 1);
            seeded.push(tx.hash.clone());
            pool.add_transaction(tx).expect("seed");
        }
        let expected_victim = seeded.iter().min().expect("three seeds").clone();

        pool.add_transaction(mk(&bidder, 0, 99)).expect("outbid");

        assert!(
            !pool.transactions.contains_key(&expected_victim),
            "the smallest hash among equal fees should have been evicted"
        );
        for hash in seeded.iter().filter(|h| **h != expected_victim) {
            assert!(
                pool.transactions.contains_key(hash),
                "only one equal-fee entry should be evicted"
            );
        }
    }

    #[test]
    fn a_cached_transaction_never_comes_back_with_other_custody_proofs() {
        let mut pool = Mempool::new(MempoolConfig {
            min_fee: 0,
            ..MempoolConfig::default()
        });
        let tx = create_test_tx_from_seed(0x78, 0, 1);
        let mut forged = tx.clone();
        forged.custody_proofs = vec![crate::bud::custody::CustodyProof {
            segment: 0,
            esi: 0,
            position: 0,
            sub_block: 0,
            bytes: [0; crate::bud::custody::SUB_BLOCK],
            symbol_path: Vec::new(),
            root_path: Vec::new(),
            segment_root: [0; 32],
            segment_path: Vec::new(),
        }];
        assert_eq!(forged.calculate_hash(), tx.hash, "the hash does not see it");
        let hash = tx.hash.clone();
        pool.add_transaction(tx).expect("admitted");
        pool.remove_transaction(&hash).expect("removed");
        assert_eq!(pool.authority_cache.len(), 1);
        let refusal = pool.add_transaction(forged).expect_err("unbound proofs");
        assert!(matches!(refusal, MempoolError::InvalidTransaction(_)));
    }

    #[test]
    fn authorization_cache_rejects_mutated_tx_hash_after_valid_cache_entry() {
        let mut pool = Mempool::new(MempoolConfig {
            min_fee: 0,
            ..MempoolConfig::default()
        });
        let tx = create_test_tx_from_seed(0x77, 0, 1);
        let canonical_hash = tx.hash.clone();
        let mut tampered = tx.clone();
        tampered.hash = "ff".repeat(32);

        pool.add_transaction(tx).expect("valid tx admitted");
        assert_eq!(
            pool.authority_cache.len(),
            1,
            "authorization must be cached"
        );
        // Keep the accepted authorization while removing the pending nonce,
        // so a replacement-policy rejection cannot mask a cache bypass.
        pool.remove_transaction(&canonical_hash)
            .expect("remove pending transaction");
        assert_eq!(
            pool.authority_cache.len(),
            1,
            "removal must retain the cache fixture"
        );
        let err = pool
            .add_transaction(tampered)
            .expect_err("non-canonical tx.hash must not hit authorization cache");
        assert!(
            matches!(err, MempoolError::InvalidTransaction(_)),
            "got: {err:?}"
        );
    }

    #[test]
    fn pool_bytes_full_refusal_does_not_evict_count_victim() {
        let kp_a = crate::crypto::primitives::KeyPair::generate().expect("keypair");
        let kp_b = crate::crypto::primitives::KeyPair::generate().expect("keypair");

        let small = {
            let from = crate::core::address::Address::from(kp_a.public_key_bytes());
            let mut tx = Transaction::new_with_chain_id(
                from,
                crate::core::address::Address::zero(),
                1,
                5,
                0,
                vec![],
                crate::core::transaction::DEFAULT_CHAIN_ID,
                crate::core::transaction::TransactionType::Transfer,
            );
            tx.sign(&kp_a);
            tx.hash = tx.calculate_hash();
            tx
        };
        let small_bytes = charged_bytes(&small);
        let small_hash = small.hash.clone();

        let mut pool = Mempool::new(MempoolConfig {
            max_size: 1,
            max_pool_bytes: small_bytes + 32,
            min_fee: 0,
            ..MempoolConfig::default()
        });
        pool.add_transaction(small).expect("small tx fits");
        assert_eq!(pool.len(), 1);

        let oversized = {
            let from = crate::core::address::Address::from(kp_b.public_key_bytes());
            let mut tx = Transaction::new_with_chain_id(
                from,
                crate::core::address::Address::zero(),
                1,
                500,
                0,
                vec![0xAA; 2048],
                crate::core::transaction::DEFAULT_CHAIN_ID,
                crate::core::transaction::TransactionType::Transfer,
            );
            tx.sign(&kp_b);
            tx.hash = tx.calculate_hash();
            tx
        };

        assert_eq!(
            pool.add_transaction(oversized),
            Err(MempoolError::PoolBytesFull)
        );
        assert_eq!(pool.len(), 1, "refused submission must leave victim intact");
        assert!(
            pool.transactions.contains_key(&small_hash),
            "victim transaction must still be present after PoolBytesFull refusal"
        );
        assert_eq!(pool.resident_bytes, small_bytes);
    }

    #[test]
    fn zero_fee_home_stipend_with_forged_classical_signature_is_refused_in_mempool() {
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;
        use crate::object_layer::registry::MAX_HOME_STIPEND_ATTOS;
        use crate::object_layer::tx::{HomeKeyScheme, HomeKeyStipendAuth, ObjectLayerTx};
        use crate::settlement::domains::SettlementTx;

        let mut pool = Mempool::new(MempoolConfig {
            min_fee: 100,
            ..Default::default()
        });
        let kp = KeyPair::from_seed(&[0x55; 32]).expect("keypair");
        let sender = Address::from(kp.public_key_bytes());
        let forged_stipend = TransactionType::Settlement(SettlementTx::ObjectLayer(Box::new(
            ObjectLayerTx::HomeStipendCall {
                domain: 77,
                auth: HomeKeyStipendAuth {
                    scheme: HomeKeyScheme::EthereumSecp256k1,
                    home_address: vec![0x11; 20],
                    signer_pubkey: Vec::new(),
                    signature: vec![0xFF; 65],
                    nonce: 0,
                    requested_stipend_attos: MAX_HOME_STIPEND_ATTOS,
                },
                action: Box::new(ObjectLayerTx::Call { calls: Vec::new() }),
            },
        )));
        let mut tx = Transaction::new(sender, Address::zero(), 0, Vec::new());
        tx.fee = 0;
        tx.tx_type = forged_stipend;
        tx.hash = tx.calculate_hash();
        tx.sign(&kp);
        let err = pool
            .add_transaction(tx)
            .expect_err("forged classical stipend signature must not bypass min_fee");
        assert!(matches!(err, MempoolError::FeeTooLow), "got: {err:?}");
    }

    #[test]
    fn duty_lane_per_validator_byte_share_protects_other_validators() {
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;

        let mut pool = Mempool::new(MempoolConfig {
            max_pool_bytes: 1_000_000,
            duty_block_bytes: 2_000, // lane cap = 8_000, per-validator share = 2_000
            min_fee: 1,
            max_per_sender: 100,
            ..Default::default()
        });
        let spammer = KeyPair::generate().unwrap();
        let honest = KeyPair::generate().unwrap();
        pool.sync_duty_validators([
            Address::from(spammer.public_key_bytes()),
            Address::from(honest.public_key_bytes()),
        ]);
        let make_ack = |kp: &KeyPair, nonce: u64, object: [u8; 32]| {
            let mut tx = Transaction::new(
                Address::from(kp.public_key_bytes()),
                Address::zero(),
                0,
                Vec::new(),
            );
            tx.nonce = nonce;
            tx.fee = 0;
            tx.tx_type =
                TransactionType::Bud(Box::new(crate::bud::tx::BudTx::CustodyAck { object }));
            tx.hash = tx.calculate_hash();
            tx.sign(kp);
            tx
        };

        // Spammer hits its per-validator duty byte share before filling the global lane cap.
        let mut admitted = 0usize;
        let mut hit_cap = false;
        let window_ms: u128 = 10 * 60 * 1000;
        for window in 0u64..16 {
            let now = u128::from(window) * window_ms + 1;
            let tx = make_ack(&spammer, window, [window as u8; 32]);
            match pool.admit_at(tx, now) {
                Ok(()) => admitted += 1,
                Err(MempoolError::DutyLaneRefused(DutyRefusal::LaneBytesFull { .. })) => {
                    hit_cap = true;
                    break;
                }
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert!(admitted >= 1, "spammer must admit at least one duty tx");
        assert!(
            hit_cap,
            "spammer must hit per-validator duty byte share before filling global ceiling"
        );
        // Honest validator still fits cleanly in the remaining shared duty budget.
        let honest_tx = make_ack(&honest, 0, [0xEE; 32]);
        pool.admit_at(honest_tx, 20 * window_ms)
            .expect("other validator must still be admitted into the duty lane");
    }

    #[test]
    fn fee_ordered_count_and_byte_eviction_never_drop_validator_duty_batches() {
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;

        let val_a = KeyPair::from_seed(&[0xA1; 32]).unwrap();
        let val_b = KeyPair::from_seed(&[0xA2; 32]).unwrap();
        let make_ack = |kp: &KeyPair, nonce: u64, object: [u8; 32]| {
            let mut tx = Transaction::new(
                Address::from(kp.public_key_bytes()),
                Address::zero(),
                0,
                Vec::new(),
            );
            tx.nonce = nonce;
            tx.fee = 0;
            tx.tx_type =
                TransactionType::Bud(Box::new(crate::bud::tx::BudTx::CustodyAck { object }));
            tx.hash = tx.calculate_hash();
            tx.sign(kp);
            tx
        };

        // 1. Count saturation: paying tx must not evict a duty batch; instead
        //    it evicts a cheaper paying tx, or fails if only duty batches exist.
        let mut count_pool = Mempool::new(MempoolConfig {
            max_size: 2,
            max_pool_bytes: 1_000_000,
            duty_block_bytes: 50_000,
            min_fee: 10,
            ..Default::default()
        });
        count_pool.sync_duty_validators([
            Address::from(val_a.public_key_bytes()),
            Address::from(val_b.public_key_bytes()),
        ]);
        let duty_a = make_ack(&val_a, 0, [0x11; 32]);
        let duty_a_hash = duty_a.hash.clone();
        count_pool.admit_at(duty_a, 1).unwrap();

        let paying_low = create_test_tx_from_seed(1, 0, 20);
        let paying_low_hash = paying_low.hash.clone();
        count_pool.admit_at(paying_low, 2).unwrap();

        // A high-fee tx at max_size evicts `paying_low`, never `duty_a`.
        let paying_high = create_test_tx_from_seed(2, 0, 500);
        let paying_high_hash = paying_high.hash.clone();
        count_pool.admit_at(paying_high, 3).unwrap();
        assert!(count_pool.transactions.contains_key(&duty_a_hash));
        assert!(!count_pool.transactions.contains_key(&paying_low_hash));
        assert!(count_pool.transactions.contains_key(&paying_high_hash));

        // A free duty batch arriving at max_size reclaims the paying slot while
        // keeping `duty_a` intact.
        let duty_b = make_ack(&val_b, 0, [0x22; 32]);
        let duty_b_hash = duty_b.hash.clone();
        count_pool.admit_at(duty_b, 4).unwrap();
        assert!(count_pool.transactions.contains_key(&duty_a_hash));
        assert!(count_pool.transactions.contains_key(&duty_b_hash));
        assert!(!count_pool.transactions.contains_key(&paying_high_hash));

        // When every slot is held by duty batches, a paying tx cannot evict them.
        let paying_blocked = create_test_tx_from_seed(3, 0, 9_999);
        assert!(matches!(
            count_pool.admit_at(paying_blocked, 5),
            Err(MempoolError::PoolFull)
        ));
        assert!(count_pool.transactions.contains_key(&duty_a_hash));
        assert!(count_pool.transactions.contains_key(&duty_b_hash));

        // 2. Byte saturation: a large paying tx must not byte-evict a duty batch,
        //    and a free duty batch can reclaim bytes from paying entries.
        let probe_duty = make_ack(&val_a, 0, [0x33; 32]);
        let mut probe_paying = create_test_tx_from_seed(10, 0, 20);
        probe_paying.data = vec![0xBB; 128];
        probe_paying.hash = probe_paying.calculate_hash();
        let kp_paying = KeyPair::from_seed(&[10; 32]).unwrap();
        probe_paying.sign(&kp_paying);
        let duty_sz = charged_bytes(&probe_duty);
        let paying_sz = charged_bytes(&probe_paying);
        assert!(paying_sz >= duty_sz);
        let probe_paying_hash = probe_paying.hash.clone();
        let mut byte_pool = Mempool::new(MempoolConfig {
            max_size: 10,
            max_pool_bytes: duty_sz + paying_sz + 16,
            duty_block_bytes: 50_000,
            min_fee: 10,
            ..Default::default()
        });
        byte_pool.sync_duty_validators([
            Address::from(val_a.public_key_bytes()),
            Address::from(val_b.public_key_bytes()),
        ]);
        let duty_bytes_hash = probe_duty.hash.clone();
        byte_pool.admit_at(probe_duty, 10).unwrap();
        byte_pool.admit_at(probe_paying, 11).unwrap();

        // A larger high-fee tx that would only fit by evicting both the paying
        // entry and the duty batch must be refused rather than drop the duty batch.
        let mut oversized_paying = create_test_tx_from_seed(11, 0, 5_000);
        oversized_paying.data = vec![0xAA; paying_sz + 64];
        oversized_paying.hash = oversized_paying.calculate_hash();
        let kp_oversized = KeyPair::from_seed(&[11; 32]).unwrap();
        oversized_paying.sign(&kp_oversized);
        assert!(matches!(
            byte_pool.admit_at(oversized_paying, 12),
            Err(MempoolError::PoolBytesFull)
        ));
        assert!(byte_pool.transactions.contains_key(&duty_bytes_hash));

        // A second validator's free duty batch reclaims bytes from the paying tx
        // when the pool is byte-full.
        let duty_second = make_ack(&val_b, 0, [0x44; 32]);
        let duty_second_hash = duty_second.hash.clone();
        byte_pool.admit_at(duty_second, 13).unwrap();
        assert!(byte_pool.transactions.contains_key(&duty_bytes_hash));
        assert!(byte_pool.transactions.contains_key(&duty_second_hash));
        assert!(!byte_pool.transactions.contains_key(&probe_paying_hash));
    }

    /// A paying admission at the count ceiling used to evict the fee-0 bucket
    /// first, which is exactly where a validator's custody work sits. Spam
    /// could therefore push every duty batch out of the pool.
    #[test]
    fn a_paying_transaction_cannot_evict_a_validators_duty_batch() {
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;

        let mut pool = Mempool::new(MempoolConfig {
            max_size: 2,
            min_fee: 1,
            max_per_sender: 100,
            ..Default::default()
        });
        let validator = KeyPair::generate().unwrap();
        let validator_addr = Address::from(validator.public_key_bytes());
        pool.sync_duty_validators([validator_addr]);

        let mut duty = Transaction::new(validator_addr, Address::zero(), 0, Vec::new());
        duty.fee = 0;
        duty.tx_type = TransactionType::Bud(Box::new(crate::bud::tx::BudTx::CustodyAck {
            object: [7u8; 32],
        }));
        duty.hash = duty.calculate_hash();
        duty.sign(&validator);
        pool.admit_at(duty.clone(), 1)
            .expect("the duty batch takes a slot");

        let paying = create_test_tx_from_seed(1, 0, 10);
        pool.admit_at(paying.clone(), 2)
            .expect("a second slot exists");
        assert_eq!(pool.transactions.len(), 2);

        // The pool is full. A paying transaction can only displace the paying
        // entry, never the validator's duty batch.
        let richer = create_test_tx_from_seed(2, 0, 1_000);
        pool.admit_at(richer.clone(), 3)
            .expect("the richer transaction is admitted");
        assert!(
            pool.transactions.contains_key(&duty.hash),
            "a paying admission must not evict custody work"
        );
        assert!(!pool.transactions.contains_key(&paying.hash));
        assert!(pool.transactions.contains_key(&richer.hash));
    }

    /// The other side of the same rule: at the count ceiling a duty batch takes
    /// its slot from a paying entry, because the fee-ordered rule would
    /// otherwise refuse it forever and custody duties would starve.
    #[test]
    fn a_duty_batch_takes_its_slot_from_a_paying_entry_at_the_count_ceiling() {
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;

        let mut pool = Mempool::new(MempoolConfig {
            max_size: 1,
            min_fee: 1,
            max_per_sender: 100,
            ..Default::default()
        });
        let validator = KeyPair::generate().unwrap();
        let validator_addr = Address::from(validator.public_key_bytes());
        pool.sync_duty_validators([validator_addr]);

        let paying = create_test_tx_from_seed(3, 0, 50);
        pool.admit_at(paying.clone(), 1).expect("fills the pool");
        assert_eq!(pool.transactions.len(), 1);

        let mut duty = Transaction::new(validator_addr, Address::zero(), 0, Vec::new());
        duty.fee = 0;
        duty.tx_type = TransactionType::Bud(Box::new(crate::bud::tx::BudTx::CustodyAck {
            object: [9u8; 32],
        }));
        duty.hash = duty.calculate_hash();
        duty.sign(&validator);
        pool.admit_at(duty.clone(), 2)
            .expect("the duty batch takes the paying entry's slot");
        assert!(pool.transactions.contains_key(&duty.hash));
        assert!(!pool.transactions.contains_key(&paying.hash));
    }

    #[test]
    fn duty_hoarder_at_count_ceiling_yields_excess_slot_without_evicting_single_live_batches() {
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;

        let make_duty = |kp: &KeyPair, nonce: u64, object_tag: u8| {
            let addr = Address::from(kp.public_key_bytes());
            let mut tx = Transaction::new(addr, Address::zero(), 0, Vec::new());
            tx.nonce = nonce;
            tx.fee = 0;
            tx.tx_type = TransactionType::Bud(Box::new(crate::bud::tx::BudTx::CustodyAck {
                object: [object_tag; 32],
            }));
            tx.hash = tx.calculate_hash();
            tx.sign(kp);
            tx
        };

        let mut pool = Mempool::new(MempoolConfig {
            max_size: 2,
            min_fee: 1,
            max_per_sender: 100,
            ..Default::default()
        });
        let hoarder = KeyPair::generate().unwrap();
        let newcomer = KeyPair::generate().unwrap();
        let third = KeyPair::generate().unwrap();
        pool.sync_duty_validators([
            Address::from(hoarder.public_key_bytes()),
            Address::from(newcomer.public_key_bytes()),
            Address::from(third.public_key_bytes()),
        ]);

        // Hoarder fills both pool count slots across two 10-minute duty windows
        // while staying far below `duty_lane_cap` in bytes.
        let next_window_ms: u128 = 10 * 60 * 1_000;
        let h0 = make_duty(&hoarder, 0, 1);
        let h1 = make_duty(&hoarder, 1, 2);
        pool.admit_at(h0.clone(), 1).expect("hoarder first batch");
        pool.admit_at(h1.clone(), 1 + next_window_ms)
            .expect("hoarder second batch fills count ceiling");
        assert_eq!(pool.transactions.len(), 2);

        // Newcomer holding zero duty batches must reclaim hoarder's excess trailing
        // batch (nonce 1) rather than being locked out with PoolFull.
        let n0 = make_duty(&newcomer, 0, 3);
        pool.admit_at(n0.clone(), 2 + next_window_ms)
            .expect("multi-batch duty hoarder must yield excess count slot to newcomer");
        assert!(pool.transactions.contains_key(&h0.hash));
        assert!(!pool.transactions.contains_key(&h1.hash));
        assert!(pool.transactions.contains_key(&n0.hash));

        // Now each resident validator holds a single live duty batch; neither may
        // be evicted by a third validator or by a high-fee paying transaction.
        let t0 = make_duty(&third, 0, 4);
        assert!(matches!(
            pool.admit_at(t0, 3 + next_window_ms),
            Err(MempoolError::PoolFull)
        ));
        let rich = create_test_tx_from_seed(9, 0, 1_000_000);
        assert!(matches!(
            pool.admit_at(rich, 4 + next_window_ms),
            Err(MempoolError::PoolFull)
        ));
        assert!(pool.transactions.contains_key(&h0.hash));
        assert!(pool.transactions.contains_key(&n0.hash));
    }
}
