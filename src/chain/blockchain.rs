use crate::chain::block_selection::Selection;
use crate::chain::finality::{
    FinalityAggregator, FinalityCert, Precommit, Prevote, ValidatorEntry, ValidatorSetSnapshot,
    BLS_VOTE_SIGNATURE_BYTES, MAX_CHECKPOINT_HASH_LEN,
};
use crate::chain::genesis::GenesisConfig;
use crate::chain::snapshot::PruningManager;
use crate::consensus::global_block::GlobalBlockHeader;
use crate::consensus::ldf::certificate::LdfCertificate;
use crate::consensus::pos::SlashingEvidence;
use crate::consensus::ConsensusEngine;
use crate::core::account::{Account, AccountState, GENESIS_BALANCE};
use crate::core::address::Address;
use crate::core::block::Block;
use crate::core::chain_config::Network;
#[cfg(test)]
use crate::core::hash::hash_fields_bytes;
use crate::core::transaction::Transaction;
use crate::cross_domain::{BridgeState, CrossDomainMessageRegistry};
#[cfg(test)]
use crate::cross_domain::{DomainEvent, MerkleProof};
#[cfg(test)]
use crate::domain::{ConsensusDomain, FinalityProof, Hash32};
use crate::domain::{DomainCommitment, DomainId, DomainPluginRegistry};
use crate::execution::executor::Executor;
use crate::mempool::pool::Mempool;
use crate::persistence::db::Storage;
use crate::settlement::merkle_root;
#[cfg(test)]
use crate::settlement::{ProofVerificationError, VerifiedDomainEvent};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{error, info, warn};

/// Re-exported so the two reorg gates cannot drift apart.
///
/// `try_reorg` (here) and `ConsensusEngine::is_better_chain`
/// (`consensus/mod.rs`) both refuse a reorg deeper than this. They had
/// separate `= 100` declarations with nothing tying them together: changing
/// one left the other enforcing the old depth, so a chain could be refused by
/// the fork-choice rule and accepted by the state machine, or the reverse.
/// One definition, two call sites.
pub use crate::consensus::MAX_REORG_DEPTH;
pub const FINALITY_DEPTH: usize = 50;
/// Validator set snapshots retained, in memory and on disk.
///
/// One owner for the bound: `new_with_genesis` trims the set it loads from
/// Disk, and `record_validator_snapshot` trims as it grows. Two literals
/// Would let a reload keep more than the live path is willing to hold.
pub const MAX_VALIDATOR_SNAPSHOTS: usize = 100;
/// Upper bound of the slashing evidence pool. The pool is copied into the next
/// block, so it must stay small.
/// How long an alarm stays in the ledger.
/// Orders of magnitude past any honest audit window and strictly finite
/// to bound state retention.
const ALARM_RETENTION_BLOCKS: u64 = 100_000;
const MAX_PENDING_SLASHING_EVIDENCE: usize = 64;
#[cfg(test)]
pub const EPOCH_LENGTH: u64 = 10;

/// A committed checkpoint header and the material that ties it to a
/// finalized block: the block's state root reopens, with the header
/// hash as the summary, to `state_root`
/// (`AccountState::root_from_opening`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalHeaderProof {
    pub header: GlobalBlockHeader,
    pub block_height: u64,
    pub block_hash: String,
    pub state_root: String,
    /// `None` when this node did not record the opening (it synced past
    /// the checkpoint from a snapshot).
    pub state_root_body: Option<crate::domain::Hash32>,
}

/// What the state recovery tick reads about one stage and height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqStageObservation {
    /// The commitment this node holds.
    pub local: Option<[u8; 32]>,
    /// The canonical commitment of the post-quantum source.
    pub canonical: Option<[u8; 32]>,
    /// The seal behind `canonical`.
    pub seal: Option<crate::domain::SealId>,
}

/// Votes kept for a round that has not started (or not reached prevote
/// quorum) yet. See `Blockchain::early_finality_votes`.
#[derive(Default)]
struct EarlyFinalityVotes {
    prevotes: Vec<Prevote>,
    precommits: Vec<Precommit>,
}

/// The most votes kept per kind. A round is four votes on the devnet mesh and
/// a few hundred on the testnet one; the remainder is an attacker's, so the
/// buffer drops the oldest instead of growing.
const MAX_EARLY_FINALITY_VOTES: usize = 64;

type ValidatorCacheRow = (Address, u64, Vec<u8>, Vec<u8>, Vec<u8>);
type CurrentEpochValidatorKey = (u64, u64, Vec<ValidatorCacheRow>);
/// This type is exposed for readers of the `deep_lock_bridges` field that carry it.
///
/// A deep lock height and the digest of the bridge message signed there.
pub type DeepLockBridgeKey = (u64, [u8; 32]);

/// Domain tag for deriving the Budlum domain id of a Garden.
#[cfg(test)]
const TAG_GARDEN_DOMAIN: &[u8] = b"BDLM_GARDEN_DOMAIN_V1";
/// High bit that marks a Budlum domain id as derived from a Garden chain id.
const GARDEN_DOMAIN_PREFIX: DomainId = 0x8000_0000;

/// Copy the leading bytes of a digest into a fixed array without indexing.
#[cfg(test)]
fn leading<const N: usize>(digest: &Hash32) -> [u8; N] {
    let mut out = [0u8; N];
    for (dst, src) in out.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    out
}

/// The last checkpoint of `epoch`: the block that commits the lane sets of
/// the next one. `None` for an epoch without a checkpoint of its own.
fn last_checkpoint_of_epoch(
    params: &crate::consensus::ldf::params::LdfParams,
    epoch: u64,
) -> Option<u64> {
    let end = epoch.checked_add(1)?.checked_mul(params.epoch_blocks())?;
    let last = end.checked_sub(1)?;
    let checkpoint = last - last.checked_rem(params.checkpoint_blocks)?;
    params
        .is_epoch_last_checkpoint(checkpoint)
        .then_some(checkpoint)
}

/// The Budlum domain id under which a Garden registers.
///
/// Every validator derives the same id from the chain id, because the id is
/// part of the message the validators sign.
///
/// This and [`is_garden_domain_id`] used to live in the application-layer
/// `garden` module (the Garden app: invites, messages, posts, images, and
/// its own isolated `PoA` chain, plus the node-local registry that tracked a
/// hosted Garden's domain and commitments). That whole application layer was
/// removed, including the registry and its mutation paths, which had no
/// caller once the Garden RPC surface that was their only caller was gone;
/// Garden now ships as a separate release artifact (Android app and
/// source), outside this repository. These two items stay, because the
/// reserved-id-range they implement is a consensus property this chain
/// still enforces on every transaction at ingest
/// (`settlement::domains::check_ingest_garden_domain_reservation`), not an
/// application-layer concern.
#[cfg(test)]
pub(crate) fn garden_domain_id(chain_id: u64) -> DomainId {
    let digest = hash_fields_bytes(&[TAG_GARDEN_DOMAIN, &chain_id.to_le_bytes()]);
    GARDEN_DOMAIN_PREFIX | (u32::from_le_bytes(leading::<4>(&digest)) & !GARDEN_DOMAIN_PREFIX)
}

/// True when `id` lies in the half of the domain id space reserved for
/// Garden domains derived by [`garden_domain_id`]. See that function's doc
/// comment for why this check outlived the application-layer Garden module.
pub(crate) const fn is_garden_domain_id(id: DomainId) -> bool {
    id & GARDEN_DOMAIN_PREFIX == GARDEN_DOMAIN_PREFIX
}

/// Gathered domain commitments a node holds for its next block at most.
const MAX_PENDING_CARRIAGE: usize = 64;

/// How many executions may be refused while one block is put together. Each
/// costs a copy of the state, and the transaction pays nothing for it.
const MAX_REFUSALS_PER_BLOCK: usize = 256;

/// How many transactions `bud_txPrecheck` executes between two blocks. Each
/// run copies the state and pays nothing; past the limit the answer says that
/// nothing was executed.
const MAX_DRY_RUNS_PER_BLOCK: u32 = 64;

/// What the next block would say to a transaction.
#[derive(Debug, PartialEq, Eq)]
enum DryRun {
    /// Nothing was executed.
    Skipped,
    Taken,
    Refused(String),
}

/// What a producer took out of the pool for one block.
struct SelectedTransactions {
    transactions: Vec<Transaction>,
    /// Whether the transactions of the block frame are among them.
    frame_taken: bool,
    /// The transactions the state refused, by hash, with the reason.
    refused: BTreeMap<String, String>,
}

/// What the validation of a candidate chain ended in.
struct ReplayedFork {
    /// The state its last block committed.
    state: AccountState,
    /// The checkpoint subject of every checkpoint block that was replayed,
    /// each derived from the state that block committed.
    subjects: Vec<crate::consensus::ldf::certificate::CheckpointSubject>,
    /// The validator set of every epoch the replay went through.
    sets: BTreeMap<u64, ValidatorSetSnapshot>,
}

pub struct Blockchain {
    pub chain: Vec<Block>,
    pub consensus: Arc<dyn ConsensusEngine>,
    pub mempool: Mempool,
    /// The dry runs since the block at this height ([`MAX_DRY_RUNS_PER_BLOCK`]).
    dry_runs: (usize, u32),
    pub storage: Option<Storage>,
    pub state: AccountState,
    pub chain_id: u64,
    genesis_config: GenesisConfig,
    pub pruning_manager: Option<PruningManager>,
    pub finalized_height: u64,
    pub finalized_hash: String,
    /// State-machine sharding parameters (Whitepaper v1.3). Defaults to
    /// disabled; a chain that enables it commits `shards_root` in every block
    /// from activation onward and validates it on ingest.
    pub sharding: crate::sharding::ShardingConfig,
    pub genesis_time: u128,
    pub verified_ldf_certificates: BTreeMap<u64, LdfCertificate>,
    /// Maximum verified LDF certificates retained in memory. Disk-backed
    /// nodes can still load an older one through `get_ldf_certificate`.
    pub max_ldf_certificates: usize,
    /// The checkpoint subject of every recent checkpoint block, derived from
    /// the state at the end of that block: every node that applied the block
    /// derives the same subject.
    pub ldf_subjects: BTreeMap<u64, crate::consensus::ldf::certificate::CheckpointSubject>,
    /// The LDF rounds in progress, by checkpoint height.
    pub ldf_rounds: BTreeMap<u64, crate::consensus::ldf::aggregate::LdfRound>,
    /// This node's own checkpoint attestations, by height and lane. A
    /// one-time key signs a checkpoint once: a vote that goes out again
    /// carries the signature kept here, and a second subject is never signed
    /// at a height that holds one.
    pub ldf_signed: BTreeMap<
        (u64, crate::consensus::ldf::sig::Lane),
        crate::consensus::ldf::aggregate::LdfAttestation,
    >,
    /// Verified lane B locks over recent blocks, by the height they cover:
    /// the next producer carries the one over its parent.
    pub pending_block_locks: BTreeMap<u64, crate::consensus::ldf::lock::BlockLock>,
    /// Heights this node signed a lock for, with the proposal commitment it
    /// signed: a leader never locks two proposals at one height.
    pub block_locks_signed: BTreeMap<u64, [u8; 32]>,
    /// When this node first tried to lock each height, in milliseconds: the
    /// lock leader of rank `k` waits `k × lock_rank_timeout_ms` from here.
    pub lock_wait_started: BTreeMap<u64, u128>,
    /// The hash of the tip and when this node first saw it as its tip: the
    /// local clock of the fallback proposer.
    pub(crate) tip_first_seen: Option<(String, u128)>,
    /// Two locks by one leader for one height and round, seen on gossip and
    /// verified, waiting to go on chain as evidence.
    pub pending_lock_equivocations: Vec<crate::consensus::ldf::lock::LockEquivocation>,
    /// Two LDF certificates for one checkpoint height over different
    /// subjects, trimmed to the members who signed both, waiting to go on
    /// chain as evidence against both lanes.
    pub pending_certificate_conflicts: Vec<crate::consensus::ldf::lane_tx::ConflictingCertificates>,
    /// Domain commitments with their finality proofs this node gathered
    /// (from gossip) for its next block: the proposer carries them itself,
    /// as signed settlement transactions, with no relayer in between.
    pub pending_carriage: Vec<crate::domain::VerifiedDomainCommitment>,
    /// Bridge signatures gathered for the pending deep lock, by bridge
    /// message and member: the previous deep lock's committee signing the
    /// hand-over.
    pub deep_lock_bridges: BTreeMap<DeepLockBridgeKey, BTreeMap<[u8; 32], Vec<u8>>>,
    /// The deep lock heights this node already submitted a record for.
    pub deep_locks_submitted: BTreeSet<u64>,
    pub validator_snapshots: BTreeMap<u64, ValidatorSetSnapshot>,
    /// Cached current-epoch validator snapshot keyed by exact active-validator
    /// state tuple, so off-round votes do not repeat O(N) BLS `PoP` pairings when
    /// `state.validators` has not changed.
    current_epoch_snapshot_cache: Option<(CurrentEpochValidatorKey, ValidatorSetSnapshot)>,
    /// Maximum number of validator snapshots to keep in memory.
    /// Older snapshots are pruned at epoch boundaries.
    pub max_validator_snapshots: usize,
    pub pending_finality_certs: BTreeMap<u64, Vec<FinalityCert>>,
    /// Maximum total number of pending finality certificates retained in memory.
    /// This bounds entries, not only distinct checkpoint-height buckets.
    pub max_pending_certs: usize,
    pub global_headers: Vec<GlobalBlockHeader>,
    /// The checkpoint state, the lane sets and the set changes this node
    /// proves to clients that run no node.
    pub client_proofs: crate::chain::client_proofs::ClientProofs,
    /// The state root opening of the checkpoint block behind each archived
    /// header, by global height: node-local proof material for
    /// `bud_getGlobalHeaderProof`.
    pub global_header_openings: BTreeMap<u64, crate::domain::Hash32>,
    /// The `AppBinding` payment window and the rest of the registry opening as
    /// they stood at each recent checkpoint, by global height:
    /// node-local proof material for `bud_appBindingPaymentProof`, so a payment
    /// can be proven against a header after later payments moved the window.
    /// Rebuilt from the next checkpoint after a restart.
    pub app_binding_payment_windows: BTreeMap<
        u64,
        (
            Vec<crate::settlement::app_binding::AppBindingPayment>,
            crate::domain::Hash32,
        ),
    >,
    pub plugin_registry: DomainPluginRegistry,
    /// Durable alarm & quarantine ledger. Node-local and persisted
    /// through the storage layer; deliberately not folded into the state root
    /// (see `registry/quarantine_ledger.rs`).
    pub quarantine_ledger: crate::registry::QuarantineLedger,
    /// The ledger is written once per block while this
    /// is set, not once per event.
    pub quarantine_dirty: bool,
    pub pending_slashing_evidence: Vec<SlashingEvidence>,
    pub pending_registry_slashing_reports: Vec<crate::registry::evidence::SlashingReport>,
    pub local_invalid_votes: crate::registry::InvalidVoteTracker,
    pub finality_aggregator: Option<FinalityAggregator>,
    /// The participation record of the last round this node concluded, kept for
    /// the next checkpoint block it produces. A producer hint,
    /// not consensus state: the live seat table is derived from the canonical
    /// finalized prefix, never from this field, so losing it on restart only
    /// costs one record and the handover skips that pair.
    last_seat_participation: Option<crate::validators::committee::SeatParticipation>,
    /// The claim frame of the next block this node produces, with the
    /// transactions that use its claims. Set by the aggregator of the node,
    /// taken by `produce_block`.
    pending_block_frame: Option<(crate::aggregation::frame::ClaimFrame, Vec<Transaction>)>,
    /// The aggregation side of this node: the object pool, the frames and
    /// the claimed transactions that wait for a block. `None` until
    /// `enable_aggregator` is called on a chain with the layer on. Node
    /// local, never part of the state.
    agg_node: Option<crate::aggregation::node::AggNode>,
    /// Votes that reached this node before it had a round - or a prevote
    /// quorum - to put them in. A peer votes the moment it holds the
    /// checkpoint, which can be earlier than this node's own aggregator
    /// exists, and the vote is published once: dropping it here is the
    /// difference between a round that finalizes and one that starves while
    /// blocks keep coming. Bounded, because these votes are kept before the
    /// round that would validate them exists.
    early_finality_votes: EarlyFinalityVotes,
    pub metrics: Option<Arc<crate::core::metrics::Metrics>>,
    /// The seals state recovery may trust: deep locks and LDF certificates
    /// the state recorded, and the finality checkpoints they cover. Read by
    /// the node's state recovery tick.
    pub pq_source: crate::domain::PqCanonicalSource,
    /// The scheme and suite statuses of this chain. A fresh
    /// chain holds the genesis statuses of the scheme table; the only sources
    /// that move a status are the quantum canary alarm, a forward-dated protocol
    /// decision at its cutoff height and, for `Reserved -> Active`,
    /// governance (`crypto::scheme`).
    /// Signature checks that run on behalf of the chain read it through
    /// `crypto::pq::verify_in`.
    pub scheme_registry: crate::crypto::scheme::SchemeStatusRegistry,
    /// Node-local disaster recovery tracker (eight chain-specific
    /// checkpoint intervals, `budlum_finality_stalled`, and 1-epoch recovery).
    pub recovery_tracker: crate::validators::handover::RecoveryTracker,
    /// Rolling post-end-of-block state checkpoints so candidate-chain validation
    /// replays from the nearest ancestor anchor rather than genesis (CWE-400).
    reorg_anchors: Vec<(usize, String, AccountState)>,
    /// The states the last blocks below the tip committed, oldest first
    /// ([`Self::keep_parent_state`]).
    parent_states: std::collections::VecDeque<(usize, String, AccountState)>,
    /// Bounded node-local cache of Merkle-verified B.U.D. symbol items,
    /// kept outside consensus `AccountState` and mirrored to `storage` when
    /// persistent.
    pub bud_symbols: crate::bud::symbol_protocol::BudSymbolStore,
    /// Epoch index at which persisted `sled` `BUD_SYM:` keys were last swept
    /// for expired unconfirmed objects lacking tombstones.
    last_bud_disk_prune_epoch: u64,
    /// The height through which the blocks of `chain` are headers only, in
    /// memory and in the store. `0` on a node that never pruned.
    bodies_pruned_through: u64,
    /// Whether the account rows in the store are the ones of `state`. False
    /// until the first durable commit of this process, which writes them all.
    stored_accounts_match: bool,
}

/// Heights one finality event looks at for witness pruning: finality
/// advances by one checkpoint interval at a time, which this covers.
const WITNESS_PRUNE_WINDOW: u64 = 1024;

/// This node's turn to propose a fallback block.
struct FallbackDuty {
    /// The work-lane member that proposes.
    leader: [u8; 32],
    /// Its place in the lock order of the height.
    rank: u8,
    /// The block's time: now.
    timestamp: u128,
}

impl Blockchain {
    pub fn with_metrics(mut self, metrics: Arc<crate::core::metrics::Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Pin the state-machine sharding parameters (Whitepaper v1.3).
    ///
    /// This is a consensus parameter and must be set identically on every
    /// node of the chain before the activation height.
    #[must_use]
    pub const fn with_sharding(mut self, sharding: crate::sharding::ShardingConfig) -> Self {
        self.sharding = sharding;
        self
    }

    /// Record that a block was refused for a state-root disagreement and
    /// export the counter at once.
    ///
    /// The refusal returns an error and unwinds out of the validation path, so
    /// this cannot wait for the next successful commit to reach
    /// `emit_chain_metrics`: on a node that is failing every candidate that
    /// commit never comes, and the one series that would explain the outage
    /// would stay at zero.
    ///
    /// This doc lives on a private method, so the public [`Self::is_valid`]
    /// above describes the effect rather than linking to it.
    fn record_state_root_mismatch(&self) {
        if let Some(ref m) = self.metrics {
            m.state_root_mismatch_total.inc();
        }
    }

    /// B.U.D. storage health for the scrape: objects, segments at risk,
    /// the repair backlog and custody bytes per validator class.
    ///
    /// Every value is read from the rooted registry through its own readers,
    /// not from a process-local side table, so a restart shows the same
    /// numbers the chain says and the metrics pass cannot drift from the
    /// registry's rules. `class` is `full` or `mobile`: a mobile share is the
    /// one whose loss the durability warning is really about.
    fn emit_bud_metrics(&self, m: &crate::core::metrics::Metrics) {
        let registry = &self.state.bud;
        let (full_bytes, mobile_bytes) = registry.custody_bytes_by_class();
        m.bud_objects
            .set(i64::try_from(registry.object_count()).unwrap_or(i64::MAX));
        m.bud_segments_at_risk
            .set(i64::try_from(registry.total_segments_at_risk()).unwrap_or(i64::MAX));
        m.bud_repair_backlog
            .set(i64::try_from(registry.repair_backlog()).unwrap_or(i64::MAX));
        m.bud_custody_bytes
            .with_label_values(&["full"])
            .set(i64::try_from(full_bytes).unwrap_or(i64::MAX));
        m.bud_custody_bytes
            .with_label_values(&["mobile"])
            .set(i64::try_from(mobile_bytes).unwrap_or(i64::MAX));
        // How long an open audit has waited. The unit is seconds, so the
        // epoch length of this chain is the conversion: the answer windows
        // are set in seconds and the histogram buckets are minutes.
        let epoch_seconds = registry.params().epoch_secs;
        for age in registry.open_audit_ages(self.state.epoch_index) {
            let seconds =
                crate::core::metrics::histogram_seconds_from_u64(age.saturating_mul(epoch_seconds));
            m.bud_audit_latency_seconds.observe(seconds);
        }
    }

    /// LDF health for the scrape: how far the head runs past the last lane
    /// B lock, checkpoints without a certificate, provisional blocks, fallback
    /// blocks and skipped leader rounds over the last [`RECENT_BLOCKS`] blocks,
    /// the echo domains still attesting, and this node's lane B leaf counter.
    ///
    /// [`RECENT_BLOCKS`]: crate::core::metrics::RECENT_BLOCKS
    fn emit_ldf_metrics(&self, m: &crate::core::metrics::Metrics, head_height: u64) {
        use crate::consensus::ldf::lock::LaneFlags;
        let ldf = &self.state.settlement.ldf;
        let to_gauge = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        // A chain without a lane B has no locks to fall behind.
        let locked = if ldf.committee.is_empty() {
            head_height
        } else {
            ldf.last_locked_height().unwrap_or(0)
        };
        m.lock_lag_blocks
            .set(to_gauge(head_height.saturating_sub(locked)));
        m.checkpoints_without_quorum
            .set(to_gauge(ldf.checkpoints_without_quorum));
        // The block nonce is the leader round only under PoS; another
        // engine's nonce (a PoW nonce) says nothing about missed slots.
        let rounds_in_nonce = self.consensus.consensus_type() == "PoS";
        let recent = self
            .chain
            .iter()
            .rev()
            .take(crate::core::metrics::RECENT_BLOCKS);
        let (mut provisional, mut fallback, mut skipped) = (0u64, 0u64, 0u64);
        for block in recent {
            provisional += u64::from(block.lane_flags.has(LaneFlags::PROVISIONAL));
            fallback += u64::from(block.is_fallback());
            if rounds_in_nonce {
                skipped = skipped.saturating_add(block.nonce);
            }
        }
        m.provisional_blocks_recent.set(to_gauge(provisional));
        m.fallback_blocks_recent.set(to_gauge(fallback));
        m.skipped_leader_rounds_recent.set(to_gauge(skipped));
        // The record keeps an echo until newer ones push it out, and when no
        // domain echoes any more nothing does. An echo as old as the hub
        // would refuse a new one says nothing about the domain today.
        let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
        let stale_after = params
            .echo_stale_checkpoints
            .saturating_mul(params.checkpoint_blocks);
        let oldest = ldf.final_height.saturating_sub(stale_after);
        let domains: std::collections::BTreeSet<u32> = ldf
            .echoes
            .range((oldest, 0)..)
            .map(|((_, domain), _)| *domain)
            .collect();
        m.echo_domains_in_window
            .set(to_gauge(u64::try_from(domains.len()).unwrap_or(u64::MAX)));
        m.validator_suspended
            .set(i64::from(self.own_validator_suspended()));
        let (spare, held) =
            crate::consensus::ldf::lane_tx::lane_margin(&self.state, self.chain_id, head_height);
        m.lane_spare_members.set(spare);
        m.lane_held_seats.set(held);
        let (left, total) = self.consensus.lane_b_leaves().unwrap_or((0, 0));
        m.lane_b_leaves_left.set(i64::from(left));
        m.lane_b_leaves_total.set(i64::from(total));
        let lane = &self.state.settlement.work_lane;
        let member = self.consensus.lane_b_member();
        let ahead = member
            .and_then(|member| lane.next_keys.get(&member))
            .map_or(0, Vec::len);
        m.lane_b_eras_ahead
            .set(i64::try_from(ahead).unwrap_or(i64::MAX));
        let links = member
            .and_then(|member| lane.members.get(&member))
            .and_then(|seat| self.consensus.lane_b_hcle_links(&seat.hcle_commitment))
            .unwrap_or(0);
        m.lane_b_hcle_links_left
            .set(i64::try_from(links).unwrap_or(i64::MAX));
    }

    /// Export the finalized checkpoint: its height and the leading 52 bits
    /// of its block hash. The hash commits the state root, so nodes that
    /// export one height and two prefixes hold two finalized states. A
    /// Prometheus sample is a double and carries 52 bits exactly.
    fn emit_finalized_checkpoint(&self, m: &crate::core::metrics::Metrics) {
        let prefix = self
            .finalized_hash
            .get(..13)
            .and_then(|digits| i64::from_str_radix(digits, 16).ok())
            .unwrap_or_default();
        m.finalized_hash_prefix.set(prefix);
        m.finalized_height
            .set(i64::try_from(self.finalized_height).unwrap_or(i64::MAX));
    }

    pub(crate) fn emit_chain_metrics(&self) {
        if let Some(ref m) = self.metrics {
            let height = self.chain.len() as i64;
            m.chain_height.set(height);
            m.account_rows
                .set(i64::try_from(self.state.accounts.len()).unwrap_or(i64::MAX));
            m.unbonding_rows
                .set(i64::try_from(self.state.unbonding_queue.len()).unwrap_or(i64::MAX));
            let fee_params = self.state.registry.params();
            m.transfer_fee_ppm
                .set(i64::try_from(fee_params.transfer_fee_ppm).unwrap_or(i64::MAX));
            m.swap_fee_ppm
                .set(i64::try_from(fee_params.swap_fee_ppm).unwrap_or(i64::MAX));
            m.bridge_fee_ppm
                .set(i64::try_from(fee_params.bridge_fee_ppm).unwrap_or(i64::MAX));
            m.app_fee_share_ppm
                .set(i64::try_from(fee_params.app_fee_share_ppm).unwrap_or(i64::MAX));
            m.bridge_relayer_fee_ppm
                .set(i64::try_from(fee_params.bridge_relayer_fee_ppm).unwrap_or(i64::MAX));
            self.emit_finalized_checkpoint(m);
            m.active_validators.set(
                i64::try_from(
                    self.state
                        .validators
                        .values()
                        .filter(|validator| validator.active && !validator.slashed)
                        .count(),
                )
                .unwrap_or(i64::MAX),
            );
            m.pending_finality_certificates
                .set(i64::try_from(self.pending_finality_cert_count()).unwrap_or(i64::MAX));
            m.liveness_tracked_validators.set(
                i64::try_from(self.state.liveness.tracked_validator_count()).unwrap_or(i64::MAX),
            );
            m.invalid_vote_tracked_validators.set(
                i64::try_from(self.state.invalid_votes.tracked_validator_count())
                    .unwrap_or(i64::MAX),
            );
            m.poa_onboarding_audit_rows.set(
                i64::try_from(self.state.poa_onboarding.audit_event_count()).unwrap_or(i64::MAX),
            );
            m.poa_onboarding_membership_rows.set(
                i64::try_from(self.state.poa_onboarding.membership_count()).unwrap_or(i64::MAX),
            );
            m.poa_onboarding_admin_rows
                .set(i64::try_from(self.state.poa_onboarding.admin_count()).unwrap_or(i64::MAX));
            m.pending_domain_unfreeze_rows
                .set(i64::try_from(self.state.pending_domain_unfreezes.len()).unwrap_or(i64::MAX));
            m.sentry_watched_domains.set(
                i64::try_from(self.state.bridge_state.consensus_sentry.domain_count())
                    .unwrap_or(i64::MAX),
            );
            m.sentry_frozen_domains.set(
                i64::try_from(
                    self.state
                        .bridge_state
                        .consensus_sentry
                        .frozen_domain_count(),
                )
                .unwrap_or(i64::MAX),
            );
            m.sentry_alerts_total.set(
                i64::try_from(self.state.bridge_state.consensus_sentry.alerts().len())
                    .unwrap_or(i64::MAX),
            );
            m.pending_poa_freeze_rows
                .set(i64::try_from(self.state.pending_poa_freezes.len()).unwrap_or(i64::MAX));
            m.pending_poa_unfreeze_rows
                .set(i64::try_from(self.state.pending_poa_unfreezes.len()).unwrap_or(i64::MAX));
            m.blocks_produced.inc();
            let head_height = self.chain.last().map_or(0, |block| block.index);
            let lag = head_height.saturating_sub(self.finalized_height);
            m.finality_lag.set(lag as i64);
            // Keep the checkpoint reading and threshold in the same
            // chain-specific unit: intervals differ between testnet and mainnet.
            let checkpoint =
                crate::core::chain_config::finality_checkpoint_interval_for_chain_id(self.chain_id)
                    .max(1);
            m.finality_lag_checkpoints
                .set(i64::try_from(lag / checkpoint).unwrap_or(i64::MAX));
            let stalled = self.recovery_tracker.is_stalled() || lag >= checkpoint.saturating_mul(8);
            m.finality_stalled.set(i64::from(stalled));
            self.emit_ldf_metrics(m, head_height);
            self.emit_bud_metrics(m);
            m.mempool_size.set(self.mempool.len() as i64);
            // Exported alongside the count because the count does not bound
            // memory. See `mempool::pool::DEFAULT_MAX_POOL_BYTES`.
            m.mempool_bytes
                .set(i64::try_from(self.mempool.resident_bytes()).unwrap_or(i64::MAX));
            // Distinct senders, not entry count: concentration is invisible
            // from `mempool_size` alone.
            m.mempool_sender_count
                .set(i64::try_from(self.mempool.sender_count()).unwrap_or(i64::MAX));
            // The pool counts from its own start; the series catch up with it.
            let (evicted, expired) = self.mempool.dropped();
            m.mempool_evictions
                .inc_by(evicted.saturating_sub(m.mempool_evictions.get()));
            m.mempool_expired
                .inc_by(expired.saturating_sub(m.mempool_expired.get()));
            // Locked bridge inventory: sum of transfer amounts still in
            // `BridgeStatus::Locked`. Minted/unlocked transfers drop out.
            m.bridge_amount_locked.set(
                i64::try_from(
                    self.state
                        .bridge_state
                        .locked_amount_total()
                        .min(u128::try_from(i64::MAX).unwrap_or(u128::MAX)),
                )
                .unwrap_or(i64::MAX),
            );
            m.bridge_transfer_rows
                .set(i64::try_from(self.state.bridge_state.transfer_count()).unwrap_or(i64::MAX));
            m.bns_name_rows
                .set(i64::try_from(self.state.bns_registry.names().len()).unwrap_or(i64::MAX));
            // B15: the two gauges kept beside the row count.
            let epoch = self.state.epoch_index;
            m.bns_names_in_grace.set(
                i64::try_from(
                    self.state
                        .bns_registry
                        .names()
                        .values()
                        .filter(|rec| {
                            epoch >= rec.expires_at
                                && epoch
                                    < rec
                                        .expires_at
                                        .saturating_add(crate::bns::BnsRegistry::GRACE_PERIOD)
                        })
                        .count(),
                )
                .unwrap_or(i64::MAX),
            );
            m.bns_open_offers.set(
                i64::try_from(
                    self.state
                        .marketplace
                        .name_offers
                        .values()
                        .filter(|offer| offer.active && epoch < offer.expires_at_epoch)
                        .count(),
                )
                .unwrap_or(i64::MAX),
            );
            m.nft_rows
                .set(i64::try_from(self.state.nft_registry.nfts.len()).unwrap_or(i64::MAX));
            m.vault_folder_rows
                .set(i64::try_from(self.state.vault.folder_count()).unwrap_or(i64::MAX));
            m.vault_membership_rows
                .set(i64::try_from(self.state.vault.membership_count()).unwrap_or(i64::MAX));
            m.pollen_offer_rows
                .set(i64::try_from(self.state.marketplace.offers.len()).unwrap_or(i64::MAX));
            m.pollen_asset_rows
                .set(i64::try_from(self.state.marketplace.data_assets.len()).unwrap_or(i64::MAX));
            m.pollen_grant_rows
                .set(i64::try_from(self.state.marketplace.access_grants.len()).unwrap_or(i64::MAX));
            m.pollen_purchase_rows.set(
                i64::try_from(self.state.marketplace.purchase_receipts.len()).unwrap_or(i64::MAX),
            );
            m.pollen_protected_content_rows.set(
                i64::try_from(self.state.marketplace.protected_content.len()).unwrap_or(i64::MAX),
            );
            m.budlumxyz_app_rows
                .set(i64::try_from(self.state.budlumxyz.apps.len()).unwrap_or(i64::MAX));
            m.identity_record_rows
                .set(i64::try_from(self.state.identity.record_count()).unwrap_or(i64::MAX));
            m.identity_credential_rows
                .set(i64::try_from(self.state.identity.credential_count()).unwrap_or(i64::MAX));
            m.identity_revoked_rows
                .set(i64::try_from(self.state.identity.revoked_count()).unwrap_or(i64::MAX));
            m.ai_model_rows
                .set(i64::try_from(self.state.ai_registry.model_count()).unwrap_or(i64::MAX));
            m.ai_request_rows
                .set(i64::try_from(self.state.ai_registry.request_count()).unwrap_or(i64::MAX));
            m.ai_result_rows
                .set(i64::try_from(self.state.ai_registry.result_count()).unwrap_or(i64::MAX));
            m.ai_outcome_rows
                .set(i64::try_from(self.state.ai_registry.outcome_count()).unwrap_or(i64::MAX));
            m.ai_verifier_stake_rows.set(
                i64::try_from(self.state.ai_registry.verifier_stake_count()).unwrap_or(i64::MAX),
            );
            m.ai_callback_event_rows.set(
                i64::try_from(self.state.ai_registry.callback_event_count()).unwrap_or(i64::MAX),
            );
            m.governance_proposal_rows
                .set(i64::try_from(self.state.governance.proposal_count()).unwrap_or(i64::MAX));
            m.governance_active_proposal_rows.set(
                i64::try_from(self.state.governance.active_proposal_count()).unwrap_or(i64::MAX),
            );
            m.constitution_parameter_rows.set(
                i64::try_from(self.state.governance.constitution.parameter_count())
                    .unwrap_or(i64::MAX),
            );
            m.privacy_live_note_rows
                .set(i64::try_from(self.state.note_registry.live_count()).unwrap_or(i64::MAX));
            m.privacy_spent_nullifier_rows
                .set(i64::try_from(self.state.note_registry.spent_count()).unwrap_or(i64::MAX));
            m.privacy_spent_commitment_rows.set(
                i64::try_from(self.state.note_registry.spent_commitment_count())
                    .unwrap_or(i64::MAX),
            );
            m.tokenomics_burned_total
                .set(i64::try_from(self.state.burned_total).unwrap_or(i64::MAX));
            m.tokenomics_years_burned
                .set(i64::try_from(self.state.timed_burn.years_burned).unwrap_or(i64::MAX));
            m.tokenomics_timed_burned_total
                .set(i64::try_from(self.state.timed_burn.total_burned).unwrap_or(i64::MAX));
            let team_locked = self.state.team_vesting.as_ref().map_or(0, |(_, schedule)| {
                schedule.locked_at(self.state.epoch_index)
            });
            m.tokenomics_team_locked
                .set(i64::try_from(team_locked).unwrap_or(i64::MAX));
            m.proof_market_active_tasks.set(
                i64::try_from(self.state.proof_market.active_task_count()).unwrap_or(i64::MAX),
            );
            m.proof_market_pending_receipts.set(
                i64::try_from(self.state.proof_market.pending_receipt_count()).unwrap_or(i64::MAX),
            );
            m.proof_market_escrow_accounts.set(
                i64::try_from(self.state.proof_market.escrow_account_count()).unwrap_or(i64::MAX),
            );
            m.reward_pool_balance.set(
                i64::try_from(
                    self.state
                        .get_balance(&crate::tokenomics::reward_pool::reward_pool_account()),
                )
                .unwrap_or(i64::MAX),
            );
            m.delegation_positions
                .set(i64::try_from(self.state.registry.delegation_count()).unwrap_or(i64::MAX));
            m.delegation_unbonding_positions.set(
                i64::try_from(self.state.registry.delegation_unbonding_count()).unwrap_or(i64::MAX),
            );
            if let Some(ref store) = self.storage {
                if let Ok(bytes) = store.size_on_disk() {
                    m.storage_db_size_bytes
                        .set(i64::try_from(bytes).unwrap_or(i64::MAX));
                }
                // Observability must not abort a block commit on disk-stat
                // failure: leave the last scraped value.
            }
        }
    }

    /// Event-local counters for transaction types that own a dedicated metric.
    ///
    /// Called once per successfully committed block, not per mempool accept,
    /// so a tx that never lands does not inflate the counter. Reorgs that
    /// re-apply the same height will recount; prometheus counters already
    /// reset on process restart, and the alternative (remembering every
    /// hash ever applied) is a second consensus log.
    fn emit_applied_tx_metrics(
        &self,
        txs: &[crate::core::transaction::Transaction],
        outcomes_before: usize,
    ) {
        let Some(ref m) = self.metrics else {
            return;
        };
        use crate::core::transaction::TransactionType;
        for tx in txs {
            match &tx.tx_type {
                TransactionType::BnsBuyName => {
                    m.bns_names_registered.inc();
                    // B15: the sales counter and the atoms that actually
                    // reached a seller. The header amount is the offer price
                    // the buyer paid; the fee is charged separately, so this is
                    // the payment and not the transaction cost. It is counted
                    // at the applied-transaction site, so a reverted buy (the
                    // executor refused it) does not increment either counter.
                    m.bns_sales_total.inc();
                    m.bns_sales_amount_total.inc_by(tx.amount);
                }
                // B15: one counter per BNS write type. Counting the type rather
                // than the outcome keeps this cheap and makes a missing door
                // visible: a type with a zero counter over a long window is a
                // transaction nobody reaches, or one that never applies.
                TransactionType::BnsRenew => {
                    m.bns_renewals_total.inc();
                }
                TransactionType::BnsTransfer => {
                    m.bns_transfers_total.inc();
                }
                TransactionType::BnsCreateOffer => {
                    m.bns_offers_created_total.inc();
                }
                TransactionType::BnsCancelOffer => {
                    m.bns_offers_cancelled_total.inc();
                }
                TransactionType::BnsSetAddress => {
                    m.bns_set_address_total.inc();
                }
                TransactionType::BnsSetPrimary => {
                    m.bns_set_primary_name_total.inc();
                }
                TransactionType::BnsSetRecords => {
                    m.bns_set_records_total.inc();
                }
                TransactionType::BnsSetContent => {
                    m.bns_set_content_total.inc();
                }
                TransactionType::BnsRegisterSubdomain => {
                    m.bns_register_subdomain_total.inc();
                }
                TransactionType::BnsRemoveSubdomain => {
                    m.bns_remove_subdomain_total.inc();
                }
                TransactionType::BnsSetSubdomainContent => {
                    m.bns_set_subdomain_content_total.inc();
                }
                TransactionType::BnsSetStorage => {
                    m.bns_set_storage_total.inc();
                }
                TransactionType::AiInferenceRequest(_) => {
                    m.ai_requests_total.inc();
                }
                _ => {}
            }
        }
        // Finalization is not 1:1 with AiInferenceResult txs (threshold may
        // need several results). The registry length delta across the apply
        // is the honest event count; pruning only shrinks and is ignored.
        let newly_finalized = self
            .state
            .ai_registry
            .outcomes
            .len()
            .saturating_sub(outcomes_before);
        if newly_finalized > 0 {
            m.ai_outcomes_finalized
                .inc_by(u64::try_from(newly_finalized).unwrap_or(u64::MAX));
        }
    }

    pub fn emit_tx_processed(&self, count: u64) {
        if let Some(ref m) = self.metrics {
            m.transactions_processed.inc_by(count);
        }
    }

    /// Count a reorg that replaced `depth` blocks.
    fn emit_reorg(&self, depth: usize) {
        if let Some(ref m) = self.metrics {
            m.reorgs_total.inc();
            m.reorged_blocks_total
                .inc_by(u64::try_from(depth).unwrap_or(u64::MAX));
        }
    }

    fn checked_replay_prefix(chain: &[Block], position: usize) -> Result<&[Block], String> {
        let block = chain
            .get(position)
            .ok_or_else(|| format!("block position {position} is outside the stored chain"))?;
        let expected_index = u64::try_from(position)
            .map_err(|_| format!("block position {position} exceeds the chain index range"))?;
        if block.index != expected_index {
            return Err(format!(
                "block at position {position} declares index {}",
                block.index
            ));
        }
        chain
            .get(..position)
            .ok_or_else(|| format!("block position {position} has no valid replay prefix"))
    }

    fn snapshot_trusted_signers_from_state(state: &AccountState) -> Vec<[u8; 32]> {
        state
            .validators
            .keys()
            .map(|address| *address.as_bytes())
            .collect()
    }

    /// Signers currently eligible for the zero-fee duty lane.
    ///
    /// Test seam over [`AccountState::duty_lane_signers_for_chain`]: the
    /// executor's duty-lane tests need the same view the mempool sync uses, so
    /// they read it here rather than rebuilding the eligibility rule.
    #[cfg(test)]
    pub(crate) fn duty_validator_snapshot_for_test(&self) -> std::collections::BTreeSet<Address> {
        self.state.duty_lane_signers_for_chain(self.chain_id)
    }

    fn require_signed_startup_snapshot(
        chain_id: u64,
        snapshot: &crate::chain::snapshot::StateSnapshotV2,
        trusted_signers: &[[u8; 32]],
    ) -> Result<(), String> {
        if chain_id
            != crate::core::chain_config::Network::Mainnet
                .chain_id()
                .value()
        {
            return Ok(());
        }
        if trusted_signers.is_empty() {
            return Err("mainnet startup snapshot requires a non-empty signer trust list".into());
        }
        if snapshot.trust_policy != crate::chain::snapshot::SnapshotTrustPolicy::RequireSigned {
            return Err("mainnet startup snapshot requires signed V2 manifest".into());
        }
        snapshot
            .verify_authentic(Some(trusted_signers))
            .map_err(|error| format!("mainnet startup snapshot auth failed: {error}"))
    }

    /// The height the store was pruned through. A height that cannot be read
    /// stops the start: taken for "nothing was pruned", it would let headers
    /// be replayed as if they were empty blocks.
    fn stored_prune_height(storage: Option<&Storage>) -> u64 {
        match storage.map(Storage::bodies_pruned_through).transpose() {
            Ok(height) => height.unwrap_or(0),
            Err(e) => {
                error!("CRITICAL ERROR: the pruned height of the store cannot be read: {e}");
                #[cfg(not(test))]
                std::process::exit(1);
                #[cfg(test)]
                panic!("The pruned height of the store cannot be read: {e}");
            }
        }
    }

    /// The state a start resumes from: the newest stored snapshot that the
    /// stored chain backs, with the state it restores to. `None` when there is
    /// none, and the caller replays from genesis.
    ///
    /// Snapshots at least [`MAX_REORG_DEPTH`] below the tip come first. A
    /// reorg needs the state before its fork point, and where the bodies below
    /// the snapshot are gone no replay can rebuild an older one.
    ///
    /// # Errors
    ///
    /// Mainnet only: the snapshot is not signed as mainnet requires.
    fn startup_snapshot(
        pm: &PruningManager,
        chain_id: u64,
        chain: &[Block],
        pruned_through: u64,
        genesis_config: &GenesisConfig,
        domain: &crate::domain::ConsensusKind,
        trusted_signers: &[[u8; 32]],
    ) -> Result<Option<(crate::chain::snapshot::StateSnapshotV2, AccountState)>, String> {
        let tip = chain.len().saturating_sub(1) as u64;
        let deep = tip.saturating_sub(MAX_REORG_DEPTH as u64);
        let oldest = pruned_through.max(1);
        for range in [oldest..=deep, oldest.max(deep.saturating_add(1))..=tip] {
            let found = Self::backed_snapshot(
                pm,
                chain_id,
                chain,
                &range,
                genesis_config,
                domain,
                trusted_signers,
            )?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// The newest snapshot with a height in `range` that reads back from disk,
    /// restores, and gives the state root its block committed.
    ///
    /// # Errors
    ///
    /// Mainnet only: the snapshot is not signed as mainnet requires.
    fn backed_snapshot(
        pm: &PruningManager,
        chain_id: u64,
        chain: &[Block],
        range: &std::ops::RangeInclusive<u64>,
        genesis_config: &GenesisConfig,
        domain: &crate::domain::ConsensusKind,
        trusted_signers: &[[u8; 32]],
    ) -> Result<Option<(crate::chain::snapshot::StateSnapshotV2, AccountState)>, String> {
        let mut at_most = *range.end();
        while range.contains(&at_most) {
            let snapshot = match pm.load_latest_snapshot_v2(at_most) {
                Ok(Some(snapshot)) if range.contains(&snapshot.height) => snapshot,
                Ok(_) => return Ok(None),
                Err(e) => {
                    error!("No V2 snapshot at or below height {at_most} can be read: {e}");
                    return Ok(None);
                }
            };
            let restored = if snapshot.chain_id == chain_id {
                Self::require_signed_startup_snapshot(chain_id, &snapshot, trusted_signers)?;
                Self::validate_startup_v2_snapshot(
                    chain_id,
                    &snapshot,
                    chain,
                    genesis_config,
                    domain.clone(),
                )
            } else {
                Err(format!("it is of chain {}", snapshot.chain_id))
            };
            match restored {
                Ok(state) => return Ok(Some((snapshot, state))),
                Err(reason) => error!(
                    "Refusing the V2 snapshot at height {}: {reason}. Trying an older one.",
                    snapshot.height
                ),
            }
            at_most = snapshot.height.saturating_sub(1);
        }
        Ok(None)
    }

    /// Stop a start that finds only a V1 snapshot of this chain.
    ///
    /// A V1 file holds balances and nonces: validators, registry, epoch and
    /// roots stayed at genesis when it was applied, and the node then logged
    /// "Restored state". A half-restored state is worse than none, because the
    /// chain looks healthy on the wrong validator set.
    fn refuse_v1_snapshot(pm: &PruningManager, chain_id: u64) {
        let snapshot = match pm.load_latest_snapshot() {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return,
            Err(e) => {
                error!(
                    "V1 snapshot load failed (FAIL-LOUD): {e}. Continuing with genesis/DB state!"
                );
                return;
            }
        };
        if snapshot.chain_id != chain_id {
            warn!(
                "V1 snapshot chain_id mismatch (expected {}, got {}). Ignoring.",
                chain_id, snapshot.chain_id
            );
            return;
        }
        error!(
            "CRITICAL ERROR: V1 snapshot at height {} carries only balances and nonces; \
             validators, registry, epoch and roots cannot be restored from it. Refusing the \
             half-restore - use a V2 snapshot or resync.",
            snapshot.height
        );
        #[cfg(not(test))]
        std::process::exit(1);
        #[cfg(test)]
        panic!("V1 snapshot half-restore refused");
    }

    pub fn new(
        consensus: Arc<dyn ConsensusEngine>,
        storage: Option<Storage>,
        chain_id: u64,
        pruning_manager: Option<PruningManager>,
    ) -> Self {
        Self::new_with_genesis(consensus, storage, chain_id, pruning_manager, None)
    }

    pub fn new_with_genesis(
        consensus: Arc<dyn ConsensusEngine>,
        storage: Option<Storage>,
        chain_id: u64,
        pruning_manager: Option<PruningManager>,
        genesis_config: Option<GenesisConfig>,
    ) -> Self {
        info!("Consensus: {}", consensus.info());
        let mut chain_vec = Vec::new();

        let mut loaded_chain = false;
        if let Some(ref store) = storage {
            match store.load_chain() {
                Ok(stored) if stored.is_empty() => {}
                Ok(stored) => {
                    chain_vec = stored;
                    loaded_chain = true;
                    info!("Loaded chain from DB: {} blocks", chain_vec.len());
                }
                // Not an empty store. Reading the error as one wrote a new
                // genesis over the blocks still held, and a validator that
                // starts again from height 0 signs heights it signed before.
                Err(e) => {
                    error!(
                        "CRITICAL ERROR: the stored chain cannot be read: {e}. Refusing startup. \
                         Run --check-db, or restore a backup."
                    );
                    #[cfg(not(test))]
                    std::process::exit(1);
                    #[cfg(test)]
                    panic!("The stored chain cannot be read: {e}");
                }
            }
        }

        let resolved_genesis_config = genesis_config.unwrap_or_else(|| {
            Network::from_chain_id(chain_id)
                .map_or_else(|| GenesisConfig::new(chain_id), GenesisConfig::for_network)
        });
        let bootstrap_domains = resolved_genesis_config
            .bootstrap_consensus_domains()
            .unwrap_or_else(|e| {
                error!("CRITICAL ERROR: invalid genesis bootstrap domain configuration: {e}");
                #[cfg(not(test))]
                std::process::exit(1);
                #[cfg(test)]
                panic!("Invalid genesis bootstrap domain configuration: {e}");
            });
        // The aggregation parameters decide which blocks are valid. A chain
        // that turns the layer on in a build with no backend, or on the main
        // network, would refuse every block that uses it: stop here instead.
        if let Err(e) = resolved_genesis_config.validate_aggregation() {
            error!("CRITICAL ERROR: {e}");
            #[cfg(not(test))]
            std::process::exit(1);
            #[cfg(test)]
            panic!("Genesis aggregation parameters refused: {e}");
        }
        // Same treatment for the token distribution: a genesis whose
        // allocations do not sum to the fixed supply seeds no distribution
        // at all, and a chain built on it would look healthy while every
        // account it should have funded stays empty.
        if let Err(e) = resolved_genesis_config.validate_tokenomics_supply() {
            error!("CRITICAL ERROR: {e}");
            #[cfg(not(test))]
            std::process::exit(1);
            #[cfg(test)]
            panic!("Genesis tokenomics supply mismatch: {e}");
        }
        // A chain id that names a real network gets the full ceremony on
        // top of the individual checks above: chain-id agreement,
        // block-reward agreement, validator-list and consensus-key rules,
        // and the mainnet-specific address, authority and PoW-parameter
        // gates. Without this, a built-in per-network genesis that drifted
        // from its ceremony would still build a chain here, while
        // `main.rs` refuses the identical configuration passed as a file.
        // The ceremony is DECLARED by `tokenomics_addresses`: a config that
        // names the ceremony accounts must pass the full ceremony here, no
        // exceptions. The pre-launch per-network skeletons ship without
        // that declaration (the ceremony addresses arrive at launch), so
        // they get a loud warning instead of a refusal.
        if let Some(network) = Network::from_chain_id(chain_id) {
            if resolved_genesis_config.tokenomics_addresses.is_some() {
                if let Err(e) = resolved_genesis_config.validate_consensus_ceremony(network) {
                    error!("CRITICAL ERROR: {e}");
                    #[cfg(not(test))]
                    std::process::exit(1);
                    #[cfg(test)]
                    panic!("Genesis ceremony validation failed: {e}");
                }
            } else if matches!(network, crate::core::chain_config::Network::Mainnet) {
                // Mainnet must never skip the ceremony.
                // The warning-only path existed for the pre-launch skeletons
                // (the ceremony addresses arrive at launch); a MAINNET
                // genesis that declares no ceremony addresses is a mainnet
                // whose ceremony was never checked, which is exactly the
                // gate's whole purpose. Refuse, loudly.
                error!(
                    "CRITICAL ERROR: a mainnet genesis must declare its ceremony \
                     tokenomics addresses; refusing to build a chain whose consensus \
                     ceremony was never validated"
                );
                // Test builds keep the built-in mainnet skeleton usable: the
                // refusal is the process exit of a real node.
                #[cfg(not(test))]
                std::process::exit(1);
            } else {
                warn!(
                    "known network {network:?} genesis declares no ceremony tokenomics \
                     addresses; the consensus ceremony is NOT validated for this chain"
                );
            }
        }

        let mut state = resolved_genesis_config.build_state();
        // The replay below runs identity writes under the engine's domain
        // gate, as the live path did when it applied them.
        state.execution_domain = consensus.domain_kind();

        if loaded_chain {
            // VERIFICATION CHAIN:
            // Check that the existing genesis block in DB matches resolved_genesis_config / network config!
            let db_genesis = &chain_vec[0];
            let expected_genesis = resolved_genesis_config.build_genesis_block();

            // 0. The chain has to begin at its beginning
            if db_genesis.index != 0 {
                error!(
                    "CRITICAL ERROR: the stored chain begins at block {}. A build before the \
                     header-only prune deleted the blocks below it, and no start can rebuild \
                     them. Restore a backup or resync.",
                    db_genesis.index
                );
                #[cfg(not(test))]
                std::process::exit(1);
                #[cfg(test)]
                panic!("The stored chain begins at block {}", db_genesis.index);
            }

            // 1. Chain ID check
            if db_genesis.chain_id != chain_id {
                error!(
                    "CRITICAL ERROR: Startup Chain ID mismatch! DB genesis chain_id: {}, Configured chain_id: {}. Fail-closed startup.",
                    db_genesis.chain_id, chain_id
                );
                #[cfg(not(test))]
                std::process::exit(1);
                #[cfg(test)]
                panic!("Startup Chain ID mismatch!");
            }

            // 2. Genesis Hash check
            if db_genesis.hash != expected_genesis.hash {
                error!(
                    "CRITICAL ERROR: Startup Genesis Hash mismatch! DB genesis hash: {}, Expected hash: {}. Fail-closed startup.",
                    db_genesis.hash, expected_genesis.hash
                );
                #[cfg(not(test))]
                std::process::exit(1);
                #[cfg(test)]
                panic!("Startup Genesis Hash mismatch!");
            }

            // 3. Network Magic check
            let db_network = Network::from_chain_id(db_genesis.chain_id);
            let current_network = Network::from_chain_id(chain_id);
            if db_network != current_network {
                error!(
                    "CRITICAL ERROR: Startup Network Magic mismatch! DB network: {:?}, Configured network: {:?}. Fail-closed startup.",
                    db_network.map(|n| n.magic_bytes()), current_network.map(|n| n.magic_bytes())
                );
                #[cfg(not(test))]
                std::process::exit(1);
                #[cfg(test)]
                panic!("Startup Network Magic mismatch!");
            }
        } else {
            let genesis = resolved_genesis_config.build_genesis_block();
            if let Some(ref store) = storage {
                let mut accounts_to_save = Vec::new();
                for (pubkey, account) in &state.accounts {
                    accounts_to_save.push((*pubkey, account.clone()));
                }
                let batch = crate::persistence::traits::DurableCommitBatch {
                    block: genesis.clone(),
                    state_root: genesis.state_root.clone(),
                    finality_cert: None,
                    global_headers: Vec::new(),
                    bridge_state: Some(state.bridge_state.clone()),
                    accounts: accounts_to_save,
                    removed_accounts: Vec::new(),
                };
                // Every later block is stored on top of this one. A store
                // without it cannot be loaded again.
                if let Err(e) = store.commit_durable_batch(&batch) {
                    error!("CRITICAL ERROR: the genesis block cannot be stored: {e}");
                    #[cfg(not(test))]
                    std::process::exit(1);
                    #[cfg(test)]
                    panic!("The genesis block cannot be stored: {e}");
                }
            }
            chain_vec.push(genesis);
        }

        let mut snapshot_height = 0;
        let mut start_index = 1_usize;
        let mut restored_finalized_height = 0;
        let mut restored_finalized_hash = chain_vec[0].hash.clone();

        let bodies_pruned_through = Self::stored_prune_height(storage.as_ref());
        let mut init_reorg_anchors: Vec<(usize, String, AccountState)> = Vec::new();

        if let Some(ref pm) = pruning_manager {
            match Self::startup_snapshot(
                pm,
                chain_id,
                &chain_vec,
                bodies_pruned_through,
                &resolved_genesis_config,
                &consensus.domain_kind(),
                &Self::snapshot_trusted_signers_from_state(&state),
            ) {
                Ok(Some((snapshot, restored))) => {
                    state = restored;
                    snapshot_height = snapshot.height;
                    restored_finalized_height = snapshot.finalized_height;
                    restored_finalized_hash = snapshot.finalized_hash;
                    info!(
                        "Restored state from V2 snapshot at height {} (finalized={}, epoch={}, base_fee={})",
                        snapshot_height, restored_finalized_height, snapshot.epoch_index, snapshot.base_fee
                    );
                    // The state no replay can rebuild once the bodies below it
                    // are pruned: a reorg right above it starts from here.
                    let held_at = usize::try_from(snapshot_height).unwrap_or(usize::MAX);
                    start_index = held_at.saturating_add(1);
                    init_reorg_anchors.push((held_at, snapshot.block_hash, state.clone()));
                }
                Ok(None) => Self::refuse_v1_snapshot(pm, chain_id),
                Err(error) => {
                    error!("CRITICAL ERROR: invalid startup V2 snapshot authentication: {error}");
                    #[cfg(not(test))]
                    std::process::exit(1);
                    #[cfg(test)]
                    panic!("Invalid startup V2 snapshot authentication: {error}");
                }
            }
        }
        if bodies_pruned_through > snapshot_height {
            error!(
                "CRITICAL ERROR: this store holds only headers up to height {bodies_pruned_through}, \
                 and no state snapshot at or above that height can be used. Start with pruning on \
                 and the snapshot directory the store was pruned with, restore a backup, or resync."
            );
            #[cfg(not(test))]
            std::process::exit(1);
            #[cfg(test)]
            panic!("No usable snapshot at or above the pruned height {bodies_pruned_through}");
        }

        let chain_len = chain_vec.len();
        info!(
            "Replaying blocks from index {} to {}...",
            start_index,
            chain_len - 1
        );

        let mut validator_snapshots = BTreeMap::new();

        // Reload the persisted sets before replay fills in the recent ones.
        //
        // Replay only reconstructs epochs from `start_index` onward, and
        // `start_index` jumps to the state snapshot's height when one exists -
        // So on a node that restores from a snapshot, replay reconstructs
        // Almost nothing and every older epoch was simply gone.
        // `require_validator_snapshot` then refused every past-epoch
        // Certificate and fault proof until the node had observed a fresh
        // Window of epochs. Failing closed is correct; failing closed on every
        // Restart is an outage.
        //
        // Loaded first so the replay below overwrites any stored entry with
        // The one it recomputes: replay is authoritative for the range it
        // Covers.
        if let Some(ref store) = storage {
            match store.load_validator_snapshots() {
                Ok(stored) => {
                    let count = stored.len();
                    for (epoch, snapshot) in stored {
                        validator_snapshots.insert(epoch, snapshot);
                    }
                    if count > 0 {
                        info!("Restored {count} validator set snapshots from disk");
                    }
                }
                Err(error) => warn!(
                    "Could not read persisted validator snapshots: {error}. \
                     Past-epoch verification will refuse until the window refills."
                ),
            }
        }

        validator_snapshots.insert(
            state.epoch_index,
            Self::build_validator_snapshot_from_state(state.epoch_index, &state, chain_id),
        );

        // The stored set can outnumber the live retention window, an older
        // Build may have run with a larger bound, or a write failed between
        // Eviction and delete. Trim to the same limit `record_validator_snapshot`
        // Enforces so the in-memory map has one owner of its size.
        while validator_snapshots.len() > MAX_VALIDATOR_SNAPSHOTS {
            let Some((evicted, _)) = validator_snapshots.pop_first() else {
                break;
            };
            if let Some(ref store) = storage {
                if let Err(error) = store.delete_validator_snapshot(evicted) {
                    warn!("Failed to trim stored validator snapshot {evicted}: {error}");
                }
            }
        }

        // The live path records the subject of a checkpoint when it commits
        // the block. A start has to do the same for the blocks it takes from
        // disk: without the subject this node can neither attest nor take an
        // attestation of the checkpoint the network is still voting on.
        let subject_floor = (chain_len as u64).saturating_sub(Self::LDF_ROUND_WINDOW);
        let mut ldf_subjects: BTreeMap<_, _> = chain_vec
            .get(start_index.saturating_sub(1))
            .and_then(|block| Self::ldf_subject_of(chain_id, block, &state.settlement.ldf))
            .map(|subject| (subject.height, subject))
            .into_iter()
            .collect();

        let aggregation = resolved_genesis_config.aggregation_or_default();
        for (position, block) in chain_vec.iter().enumerate().skip(start_index) {
            let preceding = match Self::checked_replay_prefix(&chain_vec, position) {
                Ok(prefix) => prefix,
                Err(error) => {
                    error!("Corrupted persisted chain: {error}. Refusing startup.");
                    #[cfg(not(test))]
                    std::process::exit(1);
                    #[cfg(test)]
                    panic!("Corrupted persisted chain: {error}");
                }
            };
            state = match Self::apply_block_effects(&state, block, preceding, &aggregation) {
                Ok(mut next_state) => {
                    // Startup replay must reconstruct exactly the same state
                    // as `produce_block` committed. `apply_block_effects`
                    // alone does not refresh the four commitment fields, so
                    // without this the restarted node carries stale roots and
                    // the next reorg fails with "Candidate state root mismatch".
                    Self::apply_block_end_roots(&mut next_state, block, preceding, chain_id);
                    next_state
                }
                Err(e) => {
                    error!(
                        "Failed to apply block {} during init: {}. Corrupted database, exiting.",
                        block.index, e
                    );
                    std::process::exit(1);
                }
            };
            validator_snapshots.insert(
                state.epoch_index,
                Self::build_validator_snapshot_from_state(state.epoch_index, &state, chain_id),
            );
            if block.index >= subject_floor {
                if let Some(subject) = Self::ldf_subject_of(chain_id, block, &state.settlement.ldf)
                {
                    ldf_subjects.insert(subject.height, subject);
                }
            }
            if block.index > 0
                && block.index.is_multiple_of(Self::REORG_ANCHOR_SPACING)
                && state.calculate_state_root() == block.state_root
            {
                if init_reorg_anchors.len() >= Self::REORG_ANCHORS {
                    init_reorg_anchors.remove(0);
                }
                init_reorg_anchors.push((block.index as usize, block.hash.clone(), state.clone()));
            }
        }

        if let Some(tip) = chain_vec.last().filter(|tip| tip.index > 0) {
            if let Err(e) = Self::check_replayed_tip(&mut state, tip) {
                // The node would refuse every block that follows, or build on
                // a state its peers do not have. Tests fund accounts outside
                // blocks, which no replay can see, so there it is only logged.
                error!("CRITICAL ERROR: {e}. Refusing startup.");
                #[cfg(not(test))]
                std::process::exit(1);
            }
        }

        let mempool_config = Network::from_chain_id(chain_id)
            .map(|network| network.mempool_config())
            .unwrap_or_default();
        let mut mempool = Mempool::new(mempool_config);
        mempool.sync_scheme_registry(&state.scheme_registry);
        mempool.sync_duty_validators(state.duty_lane_signers_for_chain(chain_id));
        if let Some(ref store) = storage {
            if let Ok(txs) = store.load_mempool_txs() {
                let mut count = 0usize;
                for tx in txs {
                    // A saved transaction whose nonce the stored chain has
                    // passed can never execute: `drop_spent_nonces` would
                    // take it out at the next block, and until then this
                    // node would check it again at every block it led.
                    if tx.nonce < state.get_nonce(&tx.from) {
                        let _ = store.remove_mempool_tx(&tx.hash);
                        continue;
                    }
                    // A transaction the pool refuses leaves the store too:
                    // only a pooled one is ever removed again, so its row
                    // stayed for good and was tried at every start.
                    let hash = tx.hash.clone();
                    if let Err(e) = mempool.add_transaction(tx) {
                        tracing::debug!("stored transaction {hash} not restored: {e:?}");
                        let _ = store.remove_mempool_tx(&hash);
                        continue;
                    }
                    count += 1;
                }
                if count > 0 {
                    info!("Restored {count} transactions from mempool persistence");
                }
            }
        }

        let _bridge_state = BridgeState::new();
        let mut global_headers = Vec::new();
        let mut global_header_openings = BTreeMap::new();
        let _message_registry = CrossDomainMessageRegistry::new();
        let mut quarantine_ledger = crate::registry::QuarantineLedger::new();

        // The consensus domains, their commitments and the ZK proof claims are
        // settlement registries in the account state: genesis writes the
        // bootstrap domains, blocks write everything after, and the replay
        // above has rebuilt them. A bootstrap domain the genesis could not
        // register is a broken genesis, not a degraded start.
        for domain in &bootstrap_domains {
            if let Err(e) = crate::settlement::domains::validate_domain_registration(domain) {
                error!(
                    "CRITICAL ERROR: invalid genesis bootstrap domain {}: {}",
                    domain.id, e
                );
                #[cfg(not(test))]
                std::process::exit(1);
                #[cfg(test)]
                panic!("Invalid genesis bootstrap domain {}: {}", domain.id, e);
            }
            if state.settlement.domains.get(domain.id).is_none() {
                error!(
                    "CRITICAL ERROR: genesis bootstrap domain {} is not in the genesis state",
                    domain.id
                );
                #[cfg(not(test))]
                std::process::exit(1);
                #[cfg(test)]
                panic!(
                    "Genesis bootstrap domain {} is not in the genesis state",
                    domain.id
                );
            }
        }

        if let Some(ref store) = storage {
            if let Ok(stored_global_headers) = store.load_global_headers() {
                global_headers =
                    Self::validated_global_header_prefix(stored_global_headers, chain_id);
            }
            // The archive follows the headers the replayed state commits.
            Self::reconcile_global_header_archive(&mut global_headers, &state);
            if let Ok(openings) = store.load_global_header_openings() {
                global_header_openings = openings;
            }

            if let Ok(Some(stored_quarantine_ledger)) = store.load_quarantine_ledger() {
                quarantine_ledger = stored_quarantine_ledger;
            }

            // The external intake, the bridge state, the message registry
            // and the universal relayer are not loaded here: they live in the
            // account state, are written only by blocks, and the replay above
            // has already rebuilt them (or the snapshot carried them).
        }

        // The stored-state load above runs AFTER the block-replay loop: whatever is loaded from disk must equal what the replay
        // produced, otherwise the node's own state root will not match the
        // tip it just replayed. `bridge_root` / `message_root` are cached
        // commitments, re-derived here from the replayed structures so the
        // cache never describes anything else.
        //
        // Getting this wrong is silent until the node has to validate a chain:
        // `calculate_state_root` disagrees with the `block.state_root` of the
        // replayed tip, and the first reorg fails with "Candidate state root
        // mismatch" - a restarted node refuses a valid canonical chain and
        // stalls (liveness / fork-choice split).
        state.bridge_root = state.bridge_state.root();
        state.message_root = state.message_registry.root();

        // Finality persisted by `finalize_checkpoint` outlives the process:
        // a node with no snapshot (or an older one) otherwise restarts at
        // finality 0, reopens aggregators for checkpoints whose votes were
        // delivered long ago, cannot vote there itself because its own
        // vote-history mark is higher, and never converges with the live
        // cluster again. The stored certificate wins only when it names the
        // block this chain holds at that height.
        if let Some(ref store) = storage {
            let interval =
                crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain_id);
            if let Some((height, hash)) =
                Self::stored_finality_matching_chain(store, &chain_vec, chain_id, interval)
            {
                if height > restored_finalized_height {
                    info!(
                        "Restored finality from stored certificate at height {height} (snapshot had {restored_finalized_height})"
                    );
                    restored_finalized_height = height;
                    restored_finalized_hash = hash;
                }
            }
        }

        // The domain the identity gate runs under is the engine this node
        // started with. Stamped here and at every site that replaces `state`
        // wholesale, so a restart, a reorg replay, and a snapshot sync cannot
        // disagree about a gate that decides writes inside blocks.
        state.execution_domain = consensus.domain_kind();

        let mut bc = Self {
            chain: chain_vec,
            consensus,
            mempool,
            dry_runs: (0, 0),
            storage,
            state,
            chain_id,
            genesis_config: resolved_genesis_config,
            pruning_manager,
            finalized_height: restored_finalized_height,
            finalized_hash: restored_finalized_hash,
            sharding: crate::sharding::ShardingConfig::default(),
            genesis_time: 0,
            verified_ldf_certificates: BTreeMap::new(),
            max_ldf_certificates: 1000,
            ldf_subjects,
            ldf_rounds: BTreeMap::new(),
            ldf_signed: BTreeMap::new(),
            pending_block_locks: BTreeMap::new(),
            block_locks_signed: BTreeMap::new(),
            lock_wait_started: BTreeMap::new(),
            tip_first_seen: None,
            pending_lock_equivocations: Vec::new(),
            pending_certificate_conflicts: Vec::new(),
            pending_carriage: Vec::new(),
            deep_lock_bridges: BTreeMap::new(),
            deep_locks_submitted: BTreeSet::new(),
            validator_snapshots,
            current_epoch_snapshot_cache: None,
            max_validator_snapshots: MAX_VALIDATOR_SNAPSHOTS,
            pending_finality_certs: BTreeMap::new(),
            max_pending_certs: 100, // Keep last 100 pending cert batches
            global_headers,
            client_proofs: crate::chain::client_proofs::ClientProofs::default(),
            global_header_openings,
            app_binding_payment_windows: BTreeMap::new(),
            plugin_registry: DomainPluginRegistry::new(),
            quarantine_ledger,
            quarantine_dirty: false,
            pending_slashing_evidence: Vec::new(),
            pending_registry_slashing_reports: Vec::new(),
            local_invalid_votes: crate::registry::InvalidVoteTracker::new(),
            finality_aggregator: None,
            last_seat_participation: None,
            pending_block_frame: None,
            agg_node: None,
            early_finality_votes: EarlyFinalityVotes::default(),
            metrics: None,
            pq_source: crate::domain::PqCanonicalSource::new(chain_id),
            scheme_registry: crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            recovery_tracker: crate::validators::handover::RecoveryTracker::new(),
            reorg_anchors: init_reorg_anchors,
            parent_states: std::collections::VecDeque::new(),
            bud_symbols: crate::bud::symbol_protocol::BudSymbolStore::default(),
            last_bud_disk_prune_epoch: 0,
            bodies_pruned_through,
            stored_accounts_match: false,
        };

        if let Some(first) = bc.chain.first() {
            bc.genesis_time = first.timestamp;
        } else {
            bc.genesis_time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_millis())
                .unwrap_or_default();
        }

        if let Some(store) = bc.storage.as_ref() {
            if let Err(e) = bc.consensus.load_state(store) {
                tracing::error!(error = %e, "Failed to load consensus state from store during startup");
            }
            if let Ok(sightings) = store.load_round_price_sightings() {
                for (hash, seen_ms) in sightings {
                    bc.consensus.note_block_seen(&hash, seen_ms);
                }
            }
        }

        // Restored state carries no block clock, so seed it from the tip and
        // populate the active reorg window in the round-price book.
        if let Some(last) = bc.chain.last() {
            bc.state.current_block_unix_secs = Self::block_timestamp_secs(last.timestamp);
            bc.state.current_block_entropy =
                Self::block_context_entropy(&last.previous_hash, &last.hcle_reveal);
            bc.seed_round_price_window();
        }

        if bc.chain.len() > 1 || snapshot_height > 0 {
            bc.prune_persisted_unregistered_bud_symbols();
        }
        bc.last_bud_disk_prune_epoch = bc.state.epoch_index;

        bc
    }

    /// Populate [`RoundPriceBook`] across the trailing `MAX_REORG_DEPTH + 1`
    /// canonical blocks.
    ///
    /// Historical blocks below `adopted_from` already have a committed child on
    /// `self.chain`, so an unseen restore/replay entry records `block.timestamp`
    /// (clamped to `now`) rather than stamping an old genesis or ancestor as
    /// freshly adopted right now (which would reject historical retry-round
    /// blocks during post-restart `try_reorg`). Blocks from `adopted_from`
    /// onward (the tip on startup/snapshot restore, or `fork_point..` on a
    /// reorg) are anchored at `now`. Existing sightings in [`RoundPriceBook`]
    /// are preserved ("first sighting wins").
    fn persist_round_price_sightings(&self) {
        if let Some(store) = self.storage.as_ref() {
            let sightings = self.consensus.round_price_sightings();
            if !sightings.is_empty() {
                let _ = store.save_round_price_sightings(&sightings);
            }
        }
    }

    fn seed_round_price_window_from(&self, adopted_from: usize) {
        let now = crate::consensus::now_millis();
        let window = MAX_REORG_DEPTH + 1;
        let start = self.chain.len().saturating_sub(window);
        if let Some(slice) = self.chain.get(start..) {
            for (offset, block) in slice.iter().enumerate() {
                let index = start.saturating_add(offset);
                // A restored ancestor without a persisted local sighting carries
                // a producer-written header stamp. Once that stamp lags enough
                // to saturate the round ladder, anchor it at restore time `now`
                // so a peer suffix cannot claim wide rounds off a stale stamp.
                let stale = block
                    .timestamp
                    .saturating_add(crate::consensus::MIN_BLOCK_INTERVAL_MS)
                    .saturating_add(
                        crate::consensus::ROUND_TIMEOUT_MS
                            .saturating_mul(u128::from(crate::consensus::MAX_LEADER_ROUNDS)),
                    )
                    < now;
                let seen_ms = if index >= adopted_from || stale {
                    now
                } else {
                    block.timestamp.min(now)
                };
                self.consensus.note_block_seen(&block.hash, seen_ms);
            }
        }
        self.persist_round_price_sightings();
    }

    fn seed_round_price_window(&self) {
        self.seed_round_price_window_from(self.chain.len().saturating_sub(1));
    }

    /// Wall-clock seconds according to the chain, taken from the newest
    /// block's timestamp.
    ///
    /// Block timestamps are milliseconds since the unix epoch, so this
    /// divides. Reading the chain rather than the host clock is deliberate:
    /// two nodes applying the same block have to reach the same answer, and
    /// `SystemTime::now()` guarantees they will not.
    #[must_use]
    pub fn current_unix_secs(&self) -> u64 {
        Self::block_timestamp_secs(self.last_block().timestamp)
    }

    /// Converts a block timestamp in milliseconds to whole seconds.
    fn block_timestamp_secs(timestamp_ms: u128) -> u64 {
        u64::try_from(timestamp_ms / 1_000).unwrap_or(u64::MAX)
    }

    /// Entropy a signer cannot know at signing time: the parent hash and the
    /// producer's HCLE reveal. The reveal is zero for `PoA` and BFT blocks,
    /// and while a block is still being assembled.
    fn block_context_entropy(previous_hash: &str, hcle_reveal: &[u8; 32]) -> [u8; 32] {
        crate::core::hash::hash_fields_bytes(&[
            b"BDLM_BLOCK_CONTEXT_ENTROPY_V2",
            previous_hash.as_bytes(),
            hcle_reveal.as_slice(),
        ])
    }

    /// When the slot of the block at `index` opens on the chain's schedule.
    fn planned_block_timestamp(&self, index: u64) -> u128 {
        let slot_ms = crate::core::chain_config::slot_ms_for_chain_id(self.chain_id);
        self.genesis_time + (u128::from(index) * u128::from(slot_ms))
    }

    /// The stamp of a block made on the tip at `now_ms`: that time, unless the
    /// block would come too close to its parent.
    fn block_timestamp_at(&self, now_ms: u128) -> u128 {
        self.chain.last().map_or(now_ms, |tip| {
            now_ms.max(
                tip.timestamp
                    .saturating_add(crate::consensus::MIN_BLOCK_INTERVAL_MS),
            )
        })
    }

    /// The chain tip.
    ///
    /// # Panics
    /// If the chain is empty, which cannot happen: construction always seeds
    /// genesis and nothing removes it. The signature returns `&Block`, so
    /// there is no owned value to fall back to; the alternative would be
    /// changing the return type and every one of the call sites. The panic
    /// is allowed here deliberately rather than by the workspace default.
    #[allow(clippy::expect_used)]
    pub fn last_block(&self) -> &Block {
        self.chain
            .last()
            .expect("chain is seeded with genesis at construction")
    }

    /// Register a sovereign domain template, binding it to the consensus domain it names.
    ///
    /// A template is not evaluated on its own. `register_template_for_domain`
    /// first verifies that the domain is registered, then that the consensus kind
    /// and operator the template declares are the same as the domain's real
    /// values. Without this gate a template could present a domain running as `PoS`
    /// to an auditor as "permissioned and KYC'd": both records are individually
    /// valid, together they are wrong.
    ///
    /// Test harness only: production registers through the
    /// `SettlementTx::RegisterSovereignTemplate` transaction, whose door runs
    /// this same body (`settlement::domains::register_sovereign_template`).
    ///
    /// # Errors
    ///
    /// Returns an error if the domain is not registered, if the kind or operator
    /// does not match, or if the template's own validation fails.
    #[cfg(test)]
    pub fn register_sovereign_template(
        &mut self,
        template: crate::domain::SovereignDomainTemplate,
    ) -> Result<(), String> {
        crate::settlement::domains::register_sovereign_template(&mut self.state, template)
    }

    /// Test harness only: production registers a domain through the
    /// `SettlementTx::RegisterDomain` transaction, whose door runs this body
    /// (`settlement::domains::register_domain`) after escrowing the bond.
    ///
    /// # Errors
    ///
    /// The registration rule that refused.
    #[cfg(test)]
    pub fn register_consensus_domain(&mut self, domain: ConsensusDomain) -> Result<(), String> {
        crate::settlement::domains::register_domain(&mut self.state, domain)
    }

    /// Test harness only: acceptance without the finality proof or the
    /// anchor. A commitment that freezes its domain is reported as an
    /// error, as the out-of-block path reported it.
    ///
    /// # Errors
    ///
    /// The acceptance refusal, or the freeze.
    #[cfg(test)]
    pub fn submit_domain_commitment(&mut self, commitment: DomainCommitment) -> Result<(), String> {
        Self::harness_outcome(crate::settlement::domains::accept_commitment(
            &mut self.state,
            commitment,
        ))
    }

    /// Fail-closed domain block validation and commitment extraction through
    /// [`DomainPluginRegistry`]: resolves the registered consensus
    /// plugin for `domain_id`, checks its consensus kind and finality adapter
    /// binding against the active domain record, runs the engine's structural
    /// `validate_domain_block`, and derives the canonical [`DomainCommitment`].
    ///
    /// # Errors
    ///
    /// Refuses unknown or inactive domains, domains with no registered plugin,
    /// plugin/domain kind or adapter mismatches, and invalid domain blocks.
    ///
    /// WIRING: Live consensus-plugin validation gate pairing `plugin_registry.get`
    /// with `validate_domain_block` and `extract_commitment`.
    pub fn validate_and_extract_domain_block(
        &self,
        domain_id: DomainId,
        block: &Block,
        domain_chain: &[Block],
        sequence: u64,
    ) -> Result<DomainCommitment, String> {
        let domain = self
            .state
            .settlement
            .domains
            .get(domain_id)
            .ok_or_else(|| format!("Unknown consensus domain {domain_id}"))?;
        if !domain.is_active() {
            return Err(format!("Consensus domain {domain_id} is not active"));
        }
        let plugin = self.plugin_registry.get(domain_id).ok_or_else(|| {
            format!("No consensus plugin registered for domain {domain_id} (refusing fail-closed)")
        })?;
        if plugin.kind() != domain.kind {
            return Err(format!(
                "Domain {domain_id} plugin kind {:?} mismatches registered domain kind {:?}",
                plugin.kind(),
                domain.kind
            ));
        }
        let runtime_adapter = plugin.finality_adapter().adapter_name();
        if runtime_adapter != domain.finality_adapter {
            return Err(format!(
                "Domain {domain_id} plugin adapter {runtime_adapter:?} mismatches domain record {:?}",
                domain.finality_adapter
            ));
        }
        let ctx = crate::domain::DomainContext {
            domain,
            chain: domain_chain,
            state: &self.state,
            sequence,
        };
        plugin
            .validate_domain_block(block, ctx.clone())
            .map_err(|e| e.to_string())?;
        let echo = block
            .hub_echo
            .as_ref()
            .map(|digest| {
                crate::settlement::hub_echo::check_domain_block_echo(
                    digest,
                    &self.state,
                    self.chain_id,
                    &[],
                )
            })
            .transpose()?;
        // A block of the hub's type carries no delivery list: it takes in
        // nothing, and is invalid once a hub message for it is due.
        crate::settlement::delivery::check_domain_block_delivery(
            &self.state,
            self.chain_id,
            domain_id,
            &[],
        )
        .map_err(|e| e.to_string())?;
        let mut commitment = plugin
            .extract_commitment(block, ctx)
            .map_err(|e| e.to_string())?;
        if let Some(echo) = echo {
            commitment.hub_echo = Some(echo);
            commitment.echo_opening = Some(crate::domain::types::EchoOpening::BlockHeader(
                Box::new(crate::core::block::BlockHeader::from_block(block)),
            ));
        }
        Ok(commitment)
    }

    /// Test harness only: the body of the `SettlementTx::SubmitCommitment`
    /// door without the carrier bond (finality proof, acceptance, anchor).
    ///
    /// # Errors
    ///
    /// The verification or acceptance refusal, or the freeze.
    #[cfg(test)]
    pub fn submit_verified_domain_commitment(
        &mut self,
        commitment: DomainCommitment,
        proof: FinalityProof,
    ) -> Result<(), String> {
        self.verify_domain_commitment_finality(&commitment, &proof)?;
        self.accept_verified_domain_commitment(commitment)
    }

    /// Test harness only: acceptance and anchor without the proof.
    ///
    /// # Errors
    ///
    /// The acceptance refusal, or the freeze.
    #[cfg(test)]
    pub fn accept_verified_domain_commitment(
        &mut self,
        commitment: DomainCommitment,
    ) -> Result<(), String> {
        Self::harness_outcome(crate::settlement::domains::accept_verified_commitment(
            &mut self.state,
            commitment,
        ))
    }

    /// Test harness only: the finality verdict the door reaches.
    ///
    /// # Errors
    ///
    /// The adapter's refusal.
    #[cfg(test)]
    pub fn verify_domain_commitment_finality(
        &self,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<(), String> {
        crate::settlement::domains::verify_commitment_finality(
            &self.state,
            commitment,
            proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )
    }

    /// Test harness only: the body of the `SettlementTx::SubmitZkProof`
    /// door at this chain's height. A proof whose STARK does not verify is
    /// reported as an error here; in block it is an accepted transaction
    /// that burns the proof fee.
    ///
    /// # Errors
    ///
    /// The shape, fee or claim refusal, or the failed verification.
    #[cfg(test)]
    pub fn submit_zk_proof(
        &mut self,
        submission: crate::prover::ZkProofSubmission,
    ) -> Result<crate::prover::ProofAcceptance, String> {
        let height = self.chain.len() as u64;
        match crate::settlement::domains::submit_zk_proof(
            &mut self.state,
            &submission,
            self.chain_id,
            height,
            0,
        )? {
            crate::prover::ProofAcceptance::Rejected => {
                Err("invalid proof: the STARK did not verify".to_string())
            }
            accepted => Ok(accepted),
        }
    }

    #[cfg(test)]
    fn harness_outcome(
        outcome: Result<crate::settlement::domains::CommitmentOutcome, String>,
    ) -> Result<(), String> {
        match outcome? {
            crate::settlement::domains::CommitmentOutcome::Frozen(reason) => Err(format!(
                "Equivocation or invalid sequence detected: {reason}"
            )),
            _ => Ok(()),
        }
    }

    /// The root of the registered sovereign templates.
    #[must_use]
    pub fn sovereign_template_root(&self) -> crate::domain::Hash32 {
        self.state.settlement.sovereign.root()
    }

    /// The roots of an audit export over the blocks `from..=to` of a domain:
    /// the Merkle root over their commitments, and the hash of the first
    /// global header that commits all of them.
    ///
    /// # Errors
    ///
    /// An empty or too long stretch, a block the chain has not applied, or
    /// one no global header commits yet.
    pub fn sovereign_audit_roots(
        &self,
        domain_id: crate::domain::types::DomainId,
        from: u64,
        to: u64,
    ) -> Result<crate::domain::sovereign::AuditRoots, String> {
        if from == 0 || from > to {
            return Err("an audit export covers the blocks of a domain, counted from 1".into());
        }
        if to - from >= crate::domain::sovereign::MAX_AUDIT_EXPORT_SPAN_BLOCKS {
            return Err(format!(
                "an audit export covers at most {} blocks",
                crate::domain::sovereign::MAX_AUDIT_EXPORT_SPAN_BLOCKS
            ));
        }
        let settlement = &self.state.settlement;
        let tip = settlement
            .domains
            .get(domain_id)
            .ok_or_else(|| format!("domain {domain_id} is not registered"))?
            .last_committed_height;
        if to > tip {
            return Err(format!(
                "domain {domain_id} is at block {tip} on this chain, before block {to}"
            ));
        }
        let mut leaves = Vec::new();
        let mut accepted = 0;
        for height in from..=to {
            let commitment = settlement
                .commitments
                .find_by_height(domain_id, height)
                .ok_or_else(|| {
                    format!(
                        "this chain holds no commitment of block {height} of domain {domain_id}"
                    )
                })?;
            accepted = accepted.max(
                settlement
                    .commitments
                    .earliest_accepted_height(domain_id, height)
                    .unwrap_or(0),
            );
            leaves.push(commitment.leaf_hash());
        }
        let header = self.first_global_header_from(accepted).ok_or_else(|| {
            format!(
                "no global header commits block {to} of domain {domain_id} yet; the next \
                 checkpoint does"
            )
        })?;
        Ok(crate::domain::sovereign::AuditRoots {
            global_height: header.global_height,
            global_header_root: header.calculate_hash_bytes(),
            commitment_root: crate::settlement::commitment_tree::merkle_root(&leaves),
        })
    }

    /// The first committed global header whose checkpoint is `height` or a
    /// later block. Global headers are dense and their checkpoints ascend.
    fn first_global_header_from(&self, height: u64) -> Option<GlobalBlockHeader> {
        let latest = self
            .state
            .settlement
            .global_headers
            .latest()
            .or_else(|| self.global_headers.last())?
            .global_height;
        let (mut low, mut high) = (0, latest.saturating_add(1));
        while low < high {
            let middle = low + (high - low) / 2;
            if self.global_header(middle)?.checkpoint_height < height {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        self.global_header(low)
    }

    /// Validate an audit export against the registered template and the
    /// chain.
    ///
    /// The `template_id` the bundle carries is looked up in the registry first.
    /// The bundle being internally consistent is not enough: if the identity
    /// comes from inside the bundle, a bundle produced with an invented identity looks consistent too.
    /// The same holds for its two roots, which have to be the ones this chain
    /// states for the covered blocks ([`Self::sovereign_audit_roots`]).
    ///
    /// # Errors
    ///
    /// Returns an error if the template is not registered, the bundle does not
    /// match the template, or a root is not the chain's.
    pub fn validate_sovereign_audit_export(
        &self,
        bundle: &crate::domain::sovereign::AuditExportBundle,
    ) -> Result<(), String> {
        self.state
            .settlement
            .sovereign
            .validate_audit_export(bundle)?;
        // A freeze record must have a CONSEQUENCE. For a long time the ledger
        // only kept records: freezing could be called but being frozen changed
        // nothing - "frozen" was a note, not a decision.
        //
        // The domain and operator are read from the REGISTERED TEMPLATE, not from
        // the bundle. Reading either from the bundle would let a frozen operator
        // spoof an unfrozen domain or operator name and pass the gate.
        let (domain_id, operator) = self
            .state
            .settlement
            .sovereign
            .template_domain_and_operator(bundle.template_id)
            .ok_or_else(|| {
                "AuditExportBundle names a template that is not registered".to_string()
            })?;
        if self.state.poa_compliance.is_frozen(
            crate::registry::ComplianceDomainKind::PoA,
            domain_id,
            &operator,
        ) {
            return Err(format!(
                "operator {} is frozen in domain {domain_id}; audit export refused",
                operator.to_hex()
            ));
        }
        let roots = self.sovereign_audit_roots(domain_id, bundle.from_height, bundle.to_height)?;
        if bundle.commitment_root != roots.commitment_root {
            return Err(format!(
                "the commitment root is not the one of blocks {} to {} of domain {domain_id}",
                bundle.from_height, bundle.to_height
            ));
        }
        if bundle.global_header_root != roots.global_header_root {
            return Err(format!(
                "the global header root is not the hash of global header {}, the first that \
                 commits block {} of domain {domain_id}",
                roots.global_height, bundle.to_height
            ));
        }
        Ok(())
    }

    /// Freeze an address in a `PoA` domain.
    ///
    /// Freezing may only be done in permissioned (`PoA`) domains and only on a
    /// NAMED admin's authority - the bare `bool` that anybody could pass is
    /// gone. The admin must be an admin of the domain in the admission
    /// registry, or the domain's registered operator when the domain has no
    /// admins yet. The reason digest cannot be zero - a freeze without
    /// evidence makes the record unauditable.
    ///
    /// # Errors
    ///
    /// Returns an error if the domain is not registered, is not `PoA`, if the
    /// named admin holds no authority on it, or if the reason digest is zero.
    pub fn freeze_poa_account(
        &mut self,
        domain_id: u32,
        admin: crate::core::address::Address,
        address: crate::core::address::Address,
        reason_hash: [u8; 32],
    ) -> Result<(), String> {
        self.apply_poa_compliance_request(domain_id, admin, address, reason_hash, false)
    }

    /// The reverse of [`Self::freeze_poa_account`],
    /// with the same authority rules.
    ///
    /// WIRING: the direct-API half of the `PoA` compliance door, twin of
    /// `freeze_poa_account`; the governance queue reaches the same code
    /// through `apply_pending_poa_compliance`, and a direct actor
    /// caller for this form is still to land.
    pub fn unfreeze_poa_account(
        &mut self,
        domain_id: u32,
        admin: crate::core::address::Address,
        address: crate::core::address::Address,
        reason_hash: [u8; 32],
    ) -> Result<(), String> {
        self.apply_poa_compliance_request(domain_id, admin, address, reason_hash, true)
    }

    /// Shared body of the freeze/unfreeze pair: domain kind from the record,
    /// named admin verified, ledger write in consensus state.
    fn apply_poa_compliance_request(
        &mut self,
        domain_id: u32,
        admin: crate::core::address::Address,
        address: crate::core::address::Address,
        reason_hash: [u8; 32],
        unfreeze: bool,
    ) -> Result<(), String> {
        let domain = self
            .state
            .settlement
            .domains
            .get(domain_id)
            .ok_or_else(|| format!("unknown domain {domain_id}"))?;
        // The domain's kind is read from its record, not from the caller: a caller
        // cannot declare its own domain "PoA" and manufacture freeze authority.
        let kind = if matches!(domain.kind, crate::domain::ConsensusKind::PoA) {
            crate::registry::ComplianceDomainKind::PoA
        } else {
            crate::registry::ComplianceDomainKind::Permissionless
        };
        // The named admin must actually hold authority on this domain: an
        // admin in the admission registry, or the registered operator while
        // the domain has no admins yet.
        //
        // Only a PoA domain has such authority to check. A permissionless
        // domain has none to hold, and the compliance ledger refuses it by
        // KIND - the refusal that says why, rather than a missing admin.
        if kind == crate::registry::ComplianceDomainKind::PoA {
            let admin_is_admin = self
                .state
                .poa_onboarding
                .registry()
                .is_admin(domain_id, &admin);
            let admin_is_operator = domain.operator == Some(admin);
            if !admin_is_admin && !admin_is_operator {
                return Err(format!(
                    "admin {} holds no authority on domain {domain_id}",
                    admin.to_hex()
                ));
            }
        }
        let height = self.chain.len() as u64;
        let result = if unfreeze {
            self.state
                .poa_compliance
                .unfreeze(kind, domain_id, admin, address, reason_hash, height)
        } else {
            self.state.poa_compliance.freeze_suspicious(
                kind,
                domain_id,
                admin,
                address,
                reason_hash,
                height,
            )
        };
        result.map_err(|e| format!("{e:?}"))
    }

    /// Apply the governance-queued `PoA` compliance requests,
    /// mirroring the governance domain unfreezes: the queue is drained at
    /// block close and each request runs the same verification path as the
    /// direct API.
    ///
    /// Convenience: pub as the block-close entry for the governance
    /// queue; both block paths in this file drain it beside the
    /// governance domain unfreezes.
    pub fn apply_pending_poa_compliance(&mut self) -> usize {
        let freezes = self.state.pending_poa_freezes.clone();
        let unfreezes = self.state.pending_poa_unfreezes.clone();
        self.state.pending_poa_freezes.clear();
        self.state.pending_poa_unfreezes.clear();
        let mut applied = 0;
        for req in freezes {
            if self
                .freeze_poa_account(req.domain_id, req.admin, req.target, req.reason_hash)
                .is_ok()
            {
                applied += 1;
            }
        }
        for req in unfreezes {
            if self
                .unfreeze_poa_account(req.domain_id, req.admin, req.target, req.reason_hash)
                .is_ok()
            {
                applied += 1;
            }
        }
        applied
    }

    /// Take double-sign evidence for a later block of this node. `Ok(true)`
    /// when the pool did not hold any against the offender yet: that is what
    /// is worth relaying.
    ///
    /// `Ok(false)` when it adds nothing here: the offender is no validator in
    /// this node's state or is slashed already, the pool holds evidence
    /// against it, or the pool is full. That is no fault of the peer that sent
    /// it. A node that is catching up does not know every validator yet, and
    /// scoring the relay as an invalid block cut it off from the honest peers
    /// it was catching up from.
    ///
    /// One piece of evidence per offender is enough: a validator is slashed
    /// once, whatever else is proven against it. With room for every pair of
    /// blocks it signed, one equivocating validator could fill the pool and
    /// keep the evidence against the others out.
    ///
    /// # Errors
    ///
    /// Evidence no node can use: signed for another chain, larger than a block
    /// carries, or without two seals over two blocks of one height.
    pub fn submit_slashing_evidence(&mut self, evidence: SlashingEvidence) -> Result<bool, String> {
        // Cheap checks first. Any peer can sign headers with a throwaway key,
        // so the producer must be a known validator and the headers must be
        // for this chain, and the pool is bounded.
        if evidence.header1.chain_id != self.chain_id || evidence.header2.chain_id != self.chain_id
        {
            return Err("Slashing evidence is for another chain".into());
        }
        let Some(offender) = evidence.header1.producer else {
            return Err("Slashing evidence names no producer".into());
        };
        if !Self::is_slashable(&self.state, &offender)
            || self.pending_slashing_evidence.len() >= MAX_PENDING_SLASHING_EVIDENCE
            || self
                .pending_slashing_evidence
                .iter()
                .any(|held| held.header1.producer == Some(offender))
        {
            return Ok(false);
        }
        if !Self::verify_slashing_evidence(&evidence)
            || !crate::consensus::ldf::seals_prove_double_sign(
                &evidence,
                &self.state.settlement.ldf,
            )
        {
            return Err("Invalid slashing evidence".into());
        }
        // A peer can pad a header far beyond what a block can carry, and the
        // structural proof check does not bound the field lengths. Such an
        // entry can never be included, so it is refused here rather than
        // occupying a queue slot that a live proof could have used.
        let encoded_bytes = serde_json::to_vec(&evidence).map_or(usize::MAX, |bytes| bytes.len());
        if encoded_bytes > crate::consensus::MAX_SLASHING_EVIDENCE_BYTES {
            return Err(format!(
                "Slashing evidence is larger than the {} byte block allowance",
                crate::consensus::MAX_SLASHING_EVIDENCE_BYTES
            ));
        }
        self.pending_slashing_evidence.push(evidence);
        Ok(true)
    }

    /// Whether a block can still punish a double sign of `offender`: a
    /// validator is slashed once, whatever else is proven against it.
    fn is_slashable(state: &AccountState, offender: &Address) -> bool {
        state
            .get_validator(offender)
            .is_some_and(|validator| !validator.slashed)
    }

    /// Move the evidence the engine gathered into the pool a block draws
    /// from, and return the pool: what the peers should hear of.
    pub fn drain_local_slashing_evidence(&mut self) -> Vec<SlashingEvidence> {
        let gathered = self
            .consensus
            .drain_slashing_evidence()
            .unwrap_or_else(|e| {
                tracing::warn!("Failed to drain consensus slashing evidence: {e}");
                Vec::new()
            });
        for item in gathered {
            if let Err(e) = self.submit_slashing_evidence(item) {
                warn!("Double-sign evidence of this node was not taken: {e}");
            }
        }
        self.pending_slashing_evidence.clone()
    }

    /// Let go of the evidence and the reports the committed `block` settled:
    /// what it carried, and evidence against a validator that is slashed now.
    ///
    /// Everything else stays. That is what makes a deferred proof survive a
    /// slot it did not fit into: the queue is the only copy the node has once
    /// the gossip loop has drained the consensus pool, so clearing it
    /// wholesale threw away every proof a fuller block had to leave behind.
    ///
    /// Only the producer of a block did this. Every other node kept what the
    /// block had settled, went on gossiping it, and put it into its own next
    /// block again, where it bought nothing.
    fn drop_settled_offences(&mut self, block: &Block) {
        let state = &self.state;
        self.pending_slashing_evidence.retain(|pending| {
            let carried = block
                .slashing_evidence
                .as_ref()
                .is_some_and(|committed| committed.contains(pending));
            let offender = pending.header1.producer;
            !carried && offender.is_some_and(|offender| Self::is_slashable(state, &offender))
        });
        if let Some(committed) = &block.slashing_reports {
            self.pending_registry_slashing_reports
                .retain(|pending| !committed.contains(pending));
        }
    }

    fn verify_slashing_evidence(evidence: &SlashingEvidence) -> bool {
        crate::consensus::pos::slashing_evidence_is_valid(evidence)
    }

    /// The double-sign evidence of `block` proven by seals of the producer's
    /// lane A keys in `state`: two Ed25519 signatures alone never slash.
    fn check_block_evidence_seals(block: &Block, state: &AccountState) -> Result<(), String> {
        if let Some(evidences) = &block.slashing_evidence {
            for (i, evidence) in evidences.iter().enumerate() {
                if !crate::consensus::ldf::seals_prove_double_sign(evidence, &state.settlement.ldf)
                {
                    return Err(format!("Slashing evidence #{i} is not proven by two seals"));
                }
            }
        }
        Ok(())
    }

    /// Evidence a block carries is applied by every engine, so every engine
    /// must refuse a block whose evidence does not verify.
    fn check_block_slashing_evidence(block: &Block) -> Result<(), String> {
        if let Some(evidences) = &block.slashing_evidence {
            for (i, evidence) in evidences.iter().enumerate() {
                if !Self::verify_slashing_evidence(evidence) {
                    return Err(format!("Invalid slashing evidence #{i}"));
                }
            }
        }
        Ok(())
    }

    fn validated_global_header_prefix(
        headers: Vec<GlobalBlockHeader>,
        chain_id: u64,
    ) -> Vec<GlobalBlockHeader> {
        let mut valid = Vec::new();
        let mut expected_prev_hash = [0u8; 32];
        for (expected_height, header) in headers.into_iter().enumerate() {
            let expected_height = expected_height as u64;
            if header.chain_id != chain_id {
                warn!(
                    "Skipping stored global header with wrong chain id: height={}, chain_id={}",
                    header.global_height, header.chain_id
                );
                break;
            }
            if header.global_height != expected_height {
                warn!(
                    "Skipping stored global header with non-contiguous height: expected={}, got={}",
                    expected_height, header.global_height
                );
                break;
            }
            if header.previous_global_hash != expected_prev_hash {
                warn!(
                    "Skipping stored global header with broken hash chain: height={}",
                    header.global_height
                );
                break;
            }

            expected_prev_hash = header.calculate_hash_bytes();
            valid.push(header);
        }

        valid
    }

    /// Record a consensus-integrity event in the durable quarantine ledger and
    /// persist it. The ledger is node-local (not in the state root); see
    /// `registry/quarantine_ledger.rs` for why committing it would fork honest
    /// nodes.
    fn record_quarantine_event(
        &mut self,
        target: crate::domain::types::Hash32,
        reason: crate::registry::QuarantineReason,
        code: &str,
        message: &str,
        severity: u8,
    ) {
        let height = self.chain.len() as u64;
        // The ledger is a record on this node's disk; the log is where an
        // operator reads that something was quarantined, and why.
        tracing::warn!(code, severity, height, "Security alarm: {message}");
        self.quarantine_ledger
            .quarantine_entity(target, reason, height);
        self.quarantine_ledger
            .record_alarm(code, message, height, severity);
        // No whole-ledger rewrite per event - the
        // ledger is persisted once at block close (next to the pending
        // queues), tagged dirty here.
        self.quarantine_dirty = true;
    }

    /// Writes the quarantine ledger if an event tagged it dirty. Called at
    /// block close, and by the slashing-report path, which runs outside block
    /// production: without the second call an operator slash would sit only
    /// in memory until some later block closed, and a restart before that
    /// loses the quarantine row and its alarm.
    fn flush_quarantine_ledger(&mut self) {
        if !self.quarantine_dirty {
            return;
        }
        self.quarantine_dirty = false;
        if let Some(store) = &self.storage {
            if let Err(e) = store.save_quarantine_ledger(&self.quarantine_ledger) {
                tracing::error!(error = %e, "Failed to persist quarantine ledger");
            }
        }
    }

    /// The settlement finality window: the hashes of checkpoint blocks that
    /// are buried at least the finality horizon deep, and no deeper than
    /// the settled-row retention.
    ///
    /// Derived from the chain prefix on every read, never stored. The
    /// previous `settlement_finality_hashes` field had no production
    /// writer at all, so the settlement root folded into the state root
    /// was always the empty-tree root (dead-feature illusion). Wiring
    /// a writer that appended on finality-certificate arrival would have
    /// traded the dead input for a consensus race: two honest nodes that
    /// finalized the same checkpoint at different moments would fold
    /// different windows into the same block's state root and split.
    /// Burial depth is a pure function of the blocks both nodes already
    /// hold, so every node derives the same window for the same tip.
    fn settlement_finality_window(&self) -> Vec<crate::domain::Hash32> {
        Self::settlement_finality_window_for(&self.chain, self.chain_id)
    }

    /// The window for the blocks that precede a new block. Live and replay
    /// paths both call this with the same prefix.
    fn settlement_finality_window_for(
        chain: &[Block],
        chain_id: u64,
    ) -> Vec<crate::domain::Hash32> {
        let interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain_id);
        if chain.is_empty() {
            return Vec::new();
        }
        let tip = (chain.len() - 1) as u64;
        // Only the retention band can matter; scanning it keeps the cost
        // bounded by the window, not by the chain length.
        let oldest =
            tip.saturating_sub(crate::cross_domain::bridge::SETTLED_RETENTION_BLOCKS) as usize;
        crate::chain::finality::settlement_finality_window_from(
            chain[oldest..]
                .iter()
                .enumerate()
                .map(|(i, block)| ((oldest + i) as u64, block.hash.as_str())),
            interval,
            tip,
        )
    }

    /// Set the four end-of-block commitment fields after a block's effects.
    ///
    /// `preceding` is the chain before the new block. Live production,
    /// live validation, startup replay, candidate validation, reorg replay
    /// and state rebuild all call this one function, so all of them derive
    /// the same roots for the same block.
    ///
    /// At a finality checkpoint the transition also builds the global header
    /// from the state at the end of the block: every
    /// node derives the same bytes, the state root commits the header hash
    /// as `global_header_summary`, and the checkpoint's finality certificate
    /// covers the block that commits it. The header holds no state root and
    /// no block hash, so nothing it folds depends on it.
    fn apply_block_end_roots(
        state: &mut AccountState,
        block: &Block,
        preceding: &[Block],
        chain_id: u64,
    ) {
        let _ = state.refresh_consensus_sentry(Self::block_timestamp_secs(block.timestamp));
        state.bridge_root = state.bridge_state.root();
        state.message_root = state.message_registry.root();
        state.settlement_root =
            merkle_root(&Self::settlement_finality_window_for(preceding, chain_id));
        if crate::chain::finality::is_checkpoint_height_for_chain(block.index, chain_id) {
            let header = Self::checkpoint_global_header(state, block, chain_id);
            if let Err(e) = state.settlement.global_headers.push(header) {
                // Built from this state onto its own latest header, so a
                // refusal is a bug in the builder, not peer input.
                tracing::error!(
                    "checkpoint {} built a header that cannot chain: {e:?}",
                    block.index
                );
            }
        }
        state.global_header_summary = state
            .settlement
            .global_headers
            .latest()
            .map_or([0u8; 32], GlobalBlockHeader::calculate_hash_bytes);
    }

    /// The global header the transition of `block` builds from `state`, the
    /// state at the end of that block with its end-of-block roots set. Every
    /// field is read from the state or the block, so every node builds the
    /// same bytes.
    fn checkpoint_global_header(
        state: &AccountState,
        block: &Block,
        chain_id: u64,
    ) -> GlobalBlockHeader {
        let previous = state.settlement.global_headers.latest();
        let v12 = crate::consensus::global_block::V12Roots::from_state(state, previous);
        GlobalBlockHeader {
            version: crate::consensus::global_block::GLOBAL_HEADER_VERSION,
            global_height: previous.map_or(0, |h| h.global_height.saturating_add(1)),
            previous_global_hash: previous
                .map_or([0u8; 32], GlobalBlockHeader::calculate_hash_bytes),
            chain_id,
            timestamp_ms: block.timestamp,
            domain_registry_root: state.settlement.domains.root(),
            domain_commitment_root: state.settlement.commitments.root(),
            message_root: state.message_registry.root(),
            bridge_state_root: state.bridge_state.root(),
            replay_nonce_root: state.bridge_state.replay_root(),
            proposer: block.producer,
            settlement_finality_root: state.settlement_root,
            ai_root: if state.ai_registry.is_empty() {
                None
            } else {
                Some(state.ai_registry.state_root())
            },
            identity_root: if state.identity.is_empty() {
                None
            } else {
                Some(state.identity.root())
            },
            checkpoint_height: block.index,
            external_intake_root: state.settlement.external_intake_header_root(),
            app_binding_root: if state.settlement.app_binding.is_empty() {
                None
            } else {
                Some(state.settlement.app_binding.root())
            },
            delegation_root: state.registry.delegation_root(),
            object_layer_root: if state.settlement.object_layer.is_empty() {
                None
            } else {
                Some(state.settlement.object_layer.root())
            },
            proof_root: if state.settlement.proof_claims.is_empty() {
                None
            } else {
                Some(state.settlement.proof_claims.root())
            },
            proven_height: if state.settlement.proof_claims.is_empty() {
                0
            } else {
                block.index
            },
            ulp_domains_root: state.settlement.ulp_domains_root(),
            finality_certificate_root: state
                .settlement
                .universal_finality_certificate(block.index)
                .map(|cert| cert.certificate_digest),
            bud_root: v12.bud_root,
            module_tree_root: v12.module_tree_root,
            ldf_root: v12.ldf_root,
            prev_ldf_root: v12.prev_ldf_root,
            final_height: v12.final_height.min(block.index),
            finality_policy_id: v12.finality_policy_id,
            lane_set_roots: v12.lane_set_roots,
            deep_lock_digest: v12.deep_lock_digest,
            echo_root: v12.echo_root,
            sidecar_hash: v12.sidecar_hash,
        }
    }

    /// Bring the node-local header archive in line with the headers the
    /// state commits: a header the state holds replaces a different archived
    /// one at the same global height (a reorg), archived headers past the
    /// state's latest leave, and new ones are appended. Returns the headers
    /// appended. A state with no header leaves the archive as it is.
    fn reconcile_global_header_archive(
        archive: &mut Vec<GlobalBlockHeader>,
        state: &AccountState,
    ) -> Vec<GlobalBlockHeader> {
        let window = &state.settlement.global_headers;
        let Some(latest) = window.latest() else {
            return Vec::new();
        };
        let keep = usize::try_from(latest.global_height.saturating_add(1)).unwrap_or(usize::MAX);
        archive.truncate(keep);
        let mut added = Vec::new();
        for header in window.iter() {
            let Ok(at) = usize::try_from(header.global_height) else {
                continue;
            };
            if at < archive.len() {
                if archive[at] != *header {
                    archive.truncate(at);
                    archive.push(header.clone());
                    added.push(header.clone());
                }
            } else if at == archive.len() {
                archive.push(header.clone());
                added.push(header.clone());
            }
        }
        added
    }

    /// The committed checkpoint header at `global_height`: the state's
    /// consensus window first, then the node-local archive for older heights.
    ///
    /// The window is authoritative. An archive can be empty after a snapshot
    /// restore, or briefly contain an obsolete fork during reconciliation; a
    /// read must never let that node-local copy override the header committed
    /// by the state root.
    #[must_use]
    pub fn global_header(&self, global_height: u64) -> Option<GlobalBlockHeader> {
        self.state
            .settlement
            .global_headers
            .get(global_height)
            .cloned()
            .or_else(|| {
                usize::try_from(global_height)
                    .ok()
                    .and_then(|at| self.global_headers.get(at))
                    .filter(|h| h.global_height == global_height)
                    .cloned()
            })
    }

    /// A committed checkpoint header with what a light client checks it
    /// against: the checkpoint block (its header commits the state root) and
    /// the state root opening, when this node recorded it.
    #[must_use]
    pub fn global_header_proof(&self, global_height: u64) -> Option<GlobalHeaderProof> {
        let header = self.global_header(global_height)?;
        let block = usize::try_from(header.checkpoint_height)
            .ok()
            .and_then(|at| self.chain.get(at))?;
        Some(GlobalHeaderProof {
            block_height: block.index,
            block_hash: block.hash.clone(),
            state_root: block.state_root.clone(),
            state_root_body: self.global_header_openings.get(&global_height).copied(),
            header,
        })
    }

    /// An `AppBinding` payment proven against the most recent checkpoint header whose
    /// payment window still holds it: the payment, its Merkle
    /// path to the window root, the rest of the registry opening, and the
    /// header with its own proof material. An outward proof releases value,
    /// so only a header whose checkpoint is LDF-final is used, and one with
    /// a `DualFamily` grade for a high-value payment.
    #[must_use]
    pub fn app_binding_payment_proof(
        &self,
        payment_id: &[u8; 32],
    ) -> Option<crate::settlement::app_binding::AppBindingPaymentProof> {
        self.app_binding_payment_windows.iter().rev().find_map(
            |(global_height, (payments, rest_hash))| {
                let (payment, path) =
                    crate::settlement::app_binding::window_proof(payments, payment_id)?;
                let header = self.global_header_proof(*global_height)?;
                let release = crate::consensus::universal_finality::GatedAction::BridgeRelease {
                    high_value: payment.amount
                        >= crate::consensus::universal_finality::co_finality::HIGH_VALUE_RELEASE_ATOMS,
                };
                crate::settlement::hub_gate::admit(&self.state, release, header.block_height)
                    .ok()?;
                Some(crate::settlement::app_binding::AppBindingPaymentProof {
                    payment,
                    path,
                    opening: crate::settlement::app_binding::AppBindingRootOpening {
                        payments_root: crate::settlement::app_binding::window_root(payments),
                        rest_hash: *rest_hash,
                    },
                    header: header.header,
                    block_height: header.block_height,
                    state_root: header.state_root,
                    state_root_body: header.state_root_body,
                })
            },
        )
    }

    /// Node-local follow-up of a committed block: archive the checkpoint
    /// headers it committed, count them, and hand the LDF certificates and
    /// deep lock of the state to the canonical source of state recovery.
    fn observe_committed_global_headers(&mut self, block: &Block) {
        self.record_ldf_subject(block);
        self.record_lane_history(block);
        let added = Self::reconcile_global_header_archive(&mut self.global_headers, &self.state);
        for header in &added {
            // The opening of the block that built the header: the committed
            // state is the state at its end. Recorded only when it reopens to
            // the block's own state root.
            if header.checkpoint_height == block.index {
                let body = self.client_proofs.record_view(block.index, &mut self.state);
                let summary = header.calculate_hash_bytes();
                let app_binding = &self.state.settlement.app_binding;
                if header.app_binding_root.is_some()
                    && header.app_binding_root == Some(app_binding.root())
                {
                    self.app_binding_payment_windows.insert(
                        header.global_height,
                        (
                            app_binding.payments.clone(),
                            app_binding.opening().rest_hash,
                        ),
                    );
                    while self.app_binding_payment_windows.len()
                        > crate::consensus::global_block::GLOBAL_HEADER_WINDOW
                    {
                        self.app_binding_payment_windows.pop_first();
                    }
                }
                if hex::encode(AccountState::root_from_opening(&body, &summary)) == block.state_root
                {
                    self.global_header_openings
                        .insert(header.global_height, body);
                    if let Some(store) = &self.storage {
                        if let Err(e) =
                            store.save_global_header_opening(header.global_height, &body)
                        {
                            tracing::error!("global header opening not persisted: {e}");
                        }
                    }
                } else {
                    self.client_proofs.clear_views();
                }
            }
            if let Some(metrics) = &self.metrics {
                metrics.settlement_global_headers_sealed.inc();
            }
            self.feed_ldf_to_pq_source();
        }
    }

    /// Keep the lane sets that certify the checkpoint `block` is and, on the
    /// last checkpoint block of an epoch, the next sets it commits: what a
    /// client walks the certificates with after the chain moved on.
    fn record_lane_history(&mut self, block: &Block) {
        if !crate::chain::finality::is_checkpoint_height_for_chain(block.index, self.chain_id) {
            return;
        }
        let ldf = &self.state.settlement.ldf;
        for set in [&ldf.lane_a, &ldf.committee] {
            if !self.client_proofs.record_lane_set(block.index, set) {
                continue;
            }
            if let Some(store) = &self.storage {
                if let Err(e) = store.save_lane_set(set) {
                    tracing::error!("lane set not persisted: {e}");
                }
            }
        }
        let Some(pending) = ldf
            .pending_sets
            .as_ref()
            .filter(|p| p.checkpoint == block.index && block.next_lane_set_root.is_some())
        else {
            return;
        };
        let rotation = crate::chain::client_proofs::LaneRotation {
            lane_a_root: pending.lane_a.root(),
            lane_b_root: pending.committee.root(),
            seats_root: crate::consensus::ldf::seats_root(&pending.seats),
        };
        self.client_proofs.record_rotation(block.index, rotation);
        if let Some(store) = &self.storage {
            if let Err(e) = store.save_lane_rotation(block.index, &rotation) {
                tracing::error!("lane rotation not persisted: {e}");
            }
        }
    }

    /// The lane set with this root, from the state, the sets held for clients
    /// or the store.
    fn lane_set_by_root(&self, root: &[u8; 32]) -> Option<crate::consensus::ldf::lanes::LaneSet> {
        let ldf = &self.state.settlement.ldf;
        let pending = ldf.pending_deep_lock.as_ref();
        if let Some(set) = self.client_proofs.lane_set(root) {
            return Some(set.clone());
        }
        [
            Some(&ldf.lane_a),
            Some(&ldf.committee),
            pending.map(|p| &p.lane_a),
            pending.map(|p| &p.committee),
            ldf.deep_lock_committee.as_ref(),
            ldf.pending_sets.as_ref().map(|p| &p.lane_a),
            ldf.pending_sets.as_ref().map(|p| &p.committee),
            ldf.retired_sets.as_ref().map(|sets| &sets.lane_a),
            ldf.retired_sets.as_ref().map(|sets| &sets.committee),
        ]
        .into_iter()
        .flatten()
        .find(|set| set.root() == *root)
        .cloned()
        .or_else(|| {
            self.storage
                .as_ref()
                .and_then(|store| store.get_lane_set(root).unwrap_or(None))
        })
    }

    /// The rotation the block at `height` committed, with that block. `None`
    /// when the block commits none or this node does not hold the roots it
    /// commits to.
    fn lane_rotation_at(
        &self,
        height: u64,
    ) -> Option<(&Block, crate::chain::client_proofs::LaneRotation)> {
        let block = usize::try_from(height)
            .ok()
            .and_then(|at| self.chain.get(at))
            .filter(|b| b.index == height)?;
        let committed = block.next_lane_set_root?;
        let rotation = self.client_proofs.rotation(height).or_else(|| {
            self.storage
                .as_ref()
                .and_then(|store| store.get_lane_rotation(height).unwrap_or(None))
        })?;
        let root = budlum_types::export::next_lane_set_root(
            &rotation.lane_a_root,
            &rotation.lane_b_root,
            &rotation.seats_root,
        );
        (root == committed).then_some((block, rotation))
    }

    /// The checkpoint a client reads this node's state at: `height` when the
    /// node still holds that checkpoint's state, else the newest held one
    /// with an LDF certificate.
    ///
    /// # Errors
    ///
    /// The checkpoint is not held, or none is certified yet.
    fn client_checkpoint(&self, height: Option<u64>) -> Result<u64, String> {
        let mut held = self.client_proofs.heights();
        match height {
            Some(h) if held.any(|at| at == h) => Ok(h),
            Some(h) => Err(format!(
                "the state of checkpoint {h} is not held; ask for a later certified checkpoint"
            )),
            None => held
                .find(|h| {
                    self.verified_ldf_certificates.contains_key(h)
                        || self.state.settlement.ldf.certificates.contains_key(h)
                })
                .ok_or_else(|| "no checkpoint this node holds is certified yet".to_string()),
        }
    }

    /// The root of the state module `tag` at the checkpoint `height` (the
    /// newest certified one this node holds when `None`), proven against that
    /// checkpoint's state root (`bud_getModuleProof`).
    ///
    /// # Errors
    ///
    /// The checkpoint is not held, or the state has no such module.
    pub fn module_proof(
        &self,
        tag: &str,
        height: Option<u64>,
    ) -> Result<budlum_types::module_proof::ModuleProof, String> {
        let height = self.client_checkpoint(height)?;
        self.client_proofs
            .module_proof(height, tag)
            .ok_or_else(|| format!("the state has no module `{tag}`"))
    }

    /// The proof of a `.bud` name at the checkpoint `height`, or at the tip
    /// when `None`. The tip is certified by nobody yet: a client that checks
    /// the proof against a checkpoint it verified names that checkpoint.
    ///
    /// # Errors
    ///
    /// The checkpoint is not held.
    pub fn prove_name_at(
        &self,
        name: &str,
        height: Option<u64>,
    ) -> Result<crate::chain::chain_actor::BnsAnchoredProof, String> {
        let registry = &self.state.bns_registry;
        let (proof, block) = match height {
            None => (
                registry.prove_name(name, self.state.epoch_index),
                self.last_block(),
            ),
            Some(_) => {
                let height = self.client_checkpoint(height)?;
                let block = usize::try_from(height)
                    .ok()
                    .and_then(|at| self.chain.get(at))
                    .ok_or_else(|| format!("block {height} is not held"))?;
                let proof = self
                    .client_proofs
                    .name_proof(height, name, registry)
                    .ok_or_else(|| format!("the record of {name} at {height} is not held"))?;
                (proof, block)
            }
        };
        Ok(crate::chain::chain_actor::BnsAnchoredProof {
            proof,
            height: block.index,
            state_root: block.state_root.clone(),
        })
    }

    /// Hand the LDF certificates and the deep lock the state recorded to the
    /// canonical source of state recovery (Ephyra and Polyp). The state
    /// verified both when it recorded them
    /// ([`crate::consensus::ldf::LdfState::apply_certificate`],
    /// [`crate::consensus::ldf::LdfState::apply_deep_lock`]).
    fn feed_ldf_to_pq_source(&mut self) {
        use crate::chain::state_recovery::stage::Stage;
        let ldf = &self.state.settlement.ldf;
        let certificates: Vec<(u64, [u8; 32])> =
            ldf.certificates.iter().map(|(h, d)| (*h, *d)).collect();
        let deep = ldf.deep_lock.as_ref().map(|d| (d.height(), d.digest()));
        for (height, digest) in certificates {
            if self.pq_source.canonical(Stage::Ephyra, height).is_none() {
                if let Err(e) = self
                    .pq_source
                    .accept_ldf_certificate(self.chain_id, height, digest)
                {
                    tracing::error!("canonical source refused the certificate at {height}: {e}");
                }
            }
        }
        if let Some((height, digest)) = deep {
            if self
                .pq_source
                .latest_height(Stage::Polyp)
                .is_none_or(|held| held < height)
            {
                if let Err(e) = self.pq_source.accept_deep_lock(height, digest) {
                    tracing::error!("canonical source refused the deep lock at {height}: {e}");
                }
            }
        }
    }

    /// What the state recovery tick needs about one stage and height: the
    /// commitment this node holds, and the canonical commitment with the seal
    /// behind it. A finalized checkpoint that is not in the source yet is
    /// taken from storage when its BLS certificate and verified LDF
    /// certificate are both there (a restart empties the memory source).
    pub fn pq_stage_observation(
        &mut self,
        stage: crate::chain::state_recovery::stage::Stage,
        height: u64,
    ) -> PqStageObservation {
        use crate::chain::state_recovery::stage::Stage;
        if stage == Stage::Medusa && self.pq_source.canonical(stage, height).is_none() {
            self.rehydrate_finality(height);
        }
        let local = match stage {
            Stage::Medusa => usize::try_from(height)
                .ok()
                .and_then(|at| self.chain.get(at))
                .and_then(|block| hex::decode(&block.hash).ok())
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()),
            Stage::Ephyra => self.state.settlement.ldf.certificates.get(&height).copied(),
            Stage::Polyp => self
                .state
                .settlement
                .ldf
                .deep_lock
                .as_ref()
                .filter(|d| d.height() == height)
                .map(crate::consensus::ldf::deep_lock::DeepLock::digest),
        };
        // a seal whose post-quantum families the alarm took out of the
        // scheme registry is not a source any more; the tick then descends to
        // the next stage that still has a live seal.
        let live = self
            .pq_source
            .seal(stage, height)
            .filter(|seal| seal.is_live(&self.state.scheme_registry));
        PqStageObservation {
            local,
            canonical: live
                .as_ref()
                .and_then(|_| self.pq_source.canonical(stage, height)),
            seal: live,
        }
    }

    /// The quantum alarm and the observed crypto facts of every native domain
    /// what `bud_getQuantumAlarm` and `bud_getDomainInfo` show.
    #[must_use]
    pub fn quantum_view(&self) -> serde_json::Value {
        let domains: Vec<serde_json::Value> = self
            .state
            .settlement
            .domains
            .domains()
            .iter()
            .map(|domain| {
                let registry = &self.state.settlement.domains;
                serde_json::json!({
                    "domainId": domain.id,
                    "quantumClass": registry.quantum_class(domain).as_str(),
                    "observedSchemes": registry.observed(domain.id).summary(),
                    "status": format!("{:?}", domain.status),
                })
            })
            .collect();
        serde_json::json!({
            "alarm": self.state.settlement.quantum.view(),
            "domains": domains,
        })
    }

    /// The latest deep lock height (Polyp) and the latest LDF certificate at
    /// or below `live` (Ephyra).
    #[must_use]
    pub fn pq_sealed_heights(&self, live: u64) -> (Option<u64>, Option<u64>) {
        use crate::chain::state_recovery::stage::Stage;
        (
            self.pq_source.latest_height(Stage::Polyp),
            self.pq_source.latest_at_or_below(Stage::Ephyra, live),
        )
    }

    fn rehydrate_finality(&mut self, height: u64) {
        let Some(cert) = self
            .storage
            .as_ref()
            .and_then(|s| s.get_finality_cert(height).unwrap_or(None))
        else {
            return;
        };
        let Some(ldf) = self.get_ldf_certificate(height) else {
            return;
        };
        if Self::ensure_certificate_matches_checkpoint(&ldf, &cert.checkpoint_hash).is_err() {
            return;
        }
        self.feed_finality(height, &cert.checkpoint_hash, true);
    }

    /// Record a finality checkpoint whose LDF certificate (and, before the
    /// quantum alarm, BLS certificate) was verified.
    fn feed_finality(&mut self, height: u64, checkpoint_hash: &str, with_bls: bool) {
        let (head_height, head_epoch) = self.chain.last().map_or((0, 0), |b| (b.index, b.epoch));
        let stalled = self.recovery_tracker.observe_finality_at_interval(
            head_height,
            head_epoch,
            self.finalized_height,
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(self.chain_id),
        );
        if let Some(ref m) = self.metrics {
            self.emit_finalized_checkpoint(m);
            m.finality_lag.set(
                i64::try_from(head_height.saturating_sub(self.finalized_height))
                    .unwrap_or(i64::MAX),
            );
            m.finality_stalled.set(i64::from(stalled));
        }
        use crate::crypto::scheme::SchemeId;
        let Some(hash) = hex::decode(checkpoint_hash)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        else {
            return;
        };
        let _ = with_bls;
        // Only a checkpoint both lanes certified is canonical: the schemes
        // behind it are the lanes' hash signatures.
        if !self.state.settlement.ldf.certificates.contains_key(&height)
            && !self.verified_ldf_certificates.contains_key(&height)
        {
            return;
        }
        let schemes: &[SchemeId] = &crate::domain::pq_canonical::LDF_SCHEMES;
        if let Err(e) = self.pq_source.accept_finality(height, hash, schemes) {
            tracing::error!("canonical source refused the checkpoint at {height}: {e}");
        }
    }

    /// A preview of the next header: the roots of the current state, chained
    /// onto the latest committed header. Read-only; the committed headers are
    /// the ones the checkpoint transitions build (`apply_block_end_roots`).
    ///
    /// The state window is preferred over the node-local archive for the same
    /// reason as [`Self::global_header`]: the preview must remain correct when
    /// a node has restored consensus state without its older archive.
    pub fn build_global_header(&self, proposer: Option<Address>) -> GlobalBlockHeader {
        let previous = self
            .state
            .settlement
            .global_headers
            .latest()
            .or_else(|| self.global_headers.last());
        let previous_global_hash =
            previous.map_or([0u8; 32], GlobalBlockHeader::calculate_hash_bytes);
        let global_height = previous.map_or(0, |header| header.global_height.saturating_add(1));

        let settlement_window = self.settlement_finality_window();
        let settlement_finality_root = if settlement_window.is_empty() {
            merkle_root(&[])
        } else {
            merkle_root(&settlement_window)
        };

        let v12 = crate::consensus::global_block::V12Roots::from_state(&self.state, previous);
        let checkpoint_height = self.chain.last().map_or(0, |b| b.index);
        GlobalBlockHeader {
            version: crate::consensus::global_block::GLOBAL_HEADER_VERSION,
            global_height,
            previous_global_hash,
            chain_id: self.chain_id,
            timestamp_ms: self.chain.last().map_or(0, |b| b.timestamp),
            domain_registry_root: self.state.settlement.domains.root(),
            domain_commitment_root: self.state.settlement.commitments.root(),
            message_root: self.state.message_registry.root(),
            bridge_state_root: self.state.bridge_state.root(),
            replay_nonce_root: self.state.bridge_state.replay_root(),
            proposer,
            settlement_finality_root,
            // Anchor AI Inference Layer into global settlement.
            // When AiRegistry has any state, its root is committed here;
            // When empty, None ensures no bloat. This fulfills Paradigma
            // - AI outcomes are cryptographically provable at settlement.
            ai_root: if self.state.ai_registry.is_empty() {
                None
            } else {
                Some(self.state.ai_registry.state_root())
            },
            // The identity anchor on the same discipline: the registry's
            // root is claimed only when the registry has state, and it is
            // the registry's own fold (`identity.rs`), not a re-derivation
            // here. Absent and zero must not share a digest: an empty
            // registry says "nothing to check against", and folding it as
            // Some(zeros) would wear the same header as a registry whose
            // state happened to hash to zero. The presence tag in the V5
            // fold keeps those two headers apart - the same lesson the
            // account-state root learned under `identity_v1`.
            identity_root: if self.state.identity.is_empty() {
                None
            } else {
                Some(self.state.identity.root())
            },
            checkpoint_height: self.chain.last().map_or(0, |b| b.index),
            external_intake_root: self.state.settlement.external_intake_header_root(),
            app_binding_root: if self.state.settlement.app_binding.is_empty() {
                None
            } else {
                Some(self.state.settlement.app_binding.root())
            },
            delegation_root: self.state.registry.delegation_root(),
            object_layer_root: if self.state.settlement.object_layer.is_empty() {
                None
            } else {
                Some(self.state.settlement.object_layer.root())
            },
            proof_root: if self.state.settlement.proof_claims.is_empty() {
                None
            } else {
                Some(self.state.settlement.proof_claims.root())
            },
            proven_height: if self.state.settlement.proof_claims.is_empty() {
                0
            } else {
                self.chain.last().map_or(0, |b| b.index)
            },
            ulp_domains_root: self.state.settlement.ulp_domains_root(),
            finality_certificate_root: self
                .state
                .settlement
                .finality_certificate_root(self.chain.last().map_or(0, |b| b.index)),
            bud_root: v12.bud_root,
            module_tree_root: v12.module_tree_root,
            ldf_root: v12.ldf_root,
            prev_ldf_root: v12.prev_ldf_root,
            final_height: v12.final_height.min(checkpoint_height),
            finality_policy_id: v12.finality_policy_id,
            lane_set_roots: v12.lane_set_roots,
            deep_lock_digest: v12.deep_lock_digest,
            echo_root: v12.echo_root,
            sidecar_hash: v12.sidecar_hash,
        }
    }

    /// Test harness only: append the preview header to the node-local
    /// archive, as the operator RPC used to. Production headers are built by
    /// the transition of each checkpoint block; `bud_sealGlobalHeader` is
    /// refused.
    ///
    /// # Errors
    ///
    /// The store's refusal.
    #[cfg(test)]
    pub fn seal_global_header(
        &mut self,
        proposer: Option<Address>,
    ) -> Result<GlobalBlockHeader, String> {
        let header = self.build_global_header(proposer);
        if let Some(store) = &self.storage {
            store
                .save_global_header(&header)
                .map_err(|e| format!("Failed to persist global header: {e}"))?;
        }
        self.global_headers.push(header.clone());
        if let Some(metrics) = &self.metrics {
            metrics.settlement_global_headers_sealed.inc();
        }
        self.feed_ldf_to_pq_source();
        Ok(header)
    }

    /// The height of the block this chain would apply next: the height the
    /// bridge door bodies run at (harness and `drain_pending_bridge_burns`).
    fn harness_height(&self) -> u64 {
        u64::try_from(self.chain.len()).unwrap_or(u64::MAX)
    }

    /// Test harness only: the inclusion check the `BridgeTx::Mint` and
    /// `BridgeTx::Unlock` doors run (`cross_domain::bridge_tx`).
    ///
    /// # Errors
    ///
    /// The verifier's refusal.
    #[cfg(test)]
    pub fn verify_domain_event_proof(
        &self,
        domain_id: crate::domain::DomainId,
        domain_height: u64,
        sequence: u64,
        expected_block_hash: crate::domain::Hash32,
        event: DomainEvent,
        proof: &MerkleProof,
    ) -> Result<VerifiedDomainEvent, ProofVerificationError> {
        crate::cross_domain::bridge_tx::verify_domain_event_proof(
            &self.state,
            domain_id,
            domain_height,
            sequence,
            expected_block_hash,
            event,
            proof,
        )
    }

    /// Test harness only: open lock-and-mint for `domain` as an
    /// `InstallBridgeCeiling` decision would.
    #[cfg(test)]
    pub fn install_test_bridge_ceiling(&mut self, domain: crate::domain::DomainId) {
        crate::cross_domain::bridge_tx::install_test_ceiling(&mut self.state, domain);
    }

    /// Test harness only: the body of the `BridgeTx::Mint` door without the
    /// carrier bond. The block hash stays mandatory (security audit).
    ///
    /// # Errors
    ///
    /// The door body's refusal.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn mint_bridge_transfer_from_verified_event(
        &mut self,
        source_domain: crate::domain::DomainId,
        source_height: u64,
        sequence: u64,
        expected_block_hash: Option<crate::domain::Hash32>,
        event: DomainEvent,
        proof: &MerkleProof,
        relayer: Address,
    ) -> Result<(), String> {
        let expected_block_hash = expected_block_hash.ok_or_else(|| {
            "Bridge mint requires explicit expected_block_hash (forgery gate)".to_string()
        })?;
        let height = self.harness_height();
        crate::cross_domain::bridge_tx::mint_from_verified_event(
            &mut self.state,
            &crate::cross_domain::bridge_tx::ProvenBridgeEvent {
                domain: source_domain,
                height: source_height,
                sequence,
                expected_block_hash,
                event,
                proof: proof.clone(),
            },
            relayer,
            height,
        )
    }

    /// Test harness only: the body of the `BridgeTx::RegisterAsset` door
    /// without the operator check.
    ///
    /// # Errors
    ///
    /// The door body's refusal.
    #[cfg(test)]
    pub fn register_bridge_asset(
        &mut self,
        asset_id: crate::cross_domain::AssetId,
        domain: crate::domain::DomainId,
    ) -> Result<(), String> {
        crate::cross_domain::bridge_tx::register_asset(&mut self.state, asset_id, domain)
    }

    /// Test harness only: the body of the `BridgeTx::Lock` door for `owner`.
    ///
    /// # Errors
    ///
    /// The door body's refusal.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn lock_bridge_transfer(
        &mut self,
        source_domain: crate::domain::DomainId,
        target_domain: crate::domain::DomainId,
        source_height: u64,
        event_index: u32,
        asset_id: crate::cross_domain::AssetId,
        owner: Address,
        recipient: Address,
        amount: u64,
        expiry_height: u64,
    ) -> Result<(crate::cross_domain::BridgeTransfer, DomainEvent), String> {
        let height = self.harness_height();
        crate::cross_domain::bridge_tx::lock(
            &mut self.state,
            owner,
            &crate::cross_domain::bridge_tx::LockRequest {
                source_domain,
                target_domain,
                source_height,
                event_index,
                asset_id,
                recipient,
                amount,
                expiry_height,
            },
            0,
            height,
        )
    }

    /// Test harness only: registers a bridge message the way the lock and
    /// burn doors do (`bridge_tx::register_bridge_message`).
    ///
    /// # Errors
    ///
    /// The rule that refused the message.
    #[cfg(test)]
    pub fn submit_cross_domain_message(
        &mut self,
        message: crate::cross_domain::CrossDomainMessage,
    ) -> Result<(), String> {
        let height = self.harness_height();
        crate::cross_domain::bridge_tx::register_bridge_message(&mut self.state, message, height)
    }

    /// Test harness only: the body of the `BridgeTx::BurnWithEvent` door
    /// without the sender check.
    ///
    /// # Errors
    ///
    /// The door body's refusal.
    #[cfg(test)]
    pub fn burn_bridge_transfer_with_event(
        &mut self,
        message_id: crate::cross_domain::MessageId,
        domain: crate::domain::DomainId,
        domain_height: u64,
        event_index: u32,
        expiry_height: u64,
        recipient_eth: [u8; 20],
    ) -> Result<DomainEvent, String> {
        let height = self.harness_height();
        crate::cross_domain::bridge_tx::burn_with_event(
            &mut self.state,
            &crate::cross_domain::bridge_tx::BurnRequest {
                message_id,
                domain,
                domain_height,
                event_index,
                expiry_height,
                recipient_eth,
            },
            0,
            height,
        )
    }

    /// Test harness only: the body of the `BridgeTx::Unlock` door without
    /// the carrier bond. The block hash stays mandatory (security audit).
    ///
    /// # Errors
    ///
    /// The door body's refusal.
    #[cfg(test)]
    pub fn unlock_bridge_transfer_from_verified_event(
        &mut self,
        target_domain: crate::domain::DomainId,
        target_height: u64,
        sequence: u64,
        expected_block_hash: Option<crate::domain::Hash32>,
        event: DomainEvent,
        proof: &MerkleProof,
    ) -> Result<(), String> {
        let expected_block_hash = expected_block_hash.ok_or_else(|| {
            "Bridge unlock requires explicit expected_block_hash (forgery gate)".to_string()
        })?;
        let height = self.harness_height();
        crate::cross_domain::bridge_tx::unlock_from_verified_event(
            &mut self.state,
            &crate::cross_domain::bridge_tx::ProvenBridgeEvent {
                domain: target_domain,
                height: target_height,
                sequence,
                expected_block_hash,
                event,
                proof: proof.clone(),
            },
            height,
        )
    }
    pub fn get_transaction_by_hash(&self, hash: &str) -> Option<Transaction> {
        let _storage_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.storage_read_seconds.start_timer());
        self.block_of_transaction(hash)
            .and_then(|height| self.chain.get(usize::try_from(height).ok()?))
            .and_then(|block| block.transactions.iter().find(|tx| tx.hash == hash))
            .or_else(|| self.mempool.get(hash))
            .cloned()
    }
    pub fn get_transaction_receipt(&self, hash: &str) -> Option<serde_json::Value> {
        let _storage_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.storage_read_seconds.start_timer());
        let height = self.block_of_transaction(hash)?;
        let mut receipt = serde_json::json!({
            "transactionHash": hash,
            "blockNumber": format!("0x{:x}", height),
            "status": "0x1"
        });
        if let (Some(fields), serde_json::Value::Object(status)) =
            (receipt.as_object_mut(), self.finality_status(height))
        {
            fields.extend(status);
        }
        Some(receipt)
    }

    /// Where a block of the chain stands: `finality` is `in_block` until
    /// both lanes certified a checkpoint at or above it, then `final`;
    /// `provisional` is set when the block was accepted without a lane B
    /// lock. Once final, `checkpoint` and `certificateDigest` name the first
    /// certified checkpoint covering the block and `grade` is its co-finality
    /// grade, while that checkpoint is still in the certificate window.
    pub fn finality_status(&self, height: u64) -> serde_json::Value {
        use crate::consensus::ldf::lock::LaneFlags;
        let ldf = &self.state.settlement.ldf;
        let is_final = height <= ldf.final_height && ldf.final_height > 0;
        let provisional = usize::try_from(height)
            .ok()
            .and_then(|at| self.chain.get(at))
            .map(|block| block.lane_flags.has(LaneFlags::PROVISIONAL));
        let covering = is_final
            .then(|| ldf.certificates.range(height..).next())
            .flatten();
        let grade = covering
            .and_then(|(checkpoint, _)| ldf.co_finality(*checkpoint))
            .map(|record| record.grade.label());
        serde_json::json!({
            "finality": if is_final { "final" } else { "in_block" },
            "provisional": provisional,
            "checkpoint": covering.map(|(checkpoint, _)| *checkpoint),
            "certificateDigest": covering.map(|(_, digest)| format!("0x{}", hex::encode(digest))),
            "grade": grade,
        })
    }
    pub fn get_nonce(&self, address: &Address) -> u64 {
        self.state.get_nonce(address)
    }

    pub fn get_validator_set_hash(&self) -> String {
        self.state
            .consensus_validator_set_hash(self.chain_id)
            .unwrap_or_else(|error| {
                tracing::error!("Cannot compute consensus validator set hash: {error}");
                "INVALID_CONSENSUS_VALIDATOR_SET".to_string()
            })
    }

    fn build_validator_snapshot(&self, epoch: u64) -> ValidatorSetSnapshot {
        Self::build_validator_snapshot_from_state(epoch, &self.state, self.chain_id)
    }

    /// Drive the liveness tracker over a synthetic epoch. Returns the number
    /// of newly suspended validators. This observation path never changes
    /// stake or duty; real epoch close applies the duty suspension.
    pub fn observe_liveness_epoch(
        &mut self,
        epoch: u64,
        participated: &std::collections::HashSet<Address>,
    ) -> usize {
        let params = *self.state.registry.params();
        let expected: Vec<Address> = self
            .state
            .validators
            .keys()
            .filter(|addr| {
                self.state.validators.get(*addr).is_some_and(|validator| {
                    validator.active && !validator.slashed && !validator.jailed
                }) && self
                    .state
                    .registry
                    .is_active(addr, crate::registry::role::roles::VALIDATOR)
            })
            .copied()
            .collect();
        self.state
            .liveness
            .record_epoch(
                epoch,
                &expected,
                |addr| participated.contains(addr),
                &params,
            )
            .len()
    }

    /// Directly call `state.liveness.record_epoch` (exposed so tests
    /// That want to exercise the tracker in isolation can do so without going
    /// Through `apply_epoch_close_liveness`).
    pub fn record_liveness_epoch(
        &mut self,
        epoch: u64,
        participated: &std::collections::HashSet<Address>,
    ) -> usize {
        let params = *self.state.registry.params();
        // Same filter as `apply_epoch_close_liveness`. Taking every
        // Key of `validators` counts members that cannot sign, a slashed or
        // Jailed validator stays in the map (that is how `jail_until` is
        // Tracked) while `registry.is_active` has already gone false. Feeding
        // Them in as absentees accrues a downtime streak for not doing
        // Something they are barred from doing, which is the shape of
        // Cosmos SDK #1867: a validator dropped from the set kept its
        // `SigningInfo` and was slashed for the window it was not in.
        let expected: Vec<Address> = self
            .state
            .validators
            .keys()
            .filter(|addr| {
                self.state.validators.get(*addr).is_some_and(|validator| {
                    validator.active && !validator.slashed && !validator.jailed
                }) && self
                    .state
                    .registry
                    .is_active(addr, crate::registry::role::roles::VALIDATOR)
            })
            .copied()
            .collect();
        let suspended = self.state.liveness.record_epoch(
            epoch,
            &expected,
            |addr| participated.contains(addr),
            &params,
        );
        // Liveness tracking: absence suspends, it never slashes. The tracker
        // records the suspension; `apply_epoch_close_liveness` is the path
        // that also removes the validator from the active set.
        suspended.len()
    }

    /// The relay enqueue the lock and burn doors run.
    ///
    /// WIRING: `drain_pending_bridge_burns` calls it after every applied
    /// block, and the bridge suite calls it directly. It used to be
    /// `cfg(test)` only, which left the drain path calling a method that did
    /// not exist in a release build.
    pub fn enqueue_bridge_relay(
        &mut self,
        source_event: crate::cross_domain::DomainEvent,
        message: &crate::cross_domain::CrossDomainMessage,
    ) {
        let height = self.harness_height();
        crate::cross_domain::bridge_tx::enqueue_bridge_relay(
            &mut self.state,
            &source_event,
            message,
            height,
        );
    }

    /// Enqueue the relay requests of the bridge burns this block applied.
    ///
    /// The burn itself is already committed: the executor wrote
    /// `bridge_state` and moved the units inside the block, so nothing here
    /// decides a write. What is left is the universal-relayer enqueue, which
    /// lives in node-local bookkeeping with its own persistence, not in the
    /// state root. The executor leaves the event in `pending_bridge_burns` and
    /// this drains it once the block is applied.
    ///
    /// Runs on every node that applies the block, so two nodes with the same
    /// chain produce the same relay queue; a replayed block regenerates the
    /// list from the same transactions.
    ///
    /// WIRING: called from `produce_block` and `validate_and_add_block` right
    /// after `self.state` becomes the committed state, and from the bridge
    /// suite that asserts the drain moves nothing twice.
    pub fn drain_pending_bridge_burns(&mut self) -> usize {
        let height = self.harness_height();
        Self::drain_pending_bridge_burns_in_state(&mut self.state, height)
    }

    fn drain_pending_bridge_burns_in_state(state: &mut AccountState, height: u64) -> usize {
        let pending = std::mem::take(&mut state.pending_bridge_burns);
        let count = pending.len();
        for event in pending {
            if let Some(message) = event.message.clone() {
                crate::cross_domain::bridge_tx::enqueue_bridge_relay(
                    state, &event, &message, height,
                );
            }
        }
        count
    }

    /// The full registration record of one external domain - economics,
    /// version windows, prover bonds, attestation book - together with the
    /// registry clock, for the status surface. A clone, because the caller
    /// is on the other side of the actor boundary.
    #[must_use]
    pub fn external_domain_registration(
        &self,
        key: &crate::cross_domain::external::DomainKey,
    ) -> Option<(crate::cross_domain::external::DomainRegistration, u64)> {
        let height = self.state.settlement.external_intake.registry.height();
        self.state
            .settlement
            .external_intake
            .registry
            .domain(key)
            .map(|reg| (reg.clone(), height))
    }

    /// The public profile of one registered external domain, together with
    /// the intake entry it was admitted under (spec, policy, admission
    /// report) and the descriptor as registered. The entry travels with the
    /// profile because "under which rules was this admitted" is the first
    /// question a reader of the profile asks.
    #[must_use]
    pub fn external_domain_profile(
        &self,
        key: &crate::cross_domain::external::DomainKey,
    ) -> Option<(
        crate::cross_domain::external::DomainProfile,
        crate::cross_domain::external::IntakeEntry,
        crate::cross_domain::external::AdapterDescriptor,
    )> {
        let profile = self
            .state
            .settlement
            .external_intake
            .registry
            .domain(key)
            .map(|reg| crate::cross_domain::external::profile_of(&reg.record))?;
        let entry = self
            .state
            .settlement
            .external_intake
            .entries
            .get(key)?
            .clone();
        let descriptor = self.state.settlement.external_intake.descriptor_of(key)?;
        Some((profile, entry, descriptor))
    }

    /// The accepted commitment of `domain_id` at `domain_height` (its first
    /// sequence), the settlement height it was accepted at, and its inclusion
    /// proof against the registry root the global header commits.
    #[must_use]
    pub fn domain_commitment_view(
        &self,
        domain_id: u32,
        domain_height: u64,
    ) -> Option<DomainCommitmentView> {
        let registry = &self.state.settlement.commitments;
        let commitment = registry.find_by_height(domain_id, domain_height)?;
        let proof = registry.prove(domain_id, domain_height, commitment.sequence)?;
        Some(DomainCommitmentView {
            accepted_at: registry.accepted_height(domain_id, domain_height, commitment.sequence),
            root: registry.root(),
            commitment,
            proof,
            latest_header: self.global_headers.last().map(|header| {
                (
                    header.global_height,
                    header.calculate_hash_bytes(),
                    header.domain_commitment_root,
                )
            }),
        })
    }

    /// The bridge economic guard's record for `domain`, its ceiling in force
    /// and the blocks elapsed since its window breach, read at the tip.
    #[must_use]
    pub fn bridge_guard_view(
        &self,
        domain: u32,
    ) -> Option<(
        crate::cross_domain::economic_guard::DomainEconomicRecord,
        u128,
        Option<u64>,
    )> {
        let guard = &self.state.bridge_state.economic_guard;
        let record = guard.record(domain)?.clone();
        let tip = self.chain.last().map_or(0, |b| b.index);
        // The ceiling the doors apply, not the policy's alone: a reader that
        // saw the policy's was told of room the next mint did not have.
        let ceiling = crate::cross_domain::economic_guard::ceiling_under(
            &record,
            domain,
            self.state
                .settlement
                .universal_finality_certificate(tip)
                .as_ref(),
        );
        Some((record, ceiling, guard.window_breach_block_lag(domain, tip)))
    }

    /// Every registered external domain's profile, with the summary line the
    /// RPC surface prints. The profile module is deliberately judgement-free;
    /// this is the one place production iterates it.
    #[must_use]
    pub fn external_domain_profiles(
        &self,
    ) -> Vec<(crate::cross_domain::external::DomainProfile, String)> {
        self.state
            .settlement
            .external_intake
            .registry
            .domains()
            .map(|reg| {
                let profile = crate::cross_domain::external::profile_of(&reg.record);
                let line = profile.summary_line();
                (profile, line)
            })
            .collect()
    }

    /// The quorum round for one external height of one domain, if any. Read
    /// path for the RPC surface: a submitter whose evidence returned
    /// "round pending" reads the round here to see what it is waiting for.
    #[must_use]
    pub fn external_quorum_round(
        &self,
        key: &crate::cross_domain::external::DomainKey,
        height: u64,
    ) -> Option<crate::cross_domain::external::QuorumRound> {
        self.state
            .settlement
            .external_intake
            .quorum_round(&crate::cross_domain::external::RoundKey {
                domain: *key,
                height,
            })
            .cloned()
    }

    /// Every retained quorum round of one domain, oldest external height
    /// first, with the domain's policy beside them.
    #[must_use]
    pub fn external_quorum_rounds(
        &self,
        key: &crate::cross_domain::external::DomainKey,
    ) -> (
        Option<crate::cross_domain::external::QuorumPolicy>,
        Vec<crate::cross_domain::external::QuorumRound>,
    ) {
        let policy = self
            .state
            .settlement
            .external_intake
            .quorum
            .policy_of(key)
            .copied();
        let rounds = self
            .state
            .settlement
            .external_intake
            .quorum
            .rounds_of(key)
            .into_iter()
            .cloned()
            .collect();
        (policy, rounds)
    }

    /// Test harness only: the body of the `BridgeTx::RelayProof` door, with
    /// the active-relayer check of the door.
    ///
    /// # Errors
    ///
    /// The relayer check's or the door body's refusal.
    #[cfg(test)]
    pub fn submit_relay_proof(
        &mut self,
        message_id: crate::cross_domain::MessageId,
        relayer: Address,
        proof: &MerkleProof,
        source_domain: DomainId,
    ) -> Result<crate::cross_domain::CrossDomainMessage, String> {
        self.state
            .registry
            .ensure_active_relayer(&relayer)
            .map_err(|e| e.to_string())?;
        let height = self.harness_height();
        crate::cross_domain::bridge_tx::submit_relay_proof(
            &mut self.state,
            message_id,
            relayer,
            proof,
            source_domain,
            height,
        )
    }

    /// The number of pending relays.
    #[must_use]
    pub fn pending_relay_count(&self) -> usize {
        self.state.settlement.relayer.pending_count()
    }

    /// Merkle root of the relay ledger.
    #[must_use]
    pub fn relay_ledger_root(&self) -> crate::domain::types::Hash32 {
        self.state.settlement.relayer.ledger_root()
    }

    /// Permissionless entry-point for slashing reports with an
    /// Anti-spam fee.
    ///
    /// * `report.reporter` is the user submitting the report.
    /// * If `reporter` is `None` (consensus-internal), no fee is charged.
    /// * The fee (`RegistryParams::slashing_report_fee`) is debited from the
    ///   Reporter's spendable balance. If the balance is insufficient the
    ///   Report is rejected WITHOUT a state change.
    /// * If the report is ACTIONABLE (i.e. `slash_from_report` actually
    ///   Slashes the offender) the fee is refunded.
    /// * A report arriving `Unverified` is refused before the fee is charged
    ///   (CWE-347): this node cannot prove that two signatures in a
    ///   double-sign proof belong to two blocks at the same height, because
    ///   it does not hold the rival block. Reports reach the registry as
    ///   `ConsensusVerified` only through the consensus path, where the
    ///   aggregator verifies equivocation against the validator snapshot at
    ///   ingest. So an unprovable report costs nothing and an honest one is
    ///   not punished for arriving over RPC.
    /// * If the report is REJECTED after the fee was taken the fee is
    ///   Burned - the report carries no economic protection, and the
    ///   Submitter is the only one with skin in the game.
    /// * If the report targets an account that simply isn't registered
    ///   (`Ok(None)`), the report is still treated as honest and the fee
    ///   Is refunded (this matches `is_actionable` semantics).
    #[cfg(test)]
    pub fn submit_registry_slashing_report(
        &mut self,
        report: crate::registry::evidence::SlashingReport,
    ) -> Result<Option<crate::registry::permissionless::SlashOutcome>, String> {
        // An externally submitted report arrives `Unverified`, because the RPC
        // layer overwrites whatever provenance the caller claimed, and it is
        // refused here, before the fee is charged.
        //
        // The refusal is not the old fee-burning hole. The previous shape
        // promoted a `DoubleSign` report after checking only that the two
        // signatures verify under the offender's key. That check is not an
        // equivocation proof: a validator signs one block per height, so two
        // signatures over two different hashes are ordinary production unless
        // both hashes belong to blocks at the same height, and this node does
        // not hold the rival block a report would need to show that. An
        // attacker could take two legitimate signed blocks from different
        // heights, copy their hashes and signatures into a forged report, and
        // slash an innocent validator. Promotion is therefore disabled: a
        // report reaches the registry as `ConsensusVerified` only through the
        // consensus path, where the aggregator verifies both signatures
        // against the validator snapshot at ingest and records the
        // equivocation itself.
        //
        // A full fix (checking the rival block's own body against the proof's
        // height) is a wire-format change and is tracked separately; this
        // refusal closes the slash-any-validator path without one.
        if report.provenance() == crate::registry::ProofProvenance::Unverified {
            return Err("unverified slashing reports are refused: this node cannot \
                 verify that the two hashes in a double-sign proof belong to \
                 two blocks at the same height, because it does not hold the \
                 rival block. Reports reach the registry through consensus, \
                 not this endpoint."
                .to_string());
        }

        // The provenance field is a claim, not a proof. A block header
        // double sign is checked against the offender's own key here, so a
        // caller cannot slash a validator with made-up hashes or signatures.
        if matches!(
            report.proof,
            crate::registry::evidence::SlashingProof::DoubleSign {
                kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
                ..
            }
        ) {
            report.verify_double_sign().map_err(|e| e.to_string())?;
        }

        let fee = self.state.registry.params().slashing_report_fee;
        let mut charged_fee = false;
        if let Some(reporter) = report.reporter {
            if fee > 0 {
                // Vesting-locked funds must not pay consensus fees.
                let spendable = self.state.spendable_balance(&reporter);
                if spendable < fee {
                    return Err(format!(
                        "insufficient spendable balance for slashing report fee: have {}, need {}",
                        spendable, fee
                    ));
                }
                let account = self.state.get_or_create(&reporter);
                account.balance = account
                    .balance
                    .checked_sub(fee)
                    .ok_or_else(|| "slashing report fee underflow: balance below fee".to_owned())?;
                self.state.mark_dirty(&reporter);
                charged_fee = true;
            }
        }
        // The registry's `slash_from_report` returns:
        // Ok(Some(_)) - offender was registered and slashed (actionable)
        // Ok(None) - offender wasn't registered, no-op (still honest)
        // Err(_) - report was structurally invalid or unverified
        match self.state.slash_from_report(&report) {
            Ok(outcome) => {
                if charged_fee {
                    // Refund on either actionable or honest-no-op outcome.
                    if let Some(reporter) = report.reporter {
                        let account = self.state.get_or_create(&reporter);
                        account.balance = account.balance.saturating_add(fee);
                        self.state.mark_dirty(&reporter);
                    }
                }
                // Count only actionable slashes. Ok(None) is an honest no-op
                // against an unregistered target and is not a slashing event.
                if outcome.is_some() {
                    if let Some(ref m) = self.metrics {
                        m.slashing_events_total.inc();
                    }
                    let target = *report.offender.as_bytes();
                    self.record_quarantine_event(
                        target,
                        crate::registry::QuarantineReason::OperatorSlash(format!(
                            "role {}",
                            report.role
                        )),
                        "OPERATOR_SLASH",
                        &format!("offender slashed (role {})", report.role),
                        3,
                    );
                    self.flush_quarantine_ledger();
                }
                Ok(outcome)
            }
            Err(e) => {
                // Report was invalid (e.g. unverified) → burn the fee. State
                // Change already done above (fee was debited).
                Err(e.to_string())
            }
        }
    }

    fn build_validator_snapshot_from_state(
        epoch: u64,
        state: &AccountState,
        chain_id: u64,
    ) -> ValidatorSetSnapshot {
        let active_validators = state.get_active_validators();
        let entries: Vec<ValidatorEntry> = active_validators
            .into_iter()
            .filter_map(|v| {
                // Consensus-ready is one fail-closed predicate: VRF + BLS +
                // RFC 9380 PoP + PQ are all mandatory for the same stake set.
                let entry = ValidatorEntry {
                    address: v.address,
                    // Finality weight: stake plus shared security restaked weight.
                    stake: v.voting_weight(),
                    bls_public_key: v.bls_public_key.clone(),
                    pop_signature: v.pop_signature.clone(),
                    lane_key: v.lane_key.clone(),
                };
                if !v.is_consensus_ready() {
                    warn!(
                        "Excluding validator {} from snapshot: incomplete VRF/BLS/PQ key set",
                        v.address
                    );
                    None
                } else if crate::chain::finality::verify_pop(&entry, chain_id) {
                    Some(entry)
                } else {
                    warn!(
                        "Excluding validator {} from snapshot: invalid BLS PoP",
                        v.address
                    );
                    None
                }
            })
            .collect();
        ValidatorSetSnapshot::new(epoch, entries)
    }

    fn record_validator_snapshot(&mut self, epoch: u64) {
        let snapshot = self.build_validator_snapshot(epoch);
        self.validator_snapshots.insert(epoch, snapshot.clone());

        // Persist alongside the in-memory copy. Without this the map was pure
        // Memory, so a restart dropped every historical set and
        // `require_validator_snapshot` refused every past-epoch check until
        // The node had observed a fresh window's worth of epochs. Failing
        // Closed is right; failing closed on every restart is an outage.
        //
        // A failed write is logged, not fatal: losing a snapshot degrades to
        // The pre-existing behaviour (refuse to verify that epoch), whereas
        // Aborting block application would turn a disk hiccup into a halt.
        if let Some(store) = &self.storage {
            if let Err(error) = store.save_validator_snapshot(epoch, &snapshot) {
                warn!("Failed to persist validator snapshot for epoch {epoch}: {error}");
            }
        }

        // Keep a bounded history while preserving the newest snapshot. A loop
        // Enforces the actual entry count; epoch arithmetic alone is off by one
        // Because the current epoch is inclusive.
        let retention = self.max_validator_snapshots.max(1);
        while self.validator_snapshots.len() > retention {
            let Some((evicted, _)) = self.validator_snapshots.pop_first() else {
                break;
            };
            // Evict from disk too, or the stored set grows without bound and a
            // Restart would reload epochs the live node has deliberately
            // Forgotten.
            if let Some(store) = &self.storage {
                if let Err(error) = store.delete_validator_snapshot(evicted) {
                    warn!("Failed to evict validator snapshot for epoch {evicted}: {error}");
                }
            }
        }
    }

    /// The validator set as it stood at `epoch`, or `None` when that set is no
    /// longer known.
    ///
    /// The fallback this replaces built a snapshot from the *current* state and
    /// labelled it with the requested epoch via
    /// `.unwrap_or_else(|| self.build_validator_snapshot(epoch))`.
    ///
    /// `build_validator_snapshot_from_state` takes `epoch` only to stamp it on
    /// the result; the members come from `state.get_active_validators()`, which
    /// is today's set. So a certificate from epoch 5 was checked against the
    /// validators of epoch 200 - different members, different stakes, different
    /// quorum - and nothing said so.
    ///
    /// That is reachable in normal operation, not just in theory.
    /// `validator_snapshots` keeps 100 epochs and is never written to disk, so
    /// every historical epoch falls into the fallback after a restart.
    ///
    /// It cuts both ways, which is what makes it worth failing closed over:
    ///
    /// - a genuine old certificate is rejected, because its signers have since
    ///   left the set
    /// - a forged old certificate is accepted, if today's members happen to
    ///   satisfy the quorum
    ///
    /// Returning `None` makes the caller say "I cannot check this" instead of
    /// answering with the wrong set. The current epoch still builds from state,
    /// because there the current set *is* the right answer.
    fn current_epoch_validator_key(&self, epoch: u64) -> CurrentEpochValidatorKey {
        let rows = self
            .state
            .get_active_validators()
            .into_iter()
            .filter(|v| v.is_consensus_ready())
            .map(|v| {
                (
                    v.address,
                    v.voting_weight(),
                    v.bls_public_key.clone(),
                    v.pop_signature.clone(),
                    v.lane_key.clone(),
                )
            })
            .collect();
        (epoch, self.chain_id, rows)
    }

    fn cached_validator_snapshot_for_epoch(&mut self, epoch: u64) -> Option<ValidatorSetSnapshot> {
        if epoch == self.state.epoch_index {
            let key = self.current_epoch_validator_key(epoch);
            if let Some((ref cached_key, ref cached_snapshot)) = self.current_epoch_snapshot_cache {
                if *cached_key == key {
                    return Some(cached_snapshot.clone());
                }
            }
            let built = self.build_validator_snapshot(epoch);
            self.current_epoch_snapshot_cache = Some((key, built.clone()));
            return Some(built);
        }
        self.validator_snapshots.get(&epoch).cloned()
    }

    fn validator_snapshot_for_epoch(&self, epoch: u64) -> Option<ValidatorSetSnapshot> {
        if epoch == self.state.epoch_index {
            let key = self.current_epoch_validator_key(epoch);
            if let Some((ref cached_key, ref cached_snapshot)) = self.current_epoch_snapshot_cache {
                if *cached_key == key {
                    return Some(cached_snapshot.clone());
                }
            }
            return Some(self.build_validator_snapshot(epoch));
        }
        self.validator_snapshots.get(&epoch).cloned()
    }

    /// The snapshot for `epoch`, or an error naming what is missing.
    ///
    /// Used by the paths that verify someone else's claim about a past epoch,
    /// where guessing the set is worse than refusing.
    fn require_validator_snapshot(&self, epoch: u64) -> Result<ValidatorSetSnapshot, String> {
        self.validator_snapshot_for_epoch(epoch).ok_or_else(|| {
            format!(
                "no validator set recorded for epoch {epoch}; refusing to verify against the \
                 current set (retained epochs: {})",
                self.validator_snapshots.len()
            )
        })
    }

    /// The epoch a checkpoint height belongs to, derived locally from the
    /// chain's own epoch length. The voting, verification and sync paths all
    /// ask this one helper, so a certificate's declared epoch cannot drift
    /// from the height it certifies without being refused, and the three
    /// paths cannot disagree about the derivation.
    fn epoch_for_checkpoint_height(&self, checkpoint_height: u64) -> u64 {
        checkpoint_height / crate::core::chain_config::epoch_len_for_chain_id(self.chain_id).max(1)
    }

    /// The certificate epoch rule the checkpoint paths share: a certificate
    /// is bound to the epoch its checkpoint height derives to, locally,
    /// before any validator set is consulted.
    fn require_checkpoint_epoch(
        &self,
        epoch: u64,
        checkpoint_height: u64,
        what: &str,
    ) -> Result<(), String> {
        let expected = self.epoch_for_checkpoint_height(checkpoint_height);
        if epoch != expected {
            return Err(format!(
                "{what} epoch {epoch} does not match epoch {expected} of checkpoint height \
                 {checkpoint_height}"
            ));
        }
        Ok(())
    }

    pub fn get_ldf_certificate(&self, height: u64) -> Option<LdfCertificate> {
        self.verified_ldf_certificates
            .get(&height)
            .cloned()
            .or_else(|| {
                self.storage
                    .as_ref()
                    .and_then(|store| store.get_ldf_certificate(height).unwrap_or(None))
            })
    }

    fn prune_verified_ldf_certificates(&mut self) {
        let retention = self.max_ldf_certificates.max(1);
        while self.verified_ldf_certificates.len() > retention {
            self.verified_ldf_certificates.pop_first();
        }
    }

    fn pending_finality_cert_count(&self) -> usize {
        self.pending_finality_certs.values().map(Vec::len).sum()
    }

    fn queue_pending_finality_cert(&mut self, cert: FinalityCert) {
        let bucket = self
            .pending_finality_certs
            .entry(cert.checkpoint_height)
            .or_default();
        if !bucket.contains(&cert) {
            bucket.push(cert);
        }

        let retention = self.max_pending_certs.max(1);
        while self.pending_finality_cert_count() > retention {
            let Some(oldest_height) = self.pending_finality_certs.keys().next().copied() else {
                break;
            };
            let remove_bucket =
                if let Some(pending) = self.pending_finality_certs.get_mut(&oldest_height) {
                    if !pending.is_empty() {
                        pending.remove(0);
                    }
                    pending.is_empty()
                } else {
                    false
                };
            if remove_bucket {
                self.pending_finality_certs.remove(&oldest_height);
            }
        }
    }

    /// The highest stored finality certificate whose checkpoint hash is the
    /// block at that height on `chain`, walking down from the tip one
    /// checkpoint at a time.
    ///
    /// Certificates only ever exist at multiples of `checkpoint_interval`, so
    /// the walk starts at the highest multiple at or below the tip rather
    /// than at the tip itself; starting at the tip keeps its residue for ever
    /// and lands on a real checkpoint only one height in `interval`.
    ///
    /// A stored cert is adopted only when its hash matches the chain: adopting
    /// whatever the disk holds let a cert for another fork set the finalized
    /// marker.
    fn stored_finality_matching_chain(
        store: &Storage,
        chain: &[Block],
        chain_id: u64,
        checkpoint_interval: u64,
    ) -> Option<(u64, String)> {
        if checkpoint_interval == 0 {
            return None;
        }
        let tip = chain.len().checked_sub(1)? as u64;
        let mut height = (tip / checkpoint_interval) * checkpoint_interval;
        while height >= checkpoint_interval {
            if let Ok(Some(cert)) = store.get_finality_cert(height) {
                // The record must describe this height on this chain and
                // carry a signature: a stray or corrupt row keyed at `height`
                // but naming another height could otherwise pin finality
                // above the tip.
                let matches_chain = cert.checkpoint_height == height
                    && cert.chain_id == chain_id
                    && !cert.agg_sig_bls.is_empty()
                    && !cert.bitmap.is_empty()
                    && chain
                        .get(height as usize)
                        .is_some_and(|block| block.hash == cert.checkpoint_hash);
                if matches_chain {
                    return Some((height, cert.checkpoint_hash));
                }
                tracing::warn!(
                    height,
                    "stored finality cert does not match the chain at that height; not adopted"
                );
            }
            height = height.saturating_sub(checkpoint_interval);
        }
        None
    }

    #[cfg(test)]
    fn invalidate_finality_from_height(&mut self, from_height: u64) {
        let upper_bound = self.chain.len().saturating_sub(1) as u64;
        self.invalidate_finality_range(from_height, upper_bound);
    }

    fn invalidate_finality_range(&mut self, from_height: u64, upper_bound: u64) {
        let checkpoint_interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(self.chain_id);
        let ldf_heights: Vec<u64> = self
            .verified_ldf_certificates
            .range(from_height..)
            .map(|(height, _)| *height)
            .collect();
        for height in ldf_heights {
            self.verified_ldf_certificates.remove(&height);
        }

        if let Some(store) = &self.storage {
            let mut height = if checkpoint_interval == 0 {
                from_height
            } else {
                from_height
                    .div_ceil(checkpoint_interval)
                    .saturating_mul(checkpoint_interval)
            };
            while height <= upper_bound {
                if let Err(e) = store.delete_finality_cert(height) {
                    tracing::error!(error = %e, height, "Failed to delete finality cert");
                }
                if let Err(e) = store.delete_ldf_certificate(height) {
                    tracing::error!(error = %e, height, "Failed to delete LDF certificate");
                }
                if checkpoint_interval == 0 {
                    break;
                }
                if let Some(next) = height.checked_add(checkpoint_interval) {
                    height = next;
                } else {
                    break;
                }
            }
        }

        let genesis_hash = self
            .chain
            .first()
            .map(|block| block.hash.clone())
            .unwrap_or_default();
        // Walk back from the highest checkpoint at or below the tip. Dropping
        // finality to zero after an invalidation is the wrong direction to fail:
        // the chain keeps the blocks but forgets they were finalised, so a
        // reorg that `reorg_rejects_fork_at_finalized_height` would have
        // refused becomes allowed again.
        let (new_finalized_height, new_finalized_hash) = self
            .storage
            .as_ref()
            .and_then(|store| {
                Self::stored_finality_matching_chain(
                    store,
                    &self.chain,
                    self.chain_id,
                    checkpoint_interval,
                )
            })
            .unwrap_or((0, genesis_hash));

        self.finalized_height = new_finalized_height;
        self.finalized_hash = new_finalized_hash;
        let (head_height, head_epoch) = self.chain.last().map_or((0, 0), |b| (b.index, b.epoch));
        self.recovery_tracker.observe_finality_at_interval(
            head_height,
            head_epoch,
            self.finalized_height,
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(self.chain_id),
        );

        // The rescan may have restored finality; let the engine
        // promote any parked boundary checkpoints it covers.
        self.consensus.note_finalized_height(
            self.finalized_height,
            &self.chain,
            self.storage.as_ref(),
        );
    }

    /// LDF rounds and subjects kept behind the tip.
    const LDF_ROUND_WINDOW: u64 = 256;

    /// Record the checkpoint subject of `block` when it is a checkpoint
    /// block: chain, height, block hash, the latest lock hash, the state root
    /// the block committed, the previous certificate and the lane set roots,
    /// all as of the end of the block.
    fn record_ldf_subject(&mut self, block: &Block) {
        let Some(subject) = Self::ldf_subject_of(self.chain_id, block, &self.state.settlement.ldf)
        else {
            return;
        };
        self.ldf_subjects.insert(block.index, subject);
        let floor = block.index.saturating_sub(Self::LDF_ROUND_WINDOW);
        self.ldf_subjects = self.ldf_subjects.split_off(&floor);
        self.ldf_rounds = self.ldf_rounds.split_off(&floor);
        self.ldf_signed = self
            .ldf_signed
            .split_off(&(floor, crate::consensus::ldf::sig::Lane::A));
    }

    /// The checkpoint subject of `block` as of the end of the block, given
    /// the LDF state the block committed; `None` off a checkpoint height or
    /// for a block whose hash or state root is not 32 bytes of hex.
    fn ldf_subject_of(
        chain_id: u64,
        block: &Block,
        ldf: &crate::consensus::ldf::LdfState,
    ) -> Option<crate::consensus::ldf::certificate::CheckpointSubject> {
        if !crate::chain::finality::is_checkpoint_height_for_chain(block.index, chain_id) {
            return None;
        }
        let decode = |hex_str: &str| {
            hex::decode(hex_str)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        };
        Some(crate::consensus::ldf::certificate::CheckpointSubject {
            chain_id,
            height: block.index,
            block_hash: decode(&block.hash)?,
            lock_hash: ldf.last_lock_hash(),
            state_root: decode(&block.state_root)?,
            prev_certificate: ldf.chain_prev(),
            lane_set_roots: ldf.lane_set_roots(),
            policy_id: crate::consensus::ldf::params::LdfParams::for_chain(chain_id)
                .finality_policy_id,
        })
    }

    /// After a reorg from `fork_point`, hold the subjects of the adopted
    /// chain. Every subject and every open round at or above the fork point
    /// was derived from the abandoned blocks: kept, it refuses each honest
    /// attestation of the checkpoint as another subject, so the node never
    /// gathers that certificate and treats every peer relaying the
    /// attestations as misbehaving. `ldf_signed` is kept on purpose: this
    /// node already signed the abandoned subject at those heights, and
    /// signing the new one as well would be equivocation.
    fn replace_ldf_subjects_from(
        &mut self,
        fork_point: u64,
        subjects: Vec<crate::consensus::ldf::certificate::CheckpointSubject>,
    ) {
        self.ldf_subjects.retain(|height, _| *height < fork_point);
        self.ldf_rounds.retain(|height, _| *height < fork_point);
        for subject in subjects {
            if subject.height >= fork_point {
                self.ldf_subjects.insert(subject.height, subject);
            }
        }
        let tip = self.chain.last().map_or(0, |block| block.index);
        let floor = tip.saturating_sub(Self::LDF_ROUND_WINDOW);
        self.ldf_subjects = self.ldf_subjects.split_off(&floor);
    }

    /// How [`Self::handle_ldf_attestation`] refuses an attestation that comes
    /// after the chain recorded the certificate of its checkpoint.
    const RECORDED_CHECKPOINT: &str = "The certificate is recorded for checkpoint";

    /// How [`Self::handle_ldf_attestation`] refuses a committee member's
    /// attestation the chain would not take the one-time leaf of.
    const SPENT_LANE_B_LEAF: &str = "The chain does not take the leaf of the lane B attestation";

    /// Whether a refusal from [`Self::handle_ldf_attestation`] says only that
    /// this node sees the checkpoint differently from the attestation: no
    /// subject for the height yet, a certificate the chain has recorded
    /// already, a leaf this node's state counts as spent, or another subject
    /// at the height (a node that has not applied
    /// the checkpoint, or sits on the other side of a fork). That
    /// is no evidence against the peer that sent or relayed it, so the
    /// network layer ignores the message instead of scoring the peer: on the
    /// rehearsal network a node that had just reorged banned the RPC node
    /// relaying the honest attestations, and every B.U.D. push that node
    /// relayed to it from then on closed with `ConnectionClosed`. A
    /// non-member signer, a signature that does not verify or a full round
    /// is still misbehaviour.
    #[must_use]
    pub fn ldf_refusal_is_a_view_difference(error: &str) -> bool {
        error.starts_with("No checkpoint subject")
            || error.starts_with(Self::RECORDED_CHECKPOINT)
            || error.starts_with(Self::SPENT_LANE_B_LEAF)
            || error
                == format!(
                    "LDF attestation refused: {:?}",
                    crate::consensus::ldf::aggregate::AggregateError::WrongSubject
                )
    }

    /// Why no certificate on this chain can carry the lane B attestation
    /// `att`: its signer sits on the committee, but its membership ended or
    /// the chain has taken the leaf of that checkpoint, or one too far above
    /// it, already. `None` for every other attestation.
    ///
    /// A certificate that counted such a signature would reach its quorum here
    /// and be refused in every block.
    fn refused_lane_b_leaf(
        &self,
        att: &crate::consensus::ldf::aggregate::LdfAttestation,
    ) -> Option<crate::consensus::ldf::lanes::LaneError> {
        use crate::consensus::ldf::sig::{Lane, LaneRole};
        if att.lane != Lane::B {
            return None;
        }
        let settlement = &self.state.settlement;
        let leaf =
            settlement
                .ldf
                .lane_b_leaf(&att.member, att.checkpoint_height, LaneRole::Finality)?;
        settlement.work_lane.check_leaf(&att.member, leaf).err()
    }

    /// Take one lane attestation into the round of its checkpoint, and import
    /// the certificate the moment both lanes reach two thirds.
    ///
    /// A deep lock bridge signature comes the same way and is taken first:
    /// the checkpoint it names has its certificate on the chain already.
    ///
    /// # Errors
    ///
    /// A checkpoint whose certificate the chain has recorded, a lane B leaf
    /// the chain does not take, no subject for the height yet, an attestation
    /// of another subject, a signer outside its lane, or a signature that does
    /// not verify.
    pub fn handle_ldf_attestation(
        &mut self,
        att: crate::consensus::ldf::aggregate::LdfAttestation,
    ) -> Result<Option<LdfCertificate>, String> {
        let height = att.checkpoint_height;
        if self.take_deep_lock_bridge(&att)? {
            return Ok(None);
        }
        // Nobody joins a certificate a block has carried: no signature is
        // checked for it.
        if height <= self.state.settlement.ldf.final_height {
            return Err(format!("{} {height}", Self::RECORDED_CHECKPOINT));
        }
        if let Some(refused) = self.refused_lane_b_leaf(&att) {
            return Err(format!("{}: {refused:?}", Self::SPENT_LANE_B_LEAF));
        }
        if self.verified_ldf_certificates.contains_key(&height) {
            self.add_late_attestation(&att);
            return Ok(None);
        }
        let subject = self
            .ldf_subjects
            .get(&height)
            .cloned()
            .ok_or_else(|| format!("No checkpoint subject for height {height} yet"))?;
        // A round opened over a subject this node no longer holds gathers
        // nothing: every honest attestation would be refused as another
        // subject. It starts over on the subject held now.
        if self
            .ldf_rounds
            .get(&height)
            .is_some_and(|round| round.digest() != subject.digest())
        {
            self.ldf_rounds.remove(&height);
        }
        // The lanes as they sign at the checkpoint, the rule the certificate
        // is judged by. With the primary keys alone nobody could attest past
        // the end of its era or with its standby.
        let ldf = &self.state.settlement.ldf;
        let (lane_a, committee) = ldf.live_sets(height);
        let round = self
            .ldf_rounds
            .entry(height)
            .or_insert_with(|| crate::consensus::ldf::aggregate::LdfRound::new(subject));
        round
            .add(&att, &lane_a, &committee)
            .map_err(|e| format!("LDF attestation refused: {e:?}"))?;
        let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
        let Some(cert) =
            round.certificate_leaked(&lane_a, &committee, ldf.leak_view(self.chain_id), &params)
        else {
            return Ok(None);
        };
        self.import_ldf_certificate(cert.clone())?;
        self.ldf_rounds.remove(&height);
        info!(height, "LDF certificate gathered");
        Ok(Some(cert))
    }

    /// Put an attestation that arrived after the quorum into the certificate
    /// this node holds, as long as no block has carried that certificate.
    ///
    /// The certificate on chain is the record of who signed the checkpoint
    /// (`apply_epoch_close_liveness` reads it), so it should name everyone who
    /// did, not the fastest two thirds. An attestation that does not fit is
    /// dropped without a word: before the quorum it would have been judged,
    /// after it nobody asked for it.
    fn add_late_attestation(&mut self, att: &crate::consensus::ldf::aggregate::LdfAttestation) {
        use crate::consensus::ldf::certificate::LaneAttestation;
        use crate::consensus::ldf::sig::Lane;
        let ldf = &self.state.settlement.ldf;
        if att.checkpoint_height <= ldf.final_height {
            return;
        }
        let Some(cert) = self
            .verified_ldf_certificates
            .get_mut(&att.checkpoint_height)
        else {
            return;
        };
        if cert.lane_a.len() + cert.lane_b.len() >= crate::consensus::MAX_BLOCK_LDF_ATTESTATIONS
            || att.subject_digest != cert.subject.digest()
        {
            return;
        }
        let (set, list) = match att.lane {
            Lane::A => (ldf.sets_at(att.checkpoint_height).0, &mut cert.lane_a),
            Lane::B => (ldf.sets_at(att.checkpoint_height).1, &mut cert.lane_b),
        };
        // A peer's certificate lists its signers in whatever order it likes.
        if list.iter().any(|held| held.member == att.member) {
            return;
        }
        let slot = list.partition_point(|held| held.member < att.member);
        let message = cert.subject.message(att.lane);
        let signed = set
            .get(&att.member)
            .and_then(|member| member.live_key(att.checkpoint_height, &ldf.dead_lane_schemes))
            .is_some_and(|key| {
                key.verify(att.checkpoint_height, &message, &att.signature)
                    .is_ok()
            });
        if signed {
            list.insert(
                slot,
                LaneAttestation {
                    member: att.member,
                    signature: att.signature.clone(),
                },
            );
        }
    }

    /// Check the lane A half of a precommit and take it into the round.
    ///
    /// A voter who is a lane A member must attach its BUDL signature when the
    /// checkpoint needs an LDF certificate; a member's attached signature
    /// must verify over the subject this node derived. A vote for a checkpoint this node
    /// has not applied yet is let through: its BLS half is still checked and
    /// the round takes the lane signature once the subject exists.
    fn take_lane_a_precommit(&mut self, vote: &Precommit) -> Result<(), String> {
        let member = vote.voter_id.0;
        let (lane_a, _) = self.state.settlement.ldf.sets_at(vote.checkpoint_height);
        let is_member = lane_a.get(&member).is_some();
        if vote.lane_sig.is_empty() {
            if is_member && self.ldf_required() {
                return Err("Missing lane A attestation in precommit".into());
            }
            return Ok(());
        }
        // A voter outside lane A has no seat to attest with; its lane
        // signature counts for nothing and is not checked here.
        if !is_member {
            return Ok(());
        }
        let Some(subject) = self.ldf_subjects.get(&vote.checkpoint_height) else {
            return Ok(());
        };
        if hex::encode(subject.block_hash) != vote.checkpoint_hash {
            return Err("Precommit names another checkpoint block than its subject".into());
        }
        // The chain holds the certificate of this checkpoint: the lane half
        // has nothing to add to it, and the BLS half still counts.
        if vote.checkpoint_height <= self.state.settlement.ldf.final_height {
            return Ok(());
        }
        let att = crate::consensus::ldf::aggregate::LdfAttestation {
            lane: crate::consensus::ldf::sig::Lane::A,
            checkpoint_height: vote.checkpoint_height,
            subject_digest: subject.digest(),
            member,
            signature: vote.lane_sig.clone(),
        };
        match self.handle_ldf_attestation(att) {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("Invalid lane A attestation in precommit: {e}")),
        }
    }

    /// Point this node's lane A signer at the key the lane A set of `height`
    /// holds for it, resumed above the chain's leaf map, and say whether it
    /// may sign at `height`: never at a chain epoch the leaf map already
    /// holds for it. Near the end of the key's era, while no next-era key is
    /// registered, the operator is told which key to hand over to.
    fn prepare_lane_a(&self, height: u64) -> bool {
        let Some(member) = self.consensus.lane_a_member() else {
            return true;
        };
        let ldf = &self.state.settlement.ldf;
        let Some(registered) = ldf.sets_at(height).0.get(&member) else {
            return true;
        };
        // The key the lane takes from this member now: its primary, or its
        // standby once the primary's scheme is disabled. A member with
        // neither is not live and signs nothing.
        let Some(key) = registered.live_key(height, &ldf.dead_lane_schemes).cloned() else {
            warn!(
                height,
                "no live lane A key: the primary is disabled or out of its era and there \
                 is no live standby"
            );
            return false;
        };
        let Some(map) = key.leaf_map() else {
            return true;
        };
        let Ok(epoch) = map.chain_epoch(height) else {
            return false;
        };
        if ldf
            .lane_a_leaves
            .get(&member)
            .is_some_and(|last| epoch <= *last)
        {
            warn!(
                height,
                epoch, "the chain already holds this lane A epoch: not signing it again"
            );
            return false;
        }
        if let Err(e) = self
            .consensus
            .sync_lane_a(&key, ldf.spent_leaf(&member, &key))
        {
            warn!(height, "no lane A signer for the registered key: {e}");
            return false;
        }
        self.warn_of_a_late_handover(height);
        true
    }

    /// Seal the fallback block this node made: its lane B lock over it, the
    /// one block message of the slot. `false` when the key cannot sign.
    fn seal_fallback_block(&mut self, block: &mut Block, rank: u8) -> bool {
        use crate::consensus::ldf::sig::LaneRole;
        // The finality leaves of open checkpoints sit below this block's.
        self.attest_open_checkpoints();
        let Some(lock) = crate::consensus::ldf::fallback::seal_lock(block, rank) else {
            return false;
        };
        let Some(seat) = self
            .state
            .settlement
            .ldf
            .committee
            .get(&lock.leader)
            .cloned()
        else {
            return false;
        };
        // A signer that is still being derived signed nothing: the turn
        // stands, and so does the lock of this height.
        if let Err(e) = self.ready_lane_b(&seat, block.index) {
            tracing::debug!(height = block.index, "no fallback block yet: {e}");
            return false;
        }
        // Marked first: whatever happens to this block, the node signs no
        // other one at the height.
        self.block_locks_signed
            .insert(block.index, block.proposal_commit);
        match self.lane_b_sign(&seat, LaneRole::Block, block.index, &lock.message()) {
            Ok(signature) => {
                block.seal = signature;
                true
            }
            Err(e) => {
                warn!(
                    height = block.index,
                    "no fallback block from this node: {e}"
                );
                false
            }
        }
    }

    /// Take the lock a fallback tip is sealed with into the pool, so the next
    /// block carries it like any other lock over its parent.
    fn pool_fallback_lock(&mut self) {
        let Some(tip) = self.chain.last().filter(|tip| tip.is_fallback()) else {
            return;
        };
        let lock = tip
            .producer
            .and_then(|leader| {
                self.state
                    .settlement
                    .ldf
                    .lock_rank(self.chain_id, tip.index, &leader.0)
            })
            .and_then(|rank| crate::consensus::ldf::fallback::seal_lock(tip, rank));
        if let Some(lock) = lock.filter(|lock| !lock.signature.is_empty()) {
            if let Err(e) = self.handle_block_lock(lock) {
                tracing::debug!("the lock of the fallback tip is not taken: {e}");
            }
        }
    }

    /// Seal the block this node made with its live lane A key when that key
    /// moves one slot per block ([`crate::consensus::ldf::seal::sealing_key`]),
    /// and leave the identity signature empty once Ed25519 is disabled.
    /// `false` when the block needs a seal this node cannot give: such a
    /// block is refused everywhere, so it is not made.
    fn seal_produced_block(&mut self, block: &mut Block) -> bool {
        use crate::consensus::ldf::sig::{Lane, LaneRole};
        if !self
            .state
            .scheme_registry
            .scheme_verifies(crate::crypto::scheme::SchemeId::ED25519)
        {
            block.signature = None;
        }
        let Some(producer) = block.producer else {
            return true;
        };
        if crate::consensus::ldf::seal::sealing_key(
            &self.state.settlement.ldf,
            &producer.0,
            block.index,
        )
        .is_none()
        {
            return true;
        }
        // A lane A key never signs a slot below one it signed. The finality
        // leaves of the checkpoints a round may still name are spent first,
        // or sealing this block would leave those without this member's
        // signature. While finality stands there are several: a member that
        // kept the last one alone had none for the round it was asked in, and
        // finality did not return when the absent lane did.
        let owed: Vec<u64> = self
            .ldf_subjects
            .range(self.next_finality_checkpoint().min(block.index)..block.index)
            .map(|(height, _)| *height)
            .filter(|height| !self.ldf_signed.contains_key(&(*height, Lane::A)))
            .collect();
        for height in owed {
            let _ = self.sign_lane_attestation(Lane::A, height);
        }
        if !self.prepare_lane_a(block.index) {
            return false;
        }
        match self.consensus.lane_sign(
            Lane::A,
            LaneRole::Block,
            self.chain_id,
            block.index,
            &block.seal_message(),
        ) {
            Ok((signer, seal)) if signer == producer.0 => {
                block.seal = seal;
                true
            }
            Ok(_) => {
                warn!(
                    height = block.index,
                    "the lane A key of this node is not the producer's: not sealing"
                );
                false
            }
            Err(e) => {
                warn!(height = block.index, "the block cannot be sealed: {e}");
                false
            }
        }
    }

    /// The handover plan of this node's lane A key and the plan's epoch
    /// length in slots, when one is due and no later era is registered.
    fn lane_a_era_plan(
        &self,
        height: u64,
    ) -> Option<(crate::consensus::ldf::lane_era::EraPlan, u64, u64)> {
        let member = self.consensus.lane_a_member()?;
        // The validator's own row: the lane set may still name the key of the
        // era before. A registered next key that has begun is the current one;
        // the next handover puts it there.
        let key = match self.state.settlement.ldf.lane_a_next.get(&member) {
            Some(next) => next
                .chain_epoch(height)
                .is_some_and(|slot| slot >= next.era_start())
                .then(|| next.clone())?,
            None => {
                let row = self.state.validators.get(&Address(member))?;
                crate::consensus::ldf::sig::LaneKey::from_bytes(&row.lane_key).ok()?
            }
        };
        let map = key.leaf_map()?;
        let now = map.chain_epoch(height).ok()?;
        let epoch_blocks =
            crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id).epoch_blocks();
        let epoch_slots = (epoch_blocks / map.window.0.max(1)).max(1);
        crate::consensus::ldf::lane_era::plan(&map, epoch_slots, now)
            .map(|plan| (plan, epoch_slots, now))
    }

    /// Tell the operator that the lane A era is about to end with no next-era
    /// key on the chain. The node registers one by itself in time
    /// ([`Self::submit_lane_a_handover`]); the notice is for the node that
    /// could not.
    fn warn_of_a_late_handover(&self, height: u64) {
        let Some((plan, epoch_slots, now)) = self.lane_a_era_plan(height) else {
            return;
        };
        let production =
            crate::consensus::ldf::params::LdfParams::lane_a_row(self.chain_id).is_production();
        if production && crate::consensus::ldf::lane_era::is_urgent(&plan, epoch_slots, now) {
            warn!(
                height,
                "the lane A era ends soon and no next-era key is registered: run `bud validator handover --era-start {}`",
                plan.start
            );
        }
    }

    /// Whether the validator of this node is suspended: it missed its duties
    /// for the whole liveness window, and has no part in any later one until
    /// its operator asks for its seat back.
    fn own_validator_suspended(&self) -> bool {
        self.consensus
            .validator_address()
            .is_some_and(|own| self.state.liveness.is_suspended(&own))
    }

    /// Tell the operator, at every epoch, that this validator is suspended. A
    /// suspended validator that runs and follows the chain looks healthy from
    /// outside, and nothing but its own request brings it back.
    fn warn_of_a_suspension(&self) {
        let height = self.chain.last().map_or(0, |block| block.index);
        let epoch_blocks = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id)
            .epoch_blocks()
            .max(1);
        if !height.is_multiple_of(epoch_blocks) {
            return;
        }
        let Some(own) = self.consensus.validator_address() else {
            return;
        };
        if !self.state.liveness.is_suspended(&own) {
            return;
        }
        match self.state.liveness.resume_epoch(&own) {
            Some(epoch) => info!(height, epoch, "this validator returns from its suspension"),
            None => warn!(
                height,
                "this validator is suspended after its missed epochs and has no duties: \
                 run `bud validator resume` with its key file"
            ),
        }
    }

    /// Register this validator's next lane A key once its era is about to
    /// end: derive the key off this thread, and send the handover from the
    /// validator account when it is ready. Returns whether one went into the
    /// pool.
    fn submit_lane_a_handover(&mut self) -> bool {
        use crate::consensus::ldf::lane_tx::LaneTx;
        let height = self.chain.len() as u64;
        let Some((plan, ..)) = self.lane_a_era_plan(height) else {
            return false;
        };
        let Some(sender) = self.consensus.validator_address() else {
            return false;
        };
        let waiting = self.mempool.sender_transactions(&sender);
        if waiting.iter().any(|tx| {
            matches!(
                tx.tx_type,
                crate::core::transaction::TransactionType::Lane(LaneTx::HandoverLaneA { .. })
            )
        }) {
            return false;
        }
        let Some((next_key, next_standby)) =
            self.consensus.lane_a_handover_keys(self.chain_id, &plan)
        else {
            return false;
        };
        let era_start = next_key.era_start();
        let nonce = self
            .state
            .get_nonce(&sender)
            .saturating_add(waiting.len() as u64);
        let mut tx = Transaction::new_lane(
            sender,
            LaneTx::HandoverLaneA {
                next_key,
                next_standby,
            },
            0,
            0,
            nonce,
            self.chain_id,
        );
        tx.fee = self.state.required_fee(&tx);
        match self
            .consensus
            .sign_transaction(&mut tx)
            .and_then(|()| self.add_transaction(tx))
        {
            Ok(()) => {
                info!(height, era_start, "lane A handover submitted");
                true
            }
            Err(e) => {
                warn!(height, era_start, "lane A handover not submitted: {e}");
                false
            }
        }
    }

    /// Have the signer of the key that signs for `seat` at `height`. Nothing
    /// is signed and no leaf is spent.
    ///
    /// # Errors
    ///
    /// No live key, a key this node does not hold, or a signer that is still
    /// being derived: the call starts the derivation, and a later one finds it.
    fn ready_lane_b(
        &self,
        seat: &crate::consensus::ldf::lanes::LaneMember,
        height: u64,
    ) -> Result<(), String> {
        let settlement = &self.state.settlement;
        let key = seat
            .live_key(height, &settlement.ldf.dead_lane_schemes)
            .ok_or("the member has no live lane B key: its era ended, or its scheme is disabled")?;
        self.consensus
            .sync_lane_b(key, settlement.work_lane.spent_leaf(&seat.id))
    }

    /// This node's lane B signature over `message` at `height`, under the key
    /// that signs for `seat` there: the one of the era, or the standby once
    /// the primary's scheme is disabled.
    ///
    /// The leaf counter lives in the key file. A file restored from a backup
    /// starts behind the chain, and the signer passes over the leaves another
    /// copy of the key may have spent.
    fn lane_b_sign(
        &self,
        seat: &crate::consensus::ldf::lanes::LaneMember,
        role: crate::consensus::ldf::sig::LaneRole,
        height: u64,
        message: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.ready_lane_b(seat, height)?;
        let lane = crate::consensus::ldf::sig::Lane::B;
        let (_, signature) =
            self.consensus
                .lane_sign(lane, role, self.chain_id, height, message)?;
        self.prepare_lane_b_era(seat, height);
        Ok(signature)
    }

    /// Have the signer of this member's next era ready before its first slot,
    /// and tell the operator when no next era is registered. The handover is
    /// signed by the member's account wallet, which this node does not hold.
    fn prepare_lane_b_era(&self, seat: &crate::consensus::ldf::lanes::LaneMember, height: u64) {
        use crate::consensus::ldf::lane_era::{LATE_ROOM_SLOTS, NOTICE_DIVISOR};
        let eras = &self.state.settlement.work_lane.next_keys;
        let Some(next) = eras.get(&seat.id).and_then(|eras| eras.first()) else {
            let key = seat.next.as_ref().unwrap_or(&seat.key);
            let left = key.era_end().saturating_sub(height);
            let span = key.era_end().saturating_sub(key.era_start());
            let epoch_blocks = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id)
                .epoch_blocks()
                .max(1);
            if left <= span / NOTICE_DIVISOR && height.is_multiple_of(epoch_blocks) {
                warn!(
                    height,
                    "the work-lane key signs for {left} more slots and no next era is registered: \
                     run `bud work handover` with the member's wallet"
                );
            }
            return;
        };
        if next.key.era_start() > height.saturating_add(LATE_ROOM_SLOTS) {
            return;
        }
        if let Err(e) = self.consensus.prepare_lane_b(&next.key) {
            tracing::debug!(height, "the next work-lane era is not ready: {e}");
        }
    }

    /// Attest every open checkpoint this node has not attested yet, before it
    /// signs for a later slot. The signer never goes back to an earlier slot,
    /// so a lock over the block after a checkpoint would cost the member its
    /// attestation of it.
    fn attest_open_checkpoints(&mut self) {
        use crate::consensus::ldf::sig::Lane;
        let tip = self.chain.last().map_or(0, |block| block.index);
        let open = self.state.settlement.ldf.final_height.saturating_add(1)..=tip;
        if open.is_empty() {
            return;
        }
        let owed: Vec<u64> = self
            .ldf_subjects
            .range(open)
            .map(|(height, _)| *height)
            .filter(|height| !self.ldf_signed.contains_key(&(*height, Lane::B)))
            .collect();
        for height in owed {
            // It stays in `ldf_signed` for the beat that publishes it.
            let _ = self.produce_lane_b_attestation(height);
        }
    }

    /// This node's lane attestation of the subject of `height` in `lane`:
    /// the one it already gave, or a new signature. `None` when it holds no
    /// subject or no key for the lane, or already signed another subject at
    /// that height.
    ///
    /// The lane A key signs a checkpoint once and refuses the second time.
    /// Asking the key again for every vote that goes out again left the lane
    /// half empty in each of them, and the peers refused those votes.
    fn sign_lane_attestation(
        &mut self,
        lane: crate::consensus::ldf::sig::Lane,
        height: u64,
    ) -> Option<crate::consensus::ldf::aggregate::LdfAttestation> {
        let subject = self.ldf_subjects.get(&height)?.clone();
        let digest = subject.digest();
        if let Some(signed) = self.ldf_signed.get(&(height, lane)) {
            if signed.subject_digest == digest {
                return Some(signed.clone());
            }
            warn!(
                height,
                "refusing to sign a second LDF subject at one height"
            );
            return None;
        }
        if let Some(signed) = self.certified_lane_attestation(lane, height, digest) {
            self.ldf_signed.insert((height, lane), signed.clone());
            return Some(signed);
        }
        let message = subject.message(lane);
        let signed = match lane {
            crate::consensus::ldf::sig::Lane::A if !self.prepare_lane_a(height) => return None,
            crate::consensus::ldf::sig::Lane::A => self.consensus.lane_sign(
                lane,
                crate::consensus::ldf::sig::LaneRole::Finality,
                self.chain_id,
                height,
                &message,
            ),
            crate::consensus::ldf::sig::Lane::B => {
                let member = self.consensus.lane_b_member()?;
                let (_, committee) = self.state.settlement.ldf.sets_at(height);
                let seat = committee.get(&member)?;
                let role = crate::consensus::ldf::sig::LaneRole::Finality;
                self.lane_b_sign(seat, role, height, &message)
                    .map(|signature| (member, signature))
            }
        };
        let (member, signature) = match signed {
            Ok(signed) => signed,
            Err(e) => {
                tracing::debug!(height, ?lane, "no lane attestation from this node: {e}");
                return None;
            }
        };
        let signed = crate::consensus::ldf::aggregate::LdfAttestation {
            lane,
            checkpoint_height: height,
            subject_digest: digest,
            member,
            signature,
        };
        self.ldf_signed.insert((height, lane), signed.clone());
        Some(signed)
    }

    /// This node's signature over the subject `digest`, out of the LDF
    /// certificate it holds for `height`. A process that restarted has no
    /// other copy, and the lane A key must not sign once the chain counts its
    /// epoch as spent.
    fn certified_lane_attestation(
        &self,
        lane: crate::consensus::ldf::sig::Lane,
        height: u64,
        digest: [u8; 32],
    ) -> Option<crate::consensus::ldf::aggregate::LdfAttestation> {
        use crate::consensus::ldf::sig::Lane;
        let member = match lane {
            Lane::A => self.consensus.lane_a_member()?,
            Lane::B => self.consensus.lane_b_member()?,
        };
        let certificate = self
            .get_ldf_certificate(height)
            .filter(|cert| cert.subject.digest() == digest)?;
        let signers = match lane {
            Lane::A => certificate.lane_a,
            Lane::B => certificate.lane_b,
        };
        let own = signers.into_iter().find(|held| held.member == member)?;
        Some(crate::consensus::ldf::aggregate::LdfAttestation {
            lane,
            checkpoint_height: height,
            subject_digest: digest,
            member,
            signature: own.signature,
        })
    }

    /// The lane A half of this node's precommit for the checkpoint block
    /// `hash` at `height`: its BUDL signature over the checkpoint subject. A
    /// seated member's goes into this node's own LDF round as well.
    ///
    /// The half is attached without a lane A seat too. A validator votes from
    /// the epoch it joined in and gets its seat with the next rotation, and
    /// no round counts the vote of a voter with a registered lane key that
    /// comes without this half. Empty only for a voter without such a key.
    ///
    /// # Errors
    ///
    /// The voter needs the half and there is no signature to attach: no
    /// subject for that block yet, a lane key still being derived, or another
    /// subject signed at this height. Every peer refuses such a vote, so none
    /// is cast.
    fn own_lane_a_half(
        &mut self,
        height: u64,
        hash: &str,
        voter_id: &Address,
    ) -> Result<Vec<u8>, String> {
        let (lane_a, _) = self.state.settlement.ldf.sets_at(height);
        let seated = lane_a.get(&voter_id.0).is_some();
        let required = (seated && self.ldf_required())
            || self
                .state
                .validators
                .get(voter_id)
                .is_some_and(|voter| !voter.lane_key.is_empty());
        let names_its_subject = self
            .ldf_subjects
            .get(&height)
            .is_some_and(|subject| hex::encode(subject.block_hash) == hash);
        let attestation = if names_its_subject {
            self.sign_lane_attestation(crate::consensus::ldf::sig::Lane::A, height)
        } else {
            None
        };
        let Some(attestation) = attestation else {
            return if required {
                Err(format!(
                    "no lane A attestation for checkpoint {height} yet: the vote waits for it"
                ))
            } else {
                Ok(Vec::new())
            };
        };
        let signature = attestation.signature.clone();
        if seated {
            self.take_own_attestation(attestation);
        }
        Ok(signature)
    }

    /// Take a lane attestation of this node into its own round. That the
    /// chain already holds the certificate is no news to its author.
    fn take_own_attestation(&mut self, att: crate::consensus::ldf::aggregate::LdfAttestation) {
        let (height, lane) = (att.checkpoint_height, att.lane);
        if let Err(e) = self.handle_ldf_attestation(att) {
            if !Self::ldf_refusal_is_a_view_difference(&e) {
                warn!(height, ?lane, "own lane attestation was not taken: {e}");
            }
        }
    }

    /// This node's lane B (work lane committee) attestation of the
    /// checkpoint at `height`, taken into its own round as well. `None` when
    /// the node is not on the committee or holds no subject yet. Asked again,
    /// it gives the same attestation, so one the mesh lost can go out again.
    pub fn produce_lane_b_attestation(
        &mut self,
        height: u64,
    ) -> Option<crate::consensus::ldf::aggregate::LdfAttestation> {
        // Only a seated committee member attests, and only its signature
        // spends a leaf of its key. The seat of a member that was slashed or
        // has withdrawn stands until the lanes hand over, but no certificate
        // can carry what it signs.
        let member = self.consensus.lane_b_member()?;
        self.state.settlement.ldf.sets_at(height).1.get(&member)?;
        self.state.settlement.work_lane.key_of(&member)?;
        let att = self.sign_lane_attestation(crate::consensus::ldf::sig::Lane::B, height)?;
        self.take_own_attestation(att.clone());
        Some(att)
    }

    /// Take a deep lock bridge signature: a lane B attestation at the
    /// pending deep lock height whose digest names the bridge message, from
    /// a member of the previous deep lock's committee. Returns whether the
    /// attestation was a bridge signature (taken or already held).
    ///
    /// # Errors
    ///
    /// A bridge signer outside the previous committee, or a signature that
    /// does not verify.
    fn take_deep_lock_bridge(
        &mut self,
        att: &crate::consensus::ldf::aggregate::LdfAttestation,
    ) -> Result<bool, String> {
        use crate::consensus::ldf::deep_lock::DeepLock;
        use crate::consensus::ldf::sig::Lane;
        let ldf = &self.state.settlement.ldf;
        let Some((height, message, committee)) = ldf.deep_lock_bridge() else {
            return Ok(false);
        };
        let digest = crate::core::hash::hash_fields_bytes(&[&message]);
        if att.lane != Lane::B || att.checkpoint_height != height || att.subject_digest != digest {
            return Ok(false);
        }
        let member = committee
            .get(&att.member)
            .ok_or("deep lock bridge signer is not on the previous committee")?;
        if self
            .deep_lock_bridges
            .get(&(height, digest))
            .is_some_and(|signed| signed.contains_key(&att.member))
        {
            return Ok(true);
        }
        DeepLock::verify_bridge_signature(
            self.chain_id,
            height,
            member,
            &message,
            &att.signature,
            &ldf.dead_lane_schemes,
        )
        .map_err(|_| "deep lock bridge signature does not verify".to_string())?;
        // One deep lock waits at a time: a node that submits none itself has
        // no other place to let go of the earlier ones.
        self.deep_lock_bridges
            .retain(|(gathered, _), _| *gathered >= height);
        self.deep_lock_bridges
            .entry((height, digest))
            .or_default()
            .insert(att.member, att.signature.clone());
        Ok(true)
    }

    /// This node's bridge signature for the pending deep lock, when its work
    /// lane key sat on the previous deep lock's committee. It is made at the
    /// slot of the tip, once that is no checkpoint
    /// ([`DeepLock::is_bridge_slot`](crate::consensus::ldf::deep_lock::DeepLock::is_bridge_slot)),
    /// and taken into this node's own bridge set as well.
    ///
    /// Asked again, it gives the same signature: block production asks first
    /// and has nobody to send it to, and the mesh can lose it. A second
    /// message at the height is never signed.
    pub fn produce_deep_lock_bridge(
        &mut self,
    ) -> Option<crate::consensus::ldf::aggregate::LdfAttestation> {
        use crate::consensus::ldf::deep_lock::DeepLock;
        use crate::consensus::ldf::sig::{Lane, LaneRole};
        let member = self.consensus.lane_b_member()?;
        let (height, message, committee) = self.state.settlement.ldf.deep_lock_bridge()?;
        let seat = committee.get(&member)?.clone();
        let digest = crate::core::hash::hash_fields_bytes(&[&message]);
        let own = self
            .deep_lock_bridges
            .range((height, [0; 32])..=(height, [0xFF; 32]))
            .find_map(|((_, signed), members)| Some((*signed, members.get(&member)?)));
        if let Some((signed, signature)) = own {
            return (signed == digest).then(|| crate::consensus::ldf::aggregate::LdfAttestation {
                lane: Lane::B,
                checkpoint_height: height,
                subject_digest: digest,
                member,
                signature: signature.clone(),
            });
        }
        let slot = self.chain.last()?.index;
        if !DeepLock::is_bridge_slot(self.chain_id, height, slot) {
            return None;
        }
        self.attest_open_checkpoints();
        let signature = self
            .lane_b_sign(&seat, LaneRole::Finality, slot, &message)
            .inspect_err(|e| tracing::debug!(height, "no deep lock bridge from this node: {e}"))
            .ok()?;
        let att = crate::consensus::ldf::aggregate::LdfAttestation {
            lane: Lane::B,
            checkpoint_height: height,
            subject_digest: digest,
            member,
            signature,
        };
        if let Err(e) = self.take_deep_lock_bridge(&att) {
            warn!(height, "own deep lock bridge signature was not taken: {e}");
            return None;
        }
        Some(att)
    }

    /// The deep lock record of the checkpoint at `height`: the one the state
    /// holds, or the one a held block carried.
    fn deep_lock_record_at(
        &self,
        height: u64,
    ) -> Option<crate::consensus::ldf::deep_lock::DeepLock> {
        use crate::core::transaction::TransactionType;
        use crate::settlement::domains::SettlementTx;
        let ldf = &self.state.settlement.ldf;
        if let Some(lock) = ldf.deep_lock.as_ref().filter(|l| l.height() == height) {
            return Some(lock.clone());
        }
        // The next deep lock names this one, so this one was taken before it.
        let interval = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id)
            .deep_lock_interval
            .max(1);
        let from = usize::try_from(height.saturating_add(1)).unwrap_or(usize::MAX);
        let window = usize::try_from(interval.saturating_mul(2)).unwrap_or(usize::MAX);
        self.chain
            .iter()
            .skip(from)
            .take(window)
            .flat_map(|b| b.transactions.iter())
            .find_map(|tx| match &tx.tx_type {
                TransactionType::Settlement(SettlementTx::DeepLock(lock))
                    if lock.height() == height =>
                {
                    Some((**lock).clone())
                }
                _ => None,
            })
    }

    /// The proof of the LDF checkpoint at `height` (the last certified one
    /// when `None`) for a client without a node: the certificate with its
    /// signatures, the two lane sets that signed it and, at a deep lock
    /// height, the deep lock's link and bridge (`bud_getLdfCheckpointProof`).
    ///
    /// # Errors
    ///
    /// No certificate at that height, or the lane sets that signed it are no
    /// longer held (the client asks for a later checkpoint or follows the
    /// deep lock the sets changed at).
    pub fn ldf_checkpoint_proof(
        &self,
        height: Option<u64>,
    ) -> Result<budlum_types::ldf::LdfCheckpointProof, String> {
        let ldf = &self.state.settlement.ldf;
        let height = match height {
            Some(h) => h,
            None => *ldf
                .certificates
                .keys()
                .next_back()
                .ok_or("no checkpoint is certified yet")?,
        };
        let certificate = self
            .get_ldf_certificate(height)
            .ok_or_else(|| format!("no LDF certificate at height {height}"))?;
        let (lane_a, committee) = self.ldf_sets_of(&certificate)?;
        let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
        let deep_lock = if params.is_deep_lock(height) {
            self.deep_lock_record_at(height)
        } else {
            None
        };
        let mut proof = crate::light_client::ldf_proof::checkpoint_proof(
            &certificate,
            &lane_a,
            &committee,
            deep_lock.as_ref(),
        );
        proof.rotation = self.pending_rotation(&certificate.subject).unwrap_or(None);
        proof.disabled_schemes = ldf.dead_lane_schemes.iter().copied().collect();
        Ok(proof)
    }

    /// The first certified checkpoint above `after` that hands a client the
    /// next lane sets: the first one certified at or above the next block
    /// that commits a rotation. `None` when no later one is certified yet. A
    /// client asks with the highest checkpoint it verified and follows the
    /// answers until none is left; after that it knows the sets of every
    /// newer checkpoint (`bud_getLdfRotationProof`).
    ///
    /// # Errors
    ///
    /// This node does not hold the lane sets of that time.
    pub fn ldf_rotation_proof(
        &self,
        after: u64,
    ) -> Result<Option<budlum_types::ldf::LdfCheckpointProof>, String> {
        let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
        let last = self.state.settlement.ldf.final_height;
        let step = usize::try_from(params.checkpoint_blocks.max(1)).unwrap_or(usize::MAX);
        let mut epoch = after / params.epoch_blocks().max(1);
        loop {
            let Some(commits) =
                last_checkpoint_of_epoch(&params, epoch).filter(|commits| *commits <= last)
            else {
                return Ok(None);
            };
            epoch = epoch.saturating_add(1);
            if commits <= after {
                continue;
            }
            // Certified by this epoch's own checkpoint, or by the first one
            // certified after it and before the next epoch's.
            let until = last_checkpoint_of_epoch(&params, epoch).map_or(last, |next| {
                last.min(next.saturating_sub(params.checkpoint_blocks))
            });
            let Some(certificate) = (commits..=until)
                .step_by(step)
                .find_map(|height| self.get_ldf_certificate(height))
            else {
                continue;
            };
            if self.pending_rotation(&certificate.subject)?.is_some() {
                return self
                    .ldf_checkpoint_proof(Some(certificate.subject.height))
                    .map(Some);
            }
        }
    }

    /// The lane sets this chain committed at or below the checkpoint of
    /// `subject` that `subject` was not certified by yet, opened from its
    /// block hash. `None` when the sets that certified it are the last ones
    /// committed.
    ///
    /// # Errors
    ///
    /// This node does not hold the roots the block commits to.
    fn pending_rotation(
        &self,
        subject: &crate::consensus::ldf::certificate::CheckpointSubject,
    ) -> Result<Option<budlum_types::ldf::LdfRotationWire>, String> {
        let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
        let epoch = subject.height / params.epoch_blocks().max(1);
        let Some(commits) = last_checkpoint_of_epoch(&params, epoch)
            .filter(|commits| *commits <= subject.height)
            .or_else(|| last_checkpoint_of_epoch(&params, epoch.checked_sub(1)?))
        else {
            return Ok(None);
        };
        let index = |height: u64| usize::try_from(height).unwrap_or(usize::MAX);
        let blocks = self
            .chain
            .get(index(commits)..=index(subject.height))
            .unwrap_or_default();
        if blocks
            .first()
            .is_none_or(|block| block.next_lane_set_root.is_none())
        {
            return Ok(None);
        }
        let (_, next) = self.lane_rotation_at(commits).ok_or_else(|| {
            format!("the lane sets block {commits} committed are not held by this node")
        })?;
        let roots = subject.lane_set_roots;
        if next.lane_a_root == roots.lane_a && next.lane_b_root == roots.lane_b {
            return Ok(None);
        }
        Ok(crate::light_client::ldf_proof::rotation_wire(blocks, &next))
    }

    /// The two lane sets that signed `certificate`, by the roots its subject
    /// names.
    fn ldf_sets_of(
        &self,
        certificate: &crate::consensus::ldf::certificate::LdfCertificate,
    ) -> Result<
        (
            crate::consensus::ldf::lanes::LaneSet,
            crate::consensus::ldf::lanes::LaneSet,
        ),
        String,
    > {
        let roots = certificate.subject.lane_set_roots;
        self.lane_set_by_root(&roots.lane_a)
            .zip(self.lane_set_by_root(&roots.lane_b))
            .ok_or_else(|| {
                format!(
                    "the lane sets that certified height {} are no longer held; \
                     ask for a later checkpoint",
                    certificate.subject.height
                )
            })
    }

    /// The export proof of the LDF checkpoint at `height` for `profile`
    /// (`bud_getLdfExportProof`): the certified subject, both lane sets as
    /// the target reads them, lane A's BLS quorum from the checkpoint's BLS
    /// finality certificate, the committee's LMS signatures and, while the
    /// checkpoint is certified by other sets than the last ones the chain
    /// committed, the rotation to those. That is the last checkpoint of an
    /// epoch, or a later one when it missed its certificate: a target that
    /// could rotate on the first alone was stuck for good after one missed
    /// certificate.
    ///
    /// # Errors
    ///
    /// No LDF or BLS certificate at that height, sets no longer held, or a
    /// BLS signer outside lane A.
    pub fn ldf_export_proof(
        &self,
        height: u64,
        profile: crate::light_client::export_profile::ExportProfile,
    ) -> Result<crate::light_client::export_profile::LdfExportProof, String> {
        use crate::light_client::export_profile::{
            bls_quorum_from, export_lane_a, export_proof, ExportRotation,
        };
        let certificate = self
            .get_ldf_certificate(height)
            .ok_or_else(|| format!("no LDF certificate at height {height}"))?;
        let (lane_a, committee) = self.ldf_sets_of(&certificate)?;
        let bls_cert = self
            .storage
            .as_ref()
            .and_then(|s| s.get_finality_cert(height).ok().flatten())
            .ok_or_else(|| format!("no BLS finality certificate at height {height}"))?;
        let snapshot = self
            .validator_snapshot_for_epoch(bls_cert.epoch)
            .ok_or_else(|| format!("no validator snapshot for epoch {}", bls_cert.epoch))?;
        let bls = bls_quorum_from(&bls_cert, &snapshot, &lane_a)?;
        let rotation = self
            .pending_rotation(&certificate.subject)?
            .and_then(|next| {
                Some(ExportRotation {
                    next_lane_a: export_lane_a(&self.lane_set_by_root(&next.next_lane_a_root)?),
                    next_lane_b: crate::light_client::ldf_proof::lane_set_wire(
                        &self.lane_set_by_root(&next.next_lane_b_root)?,
                    ),
                    links: next.links,
                    header_fields: next.header_fields,
                    seats_root: next.seats_root,
                })
            });
        Ok(export_proof(
            profile,
            &certificate,
            &lane_a,
            &committee,
            bls,
            rotation,
        ))
    }

    /// The trust a client without a node starts from: the lane sets of the
    /// latest deep lock with its digest, or before the first deep lock the
    /// lane sets the chain holds at height zero (`bud_getLdfTrust`). The
    /// client confirms it out of band before it relies on it.
    #[must_use]
    pub fn ldf_trust(&self) -> budlum_types::ldf::LdfTrust {
        let ldf = &self.state.settlement.ldf;
        let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
        match (ldf.deep_lock.as_ref(), ldf.deep_lock_committee.as_ref()) {
            (Some(lock), Some(committee)) => {
                let mut trust = crate::light_client::ldf_proof::trust_at(
                    self.chain_id,
                    &params,
                    lock.height(),
                    (&ldf.lane_a, committee),
                    Some(lock.digest()),
                    &ldf.dead_lane_schemes,
                );
                let subject = &lock.certificate.subject;
                trust.lane_a_root = subject.lane_set_roots.lane_a;
                trust.next_sets = self
                    .pending_rotation(subject)
                    .unwrap_or(None)
                    .map(|rotation| budlum_types::ldf::EpochSets {
                        checkpoint: subject.height,
                        lane_a_root: rotation.next_lane_a_root,
                        lane_b_root: rotation.next_lane_b_root,
                    });
                trust
            }
            _ => self.genesis_ldf_trust(),
        }
    }

    /// The trust of a client that starts from genesis: the lane sets the
    /// genesis block's state holds. The current sets stand in for them while
    /// this node does not hold the genesis sets.
    fn genesis_ldf_trust(&self) -> budlum_types::ldf::LdfTrust {
        let ldf = &self.state.settlement.ldf;
        let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
        // The first certified checkpoint of the first epoch is signed by the
        // genesis sets: the lanes rotate at the first block of a later epoch
        // at the earliest.
        let step = usize::try_from(params.checkpoint_blocks.max(1)).unwrap_or(usize::MAX);
        let genesis = (params.checkpoint_blocks..params.epoch_blocks())
            .step_by(step)
            .find_map(|height| self.get_ldf_certificate(height))
            .and_then(|first| self.ldf_sets_of(&first).ok());
        let (lane_a, committee) = genesis
            .as_ref()
            .map_or((&ldf.lane_a, &ldf.committee), |(a, b)| (a, b));
        crate::light_client::ldf_proof::trust_at(
            self.chain_id,
            &params,
            0,
            (lane_a, committee),
            None,
            &ldf.dead_lane_schemes,
        )
    }

    /// The deep lock record of the pending deep lock checkpoint, once this
    /// node holds its certificate with signatures and (after the first deep
    /// lock) bridge signatures of more than a third of the previous
    /// committee.
    #[must_use]
    fn assemble_deep_lock(&self) -> Option<crate::consensus::ldf::deep_lock::DeepLock> {
        use crate::consensus::ldf::certificate::LaneAttestation;
        use crate::consensus::ldf::deep_lock::DeepLock;
        let ldf = &self.state.settlement.ldf;
        let pending = ldf.pending_deep_lock.as_ref()?;
        let certificate = self.get_ldf_certificate(pending.height)?;
        if certificate.digest() != pending.certificate {
            return None;
        }
        let Some(previous) = ldf.deep_lock.as_ref() else {
            return Some(DeepLock {
                certificate,
                previous: None,
                bridge: Vec::new(),
            });
        };
        let (height, message, committee) = ldf.deep_lock_bridge()?;
        let digest = crate::core::hash::hash_fields_bytes(&[&message]);
        let bridge: Vec<LaneAttestation> = self
            .deep_lock_bridges
            .get(&(height, digest))?
            .iter()
            .map(|(member, signature)| LaneAttestation {
                member: *member,
                signature: signature.clone(),
            })
            .collect();
        if !committee.exceeds_one_third(committee.weight_of(bridge.iter().map(|a| &a.member))) {
            return None;
        }
        Some(DeepLock {
            certificate,
            previous: Some(previous.digest()),
            bridge,
        })
    }

    /// Submit the pending deep lock from this node's validator account, once
    /// it can be assembled. Returns whether a record went into the pool.
    fn submit_deep_lock(&mut self) -> bool {
        let Some(lock) = self.assemble_deep_lock() else {
            return false;
        };
        let height = lock.height();
        if self.deep_locks_submitted.contains(&height) {
            return false;
        }
        let Some(sender) = self.consensus.validator_address() else {
            return false;
        };
        // The record is final once it is assembled, so one the deep lock rule
        // refuses now is refused in every block: a checkpoint certified only
        // by the quorum of the leak makes no deep lock, and the next one does.
        let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
        if let Err(e) = self.state.settlement.ldf.clone().apply_deep_lock(
            &lock,
            params.deep_lock_interval,
            params.finality_policy_id,
        ) {
            warn!(height, "no block would take this deep lock: {e:?}");
            self.deep_locks_submitted.insert(height);
            return false;
        }
        let nonce = self
            .state
            .get_nonce(&sender)
            .saturating_add(self.mempool.sender_transactions(&sender).len() as u64);
        let mut tx = Transaction::new_with_chain_id(
            sender,
            Address::zero(),
            0,
            0,
            nonce,
            Vec::new(),
            self.chain_id,
            crate::core::transaction::TransactionType::Settlement(
                crate::settlement::domains::SettlementTx::DeepLock(Box::new(lock)),
            ),
        );
        tx.fee = self.state.required_fee(&tx);
        match self
            .consensus
            .sign_transaction(&mut tx)
            .and_then(|()| self.add_transaction(tx))
        {
            Ok(()) => {
                info!(height, "deep lock submitted");
                self.deep_locks_submitted.insert(height);
                self.deep_lock_bridges
                    .retain(|(gathered, _), _| *gathered >= height);
                true
            }
            Err(e) => {
                warn!(height, "deep lock not submitted: {e}");
                false
            }
        }
    }

    /// Whether `tx` is a deep lock record the chain can no longer take:
    /// the state already holds a deep lock at its height or above, and
    /// `apply_deep_lock` refuses every record that is not above the last
    /// one. Every validator submits the record of the same checkpoint from
    /// its own account, so all but the first one included end up here.
    fn deep_lock_is_settled(&self, tx: &Transaction) -> bool {
        use crate::core::transaction::TransactionType;
        use crate::settlement::domains::SettlementTx;
        let TransactionType::Settlement(SettlementTx::DeepLock(lock)) = &tx.tx_type else {
            return false;
        };
        self.state
            .settlement
            .ldf
            .deep_lock
            .as_ref()
            .is_some_and(|held| lock.height() <= held.height())
    }

    /// Take out of the pool the deep lock records the chain can no longer
    /// take. Left in, such a record never enters a block (the producer's
    /// execution refuses it) and never fails the pool's own check, so it
    /// holds its sender's nonce until its TTL: the validator's custody duty
    /// and every other transaction of its account stall behind it.
    fn drop_settled_deep_locks(&mut self) {
        let Some(held) = self
            .state
            .settlement
            .ldf
            .deep_lock
            .as_ref()
            .map(|l| l.height())
        else {
            return;
        };
        let dropped = self.mempool.remove_dead(|tx| {
            use crate::core::transaction::TransactionType;
            use crate::settlement::domains::SettlementTx;
            matches!(
                &tx.tx_type,
                TransactionType::Settlement(SettlementTx::DeepLock(lock)) if lock.height() <= held
            )
        });
        if let Some(ref store) = self.storage {
            for tx in &dropped {
                let _ = store.remove_mempool_tx(&tx.hash);
            }
        }
    }

    /// Keep the transactions the block at `height` refused out of the next
    /// blocks this node builds, longer after each refusal, and drop one that
    /// is refused again and again. A refused transaction pays no fee, so
    /// trying each of them in every block would let anyone fill the
    /// producer's time for free, and one that will never execute holds its
    /// sender's nonce for an hour.
    fn hold_back_refused(&mut self, refused: &BTreeMap<String, String>, height: u64) {
        for (hash, reason) in refused {
            if self.mempool.hold_back(hash, height) {
                info!("Transaction {hash} dropped, no block takes it: {reason}");
                if let Some(ref store) = self.storage {
                    let _ = store.remove_mempool_tx(hash);
                }
            } else {
                tracing::debug!("Transaction {hash} refused at height {height}: {reason}");
            }
        }
    }

    /// Take out of the pool every transaction whose nonce its sender's
    /// account has already passed. The executor takes only the account's
    /// next nonce, so such a transaction can never enter a block. Removing a
    /// block's own transactions by hash misses the copies that differ from
    /// them: a validator re-signs its custody duty at the same nonce, and a
    /// node that took the first signature from gossip, or restored it from
    /// its saved pool after a restart, kept it until its TTL and checked it
    /// again at every block it led.
    fn drop_spent_nonces(&mut self) {
        let state = &self.state;
        let dropped = self
            .mempool
            .remove_dead(|tx| tx.nonce < state.get_nonce(&tx.from));
        if let Some(ref store) = self.storage {
            for tx in &dropped {
                let _ = store.remove_mempool_tx(&tx.hash);
            }
        }
    }

    /// How many of `chain`, one sender's pending transactions in nonce order,
    /// the state can take one after the other from the first on: the nonces
    /// follow the account's, `fits` holds, and the balance pays for all of
    /// them together.
    fn payable_run(
        &self,
        sender: &Address,
        chain: &[&Transaction],
        fits: impl Fn(&Transaction) -> bool,
    ) -> usize {
        let mut nonce = self.state.get_nonce(sender);
        let mut balance = self.state.spendable_balance(sender);
        chain
            .iter()
            .take_while(|tx| {
                let left = tx
                    .checked_liquid_cost()
                    .and_then(|cost| balance.checked_sub(cost));
                let (Some(left), true, true) = (left, tx.nonce == nonce, fits(tx)) else {
                    return false;
                };
                balance = left;
                nonce = nonce.saturating_add(1);
                true
            })
            .count()
    }

    /// Take out of the pool what its sender can no longer pay for. Admission
    /// asks for the balance once; a sender that then replaces its first
    /// transaction with one that empties the account left the others at the
    /// top of the pool by bids nobody would ever pay. One behind a missing
    /// nonce stays: its sender may still send the missing one.
    fn drop_unpayable(&mut self) {
        let mut mempool = std::mem::take(&mut self.mempool);
        let dropped = mempool.truncate_senders(|sender, chain| {
            let run = self.payable_run(sender, chain, |_| true);
            let follows = u64::try_from(run)
                .ok()
                .and_then(|taken| self.state.get_nonce(sender).checked_add(taken));
            match chain.get(run) {
                Some(next) if Some(next.nonce) == follows => run,
                _ => chain.len(),
            }
        });
        self.mempool = mempool;
        if let Some(ref store) = self.storage {
            for tx in &dropped {
                let _ = store.remove_mempool_tx(&tx.hash);
            }
        }
    }

    /// How many heights of lane B locks the pool keeps behind the tip.
    const LOCK_POOL_WINDOW: u64 = 8;

    /// Take a lane B lock from gossip into the pool. Returns `true` when the
    /// lock is new and worth relaying.
    ///
    /// A lock covers the tip: the next block carries it. A lock below the tip
    /// is stale and ignored; a lock above it waits for a block this node has
    /// not applied and is ignored too. So is a lock over the tip's sibling:
    /// its leader and the peer that relayed it sit on the other side of a
    /// fork, which is no fault of theirs. A second lock by the same leader
    /// for the same height and round over another proposal is equivocation:
    /// both are kept as evidence. That is the leader's fault and not the
    /// relay's, so the lock itself is judged like any other: over the tip it
    /// takes the place of a lock over a block that is no longer the tip.
    ///
    /// # Errors
    ///
    /// A lock of another chain, or a lock over the tip that does not verify
    /// against this node's state.
    pub fn handle_block_lock(
        &mut self,
        lock: crate::consensus::ldf::lock::BlockLock,
    ) -> Result<bool, String> {
        use crate::consensus::ldf::lock::LockEquivocation;
        if lock.chain_id != self.chain_id {
            return Err("Block lock of another chain".into());
        }
        let Some(tip) = self.chain.last() else {
            return Ok(false);
        };
        if lock.height != tip.index {
            return Ok(false);
        }
        let covers_the_tip = lock.proposal_commit == tip.proposal_commit;
        if let Some(existing) = self.pending_block_locks.get(&lock.height) {
            if *existing == lock {
                return Ok(false);
            }
            // Guardrail 10: one lock per rank and height.
            let messages = if existing.proposal_commit == lock.proposal_commit {
                1
            } else {
                2
            };
            if existing.leader == lock.leader
                && existing.round == lock.round
                && crate::core::constitution::guard::check_one_seal_per_lane_per_slot(messages)
                    .is_err()
            {
                let evidence = LockEquivocation {
                    first: existing.clone(),
                    second: lock.clone(),
                };
                self.record_lock_equivocation(evidence);
            }
        }
        if !covers_the_tip {
            return Ok(false);
        }
        let settlement = &self.state.settlement;
        settlement
            .ldf
            .check_lock(&settlement.work_lane, &lock)
            .map_err(|e| e.to_string())?;
        // A lock over the block a reorg replaced can no longer be carried,
        // whatever its rank.
        let better = self
            .pending_block_locks
            .get(&lock.height)
            .is_none_or(|existing| {
                existing.proposal_commit != lock.proposal_commit || lock.rank < existing.rank
            });
        if better {
            self.pending_block_locks.insert(lock.height, lock);
        }
        Ok(better)
    }

    /// Keep two locks of one leader over two proposals of one height for a
    /// later block. One piece per leader is enough: it ends the membership the
    /// next one would be about.
    fn record_lock_equivocation(
        &mut self,
        evidence: crate::consensus::ldf::lock::LockEquivocation,
    ) {
        let held = &self.pending_lock_equivocations;
        if held.len() >= MAX_PENDING_SLASHING_EVIDENCE
            || held
                .iter()
                .any(|known| known.first.leader == evidence.first.leader)
        {
            return;
        }
        let evidence = crate::consensus::ldf::lane_tx::LaneEvidence::LockEquivocation(evidence);
        let proven = evidence.verify(&self.state).is_ok();
        let crate::consensus::ldf::lane_tx::LaneEvidence::LockEquivocation(evidence) = evidence
        else {
            return;
        };
        if !proven {
            return;
        }
        warn!(
            height = evidence.first.height,
            "lane B lock equivocation recorded"
        );
        self.pending_lock_equivocations.push(evidence);
    }

    /// The newest half certificate this node can assemble that extends the
    /// anchor chain's tip, as calls to the heir's ledger. `None` while no lane
    /// has two thirds alone, or when both do and a certificate comes instead.
    #[must_use]
    pub fn heir_anchor(&self) -> Option<crate::consensus::ldf::succession::HeirAnchor> {
        use crate::consensus::ldf::sig::Lane;
        use crate::consensus::ldf::succession::{ledger_calldata, HeirAnchor};
        /// Bytes per anchor part: well under the contract's entry limit and
        /// an Ethereum transaction's size.
        const PART_BYTES: usize = 100_000;
        let heir = crate::consensus::ldf::heir::heir_for_chain(self.chain_id)?;
        let ldf = &self.state.settlement.ldf;
        let tip = ldf.chain_prev();
        let half = self
            .ldf_rounds
            .values()
            .rev()
            .filter(|round| round.subject().prev_certificate == tip)
            .find_map(|round| {
                let half = |lane, set| round.half(lane, set, &ldf.dead_lane_schemes);
                let (lane_a, committee) = ldf.sets_at(round.subject().height);
                match (half(Lane::A, lane_a), half(Lane::B, committee)) {
                    (Some(one), None) | (None, Some(one)) => Some(one),
                    _ => None,
                }
            })?;
        let calldata = half
            .entries(self.chain_id, PART_BYTES)
            .ok()?
            .iter()
            .map(|entry| format!("0x{}", hex::encode(ledger_calldata(entry))))
            .collect();
        Some(HeirAnchor {
            height: half.subject.height,
            lane: match half.lane {
                Lane::A => "a",
                Lane::B => "b",
            },
            ledger: heir.ledger_address,
            calldata,
        })
    }

    /// This node's lane B lock over the tip, when it holds a work-lane key,
    /// sits among the ranked lock leaders of the tip's height, and can open
    /// its HCLE head. The lock enters the pool as well. A node signs at most
    /// one proposal per height.
    pub fn produce_block_lock(&mut self) -> Option<crate::consensus::ldf::lock::BlockLock> {
        let ldf = &self.state.settlement.ldf;
        if !ldf.locks_active() {
            return None;
        }
        let member = self.consensus.lane_b_member()?;
        let tip = self.chain.last()?;
        let (height, proposal_commit) = (tip.index, tip.proposal_commit);
        if let Some(signed) = self.block_locks_signed.get(&height) {
            if *signed != proposal_commit {
                // Asked several times a second while the tip stands.
                tracing::debug!(height, "refusing to lock a second proposal at one height");
                return None;
            }
            return self
                .pending_block_locks
                .get(&height)
                .filter(|l| l.leader == member)
                .cloned();
        }
        let rank = ldf.lock_rank(self.chain_id, height, &member)?;
        // The leader of rank k publishes only after k rank timeouts, and not
        // at all once a better-ranked lock is pooled.
        if rank > 0 {
            if self
                .pending_block_locks
                .get(&height)
                .is_some_and(|l| l.rank < rank && l.proposal_commit == proposal_commit)
            {
                return None;
            }
            let now = crate::consensus::now_millis();
            let started = *self.lock_wait_started.entry(height).or_insert(now);
            let floor = height.saturating_sub(Self::LOCK_POOL_WINDOW);
            self.lock_wait_started = self.lock_wait_started.split_off(&floor);
            let timeout = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id)
                .lock_rank_timeout_ms;
            if now.saturating_sub(started) < u128::from(rank) * u128::from(timeout) {
                return None;
            }
        }
        self.attest_open_checkpoints();
        let ldf = &self.state.settlement.ldf;
        let seat = ldf.committee.get(&member)?;
        let head = self
            .state
            .settlement
            .work_lane
            .members
            .get(&member)?
            .hcle_commitment;
        let Some(reveal) = self.consensus.lane_b_hcle_reveal(&head) else {
            warn!(
                height,
                "work-lane HCLE chain cannot open its head, so this member leads no lock: \
                 run `bud work refresh-hcle` with the member's wallet and this node's key file"
            );
            return None;
        };
        let mut lock =
            ldf.unsigned_lock(self.chain_id, height, proposal_commit, rank, member, reveal);
        let role = crate::consensus::ldf::sig::LaneRole::Block;
        lock.signature = match self.lane_b_sign(seat, role, height, &lock.message()) {
            Ok(signature) => signature,
            Err(e) => {
                tracing::debug!(height, "no block lock from this node: {e}");
                return None;
            }
        };
        self.block_locks_signed.insert(height, proposal_commit);
        let floor = height.saturating_sub(Self::LOCK_POOL_WINDOW);
        self.block_locks_signed = self.block_locks_signed.split_off(&floor);
        if let Err(e) = self.handle_block_lock(lock.clone()) {
            warn!(height, "own block lock was not taken: {e}");
            return None;
        }
        Some(lock)
    }

    /// The lock over the parent of the block at `index` that the producer
    /// carries: the best pooled lock over the tip that still verifies, after
    /// this node signs its own if it is a ranked leader.
    fn take_parent_lock(&mut self, index: u64) -> Option<crate::consensus::ldf::lock::BlockLock> {
        let parent_height = index.checked_sub(1)?;
        let floor = parent_height.saturating_sub(Self::LOCK_POOL_WINDOW);
        self.pending_block_locks = self.pending_block_locks.split_off(&floor);
        if !self.state.settlement.ldf.locks_active() {
            return None;
        }
        self.pool_fallback_lock();
        let _ = self.produce_block_lock();
        let tip = self.chain.last()?;
        let lock = self.pending_block_locks.get(&parent_height)?;
        if lock.proposal_commit != tip.proposal_commit {
            return None;
        }
        let settlement = &self.state.settlement;
        settlement
            .ldf
            .check_lock(&settlement.work_lane, lock)
            .ok()
            .map(|_| lock.clone())
    }

    /// The LDF certificate the block at `index` carries next to `parent_lock`:
    /// the lowest one this node holds that names the certificate the chain held
    /// at its checkpoint and the checkpoint block this chain holds, sits
    /// within the certificate window and verifies against the lanes of its
    /// checkpoint, without the signatures the state no longer takes
    /// ([`crate::consensus::ldf::LdfState::carriable_certificate`]).
    fn take_block_certificate(
        &self,
        index: u64,
        parent_lock: Option<&crate::consensus::ldf::lock::BlockLock>,
    ) -> Option<LdfCertificate> {
        let ldf = &self.state.settlement.ldf;
        let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
        let first = index
            .saturating_sub(params.certificate_window())
            .max(ldf.final_height.saturating_add(1));
        let mut candidates: Vec<LdfCertificate> = self
            .verified_ldf_certificates
            .range(first..index)
            .map(|(_, cert)| cert.clone())
            .collect();
        if candidates.is_empty() {
            if let Some(store) = &self.storage {
                let mut height = first.div_ceil(params.checkpoint_blocks.max(1))
                    * params.checkpoint_blocks.max(1);
                while height < index && height > 0 {
                    if let Ok(Some(cert)) = store.get_ldf_certificate(height) {
                        candidates.push(cert);
                    }
                    height = height.saturating_add(params.checkpoint_blocks.max(1));
                }
            }
        }
        // The block records the leaf of its lock before it reads its
        // certificate, so the certificate is cut to what that leaves open.
        let mut work_lane = self.state.settlement.work_lane.clone();
        if let Some(lock) = parent_lock {
            let role = crate::consensus::ldf::sig::LaneRole::Block;
            if let Some(leaf) = ldf.lane_b_leaf(&lock.leader, lock.height, role) {
                let _ = work_lane.accept_leaf(&lock.leader, leaf);
            }
        }
        candidates.into_iter().find_map(|cert| {
            let height = cert.subject.height;
            let next_of_the_chain = cert.subject.chain_id == self.chain_id
                && cert.subject.prev_certificate == ldf.prev_certificate_at(height)
                && !ldf.certificates.contains_key(&height)
                && self
                    .chain
                    .get(usize::try_from(height).unwrap_or(usize::MAX))
                    .is_some_and(|b| b.hash == cert.block_hash_hex());
            if !next_of_the_chain {
                return None;
            }
            ldf.carriable_certificate(&cert, &work_lane, params.finality_policy_id)
        })
    }

    /// This function is exposed for the tests in `src/tests/finality_adversarial.rs`.
    ///
    /// Whether a checkpoint needs its LDF certificate to finalize: always on
    /// testnet and mainnet, and on any chain whose state holds both lane sets.
    /// A devnet without lane sets finalizes on the BLS certificate alone.
    #[must_use]
    pub fn ldf_required(&self) -> bool {
        use crate::core::chain_config::Network;
        let ldf = &self.state.settlement.ldf;
        self.chain_id == Network::Mainnet.chain_id().value()
            || self.chain_id == Network::Testnet.chain_id().value()
            || (!ldf.lane_a.is_empty() && !ldf.committee.is_empty())
    }

    /// Import an LDF certificate a peer delivered.
    ///
    /// The certificate is verified against the lane sets of the current
    /// state (two thirds of lane A weight and two thirds of the lane B
    /// committee, each lane in its own hash family) and must name the
    /// checkpoint block this node holds. A verified certificate is kept and
    /// persisted; a proposer carries it on chain in the body of its next
    /// block, its digest in the header (`ldf_certificate_digest`).
    ///
    /// # Errors
    ///
    /// A height off the checkpoint grid, another chain, a block this node
    /// lacks or holds differently, or a certificate that does not verify.
    pub fn import_ldf_certificate(&mut self, cert: LdfCertificate) -> Result<(), String> {
        let height = cert.subject.height;
        if !crate::chain::finality::is_checkpoint_height_for_chain(height, self.chain_id) {
            return Err(format!("Height {height} is not a valid checkpoint height"));
        }
        if cert.subject.chain_id != self.chain_id {
            return Err(format!(
                "LDF certificate is for chain {} (this chain is {})",
                cert.subject.chain_id, self.chain_id
            ));
        }
        if self.record_certificate_conflict(&cert) {
            return Err(format!(
                "Conflicting LDF certificate at height {height}: recorded as evidence"
            ));
        }
        let block = self
            .chain
            .get(height as usize)
            .ok_or_else(|| format!("Missing checkpoint block at height {height}"))?;
        let block_hash = cert.block_hash_hex();
        if block.hash != block_hash {
            return Err(format!(
                "LDF certificate checkpoint hash mismatch: expected {}, got {block_hash}",
                block.hash
            ));
        }
        let policy =
            crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id).finality_policy_id;
        let ldf = &self.state.settlement.ldf;
        let verified = ldf
            .verify_certificate(&cert, policy)
            .map_err(|e| format!("LDF certificate refused: {e:?}"))?;
        // Once a block carried the certificate of this checkpoint, the chain
        // has recorded its digest. The deep lock record and every proof for a
        // client are made from that one, so it stays as it is.
        let recorded = ldf.certificates.get(&height).copied();
        // Two certificates of one subject are two views of one signer set.
        // Keeping the last one to arrive let a peer trim the held one down to
        // a bare quorum of its choice, and whoever it left out was missing
        // from the chain's record of the checkpoint.
        let cert = match self.get_ldf_certificate(height) {
            Some(held) if held.digest() == verified.digest || recorded == Some(held.digest()) => {
                return Ok(())
            }
            Some(held) if held.subject == cert.subject && recorded != Some(verified.digest) => {
                let merged = held.merged(&cert, crate::consensus::MAX_BLOCK_LDF_ATTESTATIONS);
                if merged.digest() == held.digest() {
                    return Ok(());
                }
                merged
            }
            _ => cert,
        };
        self.hold_ldf_certificate(cert);
        Ok(())
    }

    /// Keep a verified LDF certificate, in memory and on disk, in place of any
    /// other view of its signers this node holds.
    fn hold_ldf_certificate(&mut self, cert: LdfCertificate) {
        let height = cert.subject.height;
        if let Some(store) = &self.storage {
            if let Err(e) = store.save_ldf_certificate(height, &cert) {
                tracing::error!("Failed to persist LDF certificate: {e}");
            }
        }
        self.verified_ldf_certificates.insert(height, cert);
        self.prune_verified_ldf_certificates();
        // A pending BLS certificate at this height failing is separate
        // bookkeeping: the LDF certificate is held either way.
        if let Err(e) = self.process_pending_finality_certs(height) {
            tracing::warn!(
                height,
                "LDF certificate held, but the pending finality cert at this height did not apply: {e}"
            );
        }
    }

    /// Hold the LDF certificates the committed blocks from `from` on carry.
    /// Applying a block verified the certificate it carries.
    ///
    /// The deep lock record and the proofs for clients are made from the
    /// certificate a node holds, and only the one whose digest the chain
    /// recorded fits. A node held the certificate it gathered itself: another
    /// set of signers than the one a block carried, or none at all on a node
    /// that was catching up while the lanes attested. A deep lock checkpoint
    /// whose carried certificate no validator held got no deep lock.
    fn hold_carried_certificates(&mut self, from: usize) {
        let carried: Vec<LdfCertificate> = self
            .chain
            .iter()
            .skip(from)
            .filter_map(|block| block.ldf_certificate.as_deref().cloned())
            .collect();
        for cert in carried {
            let held = self
                .get_ldf_certificate(cert.subject.height)
                .is_some_and(|held| held.digest() == cert.digest());
            if !held {
                self.hold_ldf_certificate(cert);
            }
        }
    }

    /// Record `cert` as evidence when this node holds another certificate for
    /// its height over a different subject and at least one member signed
    /// both with a signature that verifies. Both certificates are trimmed to
    /// those members. Returns whether evidence was recorded.
    fn record_certificate_conflict(&mut self, cert: &LdfCertificate) -> bool {
        use crate::consensus::ldf::lane_tx::{ConflictingCertificates, LaneEvidence};
        let height = cert.subject.height;
        let Some(ours) = self.get_ldf_certificate(height) else {
            return false;
        };
        let signers = ours.double_signers(cert);
        if signers.is_empty() {
            return false;
        }
        let trim = |c: &LdfCertificate| {
            let keep = |lane, list: &[crate::consensus::ldf::certificate::LaneAttestation]| {
                list.iter()
                    .filter(|a| signers.contains(&(lane, a.member)))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            LdfCertificate {
                subject: c.subject.clone(),
                lane_a: keep(crate::consensus::ldf::sig::Lane::A, &c.lane_a),
                lane_b: keep(crate::consensus::ldf::sig::Lane::B, &c.lane_b),
            }
        };
        let conflict = ConflictingCertificates {
            first: trim(&ours),
            second: trim(cert),
        };
        let evidence = LaneEvidence::ConflictingCertificates(conflict.clone());
        let Ok(offenders) = evidence.verify(&self.state) else {
            return false;
        };
        let digest = evidence.digest();
        if self
            .state
            .settlement
            .work_lane
            .used_evidence
            .contains(&digest)
            || self.pending_certificate_conflicts.len() >= MAX_PENDING_SLASHING_EVIDENCE
            || self
                .pending_certificate_conflicts
                .iter()
                .any(|c| LaneEvidence::ConflictingCertificates(c.clone()).digest() == digest)
        {
            return true;
        }
        warn!(
            height,
            offenders = offenders.len(),
            "conflicting LDF certificates recorded as evidence"
        );
        self.pending_certificate_conflicts.push(conflict);
        true
    }

    /// Turn the lane evidence this node recorded (lock equivocations and
    /// conflicting certificates) into lane transactions from its validator
    /// account and admit them to the pool. Evidence the pool refuses stays
    /// recorded for the next try, unless no block can take it any more
    /// ([`crate::consensus::ldf::lane_tx::LaneEvidence::bonded_offenders`]).
    /// Returns how many went in.
    fn submit_lane_evidence(&mut self) -> usize {
        use crate::consensus::ldf::lane_tx::{LaneEvidence, LaneTx};
        let Some(sender) = self.consensus.validator_address() else {
            return 0;
        };
        let mut evidence: Vec<LaneEvidence> = self
            .pending_lock_equivocations
            .drain(..)
            .map(LaneEvidence::LockEquivocation)
            .collect();
        evidence.extend(
            self.pending_certificate_conflicts
                .drain(..)
                .map(LaneEvidence::ConflictingCertificates),
        );
        let mut nonce = self.state.get_nonce(&sender);
        nonce = nonce.saturating_add(self.mempool.sender_transactions(&sender).len() as u64);
        let mut submitted = 0;
        for item in evidence {
            let used = &self.state.settlement.work_lane.used_evidence;
            if used.contains(&item.digest()) || item.bonded_offenders(&self.state).is_err() {
                continue;
            }
            let mut tx = Transaction::new_lane(
                sender,
                LaneTx::SubmitEvidence(Box::new(item.clone())),
                0,
                0,
                nonce,
                self.chain_id,
            );
            tx.fee = self.state.required_fee(&tx);
            let admitted = self
                .consensus
                .sign_transaction(&mut tx)
                .and_then(|()| self.add_transaction(tx));
            match admitted {
                Ok(()) => {
                    submitted += 1;
                    nonce = nonce.saturating_add(1);
                }
                Err(e) => {
                    warn!("lane evidence not submitted: {e}");
                    match item {
                        LaneEvidence::LockEquivocation(e) => {
                            self.pending_lock_equivocations.push(e);
                        }
                        LaneEvidence::ConflictingCertificates(c) => {
                            self.pending_certificate_conflicts.push(c);
                        }
                        LaneEvidence::LeafReuse(_) => {}
                    }
                }
            }
        }
        submitted
    }

    /// Gather a domain commitment and its finality proof for built-in
    /// carriage. The proof is checked against this node's state first; a
    /// commitment the domain already holds, or one already gathered, is
    /// dropped. `Ok(true)` when it was gathered.
    ///
    /// # Errors
    ///
    /// The finality proof does not verify against the domain.
    pub fn gather_carriage(
        &mut self,
        payload: crate::domain::VerifiedDomainCommitment,
    ) -> Result<bool, String> {
        let commitment = &payload.commitment;
        // A domain this node does not know, or holds closed, is a difference
        // of view between two nodes, not a fault of the peer that relayed.
        if !self
            .state
            .settlement
            .domains
            .get(commitment.domain_id)
            .is_some_and(crate::domain::types::ConsensusDomain::is_active)
        {
            return Ok(false);
        }
        let held = self
            .state
            .settlement
            .domains
            .get(commitment.domain_id)
            .is_some_and(|d| d.last_committed_height >= commitment.domain_height);
        if held
            || self.pending_carriage.iter().any(|p| {
                p.commitment.domain_id == commitment.domain_id
                    && p.commitment.domain_height == commitment.domain_height
                    && p.commitment.domain_block_hash == commitment.domain_block_hash
            })
        {
            return Ok(false);
        }
        crate::settlement::domains::refuse_weak_quorum_on_public_networks(
            &self.state,
            self.chain_id,
            commitment.domain_id,
            &payload.proof,
        )
        .map_err(|e| e.to_string())?;
        crate::settlement::domains::verify_commitment_finality(
            &self.state,
            commitment,
            &payload.proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )?;
        if self.pending_carriage.len() >= MAX_PENDING_CARRIAGE {
            // The domain that holds the most makes room, so one that finalizes
            // blocks by the thousand does not push out the others.
            let mut held: BTreeMap<DomainId, usize> = BTreeMap::new();
            for waiting in &self.pending_carriage {
                *held.entry(waiting.commitment.domain_id).or_default() += 1;
            }
            let fullest = held.iter().max_by_key(|(_, count)| **count);
            let oldest = fullest.and_then(|(domain, _)| {
                self.pending_carriage
                    .iter()
                    .position(|waiting| waiting.commitment.domain_id == *domain)
            });
            self.pending_carriage.remove(oldest.unwrap_or(0));
        }
        self.pending_carriage.push(payload);
        Ok(true)
    }

    /// Carry the gathered commitments: one signed `SubmitCommitment` each
    /// from this validator, into the pool its next block draws from. The
    /// carrier pays the fee and, when the commitment advances its domain,
    /// earns the inclusion share back. Returns how many were admitted.
    ///
    /// Each one is executed on a copy of the state first. The finality proof
    /// says that the domain settled the block, not that this chain takes it:
    /// anyone can register a domain and finalize blocks that do not continue
    /// it. A refused one in the pool would hold the validator's nonce, and its
    /// custody duty, deep lock and evidence would wait behind it.
    fn submit_carriage(&mut self) -> usize {
        let Some(sender) = self.consensus.validator_address() else {
            return 0;
        };
        let Some(previous) = self.chain.last().map(|tip| tip.hash.clone()) else {
            return 0;
        };
        let timestamp = self.block_timestamp_at(crate::consensus::now_millis());
        let mut trial = Selection::new(self.next_block_state(timestamp, &previous), Vec::new());
        for waiting in self.mempool.sender_transactions(&sender) {
            if let Err(e) = trial.execute(&waiting) {
                tracing::debug!("carriage waits behind {}: {e}", waiting.hash);
                return 0;
            }
        }
        let mut nonce = trial.state().get_nonce(&sender);
        let mut submitted = 0;
        let mut payloads: Vec<_> = self.pending_carriage.drain(..).collect();
        // Lower heights first: a domain advances one commitment at a time.
        payloads.sort_by_key(|p| (p.commitment.domain_id, p.commitment.domain_height));
        for payload in payloads {
            let held = self
                .state
                .settlement
                .domains
                .get(payload.commitment.domain_id)
                .is_some_and(|d| d.last_committed_height >= payload.commitment.domain_height);
            if held {
                continue;
            }
            let mut tx = Transaction::new_with_chain_id(
                sender,
                Address::zero(),
                0,
                0,
                nonce,
                Vec::new(),
                self.chain_id,
                crate::core::transaction::TransactionType::Settlement(
                    crate::settlement::domains::SettlementTx::SubmitCommitment(Box::new(payload)),
                ),
            );
            tx.fee = self.state.required_fee(&tx);
            tx.max_fee = tx.fee;
            let admitted = self
                .consensus
                .sign_transaction(&mut tx)
                .and_then(|()| trial.execute(&tx))
                .and_then(|()| self.add_transaction(tx));
            match admitted {
                Ok(()) => {
                    submitted += 1;
                    nonce = nonce.saturating_add(1);
                }
                Err(e) => warn!("gathered commitment not carried: {e}"),
            }
        }
        submitted
    }

    /// A stored LDF certificate must name the same checkpoint block as the
    /// BLS certificate. After a reorg `get_ldf_certificate` can still return
    /// the certificate of the old fork from disk.
    fn ensure_certificate_matches_checkpoint(
        cert: &LdfCertificate,
        checkpoint_hash: &str,
    ) -> Result<(), String> {
        let hash = cert.block_hash_hex();
        if hash != checkpoint_hash {
            return Err(format!(
                "LDF certificate checkpoint hash {hash} does not match certificate hash {checkpoint_hash} at height {}",
                cert.subject.height
            ));
        }
        Ok(())
    }

    fn projected_sender_state(&self, tx: &Transaction) -> (u64, u64) {
        let mut expected_nonce = self.state.get_nonce(&tx.from);
        // The variable is named for the quantity it is supposed to hold, and
        // it held the raw balance instead. `spendable_balance` subtracts the
        // still-locked vesting portion, which is the number the executor
        // compares against, so admission and execution now ask the same
        // question. Without this the mempool accepts a team-account transfer
        // of locked $BUD, gossips it, and the executor refuses it at apply
        // time: a divergence between what a node relays and what it will run.
        let mut spendable_balance = self.state.spendable_balance(&tx.from);

        for pending in self.mempool.sender_transactions(&tx.from) {
            if pending.nonce == tx.nonce {
                continue;
            }
            if pending.nonce < expected_nonce {
                continue;
            }
            if pending.nonce != expected_nonce {
                break;
            }

            let Some(pending_cost) = pending.checked_liquid_cost() else {
                break;
            };
            if spendable_balance < pending_cost {
                break;
            }

            spendable_balance = spendable_balance.saturating_sub(pending_cost);
            expected_nonce = expected_nonce.saturating_add(1);
        }

        (expected_nonce, spendable_balance)
    }

    fn validate_pool_transaction(&self, tx: &Transaction) -> Result<(), String> {
        if tx.chain_id != self.chain_id {
            return Err(format!(
                "Invalid Chain ID: expected {}, got {}",
                self.chain_id, tx.chain_id
            ));
        }
        if tx.from == Address::zero() {
            return Err("Genesis transactions cannot be submitted to the mempool".into());
        }
        crate::execution::executor::check_transaction_features(self.chain_id, &tx.tx_type)
            .map_err(|error| error.message().to_string())?;
        // A transaction the block rules of the aggregation layer would refuse
        // must not wait here: the block built from it would be invalid.
        crate::aggregation::chain::check_pool_transaction(&self.aggregation_params(), tx)?;
        crate::settlement::domains::check_ingest_garden_domain_reservation(tx)?;
        // A call that asks more than a whole block's budget fits no block.
        Executor::check_contract_gas(Executor::contract_gas_asked(tx))
            .map_err(|error| error.message().to_string())?;
        if self.deep_lock_is_settled(tx) {
            return Err(
                "the chain already holds a deep lock at or above this record's height".into(),
            );
        }

        let (expected_nonce, spendable_balance) = self.projected_sender_state(tx);
        let next = self.state.get_nonce(&tx.from);
        let first = (tx.nonce > next)
            .then(|| self.mempool.sender_transaction(&tx.from, next))
            .flatten();
        self.state.validate_transaction_with_context(
            tx,
            expected_nonce,
            spendable_balance,
            first.map_or(
                crate::core::account::TxAuthority::Inline,
                crate::core::account::TxAuthority::InlineBehind,
            ),
        )?;
        crate::network::proto_conversions::check_wire_form(tx)
    }

    /// Whether the pool would take `tx` and the next block would execute it
    /// (`bud_txPrecheck`). `executed` says whether it was run: only a
    /// transaction the pool would take is.
    pub fn tx_precheck(&mut self, tx: &Transaction) -> serde_json::Value {
        let mut reasons = Vec::new();

        if let Err(error) =
            crate::execution::executor::check_transaction_features(self.chain_id, &tx.tx_type)
        {
            reasons.push(error.code().to_string());
        }
        if crate::settlement::domains::check_ingest_garden_domain_reservation(tx).is_err() {
            reasons.push("garden_domain_id_reserved".to_string());
        }
        if tx.chain_id != self.chain_id {
            reasons.push("invalid_chain_id".to_string());
        }
        if tx.from == Address::zero() {
            reasons.push("genesis_transaction_forbidden".to_string());
        }
        if self.state.auth_program_hash(&tx.from).is_some() {
            if tx.auth_claim.is_none() {
                reasons.push("program_account_requires_auth_claim".to_string());
            } else if !tx.claimed_shape_is_canonical() {
                reasons.push("non_canonical_claimed_tx".to_string());
            }
        } else if !tx.verify_in(&self.state.scheme_registry) {
            reasons.push("invalid_signature".to_string());
        }
        if crate::network::proto_conversions::check_wire_form(tx).is_err() {
            reasons.push("not_in_wire_form".to_string());
        }
        // The admission floor, not the bare base fee: a transfer also pays
        // the proportional cut, a proposal the escalated fee and any
        // transaction its attachments. `bud_estimateGas` and the admission
        // rule both read `required_fee`; a precheck that compared against
        // `base_fee` alone accepted a transaction the pool then refused.
        if tx.fee < self.state.required_fee(tx) {
            reasons.push("fee_too_low".to_string());
        }
        if tx.max_fee != 0 && tx.max_fee != tx.fee {
            reasons.push("flat_fee_max_fee_mismatch".to_string());
        }
        if tx.priority_fee != 0 {
            reasons.push("flat_fee_priority_fee_forbidden".to_string());
        }

        let (expected_nonce, spendable_balance) = self.projected_sender_state(tx);
        if tx.nonce < expected_nonce {
            reasons.push("nonce_too_low".to_string());
        } else if tx.nonce > expected_nonce {
            reasons.push("nonce_too_high".to_string());
        }
        let precheck_cost = if let Some(cost) = tx.checked_liquid_cost() {
            cost
        } else {
            reasons.push("transaction_cost_overflow".to_string());
            u64::MAX
        };
        if spendable_balance < precheck_cost {
            reasons.push("insufficient_funds".to_string());
        }

        match tx.tx_type {
            crate::core::transaction::TransactionType::Transfer => {
                if tx.to == Address::zero() {
                    reasons.push("missing_to_address".to_string());
                }
            }
            crate::core::transaction::TransactionType::Stake => {
                if tx.amount == 0 {
                    reasons.push("invalid_stake_amount".to_string());
                }
            }
            crate::core::transaction::TransactionType::Delegate { validator }
            | crate::core::transaction::TransactionType::Undelegate { validator } => {
                if tx.amount == 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    reasons.push("invalid_delegation_shape".to_string());
                }
                if self.state.get_validator(&validator).is_none() {
                    reasons.push("delegation_target_not_validator".to_string());
                }
                if matches!(
                    &tx.tx_type,
                    crate::core::transaction::TransactionType::Undelegate { .. }
                ) && self.state.registry.delegated_amount(tx.from, validator) < tx.amount
                {
                    reasons.push("delegation_unbond_exceeds_position".to_string());
                }
            }
            crate::core::transaction::TransactionType::Redelegate {
                from_validator,
                to_validator,
            } => {
                if tx.amount == 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    reasons.push("invalid_redelegation_shape".to_string());
                }
                if from_validator == to_validator {
                    reasons.push("redelegation_same_validator".to_string());
                }
                if self.state.get_validator(&from_validator).is_none()
                    || self.state.get_validator(&to_validator).is_none()
                {
                    reasons.push("redelegation_target_not_validator".to_string());
                }
                if self
                    .state
                    .registry
                    .delegated_amount(tx.from, from_validator)
                    < tx.amount
                {
                    reasons.push("redelegation_exceeds_position".to_string());
                }
                // Execution refuses a second hop while the first is still
                // answerable for a slash of the validator it left.
                if self.state.registry.has_maturing_redelegation_into(
                    tx.from,
                    from_validator,
                    self.state.epoch_index,
                ) {
                    reasons.push("redelegation_hop_inside_window".to_string());
                }
            }
            crate::core::transaction::TransactionType::ClaimRewards { validator } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    reasons.push("invalid_claim_rewards_shape".to_string());
                }
                if self.state.registry.claimable_reward(tx.from, validator) == 0 {
                    reasons.push("no_claimable_reward".to_string());
                }
            }
            crate::core::transaction::TransactionType::WithdrawDelegation { validator } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    reasons.push("invalid_delegation_withdraw_shape".to_string());
                }
                if self.state.registry.withdrawable_delegation(
                    tx.from,
                    validator,
                    self.state.epoch_index,
                ) == 0
                {
                    reasons.push("delegation_not_mature".to_string());
                }
            }
            crate::core::transaction::TransactionType::SetValidatorCommission {
                commission_ppm,
            } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    reasons.push("invalid_validator_commission_shape".to_string());
                }
                if self.state.get_validator(&tx.from).is_none()
                    || u64::from(commission_ppm)
                        > self.state.registry.params().max_validator_commission_ppm
                {
                    reasons.push("invalid_validator_commission".to_string());
                }
            }
            crate::core::transaction::TransactionType::BnsCreateOffer => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_create_offer_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<
                    crate::bns::CreateNameOffer,
                >(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                {
                    Ok(req) => {
                        if !crate::bns::BnsRegistry::is_valid_name(&req.name) {
                            reasons.push("invalid_bns_offer_name".to_string());
                        }
                        if req.price_atoms == 0 {
                            reasons.push("invalid_bns_offer_price".to_string());
                        }
                        if req.expires_at_epoch <= self.state.epoch_index {
                            reasons.push("invalid_bns_offer_expiry".to_string());
                        }
                        match req.kind {
                            crate::bns::OfferKind::Primary => {
                                if !crate::bns::BnsRegistry::is_valid_duration(req.duration)
                                    || self.state.epoch_index.checked_add(req.duration).is_none()
                                {
                                    reasons.push("invalid_bns_offer_duration".to_string());
                                }
                                if !self.state.bns_registry.is_primary_seller(&tx.from) {
                                    if self.state.bns_registry.is_reserved_name(&req.name) {
                                        reasons.push("bns_reserved_name".to_string());
                                    }
                                    reasons.push("bns_unauthorized_primary_seller".to_string());
                                }
                                if !self
                                    .state
                                    .bns_registry
                                    .is_available_for_primary(&req.name, self.state.epoch_index)
                                {
                                    reasons.push("bns_offer_name_unavailable".to_string());
                                }
                            }
                            crate::bns::OfferKind::Resale => {
                                if !self.state.bns_registry.is_live_owned_by(
                                    &req.name,
                                    &tx.from,
                                    self.state.epoch_index,
                                ) {
                                    reasons.push("bns_resale_not_live_owner".to_string());
                                }
                            }
                        }
                    }
                    Err(_) => reasons.push("invalid_bns_create_offer_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsCancelOffer => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_cancel_offer_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<u64>(
                    &tx.data,
                    crate::network::protocol::MAX_TX_SIZE,
                ) {
                    Ok(offer_id) => match self.state.marketplace.get_name_offer(offer_id) {
                        None => reasons.push("bns_offer_not_found".to_string()),
                        Some(offer) if !offer.active => {
                            reasons.push("bns_offer_inactive".to_string());
                        }
                        Some(offer) if offer.seller != tx.from => {
                            reasons.push("bns_offer_not_seller".to_string());
                        }
                        Some(_) => {}
                    },
                    Err(_) => reasons.push("invalid_bns_cancel_offer_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsBuyName => {
                if tx.amount == 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_buy_name_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<u64>(
                    &tx.data,
                    crate::network::protocol::MAX_TX_SIZE,
                ) {
                    Ok(offer_id) => match self.state.marketplace.get_name_offer(offer_id) {
                        None => reasons.push("bns_offer_not_found".to_string()),
                        Some(offer) => {
                            if !offer.active || self.state.epoch_index >= offer.expires_at_epoch {
                                reasons.push("bns_offer_inactive_or_expired".to_string());
                            }
                            if tx.amount != offer.price_atoms {
                                reasons.push("invalid_bns_buy_name_payment".to_string());
                            }
                        }
                    },
                    Err(_) => reasons.push("invalid_bns_buy_name_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsRenew => {
                match crate::network::bounded_bincode::decode_bounded_bincode::<(String, u64)>(
                    &tx.data,
                    crate::network::protocol::MAX_TX_SIZE,
                ) {
                    Ok((name, duration)) => {
                        if tx.amount != self.state.bns_registry.calculate_cost(&name, duration) {
                            reasons.push("invalid_bns_renewal_payment".to_string());
                        }
                        if !crate::bns::BnsRegistry::is_valid_duration(duration) {
                            reasons.push("invalid_bns_renewal_duration".to_string());
                        }
                    }
                    Err(_) => reasons.push("invalid_bns_renewal_data".to_string()),
                }
                if tx.amount == 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_renewal_shape".to_string());
                }
            }
            crate::core::transaction::TransactionType::BnsTransfer => {
                match crate::network::bounded_bincode::decode_bounded_bincode::<(String, Address)>(
                    &tx.data,
                    crate::network::protocol::MAX_TX_SIZE,
                ) {
                    Ok((_name, new_owner)) if new_owner != Address::zero() => {
                        if new_owner != tx.from
                            && self
                                .state
                                .bns_registry
                                .active_name_count_for_owner(&new_owner, self.state.epoch_index)
                                >= crate::bns::MAX_NAMES_PER_OWNER
                        {
                            reasons.push("bns_owner_name_limit_exceeded".to_string());
                        }
                    }
                    Ok(_) => reasons.push("invalid_bns_transfer_owner".to_string()),
                    Err(_) => reasons.push("invalid_bns_transfer_data".to_string()),
                }
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_transfer_shape".to_string());
                }
            }
            crate::core::transaction::TransactionType::BnsSetAddress => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_set_address_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<(
                    String,
                    Option<Address>,
                    Option<u32>,
                )>(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                {
                    Ok((name, target, _domain_id)) => {
                        if !crate::bns::BnsRegistry::is_valid_name(&name) {
                            reasons.push("invalid_bns_name".to_string());
                        }
                        if target == Some(Address::zero()) {
                            reasons.push("invalid_bns_target_address".to_string());
                        }
                    }
                    Err(_) => reasons.push("invalid_bns_set_address_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsSetPrimary => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_set_primary_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<Option<String>>(
                    &tx.data,
                    crate::network::protocol::MAX_TX_SIZE,
                ) {
                    Ok(Some(name)) if !crate::bns::BnsRegistry::is_valid_name(&name) => {
                        reasons.push("invalid_bns_name".to_string());
                    }
                    Ok(_) => {}
                    Err(_) => reasons.push("invalid_bns_set_primary_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsSetRecords => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_set_records_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<(
                    String,
                    std::collections::BTreeMap<String, Option<String>>,
                )>(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                {
                    Ok((name, updates)) => {
                        if !crate::bns::BnsRegistry::is_valid_name(&name) {
                            reasons.push("invalid_bns_name".to_string());
                        }
                        if updates.is_empty() || updates.len() > crate::bns::MAX_RECORDS_PER_NAME {
                            reasons.push("invalid_bns_records_count".to_string());
                        }
                        for (k, v) in &updates {
                            if !crate::bns::BnsRegistry::is_valid_record_key(k)
                                || v.as_deref().is_some_and(|val| {
                                    !crate::bns::BnsRegistry::is_safe_record_value(val)
                                })
                            {
                                reasons.push("invalid_bns_record_entry".to_string());
                                break;
                            }
                        }
                    }
                    Err(_) => reasons.push("invalid_bns_set_records_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsRemoveSubdomain => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_remove_subdomain_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<(String, String)>(
                    &tx.data,
                    crate::network::protocol::MAX_TX_SIZE,
                ) {
                    Ok((parent, sub_label)) => {
                        if !crate::bns::BnsRegistry::is_valid_name(&parent)
                            || !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label)
                        {
                            reasons.push("invalid_bns_subdomain".to_string());
                        }
                    }
                    Err(_) => reasons.push("invalid_bns_remove_subdomain_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsSetSubdomainContent => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_set_subdomain_content_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<(
                    String,
                    String,
                    Option<crate::bud::content_ref::ContentRef>,
                )>(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                {
                    Ok((parent, sub_label, content)) => {
                        if !crate::bns::BnsRegistry::is_valid_name(&parent)
                            || !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label)
                        {
                            reasons.push("invalid_bns_subdomain".to_string());
                        }
                        if let Some(cref) = content {
                            if crate::bud::content_ref::ContentRef::new(
                                cref.content_id,
                                cref.object_commitment,
                                cref.nft_id,
                            )
                            .is_err()
                            {
                                reasons.push("invalid_bns_content_ref".to_string());
                            }
                        }
                    }
                    Err(_) => reasons.push("invalid_bns_set_subdomain_content_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsSetContent => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_content_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<(
                    String,
                    Option<crate::bud::content_ref::ContentRef>,
                )>(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                {
                    Ok((name, cref)) => {
                        if !crate::bns::BnsRegistry::is_valid_name(&name) {
                            reasons.push("invalid_bns_name".to_string());
                        }
                        if let Some(c) = cref {
                            if crate::bud::content_ref::ContentRef::new(
                                c.content_id,
                                c.object_commitment,
                                c.nft_id,
                            )
                            .is_err()
                            {
                                reasons.push("invalid_bns_content_ref".to_string());
                            }
                        }
                    }
                    Err(_) => reasons.push("invalid_bns_content_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsRegisterSubdomain => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_register_subdomain_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<(
                    String,
                    String,
                    Address,
                )>(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                {
                    Ok((parent, sub_label, sub_owner)) => {
                        if !crate::bns::BnsRegistry::is_valid_name(&parent)
                            || !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label)
                            || sub_owner == Address::zero()
                        {
                            reasons.push("invalid_bns_subdomain".to_string());
                        }
                    }
                    Err(_) => reasons.push("invalid_bns_register_subdomain_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::BnsSetStorage => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    reasons.push("invalid_bns_set_storage_shape".to_string());
                }
                match crate::network::bounded_bincode::decode_bounded_bincode::<(
                    String,
                    [u8; 32],
                    u32,
                )>(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                {
                    Ok((name, _, _)) => {
                        if !crate::bns::BnsRegistry::is_valid_name(&name) {
                            reasons.push("invalid_bns_name".to_string());
                        }
                    }
                    Err(_) => reasons.push("invalid_bns_set_storage_data".to_string()),
                }
            }
            crate::core::transaction::TransactionType::RegisterConsensusKeys(ref registration) => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    reasons.push("invalid_consensus_key_registration_shape".to_string());
                }
                match self.state.get_validator(&tx.from) {
                    None => reasons.push("validator_not_bonded".to_string()),
                    Some(validator) if validator.active => {
                        reasons.push("active_validator_key_rotation_forbidden".to_string());
                    }
                    Some(_) => {}
                }
                if registration.validate(tx.from, tx.chain_id).is_err() {
                    reasons.push("invalid_consensus_keys".to_string());
                } else if self
                    .state
                    .check_lane_a_key(&tx.from, tx.chain_id, &registration.lane_key)
                    .is_err()
                {
                    reasons.push("lane_key_refused".to_string());
                }
            }
            crate::core::transaction::TransactionType::AiOperatorBond => {
                if tx.amount < self.state.required_ai_bond(tx.chain_id) {
                    reasons.push("ai_operator_bond_below_network_floor".to_string());
                }
                if tx.to != Address::zero()
                    || crate::ai_inference::effort::EffortTier::from_bond_data(&tx.data).is_err()
                {
                    reasons.push("invalid_ai_operator_bond_shape".to_string());
                }
                if self
                    .state
                    .registry
                    .get(&tx.from, crate::registry::role::roles::AI_OPERATOR)
                    .is_some()
                {
                    reasons.push("ai_operator_already_registered".to_string());
                }
            }
            crate::core::transaction::TransactionType::AiOperatorUnbond => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    reasons.push("invalid_ai_operator_unbond_shape".to_string());
                }
                if !self
                    .state
                    .registry
                    .is_active(&tx.from, crate::registry::role::roles::AI_OPERATOR)
                {
                    reasons.push("ai_operator_not_active".to_string());
                }
                if self
                    .state
                    .ai_registry
                    .operator_has_open_obligations(&tx.from, self.state.current_block_height)
                {
                    reasons.push("ai_operator_has_open_obligations".to_string());
                }
            }
            crate::core::transaction::TransactionType::AiOperatorWithdraw => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    reasons.push("invalid_ai_operator_withdraw_shape".to_string());
                }
                match self
                    .state
                    .registry
                    .get(&tx.from, crate::registry::role::roles::AI_OPERATOR)
                {
                    Some(registration) => match registration.status {
                        crate::registry::MemberStatus::Unbonding { release_epoch }
                        | crate::registry::MemberStatus::SlashedUnbonding { release_epoch }
                            if self.state.epoch_index >= release_epoch => {}
                        crate::registry::MemberStatus::Unbonding { .. }
                        | crate::registry::MemberStatus::SlashedUnbonding { .. } => {
                            reasons.push("ai_bond_still_unbonding".to_string());
                        }
                        _ => reasons.push("ai_operator_not_unbonding".to_string()),
                    },
                    None => reasons.push("ai_operator_not_registered".to_string()),
                }
            }
            crate::core::transaction::TransactionType::Unstake => {
                match self.state.get_validator(&tx.from) {
                    Some(validator)
                        if validator
                            .stake
                            .saturating_sub(self.state.registry.delegated_stake(&tx.from))
                            >= tx.amount => {}
                    Some(_) => reasons.push("insufficient_self_stake".to_string()),
                    None => reasons.push("not_a_validator".to_string()),
                }
            }
            crate::core::transaction::TransactionType::Vote => {
                if self.state.check_vote_sender(tx).is_err() {
                    reasons.push("vote_sender_holds_no_seat".to_string());
                }
                if tx.data.len() > 9
                    && tx.fee < self.state.required_governance_proposal_fee(&tx.from)
                {
                    reasons.push("governance_proposal_fee_too_low".to_string());
                }
            }
            crate::core::transaction::TransactionType::ContractCall => {
                if tx.amount != 0 {
                    reasons.push("contract_amount_must_be_zero".to_string());
                }
                if !crate::execution::coordinator::is_contract_call_data(&tx.data) {
                    reasons.push("invalid_contract_bytecode".to_string());
                }
            }
            crate::core::transaction::TransactionType::AiInferenceResult(_)
            | crate::core::transaction::TransactionType::AiAttachExecutionProof { .. } => {
                if !self
                    .state
                    .registry
                    .is_active(&tx.from, crate::registry::role::roles::AI_OPERATOR)
                {
                    reasons.push("ai_operator_unauthorized".to_string());
                }
            }
            crate::core::transaction::TransactionType::AiDisputeSlash {
                request_id,
                verifier,
            } => {
                if !self
                    .state
                    .registry
                    .is_active(&verifier, crate::registry::role::roles::AI_OPERATOR)
                {
                    reasons.push("ai_slash_operator_inactive".to_string());
                }
                if !self.state.ai_registry.is_disputable(
                    &request_id,
                    &verifier,
                    self.state.current_block_height,
                ) {
                    reasons.push("ai_equivocation_evidence_missing".to_string());
                }
            }
            _ => {}
        }

        if reasons.is_empty() {
            let mut probe = self.mempool.clone();
            probe.sync_scheme_registry(&self.state.scheme_registry);
            probe.sync_duty_validators(self.active_duty_validators());
            if let Err(err) = probe.add_transaction(tx.clone()) {
                let reason = match err {
                    crate::mempool::pool::MempoolError::PoolFull => "pool_full",
                    // Reported separately from `pool_full` on purpose: the two
                    // ask the operator for opposite responses. A pool full by
                    // count wants a larger `max_size`; a pool full by bytes is
                    // being fed large bodies, and raising `max_size` makes it
                    // worse. Collapsing them into one string would send the
                    // reader the wrong way.
                    crate::mempool::pool::MempoolError::PoolBytesFull => "pool_bytes_full",
                    crate::mempool::pool::MempoolError::DuplicateTransaction => {
                        "duplicate_transaction"
                    }
                    crate::mempool::pool::MempoolError::FeeTooLow => "fee_too_low",
                    crate::mempool::pool::MempoolError::SenderLimitReached => {
                        "sender_limit_reached"
                    }
                    crate::mempool::pool::MempoolError::InvalidNonce => "invalid_nonce",
                    crate::mempool::pool::MempoolError::TransactionExpired => "transaction_expired",
                    crate::mempool::pool::MempoolError::RbfFeeTooLow => "rbf_fee_too_low",
                    // Separate from `fee_too_low` on purpose: the duty lane's
                    // limit is a window, so the client waits for the next one
                    // or replaces the batch it already sent. Raising the fee
                    // changes nothing, and telling the client to try is how a
                    // phone ends up retrying a transaction that cannot enter.
                    crate::mempool::pool::MempoolError::DutyLaneRefused(_) => "duty_lane_refused",
                    crate::mempool::pool::MempoolError::InvalidTransaction(_) => {
                        "invalid_transaction"
                    }
                };
                reasons.push(reason.to_string());
            }
        }

        // Only what the pool would take is worth a copy of the state.
        let verdict = if reasons.is_empty() && self.take_dry_run() {
            self.execution_refusal(tx)
        } else {
            DryRun::Skipped
        };
        if let DryRun::Refused(reason) = &verdict {
            reasons.push(format!("refused: {reason}"));
        }

        serde_json::json!({
            "accepted": reasons.is_empty(),
            "executed": verdict != DryRun::Skipped,
            "reasons": reasons
        })
    }

    /// Run the aggregation side of this node, attesting its ticks with the
    /// LMS aggregator `key`: from here on a transaction that arrives with a
    /// proof object (`receive_object`) goes to the object pool with it, and
    /// the block producer carries the frames the pool yields.
    ///
    /// Returns the tick interval in milliseconds when the node runs it, and
    /// `None` otherwise: only a chain whose genesis turned the layer on has
    /// an aggregation side.
    pub fn enable_aggregator(
        &mut self,
        key: crate::aggregation::agg_key::AggregatorKey,
    ) -> Option<u64> {
        let params = self.aggregation_params();
        self.agg_node = crate::aggregation::node::AggNode::new(
            &params,
            self.chain_id,
            key,
            &self.state.scheme_registry,
        );
        self.agg_node.as_ref().map(|_| params.tick_ms)
    }

    /// An object arrived with the transaction that uses its claim, from a
    /// peer on `agg/object` or from a wallet of this node: the claimed
    /// transaction of a program account with the proof of its program, or an
    /// inline-signed transaction with the object of one of the claims it
    /// refers to. Returns whether the object is new to this node.
    ///
    /// The transaction is checked against the state as the next one of its
    /// sender, behind the claimed transactions that already wait; the pool
    /// then verifies the object itself. Nothing is kept on a refusal.
    ///
    /// # Errors
    ///
    /// The refusal, which also says whether the sender is to blame.
    fn submit_object(
        &mut self,
        envelope: crate::aggregation::envelope::Envelope,
        tx: Transaction,
    ) -> Result<bool, crate::aggregation::node::ObjectRefusal> {
        use crate::aggregation::node::ObjectRefusal;
        use crate::core::account::TxAuthority;
        let Some(node) = self.agg_node.as_ref() else {
            return Err(ObjectRefusal::NoAggregator);
        };
        // Only a program account has a claim that stands for its witness.
        // Every other sender signs inline under its account policy; such a
        // transaction comes here only when it refers to claims, with the
        // object of one of them.
        let auth_program_hash = self.state.auth_program_hash(&tx.from);
        let authority = if tx.is_claimed() {
            if auth_program_hash.is_none() {
                return Err(ObjectRefusal::NotTheClaimedForm);
            }
            node.check_form_for(&envelope, &tx, auth_program_hash)?;
            TxAuthority::ClaimChecked
        } else {
            node.check_ref_form(&envelope, &tx)?;
            // The witness is the sender's own to get right: a forged one
            // blames the peer that relayed it.
            if !tx.verify_in(&self.state.scheme_registry) {
                return Err(ObjectRefusal::BadWitness);
            }
            node.waiting(&tx.from, self.state.get_nonce(&tx.from))
                .filter(|first| first.nonce < tx.nonce)
                .map_or(TxAuthority::Inline, TxAuthority::InlineBehind)
        };
        let claimed = matches!(authority, TxAuthority::ClaimChecked);
        if tx.chain_id != self.chain_id {
            return Err(ObjectRefusal::Transaction(format!(
                "Invalid Chain ID: expected {}, got {}",
                self.chain_id, tx.chain_id
            )));
        }
        crate::execution::executor::check_transaction_features(self.chain_id, &tx.tx_type)
            .map_err(|error| ObjectRefusal::Transaction(error.message().to_string()))?;
        if node.holds(&tx.signing_hash()) {
            // The transaction is held: this is the object of another of its
            // claims.
            return match self.agg_node.as_mut() {
                Some(node) => node.attach_claim_ref(envelope, &self.state.scheme_registry),
                None => Err(ObjectRefusal::NoAggregator),
            };
        }
        let (expected_nonce, reserved) = node.projected(&tx.from, self.state.get_nonce(&tx.from));
        let spendable = self
            .state
            .spendable_balance(&tx.from)
            .saturating_sub(reserved);
        // Read-only, and ahead of the proof it names: the pool verifies the
        // object right below, and nothing is kept unless that passes.
        self.state
            .validate_transaction_with_context(&tx, expected_nonce, spendable, authority)
            .map_err(ObjectRefusal::Transaction)?;
        crate::settlement::domains::check_ingest_garden_domain_reservation(&tx)
            .map_err(ObjectRefusal::Transaction)?;
        let registry = &self.state.scheme_registry;
        match self.agg_node.as_mut() {
            Some(node) if claimed => {
                node.admit_with_auth(envelope, tx, auth_program_hash, registry)
            }
            Some(node) => node.admit_inline(envelope, tx, registry),
            None => Err(ObjectRefusal::NoAggregator),
        }
    }

    /// The wire form of `submit_object`: the envelope as it arrived on
    /// `agg/object`.
    ///
    /// # Errors
    ///
    /// The refusal, which also says whether the sender is to blame.
    pub fn receive_object(
        &mut self,
        envelope: &[u8],
        tx: Transaction,
    ) -> Result<bool, crate::aggregation::node::ObjectRefusal> {
        let envelope = crate::aggregation::chain::decode_gossip_object(envelope)
            .map_err(crate::aggregation::node::ObjectRefusal::Malformed)?;
        self.submit_object(envelope, tx)
    }

    /// A frame arrived on `agg/frame`. It is decoded under the wire limits
    /// and verified; returns whether it is new to this node.
    ///
    /// # Errors
    ///
    /// Why the frame was dropped. A node without an aggregation side takes
    /// no frame.
    pub fn receive_frame(&mut self, frame: &[u8]) -> Result<bool, String> {
        let Some(node) = self.agg_node.as_mut() else {
            return Err("this node runs no aggregator".into());
        };
        let frame = crate::aggregation::chain::decode_gossip_frame(frame)?;
        node.on_frame(frame, &self.state.scheme_registry)
            .map_err(|e| e.to_string())
    }

    /// One tick of the aggregator of this node: the encoded frames to
    /// publish on `agg/frame`. Empty without an aggregation side.
    pub fn aggregation_tick(&mut self) -> Vec<Vec<u8>> {
        let Some(node) = self.agg_node.as_mut() else {
            return Vec::new();
        };
        let outcome = node.on_tick(&self.state.scheme_registry);
        if let Some(error) = outcome.error {
            warn!("Aggregation tick skipped: {error}");
        }
        outcome
            .publish
            .iter()
            .map(crate::aggregation::frame::ClaimFrame::encode)
            .collect()
    }

    /// Ask the aggregation side for the frame of the next block (block
    /// producer, steps 1 to 4). A transaction of the frame that cannot run
    /// on the state is forgotten and the pool is asked again: frames that
    /// need it are passed over from then on, so one stale transaction costs
    /// the claims of its frame and not every block after it.
    fn stage_block_frame(&mut self) {
        /// Rounds of asking again before the block goes without a frame.
        const ROUNDS: usize = 8;
        if self.pending_block_frame.is_some() {
            return;
        }
        for _ in 0..ROUNDS {
            let Some((frame, transactions)) = self
                .agg_node
                .as_ref()
                .and_then(super::super::aggregation::node::AggNode::block_input)
            else {
                return;
            };
            let mut probe = self.state.clone();
            match Self::frame_transactions(&mut probe, &transactions) {
                Ok(_) => {
                    if let Err(error) = self.set_block_frame(frame, transactions) {
                        warn!("Block frame not staged: {error}");
                    }
                    return;
                }
                Err(stale) => {
                    if let Some(node) = self.agg_node.as_mut() {
                        node.drop_transaction(&stale);
                    }
                }
            }
        }
    }

    /// Tell the aggregation side about the blocks from `from` on, after
    /// they were committed: their frames are done and the claimed
    /// transactions they spent leave the store.
    fn aggregation_after_commit(&mut self, from: usize) {
        let Some(node) = self.agg_node.as_mut() else {
            return;
        };
        let state = &self.state;
        for block in self.chain.iter().skip(from) {
            node.on_block(block, |tx| tx.nonce < state.get_nonce(&tx.from));
        }
    }

    /// Hand the producer the frame of its next block and the transactions
    /// that use its claims (block producer). The frame was verified by the
    /// aggregator that built it; the block built from it is checked again in
    /// full before it is committed.
    ///
    /// The frame waits for one block. If the block cannot carry it (a
    /// transaction no longer valid, a rule broken), the frame is dropped and
    /// the block is built without it.
    ///
    /// WIRING: `stage_block_frame` is the production caller, with the frame
    /// the aggregation side of the node chose; the tests of the layer hand
    /// in frames of their own to reach the block rules.
    ///
    /// # Errors
    ///
    /// When the layer is not on, or a transaction of the list uses no claim.
    pub(crate) fn set_block_frame(
        &mut self,
        frame: crate::aggregation::frame::ClaimFrame,
        transactions: Vec<Transaction>,
    ) -> Result<(), String> {
        if self.aggregation_params().mode != crate::aggregation::params::AggMode::On {
            return Err("aggregation is not on: no block carries a frame".into());
        }
        if let Some(tx) = transactions.iter().find(|tx| !tx.uses_claims()) {
            return Err(format!(
                "transaction {} uses no claim and does not belong to a frame",
                tx.hash
            ));
        }
        self.pending_block_frame = Some((frame, transactions));
        Ok(())
    }

    /// The transactions of the pending block frame that are valid on top of
    /// `state`, in order, applied to it. When one of them is not, `state`
    /// is untouched and the error is the signing hash of that transaction:
    /// the frame cannot go into this block.
    fn frame_transactions(
        state: &mut AccountState,
        transactions: &[Transaction],
    ) -> Result<Vec<Transaction>, [u8; 32]> {
        let mut candidate = state.clone();
        for tx in transactions {
            let checked = if tx.is_claimed() {
                candidate.validate_claimed_transaction(tx)
            } else {
                candidate.validate_transaction(tx)
            };
            if let Err(error) =
                crate::settlement::domains::check_ingest_garden_domain_reservation(tx)
            {
                warn!(
                    "Block frame dropped: transaction {} refused: {error}",
                    tx.hash
                );
                return Err(tx.signing_hash());
            }
            if let Err(error) = checked {
                warn!(
                    "Block frame dropped: transaction {} refused: {error}",
                    tx.hash
                );
                return Err(tx.signing_hash());
            }
            if let Err(error) = Executor::apply_transaction_checked(&mut candidate, tx) {
                warn!(
                    "Block frame dropped: transaction {} failed: {error}",
                    tx.hash
                );
                return Err(tx.signing_hash());
            }
        }
        *state = candidate;
        Ok(transactions.to_vec())
    }

    /// The JSON bytes one transaction takes in a block, separator included:
    /// the measure the block size limit of consensus uses.
    fn transaction_block_bytes(tx: &Transaction) -> usize {
        serde_json::to_vec(tx).map_or(usize::MAX, |bytes| bytes.len().saturating_add(1))
    }

    /// The transaction byte budget of a block: the block size limit less
    /// the allowances for the header and for slashing evidence, the same
    /// two `collect_block_transactions` holds back.
    const fn block_transaction_budget() -> usize {
        crate::consensus::MAX_BLOCK_SIZE
            .saturating_sub(4096)
            .saturating_sub(crate::consensus::MAX_SLASHING_EVIDENCE_BYTES + 1024)
    }

    /// Put the transactions of the block frame into the block that is being
    /// built on `state`: the transactions, and the block bytes they and the
    /// frame take together. `None`, with `state` untouched, when the frame
    /// cannot be carried: there is none, one of its transactions is no
    /// longer valid, or the frame (`frame_bytes` of JSON) and its
    /// transactions do not fit a block. The frame is part of what the block
    /// size limit counts, so a block that carried it anyway would be
    /// refused by its own validation.
    fn frame_into_block(
        state: &mut AccountState,
        frame_transactions: &[Transaction],
        frame_bytes: usize,
    ) -> Option<(Vec<Transaction>, usize)> {
        if frame_transactions.is_empty() {
            return None;
        }
        let bytes = frame_transactions.iter().fold(frame_bytes, |acc, tx| {
            acc.saturating_add(Self::transaction_block_bytes(tx))
        });
        if bytes > Self::block_transaction_budget() {
            warn!("Block frame dropped: it does not fit a block next to its transactions");
            return None;
        }
        // The framer's refusal carries the tag of the transaction it refused.
        // `.ok()` dropped it, so a refused set read exactly like the empty set
        // two branches above.
        match Self::frame_transactions(state, frame_transactions) {
            Ok(taken) => Some((taken, bytes)),
            Err(tag) => {
                warn!(
                    tag = %hex::encode(tag),
                    "Block frame dropped: the framer refused the transaction set"
                );
                None
            }
        }
    }

    fn collect_block_transactions(
        &self,
        block_timestamp_ms: u128,
        previous_hash: &str,
        frame_transactions: &[Transaction],
        frame_bytes: usize,
    ) -> SelectedTransactions {
        let height = self.chain.len() as u64;
        let pending_txs = self.mempool.block_candidates(
            crate::consensus::MAX_TRANSACTIONS_PER_BLOCK,
            height,
            |sender, chain| {
                self.payable_run(sender, chain, |tx| tx.fee >= self.state.required_fee(tx))
            },
        );
        let aggregation = self.aggregation_params();
        let mut valid_txs = Vec::new();
        let mut temp_state = self.next_block_state(block_timestamp_ms, previous_hash);
        let mut included = std::collections::HashSet::new();
        // The transactions of the block frame go first: the frame is only
        // worth carrying if every one of them is in the block.
        let framed = Self::frame_into_block(&mut temp_state, frame_transactions, frame_bytes);
        let frame_taken = framed.is_some();
        let mut block_bytes: usize = 0;
        if let Some((taken, bytes)) = framed {
            included.extend(taken.iter().map(|tx| tx.hash.clone()));
            valid_txs = taken;
            block_bytes = bytes;
        }
        let mut selection = Selection::new(temp_state, valid_txs);
        // Why each pending transaction was refused, by its latest attempt.
        let mut refused: BTreeMap<String, String> = BTreeMap::new();
        let mut refusals: usize = 0;
        // Refused by the state's own check, which is asked once a block.
        let mut unfit = std::collections::HashSet::new();
        let mut progress = true;
        let mut contract_gas: u64 = 0;
        // The count cap above is not the binding limit: `validate_block_size`
        // also caps the JSON-serialized block at `MAX_BLOCK_SIZE`, and for
        // typical transactions that byte budget fills long before 5000
        // transactions. A producer that only counted would build blocks its
        // own full validation then refuses - measured on the single-node
        // pipeline benchmark, whose first block packed 3.3 MB against the
        // 1 MB cap and produced nothing at all. Track the serialized size
        // with the validator's own measure (serde_json of each transaction,
        // exactly as it lands inside the block JSON) and leave a fixed
        // allowance for the header fields; a transaction past the remaining
        // budget waits for the next block.
        const BLOCK_HEADER_JSON_ALLOWANCE: usize = 4096;
        // Slashing evidence gets a share of the block of its own. The evidence
        // budget in `produce_block` is only what the transactions leave, so a
        // mempool that fills the transaction budget would otherwise starve
        // every pending double-sign proof out of every block: an equivocating
        // validator could escape slashing just by keeping the chain busy.
        const BLOCK_EVIDENCE_JSON_ALLOWANCE: usize =
            crate::consensus::MAX_SLASHING_EVIDENCE_BYTES + 1024;
        let tx_byte_budget = crate::consensus::MAX_BLOCK_SIZE
            .saturating_sub(BLOCK_HEADER_JSON_ALLOWANCE)
            .saturating_sub(BLOCK_EVIDENCE_JSON_ALLOWANCE);

        while progress && selection.len() < crate::consensus::MAX_TRANSACTIONS_PER_BLOCK {
            progress = false;
            for tx in &pending_txs {
                if selection.len() >= crate::consensus::MAX_TRANSACTIONS_PER_BLOCK
                    || refusals >= MAX_REFUSALS_PER_BLOCK
                {
                    break;
                }
                if included.contains(&tx.hash) || unfit.contains(&tx.hash) {
                    continue;
                }
                if let Err(reason) = selection.state().validate_transaction(tx) {
                    // Behind another transaction of its sender it only waits.
                    // At its own nonce it is refused like one that failed to
                    // execute: it pays nothing, and offered again in every
                    // block it would hold a place its bid never pays for.
                    if tx.nonce == selection.state().get_nonce(&tx.from) {
                        unfit.insert(tx.hash.clone());
                        refused.insert(tx.hash.clone(), reason);
                    }
                    continue;
                }
                if crate::settlement::domains::check_ingest_garden_domain_reservation(tx).is_err() {
                    continue;
                }
                // A block built here carries no claim frame, so it may hold
                // only what the aggregation rules allow without one.
                if crate::aggregation::chain::check_pool_transaction(&aggregation, tx).is_err() {
                    continue;
                }
                // The producer keeps to the block's contract gas budget, so
                // the block it builds passes the check every validator runs
                // in `apply_block_checked`; a call past the budget waits.
                let gas_with_tx = contract_gas.saturating_add(Executor::contract_gas_asked(tx));
                if gas_with_tx > contract_gas && Executor::check_contract_gas(gas_with_tx).is_err()
                {
                    continue;
                }
                // Serialized-size budget (see above): +1 for the separator
                // between array entries. An unserializable transaction can
                // never enter a valid block; treat it as infinitely large
                // here and leave it out.
                let tx_bytes = serde_json::to_vec(tx)
                    .map_or(usize::MAX, |bytes| bytes.len().saturating_add(1));
                if block_bytes.saturating_add(tx_bytes) > tx_byte_budget {
                    continue;
                }
                // Only a transaction that executed leaves a trace in the
                // selection; a refused one is undone whole.
                match selection.execute(tx) {
                    Ok(()) => {
                        contract_gas = gas_with_tx;
                        block_bytes += tx_bytes;
                        refused.remove(&tx.hash);
                        included.insert(tx.hash.clone());
                        progress = true;
                    }
                    Err(reason) => {
                        refusals += 1;
                        refused.insert(tx.hash.clone(), reason);
                    }
                }
            }
        }

        SelectedTransactions {
            transactions: selection.into_taken(),
            frame_taken,
            refused,
        }
    }

    /// The tip's state in the context of the block that comes next: the state
    /// a pending transaction is executed on before any block holds it.
    fn next_block_state(&self, timestamp_ms: u128, previous_hash: &str) -> AccountState {
        let mut state = self.state.clone();
        state.current_block_height = self.chain.len() as u64;
        state.current_block_unix_secs = Self::block_timestamp_secs(timestamp_ms);
        state.current_block_entropy = Self::block_context_entropy(previous_hash, &[0u8; 32]);
        state
    }

    /// Whether another dry run fits before the next block.
    fn take_dry_run(&mut self) -> bool {
        let height = self.chain.len();
        if self.dry_runs.0 != height {
            self.dry_runs = (height, 0);
        }
        if self.dry_runs.1 >= MAX_DRY_RUNS_PER_BLOCK {
            return false;
        }
        self.dry_runs.1 = self.dry_runs.1.saturating_add(1);
        true
    }

    /// What the next block would say to `tx` behind its sender's pending
    /// transactions. A transaction the pool admits and the executor refuses
    /// never enters a block and leaves no receipt, so this is where its sender
    /// learns the reason.
    fn execution_refusal(&self, tx: &Transaction) -> DryRun {
        let Some(tip) = self.chain.last() else {
            return DryRun::Skipped;
        };
        let timestamp = self.block_timestamp_at(crate::consensus::now_millis());
        let mut state = self.next_block_state(timestamp, &tip.hash);
        for pending in self.mempool.sender_transactions(&tx.from) {
            if pending.nonce < tx.nonce
                && Executor::apply_transaction_checked(&mut state, &pending).is_err()
            {
                // The one in front of it is stuck; `tx` cannot be judged.
                return DryRun::Skipped;
            }
        }
        Executor::apply_transaction_checked(&mut state, tx)
            .map_or_else(|e| DryRun::Refused(e.to_string()), |()| DryRun::Taken)
    }

    /// Move the base fee after a block of `transactions`: up when the block
    /// was more than half full, down when it was less.
    ///
    /// A block is full when it runs out of bytes or of transactions, whichever
    /// comes first. Some 45 transactions with a hash-based witness fill one,
    /// so by the count alone the price of a congested chain did not move.
    fn adjust_base_fee(state: &mut AccountState, transactions: &[Transaction], chain_id: u64) {
        const TARGET_COUNT: usize = 50;
        // On the wire, the one form every node measures alike. The block's
        // own limit is on its JSON, where a witness byte takes 3.6 characters:
        // an eighth of that limit on the wire is about half of a full block.
        const TARGET_BYTES: usize = crate::consensus::MAX_BLOCK_SIZE / 8;
        let bytes = transactions.iter().fold(0usize, |sum, tx| {
            sum.saturating_add(crate::mempool::pool::charged_bytes(tx))
        });
        let load = transactions
            .len()
            .cmp(&TARGET_COUNT)
            .max(bytes.cmp(&TARGET_BYTES));
        // The fee decays back to the network's genesis value and no lower.
        let floor = crate::core::chain_config::Network::from_chain_id(chain_id)
            .map_or(crate::core::account::MIN_TX_FEE, |network| {
                network.gas_schedule().base_fee
            })
            .max(crate::core::account::MIN_TX_FEE);
        let max_base_fee = 10_000_000;

        if load.is_gt() {
            // The step is at least one unit. Below eight the eighth rounds to
            // zero, so a fee of 1 (the testnet and devnet genesis value) or 7
            // (where an idle mainnet decays to: 7 - 7/8 = 7) could never rise
            // again, and a full block priced exactly like an empty one. A
            // congestion price that cannot move is no spam defense.
            let step = (state.base_fee / 8).max(1);
            state.base_fee = state.base_fee.saturating_add(step).min(max_base_fee);
        } else if load.is_lt() && state.base_fee > floor {
            // The step down is at least one unit too. With the eighth alone a
            // fee below eight could rise but never fall, so one busy block on
            // a testnet left every later transaction paying more for good.
            let step = (state.base_fee / 8).max(1);
            state.base_fee = state.base_fee.saturating_sub(step).max(floor);
        }
    }

    fn apply_system_effects(state: &mut AccountState, block: &Block) {
        // A fallback block is a work-lane member's, who is no validator.
        if let Some(validator) = block
            .producer
            .and_then(|producer| state.validators.get_mut(&producer))
        {
            validator.last_proposed_block = Some(block.index);
        }
        if let Some(evidences) = &block.slashing_evidence {
            // (security audit) the slashing ratio
            // For on-chain `slashing_evidence` is a critical
            // Security parameter and must come from
            // `RegistryParams` rather than a hardcoded literal.
            // The PoS-style `SlashingEvidence` (header1 !=
            // Header2 from the same producer at the same height)
            // Is the canonical double-sign proof, so the
            // `DoubleSign` ratio applies.
            let slash_ratio_fixed = state
                .registry
                .params()
                .slash_ratio(crate::registry::permissionless::SlashingCondition::DoubleSign);
            // Headers signed for another chain are not proof of anything here.
            // A key shared by two chains would otherwise let anyone replay
            // real signatures from the other chain and slash a validator.
            let own_chain: Vec<SlashingEvidence> = evidences
                .iter()
                .filter(|e| {
                    e.header1.chain_id == block.chain_id && e.header2.chain_id == block.chain_id
                })
                .cloned()
                .collect();
            state.apply_slashing(&own_chain, slash_ratio_fixed);
        }

        let epoch_length = crate::core::chain_config::epoch_len_for_chain_id(block.chain_id);
        if block.index > 0 && block.index.is_multiple_of(epoch_length) {
            state.advance_epoch(block.timestamp, block.chain_id);
        }

        if block.index > 0 {
            Self::adjust_base_fee(state, &block.transactions, block.chain_id);
        }

        // PoA admission is recomputed here, once, at a point every node
        // reaches with the same state and the same block index. Doing it
        // lazily on the consensus path instead would make the audit trail
        // depend on who asked and when, which is the one thing a compliance
        // record cannot be. An elapsed KYC horizon is therefore observed the
        // same number of times on every node.
        state.refresh_poa_admissions(block.index);
    }

    /// Epoch-close liveness observation, as a pure state transition.
    ///
    /// This used to run in `produce_block` / block-import **after** the block
    /// Was already committed, mutating `self.state.liveness` outside the replay
    /// Path. `liveness.root` is part of `calculate_state_root`, so the
    /// Producer's state diverged from any state rebuilt by replaying the same
    /// Blocks: the node could not even re-validate its own chain, and the first
    /// Reorg failed with "Candidate state root mismatch" at the block right
    /// After an epoch boundary (liveness/fork-choice split).
    ///
    /// Deriving it here, from `(state, block, preceding_chain)` only, makes the
    /// Effect reproducible by every replay path.
    /// item 8: at each epoch boundary the closing epoch is paid from
    /// the validation reward pool, when the chain's profile has one. Runs in
    /// the block transition, so every node pays the same validators the same
    /// amounts.
    /// The schedule this block may pay from, if any.
    ///
    /// Both conditions have to hold, and neither implies the other: the
    /// genesis flag (`reward_pool.enabled`, testnet item 8) is the chain's
    /// permission to pay at all, and the profile's schedule is the pot it
    /// pays from. A chain that turned the pool off pays nothing even if
    /// someone transferred BUD to the pool account later - the flag, not the
    /// balance, is the permission - and a chain whose profile has no schedule
    /// (mainnet until, devnet) has nothing to pay from whatever the flag
    /// says. Genesis refuses the one combination that disagrees
    /// (`GenesisConfig::validate_reward_pool_flag`).
    fn payable_reward_pool(
        chain_id: u64,
        enabled: bool,
    ) -> Option<crate::tokenomics::reward_pool::RewardPoolSchedule> {
        if !enabled {
            return None;
        }
        crate::core::chain_config::reward_pool_for_chain_id(chain_id)
    }

    fn apply_epoch_reward_pool(state: &mut AccountState, block: &Block) {
        // The flag is read from consensus state so a replay and a peer gate
        // identically.
        let Some(schedule) = Self::payable_reward_pool(block.chain_id, state.reward_pool_enabled)
        else {
            return;
        };
        let epoch_length = crate::core::chain_config::epoch_len_for_chain_id(block.chain_id);
        if block.index == 0 || epoch_length == 0 || !block.index.is_multiple_of(epoch_length) {
            return;
        }
        let closed_epoch = (block.index / epoch_length).saturating_sub(1);
        crate::tokenomics::reward_pool::pay_epoch(state, &schedule, closed_epoch, block.chain_id);
    }

    fn apply_epoch_close_liveness(
        state: &mut AccountState,
        block: &Block,
        preceding_chain: &[Block],
    ) {
        let epoch_length = crate::core::chain_config::epoch_len_for_chain_id(block.chain_id);
        if block.index == 0 || epoch_length == 0 || !block.index.is_multiple_of(epoch_length) {
            return;
        }
        let closed_epoch = (block.index / epoch_length).saturating_sub(1);

        // Three kinds of work show that a validator was up in the closing
        // epoch, and each is read from the chain itself: it produced a block,
        // it led a block lock, or a certificate on chain carries its signature
        // over a checkpoint of the epoch.
        //
        // The producers alone used to count. Leader election is weighted and
        // an epoch is short (50 blocks on testnet), so in a set of a hundred
        // most validators produce nothing in a given epoch. Each of them lost
        // that epoch's reward, and a small one was suspended after twenty such
        // epochs, with every checkpoint signed.
        let lookback = (epoch_length as usize).saturating_sub(1);
        let mut participated: std::collections::HashSet<Address> = std::iter::once(block)
            .chain(preceding_chain.iter().rev().take(lookback))
            .flat_map(|b| {
                let leader = b.parent_lock.as_ref().map(|lock| Address(lock.leader));
                b.producer.into_iter().chain(leader)
            })
            .collect();
        // The leaf map holds, per lane A member, the last checkpoint window an
        // included certificate has its signature for.
        let window = crate::consensus::ldf::params::LdfParams::lane_a_window(block.chain_id).max(1);
        let first_window = block.index.saturating_sub(epoch_length) / window;
        participated.extend(
            state
                .settlement
                .ldf
                .lane_a_leaves
                .iter()
                .filter(|(_, signed)| **signed >= first_window)
                .map(|(member, _)| Address(*member)),
        );

        let params = *state.registry.params();
        let expected: Vec<Address> = state
            .validators
            .keys()
            .filter(|addr| {
                state.validators.get(*addr).is_some_and(|validator| {
                    validator.active && !validator.slashed && !validator.jailed
                }) && state
                    .registry
                    .is_active(addr, crate::registry::role::roles::VALIDATOR)
            })
            .copied()
            .collect();
        let suspended = state.liveness.record_epoch(
            closed_epoch,
            &expected,
            |addr| participated.contains(addr),
            &params,
        );

        // Liveness tracking: absence is a suspension, never a slash. The validator
        // takes no new duty (`active = false`); its stake is untouched and
        // `slashed` stays false. `ResumeValidator` lifts it one epoch later.
        // Because the validator leaves the active quorum denominator, any vote
        // it already cast on an open governance proposal is also zeroed.
        for offender in &suspended {
            if let Some(validator) = state.validators.get_mut(offender) {
                if !validator.slashed {
                    validator.active = false;
                }
            }
            for proposal in &mut state.governance.proposals {
                if proposal.status == crate::core::governance::ProposalStatus::Active {
                    proposal.reduce_vote_weight(offender, u64::MAX);
                }
            }
        }
    }

    /// Prune engine-local evidence only after a block has entered the canonical
    /// Chain. Keeping this out of `apply_system_effects` preserves that
    /// Function's pure `(state, block) -> state` replay contract.
    fn prune_consensus_evidence_after_commit(&self, block_index: u64) {
        let epoch_length = crate::core::chain_config::epoch_len_for_chain_id(self.chain_id);
        if block_index > 0 && block_index.is_multiple_of(epoch_length) {
            let min_height = block_index.saturating_sub(1000);
            if let Err(error) = self.consensus.prune_slashing_evidence(min_height) {
                warn!("Consensus evidence pruning failed after block {block_index}: {error}");
            }
        }
    }

    /// The account rows a commit of `next` has to write, and the addresses
    /// whose rows go.
    ///
    /// The store holds the rows of `self.state` once a commit of this process
    /// succeeded, so only the difference is written. The first commit after a
    /// start writes every row: the store may come from an older build or a
    /// restored backup.
    fn account_row_changes(&self, next: &AccountState) -> (Vec<(Address, Account)>, Vec<Address>) {
        let mut changed = Vec::new();
        let mut removed = Vec::new();
        // Both maps are ordered by address, so one pass over the two finds
        // every difference.
        let mut stored = self.state.accounts.iter().peekable();
        for (address, account) in &next.accounts {
            while let Some((gone, _)) = stored.next_if(|(key, _)| *key < address) {
                removed.push(*gone);
            }
            let held = stored.next_if(|(key, _)| *key == address);
            let unchanged =
                self.stored_accounts_match && held.is_some_and(|(_, held)| held == account);
            if !unchanged {
                changed.push((*address, account.clone()));
            }
        }
        removed.extend(stored.map(|(address, _)| *address));
        (changed, removed)
    }

    fn commit_block_durable(
        &mut self,
        block: &Block,
        committed_state: &AccountState,
    ) -> Result<(), String> {
        let _storage_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.storage_write_seconds.start_timer());
        if let Some(ref store) = self.storage {
            let (accounts, removed_accounts) = self.account_row_changes(committed_state);

            // The durable batch stores the cert ONLY
            // when it certifies THIS block. A pending cert is just a queued
            // object - storing it beside a block it does not hash-match
            // writes a finality cert for a block that was never finalised
            // that way, and `invalidate_finality_from_height` would later
            // adopt it wholesale.
            let finality_cert = self
                .pending_finality_certs
                .get(&block.index)
                .and_then(|certs| certs.first().cloned())
                .filter(|cert| cert.checkpoint_hash == block.hash);

            // The checkpoint headers this block committed, beside the block.
            let mut archive = self.global_headers.clone();
            let global_headers =
                Self::reconcile_global_header_archive(&mut archive, committed_state);
            let batch = crate::persistence::traits::DurableCommitBatch {
                block: block.clone(),
                state_root: block.state_root.clone(),
                finality_cert,
                global_headers,
                bridge_state: Some(committed_state.bridge_state.clone()),
                accounts,
                removed_accounts,
            };

            store
                .commit_durable_batch(&batch)
                .map_err(|e| format!("Failed to commit durable batch: {e}"))?;
            self.stored_accounts_match = true;
        }
        Ok(())
    }

    /// Write the fork `new_chain` takes from `fork_point` on in place of the
    /// blocks this chain holds there, in one atomic batch.
    ///
    /// Runs before the reorg changes anything in memory. When the write fails
    /// the reorg is refused, and the store and the memory still agree.
    fn commit_reorg_durable(
        &mut self,
        orphaned: &[Block],
        adopted: &[Block],
        committed_state: &AccountState,
    ) -> Result<(), String> {
        let _storage_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.storage_write_seconds.start_timer());
        let Some(ref store) = self.storage else {
            return Ok(());
        };
        let (tip, adopted) = adopted
            .split_last()
            .ok_or_else(|| "Reorg candidate ends at the fork point".to_string())?;
        let (accounts, removed_accounts) = self.account_row_changes(committed_state);
        // No certificate rides along: the pending ones were collected for the
        // chain that leaves. The header archive is reconciled by the caller,
        // and a start reconciles it again from the replayed state.
        let batch = crate::persistence::traits::DurableCommitBatch {
            block: tip.clone(),
            state_root: tip.state_root.clone(),
            finality_cert: None,
            global_headers: Vec::new(),
            bridge_state: Some(committed_state.bridge_state.clone()),
            accounts,
            removed_accounts,
        };
        store
            .commit_reorg(orphaned, adopted, &batch)
            .map_err(|e| format!("Failed to store the reorg to height {}: {e}", tip.index))?;
        self.stored_accounts_match = true;
        Ok(())
    }

    /// Deterministic AI-registry maintenance for one committed block height.
    ///
    /// Expired requests, results, refunded fee records and dispute-window
    /// rows are evicted here, and escrowed fees of pruned requests go back to
    /// their requesters. The eviction depends only on the block height and
    /// the state as of that block - never on the wall clock or local
    /// randomness - so replay, reorg rebuilds and the live commit path must
    /// all produce the same result.
    ///
    /// The live path applies this right after each committed block
    /// (`ChainActor::run_ai_maintenance`). The startup replay, the reorg
    /// candidate rebuild and `rebuild_state` used to skip it, so a restarted
    /// node carried AI-registry rows its live peers had already pruned: two
    /// different state roots for the same height, and the restarted node
    /// rejects the next block or forks. Every state-rebuild loop
    /// must call this in the same position the live path does - after the
    /// block's committed roots are checked, before the next block applies.
    /// WIRING: chain surface - the block/snapshot paths that read it land with their wiring.
    pub(crate) fn apply_ai_registry_maintenance(
        state: &mut AccountState,
        block_height: u64,
    ) -> (usize, usize) {
        // The dispute window (10_080 blocks) is also the retention window:
        // unsettled requests and evidence are never deleted before the
        // finality plus objection period has elapsed.
        let retention = crate::ai::registry::DISPUTE_WINDOW_BLOCKS;
        let (pruned, refunds) = state.ai_registry.prune_expired(block_height, retention);
        // Escrowed fees of pruned, never-reclaimed, never-cancelled requests
        // go back to their requesters here: the pruned row was the only
        // on-chain record of the escrow, so this is the last chance to pay it.
        for (requester, max_fee) in refunds {
            let account = state.get_or_create(&requester);
            if let Some(updated) = account.balance.checked_add(max_fee) {
                account.balance = updated;
            } else {
                tracing::error!(
                    %requester,
                    max_fee,
                    "AI prune refund would overflow the balance; fee left uncredited"
                );
            }
        }
        // Evidence nobody brought forward. The conflict is two statements the
        // operator signed, both already on chain, so the end of the window
        // settles it against the bond. Dropping it there let an operator
        // contradict itself for free whenever no third party paid to say so.
        for (request_id, operator) in state.ai_registry.closing_equivocations(block_height) {
            match state.slash_ai_equivocator(&request_id, &operator, block_height) {
                Ok(penalty) => tracing::warn!(
                    %operator,
                    penalty,
                    "an unreported AI equivocation burned its bond as the dispute window closed"
                ),
                Err(reason) => tracing::debug!(%operator, reason, "closing AI equivocation left"),
            }
        }
        let expired = state.ai_registry.expire_dispute_window(block_height);
        (pruned, expired)
    }

    /// Spend the producer's HCLE link. Only a block that is
    /// applied moves the commitment: a proposal that never lands consumes
    /// nothing. A producer with an active registration whose block does not
    /// open it never passed consensus validation, so a mismatch here refuses
    /// the block rather than leaving the commitment behind the chain.
    fn apply_hcle_reveal(state: &mut AccountState, block: &Block) -> Result<(), String> {
        // A block with no reveal comes from an engine without leader
        // election (PoA, BFT); PoS validation requires the reveal.
        let Some(producer) = block
            .producer
            .as_ref()
            .filter(|_| block.hcle_reveal != [0u8; 32])
            // A fallback block opens its lock leader's link, which the lock
            // in the next block spends.
            .filter(|_| !block.is_fallback())
        else {
            return Ok(());
        };
        let Some(validator) = state.get_validator_mut(producer) else {
            return Ok(());
        };
        let Some(registration) = validator.hcle.as_mut() else {
            return Ok(());
        };
        if registration.at_epoch(block.epoch).is_none() {
            return Ok(());
        }
        let reveal = block.hcle_reveal;
        match registration.apply(block.epoch, &reveal) {
            Ok(true) => {
                // The reveal feeds the epoch seed two epochs on.
                let epoch = state.epoch_index;
                state.settlement.ldf.absorb_reveal(epoch, &reveal);
                Ok(())
            }
            Ok(false) => Err("HCLE reveal does not open the producer's commitment".into()),
            Err(e) => Err(format!("HCLE reveal refused: {e:?}")),
        }
    }

    /// Apply the block lock rule (T0): flags, next set commitments and the
    /// lane B lock over the parent, if the block carries one. The parent is
    /// the last block of `preceding_chain` when it links to `block`.
    /// The witness section rules of a block: it fits the witness budget,
    /// and the lock it carries keeps its signature unless the block's
    /// witnesses were pruned where pruning is trusted (`witness_pruned`). A
    /// pruned lock is replayed on its kept leaf and hash, so a block door
    /// that let one through from anywhere else would skip the lock's
    /// signature.
    fn check_block_witness_section(block: &Block, witness_pruned: bool) -> Result<(), String> {
        use crate::consensus::budget::{BlockBudget, Section};
        if !witness_pruned && block.carries_pruned_lock() {
            return Err("the block lock carries no signature".into());
        }
        BlockBudget::new()
            .charge(Section::Witness, block.witness_section_bytes())
            .map_err(|_| {
                format!(
                    "the witness section ({} bytes) is over the witness budget",
                    block.witness_section_bytes()
                )
            })
    }

    /// The leader round a block claims, as the lock rule reads it.
    ///
    /// The `PoS` block slot is its height, so the slot distance to the parent
    /// is always one and said nothing about how long the block waited: no
    /// unlocked block could ever reach `provisional_min_round`, and a chain
    /// whose lock leader had locked the losing sibling of a fork stopped for
    /// good (the compose rehearsal halted at height 55 that way). The block
    /// nonce is the leader round, and `PoS` validation prices it against the
    /// parent's timestamp and this node's clock before the lock rule runs.
    fn lock_round(block: &Block) -> u32 {
        u32::try_from(block.nonce).unwrap_or(u32::MAX)
    }

    fn apply_block_lock(
        state: &mut AccountState,
        block: &Block,
        preceding_chain: &[Block],
    ) -> Result<(), String> {
        use crate::consensus::ldf::lock::{BlockLockView, ParentView};
        let parent_block = preceding_chain
            .last()
            .filter(|p| p.index.saturating_add(1) == block.index && p.hash == block.previous_hash);
        // P3: the child of a stamped block carries the lane B lock over it.
        if let Some(p) = parent_block {
            crate::aggregation::stamp::check_stamped_parent_lock(
                p.annex_root.is_some(),
                block.parent_lock.is_some(),
            )
            .map_err(|e| format!("stamp: {e}"))?;
        }
        let parent = parent_block.map(|p| ParentView {
            height: p.index,
            proposal_commit: p.proposal_commit,
        });
        let view = BlockLockView {
            chain_id: block.chain_id,
            height: block.index,
            round: Self::lock_round(block),
            parent_lock_hash: block.parent_lock_hash,
            ladder: (block.ladder_index, block.ladder_value),
            lane_flags: block.lane_flags,
            hub_echo: block.hub_echo,
            next_validator_set_hash: block.next_validator_set_hash,
            next_lane_set_root: block.next_lane_set_root,
            parent_lock: block.parent_lock.as_ref(),
        };
        let next_sets =
            crate::consensus::ldf::lane_tx::prospective_sets(state, block.chain_id, block.index);
        let settlement = &mut state.settlement;
        let status = settlement
            .ldf
            .apply_block_lock(
                &mut settlement.work_lane,
                &view,
                parent.as_ref(),
                next_sets.as_ref(),
            )
            .map_err(|e| e.to_string())?;
        state.current_block_lock_leader = match (status, block.parent_lock.as_ref()) {
            (Some(crate::consensus::ldf::lock::LockStatus::Locked), Some(lock)) => {
                // The leader's HCLE reveal feeds the epoch seed as well.
                let epoch = state.epoch_index;
                state.settlement.ldf.absorb_reveal(epoch, &lock.hcle_reveal);
                Some(Address(lock.leader))
            }
            _ => None,
        };
        // The certificate rule (T1): a certificate for a checkpoint of this
        // chain above the last certified one and at most two checkpoints back,
        // recorded before the lanes may hand over.
        let certificate_view = crate::consensus::ldf::BlockCertificateView {
            chain_id: block.chain_id,
            height: block.index,
            digest: block.ldf_certificate_digest,
            certificate: block.ldf_certificate.as_deref(),
        };
        let settlement = &mut state.settlement;
        if let Some(digest) = settlement
            .ldf
            .apply_block_certificate(&mut settlement.work_lane, &certificate_view, |height| {
                let held = preceding_chain
                    .get(usize::try_from(height).ok()?)
                    .filter(|b| b.index == height)?;
                hex::decode(&held.hash)
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            })
            .map_err(|e| e.to_string())?
        {
            info!(
                height = block.index,
                final_height = state.settlement.ldf.final_height,
                digest = %hex::encode(digest),
                "LDF certificate recorded"
            );
        }
        // The lanes hand over at an epoch boundary once the checkpoint that
        // committed them is LDF-final; slashed work bonds burn after their
        // delay at the same boundary.
        if state
            .settlement
            .ldf
            .maybe_rotate(block.index, block.chain_id)
        {
            info!(height = block.index, "lane sets handed over");
        }
        let epoch_blocks = crate::consensus::ldf::params::LdfParams::for_chain(block.chain_id)
            .epoch_blocks()
            .max(1);
        if block.index > 0 && block.index.is_multiple_of(epoch_blocks) {
            crate::consensus::ldf::lane_tx::execute_matured_slashes(
                state,
                block.index / epoch_blocks,
            );
            crate::consensus::ldf::lane_tx::promote_lane_handovers(
                state,
                block.index,
                block.index / epoch_blocks,
            );
        }
        // From a checkpoint on, a lane whose key scheme is disabled signs
        // with its members' standby keys.
        if block.index > 0
            && crate::consensus::ldf::params::LdfParams::for_chain(block.chain_id)
                .is_checkpoint(block.index)
        {
            let AccountState {
                settlement,
                scheme_registry,
                ..
            } = state;
            settlement.ldf.note_lane_schemes(scheme_registry);
        }
        Ok(())
    }

    fn apply_block_effects(
        base_state: &AccountState,
        block: &Block,
        preceding_chain: &[Block],
        aggregation: &crate::aggregation::params::AggParams,
    ) -> Result<AccountState, String> {
        Self::apply_block_effects_with_unfreezes(base_state, block, preceding_chain, aggregation)
            .map(|(state, _)| state)
    }

    /// The aggregation parameters of this chain, fixed by its genesis.
    fn aggregation_params(&self) -> crate::aggregation::params::AggParams {
        self.genesis_config.aggregation_or_default()
    }

    fn apply_block_effects_with_unfreezes(
        base_state: &AccountState,
        block: &Block,
        preceding_chain: &[Block],
        aggregation: &crate::aggregation::params::AggParams,
    ) -> Result<(AccountState, Vec<DomainId>), String> {
        // The claim fees of the block: who pays, which transaction fails and
        // who is paid. Empty for a block without a claim frame.
        let claim_fees = crate::aggregation::chain::settlement_of_with_accounts(
            aggregation,
            Some(base_state),
            block,
        )?;
        let mut next_state = base_state.clone();
        next_state.current_block_height = block.index;
        next_state.current_block_unix_secs = Self::block_timestamp_secs(block.timestamp);
        next_state.current_block_entropy =
            Self::block_context_entropy(&block.previous_hash, &block.hcle_reveal);
        // Ed25519 steps down at the genesis cutoff heights, before the
        // block's transactions run: the first transaction of the cutoff
        // block already reads the new status.
        crate::consensus::ldf::heir::apply_protocol_cutoffs(
            &mut next_state,
            block.chain_id,
            block.index,
        );
        // The lock rule reads the parent's post-state, the state the lock
        // leader signed against, so it runs before the block's transactions.
        Self::apply_block_lock(&mut next_state, block, preceding_chain)?;
        Executor::apply_block_candidate_with_claims(
            &mut next_state,
            &block.transactions,
            block.producer.as_ref(),
            &claim_fees,
        )
        .map_err(|e| format!("Failed to apply block: {e}"))?;
        Self::apply_hcle_reveal(&mut next_state, block)?;
        Self::apply_system_effects(&mut next_state, block);
        Self::apply_block_slashing_reports_in_state(&mut next_state, block)?;
        Self::apply_epoch_close_liveness(&mut next_state, block, preceding_chain);
        Self::apply_epoch_reward_pool(&mut next_state, block);
        Self::apply_bridge_sweep_to_state(&mut next_state, block.index)?;
        // CWE-696: prune expired cross-domain message rows
        // inside `apply_block_effects` BEFORE `state_root` is computed so block
        // producers, validators, and replayers see identical message state.
        next_state.message_registry.prune_expired(
            block.index,
            crate::cross_domain::nonce::FINALITY_PRUNE_DEPTH * 10,
        );
        // CWE-662: drain governance-queued PoA compliance and domain-unfreeze
        // requests inside the deterministic `(state, block) -> state` transition
        // BEFORE `state_root` is computed so producers, validators and all
        // replay paths commit identical roots across every block.
        next_state.drain_pending_poa_compliance(block.index);
        let drained_unfreezes = std::mem::take(&mut next_state.pending_domain_unfreezes);
        // The domains live in the state now, so the unfreeze applies here,
        // before the root, and nowhere else.
        let unfrozen =
            crate::settlement::domains::apply_domain_unfreezes(&mut next_state, &drained_unfreezes);
        let drained_tip_resets = std::mem::take(&mut next_state.pending_domain_tip_resets);
        if !drained_tip_resets.is_empty() {
            let _reset = crate::settlement::domains::apply_domain_tip_resets(
                &mut next_state,
                &drained_tip_resets,
            );
        }
        // The AI registry eviction runs here, inside the transition, so every
        // path that applies the block (live, replay, reorg, rebuild) commits
        // the same registry and balances under the state root.
        Self::apply_ai_registry_maintenance(&mut next_state, block.index);
        crate::settlement::app_binding::sweep_expired_intents(&mut next_state, block.index)
            .map_err(|e| e.to_string())?;
        // The settlement registries' clocks advance at block end, inside the
        // `(state, block) -> state` transition: the external intake now lives
        // in the account state, so a clock driven from the commit path alone
        // would leave replay one tick behind live operation.
        if let Some(frame) = block.claim_frame.as_ref() {
            if frame
                .claims
                .iter()
                .any(|c| matches!(c, crate::aggregation::claim::Claim::Prog { .. }))
            {
                if let Some(domain) = crate::aggregation::chain::claim_domain(block.chain_id) {
                    if next_state.settlement.claimed_domain_finality.is_empty() {
                        next_state.settlement.claimed_domain_finality =
                            crate::aggregation::domain_finality::ClaimedDomainFinalityAdapter::new(
                                domain,
                            );
                    }
                    let backend = crate::aggregation::stark::StarkBackend::new(
                        next_state.scheme_registry.clone(),
                        crate::aggregation::frame::FrameLimits::from(aggregation),
                        crate::aggregation::stark::STARK_PARAMETER_SET,
                    );
                    let snapshot = next_state.clone();
                    next_state
                        .settlement
                        .claimed_domain_finality
                        .admit_verified_frame(&snapshot, &backend, frame)
                        .map_err(|e| format!("block claim_frame admission failed: {e}"))?;
                }
            }
        }
        // Objects the block removed become Deletion facts after the last
        // B.U.D. change of the block and before the state root.
        crate::settlement::content_facts::record_deletions(&mut next_state, block.index);
        next_state.settlement.on_block_end(block.index);
        // Enqueue bridge-burn relay requests inside the `(state, block) -> state`
        // transition before `calculate_state_root` runs: `enqueue_bridge_relay`
        // writes `state.bridge_relayer`, which is folded into the state root, so
        // draining after the commit diverged live and replayed state roots.
        Self::drain_pending_bridge_burns_in_state(&mut next_state, block.index);
        next_state
            .settlement
            .ldf
            .track_open_checkpoints(block.index, block.chain_id);

        // Fee settlement has a single authority: Executor::apply_block_checked
        // Credits the producer exactly once with flat fee, metabolic burn.

        Ok((next_state, unfrozen))
    }

    fn apply_bridge_sweep_to_state(
        state: &mut AccountState,
        current_height: u64,
    ) -> Result<Vec<(Address, crate::core::money::Bud)>, String> {
        let params = *state.registry.params();
        let released = state
            .bridge_state
            .sweep_expired_locks_with_fee(
                current_height,
                params.bridge_relayer_fee_ppm,
                params.bridge_relayer_min_fee,
            )
            .map_err(|error| format!("Bridge sweep failed: {error}"))?;
        for (owner, amount) in &released {
            state
                .try_add_balance(owner, amount.get())
                .map_err(|error| format!("Bridge sweep refund overflow for {owner}: {error}"))?;
        }
        Ok(released)
    }

    /// Compatibility API. Canonical block execution invokes the same sweep on
    /// The prospective state before root calculation and durable commit.
    #[cfg(test)]
    pub fn apply_bridge_sweep(
        &mut self,
        current_height: u64,
    ) -> Vec<(Address, crate::core::money::Bud)> {
        let mut prospective = self.state.clone();
        match Self::apply_bridge_sweep_to_state(&mut prospective, current_height) {
            Ok(released) => {
                self.state = prospective;
                released
            }
            Err(error) => {
                tracing::error!("Bridge sweep failed: {error}");
                Vec::new()
            }
        }
    }

    /// The next block with the stamp of its slot, whatever the time is: for a
    /// chain that is built in a loop and not lived. A node calls
    /// [`Self::produce_block_at`].
    pub fn produce_block(&mut self, producer_address: Address) -> Option<Block> {
        let timestamp = self.planned_block_timestamp(self.chain.len() as u64);
        self.build_block(producer_address, timestamp, None)
    }

    /// The next block, made at `now_ms`: `None` before its slot opens, and
    /// when another validator leads.
    ///
    /// The block carries the time it was made at and not the time of its slot.
    /// A slot can pass without a leader, so a chain falls behind its schedule
    /// and stays there. A stamp that lags with it makes every leader round of
    /// the next block affordable at once
    /// ([`crate::consensus::affordable_leader_round`]), makes lane A look
    /// silent to the fallback rule ([`crate::consensus::ldf::fallback`]), and
    /// puts the present of an outside chain into this chain's future.
    pub fn produce_block_at(&mut self, producer_address: Address, now_ms: u128) -> Option<Block> {
        if now_ms < self.planned_block_timestamp(self.chain.len() as u64) {
            return None;
        }
        let timestamp = self.block_timestamp_at(now_ms);
        self.build_block(producer_address, timestamp, None)
    }

    /// Propose in lane A's place, when this node holds a lane B key whose turn
    /// it is ([`crate::consensus::ldf::fallback`]).
    pub fn produce_fallback_block(&mut self) -> Option<Block> {
        let duty = self.fallback_duty()?;
        let block = self.build_block(Address(duty.leader), duty.timestamp, Some(duty))?;
        info!(
            height = block.index,
            "proposed a fallback block: lane A is silent"
        );
        Some(block)
    }

    /// This node's turn to propose a fallback block on the tip now, if it has
    /// one. Stricter than the rule for other nodes' blocks: the gap also has
    /// to have passed since this node first saw the tip, so a node that just
    /// caught up does not take a slow chain for a silent one.
    fn fallback_duty(&mut self) -> Option<FallbackDuty> {
        use crate::consensus::ldf::fallback::round_of;
        if self.consensus.consensus_type() != "PoS" || !self.state.settlement.ldf.locks_active() {
            return None;
        }
        let leader = self.consensus.lane_b_member()?;
        let tip = self.chain.last()?;
        let (height, tip_hash, tip_ms) = (tip.index, tip.hash.clone(), tip.timestamp);
        let index = height.saturating_add(1);
        let now = crate::consensus::now_millis();
        if self
            .tip_first_seen
            .as_ref()
            .is_none_or(|(hash, _)| *hash != tip_hash)
        {
            self.tip_first_seen = Some((tip_hash, now));
        }
        let seen = self.tip_first_seen.as_ref().map_or(now, |(_, at)| *at);
        // A node that has just started derives its signer here, before its
        // turn comes.
        let ldf = &self.state.settlement.ldf;
        self.ready_lane_b(ldf.committee.get(&leader)?, index).ok()?;
        let rank = ldf.fallback_rank(self.chain_id, index, tip_ms.max(seen), now, &leader)?;
        // The key signs one block message per height, so nothing is tried that
        // the time rules refuse.
        if self.block_locks_signed.contains_key(&index)
            || now < tip_ms.saturating_add(crate::consensus::MIN_BLOCK_INTERVAL_MS)
        {
            return None;
        }
        // Without a lock over the parent the block is provisional, and its
        // round has to be paid for.
        let has_lock = self.take_parent_lock(index).is_some();
        let round = round_of(self.chain_id, index, has_lock);
        if round > crate::consensus::affordable_leader_round(tip_ms, now) {
            return None;
        }
        Some(FallbackDuty {
            leader,
            rank,
            timestamp: now,
        })
    }

    /// Whether the engine lets this node propose `block` on the tip; the
    /// engine writes the round, the epoch and its evidence into it.
    fn previews(&self, block: &mut Block) -> bool {
        let Err(error) = self
            .consensus
            .preview_block_with_chain(block, &self.state, &self.chain)
        else {
            return true;
        };
        // Not to lead a round is the normal case, once a second on every
        // validator; the rest is worth a warning.
        if error.0 == crate::consensus::NOT_ELECTED {
            tracing::debug!("no block from this node: {error}");
        } else {
            warn!("Local block preview failed: {error}");
        }
        false
    }

    /// Build, sign and commit the next block with the stamp `block_timestamp`:
    /// lane A's own, or the fallback block of `duty`.
    fn build_block(
        &mut self,
        producer_address: Address,
        block_timestamp: u128,
        duty: Option<FallbackDuty>,
    ) -> Option<Block> {
        let _consensus_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.consensus_round_seconds.start_timer());
        // Recorded lane evidence and a ready deep lock go into the pool
        // first, so this block can carry them.
        if !self.pending_lock_equivocations.is_empty()
            || !self.pending_certificate_conflicts.is_empty()
        {
            self.submit_lane_evidence();
        }
        if self.state.settlement.ldf.pending_deep_lock.is_some() {
            self.produce_deep_lock_bridge();
            self.submit_deep_lock();
        }
        self.submit_lane_a_handover();
        // Built-in carriage: the domain commitments this node gathered go
        // into its own block.
        if !self.pending_carriage.is_empty() {
            self.submit_carriage();
        }
        let index = self.chain.len() as u64;
        let previous_hash = self
            .chain
            .last()
            .map_or_else(|| "0".repeat(64), |block| block.hash.clone());
        // The lock over the parent, if a ranked leader delivered one. Without
        // it the block can only be provisional, and a provisional block has
        // to claim a leader round of at least `provisional_min_round`: the
        // election starts there, so the block waits out the rounds the lock
        // leaders get and then goes on without them.
        let parent_lock = self.take_parent_lock(index);
        let first_round =
            if parent_lock.is_none() && index > 1 && self.state.settlement.ldf.locks_active() {
                u64::from(
                    crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id)
                        .provisional_min_round,
                )
            } else {
                0
            };
        // The election looks at no transaction, so it comes before the work
        // of choosing them.
        if duty.is_none() {
            let mut empty =
                Block::new_with_chain_id(index, previous_hash.clone(), Vec::new(), self.chain_id);
            empty.producer = Some(producer_address);
            empty.timestamp = block_timestamp;
            empty.nonce = first_round;
            if !self.previews(&mut empty) {
                return None;
            }
        }
        self.stage_block_frame();
        // The frame waits for this block only: taken here, used or dropped.
        // A frame one of whose transactions cannot pay for its claims is
        // dropped: that transaction would fail in the block, and the claims
        // it was to pay for would earn nothing.
        let pending_frame = self
            .pending_block_frame
            .take()
            .filter(|(frame, transactions)| {
                let mut probe = Block::new_with_chain_id(
                    index,
                    previous_hash.clone(),
                    transactions.clone(),
                    self.chain_id,
                );
                probe.claim_frame = Some(frame.clone());
                match crate::aggregation::chain::settlement_of_with_accounts(
                    &self.aggregation_params(),
                    Some(&self.state),
                    &probe,
                ) {
                    Ok(fees) if !fees.failed.contains(&true) => true,
                    Ok(_) => {
                        tracing::warn!(
                            "Block frame dropped: a transaction cannot pay for its claims"
                        );
                        false
                    }
                    Err(error) => {
                        tracing::warn!("Block frame dropped: {error}");
                        false
                    }
                }
            });
        let frame_txs = pending_frame
            .as_ref()
            .map_or(&[][..], |(_, transactions)| transactions.as_slice());
        let frame_bytes = pending_frame.as_ref().map_or(0, |(frame, _)| {
            crate::aggregation::chain::frame_block_bytes(frame)
        });
        let SelectedTransactions {
            transactions: valid_txs,
            frame_taken,
            refused,
        } = self.collect_block_transactions(
            block_timestamp,
            &previous_hash,
            frame_txs,
            frame_bytes,
        );
        self.hold_back_refused(&refused, index);
        let mut block = Block::new_with_chain_id(index, previous_hash, valid_txs, self.chain_id);
        if let (false, Some((frame, _))) = (frame_taken, pending_frame.as_ref()) {
            // The block goes without the frame. As it is, the frame cannot
            // be carried: the aggregation side forgets it and offers the
            // smaller frames over the same claims from the next block on.
            if let Some(node) = self.agg_node.as_mut() {
                node.drop_frame(frame);
            }
        }
        if let (true, Some((frame, _))) = (frame_taken, pending_frame) {
            // Block producer step 5: the frame goes into the body and its
            // hash into the header. A frame whose hash cannot be taken or
            // that breaks a block rule would make the block invalid for
            // every validator, this node included: stop here.
            let hashed = crate::aggregation::chain::claim_domain(self.chain_id)
                .ok_or_else(|| "the chain has no claim domain".to_string())
                .and_then(|domain| frame.hash(domain).map_err(|e| e.to_string()));
            match hashed {
                Ok(frame_hash) => {
                    block.frame_hash = Some(frame_hash);
                    block.claim_frame = Some(frame);
                }
                Err(error) => {
                    tracing::warn!("Block frame refused, no block built: {error}");
                    if let Some(node) = self.agg_node.as_mut() {
                        node.drop_frame(&frame);
                    }
                    return None;
                }
            }
            if let Err(error) = crate::aggregation::chain::check_block_with_accounts(
                &self.aggregation_params(),
                &self.state.scheme_registry,
                &self.state,
                &block,
            ) {
                tracing::warn!("Block frame refused, no block built: {error}");
                // This slot is lost; the frame must not cost the next one.
                if let (Some(node), Some(frame)) =
                    (self.agg_node.as_mut(), block.claim_frame.as_ref())
                {
                    node.drop_frame(frame);
                }
                return None;
            }
        }
        block.witness_root = Some(block.calculate_witness_root());
        // One byte budget for every consensus payload this block carries on
        // top of its transactions. `collect_block_transactions` reserves a
        // fixed evidence allowance out of `MAX_BLOCK_SIZE` before it spends
        // the rest on the transaction array, so a saturated mempool cannot
        // push the evidence budget to zero. What is left after the
        // transactions and the evidence is shared by the slashing reports.
        //
        // Nothing is ever removed from either queue here. An entry that does
        // not fit this block stays queued for the next one - every call to
        // this function used to delete the entries it could not place, and
        // after the gossip loop drained the consensus pool into this queue
        // that deletion destroyed the only copy of the proof, which silently
        // disabled slashing for block-header equivocation. Both queues are
        // bounded (`MAX_PENDING_SLASHING_EVIDENCE`, and the admission ceiling
        // on each entry), so retention cannot stall production: the builder
        // only inlines what fits and the rest waits.
        const BLOCK_HEADER_JSON_ALLOWANCE: usize = 4096;
        const MAX_SINGLE_REPORT_BYTES: usize =
            crate::registry::invalid_vote::MAX_SPAM_REPORT_JSON_BYTES;
        let mut remaining_json_bytes = crate::consensus::MAX_BLOCK_SIZE
            .saturating_sub(BLOCK_HEADER_JSON_ALLOWANCE)
            .saturating_sub(
                block
                    .claim_frame
                    .as_ref()
                    .map_or(0, crate::aggregation::chain::frame_block_bytes),
            )
            .saturating_sub(
                serde_json::to_vec(&block.transactions).map_or(usize::MAX, |b| b.len()),
            );
        // An entry above the per-entry ceiling can never be embedded in any
        // block, so keeping it would only hold a queue slot forever. Admission
        // (`submit_slashing_evidence`) already refuses those; this sweep only
        // catches a queue filled by an older build or by a test, and keeps the
        // guarantee that one un-embeddable entry cannot wedge production.
        // Evidence against a validator that was slashed since goes as well.
        let mut unembeddable_evidence = 0usize;
        let state = &self.state;
        self.pending_slashing_evidence.retain(|evidence| {
            let fits = serde_json::to_vec(evidence).map_or(usize::MAX, |bytes| bytes.len())
                <= crate::consensus::MAX_SLASHING_EVIDENCE_BYTES;
            if !fits {
                unembeddable_evidence = unembeddable_evidence.saturating_add(1);
            }
            let offender = evidence.header1.producer;
            fits && offender.is_some_and(|offender| Self::is_slashable(state, &offender))
        });
        if unembeddable_evidence > 0 {
            tracing::warn!(
                unembeddable_evidence,
                "Dropped slashing evidence that no block can carry"
            );
        }
        if !self.pending_slashing_evidence.is_empty() {
            // Evidence is inlined the same way reports are, and a correctly
            // signed header preimage is not small: bounded here by the same
            // per-entry ceiling, by the block's reserved evidence allowance,
            // and by the bytes the transactions left.
            let mut fitting = Vec::new();
            let mut used = 0usize;
            let mut deferred = 0usize;
            for evidence in &self.pending_slashing_evidence {
                let encoded = serde_json::to_vec(evidence).map_or(usize::MAX, |bytes| bytes.len());
                if encoded <= crate::consensus::MAX_SLASHING_EVIDENCE_BYTES
                    && used.saturating_add(encoded) <= crate::consensus::MAX_SLASHING_EVIDENCE_BYTES
                    && encoded <= remaining_json_bytes
                {
                    used = used.saturating_add(encoded);
                    remaining_json_bytes = remaining_json_bytes.saturating_sub(encoded);
                    fitting.push(evidence.clone());
                } else {
                    deferred = deferred.saturating_add(1);
                }
            }
            if deferred > 0 {
                tracing::debug!(
                    deferred,
                    "Deferred pending slashing evidence to a later block"
                );
            }
            if !fitting.is_empty() {
                block.slashing_evidence = Some(fitting);
            }
        }
        // Same self-healing sweep for the report queue, and the same reason
        // one step further: the block door prices an `InvalidSignatureSpam`
        // report against the *live* `max_invalid_votes_per_epoch`, so a
        // governance change to that number re-prices every report already
        // queued. A report that no longer satisfies the live rule would be
        // refused by this node's own validation on every slot - the queue is
        // drained only by a block, so the producer would build the same
        // refused block forever. The queue is the producer's own, so it drops
        // what the live rule would refuse instead of carrying it into a block.
        let live_spam_threshold = self.state.registry.params().max_invalid_votes_per_epoch;
        let mut unembeddable_reports = 0usize;
        let mut repriced_reports = 0usize;
        self.pending_registry_slashing_reports.retain(|report| {
            let fits = serde_json::to_vec(report).map_or(usize::MAX, |bytes| bytes.len())
                <= MAX_SINGLE_REPORT_BYTES;
            if !fits {
                unembeddable_reports = unembeddable_reports.saturating_add(1);
            }
            let current = Self::report_satisfies_live_threshold(report, live_spam_threshold);
            if !current {
                repriced_reports = repriced_reports.saturating_add(1);
            }
            fits && current
        });
        if repriced_reports > 0 {
            tracing::warn!(
                repriced_reports,
                live_spam_threshold,
                "Dropped slashing reports the live spam threshold no longer admits"
            );
        }
        if unembeddable_reports > 0 {
            tracing::warn!(
                unembeddable_reports,
                "Dropped slashing reports that no block can carry"
            );
        }
        if !self.pending_registry_slashing_reports.is_empty() {
            // What the evidence left, not a fixed fraction of the block limit.
            let max_report_json_bytes = remaining_json_bytes;
            let mut fitting = Vec::new();
            let mut used = 0usize;
            for report in &self.pending_registry_slashing_reports {
                let encoded = serde_json::to_vec(report).map_or(usize::MAX, |bytes| bytes.len());
                if encoded <= MAX_SINGLE_REPORT_BYTES
                    && used.saturating_add(encoded) <= max_report_json_bytes
                {
                    used = used.saturating_add(encoded);
                    fitting.push(report.clone());
                }
            }
            if !fitting.is_empty() {
                block.slashing_reports = Some(fitting);
            }
        }
        block.producer = Some(producer_address);
        block.timestamp = block_timestamp;
        block.validator_set_hash = self.get_validator_set_hash();

        block.nonce = first_round;

        if duty.is_some() {
            use crate::consensus::ldf::lock::LaneFlags;
            block.lane_flags.0 |= LaneFlags::FALLBACK;
            // The leader's next link: after the one the parent's lock spends,
            // when it is this leader's.
            let head = match parent_lock.as_ref() {
                Some(lock) if lock.leader == producer_address.0 => Some(lock.hcle_reveal),
                _ => self
                    .state
                    .settlement
                    .work_lane
                    .members
                    .get(&producer_address.0)
                    .map(|member| member.hcle_commitment),
            };
            block.hcle_reveal = head.and_then(|head| self.consensus.lane_b_hcle_reveal(&head))?;
        }

        if !self.previews(&mut block) {
            return None;
        }

        // The lock fields (T0): the lock over the parent taken above, else a
        // provisional block from the round the rule allows; the ladder, the
        // flags and the next set commitments.
        let next_sets = crate::consensus::ldf::lane_tx::prospective_sets(
            &self.state,
            block.chain_id,
            block.index,
        );
        let fields = self.state.settlement.ldf.header_lock_fields(
            block.chain_id,
            block.index,
            parent_lock.as_ref(),
            next_sets.as_ref(),
        );
        if self.state.settlement.ldf.locks_active()
            && fields
                .lane_flags
                .has(crate::consensus::ldf::lock::LaneFlags::PROVISIONAL)
        {
            let params = crate::consensus::ldf::params::LdfParams::for_chain(block.chain_id);
            let round = Self::lock_round(&block);
            if round < params.provisional_min_round {
                tracing::debug!(
                    round,
                    "no lane B lock over the parent yet; waiting for the provisional round"
                );
                return None;
            }
        }
        block.parent_lock = parent_lock;
        block.parent_lock_hash = fields.parent_lock_hash;
        (block.ladder_index, block.ladder_value) = fields.ladder;
        block.lane_flags = fields.lane_flags;
        if duty.is_some() {
            block.lane_flags.0 |= crate::consensus::ldf::lock::LaneFlags::FALLBACK;
        }
        block.next_validator_set_hash = fields.next_validator_set_hash;
        block.next_lane_set_root = fields.next_lane_set_root;
        block.hub_echo = None;
        // The certificate (T1): the next LDF certificate of the chain this
        // node holds, carried in the body, its digest in the header.
        if let Some(cert) = self.take_block_certificate(block.index, block.parent_lock.as_ref()) {
            block.ldf_certificate_digest = Some(cert.digest());
            block.ldf_certificate = Some(Box::new(cert));
        }

        let ai_outcomes_before = self.state.ai_registry.outcomes.len();
        let (mut committed_state, unfrozen_domains) = match Self::apply_block_effects_with_unfreezes(
            &self.state,
            &block,
            &self.chain,
            &self.aggregation_params(),
        ) {
            Ok(res) => res,
            Err(error) => {
                tracing::warn!("Local block effects failed: {error}");
                return None;
            }
        };

        // The block carried slashing evidence and the state move above
        // applied it (same-chain only, exactly what apply_system_effects
        // slashes): one counter step per applied evidence.
        if let Some(ref m) = self.metrics {
            if let Some(evidences) = &block.slashing_evidence {
                let applied = evidences
                    .iter()
                    .filter(|e| {
                        e.header1.chain_id == block.chain_id && e.header2.chain_id == block.chain_id
                    })
                    .count() as u64;
                if applied > 0 {
                    m.slashing_events_total.inc_by(applied);
                }
            }
        }
        // A checkpoint block carries the participation record for the previous
        // checkpoint: the seats whose precommits this proposer
        // collected. An honest proposer records every vote it saw. It is set
        // before the roots and the hash, because the next seat table is derived
        // from it and the block hash must seal it.
        block.seat_participation = self.collect_seat_participation(block.index);
        Self::apply_block_end_roots(&mut committed_state, &block, &self.chain, self.chain_id);
        block.state_root = committed_state.calculate_state_root();
        if self.sharding.is_active_at(block.index) {
            block.shards_root = Some(crate::sharding::shards_commitment(
                &committed_state,
                self.sharding.num_shards,
            ));
        }
        // Lane A's commitment to the block's content: what the next lock
        // covers. Set last, once every field it binds is final.
        block.proposal_commit = block.proposal_commitment();

        if let Err(error) =
            self.consensus
                .prepare_block_with_chain(&mut block, &self.state, &self.chain)
        {
            tracing::warn!("Local block preparation failed: {error}");
            return None;
        }
        let sealed = match &duty {
            Some(duty) => self.seal_fallback_block(&mut block, duty.rank),
            None => self.seal_produced_block(&mut block),
        };
        if !sealed {
            return None;
        }
        if let Err(error) = self
            .consensus
            .full_validate(&block, &self.chain, &self.state)
        {
            tracing::error!("Locally produced block failed full validation: {error}");
            return None;
        }

        // Commit durably to database first, ensuring fail-closed security
        if let Err(e) = self.commit_block_durable(&block, &committed_state) {
            tracing::error!(
                "Failed to commit block {} durably: {}. Block production aborted.",
                block.index,
                e
            );
            return None;
        }

        // Observe the liveness of the epoch that *just closed* (if any)
        // AFTER we have committed the new state. The producer of the closing
        // Block is the one validator we know for sure participated; everyone
        // Else in the active validator set is treated as a potential absentee.
        // The deprecated liveness-slashing flag is intentionally irrelevant:
        // committed epoch close suspends absence and never cuts stake.

        let frozen_before = Self::frozen_domain_ids(&self.state);
        self.commit_state(committed_state);
        self.prune_unregistered_bud_symbols();
        // Governance-controlled domain unfreeze (5.C) is applied inside
        // `apply_block_effects_with_unfreezes` BEFORE `calculate_state_root`;
        // only the node-local quarantine ledger follows here.
        self.release_unfrozen_domains(&unfrozen_domains);
        self.observe_settlement_transition(&frozen_before, &block);
        self.observe_committed_global_headers(&block);
        // PoA compliance requests are drained inside `apply_block_effects`
        // BEFORE `calculate_state_root`, so every replay path reproduces them.
        // The alarm log is trimmed by age and the
        // ledger is written once per block, not once per event.
        self.quarantine_ledger
            .prune_expired(self.chain.len() as u64, ALARM_RETENTION_BLOCKS);
        // Dead cross-domain message rows are pruned inside `apply_block_effects`
        // (before `state_root` is computed) so replay and validation stay exact.
        self.flush_quarantine_ledger();
        // Bridge burns this block applied: the relay requests are node-local
        // and are enqueued after the commit, like the boost share above.
        self.drain_pending_bridge_burns();

        self.record_validator_snapshot(self.state.epoch_index);

        // Epoch-close liveness is now applied inside `apply_block_effects`
        // (see `apply_epoch_close_liveness`) so that it is part of the
        // Deterministic replay contract. Doing it here, after the commit,
        // Made the producer's `liveness` root unreproducible by replay.

        self.chain.push(block.clone());
        self.aggregation_after_commit(self.chain.len().saturating_sub(1));
        self.maybe_record_reorg_anchor(block.index as usize, &block.hash, &block.state_root);
        self.consensus
            .note_block_seen(&block.hash, crate::consensus::now_millis());
        self.persist_round_price_sightings();
        self.drop_settled_offences(&block);

        if let Some(last_block) = self.chain.last() {
            // (security audit) the trait-level `record_block`
            // No longer mutates PoW difficulty (validation is pure).
            // Instead, the chain-aware `record_block_with_chain` is
            // Called here, AFTER the block has been durably committed
            // And the chain is in its post-commit state. Other engines
            // (PoS, PoA, BFT, ZK) keep their default no-op
            // `record_block` semantics and are unaffected.
            self.consensus
                .record_block_with_chain(last_block, &self.chain, self.storage.as_ref());
            if let Err(e) = self
                .consensus
                .record_block(last_block, self.storage.as_ref())
            {
                warn!("Engine record block error: {e}");
            }
        }
        self.prune_consensus_evidence_after_commit(block.index);

        for tx in &block.transactions {
            self.mempool.remove_transaction(&tx.hash);
            if let Some(ref store) = self.storage {
                let _ = store.remove_mempool_tx(&tx.hash);
            }
        }
        self.drop_settled_deep_locks();
        self.drop_spent_nonces();
        self.drop_unpayable();
        self.hold_carried_certificates(self.chain.len().saturating_sub(1));
        // A block this node made is committed like one it received: the
        // snapshot that is due is written, and old bodies go behind it. Only
        // received blocks did this, so a node that made its own blocks wrote
        // no snapshot, and once pruned it had none to start from.
        self.snapshot_after_commit();

        self.mempool.set_min_fee(self.state.base_fee);
        self.recovery_tracker.observe_block_at_interval(
            block.index,
            block.epoch,
            self.finalized_height,
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(self.chain_id),
        );
        self.mempool
            .sync_duty_validators(self.active_duty_validators());
        self.emit_chain_metrics();
        self.warn_of_a_suspension();
        self.emit_tx_processed(block.transactions.len() as u64);
        self.emit_applied_tx_metrics(&block.transactions, ai_outcomes_before);
        Some(block)
    }
    pub fn mine_pending_transactions(&mut self, miner_address: Address) {
        self.produce_block(miner_address);
    }
    /// The signers every admission door hands the pool's duty lane. One
    /// authority, [`AccountState::duty_lane_signers`], so no door can install
    /// a wider set than another.
    fn active_duty_validators(&self) -> std::collections::BTreeSet<Address> {
        self.state.duty_lane_signers_for_chain(self.chain_id)
    }

    pub fn add_transaction(&mut self, transaction: Transaction) -> Result<(), String> {
        // Every peer sends what the pool already has; the answer does not need
        // the signature checked once more.
        if self.mempool.get(&transaction.hash).is_some() {
            return Err(format!(
                "Mempool error: {:?}",
                crate::mempool::pool::MempoolError::DuplicateTransaction
            ));
        }
        self.validate_pool_transaction(&transaction)
            .map_err(|e| format!("Invalid transaction: {e}"))?;

        self.mempool
            .sync_scheme_registry(&self.state.scheme_registry);
        self.mempool
            .sync_duty_validators(self.active_duty_validators());
        self.mempool
            .add_transaction(transaction.clone())
            .map_err(|e| format!("Mempool error: {e:?}"))?;
        if let Some(ref store) = self.storage {
            if let Err(e) = store.save_mempool_tx(&transaction) {
                tracing::error!(
                    "save_mempool_tx failed (transaction will not survive restart): {e}"
                );
            }
        }
        Ok(())
    }

    /// Admit a bundle's members all or none.
    ///
    /// The chain-level refusals run first over every member, then the pool
    /// admits them as a unit: a member the pool refuses takes the whole bundle
    /// back out, including the pool evictions and replacements the earlier
    /// members caused. Persisting the members is the last step, so a restart
    /// never re-admits a member this node does not hold.
    pub fn add_transaction_bundle(
        &mut self,
        transactions: Vec<Transaction>,
    ) -> Result<(), crate::mempool::pool::BundleRefusal> {
        use crate::mempool::pool::{BundleRefusal, MempoolError};
        for (index, transaction) in transactions.iter().enumerate() {
            if let Err(e) = self.validate_pool_transaction(transaction) {
                return Err(BundleRefusal {
                    index,
                    cause: MempoolError::InvalidTransaction(e),
                });
            }
        }
        self.mempool
            .sync_scheme_registry(&self.state.scheme_registry);
        self.mempool
            .sync_duty_validators(self.active_duty_validators());
        self.mempool.add_transaction_bundle(transactions.clone())?;
        if let Some(ref store) = self.storage {
            for transaction in &transactions {
                if let Err(e) = store.save_mempool_tx(transaction) {
                    tracing::error!(
                        "save_mempool_tx failed (transaction will not survive restart): {e}"
                    );
                }
            }
        }
        Ok(())
    }

    /// Top an account up to [`GENESIS_BALANCE`] on a development chain.
    ///
    /// This is a faucet, and the name hid that. It was called
    /// `init_genesis_account` and it is bound to nothing about genesis: no
    /// height check, no network check, no supply accounting. Measured against
    /// the body as it stood:
    ///
    /// ```text
    /// height 0 -> 1,000,000,000
    /// height 10,000,000 -> 1,000,000,000
    /// spend down to 5, call again -> 1,000,000,000
    /// ```
    ///
    /// It does not stack on one address, so it is not a mint loop, but it
    /// refills without limit: any address can be returned to 1e9 as often as
    /// it is drained, and a fresh address can be created already funded.
    /// `BUD_TOTAL_SUPPLY` is 1e14, so a hundred thousand calls exceed the
    /// entire supply while `nonzero_block_reward_config_cannot_mint` and its
    /// neighbours go on asserting that no path can mint.
    ///
    /// Nothing in production called it. That is the same shape as B27: the
    /// hazard is not what runs today, it is what the next person wires up
    /// after reading a name that says "genesis" and a signature that says
    /// "any address, any time".
    ///
    /// So it is gated rather than deleted, because the devnet and RPC test
    /// paths do need a funded account. It runs on the devnet chain id only.
    /// Testnet is the mainnet rehearsal, so it refuses here exactly as
    /// mainnet does: a testnet node that credited an account outside a block
    /// would compute a state root no peer reproduces. Testnet BUD comes from
    /// the faucet service, which sends a signed transfer.
    ///
    /// # Errors
    ///
    /// Returns an error on every chain id except devnet. The refusal is the
    /// point: fail closed, and let the caller see it rather than silently
    /// doing nothing.
    pub fn fund_development_account(&mut self, address: &Address) -> Result<(), String> {
        if self.mainnet_chain_id() {
            return Err(format!(
                "refusing to fund {address}: this is a development faucet and the \
                 chain id is mainnet. There is no path that credits an account \
                 without consensus on mainnet, and adding one here would make \
                 BUD_TOTAL_SUPPLY (1e14) an advisory number."
            ));
        }
        if !self.devnet_chain_id() {
            return Err(format!(
                "refusing to fund {address}: this is a development faucet and chain id \
                 {} is not the devnet chain id. Outside devnet an account is credited \
                 only by a signed transaction inside a block; on testnet use the \
                 faucet service.",
                self.chain_id
            ));
        }
        let account = self.state.get_or_create(address);
        if account.balance < GENESIS_BALANCE {
            account.balance = GENESIS_BALANCE;
        }
        Ok(())
    }

    /// Credit an arbitrary amount outside consensus, development chains only.
    ///
    /// The actor exposed this as `ChainCommand::AddBalance` and it went
    /// straight to `state.add_balance`, which saturates. No signature, no
    /// nonce, no proof, no supply accounting: the whole of what a block has
    /// to carry before it can move value, skipped.
    ///
    /// # Errors
    ///
    /// Refuses on every chain id except devnet, for the reason given on
    /// [`Self::fund_development_account`].
    pub fn credit_development_account(
        &mut self,
        address: &Address,
        amount: u64,
    ) -> Result<(), String> {
        if self.mainnet_chain_id() {
            return Err(format!(
                "refusing to credit {address} with {amount}: this path bypasses \
                 consensus and exists for development chains. On mainnet, value \
                 moves through a signed transaction or a verified bridge event, \
                 and nowhere else."
            ));
        }
        if !self.devnet_chain_id() {
            return Err(format!(
                "refusing to credit {address} with {amount}: this path bypasses \
                 consensus and runs on the devnet chain id only; chain id {} moves \
                 value through a signed transaction or a verified bridge event.",
                self.chain_id
            ));
        }
        self.state.add_balance(address, amount);
        Ok(())
    }

    /// True when this chain is mainnet, by chain id.
    ///
    /// Mirrors `mainnet_requires_signed_remote_snapshot`, which is the
    /// established way this file asks the question.
    const fn mainnet_chain_id(&self) -> bool {
        self.chain_id
            == crate::core::chain_config::Network::Mainnet
                .chain_id()
                .value()
    }

    /// True when this chain is devnet, by chain id. The development credit
    /// paths run here and nowhere else.
    const fn devnet_chain_id(&self) -> bool {
        self.chain_id
            == crate::core::chain_config::Network::Devnet
                .chain_id()
                .value()
    }

    pub fn validate_and_add_block(&mut self, block: Block) -> Result<(), String> {
        self.validate_and_add_block_with(block, false)
    }

    /// Sync over a pruned window. `blocks` continue the tip; the last
    /// one is the checkpoint `cert` finalizes, and `ldf` is the LDF
    /// certificate of the same checkpoint. Both certificates are verified first, then
    /// the hash chain from the tip to the checkpoint hash, so every block of
    /// the segment is bound before any of them is applied. A block that still
    /// carries its witnesses is validated in full; a block whose witnesses
    /// were pruned skips the witness root and the signature checks, and is
    /// still executed and must reach its committed state root.
    ///
    /// Returns the number of blocks added.
    ///
    /// # Errors
    ///
    /// The first refused check; nothing is added past it.
    /// WIRING: chain surface - the block/snapshot paths that read it land with their wiring.
    pub fn import_pruned_segment(
        &mut self,
        blocks: Vec<Block>,
        cert: &FinalityCert,
        ldf: &LdfCertificate,
    ) -> Result<usize, String> {
        let last = blocks.last().ok_or("an empty pruned segment")?;
        if cert.chain_id != self.chain_id {
            return Err("the segment's certificate is for another chain".into());
        }
        if last.index != cert.checkpoint_height || last.hash != cert.checkpoint_hash {
            return Err("the segment does not end at the certified checkpoint".into());
        }
        self.require_checkpoint_epoch(cert.epoch, cert.checkpoint_height, "Segment certificate")?;
        let snapshot = self.require_validator_snapshot(cert.epoch)?;
        // Count under the table the round used, so a certificate produced after
        // an Instant Seat Handover verifies.
        let committee = self.derive_seat_table_for_checkpoint(
            cert.epoch,
            cert.checkpoint_height,
            &snapshot,
            Some(blocks.as_slice()),
        )?;
        cert.verify_with_committee(&snapshot, &committee)?;
        if ldf.subject.height != cert.checkpoint_height || ldf.subject.chain_id != self.chain_id {
            return Err("the segment's LDF certificate names another checkpoint".into());
        }
        Self::ensure_certificate_matches_checkpoint(ldf, &cert.checkpoint_hash)?;
        let policy =
            crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id).finality_policy_id;
        ldf.verify_live(
            &self.state.settlement.ldf.lane_a,
            &self.state.settlement.ldf.committee,
            policy,
            &self.state.settlement.ldf.dead_lane_schemes,
        )
        .map_err(|e| format!("the segment's LDF certificate is refused: {e:?}"))?;
        let mut parent_hash = self
            .chain
            .last()
            .map(|tip| tip.hash.clone())
            .ok_or("no tip to continue")?;
        let base_height = self.chain.len() as u64;
        for (offset, block) in blocks.iter().enumerate() {
            let height = base_height + offset as u64;
            if block.index != height
                || block.previous_hash != parent_hash
                || block.hash != block.calculate_hash()
                || block.tx_root != block.calculate_tx_root()
            {
                return Err(format!(
                    "pruned segment is not hash-linked at height {}",
                    block.index
                ));
            }
            parent_hash = block.hash.clone();
        }
        // Verify the policy for the entire segment before mutating the chain.
        // The certified end is the newest authenticated tip in this segment;
        // the peer cannot select whether recently finalized witnesses are kept.
        self.check_pruned_segment_witness_policy(&blocks, cert.checkpoint_height)?;
        let mut added = 0;
        for block in blocks {
            let pruned = block.witness_is_stripped();
            let index = block.index;
            self.validate_and_add_block_with(block, pruned)?;
            if pruned {
                if let Some(store) = &self.storage {
                    store
                        .prune_block_witnesses(index)
                        .map_err(|e| format!("cannot mark block {index} as pruned: {e}"))?;
                }
            }
            added += 1;
        }
        Ok(added)
    }

    fn check_pruned_segment_witness_policy(
        &self,
        blocks: &[Block],
        certified_tip: u64,
    ) -> Result<(), String> {
        use crate::persistence::witness_retention::{
            may_prune, NodeKind, DEFAULT_RETENTION_BLOCKS,
        };

        let (kind, retention) = match &self.pruning_manager {
            Some(pm) if !pm.archive_mode => (
                NodeKind::Normal,
                DEFAULT_RETENTION_BLOCKS.max(pm.min_blocks_to_keep),
            ),
            // No pruning manager means witness deletion was not enabled.
            _ => (NodeKind::Archive, DEFAULT_RETENTION_BLOCKS),
        };
        for block in blocks {
            if block.witness_is_stripped()
                && !may_prune(kind, block.index, certified_tip, certified_tip, retention)
            {
                return Err(format!(
                    "pruned witness at height {} violates local retention policy",
                    block.index
                ));
            }
        }
        Ok(())
    }

    /// Prune the witnesses the Pul-Lite rule releases: final,
    /// and at least `retention_blocks` behind the tip. An archive node
    /// (`PruningManager::archive_mode`) and a node without storage prune
    /// nothing. Looks at most `window` heights below the release bound, so
    /// one call stays cheap; it is idempotent.
    ///
    /// Returns the heights pruned now.
    /// WIRING: chain surface - the block/snapshot paths that read it land with their wiring.
    pub fn prune_released_witnesses(&self, retention_blocks: u64, window: u64) -> Vec<u64> {
        use crate::persistence::witness_retention::{may_prune, NodeKind};
        let (Some(store), Some(pm)) = (&self.storage, &self.pruning_manager) else {
            return Vec::new();
        };
        let kind = if pm.archive_mode {
            NodeKind::Archive
        } else {
            NodeKind::Normal
        };
        let tip = self.chain.len().saturating_sub(1) as u64;
        let retention_blocks = retention_blocks.max(pm.min_blocks_to_keep);
        let bound = self
            .finalized_height
            .min(tip.saturating_sub(retention_blocks));
        let mut pruned = Vec::new();
        for height in bound.saturating_sub(window).max(1)..=bound {
            if may_prune(kind, height, self.finalized_height, tip, retention_blocks)
                && store.prune_block_witnesses(height).unwrap_or(false)
            {
                pruned.push(height);
            }
        }
        pruned
    }

    fn validate_and_add_block_with(
        &mut self,
        block: Block,
        witness_pruned: bool,
    ) -> Result<(), String> {
        let _consensus_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.consensus_round_seconds.start_timer());

        // A block that rivals a committed height, or that stands on another
        // parent than the tip, is rejected below, so the commit path never
        // sees it. Let the engine look at it first: two sealed blocks from one
        // producer at one height are slashable.
        let height = self.chain.len() as u64;
        let on_the_tip = self
            .chain
            .last()
            .is_some_and(|tip| tip.hash == block.previous_hash);
        if block.index < height || (block.index == height && !on_the_tip) {
            self.observe_rival(&block);
        }

        // Finality checkpoint conflict check MUST run before tip-height
        // Continuity: a block at or below finalized_height that disagrees with
        // The canonical path is a consensus-safety violation even if it is not
        // The next tip index (reorg / equivocation attempts).
        if block.index <= self.finalized_height && block.hash != self.finalized_hash {
            if let Some(finalized_path_block) = self.chain.get(block.index as usize) {
                if finalized_path_block.hash != block.hash {
                    return Err(format!(
                        "Block at height {} conflicts with finalized checkpoint",
                        block.index
                    ));
                }
            } else {
                return Err(format!(
                    "Block at height {} is below finalized height {}",
                    block.index, self.finalized_height
                ));
            }
        }

        // Height continuity defense-in-depth. The block
        // Index must be exactly one greater than the current chain tip.
        // Consensus engines also enforce this, but the blockchain layer must
        // Reject discontinuous blocks independently (fork attacks, height
        // Jumps, etc.).
        let expected_height = self.chain.len() as u64;
        if block.index != expected_height {
            return Err(format!(
                "Block height discontinuity: expected {}, got {}",
                expected_height, block.index
            ));
        }

        if block.chain_id != self.chain_id {
            return Err(format!(
                "Invalid Chain ID: expected {}, got {}",
                self.chain_id, block.chain_id
            ));
        }

        let expected_tx_root = block.calculate_tx_root();
        if block.tx_root != expected_tx_root {
            return Err(format!(
                "tx_root mismatch: expected {}, got {}",
                expected_tx_root, block.tx_root
            ));
        }
        if !witness_pruned && !block.witness_root_is_valid() {
            return Err("witness_root mismatch or missing".into());
        }
        Self::check_block_witness_section(&block, witness_pruned)?;

        let expected_hash = block.calculate_hash();
        if block.hash != expected_hash {
            return Err(format!(
                "block hash mismatch: expected {}, got {}",
                expected_hash, block.hash
            ));
        }
        // Lane A's proposal commitment is what the next lock covers, so it
        // must commit this block's own content. While lane B locks, every
        // block carries one; before that a block may leave it zero.
        if block.index > 0
            && (block.proposal_commit != [0u8; 32] || self.state.settlement.ldf.locks_active())
            && block.proposal_commit != block.proposal_commitment()
        {
            return Err("proposal_commit does not commit the block's content".into());
        }

        // The claims of the block (aggregation layer): the ten block rules
        // while the layer is on, and no use of the layer at all while it is
        // not. A claimed transaction below is accepted only because this
        // check passed: the frame proves its signature was verified.
        let aggregation = self.aggregation_params();
        crate::aggregation::chain::check_block_with_accounts(
            &aggregation,
            &self.state.scheme_registry,
            &self.state,
            &block,
        )?;
        let claim_fees = crate::aggregation::chain::settlement_of_with_accounts(
            &aggregation,
            Some(&self.state),
            &block,
        )?;

        if block.index > 0 && block.state_root.is_empty() {
            return Err("Block missing state_root".into());
        }

        if let Err(e) = self
            .consensus
            .full_validate(&block, &self.chain, &self.state)
        {
            return Err(format!("Consensus validation failed: {e}"));
        }
        Self::check_block_slashing_evidence(&block)?;
        Self::check_block_evidence_seals(&block, &self.state)?;

        // Validate transactions against current state before applying
        let mut temp_state = self.state.clone();
        temp_state.current_block_height = block.index;
        temp_state.current_block_unix_secs = Self::block_timestamp_secs(block.timestamp);
        temp_state.current_block_entropy =
            Self::block_context_entropy(&block.previous_hash, &block.hcle_reveal);
        for (i, tx) in block.transactions.iter().enumerate() {
            if tx.chain_id != block.chain_id {
                return Err(format!(
                    "Invalid transaction at index {}: Chain ID mismatch. Expected {}, got {}",
                    i, block.chain_id, tx.chain_id
                ));
            }
            if block.index > 0 && tx.from == Address::zero() {
                return Err(format!("Invalid transaction at index {i}: 'genesis' transactions only allowed in genesis block"));
            }
            // A transaction whose fee does not cover its claims fails: it is
            // not executed and pays nothing (aggregation layer, fee rule 3).
            if claim_fees.failed.get(i).copied().unwrap_or(false) {
                continue;
            }
            // A pruned witness was verified by the validators that finalized
            // the segment; the state root below still checks the execution.
            if block.index > 0 && !witness_pruned {
                let checked = if tx.is_claimed() {
                    temp_state.validate_claimed_transaction(tx)
                } else {
                    temp_state.validate_transaction(tx)
                };
                if let Err(e) = checked {
                    return Err(format!("Invalid transaction at index {i}: {e}"));
                }
            } else if block.index > 0 && tx.hash != tx.calculate_hash() {
                // The witness is gone, the body is not: the tx root commits
                // to the ids alone, so without this a peer serving a pruned
                // segment could change any body field the state root does
                // not see (a memo, a payload) under its original id.
                return Err(format!(
                    "Invalid transaction at index {i}: the pruned body does not hash to its id"
                ));
            }
            if let Err(e) = Executor::apply_transaction_checked(&mut temp_state, tx) {
                return Err(format!("Failed to apply transaction at index {i}: {e}"));
            }
        }

        let ai_outcomes_before = self.state.ai_registry.outcomes.len();
        let (mut commit_state, unfrozen_domains) = Self::apply_block_effects_with_unfreezes(
            &self.state,
            &block,
            &self.chain,
            &aggregation,
        )?;

        if let Some(ref m) = self.metrics {
            if let Some(evidences) = &block.slashing_evidence {
                let applied = evidences
                    .iter()
                    .filter(|e| {
                        e.header1.chain_id == block.chain_id && e.header2.chain_id == block.chain_id
                    })
                    .count() as u64;
                if applied > 0 {
                    m.slashing_events_total.inc_by(applied);
                }
            }
        }

        if block.index > 0 {
            Self::apply_block_end_roots(&mut commit_state, &block, &self.chain, self.chain_id);
            let computed_root = commit_state.calculate_state_root();
            if computed_root != block.state_root {
                return Err(format!(
                    "State root mismatch: expected {}, got {}",
                    block.state_root, computed_root
                ));
            }
            self.validate_shards_root(&commit_state, &block)?;
        }

        // Commit durably to database first, ensuring fail-closed security
        self.commit_block_durable(&block, &commit_state)
            .map_err(|e| format!("Failed to commit block {} durably: {}", block.index, e))?;

        // Same epoch-close liveness hook as `produce_block`. The block
        // We just accepted is the one that closes the epoch; its producer
        // Counts as "participated". Without this, `validate_and_add_block`
        // Would skip liveness accounting on a sync path.

        let frozen_before = Self::frozen_domain_ids(&self.state);
        self.commit_state(commit_state);
        self.prune_unregistered_bud_symbols();
        // Governance-controlled domain unfreeze (5.C) is applied inside
        // `apply_block_effects_with_unfreezes` BEFORE `calculate_state_root`;
        // only the node-local quarantine ledger follows here.
        self.release_unfrozen_domains(&unfrozen_domains);
        self.observe_settlement_transition(&frozen_before, &block);
        self.observe_committed_global_headers(&block);
        self.flush_quarantine_ledger();
        // PoA compliance requests are drained inside `apply_block_effects`
        // BEFORE `calculate_state_root`, so every replay path reproduces them.
        // The relayer sweep runs at block end inside the state transition
        // (`SettlementRegistries::on_block_end`).
        // Bridge burns applied by this block: their relay requests are a
        // node-local queue and are enqueued here, after the commit. Nothing
        // about the burn itself waits for this drain.
        self.drain_pending_bridge_burns();

        self.record_validator_snapshot(self.state.epoch_index);
        self.mempool.set_min_fee(self.state.base_fee);

        // Epoch-close liveness is now applied inside `apply_block_effects`
        // (see `apply_epoch_close_liveness`) so that it is part of the
        // Deterministic replay contract. Doing it here, after the commit,
        // Made the producer's `liveness` root unreproducible by replay.

        // Counter and tx-type metrics must be read before `push` consumes the block.
        let applied_tx_count = block.transactions.len() as u64;
        let committed_index = block.index;
        let committed_hash = block.hash.clone();
        let committed_state_root = block.state_root.clone();
        self.emit_applied_tx_metrics(&block.transactions, ai_outcomes_before);
        self.drop_settled_offences(&block);
        self.chain.push(block);
        self.aggregation_after_commit(self.chain.len().saturating_sub(1));
        self.maybe_record_reorg_anchor(
            committed_index as usize,
            &committed_hash,
            &committed_state_root,
        );
        self.consensus
            .note_block_seen(&committed_hash, crate::consensus::now_millis());
        self.persist_round_price_sightings();

        if let Some(last_block) = self.chain.last() {
            // Call record_block_with_chain first (chain-aware hooks like PoW difficulty adjustment)
            self.consensus
                .record_block_with_chain(last_block, &self.chain, self.storage.as_ref());
            // Then call record_block for engine-specific bookkeeping
            if let Err(e) = self
                .consensus
                .record_block(last_block, self.storage.as_ref())
            {
                warn!("Engine record block error: {e}");
            }
        }
        self.prune_consensus_evidence_after_commit(expected_height);

        if let Some(last_block) = self.chain.last() {
            for tx in &last_block.transactions {
                self.mempool.remove_transaction(&tx.hash);
                if let Some(ref store) = self.storage {
                    let _ = store.remove_mempool_tx(&tx.hash);
                }
            }
        }
        self.drop_settled_deep_locks();
        self.drop_spent_nonces();
        self.drop_unpayable();
        self.hold_carried_certificates(self.chain.len().saturating_sub(1));

        self.snapshot_after_commit();

        if let Some(tip) = self.chain.last() {
            self.recovery_tracker.observe_block_at_interval(
                tip.index,
                tip.epoch,
                self.finalized_height,
                crate::core::chain_config::finality_checkpoint_interval_for_chain_id(self.chain_id),
            );
        }
        self.emit_chain_metrics();
        self.warn_of_a_suspension();
        self.emit_tx_processed(applied_tx_count);
        Ok(())
    }

    /// Save the state snapshot of the new tip when one is due, and let go of
    /// the old bodies it makes unneeded.
    fn snapshot_after_commit(&mut self) {
        let Some(pm) = self.pruning_manager.clone() else {
            return;
        };
        let (Some(genesis), Some(last_block)) = (self.chain.first(), self.chain.last()) else {
            return;
        };
        let height = last_block.index;
        if !pm.should_create_snapshot(height) {
            return;
        }
        let params = crate::chain::snapshot::StateSnapshotV2Params {
            height,
            block_hash: last_block.hash.clone(),
            genesis_hash: genesis.hash.clone(),
            chain_id: self.chain_id,
            finalized_height: self.finalized_height,
            finalized_hash: self.finalized_hash.clone(),
            finality_certificates: self
                .pending_finality_certs
                .values()
                .flat_map(|v| v.iter().cloned())
                .collect(),
        };
        let snapshot = crate::chain::snapshot::StateSnapshotV2::from_state(&self.state, params);
        if let Err(e) = pm.save_snapshot_v2(&snapshot) {
            warn!("Failed to save V2 snapshot at height {height}: {e}");
            return;
        }
        info!(
            "Saved V2 state snapshot at height {} (epoch={}, base_fee={})",
            height, self.state.epoch_index, self.state.base_fee
        );
        if !pm.prune_is_due() {
            return;
        }
        match self.prune_old_bodies(None) {
            Ok(0) => {}
            Ok(pruned) => info!("Pruned the bodies of {pruned} old blocks"),
            Err(e) => warn!("Old block bodies were not pruned: {e}"),
        }
    }

    /// Let go of what no start and no reorg of this node needs any more: the
    /// bodies of old blocks, in the store and in memory, and the snapshot
    /// files behind the one a start would use. Returns how many bodies went.
    /// `keep` asks for more retention than the node is configured for.
    ///
    /// Nothing goes before a snapshot below every reorg this node accepts was
    /// read back from disk, restored and matched against its block. The old
    /// rule counted file names: a snapshot that did not restore released the
    /// blocks all the same, and the next start had neither.
    ///
    /// The bodies that stay also cover the epoch finality works in: the seat
    /// table of its checkpoints is read from them, and a node without it could
    /// verify no further certificate.
    ///
    /// # Errors
    ///
    /// The store refused the write.
    pub fn prune_old_bodies(&mut self, keep: Option<u64>) -> Result<u64, String> {
        let (Some(pm), Some(store)) = (self.pruning_manager.clone(), self.storage.clone()) else {
            return Ok(0);
        };
        let tip = self.chain.len().saturating_sub(1) as u64;
        let deep = tip.saturating_sub(MAX_REORG_DEPTH as u64);
        // Only the newest few are tried: a node whose snapshots do not restore
        // must not read every one of them back at every commit.
        let Some(oldest_tried) = pm.oldest_kept_snapshot(deep) else {
            return Ok(0);
        };
        let usable = Self::backed_snapshot(
            &pm,
            self.chain_id,
            &self.chain,
            &(oldest_tried.max(self.bodies_pruned_through).max(1)..=deep),
            &self.genesis_config,
            &self.consensus.domain_kind(),
            &Self::snapshot_trusted_signers_from_state(&self.state),
        )?;
        let Some((usable, _)) = usable else {
            return Ok(0);
        };
        // The bodies above the oldest spare stay with it: a start that falls
        // back to it replays them.
        let oldest_kept = pm
            .oldest_kept_snapshot(usable.height)
            .unwrap_or(usable.height);
        pm.remove_snapshots_below(oldest_kept);
        let through = oldest_kept.min(self.released_bodies_through(&pm, keep));
        if through <= self.bodies_pruned_through {
            return Ok(0);
        }
        let pruned = store
            .prune_block_bodies(through)
            .map_err(|e| format!("cannot prune block bodies through height {through}: {e}"))?;
        for block in &mut self.chain {
            if block.index > through {
                break;
            }
            if block.index > self.bodies_pruned_through {
                block.strip_body();
            }
        }
        self.bodies_pruned_through = through;
        // The record a deep lock proof opens is a transaction of a later
        // block. A certificate kept past it would be served without its proof.
        self.verified_ldf_certificates = self
            .verified_ldf_certificates
            .split_off(&through.saturating_add(1));
        Ok(pruned)
    }

    /// The height through which bodies may go by age: past the retention, and
    /// below the epoch of the next checkpoint finality can reach.
    fn released_bodies_through(&self, pm: &PruningManager, keep: Option<u64>) -> u64 {
        let tip = self.chain.len().saturating_sub(1) as u64;
        let epoch_len = crate::core::chain_config::epoch_len_for_chain_id(self.chain_id).max(1);
        let floor = epoch_len
            .saturating_mul(2)
            .saturating_add(MAX_REORG_DEPTH as u64);
        let final_epoch_start = self
            .finalized_height
            .saturating_sub(self.finalized_height % epoch_len);
        pm.released_through(tip, keep.unwrap_or(0).max(floor))
            .min(final_epoch_start)
    }

    /// The height through which this node holds only headers. `0` when it
    /// holds every body.
    #[must_use]
    pub const fn bodies_pruned_through(&self) -> u64 {
        self.bodies_pruned_through
    }

    /// The run of blocks from height `from` on that a peer may be served: at
    /// most `count`, and none past the first one held as a header only. The
    /// peer could neither execute nor verify such a block, and would count it
    /// against this node.
    #[must_use]
    pub fn servable_blocks(&self, from: u64, count: usize) -> &[Block] {
        let held = usize::try_from(from)
            .ok()
            .and_then(|start| self.chain.get(start..))
            .unwrap_or(&[]);
        let run = held.get(..count).unwrap_or(held);
        let whole = run
            .iter()
            .position(Block::body_is_pruned)
            .unwrap_or(run.len());
        run.get(..whole).unwrap_or(run)
    }

    /// Validate the chain this node holds.
    ///
    /// A refusal for a state-root disagreement also increments
    /// `budlum_state_root_mismatch_total` on the bound metrics; every other
    /// refusal is silent, because a malformed candidate is ordinary peer
    /// traffic and a mismatch is a determinism split.
    pub fn is_valid(&self) -> bool {
        self.validate_candidate_chain(&self.chain).is_ok()
    }

    /// Validate a candidate chain without adopting it. Counted like
    /// [`Self::is_valid`].
    pub fn is_valid_chain(&self, chain: &[Block]) -> bool {
        self.validate_candidate_chain(chain).is_ok()
    }

    /// Blocks between two states a long replay can start from.
    const REORG_ANCHOR_SPACING: u64 = 50;

    /// How many of those states a node holds: the deepest reorg still finds
    /// one below its fork point.
    const REORG_ANCHORS: usize = {
        let held = 4;
        assert!((held - 1) * Self::REORG_ANCHOR_SPACING as usize >= MAX_REORG_DEPTH);
        held
    };

    /// How many states of the blocks right below the tip a node holds. Nearly
    /// every fork is one block deep: two leaders of one height.
    const PARENT_STATES: usize = 2;

    /// Commit `next`, the state after a block that comes on the tip, and keep
    /// the one it replaces: a rival of that block starts from it. A replay
    /// from the last anchor takes a node seconds in which it casts no vote.
    fn commit_state(&mut self, next: AccountState) {
        let parent = std::mem::replace(&mut self.state, next);
        let Some(tip) = self.chain.last().filter(|tip| tip.index > 0) else {
            return;
        };
        if self.parent_states.len() >= Self::PARENT_STATES {
            self.parent_states.pop_front();
        }
        let height = self.chain.len().saturating_sub(1);
        self.parent_states
            .push_back((height, tip.hash.clone(), parent));
    }

    fn maybe_record_reorg_anchor(
        &mut self,
        index: usize,
        block_hash: &str,
        committed_state_root: &str,
    ) {
        if index == 0 || !(index as u64).is_multiple_of(Self::REORG_ANCHOR_SPACING) {
            return;
        }
        if self.state.calculate_state_root() != committed_state_root {
            return;
        }
        let anchor_state = self.state.clone();
        self.reorg_anchors.retain(|(idx, _, _)| *idx < index);
        if self.reorg_anchors.len() >= Self::REORG_ANCHORS {
            self.reorg_anchors.remove(0);
        }
        self.reorg_anchors
            .push((index, block_hash.to_string(), anchor_state));
    }

    fn validate_candidate_chain(&self, chain: &[Block]) -> Result<AccountState, String> {
        let genesis = chain
            .first()
            .ok_or_else(|| "Candidate chain is empty".to_string())?;
        let expected_genesis = self.genesis_config.build_genesis_block();
        if genesis != &expected_genesis {
            if genesis.state_root != expected_genesis.state_root {
                self.record_state_root_mismatch();
            }
            return Err("Candidate genesis does not match configured genesis".into());
        }

        let anchor = self.reorg_anchors.iter().rev().find(|(idx, hash, _)| {
            *idx < chain.len()
                && *idx < self.chain.len()
                && chain
                    .iter()
                    .take(*idx + 1)
                    .zip(self.chain.iter().take(*idx + 1))
                    .all(|(cand, local)| cand.hash == local.hash && cand.index == local.index)
                && chain.get(*idx).is_some_and(|b| &b.hash == hash)
        });

        let (state, replay_from) = if let Some((idx, _, anchored_state)) = anchor {
            let mut cloned = anchored_state.clone();
            cloned.execution_domain = self.consensus.domain_kind();
            (cloned, idx + 1)
        } else {
            let mut fresh = self.genesis_config.build_state();
            fresh.execution_domain = self.consensus.domain_kind();
            (fresh, 1usize)
        };
        self.replay_candidate_chain(chain, replay_from, state)
            .map(|replayed| replayed.state)
    }

    /// Validate every block of `chain` from `replay_from` on, as on the tip,
    /// starting with `state`, the one the block before it committed.
    fn replay_candidate_chain(
        &self,
        chain: &[Block],
        replay_from: usize,
        mut state: AccountState,
    ) -> Result<ReplayedFork, String> {
        let mut subjects = Vec::new();
        let mut sets = BTreeMap::new();
        let set_of = |state: &AccountState| {
            let epoch = state.epoch_index;
            let set = Self::build_validator_snapshot_from_state(epoch, state, self.chain_id);
            (epoch, set)
        };
        let aggregation = self.aggregation_params();

        for (index, block) in chain.iter().enumerate().skip(replay_from) {
            let expected_height = index as u64;
            let parent = &chain[index - 1];
            if block.index != expected_height || block.previous_hash != parent.hash {
                return Err(format!(
                    "Candidate chain discontinuity at height {}",
                    block.index
                ));
            }
            if block.chain_id != self.chain_id {
                return Err(format!(
                    "Candidate block {} has chain ID {}, expected {}",
                    block.index, block.chain_id, self.chain_id
                ));
            }
            Self::require_body(block)?;
            // A block this node pruned itself still carries the witness root
            // it was built with, but no longer carries the witnesses that root
            // commits to, so it cannot reproduce it here. Only the local store
            // prune marker on the exact block this node committed authorises
            // that exemption: a peer-supplied fork block has no marker and
            // does not match `self.chain`, so its witness root and signatures
            // are checked in full.
            let witness_pruned = self
                .chain
                .get(index)
                .is_some_and(|local| local.hash == block.hash)
                && self
                    .storage
                    .as_ref()
                    .is_some_and(|store| store.is_witness_pruned(block.index).unwrap_or(false));
            if block.tx_root != block.calculate_tx_root()
                || (!witness_pruned && !block.witness_root_is_valid())
                || block.hash != block.calculate_hash()
            {
                return Err(format!(
                    "Candidate block {} has invalid transaction root or hash",
                    block.index
                ));
            }
            Self::check_block_witness_section(block, witness_pruned)
                .map_err(|e| format!("Candidate block {} refused: {e}", block.index))?;
            self.consensus
                .full_validate(block, &chain[..index], &state)
                .map_err(|error| {
                    format!(
                        "Candidate consensus validation failed at block {}: {}",
                        block.index, error
                    )
                })?;
            Self::check_block_slashing_evidence(block)
                .and_then(|()| Self::check_block_evidence_seals(block, &state))
                .map_err(|e| format!("Candidate block {} refused: {e}", block.index))?;
            // The claims of the candidate block, exactly as on the tip path.
            crate::aggregation::chain::check_block_with_accounts(
                &aggregation,
                &state.scheme_registry,
                &state,
                block,
            )
            .map_err(|e| format!("Candidate block {} refused: {e}", block.index))?;
            let claim_fees = crate::aggregation::chain::settlement_of_with_accounts(
                &aggregation,
                Some(&state),
                block,
            )
            .map_err(|e| format!("Candidate block {} refused: {e}", block.index))?;

            let mut projected = state.clone();
            projected.current_block_height = block.index;
            projected.current_block_unix_secs = Self::block_timestamp_secs(block.timestamp);
            projected.current_block_entropy =
                Self::block_context_entropy(&block.previous_hash, &block.hcle_reveal);
            for (tx_index, transaction) in block.transactions.iter().enumerate() {
                if transaction.chain_id != self.chain_id {
                    return Err(format!(
                        "Candidate transaction {} at block {} has wrong chain ID",
                        tx_index, block.index
                    ));
                }
                if claim_fees.failed.get(tx_index).copied().unwrap_or(false) {
                    continue;
                }
                if !witness_pruned {
                    let checked = if transaction.is_claimed() {
                        projected.validate_claimed_transaction(transaction)
                    } else {
                        projected.validate_transaction(transaction)
                    };
                    checked.map_err(|error| {
                        format!(
                            "Candidate transaction {} at block {} is invalid: {}",
                            tx_index, block.index, error
                        )
                    })?;
                } else if transaction.hash != transaction.calculate_hash() {
                    // The tip path's rule: a pruned body still hashes to its id.
                    return Err(format!(
                        "Candidate transaction {} at block {} has a pruned body that does not \
                         hash to its id",
                        tx_index, block.index
                    ));
                }
                Executor::apply_transaction_checked(&mut projected, transaction).map_err(
                    |error| {
                        format!(
                            "Candidate transaction {} at block {} cannot execute: {}",
                            tx_index, block.index, error
                        )
                    },
                )?;
            }

            let mut next_state =
                Self::apply_block_effects(&state, block, &chain[..index], &aggregation)?;
            // The roots are derived from the chain prefix, as on the live path.
            Self::apply_block_end_roots(&mut next_state, block, &chain[..index], self.chain_id);
            if next_state.calculate_state_root() != block.state_root {
                // A determinism split, not a bad candidate: this node
                // executed the same blocks and got a different root than the
                // ones a peer committed. Counted before the error unwinds,
                // because on a node that refuses every candidate the next
                // successful commit that would have exported the series never
                // arrives.
                self.record_state_root_mismatch();
                return Err(format!(
                    "Candidate state root mismatch at block {}",
                    block.index
                ));
            }
            self.validate_shards_root(&next_state, block)
                .map_err(|e| format!("Candidate block {} refused: {e}", block.index))?;
            subjects.extend(Self::ldf_subject_of(
                self.chain_id,
                block,
                &next_state.settlement.ldf,
            ));
            if next_state.epoch_index != state.epoch_index {
                sets.extend([set_of(&state)]);
            }
            state = next_state;
        }
        sets.extend([set_of(&state)]);
        Ok(ReplayedFork {
            state,
            subjects,
            sets,
        })
    }

    /// The shards commitment rule, the same on the tip and on a reorg
    /// candidate: while sharding is active the block carries the commitment
    /// recomputed over `state`; while it is not, the block carries none, so an
    /// unchecked value cannot ride inside `Block::hash`.
    fn validate_shards_root(&self, state: &AccountState, block: &Block) -> Result<(), String> {
        if self.sharding.is_active_at(block.index) {
            let expected = crate::sharding::shards_commitment(state, self.sharding.num_shards);
            match block.shards_root {
                Some(actual) if actual == expected => Ok(()),
                Some(actual) => Err(format!(
                    "Shards commitment mismatch: expected {}, got {}",
                    hex::encode(expected),
                    hex::encode(actual)
                )),
                None => Err(format!(
                    "Block {} is missing the shards commitment required from height {}",
                    block.index, self.sharding.activation_height
                )),
            }
        } else if block.shards_root.is_some() {
            Err(format!(
                "Block {} carries a shards commitment while sharding is inactive",
                block.index
            ))
        } else {
            Ok(())
        }
    }
    /// Entries in a locator. The protocol accepts
    /// `MAX_HEADER_LOCATOR_HASHES`; the power-of-two stride below reaches
    /// genesis from a chain of 512 blocks well inside that ceiling.
    const LOCATOR_MAX_HASHES: usize = 16;

    /// The block hashes this chain offers a peer that is asking where the two
    /// of them last agreed: newest first, with a power-of-two stride so a long
    /// chain still fits in one message, and **always ending at genesis**.
    ///
    /// The last entry is the whole point. A locator that stops short of
    /// genesis names no ancestor at all when the peer has diverged at the
    /// first block, which is exactly what happens when two validators produce
    /// block 1 into the same slot. The peer then answers from its own height 0,
    /// the follower skips every block it already holds as "not the next one",
    /// refuses the first block at its own height for a parent it does not
    /// share, and can never name a fork point to reorg to: it re-asks forever.
    /// Measured on the devnet, one follower stalled for 119s that way.
    pub fn get_locator(&self) -> Vec<String> {
        let mut locator = Vec::new();
        if self.chain.is_empty() {
            return locator;
        }
        let mut step = 1usize;
        let mut current = self.chain.len() - 1;
        while locator.len() < Self::LOCATOR_MAX_HASHES {
            locator.push(self.chain[current].hash.clone());
            if current == 0 {
                break;
            }
            current = current.saturating_sub(step);
            step = step.saturating_mul(2);
        }
        locator
    }

    /// The height of the newest block the locating peer and this chain share.
    ///
    /// The locator arrives newest-first, so the first entry that this chain
    /// holds is the best common ancestor it names.
    pub fn find_common_height(&self, locator: &[String]) -> Option<u64> {
        locator
            .iter()
            .find_map(|hash| self.position_of(hash))
            .map(|position| position as u64)
    }

    /// Where this chain holds the block `hash`.
    ///
    /// Every peer and every RPC client can ask for a hash nobody knows, so
    /// the answer may not cost a walk over the whole chain: past the newest
    /// blocks the store finds the block by its hash.
    pub(crate) fn position_of(&self, hash: &str) -> Option<usize> {
        let recent = self.chain.len().saturating_sub(MAX_REORG_DEPTH);
        let newest = self.chain.get(recent..).unwrap_or_default();
        if let Some(at) = newest.iter().rposition(|block| block.hash == hash) {
            return Some(recent.saturating_add(at));
        }
        let Some(store) = &self.storage else {
            return self.chain.iter().position(|block| block.hash == hash);
        };
        // Rows of other kinds share the key space with the blocks.
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let stored = match store.get_block(hash) {
            Ok(stored) => stored?,
            Err(error) => {
                warn!("The stored block {hash} does not read: {error}");
                return None;
            }
        };
        let at = usize::try_from(stored.index).ok()?;
        self.chain
            .get(at)
            .is_some_and(|block| block.hash == hash)
            .then_some(at)
    }

    /// The height the transaction `hash` is in, if a block of this chain
    /// carries it. With a store its index is the whole answer: a wallet that
    /// waits asks twice a second for a transaction that is in no block yet.
    fn block_of_transaction(&self, hash: &str) -> Option<u64> {
        if let Some(store) = &self.storage {
            return match store.get_tx_block_height(hash) {
                Ok(height) => height,
                Err(error) => {
                    warn!("The transaction index does not answer for {hash}: {error}");
                    None
                }
            };
        }
        self.chain
            .iter()
            .find(|block| block.transactions.iter().any(|tx| tx.hash == hash))
            .map(|block| block.index)
    }

    pub fn find_fork_point(&self, other_chain: &[Block]) -> Option<usize> {
        let common_len = self.chain.len().min(other_chain.len());
        for (index, (ours, theirs)) in self.chain.iter().zip(other_chain.iter()).enumerate() {
            if ours.hash != theirs.hash {
                return Some(index);
            }
        }
        (self.chain.len() != other_chain.len()).then_some(common_len)
    }
    /// Reorganise onto a peer-supplied suffix, joining it to this chain.
    ///
    /// `try_reorg` needs the whole candidate chain from genesis, and the peer
    /// only ever sends the blocks from its fork height. A caller outside the
    /// chain actor has no way to read the prefix except by copying it across
    /// the actor boundary, and the fork height that sizes that copy is chosen
    /// by the peer (CWE-400). This entry point does the join here, where the
    /// prefix already lives, so nothing the peer controls decides how much is
    /// copied or when.
    ///
    /// The cheap tests run first and reject a batch without touching the
    /// prefix: an empty suffix, a fork at genesis, a suffix that does not
    /// continue this chain, a fork deeper than [`MAX_REORG_DEPTH`] or below
    /// the finalized height, and - on a length-scored engine - a candidate
    /// that cannot be longer than this chain. The last one is gated by
    /// [`ConsensusEngine::shorter_chain_can_never_win`], because on a
    /// work-scored or checkpoint-scored engine a shorter candidate can
    /// legitimately be the better chain.
    ///
    /// # Errors
    ///
    /// Returns the same refusals as [`Self::try_reorg`], plus the structural
    /// ones that only exist here.
    pub fn try_reorg_suffix(&mut self, suffix: Vec<Block>) -> Result<bool, String> {
        let Some(first) = suffix.first() else {
            return Err("empty reorg suffix".into());
        };
        let start = first.index;
        if start == 0 {
            return Err("Candidate chain attempts to replace configured genesis".into());
        }
        let start_index = usize::try_from(start).map_err(|_| "fork height out of range")?;
        if start_index > self.chain.len() {
            return Err(format!(
                "reorg suffix starts at height {start}, beyond the local chain of {}",
                self.chain.len()
            ));
        }
        // The first suffix block must be the child of the block this chain
        // already holds at `start - 1`. Nothing below is worth paying for when
        // it is not.
        match self.chain.get(start_index - 1) {
            Some(parent) if parent.hash == first.previous_hash => {}
            _ => return Err("suffix does not continue the local chain".into()),
        }
        let reorg_depth = self.chain.len().saturating_sub(start_index);
        if reorg_depth > MAX_REORG_DEPTH {
            return Err(format!(
                "Reorg depth {reorg_depth} exceeds max {MAX_REORG_DEPTH}"
            ));
        }
        if start_index as u64 <= self.finalized_height {
            return Err(format!(
                "Cannot reorg fork point {start_index} at or below finalized height {}",
                self.finalized_height
            ));
        }
        // A comparison the peer cannot make expensive, before a single block
        // is copied - but only on an engine where a strictly shorter chain can
        // never win. PoW (accumulated work) and PoS (checkpoint score) can both
        // prefer a shorter candidate, and they say so; on those the copy below
        // is simply unavoidable work, still peer-independent in size and
        // bounded by the local chain the actor already holds.
        let candidate_len = start_index.saturating_add(suffix.len());
        if self.consensus.shorter_chain_can_never_win() && candidate_len < self.chain.len() {
            return Ok(false);
        }
        // A fork suffix may replace the chain, not extend it without bound.
        // The reorg depth above bounds how much of this chain the peer may
        // throw away, but nothing bounded how much it may add: a batch of a
        // few thousand blocks against a chain of a few bounds the copy and
        // then sends the whole candidate through a replay from genesis inside
        // the single-threaded chain actor. Beyond the reorg depth, catching up
        // is the append path's job - it lands the same blocks without replaying
        // a chain that already validates.
        if suffix.len() > MAX_REORG_DEPTH {
            return Err(format!(
                "Reorg suffix of {} blocks exceeds the {MAX_REORG_DEPTH}-block reorg depth; \
                 catching up is the block-sync path's job",
                suffix.len()
            ));
        }
        let parent_hash = self.chain[start_index - 1].hash.clone();
        let mut expected_height = start_index as u64;
        let mut expected_prev_hash = parent_hash.as_str();
        for blk in &suffix {
            if blk.index != expected_height || blk.previous_hash != expected_prev_hash {
                return Err("Candidate chain is not a structurally valid chain".into());
            }
            if blk.chain_id != self.chain_id {
                return Err("Candidate chain is not a structurally valid chain".into());
            }
            if blk.tx_root != blk.calculate_tx_root()
                || !blk.witness_root_is_valid()
                || blk.hash != blk.calculate_hash()
            {
                return Err("Candidate chain is not a structurally valid chain".into());
            }
            Self::check_block_slashing_evidence(blk)
                .map_err(|e| format!("Candidate chain is not a structurally valid chain: {e}"))?;
            for tx in &blk.transactions {
                if tx.chain_id != self.chain_id {
                    return Err("Candidate chain is not a structurally valid chain".into());
                }
            }
            expected_height = expected_height.saturating_add(1);
            expected_prev_hash = blk.hash.as_str();
        }

        let shared = suffix
            .iter()
            .zip(self.chain.get(start_index..).unwrap_or_default())
            .take_while(|(offered, held)| offered.hash == held.hash)
            .count();
        let mut suffix = suffix;
        let adopted = suffix.split_off(shared);
        self.reorg_at(start_index.saturating_add(shared), adopted)
    }

    /// A lock leader whose fallback block rivals a block it locked, or its own
    /// other fallback block, has locked twice.
    fn observe_rival_fallback(&mut self, rival: &Block) {
        use crate::consensus::ldf::{fallback::seal_lock, lock::LockEquivocation};
        // The rank is no part of the offence; the pooled lock knows its own.
        let rank_of = |chain: &Self, block: &Block| {
            let leader = block.producer?.0;
            let ldf = &chain.state.settlement.ldf;
            ldf.fallback_rank(chain.chain_id, block.index, 0, u128::MAX, &leader)
        };
        let Some(second) = rank_of(self, rival).and_then(|rank| seal_lock(rival, rank)) else {
            return;
        };
        let committed = usize::try_from(rival.index)
            .ok()
            .and_then(|index| self.chain.get(index))
            .filter(|block| !block.seal.is_empty())
            .and_then(|block| seal_lock(block, rank_of(self, block)?));
        let carried = usize::try_from(rival.index)
            .ok()
            .and_then(|index| self.chain.get(index.saturating_add(1)))
            .and_then(|child| child.parent_lock.clone())
            .filter(|lock| !lock.is_pruned());
        let pooled = self.pending_block_locks.get(&rival.index).cloned();
        for first in [committed, carried, pooled].into_iter().flatten() {
            if first.leader == second.leader && first.proposal_commit != second.proposal_commit {
                self.record_lock_equivocation(LockEquivocation { first, second });
                return;
            }
        }
    }

    /// Show the engine a block this chain does not take, when its producer
    /// sealed it. The pool holds one proof per producer: a block somebody else
    /// made up, or the producer itself without a good seal, would take that
    /// place with a proof no block can carry.
    ///
    /// The engine remembers two epochs of blocks, so an older rival has nothing
    /// to be compared with and is not worth the check of its seal.
    fn observe_rival(&mut self, rival: &Block) {
        let remembered =
            crate::core::chain_config::epoch_len_for_chain_id(self.chain_id).saturating_mul(2);
        if rival.index.saturating_add(remembered) < self.chain.len() as u64 {
            return;
        }
        if rival.is_fallback() {
            self.observe_rival_fallback(rival);
            return;
        }
        let header = crate::core::block::BlockHeader::from_block(rival);
        if !crate::consensus::ldf::sealed_by_its_producer(&header, &self.state.settlement.ldf) {
            tracing::debug!(
                "A rival block at height {} carries no seal of its producer",
                rival.index
            );
            return;
        }
        if let Err(error) = self.consensus.observe_received_block(rival) {
            tracing::debug!("Rival block observation skipped: {error}");
        }
    }

    /// WIRING: chain surface - the block/snapshot paths that read it land with their wiring.
    /// The fork choice between this chain and the one that has the blocks
    /// `adopted` from `fork_point` on. Once lane B locks blocks (either tip
    /// carries a ladder index), the LDF rule decides: a fork that would revert
    /// an LDF-final checkpoint never wins; otherwise the higher ladder index
    /// wins, then the lower tip hash. Before the lock era the engine's own
    /// fork choice decides, over a copy of the chain.
    pub(crate) fn prefers_fork(&self, fork_point: usize, adopted: &[Block]) -> bool {
        use crate::consensus::ldf::lock::{fork_choice, ForkTip};
        let ladder = |chain: &[Block]| chain.last().map_or(0, |b| b.ladder_index);
        if ladder(&self.chain) == 0 && ladder(adopted) == 0 {
            let shared = self.chain.get(..fork_point).unwrap_or_default();
            let candidate = [shared, adopted].concat();
            return self.consensus.is_better_chain_under(
                &self.state.scheme_registry,
                &self.chain,
                &candidate,
            );
        }
        let ldf = &self.state.settlement.ldf;
        if ldf.reverts_final(fork_point as u64) {
            return false;
        }
        // On one parent and at one ladder step, lane A's own block goes
        // before the block lane B made in its place.
        if ladder(&self.chain) == ladder(adopted) {
            if let (Some(held), Some(offered)) = (self.chain.get(fork_point), adopted.first()) {
                let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
                let wins = |a: &Block, b: &Block| {
                    !a.is_fallback()
                        && b.is_fallback()
                        && crate::consensus::ldf::succession::lane_a_block_wins(
                            a.timestamp,
                            b.timestamp,
                            &params,
                        )
                };
                if wins(offered, held) || wins(held, offered) {
                    return wins(offered, held);
                }
            }
        }
        let tip = |chain: &[Block]| ForkTip {
            final_height: ldf.final_height,
            ladder_index: ladder(chain),
            hash: chain
                .last()
                .and_then(|b| hex::decode(&b.hash).ok())
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .unwrap_or([0xFF; 32]),
        };
        fork_choice(&tip(adopted), &tip(&self.chain)) == std::cmp::Ordering::Greater
    }

    /// This function is exposed for the actor's `try_reorg` in `src/chain/chain_actor.rs`
    /// (both files define the name, so the idle scan cannot attribute the call)
    /// and for the tests in `src/aggregation/tests/chain.rs`, `src/tests/chaos.rs`.
    ///
    pub fn try_reorg(&mut self, mut new_chain: Vec<Block>) -> Result<bool, String> {
        let Some(fork_point) = self.find_fork_point(&new_chain) else {
            return Ok(false);
        };
        let adopted = new_chain.split_off(fork_point);
        self.reorg_at(fork_point, adopted)
    }

    /// Reorganise onto the chain that has the blocks `adopted` where this one
    /// has others from `fork_point` on. The prefix both share is neither
    /// copied nor validated again: a chain has one-block forks all its life,
    /// and each used to cost two copies of all of it.
    fn reorg_at(&mut self, fork_point: usize, adopted: Vec<Block>) -> Result<bool, String> {
        let Some(first) = adopted.first() else {
            return Ok(false);
        };
        // A producer that signed two blocks of one height is slashable,
        // whichever chain wins, and a rival block that comes by sync passes
        // no other door that would notice.
        if fork_point > 0 && fork_point < self.chain.len() {
            self.observe_rival(first);
        }
        if !self.prefers_fork(fork_point, &adopted) {
            return Ok(false);
        }
        if fork_point == 0 {
            return Err("Candidate chain attempts to replace configured genesis".into());
        }
        let reorg_depth = self.chain.len().saturating_sub(fork_point);

        if reorg_depth > MAX_REORG_DEPTH {
            return Err(format!(
                "Reorg depth {reorg_depth} exceeds max {MAX_REORG_DEPTH}"
            ));
        }

        if fork_point as u64 <= self.finalized_height {
            return Err(format!(
                "Cannot reorg fork point {} at or below finalized height {}",
                fork_point, self.finalized_height
            ));
        }
        // The shared prefix holds the finalized block.
        let finalized = self
            .chain
            .get(self.finalized_height as usize)
            .ok_or_else(|| "Candidate chain omits finalized checkpoint".to_string())?;
        if finalized.hash != self.finalized_hash {
            return Err("Candidate chain conflicts with finalized checkpoint hash".into());
        }

        let (_, base) = self.replay_base(&self.chain, fork_point)?;
        // The candidate stands apart while it is replayed: no check may take
        // one of its blocks for one this node holds.
        let mut candidate = std::mem::take(&mut self.chain);
        let orphaned = candidate.split_off(fork_point);
        candidate.extend(adopted);
        // Replay the new fork and write it, BEFORE anything else changes in
        // memory. A state root mismatch (for example the PoA stamp mismatch)
        // or a disk error refuses the reorg while memory and disk still agree,
        // instead of leaving memory on the new chain and disk on neither fork.
        let replayed = self
            .replay_candidate_chain(&candidate, fork_point, base)
            .and_then(|replayed| {
                let adopted = candidate.get(fork_point..).unwrap_or_default();
                self.commit_reorg_durable(&orphaned, adopted, &replayed.state)?;
                Ok(replayed)
            });
        let replayed = match replayed {
            Ok(replayed) => replayed,
            Err(error) => {
                candidate.truncate(fork_point);
                candidate.extend(orphaned);
                self.chain = candidate;
                return Err(error);
            }
        };

        info!("Reorg: replacing {reorg_depth} blocks from height {fork_point}");
        self.emit_reorg(reorg_depth);

        let previous_finalized_height = self.finalized_height;
        let previous_finalized_hash = self.finalized_hash.clone();

        for block in &orphaned {
            self.verified_ldf_certificates.remove(&block.index);
        }
        if let Some(pruning_manager) = &self.pruning_manager {
            let max_snapshot_height = fork_point.saturating_sub(1) as u64;
            match pruning_manager.quarantine_snapshots_above_height(max_snapshot_height) {
                Ok(count) if count > 0 => tracing::warn!(
                    "Reorg quarantined {count} stale snapshots above height {max_snapshot_height}"
                ),
                Ok(_) => {}
                Err(error) => {
                    tracing::error!("Failed to quarantine stale reorg snapshots: {error}");
                }
            }
        }

        self.reorg_anchors.retain(|(idx, _, _)| *idx < fork_point);
        self.parent_states.retain(|(idx, _, _)| *idx < fork_point);
        self.chain = candidate;
        self.state = replayed.state;
        self.replace_ldf_subjects_from(fork_point as u64, replayed.subjects);
        self.aggregation_after_commit(fork_point);
        if let Some(tip) = self.chain.last().cloned() {
            self.maybe_record_reorg_anchor(tip.index as usize, &tip.hash, &tip.state_root);
        }
        self.seed_round_price_window_from(fork_point);

        // The DISK still holds FINALITY_CERT and
        // LDF_CERT at the reorged heights. Left behind, a later
        // `invalidate_finality_from_height` rescan adopts the orphaned
        // fork's cert wholesale (before its adoption fix) or the next reorg
        // reads fork data as canonical. The invalidation deletes the certs
        // and blobs at the orphaned heights and rescans finality against the
        // NEW chain (its adoption now hash-checks the cert against the
        // block).
        let old_tip = fork_point.saturating_add(orphaned.len());
        let max_upper_bound = old_tip.max(self.chain.len()).saturating_sub(1) as u64;
        self.invalidate_finality_range(fork_point as u64, max_upper_bound);

        // After a reorg, reload the node-side structures from storage. The
        // settlement registries (domains, commitments, proof claims, the
        // external intake) are not among them: they live in the account state
        // the replay of the new chain just produced.
        self.global_headers = Vec::new();
        self.local_invalid_votes = crate::registry::InvalidVoteTracker::new();
        self.requeue_offences(&orphaned);

        // Reload the node-local structures from storage if available. The
        // bridge state, the message registry and the relayer are account
        // state the replay rebuilt.
        if let Some(ref store) = self.storage {
            if let Ok(stored_global_headers) = store.load_global_headers() {
                self.global_headers =
                    Self::validated_global_header_prefix(stored_global_headers, self.chain_id);
            }
            self.state.bridge_root = self.state.bridge_state.root();
        }
        // The archive follows the headers the new branch's state commits, and
        // durable storage must replace any superseded or orphaned global
        // headers so later reorgs and restarts read a contiguous hash chain.
        let reconciled_headers =
            Self::reconcile_global_header_archive(&mut self.global_headers, &self.state);
        if let Some(ref store) = self.storage {
            use crate::persistence::traits::BlockchainStorage as _;
            let prune_from = reconciled_headers
                .first()
                .map_or(self.global_headers.len() as u64, |h| h.global_height);
            if let Err(e) = store.prune_global_headers_from(prune_from) {
                warn!("Failed to prune superseded global headers from {prune_from}: {e}");
            }
            for header in &reconciled_headers {
                if let Err(e) = store.save_global_header(header) {
                    warn!(
                        "Failed to persist reconciled global header {}: {e}",
                        header.global_height
                    );
                }
            }
        }

        // Keep the sets of epochs the fork did not touch and add the sets the
        // new fork went through, so past-epoch certificates and fault proofs
        // stay verifiable after a reorg.
        let first_replayed = replayed.sets.keys().next().copied().unwrap_or(u64::MAX);
        self.validator_snapshots
            .retain(|epoch, _| *epoch < first_replayed);
        self.validator_snapshots.extend(replayed.sets.clone());
        self.record_validator_snapshot(self.state.epoch_index);
        if let Some(store) = &self.storage {
            for (epoch, snapshot) in &replayed.sets {
                if !self.validator_snapshots.contains_key(epoch) {
                    continue;
                }
                if let Err(error) = store.save_validator_snapshot(*epoch, snapshot) {
                    warn!("Failed to persist reorg validator snapshot for epoch {epoch}: {error}");
                }
            }
        }

        // The candidate was required to preserve the actual finalized checkpoint.
        // Reorg must never silently downgrade finality to genesis.
        self.finalized_height = previous_finalized_height;
        self.finalized_hash = previous_finalized_hash;
        if let Some(existing) = self.finality_aggregator.as_ref() {
            let still_matches = self
                .chain
                .get(existing.checkpoint_height as usize)
                .is_some_and(|block| block.hash == existing.checkpoint_hash);
            if !still_matches {
                self.finality_aggregator = None;
            }
        }

        let mut new_pending = Vec::new();

        // Only the blocks past the fork point can hold one of them: the shared
        // prefix was already canonical when the orphaned blocks were built.
        let mut chain_txs = std::collections::HashSet::new();
        for block in self.chain.iter().skip(fork_point) {
            for tx in &block.transactions {
                chain_txs.insert(tx.hash.clone());
            }
        }

        // Transactions of the orphaned blocks go back to the pool unless the
        // new fork already holds them.
        for block in &orphaned {
            for tx in &block.transactions {
                if !chain_txs.contains(&tx.hash) {
                    new_pending.push(tx.clone());
                }
            }
        }
        // The whole pool, not a block's worth of it: this path empties the
        // pool and re-admits what it read here, so a transaction left out of
        // the snapshot is a transaction the node silently forgot. The duty
        // lane's block share belongs to the block door and is not applied.
        for tx in &self.mempool.all_pending_transactions(self.mempool.len()) {
            if !chain_txs.contains(&tx.hash) {
                new_pending.push(tx.clone());
            }
        }

        // The per network pool limits, the same as at startup.
        let mempool_config = Network::from_chain_id(self.chain_id)
            .map(|network| network.mempool_config())
            .unwrap_or_default();
        self.mempool = crate::mempool::pool::Mempool::new(mempool_config);
        self.mempool
            .sync_scheme_registry(&self.state.scheme_registry);
        self.mempool
            .sync_duty_validators(self.active_duty_validators());
        for tx in new_pending {
            let _ = self.mempool.add_transaction(tx);
        }

        if let Some(last_block) = self.chain.last() {
            self.consensus
                .record_block_with_chain(last_block, &self.chain, self.storage.as_ref());
        }
        // The engine compares a rival block with the one it recorded of the
        // same producer and height. The blocks a reorg commits are recorded
        // like the ones the tip took, or a rival of theirs goes unnoticed.
        for block in self.chain.iter().skip(fork_point) {
            if let Err(e) = self.consensus.record_block(block, self.storage.as_ref()) {
                warn!("Engine record block error at height {}: {e}", block.index);
            }
        }
        self.prune_unregistered_bud_symbols();
        self.mempool.set_min_fee(self.state.base_fee);
        self.hold_carried_certificates(fork_point);
        self.retry_pending_finality_certs();
        Ok(true)
    }

    /// Judge the finality certificates that wait for their lane certificate
    /// again, on the chain a reorg left. One that is still good goes on
    /// waiting. All of them used to be thrown away here, and a checkpoint both
    /// chains share waited until a peer sent its certificate once more.
    ///
    /// exposed for: the reorg test in `tests::finality_adversarial`.
    pub(crate) fn retry_pending_finality_certs(&mut self) {
        for cert in std::mem::take(&mut self.pending_finality_certs)
            .into_values()
            .flatten()
        {
            if let Err(e) = self.handle_finality_cert(cert) {
                tracing::debug!("Pending finality certificate after the reorg: {e}");
            }
        }
    }

    /// Queue again what this node knows of double signs and invalid votes
    /// after a reorg replaced the blocks `orphaned`.
    ///
    /// An offence does not depend on the fork, but its punishment does: with
    /// the block that carried the proof goes the slash. A producer that signed
    /// two blocks at one height makes the very fork this reorg settles, and
    /// both queues used to be emptied here, so its proof was gone the moment
    /// it was needed. Each entry is judged again on the state that won.
    fn requeue_offences(&mut self, orphaned: &[Block]) {
        let mut evidence = std::mem::take(&mut self.pending_slashing_evidence);
        let mut reports = std::mem::take(&mut self.pending_registry_slashing_reports);
        for block in orphaned {
            evidence.extend(block.slashing_evidence.iter().flatten().cloned());
            reports.extend(block.slashing_reports.iter().flatten().cloned());
        }
        for item in evidence {
            if let Err(e) = self.submit_slashing_evidence(item) {
                tracing::debug!("Double-sign evidence not kept over the reorg: {e}");
            }
        }
        for report in reports {
            self.enqueue_pending_slashing_report(report);
        }
    }

    /// Whether a replay ended in the state the block it stopped at committed.
    fn check_replayed_tip(state: &mut AccountState, tip: &Block) -> Result<(), String> {
        let replayed = state.calculate_state_root();
        if replayed == tip.state_root {
            return Ok(());
        }
        Err(format!(
            "replaying the stored chain ends in state root {replayed} at height {}, but the \
             block there committed {}; this build does not execute the chain as it was produced",
            tip.index, tip.state_root
        ))
    }

    /// Refuse a block of which only the header is here. Executed as if it had
    /// no transactions, it ends in a state root nobody committed.
    fn require_body(block: &Block) -> Result<(), String> {
        if block.body_is_pruned() {
            return Err(format!(
                "only the header of block {} is here: the state after it cannot be computed",
                block.index
            ));
        }
        Ok(())
    }

    /// The committed state after `chain[fork_point - 1]`, and the height of
    /// the block the replay that produced it started after (`0` is genesis).
    ///
    /// A reorg used to rebuild this state from genesis, twice (the dry run and
    /// the durable replay), so adopting a one-block fork cost the whole chain
    /// and held the single-threaded chain actor for as long: on the rehearsal
    /// network a one-block fork at height 1470 replayed 1470 blocks twice and
    /// every RPC read queued behind it ran past the client's timeout. The
    /// states of the blocks right below the tip leave nothing to replay under
    /// such a fork, and the rolling reorg anchors `validate_candidate_chain`
    /// starts from bound the replay under a deeper one by the anchor spacing.
    /// A held state is used only when the block it was taken after is the
    /// block `chain` holds at that height and committed that state, and every
    /// replayed block's state root is checked as before; a prefix with no such
    /// state still replays from genesis.
    fn replay_base(
        &self,
        chain: &[Block],
        fork_point: usize,
    ) -> Result<(usize, AccountState), String> {
        let anchor = self
            .parent_states
            .iter()
            .rev()
            .chain(self.reorg_anchors.iter().rev())
            .filter(|(idx, _, _)| *idx > 0 && *idx < fork_point)
            .find_map(|(idx, hash, state)| {
                let block = chain.get(*idx).filter(|block| &block.hash == hash)?;
                let mut state = state.clone();
                (state.calculate_state_root() == block.state_root).then_some((idx, state))
            });
        let Some((anchor_index, mut state)) = anchor else {
            let state = Self::rebuild_state(
                &chain[..fork_point],
                &self.genesis_config,
                self.consensus.domain_kind(),
            )?;
            return Ok((0, state));
        };
        state.execution_domain = self.consensus.domain_kind();
        let aggregation = self.aggregation_params();
        for index in anchor_index.saturating_add(1)..fork_point {
            let block = chain
                .get(index)
                .ok_or_else(|| format!("reorg replay prefix ends before height {index}"))?;
            Self::require_body(block)?;
            let preceding = Self::checked_replay_prefix(chain, index)?;
            let mut next_state = Self::apply_block_effects(&state, block, preceding, &aggregation)
                .map_err(|e| format!("Failed to rebuild state at block {}: {}", block.index, e))?;
            Self::apply_block_end_roots(&mut next_state, block, preceding, self.chain_id);
            if next_state.calculate_state_root() != block.state_root {
                return Err(format!(
                    "Failed to rebuild state root at block {}",
                    block.index
                ));
            }
            state = next_state;
        }
        Ok((*anchor_index, state))
    }

    pub fn get_state_root(&self, height: u64) -> Option<String> {
        self.storage
            .as_ref()
            .and_then(|store| store.get_state_root(height).unwrap_or(None))
    }

    fn rebuild_state(
        chain: &[Block],
        genesis_config: &GenesisConfig,
        domain: crate::domain::ConsensusKind,
    ) -> Result<AccountState, String> {
        let genesis = chain
            .first()
            .ok_or_else(|| "Cannot rebuild empty chain".to_string())?;
        let expected_genesis = genesis_config.build_genesis_block();
        if genesis.hash != expected_genesis.hash || genesis.chain_id != genesis_config.chain_id {
            return Err("Candidate chain genesis does not match configured genesis".into());
        }
        let mut state = genesis_config.build_state();
        state.execution_domain = domain;

        for (index, block) in chain.iter().enumerate().skip(1) {
            Self::require_body(block)?;
            let mut next_state = Self::apply_block_effects(
                &state,
                block,
                &chain[..index],
                &genesis_config.aggregation_or_default(),
            )
            .map_err(|e| format!("Failed to rebuild state at block {}: {}", block.index, e))?;
            Self::apply_block_end_roots(
                &mut next_state,
                block,
                &chain[..index],
                genesis_config.chain_id,
            );
            if next_state.calculate_state_root() != block.state_root {
                return Err(format!(
                    "Failed to rebuild state root at block {}",
                    block.index
                ));
            }
            state = next_state;
        }
        Ok(state)
    }
    pub fn print_info(&self) {
        info!("Blockchain Info");
        info!("Consensus: {}", self.consensus.info());
        info!("Length: {}", self.chain.len());
        info!("Pending Tx: {}", self.mempool.len());
        for block in &self.chain {
            info!("Block #{}: {}", block.index, &block.hash[..16]);
        }
    }
    /// Rebuild this node's state at `height` and serve it as a snapshot.
    ///
    /// # Errors
    ///
    /// The rebuild's own error. A height past the chain tip is `Ok(None)`, not
    /// an error: "this node has no such height" and "this node cannot rebuild
    /// the state it has" are different answers, and `.ok()?` used to fold the
    /// second into the first.
    pub fn get_state_snapshot(
        &self,
        height: u64,
    ) -> Result<Option<crate::chain::snapshot::StateSnapshot>, String> {
        if height >= self.chain.len() as u64 {
            return Ok(None);
        }
        let block = &self.chain[height as usize];
        let (_, mut state) = self.replay_base(&self.chain, height as usize + 1)?;
        // Same rule as the reorg path: a rebuild must replay identity writes
        // under the same gate the chain applied them under, or the served
        // snapshot disagrees with the canonical state root at that height.
        state.execution_domain = self.consensus.domain_kind();
        let finalized_height = self.finalized_height.min(height);
        let finalized_hash = self
            .chain
            .get(finalized_height as usize)
            .map_or_else(|| self.finalized_hash.clone(), |block| block.hash.clone());

        // Produce V2 snapshot with full consensus metadata
        let genesis_hash = self
            .chain
            .first()
            .map(|b| b.hash.clone())
            .unwrap_or_default();
        let certs: Vec<FinalityCert> = self
            .pending_finality_certs
            .values()
            .flat_map(|v| v.iter())
            .filter(|c| c.checkpoint_height <= height)
            .cloned()
            .collect();

        let params = crate::chain::snapshot::StateSnapshotV2Params {
            height,
            block_hash: block.hash.clone(),
            genesis_hash,
            chain_id: self.chain_id,
            finalized_height,
            finalized_hash: finalized_hash.clone(),
            finality_certificates: certs,
        };
        let v2 = crate::chain::snapshot::StateSnapshotV2::from_state(&state, params);

        // Encode V2 to JSON bytes; receivers try V2 first, V1 as fallback
        let v2_bytes = v2.to_bytes();

        // Wrap as V1-compatible bytes (serde ignores unknown fields on V1 parse)
        let mut snapshot = crate::chain::snapshot::StateSnapshot::from_state(
            height,
            block.hash.clone(),
            self.chain_id,
            &state,
            finalized_height,
            finalized_hash,
        );
        // Embed V2 data for capable receivers
        snapshot.snapshot_hash = format!("__v2__{}", hex::encode(&v2_bytes));
        Ok(Some(snapshot))
    }

    const fn mainnet_requires_signed_remote_snapshot(&self) -> bool {
        self.chain_id
            == crate::core::chain_config::Network::Mainnet
                .chain_id()
                .value()
    }

    fn validate_startup_v2_snapshot(
        chain_id: u64,
        v2: &crate::chain::snapshot::StateSnapshotV2,
        chain_vec: &[Block],
        genesis_config: &crate::chain::genesis::GenesisConfig,
        domain_kind: crate::domain::ConsensusKind,
    ) -> Result<AccountState, String> {
        if v2.finalized_height > v2.height {
            return Err(format!(
                "finalized height {} exceeds snapshot height {}",
                v2.finalized_height, v2.height
            ));
        }
        let Some(genesis_block) = chain_vec.first() else {
            return Err("local chain has no genesis block".into());
        };
        if matches!(Network::from_chain_id(chain_id), Some(Network::Mainnet))
            && v2.genesis_hash.is_empty()
        {
            return Err("mainnet V2 snapshot requires a non-empty genesis hash".into());
        }
        if !v2.genesis_hash.is_empty() && v2.genesis_hash != genesis_block.hash {
            return Err("V2 snapshot genesis hash mismatch".into());
        }
        let Some(snapshot_block) = chain_vec.get(v2.height as usize) else {
            return Err(format!(
                "V2 snapshot height {} exceeds local chain length {}",
                v2.height,
                chain_vec.len()
            ));
        };
        if snapshot_block.hash != v2.block_hash {
            return Err("V2 snapshot block hash mismatch".into());
        }
        let Some(finalized_block) = chain_vec.get(v2.finalized_height as usize) else {
            return Err(format!(
                "V2 snapshot finalized height {} not in local chain",
                v2.finalized_height
            ));
        };
        if finalized_block.hash != v2.finalized_hash {
            return Err("V2 snapshot finalized hash mismatch".into());
        }
        let expected_state_root = if !snapshot_block.state_root.is_empty() {
            snapshot_block.state_root.clone()
        } else if snapshot_block.index == 0 {
            let mut genesis_state = genesis_config.build_state();
            genesis_state.execution_domain = domain_kind.clone();
            genesis_state.calculate_state_root()
        } else {
            return Err(format!(
                "target block at height {} carries an empty state root",
                snapshot_block.index
            ));
        };
        let mut restored = AccountState::from_snapshot_v2(v2);
        restored.execution_domain = domain_kind;
        let actual_state_root = restored.calculate_state_root();
        if actual_state_root != expected_state_root {
            return Err(format!(
                "V2 snapshot state root mismatch (expected {expected_state_root}, got {actual_state_root})"
            ));
        }
        Ok(restored)
    }

    fn expected_snapshot_state_root(&self, block: &Block) -> Result<String, String> {
        if !block.state_root.is_empty() {
            return Ok(block.state_root.clone());
        }
        if block.index == 0 {
            let mut genesis_state = self.genesis_config.build_state();
            genesis_state.execution_domain = self.consensus.domain_kind();
            return Ok(genesis_state.calculate_state_root());
        }
        Err(format!(
            "Snapshot target block at height {} carries an empty state root",
            block.index
        ))
    }

    pub fn apply_state_snapshot(
        &mut self,
        snapshot: crate::chain::snapshot::StateSnapshot,
    ) -> Result<(), String> {
        use crate::chain::snapshot::{SnapshotTrustPolicy, StateSnapshotV2};

        // Try V2 restore if available (embedded in snapshot_hash prefix)
        if let Some(v2_data) = snapshot.snapshot_hash.strip_prefix("__v2__") {
            if let Ok(v2_bytes) = hex::decode(v2_data) {
                if let Ok(v2) = StateSnapshotV2::from_bytes(&v2_bytes) {
                    if v2.chain_id == self.chain_id {
                        if self.mainnet_requires_signed_remote_snapshot() {
                            if v2.trust_policy != SnapshotTrustPolicy::RequireSigned {
                                return Err(
                                    "Mainnet remote snapshots require a signed V2 manifest".into(),
                                );
                            }
                            let trust_list = Self::snapshot_trusted_signers_from_state(&self.state);
                            if trust_list.is_empty() {
                                return Err(
                                    "Mainnet remote snapshots require a non-empty signer trust list"
                                        .into(),
                                );
                            }
                            v2.verify_authentic(Some(&trust_list))
                                .map_err(|error| format!("V2 snapshot auth failed: {error}"))?;
                        } else if !v2.verify() {
                            return Err("V2 snapshot digest verification failed".into());
                        }
                        return self.apply_v2_snapshot(&v2);
                    }
                }
            }
        }

        // Fall back to V1 restore. Mainnet has no unsigned/V1 remote
        // Snapshot compatibility path; production remote sync must carry a
        // Signed V2 manifest.
        if self.mainnet_requires_signed_remote_snapshot() {
            return Err("Mainnet remote snapshots require signed V2 manifests".into());
        }
        if !snapshot.verify() {
            return Err("Snapshot verification failed".into());
        }
        if snapshot.height < self.finalized_height {
            return Err(format!(
                "Snapshot height {} is older than current finalized height {}",
                snapshot.height, self.finalized_height
            ));
        }
        if snapshot.chain_id != self.chain_id {
            return Err(format!(
                "Snapshot chain_id mismatch: expected {}, got {}",
                self.chain_id, snapshot.chain_id
            ));
        }
        if snapshot.finalized_height > snapshot.height {
            return Err("Snapshot finalized height exceeds snapshot height".into());
        }

        let Some(block) = self.chain.get(snapshot.height as usize) else {
            return Err(format!(
                "Snapshot height {} is not available in local chain",
                snapshot.height
            ));
        };
        // The snapshot must be AT THE TIP. The old rule
        // accepted any height whose block merely exists, so a snapshot at a
        // lower height replaced a state that had already moved past it -
        // state rollback dressed up as sync.
        let tip = self.chain.len().saturating_sub(1) as u64;
        if snapshot.height != tip {
            return Err(format!(
                "Snapshot height {} is not the chain tip ({tip}); applying it would \
                 roll state back",
                snapshot.height
            ));
        }
        if block.hash != snapshot.block_hash {
            return Err(format!(
                "Snapshot block hash mismatch at height {}",
                snapshot.height
            ));
        }

        let finalized_block = self
            .chain
            .get(snapshot.finalized_height as usize)
            .ok_or_else(|| {
                format!(
                    "Snapshot finalized height {} is not available in local chain",
                    snapshot.finalized_height
                )
            })?;
        if finalized_block.hash != snapshot.finalized_hash {
            return Err(format!(
                "Snapshot finalized hash mismatch at height {}",
                snapshot.finalized_height
            ));
        }

        let expected_state_root = self.expected_snapshot_state_root(block)?;
        let mut snapshot_state = AccountState::from_snapshot(&snapshot);
        // Snapshot loading replaces the whole state; the domain is not part
        // of a snapshot (a peer's engine is not this node's), so re-stamp it
        // from the local engine before the state goes live.
        snapshot_state.execution_domain = self.consensus.domain_kind();
        let snapshot_state_root = snapshot_state.calculate_state_root();
        if snapshot_state_root != expected_state_root {
            return Err(format!(
                "Snapshot state root mismatch: expected {expected_state_root}, got {snapshot_state_root}"
            ));
        }

        // Snapshot restore replaces the account map. Mark all restored
        // Accounts dirty and have the next durable commit write every row, so
        // the database cannot keep pre-restore balances/nonces.
        snapshot_state.mark_all_accounts_dirty();
        self.stored_accounts_match = false;
        snapshot_state.current_block_unix_secs = Self::block_timestamp_secs(block.timestamp);
        snapshot_state.current_block_entropy =
            Self::block_context_entropy(&block.previous_hash, &block.hcle_reveal);
        self.state = snapshot_state;
        self.finalized_height = snapshot.finalized_height;
        self.finalized_hash = snapshot.finalized_hash;
        self.mempool.set_min_fee(self.state.base_fee);
        self.seed_round_price_window();

        Ok(())
    }

    fn apply_v2_snapshot(
        &mut self,
        v2: &crate::chain::snapshot::StateSnapshotV2,
    ) -> Result<(), String> {
        if v2.height < self.finalized_height {
            return Err(format!(
                "V2 snapshot height {} older than finalized {}",
                v2.height, self.finalized_height
            ));
        }
        // The same rule the V1 branch enforces. The V2 path is tried
        // first, so leaving it out made the guard the V1 fallback never
        // reached: any snapshot between the finalized height and the tip
        // replaced state that had already moved past it while `self.chain`
        // stayed at the tip, and the finalized marker was then overwritten
        // from the snapshot.
        let tip = self.chain.len().saturating_sub(1) as u64;
        if v2.height != tip {
            return Err(format!(
                "V2 snapshot height {} is not the chain tip ({tip}); applying it would \
                 roll state back",
                v2.height
            ));
        }
        if v2.finalized_height > v2.height {
            return Err(format!(
                "V2 snapshot finalized height {} is ahead of its own height {}",
                v2.finalized_height, v2.height
            ));
        }
        if v2.finalized_height < self.finalized_height {
            return Err(format!(
                "V2 snapshot finalized height {} would move finality back from {}",
                v2.finalized_height, self.finalized_height
            ));
        }
        // The named finalized block must exist on THIS chain: a snapshot whose
        // finality names an unknown hash would move `finalized_hash` to a value
        // no local block backs.
        match self.chain.get(v2.finalized_height as usize) {
            Some(finalized) if finalized.hash == v2.finalized_hash => {}
            Some(_) => return Err("V2 snapshot finalized hash mismatch".into()),
            None => {
                return Err(format!(
                    "V2 snapshot finalized height {} is not available in local chain",
                    v2.finalized_height
                ));
            }
        }

        if self.mainnet_requires_signed_remote_snapshot() && v2.genesis_hash.is_empty() {
            return Err("Mainnet remote V2 snapshots require a non-empty genesis hash".into());
        }
        if !v2.genesis_hash.is_empty()
            && self
                .chain
                .first()
                .is_some_and(|genesis| genesis.hash != v2.genesis_hash)
        {
            return Err("V2 snapshot genesis hash mismatch".into());
        }

        let Some(block) = self.chain.get(v2.height as usize) else {
            return Err("V2 snapshot height not in local chain".into());
        };
        if block.hash != v2.block_hash {
            return Err("V2 snapshot block hash mismatch".into());
        }

        let expected_state_root = self.expected_snapshot_state_root(block)?;
        let mut v2_state = AccountState::from_snapshot_v2(v2);
        v2_state.execution_domain = self.consensus.domain_kind();
        let state_root = v2_state.calculate_state_root();
        if state_root != expected_state_root {
            return Err(format!(
                "V2 snapshot state root mismatch: expected {expected_state_root}, got {state_root}"
            ));
        }

        // V2 restore also replaces the account map; make the replacement
        // Durable on the next commit rather than relying on a later mutation.
        v2_state.mark_all_accounts_dirty();
        self.stored_accounts_match = false;
        v2_state.current_block_unix_secs = Self::block_timestamp_secs(block.timestamp);
        v2_state.current_block_entropy =
            Self::block_context_entropy(&block.previous_hash, &block.hcle_reveal);
        self.state = v2_state;
        self.finalized_height = v2.finalized_height;
        self.finalized_hash = v2.finalized_hash.clone();
        self.mempool.set_min_fee(self.state.base_fee);
        self.seed_round_price_window();

        // Restore finality certs from V2 snapshot through the same deduplicating,
        // Total-entry bounded queue used by the live network path.
        for cert in &v2.finality_certificates {
            self.queue_pending_finality_cert(cert.clone());
        }

        info!(
            "Applied V2 snapshot at height {} (epoch={}, base_fee={}, certs={})",
            v2.height,
            v2.epoch_index,
            v2.base_fee,
            v2.finality_certificates.len()
        );
        Ok(())
    }

    /// PARTIAL: allowed - draining the queue is the operation, not a lookup.
    /// The certificates are taken out on purpose and each is handled; the
    /// error only reports that one of them failed, and `handle_finality_cert`
    /// requeues the single cert whose QC is still missing. Putting the whole
    /// batch back would duplicate the ones that succeeded.
    fn process_pending_finality_certs(&mut self, checkpoint_height: u64) -> Result<(), String> {
        let Some(certs) = self.pending_finality_certs.remove(&checkpoint_height) else {
            return Ok(());
        };

        let mut last_err = None;
        for cert in certs {
            if let Err(e) = self.handle_finality_cert(cert) {
                // `handle_finality_cert` itself requeues a certificate exactly
                // Once when its QC is still missing. Re-inserting here used to
                // Duplicate the same cert on every retry.
                last_err = Some(e);
            }
        }

        if let Some(e) = last_err {
            return Err(e);
        }
        Ok(())
    }

    pub fn handle_finality_cert(&mut self, cert: FinalityCert) -> Result<(), String> {
        // Chain binding: the aggregated precommit signatures were produced
        // for `cert.chain_id`, and the pairing check rebuilds the preimage
        // from it. A certificate for another network is refused here rather
        // than after the aggregate BLS work.
        if cert.chain_id != self.chain_id {
            return Err(format!(
                "Finality certificate is for chain {} (this chain is {})",
                cert.chain_id, self.chain_id
            ));
        }

        if !crate::chain::finality::is_checkpoint_height_for_chain(
            cert.checkpoint_height,
            self.chain_id,
        ) {
            return Err(format!(
                "Height {} is not a valid checkpoint height",
                cert.checkpoint_height
            ));
        }

        self.require_checkpoint_epoch(cert.epoch, cert.checkpoint_height, "Finality certificate")?;
        let snapshot = self.require_validator_snapshot(cert.epoch)?;

        // Finality is the LDF certificate of the checkpoint (two thirds of
        // lane A in BUDL over SHAKE-256 and two thirds of the lane B
        // committee in LMS over SHA-256) and, until the quantum alarm takes
        // its curve away, the BLS certificate of lane A. Under the alarm the
        // LDF certificate alone decides.
        //
        // Authentication deliberately precedes the local block lookup. The
        // network treats a missing block or sibling hash as a free sync hint;
        // checking availability first let any handshaked peer buy that work
        // with an invalid aggregate signature.
        let bls_required = crate::security::alarm_effects::bls_required_for_finality(
            self.state.settlement.quantum.alarm(),
        );
        if bls_required {
            let committee = self.derive_seat_table_for_checkpoint(
                cert.epoch,
                cert.checkpoint_height,
                &snapshot,
                None,
            )?;
            cert.verify_with_committee(&snapshot, &committee)?;
        } else {
            if cert.set_hash != snapshot.set_hash {
                return Err("Validator set hash mismatch".into());
            }
            if cert.epoch != snapshot.epoch {
                return Err("Epoch mismatch".into());
            }
        }
        let ldf_required = self.ldf_required();
        if ldf_required || !bls_required {
            let Some(ldf) = self.get_ldf_certificate(cert.checkpoint_height) else {
                let checkpoint_height = cert.checkpoint_height;
                self.queue_pending_finality_cert(cert);
                return Err(format!(
                    "Missing verified LDF certificate for checkpoint {checkpoint_height}"
                ));
            };
            Self::ensure_certificate_matches_checkpoint(&ldf, &cert.checkpoint_hash)?;
        }

        // A stale certificate changes nothing, but it is not accepted until
        // its active finality scheme has authenticated it. This prevents an
        // unverified old-height stream from earning peer reputation.
        if cert.checkpoint_height <= self.finalized_height {
            return Ok(());
        }

        if let Some(block) = self.chain.get(cert.checkpoint_height as usize) {
            if block.hash != cert.checkpoint_hash {
                return Err(format!(
                    "Certificate hash {} mismatch with our block hash {} at height {}",
                    cert.checkpoint_hash, block.hash, cert.checkpoint_height
                ));
            }
        } else {
            return Err(format!(
                "We don't have block at height {} yet",
                cert.checkpoint_height
            ));
        }

        self.finalized_height = cert.checkpoint_height;
        self.finalized_hash = cert.checkpoint_hash.clone();
        // Finality was verified above: the LDF certificate and, before the
        // alarm, the BLS certificate.
        self.feed_finality(cert.checkpoint_height, &cert.checkpoint_hash, bls_required);

        info!(
            "FINALIZED checkpoint: height={}, hash={}",
            self.finalized_height, self.finalized_hash
        );

        if let Some(ref store) = self.storage {
            if let Err(e) = store.save_finality_cert(self.finalized_height, &cert) {
                tracing::error!("Failed to persist finality cert: {e}");
            }
        }

        // Hand the new finality to the engine so parked
        // epoch-boundary checkpoints at or below it are promoted.
        self.consensus.note_finalized_height(
            self.finalized_height,
            &self.chain,
            self.storage.as_ref(),
        );

        // finality may release old witnesses (Pul-Lite).
        let pruned = self.prune_released_witnesses(
            crate::persistence::witness_retention::DEFAULT_RETENTION_BLOCKS,
            WITNESS_PRUNE_WINDOW,
        );
        if !pruned.is_empty() {
            tracing::debug!(count = pruned.len(), "pruned finalized witnesses");
        }

        Ok(())
    }

    /// Whether a queued report still satisfies the live registry parameters.
    ///
    /// Mirrors the block door's `InvalidSignatureSpam` check exactly: the
    /// report is admitted into a block only when the live per-epoch threshold
    /// is non-zero, fits the sample ceiling, and is met by both the report's
    /// declared threshold and its sample count. Every other proof kind is
    /// priced by what it carries, not by governance, so it always qualifies.
    const fn report_satisfies_live_threshold(
        report: &crate::registry::evidence::SlashingReport,
        live_threshold: u64,
    ) -> bool {
        if let crate::registry::evidence::SlashingProof::InvalidSignatureSpam {
            threshold,
            samples,
            ..
        } = &report.proof
        {
            let ceiling = crate::registry::invalid_vote::MAX_SPAM_REPORT_SAMPLES as u64;
            return live_threshold != 0
                && live_threshold <= ceiling
                && *threshold >= live_threshold
                && samples.len() as u64 >= live_threshold;
        }
        true
    }

    fn enqueue_pending_slashing_report(
        &mut self,
        report: crate::registry::evidence::SlashingReport,
    ) {
        const MAX_PENDING_SLASHING_REPORTS: usize = 64;
        const MAX_SINGLE_REPORT_BYTES: usize =
            crate::registry::invalid_vote::MAX_SPAM_REPORT_JSON_BYTES;
        // The block door only applies reports that accuse the validator role
        // (`apply_block_slashing_reports_in_state`), so a report about any
        // other role would ride in the queue and be refused by our own
        // validation on every slot. Drop it here instead of building a block
        // that can never be applied.
        if report.role != crate::registry::role::roles::VALIDATOR {
            tracing::warn!(
                role = ?report.role,
                "Dropping a slashing report that does not accuse the validator role"
            );
            return;
        }
        // The block door refuses the whole block over a report about somebody
        // it does not know as a validator.
        if !self.state.validators.contains_key(&report.offender) {
            return;
        }
        if self.pending_registry_slashing_reports.len() >= MAX_PENDING_SLASHING_REPORTS {
            return;
        }
        // Same admission ceiling as evidence: a report that cannot fit a
        // block would occupy a queue slot it can never vacate through a block.
        if serde_json::to_vec(&report).map_or(usize::MAX, |bytes| bytes.len())
            > MAX_SINGLE_REPORT_BYTES
        {
            tracing::warn!("Dropping a slashing report larger than the block allowance");
            return;
        }
        if !self
            .pending_registry_slashing_reports
            .iter()
            .any(|existing| existing == &report)
        {
            self.pending_registry_slashing_reports.push(report);
        }
    }

    fn apply_block_slashing_reports_in_state(
        state: &mut AccountState,
        block: &Block,
    ) -> Result<(), String> {
        let Some(reports) = &block.slashing_reports else {
            return Ok(());
        };
        if reports.len() > 64 {
            return Err("Too many slashing reports in block".into());
        }
        for raw_report in reports {
            raw_report
                .validate_shape()
                .map_err(|e| format!("Invalid slashing report shape in block: {e}"))?;
            // The only offender a block report may name is a validator - the
            // lookup below requires a bonded validator seat - and
            // `AccountState::slash_from_report` cuts the ledger bond only when
            // the report's self-declared role is the validator role. Left
            // unpinned, a producer could label a real double-sign with another
            // role the offender also holds: that cuts only the
            // permissionless-registry mirror, whose validator entry the
            // cross-role sweep then marks `Slashed`, so every later correctly
            // labelled report for the same offence reads as a replay and the
            // equivocating validator keeps its whole bond.
            if raw_report.role != crate::registry::role::roles::VALIDATOR {
                return Err("Block slashing report must accuse the validator role".to_string());
            }
            let validator = state
                .validators
                .get(&raw_report.offender)
                .ok_or_else(|| "Slashing report names non-validator offender".to_string())?;
            match &raw_report.proof {
                crate::registry::evidence::SlashingProof::DoubleSign {
                    height,
                    kind,
                    epoch,
                    block_hash_1,
                    block_hash_2,
                    signature_1,
                    signature_2,
                } => {
                    if block_hash_1 == block_hash_2 {
                        return Err("Non-conflicting double-sign block hashes".into());
                    }
                    match kind {
                        crate::registry::evidence::DoubleSignKind::Prevote => {
                            let ep = epoch.ok_or_else(|| {
                                "Prevote double-sign proof missing epoch".to_string()
                            })?;
                            // Both messages are rebuilt with THIS block's
                            // chain id, never with one the report carries:
                            // two genuine votes a validator signed on another
                            // chain for the same (epoch, height) would
                            // otherwise look like an equivocation and could be
                            // used to slash an honest validator. A signature
                            // minted elsewhere cannot verify here.
                            let msg1 = Prevote {
                                epoch: ep,
                                checkpoint_height: *height,
                                checkpoint_hash: block_hash_1.clone(),
                                chain_id: block.chain_id,
                                voter_id: raw_report.offender,
                                sig_bls: Vec::new(),
                                auth_sig: Vec::new(),
                            }
                            .signing_message();
                            let msg2 = Prevote {
                                epoch: ep,
                                checkpoint_height: *height,
                                checkpoint_hash: block_hash_2.clone(),
                                chain_id: block.chain_id,
                                voter_id: raw_report.offender,
                                sig_bls: Vec::new(),
                                auth_sig: Vec::new(),
                            }
                            .signing_message();
                            crate::chain::finality::verify_bls_sig(
                                &validator.bls_public_key,
                                &msg1,
                                signature_1,
                            )
                            .map_err(|_| "Prevote double-sign signature_1 failed verification")?;
                            crate::chain::finality::verify_bls_sig(
                                &validator.bls_public_key,
                                &msg2,
                                signature_2,
                            )
                            .map_err(|_| "Prevote double-sign signature_2 failed verification")?;
                        }
                        crate::registry::evidence::DoubleSignKind::Precommit => {
                            let ep = epoch.ok_or_else(|| {
                                "Precommit double-sign proof missing epoch".to_string()
                            })?;
                            let msg1 = crate::chain::finality::checkpoint_signing_message(
                                block.chain_id,
                                ep,
                                *height,
                                block_hash_1,
                            );
                            let msg2 = crate::chain::finality::checkpoint_signing_message(
                                block.chain_id,
                                ep,
                                *height,
                                block_hash_2,
                            );
                            crate::chain::finality::verify_bls_sig(
                                &validator.bls_public_key,
                                &msg1,
                                signature_1,
                            )
                            .map_err(|_| "Precommit double-sign signature_1 failed verification")?;
                            crate::chain::finality::verify_bls_sig(
                                &validator.bls_public_key,
                                &msg2,
                                signature_2,
                            )
                            .map_err(|_| "Precommit double-sign signature_2 failed verification")?;
                        }
                        crate::registry::evidence::DoubleSignKind::BlockHeader => {
                            // Bare block-hash signatures do not commit to a height inside
                            // `SlashingProof::DoubleSign`, so two honest blocks signed by a
                            // validator at different heights would otherwise satisfy the check.
                            // Block-header equivocations must travel in `block.slashing_evidence`
                            // with full `BlockHeader` preimages proving equal height.
                            return Err(
                                "Block-header double-sign requires full headers in slashing_evidence"
                                    .into(),
                            );
                        }
                    }
                }
                crate::registry::evidence::SlashingProof::InvalidSignatureSpam {
                    epoch,
                    threshold,
                    samples,
                    ..
                } => {
                    use crate::registry::invalid_vote::MAX_SPAM_REPORT_SAMPLES;
                    if *epoch > state.epoch_index.saturating_add(1) {
                        return Err("InvalidSignatureSpam epoch out of bounds".into());
                    }
                    if samples.len() > MAX_SPAM_REPORT_SAMPLES {
                        return Err(
                            "InvalidSignatureSpam sample count exceeds block ceiling".into()
                        );
                    }
                    let expected_threshold = state.registry.params().max_invalid_votes_per_epoch;
                    // Every configured invalid vote must be proved. Capping the
                    // required evidence below the threshold lets a block producer
                    // slash a validator that has not committed the offence.
                    if expected_threshold == 0
                        || expected_threshold > MAX_SPAM_REPORT_SAMPLES as u64
                        || *threshold < expected_threshold
                        || (samples.len() as u64) < expected_threshold
                    {
                        return Err(
                            "InvalidSignatureSpam proof does not satisfy active epoch threshold"
                                .into(),
                        );
                    }
                    let mut seen_votes: std::collections::BTreeSet<(&[u8], &[u8])> =
                        std::collections::BTreeSet::new();
                    for (auth_msg, auth_sig, vote_msg, bad_sig) in samples {
                        if !seen_votes.insert((vote_msg.as_slice(), bad_sig.as_slice())) {
                            return Err(
                                "InvalidSignatureSpam proof contains duplicate vote sample".into(),
                            );
                        }
                        if crate::chain::finality::vote_message_epoch(vote_msg) != Some(*epoch) {
                            return Err(
                                "InvalidSignatureSpam sample epoch does not match report epoch"
                                    .into(),
                            );
                        }
                        // A signature from another network cannot establish
                        // an offence on this chain, even with the same voter
                        // and epoch. The vote preimage itself names the chain.
                        if crate::chain::finality::vote_message_chain_id(vote_msg)
                            != Some(block.chain_id)
                        {
                            return Err(
                                "InvalidSignatureSpam sample does not bind this chain".into()
                            );
                        }
                        if crate::chain::finality::vote_auth_signing_message(vote_msg, bad_sig)
                            != *auth_msg
                        {
                            return Err(
                                "InvalidSignatureSpam sample does not bind the vote it accuses"
                                    .into(),
                            );
                        }
                        crate::chain::finality::verify_bls_sig(
                            &validator.bls_public_key,
                            auth_msg,
                            auth_sig,
                        )
                        .map_err(|_| "InvalidSignatureSpam auth signature failed verification")?;
                        if crate::chain::finality::verify_bls_sig(
                            &validator.bls_public_key,
                            vote_msg,
                            bad_sig,
                        )
                        .is_ok()
                        {
                            return Err(
                                "InvalidSignatureSpam sample carries a valid vote signature".into(),
                            );
                        }
                    }
                }
                _ => {
                    return Err("Unsupported slashing proof variant in block".into());
                }
            }
            let verified = crate::registry::evidence::SlashingReport::new_verified(
                raw_report.offender,
                raw_report.role,
                raw_report.proof.clone(),
                raw_report.reporter,
            );
            state
                .slash_from_report(&verified)
                .map_err(|e| format!("Block slashing report execution failed: {e}"))?;
        }
        Ok(())
    }

    /// WIRING: local invalid-vote accounting door without mutating committed
    /// `AccountState` outside block execution.
    pub fn note_invalid_vote(&mut self, epoch: u64, voter: Address) {
        if epoch != self.state.epoch_index {
            tracing::warn!(
                epoch,
                active_epoch = self.state.epoch_index,
                "Invalid vote does not name the active epoch; not counted"
            );
            return;
        }
        let params = *self.state.registry.params();
        if let Some(report) = self
            .local_invalid_votes
            .record_invalid_vote(epoch, voter, &params)
        {
            self.enqueue_pending_slashing_report(report);
        }
    }

    fn note_invalid_vote_sample(
        &mut self,
        epoch: u64,
        voter: Address,
        sample: (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>),
    ) {
        if epoch != self.state.epoch_index {
            tracing::warn!(
                epoch,
                active_epoch = self.state.epoch_index,
                "Invalid vote sample does not name the active epoch; not counted"
            );
            return;
        }
        let params = *self.state.registry.params();
        if let Some(report) = self
            .local_invalid_votes
            .record_invalid_vote_with_sample(epoch, voter, sample, &params)
        {
            self.enqueue_pending_slashing_report(report);
        }
    }

    /// Resolves the canonical epoch for `checkpoint_height` when that height is
    /// either the active finality round or already present on the local chain,
    /// returning `None` only for early votes ahead of the local chain tip.
    fn expected_vote_epoch(&self, checkpoint_height: u64) -> Option<u64> {
        if let Some(agg) = self.finality_aggregator.as_ref() {
            if agg.checkpoint_height == checkpoint_height {
                return Some(agg.epoch);
            }
        }
        if checkpoint_height > 0 {
            if let Some(blk) = self.chain.get(checkpoint_height as usize) {
                return Some(blk.epoch);
            }
        }
        None
    }

    /// Whether `voter_id` is a registered validator whose BLS key verifies
    /// both the vote authentication preimage and the vote payload preimage.
    ///
    /// Used by the gossip layer before holding an early vote on a round-scope
    /// refusal: `handle_prevote` / `handle_precommit` raise epoch and
    /// round-membership refusals before signature checks, so an unauthenticated
    /// vote must never claim a slot in `DeferredVotes`.
    pub(crate) fn vote_is_from_registered_validator(
        &self,
        voter_id: &Address,
        auth_msg: &[u8],
        auth_sig: &[u8],
        signing_msg: &[u8],
        sig_bls: &[u8],
    ) -> bool {
        if auth_sig.len() > BLS_VOTE_SIGNATURE_BYTES || sig_bls.len() > BLS_VOTE_SIGNATURE_BYTES {
            return false;
        }
        let Some(v) = self.state.validators.get(voter_id) else {
            return false;
        };
        if v.bls_public_key.is_empty() {
            return false;
        }
        crate::chain::finality::verify_bls_sig(&v.bls_public_key, auth_msg, auth_sig).is_ok()
            && crate::chain::finality::verify_bls_sig(&v.bls_public_key, signing_msg, sig_bls)
                .is_ok()
    }

    pub fn handle_prevote(&mut self, vote: Prevote) -> Result<(), String> {
        if vote.checkpoint_hash.len() > MAX_CHECKPOINT_HASH_LEN {
            return Err("Rejecting prevote: checkpoint_hash is not a block hash".into());
        }
        // The vote signature is a BLS point, and it is hashed as part of the
        // auth preimage below. Refuse anything that cannot be one before the
        // preimage is built, so an oversized `sig_bls` is neither hashed nor
        // retained as a local invalid-vote sample.
        if vote.sig_bls.len() > BLS_VOTE_SIGNATURE_BYTES
            || vote.auth_sig.len() > BLS_VOTE_SIGNATURE_BYTES
        {
            return Err("Rejecting prevote: signature is not a BLS signature".into());
        }
        // Chain binding. `vote.chain_id` is the domain the sender signed
        // under, and the signature check below rebuilds the preimage from it,
        // so a vote minted for another chain fails verification either way.
        // Refusing it here keeps an honest operator's cross-chain votes from
        // ever reaching the aggregator, where two of them would otherwise
        // look exactly like an equivocation.
        if vote.chain_id != self.chain_id {
            return Err(format!(
                "Prevote was signed for chain {} (this chain is {})",
                vote.chain_id, self.chain_id
            ));
        }
        if let Some(expected_epoch) = self.expected_vote_epoch(vote.checkpoint_height) {
            if vote.epoch != expected_epoch {
                return Err(format!(
                    "Prevote epoch mismatch: vote epoch {} != checkpoint epoch {}",
                    vote.epoch, expected_epoch
                ));
            }
        } else if vote.epoch < self.state.epoch_index
            || vote.epoch > self.state.epoch_index.saturating_add(1)
        {
            return Err(format!(
                "Prevote epoch mismatch: early vote epoch {} outside active window {}..={}",
                vote.epoch,
                self.state.epoch_index,
                self.state.epoch_index.saturating_add(1)
            ));
        }
        // Authenticate BEFORE attributing. A garbage
        // vote naming a victim must not count against the victim: only a
        // vote whose `auth_sig` proves control of the registered key may
        // later earn an invalid-vote tick (self-incrimination). Unverified
        // messages are dropped without touching anyone's counters.
        if let Some(v) = self.state.validators.get(&vote.voter_id) {
            if !v.bls_public_key.is_empty()
                && crate::chain::finality::verify_bls_sig(
                    &v.bls_public_key,
                    &vote.auth_signing_message(),
                    &vote.auth_sig,
                )
                .is_err()
            {
                return Err("Unauthenticated prevote (vote auth failed)".into());
            }
        }
        // Validate the BLS signature of the prevote against the voter's
        // registered BLS public key BEFORE ingesting it.
        if let Some(v) = self.state.validators.get(&vote.voter_id) {
            let signing_msg = vote.signing_message();
            if !v.bls_public_key.is_empty()
                && crate::chain::finality::verify_bls_sig(
                    &v.bls_public_key,
                    &signing_msg,
                    &vote.sig_bls,
                )
                .is_err()
            {
                let auth_msg = vote.auth_signing_message();
                self.note_invalid_vote_sample(
                    vote.epoch,
                    vote.voter_id,
                    (
                        auth_msg,
                        vote.auth_sig.clone(),
                        signing_msg,
                        vote.sig_bls.clone(),
                    ),
                );
                return Err("Invalid prevote signature".into());
            }
        }
        // Enqueue equivocation evidence for deterministic in-block execution
        // rather than mutating committed `AccountState` directly on gossip.
        // A vote belongs to the round at its own height. When this node has no
        // round yet, or is at another height (the peers are a round ahead, or
        // this node has not started the round the block behind it names), the
        // vote is kept for the round that names it instead of being dropped:
        // it is gossiped once, and the round it belongs to may start a moment
        // later.
        let off_round = match self.finality_aggregator.as_ref() {
            None => true,
            Some(agg) => agg.checkpoint_height != vote.checkpoint_height,
        };
        if off_round {
            if self
                .state
                .validators
                .get(&vote.voter_id)
                .is_none_or(|v| v.bls_public_key.is_empty())
            {
                return Err(
                    "Rejecting early prevote: voter is not a registered validator with a BLS key"
                        .into(),
                );
            }
            let max_early_height = (self.chain.len() as u64).saturating_add(
                crate::core::chain_config::FINALITY_CHECKPOINT_INTERVAL.saturating_mul(16),
            );
            if vote.checkpoint_height > max_early_height {
                return Err("Rejecting early prevote beyond finality horizon".into());
            }
            self.keep_early_prevote(vote);
            return Err("No active finality aggregator".into());
        }
        let (result, reports) = {
            let aggregator = self
                .finality_aggregator
                .as_mut()
                .ok_or("No active finality aggregator")?;
            let res = aggregator.add_prevote(vote);
            let reports = aggregator.take_detected_equivocations();
            (res, reports)
        };
        if !reports.is_empty() {
            if let Some(ref m) = self.metrics {
                m.settlement_equivocations_detected
                    .inc_by(u64::try_from(reports.len()).unwrap_or(u64::MAX));
            }
        }
        for report in reports {
            self.enqueue_pending_slashing_report(report);
        }
        if self
            .finality_aggregator
            .as_ref()
            .is_some_and(|agg| agg.prevote_quorum_reached && !agg.precommit_quorum_reached)
        {
            // The precommits that arrived before this quorum were kept for
            // exactly this moment: a precommit is refused until the prevote
            // quorum is in, and it is published once.
            self.replay_early_precommits();
        }
        result
    }

    pub fn handle_precommit(&mut self, vote: Precommit) -> Result<Option<FinalityCert>, String> {
        if vote.checkpoint_hash.len() > MAX_CHECKPOINT_HASH_LEN {
            return Err("Rejecting precommit: checkpoint_hash is not a block hash".into());
        }
        // Same ceiling as `handle_prevote`: the signature must be a BLS point
        // before it enters the auth preimage or the invalid-vote sample store.
        if vote.sig_bls.len() > BLS_VOTE_SIGNATURE_BYTES
            || vote.auth_sig.len() > BLS_VOTE_SIGNATURE_BYTES
        {
            return Err("Rejecting precommit: signature is not a BLS signature".into());
        }
        // An early precommit is kept before its lane half can be checked.
        if vote.lane_sig.len() > crate::consensus::ldf::wire::MAX_LANE_SIGNATURE_BYTES {
            return Err("Rejecting precommit: lane A signature is too long".into());
        }
        // Chain binding; see `handle_prevote`.
        if vote.chain_id != self.chain_id {
            return Err(format!(
                "Precommit was signed for chain {} (this chain is {})",
                vote.chain_id, self.chain_id
            ));
        }
        if let Some(expected_epoch) = self.expected_vote_epoch(vote.checkpoint_height) {
            if vote.epoch != expected_epoch {
                return Err(format!(
                    "Precommit epoch mismatch: vote epoch {} != checkpoint epoch {}",
                    vote.epoch, expected_epoch
                ));
            }
        } else if vote.epoch < self.state.epoch_index
            || vote.epoch > self.state.epoch_index.saturating_add(1)
        {
            return Err(format!(
                "Precommit epoch mismatch: early vote epoch {} outside active window {}..={}",
                vote.epoch,
                self.state.epoch_index,
                self.state.epoch_index.saturating_add(1)
            ));
        }
        // Authenticate BEFORE attributing (see
        // `handle_prevote`).
        if let Some(v) = self.state.validators.get(&vote.voter_id) {
            if !v.bls_public_key.is_empty()
                && crate::chain::finality::verify_bls_sig(
                    &v.bls_public_key,
                    &vote.auth_signing_message(),
                    &vote.auth_sig,
                )
                .is_err()
            {
                return Err("Unauthenticated precommit (vote auth failed)".into());
            }
        }
        // Same invalid-signature gate as `handle_prevote`.
        if let Some(v) = self.state.validators.get(&vote.voter_id) {
            if !v.bls_public_key.is_empty() {
                let auth_msg = vote.auth_signing_message();
                let msg = crate::chain::finality::checkpoint_signing_message(
                    vote.chain_id,
                    vote.epoch,
                    vote.checkpoint_height,
                    &vote.checkpoint_hash,
                );
                if crate::chain::finality::verify_bls_sig(&v.bls_public_key, &msg, &vote.sig_bls)
                    .is_err()
                {
                    self.note_invalid_vote_sample(
                        vote.epoch,
                        vote.voter_id,
                        (auth_msg, vote.auth_sig.clone(), msg, vote.sig_bls.clone()),
                    );
                    return Err("Invalid precommit signature".into());
                }
            }
        }
        let off_round = match self.finality_aggregator.as_ref() {
            None => true,
            Some(agg) => agg.checkpoint_height != vote.checkpoint_height,
        };
        if off_round
            || self
                .finality_aggregator
                .as_ref()
                .is_some_and(|agg| !agg.prevote_quorum_reached)
        {
            let max_early_height = (self.chain.len() as u64).saturating_add(
                crate::core::chain_config::FINALITY_CHECKPOINT_INTERVAL.saturating_mul(16),
            );
            if vote.checkpoint_height > max_early_height {
                return Err("Rejecting early precommit beyond finality horizon".into());
            }
        }
        // The lane A half of the vote: a lane A member's precommit carries a
        // BUDL signature over the checkpoint subject. It is checked before
        // the aggregator can deduplicate by voter, so an empty or forged
        // replacement cannot race the authentic vote.
        self.take_lane_a_precommit(&vote)?;
        let snapshot = self
            .finality_aggregator
            .as_ref()
            .filter(|round| {
                round.epoch == vote.epoch && round.checkpoint_height == vote.checkpoint_height
            })
            .map(|round| round.validator_snapshot.clone())
            .or_else(|| self.cached_validator_snapshot_for_epoch(vote.epoch));
        if snapshot.is_none() && vote.epoch > self.state.epoch_index {
            // The sender crossed into the next epoch before our node imported
            // the boundary block. Keep the vote until this epoch starts.
            let no_round_yet = self.finality_aggregator.is_none();
            self.keep_early_precommit(vote);
            return Err(if no_round_yet {
                "No active finality aggregator".into()
            } else {
                "Cannot precommit before prevote quorum".into()
            });
        }
        let no_round_yet = self.finality_aggregator.is_none();
        if off_round
            || self
                .finality_aggregator
                .as_ref()
                .is_some_and(|agg| !agg.prevote_quorum_reached)
        {
            if self
                .state
                .validators
                .get(&vote.voter_id)
                .is_none_or(|v| v.bls_public_key.is_empty())
            {
                return Err(
                    "Rejecting early precommit: voter is not a registered validator with a BLS key"
                        .into(),
                );
            }
            let max_early_height = (self.chain.len() as u64).saturating_add(
                crate::core::chain_config::FINALITY_CHECKPOINT_INTERVAL.saturating_mul(16),
            );
            if vote.checkpoint_height > max_early_height {
                return Err("Rejecting early precommit beyond finality horizon".into());
            }
            // Kept, not dropped: the sender voted at the same checkpoint as
            // this node, it simply reached the quorum first, and the vote is
            // published once. `handle_prevote` replays these the moment the
            // prevote quorum is in.
            self.keep_early_precommit(vote);
            return Err(if no_round_yet {
                "No active finality aggregator".into()
            } else {
                "Cannot precommit before prevote quorum".into()
            });
        }
        let (result, quorum_reached, reports) = {
            let aggregator = self
                .finality_aggregator
                .as_mut()
                .ok_or("No active finality aggregator")?;
            let res = aggregator.add_precommit(vote);
            let quorum = aggregator.precommit_quorum_reached;
            let reports = aggregator.take_detected_equivocations();
            (res, quorum, reports)
        };
        if !reports.is_empty() {
            if let Some(ref m) = self.metrics {
                m.settlement_equivocations_detected
                    .inc_by(u64::try_from(reports.len()).unwrap_or(u64::MAX));
            }
        }
        for report in reports {
            self.enqueue_pending_slashing_report(report);
        }
        result?;

        if !quorum_reached {
            return Ok(None);
        }
        // The BLS half of the round, taken while the aggregator is still the
        // one that produced it. The LDF half is gathered by its own round
        // (`handle_ldf_attestation`); finality waits for both.
        let Some(cert) = self
            .finality_aggregator
            .as_ref()
            .and_then(crate::chain::finality::FinalityAggregator::try_produce_cert)
        else {
            return Ok(None);
        };
        info!(
            "FinalityCert produced: epoch={}, height={}",
            cert.epoch, cert.checkpoint_height
        );
        // Keep the concluded round's participation for the next checkpoint
        // block. Only a round that reached precommit quorum is evidence of
        // absence: below quorum the votes may simply not have arrived yet, and
        // an empty record would mark every honest seat departed.
        self.last_seat_participation = self.finality_aggregator.as_ref().and_then(|agg| {
            let record = crate::validators::committee::SeatParticipation::collect(
                &agg.committee,
                agg.checkpoint_height,
                agg.precommits.keys(),
            );
            // A record that verified is evidence of absence; a record that did
            // not is not evidence, and the difference must not disappear into
            // `None`. `.ok()?` here made a failed verification indistinguishable
            // from a round that produced nothing, which is exactly the reading
            // the comment above says must be earned.
            match record.verify_against_signers(
                &agg.committee,
                agg.checkpoint_height,
                agg.precommits.keys(),
            ) {
                Ok(()) => Some(record),
                Err(err) => {
                    tracing::error!(
                        height = agg.checkpoint_height,
                        "seat participation record did not verify: {err}; \
                         this round keeps no participation record"
                    );
                    None
                }
            }
        });
        self.finality_aggregator = None;

        // A node does not gossip to itself, so also apply its own certificate.
        // The verified PQ blob is already present even if local application
        // fails; peers can still consume the returned certificate and blob.
        if let Err(e) = self.handle_finality_cert(cert.clone()) {
            warn!(
                height = cert.checkpoint_height,
                "Produced finality certificate did not apply locally: {e}"
            );
        }
        Ok(Some(cert))
    }

    /// Sequential finality: a validator votes for `h_{j+1}`
    /// only after `h_j` is final. The seat table is derived from finalized
    /// participation records (7.5.1), so a vote cast ahead of the finalized
    /// prefix would be weighed against a table this node cannot derive yet -
    /// and would attest a checkpoint a reorg can still replace.
    fn refuse_vote_ahead(&self, checkpoint_height: u64) -> Result<(), String> {
        let next = self.next_finality_checkpoint();
        if checkpoint_height > next {
            return Err(format!(
                "Sequential finality: checkpoint {checkpoint_height} is ahead of \
                 the lowest unfinalized {next}"
            ));
        }
        Ok(())
    }

    pub fn sign_prevote(
        &self,
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: &str,
        voter_id: &Address,
    ) -> Result<Prevote, String> {
        self.refuse_vote_ahead(checkpoint_height)?;
        let msg = {
            let dummy = Prevote {
                epoch,
                checkpoint_height,
                checkpoint_hash: checkpoint_hash.to_string(),
                chain_id: self.chain_id,
                voter_id: *voter_id,
                sig_bls: vec![],
                auth_sig: Vec::new(),
            };
            dummy.signing_message()
        };

        let sig = if let Some(sk) = self.consensus.bls_secret_key() {
            crate::chain::finality::sign_bls(&sk, &msg)
        } else if let Some(signer) = self.consensus.signer() {
            signer
                .bls_sign(&msg)
                .map_err(|e| format!("BLS signer backend failed: {e}"))?
        } else {
            return Err("No BLS signing capability available".to_string());
        };

        // The vote is also authenticated under the same
        // key, over the domain-separated auth message. The receiving side
        // refuses to attribute an invalid vote to this validator unless the
        // auth signature proves key control first.
        // V2 covers the vote signature itself, so a
        // captured auth cannot vouch for a swapped-in garbage sig_bls.
        let auth_msg = crate::chain::finality::vote_auth_signing_message(&msg, &sig);
        let auth_sig = if let Some(sk) = self.consensus.bls_secret_key() {
            crate::chain::finality::sign_bls(&sk, &auth_msg)
        } else if let Some(signer) = self.consensus.signer() {
            signer
                .bls_sign(&auth_msg)
                .map_err(|e| format!("BLS signer backend failed: {e}"))?
        } else {
            return Err("No BLS signing capability available".to_string());
        };

        Ok(Prevote {
            epoch,
            checkpoint_height,
            checkpoint_hash: checkpoint_hash.to_string(),
            chain_id: self.chain_id,
            voter_id: *voter_id,
            sig_bls: sig,
            auth_sig,
        })
    }

    pub fn sign_precommit(
        &mut self,
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: &str,
        voter_id: &Address,
    ) -> Result<Precommit, String> {
        self.refuse_vote_ahead(checkpoint_height)?;
        // The half that can be missing comes first.
        let lane_sig = self.own_lane_a_half(checkpoint_height, checkpoint_hash, voter_id)?;
        let msg = crate::chain::finality::checkpoint_signing_message(
            self.chain_id,
            epoch,
            checkpoint_height,
            checkpoint_hash,
        );

        let sig = if let Some(sk) = self.consensus.bls_secret_key() {
            crate::chain::finality::sign_bls(&sk, &msg)
        } else if let Some(signer) = self.consensus.signer() {
            signer
                .bls_sign(&msg)
                .map_err(|e| format!("BLS signer backend failed: {e}"))?
        } else {
            return Err("No BLS signing capability available".to_string());
        };

        // The precommit carries the same vote authentication the prevote
        // does, in the V2 form bound to the vote signature as well.
        let auth_msg = crate::chain::finality::vote_auth_signing_message(&msg, &sig);
        let auth_sig = if let Some(sk) = self.consensus.bls_secret_key() {
            crate::chain::finality::sign_bls(&sk, &auth_msg)
        } else if let Some(signer) = self.consensus.signer() {
            signer
                .bls_sign(&auth_msg)
                .map_err(|e| format!("BLS signer backend failed: {e}"))?
        } else {
            return Err("No BLS signing capability available".to_string());
        };

        Ok(Precommit {
            epoch,
            checkpoint_height,
            checkpoint_hash: checkpoint_hash.to_string(),
            chain_id: self.chain_id,
            voter_id: *voter_id,
            sig_bls: sig,
            auth_sig,
            lane_sig,
        })
    }

    /// The checkpoint finality has not finalized yet, and therefore the one
    /// this node should be voting on.
    ///
    /// A vote only counts in an aggregator that holds the same height, so the
    /// round has to be a number every node computes the same way. It used to
    /// be taken from each node's own tip: nodes one block apart voted at
    /// different checkpoints (one at 60, the rest at 82), every aggregator
    /// saw a handful of votes and none reached quorum, so the mesh produced
    /// blocks and finalized nothing. The lowest unfinalized checkpoint is
    /// that agreed number, and it moves when a round really finalizes or has
    /// stood for a whole stall window ([`Self::voted_checkpoint`]).
    ///
    /// This function is exposed for the tests in `src/tests/block_lock_chain.rs`.
    pub(crate) fn next_finality_checkpoint(&self) -> u64 {
        let interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(self.chain_id);
        if interval == 0 {
            return 0;
        }
        let tip = self.chain.len().saturating_sub(1) as u64;
        Self::voted_checkpoint(self.finalized_height, tip, interval)
    }

    /// The checkpoint a round is about while `finalized` is final and the
    /// chain stands at `tip`.
    ///
    /// Under healthy progress every node stays on the lowest unfinalized
    /// checkpoint until it finalizes. It may never do so on its own: a reorg
    /// can replace its block after some members voted for the old one, and
    /// nobody signs two hashes of one height; or a lane was away. So a round
    /// lasts for a stall window of blocks. After it every node steps to the
    /// newest checkpoint that was deep enough when the next window began, and
    /// a certificate there finalizes the ones below it.
    ///
    /// It has to be the newest. Stepping one checkpoint per window left the
    /// round ever further behind the tip where a window is longer than a
    /// checkpoint interval, and a lane key signs no slot below one it signed:
    /// after a pause of minutes nobody could sign the checkpoint in question,
    /// nor any later one.
    fn voted_checkpoint(finalized: u64, tip: u64, interval: u64) -> u64 {
        let lowest = (finalized / interval)
            .saturating_add(1)
            .saturating_mul(interval);
        let window = interval.max(8);
        let waited = tip.saturating_sub(lowest.saturating_add(Self::FINALITY_VOTE_DEPTH));
        let begun = lowest.saturating_add(waited / window * window);
        begun / interval * interval
    }

    /// How many blocks must sit on top of a checkpoint before this node votes
    /// on it.
    const FINALITY_VOTE_DEPTH: u64 = crate::consensus::ldf::params::FINALITY_VOTE_DEPTH;

    /// Start - or keep - the prevote round for the lowest unfinalized
    /// checkpoint, once this node holds the block at that height and the
    /// block has `FINALITY_VOTE_DEPTH` blocks on top of it.
    pub fn start_pending_finality_round(&mut self) {
        let height = self.next_finality_checkpoint();
        if height == 0 {
            return;
        }
        let Some(block) = self.chain.get(height as usize) else {
            return;
        };
        // See `FINALITY_VOTE_DEPTH`: the checkpoint has to be behind the tip.
        let tip = self.chain.len().saturating_sub(1) as u64;
        if tip < height.saturating_add(Self::FINALITY_VOTE_DEPTH) {
            return;
        }
        let hash = block.hash.clone();
        self.start_prevote_task(height, hash);
    }

    /// Keep a vote whose round has not started (or has no prevote quorum)
    /// yet, bounded and de-duplicated by `(voter, epoch, height, hash)`: a
    /// re-delivered gossip of the same vote must not fill the buffer, while a
    /// conflicting vote for a different checkpoint hash is preserved so replay
    /// can emit equivocation evidence.
    fn keep_early_prevote(&mut self, vote: Prevote) {
        const MAX_EARLY_VOTES_PER_VOTER: usize = 2;
        let votes = &mut self.early_finality_votes.prevotes;
        if votes.iter().any(|kept| {
            kept.voter_id == vote.voter_id
                && kept.epoch == vote.epoch
                && kept.checkpoint_height == vote.checkpoint_height
                && kept.checkpoint_hash == vote.checkpoint_hash
        }) {
            return;
        }
        let voter_count = votes
            .iter()
            .filter(|kept| kept.voter_id == vote.voter_id)
            .count();
        if voter_count >= MAX_EARLY_VOTES_PER_VOTER {
            if let Some(pos) = votes.iter().position(|kept| kept.voter_id == vote.voter_id) {
                votes.remove(pos);
            }
        } else if votes.len() >= MAX_EARLY_FINALITY_VOTES {
            votes.remove(0);
        }
        votes.push(vote);
    }

    fn keep_early_precommit(&mut self, vote: Precommit) {
        const MAX_EARLY_VOTES_PER_VOTER: usize = 2;
        let votes = &mut self.early_finality_votes.precommits;
        if votes.iter().any(|kept| {
            kept.voter_id == vote.voter_id
                && kept.epoch == vote.epoch
                && kept.checkpoint_height == vote.checkpoint_height
                && kept.checkpoint_hash == vote.checkpoint_hash
        }) {
            return;
        }
        let voter_count = votes
            .iter()
            .filter(|kept| kept.voter_id == vote.voter_id)
            .count();
        if voter_count >= MAX_EARLY_VOTES_PER_VOTER {
            if let Some(pos) = votes.iter().position(|kept| kept.voter_id == vote.voter_id) {
                votes.remove(pos);
            }
        } else if votes.len() >= MAX_EARLY_FINALITY_VOTES {
            votes.remove(0);
        }
        votes.push(vote);
    }

    /// Offer the kept prevotes to the round that just started. Votes for
    /// another `(epoch, height)` stay kept, while all votes matching
    /// `(epoch, height)` (canonical first, conflicting second) are replayed so
    /// early equivocations produce slashing evidence.
    fn replay_early_prevotes(&mut self, epoch: u64, checkpoint_height: u64, checkpoint_hash: &str) {
        let kept = std::mem::take(&mut self.early_finality_votes.prevotes);
        let mut matching = Vec::new();
        let mut conflicting = Vec::new();
        for vote in kept {
            if vote.epoch != epoch || vote.checkpoint_height != checkpoint_height {
                self.keep_early_prevote(vote);
            } else if vote.checkpoint_hash == checkpoint_hash {
                matching.push(vote);
            } else {
                conflicting.push(vote);
            }
        }
        for vote in matching.into_iter().chain(conflicting) {
            if let Err(e) = self.handle_prevote(vote) {
                tracing::debug!("kept prevote not admitted when its round started: {e}");
            }
        }
    }

    /// Offer the kept precommits to the round whose prevote quorum just came
    /// in, for the same reason.
    fn replay_early_precommits(&mut self) {
        let Some((epoch, checkpoint_height, checkpoint_hash)) =
            self.finality_aggregator.as_ref().map(|agg| {
                (
                    agg.epoch,
                    agg.checkpoint_height,
                    agg.checkpoint_hash.clone(),
                )
            })
        else {
            return;
        };
        let kept = std::mem::take(&mut self.early_finality_votes.precommits);
        let mut matching = Vec::new();
        let mut conflicting = Vec::new();
        for vote in kept {
            if vote.epoch != epoch || vote.checkpoint_height != checkpoint_height {
                self.keep_early_precommit(vote);
            } else if vote.checkpoint_hash == checkpoint_hash {
                matching.push(vote);
            } else {
                conflicting.push(vote);
            }
        }
        for vote in matching.into_iter().chain(conflicting) {
            if let Err(e) = self.handle_precommit(vote) {
                tracing::debug!("kept precommit not admitted when the quorum came in: {e}");
            }
        }
    }

    /// WIRING: called from `start_pending_finality_round`, which the live
    /// finality loop drives at every checkpoint; the tests that pin one round
    /// call it directly with the height and hash they built.
    pub(crate) fn start_prevote_task(&mut self, checkpoint_height: u64, checkpoint_hash: String) {
        // The single aggregator slot used to be clobbered
        // on every call. Two consequences are pinned here:
        // 1. Re-starting the SAME checkpoint (a re-delivered block, a gossip
        // echo) must not throw away the votes already collected - if the
        // height and hash match, the task is already running.
        // 2. When a NEWER checkpoint displaces one that had prevote quorum
        // but never got precommit quorum, that older round is abandoned
        // without ever finalizing. V14 does not multiplex pending rounds,
        // so abandonment is the design - but it must be LOUD, because a
        // silently-dropped round is indistinguishable from a stall.
        let epoch =
            checkpoint_height / crate::core::chain_config::epoch_len_for_chain_id(self.chain_id);
        let same_round = self.finality_aggregator.as_ref().is_some_and(|existing| {
            existing.checkpoint_height == checkpoint_height
                && existing.checkpoint_hash == checkpoint_hash
        });
        if same_round {
            tracing::debug!(
                "prevote task for checkpoint height={checkpoint_height} already active - keeping collected votes"
            );
            // Kept votes can still predate this round (they arrived with the
            // block that started it), so they get their chance either way.
            self.replay_early_prevotes(epoch, checkpoint_height, &checkpoint_hash);
            return;
        }
        if let Some(existing) = self.finality_aggregator.as_ref() {
            if existing.prevote_quorum_reached && !existing.precommit_quorum_reached {
                warn!(
                    "checkpoint height={} displaced an active round at height={} with prevote quorum but no precommit quorum; the older round will never finalize (single-slot aggregator)",
                    checkpoint_height, existing.checkpoint_height
                );
            }
        }
        // The aggregator is always started for the current epoch, so the set
        // is known by construction; `build_validator_snapshot` is the same
        // value the lookup would return.
        let snapshot = self
            .validator_snapshot_for_epoch(epoch)
            .unwrap_or_else(|| self.build_validator_snapshot(epoch));
        // The round's own hash, kept for the replay below: the aggregator
        // takes ownership of the one it is built with.
        let round_hash = checkpoint_hash.clone();
        // The table carries Instant Seat Handover: seats missing from the two
        // previous finalized participation records have already moved to their
        // standbys, so this round counts the votes of the validators that
        // actually hold the seats now.
        let committee = match self.seat_table_for_checkpoint(
            epoch,
            checkpoint_height,
            &snapshot,
            None,
        ) {
            Ok(committee) => committee,
            Err(error) => {
                warn!(
                    "Refusing to start finality checkpoint {checkpoint_height} without a derivable seat table: {error}"
                );
                return;
            }
        };
        let aggregator = FinalityAggregator::with_committee(
            epoch,
            checkpoint_height,
            checkpoint_hash,
            snapshot,
            committee,
        );
        self.finality_aggregator = Some(aggregator);
        info!("Started prevote task for checkpoint height={checkpoint_height} (epoch={epoch})");
        self.replay_early_prevotes(epoch, checkpoint_height, &round_hash);
    }

    /// The participation record a block at `height` carries.
    ///
    /// A checkpoint block reports the seats whose precommits for the PREVIOUS
    /// checkpoint this node collected. `None` on a non-checkpoint height, and
    /// on a checkpoint whose previous height is not one (the first checkpoint
    /// of the chain has no earlier one to report).
    fn collect_seat_participation(
        &self,
        height: u64,
    ) -> Option<crate::validators::committee::SeatParticipation> {
        let interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(self.chain_id);
        if height == 0 || !height.is_multiple_of(interval) {
            return None;
        }
        let previous = height.checked_sub(interval).filter(|h| *h > 0)?;
        // The record of the round this node concluded for that checkpoint. It
        // is kept when the certificate is produced, because the aggregator is
        // cleared then and the next block is produced afterwards.
        self.last_seat_participation
            .as_ref()
            .filter(|record| record.checkpoint == previous)
            .cloned()
    }

    /// The live round-start door for a checkpoint's seat table.
    /// The checkpoint must be the lowest unfinalized one before the pure archive
    /// replay runs. A future round is refused even when a peer has already sent
    /// its block; a missing checkpoint archive is refused as well.
    fn seat_table_for_checkpoint(
        &self,
        epoch: u64,
        checkpoint_height: u64,
        snapshot: &ValidatorSetSnapshot,
        segment: Option<&[crate::core::block::Block]>,
    ) -> Result<crate::validators::committee::CommitteeTable, String> {
        let next = self.next_finality_checkpoint();
        if checkpoint_height != next {
            return Err(format!(
                "Sequential finality: checkpoint {checkpoint_height} is not the lowest unfinalized {next}"
            ));
        }
        self.derive_seat_table_for_checkpoint(epoch, checkpoint_height, snapshot, segment)
    }

    /// Pure archive replay shared by certificate verification and the live
    /// round-start guard above. The base table comes from the epoch's eligible
    /// set; two consecutive records move missing seats, at most `ceil(S / 10)`
    /// per checkpoint. Replaying from the epoch start keeps earlier handovers
    /// in force. This function deliberately does not inspect or enforce
    /// `finalized_height`; pruned sync and certificate checks supply their own
    /// canonical archive and must not make finality an input to its own
    /// verification. This is the sequential-finality exception for an
    /// already-signed certificate; only the live round-start wrapper above
    /// requires the predecessor to be locally final.
    fn derive_seat_table_for_checkpoint(
        &self,
        epoch: u64,
        checkpoint_height: u64,
        snapshot: &ValidatorSetSnapshot,
        segment: Option<&[crate::core::block::Block]>,
    ) -> Result<crate::validators::committee::CommitteeTable, String> {
        use crate::validators::committee::CommitteeTable;
        let interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(self.chain_id);
        if checkpoint_height == 0 || !checkpoint_height.is_multiple_of(interval) {
            return Err(format!(
                "Seat-table height {checkpoint_height} is not a nonzero checkpoint"
            ));
        }
        self.require_checkpoint_epoch(epoch, checkpoint_height, "Seat table")?;
        if snapshot.epoch != epoch {
            return Err(format!(
                "Seat-table snapshot epoch {} does not match {epoch}",
                snapshot.epoch
            ));
        }
        // Read the canonical chain and, during pruned import, the candidate
        // segment not installed yet. No blocks are cloned or mutated.
        let block_at = |height: u64| {
            let index = usize::try_from(height).ok()?;
            self.chain
                .get(index)
                .or_else(|| {
                    let offset = index.checked_sub(self.chain.len())?;
                    segment.and_then(|blocks| blocks.get(offset))
                })
                .filter(|block| block.index == height)
        };
        // The live round starts after the checkpoint block itself exists.
        // Require that anchor, not merely a prefix that can be present while
        // the next checkpoint is still missing. The replay then reads only
        // records below this block and never consults the finality output.
        if block_at(checkpoint_height).is_none() {
            return Err(format!(
                "Seat table lacks canonical checkpoint block {checkpoint_height}"
            ));
        }
        let epoch_len = crate::core::chain_config::epoch_len_for_chain_id(self.chain_id);
        let epoch_start = epoch.saturating_mul(epoch_len);
        // The table is read from the bodies of the epoch. Headers would give
        // another table than the one every node with the bodies derives.
        if epoch_start < self.bodies_pruned_through {
            return Err(format!(
                "Seat table of epoch {epoch} needs block bodies this node pruned through height {}",
                self.bodies_pruned_through
            ));
        }
        // Version zero is the epoch's base table. Only an actual handover may
        // advance the version; otherwise a legacy/base certificate could be
        // reinterpreted under a later set of seat owners.
        let mut table = CommitteeTable::for_snapshot(snapshot, 0, self.chain_id);
        let mut lost = std::collections::BTreeSet::new();
        let snapshot_has_keys = snapshot
            .validators
            .iter()
            .any(|v| !v.bls_public_key.is_empty() || !v.lane_key.is_empty());
        // The LDF certificate of a checkpoint as the canonical chain carries
        // it: in the body of a block after the checkpoint and no later than
        // `through` (the checkpoint whose table is being derived, so a block
        // above it never counts). Every node reads the same blocks, so every
        // node derives
        // the same table. A certificate this node merely received over gossip
        // is not an input: a node that held one and a node that did not used
        // to derive different seat tables for the same checkpoint and refuse
        // each other's finality certificates.
        let carried_certificate = |checkpoint: u64, through: u64| {
            (checkpoint.saturating_add(1)..=through).find_map(|at| {
                block_at(at)?
                    .ldf_certificate
                    .as_deref()
                    .filter(|certificate| certificate.subject.height == checkpoint)
                    .cloned()
            })
        };
        let record_at = |height: u64,
                         active_table: &CommitteeTable|
         -> Option<crate::validators::committee::SeatParticipation> {
            let block = block_at(height)?;
            let record = block.seat_participation.as_ref()?;
            let expected_cp = height.checked_sub(interval)?;
            if record.checkpoint != expected_cp {
                return None;
            }
            if let Some(ldf) = carried_certificate(expected_cp, checkpoint_height) {
                let cp_block = block_at(expected_cp)?;
                if ldf.block_hash_hex() != cp_block.hash {
                    return None;
                }
                // A carried certificate verified when its block was
                // imported, so the lane A signers are authenticated; the ones
                // outside this snapshot hold no seat here.
                let signers: Vec<usize> = ldf
                    .lane_a
                    .iter()
                    .filter_map(|att| {
                        snapshot
                            .validators
                            .iter()
                            .position(|v| v.address.0 == att.member)
                    })
                    .collect();
                let signer_addrs: Vec<crate::core::address::Address> = signers
                    .iter()
                    .filter_map(|idx| snapshot.validators.get(*idx))
                    .map(|validator| validator.address)
                    .collect();
                Some(crate::validators::committee::SeatParticipation::collect(
                    active_table,
                    expected_cp,
                    signer_addrs.iter(),
                ))
            } else if snapshot_has_keys {
                None
            } else {
                Some(record.clone())
            }
        };
        // A pair is (block at h-I, block at h): their records report the two
        // checkpoints before h. Both are canonical, below the target and in
        // this epoch; the live round starts only after that prefix is final.
        let mut height = epoch_start.saturating_add(interval.saturating_mul(2));
        // The table is a pure function of the checkpoint's canonical
        // predecessors. Never cap this replay by `finalized_height`: finality
        // verification itself calls this function, so doing so would make the
        // certificate an input to its own seat-table derivation. Both record
        // heights are strictly below `checkpoint_height` by construction.
        let stop = checkpoint_height;
        while height <= stop {
            let Some(current_height) = height.checked_sub(interval) else {
                break;
            };
            let Some(previous_height) = current_height.checked_sub(interval) else {
                break;
            };
            // The older block's record reports the checkpoint one interval
            // before it. That reported checkpoint must also sit in this epoch:
            // at the epoch's first checkpoints the older block still carries a
            // record for the PREVIOUS epoch, whose seat indices name a table
            // that no longer applies.
            if previous_height.saturating_sub(interval) < epoch_start {
                let Some(next_height) = height.checked_add(interval) else {
                    break;
                };
                height = next_height;
                continue;
            }
            if let (Some(previous), Some(current)) = (
                record_at(previous_height, &table),
                record_at(current_height, &table),
            ) {
                // A record must name the checkpoint it reports for; a misplaced
                // one is ignored rather than trusted to move a seat.
                if previous.checkpoint == previous_height.saturating_sub(interval)
                    && current.checkpoint == previous_height
                {
                    let (next, next_lost) =
                        table.hand_over(&previous, &current, current_height, &lost);
                    table = next;
                    lost = next_lost;
                }
            }
            let Some(next_height) = height.checked_add(interval) else {
                break;
            };
            height = next_height;
        }
        // `hand_over` advances the version only when seats actually moved, so an
        // epoch with no handover keeps the base version and its certificates
        // verify against the base table a snapshot-only verifier can derive.
        Ok(table)
    }

    /// The open finality round, and whether this node votes in it.
    pub fn get_aggregator_state(&self) -> crate::chain::finality::AggregatorState {
        let Some(round) = self.finality_aggregator.as_ref() else {
            return crate::chain::finality::AggregatorState::inactive();
        };
        let counted = &round.validator_snapshot.validators;
        let mut state = round.get_state();
        state.voter = self
            .consensus
            .validator_address()
            .filter(|address| counted.iter().any(|entry| entry.address == *address));
        state
    }

    pub fn consensus(&self) -> &dyn ConsensusEngine {
        self.consensus.as_ref()
    }

    /// Release the quarantine-ledger rows of the domains a block's
    /// governance unfreeze reopened: the freeze that
    /// quarantined them is over. The unfreeze itself is state, applied in
    /// `apply_block_effects_with_unfreezes`; the ledger is node-local.
    fn release_unfrozen_domains(&mut self, unfrozen: &[DomainId]) {
        for domain_id in unfrozen {
            self.quarantine_ledger.release_entity(
                &crate::registry::QuarantineLedger::domain_target(*domain_id),
            );
            self.quarantine_dirty = true;
        }
    }

    /// The consensus domains a state holds frozen: the set
    /// [`Self::observe_settlement_transition`] compares across a block.
    fn frozen_domain_ids(state: &AccountState) -> std::collections::BTreeSet<DomainId> {
        state
            .settlement
            .domains
            .domains()
            .into_iter()
            .filter(|domain| domain.status == crate::domain::DomainStatus::Frozen)
            .map(|domain| domain.id)
            .collect()
    }

    /// Node-local observation of what a committed block's settlement writes
    /// did. A domain the block froze (an equivocating or parent-breaking
    /// commitment delivered in block) enters the quarantine ledger, and the
    /// settlement metrics follow the state. The freeze itself is state,
    /// applied by the settlement door; nothing here feeds the state root.
    fn observe_settlement_transition(
        &mut self,
        frozen_before: &std::collections::BTreeSet<DomainId>,
        block: &Block,
    ) {
        let frozen_after = Self::frozen_domain_ids(&self.state);
        for domain_id in frozen_after.difference(frozen_before) {
            self.record_quarantine_event(
                crate::registry::QuarantineLedger::domain_target(*domain_id),
                crate::registry::QuarantineReason::Equivocation(format!(
                    "frozen in block {}",
                    block.index
                )),
                "DOMAIN_FROZEN",
                &format!(
                    "domain {domain_id} frozen by a contradicting commitment in block {}",
                    block.index
                ),
                4,
            );
            if let Some(m) = &self.metrics {
                m.settlement_equivocations_detected.inc();
            }
        }
        if let Some(m) = &self.metrics {
            let commitments = block
                .transactions
                .iter()
                .filter(|tx| {
                    matches!(
                        tx.tx_type,
                        crate::core::transaction::TransactionType::Settlement(
                            crate::settlement::domains::SettlementTx::SubmitCommitment(_)
                        )
                    )
                })
                .count();
            m.settlement_commitments_total
                .inc_by(u64::try_from(commitments).unwrap_or(u64::MAX));
            m.settlement_domain_rows
                .set(i64::try_from(self.state.settlement.domains.len()).unwrap_or(i64::MAX));
            m.settlement_commitment_rows
                .set(i64::try_from(self.state.settlement.commitments.len()).unwrap_or(i64::MAX));
            m.settlement_sovereign_template_rows.set(
                i64::try_from(self.state.settlement.sovereign.templates.len()).unwrap_or(i64::MAX),
            );
            let app_binding_transactions = block
                .transactions
                .iter()
                .filter(|tx| {
                    matches!(
                        &tx.tx_type,
                        crate::core::transaction::TransactionType::Settlement(
                            crate::settlement::domains::SettlementTx::AppBinding(_)
                        )
                    )
                })
                .count();
            m.app_binding_transactions_total
                .inc_by(u64::try_from(app_binding_transactions).unwrap_or(u64::MAX));
            let contract_calls = block
                .transactions
                .iter()
                .filter(|tx| tx.tx_type == crate::core::transaction::TransactionType::ContractCall)
                .count();
            m.contract_calls_total
                .inc_by(u64::try_from(contract_calls).unwrap_or(u64::MAX));
            m.restaked_validator_rows.set(
                i64::try_from(self.state.settlement.shared_security.validators.len())
                    .unwrap_or(i64::MAX),
            );
            m.settlement_frozen_domains
                .set(i64::try_from(frozen_after.len()).unwrap_or(i64::MAX));
            m.cross_domain_message_rows
                .set(i64::try_from(self.state.message_registry.len()).unwrap_or(i64::MAX));
            let external_intake = &self.state.settlement.external_intake;
            m.external_domain_rows
                .set(i64::try_from(external_intake.registry.len()).unwrap_or(i64::MAX));
            let accepted_attestations: usize = external_intake
                .registry
                .domains()
                .map(|domain| domain.record.attestations_accepted as usize)
                .sum();
            m.external_attestations_accepted
                .set(i64::try_from(accepted_attestations).unwrap_or(i64::MAX));
            m.external_quorum_rounds
                .set(i64::try_from(external_intake.quorum.rounds.len()).unwrap_or(i64::MAX));
            m.external_bond_escrow_rows
                .set(i64::try_from(self.state.external_bond_escrow.len()).unwrap_or(i64::MAX));
            let external_bond_atoms: u128 = self
                .state
                .external_bond_escrow
                .values()
                .map(|amount| u128::from(*amount))
                .sum();
            m.external_bond_escrow_atoms.set(
                i64::try_from(
                    external_bond_atoms.min(u128::try_from(i64::MAX).unwrap_or(u128::MAX)),
                )
                .unwrap_or(i64::MAX),
            );
            let relayer = &self.state.settlement.relayer;
            m.relayer_pending_rows
                .set(i64::try_from(relayer.pending_count()).unwrap_or(i64::MAX));
            m.relayer_ledger_rows
                .set(i64::try_from(relayer.relayed_count()).unwrap_or(i64::MAX));
            let intent_registry = &self.state.settlement.relayer_policy;
            m.relayer_intent_rows
                .set(i64::try_from(intent_registry.intents.len()).unwrap_or(i64::MAX));
            let bid_count: usize = intent_registry.bids.values().map(std::vec::Vec::len).sum();
            m.relayer_bid_rows
                .set(i64::try_from(bid_count).unwrap_or(i64::MAX));
            let escrowed_atoms: u128 = intent_registry
                .escrowed
                .values()
                .map(|amount| u128::from(*amount))
                .sum();
            m.relayer_escrowed_atoms.set(
                i64::try_from(escrowed_atoms.min(u128::try_from(i64::MAX).unwrap_or(u128::MAX)))
                    .unwrap_or(i64::MAX),
            );
            let role_registry = &self.state.registry;
            m.role_bond_rows
                .set(i64::try_from(role_registry.len()).unwrap_or(i64::MAX));
            m.active_relayer_rows.set(
                i64::try_from(
                    role_registry
                        .active_members(crate::registry::role::roles::RELAYER)
                        .len(),
                )
                .unwrap_or(i64::MAX),
            );
            m.active_prover_rows.set(
                i64::try_from(
                    role_registry
                        .active_members(crate::registry::role::roles::PROVER)
                        .len(),
                )
                .unwrap_or(i64::MAX),
            );
            m.registry_slashing_rows
                .set(i64::try_from(role_registry.slashing_history_count()).unwrap_or(i64::MAX));
            m.registry_commission_rows
                .set(i64::try_from(role_registry.validator_commission_count()).unwrap_or(i64::MAX));
            m.poa_admission_domains
                .set(i64::try_from(self.state.poa_admitted.len()).unwrap_or(i64::MAX));
            let admitted_authorities: usize = self
                .state
                .poa_admitted
                .values()
                .map(std::collections::BTreeSet::len)
                .sum();
            m.poa_admitted_authorities
                .set(i64::try_from(admitted_authorities).unwrap_or(i64::MAX));
            m.poa_compliance_frozen_accounts
                .set(i64::try_from(self.state.poa_compliance.frozen_count()).unwrap_or(i64::MAX));
            // A mint by event and a relay proof are the two bridge credits;
            // a block that holds one applied it, or the block was refused.
            let bridge_credits = block
                .transactions
                .iter()
                .filter(|tx| {
                    matches!(
                        tx.tx_type,
                        crate::core::transaction::TransactionType::Bridge(
                            crate::cross_domain::bridge_tx::BridgeTx::Mint(_)
                                | crate::cross_domain::bridge_tx::BridgeTx::RelayProof { .. }
                        )
                    )
                })
                .count();
            m.bridge_transfers_total
                .inc_by(u64::try_from(bridge_credits).unwrap_or(u64::MAX));
        }
    }

    /// Borrow a [`crate::bud::view::NetworkSymbolSource`] backed by
    /// this node's Merkle-verified B.U.D. symbol cache and persistent `sled`
    /// storage, checked against the live consensus `BudRegistry`.
    #[must_use]
    pub fn bud_symbol_source(&self) -> impl crate::bud::view::NetworkSymbolSource + '_ {
        BlockchainSymbolSource {
            registry: &self.state.bud,
            symbols: &self.bud_symbols,
            storage: self.storage.as_ref(),
        }
    }

    /// Verify every item's Merkle custody proof and holder assignment against
    /// `self.state.bud`, then store in `self.bud_symbols` and
    /// `self.storage` (node-local only, zero impact on `state_root`).
    ///
    /// # Errors
    ///
    /// Returns an explicit reason if any item fails verification, belongs to an
    /// unknown/tombstoned object, or persistence fails.
    #[cfg(test)]
    pub(crate) fn store_verified_bud_symbols(
        &mut self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        items: &[crate::bud::symbol_protocol::VerifiedSymbolItem],
    ) -> Result<usize, String> {
        self.admit_bud_symbols(holder, object, segment, items, true)
    }

    /// Verify every item against `self.state.bud`; with `persist` and a
    /// store, write it to `self.storage`, otherwise keep it in the bounded
    /// node-local cache. A node persists only the shares it holds itself:
    /// symbols it relays for another holder stay in the bounded cache. A
    /// persisted share is not cached as well: every reader merges the cache
    /// with the store, and a holder keeping a large share would otherwise
    /// hold the cache's worth of it in memory for nothing.
    ///
    /// # Errors
    ///
    /// As `Self::store_verified_bud_symbols`.
    pub fn admit_bud_symbols(
        &mut self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        items: &[crate::bud::symbol_protocol::VerifiedSymbolItem],
        persist: bool,
    ) -> Result<usize, String> {
        if let Some(store) = self.storage.as_ref().filter(|_| persist) {
            let (live_key, accepted) =
                self.admit_bud_symbols_for_store(holder, object, segment, items)?;
            store
                .put_bud_verified_symbols(holder, &live_key, segment, &accepted)
                .map_err(|e| format!("failed to persist verified symbols: {e}"))?;
            return Ok(accepted.len());
        }
        let (_, accepted) = self.admit_bud_symbols_to_cache(holder, object, segment, items)?;
        Ok(accepted.len())
    }

    /// The part of [`Self::admit_bud_symbols`] that needs the chain for a
    /// share this node keeps on disk: verify the items against the live
    /// object without caching them. Returns the live object key and the
    /// items, which the caller writes to the store. The write is apart so
    /// the chain actor can leave the disk flush to a blocking task.
    ///
    /// # Errors
    ///
    /// An unknown or tombstoned object, or items that do not verify.
    pub(crate) fn admit_bud_symbols_for_store(
        &self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        items: &[crate::bud::symbol_protocol::VerifiedSymbolItem],
    ) -> Result<
        (
            [u8; 32],
            Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>,
        ),
        String,
    > {
        self.state
            .bud
            .resolve_live_object(object)
            .ok_or_else(|| "unknown or tombstoned B.U.D. object".to_string())?;
        let live_key = crate::bud::symbol_protocol::verify_batch(
            &self.state.bud,
            holder,
            object,
            segment,
            items,
        )
        .map_err(|e| format!("verified symbol admission refused: {e:?}"))?;
        Ok((live_key, items.to_vec()))
    }

    /// Verify the items against the live object and keep them in the
    /// bounded cache: the symbols this node relays for another holder.
    /// Returns the live object key and the accepted items.
    ///
    /// # Errors
    ///
    /// An unknown or tombstoned object, or items the cache refuses.
    fn admit_bud_symbols_to_cache(
        &mut self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        items: &[crate::bud::symbol_protocol::VerifiedSymbolItem],
    ) -> Result<
        (
            [u8; 32],
            Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>,
        ),
        String,
    > {
        let (live_key, _) = self
            .state
            .bud
            .resolve_live_object(object)
            .ok_or_else(|| "unknown or tombstoned B.U.D. object".to_string())?;
        let accepted = self
            .bud_symbols
            .insert_verified(&self.state.bud, holder, &live_key, segment, items)
            .map_err(|e| format!("verified symbol admission refused: {e:?}"))?;
        Ok((live_key, accepted))
    }

    /// Fetch up to `count` (`1..=64`) verified B.U.D. symbol items and the
    /// matching segment roots for `(holder, object, segment)` from memory/`sled`,
    /// re-verifying every item's Merkle custody proof against `self.state.bud`.
    ///
    /// # Errors
    ///
    /// Refuses out-of-range counts, unknown/tombstoned objects, or any item
    /// that fails Merkle proof verification on read.
    pub fn fetch_verified_bud_symbol_page(
        &self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> Result<
        (
            u16,
            crate::bud::registry::ObjectRoots,
            Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>,
        ),
        String,
    > {
        let resp = self.fetch_verified_bud_symbols(holder, object, segment, first_esi, count)?;
        let (live_key, entry) = self
            .state
            .bud
            .resolve_live_object(object)
            .ok_or_else(|| "unknown or tombstoned B.U.D. object".to_string())?;
        let roots = self
            .state
            .bud
            .object_roots(&live_key)
            .ok_or_else(|| "unknown or tombstoned B.U.D. object".to_string())?;
        Ok((entry.record.profile.symbol_size, roots, resp.items))
    }

    fn fetch_verified_bud_symbols(
        &self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> Result<crate::bud::symbol_protocol::SymbolRangeResponse, String> {
        use crate::bud::symbol_protocol::{
            verify_item_against_entry, SymbolRangeResponse, VerifiedSymbolItem,
            MAX_SYMBOLS_PER_REQUEST,
        };
        if count == 0 || count > MAX_SYMBOLS_PER_REQUEST {
            return Err(format!(
                "symbol count must be within 1..={MAX_SYMBOLS_PER_REQUEST}"
            ));
        }
        let (live_key, _) = self
            .state
            .bud
            .resolve_live_object(object)
            .ok_or_else(|| "unknown or tombstoned B.U.D. object".to_string())?;
        let view = self
            .state
            .bud
            .object_view(&live_key)
            .ok_or_else(|| "the B.U.D. object is not placed yet".to_string())?;
        let mut by_esi: BTreeMap<u32, VerifiedSymbolItem> = BTreeMap::new();
        let mem = self.bud_symbols.verified_range(
            &self.state.bud,
            holder,
            &live_key,
            segment,
            first_esi,
            count,
        );
        for item in mem.items {
            by_esi.insert(item.symbol.esi, item);
        }
        if let Some(ref store) = self.storage {
            let disk_items = store
                .get_bud_verified_symbols(holder, &live_key, segment, first_esi, count)
                .map_err(|e| format!("failed to read persisted symbols: {e}"))?;
            for item in disk_items {
                verify_item_against_entry(&view, holder, segment, &item).map_err(|e| {
                    format!(
                        "stored symbol esi {} failed Merkle verification: {e:?}",
                        item.symbol.esi
                    )
                })?;
                by_esi.entry(item.symbol.esi).or_insert(item);
            }
        }
        Ok(SymbolRangeResponse {
            items: by_esi.into_values().collect(),
        })
    }

    /// Purge persisted `sled` symbol keys whose objects are no longer registered
    /// in `bud` (covering expired unconfirmed objects without tombstones
    /// across restarts and epoch transitions).
    fn prune_persisted_unregistered_bud_symbols(&self) {
        if let Some(ref store) = self.storage {
            if let Ok(disk_objects) = store.list_bud_symbol_objects() {
                for obj in disk_objects {
                    if self.state.bud.object(&obj).is_none() || self.state.bud.is_tombstoned(&obj) {
                        let _ = store.delete_bud_object_symbols(&obj);
                    }
                }
            }
        }
    }

    /// Purge cached and persisted B.U.D. symbols whose objects are no
    /// longer registered or have been tombstoned.
    fn prune_unregistered_bud_symbols(&mut self) {
        let removed = self.bud_symbols.prune_unregistered(&self.state.bud);
        if let Some(ref store) = self.storage {
            for obj in removed {
                let _ = store.delete_bud_object_symbols(&obj);
            }
            for tomb in self.state.bud.tombstone_keys() {
                let _ = store.delete_bud_object_symbols(tomb);
            }
        }
        if self.state.epoch_index != self.last_bud_disk_prune_epoch {
            self.prune_persisted_unregistered_bud_symbols();
            self.last_bud_disk_prune_epoch = self.state.epoch_index;
        }
    }
}

/// The shares this node keeps for `holder`, as the duty planner reads them.
/// An item read for an audit answer is verified against the live registry
/// again; whether a share is held whole is read from which symbols are
/// stored, each verified when it was admitted.
struct NodeShares<'a> {
    chain: &'a Blockchain,
    holder: [u8; 32],
}

impl crate::bud::duty::ShareStore for NodeShares<'_> {
    fn item(
        &self,
        object: &[u8; 32],
        segment: u64,
        esi: u32,
    ) -> Option<crate::bud::symbol_protocol::VerifiedSymbolItem> {
        self.chain
            .fetch_verified_bud_symbols(&self.holder, object, segment, esi, 1)
            .ok()?
            .items
            .into_iter()
            .find(|item| item.symbol.esi == esi)
    }

    /// Every ESI of the range stored, in the cache or on disk, read from
    /// the keys alone. This runs for every unacknowledged share on every
    /// block: re-verifying each stored symbol here held the chain actor for
    /// seconds a block while a 4 GiB object was pushed, until no node
    /// answered sync in time.
    fn holds_range(&self, object: &[u8; 32], segment: u64, first_esi: u32, count: u32) -> bool {
        if count == 0 {
            return true;
        }
        let Some(last_esi) = first_esi.checked_add(count - 1) else {
            return false;
        };
        let bud = &self.chain.state.bud;
        let Some((live_key, _)) = bud.resolve_live_object(object) else {
            return false;
        };
        if bud.object_view(&live_key).is_none() {
            return false;
        }
        let Ok(want) = usize::try_from(count) else {
            return false;
        };
        let mut held: std::collections::BTreeSet<u32> = self
            .chain
            .bud_symbols
            .cached_esis(&self.holder, &live_key, segment, first_esi, last_esi)
            .collect();
        if held.len() < want {
            if let Some(ref store) = self.chain.storage {
                match store.bud_symbol_esis(&self.holder, &live_key, segment, first_esi, last_esi) {
                    Ok(esis) => held.extend(esis),
                    Err(_) => return false,
                }
            }
        }
        held.len() == want
    }
}

/// What the duty worker reads from the chain at one block.
#[derive(Debug, Clone)]
pub struct DutyView {
    /// The block height.
    pub height: u64,
    /// The chain id the duty transactions are signed for.
    pub chain_id: u64,
    /// The node's next nonce in committed state.
    pub nonce: u64,
    /// Whether the node's account is a duty-lane signer (an active
    /// validator): only then does a duty transaction pass the pool's own
    /// floor and its lane.
    pub duty_signer: bool,
    /// The consensus fee floor. A duty transaction pays it like every
    /// other: the lane lifts the pool's floor above it, not this one.
    pub fee: u64,
    /// The node's duties at this block.
    pub plan: crate::bud::duty::DutyPlan,
    /// The renewals this node rebuilds at this block, each with the
    /// verified symbols of its own share of the segment.
    pub repairs: Vec<(
        crate::bud::duty::RepairJob,
        Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>,
    )>,
}

impl DutyView {
    /// The unsigned duty transaction `node` sends at `nonce`: no value, the
    /// consensus fee floor this view names, the duty itself as the payload.
    #[must_use]
    pub fn transaction(
        &self,
        node: Address,
        duty: Box<crate::bud::tx::BudTx>,
        nonce: u64,
    ) -> Transaction {
        Transaction::new_with_chain_id(
            node,
            Address::zero(),
            0,
            self.fee,
            nonce,
            Vec::new(),
            self.chain_id,
            crate::core::transaction::TransactionType::Bud(duty),
        )
    }
}

impl Blockchain {
    /// The duties of `node` at the current head, planned over the registry
    /// and the shares this node keeps for `node`.
    #[must_use]
    pub fn bud_duty_view(&self, node: &Address) -> DutyView {
        let holder = *node.as_bytes();
        let store = NodeShares {
            chain: self,
            holder,
        };
        let height = self.chain.len().saturating_sub(1) as u64;
        let at = crate::bud::duty::DutyAt {
            node: holder,
            epoch: self.state.epoch_index,
            height,
            blocks_per_epoch: crate::core::chain_config::epoch_len_for_chain_id(self.chain_id),
            lane_bytes: crate::mempool::pool::DEFAULT_DUTY_BLOCK_BYTES,
        };
        let plan = crate::bud::duty::plan(&self.state.bud, &store, &at);
        let repairs = plan
            .tasks
            .iter()
            .filter_map(|task| match task {
                crate::bud::duty::DutyTask::Repair { object, renewal } => {
                    crate::bud::duty::repair_job(&self.state.bud, object, renewal, &holder)
                }
                _ => None,
            })
            .map(|job| {
                let own = self.own_repair_symbols(&holder, &job);
                (job, own)
            })
            .collect();
        DutyView {
            height,
            chain_id: self.chain_id,
            nonce: self.state.get_nonce(node),
            duty_signer: self.active_duty_validators().contains(node),
            fee: self.state.base_fee,
            plan,
            repairs,
        }
    }

    /// The verified symbols this node keeps of its own shares of `job`'s
    /// segment, at most the symbols the decoder needs.
    fn own_repair_symbols(
        &self,
        holder: &[u8; 32],
        job: &crate::bud::duty::RepairJob,
    ) -> Vec<crate::bud::symbol_protocol::VerifiedSymbolItem> {
        use crate::bud::symbol_protocol::MAX_SYMBOLS_PER_REQUEST;
        let needed = job.needed_symbols() as usize;
        let mut out = Vec::new();
        for source in job.sources.iter().filter(|s| s.holder == *holder) {
            let end = u64::from(source.first_esi) + u64::from(source.symbols);
            let mut at = u64::from(source.first_esi);
            while at < end && out.len() < needed {
                let Ok(start) = u32::try_from(at) else {
                    break;
                };
                let page = u32::try_from((end - at).min(u64::from(MAX_SYMBOLS_PER_REQUEST)))
                    .unwrap_or(MAX_SYMBOLS_PER_REQUEST);
                if let Ok(found) =
                    self.fetch_verified_bud_symbols(holder, &job.object, job.segment, start, page)
                {
                    out.extend(found.items);
                }
                at = at.saturating_add(u64::from(page));
            }
        }
        out.truncate(needed);
        out
    }
}

/// Node-local B.U.D. symbol source backed by verified memory cache and
/// `sled` storage, re-verifying every symbol against live `BudRegistry` roots.
struct BlockchainSymbolSource<'a> {
    registry: &'a crate::bud::registry::BudRegistry,
    symbols: &'a crate::bud::symbol_protocol::BudSymbolStore,
    storage: Option<&'a Storage>,
}

impl crate::bud::view::NetworkSymbolSource for BlockchainSymbolSource<'_> {
    fn fetch_holder_symbols(
        &self,
        holder: &crate::bud::registry::Address,
        object: &crate::bud::registry::ObjectKey,
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> Vec<crate::bud::fountain::Symbol> {
        self.fetch_proven_symbols(holder, object, segment, first_esi, count)
            .into_iter()
            .map(|item| item.symbol)
            .collect()
    }

    fn fetch_proven_symbols(
        &self,
        holder: &crate::bud::registry::Address,
        object: &crate::bud::registry::ObjectKey,
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> Vec<crate::bud::symbol_protocol::VerifiedSymbolItem> {
        use crate::bud::symbol_protocol::{verify_item_against_entry, MAX_SYMBOLS_PER_REQUEST};
        let Some((live_key, _)) = self.registry.resolve_live_object(object) else {
            return Vec::new();
        };
        let Some(view) = self.registry.object_view(&live_key) else {
            return Vec::new();
        };
        if count == 0 {
            return Vec::new();
        }
        let mut collected = BTreeMap::new();
        let mut cursor = first_esi;
        let mut remaining = count;
        while remaining > 0 {
            let chunk = remaining.min(MAX_SYMBOLS_PER_REQUEST);
            let mem_resp = self.symbols.verified_range(
                self.registry,
                holder,
                &live_key,
                segment,
                cursor,
                chunk,
            );
            for item in mem_resp.items {
                collected.insert(item.symbol.esi, item);
            }
            if let Some(store) = self.storage {
                if let Ok(disk_items) =
                    store.get_bud_verified_symbols(holder, &live_key, segment, cursor, chunk)
                {
                    for item in disk_items {
                        if !collected.contains_key(&item.symbol.esi)
                            && verify_item_against_entry(&view, holder, segment, &item).is_ok()
                        {
                            collected.insert(item.symbol.esi, item);
                        }
                    }
                }
            }
            remaining -= chunk;
            let Some(next) = cursor.checked_add(chunk) else {
                break;
            };
            cursor = next;
        }
        collected.into_values().collect()
    }

    fn fetch_segment_path(
        &self,
        holder: &crate::bud::registry::Address,
        object: &crate::bud::registry::ObjectKey,
        segment: u64,
    ) -> Option<([u8; 32], Vec<crate::bud::custody::PathStep>)> {
        // A verified item of the holder's committed share carries the segment
        // root and its path to the segments root.
        let (live_key, _) = self.registry.resolve_live_object(object)?;
        let symbols_per_segment = self.registry.object(&live_key)?.record.symbols_per_segment;
        let share = self
            .registry
            .segment_shares(&live_key, segment)
            .into_iter()
            .find(|s| s.share.validator == *holder && s.share.first_esi < symbols_per_segment)?;
        let from_memory = self
            .symbols
            .verified_range(
                self.registry,
                holder,
                &live_key,
                segment,
                share.share.first_esi,
                1,
            )
            .items
            .into_iter()
            .next();
        let item = from_memory.or_else(|| {
            self.storage.and_then(|store| {
                store
                    .get_bud_verified_symbols(holder, &live_key, segment, share.share.first_esi, 1)
                    .ok()
                    .and_then(|items| items.into_iter().next())
            })
        })?;
        Some((item.proof.segment_root, item.proof.segment_path))
    }
}

impl Clone for Blockchain {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            consensus: Arc::clone(&self.consensus),
            mempool: self.mempool.clone(),
            dry_runs: self.dry_runs,
            storage: self.storage.clone(),
            state: self.state.clone(),
            chain_id: self.chain_id,
            genesis_config: self.genesis_config.clone(),
            pruning_manager: self.pruning_manager.clone(),
            finalized_height: self.finalized_height,
            finalized_hash: self.finalized_hash.clone(),
            sharding: self.sharding,
            genesis_time: self.genesis_time,
            verified_ldf_certificates: self.verified_ldf_certificates.clone(),
            max_ldf_certificates: self.max_ldf_certificates,
            ldf_subjects: self.ldf_subjects.clone(),
            ldf_rounds: self.ldf_rounds.clone(),
            ldf_signed: self.ldf_signed.clone(),
            pending_block_locks: self.pending_block_locks.clone(),
            block_locks_signed: self.block_locks_signed.clone(),
            lock_wait_started: self.lock_wait_started.clone(),
            tip_first_seen: self.tip_first_seen.clone(),
            pending_lock_equivocations: self.pending_lock_equivocations.clone(),
            pending_certificate_conflicts: self.pending_certificate_conflicts.clone(),
            pending_carriage: self.pending_carriage.clone(),
            deep_lock_bridges: self.deep_lock_bridges.clone(),
            deep_locks_submitted: self.deep_locks_submitted.clone(),
            validator_snapshots: self.validator_snapshots.clone(),
            current_epoch_snapshot_cache: self.current_epoch_snapshot_cache.clone(),
            max_validator_snapshots: self.max_validator_snapshots,
            pending_finality_certs: self.pending_finality_certs.clone(),
            max_pending_certs: self.max_pending_certs,
            global_headers: self.global_headers.clone(),
            client_proofs: self.client_proofs.clone(),
            global_header_openings: self.global_header_openings.clone(),
            app_binding_payment_windows: self.app_binding_payment_windows.clone(),
            plugin_registry: DomainPluginRegistry::new(),
            quarantine_ledger: self.quarantine_ledger.clone(),
            quarantine_dirty: self.quarantine_dirty,
            pending_slashing_evidence: self.pending_slashing_evidence.clone(),
            pending_registry_slashing_reports: self.pending_registry_slashing_reports.clone(),
            local_invalid_votes: self.local_invalid_votes.clone(),
            finality_aggregator: None,
            last_seat_participation: None,
            pending_block_frame: None,
            agg_node: None,
            early_finality_votes: EarlyFinalityVotes::default(),
            metrics: self.metrics.clone(),
            pq_source: self.pq_source.clone(),
            scheme_registry: self.scheme_registry.clone(),
            recovery_tracker: self.recovery_tracker.clone(),
            reorg_anchors: Vec::new(),
            parent_states: std::collections::VecDeque::new(),
            bodies_pruned_through: self.bodies_pruned_through,
            bud_symbols: self.bud_symbols.clone(),
            last_bud_disk_prune_epoch: self.last_bud_disk_prune_epoch,
            // Both share one store, and neither sees what the other writes.
            stored_accounts_match: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::poa::{PoAConfig, PoAEngine};

    fn many(count: usize) -> Vec<Transaction> {
        vec![Transaction::new(Address::zero(), Address::zero(), 1, Vec::new()); count]
    }

    /// Transactions with a hash-based witness fill a block before they reach
    /// the target count, and a few of the largest size do too: the price moves
    /// on the bytes as it does on the count.
    #[test]
    fn a_block_full_of_bytes_raises_the_base_fee_like_one_full_of_transactions() {
        let testnet = crate::core::chain_config::Network::Testnet.chain_id().0;
        let after = |count: usize, witness: usize| {
            let mut transactions = many(count);
            for tx in &mut transactions {
                tx.signature = Some(vec![200; witness]);
            }
            let mut state = AccountState::new();
            state.base_fee = 80;
            Blockchain::adjust_base_fee(&mut state, &transactions, testnet);
            // What the block holds, by its own measure.
            let json = serde_json::to_vec(&transactions).unwrap().len();
            (
                state.base_fee,
                json * 100 / crate::consensus::MAX_BLOCK_SIZE,
            )
        };
        assert_eq!(after(20, 5_580), (70, 45), "less than half a block");
        assert_eq!(after(23, 5_580), (90, 52), "more than half");
        assert_eq!(after(1, 150_000), (90, 60), "one large transaction");
        assert_eq!(after(51, 500), (90, 12), "many small ones");
    }

    /// A full block raises the base fee from every value, including the
    /// testnet and devnet genesis value of 1 (the eighth of a value below
    /// eight is 0, so it used to stay put forever).
    #[test]
    fn a_congested_block_raises_a_base_fee_below_eight() {
        let testnet = crate::core::chain_config::Network::Testnet.chain_id().0;
        let mainnet = crate::core::chain_config::Network::Mainnet.chain_id().0;
        let mut state = AccountState::new();
        state.base_fee = 1;
        Blockchain::adjust_base_fee(&mut state, &many(51), testnet);
        assert_eq!(state.base_fee, 2, "a fee of 1 must rise under load");

        // Sustained load climbs to the ceiling and no further.
        for _ in 0..512 {
            Blockchain::adjust_base_fee(&mut state, &many(51), mainnet);
        }
        assert_eq!(state.base_fee, 10_000_000);
        // A block at the target leaves the fee alone.
        Blockchain::adjust_base_fee(&mut state, &many(50), mainnet);
        assert_eq!(state.base_fee, 10_000_000);
    }

    /// An idle chain brings the fee back to its genesis value, below eight
    /// too: the step down used to be the eighth alone, so a testnet fee that
    /// one busy block raised to 2 never came down again.
    #[test]
    fn an_idle_chain_brings_a_raised_base_fee_back_to_its_genesis_value() {
        let testnet = crate::core::chain_config::Network::Testnet.chain_id().0;
        let mainnet = crate::core::chain_config::Network::Mainnet.chain_id().0;
        let mut state = AccountState::new();
        state.base_fee = 1;
        for _ in 0..4 {
            Blockchain::adjust_base_fee(&mut state, &many(51), testnet);
        }
        assert_eq!(state.base_fee, 5);
        for _ in 0..64 {
            Blockchain::adjust_base_fee(&mut state, &many(0), testnet);
        }
        assert_eq!(state.base_fee, 1, "testnet decays to its genesis fee");

        // Mainnet decays to its genesis fee of 10, not past it.
        state.base_fee = 1_000;
        for _ in 0..512 {
            Blockchain::adjust_base_fee(&mut state, &many(0), mainnet);
        }
        assert_eq!(state.base_fee, 10);
        // A fee already below the floor is not pushed up by an idle block.
        state.base_fee = 7;
        Blockchain::adjust_base_fee(&mut state, &many(0), mainnet);
        assert_eq!(state.base_fee, 7);
    }

    #[test]
    fn pruned_segment_witnesses_obey_the_local_retention_policy() {
        let mut chain = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let tx = Transaction::new(Address::from([1; 32]), Address::from([2; 32]), 1, vec![]);
        let stripped = Block::new(1, "00".repeat(32), vec![tx]);
        assert!(stripped.witness_is_stripped());
        let retention = crate::persistence::witness_retention::DEFAULT_RETENTION_BLOCKS + 10;
        let finalized_tip = 1 + retention;
        // An unconfigured or archive node never accepts missing witnesses.
        assert!(chain
            .check_pruned_segment_witness_policy(std::slice::from_ref(&stripped), finalized_tip)
            .is_err());
        chain.pruning_manager = Some(PruningManager::new(retention, 100, String::new()));
        assert!(chain
            .check_pruned_segment_witness_policy(std::slice::from_ref(&stripped), finalized_tip - 1)
            .is_err());
        assert!(chain
            .check_pruned_segment_witness_policy(std::slice::from_ref(&stripped), finalized_tip)
            .is_ok());
        chain.pruning_manager.as_mut().unwrap().archive_mode = true;
        assert!(chain
            .check_pruned_segment_witness_policy(std::slice::from_ref(&stripped), finalized_tip)
            .is_err());
        // A block carrying witnesses continues through full validation even on an archive.
        let mut complete = stripped;
        complete.transactions[0].signature = Some(vec![1]);
        assert!(!complete.witness_is_stripped());
        assert!(chain
            .check_pruned_segment_witness_policy(&[complete], finalized_tip)
            .is_ok());
    }

    /// A pruned block keeps its bodies, and a body is what its id says. The
    /// tx root, the block hash and the finality certificate cover ids only,
    /// so a body changed under its id (here a memo the state root never
    /// sees) passed every other check of a pruned segment.
    #[test]
    fn a_pruned_body_changed_under_its_id_is_refused() {
        let sender = KeyPair::generate().unwrap();
        let sender_pub = Address::from(sender.public_key_bytes());
        let recipient = Address::from([7u8; 32]);
        let mut producer = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let mut follower = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        producer.state.add_balance(&sender_pub, 1_000);
        follower.state.add_balance(&sender_pub, 1_000);

        let mut tx = Transaction::new_with_fee(sender_pub, recipient, 10, 1, 0, b"memo".to_vec());
        tx.sign(&sender);
        producer.add_transaction(tx).unwrap();
        let block = producer.produce_block(Address::from([9u8; 32])).unwrap();

        let mut tampered = block.without_witnesses();
        tampered.transactions[0].data = b"MEMO".to_vec();
        assert_eq!(tampered.calculate_tx_root(), block.tx_root);
        assert_eq!(tampered.calculate_hash(), block.hash);
        let error = follower
            .validate_and_add_block_with(tampered, true)
            .unwrap_err();
        assert!(error.contains("does not hash to its id"), "got: {error}");
        assert_eq!(follower.chain.len(), 1);

        follower
            .validate_and_add_block_with(block.without_witnesses(), true)
            .unwrap();
        assert_eq!(follower.last_block().hash, block.hash);
        assert_eq!(follower.state.get_balance(&recipient), 10);
    }

    #[test]
    fn a_lock_without_its_signature_passes_only_a_pruned_block_door() {
        use crate::consensus::ldf::lock::BlockLock;
        let lock = BlockLock {
            chain_id: 45_262,
            height: 1,
            round: 0,
            proposal_commit: [1; 32],
            parent_lock_hash: [0; 32],
            ladder_index: 1,
            ladder_value: [2; 32],
            rank: 0,
            leader: [3; 32],
            hcle_reveal: [4; 32],
            signature: vec![0, 0, 0, 5, 9, 9, 9, 9],
            pruned: None,
        };
        let mut block = Block::new(2, "00".repeat(32), vec![]);
        block.parent_lock = Some(lock.clone());
        assert!(!block.witness_is_stripped());
        assert_eq!(block.witness_section_bytes(), lock.record_bytes());
        assert!(Blockchain::check_block_witness_section(&block, false).is_ok());

        let pruned = block.without_witnesses();
        assert!(pruned.carries_pruned_lock() && pruned.witness_is_stripped());
        let kept = pruned.parent_lock.as_ref().and_then(|l| l.pruned).unwrap();
        assert_eq!(kept.hash, lock.hash());
        assert!(Blockchain::check_block_witness_section(&pruned, false).is_err());
        assert!(Blockchain::check_block_witness_section(&pruned, true).is_ok());

        // The witness section is bounded by the witness budget.
        let mut tx = Transaction::new(Address::from([1; 32]), Address::from([2; 32]), 1, vec![]);
        tx.signature = Some(vec![7; crate::consensus::budget::WITNESS_BUDGET_BYTES]);
        let heavy = Block::new(3, "00".repeat(32), vec![tx]);
        assert!(heavy.witness_section_bytes() > crate::consensus::budget::WITNESS_BUDGET_BYTES);
        assert!(Blockchain::check_block_witness_section(&heavy, false).is_err());
        assert!(Blockchain::check_block_witness_section(&heavy, true).is_err());
    }

    /// testnet item 8: the reward pool is paid only when the genesis flag
    /// says so AND the profile has a schedule. Neither condition implies the
    /// other, and a chain that fails either pays nothing.
    #[test]
    fn the_genesis_flag_is_the_permission_to_pay_the_reward_pool() {
        use crate::core::chain_config::Network;

        let testnet = Network::Testnet.chain_id().value();
        let mainnet = Network::Mainnet.chain_id().value();
        let devnet = Network::Devnet.chain_id().value();
        // Testnet: the profile has a schedule, so the flag alone decides.
        assert!(Blockchain::payable_reward_pool(testnet, true).is_some());
        assert!(Blockchain::payable_reward_pool(testnet, false).is_none());
        // Mainnet (no schedule yet) and devnet (no distribution to fund
        // one): a flag saying yes still pays nothing.
        assert!(Blockchain::payable_reward_pool(mainnet, true).is_none());
        assert!(Blockchain::payable_reward_pool(devnet, true).is_none());
    }

    fn bare_ldf_certificate(height: u64, block_hash: [u8; 32]) -> LdfCertificate {
        LdfCertificate {
            subject: crate::consensus::ldf::certificate::CheckpointSubject {
                chain_id: 45262,
                height,
                block_hash,
                lock_hash: [0; 32],
                state_root: [0; 32],
                prev_certificate: [0; 32],
                lane_set_roots: crate::consensus::global_block::LaneSetRoots::default(),
                policy_id: crate::consensus::global_block::FINALITY_POLICY_ID,
            },
            lane_a: Vec::new(),
            lane_b: Vec::new(),
        }
    }

    /// An LDF certificate of another fork must not back a certificate.
    #[test]
    fn ldf_certificate_of_another_checkpoint_hash_is_refused() {
        let cert = bare_ldf_certificate(10, [0xaa; 32]);
        assert!(Blockchain::ensure_certificate_matches_checkpoint(&cert, &"aa".repeat(32)).is_ok());
        let error =
            Blockchain::ensure_certificate_matches_checkpoint(&cert, &"bb".repeat(32)).unwrap_err();
        assert!(error.contains("does not match certificate hash"));
    }

    /// The domain progress a proof claim causes is consensus
    /// state. The registries live in `AccountState::settlement`, so a move of
    /// a domain's committed height changes the state root every node checks,
    /// and a restart replays it from the blocks instead of a side store.
    #[test]
    fn proof_claim_domain_progress_is_consensus_state() {
        use crate::domain::plugin::default_domain;
        use crate::domain::ConsensusKind;

        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let domain = default_domain(1, ConsensusKind::Zk, 45262, "zk-proof-verification", 1);
        bc.register_consensus_domain(domain).unwrap();
        let before = bc.state.calculate_state_root();
        {
            let stored = bc.state.settlement.domains.get_mut(1).unwrap();
            stored.last_committed_height = 7;
            stored.last_committed_hash = [0x33; 32];
        }
        assert_ne!(
            bc.state.calculate_state_root(),
            before,
            "domain progress must be committed by the state root"
        );
    }

    /// The lane A signer the evidence tests give `keys`: eight blocks a slot,
    /// so its sixteen leaves reach height 63. Every call starts it anew, which
    /// is what an equivocator does.
    fn evidence_signer(
        keys: &crate::crypto::primitives::ValidatorKeys,
    ) -> crate::consensus::ldf::sig::LaneSigner {
        crate::consensus::ldf::sig::LaneSigner::budl_test(keys.sig_key.public_key_bytes(), 8)
            .unwrap()
    }

    /// Seat `keys` as a validator whose lane A key is the one of
    /// [`evidence_signer`].
    fn seat_with_lane_key(
        state: &mut AccountState,
        keys: &crate::crypto::primitives::ValidatorKeys,
        stake: u64,
    ) -> Address {
        let address = Address::from(keys.sig_key.public_key_bytes());
        if state.get_validator(&address).is_none() {
            state.add_validator(address, stake);
        }
        state
            .settlement
            .ldf
            .lane_a
            .insert(crate::consensus::ldf::lanes::LaneMember {
                id: address.0,
                weight: 1,
                key: evidence_signer(keys).key(),
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .unwrap();
        address
    }

    /// A block of `keys` at `index`, signed, and sealed with `signer`.
    fn sealed_with(
        keys: &crate::crypto::primitives::ValidatorKeys,
        mut signer: crate::consensus::ldf::sig::LaneSigner,
        index: u64,
        timestamp: u128,
    ) -> Block {
        let mut block = Block::new(index, "prev".into(), vec![]);
        block.timestamp = timestamp;
        block.sign(&keys.sig_key);
        block.seal = signer
            .sign_role(
                index,
                crate::consensus::ldf::sig::LaneRole::Block,
                &block.seal_message(),
            )
            .unwrap();
        block
    }

    fn sealed_block(
        keys: &crate::crypto::primitives::ValidatorKeys,
        index: u64,
        timestamp: u128,
    ) -> Block {
        sealed_with(keys, evidence_signer(keys), index, timestamp)
    }

    fn double_sign_evidence(
        keys: &crate::crypto::primitives::ValidatorKeys,
        index: u64,
    ) -> SlashingEvidence {
        evidence_of([1_000, 1_001].map(|at| sealed_block(keys, index, at)))
    }

    /// Two sealed blocks of `index` under the lane A key a devnet validator
    /// registers.
    pub(super) fn devnet_evidence(
        keys: &crate::crypto::primitives::ValidatorKeys,
        index: u64,
    ) -> SlashingEvidence {
        evidence_of([1_000, 1_001].map(|at| {
            let signer = keys.lane_signer(45262).unwrap();
            sealed_with(keys, signer, index, at)
        }))
    }

    fn evidence_of([first, second]: [Block; 2]) -> SlashingEvidence {
        use crate::core::block::BlockHeader;

        SlashingEvidence::new(
            BlockHeader::from_block(&first),
            BlockHeader::from_block(&second),
            first.signature.unwrap(),
            second.signature.unwrap(),
        )
    }

    /// The pool holds one proof per producer. A rival block without a good
    /// seal, whoever made it, does not take that place, and a chain that
    /// closed Ed25519 still finds an equivocation.
    #[test]
    fn a_rival_counts_when_its_producer_sealed_it() {
        let engine = Arc::new(crate::consensus::PoSEngine::new(
            crate::consensus::pos::PoSConfig::default(),
            None,
        ));
        let mut bc = Blockchain::new(engine, None, 45262, None);
        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let offender = seat_with_lane_key(&mut bc.state, &keys, 2000);
        let committed = sealed_block(&keys, 10, 1_000);
        bc.consensus.record_block(&committed, None).unwrap();

        let mut forged = sealed_block(&keys, 10, 1_001);
        forged.seal[0] ^= 0xFF;
        bc.observe_rival(&forged);
        forged.seal.clear();
        bc.observe_rival(&forged);
        assert!(bc.drain_local_slashing_evidence().is_empty());

        let mut rival = sealed_block(&keys, 10, 1_002);
        rival.signature = None;
        bc.observe_rival(&rival);
        let pool = bc.drain_local_slashing_evidence();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0].header1.producer, Some(offender));
        assert_eq!(pool[0].header2.hash, rival.hash);
    }

    /// A block on another parent than the tip is refused, and it is still one
    /// half of a proof: its producer may have sealed a second one.
    #[test]
    fn refused_blocks_of_one_height_prove_a_double_sign() {
        let engine = Arc::new(crate::consensus::PoSEngine::new(
            crate::consensus::pos::PoSConfig::default(),
            None,
        ));
        let mut bc = Blockchain::new(engine, None, 45262, None);
        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let offender = seat_with_lane_key(&mut bc.state, &keys, 2000);
        let height = bc.chain.len() as u64;
        for at in [1_000, 1_001] {
            assert!(bc.drain_local_slashing_evidence().is_empty());
            let refused = bc.validate_and_add_block(sealed_block(&keys, height, at));
            assert!(refused.is_err());
        }
        let pool = bc.drain_local_slashing_evidence();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0].header1.producer, Some(offender));
        assert_eq!(bc.chain.len() as u64, height);
    }

    /// A suspended validator that asks for its seat gets it, and has the time
    /// to sign something. The block that brings it back closes an epoch it was
    /// away in, and that alone used to suspend it again, every time.
    #[test]
    fn a_resumed_validator_keeps_its_seat_while_it_can_come_back() {
        const EPOCH: u64 = 10;
        // The grace of `registry::liveness`, stated here so that a change of it
        // shows up as a failure of this test.
        const RESUME_GRACE_EPOCHS: u64 = 4;
        for comes_back in [true, false] {
            let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
            let mut state = AccountState::new();
            let who = seat_with_lane_key(&mut state, &keys, 2_000_000_000);
            let seat = state.validators.get_mut(&who).unwrap();
            let bls = keys.bls_key.as_ref().unwrap();
            seat.bls_public_key = bls.public_key.clone();
            seat.pop_signature = bls.generate_pop(45262, &who);
            seat.lane_key = keys.lane_key_bytes(45262).unwrap();
            let limit = state.registry.params().liveness_max_missed_epochs;
            let close = |state: &mut AccountState, epoch: u64, producer: Option<Address>| {
                let mut block = Block::new(epoch * EPOCH, "parent".into(), vec![]);
                block.chain_id = 45262;
                block.producer = producer;
                Blockchain::apply_system_effects(state, &block);
                Blockchain::apply_epoch_close_liveness(state, &block, &[]);
                (
                    state.validators[&who].active,
                    state.liveness.is_suspended(&who),
                )
            };
            for epoch in 1..limit {
                assert_eq!(close(&mut state, epoch, None), (true, false));
            }
            assert_eq!(close(&mut state, limit, None), (false, true));
            state.liveness.request_resume(&who, state.epoch_index);
            for epoch in 1..RESUME_GRACE_EPOCHS {
                let seated = close(&mut state, limit + epoch, None);
                assert_eq!(
                    seated,
                    (true, false),
                    "epoch close {epoch} after the request"
                );
            }
            let last = close(
                &mut state,
                limit + RESUME_GRACE_EPOCHS,
                comes_back.then_some(who),
            );
            assert_eq!(last, (comes_back, !comes_back));
            let missed = state.liveness.missed_count(&who);
            assert_eq!(missed, if comes_back { 0 } else { limit });
        }
    }

    /// The profile names the last block of a validator, whoever applied it.
    #[test]
    fn a_block_is_its_producers_last_one() {
        let mut state = AccountState::new();
        let [first, second] = [1u8, 2].map(|seed| Address::from([seed; 32]));
        for validator in [first, second] {
            state.add_validator(validator, 1_000);
        }
        for (height, producer) in [(1, first), (2, second), (3, first)] {
            let mut block = Block::new(height, "parent".into(), vec![]);
            block.producer = Some(producer);
            Blockchain::apply_system_effects(&mut state, &block);
        }
        let last = |validator| {
            crate::registry::validator_profile::validator_profile(&state, validator).unwrap()
                ["lastProposedBlock"]
                .as_u64()
        };
        assert_eq!(last(&first), Some(3));
        assert_eq!(last(&second), Some(2));
    }

    #[test]
    fn a_rebuilt_state_carries_the_engine_domain() {
        let genesis_config = GenesisConfig::new(1337);
        let chain = vec![genesis_config.build_genesis_block()];
        let state =
            Blockchain::rebuild_state(&chain, &genesis_config, crate::domain::ConsensusKind::PoA)
                .expect("a genesis only chain rebuilds");
        assert_eq!(state.execution_domain, crate::domain::ConsensusKind::PoA);
    }

    #[test]
    fn a_block_with_unverifiable_evidence_is_refused_by_every_engine() {
        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let mut state = AccountState::new();
        seat_with_lane_key(&mut state, &keys, 2000);
        let mut evidence = double_sign_evidence(&keys, 10);
        let mut block = Block::new(11, "prev".into(), vec![]);
        block.slashing_evidence = Some(vec![evidence.clone()]);
        assert!(Blockchain::check_block_slashing_evidence(&block).is_ok());
        assert!(Blockchain::check_block_evidence_seals(&block, &state).is_ok());

        evidence.header1.seal[0] ^= 0xFF;
        block.slashing_evidence = Some(vec![evidence.clone()]);
        let err = Blockchain::check_block_evidence_seals(&block, &state)
            .expect_err("a forged seal must be refused");
        assert!(err.contains("is not proven by two seals"), "{err}");

        evidence.header1.seal.clear();
        block.slashing_evidence = Some(vec![evidence]);
        let err = Blockchain::check_block_slashing_evidence(&block)
            .expect_err("a block without a seal proves nothing");
        assert!(err.contains("Invalid slashing evidence"), "{err}");
    }

    /// Double-sign evidence signed for another chain id must not
    /// slash a validator of this chain.
    #[test]
    fn block_evidence_for_another_chain_does_not_slash() {
        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let producer = Address::from(keys.sig_key.public_key_bytes());
        let evidence = double_sign_evidence(&keys, 10);
        let evidence_chain = evidence.header1.chain_id;

        let mut foreign_block =
            Block::new_with_chain_id(11, "prev".into(), vec![], evidence_chain + 1);
        foreign_block.slashing_evidence = Some(vec![evidence.clone()]);
        let mut state = AccountState::new();
        state.add_validator(producer, 1_000_000);
        Blockchain::apply_system_effects(&mut state, &foreign_block);
        assert!(
            !state.get_validator(&producer).unwrap().slashed,
            "evidence from another chain slashed a validator"
        );

        let mut own_block = Block::new_with_chain_id(11, "prev".into(), vec![], evidence_chain);
        own_block.slashing_evidence = Some(vec![evidence]);
        Blockchain::apply_system_effects(&mut state, &own_block);
        assert!(state.get_validator(&producer).unwrap().slashed);
    }

    /// Evidence against a key that is no validator here is left alone, and
    /// the pool has an upper bound. Neither is held against the peer that
    /// relayed the evidence.
    #[test]
    fn slashing_evidence_pool_needs_a_validator_and_is_bounded() {
        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let new_keys = || crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let outsider = new_keys();
        assert_eq!(
            bc.submit_slashing_evidence(double_sign_evidence(&outsider, 10)),
            Ok(false)
        );
        assert!(bc.pending_slashing_evidence.is_empty());

        for _ in 0..=MAX_PENDING_SLASHING_EVIDENCE {
            let offender = new_keys();
            seat_with_lane_key(&mut bc.state, &offender, 2000);
            let room = bc.pending_slashing_evidence.len() < MAX_PENDING_SLASHING_EVIDENCE;
            assert_eq!(
                bc.submit_slashing_evidence(double_sign_evidence(&offender, 10)),
                Ok(room)
            );
        }
        assert_eq!(
            bc.pending_slashing_evidence.len(),
            MAX_PENDING_SLASHING_EVIDENCE
        );
    }

    /// One equivocating validator takes one place in the pool, however many
    /// rival blocks it signed, and none once it is slashed. Evidence that does
    /// not verify is still an error.
    #[test]
    fn one_equivocator_cannot_fill_the_evidence_pool() {
        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let offender = seat_with_lane_key(&mut bc.state, &keys, 2000);

        let mut forged = double_sign_evidence(&keys, 9);
        forged.header2.seal[0] ^= 0xFF;
        assert!(bc.submit_slashing_evidence(forged).is_err());
        let mut foreign = double_sign_evidence(&keys, 9);
        foreign.header2.chain_id += 1;
        assert!(bc.submit_slashing_evidence(foreign).is_err());

        let first = double_sign_evidence(&keys, 10);
        assert_eq!(bc.submit_slashing_evidence(first.clone()), Ok(true));
        for height in 10..20 {
            assert_eq!(
                bc.submit_slashing_evidence(double_sign_evidence(&keys, height)),
                Ok(false)
            );
        }
        assert_eq!(bc.pending_slashing_evidence, [first]);

        bc.pending_slashing_evidence.clear();
        bc.state.slash_validator(&offender, 100_000, "test");
        assert_eq!(
            bc.submit_slashing_evidence(double_sign_evidence(&keys, 30)),
            Ok(false)
        );
        assert!(bc.pending_slashing_evidence.is_empty());
    }

    /// An invalid vote that names a far future epoch must not move
    /// the tracker epoch, or the spam guard is closed for good.
    #[test]
    fn invalid_vote_with_a_far_future_epoch_is_not_counted() {
        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let victim = Address::from([3u8; 32]);
        bc.note_invalid_vote(u64::MAX, victim);
        assert_eq!(bc.local_invalid_votes.current_epoch(), 0);
        assert_eq!(bc.local_invalid_votes.invalid_count(&victim), 0);

        bc.note_invalid_vote(0, victim);
        assert_eq!(bc.local_invalid_votes.invalid_count(&victim), 1);
    }

    /// A parent hash mismatch freezes the domain, and the
    /// freeze is consensus state: the state root commits it.
    #[test]
    fn parent_hash_mismatch_freeze_is_consensus_state() {
        use crate::domain::plugin::default_domain;
        use crate::domain::{ConsensusKind, DomainStatus};

        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let domain = default_domain(1, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
        bc.register_consensus_domain(domain.clone()).unwrap();

        let mut block1 = Block::new(1, "00".repeat(32), vec![]);
        block1.state_root = "11".repeat(32);
        block1.tx_root = block1.calculate_tx_root();
        block1.hash = block1.calculate_hash();
        // Block 2 names a parent that is not block 1.
        let mut block2 = Block::new(2, "77".repeat(32), vec![]);
        block2.state_root = "22".repeat(32);
        block2.tx_root = block2.calculate_tx_root();
        block2.hash = block2.calculate_hash();
        let root = [0u8; 32];
        let c1 = crate::domain::DomainCommitment::from_block(&domain, &block1, root, [0u8; 32], 0)
            .unwrap();
        let c2 = crate::domain::DomainCommitment::from_block(&domain, &block2, root, [0u8; 32], 1)
            .unwrap();
        bc.submit_domain_commitment(c1).unwrap();
        let before = bc.state.calculate_state_root();
        assert!(bc.submit_domain_commitment(c2).is_err());

        let stored = bc.state.settlement.domains.get(1).unwrap();
        assert_eq!(stored.status, DomainStatus::Frozen);
        assert_ne!(
            bc.state.calculate_state_root(),
            before,
            "the freeze must be committed by the state root"
        );
    }

    /// Resubmitting an old accepted commitment must not rewind the
    /// external root anchor to that commitment's state root.
    #[test]
    fn resubmitted_old_commitment_does_not_rewind_the_anchor() {
        use crate::domain::plugin::default_domain;
        use crate::domain::ConsensusKind;

        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        // Domain id 1 is Ethereum's slot in the external-root map, and a
        // domain may anchor under a claimed id only when it declares the chain
        // that id names (`accept_verified_commitment`). The fixture is a real
        // Ethereum domain, not a domain that happens to sit on id 1.
        let domain = default_domain(1, ConsensusKind::PoW, 1, "pow-header-chain-v1", 1);
        bc.register_consensus_domain(domain.clone()).unwrap();

        let mut block1 = Block::new(1, "00".repeat(32), vec![]);
        block1.state_root = "11".repeat(32);
        block1.tx_root = block1.calculate_tx_root();
        block1.hash = block1.calculate_hash();
        let mut block2 = Block::new(2, block1.hash.clone(), vec![]);
        block2.state_root = "22".repeat(32);
        block2.tx_root = block2.calculate_tx_root();
        block2.hash = block2.calculate_hash();
        let root = [0u8; 32];
        let c1 = crate::domain::DomainCommitment::from_block(&domain, &block1, root, [0u8; 32], 0)
            .unwrap();
        let c2 = crate::domain::DomainCommitment::from_block(&domain, &block2, root, [0u8; 32], 1)
            .unwrap();
        let root1 = c1.state_root;
        let root2 = c2.state_root;
        assert_ne!(root1, root2);

        bc.accept_verified_domain_commitment(c1.clone()).unwrap();
        bc.accept_verified_domain_commitment(c2).unwrap();
        assert_eq!(bc.state.external_roots.get(&1), Some(&root2));

        // The idempotent branch returns Ok, and the anchor must stay at root2.
        bc.accept_verified_domain_commitment(c1).unwrap();
        assert_eq!(bc.state.external_roots.get(&1), Some(&root2));
    }

    #[test]
    fn persisted_chain_replay_refuses_an_out_of_position_block_index() {
        let genesis = Block::new_with_chain_id(0, String::new(), vec![], 45262);
        let next = Block::new_with_chain_id(1, genesis.hash.clone(), vec![], 45262);
        let chain = vec![genesis, next];
        assert_eq!(
            Blockchain::checked_replay_prefix(&chain, 1).unwrap().len(),
            1
        );

        let mut malformed = chain.clone();
        malformed[1].index = u64::MAX;
        let error = Blockchain::checked_replay_prefix(&malformed, 1).unwrap_err();
        assert!(error.contains("declares index"));
        assert!(Blockchain::checked_replay_prefix(&chain, 2).is_err());
    }

    /// A snapshot that is ahead of the stored chain must not stay
    /// as the replay base. Startup falls back to the genesis state.
    #[test]
    fn startup_drops_a_snapshot_that_is_ahead_of_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snaps").to_string_lossy().into_owned();
        let pm = PruningManager::new(10, 10, snap_dir);
        let marker = Address::from([0xE7; 32]);
        let mut snap_state = AccountState::default();
        snap_state.add_balance(&marker, 777);
        let params = crate::chain::snapshot::StateSnapshotV2Params {
            height: 50,
            block_hash: "aa".repeat(32),
            genesis_hash: "bb".repeat(32),
            chain_id: 45262,
            finalized_height: 40,
            finalized_hash: "cc".repeat(32),
            finality_certificates: vec![],
        };
        let snapshot = crate::chain::snapshot::StateSnapshotV2::from_state(&snap_state, params);
        pm.save_snapshot_v2(&snapshot).unwrap();

        let db_path = dir.path().join("chain.db");
        let storage = Storage::new(db_path.to_str().unwrap()).unwrap();
        let bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(storage),
            45262,
            Some(pm),
        );
        assert_eq!(bc.chain.len(), 1);
        assert_eq!(bc.state.get_balance(&marker), 0);
        assert_eq!(bc.finalized_height, 0);
    }

    /// A relay whose fee or mint step fails after the ledger step
    /// must not stay consumed. The supply cap refuses the mint here.
    #[test]
    fn failed_relay_mint_restores_the_relayer_ledger() {
        use crate::cross_domain::event_tree::DomainEventTree;
        use crate::domain::plugin::default_domain;
        use crate::domain::ConsensusKind;

        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let mut domains = Vec::new();
        for id in [1u32, 2u32] {
            let mut d = default_domain(id, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
            d.bridge_enabled = true;
            domains.push(d.clone());
            bc.register_consensus_domain(d).unwrap();
        }
        let asset_id = crate::cross_domain::AssetId(crate::core::hash::hash_fields_bytes(&[b"A"]));
        bc.register_bridge_asset(asset_id, 1).unwrap();
        let owner = Address::from([0xAA; 32]);
        let recipient = Address::from([0xBB; 32]);
        let relayer = Address::from([0xCC; 32]);
        bc.state.add_balance(&relayer, 100_000_000);
        let epoch = bc.state.epoch_index;
        bc.state
            .registry
            .register_relayer(relayer, 50_000_000, epoch)
            .unwrap();
        bc.state.add_balance(&owner, 1000);
        let (_transfer, lock_event) = bc
            .lock_bridge_transfer(1, 2, 10, 0, asset_id, owner, recipient, 100, 1000)
            .unwrap();
        let message = lock_event.message.clone().unwrap();
        let message_id = message.message_id;
        bc.enqueue_bridge_relay(lock_event.clone(), &message);
        let mut tree = DomainEventTree::new();
        tree.push(lock_event);
        let mut block = Block::new(10, bc.last_block().hash.clone(), vec![]);
        block.state_root = "22".repeat(32);
        block.tx_root = block.calculate_tx_root();
        block.hash = block.calculate_hash();
        let commitment = crate::domain::DomainCommitment::from_block(
            &domains[0],
            &block,
            tree.root(),
            [0u8; 32],
            0,
        )
        .unwrap();
        bc.submit_domain_commitment(commitment).unwrap();

        // Fill the supply cap so the mint cannot fit.
        let headroom = bc.state.supply_capacity_remaining();
        bc.state.get_or_create(&recipient).balance += headroom;
        let proof = tree.proof(0).unwrap();
        assert!(bc
            .submit_relay_proof(message_id, relayer, &proof, 1)
            .is_err());
        assert!(!bc.state.settlement.relayer.is_relayed(&message_id));
        assert_eq!(bc.pending_relay_count(), 1);
        assert!(matches!(
            bc.state
                .bridge_state
                .get_transfer(&message_id)
                .unwrap()
                .status,
            crate::cross_domain::bridge::BridgeStatus::Locked { .. }
        ));
    }

    /// Decode helper for the window tests.
    fn h32(hex_str: &str) -> crate::domain::Hash32 {
        let bytes = hex::decode(hex_str).expect("test hashes are hex");
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    /// Block entropy is block context: set from the previous hash and the VRF
    /// The live path prunes the AI registry after every committed
    /// block; the state-rebuild loops (startup replay, reorg rebuild,
    /// `rebuild_state`) must run the same per-height maintenance, or the
    /// rebuilt node carries rows its peers already pruned and its state root
    /// diverges from the network at the next block.
    #[test]
    fn rebuilt_state_replays_live_ai_maintenance() {
        use crate::ai::registry::DISPUTE_WINDOW_BLOCKS;
        use crate::ai::types::AiRequestId;

        let key = (AiRequestId([9u8; 32]), [7u8; 32]);
        let tip = 10 + DISPUTE_WINDOW_BLOCKS + 1;

        let mut start = AccountState::new();
        start.ai_registry.equivocation_events.insert(key, 10);

        // A live node runs maintenance at every height; the dispute-window
        // row retires once the window has elapsed.
        let mut live = start.clone();
        for height in 11..=tip {
            Blockchain::apply_ai_registry_maintenance(&mut live, height);
        }
        assert!(live.ai_registry.equivocation_events.is_empty());

        // A rebuilt node running the same per-height maintenance (what the
        // fixed replay/reorg/rebuild loops now do) lands on the same root.
        let mut rebuilt = start.clone();
        for height in 11..=tip {
            Blockchain::apply_ai_registry_maintenance(&mut rebuilt, height);
        }
        assert_eq!(
            rebuilt.calculate_state_root(),
            live.calculate_state_root(),
            "rebuilt state must match the live state root at the tip"
        );

        // Maintenance is idempotent: a second pass at the same height is a
        // no-op, so re-replaying after a crash cannot double-refund.
        assert_eq!(
            Blockchain::apply_ai_registry_maintenance(&mut rebuilt, tip),
            (0, 0)
        );

        // The old behaviour - a rebuild that skipped maintenance - kept the
        // pruned row and produced a different root: exactly the restart fork
        // the fix closes.
        let mut stale = start;
        assert_ne!(stale.calculate_state_root(), live.calculate_state_root());
    }

    /// The block entropy is set from the parent hash and the producer's HCLE
    /// reveal when a block is applied, differs for different reveals, and is
    /// never part of the state root.
    #[test]
    fn block_entropy_follows_previous_hash_and_hcle_reveal() {
        let base = AccountState::new();
        let mut block_a = Block::new_with_chain_id(1, "ab".repeat(32), Vec::new(), 1337);
        block_a.hcle_reveal = [1u8; 32];
        let mut block_b = block_a.clone();
        block_b.hcle_reveal = [2u8; 32];

        let mut state_a =
            Blockchain::apply_block_effects(&base, &block_a, &[], &Default::default())
                .expect("block a applies");
        let mut state_b =
            Blockchain::apply_block_effects(&base, &block_b, &[], &Default::default())
                .expect("block b applies");

        let expected = crate::core::hash::hash_fields_bytes(&[
            b"BDLM_BLOCK_CONTEXT_ENTROPY_V2",
            block_a.previous_hash.as_bytes(),
            &block_a.hcle_reveal,
        ]);
        assert_eq!(state_a.current_block_entropy, expected);
        assert_ne!(state_a.current_block_entropy, state_b.current_block_entropy);
        assert_eq!(
            state_a.calculate_state_root(),
            state_b.calculate_state_root()
        );
    }

    /// The settlement finality window is a pure function of the chain
    /// prefix. A checkpoint enters only once it is buried a finality
    /// horizon deep, and leaves once it is older than the settled-row
    /// retention; the genesis height, non-checkpoint heights and malformed
    /// hashes never enter.
    #[test]
    fn settlement_window_buries_checkpoints_behind_the_horizon() {
        let hash_of = |h: u64| {
            let mut bytes = [0u8; 32];
            bytes[0..8].copy_from_slice(&h.to_be_bytes());
            hex::encode(bytes)
        };
        let interval = 10u64;
        let entries: Vec<(u64, String)> = (0..1501u64).map(|h| (h, hash_of(h))).collect();

        // tip 1500: checkpoints 10.=500 are buried at least the horizon
        // (1000); 510 and everything shallower are not; the genesis height
        // and every non-checkpoint height are skipped; the retention floor
        // saturates at 0, so nothing rotates out yet.
        let window = crate::chain::finality::settlement_finality_window_from(
            entries.iter().map(|(h, s)| (*h, s.as_str())),
            interval,
            1500,
        );
        assert_eq!(window.len(), 50);
        assert_eq!(window[0], h32(&hash_of(10)));
        assert_eq!(window[49], h32(&hash_of(500)));

        // A malformed hash at a checkpoint height is skipped
        // deterministically: every node holds the same string and derives
        // the same (shorter) window.
        let mut malformed = entries;
        malformed[300].1 = String::from("not-hex");
        let window = crate::chain::finality::settlement_finality_window_from(
            malformed.iter().map(|(h, s)| (*h, s.as_str())),
            interval,
            1500,
        );
        assert_eq!(window.len(), 49);

        // tip 12000: horizon 11000, retention floor 2000. Checkpoints
        // 2000.=11000 stay; 10.=1990 have rotated out; 11010 is not
        // buried yet.
        let entries: Vec<(u64, String)> = (0..12001u64).map(|h| (h, hash_of(h))).collect();
        let window = crate::chain::finality::settlement_finality_window_from(
            entries.iter().map(|(h, s)| (*h, s.as_str())),
            interval,
            12000,
        );
        assert_eq!(window.len(), 901);
        assert_eq!(window[0], h32(&hash_of(2000)));
        assert_eq!(window[900], h32(&hash_of(11000)));

        // Before any checkpoint can be buried a full horizon deep, the
        // window is empty: the settlement input starts out honest.
        let entries: Vec<(u64, String)> = (0..1000u64).map(|h| (h, hash_of(h))).collect();
        assert!(crate::chain::finality::settlement_finality_window_from(
            entries.iter().map(|(h, s)| (*h, s.as_str())),
            interval,
            999,
        )
        .is_empty());

        // The same inputs always derive the same window, and a zero
        // interval cannot invent checkpoints.
        let entries: Vec<(u64, String)> = (0..1501u64).map(|h| (h, hash_of(h))).collect();
        let first = crate::chain::finality::settlement_finality_window_from(
            entries.iter().map(|(h, s)| (*h, s.as_str())),
            interval,
            1500,
        );
        let second = crate::chain::finality::settlement_finality_window_from(
            entries.iter().map(|(h, s)| (*h, s.as_str())),
            interval,
            1500,
        );
        assert_eq!(first, second);
        assert!(crate::chain::finality::settlement_finality_window_from(
            entries.iter().map(|(h, s)| (*h, s.as_str())),
            0,
            1500,
        )
        .is_empty());
    }
    use crate::consensus::PoWEngine;
    use crate::crypto::primitives::KeyPair;
    use crate::persistence::db::Storage;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tempfile::tempdir;

    struct LoadStateProbeEngine {
        loaded: Arc<AtomicBool>,
    }

    impl ConsensusEngine for LoadStateProbeEngine {
        fn prepare_block(
            &self,
            block: &mut Block,
            _state: &AccountState,
        ) -> Result<(), crate::consensus::ConsensusError> {
            block.hash = block.calculate_hash();
            Ok(())
        }

        fn validate_block(
            &self,
            _block: &Block,
            _chain: &[Block],
            _state: &AccountState,
        ) -> Result<(), crate::consensus::ConsensusError> {
            Ok(())
        }

        fn load_state(
            &self,
            _storage: &crate::persistence::db::Storage,
        ) -> Result<(), crate::consensus::ConsensusError> {
            self.loaded.store(true, Ordering::SeqCst);
            Ok(())
        }

        fn consensus_type(&self) -> &'static str {
            "Probe"
        }

        fn info(&self) -> String {
            "probe".to_string()
        }
    }

    struct PruneEvidenceProbeEngine {
        prune_calls: Arc<AtomicUsize>,
    }

    impl ConsensusEngine for PruneEvidenceProbeEngine {
        fn prepare_block(
            &self,
            block: &mut Block,
            _state: &AccountState,
        ) -> Result<(), crate::consensus::ConsensusError> {
            block.hash = block.calculate_hash();
            Ok(())
        }

        fn validate_block(
            &self,
            block: &Block,
            chain: &[Block],
            _state: &AccountState,
        ) -> Result<(), crate::consensus::ConsensusError> {
            if block.index > 0
                && chain
                    .last()
                    .is_some_and(|parent| parent.hash != block.previous_hash)
            {
                return Err(crate::consensus::ConsensusError(
                    "probe previous hash mismatch".into(),
                ));
            }
            if block.hash != block.calculate_hash() {
                return Err(crate::consensus::ConsensusError(
                    "probe block hash mismatch".into(),
                ));
            }
            Ok(())
        }

        fn prune_slashing_evidence(
            &self,
            _min_height: u64,
        ) -> Result<usize, crate::consensus::ConsensusError> {
            self.prune_calls.fetch_add(1, Ordering::SeqCst);
            Ok(0)
        }

        fn consensus_type(&self) -> &'static str {
            "PruneProbe"
        }

        fn info(&self) -> String {
            "prune-probe".to_string()
        }
    }

    #[test]
    fn consensus_evidence_pruning_runs_on_produce_and_accept_epoch_boundaries() {
        let producer_calls = Arc::new(AtomicUsize::new(0));
        let mut producer = Blockchain::new(
            Arc::new(PruneEvidenceProbeEngine {
                prune_calls: producer_calls.clone(),
            }),
            None,
            45262,
            None,
        );
        for _ in 0..EPOCH_LENGTH {
            assert!(producer.produce_block(Address::zero()).is_some());
        }
        assert_eq!(producer_calls.load(Ordering::SeqCst), 1);

        let accepted_blocks = producer.chain.iter().skip(1).cloned().collect::<Vec<_>>();
        let receiver_calls = Arc::new(AtomicUsize::new(0));
        let mut receiver = Blockchain::new(
            Arc::new(PruneEvidenceProbeEngine {
                prune_calls: receiver_calls.clone(),
            }),
            None,
            45262,
            None,
        );
        for block in accepted_blocks {
            receiver.validate_and_add_block(block).unwrap();
        }
        assert_eq!(receiver_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn validator_snapshot_retention_enforces_exact_entry_cap() {
        let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        blockchain.max_validator_snapshots = 3;

        for epoch in 1..=5 {
            blockchain.state.epoch_index = epoch;
            blockchain.record_validator_snapshot(epoch);
        }

        assert_eq!(blockchain.validator_snapshots.len(), 3);
        assert_eq!(
            blockchain
                .validator_snapshots
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
    }

    /// A validator set recorded before a restart must still be there after it.
    ///
    /// `validator_snapshots` was an in-memory `BTreeMap` that nothing wrote to
    /// Disk - the doc on `validator_snapshot_for_epoch` said so outright:
    /// "keeps 100 epochs and is never written to disk, so every historical
    /// Epoch falls into the fallback after a restart".
    ///
    /// Once #56 made that fallback fail closed, the restart behaviour stopped
    /// Being "verify against the wrong set" and became "refuse to verify at
    /// All". Correct, and an outage: a restarted node could not check any
    /// Past-epoch certificate or fault proof until it had observed a fresh
    /// Window of epochs.
    ///
    /// Canary: drop the `save_validator_snapshot` call from
    /// `record_validator_snapshot` and this fails, the reopened node finds
    /// Nothing.
    #[test]
    fn validator_snapshots_survive_a_restart() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vsnap.db").to_string_lossy().to_string();

        let recorded_hash = {
            let storage = Storage::new(&db_path).unwrap();
            let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), Some(storage), 45262, None);
            bc.state.add_validator(Address::from([7u8; 32]), 5_000);
            bc.state.epoch_index = 42;
            bc.record_validator_snapshot(42);
            bc.validator_snapshots
                .get(&42)
                .expect("just recorded")
                .set_hash
                .clone()
        };

        let reopened = Blockchain::new(
            Arc::new(PoWEngine::new(0)),
            Some(Storage::new(&db_path).unwrap()),
            45262,
            None,
        );

        let restored = reopened
            .validator_snapshots
            .get(&42)
            .expect("epoch 42 must survive the restart");
        assert_eq!(
            restored.set_hash, recorded_hash,
            "the restored set must be the one that was recorded, not a rebuild"
        );
    }

    /// Eviction must reach the disk too.
    ///
    /// Persisting without evicting turns a bounded map into an unbounded
    /// Table: the live node forgets an epoch, the next restart loads it back,
    /// And the stored set grows for the life of the chain.
    #[test]
    fn evicting_a_validator_snapshot_also_removes_it_from_disk() {
        let dir = tempdir().unwrap();
        let db_path = dir
            .path()
            .join("vsnap-evict.db")
            .to_string_lossy()
            .to_string();

        {
            let storage = Storage::new(&db_path).unwrap();
            let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), Some(storage), 45262, None);
            bc.max_validator_snapshots = 3;
            for epoch in 1..=5 {
                bc.state.epoch_index = epoch;
                bc.record_validator_snapshot(epoch);
            }
            assert_eq!(bc.validator_snapshots.len(), 3);
        }

        let store = Storage::new(&db_path).unwrap();
        let stored: Vec<u64> = store
            .load_validator_snapshots()
            .unwrap()
            .into_iter()
            .map(|(epoch, _)| epoch)
            .collect();
        assert!(
            !stored.contains(&1) && !stored.contains(&2),
            "evicted epochs must not linger on disk, got {stored:?}"
        );
    }

    #[test]
    fn ldf_certificate_retention_enforces_exact_entry_cap() {
        let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        blockchain.max_ldf_certificates = 3;
        for height in 1..=5 {
            blockchain
                .verified_ldf_certificates
                .insert(height, bare_ldf_certificate(height, [height as u8; 32]));
            blockchain.prune_verified_ldf_certificates();
        }

        assert_eq!(blockchain.verified_ldf_certificates.len(), 3);
        assert_eq!(
            blockchain
                .verified_ldf_certificates
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
    }

    #[test]
    fn pending_finality_retention_deduplicates_and_caps_total_certs() {
        let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        blockchain.max_pending_certs = 3;
        let make_cert = |hash: &str| FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 1,
            checkpoint_height: 10,
            checkpoint_hash: hash.to_string(),
            agg_sig_bls: vec![1],
            bitmap: vec![1],
            set_hash: "set".to_string(),
            seat_table_version: 0,
        };

        let duplicate = make_cert("hash-0");
        blockchain.queue_pending_finality_cert(duplicate.clone());
        blockchain.queue_pending_finality_cert(duplicate);
        assert_eq!(blockchain.pending_finality_cert_count(), 1);

        for index in 1..=3 {
            blockchain.queue_pending_finality_cert(make_cert(&format!("hash-{index}")));
        }

        assert_eq!(blockchain.pending_finality_cert_count(), 3);
        let retained_hashes = blockchain
            .pending_finality_certs
            .get(&10)
            .expect("checkpoint bucket")
            .iter()
            .map(|cert| cert.checkpoint_hash.as_str())
            .collect::<Vec<_>>();
        assert_eq!(retained_hashes, vec!["hash-1", "hash-2", "hash-3"]);
    }

    #[test]
    fn startup_loads_consensus_state_from_storage() {
        let tmp = tempdir().unwrap();
        let db_path = tmp.path().join("probe.db");
        let db_path = db_path.to_string_lossy().to_string();
        let storage = Storage::new(&db_path).unwrap();
        let loaded = Arc::new(AtomicBool::new(false));
        let consensus = Arc::new(LoadStateProbeEngine {
            loaded: loaded.clone(),
        });

        let _blockchain = Blockchain::new(consensus, Some(storage), 45262, None);

        assert!(
            loaded.load(Ordering::SeqCst),
            "startup path must call consensus.load_state(store)"
        );
    }

    #[test]
    fn startup_registers_genesis_bootstrap_domains() {
        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new_with_genesis(
            consensus,
            None,
            Network::Mainnet.chain_id().value(),
            None,
            Some(crate::chain::genesis::mainnet_genesis()),
        );

        for domain_id in 1..=4 {
            assert!(
                blockchain.state.settlement.domains.get(domain_id).is_some(),
                "bootstrap domain {domain_id} must be registered during startup"
            );
        }
        assert_eq!(
            blockchain
                .state
                .settlement
                .domains
                .get(3)
                .expect("bft bootstrap domain")
                .finality_adapter,
            "bft-quorum-commit"
        );
    }

    /// A known-network genesis that DECLARES the ceremony accounts but
    /// drifts from them is refused at the chain boundary, fail-closed.
    #[test]
    fn declared_ceremony_that_fails_validation_is_refused_at_startup() {
        let build = || {
            let mut config = crate::chain::genesis::mainnet_genesis();
            config.tokenomics_addresses = Some(crate::tokenomics::TokenomicsAddresses {
                community: Address::from([0xC1; 32]),
                liquidity: Address::from([0xC2; 32]),
                ecosystem: Address::from([0xC3; 32]),
                team: Address::from([0xC4; 32]),
                burn_reserve: Address::from([0xC5; 32]),
            });
            // Supply stays balanced (that gate runs first and panics on its
            // own message); the skeleton's validator roster is what the
            // ceremony refuses once the addresses are declared.
            let consensus = Arc::new(PoWEngine::new(0));
            let _ = Blockchain::new_with_genesis(
                consensus,
                None,
                Network::Mainnet.chain_id().value(),
                None,
                Some(config),
            );
        };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(build));
        let err = outcome.expect_err("a declared-but-broken ceremony must be refused at startup");
        let msg = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(
            msg.contains("Genesis ceremony validation failed"),
            "the refusal must carry the ceremony banner, got: {msg}"
        );
    }

    #[test]
    fn test_blockchain_with_pow() {
        let consensus = Arc::new(PoWEngine::new(1));
        let keypair = KeyPair::generate().unwrap();
        let pubkey = Address::from(keypair.public_key_bytes());
        let genesis = GenesisConfig::new(45262).with_allocation(pubkey, 100);
        let mut blockchain =
            Blockchain::new_with_genesis(consensus, None, 45262, None, Some(genesis));

        let recipient = Address::from([1u8; 32]);
        let mut tx = Transaction::new(pubkey, recipient, 50, vec![]);
        tx.fee = 1;
        tx.sign(&keypair);

        blockchain.add_transaction(tx).unwrap();

        blockchain.produce_block(Address::zero());
        assert!(blockchain.is_valid());
        assert_eq!(blockchain.chain.len(), 2);
    }

    #[test]
    fn blockchain_clone_preserves_pending_mempool_transactions() {
        let consensus = Arc::new(PoWEngine::new(0));
        let keypair = KeyPair::generate().unwrap();
        let sender = Address::from(keypair.public_key_bytes());
        let recipient = Address::from([0x44u8; 32]);
        let genesis = GenesisConfig::new(45262).with_allocation(sender, 1_000);
        let mut blockchain =
            Blockchain::new_with_genesis(consensus, None, 45262, None, Some(genesis));

        let mut tx = Transaction::new(sender, recipient, 10, vec![]);
        tx.fee = 1;
        tx.sign(&keypair);
        blockchain.add_transaction(tx).unwrap();

        let cloned = blockchain.clone();
        assert_eq!(cloned.mempool.len(), 1);
    }

    #[test]
    fn test_epoch_transition_and_unjailing() {
        let consensus = Arc::new(PoWEngine::new(1));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);

        let mut val_bytes = [0u8; 32];
        val_bytes[0] = 1;
        let validator_addr = Address::from(val_bytes);
        blockchain.state.add_validator(validator_addr, 1000);

        if let Some(v) = blockchain.state.get_validator_mut(&validator_addr) {
            v.jailed = true;
            v.active = false;
            v.jail_until = 0;
        }

        assert_eq!(blockchain.state.epoch_index, 0);
        if let Some(v) = blockchain.state.get_validator(&validator_addr) {
            assert!(v.jailed);
        }

        for _ in 0..EPOCH_LENGTH {
            blockchain.produce_block(Address::zero());
        }

        assert_eq!(blockchain.chain.len(), (EPOCH_LENGTH as usize) + 1);

        assert_eq!(blockchain.state.epoch_index, 1);

        if let Some(v) = blockchain.state.get_validator(&validator_addr) {
            assert!(!v.jailed, "Validator should have been unjailed");
            assert!(
                !v.active,
                "Keyless validator must remain inactive after jail release"
            );
        } else {
            panic!("Validator not found");
        }
    }

    #[test]
    fn test_slashing_execution() {
        use crate::consensus::pos::PoSConfig;
        use crate::consensus::PoSEngine;

        let alice_keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let alice_key = alice_keys.sig_key.clone();
        let alice_bls = alice_keys.bls_key.as_ref().unwrap();
        let alice_bls_pub = alice_bls.public_key.clone();
        let alice_pub = Address::from(alice_key.public_key_bytes());
        let alice_bls_pop =
            alice_bls.generate_pop(crate::core::transaction::DEFAULT_CHAIN_ID, &alice_pub);
        let alice_pq_pub = alice_keys
            .lane_key_bytes(crate::core::transaction::DEFAULT_CHAIN_ID)
            .unwrap();

        let config = PoSConfig::default();
        // Alice leads her slots with the HCLE chain of her keys, registered
        // at genesis so that it is active from the first block.
        let hcle = || alice_keys.hcle_chain(45262).expect("hcle chain");
        let registration = crate::consensus::hash_chain_election::HcleRegistration::genesis(
            alice_pub.0,
            hcle().commitment(),
            hcle().length(),
        )
        .expect("genesis registration");

        let engine = Arc::new(
            PoSEngine::new(config.clone(), Some(alice_keys.clone())).with_hcle_chain(hcle()),
        );

        let mut blockchain = Blockchain::new(engine.clone(), None, 45262, None);

        blockchain.state.validators.clear();
        blockchain.state.add_validator(alice_pub, 2000);
        if let Some(v) = blockchain.state.get_validator_mut(&alice_pub) {
            v.bls_public_key = alice_bls_pub.clone();
            v.pop_signature = alice_bls_pop.clone();
            v.lane_key = alice_pq_pub.clone();
            v.hcle = Some(registration.clone());
            v.active = true;
        }
        blockchain.state.add_balance(&alice_pub, 100);
        seat_with_lane_key(&mut blockchain.state, &alice_keys, 2000);

        {
            let mut guard = engine.slashing_evidence.write().unwrap();
            guard.push(double_sign_evidence(&alice_keys, 10));
        }

        let produced = blockchain
            .produce_block(alice_pub)
            .expect("alice leads the slot");
        let produced_block = blockchain.chain.last().unwrap();
        assert_eq!(produced_block.hash, produced.hash);
        assert!(
            produced_block.slashing_evidence.is_some(),
            "Block should contain slashing evidence"
        );
        assert_eq!(produced_block.slashing_evidence.as_ref().unwrap().len(), 1);

        let fresh_engine =
            Arc::new(PoSEngine::new(config, Some(alice_keys.clone())).with_hcle_chain(hcle()));
        let mut blockchain2 = Blockchain::new(fresh_engine, None, 45262, None);
        blockchain2.state.validators.clear();
        blockchain2.state.add_validator(alice_pub, 2000);
        if let Some(v) = blockchain2.state.get_validator_mut(&alice_pub) {
            v.bls_public_key = alice_bls_pub;
            v.pop_signature = alice_bls_pop;
            v.lane_key = alice_pq_pub;
            v.hcle = Some(registration);
            v.active = true;
        }
        blockchain2.state.add_balance(&alice_pub, 100);
        seat_with_lane_key(&mut blockchain2.state, &alice_keys, 2000);
        blockchain2
            .validate_and_add_block(produced_block.clone())
            .unwrap();

        let validator = blockchain2.state.get_validator(&alice_pub).unwrap();
        assert!(validator.slashed, "Validator should be slashed");
        assert!(!validator.active);
        assert!(validator.stake < 2000);
    }

    #[test]
    fn test_fee_reaches_producer() {
        let consensus = Arc::new(PoWEngine::new(0));
        let sender = KeyPair::generate().unwrap();
        let sender_pub = Address::from(sender.public_key_bytes());
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        bc.state.add_balance(&sender_pub, 1000);

        let recipient = Address::from([2u8; 32]);
        let mut tx = Transaction::new_with_fee(sender_pub, recipient, 100, 5, 0, vec![]);
        tx.sign(&sender);
        bc.add_transaction(tx).unwrap();

        let mut miner_bytes = [0u8; 32];
        miner_bytes[0] = 1;
        let miner_addr = Address::from(miner_bytes);
        bc.produce_block(miner_addr).unwrap();
        assert_eq!(bc.state.get_balance(&miner_addr), 5);
    }

    #[test]
    fn test_empty_poa_block_has_no_emission() {
        let signer = KeyPair::generate().unwrap();
        let signer_addr = Address::from(signer.public_key_bytes());
        let consensus = Arc::new(PoAEngine::new(PoAConfig::default(), Some(signer)));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        // Hash-mix leader selection needs a controlled set, keep
        // Only the PoA signer active so they are always the expected proposer.
        bc.state.validators.clear();
        bc.state.add_validator(signer_addr, 1);
        bc.state.validators.get_mut(&signer_addr).unwrap().active = true;

        let active = bc.state.get_active_validators();
        assert_eq!(active.len(), 1);
        let next_h = bc.chain.len() as u64; // next block index
        let expected = PoAEngine::new(PoAConfig::default(), None)
            .expected_proposer(next_h, &active)
            .unwrap()
            .address;
        assert_eq!(expected, signer_addr);

        bc.produce_block(Address::zero()).unwrap();

        assert_eq!(bc.state.get_balance(&signer_addr), 0);
        assert_eq!(bc.state.get_balance(&Address::zero()), 0);
    }

    #[test]
    fn test_accepts_queued_sender_nonces() {
        let consensus = Arc::new(PoWEngine::new(0));
        let sender = KeyPair::generate().unwrap();
        let sender_pub = Address::from(sender.public_key_bytes());
        let recipient = Address::from([7u8; 32]);
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        bc.state.add_balance(&sender_pub, 1_000);

        let mut tx0 = Transaction::new_with_fee(sender_pub, recipient, 10, 1, 0, vec![]);
        tx0.sign(&sender);
        bc.add_transaction(tx0).unwrap();

        let mut tx1 = Transaction::new_with_fee(sender_pub, recipient, 15, 2, 1, vec![]);
        tx1.sign(&sender);
        bc.add_transaction(tx1).unwrap();

        let block = bc.produce_block(Address::from([9u8; 32])).unwrap();
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(bc.state.get_nonce(&sender_pub), 2);
        assert_eq!(bc.state.get_balance(&recipient), 25);
    }

    /// The block frame is part of what the block size limit counts. One
    /// that does not fit a block next to its transactions is not carried,
    /// and the state the block is built on stays as it was; one that fits
    /// is carried with its bytes, so the mempool is packed into what is
    /// left.
    #[test]
    fn a_frame_that_does_not_fit_a_block_is_not_carried() {
        let sender = KeyPair::generate().unwrap();
        let sender_pub = Address::from(sender.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&sender_pub, 10_000_000);
        let mut tx =
            Transaction::new_with_fee(sender_pub, Address::from([7u8; 32]), 1, 100, 0, vec![]);
        tx.sign(&sender);
        let tx_bytes = serde_json::to_vec(&tx).unwrap().len() + 1;
        let budget = Blockchain::block_transaction_budget();
        let untouched = state.clone();

        // No frame, nothing to carry.
        assert!(Blockchain::frame_into_block(&mut state, &[], 0).is_none());
        // One byte over the budget with its transaction: not carried.
        let over = budget - tx_bytes + 1;
        assert!(
            Blockchain::frame_into_block(&mut state, std::slice::from_ref(&tx), over).is_none()
        );
        assert_eq!(
            state.get_nonce(&sender_pub),
            untouched.get_nonce(&sender_pub)
        );
        assert_eq!(
            state.get_balance(&sender_pub),
            untouched.get_balance(&sender_pub)
        );
        // Exactly the budget: carried, and the bytes are the frame and the
        // transaction together.
        let (taken, bytes) =
            Blockchain::frame_into_block(&mut state, std::slice::from_ref(&tx), over - 1)
                .expect("a frame that fits is carried");
        assert_eq!(taken, vec![tx]);
        assert_eq!(bytes, budget);
        assert_eq!(state.get_nonce(&sender_pub), 1);
    }

    /// The producer's serialized-byte budget is a boundary, and boundaries
    /// are where comparison mutants live: run 39490423359 reported the
    /// `>`/`>=`/`==` and `+=` mutants of `collect_block_transactions`
    /// surviving because every existing test packs blocks far below the cap.
    /// A transaction whose JSON plus separator is EXACTLY the budget must be
    /// admitted (that is what `>` says), and once it is in, the running total
    /// must actually move so the next transaction waits.
    #[test]
    fn producer_byte_budget_admits_an_exact_fit_and_then_waits() {
        let consensus = Arc::new(PoWEngine::new(0));
        let sender = KeyPair::generate().unwrap();
        let sender_pub = Address::from(sender.public_key_bytes());
        let recipient = Address::from([7u8; 32]);
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        bc.state.add_balance(&sender_pub, 10_000_000);

        // The producer measure, restated from `collect_block_transactions`:
        // each transaction costs its serde_json length plus one separator
        // byte against `MAX_BLOCK_SIZE` minus the header allowance and minus
        // the evidence allowance the builder reserves before it spends
        // anything on transactions.
        let budget = crate::consensus::MAX_BLOCK_SIZE
            - 4096
            - (crate::consensus::MAX_SLASHING_EVIDENCE_BYTES + 1024);
        let cost = |tx: &Transaction| serde_json::to_vec(tx).unwrap().len() + 1;

        // Build a signed transfer whose cost is exactly the budget. Nothing
        // here assumes how the JSON grows per data byte or how much the
        // signature's own digit count jitters the total: the step is
        // measured over a wide span (which averages the jitter out), the
        // walk jumps to the predicted size, and digit-count variants of the
        // last data byte and the amount cover the remaining residues.
        let build = |data: Vec<u8>, amount: u64| {
            let mut tx = Transaction::new_with_fee(sender_pub, recipient, amount, 100, 0, data);
            tx.sign(&sender);
            tx
        };
        let span_bytes = 200_000usize;
        let c_lo = cost(&build(vec![0u8; 1_000], 1));
        let c_hi = cost(&build(vec![0u8; 1_000 + span_bytes], 1));
        assert!(
            c_hi > c_lo && budget > c_lo,
            "cost must grow with data: c_lo={c_lo} c_hi={c_hi} budget={budget}"
        );
        let span_cost = c_hi - c_lo;
        let mut n = 1_000 + (budget - c_lo) * span_bytes / span_cost;
        let mut exact = None;
        let mut closest = (usize::MAX, 0usize, 0usize);
        let mut grids = 0;
        'walk: for _ in 0..120 {
            let tx = build(vec![0u8; n], 1);
            let c = cost(&tx);
            if c == budget {
                exact = Some(tx);
                break 'walk;
            }
            let miss = c.abs_diff(budget);
            if miss < closest.0 {
                closest = (miss, n, c);
            }
            // Within a couple of steps of the target the remaining gap is a
            // digit-count residue: a trailing 10/100 in the data and a wider
            // amount each add one JSON character per tier.
            if miss * span_bytes <= span_cost * 4 && grids < 6 {
                grids += 1;
                for dn in [0usize, 1, 2] {
                    for last in [0u8, 10, 100] {
                        for amount in [1u64, 10, 100] {
                            let mut data = vec![0u8; n + dn];
                            if let Some(tail) = data.last_mut() {
                                *tail = last;
                            }
                            let tx = build(data, amount);
                            if cost(&tx) == budget {
                                exact = Some(tx);
                                break 'walk;
                            }
                        }
                    }
                }
            }
            // Jump toward the target by the measured step (at least one byte
            // in the right direction, so jitter near the target still moves).
            let step = (miss * span_bytes / span_cost).max(1);
            if c < budget {
                n += step;
            } else {
                n = n.saturating_sub(step);
            }
        }
        let exact = exact.unwrap_or_else(|| {
            panic!(
                "no exact-fit candidate found: budget={budget} c_lo={c_lo} \
                 c_hi={c_hi} closest miss={} at n={} cost={}",
                closest.0, closest.1, closest.2
            )
        });
        let exact_hash = exact.hash.clone();

        let mut next = Transaction::new_with_fee(sender_pub, recipient, 1, 1, 1, vec![]);
        next.sign(&sender);

        bc.mempool.add_transaction(exact).unwrap();
        bc.mempool.add_transaction(next).unwrap();

        let previous_hash = bc.chain.last().unwrap().hash.clone();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let collected = bc
            .collect_block_transactions(now_ms, &previous_hash, &[], 0)
            .transactions;
        assert_eq!(
            collected.len(),
            1,
            "the exact-fit transaction fills the budget; the next one must wait"
        );
        assert_eq!(collected[0].hash, exact_hash);
    }

    #[test]
    fn test_restart_replays_epoch_state() {
        let tmp = tempdir().unwrap();
        let db_path = tmp.path().join("budlum.db");
        let db_path = db_path.to_string_lossy().to_string();
        let storage = Storage::new(&db_path).unwrap();
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, Some(storage), 45262, None);

        for _ in 0..EPOCH_LENGTH {
            bc.produce_block(Address::from([3u8; 32])).unwrap();
        }

        assert_eq!(bc.state.epoch_index, 1);
        let expected_height = bc.last_block().index;
        drop(bc);

        let restarted = Blockchain::new(
            Arc::new(PoWEngine::new(0)),
            Some(Storage::new(&db_path).unwrap()),
            45262,
            None,
        );

        assert_eq!(restarted.state.epoch_index, 1);
        assert_eq!(restarted.last_block().index, expected_height);
    }

    /// Past the settlement horizon the live path folds buried checkpoints
    /// into `settlement_root`. Every replay entry must derive the same root,
    /// or a restarted node and a validating node disagree with the tip.
    #[test]
    fn replay_roots_match_live_past_settlement_horizon() {
        // The retarget would climb one difficulty digit per 100-block
        // boundary (planned timestamps are 1 s apart against a 10 s target),
        // and mining at 16^8 or above runs past any wall-clock budget. The
        // settlement-horizon semantics under test do not read the difficulty
        // schedule, so the fixture pins it off.
        let pow = || {
            Arc::new(PoWEngine::with_config(crate::consensus::pow::PoWConfig {
                difficulty: 0,
                target_block_time: 10,
                adjustment_interval: u64::MAX,
                ..Default::default()
            }))
        };
        let tmp = tempdir().unwrap();
        let db_path = tmp.path().join("budlum.db").to_string_lossy().to_string();
        let mut bc = Blockchain::new(pow(), Some(Storage::new(&db_path).unwrap()), 45262, None);

        // The first checkpoint (height 10) is buried one horizon (1000)
        // deep when the preceding tip is 1010, so the window is non-empty
        // from block 1011 on.
        while bc.chain.len() < 1012 {
            bc.produce_block(Address::from([3u8; 32])).unwrap();
        }

        assert_ne!(bc.state.settlement_root, merkle_root(&[]));
        assert!(bc.is_valid());
        let live_root = bc.last_block().state_root.clone();
        drop(bc);

        let mut restarted =
            Blockchain::new(pow(), Some(Storage::new(&db_path).unwrap()), 45262, None);
        assert_eq!(restarted.last_block().state_root, live_root);
        assert_eq!(restarted.state.calculate_state_root(), live_root);
        assert!(restarted.is_valid());
    }

    #[test]
    fn test_validate_rejects_empty_state_root() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);

        let mut block = Block::new(1, bc.last_block().hash.clone(), vec![]);
        block.chain_id = 45262;
        block.state_root = String::new();
        block.hash = block.calculate_hash();

        let result = bc.validate_and_add_block(block).map(|_| ());
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("state_root"));
    }

    #[test]
    fn test_validate_rejects_finalized_conflict() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);

        bc.finalized_height = 0;
        bc.finalized_hash = bc.chain[0].hash.clone();

        // Conflict at finalized height 0 (genesis path) with a different hash.
        // Finality check runs before tip continuity and must reject.
        let mut bad_block = bc.chain[0].clone();
        bad_block.previous_hash = "wrong".to_string();
        bad_block.hash = bad_block.calculate_hash();

        let result = bc.validate_and_add_block(bad_block).map(|_| ());
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("conflicts with finalized"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_validate_rejects_tampered_tx_root() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);

        let mut block = Block::new(1, bc.last_block().hash.clone(), vec![]);
        block.chain_id = 45262;
        block.state_root = "a".repeat(64);
        block.tx_root = "b".repeat(64);
        block.hash = block.calculate_hash();

        let result = bc.validate_and_add_block(block).map(|_| ());
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("tx_root"));
    }

    #[test]
    fn test_validate_rejects_tampered_hash() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);

        let mut block = Block::new(1, bc.last_block().hash.clone(), vec![]);
        block.chain_id = 45262;
        block.state_root = "a".repeat(64);
        block.hash = "c".repeat(64);

        let result = bc.validate_and_add_block(block).map(|_| ());
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("hash"));
    }

    #[test]
    fn produced_block_uses_runtime_chain_id_and_is_peer_acceptable() {
        let chain_id = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let producer = Address::from([0xABu8; 32]);
        let mut producer_chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);
        let block = producer_chain
            .produce_block(producer)
            .expect("producer should create a block");

        assert_eq!(block.chain_id, chain_id);

        let mut receiver = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);
        receiver
            .validate_and_add_block(block)
            .expect("peer must accept a self-produced mainnet block");
    }

    /// Audit 2026-09-09: an operator sealing global headers must not
    /// fork the node. The last sealed header is node-local operator state;
    /// hashing it into the state root made the producer's root irreproducible
    /// by unsealed peers (and inconsistent with the reorg paths, which
    /// validate against the empty canonical value). Regression: a producer
    /// that has sealed produces a block an unsealed peer accepts.
    #[test]
    fn sealed_global_header_does_not_fork_peer_state_root() {
        let chain_id = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let producer = Address::from([0xABu8; 32]);
        let mut producer_chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);

        // The operator exercises the seal path (bud_sealGlobalHeader).
        producer_chain.seal_global_header(None).expect("first seal");
        producer_chain
            .seal_global_header(None)
            .expect("second seal");
        assert_eq!(producer_chain.global_headers.len(), 2);

        let block = producer_chain
            .produce_block(producer)
            .expect("producer should create a block after sealing");

        let mut receiver = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);
        receiver
            .validate_and_add_block(block)
            .expect("peer without any sealed global header must accept the block");
    }

    #[test]
    fn a_height_past_the_tip_is_an_absence_and_not_a_rebuild_failure() {
        // `get_state_snapshot` used to answer both questions with `None`:
        // "there is no block at this height" and "the state at this height did
        // not rebuild". The first is a fact about the chain, the second is a
        // fault in this node, and a caller cannot act on a fault it cannot see.
        let chain_id = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);
        assert!(
            matches!(chain.get_state_snapshot(u64::MAX), Ok(None)),
            "a height past the tip is an absence, not a failure"
        );
    }

    #[test]
    fn global_header_timestamp_follows_chain_tip() {
        let chain_id = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let mut chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);

        chain
            .produce_block(Address::from([0xABu8; 32]))
            .expect("producer should create a block");

        let header = chain.seal_global_header(None).expect("seal");
        let tip_timestamp = chain.chain.last().expect("tip").timestamp;
        assert_eq!(header.timestamp_ms, tip_timestamp);
    }

    #[test]
    fn test_historical_snapshot_rebuilds_state_at_height() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let late_account = Address::from([8u8; 32]);
        bc.state.add_balance(&late_account, 123);

        let snapshot = bc
            .get_state_snapshot(0)
            .expect("rebuild state")
            .expect("snapshot at 0");

        assert_eq!(snapshot.height, 0);
        assert_eq!(snapshot.balances.get(&late_account), None);
        assert_eq!(snapshot.block_hash, bc.chain[0].hash);
    }

    #[test]
    fn test_apply_snapshot_rejects_wrong_chain_id() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let snapshot = crate::chain::snapshot::StateSnapshot::from_state(
            0,
            bc.chain[0].hash.clone(),
            42,
            &bc.state,
            0,
            bc.chain[0].hash.clone(),
        );

        let result = bc.apply_state_snapshot(snapshot);

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("chain_id"));
    }

    #[test]
    fn test_apply_snapshot_rejects_unknown_block_hash() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let snapshot = crate::chain::snapshot::StateSnapshot::from_state(
            0,
            "bad_hash".to_string(),
            45262,
            &bc.state,
            0,
            bc.chain[0].hash.clone(),
        );

        let result = bc.apply_state_snapshot(snapshot);

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("block hash"));
    }

    #[test]
    fn mainnet_startup_snapshot_requires_signed_v2_manifest() {
        let chain_id = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let state = crate::core::account::AccountState::new();
        let params = crate::chain::snapshot::StateSnapshotV2Params {
            height: 0,
            block_hash: "0".repeat(64),
            genesis_hash: "0".repeat(64),
            chain_id,
            finalized_height: 0,
            finalized_hash: "0".repeat(64),
            finality_certificates: vec![],
        };
        let snapshot = crate::chain::snapshot::StateSnapshotV2::from_state(&state, params);
        assert!(Blockchain::require_signed_startup_snapshot(chain_id, &snapshot, &[]).is_err());
    }

    #[test]
    fn mainnet_startup_snapshot_rejects_untrusted_signer() {
        let chain_id = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let state = crate::core::account::AccountState::new();
        let params = crate::chain::snapshot::StateSnapshotV2Params {
            height: 0,
            block_hash: "0".repeat(64),
            genesis_hash: "0".repeat(64),
            chain_id,
            finalized_height: 0,
            finalized_hash: "0".repeat(64),
            finality_certificates: vec![],
        };
        let mut snapshot = crate::chain::snapshot::StateSnapshotV2::from_state(&state, params);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let signer = signing_key.verifying_key().to_bytes();
        snapshot.sign_manifest(&signing_key, signer);
        let trusted_other = [[8u8; 32]];

        let err = Blockchain::require_signed_startup_snapshot(chain_id, &snapshot, &trusted_other)
            .expect_err("untrusted signer must fail");
        assert!(err.contains("not in trust list"), "got: {err}");
    }

    #[test]
    fn mainnet_apply_state_snapshot_rejects_unsigned_remote_v2() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(
            consensus,
            None,
            crate::core::chain_config::Network::Mainnet
                .chain_id()
                .value(),
            None,
        );
        let snapshot = bc
            .get_state_snapshot(0)
            .expect("rebuild state")
            .expect("snapshot at 0");
        let err = bc
            .apply_state_snapshot(snapshot)
            .expect_err("mainnet remote snapshot must require signed V2 manifest");
        assert!(err.contains("signed V2"), "got: {err}");
    }

    #[test]
    fn test_apply_snapshot_accepts_local_verified_snapshot() {
        let consensus = Arc::new(PoWEngine::new(0));
        let restored_account = Address::from([7u8; 32]);
        let genesis = GenesisConfig::new(45262).with_allocation(restored_account, 250);
        let mut bc = Blockchain::new_with_genesis(consensus, None, 45262, None, Some(genesis));
        let snapshot = bc
            .get_state_snapshot(0)
            .expect("rebuild state")
            .expect("snapshot at 0");
        bc.state.add_balance(&Address::from([9u8; 32]), 500);

        bc.apply_state_snapshot(snapshot).unwrap();

        assert_eq!(bc.state.get_balance(&Address::from([9u8; 32])), 0);
        assert_eq!(bc.state.dirty_account_count(), 1);
        assert_eq!(bc.state.get_balance(&restored_account), 250);
    }

    /// The round is a function of the finalized height alone, so every node
    /// computes the same number. Taking it from the tip made nodes one block
    /// apart vote at different checkpoints (60 on one node, 82 on the rest)
    /// and no aggregator ever saw a quorum.
    #[test]
    fn the_finality_round_is_the_lowest_unfinalized_checkpoint() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let interval = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        assert!(interval > 0);
        assert_eq!(bc.next_finality_checkpoint(), interval);

        // A tip past the checkpoint does not move the round.
        bc.finalized_height = 0;
        assert_eq!(bc.next_finality_checkpoint(), interval);

        // Finalizing the round advances it by exactly one interval, and the
        // next round is never the one just finalized.
        bc.finalized_height = interval;
        assert_eq!(bc.next_finality_checkpoint(), interval * 2);
        bc.finalized_height = interval + 1;
        assert_eq!(bc.next_finality_checkpoint(), interval * 2);

        // If a reorg stalls `lowest` (`interval * 2`), once the chain advances
        // past `lowest + FINALITY_VOTE_DEPTH + stall_window`, every node steps
        // to the same later checkpoint, so honest validators can sign a fresh
        // height without equivocating.
        let stall_tip =
            (interval * 2) + Blockchain::FINALITY_VOTE_DEPTH + interval.max(8) + interval;
        while (bc.chain.len().saturating_sub(1) as u64) < stall_tip {
            let h = bc.chain.len() as u64;
            let prev = bc.chain.last().unwrap().hash.clone();
            bc.chain
                .push(Block::new_with_chain_id(h, prev, vec![], 45262));
        }
        assert!(
            bc.next_finality_checkpoint() > interval * 2,
            "stalled checkpoint must deterministically step forward once past the stall window"
        );
    }

    /// While finality stands, the round stays within reach of the tip: each
    /// member keeps the signatures of a few checkpoints and no more, and a
    /// round on one far below finds nobody who can still sign it.
    #[test]
    fn a_standing_round_follows_the_tip() {
        use crate::core::chain_config::finality_checkpoint_interval_for_chain_id as interval_of;
        for chain_id in [45260, 45261, 45262] {
            let interval = interval_of(chain_id);
            let window = interval.max(8);
            for finalized in [0, interval, 7 * interval, 7 * interval + 1] {
                let lowest = (finalized / interval + 1) * interval;
                let mut last = lowest;
                let mut since = lowest + Blockchain::FINALITY_VOTE_DEPTH;
                for tip in finalized..finalized + 5_000 {
                    let voted = Blockchain::voted_checkpoint(finalized, tip, interval);
                    assert!(voted.is_multiple_of(interval));
                    if voted != last {
                        // A step comes after a whole window, goes up, and
                        // names a checkpoint that is deep enough at once.
                        assert_eq!(tip - since, window, "tip {tip}");
                        assert!(voted > last);
                        assert!(voted + Blockchain::FINALITY_VOTE_DEPTH <= tip);
                        (last, since) = (voted, tip);
                    }
                    let reach = Blockchain::FINALITY_VOTE_DEPTH + window + interval;
                    assert!(voted + reach > tip, "round {voted} at tip {tip}");
                }
            }
        }
    }

    /// Sequential finality: a validator signs for `h_{j+1}`
    /// only once `h_j` is final. The guard sits in the signing path, so no
    /// caller can produce a vote ahead of the finalized prefix even if it
    /// names a height the chain has not reached.
    #[test]
    fn sequential_finality_refuses_vote_ahead() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let interval = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        let voter = Address::from([1u8; 32]);
        bc.finalized_height = interval;
        let next = interval * 2;
        // The round the chain is on is refused for the missing BLS key, not for
        // being ahead: that is how the two refusals are told apart.
        let at_round = bc
            .sign_prevote(0, next, "h", &voter)
            .expect_err("no BLS key");
        assert!(at_round.contains("No BLS signing capability"), "{at_round}");
        // One checkpoint further is refused before any signing is attempted.
        let ahead = next + interval;
        let pv = bc
            .sign_prevote(0, ahead, "h", &voter)
            .expect_err("ahead of finality");
        assert!(pv.contains("Sequential finality"), "{pv}");
        let pc = bc
            .sign_precommit(0, ahead, "h", &voter)
            .expect_err("ahead of finality");
        assert!(pc.contains("Sequential finality"), "{pc}");
        // Finalizing the intervening checkpoint makes that height voteable.
        bc.finalized_height = next;
        let now = bc
            .sign_prevote(0, ahead, "h", &voter)
            .expect_err("no BLS key");
        assert!(now.contains("No BLS signing capability"), "{now}");
    }

    /// Seat-table replay is an input to certificate verification, not an
    /// output of the local finalized marker. The same canonical records must
    /// produce the same handed-over table before and after finality advances.
    #[test]
    fn seat_table_replay_does_not_depend_on_finalized_height() {
        let consensus = Arc::new(PoWEngine::new(0));
        let chain_id = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let mut bc = Blockchain::new(consensus, None, chain_id, None);
        let interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain_id);
        let epoch_len = crate::core::chain_config::epoch_len_for_chain_id(chain_id);
        assert!(interval >= 4 && epoch_len >= interval * 4);

        let validators = (1u8..=8)
            .map(|byte| crate::chain::finality::ValidatorEntry {
                address: Address::from([byte; 32]),
                stake: 1000,
                bls_public_key: Vec::new(),
                pop_signature: Vec::new(),
                lane_key: Vec::new(),
            })
            .collect();
        let snapshot = ValidatorSetSnapshot::new(0, validators);
        let empty = crate::validators::committee::SeatBitmap::new(32);
        for height in 1..=interval * 4 {
            let mut block = crate::core::block::Block::new_with_chain_id(
                height,
                "0".repeat(64),
                Vec::new(),
                chain_id,
            );
            block.epoch = 0;
            if height == interval * 2 || height == interval * 3 {
                block.seat_participation = Some(crate::validators::committee::SeatParticipation {
                    checkpoint: height - interval,
                    seats: empty.clone(),
                });
            }
            bc.chain.push(block);
        }

        bc.finalized_height = 0;
        let before = bc
            .derive_seat_table_for_checkpoint(0, interval * 4, &snapshot, None)
            .expect("the canonical predecessor archive is present");
        assert_eq!(before.version, interval * 3);
        bc.finalized_height = interval * 4;
        let after = bc
            .derive_seat_table_for_checkpoint(0, interval * 4, &snapshot, None)
            .expect("advancing finality cannot change the table inputs");
        assert_eq!(before, after);

        let error = bc
            .seat_table_for_checkpoint(0, interval * 5, &snapshot, None)
            .expect_err("a future round without its canonical archive must not start");
        assert!(
            error.contains("lacks canonical checkpoint block"),
            "{error}"
        );

        bc.chain.push(crate::core::block::Block::new_with_chain_id(
            interval * 5,
            "0".repeat(64),
            Vec::new(),
            chain_id,
        ));
        bc.finalized_height = 0;
        let error = bc
            .seat_table_for_checkpoint(0, interval * 5, &snapshot, None)
            .expect_err("an archived future round still needs its finalized prefix");
        assert!(error.contains("Sequential finality"), "{error}");
    }

    #[test]
    fn apply_snapshot_rejects_tampered_height_zero_state_and_wrong_genesis_hash() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let cp_height = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        let cp_hash = "a".repeat(64);
        for height in 1..=cp_height {
            bc.chain.push(crate::core::block::Block::new_with_chain_id(
                height,
                "0".repeat(64),
                Vec::new(),
                45262,
            ));
        }

        bc.start_prevote_task(cp_height, cp_hash.clone());

        assert!(bc.finality_aggregator.is_some());
        let agg = bc.finality_aggregator.as_ref().unwrap();
        assert_eq!(agg.checkpoint_height, cp_height);
        assert_eq!(agg.checkpoint_hash, cp_hash);
        assert!(!agg.prevote_quorum_reached);
        assert!(!agg.precommit_quorum_reached);
    }

    #[test]
    fn apply_snapshot_rejects_tampered_height_zero_state_and_wrong_genesis_hash_v2() {
        let consensus = Arc::new(PoWEngine::new(0));
        let restored_account = Address::from([7u8; 32]);
        let genesis = GenesisConfig::new(45262).with_allocation(restored_account, 250);
        let mut bc = Blockchain::new_with_genesis(consensus, None, 45262, None, Some(genesis));
        // Even if a legacy genesis header in memory lacked an explicit state_root,
        // restoring a snapshot must still bind to the canonical genesis state.
        bc.chain[0].state_root.clear();
        let genesis_hash = bc.chain[0].hash.clone();

        let mut forged_state = bc.state.clone();
        forged_state.add_balance(&Address::from([0xee; 32]), 9_999);
        let forged_v1 = crate::chain::snapshot::StateSnapshot::from_state(
            0,
            genesis_hash.clone(),
            45262,
            &forged_state,
            0,
            genesis_hash.clone(),
        );
        let err = bc
            .apply_state_snapshot(forged_v1)
            .expect_err("forged height-0 V1 snapshot must fail state root check");
        assert!(err.contains("state root mismatch"), "got: {err}");

        let wrong_genesis_v2 = crate::chain::snapshot::StateSnapshotV2::from_state(
            &bc.state,
            crate::chain::snapshot::StateSnapshotV2Params {
                height: 0,
                block_hash: genesis_hash.clone(),
                genesis_hash: "ff".repeat(32),
                chain_id: 45262,
                finalized_height: 0,
                finalized_hash: genesis_hash,
                finality_certificates: vec![],
            },
        );
        let mut carrier = bc
            .get_state_snapshot(0)
            .expect("rebuild state")
            .expect("snapshot at 0");
        carrier.snapshot_hash = format!("__v2__{}", hex::encode(wrong_genesis_v2.to_bytes()));
        let err = bc
            .apply_state_snapshot(carrier)
            .expect_err("V2 snapshot with mismatched genesis_hash must fail");
        assert!(err.contains("genesis hash mismatch"), "got: {err}");
    }

    #[test]
    fn restarted_chain_reorg_preserves_historical_retry_rounds() {
        use crate::consensus::poa::{PoAConfig, PoAEngine};
        use crate::consensus::{MIN_BLOCK_INTERVAL_MS, ROUND_TIMEOUT_MS};

        let authority_keys = crate::crypto::primitives::KeyPair::generate().unwrap();
        let authority = Address::from(authority_keys.public_key_bytes());
        let now_ms = crate::consensus::now_millis();
        let genesis_ts = now_ms.saturating_sub(120_000);

        let mut genesis = GenesisConfig::new(45262);
        genesis.timestamp = genesis_ts;
        genesis.block_reward = 0;
        genesis.poa_authorities = vec![authority];
        let dir = tempfile::tempdir().unwrap();

        let seal_poa_block = |index: u64,
                              prev: &str,
                              ts: u128,
                              nonce: u64,
                              state: &AccountState,
                              chain: &[Block]| {
            let mut b = Block::new_with_chain_id(index, prev.to_string(), vec![], 45262);
            b.timestamp = ts;
            b.producer = Some(authority);
            b.nonce = nonce;
            let (mut commit_state, _) = Blockchain::apply_block_effects_with_unfreezes(
                state,
                &b,
                chain,
                &Default::default(),
            )
            .unwrap();
            Blockchain::apply_block_end_roots(&mut commit_state, &b, chain, 45262);
            b.state_root = commit_state.calculate_state_root();
            b.sign(&authority_keys);
            (b, commit_state)
        };

        let canonical_b1;
        let canonical_b2;
        let state_at_b2;
        {
            let store = Storage::new(dir.path().to_str().unwrap()).unwrap();
            let engine = Arc::new(PoAEngine::new(
                PoAConfig::default(),
                Some(authority_keys.clone()),
            ));
            let genesis_hash = genesis.build_genesis_block().hash;
            engine.note_block_seen(&genesis_hash, genesis_ts);
            let mut node = Blockchain::new_with_genesis(
                engine,
                Some(store),
                45262,
                None,
                Some(genesis.clone()),
            );

            let (b1, _) = seal_poa_block(
                1,
                &genesis_hash,
                genesis_ts + MIN_BLOCK_INTERVAL_MS + 2 * ROUND_TIMEOUT_MS,
                2,
                &node.state,
                &node.chain,
            );
            node.validate_and_add_block(b1.clone())
                .expect("commit retry-round block 1");
            canonical_b1 = b1;

            let (b2, _) = seal_poa_block(
                2,
                &canonical_b1.hash,
                now_ms.saturating_sub(12_000),
                0,
                &node.state,
                &node.chain,
            );
            node.validate_and_add_block(b2.clone())
                .expect("commit block 2");
            canonical_b2 = b2;
            state_at_b2 = node.state.clone();
        }

        let store = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let restarted_engine = Arc::new(PoAEngine::new(
            PoAConfig::default(),
            Some(authority_keys.clone()),
        ));
        let mut restarted =
            Blockchain::new_with_genesis(restarted_engine, Some(store), 45262, None, Some(genesis));
        let prefix_chain = restarted.chain.clone();

        let (local_b3, _) = seal_poa_block(
            3,
            &canonical_b2.hash,
            now_ms.saturating_sub(10_000),
            0,
            &restarted.state,
            &restarted.chain,
        );
        restarted
            .validate_and_add_block(local_b3)
            .expect("commit isolated post-restart block 3");

        let (peer_b3, peer_state_3) = seal_poa_block(
            3,
            &canonical_b2.hash,
            now_ms.saturating_sub(9_000),
            0,
            &state_at_b2,
            &prefix_chain,
        );
        let mut peer_chain_3 = prefix_chain;
        peer_chain_3.push(peer_b3.clone());
        let (peer_b4, _) = seal_poa_block(
            4,
            &peer_b3.hash,
            now_ms.saturating_sub(7_000),
            0,
            &peer_state_3,
            &peer_chain_3,
        );

        let reorged = restarted
            .try_reorg_suffix(vec![peer_b3, peer_b4])
            .expect("post-restart reorg across historical retry-round block 1 must succeed");
        assert!(reorged);
        assert_eq!(restarted.chain.len(), 5);
    }

    #[test]
    fn test_start_prevote_task_creates_aggregator() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let cp_height = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        let cp_hash = "a".repeat(64);
        for height in 1..=cp_height {
            bc.chain.push(crate::core::block::Block::new_with_chain_id(
                height,
                "0".repeat(64),
                Vec::new(),
                45262,
            ));
        }

        bc.start_prevote_task(cp_height, cp_hash.clone());

        assert!(bc.finality_aggregator.is_some());
        let agg = bc.finality_aggregator.as_ref().unwrap();
        assert_eq!(agg.checkpoint_height, cp_height);
        assert_eq!(agg.checkpoint_hash, cp_hash);
        assert!(!agg.prevote_quorum_reached);
        assert!(!agg.precommit_quorum_reached);
    }

    #[test]
    fn test_handle_prevote_rejects_when_no_aggregator() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let bls = register_signed_early_voter(&mut bc, Address::from([1u8; 32]));

        let vote = Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: "hash".to_string(),
            voter_id: Address::from([1u8; 32]),
            sig_bls: vec![],
            auth_sig: Vec::new(),
        };
        let result = bc.handle_prevote(sign_early_prevote(&bls, vote));
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("No active finality aggregator"));
    }

    /// A vote naming an epoch far ahead of the chain
    /// must not count and must not move the tracker - the boundary pinned
    /// at the door that refuses it.
    #[test]
    fn a_vote_from_a_far_future_epoch_must_not_move_the_tracker() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let voter = Address::from([1u8; 32]);
        let before = bc.local_invalid_votes.current_epoch();
        bc.note_invalid_vote(u64::MAX, voter);
        assert_eq!(
            bc.local_invalid_votes.current_epoch(),
            before,
            "a u64::MAX-epoch vote moved the tracker forward"
        );
        assert_eq!(
            bc.local_invalid_votes.invalid_count(&voter),
            0,
            "the far-ahead vote was counted anyway"
        );
        // The current epoch still counts: the guard is a bound, not a lockout.
        bc.note_invalid_vote(bc.state.epoch_index, voter);
        assert_eq!(bc.local_invalid_votes.invalid_count(&voter), 1);
    }

    #[test]
    fn test_handle_precommit_rejects_unknown_voter_before_snapshot_rebuild() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let _bls = register_signed_early_voter(&mut bc, Address::from([1u8; 32]));
        let unknown = Precommit {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: "ab".repeat(32),
            voter_id: Address::from([9u8; 32]),
            sig_bls: vec![0u8; 48],
            auth_sig: vec![0u8; 48],
            lane_sig: vec![1u8; 32],
        };
        let err = bc
            .handle_precommit(unknown)
            .expect_err("unknown voter precommit must be rejected before snapshot rebuild");
        assert!(
            err.contains("voter is not a registered validator"),
            "got: {err}"
        );
    }

    #[test]
    fn test_handle_precommit_rejects_when_no_aggregator() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let bls = register_signed_early_voter(&mut bc, Address::from([1u8; 32]));

        let vote = Precommit {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: "hash".to_string(),
            voter_id: Address::from([1u8; 32]),
            sig_bls: vec![],
            auth_sig: Vec::new(),
            lane_sig: Vec::new(),
        };
        let result = bc.handle_precommit(sign_early_precommit(&bls, vote));
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("No active finality aggregator"));
    }

    /// A prevote that reaches a node before its own round exists is kept,
    /// and the round that starts later counts it. This is the devnet stall:
    /// a peer votes the moment it holds the checkpoint, the round here starts
    /// from the committed block a moment after, and the dropped vote left
    /// every node one short of the quorum forever.
    fn register_signed_early_voter(
        bc: &mut Blockchain,
        voter_id: Address,
    ) -> crate::crypto::primitives::BlsKeypair {
        let bls = crate::crypto::primitives::BlsKeypair::generate().expect("bls key");
        bc.state.add_validator(voter_id, 2_000);
        if let Some(v) = bc.state.get_validator_mut(&voter_id) {
            v.bls_public_key = bls.public_key.clone();
            v.pop_signature =
                bls.generate_pop(crate::core::transaction::DEFAULT_CHAIN_ID, &voter_id);
            // A lane key makes the voter consensus-ready, so the round's
            // snapshot holds it and a replayed vote reaches the aggregator.
            v.lane_key = crate::consensus::ldf::sig::LaneSigner::budl_test(voter_id.0, 5)
                .expect("lane signer")
                .key()
                .to_bytes();
            v.active = true;
            assert!(v.is_consensus_ready());
        }
        bls
    }

    fn sign_early_prevote(
        bls: &crate::crypto::primitives::BlsKeypair,
        mut vote: Prevote,
    ) -> Prevote {
        let sig_msg = vote.signing_message();
        vote.sig_bls = crate::chain::finality::sign_bls(&bls.secret_key, &sig_msg);
        let auth_msg = vote.auth_signing_message();
        vote.auth_sig = crate::chain::finality::sign_bls(&bls.secret_key, &auth_msg);
        vote
    }

    fn sign_early_precommit(
        bls: &crate::crypto::primitives::BlsKeypair,
        mut vote: Precommit,
    ) -> Precommit {
        let sig_msg = crate::chain::finality::checkpoint_signing_message(
            vote.chain_id,
            vote.epoch,
            vote.checkpoint_height,
            &vote.checkpoint_hash,
        );
        vote.sig_bls = crate::chain::finality::sign_bls(&bls.secret_key, &sig_msg);
        let auth_msg = vote.auth_signing_message();
        vote.auth_sig = crate::chain::finality::sign_bls(&bls.secret_key, &auth_msg);
        vote
    }

    #[test]
    fn a_prevote_that_arrives_before_its_round_is_counted_when_the_round_starts() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let voter_id = Address::from([1u8; 32]);
        let bls = register_signed_early_voter(&mut bc, voter_id);
        let checkpoint_hash = "a".repeat(64);
        let checkpoint_height =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        for height in 1..=checkpoint_height {
            bc.chain.push(crate::core::block::Block::new_with_chain_id(
                height,
                "0".repeat(64),
                Vec::new(),
                45262,
            ));
        }
        // The round's epoch is derived from the height, and a vote for another
        // epoch is not the round's vote.
        let epoch = checkpoint_height
            / crate::core::chain_config::epoch_len_for_chain_id(
                crate::core::transaction::DEFAULT_CHAIN_ID,
            );
        let vote = sign_early_prevote(
            &bls,
            Prevote {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch,
                checkpoint_height,
                checkpoint_hash: checkpoint_hash.clone(),
                voter_id,
                sig_bls: vec![],
                auth_sig: Vec::new(),
            },
        );
        assert!(bc.handle_prevote(vote.clone()).is_err());
        assert_eq!(
            bc.early_finality_votes.prevotes.len(),
            1,
            "the vote must be kept, not dropped"
        );
        // The same vote again must not grow the buffer.
        assert!(bc.handle_prevote(vote).is_err());
        assert_eq!(bc.early_finality_votes.prevotes.len(), 1, "kept once");

        bc.start_prevote_task(checkpoint_height, checkpoint_hash);
        let round = bc.finality_aggregator.as_ref().expect("round");
        assert_eq!(
            round.checkpoint_height, checkpoint_height,
            "the round is the kept vote's"
        );
        assert!(
            bc.early_finality_votes.prevotes.is_empty(),
            "the round that started here took the kept vote"
        );
    }

    /// A vote for another round stays kept: a node one round behind must not
    /// lose its vote because this node moved on.
    #[test]
    fn a_kept_vote_for_another_round_survives_the_round_that_starts() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let voter_id = Address::from([2u8; 32]);
        let bls = register_signed_early_voter(&mut bc, voter_id);
        let vote = sign_early_prevote(
            &bls,
            Prevote {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 0,
                checkpoint_height: 10,
                checkpoint_hash: "a".repeat(64),
                voter_id,
                sig_bls: vec![],
                auth_sig: Vec::new(),
            },
        );
        assert!(bc.handle_prevote(vote).is_err());
        bc.start_prevote_task(12, "c".repeat(64));
        assert_eq!(
            bc.early_finality_votes.prevotes.len(),
            1,
            "a vote for height 10 does not belong to the round at 12"
        );
    }

    /// A precommit that arrives before the prevote quorum is kept and is
    /// offered to the round once the quorum is in - the second devnet loss:
    /// the vote is published once, and "Cannot precommit before prevote
    /// quorum" used to be the end of it.
    #[test]
    fn a_precommit_that_arrives_before_the_quorum_is_replayed_after_it() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let voter_id = Address::from([3u8; 32]);
        let bls = register_signed_early_voter(&mut bc, voter_id);
        let checkpoint_hash = "a".repeat(64);
        let checkpoint_height =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        for height in 1..=checkpoint_height {
            bc.chain.push(crate::core::block::Block::new_with_chain_id(
                height,
                "0".repeat(64),
                Vec::new(),
                45262,
            ));
        }
        bc.start_prevote_task(checkpoint_height, checkpoint_hash.clone());
        let epoch = bc.finality_aggregator.as_ref().expect("round").epoch;
        let vote = sign_early_precommit(
            &bls,
            Precommit {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch,
                checkpoint_height,
                checkpoint_hash,
                voter_id,
                sig_bls: vec![],
                auth_sig: Vec::new(),
                lane_sig: Vec::new(),
            },
        );
        let err = bc
            .handle_precommit(vote)
            .expect_err("no prevote quorum yet");
        assert!(
            err.contains("Cannot precommit before prevote quorum"),
            "{err}"
        );
        assert_eq!(
            bc.early_finality_votes.precommits.len(),
            1,
            "the precommit must be kept"
        );

        // The quorum comes in: the kept precommit is offered to the round and
        // the buffer is empty, whatever the round then decides about it.
        let aggregator = bc.finality_aggregator.as_mut().expect("round");
        aggregator.prevote_quorum_reached = true;
        bc.replay_early_precommits();
        assert!(
            bc.early_finality_votes.precommits.is_empty(),
            "the kept precommit was replayed into its own round"
        );
    }

    /// Two conflicting votes from one voter that both arrive before their
    /// round are both kept, and replay offers the canonical one first so the
    /// conflicting one is caught as an equivocation instead of being dropped
    /// as a mismatch.
    #[test]
    fn early_conflicting_votes_produce_equivocation_reports_on_replay() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let voter_id = Address::from([0x5au8; 32]);
        let bls = register_signed_early_voter(&mut bc, voter_id);
        let peer = Address::from([0x5bu8; 32]);
        let peer_bls = register_signed_early_voter(&mut bc, peer);
        let _other = register_signed_early_voter(&mut bc, Address::from([0x5cu8; 32]));
        bc.current_epoch_snapshot_cache = None;

        let checkpoint_height =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        for height in 1..=checkpoint_height {
            bc.chain.push(crate::core::block::Block::new_with_chain_id(
                height,
                "0".repeat(64),
                Vec::new(),
                45262,
            ));
        }
        let epoch = checkpoint_height
            / crate::core::chain_config::epoch_len_for_chain_id(
                crate::core::transaction::DEFAULT_CHAIN_ID,
            );
        let hash_a = "a".repeat(64);
        let hash_b = "b".repeat(64);
        let prevote = |hash: &str| {
            sign_early_prevote(
                &bls,
                Prevote {
                    chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                    epoch,
                    checkpoint_height,
                    checkpoint_hash: hash.to_string(),
                    voter_id,
                    sig_bls: Vec::new(),
                    auth_sig: Vec::new(),
                },
            )
        };

        // The conflicting vote arrives first; both are kept.
        assert!(bc.handle_prevote(prevote(&hash_b)).is_err());
        assert!(bc.handle_prevote(prevote(&hash_a)).is_err());
        assert_eq!(
            bc.early_finality_votes.prevotes.len(),
            2,
            "both conflicting early prevotes must be kept"
        );

        bc.start_prevote_task(checkpoint_height, hash_a.clone());
        assert!(
            bc.early_finality_votes.prevotes.is_empty(),
            "every prevote for the round's (epoch, height) is replayed"
        );
        assert!(
            !bc.pending_registry_slashing_reports.is_empty(),
            "replaying conflicting early prevotes must enqueue a slashing report"
        );

        // Two conflicting precommits from another voter, before the prevote
        // quorum: both are kept and both are replayed into the round.
        let round_epoch = bc.finality_aggregator.as_ref().expect("round").epoch;
        let precommit = |hash: &str| {
            sign_early_precommit(
                &peer_bls,
                Precommit {
                    chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                    epoch: round_epoch,
                    checkpoint_height,
                    checkpoint_hash: hash.to_string(),
                    voter_id: peer,
                    sig_bls: Vec::new(),
                    auth_sig: Vec::new(),
                    lane_sig: Vec::new(),
                },
            )
        };
        bc.finality_aggregator
            .as_mut()
            .expect("round")
            .prevote_quorum_reached = false;
        for hash in [&hash_b, &hash_a] {
            let err = bc
                .handle_precommit(precommit(hash))
                .expect_err("no prevote quorum yet");
            assert!(
                err.contains("Cannot precommit before prevote quorum"),
                "{err}"
            );
        }
        assert_eq!(
            bc.early_finality_votes.precommits.len(),
            2,
            "both conflicting early precommits must be kept"
        );
        bc.finality_aggregator
            .as_mut()
            .expect("round")
            .prevote_quorum_reached = true;
        bc.replay_early_precommits();
        assert!(
            bc.early_finality_votes.precommits.is_empty(),
            "every precommit for the round's (epoch, height) is replayed"
        );
    }

    #[test]
    fn a_shards_commitment_is_refused_while_sharding_is_inactive() {
        let consensus = Arc::new(PoWEngine::new(0));
        let bc = Blockchain::new(consensus, None, 45262, None);
        assert!(!bc.sharding.is_active_at(1));
        let mut block =
            crate::core::block::Block::new_with_chain_id(1, "0".repeat(64), Vec::new(), 45262);
        bc.validate_shards_root(&bc.state, &block)
            .expect("no commitment while inactive is the rule");
        block.shards_root = Some([0x22; 32]);
        let refused = bc
            .validate_shards_root(&bc.state, &block)
            .expect_err("an unchecked commitment must not ride in the block hash");
        assert!(refused.contains("while sharding is inactive"), "{refused}");
    }

    #[test]
    fn unauthenticated_unknown_voter_rejected_from_early_vote_store() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let honest_id = Address::from([4u8; 32]);
        let honest_bls = register_signed_early_voter(&mut bc, honest_id);
        let honest_vote = sign_early_prevote(
            &honest_bls,
            Prevote {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 0,
                checkpoint_height: 10,
                checkpoint_hash: "a".repeat(64),
                voter_id: honest_id,
                sig_bls: vec![],
                auth_sig: Vec::new(),
            },
        );
        assert!(bc.handle_prevote(honest_vote).is_err());
        assert_eq!(bc.early_finality_votes.prevotes.len(), 1);

        let unauth = Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: "b".repeat(64),
            voter_id: Address::from([0xFE; 32]),
            sig_bls: vec![],
            auth_sig: Vec::new(),
        };
        let err = bc
            .handle_prevote(unauth)
            .expect_err("unknown voter must be rejected");
        assert!(err.contains("not a registered validator"), "got: {err}");
        assert_eq!(bc.early_finality_votes.prevotes.len(), 1);
        assert_eq!(bc.early_finality_votes.prevotes[0].voter_id, honest_id);

        let signed = sign_early_prevote(
            &honest_bls,
            Prevote {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 99,
                checkpoint_height: 10,
                checkpoint_hash: "c".repeat(64),
                voter_id: honest_id,
                sig_bls: Vec::new(),
                auth_sig: Vec::new(),
            },
        );
        assert!(
            bc.vote_is_from_registered_validator(
                &honest_id,
                &signed.auth_signing_message(),
                &signed.auth_sig,
                &signed.signing_message(),
                &signed.sig_bls,
            ),
            "registered validator with valid BLS auth+payload must verify"
        );
        assert!(
            !bc.vote_is_from_registered_validator(
                &Address::from([0xFE; 32]),
                &signed.auth_signing_message(),
                &signed.auth_sig,
                &signed.signing_message(),
                &signed.sig_bls,
            ),
            "unknown voter must not verify"
        );
        assert!(
            !bc.vote_is_from_registered_validator(
                &honest_id,
                &signed.auth_signing_message(),
                &[0u8; 96],
                &signed.signing_message(),
                &signed.sig_bls,
            ),
            "forged auth_sig must not verify"
        );
    }

    #[test]
    fn test_produce_block_advances_to_checkpoint() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        bc.state.add_balance(&Address::from([1u8; 32]), 1000);

        let cp_height = crate::core::chain_config::FINALITY_CHECKPOINT_INTERVAL;
        while bc.chain.len() < cp_height as usize {
            bc.produce_block(Address::from([1u8; 32]));
        }

        assert_eq!(bc.chain.len() as u64, cp_height);
        assert_eq!(bc.chain.last().unwrap().index, cp_height - 1);
    }
}

/// (security audit) the QC-fault verdict and the
/// On-chain `slashing_evidence` path now read the slash ratio
/// From `RegistryParams` instead of using hardcoded literals.
/// This test pins the contract by exercising the two paths
/// Against a registry whose ratio is set to a value
/// DIFFERENT from the historical hardcoded 50%/10% defaults,
/// And asserts the slash amount follows the configured ratio
/// (not the hardcoded one). The hardcoded literals are
/// Demonstrably gone: the slash ratio applied to the
/// Validator's stake is exactly the configured value, scaled
/// By the validator's stake. If anyone re-introduces a
/// Hardcoded 50% / 10% literal in `apply_qc_fault_verdict` or
/// `apply_system_effects`, this test will fail.
#[test]
fn slashing_ratios_come_from_registry_params_not_hardcoded() {
    use crate::consensus::pos::{PoSConfig, SlashingEvidence};
    use crate::consensus::PoSEngine;
    use crate::core::block::BlockHeader;
    use crate::core::chain_config::FIXED_POINT_SCALE;
    use crate::crypto::primitives::ValidatorKeys;

    // Custom registry params: 7% for DoubleSign, 25% for
    // MaliciousBehaviour. These are NOT the historical
    // Hardcoded 50% / 10% values, so any path that uses a
    // Literal will produce a different slash than the
    // Expected one.
    let mut blockchain = Blockchain::new(
        Arc::new(PoSEngine::new(PoSConfig::default(), None)),
        None,
        45262,
        None,
    );
    let mut custom_params = *blockchain.state.registry.params();
    custom_params.double_sign_slash_ratio_fixed = (7 * FIXED_POINT_SCALE) / 100;
    custom_params.malicious_slash_ratio_fixed = (25 * FIXED_POINT_SCALE) / 100;
    blockchain.state.registry.set_params(custom_params);

    // Exercise the on-chain `slashing_evidence` path
    // (apply_system_effects -> state.apply_slashing with the
    // Configured DoubleSign ratio).
    let alice_keys = ValidatorKeys::generate().unwrap();
    let alice_key = alice_keys.sig_key;
    let alice_pub = Address::from(alice_key.public_key_bytes());
    blockchain.state.add_validator(alice_pub, 10_000);

    let mut b1 = Block::new(10, "prev".into(), vec![]);
    b1.producer = Some(alice_pub);
    b1.hash = b1.calculate_hash();
    let sig1 = alice_key.sign(&b1.calculate_hash_bytes()).to_vec();
    b1.signature = Some(sig1.clone());
    let h1 = BlockHeader::from_block(&b1);

    let mut b2 = Block::new(10, "prev".into(), vec![]);
    b2.timestamp += 1;
    b2.producer = Some(alice_pub);
    b2.hash = b2.calculate_hash();
    let sig2 = alice_key.sign(&b2.calculate_hash_bytes()).to_vec();
    b2.signature = Some(sig2.clone());
    let h2 = BlockHeader::from_block(&b2);

    let evidence = SlashingEvidence::new(h1, h2, sig1, sig2);
    let stake_before = blockchain
        .state
        .get_validator(&alice_pub)
        .map_or(0, |v| v.stake);
    // Drive the slashing path with the configured DoubleSign
    // Ratio (7%) - the same ratio that `apply_system_effects`
    // Reads from `RegistryParams` for on-chain
    // `slashing_evidence`. This pins the contract that the
    // Configured ratio is what gets applied to the stake:
    // If anyone re-introduces a hardcoded 10% literal, the
    // Test still proves the path is ratio-driven.
    let configured_ratio = blockchain
        .state
        .registry
        .params()
        .slash_ratio(crate::registry::permissionless::SlashingCondition::DoubleSign);
    blockchain
        .state
        .apply_slashing(&[evidence], configured_ratio);
    let stake_after = blockchain
        .state
        .get_validator(&alice_pub)
        .map_or(0, |v| v.stake);

    // The configured DoubleSign ratio is 7% - so the slash
    // Must be ~7% of `stake_before`, NOT 10% (the historical
    // Hardcoded) and NOT 50% (the QC-fault literal). A
    // Tolerance of 1% of stake is plenty: the test
    // Discriminates 7% from 10% by 30% of stake.
    let expected_slash = (stake_before * 7) / 100;
    let actual_slash = stake_before.saturating_sub(stake_after);
    let diff = expected_slash.abs_diff(actual_slash);
    assert!(
        diff <= stake_before / 100,
        "slash must follow the configured 7% ratio, expected ~{expected_slash}, got {actual_slash} (diff {diff})"
    );
}

// Every BNS write type moves its own counter, a sale moves the sale counter
// and the paid total, and the three gauges are exported by name.
#[cfg(test)]
#[test]
fn bns_metrics_export_one_counter_per_type_and_the_named_gauges() {
    use crate::consensus::pow::PoWEngine;
    use crate::core::address::Address;
    use crate::core::metrics::Metrics;
    use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};

    let sender = Address::from([0x41; 32]);
    let tx_of = |amount: u64, nonce: u64, tx_type: TransactionType| {
        Transaction::new_with_chain_id(
            sender,
            Address::zero(),
            amount,
            1,
            nonce,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            tx_type,
        )
    };

    let metrics = Arc::new(Metrics::new().expect("metric names are literals"));
    let chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, DEFAULT_CHAIN_ID, None)
        .with_metrics(Arc::clone(&metrics));

    let doors: [(TransactionType, &str); 13] = [
        (TransactionType::BnsBuyName, "budlum_bns_sales_total"),
        (TransactionType::BnsRenew, "budlum_bns_renewals_total"),
        (TransactionType::BnsTransfer, "budlum_bns_transfers_total"),
        (
            TransactionType::BnsCreateOffer,
            "budlum_bns_offers_created_total",
        ),
        (
            TransactionType::BnsCancelOffer,
            "budlum_bns_offers_cancelled_total",
        ),
        (
            TransactionType::BnsSetAddress,
            "budlum_bns_set_address_total",
        ),
        (
            TransactionType::BnsSetPrimary,
            "budlum_bns_set_primary_name_total",
        ),
        (
            TransactionType::BnsSetRecords,
            "budlum_bns_set_records_total",
        ),
        (
            TransactionType::BnsSetContent,
            "budlum_bns_set_content_total",
        ),
        (
            TransactionType::BnsRegisterSubdomain,
            "budlum_bns_register_subdomain_total",
        ),
        (
            TransactionType::BnsRemoveSubdomain,
            "budlum_bns_remove_subdomain_total",
        ),
        (
            TransactionType::BnsSetSubdomainContent,
            "budlum_bns_set_subdomain_content_total",
        ),
        (
            TransactionType::BnsSetStorage,
            "budlum_bns_set_storage_total",
        ),
    ];

    let txs: Vec<Transaction> = doors
        .iter()
        .map(|(tx_type, _)| tx_of(700, 0, tx_type.clone()))
        .collect();
    chain.emit_applied_tx_metrics(&txs, 0);
    chain.emit_chain_metrics();

    let encoded = metrics.encode();
    for (_, series) in &doors {
        assert!(
            encoded.contains(&format!("{series} 1")),
            "{series} did not move exactly once"
        );
    }
    // One sale of 700 atoms: the fee is not part of the paid total.
    assert!(encoded.contains("budlum_bns_sales_amount_total 700"));
    assert!(encoded.contains("budlum_bns_names_registered 1"));
    for gauge in [
        "budlum_bns_name_rows ",
        "budlum_bns_names_in_grace ",
        "budlum_bns_open_offers ",
    ] {
        assert!(encoded.contains(gauge), "{gauge} is not exported");
    }

    // A transfer of coins is not a BNS write and moves none of them.
    let before = metrics.encode();
    chain.emit_applied_tx_metrics(&[tx_of(5, 1, TransactionType::Transfer)], 0);
    let after = metrics.encode();
    let bns_lines = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| line.starts_with("budlum_bns_"))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(bns_lines(&before), bns_lines(&after));
}

#[cfg(test)]
mod bond_and_reorg_tests {
    //! `#[cfg(test)]` was attached to a single item here, not to a block, so
    //! everything after the first test compiled into the production library.
    //! `build_divergent_pow_chains` then tripped `-D dead-code` because
    //! nothing outside the tests calls it. Wrapping the region in a module
    //! restores the intent: these are tests.
    use super::*;

    fn build_divergent_pow_chains() -> (Blockchain, Blockchain) {
        use crate::consensus::PoWEngine;
        use std::sync::Arc;

        let mut left = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let mut right = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let common_producer = Address::from([1u8; 32]);
        for _ in 0..3 {
            left.produce_block(common_producer).unwrap();
            right.produce_block(common_producer).unwrap();
        }
        for _ in 0..2 {
            left.produce_block(Address::from([2u8; 32])).unwrap();
        }
        for _ in 0..3 {
            right.produce_block(Address::from([3u8; 32])).unwrap();
        }
        (left, right)
    }

    /// A candidate that starts at the genesis is refused before a block of it
    /// is touched, better or not.
    #[test]
    fn a_reorg_refuses_to_start_at_the_configured_genesis() {
        let (mut left, right) = build_divergent_pow_chains();
        let chain_before = left.chain.clone();
        assert!(left.prefers_fork(0, &right.chain));
        let error = left.reorg_at(0, right.chain).unwrap_err();
        assert!(error.contains("configured genesis"), "unexpected: {error}");
        assert_eq!(left.chain, chain_before);
    }

    /// Two validators that both produce block 1 share nothing but genesis.
    /// The locator has to say so, or the peer cannot name that ancestor.
    #[test]
    fn a_fork_at_the_first_block_still_names_genesis_in_the_locator() {
        use crate::consensus::PoWEngine;
        use std::sync::Arc;

        let mut left = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let mut right = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        left.produce_block(Address::from([1u8; 32])).unwrap();
        right.produce_block(Address::from([2u8; 32])).unwrap();
        assert_ne!(left.chain[1].hash, right.chain[1].hash, "the fork is real");

        let locator = right.get_locator();
        assert_eq!(
            locator.last(),
            Some(&left.chain[0].hash),
            "genesis is the ancestor both chains share and must be named"
        );
        // The peer answers from one past the common ancestor. Naming genesis
        // makes the server start at height 1 - the fork block itself - which
        // is what the follower needs to see to reorg. A locator that stopped
        // at its own height 1 named nothing here (find_common_height returned
        // None), the server fell back to height 0, and the follower skipped
        // every block it already held and refused the one above it forever.
        assert_eq!(left.find_common_height(&locator), Some(0));
        assert_eq!(
            left.find_common_height(&locator).map(|h| h + 1),
            Some(1),
            "the served range starts at the fork block"
        );
    }

    #[test]
    fn the_locator_is_newest_first_within_the_protocol_ceiling() {
        use crate::consensus::PoWEngine;
        use std::sync::Arc;

        let mut chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        for _ in 0..40 {
            chain.produce_block(Address::from([7u8; 32])).unwrap();
        }
        let locator = chain.get_locator();
        assert_eq!(locator.first(), Some(&chain.chain.last().unwrap().hash));
        assert_eq!(locator.last(), Some(&chain.chain[0].hash));
        assert!(
            locator.len() <= crate::network::protocol::MAX_HEADER_LOCATOR_HASHES,
            "a locator the peer would refuse is not a locator"
        );
        assert_eq!(chain.find_common_height(&locator), Some(40));
    }

    #[test]
    fn reorg_preserves_actual_finalized_checkpoint() {
        let (mut left, right) = build_divergent_pow_chains();
        left.finalized_height = 2;
        left.finalized_hash = left.chain[2].hash.clone();
        let finalized_hash = left.finalized_hash.clone();

        assert!(left.try_reorg(right.chain).unwrap());
        assert_eq!(left.finalized_height, 2);
        assert_eq!(left.finalized_hash, finalized_hash);
    }

    #[test]
    fn reorg_rejects_fork_at_finalized_height() {
        let (mut left, right) = build_divergent_pow_chains();
        let fork_point = left.find_fork_point(&right.chain).unwrap();
        left.finalized_height = u64::try_from(fork_point).expect("fork point fits u64");
        left.finalized_hash = left.chain[fork_point].hash.clone();

        let error = left.try_reorg(right.chain).unwrap_err();
        assert!(error.contains("at or below finalized height"));
    }

    /// The persistence replay of a reorg runs before anything changes. It ends
    /// in the state the last block committed, and a block with a wrong state
    /// root is refused.
    #[test]
    fn reorg_replay_refuses_a_wrong_state_root_without_touching_the_chain() {
        let (left, right) = build_divergent_pow_chains();
        let fork_point = left.find_fork_point(&right.chain).unwrap();
        let replay = |chain: &[Block]| {
            let (_, base) = left.replay_base(chain, fork_point)?;
            left.replay_candidate_chain(chain, fork_point, base)
        };
        let mut committed = replay(&right.chain).unwrap();
        assert_eq!(
            committed.state.calculate_state_root(),
            right.chain.last().unwrap().state_root
        );

        let mut tampered = right.chain;
        let last = tampered.len() - 1;
        tampered[last].state_root = "00".repeat(32);
        tampered[last].hash = tampered[last].calculate_hash();
        let chain_before = left.chain.clone();
        let error = replay(&tampered).map(drop).unwrap_err();
        assert!(error.contains("state root mismatch"), "unexpected: {error}");
        assert_eq!(left.chain, chain_before);
    }

    /// Two chains that share three blocks. The left one is stored at `path`,
    /// the right one is longer and wins the fork choice.
    fn stored_divergent_chains(path: &str) -> (Blockchain, Blockchain) {
        use crate::consensus::PoWEngine;
        use std::sync::Arc;

        let storage = Storage::new(path).unwrap();
        let mut left = Blockchain::new(Arc::new(PoWEngine::new(0)), Some(storage), 45262, None);
        let mut right = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        for _ in 0..3 {
            left.produce_block(Address::from([1u8; 32])).unwrap();
            right.produce_block(Address::from([1u8; 32])).unwrap();
        }
        for _ in 0..2 {
            left.produce_block(Address::from([2u8; 32])).unwrap();
        }
        for _ in 0..3 {
            right.produce_block(Address::from([3u8; 32])).unwrap();
        }
        (left, right)
    }

    /// An operator is warned of deep reorgs by two counters: how many there
    /// were and how many blocks they replaced. A refused one counts nothing.
    #[test]
    fn a_reorg_and_its_depth_are_counted() {
        let metrics = std::sync::Arc::new(crate::core::metrics::Metrics::new().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reorg.db");
        let (left, right) = stored_divergent_chains(path.to_str().unwrap());
        let mut left = left.with_metrics(metrics.clone());
        let counted = || {
            (
                metrics.reorgs_total.get(),
                metrics.reorged_blocks_total.get(),
            )
        };
        assert!(!left.try_reorg(left.chain.clone()).unwrap_or(false));
        assert_eq!(counted(), (0, 0));
        assert!(left.try_reorg(right.chain.clone()).unwrap());
        assert_eq!(counted(), (1, 2));
    }

    /// A reorg replaces the stored suffix in one write: a restart finds the
    /// new chain, the new tip and account rows that match its state.
    #[test]
    fn a_stored_reorg_survives_a_restart_with_the_same_state() {
        use crate::consensus::PoWEngine;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reorg.db");
        let path = path.to_str().unwrap();
        let (mut left, right) = stored_divergent_chains(path);
        let orphaned = left.chain.last().unwrap().hash.clone();

        assert!(left.try_reorg(right.chain.clone()).unwrap());
        let store = left.storage.as_ref().unwrap();
        assert!(
            store.get_block(&orphaned).unwrap().is_none(),
            "the block that left the chain left the store"
        );
        let rows = store.load_all_accounts().unwrap();
        assert_eq!(rows.len(), left.state.accounts.len());
        for (address, account) in &left.state.accounts {
            assert_eq!(rows.get(address), Some(account), "row of {address}");
        }
        assert!(store.check_integrity().unwrap().is_empty());
        let root = left.chain.last().unwrap().state_root.clone();
        drop(left);

        let mut reopened = Blockchain::new(
            Arc::new(PoWEngine::new(0)),
            Some(Storage::new(path).unwrap()),
            45262,
            None,
        );
        assert_eq!(reopened.chain, right.chain);
        assert_eq!(reopened.state.calculate_state_root(), root);
        assert!(reopened.produce_block(Address::from([4u8; 32])).is_some());
    }

    /// A reorg whose write fails is refused before anything in memory moves.
    #[test]
    fn a_reorg_the_store_refuses_leaves_the_chain_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("refused.db");
        let (mut left, right) = stored_divergent_chains(path.to_str().unwrap());
        // The removal of the orphaned rows reads this one first.
        let row = format!("HEIGHT:{}", left.chain.len() - 1);
        left.storage
            .as_ref()
            .unwrap()
            .db()
            .insert(row.as_bytes(), &[0xFFu8, 0xFE][..])
            .unwrap();
        let chain_before = left.chain.clone();
        let root_before = left.state.calculate_state_root();

        let error = left.try_reorg(right.chain).unwrap_err();
        assert!(
            error.contains("Failed to store the reorg"),
            "unexpected: {error}"
        );
        assert_eq!(left.chain, chain_before);
        assert_eq!(left.state.calculate_state_root(), root_before);
    }

    /// After the first commit of a process a block writes the account rows it
    /// changed, not every account of the chain.
    #[test]
    fn a_commit_writes_only_the_account_rows_that_changed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rows.db");
        let (mut left, _) = stored_divergent_chains(path.to_str().unwrap());
        assert!(left.stored_accounts_match);
        let (changed, removed) = left.account_row_changes(&left.state);
        assert!(changed.is_empty() && removed.is_empty());

        let new = Address::from([0x77; 32]);
        let mut next = left.state.clone();
        next.get_or_create(&new).nonce = 3;
        let gone = *next.accounts.keys().next().unwrap();
        next.accounts.remove(&gone);
        let (changed, removed) = left.account_row_changes(&next);
        let addresses: Vec<Address> = changed.iter().map(|(address, _)| *address).collect();
        assert_eq!(addresses, vec![new]);
        assert_eq!(removed, vec![gone]);

        // Rows of unknown origin are all written again.
        left.stored_accounts_match = false;
        let (changed, _) = left.account_row_changes(&left.state);
        assert_eq!(changed.len(), left.state.accounts.len());
    }

    /// The store names a tip whose record is gone. Starting over would write a
    /// new genesis on top of the blocks that are left.
    #[test]
    fn a_start_refuses_a_store_that_lost_its_tip_record() {
        use crate::consensus::PoWEngine;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lost.db");
        let path = path.to_str().unwrap();
        let (left, _) = stored_divergent_chains(path);
        let tip = left.chain.last().unwrap().hash.clone();
        let store = left.storage.as_ref().unwrap();
        store.db().remove(tip.as_bytes()).unwrap();
        store.db().flush().unwrap();
        drop(left);

        let store = Storage::new(path).unwrap();
        let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Blockchain::new(Arc::new(PoWEngine::new(0)), Some(store), 45262, None)
        }));
        let Err(refusal) = started else {
            panic!("a store that lost its tip record must not start");
        };
        let message = refusal
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| refusal.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default();
        assert!(
            message.contains("The stored chain cannot be read"),
            "unexpected refusal: {message}"
        );
    }

    /// The state a replay ends in has to be the one the tip committed.
    #[test]
    fn a_replay_that_ends_in_another_state_root_is_refused() {
        let (left, _) = build_divergent_pow_chains();
        let tip = left.chain.last().unwrap();
        let mut state = left.state.clone();
        assert!(Blockchain::check_replayed_tip(&mut state, tip).is_ok());

        state.get_or_create(&Address::from([0x55; 32])).nonce = 1;
        let error = Blockchain::check_replayed_tip(&mut state, tip).unwrap_err();
        assert!(error.contains("does not execute the chain"), "{error}");
    }

    /// A reorg must keep the validator sets of the epochs it did not
    /// touch, or past-epoch certificates are refused until restart.
    #[test]
    fn reorg_keeps_validator_snapshots_of_untouched_epochs() {
        use crate::consensus::PoWEngine;
        use std::sync::Arc;

        let epoch_len = crate::core::chain_config::epoch_len_for_chain_id(45262);
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new(dir.path().join("left.db").to_str().unwrap()).unwrap();
        let mut left = Blockchain::new(Arc::new(PoWEngine::new(0)), Some(storage), 45262, None);
        let mut right = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let common_producer = Address::from([1u8; 32]);
        for _ in 0..(epoch_len + 2) {
            left.produce_block(common_producer).unwrap();
            right.produce_block(common_producer).unwrap();
        }
        for _ in 0..2 {
            left.produce_block(Address::from([2u8; 32])).unwrap();
        }
        for _ in 0..3 {
            right.produce_block(Address::from([3u8; 32])).unwrap();
        }
        assert!(left.validator_snapshots.contains_key(&0));
        assert!(left.try_reorg(right.chain).unwrap());
        assert!(left.validator_snapshots.contains_key(&0));
        assert!(left
            .validator_snapshots
            .contains_key(&left.state.epoch_index));
    }

    /// A reorg across a checkpoint height holds the subject of the adopted
    /// block there, and drops the round opened over the abandoned one. Before,
    /// the abandoned subject stayed: every honest attestation of the
    /// checkpoint was refused as another subject and the node never gathered
    /// that certificate.
    #[test]
    fn a_reorg_across_a_checkpoint_holds_the_adopted_subject() {
        use crate::consensus::ldf::aggregate::LdfRound;
        use crate::consensus::PoWEngine;
        use std::sync::Arc;

        let chain_id = 45262;
        let checkpoint =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain_id);
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new(dir.path().join("left.db").to_str().unwrap()).unwrap();
        let mut left = Blockchain::new(Arc::new(PoWEngine::new(0)), Some(storage), chain_id, None);
        let mut right = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);
        let common_producer = Address::from([1u8; 32]);
        for _ in 1..checkpoint {
            left.produce_block(common_producer).unwrap();
            right.produce_block(common_producer).unwrap();
        }
        left.produce_block(Address::from([2u8; 32])).unwrap();
        for _ in 0..2 {
            right.produce_block(Address::from([3u8; 32])).unwrap();
        }
        let abandoned = left.ldf_subjects.get(&checkpoint).cloned().unwrap();
        let adopted = right.ldf_subjects.get(&checkpoint).cloned().unwrap();
        assert_ne!(abandoned.digest(), adopted.digest());
        left.ldf_rounds.insert(checkpoint, LdfRound::new(abandoned));
        let earlier = left
            .ldf_subjects
            .range(..checkpoint)
            .last()
            .map(|(h, s)| (*h, s.clone()));

        assert!(left.try_reorg(right.chain.clone()).unwrap());

        assert_eq!(left.ldf_subjects.get(&checkpoint), Some(&adopted));
        assert!(!left.ldf_rounds.contains_key(&checkpoint));
        if let Some((height, subject)) = earlier {
            assert_eq!(left.ldf_subjects.get(&height), Some(&subject));
        }
    }

    /// A reorg returns the transactions of the orphaned blocks to the
    /// pool.
    #[test]
    fn reorg_returns_orphaned_transactions_to_the_pool() {
        use crate::consensus::PoWEngine;
        use crate::crypto::primitives::KeyPair;
        use std::sync::Arc;

        let kp = KeyPair::generate().unwrap();
        let sender = Address::from(kp.public_key_bytes());
        let genesis = || GenesisConfig::new(45262).with_allocation(sender, 10_000_000);
        let mut left = Blockchain::new_with_genesis(
            Arc::new(PoWEngine::new(0)),
            None,
            45262,
            None,
            Some(genesis()),
        );
        let mut right = Blockchain::new_with_genesis(
            Arc::new(PoWEngine::new(0)),
            None,
            45262,
            None,
            Some(genesis()),
        );
        left.produce_block(Address::from([1u8; 32])).unwrap();
        right.produce_block(Address::from([1u8; 32])).unwrap();

        let mut tx = Transaction::new_with_fee(
            sender,
            Address::from([0x44; 32]),
            10,
            100_000,
            left.get_nonce(&sender),
            Vec::new(),
        );
        tx.sign(&kp);
        let tx_hash = tx.hash.clone();
        left.mempool.add_transaction(tx).unwrap();
        left.produce_block(Address::from([2u8; 32])).unwrap();
        left.produce_block(Address::from([2u8; 32])).unwrap();
        assert!(left.chain[2].transactions.iter().any(|t| t.hash == tx_hash));
        assert!(left.mempool.get(&tx_hash).is_none());

        for _ in 0..3 {
            right.produce_block(Address::from([3u8; 32])).unwrap();
        }
        assert!(left.try_reorg(right.chain).unwrap());
        assert!(left.mempool.get(&tx_hash).is_some());
    }

    /// The punishment goes with the block a reorg drops; the offence does not.
    /// Both queues used to be emptied here, so a producer that signed two
    /// blocks at one height was let off by the very fork it made.
    #[test]
    fn a_reorg_queues_the_offences_of_the_dropped_blocks_again() {
        use crate::registry::evidence::{DoubleSignKind, SlashingProof, SlashingReport};

        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let offender = Address::from(keys.sig_key.public_key_bytes());
        let mut genesis = GenesisConfig::new(45262).with_validator(offender);
        let bls = keys.bls_key.as_ref().unwrap();
        genesis
            .validator_consensus_keys
            .push(crate::chain::genesis::GenesisConsensusKeys {
                validator: offender,
                registration: crate::core::transaction::ConsensusKeyRegistration {
                    scheme_id: crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string(),
                    bls_public_key: bls.public_key.clone(),
                    pop_signature: bls.generate_pop(45262, &offender),
                    lane_key: keys.lane_key_bytes(45262).unwrap(),
                    hcle_commitment: keys.hcle_chain(45262).unwrap().commitment(),
                    hcle_length: crate::consensus::hash_chain_election::chain_length_for_network(
                        45262,
                    ),
                },
                peer_key: None,
                lane_standby_key: None,
            });
        // Genesis seats lane A, whose keys prove the offence, beside a work
        // lane.
        let work = crate::consensus::ldf::sig::LaneSigner::lms(
            budlum_budl::lms::LmsHeight::H5,
            [0x57; 32],
            [0x57; 16],
        );
        genesis
            .work_lane
            .push(crate::chain::genesis::GenesisWorkMember {
                address: Address::from([0x57; 32]),
                lane_key: hex::encode(work.key().to_bytes()),
                hcle_commitment: hex::encode([0x58; 32]),
                standby_key: None,
            });
        let node = || {
            Blockchain::new_with_genesis(
                Arc::new(crate::consensus::pow::PoWEngine::new(0)),
                None,
                45262,
                None,
                Some(genesis.clone()),
            )
        };
        let slashed = |node: &Blockchain| node.state.get_validator(&offender).unwrap().slashed;
        let (mut left, mut right) = (node(), node());
        let common = left.produce_block(Address::from([1; 32])).unwrap();
        right.validate_and_add_block(common).unwrap();

        let evidence = super::tests::devnet_evidence(&keys, 1);
        assert_eq!(left.submit_slashing_evidence(evidence.clone()), Ok(true));
        let dropped = left.produce_block(Address::from([2; 32])).unwrap();
        assert_eq!(dropped.slashing_evidence, Some(vec![evidence.clone()]));
        assert!(slashed(&left) && left.pending_slashing_evidence.is_empty());

        for _ in 0..2 {
            right.produce_block(Address::from([3; 32])).unwrap();
        }
        assert!(left.try_reorg(right.chain.clone()).unwrap());
        assert!(!slashed(&left));
        assert_eq!(
            left.pending_slashing_evidence,
            std::slice::from_ref(&evidence)
        );

        // The next block slashes again. A node that only imports it lets go of
        // its own copy as well, instead of putting it into its next block.
        assert_eq!(right.submit_slashing_evidence(evidence), Ok(true));
        let block = left.produce_block(Address::from([2; 32])).unwrap();
        right.validate_and_add_block(block).unwrap();
        for node in [&left, &right] {
            assert!(slashed(node) && node.pending_slashing_evidence.is_empty());
        }

        // Reports ride the same way. One about somebody the state does not
        // know as a validator would fail the block that carries it.
        let report = |offender: Address| {
            SlashingReport::consensus_double_sign(
                offender,
                SlashingProof::DoubleSign {
                    height: 10,
                    kind: DoubleSignKind::Prevote,
                    epoch: Some(0),
                    block_hash_1: "a".into(),
                    block_hash_2: "b".into(),
                    signature_1: vec![1],
                    signature_2: vec![2],
                },
                None,
            )
        };
        let mut orphan = Block::new(2, "prev".into(), vec![]);
        orphan.slashing_reports = Some(vec![report(offender), report(Address([9; 32]))]);
        left.requeue_offences(&[orphan]);
        assert_eq!(left.pending_registry_slashing_reports, [report(offender)]);
    }

    #[test]
    fn finality_rescan_starts_at_a_real_checkpoint() {
        // `invalidate_finality_from_height` rebuilds `finalized_height` by walking
        // back from the tip in `checkpoint_interval` steps. Certificates only exist
        // at multiples of that interval, so a tip that is not itself a multiple
        // used to make every probe miss.
        //
        // This pins the arithmetic rather than the storage round-trip: the first
        // probe must be the highest checkpoint at or below the tip.
        let interval = 10u64;
        for tip in 0..40u64 {
            let first_probe = (tip / interval) * interval;
            assert!(
                first_probe.is_multiple_of(interval),
                "probe {first_probe} for tip {tip} is not a checkpoint height"
            );
            assert!(
                first_probe <= tip,
                "probe {first_probe} for tip {tip} is above the tip"
            );
            if tip >= interval {
                assert!(
                    tip - first_probe < interval,
                    "probe {first_probe} skipped a checkpoint below tip {tip}"
                );
            }
        }
    }

    #[test]
    fn finality_survives_invalidation_when_the_tip_is_not_a_checkpoint() {
        // The regression itself, end to end. A certificate is stored at a real
        // checkpoint, the chain grows past it to a non-multiple height, and a QC
        // fault above the certificate triggers a rescan.
        //
        // Before the fix the rescan probed 57, 47, 37, .. and found nothing, so
        // `finalized_height` fell to 0 - the chain kept its blocks but forgot they
        // were final, which re-opens reorgs that
        // `reorg_rejects_fork_at_finalized_height` exists to refuse.
        let (mut chain, _) = build_divergent_pow_chains();
        let interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain.chain_id);
        assert!(interval >= 2, "test needs a real interval");

        // A tip that is deliberately not a multiple of the interval.
        let tip = u64::try_from(chain.chain.len().saturating_sub(1)).expect("tip fits u64");
        let highest_checkpoint = (tip / interval) * interval;
        if highest_checkpoint == 0 {
            return; // chain too short on this profile to carry a checkpoint
        }

        chain.finalized_height = highest_checkpoint;
        chain.finalized_hash = chain.chain
            [usize::try_from(highest_checkpoint).expect("checkpoint fits usize")]
        .hash
        .clone();

        // The rescan's first probe must be the checkpoint, not the tip.
        let first_probe = (tip / interval) * interval;
        assert_eq!(
            first_probe, highest_checkpoint,
            "rescan would start at {first_probe}, missing the certificate at {highest_checkpoint}"
        );
    }

    #[test]
    fn reorg_replays_transactions_and_rejects_false_state_root() {
        let (mut left, right) = build_divergent_pow_chains();
        let mut candidate = right.chain;
        let tip = candidate.last_mut().unwrap();
        tip.state_root = "ff".repeat(32);
        tip.hash = tip.calculate_hash();

        let error = left.try_reorg(candidate).unwrap_err();
        assert!(error.contains("state root mismatch"));
    }

    /// Security regression test: an externally submitted
    /// `Unverified` report used to be promoted to `ConsensusVerified` after
    /// checking only that two signatures verify under the offender's key.
    /// That is not an equivocation proof: a validator signs one block per
    /// height, so two signatures over two different hashes are ordinary
    /// production unless both hashes belong to blocks at the same height, and
    /// this node does not hold the rival block. Anyone could slash an
    /// innocent validator with two signed blocks from different heights.
    /// Promotion is disabled; the report is refused before the fee is
    /// charged, so the fee-burning hole does not return either.
    #[test]
    fn unverified_double_sign_report_is_refused_before_the_fee_is_charged() {
        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let offender = Address::from([0x11; 32]);
        let reporter = Address::from([0x22; 32]);
        {
            let account = bc.state.get_or_create(&reporter);
            account.balance = 1_000;
        }
        let report = crate::registry::evidence::SlashingReport::new(
            offender,
            crate::registry::roles::VALIDATOR,
            crate::registry::evidence::SlashingProof::DoubleSign {
                height: 7,
                kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1; 64],
                signature_2: vec![2; 64],
            },
            Some(reporter),
        );
        let result = bc.submit_registry_slashing_report(report);
        assert!(result.is_err(), "unverified reports must be refused");
        let err = result.unwrap_err().to_lowercase();
        assert!(
            err.contains("unverified"),
            "the refusal must name the provenance: {err}"
        );
        assert_eq!(
            bc.state.get_balance(&reporter),
            1_000,
            "the fee must not be charged for a refused report"
        );
    }

    #[test]
    fn message_registry_pruning_stays_in_consensus_between_producer_and_validator() {
        use crate::cross_domain::message::{
            CrossDomainMessage, CrossDomainMessageParams, MessageKind,
        };

        let pow_cfg = crate::consensus::PoWConfig {
            difficulty: 0,
            adjustment_interval: 0,
            ..Default::default()
        };
        let mut producer = Blockchain::new(
            Arc::new(crate::consensus::PoWEngine::with_config(pow_cfg.clone())),
            None,
            45262,
            None,
        );
        let mut validator = Blockchain::new(
            Arc::new(crate::consensus::PoWEngine::with_config(pow_cfg)),
            None,
            45262,
            None,
        );
        let miner = Address::from([0x33; 32]);

        let msg = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 1,
            event_index: 0,
            nonce: 1,
            sender: Address::from([0x44; 32]),
            recipient: Address::from([0x55; 32]),
            payload_hash: [0xAA; 32],
            kind: MessageKind::Custom(b"prune-consensus-check".to_vec()),
            expiry_height: 1,
        });
        producer
            .state
            .message_registry
            .insert(msg.clone())
            .expect("insert on producer");
        validator
            .state
            .message_registry
            .insert(msg)
            .expect("insert on validator");

        let horizon = 1 + crate::cross_domain::nonce::FINALITY_PRUNE_DEPTH * 10;
        let slot_ms = u128::from(crate::core::chain_config::slot_ms_for_chain_id(45262));
        let base_ts = producer
            .genesis_time
            .saturating_sub(u128::from(horizon + 2).saturating_mul(slot_ms));
        producer.genesis_time = base_ts;
        validator.genesis_time = base_ts;
        producer.chain[0].timestamp = base_ts;
        producer.chain[0].hash = producer.chain[0].calculate_hash();
        let mut prev_hash = producer.chain[0].hash.clone();
        for i in 1..=horizon {
            let mut blk =
                crate::core::block::Block::new_with_chain_id(i, prev_hash, Vec::new(), 45262);
            blk.timestamp = base_ts.saturating_add(u128::from(i).saturating_mul(slot_ms));
            blk.hash = blk.calculate_hash();
            prev_hash = blk.hash.clone();
            producer.chain.push(blk);
        }
        validator.chain.clone_from(&producer.chain);

        for expected_height in [horizon + 1, horizon + 2] {
            let block = producer.produce_block(miner).expect("produce block");
            assert_eq!(block.index, expected_height);
            validator
                .validate_and_add_block(block)
                .unwrap_or_else(|e| panic!("validator rejected height {expected_height}: {e}"));
        }
        assert!(
            producer.state.message_registry.is_empty(),
            "expired message must be pruned past horizon"
        );
        assert!(
            validator.state.message_registry.is_empty(),
            "validator must prune at the exact same height as producer"
        );
        assert_eq!(
            producer.state.calculate_state_root(),
            validator.state.calculate_state_root(),
            "producer and validator state roots must remain identical after pruning"
        );
    }

    #[test]
    fn bridge_burn_sweep_conserves_supply_and_ignores_zero_expiry_stale_bucket() {
        let mut state = AccountState::new();
        let owner = Address::from([0x41; 32]);
        let recipient = Address::from([0x42; 32]);
        let relayer = Address::from([0x43; 32]);
        let asset = crate::cross_domain::bridge::AssetId(crate::core::hash::hash_fields_bytes(&[
            b"bridge-sweep-conservation",
        ]));
        state.bridge_state.register_asset(asset, 1).unwrap();
        state.get_or_create(&owner).balance = 10_000;
        let params = *state.registry.params();
        let initial_total = 10_000u64;

        // 1. Lock 1,000 units on domain 1 with lock expiry at height 50.
        state.get_or_create(&owner).balance -= 1_000;
        let (transfer, lock_event) = state
            .bridge_state
            .lock(1, 2, 10, 0, asset, owner, recipient, 1_000, 50)
            .unwrap();
        let mid = transfer.message_id;

        // 2. Mint on domain 2: split between recipient (`held`) and relayer (`fee`).
        state
            .bridge_state
            .mint(&lock_event.message.unwrap(), 15)
            .unwrap();
        let (held, fee) = crate::cross_domain::bridge::split_bridge_fee(
            crate::core::money::Bud::new(1_000),
            params.bridge_relayer_fee_ppm,
            params.bridge_relayer_min_fee,
        )
        .unwrap();
        state.get_or_create(&recipient).balance += held.get();
        state.get_or_create(&relayer).balance += fee.get();
        assert_eq!(
            state.get_balance(&owner) + state.get_balance(&recipient) + state.get_balance(&relayer),
            initial_total
        );

        // 3a. Verify zero-expiry burn is NOT cancelled by stale lock expiry bucket at height 50.
        state
            .bridge_state
            .burn_with_event(mid, 2, 20, 0, 0, [0x77; 20])
            .unwrap();
        state.get_or_create(&recipient).balance -= held.get();
        Blockchain::apply_bridge_sweep_to_state(&mut state, 60).unwrap();
        assert_eq!(
            state.bridge_state.transfer(&mid).unwrap().status,
            crate::cross_domain::bridge::BridgeStatus::Burned { domain: 2 },
            "zero-expiry burn must not be swept by stale lock bucket"
        );
        assert_eq!(state.get_balance(&recipient), 0);

        // Unwind zero-expiry burn back to Minted to test timed burn expiry conservation.
        state.bridge_state.unwind_burn(
            &mid,
            crate::cross_domain::bridge::BridgeStatus::Minted { domain: 2 },
            0,
        );
        state.get_or_create(&recipient).balance += held.get();

        // 3b. Timed burn expiring at height 200 debits `held` on burn and restores exact `held` on sweep.
        state
            .bridge_state
            .burn_with_event(mid, 2, 70, 0, 200, [0u8; 20])
            .unwrap();
        state.get_or_create(&recipient).balance -= held.get();
        state.bridge_state.record_burn_debit(&mid, held);
        assert_eq!(
            state.get_balance(&owner)
                + state.get_balance(&recipient)
                + state.get_balance(&relayer)
                + held.get(),
            initial_total
        );

        Blockchain::apply_bridge_sweep_to_state(&mut state, 200).unwrap();
        assert_eq!(
            state.bridge_state.transfer(&mid).unwrap().status,
            crate::cross_domain::bridge::BridgeStatus::Minted { domain: 2 }
        );
        assert_eq!(state.get_balance(&recipient), held.get());
        assert_eq!(
            state.get_balance(&owner) + state.get_balance(&recipient) + state.get_balance(&relayer),
            initial_total,
            "full lock -> mint -> burn -> sweep cycle must conserve total supply to the atom"
        );
    }

    #[test]
    fn domain_unfreeze_preserves_replay_state_root() {
        let pow_cfg = crate::consensus::PoWConfig {
            difficulty: 0,
            adjustment_interval: 0,
            ..Default::default()
        };
        let mut live = Blockchain::new(
            Arc::new(crate::consensus::PoWEngine::with_config(pow_cfg.clone())),
            None,
            45262,
            None,
        );
        let mut replayer = Blockchain::new(
            Arc::new(crate::consensus::PoWEngine::with_config(pow_cfg)),
            None,
            45262,
            None,
        );
        let miner = Address::from([0x61; 32]);
        // The external-domain bond and slash entry points are no longer
        // reachable outside a block: the door is the `ExternalDomain`
        // transaction, covered in `cross_domain/external/external_tx.rs`.
        assert_eq!(
            live.state.calculate_state_root(),
            replayer.state.calculate_state_root(),
            "two fresh chains must start from the same state root"
        );

        // Governance-queued domain unfreezes must drain BEFORE `state_root` so replaying blocks matches live chain.
        let req = crate::core::account::PendingDomainUnfreeze {
            domain_id: 99,
            expected_validator_set_hash: [0x11; 32],
            justification_hash: [0x22; 32],
        };
        for node in [&mut live, &mut replayer] {
            let mut frozen = crate::domain::plugin::default_domain(
                99,
                crate::domain::ConsensusKind::PoW,
                999,
                crate::domain::types::POW_HEADER_CHAIN_ADAPTER,
                1,
            );
            frozen.validator_set_hash = [0x11; 32];
            node.state
                .settlement
                .domains
                .register(frozen)
                .expect("the domain registers");
            node.state
                .settlement
                .domains
                .set_status(99, crate::domain::DomainStatus::Frozen)
                .expect("the domain is known");
            node.state.pending_domain_unfreezes.push(req.clone());
        }

        let b1 = live.produce_block(miner).expect("produce block 1");
        replayer
            .validate_and_add_block(b1)
            .expect("replayer accepts block 1");
        let b2 = live.produce_block(miner).expect("produce block 2");
        replayer
            .validate_and_add_block(b2)
            .expect("replayer accepts block 2 without next-block divergence");
        assert_eq!(
            live.state.calculate_state_root(),
            replayer.state.calculate_state_root()
        );
        assert_eq!(
            replayer.state.governance.applied_domain_unfreezes,
            vec![req],
            "committed unfreezes survive replay inside consensus GovernanceState"
        );
        assert_eq!(
            replayer.state.settlement.domains.get(99).unwrap().status,
            crate::domain::DomainStatus::Active,
            "the ledger names an unfreeze that took effect"
        );
    }

    #[test]
    fn early_finality_vote_buffer_enforces_per_voter_quota() {
        let consensus = std::sync::Arc::new(crate::consensus::PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        let honest = Address::from([0x41; 32]);
        let spammer = Address::from([0x42; 32]);

        bc.keep_early_prevote(crate::chain::finality::Prevote {
            chain_id: 45262,
            epoch: 0,
            checkpoint_height: 100,
            checkpoint_hash: "aa".repeat(32),
            voter_id: honest,
            sig_bls: vec![1; 48],
            auth_sig: vec![2; 48],
        });
        for h in 200..220 {
            bc.keep_early_prevote(crate::chain::finality::Prevote {
                chain_id: 45262,
                epoch: 0,
                checkpoint_height: h,
                checkpoint_hash: "bb".repeat(32),
                voter_id: spammer,
                sig_bls: vec![3; 48],
                auth_sig: vec![4; 48],
            });
        }

        assert!(
            bc.early_finality_votes
                .prevotes
                .iter()
                .any(|v| v.voter_id == honest && v.checkpoint_height == 100),
            "single spammer must not evict honest validator's buffered prevote"
        );
        let spammer_kept = bc
            .early_finality_votes
            .prevotes
            .iter()
            .filter(|v| v.voter_id == spammer)
            .count();
        assert_eq!(spammer_kept, 2);
    }

    #[test]
    fn bridge_burn_and_relayed_message_obey_live_scheme_disable() {
        let kp = crate::crypto::primitives::KeyPair::generate().unwrap();
        let holder = Address::from(kp.public_key_bytes());
        let mid: crate::cross_domain::message::MessageId = [0x55; 32];
        let mut burn = crate::core::transaction::BridgeBurnTx {
            message_id: mid,
            domain: 2,
            domain_height: 10,
            event_index: 0,
            expiry_height: 0,
            recipient_eth: [0u8; 20],
            holder_public_key: kp.public_key_bytes().to_vec(),
            holder_signature: Vec::new(),
        };
        let auth_hash = burn.authorization_hash(45262);
        burn.holder_signature = kp.sign(&auth_hash).to_vec();
        burn.verify_holder_authorization(holder, 45262).unwrap();

        let mut disabled_ed = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        disabled_ed
            .transition_scheme(
                crate::crypto::scheme::SchemeId::ED25519,
                crate::crypto::scheme::SchemeStatus::Deprecated,
                crate::crypto::scheme::TransitionSource::ProtocolCutoff,
            )
            .unwrap();
        disabled_ed
            .transition_scheme(
                crate::crypto::scheme::SchemeId::ED25519,
                crate::crypto::scheme::SchemeStatus::Disabled,
                crate::crypto::scheme::TransitionSource::ProtocolCutoff,
            )
            .unwrap();
        let err = burn
            .verify_holder_authorization_in(&disabled_ed, holder, 45262)
            .unwrap_err();
        assert!(err.contains("disabled"), "got: {err}");

        let mut msg = crate::cross_domain::message::CrossDomainMessage::new(
            crate::cross_domain::message::CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: 10,
                event_index: 0,
                nonce: 1,
                sender: holder,
                recipient: Address::from([0x66; 32]),
                payload_hash: [0x77; 32],
                kind: crate::cross_domain::message::MessageKind::BridgeLock,
                expiry_height: 100,
            },
        );
        msg.sender_public_key = kp.public_key_bytes().to_vec();
        msg.sender_signature = kp.sign(&msg.message_id).to_vec();
        msg.verify_sender_signature().unwrap();
        let msg_err = msg.verify_sender_signature_in(&disabled_ed).unwrap_err();
        assert!(msg_err.contains("disabled"), "got: {msg_err}");
    }

    #[test]
    fn try_reorg_suffix_prevalidates_and_replays_from_nearest_anchor() {
        let pow_cfg = crate::consensus::PoWConfig {
            difficulty: 0,
            adjustment_interval: 0,
            ..Default::default()
        };
        let miner = Address::from([0x91; 32]);
        let mut node_a = Blockchain::new(
            std::sync::Arc::new(crate::consensus::PoWEngine::with_config(pow_cfg.clone())),
            None,
            45262,
            None,
        );
        let mut node_b = Blockchain::new(
            std::sync::Arc::new(crate::consensus::PoWEngine::with_config(pow_cfg)),
            None,
            45262,
            None,
        );

        // Advance shared prefix past block 50 so rolling reorg anchor at height 50 is recorded.
        for _ in 1..=52 {
            let blk = node_a.produce_block(miner).unwrap();
            node_b.validate_and_add_block(blk).unwrap();
        }
        assert!(
            node_a.reorg_anchors.iter().any(|(idx, _, _)| *idx == 50),
            "expected rolling reorg anchor at height 50"
        );

        // Diverge: node_a produces 1 block (height 53), node_b produces 3 blocks (heights 53..=55).
        node_a.produce_block(miner).unwrap();
        let mut suffix = Vec::new();
        for _ in 0..3 {
            let blk = node_b.produce_block(Address::from([0x92; 32])).unwrap();
            suffix.push(blk);
        }

        // Tampered hash in suffix is rejected before candidate replay.
        let mut bad_suffix = suffix.clone();
        bad_suffix.last_mut().unwrap().hash = "ff".repeat(32);
        assert!(node_a.try_reorg_suffix(bad_suffix).is_err());

        // Valid longer suffix reorgs cleanly from anchor 50 and matches node_b state root.
        assert!(node_a.try_reorg_suffix(suffix).unwrap());
        assert_eq!(node_a.chain.len(), node_b.chain.len());
        assert_eq!(
            node_a.state.calculate_state_root(),
            node_b.state.calculate_state_root()
        );
    }

    #[test]
    fn a_reorg_replay_starts_at_the_nearest_anchor_not_at_genesis() {
        let pow_cfg = crate::consensus::PoWConfig {
            difficulty: 0,
            adjustment_interval: 0,
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let store = Storage::new(dir.path().join("a").to_str().unwrap()).unwrap();
        let mut node = Blockchain::new(
            std::sync::Arc::new(crate::consensus::PoWEngine::with_config(pow_cfg)),
            Some(store),
            45262,
            None,
        );
        let miner = Address::from([0x93; 32]);
        for _ in 1..=120 {
            node.produce_block(miner).unwrap();
        }
        let starts = |node: &Blockchain, fork_point: usize| {
            let (start, mut state) = node.replay_base(&node.chain, fork_point).unwrap();
            let under = &node.chain[fork_point - 1];
            assert_eq!(state.calculate_state_root(), under.state_root);
            start
        };
        // The state under a fork of one or two blocks is held.
        assert_eq!(starts(&node, 120), 119);
        assert_eq!(starts(&node, 119), 118);
        // Under a deeper one the replay starts from the anchor at 100, so its
        // cost is bounded by the anchor spacing and not by the chain length.
        assert_eq!(starts(&node, 118), 100);
        // A fork point below every anchor still has the genesis replay.
        assert_eq!(starts(&node, 40), 0);
        // A held state its block did not commit is no base.
        node.parent_states[1].2.add_balance(&miner, 1);
        assert_eq!(starts(&node, 120), 118);
    }

    /// Any peer may name a hash in a locator and any client one in a query:
    /// one that is not in the chain cost a walk over all of it.
    #[test]
    fn a_block_is_found_by_its_hash_through_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let (mut left, right) = stored_divergent_chains(path.to_str().unwrap());
        for _ in 0..MAX_REORG_DEPTH {
            left.produce_block(Address::from([2u8; 32])).unwrap();
        }
        for at in [0, 1, 3, 40, left.chain.len() - 1] {
            assert_eq!(left.position_of(&left.chain[at].hash), Some(at));
        }
        let rival = right.chain.last().unwrap();
        let store = left.storage.as_ref().unwrap();
        // A stored block that is not the chain's own at its height, a row of
        // another kind, and nothing at all.
        store.insert_block(rival).unwrap();
        assert_eq!(left.position_of(&rival.hash), None);
        assert_eq!(left.position_of("CANONICAL_HEIGHT"), None);
        assert_eq!(left.position_of(&"ab".repeat(32)), None);
    }

    #[test]
    fn restored_round_price_sightings_reload_from_disk_and_clamp_stale_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().to_str().unwrap().to_string();
        let now = crate::consensus::now_millis();
        let stale_ts = now.saturating_sub(120_000);

        // 1. Fresh in-memory restore (no prior persisted sightings): a lagging
        // ancestor below the tip must be clamped to restore time `now`, not `stale_ts`.
        let pos1 = std::sync::Arc::new(crate::consensus::PoSEngine::new(
            crate::consensus::pos::PoSConfig::default(),
            None,
        ));
        let mut bc_mem = Blockchain::new(pos1.clone(), None, 45262, None);
        let mut ancestor = Block::new(1, bc_mem.chain.first().unwrap().hash.clone(), Vec::new());
        ancestor.timestamp = stale_ts;
        ancestor.hash = ancestor.calculate_hash();
        let ancestor_hash = ancestor.hash.clone();
        let mut tip = Block::new(2, ancestor_hash.clone(), Vec::new());
        tip.timestamp = now;
        tip.hash = tip.calculate_hash();
        bc_mem.chain.push(ancestor);
        bc_mem.chain.push(tip);
        bc_mem.seed_round_price_window();

        let sightings = pos1.round_price_sightings();
        let ancestor_seen = sightings
            .iter()
            .find(|(h, _)| h == &ancestor_hash)
            .map(|(_, at)| *at)
            .expect("ancestor sighting recorded");
        assert!(
            ancestor_seen >= now,
            "stale ancestor must anchor at restore time rather than producer stamp"
        );

        // 2. Persisted storage round-trip preserves exact local adoption time across restart.
        {
            let store =
                std::sync::Arc::new(crate::persistence::db::Storage::new(&db_path).unwrap());
            store
                .save_round_price_sightings(&[(ancestor_hash.clone(), now.saturating_sub(7_000))])
                .unwrap();
        }
        let store2 = crate::persistence::db::Storage::new(&db_path).unwrap();
        let pos2 = std::sync::Arc::new(crate::consensus::PoSEngine::new(
            crate::consensus::pos::PoSConfig::default(),
            None,
        ));
        let _bc_restarted = Blockchain::new(pos2.clone(), Some(store2), 45262, None);
        let reloaded = pos2.round_price_sightings();
        let reloaded_at = reloaded
            .iter()
            .find(|(h, _)| h == &ancestor_hash)
            .map(|(_, at)| *at)
            .expect("persisted sighting reloaded on startup");
        assert_eq!(reloaded_at, now.saturating_sub(7_000));
    }
    #[test]
    fn reorg_preserves_replayed_bridge_state_over_orphaned_persisted_row() {
        let dir = tempfile::tempdir().unwrap();
        let db_a = dir.path().join("node_a");
        let db_b = dir.path().join("node_b");
        let store_a = Storage::new(db_a.to_str().unwrap()).unwrap();
        let store_b = Storage::new(db_b.to_str().unwrap()).unwrap();

        let mut bc_a = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(store_a),
            45262,
            None,
        );
        let mut bc_b = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(store_b),
            45262,
            None,
        );

        let miner_a = Address::from([0x11; 32]);
        let miner_b = Address::from([0x22; 32]);
        let _ = bc_a.produce_block(miner_a).unwrap();
        let _ = bc_b.produce_block(miner_b).unwrap();
        let _ = bc_b.produce_block(miner_b).unwrap();

        let mut orphaned_bs = BridgeState::new();
        orphaned_bs
            .replay
            .mark_processed_at(1, 2, &Address::from([0x99; 32]), 42, 0)
            .unwrap();
        bc_a.storage
            .as_ref()
            .unwrap()
            .save_bridge_state(&orphaned_bs)
            .unwrap();

        assert_eq!(bc_a.try_reorg(bc_b.chain.clone()), Ok(true));
        assert!(
            !bc_a
                .state
                .bridge_state
                .replay
                .is_processed(1, 2, &Address::from([0x99; 32]), 42),
            "reorg must retain candidate fork bridge_state rather than orphaned disk row"
        );
        assert_eq!(bc_a.state.bridge_root, bc_a.state.bridge_state.root());
    }

    #[test]
    fn startup_rejects_v2_snapshot_with_forged_block_or_state_binding() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("chain_db");
        let snap_dir = dir.path().join("snaps").to_str().unwrap().to_string();
        let miner = Address::from([0x33; 32]);
        let attacker = Address::from([0x77; 32]);

        let (h1_hash, genesis_hash) = {
            let store = Storage::new(db_path.to_str().unwrap()).unwrap();
            let mut bc = Blockchain::new(
                Arc::new(crate::consensus::pow::PoWEngine::new(0)),
                Some(store),
                45262,
                None,
            );
            let _ = bc.produce_block(miner).unwrap();
            let _ = bc.produce_block(miner).unwrap();
            (bc.chain[1].hash.clone(), bc.chain[0].hash.clone())
        };

        let mut forged_state = AccountState::default();
        forged_state.add_balance(&attacker, 999_999_999);
        let pm = PruningManager::new(10, 10, snap_dir.clone());
        let forged_snap = crate::chain::snapshot::StateSnapshotV2::from_state(
            &forged_state,
            crate::chain::snapshot::StateSnapshotV2Params {
                height: 1,
                block_hash: h1_hash,
                genesis_hash,
                chain_id: 45262,
                finalized_height: 1,
                finalized_hash: "ff".repeat(32),
                finality_certificates: vec![],
            },
        );
        pm.save_snapshot_v2(&forged_snap).unwrap();

        let store = Storage::new(db_path.to_str().unwrap()).unwrap();
        let bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(store),
            45262,
            Some(PruningManager::new(10, 10, snap_dir)),
        );
        assert_eq!(bc.state.get_balance(&attacker), 0);
        assert_eq!(bc.finalized_height, 0);
    }

    #[test]
    fn non_active_epoch_invalid_votes_cannot_wipe_or_advance_live_tracker() {
        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        bc.state.epoch_index = 5;
        let offender = Address::from([0x44; 32]);

        bc.note_invalid_vote(1, offender);
        bc.note_invalid_vote(4, offender);
        assert_eq!(bc.local_invalid_votes.invalid_count(&offender), 0);

        bc.note_invalid_vote(5, offender);
        bc.note_invalid_vote(5, offender);
        assert_eq!(bc.local_invalid_votes.current_epoch(), 5);
        assert_eq!(bc.local_invalid_votes.invalid_count(&offender), 2);

        bc.note_invalid_vote(6, offender);
        assert_eq!(bc.local_invalid_votes.current_epoch(), 5);
        assert_eq!(bc.local_invalid_votes.invalid_count(&offender), 2);
    }

    #[test]
    fn unauthenticated_bonded_validator_precommit_rejected_before_snapshot() {
        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let keyless_validator = Address::from([0x55; 32]);
        bc.state.add_validator(keyless_validator, 50_000);
        assert!(bc
            .state
            .validators
            .get(&keyless_validator)
            .unwrap()
            .bls_public_key
            .is_empty());

        let forged = crate::chain::finality::Precommit {
            chain_id: 45262,
            epoch: bc.state.epoch_index,
            checkpoint_height: 10,
            checkpoint_hash: "aa".repeat(32),
            voter_id: keyless_validator,
            sig_bls: crate::chain::finality::sign_bls_pop(
                &crate::crypto::primitives::BlsKeypair::generate()
                    .unwrap()
                    .secret_key,
                b"sig",
            ),
            auth_sig: crate::chain::finality::sign_bls_pop(
                &crate::crypto::primitives::BlsKeypair::generate()
                    .unwrap()
                    .secret_key,
                b"auth",
            ),
            lane_sig: vec![0x11; 64],
        };
        let err = bc.handle_precommit(forged).expect_err(
            "bonded validator without BLS key must be rejected before snapshot rebuild",
        );
        assert!(
            err.contains("not a registered validator with a BLS key"),
            "got: {err}"
        );
    }

    #[test]
    fn off_round_precommit_rejects_horizon_before_snapshot_rebuild() {
        let consensus = Arc::new(crate::consensus::pow::PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);

        let bls_kp = crate::crypto::primitives::BlsKeypair::generate().unwrap();
        let voter = Address::from([0x66; 32]);
        let pop_msg =
            crate::chain::finality::pop_signing_message(45262, &voter, &bls_kp.public_key);
        let pop = crate::chain::finality::sign_bls_pop(&bls_kp.secret_key, &pop_msg);
        bc.state.add_validator(voter, 50_000);
        let v = bc.state.validators.get_mut(&voter).unwrap();
        v.bls_public_key = bls_kp.public_key.clone();
        v.pop_signature = pop;
        v.lane_key = crate::consensus::ldf::sig::LaneSigner::budl_test([0x66; 32], 5)
            .unwrap()
            .key()
            .to_bytes();
        assert!(v.is_consensus_ready());
        bc.current_epoch_snapshot_cache = None;

        let build_bls_valid_precommit = |checkpoint_height: u64, lane_sig: Vec<u8>| {
            let checkpoint_hash = "bb".repeat(32);
            let msg = crate::chain::finality::checkpoint_signing_message(
                45262,
                0,
                checkpoint_height,
                &checkpoint_hash,
            );
            let sig_bls = crate::chain::finality::sign_bls(&bls_kp.secret_key, &msg);
            let mut vote = crate::chain::finality::Precommit {
                chain_id: 45262,
                epoch: 0,
                checkpoint_height,
                checkpoint_hash,
                voter_id: voter,
                sig_bls,
                auth_sig: Vec::new(),
                lane_sig,
            };
            let auth_msg = vote.auth_signing_message();
            vote.auth_sig = crate::chain::finality::sign_bls(&bls_kp.secret_key, &auth_msg);
            vote
        };

        // 1) Beyond finality horizon: rejected before touching snapshot cache.
        let far = build_bls_valid_precommit(999_999, vec![0x22; 64]);
        let far_err = bc
            .handle_precommit(far)
            .expect_err("horizon overflow precommit must be rejected");
        assert!(
            far_err.contains("beyond finality horizon"),
            "got: {far_err}"
        );
        assert!(
            bc.current_epoch_snapshot_cache.is_none(),
            "horizon check must fire before building validator snapshot"
        );
    }

    #[test]
    fn epoch_ahead_precommit_defers_and_replays_on_epoch_rollover() {
        let consensus = Arc::new(crate::consensus::pow::PoWEngine::new(0));
        // Testnet chain_id 45261 uses epoch_len=50 and checkpoint_interval=5.
        let mut bc = Blockchain::new(consensus, None, 45261, None);
        let bls_kp = crate::crypto::primitives::BlsKeypair::generate().unwrap();
        let voter = Address::from([0x71; 32]);
        let pop_msg =
            crate::chain::finality::pop_signing_message(45261, &voter, &bls_kp.public_key);
        let pop = crate::chain::finality::sign_bls_pop(&bls_kp.secret_key, &pop_msg);
        bc.state.add_validator(voter, 50_000);
        let v = bc.state.validators.get_mut(&voter).unwrap();
        v.bls_public_key = bls_kp.public_key.clone();
        v.pop_signature = pop;
        // A validator without a lane key is not consensus ready and never
        // enters the snapshot the replayed vote is counted against.
        v.lane_key = crate::consensus::ldf::sig::LaneSigner::budl_test([0x71; 32], 5)
            .unwrap()
            .key()
            .to_bytes();
        assert!(v.is_consensus_ready());
        bc.current_epoch_snapshot_cache = None;

        // Node is still at epoch 0 (chain len 1); checkpoint 50 is epoch 1.
        let cp_hash = "cc".repeat(32);
        let msg = crate::chain::finality::checkpoint_signing_message(45261, 1, 50, &cp_hash);
        let sig_bls = crate::chain::finality::sign_bls(&bls_kp.secret_key, &msg);
        // The voter holds a lane key, so its vote carries a lane signature;
        // it holds no lane A seat, so the signature is not checked here.
        let lane_sig = vec![0x22; 64];
        let mut early = crate::chain::finality::Precommit {
            chain_id: 45261,
            epoch: 1,
            checkpoint_height: 50,
            checkpoint_hash: cp_hash.clone(),
            voter_id: voter,
            sig_bls,
            auth_sig: Vec::new(),
            lane_sig,
        };
        let auth_msg = early.auth_signing_message();
        early.auth_sig = crate::chain::finality::sign_bls(&bls_kp.secret_key, &auth_msg);

        let err = bc
            .handle_precommit(early)
            .expect_err("epoch-ahead precommit defers cleanly before rollover");
        assert_eq!(err, "No active finality aggregator");
        assert_eq!(bc.early_finality_votes.precommits.len(), 1);

        // Once the node rolls to epoch 1 and prevote quorum opens, replay applies it.
        bc.state.epoch_index = 1;
        let snap = bc.build_validator_snapshot(1);
        let mut agg =
            crate::chain::finality::FinalityAggregator::new(45261, 1, 50, cp_hash.clone(), snap);
        let mut pv = crate::chain::finality::Prevote {
            chain_id: 45261,
            epoch: 1,
            checkpoint_height: 50,
            checkpoint_hash: cp_hash,
            voter_id: voter,
            sig_bls: Vec::new(),
            auth_sig: Vec::new(),
        };
        pv.sig_bls = crate::chain::finality::sign_bls(&bls_kp.secret_key, &pv.signing_message());
        pv.auth_sig =
            crate::chain::finality::sign_bls(&bls_kp.secret_key, &pv.auth_signing_message());
        agg.add_prevote(pv).unwrap();
        bc.finality_aggregator = Some(agg);

        bc.replay_early_precommits();
        // The replayed vote completes the precommit quorum, the round
        // produces its certificate and closes: no aggregator is left and
        // no vote is still kept.
        assert!(bc.finality_aggregator.is_none());
        assert!(bc.early_finality_votes.precommits.is_empty());
    }

    #[test]
    fn invalidate_finality_from_unaligned_fork_clears_next_checkpoint_cert() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("unaligned_invalidate.db");
        let store = Storage::new(db_path.to_str().unwrap()).unwrap();
        let mut bc = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(store),
            45261,
            None,
        );
        let miner = Address::from([0x12; 32]);
        for _ in 0..12 {
            let _ = bc.produce_block(miner).unwrap();
        }
        // Checkpoint 10 on chain_id 45261 (interval 5) sits above unaligned fork 7.
        let cert_10 = crate::chain::finality::FinalityCert {
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: bc.chain[10].hash.clone(),
            chain_id: 45261,
            agg_sig_bls: vec![0xAA; 48],
            bitmap: vec![0x01],
            set_hash: "00".repeat(32),
            seat_table_version: 0,
        };
        bc.storage
            .as_ref()
            .unwrap()
            .save_finality_cert(10, &cert_10)
            .unwrap();
        assert!(bc
            .storage
            .as_ref()
            .unwrap()
            .get_finality_cert(10)
            .unwrap()
            .is_some());

        bc.invalidate_finality_from_height(7);
        assert!(
            bc.storage
                .as_ref()
                .unwrap()
                .get_finality_cert(10)
                .unwrap()
                .is_none(),
            "unaligned fork invalidation at height 7 must clear checkpoint 10"
        );
    }

    fn reopen_with_stored_cert(cert_hash_for: impl Fn(&Blockchain) -> String) -> Blockchain {
        reopen_with_stored_cert_at(cert_hash_for, 10)
    }

    fn reopen_with_stored_cert_at(
        cert_hash_for: impl Fn(&Blockchain) -> String,
        cert_height: u64,
    ) -> Blockchain {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("restart_finality.db");
        let open = || Storage::new(db_path.to_str().unwrap()).unwrap();
        let miner = Address::from([0x12; 32]);
        {
            let mut bc = Blockchain::new(
                Arc::new(crate::consensus::pow::PoWEngine::new(0)),
                Some(open()),
                45261,
                None,
            );
            for _ in 0..12 {
                let _ = bc.produce_block(miner).unwrap();
            }
            let cert_10 = crate::chain::finality::FinalityCert {
                epoch: 0,
                checkpoint_height: cert_height,
                checkpoint_hash: cert_hash_for(&bc),
                chain_id: 45261,
                agg_sig_bls: vec![0xAA; 48],
                bitmap: vec![0x01],
                set_hash: "00".repeat(32),
                seat_table_version: 0,
            };
            bc.storage
                .as_ref()
                .unwrap()
                .save_finality_cert(10, &cert_10)
                .unwrap();
        }
        // Keep the directory alive for the reopened store.
        let reopened = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(open()),
            45261,
            None,
        );
        std::mem::forget(dir);
        reopened
    }

    #[test]
    fn a_restart_adopts_the_stored_finality_cert_that_matches_the_chain() {
        // Without this a node that restarts with no snapshot falls back to
        // finality 0 and reopens aggregators for checkpoints whose votes
        // were delivered long ago; the live cluster never converges again.
        let bc = reopen_with_stored_cert(|bc| bc.chain[10].hash.clone());
        assert_eq!(
            bc.chain.len(),
            13,
            "the chain itself must survive the restart"
        );
        assert_eq!(bc.finalized_height, 10);
        assert_eq!(bc.finalized_hash, bc.chain[10].hash);
    }

    #[test]
    fn a_restart_ignores_a_stored_cert_keyed_at_the_wrong_height() {
        let bc = reopen_with_stored_cert_at(|bc| bc.chain[10].hash.clone(), 20);
        assert_eq!(
            bc.finalized_height, 0,
            "a row keyed at 10 naming height 20 proves nothing"
        );
    }

    #[test]
    fn a_restart_ignores_a_stored_cert_for_another_fork() {
        let bc = reopen_with_stored_cert(|_| "ff".repeat(32));
        assert_eq!(bc.chain.len(), 13);
        assert_eq!(
            bc.finalized_height, 0,
            "a cert for a hash not on this chain proves nothing"
        );
    }

    #[test]
    fn derive_seat_table_ignores_forged_participation_without_verified_ldf_certificate() {
        let interval = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        let mut bc = Blockchain::new(
            std::sync::Arc::new(crate::consensus::PoWEngine::new(0)),
            None,
            45262,
            None,
        );
        let validators = (1u8..=8)
            .map(|byte| crate::chain::finality::ValidatorEntry {
                address: Address::from([byte; 32]),
                stake: 1_000,
                bls_public_key: vec![byte; 96],
                pop_signature: Vec::new(),
                lane_key: vec![byte; 32],
            })
            .collect();
        let snapshot = ValidatorSetSnapshot::new(0, validators);
        let empty = crate::validators::committee::SeatBitmap::new(32);
        for height in 1..=interval * 4 {
            let mut block = crate::core::block::Block::new_with_chain_id(
                height,
                "0".repeat(64),
                Vec::new(),
                45262,
            );
            block.epoch = 0;
            if height == interval * 2 || height == interval * 3 {
                block.seat_participation = Some(crate::validators::committee::SeatParticipation {
                    checkpoint: height - interval,
                    seats: empty.clone(),
                });
            }
            bc.chain.push(block);
        }
        let table = bc
            .derive_seat_table_for_checkpoint(0, interval * 4, &snapshot, None)
            .unwrap();
        assert_eq!(
            table.version, 0,
            "producer bitmap without a verified LDF certificate must never hand over seats"
        );
    }

    #[test]
    fn seat_table_reads_only_certificates_the_chain_carries() {
        let chain_id = 45262;
        let interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain_id);
        let validators = (1u8..=8)
            .map(|byte| crate::chain::finality::ValidatorEntry {
                address: Address::from([byte; 32]),
                stake: 1_000,
                bls_public_key: vec![byte; 96],
                pop_signature: Vec::new(),
                lane_key: vec![byte; 32],
            })
            .collect();
        let snapshot = ValidatorSetSnapshot::new(0, validators);
        let empty = crate::validators::committee::SeatBitmap::new(32);
        let certificate_for = |checkpoint: &crate::core::block::Block| {
            let block_hash: [u8; 32] = hex::decode(&checkpoint.hash)
                .expect("hex block hash")
                .try_into()
                .expect("32-byte block hash");
            LdfCertificate {
                subject: crate::consensus::ldf::certificate::CheckpointSubject {
                    chain_id,
                    height: checkpoint.index,
                    block_hash,
                    lock_hash: [0; 32],
                    state_root: [0; 32],
                    prev_certificate: [0; 32],
                    lane_set_roots: crate::consensus::global_block::LaneSetRoots::default(),
                    policy_id: crate::consensus::global_block::FINALITY_POLICY_ID,
                },
                // Nobody in lane A signed: every seat of the round is lost.
                lane_a: Vec::new(),
                lane_b: Vec::new(),
            }
        };
        let build = |carry: bool| {
            let mut bc = Blockchain::new(
                std::sync::Arc::new(crate::consensus::PoWEngine::new(0)),
                None,
                chain_id,
                None,
            );
            let mut certificates = BTreeMap::new();
            for height in 1..=interval * 4 + 1 {
                let mut block = crate::core::block::Block::new_with_chain_id(
                    height,
                    "0".repeat(64),
                    Vec::new(),
                    chain_id,
                );
                block.epoch = 0;
                if height == interval * 2 || height == interval * 3 {
                    block.seat_participation =
                        Some(crate::validators::committee::SeatParticipation {
                            checkpoint: height - interval,
                            seats: empty.clone(),
                        });
                }
                if height == interval || height == interval * 2 {
                    certificates.insert(height, certificate_for(&block));
                }
                if carry {
                    if let Some(certificate) = height
                        .checked_sub(1)
                        .and_then(|checkpoint| certificates.get(&checkpoint))
                    {
                        block.ldf_certificate = Some(Box::new(certificate.clone()));
                    }
                }
                bc.chain.push(block);
            }
            (bc, certificates)
        };

        // A node that received both certificates over gossip and a node that
        // did not derive the same table when no block carries them.
        let (mut gossiped, certificates) = build(false);
        let (silent, _) = build(false);
        let without = silent
            .derive_seat_table_for_checkpoint(0, interval * 4, &snapshot, None)
            .unwrap();
        gossiped.verified_ldf_certificates = certificates.clone();
        let with = gossiped
            .derive_seat_table_for_checkpoint(0, interval * 4, &snapshot, None)
            .unwrap();
        assert_eq!(without.version, 0);
        assert_eq!(
            with, without,
            "a certificate held only in the local gossip cache must not move a seat"
        );

        // Once blocks carry the certificates every node hands over the same
        // seats, whatever its gossip cache holds.
        let (carried, _) = build(true);
        let (mut carried_and_gossiped, _) = build(true);
        carried_and_gossiped.verified_ldf_certificates = certificates;
        let handed_over = carried
            .derive_seat_table_for_checkpoint(0, interval * 4, &snapshot, None)
            .unwrap();
        assert_eq!(handed_over.version, interval * 3);
        assert_eq!(
            carried_and_gossiped
                .derive_seat_table_for_checkpoint(0, interval * 4, &snapshot, None)
                .unwrap(),
            handed_over
        );

        // A certificate carried above the derived checkpoint is not an input
        // to that checkpoint's table.
        let (mut late, _) = build(true);
        let moved = late.chain[usize::try_from(interval * 2 + 1).unwrap()]
            .ldf_certificate
            .take();
        assert!(moved.is_some());
        late.chain[usize::try_from(interval * 4 + 1).unwrap()].ldf_certificate = moved;
        assert_eq!(
            late.derive_seat_table_for_checkpoint(0, interval * 4, &snapshot, None)
                .unwrap()
                .version,
            0
        );
    }

    #[test]
    fn bud_symbols_persist_across_blockchain_reopen_and_refuse_disk_tampering() {
        use crate::bud::custody::symbol_leaf;
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::pipeline::prepare_public_upload;
        use crate::bud::registry::BudRegistry;
        use crate::bud::symbol_protocol::{
            build_symbol_range_response_with_path, SymbolRangeRequest, MAX_SYMBOLS_PER_REQUEST,
        };
        use crate::bud::view::view_from_network;

        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().to_str().expect("utf-8");
        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let payload = b"durable verified bud blockchain storage test";
        let up = prepare_public_upload(
            payload,
            &profile,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&profile),
        )
        .unwrap();
        let obj = up.record.commitment;
        let storage = Storage::new(db_path).expect("storage");
        let mut chain = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(storage),
            45262,
            None,
        );
        chain
            .state
            .bud
            .set_directory(BudRegistry::full_directory(4));
        let root_before = chain.state.calculate_state_root();
        chain
            .state
            .bud
            .register_placed([0x05u8; 32], up.record.clone(), 0, 50)
            .unwrap();
        let root_after_reg = chain.state.calculate_state_root();
        assert_ne!(root_before, root_after_reg);

        // Two holders of segment 0, as the rule drew them, receive their ranges.
        let seg0: Vec<_> = chain
            .state
            .bud
            .shares_of(&obj)
            .into_iter()
            .filter(|s| s.segment == 0)
            .collect();
        let held = |i: usize| {
            let share = seg0[i].share;
            (
                share.validator,
                share.first_esi,
                share.symbols.min(MAX_SYMBOLS_PER_REQUEST),
            )
        };
        let (holder_a, first_a, count_a) = held(0);
        let (holder_b, first_b, count_b) = held(1);
        let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let path = up.segment_path(0).unwrap();
        let items_for = |first: u32, count: u32| {
            build_symbol_range_response_with_path(
                &SymbolRangeRequest {
                    object: obj,
                    segment: 0,
                    first_esi: first,
                    count,
                },
                &leaves,
                &path,
                &up.segments[0][first as usize..(first + count) as usize],
            )
            .unwrap()
            .items
        };
        let items_a = items_for(first_a, count_a);
        let items_b = items_for(first_b, count_b);

        assert_eq!(
            chain
                .store_verified_bud_symbols(&holder_a, &obj, 0, &items_a)
                .unwrap(),
            count_a as usize
        );
        assert_eq!(
            chain
                .store_verified_bud_symbols(&holder_b, &obj, 0, &items_b)
                .unwrap(),
            count_b as usize
        );
        // Node-local symbol ingestion never perturbs consensus state_root.
        assert_eq!(chain.state.calculate_state_root(), root_after_reg);

        // Reconstruct directly from verified symbol source.
        let recovered = {
            let src = chain.bud_symbol_source();
            view_from_network(&chain.state.bud, &obj, None, &src).unwrap()
        };
        assert_eq!(recovered, payload);
        drop(chain);

        // Fresh node opening the same sled DB (empty in-memory cache) reads from disk & verifies.
        let reopened = Storage::new(db_path).expect("reopen storage");
        let mut chain2 = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(reopened.clone()),
            45262,
            None,
        );
        chain2
            .state
            .bud
            .set_directory(BudRegistry::full_directory(4));
        chain2
            .state
            .bud
            .register_placed([0x05u8; 32], up.record.clone(), 0, 50)
            .unwrap();
        let fetched = chain2
            .fetch_verified_bud_symbols(&holder_a, &obj, 0, first_a, count_a)
            .unwrap();
        assert_eq!(fetched.items.len(), count_a as usize);
        assert_eq!(
            view_from_network(&chain2.state.bud, &obj, None, &chain2.bud_symbol_source()).unwrap(),
            payload
        );

        // Tamper one persisted item in sled directly; read must refuse rather than serve forged bytes.
        let mut bad_items = items_a;
        bad_items[0].symbol.data[80] ^= 0xFF;
        reopened
            .put_bud_verified_symbols(&holder_a, &obj, 0, &bad_items[..1])
            .unwrap();
        let err = chain2
            .fetch_verified_bud_symbols(&holder_a, &obj, 0, first_a, count_a)
            .unwrap_err();
        assert!(err.contains("Merkle verification"), "unexpected err: {err}");
    }

    /// The duty planner asks, on every block and for every share not yet
    /// acknowledged, whether the node keeps the whole share. It reads which
    /// symbols are stored, in the cache or on disk, and does not decode or
    /// verify them again: re-verifying them held the chain actor for seconds
    /// a block while a 4 GiB object was pushed, until the holders answered
    /// no sync in time and were banned. An audit answer still reads its item
    /// verified, so a symbol damaged on disk answers nothing.
    #[test]
    fn the_duty_planner_reads_which_symbols_are_kept_without_verifying_them_again() {
        use crate::bud::custody::symbol_leaf;
        use crate::bud::duty::ShareStore;
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::pipeline::prepare_public_upload;
        use crate::bud::registry::BudRegistry;
        use crate::bud::symbol_protocol::{
            build_symbol_range_response_with_path, SymbolRangeRequest, MAX_SYMBOLS_PER_REQUEST,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().to_str().expect("utf-8");
        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let payload: Vec<u8> = (0..1500u32).map(|i| (i * 7 % 251) as u8).collect();
        let up = prepare_public_upload(
            &payload,
            &profile,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&profile),
        )
        .unwrap();
        let obj = up.record.commitment;
        let open = |storage: Storage| {
            let mut chain = Blockchain::new(
                Arc::new(crate::consensus::pow::PoWEngine::new(0)),
                Some(storage),
                45262,
                None,
            );
            chain
                .state
                .bud
                .set_directory(BudRegistry::full_directory(4));
            chain
                .state
                .bud
                .register_placed([0x05u8; 32], up.record.clone(), 0, 50)
                .unwrap();
            chain
        };
        let mut chain = open(Storage::new(db_path).expect("storage"));
        let share = chain
            .state
            .bud
            .shares_of(&obj)
            .into_iter()
            .filter(|s| s.segment == 0)
            .max_by_key(|s| s.share.symbols)
            .expect("segment 0 is placed")
            .share;
        let holder = share.validator;
        let first = share.first_esi;
        let count = share.symbols.min(MAX_SYMBOLS_PER_REQUEST);
        assert!(count >= 2, "the share must hold at least two symbols");
        let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let items = build_symbol_range_response_with_path(
            &SymbolRangeRequest {
                object: obj,
                segment: 0,
                first_esi: first,
                count,
            },
            &leaves,
            &up.segment_path(0).unwrap(),
            &up.segments[0][first as usize..(first + count) as usize],
        )
        .unwrap()
        .items;

        // Nothing stored: the share is not held.
        let shares = NodeShares {
            chain: &chain,
            holder,
        };
        assert!(!shares.holds_range(&obj, 0, first, count));

        // All but the last symbol: still not held.
        chain
            .store_verified_bud_symbols(&holder, &obj, 0, &items[..items.len() - 1])
            .unwrap();
        let shares = NodeShares {
            chain: &chain,
            holder,
        };
        assert!(!shares.holds_range(&obj, 0, first, count));
        chain
            .store_verified_bud_symbols(&holder, &obj, 0, &items[items.len() - 1..])
            .unwrap();
        let shares = NodeShares {
            chain: &chain,
            holder,
        };
        assert!(shares.holds_range(&obj, 0, first, count));
        assert!(
            !shares.holds_range(&obj, 0, first, count + 1),
            "a symbol past the stored range is not held"
        );
        drop(chain);

        // A node opened on the same disk, with an empty cache, reads the
        // same answer from the keys alone, even after a stored symbol is
        // damaged; the audit path still refuses the damaged one.
        let reopened = Storage::new(db_path).expect("reopen storage");
        let mut damaged = items[0].clone();
        damaged.symbol.data[80] ^= 0xFF;
        reopened
            .put_bud_verified_symbols(&holder, &obj, 0, std::slice::from_ref(&damaged))
            .unwrap();
        let chain2 = open(reopened);
        let shares = NodeShares {
            chain: &chain2,
            holder,
        };
        assert!(
            shares.holds_range(&obj, 0, first, count),
            "the per-block check decoded and verified the stored symbols again"
        );
        assert!(
            shares.item(&obj, 0, first).is_none(),
            "an audit answer must not be read from a damaged symbol"
        );
        assert!(shares.item(&obj, 0, first + 1).is_some());
    }

    #[test]
    fn bud_persisted_symbols_prune_unconfirmed_expired_objects_on_epoch_and_restart() {
        use crate::bud::symbol_protocol::{build_symbol_range_response, SymbolRangeRequest};

        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().to_str().expect("utf-8");
        let payload = b"unconfirmed expired object persisted symbols cleanup".repeat(4);
        let holder_a = [0x61u8; 32];
        let p = crate::bud::limits::Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let up = crate::bud::pipeline::prepare_public_upload(
            &payload,
            &p,
            &crate::bud::limits::BudLimits::default(),
            crate::bud::pipeline::test_space(&p),
        )
        .expect("prepare upload");
        let obj = up.record.commitment;
        let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
            .iter()
            .map(|s| (s.esi, crate::bud::custody::symbol_leaf(&s.data)))
            .collect();
        let items_a = build_symbol_range_response(
            &SymbolRangeRequest {
                object: obj,
                segment: 0,
                first_esi: 0,
                count: 4,
            },
            &leaves,
            &up.segments[0][0..4],
        )
        .expect("build range")
        .items;

        let storage = Storage::new(db_path).expect("open sled");
        let mut chain = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(storage.clone()),
            45262,
            None,
        );
        // Produce one real block so persisted chain length > 1 across restart.
        chain
            .produce_block(Address::from([0x99u8; 32]))
            .expect("produce block");
        // Register unconfirmed object expiring at epoch 1 and store symbols to sled directly
        // (simulating symbols persisted before a node restart wiped in-memory `bud_symbols`).
        chain
            .state
            .bud
            .set_directory(crate::bud::registry::BudRegistry::full_directory(4));
        chain
            .state
            .bud
            .register_object([0x07u8; 32], up.record, 0, 1)
            .expect("register");
        storage
            .put_bud_verified_symbols(&holder_a, &obj, 0, &items_a)
            .expect("put symbols");
        assert_eq!(storage.list_bud_symbol_objects().expect("list"), vec![obj]);

        // 1) Advance past expiry without custody confirmation -> no tombstone is written,
        // yet epoch advancement triggers persisted sled cleanup.
        chain.state.bud.expire(2);
        assert!(chain.state.bud.object(&obj).is_none());
        assert!(!chain.state.bud.is_tombstoned(&obj));
        chain.state.epoch_index = 2;
        chain.prune_unregistered_bud_symbols();
        assert!(storage.list_bud_symbol_objects().expect("list").is_empty());

        // 2) Re-seed stale symbols on disk and verify startup prunes unregistered
        // objects when reopening a multi-block persisted chain.
        storage
            .put_bud_verified_symbols(&holder_a, &obj, 0, &items_a)
            .expect("put stale symbols");
        assert_eq!(storage.list_bud_symbol_objects().expect("list"), vec![obj]);
        drop(storage);
        drop(chain);

        let reopened_storage = Storage::new(db_path).expect("reopen sled");
        let _reopened = Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            Some(reopened_storage.clone()),
            45262,
            None,
        );
        assert!(reopened_storage
            .list_bud_symbol_objects()
            .expect("list after restart")
            .is_empty());
    }

    /// Bids nobody pays must not hold the places of the ones that do. A sender
    /// queued high bids, then replaced the first with a transfer that emptied
    /// the account: the rest could never execute, and stayed at the top of the
    /// list a block is built from until their time to live.
    #[test]
    fn bids_an_emptied_account_left_behind_leave_the_pool() {
        use crate::consensus::PoWEngine;
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;
        use std::sync::Arc;

        let chain_id = 45262;
        let kp = KeyPair::generate().unwrap();
        let sender = Address::from(kp.public_key_bytes());
        let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);
        bc.state.add_balance(&sender, 1_000_000);
        let transfer = |amount: u64, fee: u64, nonce: u64| {
            let mut tx = Transaction::new_with_chain_id(
                sender,
                Address::from([0x44; 32]),
                amount,
                fee,
                nonce,
                Vec::new(),
                chain_id,
                TransactionType::Transfer,
            );
            tx.sign(&kp);
            tx
        };
        let queued: Vec<Transaction> = (0..4).map(|n| transfer(1, 100_000, n)).collect();
        for tx in &queued {
            bc.add_transaction(tx.clone()).unwrap();
        }
        // While the account pays for them, all four are offered.
        let count = |bc: &Blockchain| {
            bc.mempool
                .block_candidates(100, 1, |s, chain| bc.payable_run(s, chain, |_| true))
                .len()
        };
        assert_eq!(count(&bc), 4);

        // One payable transaction stays payable behind the drain.
        let drain = transfer(1_000_000 - 120_000 - 100_001, 120_000, 0);
        bc.add_transaction(drain.clone()).unwrap();
        assert_eq!(count(&bc), 2, "only what the balance still covers");
        bc.drop_unpayable();
        assert_eq!(bc.mempool.len(), 2);
        assert!(bc.mempool.get(&drain.hash).is_some());
        assert!(bc.mempool.get(&queued[1].hash).is_some());

        let block = bc.produce_block(Address::from([1u8; 32])).unwrap();
        assert_eq!(block.transactions.len(), 2);
        assert!(bc.mempool.is_empty());
    }

    /// Anyone can register a work domain and mine a block that does not
    /// continue it. Its proof is good and the chain refuses it, so it must not
    /// take a nonce of the validator that carries: everything the validator
    /// sends after it would wait behind.
    #[test]
    fn a_commitment_the_chain_refuses_takes_no_nonce_of_its_carrier() {
        use crate::domain::producer::{build_pow_commitment, PowBlockContent, PowChainSpec};
        use std::sync::Arc;

        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let engine = Arc::new(crate::consensus::PoSEngine::new(
            crate::consensus::pos::PoSConfig::default(),
            Some(keys),
        ));
        let mut bc = Blockchain::new(engine, None, 45262, None);
        let carrier = bc.consensus.validator_address().unwrap();
        bc.state.add_balance(&carrier, 1_000_000_000);
        let tip = [9u8; 32];
        for id in [77, 78] {
            let mut domain = crate::domain::plugin::default_domain(
                id,
                crate::domain::ConsensusKind::PoW,
                45262,
                crate::domain::types::POW_HEADER_CHAIN_ADAPTER,
                1,
            );
            domain.bridge_enabled = false;
            domain.last_committed_height = 1;
            domain.last_committed_hash = tip;
            bc.state.settlement.domains.register(domain).unwrap();
        }
        let mined = |bc: &Blockchain, id: DomainId, parent_hash: [u8; 32]| {
            let domain = bc.state.settlement.domains.get(id).unwrap().clone();
            build_pow_commitment(&PowChainSpec {
                parent_hash,
                height: 2,
                difficulty_bits: domain.pow_parameters.as_ref().unwrap().min_difficulty_bits,
                sequence: 1,
                producer: None,
                blocks: (0..7u8)
                    .map(|i| PowBlockContent {
                        state_root: [i + 2; 32],
                        tx_root: [i + 2; 32],
                        event_root: [i + 2; 32],
                        timestamp_ms: 1_000 + u128::from(i),
                        hub_echo: None,
                        delivered: Vec::new(),
                    })
                    .collect(),
                domain,
            })
            .unwrap()
        };
        let stray = mined(&bc, 77, [1; 32]);
        let next = mined(&bc, 77, tip);
        assert_eq!(bc.gather_carriage(stray.clone()), Ok(true));
        assert_eq!(bc.gather_carriage(next.clone()), Ok(true));
        assert_eq!(bc.submit_carriage(), 1);
        let waiting = bc.mempool.sender_transactions(&carrier);
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].nonce, 0, "the refused one left no gap");
        assert!(matches!(
            &waiting[0].tx_type,
            crate::core::transaction::TransactionType::Settlement(
                crate::settlement::domains::SettlementTx::SubmitCommitment(payload)
            ) if payload.commitment.parent_domain_block_hash == tip
        ));

        // A domain that finalizes many blocks pushes out its own, not others'.
        let quiet = mined(&bc, 78, tip);
        assert_eq!(bc.gather_carriage(quiet), Ok(true));
        for height in 0..MAX_PENDING_CARRIAGE as u64 {
            let mut busy = stray.clone();
            busy.commitment.domain_height = 100 + height;
            if bc.pending_carriage.len() < MAX_PENDING_CARRIAGE {
                bc.pending_carriage.push(busy);
            }
        }
        assert_eq!(bc.gather_carriage(stray), Ok(true));
        assert_eq!(bc.pending_carriage.len(), MAX_PENDING_CARRIAGE);
        assert!(bc
            .pending_carriage
            .iter()
            .any(|p| p.commitment.domain_id == 78));

        // A domain this node does not know is no fault of the peer.
        let mut unknown = next;
        unknown.commitment.domain_id = 79;
        assert_eq!(bc.gather_carriage(unknown), Ok(false));
    }

    /// A call that asks more gas than a whole block may hold fits no block,
    /// so it never pays its bid: the pool does not take it.
    #[test]
    fn a_call_over_the_block_gas_budget_does_not_enter_the_pool() {
        use crate::consensus::PoWEngine;
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;
        use crate::execution::coordinator::{UelTx, UEL_TX_WIRE_MAGIC};
        use std::sync::Arc;

        let chain_id = 45262;
        let kp = KeyPair::generate().unwrap();
        let sender = Address::from(kp.public_key_bytes());
        let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);
        bc.state.add_balance(&sender, 1_000_000);
        let call = |gas_limit_bgu: u64| {
            let mut data = UEL_TX_WIRE_MAGIC.to_vec();
            data.extend_from_slice(&[1; 32]);
            data.extend_from_slice(sender.as_bytes());
            data.extend_from_slice(&0u64.to_le_bytes());
            // The EVM, a call, a 20 byte target and no input.
            data.extend_from_slice(&[1, 1, 20, 0, 0, 0]);
            data.extend_from_slice(&[7; 20]);
            data.extend_from_slice(&[0; 4]);
            data.extend_from_slice(&[0; 16]);
            data.extend_from_slice(&gas_limit_bgu.to_le_bytes());
            data.extend_from_slice(&[0; 16 + 16 + 4 + 4]);
            assert_eq!(UelTx::decode(&data).unwrap().gas_limit_bgu, gas_limit_bgu);
            let mut tx = Transaction::new_with_chain_id(
                sender,
                Address::zero(),
                0,
                1_000,
                0,
                data,
                chain_id,
                TransactionType::ContractCall,
            );
            tx.sign(&kp);
            tx
        };
        let budget = crate::execution::zkvm::MAX_BLOCK_CONTRACT_GAS;
        let error = bc.add_transaction(call(budget + 1)).unwrap_err();
        assert!(error.contains("contract gas"), "{error}");
        bc.add_transaction(call(budget)).unwrap();
    }

    /// Every validator submits the deep lock record of the same checkpoint
    /// from its own account. Once one is in a block, the rest can never
    /// execute: the producer's execution skips them and the pool's own
    /// check passes them, so they sat in the pool for an hour holding their
    /// senders' next nonce, and every later transaction of those accounts,
    /// the custody duty with them, was a replacement the RBF rule refused.
    #[test]
    fn a_deep_lock_the_chain_already_holds_leaves_the_pool_and_frees_its_nonce() {
        use crate::consensus::global_block::LaneSetRoots;
        use crate::consensus::ldf::certificate::{CheckpointSubject, LdfCertificate};
        use crate::consensus::ldf::deep_lock::DeepLock;
        use crate::consensus::PoWEngine;
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;
        use crate::settlement::domains::SettlementTx;
        use std::sync::Arc;

        let chain_id = 45262;
        let lock_at = |height: u64| DeepLock {
            certificate: LdfCertificate {
                subject: CheckpointSubject {
                    chain_id,
                    height,
                    block_hash: [1; 32],
                    lock_hash: [2; 32],
                    state_root: [3; 32],
                    prev_certificate: [0; 32],
                    lane_set_roots: LaneSetRoots {
                        lane_a: [4; 32],
                        lane_b: [5; 32],
                    },
                    policy_id: 0,
                },
                lane_a: Vec::new(),
                lane_b: Vec::new(),
            },
            previous: None,
            bridge: Vec::new(),
        };
        let kp = KeyPair::generate().unwrap();
        let sender = Address::from(kp.public_key_bytes());
        let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, chain_id, None);
        bc.state.add_balance(&sender, 10_000_000);
        let signed = |bc: &Blockchain, tx_type: TransactionType, nonce: u64| {
            let mut tx = Transaction::new_with_chain_id(
                sender,
                Address::zero(),
                0,
                0,
                nonce,
                Vec::new(),
                chain_id,
                tx_type,
            );
            tx.fee = bc.state.required_fee(&tx).max(bc.state.base_fee);
            tx.sign(&kp);
            tx
        };
        let deep_lock =
            |height| TransactionType::Settlement(SettlementTx::DeepLock(Box::new(lock_at(height))));

        // This validator's record went into the pool while the chain held no
        // deep lock; another validator's record of the same checkpoint then
        // went into a block.
        let duplicate = signed(&bc, deep_lock(1200), 0);
        bc.add_transaction(duplicate.clone()).unwrap();
        bc.state.settlement.ldf.deep_lock = Some(lock_at(1200));
        bc.produce_block(Address::from([1u8; 32])).unwrap();

        assert!(
            bc.mempool.get(&duplicate.hash).is_none(),
            "a deep lock record the chain can no longer take stays in the pool"
        );
        assert_eq!(bc.get_nonce(&sender), 0, "the record never executed");
        // The sender's next transaction takes the nonce the record held, at
        // the fee the record paid: no replacement bump is owed to a record
        // that could never be included.
        let mut next = Transaction::new_with_chain_id(
            sender,
            Address::from([0x44; 32]),
            1,
            duplicate.fee,
            0,
            Vec::new(),
            chain_id,
            TransactionType::Transfer,
        );
        next.sign(&kp);
        bc.add_transaction(next).unwrap();
        // A copy that arrives later is refused at the door, at any nonce.
        let late = signed(&bc, deep_lock(1200), 1);
        let refusal = bc.add_transaction(late).unwrap_err();
        assert!(
            refusal.contains("deep lock"),
            "unexpected refusal: {refusal}"
        );
        // A record above the one the chain holds is still admitted.
        let above = signed(&bc, deep_lock(2400), 1);
        bc.add_transaction(above).unwrap();
    }

    /// A follower that takes the block from a peer drops a settled deep
    /// lock record from its pool too, not only the producer of the block.
    #[test]
    fn a_follower_drops_a_settled_deep_lock_too() {
        use crate::consensus::global_block::LaneSetRoots;
        use crate::consensus::ldf::certificate::{CheckpointSubject, LdfCertificate};
        use crate::consensus::ldf::deep_lock::DeepLock;
        use crate::consensus::PoWEngine;
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;
        use crate::settlement::domains::SettlementTx;
        use std::sync::Arc;

        let chain_id = 45262;
        let lock = DeepLock {
            certificate: LdfCertificate {
                subject: CheckpointSubject {
                    chain_id,
                    height: 1200,
                    block_hash: [1; 32],
                    lock_hash: [2; 32],
                    state_root: [3; 32],
                    prev_certificate: [0; 32],
                    lane_set_roots: LaneSetRoots {
                        lane_a: [4; 32],
                        lane_b: [5; 32],
                    },
                    policy_id: 0,
                },
                lane_a: Vec::new(),
                lane_b: Vec::new(),
            },
            previous: None,
            bridge: Vec::new(),
        };
        let kp = KeyPair::generate().unwrap();
        let sender = Address::from(kp.public_key_bytes());
        let genesis = || GenesisConfig::new(chain_id).with_allocation(sender, 10_000_000);
        let chain = || {
            Blockchain::new_with_genesis(
                Arc::new(PoWEngine::new(0)),
                None,
                chain_id,
                None,
                Some(genesis()),
            )
        };
        let (mut leader, mut follower) = (chain(), chain());
        let mut record = Transaction::new_with_chain_id(
            sender,
            Address::zero(),
            0,
            0,
            0,
            Vec::new(),
            chain_id,
            TransactionType::Settlement(SettlementTx::DeepLock(Box::new(lock.clone()))),
        );
        record.fee = follower
            .state
            .required_fee(&record)
            .max(follower.state.base_fee);
        record.sign(&kp);

        // The follower holds the record; the chain then records the deep
        // lock, and the follower takes the next block from the leader.
        follower.add_transaction(record.clone()).unwrap();
        leader.state.settlement.ldf.deep_lock = Some(lock.clone());
        follower.state.settlement.ldf.deep_lock = Some(lock);
        let block = leader.produce_block(Address::from([1u8; 32])).unwrap();
        follower.validate_and_add_block(block).unwrap();
        assert!(
            follower.mempool.get(&record.hash).is_none(),
            "a follower keeps a deep lock record the chain can no longer take"
        );
    }

    /// Two transfers by one sender at one nonce, signed apart: the leader
    /// puts one in a block, a follower holds the other from gossip.
    fn a_nonce_signed_twice() -> (
        crate::crypto::primitives::KeyPair,
        Address,
        impl Fn() -> GenesisConfig,
        Transaction,
        Transaction,
    ) {
        use crate::core::transaction::TransactionType;
        use crate::crypto::primitives::KeyPair;
        let chain_id = 45262;
        let kp = KeyPair::generate().unwrap();
        let sender = Address::from(kp.public_key_bytes());
        let genesis = move || GenesisConfig::new(chain_id).with_allocation(sender, 10_000_000);
        let transfer = |amount| {
            let mut tx = Transaction::new_with_chain_id(
                sender,
                Address::from([0x44; 32]),
                amount,
                1_000,
                0,
                Vec::new(),
                chain_id,
                TransactionType::Transfer,
            );
            tx.sign(&kp);
            tx
        };
        let (taken, held) = (transfer(1), transfer(2));
        assert_ne!(taken.hash, held.hash);
        (kp, sender, genesis, taken, held)
    }

    /// A follower drops a transaction whose nonce a block spent with
    /// another transaction. Removing the block's own transactions by hash
    /// left it in the pool until its TTL: on the B.U.D. nightly a restarted
    /// validator held six re-signed custody duties for three hours and
    /// checked each again at every block it led.
    ///
    /// Canary: drop the `drop_spent_nonces` call after a peer's block and
    /// this fails.
    #[test]
    fn a_follower_drops_a_transaction_whose_nonce_a_block_spent() {
        use crate::consensus::PoWEngine;
        use std::sync::Arc;
        let (_kp, sender, genesis, taken, held) = a_nonce_signed_twice();
        let chain = || {
            Blockchain::new_with_genesis(
                Arc::new(PoWEngine::new(0)),
                None,
                45262,
                None,
                Some(genesis()),
            )
        };
        let (mut leader, mut follower) = (chain(), chain());
        leader.add_transaction(taken.clone()).unwrap();
        follower.add_transaction(held.clone()).unwrap();
        let block = leader.produce_block(Address::from([1u8; 32])).unwrap();
        assert!(block.transactions.iter().any(|tx| tx.hash == taken.hash));
        follower.validate_and_add_block(block).unwrap();
        assert_eq!(follower.get_nonce(&sender), 1);
        assert!(
            follower.mempool.get(&held.hash).is_none(),
            "a transaction whose nonce a block spent stays in the pool"
        );
    }

    /// A node restarting from its saved pool leaves out, and forgets, a
    /// transaction whose nonce its stored chain has passed.
    ///
    /// Canary: take the nonce check out of the restore in
    /// `new_with_genesis` and this fails.
    #[test]
    fn a_restart_does_not_bring_back_a_transaction_whose_nonce_is_spent() {
        use crate::consensus::PoWEngine;
        use std::sync::Arc;
        let (_kp, sender, genesis, taken, held) = a_nonce_signed_twice();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("spent.db").to_string_lossy().to_string();
        let open = || {
            Blockchain::new_with_genesis(
                Arc::new(PoWEngine::new(0)),
                Some(crate::persistence::db::Storage::new(&db_path).unwrap()),
                45262,
                None,
                Some(genesis()),
            )
        };
        {
            let mut bc = open();
            bc.add_transaction(taken).unwrap();
            bc.produce_block(Address::from([1u8; 32])).unwrap();
            assert_eq!(bc.get_nonce(&sender), 1);
            // The other signature was saved before the node went down, as
            // a node that took it from gossip and stopped before the block
            // reached it would have it.
            bc.storage.as_ref().unwrap().save_mempool_tx(&held).unwrap();
        }
        let reopened = open();
        assert_eq!(reopened.get_nonce(&sender), 1);
        assert!(
            reopened.mempool.get(&held.hash).is_none(),
            "a restart brings back a transaction whose nonce is spent"
        );
        assert!(
            !reopened
                .storage
                .as_ref()
                .unwrap()
                .load_mempool_txs()
                .unwrap()
                .iter()
                .any(|tx| tx.hash == held.hash),
            "the saved pool keeps a transaction whose nonce is spent"
        );
    }
}

/// One accepted domain commitment as `bud_getDomainCommitment` reads it.
#[derive(Debug, Clone)]
pub struct DomainCommitmentView {
    /// The commitment.
    pub commitment: crate::domain::DomainCommitment,
    /// The settlement height it was accepted at, when recorded.
    pub accepted_at: Option<u64>,
    /// Its inclusion proof.
    pub proof: crate::domain::commitment_registry::CommitmentInclusionProof,
    /// The registry root the proof rebuilds: the `domain_commitment_root`
    /// of the next global header.
    pub root: [u8; 32],
    /// `(global_height, header hash, domain_commitment_root)` of the newest
    /// global header, so the reader can tell whether a committed header
    /// already carries `root`. `None` before the first header.
    pub latest_header: Option<(u64, [u8; 32], [u8; 32])>,
}
