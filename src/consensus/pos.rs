use super::{
    affordable_leader_round, now_millis, ConsensusEngine, ConsensusError, RoundPriceBook,
    MAX_LEADER_ROUNDS, MIN_BLOCK_INTERVAL_MS, NOT_ELECTED, ROUND_TIMEOUT_MS,
};
use crate::core::account::AccountState;
use crate::core::address::Address;

use crate::consensus::hash_chain_election::{HcleChains, HcleError};
use crate::consensus::split_resolver::{resolve_split_tie, SplitCandidate, SplitDecision};
use crate::core::block::Block;
use sha3::{Digest, Sha3_256};
use std::collections::{hash_map::Entry, HashMap};

#[derive(Debug, Clone)]
pub struct PoSConfig {
    pub min_stake: u64,
    pub epoch_length: u64,
}
impl Default for PoSConfig {
    /// Devnet-shaped defaults.
    ///
    /// `epoch_length` must always agree with
    /// `chain_config::epoch_len_for_chain_id`, because the chain layer derives
    /// Epoch boundaries from that function while this engine validates
    /// `block.epoch == block.index / self.config.epoch_length` (see
    /// `validate_block`). A default that matches no network at all is a silent
    /// Trap: any caller that forgets to override it validates blocks against a
    /// Schedule the chain never uses.
    ///
    /// The previous value was 32, which is not the epoch length of ANY network
    /// (mainnet 100, testnet 50, devnet 10). It is now pinned to the devnet
    /// Value and asserted against `chain_config` by
    /// `pos_default_epoch_length_matches_a_real_network`.
    ///
    /// Production paths (`main.rs`) already build the config explicitly from
    /// `network_params.epoch_len`; this only fixes the fallback.
    fn default() -> Self {
        Self {
            min_stake: 1000,
            // The reward/penalty/unbonding knobs were never read by
            // any code path and are gone; slashing ratios come from
            // `RegistryParams`, unbonding from `RegistryParams::unbonding_epochs`, rewards
            // from tokenomics. A knob nobody reads is a lie to operators.
            epoch_length: crate::core::chain_config::Network::Devnet
                .consensus_params()
                .epoch_len,
        }
    }
}

use serde::{Deserialize, Serialize};

use crate::core::block::BlockHeader;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SlashingEvidence {
    pub header1: BlockHeader,
    pub header2: BlockHeader,
    pub signature1: Vec<u8>,
    pub signature2: Vec<u8>,
}

impl SlashingEvidence {
    #[must_use]
    pub fn new(
        header1: BlockHeader,
        header2: BlockHeader,
        signature1: Vec<u8>,
        signature2: Vec<u8>,
    ) -> Self {
        Self {
            header1,
            header2,
            signature1,
            signature2,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub block_index: u64,
    pub block_hash: String,
    pub timestamp: u128,
}
use crate::crypto::primitives::ValidatorKeys;
use crate::crypto::signer::ConsensusSigner;

use std::sync::{Arc, RwLock};
use tracing::{info, warn};

/// Slashing evidence seen for `(producer, height)`: the header and its
/// signature. Named so `PoSEngine`'s fields stay readable without an
/// `allow(clippy::type_complexity)`.
type SeenBlocks = HashMap<(Address, u64), (BlockHeader, Vec<u8>)>;
type SignedRounds = HashMap<(u64, u64, u64, u64, String), String>;

/// The lane B half of a node that is also a work-lane member.
struct LaneBSeat {
    /// The member id: its work-lane account.
    member: [u8; 32],
    /// The signer of the key the chain holds for the member now
    /// ([`PoSEngine::sync_lane_b`]); `None` until it is derived.
    signer: Option<crate::consensus::ldf::sig::LaneSigner>,
    /// The signer of the member's next era, ready before its first slot.
    coming: Option<crate::consensus::ldf::sig::LaneSigner>,
    /// One above the highest leaf this node signed with, along the lane.
    next_leaf: u64,
    /// The first leaf this process may sign with: every leaf below it was
    /// spent before it started, or may have been.
    floor: u64,
}

/// The key file that holds the lane B leaf counter, and the lock on it.
type LaneBStore = (
    std::path::PathBuf,
    Option<crate::consensus::ldf::work_key::SigningLock>,
);

/// The answer a derivation gives while its thread still runs.
const STILL_DERIVING: &str = "the lane signer is still being derived off the event loop";

/// What a lane A signer is derived for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LaneAWant {
    /// The canonical key of these validator keys on a chain.
    Canonical(u64),
    /// A key the active lane A set holds, resumed above a spent leaf.
    Registered(crate::consensus::ldf::sig::LaneKey, Option<u32>),
    /// The key of the era starting at a chain epoch, for the handover.
    Era { chain_id: u64, era_start: u64 },
    /// The standby key that goes with it.
    EraStandby { chain_id: u64, era_start: u64 },
}

/// Whether the tree of `key` is one of a public network.
fn is_heavy(key: &crate::consensus::ldf::sig::LaneKey) -> bool {
    use crate::consensus::ldf::sig::LaneKey;
    match key {
        LaneKey::Budl { row, .. } => row.is_production(),
        LaneKey::Lms { .. } => key.is_production(),
    }
}

impl LaneAWant {
    /// Whether the derivation builds a tree of a public network: minutes of
    /// hashing, a second when its leaves are stored.
    fn is_heavy(&self) -> bool {
        use crate::consensus::ldf::params::LdfParams;
        match self {
            Self::Canonical(chain_id)
            | Self::Era { chain_id, .. }
            | Self::EraStandby { chain_id, .. } => LdfParams::lane_a_row(*chain_id).is_production(),
            Self::Registered(key, _) => is_heavy(key),
        }
    }

    /// The next era to derive under `plan`: the one already `running` while
    /// the chain still takes its start, so that a derivation is never thrown
    /// away for a start that is no better.
    fn era_under(
        running: Option<&Self>,
        chain_id: u64,
        plan: &crate::consensus::ldf::lane_era::EraPlan,
    ) -> Self {
        match running {
            Some(want @ Self::Era { era_start, .. }) if plan.usable.contains(era_start) => {
                want.clone()
            }
            _ => Self::Era {
                chain_id,
                era_start: plan.start,
            },
        }
    }

    fn build(
        &self,
        keys: &ValidatorKeys,
    ) -> Result<crate::consensus::ldf::sig::LaneSigner, String> {
        match self {
            Self::Canonical(chain_id) => keys.lane_signer(*chain_id),
            Self::Registered(key, spent_through) => keys.lane_signer_for(key, *spent_through),
            Self::Era {
                chain_id,
                era_start,
            } => keys.lane_signer_in_era(*chain_id, *era_start, None),
            Self::EraStandby {
                chain_id,
                era_start,
            } => keys.lane_standby_signer(*chain_id, *era_start),
        }
        .map_err(|e| e.to_string())
    }
}

/// One expensive derivation run on its own thread, so the caller never
/// waits for it. A production lane A tree whose leaves are not stored yet is
/// minutes of hashing on one core, and far longer on a loaded host. Run
/// where the node's event loop holds the chain, that stalled every task of
/// the node, the network included, for that long: in the testnet rehearsal
/// every validator froze for 90 seconds at its first checkpoint, missed
/// its slots, and then produced competing blocks for all of them at once.
///
/// One derivation is in flight at a time. Asking for another result
/// abandons the earlier one: its thread runs out, and what it sends is
/// dropped with the receiver.
struct OffLoopDerivation<W, T> {
    running: Option<(W, std::sync::mpsc::Receiver<Result<T, String>>)>,
}

impl<W: PartialEq, T: Send + 'static> OffLoopDerivation<W, T> {
    const fn new() -> Self {
        Self { running: None }
    }

    /// What the derivation in flight is for.
    fn wanted(&self) -> Option<&W> {
        self.running.as_ref().map(|(want, _)| want)
    }

    /// The result for `want` once its thread is done; until then
    /// [`STILL_DERIVING`], with the thread started on the first
    /// call. A failed derivation is reported once and started again on the
    /// next call.
    fn poll_or_start(
        &mut self,
        want: W,
        build: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        if let Some((running, receiver)) = &self.running {
            if *running == want {
                return match receiver.try_recv() {
                    Ok(result) => {
                        self.running = None;
                        result
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => Err(STILL_DERIVING.into()),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        self.running = None;
                        Err("the lane key derivation thread stopped without a result".into())
                    }
                };
            }
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("lane-derive".into())
            .spawn(move || {
                // The receiver is gone when a newer request replaced this
                // one; the result is then of no use to anyone.
                let _ = sender.send(build());
            })
            .map_err(|e| format!("cannot start the lane key derivation thread: {e}"))?;
        self.running = Some((want, receiver));
        Err(STILL_DERIVING.into())
    }
}

/// The next era's lane A key and, once derived, its standby.
type LaneAHandover = Arc<
    std::sync::Mutex<
        Option<(
            crate::consensus::ldf::sig::LaneKey,
            Option<crate::consensus::ldf::sig::LaneKey>,
        )>,
    >,
>;
type LaneADerivation =
    Arc<std::sync::Mutex<OffLoopDerivation<LaneAWant, crate::consensus::ldf::sig::LaneSigner>>>;

type LaneBDerivation = Arc<
    std::sync::Mutex<
        OffLoopDerivation<
            crate::consensus::ldf::sig::LaneKey,
            crate::consensus::ldf::sig::LaneSigner,
        >,
    >,
>;

pub struct PoSEngine {
    pub config: PoSConfig,
    seen_blocks: RwLock<SeenBlocks>,
    signed_rounds: RwLock<SignedRounds>,
    pub slashing_evidence: RwLock<Vec<SlashingEvidence>>,
    checkpoints: RwLock<Vec<Checkpoint>>,
    /// Epoch-boundary checkpoints awaiting a quorum certificate.
    ///
    /// A checkpoint written at local commit time is a race: each node at a
    /// boundary height commits whichever block it saw first and then refuses
    /// the other node's chain forever. The boundary block is parked here and
    /// only promoted by `note_finalized_height` once the chain reports the
    /// height as finalised.
    pending_checkpoints: RwLock<Vec<Checkpoint>>,
    validator_keys: Option<ValidatorKeys>,
    signer: Option<Arc<dyn ConsensusSigner>>,
    epoch_seed: RwLock<[u8; 32]>,
    /// This node's HCLE Chain, when it produces with one.
    /// The HCLE chains this node opens, a store for each seed it holds; the
    /// one that opened a block last comes first.
    hcle_chains: Arc<std::sync::Mutex<Vec<HcleChains>>>,
    round_prices: RoundPriceBook,
    /// The lane A signer (BUDL), built from the validator keys' lane seed:
    /// at start-up by the node ([`PoSEngine::with_lane_a_signer`]), else on
    /// first use. The key generation is the expensive step.
    lane_a: Arc<std::sync::Mutex<Option<crate::consensus::ldf::sig::LaneSigner>>>,
    /// The mark of the leaves this key signed, written before every lane A
    /// signature. `None` keeps none, which is for tests and a devnet.
    lane_a_mark: Option<Arc<std::sync::Mutex<crate::consensus::ldf::leaf_mark::LeafMark>>>,
    /// A production-row lane A signer being derived off the event loop.
    lane_a_deriving: LaneADerivation,
    /// The keys of the era handover this node last computed, kept so the
    /// handover notice does not rebuild a tree on every checkpoint: the next
    /// era's key and, once derived, its standby.
    lane_a_handover: LaneAHandover,
    /// The next-era signer being derived off the event loop for that notice.
    lane_a_handover_deriving: LaneADerivation,
    /// The work-lane seat of a node that is also a work-lane member.
    lane_b: Arc<std::sync::Mutex<Option<LaneBSeat>>>,
    /// The secret its signers of every era come from; `None` for a signer
    /// given as it is ([`Self::with_lane_b_signer`]).
    lane_b_secret: Option<crate::consensus::ldf::work_key::WorkKeySecret>,
    /// A production-height lane B signer being derived off the event loop.
    lane_b_deriving: LaneBDerivation,
    /// The work-lane HCLE chain of that member: each lock it leads opens one
    /// link.
    lane_b_hcle: Option<Arc<std::sync::Mutex<crate::consensus::ldf::work_key::WorkHcleChains>>>,
    /// The sign-once store of the lane B leaf counter, written before every
    /// lane B signature, and the lock that keeps a second process from
    /// signing with it for as long as this engine lives.
    lane_b_store: Option<LaneBStore>,
}

/// How many slots above the chain's highest leaf a lane B signer resumes when
/// the chain took a leaf it has no record of signing with.
///
/// The chain knows the leaves of the signatures blocks carried. The key can
/// have spent more on locks and attestations no block took, so the signer
/// passes over some slots instead of guessing which ones are free. A small
/// test key passes over a sixteenth of its slots, or it would have none left.
const LANE_B_RESUME_GAP: u64 = 32;

impl PoSEngine {
    /// `PoSConfig::epoch_length` is a public field and nothing rejects zero
    /// at construction; the division paths below must refuse it explicitly
    /// instead of panicking on the first block.
    fn epoch_length_checked(&self) -> Result<u64, ConsensusError> {
        if self.config.epoch_length == 0 {
            return Err(ConsensusError("PoS epoch length must be non-zero".into()));
        }
        Ok(self.config.epoch_length)
    }

    #[must_use]
    pub fn new(config: PoSConfig, validator_keys: Option<ValidatorKeys>) -> Self {
        Self {
            config,
            seen_blocks: RwLock::new(HashMap::new()),
            signed_rounds: RwLock::new(HashMap::new()),
            slashing_evidence: RwLock::new(Vec::new()),
            checkpoints: RwLock::new(Vec::new()),
            pending_checkpoints: RwLock::new(Vec::new()),
            validator_keys,
            signer: None,
            epoch_seed: RwLock::new([0u8; 32]),
            hcle_chains: Arc::default(),
            round_prices: RoundPriceBook::new(),
            lane_a: Arc::new(std::sync::Mutex::new(None)),
            lane_a_mark: None,
            lane_a_deriving: Arc::new(std::sync::Mutex::new(OffLoopDerivation::new())),
            lane_a_handover: Arc::new(std::sync::Mutex::new(None)),
            lane_a_handover_deriving: Arc::new(std::sync::Mutex::new(OffLoopDerivation::new())),
            lane_b: Arc::new(std::sync::Mutex::new(None)),
            lane_b_secret: None,
            lane_b_deriving: Arc::new(std::sync::Mutex::new(OffLoopDerivation::new())),
            lane_b_hcle: None,
            lane_b_store: None,
        }
    }

    pub fn with_signer(
        config: PoSConfig,
        validator_keys: Option<ValidatorKeys>,
        signer: Arc<dyn ConsensusSigner>,
    ) -> Self {
        Self {
            signer: Some(signer),
            ..Self::new(config, validator_keys)
        }
    }

    /// This function is exposed for the tests in `src/tests/block_lock_chain.rs`.
    ///
    /// Attest and lock for the work lane (lane B) as member `member` with
    /// `signer`, an LMS key whose leaf counter the operator restored, and
    /// `hcle`, the member's work-lane HCLE chain.
    #[must_use]
    pub fn with_lane_b_signer(
        mut self,
        member: [u8; 32],
        signer: crate::consensus::ldf::sig::LaneSigner,
        hcle: crate::consensus::ldf::lanes::WorkHcleChain,
    ) -> Self {
        let spent = u64::from(signer.next_leaf().unwrap_or_default());
        let first = signer
            .key()
            .era_start()
            .saturating_mul(crate::consensus::ldf::sig::LANE_ROLES);
        let next_leaf = first.saturating_add(spent);
        self.seat_lane_b(LaneBSeat {
            member,
            signer: Some(signer),
            coming: None,
            next_leaf,
            floor: next_leaf,
        });
        self.lane_b_hcle = Some(Arc::new(std::sync::Mutex::new(hcle.into())));
        self
    }

    fn seat_lane_b(&self, seat: LaneBSeat) {
        if let Ok(mut slot) = self.lane_b.lock() {
            *slot = Some(seat);
        }
    }

    /// The signer of `key`, a key the chain holds for this node's work-lane
    /// member, above every leaf below `next_leaf`. A tree of a public network
    /// is derived on its own thread, and the call answers [`STILL_DERIVING`]
    /// until that is done.
    fn derive_lane_b(
        &self,
        key: &crate::consensus::ldf::sig::LaneKey,
        next_leaf: u64,
    ) -> Result<crate::consensus::ldf::sig::LaneSigner, String> {
        let secret = self
            .lane_b_secret
            .as_ref()
            .ok_or("this node's lane B signer is not the key the chain holds for the member")?;
        if !is_heavy(key) {
            return secret.signer_of(key, next_leaf);
        }
        let secret = secret.clone().on_one_core();
        let job = key.clone();
        self.lane_b_deriving
            .lock()
            .map_err(|_| "lane B derivation lock is poisoned")?
            .poll_or_start(key.clone(), move || secret.signer_of(&job, next_leaf))
    }

    /// Sign for lane A with `signer`, derived from these validator keys
    /// before the node starts: a production-row tree takes minutes to
    /// derive when its leaves are not stored beside the key file, and the
    /// node should not meet that cost at its first checkpoint.
    /// [`ValidatorKeys::lane_signer`] gives it.
    #[must_use]
    pub fn with_lane_a_signer(self, signer: crate::consensus::ldf::sig::LaneSigner) -> Self {
        if let Ok(mut slot) = self.lane_a.lock() {
            *slot = Some(signer);
        }
        self
    }

    /// Sign for lane A above `mark` only, and keep it.
    #[must_use]
    pub fn with_lane_a_mark(mut self, mark: crate::consensus::ldf::leaf_mark::LeafMark) -> Self {
        self.lane_a_mark = Some(Arc::new(std::sync::Mutex::new(mark)));
        self
    }

    /// The lane A signer `want` names. The test row is derived in place: it
    /// is sixteen one-time keys. The production row is derived on its own
    /// thread through `deriving`, and the call answers [`STILL_DERIVING`]
    /// until the thread is done.
    fn derive_lane_a(
        &self,
        deriving: &LaneADerivation,
        want: LaneAWant,
    ) -> Result<crate::consensus::ldf::sig::LaneSigner, String> {
        let keys = self
            .validator_keys
            .as_ref()
            .ok_or("no validator keys on this node")?;
        if !want.is_heavy() {
            return want.build(keys);
        }
        let keys = keys.clone().deriving_on_one_core();
        let job = want.clone();
        deriving
            .lock()
            .map_err(|_| "lane A derivation lock is poisoned")?
            .poll_or_start(want, move || job.build(&keys))
    }

    /// Lock and attest for the work lane with a loaded work-lane key. The
    /// signer is the one the chain asks for, derived when it first does; the
    /// leaf counter is written to the key's sign-once store before every
    /// signature, and the key file stays locked for this process.
    #[must_use]
    pub fn with_work_lane_key(mut self, key: crate::consensus::ldf::work_key::WorkLaneKey) -> Self {
        self.seat_lane_b(LaneBSeat {
            member: key.member,
            signer: None,
            coming: None,
            next_leaf: key.next_leaf,
            floor: key.next_leaf,
        });
        self.lane_b_secret = Some(key.secret);
        self.lane_b_hcle = Some(Arc::new(std::sync::Mutex::new(key.hcle)));
        self.lane_b_store = Some((key.counter_path, key.lock));
        self
    }

    /// Produce with whichever of `chains` the state names as the validator's
    /// registered one, beside those of another seed given before. A validator
    /// without one cannot lead a slot.
    #[must_use]
    pub fn with_hcle_chains(self, chains: HcleChains) -> Self {
        if let Ok(mut held) = self.hcle_chains.lock() {
            held.push(chains);
        }
        self
    }

    /// The HCLE reveal this node opens for `validator` at `epoch`: `None`
    /// when the validator has no active registration.
    ///
    /// # Errors
    ///
    /// The validator registered a chain this node does not hold, or the held
    /// chain does not open the registered commitment.
    fn own_hcle_reveal(
        &self,
        validator: &crate::core::account::Validator,
        epoch: u64,
    ) -> Result<Option<crate::consensus::hash_chain_election::Link>, ConsensusError> {
        let Some(commitment) = validator.hcle.as_ref().and_then(|r| r.at_epoch(epoch)) else {
            return Ok(None);
        };
        let mut stores = self
            .hcle_chains
            .lock()
            .map_err(|_| ConsensusError("The HCLE chains are poisoned".into()))?;
        for at in 0..stores.len() {
            match stores.get_mut(at).map(|store| store.reveal_for(commitment)) {
                Some(Err(HcleError::NotHeld)) | None => {}
                Some(Err(e)) => {
                    return Err(ConsensusError(format!("HCLE reveal unavailable: {e:?}")))
                }
                Some(Ok(reveal)) => {
                    stores.swap(0, at);
                    return Ok(Some(reveal));
                }
            }
        }
        Err(ConsensusError(
            "The validator registered a HCLE Chain this node does not hold".into(),
        ))
    }

    pub(crate) fn verify_evidence(&self, evidence: &SlashingEvidence) -> bool {
        slashing_evidence_is_valid(evidence)
    }

    /// Put double-sign evidence into the pool: one piece per producer, and
    /// none that no block can carry.
    ///
    /// The first piece slashes the producer, and nothing can be slashed twice.
    /// Every rival block a producer signed used to add an entry, so whoever
    /// signed ten thousand of them for one height made every node that heard
    /// them hold ten thousand pairs of headers.
    fn keep_evidence(&self, evidence: SlashingEvidence) -> Result<(), ConsensusError> {
        let bytes = serde_json::to_vec(&evidence).map_or(usize::MAX, |bytes| bytes.len());
        if bytes > crate::consensus::MAX_SLASHING_EVIDENCE_BYTES {
            warn!("Double-sign evidence of {bytes} bytes dropped: no block can carry it");
            return Ok(());
        }
        let mut pool = self
            .slashing_evidence
            .write()
            .map_err(|_| ConsensusError("Lock error on slashing_evidence".into()))?;
        if pool
            .iter()
            .all(|held| held.header1.producer != evidence.header1.producer)
        {
            pool.push(evidence);
        }
        Ok(())
    }

    /// Prune old slashing evidence to prevent unbounded growth.
    /// Keeps only evidence with header1.index >= `min_height`.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn prune_slashing_evidence(&self, min_height: u64) -> Result<usize, ConsensusError> {
        let mut guard = self.slashing_evidence.write().map_err(|_| {
            ConsensusError("Failed to acquire write lock on slashing evidence".into())
        })?;
        let before = guard.len();
        guard.retain(|e| e.header1.index >= min_height);
        Ok(before - guard.len())
    }

    /// Test inspection of the committed checkpoint list (no
    /// production caller; the production surface is `last_checkpoint`).
    #[cfg(test)]
    pub fn get_checkpoints(&self) -> Result<Vec<Checkpoint>, ConsensusError> {
        self.checkpoints
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| ConsensusError("Failed to acquire read lock on checkpoints".into()))
    }

    /// Durably record one checkpoint. Called by `add_checkpoint` and by the
    /// finality promotion path (`note_finalized_height`).
    fn commit_checkpoint(
        &self,
        checkpoint: &Checkpoint,
        storage: Option<&crate::persistence::db::Storage>,
    ) -> Result<(), ConsensusError> {
        if let Some(store) = storage {
            // Not `let _ =`: a checkpoint that fails to persist is not a
            // cosmetic loss. On restart the node would not know the block was
            // checkpointed and would accept a reorg below it, so the failure
            // has to surface instead of being swallowed.
            store.save_checkpoint(checkpoint).map_err(|error| {
                ConsensusError(format!(
                    "failed to persist checkpoint at height {}: {error}",
                    checkpoint.block_index
                ))
            })?;
        }

        // The durable write comes first. An in-memory checkpoint pushed
        // before a failed write anchored this process to a height the disk
        // never learned, and the two disagreed until the next restart.
        let mut checkpoints = self
            .checkpoints
            .write()
            .map_err(|_| ConsensusError("Failed to acquire write lock on checkpoints".into()))?;
        // Idempotent at one height: `record_block` persists the checkpoint
        // before the seen-block record, and a crash in that window replays
        // this whole path for the same block. Without the check the replay
        // would push a second copy of the same checkpoint.
        if checkpoints.last().is_some_and(|c| {
            c.block_index == checkpoint.block_index && c.block_hash == checkpoint.block_hash
        }) {
            return Ok(());
        }
        checkpoints.push(checkpoint.clone());
        Ok(())
    }
    /// The last checkpoint this node has established, and its hash.
    ///
    /// `Ok(None)` when no checkpoint exists yet, which is a genuinely
    /// different state from "checkpoint at height 0" and has to stay
    /// distinguishable: a node with no checkpoint has nothing to anchor
    /// against and must not silently behave as though it were anchored at
    /// genesis.
    ///
    /// # Errors
    ///
    /// [`ConsensusError`] when the checkpoint lock is poisoned. `.ok()` here
    /// folded that into `Ok(None)`, so an unreadable checkpoint set answered
    /// exactly like an empty one - and the caller below treats an empty one as
    /// "nothing to violate". `get_checkpoints` next door has always reported
    /// the poisoning; this now matches it.
    pub(crate) fn last_checkpoint(&self) -> Result<Option<(u64, String)>, ConsensusError> {
        self.checkpoints
            .read()
            .map(|guard| guard.last().map(|c| (c.block_index, c.block_hash.clone())))
            .map_err(|_| ConsensusError("Failed to acquire read lock on checkpoints".into()))
    }

    /// Whether `chain` contains this node's last checkpoint at the height and
    /// hash it was recorded with.
    ///
    /// A checkpoint is a revert limit, not a quantity. Ethereum's weak
    /// subjectivity checkpoints work this way: blocks before a checkpoint
    /// cannot be changed, so a fork that departs earlier is invalid *as a
    /// matter of mechanism design*, whatever its length. A candidate that
    /// does not contain the checkpoint is such a fork.
    pub(crate) fn chain_honours_checkpoint(&self, chain: &[Block]) -> bool {
        let checkpoint = match self.last_checkpoint() {
            Ok(found) => found,
            Err(err) => {
                // The lock is poisoned: this node cannot say what its revert
                // limit is, and a fork it cannot bound is not honoured.
                // Answering "nothing to violate" here would retire the limit
                // exactly when the node is least trustworthy.
                tracing::error!("{err}; fork choice honours no checkpoint");
                return false;
            }
        };
        let Some((height, hash)) = checkpoint else {
            // Nothing established yet: nothing to violate.
            return true;
        };
        // Locate the block by its height, not by its slice position: the
        // slices handed to fork choice are not required to start at genesis,
        // and on a suffix `chain[height]` names the wrong block (or none),
        // which read as a violation for an honest chain.
        let Some(first) = chain.first() else {
            return false;
        };
        let Some(offset) = height
            .checked_sub(first.index)
            .and_then(|o| usize::try_from(o).ok())
        else {
            return false;
        };
        chain
            .get(offset)
            .is_some_and(|block| block.index == height && block.hash == hash)
    }

    /// Derive epoch randomness from the HCLE reveals of a canonical,
    /// already-established epoch. Epoch `E` consumes epoch `E - 2`, giving the
    /// source a full epoch to settle before it controls leader selection.
    /// Only verified reveals and producer identities enter the transcript:
    /// block hashes, timestamps and transaction ordering are deliberately
    /// excluded so a proposer cannot grind future leadership by changing
    /// header fields. A reveal is fixed by the chain registered before it,
    /// so its owner can only withhold it, never choose it.
    /// # Errors
    ///
    /// Returns [`ConsensusError`] when the epoch length is zero, the chain has no genesis
    /// anchor, or the anchor is not height 0 on `chain_id`.
    pub(crate) fn epoch_randomness_from_chain(
        &self,
        chain_id: u64,
        target_epoch: u64,
        chain: &[Block],
    ) -> Result<[u8; 32], ConsensusError> {
        if self.config.epoch_length == 0 {
            return Err(ConsensusError("PoS epoch length must be non-zero".into()));
        }
        let genesis = chain
            .first()
            .ok_or_else(|| ConsensusError("PoS randomness requires the genesis anchor".into()))?;
        if genesis.index != 0 || genesis.chain_id != chain_id {
            return Err(ConsensusError(
                "PoS randomness genesis anchor has the wrong height or chain ID".into(),
            ));
        }

        let mut hasher = Sha3_256::new();
        hasher.update(b"BDLM_POS_EPOCH_RANDOMNESS_V3");
        hasher.update(chain_id.to_le_bytes());
        hasher.update(target_epoch.to_le_bytes());
        hasher.update(self.config.epoch_length.to_le_bytes());
        hasher.update(genesis.hash.as_bytes());

        const LOOKBACK_EPOCHS: u64 = 2;
        if let Some(source_epoch) = target_epoch.checked_sub(LOOKBACK_EPOCHS) {
            let start = source_epoch
                .checked_mul(self.config.epoch_length)
                .ok_or_else(|| ConsensusError("PoS randomness source epoch overflow".into()))?;
            let end = start
                .checked_add(self.config.epoch_length)
                .ok_or_else(|| ConsensusError("PoS randomness source range overflow".into()))?;
            let end_index = usize::try_from(end)
                .map_err(|_| ConsensusError("PoS randomness source range is too large".into()))?;
            if chain.len() < end_index {
                return Err(ConsensusError(format!(
                    "PoS randomness source epoch {source_epoch} is incomplete"
                )));
            }

            hasher.update(b"source_epoch");
            hasher.update(source_epoch.to_le_bytes());
            for height in start..end {
                let index = usize::try_from(height).map_err(|_| {
                    ConsensusError("PoS randomness source height is too large".into())
                })?;
                let source = chain.get(index).ok_or_else(|| {
                    ConsensusError(format!("PoS randomness source block {height} is missing"))
                })?;
                if source.index != height || source.chain_id != chain_id {
                    return Err(ConsensusError(format!(
                        "PoS randomness source block {height} is not canonical"
                    )));
                }
                // Genesis has no HCLE reveal. Its hash is already committed above.
                if height == 0 {
                    continue;
                }
                let producer = source.producer.ok_or_else(|| {
                    ConsensusError(format!(
                        "PoS randomness source block {height} has no producer"
                    ))
                })?;
                if source.hcle_reveal == [0u8; 32] {
                    return Err(ConsensusError(format!(
                        "PoS randomness source block {height} carries no HCLE reveal"
                    )));
                }
                hasher.update(b"hcle_contribution");
                hasher.update(height.to_le_bytes());
                hasher.update(producer.as_bytes());
                hasher.update(source.hcle_reveal);
            }
        } else {
            // Epochs 0 and 1 use a deterministic genesis-anchored bootstrap.
            // No producer-controlled header field enters this value.
            hasher.update(b"genesis_bootstrap");
        }

        Ok(hasher.finalize().into())
    }

    /// Canonical slot seed used by both local production and remote validation.
    ///
    /// `round` is the leader-election retry term: slot `s` runs
    /// rounds `0..MAX_LEADER_ROUNDS`, and each round draws a different
    /// seed, so a slot with no eligible leader in round 0 re-rolls instead of
    /// stalling forever. Validation recovers the round from `block.nonce`.
    /// # Errors
    ///
    /// Returns [`ConsensusError`] when the epoch length is zero, the slot/epoch pair is
    /// non-canonical, the round exceeds `MAX_LEADER_ROUNDS`, or the epoch randomness cannot
    /// be derived (see [`Self::epoch_randomness_from_chain`]).
    pub(crate) fn calculate_seed_with_chain(
        &self,
        chain_id: u64,
        epoch: u64,
        slot: u64,
        round: u64,
        chain: &[Block],
    ) -> Result<[u8; 32], ConsensusError> {
        if self.config.epoch_length == 0 || slot / self.config.epoch_length != epoch {
            return Err(ConsensusError(
                "PoS seed epoch/slot pair is not canonical".into(),
            ));
        }
        if round > MAX_LEADER_ROUNDS {
            return Err(ConsensusError(format!(
                "PoS leader round {round} exceeds the cap {MAX_LEADER_ROUNDS}"
            )));
        }
        let epoch_randomness = self.epoch_randomness_from_chain(chain_id, epoch, chain)?;
        let mut hasher = Sha3_256::new();
        hasher.update(b"BDLM_POS_SLOT_SEED_V4");
        hasher.update(chain_id.to_le_bytes());
        hasher.update(epoch.to_le_bytes());
        hasher.update(slot.to_le_bytes());
        hasher.update(round.to_le_bytes());
        hasher.update(epoch_randomness);
        Ok(hasher.finalize().into())
    }

    /// Backward-compatible diagnostic helper. Consensus production and
    /// Validation use `calculate_seed_with_chain`; this method only exposes the
    /// Latest replay-derived cache to callers that used the former API.
    /// Test-only: no production caller.
    #[cfg(test)]
    pub fn calculate_seed(
        &self,
        chain_id: u64,
        epoch: u64,
        slot: u64,
        _validator_set_hash: &str,
    ) -> [u8; 32] {
        let cached = self.epoch_seed.read().map_or_else(
            |_| {
                let mut fallback = Sha3_256::new();
                fallback.update(b"BDLM_POS_CACHE_POISON_V3");
                fallback.update(chain_id.to_le_bytes());
                fallback.update(epoch.to_le_bytes());
                fallback.finalize().into()
            },
            |guard| *guard,
        );
        let mut hasher = Sha3_256::new();
        hasher.update(b"BDLM_POS_SLOT_SEED_COMPAT_V3");
        hasher.update(chain_id.to_le_bytes());
        hasher.update(epoch.to_le_bytes());
        hasher.update(slot.to_le_bytes());
        hasher.update(cached);
        hasher.finalize().into()
    }

    /// The leadership threshold for a slot.
    ///
    /// Stake-proportional and **round-independent**. The round term re-rolls
    /// the election seed, which is what breaks a stalled slot's fixed draw; it
    /// must not also widen eligibility, because the producer chooses the round
    /// it claims (`block.nonce`) and the timestamp that prices it. A widening
    /// factor of `round + 1` let any producer take the widest round in the
    /// same second and be elected at up to 17x its stake share - a validator
    /// holding 1/17 of the bond was then guaranteed a block in every slot, and
    /// every per-slot election chance was inflated the same way. With the
    /// factor removed, a retry buys a fresh draw at the base rate, which is
    /// the liveness property the round term exists for, and nothing more.
    fn calculate_leadership_threshold(&self, stake: u64, total_stake: u64) -> u64 {
        use crate::core::chain_config::{FIXED_POINT_SCALE, LEADER_BASE_PROB};
        if total_stake == 0 || stake == 0 {
            return 0;
        }

        // Threshold = (stake * LEADER_BASE_PROB * u64::MAX) / (total_stake * FIXED_POINT_SCALE)
        let base_threshold =
            u128::from(stake).saturating_mul(u128::from(u64::MAX)) / u128::from(total_stake);

        let threshold = (base_threshold.saturating_mul(u128::from(LEADER_BASE_PROB)))
            / u128::from(FIXED_POINT_SCALE);

        u64::try_from(threshold).unwrap_or(u64::MAX)
    }

    /// The leadership threshold, ignoring the round on purpose.
    ///
    /// Kept as a distinct name so a call site that still has a `round` in hand
    /// reads correctly: the round selects the seed, not the bar.
    fn calculate_threshold_for_round(&self, stake: u64, total_stake: u64, round: u64) -> u64 {
        let _ = round;
        self.calculate_leadership_threshold(stake, total_stake)
    }

    /// Whether an HCLE eligibility output clears the leadership threshold.
    #[must_use]
    fn meets_threshold(&self, eligibility_output: &[u8; 32], threshold: u64) -> bool {
        let hash: [u8; 32] = Sha3_256::digest(eligibility_output).into();
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = hash;
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]) < threshold
    }
    /// Test mirror of the validator-admission rule (no production
    /// caller; `validate_block` enforces the same predicate inline).
    #[cfg(test)]
    pub fn is_validator(&self, pubkey: &Address, state: &AccountState) -> bool {
        state
            .get_validator(pubkey)
            .is_some_and(|v| v.active && !v.slashed && v.stake >= self.config.min_stake)
    }

    /// Check the double-sign evidence a block carries.
    fn check_slashing_evidence(
        &self,
        block: &Block,
        state: &AccountState,
    ) -> Result<(), ConsensusError> {
        if let Some(evidences) = &block.slashing_evidence {
            for (i, evidence) in evidences.iter().enumerate() {
                if !self.verify_evidence(evidence)
                    || !crate::consensus::ldf::seals_prove_double_sign(
                        evidence,
                        &state.settlement.ldf,
                    )
                {
                    return Err(ConsensusError(format!("Invalid slashing evidence #{i}")));
                }

                if let Some(producer) = &evidence.header1.producer {
                    if state.get_validator(producer).is_none() {
                        warn!("Slashing evidence for unknown validator {producer}");
                    } else {
                        info!("Valid slashing evidence found for validator {producer}");
                    }
                } else {
                    return Err(ConsensusError("Evidence header missing producer".into()));
                }
            }
        }
        Ok(())
    }

    /// Check a block a lane B lock leader proposed in lane A's place
    /// ([`crate::consensus::ldf::fallback`]).
    fn validate_fallback_block(
        &self,
        block: &Block,
        chain: &[Block],
        state: &AccountState,
    ) -> Result<(), ConsensusError> {
        let parent = chain
            .last()
            .ok_or_else(|| ConsensusError("A fallback block needs its parent".into()))?;
        if block.hash != block.calculate_hash() {
            return Err(ConsensusError("Invalid block hash".into()));
        }
        let expected = state
            .consensus_validator_set_hash(block.chain_id)
            .map_err(ConsensusError)?;
        if block.validator_set_hash != expected {
            return Err(ConsensusError(format!(
                "Validator set hash mismatch: expected {expected}, got {}",
                block.validator_set_hash
            )));
        }
        if !block.domain_digest.is_empty() || !block.domain_witness.is_empty() {
            return Err(ConsensusError(
                "A hub block carries no domain digest or witness".into(),
            ));
        }
        check_round_price(block, chain)?;
        crate::consensus::ldf::fallback::check(block, parent, state)
            .map_err(|e| ConsensusError(format!("Invalid fallback block: {e}")))?;
        self.check_slashing_evidence(block, state)?;
        info!("PoS: fallback block {} validated", block.index);
        Ok(())
    }

    /// Lock-order fixture: the `POS_STATE` writer is gone; this
    /// stays only so `consensus_lock_order_loom` can pin the checkpoints ->
    /// `slashing_evidence` lock order.
    #[cfg(test)]
    pub fn serialize_state(&self) -> Result<Vec<u8>, String> {
        let epoch_seed = self
            .epoch_seed
            .read()
            .map_err(|_| "Lock error".to_string())?
            .to_vec();
        let state = serde_json::json!({
            "checkpoints": self.checkpoints.read().map_err(|_| "Lock error".to_string())?.iter().map(|c| {
                serde_json::json!({
                    "block_index": c.block_index,
                    "block_hash": c.block_hash,
                    "timestamp": c.timestamp,
                })
            }).collect::<Vec<_>>(),
            "slashing_evidence": *self.slashing_evidence.read().map_err(|_| "Lock error".to_string())?,
            "epoch_seed": epoch_seed.iter().map(|b| u64::from(*b)).collect::<Vec<_>>(),
        });
        serde_json::to_vec(&state).map_err(|e| format!("Serialization error: {e}"))
    }
    fn preview_common(
        &self,
        block: &mut Block,
        state: &AccountState,
        chain: &[Block],
    ) -> Result<(), ConsensusError> {
        let slot = block.index;
        let epoch = slot / self.epoch_length_checked()?;
        block.epoch = epoch;
        block.slot = slot;
        // A fallback block is nobody's elected slot: its leader, time, round
        // and HCLE link come from the lane B lock order.
        if block.is_fallback() {
            return Ok(());
        }

        let active_validators = state.get_active_validators();
        // Stake plus shared security restaked weight; equal to the stake on
        // a chain without allocations.
        let total_stake = state.get_total_voting_weight();

        // Fail-closed when validator set is empty.
        // Previously this returned Ok which allowed hash-only blocks without
        // Producer membership or signature - a security gap in the bootstrap window.
        // Now we require at least one active, consensus-ready validator.
        if active_validators.is_empty() {
            return Err(ConsensusError(
                "No active validators - PoS block production requires at least one consensus-ready validator. Bootstrap via genesis validator set or RegisterConsensusKeys transaction."
                    .into(),
            ));
        }

        // The producer identity is the signing backend's when there is one
        // (an HSM), else the local key set's. The election needs only the
        // HCLE Chain, so an HSM-only validator produces too.
        let identity = self
            .signer
            .as_ref()
            .map(|signer| signer.address())
            .or_else(|| {
                self.validator_keys
                    .as_ref()
                    .map(|keys| Address::from(keys.sig_key.public_key_bytes()))
            });
        if let Some(pubkey) = identity {
            if let Some(validator) = state.get_validator(&pubkey) {
                // Eligibility, not the two flags it is made of: `is_eligible`
                // also carries the liveness-fault jail, so a validator serving
                // an unexpired term cannot build a block for this slot even if
                // an ordinary transaction has rewritten `active` underneath.
                if validator.is_eligible(state.epoch_index)
                    && validator.stake >= self.config.min_stake
                {
                    if block.hcle_reveal == [0u8; 32] {
                        // Leader rounds. A stalled slot re-rolls the seed as
                        // wall time advances, instead of retrying the same
                        // losing draw forever. The round a producer may claim is priced by
                        // wall time since the parent landed - one round per
                        // `ROUND_TIMEOUT_MS` - and validation re-prices the
                        // claim against the block timestamp floor
                        // `parent + MIN_BLOCK_INTERVAL_MS + round * ROUND_TIMEOUT_MS`.
                        // Validation prices a claim from the parent stamp
                        // alone; this cap is the producer's own, stricter
                        // schedule (it also counts how long ago *this* node
                        // adopted the parent), so a block this node proposes is
                        // always one it would itself accept, and a schedule it
                        // runs later than validation still cannot reject a
                        // peer's block.
                        let round_cap = chain.last().map_or(MAX_LEADER_ROUNDS, |prev| {
                            self.round_prices.claimable_round_for(
                                &prev.hash,
                                prev.timestamp,
                                now_millis(),
                            )
                        });
                        let reveal = self.own_hcle_reveal(validator, epoch)?.ok_or_else(|| {
                            ConsensusError(
                                "This validator has no active HCLE Chain for the epoch".into(),
                            )
                        })?;
                        // A caller may ask for a later first round: a block
                        // without a lane B lock over its parent is provisional
                        // and must claim at least the provisional round.
                        let first_round = block.nonce;
                        let mut elected = false;
                        for round in first_round..=round_cap {
                            let seed = self.calculate_seed_with_chain(
                                block.chain_id,
                                epoch,
                                slot,
                                round,
                                chain,
                            )?;
                            // The reveal opens the registered commitment; the
                            // eligibility output binds it to this round's seed.
                            let output = crate::consensus::hash_chain_election::eligibility_output(
                                &pubkey.0,
                                &reveal,
                                &seed,
                                block.chain_id,
                                slot,
                            );
                            let threshold = self.calculate_threshold_for_round(
                                validator.voting_weight(),
                                total_stake,
                                round,
                            );
                            if self.meets_threshold(&output, threshold) {
                                block.hcle_reveal = reveal;
                                // The block nonce carries the round: it is
                                // the retry term both sides read back.
                                block.nonce = round;
                                // Price the round in the timestamp so the
                                // validation floor holds for this block too.
                                if let Some(prev) = chain.last() {
                                    let floor = prev
                                        .timestamp
                                        .saturating_add(MIN_BLOCK_INTERVAL_MS)
                                        .saturating_add(
                                            ROUND_TIMEOUT_MS.saturating_mul(u128::from(round)),
                                        );
                                    if block.timestamp < floor {
                                        block.timestamp = floor;
                                    }
                                }
                                elected = true;
                                break;
                            }
                        }
                        if !elected {
                            return Err(ConsensusError(NOT_ELECTED.into()));
                        }
                    }

                    // Hand over only what a block can still carry, and take
                    // nothing out of the pool yet. The whole pool used to be
                    // inlined here with no size limit and then cleared before
                    // the block was even validated: an oversized entry made
                    // the block fail `validate_block_size`, the slot was
                    // lost, and the evidence it had just taken was gone. The
                    // pool is only pruned by `record_block_with_chain`, once
                    // the block that carried an entry is actually committed.
                    if block.slashing_evidence.is_none() {
                        if let Ok(evidences) = self.slashing_evidence.read() {
                            // Same reservation the block builder makes for
                            // evidence in `collect_block_transactions`.
                            const BLOCK_HEADER_JSON_ALLOWANCE: usize = 4096;
                            let mut remaining = crate::consensus::MAX_BLOCK_SIZE
                                .saturating_sub(BLOCK_HEADER_JSON_ALLOWANCE)
                                .saturating_sub(
                                    serde_json::to_vec(&(
                                        &block.slashing_reports,
                                        &block.claim_frame,
                                    ))
                                    .map_or(usize::MAX, |bytes| bytes.len()),
                                )
                                .saturating_sub(
                                    block.transactions.iter().fold(2usize, |sum, tx| {
                                        sum.saturating_add(tx.block_bytes())
                                    }),
                                )
                                .saturating_sub(block.lane_body_bytes());
                            let mut taken = Vec::new();
                            let mut used = 0usize;
                            let slashable = |evidence: &&SlashingEvidence| {
                                evidence.header1.producer.is_some_and(|producer| {
                                    state
                                        .get_validator(&producer)
                                        .is_some_and(|validator| !validator.slashed)
                                })
                            };
                            for evidence in evidences.iter().filter(slashable) {
                                let encoded = serde_json::to_vec(evidence)
                                    .map_or(usize::MAX, |bytes| bytes.len());
                                // The signatures come last: they are the
                                // costly part, and an entry they refuse would
                                // make this node refuse its own block.
                                if encoded <= crate::consensus::MAX_SLASHING_EVIDENCE_BYTES
                                    && used.saturating_add(encoded)
                                        <= crate::consensus::MAX_SLASHING_EVIDENCE_BYTES
                                    && encoded <= remaining
                                    && self.verify_evidence(evidence)
                                    && crate::consensus::ldf::seals_prove_double_sign(
                                        evidence,
                                        &state.settlement.ldf,
                                    )
                                {
                                    used = used.saturating_add(encoded);
                                    remaining = remaining.saturating_sub(encoded);
                                    taken.push(evidence.clone());
                                }
                            }
                            if !taken.is_empty() {
                                block.slashing_evidence = Some(taken);
                            }
                        }
                    }
                    block.producer = Some(pubkey);
                    return Ok(());
                }
            }
        }

        Err(ConsensusError(NOT_ELECTED.into()))
    }
}
/// The price of the leader round `block` claims in its nonce. Every producer's
/// round is capped and priced: a round that skipped the price would let a
/// producer re-roll the seed until it wins.
fn check_round_price(block: &Block, chain: &[Block]) -> Result<(), ConsensusError> {
    let round = block.nonce;
    // The round is capped and time-priced: a block claiming round
    // `r` must sit at least `MIN_BLOCK_INTERVAL_MS + r *
    // ROUND_TIMEOUT_MS` after its parent, so a later, wider round
    // cannot be claimed on the cheap.
    if round > MAX_LEADER_ROUNDS {
        return Err(ConsensusError(format!(
            "PoS leader round {round} exceeds the cap {MAX_LEADER_ROUNDS}"
        )));
    }
    if round > 0 {
        if let Some(prev) = chain.last() {
            let floor = prev
                .timestamp
                .saturating_add(MIN_BLOCK_INTERVAL_MS)
                .saturating_add(ROUND_TIMEOUT_MS.saturating_mul(u128::from(round)));
            if block.timestamp < floor {
                return Err(ConsensusError(format!(
                    "PoS leader round {round} claimed too early: block timestamp {} < floor {}",
                    block.timestamp, floor
                )));
            }
            // The floor compares two values the producer writes,
            // so it does not price the round on its own: a
            // timestamp up to `MAX_FUTURE_BLOCK_TIME_MS` ahead makes
            // rounds 0..=5 affordable at once, and every validator
            // elected in one of those rounds could publish a valid
            // competing block for the slot (CWE-807).
            //
            // The price is therefore the shared parent stamp against
            // this node's clock, and *only* those two: a claim priced
            // from when this node adopted the parent split an
            // eight-validator network permanently (RT-001), because
            // the same block cleared the gate on the node that
            // committed the parent and was refused on the next one.
            // `affordable_leader_round` has no local input at all;
            // see its documentation for how the ladder is still
            // priced, and how the future bound keeps one producer
            // from running the ladder open.
            let now_ms = now_millis();
            let affordable = affordable_leader_round(prev.timestamp, now_ms);
            if round > affordable {
                return Err(ConsensusError(format!(
                    "PoS leader round {round} claimed before it elapsed: only \
                     round {affordable} has been reached since the parent"
                )));
            }
        }
    }
    Ok(())
}

/// The one structural check for double-sign evidence.
///
/// `Blockchain::verify_slashing_evidence` and `PoSEngine::verify_evidence`
/// used to restate this independently. Two copies of a consensus check drift,
/// and the drift is invisible until the two disagree about an equivocation.
#[must_use]
pub fn slashing_evidence_is_valid(evidence: &SlashingEvidence) -> bool {
    if evidence.header1.index != evidence.header2.index {
        return false;
    }
    if evidence.header1.producer != evidence.header2.producer {
        return false;
    }
    if evidence.header1.producer.is_none() {
        return false;
    }
    if evidence.header1.hash == evidence.header2.hash {
        return false;
    }
    // Neither the leader round nor the parent matters. A height has one leaf
    // of the producer's lane A key, and its signer refuses a second message
    // for it ([`crate::consensus::ldf::sig::LaneSigner::sign_role`]): a
    // producer whose block was orphaned leaves the height to others, in every
    // later round. Two seals at one height are two holders of one key, or a
    // changed client.
    //
    // The proof is two seals of the producer's lane A key
    // ([`crate::consensus::ldf::seals_prove_double_sign`], which needs the
    // chain's lane record): an Ed25519 signature alone proves nothing, so a
    // broken classical key cannot burn a bond. The identity signatures the
    // evidence carries are not checked.
    !evidence.header1.seal.is_empty() && !evidence.header2.seal.is_empty()
}

impl ConsensusEngine for PoSEngine {
    fn preview_block(
        &self,
        _block: &mut Block,
        _state: &AccountState,
    ) -> Result<(), ConsensusError> {
        Err(ConsensusError(
            "PoS block preview requires canonical chain context".into(),
        ))
    }

    fn preview_block_with_chain(
        &self,
        block: &mut Block,
        state: &AccountState,
        chain: &[Block],
    ) -> Result<(), ConsensusError> {
        self.preview_common(block, state, chain)
    }

    fn prepare_block(
        &self,
        _block: &mut Block,
        _state: &AccountState,
    ) -> Result<(), ConsensusError> {
        Err(ConsensusError(
            "PoS block preparation requires canonical chain context".into(),
        ))
    }

    fn prepare_block_with_chain(
        &self,
        block: &mut Block,
        state: &AccountState,
        chain: &[Block],
    ) -> Result<(), ConsensusError> {
        self.preview_common(block, state, chain)?;
        if block.is_fallback() {
            // Its one signature is the leader's lock, which the node adds.
            block.signature = None;
            block.hash = block.calculate_hash();
            return Ok(());
        }

        // Producer-side double-sign guard: never sign a second distinct block
        // for an `(index, round, previous_hash)` position already signed or
        // recorded in `seen_blocks`.
        let candidate_hash = block.calculate_hash();
        if let Some(producer) = block.producer {
            if let Ok(seen) = self.seen_blocks.read() {
                if let Some((existing, _)) = seen.get(&(producer, block.index)) {
                    if existing.nonce == block.nonce
                        && existing.previous_hash == block.previous_hash
                        && existing.epoch == block.epoch
                        && existing.slot == block.slot
                        && existing.hash != candidate_hash
                    {
                        return Err(ConsensusError(format!(
                            "Refusing to double-sign PoS block at height {} round {}",
                            block.index, block.nonce
                        )));
                    }
                }
            }
        }
        let round_key = (
            block.index,
            block.epoch,
            block.slot,
            block.nonce,
            block.previous_hash.clone(),
        );
        if let Ok(signed) = self.signed_rounds.read() {
            if let Some(prev_hash) = signed.get(&round_key) {
                if *prev_hash != candidate_hash {
                    return Err(ConsensusError(format!(
                        "Refusing to double-sign PoS block at height {} round {}",
                        block.index, block.nonce
                    )));
                }
            }
        }

        if let Some(signer) = &self.signer {
            block
                .sign_with_signer(signer.as_ref())
                .map_err(|e| ConsensusError(format!("HSM block signing failed: {e}")))?;
            if let Ok(mut signed) = self.signed_rounds.write() {
                signed.insert(round_key, block.hash.clone());
            }
            return Ok(());
        }

        if let Some(keys) = &self.validator_keys {
            if block.producer == Some(Address::from(keys.sig_key.public_key_bytes())) {
                block.sign(&keys.sig_key);
                if let Ok(mut signed) = self.signed_rounds.write() {
                    signed.insert(round_key, block.hash.clone());
                }
                return Ok(());
            }
        }

        Err(ConsensusError(
            "Selected PoS validator has no usable block-signing backend".into(),
        ))
    }

    fn validate_block(
        &self,
        block: &Block,
        chain: &[Block],
        state: &AccountState,
    ) -> Result<(), ConsensusError> {
        if block.index == 0 {
            if block.hash != block.calculate_hash() {
                return Err(ConsensusError("Invalid genesis block hash".into()));
            }
            return Ok(());
        }
        if let Some(prev_block) = chain.last() {
            if block.previous_hash != prev_block.hash {
                return Err(ConsensusError(format!(
                    "Previous hash mismatch. Expected: {}, Got: {}",
                    prev_block.hash, block.previous_hash
                )));
            }
        }
        // No "below the checkpoint" rejection here. `validate_block` also runs
        // over a candidate chain from block 1 (`try_reorg`, `is_valid`), and
        // every block of a chain that honours the checkpoint sits below it.
        // The checkpoint is enforced where a chain is chosen:
        // `chain_honours_checkpoint` in `is_better_chain`.

        let expected_epoch = block.index / self.epoch_length_checked()?;
        if block.epoch != expected_epoch {
            return Err(ConsensusError(format!(
                "PoS epoch mismatch: expected {}, got {}",
                expected_epoch, block.epoch
            )));
        }
        if block.slot != block.index {
            return Err(ConsensusError(format!(
                "PoS slot mismatch: expected {}, got {}",
                block.index, block.slot
            )));
        }

        if block.is_fallback() {
            return self.validate_fallback_block(block, chain, state);
        }

        let active_validators = state.get_active_validators();
        if !active_validators.is_empty() {
            let producer = block
                .producer
                .as_ref()
                .ok_or_else(|| ConsensusError("Block has no producer".into()))?;
            // The cheap Ed25519 check runs first. The validator set hash
            // Does BLS and PQ key checks for every active validator, and an
            // Unsigned block from a peer must not cost that work.
            if !block.verify_signature_in(&state.scheme_registry) {
                return Err(ConsensusError("Invalid block signature".into()));
            }
            // The post-quantum producer signature: a producer whose lane A
            // key moves one slot per block seals every block it makes.
            crate::consensus::ldf::check_block_seal(
                block,
                &state.settlement.ldf,
                state
                    .scheme_registry
                    .scheme_verifies(crate::crypto::scheme::SchemeId::ED25519),
            )
            .map_err(|e| ConsensusError(format!("Invalid block seal: {e}")))?;
            let expected_set_hash = state
                .consensus_validator_set_hash(block.chain_id)
                .map_err(ConsensusError)?;
            if block.validator_set_hash != expected_set_hash {
                return Err(ConsensusError(format!(
                    "Validator set hash mismatch: expected {}, got {}",
                    expected_set_hash, block.validator_set_hash
                )));
            }

            let validator = state
                .get_validator(producer)
                .ok_or_else(|| ConsensusError("Unknown block producer".into()))?;
            // Same predicate as the production gate above: a jailed validator
            // is not eligible until `jail_until`, whatever `active` says. The
            // two gates have to agree - one that admits a block the other
            // refuses splits the chain.
            if !validator.is_eligible(state.epoch_index) || validator.stake < self.config.min_stake
            {
                return Err(ConsensusError("Producer is not an active validator".into()));
            }
            check_round_price(block, chain)?;
            let round = block.nonce;
            let seed = self.calculate_seed_with_chain(
                block.chain_id,
                block.epoch,
                block.slot,
                round,
                chain,
            )?;
            if !block.domain_digest.is_empty() || !block.domain_witness.is_empty() {
                return Err(ConsensusError(
                    "A hub block carries no domain digest or witness".into(),
                ));
            }
            // The producer elects itself with its HCLE Chain: the reveal must
            // open the commitment registered for this epoch, and the
            // eligibility output of that reveal for this round's seed must
            // clear the producer's threshold. Nobody but the owner knew the
            // reveal before the block.
            let commitment = validator
                .hcle
                .as_ref()
                .and_then(|registration| registration.at_epoch(block.epoch))
                .ok_or_else(|| {
                    ConsensusError(
                        "The producer has no HCLE Chain registered for this epoch".into(),
                    )
                })?;
            if !commitment.accepts(&block.hcle_reveal) {
                return Err(ConsensusError(
                    "HCLE reveal does not open the producer's registered commitment".into(),
                ));
            }
            let output = crate::consensus::hash_chain_election::eligibility_output(
                &producer.0,
                &block.hcle_reveal,
                &seed,
                block.chain_id,
                block.slot,
            );
            let threshold = self.calculate_threshold_for_round(
                validator.voting_weight(),
                state.get_total_voting_weight(),
                block.nonce,
            );
            if !self.meets_threshold(&output, threshold) {
                return Err(ConsensusError(
                    "HCLE eligibility output does not meet the leadership threshold".into(),
                ));
            }

            self.check_slashing_evidence(block, state)?;

            info!(
                "PoS: Block {} validated (producer: {}, stake: {})",
                block.index, producer, validator.stake
            );
        } else {
            return Err(ConsensusError(
                "No active consensus-ready validators; refusing unsigned PoS block".into(),
            ));
        }
        Ok(())
    }
    fn note_block_seen(&self, block_hash: &str, at_ms: u128) {
        self.round_prices.note_tip_block(block_hash, at_ms);
    }
    fn round_price_sightings(&self) -> Vec<(String, u128)> {
        self.round_prices.snapshot()
    }
    fn consensus_type(&self) -> &'static str {
        "PoS"
    }
    fn signer(&self) -> Option<&dyn ConsensusSigner> {
        self.signer.as_ref().map(std::convert::AsRef::as_ref)
    }
    /// The consensus key, not the signer backend.
    ///
    /// `signer()` is only populated for an HSM-backed node: a node started
    /// with a validator key file keeps that key in `validator_keys` and leaves
    /// `signer` empty. Finality used to ask `signer()` alone, so such a node
    /// reported no validator address and never cast a vote - the devnet mesh
    /// produced blocks and never finalized one.
    fn validator_address(&self) -> Option<crate::core::address::Address> {
        self.validator_keys
            .as_ref()
            .map(crate::crypto::primitives::ValidatorKeys::address)
            .or_else(|| {
                self.signer()
                    .map(crate::crypto::signer::ConsensusSigner::address)
            })
    }
    fn bls_secret_key(&self) -> Option<bls12_381::Scalar> {
        self.validator_keys
            .as_ref()
            .and_then(|k| k.bls_key.as_ref())
            .map(|b| b.secret_key)
    }
    fn bls_public_key(&self) -> Option<Vec<u8>> {
        self.validator_keys
            .as_ref()
            .and_then(|k| k.bls_key.as_ref())
            .map(|b| b.public_key.clone())
            .or_else(|| self.signer.as_ref().and_then(|s| s.bls_public_key()))
    }
    fn lane_sign(
        &self,
        lane: crate::consensus::ldf::sig::Lane,
        role: crate::consensus::ldf::sig::LaneRole,
        chain_id: u64,
        height: u64,
        msg: &[u8],
    ) -> Result<([u8; 32], Vec<u8>), String> {
        use crate::consensus::ldf::sig::Lane;
        match lane {
            Lane::A => {
                let keys = self
                    .validator_keys
                    .as_ref()
                    .ok_or("no validator keys on this node")?;
                let mut slot = self
                    .lane_a
                    .lock()
                    .map_err(|_| "lane A signer lock is poisoned")?;
                if slot.is_none() {
                    *slot = Some(
                        self.derive_lane_a(&self.lane_a_deriving, LaneAWant::Canonical(chain_id))?,
                    );
                }
                let signer = slot.as_mut().ok_or("no lane A signer")?;
                if let Some(mark) = &self.lane_a_mark {
                    signer.leaf_for(height, role)?;
                    let leaf = signer
                        .key()
                        .lane_leaf(height, role)
                        .ok_or("the lane A key has no slot")?;
                    mark.lock()
                        .map_err(|_| "lane A mark lock is poisoned")?
                        .spend(leaf)
                        .map_err(|e| format!("lane A: {e}"))?;
                }
                let signature = signer.sign_role(height, role, msg)?;
                Ok((keys.address().0, signature))
            }
            Lane::B => {
                let mut slot = self
                    .lane_b
                    .lock()
                    .map_err(|_| "lane B signer lock is poisoned")?;
                let seat = slot.as_mut().ok_or("no lane B key on this node")?;
                let signer = seat.signer.as_mut().ok_or("no lane B signer yet")?;
                signer.leaf_for(height, role)?;
                let leaf = signer
                    .key()
                    .lane_leaf(height, role)
                    .ok_or("the lane B key has no slot")?;
                if leaf < seat.floor {
                    return Err(format!(
                        "lane B leaf {leaf} may have signed before: this node signs from leaf {}",
                        seat.floor
                    ));
                }
                // Write-ahead: the leaf the slot rule gives is marked spent
                // on disk before it signs, so a crash between the two loses
                // a leaf, never reuses one. A restart resumes above it and
                // so waits for the next slot.
                let next_leaf = leaf.saturating_add(1).max(seat.next_leaf);
                if let Some((store, _)) = &self.lane_b_store {
                    crate::consensus::ldf::work_key::write_next_leaf(store, next_leaf)
                        .map_err(|e| format!("cannot record the lane B leaf: {e}"))?;
                }
                seat.next_leaf = next_leaf;
                let signature = signer.sign_role(height, role, msg)?;
                Ok((seat.member, signature))
            }
        }
    }
    fn lane_b_leaves(&self) -> Option<(u32, u32)> {
        self.lane_b
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref()?.signer.as_ref()?.lms_leaves())
    }
    fn lane_b_member(&self) -> Option<[u8; 32]> {
        self.lane_b
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(|seat| seat.member))
    }
    fn sync_lane_b(
        &self,
        key: &crate::consensus::ldf::sig::LaneKey,
        spent: Option<u64>,
    ) -> Result<(), String> {
        use crate::consensus::ldf::sig::LANE_ROLES;
        let mut slot = self
            .lane_b
            .lock()
            .map_err(|_| "lane B signer lock is poisoned")?;
        let seat = slot.as_mut().ok_or("no lane B key on this node")?;
        // The chain took a leaf this node never signed with, so another copy
        // of the key did. A signature of its own that a block carried is no
        // sign of that: the signer once took every one of them for one, and
        // was silent for the gap after each checkpoint it had attested.
        if let Some(spent) = spent.filter(|spent| *spent >= seat.next_leaf) {
            let slots = key.leaves() / LANE_ROLES;
            let first_free = (spent / LANE_ROLES)
                .saturating_add(1)
                .saturating_add(LANE_B_RESUME_GAP.min(slots / 16))
                .saturating_mul(LANE_ROLES);
            warn!(
                "The work-lane key stands at leaf {}, but the chain took leaf {spent} from it: \
                 the key file is an old copy, or another node signs with one. Resuming at leaf \
                 {first_free}",
                seat.next_leaf
            );
            seat.next_leaf = first_free;
            seat.floor = first_free;
        }
        if seat.signer.as_ref().is_some_and(|held| held.key() == *key) {
            return Ok(());
        }
        let signer = match seat.coming.take_if(|coming| coming.key() == *key) {
            Some(signer) => signer,
            None => self.derive_lane_b(key, seat.next_leaf)?,
        };
        seat.signer = Some(signer);
        Ok(())
    }
    fn prepare_lane_b(&self, next: &crate::consensus::ldf::sig::LaneKey) -> Result<(), String> {
        let mut slot = self
            .lane_b
            .lock()
            .map_err(|_| "lane B signer lock is poisoned")?;
        let seat = slot.as_mut().ok_or("no lane B key on this node")?;
        let held = [&seat.signer, &seat.coming]
            .into_iter()
            .flatten()
            .any(|signer| signer.key() == *next);
        if !held {
            seat.coming = Some(self.derive_lane_b(next, seat.next_leaf)?);
        }
        Ok(())
    }
    fn lane_a_member(&self) -> Option<[u8; 32]> {
        self.validator_keys.as_ref().map(|keys| keys.address().0)
    }
    fn sync_lane_a(
        &self,
        key: &crate::consensus::ldf::sig::LaneKey,
        spent_through: Option<u32>,
    ) -> Result<(), String> {
        let mut slot = self
            .lane_a
            .lock()
            .map_err(|_| "lane A signer lock is poisoned")?;
        if slot.as_ref().is_some_and(|signer| signer.key() == *key) {
            return Ok(());
        }
        let signer = self.derive_lane_a(
            &self.lane_a_deriving,
            LaneAWant::Registered(key.clone(), spent_through),
        )?;
        *slot = Some(signer);
        Ok(())
    }
    fn lane_a_handover_keys(
        &self,
        chain_id: u64,
        plan: &crate::consensus::ldf::lane_era::EraPlan,
    ) -> Option<(
        crate::consensus::ldf::sig::LaneKey,
        Option<crate::consensus::ldf::sig::LaneKey>,
    )> {
        let mut cached = self.lane_a_handover.lock().ok()?;
        if cached
            .as_ref()
            .is_none_or(|(key, _)| !plan.usable.contains(&key.era_start()))
        {
            let want = {
                let deriving = self.lane_a_handover_deriving.lock().ok()?;
                LaneAWant::era_under(deriving.wanted(), chain_id, plan)
            };
            let signer = self
                .derive_lane_a(&self.lane_a_handover_deriving, want)
                .ok()?;
            *cached = Some((signer.key(), None));
        }
        let (key, standby) = cached.as_mut()?;
        if standby.is_none() {
            let want = LaneAWant::EraStandby {
                chain_id,
                era_start: key.era_start(),
            };
            match self.derive_lane_a(&self.lane_a_handover_deriving, want) {
                Ok(signer) => *standby = Some(signer.key()),
                Err(e) if e == STILL_DERIVING => return None,
                // An era without a new standby is better than no era.
                Err(e) => warn!("no standby key for the next lane A era: {e}"),
            }
        }
        cached.clone()
    }
    fn sign_transaction(
        &self,
        tx: &mut crate::core::transaction::Transaction,
    ) -> Result<(), String> {
        let keys = self
            .validator_keys
            .as_ref()
            .ok_or("no validator keys on this node")?;
        if tx.from != keys.address() {
            return Err("the transaction names another sender".into());
        }
        tx.sign(&keys.sig_key);
        Ok(())
    }
    fn next_hcle_registration(
        &self,
        in_force: &crate::consensus::hash_chain_election::HcleCommitment,
    ) -> Option<([u8; 32], u64)> {
        let mut stores = self.hcle_chains.lock().ok()?;
        // The next chain is of the seed the validator already uses.
        let store = stores
            .iter_mut()
            .find_map(|store| store.find(in_force).is_some().then_some(store))?;
        store.registration_after(Some(in_force))
    }
    fn lane_b_hcle_reveal(&self, head: &[u8; 32]) -> Option<[u8; 32]> {
        let mut chains = self.lane_b_hcle.as_ref()?.lock().ok()?;
        if Some(*chains.member()) != self.lane_b_member() {
            return None;
        }
        chains.reveal_for(head)
    }
    fn lane_b_hcle_links(&self, head: &[u8; 32]) -> Option<usize> {
        let mut chains = self.lane_b_hcle.as_ref()?.lock().ok()?;
        chains.find(head).map(|(_, left)| left)
    }
    fn info(&self) -> String {
        format!(
            "PoS (min_stake: {}, checkpoints: {})",
            self.config.min_stake,
            self.checkpoints.read().map_or(0, |c| c.len())
        )
    }
    fn fork_choice_score(&self, chain: &[Block]) -> u128 {
        // A candidate that abandons the checkpoint scores zero rather than
        // scoring low. Previously the checkpoint height was a *term* in the
        // score:
        //
        //     score = last_checkpoint_height * 1000 + chain.len()
        //
        // which let length buy the difference. Measured against that formula,
        // a fork branching from one checkpoint earlier and running 1001 blocks
        // longer wins outright:
        //
        //     honest   cp=10 len=1000 -> 11000
        //     attacker cp= 9 len=2001 -> 11001
        //
        // The 1000 was also unrelated to `epoch_length`, so the exchange rate
        // between "a checkpoint" and "a block" was arbitrary. There should be
        // no exchange rate. A fork that drops the checkpoint is not a worse
        // chain, it is not a chain this node may adopt.
        if !self.chain_honours_checkpoint(chain) {
            return 0;
        }
        chain.len() as u128
    }

    /// A candidate that abandons the checkpoint scores zero, but a shorter
    /// one that holds a *better* checkpoint can still win, so the suffix
    /// shortcut must not refuse a shorter candidate here.
    fn shorter_chain_can_never_win(&self) -> bool {
        false
    }

    fn is_better_chain(&self, current: &[Block], candidate: &[Block]) -> bool {
        // Fail closed on the candidate specifically. Scoring alone would let
        // a checkpoint-violating candidate win whenever the current chain
        // also scored zero - which happens on a node whose own chain has not
        // reached the checkpoint height yet, exactly the node least able to
        // tell the difference.
        if !self.chain_honours_checkpoint(candidate) {
            return false;
        }
        let candidate_score = self.fork_choice_score(candidate);
        let current_score = self.fork_choice_score(current);
        if candidate_score != current_score {
            return candidate_score > current_score;
        }
        // Equal accumulated weight (a 2-2 validator split): the deterministic
        // resolver picks a side, so honest nodes converge on the same tip
        // regardless of the order in which the two tips arrived. `RightWins`
        // means the candidate replaces the current chain; identical tips keep
        // the incumbent (no reorg).
        resolve_split_tie(
            &SplitCandidate::from_chain_tip(current, current_score),
            &SplitCandidate::from_chain_tip(candidate, candidate_score),
        ) == SplitDecision::RightWins
    }

    fn record_block(
        &self,
        block: &Block,
        storage: Option<&crate::persistence::db::Storage>,
    ) -> Result<(), ConsensusError> {
        let epoch_length = self.epoch_length_checked()?;
        let producer = block
            .producer
            .as_ref()
            .ok_or(ConsensusError("Block has no producer".into()))?;
        let header = BlockHeader::from_block(block);
        let signature = block.signature.clone().unwrap_or_default();
        let key = (*producer, header.index);

        let mut seen_blocks = self
            .seen_blocks
            .write()
            .map_err(|_| ConsensusError("Lock error on seen_blocks".into()))?;

        // A proof that does not hold would take the one place its producer
        // has in the pool, and blocks without a seal prove nothing.
        let evidence = seen_blocks
            .get(&key)
            .cloned()
            .map(|(seen, seen_signature)| {
                SlashingEvidence::new(seen, header.clone(), seen_signature, signature.clone())
            })
            .filter(|evidence| self.verify_evidence(evidence));
        let proven = evidence.is_some();
        if let Some(evidence) = evidence {
            warn!(
                "DOUBLE-SIGN: {} signed two blocks for height {}",
                producer, header.index
            );
            self.keep_evidence(evidence)?;
        }

        // Parked whether or not the block was seen before: one that came first
        // as a rival and won its height later is the boundary all the same.
        if block.index > 0 && block.index.is_multiple_of(epoch_length) {
            // The boundary block is parked, not checkpointed.
            // A checkpoint written at local commit time splits the net
            // whenever two leaders exist at the boundary: each node
            // commits the block it saw first and then refuses the other
            // chain forever. The checkpoint is promoted only when the
            // chain reports the height as quorum-finalised
            // (`note_finalized_height`). The pending entry is pure
            // memory, so a crash before promotion simply re-parks it on
            // the replay of this same block.
            let checkpoint = Checkpoint {
                block_index: block.index,
                block_hash: block.hash.clone(),
                timestamp: block.timestamp,
            };
            let mut pending = self
                .pending_checkpoints
                .write()
                .map_err(|_| ConsensusError("Lock error on pending_checkpoints".to_string()))?;
            if !pending.iter().any(|c| {
                c.block_index == checkpoint.block_index && c.block_hash == checkpoint.block_hash
            }) {
                pending.retain(|c| c.block_index != checkpoint.block_index);
                pending.push(checkpoint);
            }
        }
        // The persisted seen-block record is the double-sign evidence across
        // restarts, so the FIRST of two sealed headers stays the durable one.
        if !proven {
            if let Some(store) = storage {
                // Not `let _ =`: the seen-block record is the double-sign
                // evidence. A record that fails to persist means a restart
                // forgets the first signature and the second one is never
                // caught, so the failure has to surface.
                store
                    .save_seen_block(&header, &signature)
                    .map_err(|error| {
                        ConsensusError(format!(
                            "failed to persist seen block at height {}: {error}",
                            header.index
                        ))
                    })?;
            }
            seen_blocks.insert(key, (header, signature));

            // Prune seen_blocks to prevent unbounded growth.
            // Keep entries from the last 2 epochs only, older double-sign evidence
            // Is no longer actionable (already slashed or epoch-finalized).
            let current_epoch = block.index / epoch_length;
            let min_slot = current_epoch.saturating_sub(2) * epoch_length;
            let before = seen_blocks.len();
            seen_blocks.retain(|(_, slot), _| *slot >= min_slot);
            let pruned = before - seen_blocks.len();
            if let Ok(mut signed) = self.signed_rounds.write() {
                signed.retain(|(height, _, _, _, _), _| *height >= min_slot);
            }
            if pruned > 0 {
                if let Some(store) = storage {
                    if let Err(error) = store.prune_seen_blocks_below(min_slot) {
                        tracing::warn!("Failed to prune persisted seen blocks: {error}");
                    }
                }
                tracing::info!(
                    pruned,
                    remaining = seen_blocks.len(),
                    "Pruned seen_blocks entries older than epoch {}",
                    current_epoch.saturating_sub(2)
                );
            }
        }

        Ok(())
    }

    /// Promote parked epoch-boundary checkpoints the chain has finalised
    /// Only a block the finalised chain actually holds is
    /// promoted; a parked checkpoint on a losing fork is dropped.
    fn note_finalized_height(
        &self,
        height: u64,
        chain: &[Block],
        storage: Option<&crate::persistence::db::Storage>,
    ) {
        let promoted: Vec<Checkpoint> = {
            let Ok(mut pending) = self.pending_checkpoints.write() else {
                return;
            };
            let mut ready = Vec::new();
            pending.retain(|c| {
                if c.block_index <= height {
                    ready.push(c.clone());
                    false
                } else {
                    true
                }
            });
            ready
        };
        for checkpoint in promoted {
            let on_chain = chain
                .iter()
                .any(|b| b.index == checkpoint.block_index && b.hash == checkpoint.block_hash);
            if !on_chain {
                info!(
                    "Dropping parked checkpoint at height {}: not on the finalised chain",
                    checkpoint.block_index
                );
                continue;
            }
            if let Err(error) = self.commit_checkpoint(&checkpoint, storage) {
                warn!(
                    "Failed to promote finalised checkpoint at height {}: {error}",
                    checkpoint.block_index
                );
            }
        }
    }

    fn observe_received_block(&self, block: &Block) -> Result<(), ConsensusError> {
        let producer = block
            .producer
            .ok_or(ConsensusError("Block has no producer".into()))?;
        let header = BlockHeader::from_block(block);
        // The proof is the seal. The identity signature goes along when it is
        // one: a block carries none once Ed25519 is disabled, and whoever
        // relays a sealed rival can put anything in its place.
        let signature = block
            .signature
            .clone()
            .filter(|signature| header.verify_signature(signature))
            .unwrap_or_default();
        let existing = {
            let mut seen_blocks = self
                .seen_blocks
                .write()
                .map_err(|_| ConsensusError("Lock error on seen_blocks".into()))?;
            match seen_blocks.entry((producer, header.index)) {
                Entry::Occupied(seen) if seen.get().0.hash != header.hash => seen.get().clone(),
                Entry::Occupied(_) => return Ok(()),
                // Neither of two rivals has to win the height: another
                // producer's block often does. The first one is remembered.
                Entry::Vacant(place) => {
                    place.insert((header, signature));
                    return Ok(());
                }
            }
        };
        let evidence = SlashingEvidence::new(existing.0, header, existing.1, signature);
        if !self.verify_evidence(&evidence) {
            return Err(ConsensusError("Double-sign evidence did not verify".into()));
        }
        warn!(
            "DOUBLE-SIGN: {} signed two blocks for height {}",
            producer, evidence.header2.index
        );
        self.keep_evidence(evidence)
    }

    fn record_block_with_chain(
        &self,
        block: &Block,
        chain: &[Block],
        _storage: Option<&crate::persistence::db::Storage>,
    ) {
        // The block is committed: the evidence it carried has now done its
        // job and leaves the pool. Everything the pool still holds is
        // retried on the next slot, so an entry that lost its race with a
        // full block is never destroyed.
        if let Some(committed) = &block.slashing_evidence {
            if let Ok(mut evidences) = self.slashing_evidence.write() {
                evidences.retain(|pooled| !committed.contains(pooled));
            }
        }
        if self.config.epoch_length == 0 {
            tracing::error!("Cannot refresh PoS randomness with zero epoch length");
            return;
        }
        let next_slot = block.index.saturating_add(1);
        let next_epoch = next_slot / self.config.epoch_length;
        match self.epoch_randomness_from_chain(block.chain_id, next_epoch, chain) {
            Ok(randomness) => {
                if let Ok(mut cached) = self.epoch_seed.write() {
                    *cached = randomness;
                } else {
                    tracing::error!("PoS replay-derived randomness cache lock is poisoned");
                }
            }
            Err(error) => {
                tracing::error!("Failed to refresh replay-derived PoS randomness cache: {error}");
            }
        }
    }

    fn load_state(&self, storage: &crate::persistence::db::Storage) -> Result<(), ConsensusError> {
        let seen = storage
            .load_all_seen_blocks()
            .map_err(|error| ConsensusError(format!("Failed to load seen PoS blocks: {error}")))?;
        *self
            .seen_blocks
            .write()
            .map_err(|_| ConsensusError("PoS seen-block lock is poisoned".into()))? = seen;

        let checkpoints = storage
            .load_checkpoints()
            .map_err(|error| ConsensusError(format!("Failed to load PoS checkpoints: {error}")))?;
        *self
            .checkpoints
            .write()
            .map_err(|_| ConsensusError("PoS checkpoint lock is poisoned".into()))? =
            checkpoints.clone();

        let chain = storage.load_chain().map_err(|error| {
            ConsensusError(format!(
                "Failed to load canonical chain for PoS randomness replay: {error}"
            ))
        })?;
        // Rebuild the parked epoch-boundary checkpoints from the chain we just
        // restored. `pending_checkpoints` is memory-only, so without this a
        // boundary committed before a restart lost its fork-choice anchor for
        // good: nothing else replays committed blocks through the engine, and
        // the checkpoint is the revert limit against long-range forks. A
        // boundary that already carries a finality certificate is a boundary
        // the node itself acknowledged as final, so it is promoted here rather
        // than parked; the rest wait for `note_finalized_height`.
        if self.config.epoch_length != 0 {
            let promote_from_chain = |checkpoint: Checkpoint| -> Option<Checkpoint> {
                let certified = storage
                    .get_finality_cert(checkpoint.block_index)
                    .ok()
                    .flatten()
                    .is_some();
                if certified {
                    None
                } else {
                    Some(checkpoint)
                }
            };
            let mut parked: Vec<Checkpoint> = Vec::new();
            let mut to_promote: Vec<Checkpoint> = Vec::new();
            for block in &chain {
                if block.index == 0 || !block.index.is_multiple_of(self.config.epoch_length) {
                    continue;
                }
                let checkpoint = Checkpoint {
                    block_index: block.index,
                    block_hash: block.hash.clone(),
                    timestamp: block.timestamp,
                };
                match promote_from_chain(checkpoint.clone()) {
                    Some(pending) => parked.push(pending),
                    None => to_promote.push(checkpoint),
                }
            }
            for checkpoint in to_promote {
                if !checkpoints
                    .iter()
                    .any(|c| c.block_index == checkpoint.block_index)
                {
                    if let Err(error) = self.commit_checkpoint(&checkpoint, Some(storage)) {
                        warn!(
                            "Failed to promote the finalised checkpoint at height {} while loading: {error}",
                            checkpoint.block_index
                        );
                    }
                }
            }
            *self
                .pending_checkpoints
                .write()
                .map_err(|_| ConsensusError("PoS pending-checkpoint lock is poisoned".into()))? =
                parked;
        }
        if self.config.epoch_length == 0 {
            return Err(ConsensusError("PoS epoch length must be non-zero".into()));
        }
        if let Some(tip) = chain.last() {
            let next_slot = tip.index.saturating_add(1);
            let next_epoch = next_slot / self.config.epoch_length;
            let randomness = self.epoch_randomness_from_chain(tip.chain_id, next_epoch, &chain)?;
            *self
                .epoch_seed
                .write()
                .map_err(|_| ConsensusError("PoS randomness cache lock is poisoned".into()))? =
                randomness;
        }
        Ok(())
    }

    fn drain_slashing_evidence(&self) -> Result<Vec<SlashingEvidence>, ConsensusError> {
        let mut guard = self
            .slashing_evidence
            .write()
            .map_err(|_| ConsensusError("Lock error on slashing_evidence".into()))?;
        let evidence = guard.clone();
        guard.clear();
        Ok(evidence)
    }

    fn prune_slashing_evidence(&self, min_height: u64) -> Result<usize, ConsensusError> {
        self.prune_slashing_evidence(min_height)
    }
}

#[cfg(test)]
impl PoSEngine {
    /// Record `block` as a committed `PoS` checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`ConsensusError`] when persisting the checkpoint fails.
    pub(crate) fn add_checkpoint(
        &self,
        block: &Block,
        storage: Option<&crate::persistence::db::Storage>,
    ) -> Result<(), ConsensusError> {
        let checkpoint = Checkpoint {
            block_index: block.index,
            block_hash: block.hash.clone(),
            timestamp: block.timestamp,
        };
        self.commit_checkpoint(&checkpoint, storage)
    }
}

#[cfg(test)]
mod tests {

    /// A poisoned checkpoint lock must not read as "no checkpoint yet".
    ///
    /// `last_checkpoint` used to fold the poisoning into `None` with `.ok()`,
    /// and `chain_honours_checkpoint` reads `None` as "nothing to violate". So
    /// the one moment this node cannot say what its revert limit is, was the
    /// moment every fork was honoured.
    #[test]
    fn a_poisoned_checkpoint_lock_does_not_retire_the_revert_limit() {
        let engine = std::sync::Arc::new(PoSEngine::new(PoSConfig::default(), None));
        let poisoner = std::sync::Arc::clone(&engine);
        let poisoned = std::thread::spawn(move || match poisoner.checkpoints.write() {
            // Holding the guard while unwinding is what poisons the lock.
            Ok(_held) => panic!("poison the checkpoint lock on purpose"),
            Err(_) => panic!("a fresh lock cannot already be poisoned"),
        })
        .join();
        assert!(poisoned.is_err(), "the helper thread must have panicked");

        assert!(
            engine.last_checkpoint().is_err(),
            "a poisoned lock is an error, not an empty checkpoint set"
        );
        assert!(
            !engine.chain_honours_checkpoint(&[]),
            "an unbounded fork must not be honoured because the lock is poisoned"
        );
    }

    /// Regression: the `PoS` engine validates `block.epoch == block.index /
    /// Config.epoch_length`, while the chain layer derives epoch boundaries
    /// From `chain_config::epoch_len_for_chain_id`. If the default drifts away
    /// From every real network, a caller that forgets to override it silently
    /// Validates blocks against a schedule the chain never uses.
    ///
    /// The default used to be 32, which matches no network (mainnet 100,
    /// Testnet 50, devnet 10).
    #[test]
    fn pos_default_epoch_length_matches_a_real_network() {
        use crate::core::chain_config::Network;
        let default_len = PoSConfig::default().epoch_length;
        let known: Vec<u64> = [Network::Mainnet, Network::Testnet, Network::Devnet]
            .iter()
            .map(|n| n.consensus_params().epoch_len)
            .collect();
        assert!(
            known.contains(&default_len),
            "PoSConfig::default().epoch_length = {default_len} matches no network schedule {known:?}"
        );
        // Pinned to devnet: the default is the local/dev shape.
        assert_eq!(
            default_len,
            Network::Devnet.consensus_params().epoch_len,
            "default PoS epoch_length must equal the devnet epoch_len"
        );
        // And it must agree with the chain-layer helper for that chain id.
        assert_eq!(
            default_len,
            crate::core::chain_config::epoch_len_for_chain_id(Network::Devnet.chain_id().value()),
            "PoS engine and chain layer disagree on the devnet epoch length"
        );
    }
    use super::*;
    use crate::core::account::AccountState;
    use crate::core::address::Address;
    #[cfg(test)]
    use crate::core::transaction::Transaction;
    use crate::crypto::primitives::{KeyPair, ValidatorKeys};
    use crate::execution::executor::Executor;

    /// Sign `block` and give it a seal. The engine pairs two sealed blocks of
    /// one slot; whether the seals verify is the chain's question
    /// (`a_rival_counts_when_its_producer_sealed_it`).
    fn sign_and_seal(block: &mut Block, keys: &KeyPair) {
        block.sign(keys);
        block.seal = vec![1; 8];
    }

    fn create_stake_tx(keypair: &KeyPair, amount: u64, nonce: u64) -> Transaction {
        let from = Address::from(keypair.public_key_bytes());
        let mut tx = Transaction::new_stake(from, amount, nonce);
        tx.sign(keypair);
        tx
    }

    /// A node started with a validator key file is a validator even though it
    /// has no signer backend: the finality loop reads `validator_address`, and
    /// while it read `signer()` alone every key-file node reported "not a
    /// validator", cast no vote, and the devnet mesh never finalized a
    /// checkpoint it kept producing.
    #[test]
    fn a_key_file_validator_reports_its_address_without_a_signer_backend() {
        let keys = ValidatorKeys::generate().unwrap();
        let expected = keys.address();
        let engine = PoSEngine::new(PoSConfig::default(), Some(keys));
        assert!(
            engine.signer().is_none(),
            "a key-file node holds no signer backend"
        );
        assert_eq!(engine.validator_address(), Some(expected));
    }

    #[test]
    fn test_validator_threshold() {
        let mut state = AccountState::new();
        let alice = ValidatorKeys::generate().unwrap();
        let alice_addr = Address::from(alice.sig_key.public_key_bytes());
        state.add_balance(&alice_addr, 2000);

        let tx = create_stake_tx(&alice.sig_key, 1000, 1);
        Executor::apply_transaction(&mut state, &tx).unwrap();

        let engine = PoSEngine::new(PoSConfig::default(), None);
        let threshold = engine.calculate_threshold_for_round(1000, 1000, 0);
        assert_eq!(threshold, u64::MAX);
    }

    /// A validator is eligible in the share of the turns its stake is of the
    /// whole: the draw of the slot and round against the threshold, exactly as
    /// production and validation run it. Eight validators of one to eight
    /// parts, 12,000 turns each; the bound is five standard deviations.
    #[test]
    fn turns_are_proportional_to_stake() {
        use crate::consensus::hash_chain_election::eligibility_output;
        const TURNS: u64 = 12_000;
        const PARTS: u64 = 36;
        let engine = PoSEngine::new(PoSConfig::default(), None);
        for part in 1..=8u64 {
            let address = Address::from([u8::try_from(part).unwrap(); 32]);
            let threshold = engine.calculate_threshold_for_round(part * 10_000, PARTS * 10_000, 0);
            let won = (0..TURNS)
                .filter(|turn| {
                    let reveal: [u8; 32] = Sha3_256::digest(turn.to_le_bytes()).into();
                    let draw = eligibility_output(&address.0, &[7; 32], &reveal, 45_261, *turn);
                    engine.meets_threshold(&draw, threshold)
                })
                .count() as u64;
            let expected = TURNS * part / PARTS;
            // Five standard deviations of a binomial count, squared.
            let off = won.abs_diff(expected);
            assert!(
                off * off <= 25 * expected,
                "{part} of {PARTS} parts: {won} turns, {expected} expected"
            );
        }
    }

    #[test]
    fn test_double_sign_detection() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let alice = KeyPair::generate().unwrap();
        let alice_addr = Address::from(alice.public_key_bytes());

        let mut block1 = Block::new(10, "prev".into(), vec![]);
        block1.producer = Some(alice_addr);
        block1.hash = "hash1".to_string();
        sign_and_seal(&mut block1, &alice);

        let mut block2 = Block::new(10, "prev".into(), vec![]);
        block2.timestamp += 1000;
        block2.producer = Some(alice_addr);
        block2.hash = "hash2".to_string();
        sign_and_seal(&mut block2, &alice);

        engine.record_block(&block1, None).unwrap();
        engine.record_block(&block2, None).unwrap();

        assert_eq!(engine.slashing_evidence.read().unwrap().len(), 1);
        let evidence = engine.slashing_evidence.read().unwrap()[0].clone();
        assert_eq!(evidence.header1.index, 10u64);
        assert!(engine.verify_evidence(&evidence));
    }

    /// A sealed rival block seen on the receive path (it never commits) must
    /// still produce double-sign evidence. A block without a seal proves
    /// nothing, and an identity signature that is none stays out of the
    /// evidence.
    #[test]
    fn observe_received_block_turns_a_sealed_rival_into_evidence() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let alice = KeyPair::generate().unwrap();

        let mut committed = Block::new(10, "prev".into(), vec![]);
        sign_and_seal(&mut committed, &alice);
        engine.record_block(&committed, None).unwrap();

        // The same block again is not a rival.
        engine.observe_received_block(&committed).unwrap();
        assert!(engine.slashing_evidence.read().unwrap().is_empty());

        // A rival with nothing but the identity signature is refused and adds
        // nothing.
        let mut unsealed = Block::new(10, "prev".into(), vec![]);
        unsealed.timestamp += 2000;
        unsealed.sign(&alice);
        assert!(engine.observe_received_block(&unsealed).is_err());
        assert!(engine.slashing_evidence.read().unwrap().is_empty());

        // A chain that closed Ed25519 carries no identity signature, and a
        // relay can put anything in its place: the seal is the proof.
        let mut rival = Block::new(10, "prev".into(), vec![]);
        rival.timestamp += 1000;
        sign_and_seal(&mut rival, &alice);
        rival.signature = Some(vec![0u8; 64]);
        engine.observe_received_block(&rival).unwrap();
        rival.signature = None;
        engine.observe_received_block(&rival).unwrap();
        let pool = engine.slashing_evidence.read().unwrap().clone();
        assert_eq!(pool.len(), 1, "one rival gives one evidence record");
        assert!(engine.verify_evidence(&pool[0]));
        assert!(pool[0].signature2.is_empty());
    }

    /// Two machines with one key can both lose the height to another producer.
    /// Neither block is ever committed here, and the pair is the proof.
    #[test]
    fn two_rivals_are_evidence_when_neither_is_committed() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let alice = KeyPair::generate().unwrap();
        let rival = |delay: u128| {
            let mut block = Block::new(10, "prev".into(), vec![]);
            block.timestamp = 1_000 + delay;
            sign_and_seal(&mut block, &alice);
            block
        };
        engine.observe_received_block(&rival(0)).unwrap();
        engine.observe_received_block(&rival(0)).unwrap();
        assert!(engine.slashing_evidence.read().unwrap().is_empty());
        engine.observe_received_block(&rival(1)).unwrap();
        let pool = engine.slashing_evidence.read().unwrap().clone();
        assert_eq!(pool.len(), 1);
        assert!(engine.verify_evidence(&pool[0]));
    }

    /// The last block of an epoch can come as a rival first and win its height
    /// later. Its checkpoint is parked then, and its record is kept on disk.
    #[test]
    fn a_rival_that_wins_its_height_is_recorded_like_any_block() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::persistence::db::Storage::new(dir.path().to_str().unwrap()).unwrap();
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let mut block = Block::new(engine.config.epoch_length, "prev".into(), vec![]);
        sign_and_seal(&mut block, &KeyPair::generate().unwrap());
        engine.observe_received_block(&block).unwrap();
        engine.record_block(&block, Some(&storage)).unwrap();
        let parked = engine.pending_checkpoints.read().unwrap().clone();
        assert_eq!(parked.len(), 1);
        assert_eq!(parked[0].block_hash, block.hash);
        assert_eq!(storage.load_all_seen_blocks().unwrap().len(), 1);
    }

    /// However many rival blocks one producer signs, the pool keeps one pair
    /// of them: the first slashes it, and nothing is slashed twice. Another
    /// producer has a place of its own.
    #[test]
    fn a_producer_of_many_rivals_takes_one_place_in_the_pool() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let signed = |keys: &KeyPair, index: u64, delay: u128| {
            let mut block = Block::new(index, "prev".into(), vec![]);
            block.timestamp = 1_000 + delay;
            sign_and_seal(&mut block, keys);
            block
        };
        let (alice, bob) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        for keys in [&alice, &bob] {
            for index in [10, 11] {
                engine.record_block(&signed(keys, index, 0), None).unwrap();
                for delay in 1..20 {
                    engine
                        .observe_received_block(&signed(keys, index, delay))
                        .unwrap();
                }
                // The same conflict found while committing a block.
                engine.record_block(&signed(keys, index, 50), None).unwrap();
            }
        }
        let pool = engine.slashing_evidence.read().unwrap().clone();
        assert_eq!(pool.len(), 2);
        assert_ne!(pool[0].header1.producer, pool[1].header1.producer);
        assert!(pool.iter().all(|evidence| engine.verify_evidence(evidence)));
    }

    /// An unsigned block must fail on the cheap signature check,
    /// before the validator set hash does BLS and PQ work for every validator.
    #[test]
    fn unsigned_block_fails_before_the_validator_set_hash() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let alice = KeyPair::generate().unwrap();
        let alice_addr = Address::from(alice.public_key_bytes());
        let mut state = AccountState::new();
        state.add_validator(alice_addr, 1_000_000);

        let genesis = Block::genesis();
        let mut block = Block::new(1, genesis.hash.clone(), vec![]);
        block.epoch = 0;
        block.slot = 1;
        block.producer = Some(alice_addr);
        block.hash = block.calculate_hash();

        let error = engine
            .validate_block(&block, &[genesis], &state)
            .unwrap_err();
        assert!(
            error.0.contains("Invalid block signature"),
            "unexpected error: {}",
            error.0
        );
    }

    /// The memory map of seen blocks was pruned to two epochs, but
    /// the SEEN records on disk stayed forever and were all loaded at start.
    #[test]
    fn pruning_seen_blocks_also_removes_the_persisted_records() {
        let config = PoSConfig {
            epoch_length: 4,
            ..PoSConfig::default()
        };
        let engine = PoSEngine::new(config, None);
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::persistence::db::Storage::new(dir.path().to_str().unwrap()).unwrap();
        let alice = KeyPair::generate().unwrap();

        let mut old = Block::new(1, "prev".into(), vec![]);
        old.sign(&alice);
        engine.record_block(&old, Some(&storage)).unwrap();
        assert_eq!(storage.load_all_seen_blocks().unwrap().len(), 1);

        let mut recent = Block::new(21, "prev".into(), vec![]);
        recent.sign(&alice);
        engine.record_block(&recent, Some(&storage)).unwrap();

        let on_disk = storage.load_all_seen_blocks().unwrap();
        assert_eq!(on_disk.len(), 1, "the record for height 1 must be gone");
        assert!(on_disk.keys().all(|(_, slot)| *slot == 21));
    }

    /// A node that is not the leader for the slot drops the block it
    /// tried to build. The evidence in the pool must stay in the pool then.
    #[test]
    fn failed_block_preview_keeps_the_evidence_pool() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let alice = KeyPair::generate().unwrap();
        let mut first = Block::new(10, "prev".into(), vec![]);
        sign_and_seal(&mut first, &alice);
        engine.record_block(&first, None).unwrap();
        let mut rival = Block::new(10, "prev".into(), vec![]);
        rival.timestamp += 1000;
        sign_and_seal(&mut rival, &alice);
        engine.observe_received_block(&rival).unwrap();
        assert_eq!(engine.slashing_evidence.read().unwrap().len(), 1);

        let genesis = Block::genesis();
        let mut candidate = Block::new(1, genesis.hash.clone(), vec![]);
        let result =
            engine.preview_block_with_chain(&mut candidate, &AccountState::new(), &[genesis]);
        assert!(result.is_err(), "no validator is active, so no leader");
        assert_eq!(
            engine.slashing_evidence.read().unwrap().len(),
            1,
            "a dropped block must not consume the evidence pool"
        );
    }

    #[test]
    fn empty_validator_error_message_has_no_extra_spaces() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let genesis = Block::genesis();
        let mut candidate = Block::new(1, genesis.hash.clone(), vec![]);
        let error = engine
            .preview_block_with_chain(&mut candidate, &AccountState::new(), &[genesis])
            .unwrap_err();
        assert_eq!(
            error.0,
            "No active validators - PoS block production requires at least one consensus-ready validator. Bootstrap via genesis validator set or RegisterConsensusKeys transaction."
        );
        assert!(!error.0.contains("  "), "message has extra spaces");
    }

    /// A block below the local checkpoint is part of every candidate
    /// chain that honours it. `validate_block` must not reject it for that
    /// reason, or `try_reorg` and `is_valid` fail on block 1.
    #[test]
    fn validate_block_does_not_reject_blocks_below_the_checkpoint() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        engine
            .add_checkpoint(&Block::new(10, "prev".into(), vec![]), None)
            .unwrap();
        let mut block = Block::new(5, "prev".into(), vec![]);
        block.hash = block.calculate_hash();
        let error = engine
            .validate_block(&block, &[], &AccountState::new())
            .unwrap_err();
        assert!(
            !error.0.contains("checkpoint"),
            "unexpected checkpoint rejection: {}",
            error.0
        );
    }

    #[test]
    fn poisoned_checkpoint_lock_fails_closed_for_fork_choice() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let mut checkpoint = Block::new(10, "checkpoint-parent".into(), vec![]);
        checkpoint.hash = String::from("canonical-checkpoint");
        engine
            .add_checkpoint(&checkpoint, None)
            .expect("record checkpoint");

        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = engine.checkpoints.write().expect("checkpoint lock");
            panic!("poison checkpoint lock");
        }));
        assert!(poisoned.is_err(), "fixture must poison the checkpoint lock");

        let mut fork = Block::new(10, "fork-parent".into(), vec![]);
        fork.hash = String::from("conflicting-checkpoint");
        let candidate = [fork];
        assert!(!engine.chain_honours_checkpoint(&candidate));
        assert_eq!(engine.fork_choice_score(&candidate), 0);
    }

    #[test]
    fn empty_validator_set_rejects_unsigned_remote_block() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let state = AccountState::new();
        let genesis = Block::genesis();
        let mut block = Block::new(1, genesis.hash.clone(), vec![]);
        block.epoch = 0;
        block.slot = 1;
        block.hash = block.calculate_hash();

        let error = engine
            .validate_block(&block, &[genesis], &state)
            .unwrap_err();
        assert!(error.0.contains("No active consensus-ready validators"));
    }

    #[test]
    fn test_minimum_stake() {
        let mut state = AccountState::new();
        let alice = KeyPair::generate().unwrap();
        let alice_addr = Address::from(alice.public_key_bytes());
        state.add_balance(&alice_addr, 2000);

        let config = PoSConfig {
            min_stake: 1000,
            ..Default::default()
        };
        let engine = PoSEngine::new(config, None);

        let tx = create_stake_tx(&alice, 500, 1);
        Executor::apply_transaction(&mut state, &tx).unwrap();

        assert!(!engine.is_validator(&alice_addr, &state));

        let tx2 = create_stake_tx(&alice, 500, 2);
        Executor::apply_transaction(&mut state, &tx2).unwrap();

        // User-approved policy: stake can exist before the validator completes
        // Its consensus key ceremony, but the validator stays bonded/inactive
        // Until VRF + BLS + PoP + PQ are present.
        assert!(!engine.is_validator(&alice_addr, &state));
        let validator = state.get_validator_mut(&alice_addr).unwrap();
        validator.bls_public_key = vec![4, 5, 6];
        validator.pop_signature = vec![7, 8, 9];
        validator.lane_key = vec![10, 11, 12];
        validator.active = validator.is_consensus_ready();

        assert!(engine.is_validator(&alice_addr, &state));
    }

    fn synthetic_pos_chain(epoch_length: u64, epoch_count: u64) -> Vec<Block> {
        let chain_id = crate::core::transaction::DEFAULT_CHAIN_ID;
        let mut chain = vec![Block::genesis()];
        let block_count = epoch_length * epoch_count;
        for height in 1..block_count {
            let previous_hash = chain.last().unwrap().hash.clone();
            let mut block = Block::new_with_chain_id(height, previous_hash, vec![], chain_id);
            block.producer = Some(Address::from([height as u8; 32]));
            block.domain_digest = vec![height as u8; 32];
            block.domain_witness = vec![height as u8; 64];
            block.hcle_reveal = [height as u8; 32];
            block.hash = block.calculate_hash();
            chain.push(block);
        }
        chain
    }

    /// A zero `epoch_length` is a configuration error, not a reason to divide
    /// by zero on the first block that arrives.
    #[test]
    fn zero_epoch_length_is_refused_not_panicked() {
        let engine = PoSEngine::new(
            PoSConfig {
                epoch_length: 0,
                ..Default::default()
            },
            None,
        );
        let chain = synthetic_pos_chain(4, 1);
        let state = AccountState::new();
        let block = chain[1].clone();

        let err = engine
            .validate_block(&block, &chain[..1], &state)
            .expect_err("validation must refuse a zero epoch length");
        assert!(err.0.contains("epoch length"), "{err:?}");
        let err = engine
            .record_block(&block, None)
            .expect_err("recording must refuse a zero epoch length");
        assert!(err.0.contains("epoch length"), "{err:?}");
    }

    #[test]
    fn replay_derived_randomness_resists_header_grinding_and_xor_cancellation() {
        let config = PoSConfig {
            epoch_length: 4,
            ..Default::default()
        };
        let engine = PoSEngine::new(config.clone(), None);
        let chain = synthetic_pos_chain(config.epoch_length, 2);
        let chain_id = crate::core::transaction::DEFAULT_CHAIN_ID;
        let baseline = engine
            .epoch_randomness_from_chain(chain_id, 2, &chain)
            .unwrap();

        let mut header_variant = chain.clone();
        header_variant[1].timestamp = header_variant[1].timestamp.saturating_add(999);
        header_variant[1].tx_root = "grindable transaction ordering".into();
        header_variant[1].hash = "grindable header hash".into();
        // The election proof fields are the producer's to choose as well;
        // only the HCLE reveal, fixed by its committed chain, is read.
        header_variant[1].domain_digest = vec![0xAB; 32];
        header_variant[1].domain_witness = vec![0xCD; 64];
        assert_eq!(
            engine
                .epoch_randomness_from_chain(chain_id, 2, &header_variant)
                .unwrap(),
            baseline
        );

        // The two transcripts below have the same byte-wise XOR (1^2 == 4^7),
        // but their ordered HCLE reveals must produce different randomness.
        let mut same_xor_variant = chain;
        same_xor_variant[1].hcle_reveal = [4; 32];
        same_xor_variant[2].hcle_reveal = [7; 32];
        assert_ne!(
            engine
                .epoch_randomness_from_chain(chain_id, 2, &same_xor_variant)
                .unwrap(),
            baseline
        );
    }

    #[test]
    fn replay_derived_randomness_is_stable_across_restart_and_ignores_recent_epoch() {
        let config = PoSConfig {
            epoch_length: 4,
            ..Default::default()
        };
        let chain_id = crate::core::transaction::DEFAULT_CHAIN_ID;
        let chain = synthetic_pos_chain(config.epoch_length, 2);
        let before_restart = PoSEngine::new(config.clone(), None)
            .calculate_seed_with_chain(chain_id, 2, 8, 0, &chain)
            .unwrap();
        let after_restart = PoSEngine::new(config.clone(), None)
            .calculate_seed_with_chain(chain_id, 2, 8, 0, &chain)
            .unwrap();
        assert_eq!(before_restart, after_restart);

        let mut recent_epoch_variant = chain;
        for block in &mut recent_epoch_variant[4..8] {
            block.hcle_reveal = [0xEE; 32];
            block.hash = format!("alternate-recent-epoch-{}", block.index);
        }
        assert_eq!(
            PoSEngine::new(config, None)
                .calculate_seed_with_chain(chain_id, 2, 8, 0, &recent_epoch_variant)
                .unwrap(),
            before_restart
        );
    }

    /// F-184/185/186: the consensus penalty constants are integer
    /// fixed-point, not f64 expressions. removed the never-read
    /// `PoSConfig` knobs this used to assert on; the live constants are the
    /// `RegistryParams` slash ratios, which are what is pinned now.
    #[test]
    fn pos_default_fixed_point_constants_are_exact_integers() {
        use crate::core::chain_config::FIXED_POINT_SCALE;
        let params = crate::registry::params::RegistryParams::default();
        assert_eq!(params.double_sign_slash_ratio_fixed, FIXED_POINT_SCALE / 2);
        assert_eq!(params.liveness_slash_ratio_fixed, FIXED_POINT_SCALE / 100);
        assert_eq!(params.malicious_slash_ratio_fixed, FIXED_POINT_SCALE);
    }
    /// The election bar does not move with the round.
    ///
    /// It used to: the threshold was multiplied by `round + 1`, and the round
    /// is a header field the winning producer chooses, so a validator holding
    /// 1/17 of the bond could claim the widest round in the same second and be
    /// guaranteed a block in every slot (up to 17x its stake share). The round
    /// term still re-rolls the seed; it no longer widens the bar.
    #[test]
    fn pos_threshold_is_round_independent() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let base = engine.calculate_leadership_threshold(1_000, 4_000);
        for round in [0, 1, 2, MAX_LEADER_ROUNDS] {
            assert_eq!(
                engine.calculate_threshold_for_round(1_000, 4_000, round),
                base,
                "round {round} must not widen the election threshold"
            );
        }
        // Stake proportional, as it always was at round 0 (integer division
        // truncates, so the double share lands within one unit of 2x).
        let double = engine.calculate_leadership_threshold(2_000, 4_000);
        assert!(
            double.abs_diff(base.saturating_mul(2)) <= 1,
            "the threshold is still linear in the stake share: {double} vs 2x {base}"
        );
        // The stake share a producer would need to win EVERY round if the
        // barrier had widened is no longer enough for one extra draw.
        let small = engine.calculate_leadership_threshold(1_000, 17_000);
        assert!(
            small < engine.calculate_leadership_threshold(17_000, 17_000),
            "a 1/17 holder is not a certainty; it is a 1/17 chance"
        );
    }

    /// A height has one block leaf of a lane A key, so no honest producer
    /// seals it twice: not in a later round, and not on another parent after
    /// its block was orphaned. Whoever does pays for it. Blocks without a
    /// seal prove nothing, and the later one is the one to remember.
    #[test]
    fn two_seals_at_one_height_are_a_double_sign_in_any_round_on_any_parent() {
        let alice = KeyPair::generate().unwrap();
        let block = |parent: &str, round: u64, sealed: bool| {
            let mut block = Block::new(10, parent.into(), vec![]);
            block.nonce = round;
            block.timestamp = 1_000 + 3_000 * u128::from(round);
            sign_and_seal(&mut block, &alice);
            if !sealed {
                block.seal.clear();
            }
            block
        };
        let first = block("parent-a", 0, true);
        for rival in [block("parent-a", 1, true), block("parent-b", 1, true)] {
            for committed in [false, true] {
                let engine = PoSEngine::new(PoSConfig::default(), None);
                engine.record_block(&first, None).unwrap();
                if committed {
                    engine.record_block(&rival, None).unwrap();
                } else {
                    engine.observe_received_block(&rival).unwrap();
                }
                let pool = engine.slashing_evidence.read().unwrap().clone();
                assert_eq!(pool.len(), 1);
                assert!(slashing_evidence_is_valid(&pool[0]));
                let seen = engine.seen_blocks.read().unwrap();
                let (kept, _) = seen.values().next().unwrap();
                assert_eq!(kept.hash, first.hash, "the first header is the proof");
            }
        }
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let later = block("parent-b", 1, false);
        engine
            .record_block(&block("parent-a", 0, false), None)
            .unwrap();
        engine.record_block(&later, None).unwrap();
        assert!(engine.slashing_evidence.read().unwrap().is_empty());
        let seen = engine.seen_blocks.read().unwrap();
        assert_eq!(seen.values().next().unwrap().0.hash, later.hash);
    }

    /// A validator whose database came back from a backup is at an older
    /// height than its last seal, and neither its chain nor its new process
    /// knows of that seal. The mark beside the key file does.
    #[test]
    fn a_validator_restored_from_a_backup_seals_no_height_twice() {
        use crate::consensus::ldf::leaf_mark::LeafMark;
        use crate::consensus::ldf::sig::{Lane, LaneRole, LaneSigner};

        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("validator.key");
        let keys = ValidatorKeys::generate().unwrap();
        let start = || {
            PoSEngine::new(PoSConfig::default(), Some(keys.clone()))
                .with_lane_a_signer(LaneSigner::budl_test([1; 32], 1).unwrap())
                .with_lane_a_mark(LeafMark::beside(&key_file).unwrap())
        };
        let seal = |engine: &PoSEngine, height, message: &[u8]| {
            engine.lane_sign(Lane::A, LaneRole::Block, 45_261, height, message)
        };
        let engine = start();
        seal(&engine, 3, b"the block the network has").unwrap();
        drop(engine);
        let restored = start();
        for height in [2, 3] {
            let refused = seal(&restored, height, b"another block").unwrap_err();
            assert!(refused.contains("may have signed before"), "{refused}");
        }
        seal(&restored, 4, b"the next block").unwrap();
    }

    /// The build below waits on a gate the test holds shut: a derivation
    /// that ran on the caller would never return, and every poll returns at
    /// once instead. Once the gate opens the result arrives on a later poll.
    #[test]
    fn an_off_loop_derivation_never_holds_its_caller_and_hands_over_its_result() {
        let mut deriving = OffLoopDerivation::<u8, u32>::new();
        let (open, gate) = std::sync::mpsc::channel::<()>();
        let asked = std::time::Instant::now();
        let first = deriving.poll_or_start(1, move || {
            let _ = gate.recv();
            Ok(7)
        });
        assert_eq!(first, Err(STILL_DERIVING.to_string()));
        let again = deriving.poll_or_start(1, || Err("a second thread for one key".into()));
        assert_eq!(again, Err(STILL_DERIVING.to_string()));
        assert!(
            asked.elapsed() < std::time::Duration::from_secs(1),
            "the caller waited {:?} on a build it does not run",
            asked.elapsed()
        );
        open.send(()).expect("the build thread waits on the gate");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match deriving.poll_or_start(1, || Err("a second thread for one key".into())) {
                Ok(value) => {
                    assert_eq!(value, 7);
                    break;
                }
                Err(e) => {
                    assert_eq!(e, STILL_DERIVING);
                    assert!(std::time::Instant::now() < deadline, "no result after 30 s");
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        }
        assert!(deriving.running.is_none(), "a delivered result is not kept");
    }

    /// A request for another key abandons the earlier derivation, and a
    /// failed one is reported once and started again on the next request.
    #[test]
    fn an_off_loop_derivation_follows_the_latest_request_and_retries_a_failure() {
        fn settle(deriving: &mut OffLoopDerivation<u8, u32>, want: u8) -> Result<u32, String> {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                match deriving.poll_or_start(want, || Err("restarted".into())) {
                    Err(e) if e == STILL_DERIVING => {
                        assert!(std::time::Instant::now() < deadline, "no result after 30 s");
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    done => return done,
                }
            }
        }
        let mut deriving = OffLoopDerivation::<u8, u32>::new();
        let (_held, gate) = std::sync::mpsc::channel::<()>();
        let _ = deriving.poll_or_start(1, move || {
            let _ = gate.recv();
            Ok(1)
        });
        let _ = deriving.poll_or_start(2, || Ok(2));
        assert_eq!(settle(&mut deriving, 2), Ok(2));
        let _ = deriving.poll_or_start(3, || Err("no lane seed".into()));
        assert_eq!(settle(&mut deriving, 3), Err("no lane seed".into()));
        let _ = deriving.poll_or_start(3, || Ok(3));
        assert_eq!(settle(&mut deriving, 3), Ok(3));
    }

    /// The production row (testnet and mainnet) is the one derived off the
    /// event loop; the sixteen-key test row of every other chain is
    /// derived in place, so a devnet signs at its first checkpoint.
    #[test]
    fn the_production_lane_a_row_is_derived_off_the_event_loop() {
        use crate::consensus::ldf::sig::LaneKey;
        use crate::core::chain_config::Network;
        use budlum_budl::lms::{LmotsType, LmsHeight, LmsPublicKey};
        let lms = |height| LaneKey::Lms {
            public_key: LmsPublicKey {
                height,
                ots: LmotsType::W8,
                identifier: [1; 16],
                root: [2; 32],
            }
            .to_bytes()
            .to_vec(),
            era_start: 0,
        };
        for network in [Network::Testnet, Network::Mainnet] {
            let chain_id = network.chain_id().value();
            let era_start = 1 << 16;
            for want in [
                LaneAWant::Canonical(chain_id),
                LaneAWant::Era {
                    chain_id,
                    era_start,
                },
                LaneAWant::EraStandby {
                    chain_id,
                    era_start,
                },
                // The standby takes over in one block: its tree was once
                // derived where the chain is held.
                LaneAWant::Registered(lms(LmsHeight::H20), None),
            ] {
                assert!(want.is_heavy(), "{want:?}");
            }
        }
        let devnet = Network::Devnet.chain_id().value();
        assert!(!LaneAWant::Canonical(devnet).is_heavy());
        assert!(!LaneAWant::Registered(lms(LmsHeight::H5), None).is_heavy());
    }

    /// The next era's key is derived once: a running or a finished derivation
    /// serves every later plan that still takes its start.
    #[test]
    fn a_next_era_in_the_making_outlives_a_plan_that_moves() {
        use crate::consensus::ldf::lane_era::EraPlan;
        let plan = |start, usable| EraPlan { start, usable };
        let testnet = 45_261;
        let first = LaneAWant::era_under(None, testnet, &plan(100, 41..=180));
        assert_eq!(
            first,
            LaneAWant::Era {
                chain_id: testnet,
                era_start: 100
            }
        );
        let kept = LaneAWant::era_under(Some(&first), testnet, &plan(150, 91..=230));
        assert_eq!(kept, first);
        let next = LaneAWant::era_under(Some(&first), testnet, &plan(200, 101..=280));
        assert_eq!(
            next,
            LaneAWant::Era {
                chain_id: testnet,
                era_start: 200
            }
        );

        let engine = PoSEngine::new(
            PoSConfig::default(),
            Some(ValidatorKeys::generate().unwrap()),
        );
        let made = |start, usable| {
            let (key, standby) = engine
                .lane_a_handover_keys(45_262, &plan(start, usable))
                .expect("the test row is derived in place");
            // The standby comes for the same era, on a tree of its own.
            let standby = standby.expect("the standby goes with the key");
            assert_eq!(standby.era_start(), key.era_start());
            assert_ne!(standby.lane(), key.lane());
            key.era_start()
        };
        assert_eq!(made(10, 5..=20), 10);
        assert_eq!(made(11, 6..=20), 10, "the key that is there is used");
        assert_eq!(made(15, 11..=30), 15, "its start has passed");
    }

    /// A testnet validator pointing its signer at the key the chain holds
    /// for it is answered at once while that signer is derived. This is
    /// the path the first checkpoint takes (`prepare_lane_a`): it derived a
    /// `2^16`-key tree in place, about 20 seconds on one idle core, with
    /// the chain locked. The test starts one derivation thread and leaves
    /// it to run out.
    #[test]
    fn a_testnet_lane_a_signer_is_never_derived_on_the_caller() {
        use crate::consensus::ldf::sig::{budl_param, BudlRow, LaneKey};
        let keys = ValidatorKeys::generate().unwrap();
        // The identifier is the seed's own: a foreign one is refused before
        // the tree is derived, and the answer would race the calls below.
        let param = budl_param(keys.lane_seed.as_ref().expect("a generated lane seed"));
        let engine = PoSEngine::new(PoSConfig::default(), Some(keys));
        let registered = LaneKey::Budl {
            row: BudlRow::L5W8,
            param,
            root: [3; 32],
            window: 1,
            era_start: 0,
        };
        let asked = std::time::Instant::now();
        for _ in 0..3 {
            assert_eq!(
                engine.sync_lane_a(&registered, None),
                Err(STILL_DERIVING.to_string())
            );
        }
        assert!(
            asked.elapsed() < std::time::Duration::from_secs(2),
            "the caller waited {:?} for a lane A tree",
            asked.elapsed()
        );
    }
}
