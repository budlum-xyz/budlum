//! The delay ladder, and the `PoH` domain engine built on it.
//!
//! # The delay ladder
//!
//! The ladder is the work lane's sequential core: consecutive SHA-256 calls
//! that cannot be shortened. Its state is a counter `i` and a 32-byte value
//! `v`.
//!
//! * **Tick:** `v := SHA-256(len || "BDLM_DELAY_TICK_V1" || v)`, `i += 1`.
//!   The input fits one compression block (51 bytes).
//! * **Absorb:** `v := SHA-256(len || "BDLM_DELAY_ABSORB_V1" || v || x)` for
//!   a 32-byte `x`, `i += 1`.
//! * **Seed:** `v0 := SHA-256(len || "BDLM_DELAY_SEED_V1" || chain_id ||
//!   genesis_hash)`, `i = 0`.
//! * **Per lock:** start at the parent lock's tip, absorb the sealed digest,
//!   then exactly [`LADDER_TICKS`] ticks. The lock carries
//!   [`LADDER_CHECKPOINTS`] evenly spaced intermediate values (the last is the
//!   end value), so a verifier recomputes the segments in parallel.
//! * **Determinism:** the same parent tip and the same sealed digest give the
//!   same end, whoever runs it. Neither the lock rank nor the signer enters
//!   the ladder.
//!
//! What it provides: evidence that commitments were ordered, a rewrite of
//! history costs sequential work proportional to the rewritten span, and a
//! counter independent of validator clocks. What it does not provide:
//! randomness (ladder values never enter the epoch seed: the tip depends on
//! block content, which a proposer can grind), Sybil resistance, succinct
//! verification, or a hard time guarantee against an attacker with faster
//! sequential hardware (the analysis assumes at most a 16x speed advantage,
//! an assumption to be measured).
//!
//! WIRING: the ladder functions are called from `src/ldf/` (block lock
//! production and verification) in this package.
//!
//! # The `PoH` domain engine
//!
//! A `PoH` domain orders its blocks with the same tick function: every step
//! is a ladder tick. Proposals bind their `(start_count, steps, end_hash)`
//! witness into the block's hash-covered `eligibility_proof` and `eligibility_output` fields
//! without mutating canonical state; `validate_block` fails closed unless the
//! witness verifies against a canonical checkpoint, and `record_block`
//! commits the verified transition once (idempotently).

use crate::consensus::split_resolver::{resolve_split_tie, SplitCandidate, SplitDecision};
use crate::consensus::{ConsensusEngine, ConsensusError};
use crate::core::account::AccountState;
use crate::core::block::Block;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::RwLock;

/// Domain tag of a tick.
const TAG_TICK: &[u8] = b"BDLM_DELAY_TICK_V1";
/// Domain tag of an absorb.
const TAG_ABSORB: &[u8] = b"BDLM_DELAY_ABSORB_V1";
/// Domain tag of the seed.
const TAG_SEED: &[u8] = b"BDLM_DELAY_SEED_V1";

/// Ticks per lock (testnet default, a lane parameter). The target is 100 to
/// 150 ms of sequential work per lock on the reference hardware; the real
/// value is set by measurement with [`calibrate`].
pub const LADDER_TICKS: u64 = 1 << 21;
/// Lower bound of [`LADDER_TICKS`] a decision may set.
pub const LADDER_TICKS_MIN: u64 = 1 << 16;
/// Upper bound of [`LADDER_TICKS`] a decision may set.
pub const LADDER_TICKS_MAX: u64 = 1 << 26;
/// Intermediate values per lock (testnet default, a lane parameter).
pub const LADDER_CHECKPOINTS: u64 = 16;
/// Lower bound of [`LADDER_CHECKPOINTS`].
pub const LADDER_CHECKPOINTS_MIN: u64 = 1;
/// Upper bound of [`LADDER_CHECKPOINTS`].
pub const LADDER_CHECKPOINTS_MAX: u64 = 256;

/// The ladder's state: a counter and a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LadderTip {
    /// The counter `i`.
    pub index: u64,
    /// The value `v`.
    pub value: [u8; 32],
}

/// One tick of the ladder value.
#[must_use]
pub fn ladder_tick(v: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([TAG_TICK.len() as u8]);
    hasher.update(TAG_TICK);
    hasher.update(v);
    hasher.finalize().into()
}

/// Absorb a 32-byte value into the ladder value.
#[must_use]
pub fn ladder_absorb(v: &[u8; 32], x: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([TAG_ABSORB.len() as u8]);
    hasher.update(TAG_ABSORB);
    hasher.update(v);
    hasher.update(x);
    hasher.finalize().into()
}

/// The ladder's starting tip for a chain.
#[must_use]
pub fn ladder_seed(chain_id: u64, genesis_hash: &[u8; 32]) -> LadderTip {
    let mut hasher = Sha256::new();
    hasher.update([TAG_SEED.len() as u8]);
    hasher.update(TAG_SEED);
    hasher.update(chain_id.to_be_bytes());
    hasher.update(genesis_hash);
    LadderTip {
        index: 0,
        value: hasher.finalize().into(),
    }
}

fn ticks(mut v: [u8; 32], n: u64) -> [u8; 32] {
    for _ in 0..n {
        v = ladder_tick(&v);
    }
    v
}

/// The ladder parameters a lock is run and checked under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LadderParams {
    /// Ticks per lock.
    pub ticks: u64,
    /// Intermediate values per lock; divides `ticks`.
    pub checkpoints: u64,
}

impl LadderParams {
    /// The testnet defaults.
    pub const DEFAULT: Self = Self {
        ticks: LADDER_TICKS,
        checkpoints: LADDER_CHECKPOINTS,
    };

    /// Whether the parameters are inside the bounds written in code and the
    /// checkpoints divide the ticks.
    #[must_use]
    pub const fn in_bounds(&self) -> bool {
        self.ticks >= LADDER_TICKS_MIN
            && self.ticks <= LADDER_TICKS_MAX
            && self.checkpoints >= LADDER_CHECKPOINTS_MIN
            && self.checkpoints <= LADDER_CHECKPOINTS_MAX
            && self.ticks.is_multiple_of(self.checkpoints)
    }

    const fn segment(&self) -> u64 {
        self.ticks / self.checkpoints
    }
}

/// One lock's ladder run: from the parent's tip, through one absorb of the
/// sealed digest, to the end tip, with the intermediate values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LadderRun {
    /// The parent lock's tip.
    pub start: LadderTip,
    /// The absorbed sealed digest.
    pub absorbed: [u8; 32],
    /// The intermediate values; the last equals `end.value`.
    pub checkpoints: Vec<[u8; 32]>,
    /// The end tip.
    pub end: LadderTip,
}

/// Why a ladder run did not verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LadderError {
    /// The parameters are outside their bounds.
    Params,
    /// The run carries the wrong number of intermediate values.
    CheckpointCount {
        /// What the parameters require.
        expected: u64,
        /// What the run carries.
        got: usize,
    },
    /// The end counter is not the start counter plus the absorb and the ticks.
    EndIndex,
    /// The last intermediate value is not the end value.
    EndValue,
    /// Segment `k` does not recompute.
    Segment(usize),
    /// The run starts from another tip than the parent's.
    WrongStart,
    /// The run absorbed another value than the sealed digest.
    WrongAbsorb,
}

impl std::fmt::Display for LadderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Params => write!(f, "ladder parameters outside their bounds"),
            Self::CheckpointCount { expected, got } => {
                write!(
                    f,
                    "ladder run carries {got} intermediate values, expected {expected}"
                )
            }
            Self::EndIndex => write!(f, "ladder end counter does not follow the start"),
            Self::EndValue => write!(f, "ladder end value is not the last intermediate value"),
            Self::Segment(k) => write!(f, "ladder segment {k} does not recompute"),
            Self::WrongStart => write!(f, "ladder run does not start at the parent tip"),
            Self::WrongAbsorb => write!(f, "ladder run did not absorb the sealed digest"),
        }
    }
}

impl std::error::Error for LadderError {}

/// Run the ladder for one lock.
///
/// # Errors
///
/// [`LadderError::Params`] for parameters outside their bounds.
pub fn run_ladder(
    params: &LadderParams,
    start: LadderTip,
    absorbed: [u8; 32],
) -> Result<LadderRun, LadderError> {
    if !params.in_bounds() {
        return Err(LadderError::Params);
    }
    let mut v = ladder_absorb(&start.value, &absorbed);
    let mut checkpoints = Vec::with_capacity(params.checkpoints as usize);
    for _ in 0..params.checkpoints {
        v = ticks(v, params.segment());
        checkpoints.push(v);
    }
    Ok(LadderRun {
        start,
        absorbed,
        checkpoints,
        end: LadderTip {
            index: start.index + 1 + params.ticks,
            value: v,
        },
    })
}

/// Verify a ladder run: counters, the absorb, and every segment, the
/// segments recomputed in parallel.
///
/// # Errors
///
/// The first [`LadderError`] found.
pub fn verify_ladder_run(params: &LadderParams, run: &LadderRun) -> Result<(), LadderError> {
    if !params.in_bounds() {
        return Err(LadderError::Params);
    }
    if run.checkpoints.len() as u64 != params.checkpoints {
        return Err(LadderError::CheckpointCount {
            expected: params.checkpoints,
            got: run.checkpoints.len(),
        });
    }
    let expected_end = run
        .start
        .index
        .checked_add(1)
        .and_then(|i| i.checked_add(params.ticks))
        .ok_or(LadderError::EndIndex)?;
    if run.end.index != expected_end {
        return Err(LadderError::EndIndex);
    }
    if run.checkpoints.last() != Some(&run.end.value) {
        return Err(LadderError::EndValue);
    }
    let first = ladder_absorb(&run.start.value, &run.absorbed);
    let segment = params.segment();
    let bad = (0..run.checkpoints.len()).into_par_iter().find_first(|&k| {
        let from = match k.checked_sub(1) {
            None => Some(first),
            Some(prev) => run.checkpoints.get(prev).copied(),
        };
        match (from, run.checkpoints.get(k)) {
            (Some(from), Some(end)) => ticks(from, segment) != *end,
            _ => true,
        }
    });
    match bad {
        Some(k) => Err(LadderError::Segment(k)),
        None => Ok(()),
    }
}

/// Verify a lock's ladder run against the parent tip and the sealed digest
/// the lock is bound to.
///
/// # Errors
///
/// [`LadderError::WrongStart`], [`LadderError::WrongAbsorb`], and the errors
/// of [`verify_ladder_run`].
pub fn verify_lock_ladder(
    params: &LadderParams,
    run: &LadderRun,
    parent_tip: &LadderTip,
    sealed_digest: &[u8; 32],
) -> Result<(), LadderError> {
    if run.start != *parent_tip {
        return Err(LadderError::WrongStart);
    }
    if run.absorbed != *sealed_digest {
        return Err(LadderError::WrongAbsorb);
    }
    verify_ladder_run(params, run)
}

/// The SHA-256 digest of a ladder run's start and end counters and values:
/// the field the lock message binds.
#[must_use]
pub fn ladder_span_digest(run: &LadderRun) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(run.start.index.to_be_bytes());
    hasher.update(run.start.value);
    hasher.update(run.end.index.to_be_bytes());
    hasher.update(run.end.value);
    hasher.finalize().into()
}

/// A calibration result: ticks per second on this machine and the
/// [`LADDER_TICKS`] value that puts a lock at `target_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Calibration {
    /// Ticks measured.
    pub ticks: u64,
    /// Wall-clock time in microseconds.
    pub micros: u64,
    /// Ticks per second.
    pub ticks_per_second: u64,
    /// Ticks for one lock at the target, rounded down to a power of two and
    /// clamped to the parameter bounds.
    pub suggested_ladder_ticks: u64,
}

/// Measure the tick rate over `sample_ticks` ticks and suggest the lock
/// length for `target_ms` of sequential work.
#[must_use]
pub fn calibrate(sample_ticks: u64, target_ms: u64) -> Calibration {
    let sample = sample_ticks.max(1);
    let began = std::time::Instant::now();
    let v = ticks([0u8; 32], sample);
    std::hint::black_box(v);
    let micros = u64::try_from(began.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .max(1);
    let ticks_per_second = sample.saturating_mul(1_000_000) / micros;
    let target = ticks_per_second.saturating_mul(target_ms) / 1_000;
    let mut suggested = LADDER_TICKS_MIN;
    while suggested.saturating_mul(2) <= target && suggested < LADDER_TICKS_MAX {
        suggested *= 2;
    }
    Calibration {
        ticks: sample,
        micros,
        ticks_per_second,
        suggested_ladder_ticks: suggested,
    }
}

/// Maximum hash iterations allowed in a single `PoH` verification call.
const MAX_POH_VERIFY_STEPS: u64 = 16_384;
const MAX_POH_CHECKPOINTS: usize = 4_096;
const POH_WITNESS_MAGIC: &[u8; 8] = b"BDLMPOH1";
const POH_WITNESS_LEN: usize = 8 + 8 + 8;

/// `PoH` configuration.
#[derive(Debug, Clone)]
pub struct PohConfig {
    /// Number of hash iterations per slot.
    pub hashes_per_slot: u64,
    /// Initial deterministic seed for step 0.
    pub seed: [u8; 32],
}

impl Default for PohConfig {
    fn default() -> Self {
        Self {
            hashes_per_slot: 4,
            seed: [0x42u8; 32],
        }
    }
}

/// `PoH` chain state: current digest and total step count.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PohState {
    current_hash: [u8; 32],
    hash_count: u64,
}

struct PohLedger {
    state: PohState,
    checkpoints: BTreeMap<u64, [u8; 32]>,
}

/// One `PoH` domain step: a ladder tick. The step index is the counter of
/// the ladder and does not enter the hash.
#[must_use]
fn poh_step(prev_hash: &[u8; 32], _step_index: u64) -> [u8; 32] {
    ladder_tick(prev_hash)
}

fn encode_poh_witness(start_count: u64, steps: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(POH_WITNESS_LEN);
    out.extend_from_slice(POH_WITNESS_MAGIC);
    out.extend_from_slice(&start_count.to_le_bytes());
    out.extend_from_slice(&steps.to_le_bytes());
    out
}

fn decode_poh_witness(block: &Block) -> Result<(u64, u64, [u8; 32]), ConsensusError> {
    if block.eligibility_proof.len() != POH_WITNESS_LEN || block.eligibility_output.len() != 32 {
        return Err(ConsensusError(
            "PoH block missing commitment-bound PoH witness".into(),
        ));
    }
    let Some(magic) = block.eligibility_proof.get(0..8) else {
        return Err(ConsensusError("PoH witness header truncated".into()));
    };
    if magic != POH_WITNESS_MAGIC {
        return Err(ConsensusError("PoH witness magic mismatch".into()));
    }
    let start_bytes: [u8; 8] = block
        .eligibility_proof
        .get(8..16)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConsensusError("PoH witness start_count truncated".into()))?;
    let step_bytes: [u8; 8] = block
        .eligibility_proof
        .get(16..24)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConsensusError("PoH witness steps truncated".into()))?;
    let end_hash: [u8; 32] = block
        .eligibility_output
        .as_slice()
        .try_into()
        .map_err(|_| ConsensusError("PoH witness end_hash must be 32 bytes".into()))?;
    Ok((
        u64::from_le_bytes(start_bytes),
        u64::from_le_bytes(step_bytes),
        end_hash,
    ))
}

/// Verify a bounded forward `PoH` hash sequence from `start_hash` at `start_count`.
#[must_use]
fn verify_poh_sequence(
    start_hash: &[u8; 32],
    start_count: u64,
    steps: u64,
    expected_end_hash: &[u8; 32],
) -> bool {
    if steps > MAX_POH_VERIFY_STEPS || start_count.checked_add(steps).is_none() {
        return false;
    }
    let mut current = *start_hash;
    for offset in 0..steps {
        current = poh_step(&current, start_count + offset);
    }
    current == *expected_end_hash
}

/// `PoH` engine: sequential hash chain with bounded checkpoint verification.
pub struct PohEngine {
    pub config: PohConfig,
    ledger: RwLock<PohLedger>,
}

impl PohEngine {
    /// Create a new `PoH` consensus engine seeded at step 0.
    #[must_use]
    pub fn new(config: PohConfig) -> Self {
        let seed = config.seed;
        let mut checkpoints = BTreeMap::new();
        checkpoints.insert(0, seed);
        Self {
            config,
            ledger: RwLock::new(PohLedger {
                state: PohState {
                    current_hash: seed,
                    hash_count: 0,
                },
                checkpoints,
            }),
        }
    }

    fn checkpoint_at(ledger: &PohLedger, target_count: u64) -> Option<[u8; 32]> {
        if target_count > ledger.state.hash_count {
            return None;
        }
        if let Some(&cached) = ledger.checkpoints.get(&target_count) {
            return Some(cached);
        }
        let (&anchor_count, &anchor_hash) =
            ledger.checkpoints.range(..=target_count).next_back()?;
        let steps = target_count.saturating_sub(anchor_count);
        if steps > MAX_POH_VERIFY_STEPS {
            return None;
        }
        let mut current = anchor_hash;
        for offset in 0..steps {
            current = poh_step(&current, anchor_count + offset);
        }
        Some(current)
    }

    fn prune_checkpoints(checkpoints: &mut BTreeMap<u64, [u8; 32]>) {
        while checkpoints.len() > MAX_POH_CHECKPOINTS {
            // Keep genesis checkpoint 0 when possible; evict oldest non-zero checkpoint.
            let evict_key = checkpoints.keys().copied().find(|&k| k != 0);
            if let Some(key) = evict_key {
                checkpoints.remove(&key);
            } else {
                break;
            }
        }
    }

    /// Advance the `PoH` clock by one tick.
    ///
    /// # Errors
    ///
    /// Returns an error if the internal lock is poisoned or the counter overflows.
    pub fn tick(&self) -> Result<[u8; 32], ConsensusError> {
        let mut ledger = self
            .ledger
            .write()
            .map_err(|_| ConsensusError("PoH state lock poisoned".into()))?;
        let next_count = ledger
            .state
            .hash_count
            .checked_add(1)
            .ok_or_else(|| ConsensusError("PoH hash counter overflow".into()))?;
        let next_hash = poh_step(&ledger.state.current_hash, ledger.state.hash_count);
        ledger.state.current_hash = next_hash;
        ledger.state.hash_count = next_count;
        ledger.checkpoints.insert(next_count, next_hash);
        Self::prune_checkpoints(&mut ledger.checkpoints);
        Ok(next_hash)
    }

    /// Verify that `hash` is the exact `PoH` digest at `expected_count`.
    #[must_use]
    pub fn verify_hash(&self, hash: &[u8; 32], expected_count: u64) -> bool {
        let Ok(ledger) = self.ledger.read() else {
            return false;
        };
        Self::checkpoint_at(&ledger, expected_count).is_some_and(|expected| expected == *hash)
    }

    fn verify_block_witness_against_ledger(
        &self,
        ledger: &PohLedger,
        block: &Block,
    ) -> Result<(u64, u64, [u8; 32]), ConsensusError> {
        let (start_count, steps, end_hash) = decode_poh_witness(block)?;
        let required_steps = self.config.hashes_per_slot.max(1);
        if steps < required_steps || steps > MAX_POH_VERIFY_STEPS {
            return Err(ConsensusError(format!(
                "PoH witness step count {steps} outside permitted range [{required_steps}, {MAX_POH_VERIFY_STEPS}]"
            )));
        }
        let Some(anchor_hash) = Self::checkpoint_at(ledger, start_count) else {
            return Err(ConsensusError(format!(
                "PoH witness start_count {start_count} cannot be anchored in canonical history (head={})",
                ledger.state.hash_count
            )));
        };
        if !verify_poh_sequence(&anchor_hash, start_count, steps, &end_hash) {
            return Err(ConsensusError(
                "PoH block witness hash chain verification failed".into(),
            ));
        }
        Ok((start_count, steps, end_hash))
    }

    #[cfg(test)]
    fn state(&self) -> PohState {
        self.ledger.read().map_or(
            PohState {
                current_hash: [0u8; 32],
                hash_count: 0,
            },
            |l| l.state.clone(),
        )
    }

    fn current_hash_count(&self) -> u64 {
        self.ledger.read().map_or(0, |l| l.state.hash_count)
    }
}

impl ConsensusEngine for PohEngine {
    fn prepare_block(
        &self,
        block: &mut Block,
        _state: &AccountState,
    ) -> Result<(), ConsensusError> {
        let steps = self.config.hashes_per_slot.max(1);
        if steps > MAX_POH_VERIFY_STEPS {
            return Err(ConsensusError(
                "PoH hashes_per_slot exceeds verification ceiling".into(),
            ));
        }
        // Snapshot canonical PoH head without mutating it; canonical state
        // advances once on commit in `record_block`.
        let (start_hash, start_count) = {
            let ledger = self
                .ledger
                .read()
                .map_err(|_| ConsensusError("PoH state lock poisoned".into()))?;
            (ledger.state.current_hash, ledger.state.hash_count)
        };
        start_count
            .checked_add(steps)
            .ok_or_else(|| ConsensusError("PoH hash counter overflow".into()))?;
        let mut end_hash = start_hash;
        for offset in 0..steps {
            end_hash = poh_step(&end_hash, start_count + offset);
        }
        block.eligibility_output = end_hash.to_vec();
        block.eligibility_proof = encode_poh_witness(start_count, steps);
        block.hash = block.calculate_hash();
        Ok(())
    }

    fn validate_block(
        &self,
        block: &Block,
        chain: &[Block],
        _state: &AccountState,
    ) -> Result<(), ConsensusError> {
        let calculated_hash = block.calculate_hash();
        if block.hash != calculated_hash {
            return Err(ConsensusError(format!(
                "Invalid PoH block hash. Calculated: {calculated_hash}, Existing: {}",
                block.hash
            )));
        }

        // Enforce strict contiguous block linkage and monotonic timestamps.
        if let Some(parent) = chain.last() {
            let expected_index = parent
                .index
                .checked_add(1)
                .ok_or_else(|| ConsensusError("PoH parent block index overflows u64".into()))?;
            if block.index != expected_index {
                return Err(ConsensusError(format!(
                    "PoH block index {} does not follow parent index {} (expected {expected_index})",
                    block.index, parent.index
                )));
            }
            if block.previous_hash != parent.hash {
                return Err(ConsensusError(format!(
                    "PoH block previous_hash {} does not match parent hash {}",
                    block.previous_hash, parent.hash
                )));
            }
            if block.timestamp < parent.timestamp {
                return Err(ConsensusError(format!(
                    "PoH block timestamp {} regresses below parent timestamp {}",
                    block.timestamp, parent.timestamp
                )));
            }
        }

        let ledger = self
            .ledger
            .read()
            .map_err(|_| ConsensusError("PoH state lock poisoned".into()))?;
        let (start_count, _steps, _end_hash) =
            self.verify_block_witness_against_ledger(&ledger, block)?;

        // Prevent replaying or skipping PoH steps on every child block:
        // - block 1 above genesis (`parent.index == 0`) must start at count 0;
        // - every subsequent block (`parent.index > 0`) must continue directly
        //   from the parent's exact `(end_count, end_hash)`.
        if let Some(parent) = chain.last() {
            if parent.index == 0 {
                if start_count != 0 {
                    return Err(ConsensusError(format!(
                        "PoH height-1 block start_count {start_count} must anchor at genesis count 0"
                    )));
                }
            } else {
                let (parent_start, parent_steps, parent_end_hash) = decode_poh_witness(parent)?;
                let expected_start = parent_start
                    .checked_add(parent_steps)
                    .ok_or_else(|| ConsensusError("Parent PoH hash counter overflow".into()))?;
                if start_count != expected_start {
                    return Err(ConsensusError(format!(
                        "PoH witness start_count {start_count} does not continue parent end_count {expected_start}"
                    )));
                }
                let Some(anchor_hash) = Self::checkpoint_at(&ledger, start_count) else {
                    return Err(ConsensusError(
                        "PoH witness anchor missing for parent continuation".into(),
                    ));
                };
                if anchor_hash != parent_end_hash {
                    return Err(ConsensusError(
                        "PoH witness anchor hash does not match parent end hash".into(),
                    ));
                }
            }
        }

        Ok(())
    }

    fn record_block(
        &self,
        block: &Block,
        _storage: Option<&crate::persistence::db::Storage>,
    ) -> Result<(), ConsensusError> {
        let mut ledger = self
            .ledger
            .write()
            .map_err(|_| ConsensusError("PoH state lock poisoned".into()))?;
        let (start_count, steps, end_hash) =
            self.verify_block_witness_against_ledger(&ledger, block)?;
        let end_count = start_count
            .checked_add(steps)
            .ok_or_else(|| ConsensusError("PoH hash counter overflow".into()))?;

        // Idempotent commit: re-recording an already-committed PoH transition
        // verifies consistency and does not double-advance canonical state.
        if end_count <= ledger.state.hash_count {
            let Some(existing) = Self::checkpoint_at(&ledger, end_count) else {
                return Err(ConsensusError(
                    "PoH canonical history missing committed checkpoint".into(),
                ));
            };
            if existing != end_hash {
                return Err(ConsensusError(
                    "PoH witness conflicts with committed canonical checkpoint".into(),
                ));
            }
            return Ok(());
        }

        // Refuse partial-overlap forks (`start_count < head < end_count`) and
        // unanchored gaps (`start_count > head`) so canonical PoH checkpoints
        // can never be overwritten or rolled across a fork boundary.
        if start_count != ledger.state.hash_count {
            return Err(ConsensusError(format!(
                "PoH commit start_count {start_count} does not continue canonical head {} (end_count={end_count})",
                ledger.state.hash_count
            )));
        }

        let Some(anchor_hash) = Self::checkpoint_at(&ledger, start_count) else {
            return Err(ConsensusError(
                "PoH witness anchor unavailable during commit".into(),
            ));
        };
        let mut current = anchor_hash;
        for offset in 0..steps {
            current = poh_step(&current, start_count + offset);
            ledger.checkpoints.insert(start_count + offset + 1, current);
        }
        ledger.state.current_hash = end_hash;
        ledger.state.hash_count = end_count;
        Self::prune_checkpoints(&mut ledger.checkpoints);
        Ok(())
    }

    fn consensus_type(&self) -> &'static str {
        "PoH"
    }

    fn info(&self) -> String {
        format!(
            "PoH (hash_count: {}, hashes_per_slot: {})",
            self.current_hash_count(),
            self.config.hashes_per_slot
        )
    }

    fn domain_kind(&self) -> crate::domain::ConsensusKind {
        crate::domain::ConsensusKind::Poh
    }

    fn shorter_chain_can_never_win(&self) -> bool {
        false
    }

    fn fork_choice_score(&self, chain: &[Block]) -> u128 {
        let Some(first) = chain.first() else {
            return 0;
        };
        let mut verified_tip = first;
        for blk in chain.iter().skip(1) {
            if Some(blk.index) != verified_tip.index.checked_add(1)
                || blk.previous_hash != verified_tip.hash
                || blk.timestamp < verified_tip.timestamp
            {
                break;
            }
            verified_tip = blk;
        }
        // Refuse single-block unanchored high-index inflation (must start at genesis 0).
        if first.index != 0 {
            return 0;
        }
        u128::from(verified_tip.index)
    }

    fn is_better_chain(&self, current: &[Block], candidate: &[Block]) -> bool {
        let current_score = self.fork_choice_score(current);
        let candidate_score = self.fork_choice_score(candidate);
        if candidate_score != current_score {
            return candidate_score > current_score;
        }
        resolve_split_tie(
            &SplitCandidate::from_chain_tip(current, current_score),
            &SplitCandidate::from_chain_tip(candidate, candidate_score),
        ) == SplitDecision::RightWins
    }
}

/// The start of a domain commitment's run: the parent digest with the height
/// absorbed. A ladder tick carries no counter, so the height has to enter the
/// value itself, or one digest would continue its parent at every height.
fn commitment_start(parent_hash: &[u8; 32], height: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    for (slot, byte) in word.iter_mut().skip(24).zip(height.to_be_bytes()) {
        *slot = byte;
    }
    ladder_absorb(parent_hash, &word)
}

pub fn commitment_digest(parent_hash: &[u8; 32], height: u64, hashes_per_slot: u64) -> [u8; 32] {
    let steps = commitment_step_count(hashes_per_slot);
    let start_count = height.saturating_mul(steps);
    let mut current = commitment_start(parent_hash, height);
    for offset in 0..steps {
        current = poh_step(&current, start_count.saturating_add(offset));
    }
    current
}

pub fn verify_commitment_poh_sequence(
    parent_hash: &[u8; 32],
    height: u64,
    block_hash: &[u8; 32],
    hashes_per_slot: u64,
) -> bool {
    if *parent_hash == [0u8; 32] || *block_hash == [0u8; 32] {
        return false;
    }
    // Step 0 of a domain is its genesis and has no parent to continue; a
    // height-1 commitment is admitted by the non-zero shape check alone.
    if height <= 1 {
        return true;
    }
    let steps = commitment_step_count(hashes_per_slot);
    let Some(start_count) = height.checked_mul(steps) else {
        return false;
    };
    verify_poh_sequence(
        &commitment_start(parent_hash, height),
        start_count,
        steps,
        block_hash,
    )
}

const fn commitment_step_count(hashes_per_slot: u64) -> u64 {
    // A slot with no steps proves no work and would make the check below an
    // identity again, so the floor is one.
    if hashes_per_slot == 0 {
        1
    } else if hashes_per_slot > MAX_POH_VERIFY_STEPS {
        MAX_POH_VERIFY_STEPS
    } else {
        hashes_per_slot
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::block::Block;

    fn make_block(index: u64, prev: &str) -> Block {
        let mut b = Block::new_with_chain_id(index, prev.to_string(), vec![], 1);
        b.hash = b.calculate_hash();
        b
    }

    #[test]
    fn poh_tick_advances_chain() {
        let engine = PohEngine::new(PohConfig::default());
        let h1 = engine.tick().expect("tick 1");
        let h2 = engine.tick().expect("tick 2");
        assert_ne!(h1, h2);
        assert_eq!(engine.state().hash_count, 2);
    }

    #[test]
    fn poh_verify_hash_accepts_historical_and_rejects_forged_or_unbounded() {
        let engine = PohEngine::new(PohConfig::default());
        let h1 = engine.tick().expect("tick 1");
        let h2 = engine.tick().expect("tick 2");
        assert!(engine.verify_hash(&h1, 1));
        assert!(engine.verify_hash(&h2, 2));
        assert!(!engine.verify_hash(&[0xFF; 32], 2));
        assert!(!engine.verify_hash(&h2, 3));
        assert!(!verify_poh_sequence(&h1, 1, MAX_POH_VERIFY_STEPS + 1, &h2));
    }

    #[test]
    fn poh_prepare_and_validate_block_enforces_monotonic_timestamps() {
        let engine = PohEngine::new(PohConfig::default());
        let zero = "0".repeat(64);
        let mut b1 = make_block(1, &zero);
        engine
            .prepare_block(&mut b1, &AccountState::new())
            .expect("prepare b1");
        assert!(engine
            .validate_block(&b1, &[], &AccountState::new())
            .is_ok());

        let mut b2 = make_block(2, &b1.hash);
        engine
            .prepare_block(&mut b2, &AccountState::new())
            .expect("prepare b2");
        b2.timestamp = b1.timestamp.saturating_sub(1);
        b2.hash = b2.calculate_hash();
        assert!(engine
            .validate_block(&b2, &[b1], &AccountState::new())
            .is_err());
    }

    #[test]
    fn poh_rejects_block_without_witness_or_forged_witness() {
        let engine = PohEngine::new(PohConfig::default());
        let zero = "0".repeat(64);
        // Hash-only block without PoH witness must fail closed.
        let bare = make_block(1, &zero);
        assert!(engine
            .validate_block(&bare, &[], &AccountState::new())
            .is_err());

        // Block with forged PoH end hash must fail closed.
        let mut forged = make_block(1, &zero);
        engine
            .prepare_block(&mut forged, &AccountState::new())
            .expect("prepare");
        forged.eligibility_output = vec![0xAA; 32];
        forged.hash = forged.calculate_hash();
        assert!(engine
            .validate_block(&forged, &[], &AccountState::new())
            .is_err());
    }

    #[test]
    fn poh_prepare_does_not_mutate_canonical_state_and_record_is_idempotent() {
        let producer = PohEngine::new(PohConfig::default());
        let verifier = PohEngine::new(PohConfig::default());
        let zero = "0".repeat(64);
        let mut b1 = make_block(1, &zero);

        // Preparing (or discarding) a proposal must not advance canonical state.
        producer
            .prepare_block(&mut b1, &AccountState::new())
            .expect("prepare b1");
        assert_eq!(producer.state().hash_count, 0);

        // Producer and independent verifier agree on exact canonical hash_count.
        assert!(verifier
            .validate_block(&b1, &[], &AccountState::new())
            .is_ok());
        producer.record_block(&b1, None).expect("producer record");
        verifier.record_block(&b1, None).expect("verifier record");
        assert_eq!(producer.state().hash_count, producer.config.hashes_per_slot);
        assert_eq!(producer.state(), verifier.state());

        // Re-recording the same block is idempotent and does not advance twice.
        producer
            .record_block(&b1, None)
            .expect("idempotent re-record");
        assert_eq!(producer.state().hash_count, producer.config.hashes_per_slot);
    }

    #[test]
    fn poh_rejects_replayed_historical_witness_on_child_block() {
        let engine = PohEngine::new(PohConfig::default());
        let zero = "0".repeat(64);
        let mut b1 = make_block(1, &zero);
        engine
            .prepare_block(&mut b1, &AccountState::new())
            .expect("prepare b1");
        engine
            .validate_block(&b1, &[], &AccountState::new())
            .expect("validate b1");
        engine.record_block(&b1, None).expect("record b1");

        // Replay b1's step-0 witness into b2 with valid timestamp and parent link: must be refused.
        let mut replayed = make_block(2, &b1.hash);
        replayed.timestamp = b1.timestamp.saturating_add(1);
        replayed.eligibility_proof = b1.eligibility_proof.clone();
        replayed.eligibility_output = b1.eligibility_output.clone();
        replayed.hash = replayed.calculate_hash();
        assert!(engine
            .validate_block(&replayed, std::slice::from_ref(&b1), &AccountState::new())
            .is_err());

        // Properly advancing from b1's end_count succeeds.
        let mut b2 = make_block(2, &b1.hash);
        b2.timestamp = b1.timestamp.saturating_add(1);
        engine
            .prepare_block(&mut b2, &AccountState::new())
            .expect("prepare b2");
        assert!(engine
            .validate_block(&b2, &[b1], &AccountState::new())
            .is_ok());
    }

    #[test]
    fn b0100_poh_enforces_parent_link_genesis_start_overlap_refusal_and_contiguous_score() {
        let config = PohConfig {
            hashes_per_slot: 8,
            ..PohConfig::default()
        };
        let engine = PohEngine::new(config);
        let zero = "0".repeat(64);
        let mut genesis = make_block(0, &zero);
        genesis.hash = genesis.calculate_hash();

        // 1. Height gap (index 2 on top of genesis 0) and wrong previous_hash are refused.
        let mut gapped = make_block(2, &genesis.hash);
        gapped.timestamp = genesis.timestamp;
        engine
            .prepare_block(&mut gapped, &AccountState::new())
            .unwrap();
        assert!(engine
            .validate_block(
                &gapped,
                std::slice::from_ref(&genesis),
                &AccountState::new()
            )
            .is_err());

        let mut bad_parent = make_block(1, &"f".repeat(64));
        bad_parent.timestamp = genesis.timestamp;
        engine
            .prepare_block(&mut bad_parent, &AccountState::new())
            .unwrap();
        assert!(engine
            .validate_block(
                &bad_parent,
                std::slice::from_ref(&genesis),
                &AccountState::new()
            )
            .is_err());

        // 2. Commit honest height-1 block (0 -> 8), then refuse height-1 block starting at 8.
        let mut b1 = make_block(1, &genesis.hash);
        b1.timestamp = genesis.timestamp + 1;
        engine.prepare_block(&mut b1, &AccountState::new()).unwrap();
        engine
            .validate_block(&b1, std::slice::from_ref(&genesis), &AccountState::new())
            .unwrap();
        engine.record_block(&b1, None).unwrap();
        assert_eq!(engine.state().hash_count, 8);

        let mut skipped_h1 = make_block(1, &genesis.hash);
        skipped_h1.timestamp = genesis.timestamp + 2;
        engine
            .prepare_block(&mut skipped_h1, &AccountState::new())
            .unwrap();
        assert!(engine
            .validate_block(
                &skipped_h1,
                std::slice::from_ref(&genesis),
                &AccountState::new()
            )
            .is_err());

        // 3. Partial-overlap fork (start_count=4 < head=8 < end_count=16) must not corrupt head.
        let anchor_4 = {
            let l = engine.ledger.read().unwrap();
            *l.checkpoints.get(&4).unwrap()
        };
        let mut h = anchor_4;
        for step in 0..12u64 {
            h = poh_step(&h, 4 + step);
        }
        let mut overlap = make_block(2, &b1.hash);
        overlap.timestamp = b1.timestamp + 1;
        overlap.eligibility_output = h.to_vec();
        overlap.eligibility_proof = encode_poh_witness(4, 12);
        overlap.hash = overlap.calculate_hash();
        let err = engine.record_block(&overlap, None).unwrap_err();
        assert!(err.0.contains("does not continue canonical head"));
        assert_eq!(engine.state().hash_count, 8);

        // 4. fork_choice_score rejects unanchored forged high-index chain.
        let mut forged = make_block(999_999, &zero);
        forged.hash = forged.calculate_hash();
        assert_eq!(engine.fork_choice_score(&[forged.clone()]), 0);
        assert_eq!(
            engine.fork_choice_score(&[genesis.clone(), b1.clone(), forged]),
            1
        );
    }
}

#[cfg(test)]
mod ladder_tests {
    use super::*;

    fn unhex32(s: &str) -> [u8; 32] {
        let v = hex::decode(s).expect("hex");
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    const SMALL: LadderParams = LadderParams {
        ticks: 1 << 16,
        checkpoints: 16,
    };

    // The vectors below were computed with an independent implementation
    // of the definition in the module header (Python, hashlib.sha256).
    #[test]
    fn tick_absorb_and_seed_match_the_vectors() {
        assert_eq!(
            ladder_seed(1, &[0u8; 32]).value,
            unhex32("fe1d2aedc86271728eb79769f40e2bd52b4b8f108cd4d8fa4f38e8a5726b8b37")
        );
        assert_eq!(
            ladder_tick(&[0u8; 32]),
            unhex32("7e29dd1f1b05727fdbd28e662f514f0aac8e09b5845dfa6eecb49a4931dc084e")
        );
        assert_eq!(
            ladder_absorb(&[0u8; 32], &[1u8; 32]),
            unhex32("3aeebe969a6799c106de97236a37dcafeeaff3913ffca3fe526f027fa22bc938")
        );
        // One compression block: length byte, tag and value fit in 55 bytes.
        assert!(1 + TAG_TICK.len() + 32 <= 55);
    }

    #[test]
    fn a_run_matches_the_vector_and_verifies() {
        let start = ladder_seed(1, &[0u8; 32]);
        let run = run_ladder(&SMALL, start, [7u8; 32]).expect("in bounds");
        assert_eq!(
            run.checkpoints[0],
            unhex32("fdd9cb030bec55203981a8d088e13c408ce263143ab6f341535b1ebab75261de")
        );
        assert_eq!(
            run.end.value,
            unhex32("59d570e32e08c96f1d660e537a2d36be4a084d2a583fe8d64722c25ebb5708bb")
        );
        assert_eq!(run.end.index, 1 + (1 << 16));
        assert_eq!(verify_ladder_run(&SMALL, &run), Ok(()));
        assert_eq!(verify_lock_ladder(&SMALL, &run, &start, &[7u8; 32]), Ok(()));
    }

    #[test]
    fn the_end_does_not_depend_on_who_runs_it() {
        let start = ladder_seed(9, &[3u8; 32]);
        let a = run_ladder(&SMALL, start, [5u8; 32]).expect("run");
        let b = run_ladder(&SMALL, start, [5u8; 32]).expect("run");
        assert_eq!(a, b);
        let c = run_ladder(&SMALL, start, [6u8; 32]).expect("run");
        assert_ne!(a.end, c.end, "another sealed digest gives another end");
    }

    #[test]
    fn damaged_runs_are_refused() {
        let start = ladder_seed(1, &[0u8; 32]);
        let run = run_ladder(&SMALL, start, [7u8; 32]).expect("run");
        let mut seg = run.clone();
        seg.checkpoints[5][0] ^= 1;
        assert_eq!(
            verify_ladder_run(&SMALL, &seg),
            Err(LadderError::Segment(5))
        );
        let mut end = run.clone();
        end.end.value[0] ^= 1;
        assert_eq!(verify_ladder_run(&SMALL, &end), Err(LadderError::EndValue));
        let mut index = run.clone();
        index.end.index += 1;
        assert_eq!(
            verify_ladder_run(&SMALL, &index),
            Err(LadderError::EndIndex)
        );
        let mut short = run.clone();
        short.checkpoints.pop();
        assert!(matches!(
            verify_ladder_run(&SMALL, &short),
            Err(LadderError::CheckpointCount { .. })
        ));
        let mut absorbed = run.clone();
        absorbed.absorbed[0] ^= 1;
        assert_eq!(
            verify_ladder_run(&SMALL, &absorbed),
            Err(LadderError::Segment(0))
        );
        assert_eq!(
            verify_lock_ladder(&SMALL, &run, &ladder_seed(2, &[0u8; 32]), &[7u8; 32]),
            Err(LadderError::WrongStart)
        );
        assert_eq!(
            verify_lock_ladder(&SMALL, &run, &start, &[8u8; 32]),
            Err(LadderError::WrongAbsorb)
        );
    }

    #[test]
    fn parameters_outside_their_bounds_are_refused() {
        let start = ladder_seed(1, &[0u8; 32]);
        for bad in [
            LadderParams {
                ticks: 1 << 10,
                checkpoints: 16,
            },
            LadderParams {
                ticks: 1 << 27,
                checkpoints: 16,
            },
            LadderParams {
                ticks: (1 << 16) + 1,
                checkpoints: 16,
            },
            LadderParams {
                ticks: 1 << 16,
                checkpoints: 0,
            },
            LadderParams {
                ticks: 1 << 16,
                checkpoints: 512,
            },
        ] {
            assert!(!bad.in_bounds());
            assert_eq!(run_ladder(&bad, start, [0u8; 32]), Err(LadderError::Params));
        }
        assert!(LadderParams::DEFAULT.in_bounds());
    }

    #[test]
    fn the_span_digest_binds_both_ends() {
        let start = ladder_seed(1, &[0u8; 32]);
        let run = run_ladder(&SMALL, start, [7u8; 32]).expect("run");
        let mut other = run.clone();
        other.end.index += 1;
        assert_ne!(ladder_span_digest(&run), ladder_span_digest(&other));
    }

    #[test]
    fn calibration_suggests_a_bounded_power_of_two() {
        let c = calibrate(1 << 12, 120);
        assert!(c.ticks_per_second > 0);
        assert!(c.suggested_ladder_ticks.is_power_of_two());
        assert!(c.suggested_ladder_ticks >= LADDER_TICKS_MIN);
        assert!(c.suggested_ladder_ticks <= LADDER_TICKS_MAX);
    }
}
