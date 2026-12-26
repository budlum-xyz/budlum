//! The stamp (`Pul`): one proof stands for the lattice legs of a block's
//! stamped transactions (`BUDLUM.md`, "The stamp").
//!
//! A stamped transaction keeps its classical and device legs in the lean
//! block, open to every node. Its ML-DSA-87 signature goes to the raw annex,
//! which lane B members and witness nodes fetch and verify themselves; the
//! lean block carries one [`AggFrame`] whose proof covers the statements
//! ([`Claim::Leg`]) of every stamped transaction.
//!
//! The rules, checked here:
//!
//! - **P1, lattice only.** A frame covers `Claim::Leg { scheme: ML_DSA_87 }`
//!   and nothing else ([`provable`], constitution guardrail 4).
//! - **P2, half rule.** A frame is at most half the raw bytes it replaces
//!   ([`check_half_rule`]).
//! - **P3, native lock.** A stamped block is valid only with its lane B
//!   lock; the lock binds `annex_root` through the proposal commitment
//!   ([`check_stamped_block`]).
//! - **P4, fallback.** `FULL` is always valid. A provisional block (no lane B
//!   lock) and a block in one-lane mode carry no stamped transaction.
//! - **P5, retention.** The annex is served for the witness retention
//!   window and pruned after it ([`AnnexStore`]).
//! - **P6, fault proof.** A [`ProofFault`] shows a raw signature under
//!   `annex_root` that fails local verification; accepted, it slashes the
//!   lockers and the aggregator and raises `ProofSoundness`, which closes
//!   the stamp chain-wide ([`apply_proof_fault`]).
//!
//! The statement and frame forms do not depend on the backend: a backend is
//! a [`ProofBackend`] with its own scheme id. The mock backend is accepted on
//! development chains only ([`backend_admitted`]). `AggMode::On` opens on a
//! public network only once the four conditions of the activation gate are
//! measured and recorded ([`gate_recorded`]); none is, so the stamp stays
//! off on every public network.
//!
//! WIRING: the stamp stays closed. The block door (`aggregation::chain`)
//! runs [`admit_stamped_block`]: a block with a `STAMPED` transaction or an
//! annex root is refused while `AggMode` is off, in one-lane mode, and in
//! every block format that carries no frame (this one). The lock door
//! (`chain::blockchain`) runs [`check_stamped_parent_lock`]. `AuthRequest::stamped`
//! stays `false` on every admission path (`core::transaction`), so a
//! `STAMPED` witness is refused at the policy door as well. [`AggFrame::verify`]
//! is the frame check the door runs once the block carries an [`AggFrame`];
//! [`gate_recorded`] holds `AggMode::On` shut on the testnet and the mainnet
//! refuses `On` outright.

use std::collections::BTreeMap;

use super::claim::Claim;
use super::merkle::{claims_root, prove_claim_inclusion, verify_claim_inclusion, ClaimMerkleProof};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::core::hash::hash_fields_bytes;
use crate::crypto::auth_policy::Mode;
use crate::crypto::scheme::SchemeId;
use crate::domain::types::Hash32;

/// The largest proof one frame carries, in bytes (gate condition 1).
pub const MAX_STAMP_PROOF_BYTES: usize = 262_144;
/// The fewest statements one proof must cover under the gate (condition 1).
pub const GATE_MIN_LEGS_PER_PROOF: u32 = 256;
/// The proven soundness the gate asks for, in bits (condition 2).
pub const GATE_MIN_PROVEN_SOUNDNESS_BITS: u16 = 128;
/// The fault-free testnet run the gate asks for, in days (condition 4).
pub const GATE_MIN_FAULT_FREE_DAYS: u16 = 30;
/// How long the annex is served, in blocks: the witness retention window.
pub const ANNEX_RETENTION_BLOCKS: u64 =
    crate::persistence::witness_retention::DEFAULT_RETENTION_BLOCKS;

/// The scheme id of the `BudZero` v2 backend. A new backend takes the next
/// id (`0x2002` and on) and enters the same frame.
pub const BUDZERO_V2_BACKEND: u16 = 0x2001;
/// The scheme id of the mock backend: development chains only.
pub const MOCK_BACKEND: u16 = 0x20FF;

/// Why a stamp was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StampError {
    /// A statement that is not the lattice leg (P1).
    NotLattice,
    /// The frame is over half the raw bytes it replaces (P2).
    FrameOverHalf {
        /// The frame's bytes.
        frame: usize,
        /// The raw bytes it replaces.
        raw: usize,
    },
    /// A stamped block without its lane B lock (P3).
    NoLaneBLock,
    /// A provisional block carries a stamped transaction (P4).
    Provisional,
    /// A block in one-lane mode carries a stamped transaction (P4).
    OneLaneMode,
    /// `AggMode` is off: only `FULL` and `SESSION` are taken.
    AggOff,
    /// More stamped transactions than the annex budget holds.
    TooMany,
    /// The mock backend outside a development chain.
    MockBackendOffDevnet,
    /// The frame names a backend this node does not run.
    UnknownBackend(u16),
    /// The frame's proof is larger than [`MAX_STAMP_PROOF_BYTES`].
    ProofTooLarge(usize),
    /// The frame's bitmap does not mark exactly the stamped transactions.
    BitmapMismatch,
    /// The frame's statements root is not the root the node built.
    StatementsRootMismatch,
    /// The annex does not match the stamped transactions or its root.
    AnnexMismatch,
    /// The proof does not verify.
    ProofRefused,
    /// A stamped block in a block format that carries no frame.
    NoFrame,
    /// `AggMode::On` on a network whose activation gate is not recorded.
    GateNotRecorded,
    /// A fault proof that shows no fault.
    NoFault(&'static str),
    /// A fault proof already accepted.
    FaultReplay,
}

impl std::fmt::Display for StampError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for StampError {}

/// P1: whether `claim` may enter a frame. Only the account policy's lattice
/// leg is ever proven; the classical leg, the device's hash signature, the
/// root, lane seals, locks and checkpoint signatures never are.
#[must_use]
pub fn provable(claim: &Claim) -> bool {
    matches!(claim, Claim::Leg { scheme, .. } if *scheme == SchemeId::ML_DSA_87)
}

/// Convenience: kept for the proposer, which builds the statements of its
/// stamped transactions with it.
///
/// The statement of one stamped transaction's lattice leg.
#[must_use]
pub fn leg_statement(ctx: Hash32, key_digest: Hash32, msg: Hash32) -> Claim {
    Claim::Leg {
        scheme: SchemeId::ML_DSA_87,
        ctx,
        key_digest,
        msg,
    }
}

/// The public input of a stamp proof: the Merkle root of the block's
/// statements, in transaction order. Every node builds the statements from
/// the lean transactions itself; the frame carries no statement body.
///
/// # Errors
///
/// [`StampError::NotLattice`] for a statement P1 refuses, and
/// [`StampError::BitmapMismatch`] for an empty list.
pub fn statements_root(statements: &[Claim]) -> Result<Hash32, StampError> {
    if statements.iter().any(|claim| !provable(claim)) {
        return Err(StampError::NotLattice);
    }
    let digests: Vec<Hash32> = statements.iter().map(|claim| claim.digest(0)).collect();
    claims_root(&digests).map_err(|_| StampError::BitmapMismatch)
}

/// One raw annex entry: a stamped transaction's ML-DSA-87 signature, with
/// its public key when the account has not pinned it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnexEntry {
    /// The transaction's index in the block.
    pub tx_index: u32,
    /// The digest of the lattice key.
    pub key_digest: Hash32,
    /// The signed message `M`.
    pub msg: Hash32,
    /// The raw ML-DSA-87 signature.
    pub raw_signature: Vec<u8>,
    /// The lattice public key, when not pinned; empty otherwise.
    pub public_key: Vec<u8>,
}

impl AnnexEntry {
    /// The leaf: `H(tx_index ‖ key_digest ‖ M ‖ raw_signature ‖ public_key)`.
    /// Everything the entry carries is under it: a fault report that swaps the
    /// public key for another one is not under the annex root.
    #[must_use]
    pub fn leaf(&self) -> Hash32 {
        hash_fields_bytes(&[
            b"BDLM_ANNEX_ENTRY_V1",
            &self.tx_index.to_le_bytes(),
            &self.key_digest,
            &self.msg,
            &self.raw_signature,
            &self.public_key,
        ])
    }

    /// Whether the public key, when the entry carries one, is the key it
    /// names.
    #[must_use]
    fn names_its_key(&self) -> bool {
        self.public_key.is_empty()
            || crate::crypto::auth_policy::key_digest(&self.public_key) == self.key_digest
    }

    /// The raw bytes the entry carries: what the lean block saves.
    #[must_use]
    pub fn raw_bytes(&self) -> usize {
        self.raw_signature.len() + self.public_key.len()
    }
}

/// The annex root of a block: the Merkle root of its entries' leaves, `None`
/// for a block with no stamped transaction. The proposer writes it to the
/// header, where the proposal commitment and so the lane B lock bind it.
#[must_use]
pub fn annex_root(entries: &[AnnexEntry]) -> Option<Hash32> {
    let leaves: Vec<Hash32> = entries.iter().map(AnnexEntry::leaf).collect();
    claims_root(&leaves).ok()
}

/// Convenience: kept for the proposer and the fault reporter, which build
/// the path a [`ProofFault`] carries.
///
/// The inclusion path of entry `index` under [`annex_root`].
#[must_use]
pub fn annex_path(entries: &[AnnexEntry], index: usize) -> Option<ClaimMerkleProof> {
    let leaves: Vec<Hash32> = entries.iter().map(AnnexEntry::leaf).collect();
    prove_claim_inclusion(&leaves, index).ok()
}

/// The frame a lean block carries: `AggFrame { backend, statements_root,
/// tx_bitmap, proof }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggFrame {
    /// The backend's scheme id.
    pub backend: u16,
    /// The public input: the statements' root.
    pub statements_root: Hash32,
    /// One bit per transaction of the block, set for a stamped one.
    pub tx_bitmap: Vec<u8>,
    /// The proof.
    pub proof: Vec<u8>,
}

impl AggFrame {
    /// The frame's encoded bytes: the backend, the root, the bitmap and the
    /// proof, each variable part behind a `u32` length.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        2 + 32 + 4 + self.tx_bitmap.len() + 4 + self.proof.len()
    }

    /// The indexes the bitmap marks, in order.
    #[must_use]
    pub fn stamped_indexes(&self, tx_count: usize) -> Vec<usize> {
        (0..tx_count)
            .filter(|i| {
                self.tx_bitmap
                    .get(i / 8)
                    .is_some_and(|byte| byte & (1 << (i % 8)) != 0)
            })
            .collect()
    }

    /// A bitmap marking `indexes` in a block of `tx_count` transactions.
    #[must_use]
    pub fn bitmap(tx_count: usize, indexes: &[usize]) -> Vec<u8> {
        let mut bitmap = vec![0u8; tx_count.div_ceil(8)];
        for &i in indexes {
            if let Some(byte) = bitmap.get_mut(i / 8) {
                *byte |= 1 << (i % 8);
            }
        }
        bitmap
    }
}

/// A proof system the stamp can use. The statement and the frame do not
/// depend on it.
pub trait ProofBackend {
    /// The backend's scheme id.
    fn id(&self) -> u16;
    /// Whether only development chains accept it.
    fn dev_only(&self) -> bool;
    /// A proof that the statements under `root` (`count` of them) hold.
    fn prove(&self, root: &Hash32, count: u32) -> Vec<u8>;
    /// Whether `proof` proves the statements under `root`.
    fn verify(&self, root: &Hash32, count: u32, proof: &[u8]) -> bool;
}

/// The mock backend: a hash of the public input. It proves nothing and is
/// accepted on development chains only.
#[derive(Debug, Clone, Copy, Default)]
pub struct MockBackend;

impl ProofBackend for MockBackend {
    fn id(&self) -> u16 {
        MOCK_BACKEND
    }

    fn dev_only(&self) -> bool {
        true
    }

    fn prove(&self, root: &Hash32, count: u32) -> Vec<u8> {
        hash_fields_bytes(&[b"BDLM_STAMP_MOCK_V1", root, &count.to_le_bytes()]).to_vec()
    }

    fn verify(&self, root: &Hash32, count: u32, proof: &[u8]) -> bool {
        proof == self.prove(root, count).as_slice()
    }
}

/// Whether `backend` may stamp on `chain_id`: a dev-only backend never
/// outside a development chain.
///
/// # Errors
///
/// [`StampError::MockBackendOffDevnet`].
pub fn backend_admitted(chain_id: u64, backend: &dyn ProofBackend) -> Result<(), StampError> {
    if backend.dev_only() && !crate::consensus::ldf::params::is_dev_chain(chain_id) {
        return Err(StampError::MockBackendOffDevnet);
    }
    Ok(())
}

/// The measured record of the activation gate on one network (section 8):
/// the four conditions, as written to `docs/pq/MEASUREMENTS.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StampGateRecord {
    /// The network the record opens.
    pub network: Network,
    /// The backend measured.
    pub backend: u16,
    /// Statements one proof covers within one slot on the reference machine.
    pub legs_per_proof: u32,
    /// The bytes of that proof.
    pub proof_bytes: u32,
    /// The proven (not conjectured) soundness, in bits.
    pub proven_soundness_bits: u16,
    /// Whether two independent verifiers agree byte for byte on a shared
    /// test set.
    pub independent_verifiers_agree: bool,
    /// Days of stamped testnet blocks without a single `ProofFault`.
    pub fault_free_testnet_days: u16,
}

impl StampGateRecord {
    /// Whether the record meets all four conditions.
    #[must_use]
    pub const fn passes(&self) -> bool {
        self.legs_per_proof >= GATE_MIN_LEGS_PER_PROOF
            && self.proof_bytes as usize <= MAX_STAMP_PROOF_BYTES
            && self.proven_soundness_bits >= GATE_MIN_PROVEN_SOUNDNESS_BITS
            && self.independent_verifiers_agree
            && self.fault_free_testnet_days >= GATE_MIN_FAULT_FREE_DAYS
    }
}

/// The gate records adopted so far: none. The measured recursion covers 64
/// windows in minutes on the test machine and its proof is larger than the gate
/// allows (`docs/pq/MEASUREMENTS.md`), so `AggMode` stays off.
pub const RECORDED_STAMP_GATES: &[StampGateRecord] = &[];

/// Whether `network` has a passing gate record in `records`.
#[must_use]
pub fn gate_recorded_in(records: &[StampGateRecord], network: Network) -> bool {
    records
        .iter()
        .any(|record| record.network == network && record.passes())
}

/// Whether the activation gate of `network` is recorded.
#[must_use]
pub fn gate_recorded(network: Network) -> bool {
    gate_recorded_in(RECORDED_STAMP_GATES, network)
}

/// The signing modes a block takes under `agg_on`: `FULL` and `SESSION`
/// always, `STAMPED` only while the stamp is open. Root and recovery are
/// checked by the policy door.
#[must_use]
pub const fn mode_admitted(mode: Mode, agg_on: bool) -> bool {
    match mode {
        Mode::Full | Mode::Session | Mode::Root | Mode::Recovery => true,
        Mode::Stamped => agg_on,
    }
}

/// What the block door knows about a block that may carry stamped
/// transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StampedBlockContext {
    /// The effective `AggMode` is `On` (gate recorded, alarm clear).
    pub agg_on: bool,
    /// The block carries its lane B lock.
    pub lane_b_lock: bool,
    /// The block is provisional (accepted without a lane B lock).
    pub provisional: bool,
    /// The chain is in one-lane mode.
    pub one_lane: bool,
    /// The stamped transactions it carries.
    pub stamped: usize,
}

/// P3 and P4, and the `AggMode` door: a block with no stamped transaction
/// always passes.
///
/// # Errors
///
/// The first rule the block breaks.
pub fn check_stamped_block(ctx: &StampedBlockContext) -> Result<(), StampError> {
    if ctx.stamped == 0 {
        return Ok(());
    }
    if !ctx.agg_on {
        return Err(StampError::AggOff);
    }
    if ctx.one_lane {
        return Err(StampError::OneLaneMode);
    }
    if ctx.provisional {
        return Err(StampError::Provisional);
    }
    crate::core::constitution::guard::check_stamped_block(true, ctx.lane_b_lock)
        .map_err(|_| StampError::NoLaneBLock)?;
    if ctx.stamped > crate::consensus::budget::MAX_STAMPED_TX_PER_BLOCK {
        return Err(StampError::TooMany);
    }
    Ok(())
}

/// P2: a frame is at most half the raw bytes it replaces.
///
/// # Errors
///
/// [`StampError::FrameOverHalf`].
pub fn check_half_rule(frame_bytes: usize, raw_bytes: usize) -> Result<(), StampError> {
    if frame_bytes.saturating_mul(2) > raw_bytes {
        return Err(StampError::FrameOverHalf {
            frame: frame_bytes,
            raw: raw_bytes,
        });
    }
    Ok(())
}

/// The witness mode of a `TxV10` transaction: the first byte of its policy
/// witness. `None` for any other transaction.
fn witness_mode(tx: &crate::core::transaction::Transaction) -> Option<Mode> {
    if tx.signature_version != crate::core::transaction::SIGNATURE_VERSION_V10
        || tx.auth_claim.is_some()
    {
        return None;
    }
    tx.signature
        .as_ref()
        .and_then(|witness| witness.first())
        .and_then(|byte| Mode::from_byte(*byte))
}

/// The block door of the stamp. A block without a `STAMPED` transaction and
/// without an annex root passes. Otherwise the stamp must be open
/// (`agg_on`: the effective `AggMode` is `On`, the gate recorded and the
/// alarm clear), the chain out of one-lane mode (P4), an annex root present
/// with every stamped transaction, and the block must carry its frame,
/// which this block format does not: a stamped block is refused here until
/// it does.
///
/// # Errors
///
/// The first rule the block breaks.
pub fn admit_stamped_block(
    block: &crate::core::block::Block,
    one_lane: bool,
    agg_on: bool,
) -> Result<(), StampError> {
    let stamped = block
        .transactions
        .iter()
        .filter(|tx| witness_mode(tx) == Some(Mode::Stamped))
        .count();
    if stamped == 0 {
        return if block.annex_root.is_some() {
            Err(StampError::AnnexMismatch)
        } else {
            Ok(())
        };
    }
    if !mode_admitted(Mode::Stamped, agg_on) {
        return Err(StampError::AggOff);
    }
    // The lane B lock of this block comes with its child; the lock door
    // checks it there ([`check_stamped_parent_lock`]).
    check_stamped_block(&StampedBlockContext {
        agg_on,
        lane_b_lock: true,
        provisional: false,
        one_lane,
        stamped,
    })?;
    if block.annex_root.is_none() {
        return Err(StampError::AnnexMismatch);
    }
    Err(StampError::NoFrame)
}

/// The lock door of the stamp (P3): the child of a stamped block must carry
/// the lane B lock over it. A stamped block whose lock never comes stays
/// provisional, and nothing is built on it.
///
/// # Errors
///
/// [`StampError::NoLaneBLock`].
pub fn check_stamped_parent_lock(
    parent_stamped: bool,
    parent_locked: bool,
) -> Result<(), StampError> {
    crate::core::constitution::guard::check_stamped_block(parent_stamped, parent_locked)
        .map_err(|_| StampError::NoLaneBLock)
}

impl AggFrame {
    /// Verify this frame for a block: the backend may run here, the bitmap
    /// marks the stamped transactions, the statements the node built give
    /// the frame's root, the annex matches them, the frame keeps the half
    /// rule and the proof verifies.
    ///
    /// `statements` are the stamped transactions' statements in block order,
    /// `stamped` their indexes; `annex` is the raw annex in the same order.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn verify(
        &self,
        chain_id: u64,
        tx_count: usize,
        stamped: &[usize],
        statements: &[Claim],
        annex: &[AnnexEntry],
        backend: &dyn ProofBackend,
    ) -> Result<(), StampError> {
        let frame = self;
        if frame.backend != backend.id() {
            return Err(StampError::UnknownBackend(frame.backend));
        }
        backend_admitted(chain_id, backend)?;
        if frame.proof.len() > MAX_STAMP_PROOF_BYTES {
            return Err(StampError::ProofTooLarge(frame.proof.len()));
        }
        if frame.stamped_indexes(tx_count) != stamped
            || frame.tx_bitmap.len() != tx_count.div_ceil(8)
            || statements.len() != stamped.len()
        {
            return Err(StampError::BitmapMismatch);
        }
        if statements_root(statements)? != frame.statements_root {
            return Err(StampError::StatementsRootMismatch);
        }
        if annex.len() != statements.len()
            || annex
                .iter()
                .zip(stamped)
                .zip(statements)
                .any(|((entry, &i), claim)| {
                    let Claim::Leg {
                        key_digest, msg, ..
                    } = claim
                    else {
                        return true;
                    };
                    usize::try_from(entry.tx_index).ok() != Some(i)
                        || entry.key_digest != *key_digest
                        || entry.msg != *msg
                        || !entry.names_its_key()
                })
        {
            return Err(StampError::AnnexMismatch);
        }
        let raw: usize = annex.iter().map(AnnexEntry::raw_bytes).sum();
        check_half_rule(frame.encoded_len(), raw)?;
        let count = u32::try_from(statements.len()).map_err(|_| StampError::TooMany)?;
        if !backend.verify(&frame.statements_root, count, &frame.proof) {
            return Err(StampError::ProofRefused);
        }
        Ok(())
    }
}

/// P5: the annexes a node serves, by block height. An annex is served for
/// [`ANNEX_RETENTION_BLOCKS`] after its block is final and pruned after.
#[derive(Debug, Clone, Default)]
pub struct AnnexStore {
    annexes: BTreeMap<u64, (Hash32, Vec<AnnexEntry>)>,
}

impl AnnexStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Keep the annex of the block at `height`.
    pub fn insert(&mut self, height: u64, entries: Vec<AnnexEntry>) {
        if let Some(root) = annex_root(&entries) {
            self.annexes.insert(height, (root, entries));
        }
    }

    /// The annex of the block at `height`, with its root, while the window
    /// still holds it.
    #[must_use]
    pub fn serve(&self, height: u64) -> Option<(&Hash32, &[AnnexEntry])> {
        self.annexes
            .get(&height)
            .map(|(root, entries)| (root, entries.as_slice()))
    }

    /// Prune what the retention rule lets go: final, and at least the
    /// window behind the tip. Returns how many annexes went.
    pub fn prune(&mut self, finalized_height: u64, tip_height: u64) -> usize {
        use crate::persistence::witness_retention::{may_prune, NodeKind};
        let before = self.annexes.len();
        self.annexes.retain(|height, _| {
            !may_prune(
                NodeKind::Normal,
                *height,
                finalized_height,
                tip_height,
                ANNEX_RETENTION_BLOCKS,
            )
        });
        before - self.annexes.len()
    }
}

/// P6: a raw signature under a block's `annex_root` that fails local
/// verification for the account's key and `M`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofFault {
    /// The stamped block's height.
    pub block: u64,
    /// The transaction's index in the block.
    pub tx_index: u32,
    /// The annex entry.
    pub annex_entry: AnnexEntry,
    /// Its path under the block's `annex_root`.
    pub path: ClaimMerkleProof,
}

impl ProofFault {
    /// The fault's digest, for replay protection.
    #[must_use]
    pub fn digest(&self) -> Hash32 {
        hash_fields_bytes(&[
            b"BDLM_PROOF_FAULT_V1",
            &self.block.to_le_bytes(),
            &self.tx_index.to_le_bytes(),
            &self.annex_entry.leaf(),
        ])
    }

    /// Check the fault: the entry sits under `annex_root` at its index and
    /// `locally_valid` (ML-DSA-87 verification of the raw signature under the
    /// account's key and `M`) refuses it.
    ///
    /// # Errors
    ///
    /// [`StampError::NoFault`] when the path does not open or the signature
    /// verifies.
    pub fn verify(
        &self,
        annex_root: &Hash32,
        locally_valid: impl FnOnce(&AnnexEntry) -> bool,
    ) -> Result<(), StampError> {
        if self.annex_entry.tx_index != self.tx_index {
            return Err(StampError::NoFault("the entry names another transaction"));
        }
        if !verify_claim_inclusion(&self.annex_entry.leaf(), &self.path, annex_root) {
            return Err(StampError::NoFault("the entry is not under the annex root"));
        }
        if locally_valid(&self.annex_entry) {
            return Err(StampError::NoFault("the raw signature verifies"));
        }
        Ok(())
    }
}

/// What an accepted [`ProofFault`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FaultOutcome {
    /// Lane B members whose bonds were queued for destruction.
    pub lockers_slashed: Vec<[u8; 32]>,
    /// Whether the aggregator's stake was slashed.
    pub aggregator_slashed: bool,
}

/// Apply an accepted [`ProofFault`]: the lane B members that locked the
/// block and the aggregator are slashed, and `ProofSoundness` is raised, so
/// the stamp closes chain-wide from the next block (`AggMode` counts as
/// `Off`) until a protocol decision reopens it.
///
/// # Errors
///
/// The fault does not hold, or it was already accepted.
pub fn apply_proof_fault(
    state: &mut AccountState,
    fault: &ProofFault,
    annex_root: &Hash32,
    lockers: &[[u8; 32]],
    aggregator: Address,
    locally_valid: impl FnOnce(&AnnexEntry) -> bool,
) -> Result<FaultOutcome, StampError> {
    let digest = fault.digest();
    if state.settlement.work_lane.used_evidence.contains(&digest) {
        return Err(StampError::FaultReplay);
    }
    fault.verify(annex_root, locally_valid)?;
    let height = state.current_block_height;
    let epoch = state.epoch_index;
    let mut outcome = FaultOutcome::default();
    for member in lockers {
        let work = &mut state.settlement.work_lane;
        let Some(bond) = work.end_membership(member) else {
            continue;
        };
        work.slashes.push(crate::consensus::ldf::lanes::WorkSlash {
            member: *member,
            amount: bond,
            evidence: digest,
            recorded_height: height,
            execute_epoch: epoch
                .saturating_add(crate::consensus::ldf::lane_tx::SLASH_EXECUTION_DELAY_EPOCHS),
        });
        outcome.lockers_slashed.push(*member);
    }
    outcome.aggregator_slashed = state
        .slash_validator(
            &aggregator,
            crate::core::chain_config::FIXED_POINT_SCALE,
            "stamp proof fault: the aggregator proved a false lattice leg",
        )
        .is_some();
    state.settlement.work_lane.used_evidence.insert(digest);
    state.settlement.quantum.record_proof_fault(height);
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVNET: u64 = 1337;

    fn devnet() -> u64 {
        Network::Devnet.chain_id().value()
    }

    fn entry(i: u32) -> AnnexEntry {
        AnnexEntry {
            tx_index: i,
            key_digest: [i as u8 + 1; 32],
            msg: [i as u8 + 0x40; 32],
            raw_signature: vec![0xA5; 4_627],
            public_key: Vec::new(),
        }
    }

    fn statement_of(entry: &AnnexEntry) -> Claim {
        leg_statement([0x11; 32], entry.key_digest, entry.msg)
    }

    fn stamped_ctx() -> StampedBlockContext {
        StampedBlockContext {
            agg_on: true,
            lane_b_lock: true,
            provisional: false,
            one_lane: false,
            stamped: 4,
        }
    }

    #[test]
    fn only_lattice_leg_is_provable() {
        assert!(provable(&leg_statement([1; 32], [2; 32], [3; 32])));
        for scheme in [
            SchemeId::ED25519,
            SchemeId::BUDL2_L5_DEVICE_W8,
            SchemeId::SLH_DSA_SHAKE_256S,
            SchemeId::LMS_SHA256_W8,
            SchemeId::BLS12381_MINSIG,
        ] {
            let claim = Claim::Leg {
                scheme,
                ctx: [1; 32],
                key_digest: [2; 32],
                msg: [3; 32],
            };
            assert!(!provable(&claim), "{scheme:?} is provable");
            assert_eq!(statements_root(&[claim]), Err(StampError::NotLattice));
        }
        // A signature claim, a program claim: never stamp statements.
        let sig = Claim::Sig {
            scheme: SchemeId::ML_DSA_87,
            signer: Address::from([9; 32]),
            msg_hash: [3; 32],
        };
        assert!(!provable(&sig));
        // The statement round-trips through the canonical claim encoding.
        let leg = leg_statement([1; 32], [2; 32], [3; 32]);
        let (decoded, used) = Claim::decode(&leg.encode()).expect("decodes");
        assert_eq!(decoded, leg);
        assert_eq!(used, leg.encoded_len());
    }

    #[test]
    fn frame_over_half_of_raw_is_rejected() {
        assert!(check_half_rule(100, 200).is_ok());
        assert_eq!(
            check_half_rule(101, 200),
            Err(StampError::FrameOverHalf {
                frame: 101,
                raw: 200
            })
        );
        // At the largest proof the rule asks for at least 114 stamped
        // transactions of 4,627 raw bytes each.
        let frame = AggFrame {
            backend: BUDZERO_V2_BACKEND,
            statements_root: [0; 32],
            tx_bitmap: vec![0; 15],
            proof: vec![0; MAX_STAMP_PROOF_BYTES],
        };
        assert!(check_half_rule(frame.encoded_len(), 113 * 4_627).is_err());
        assert!(check_half_rule(frame.encoded_len(), 114 * 4_627).is_ok());

        // A full stamp whose frame outweighs its annex is refused.
        let annex: Vec<AnnexEntry> = (0..1).map(entry).collect();
        let statements: Vec<Claim> = annex.iter().map(statement_of).collect();
        let root = statements_root(&statements).expect("root");
        let backend = MockBackend;
        let mut frame = AggFrame {
            backend: MOCK_BACKEND,
            statements_root: root,
            tx_bitmap: AggFrame::bitmap(1, &[0]),
            proof: backend.prove(&root, 1),
        };
        frame.proof.resize(4_000, 0);
        assert!(matches!(
            frame.verify(devnet(), 1, &[0], &statements, &annex, &backend),
            Err(StampError::FrameOverHalf { .. })
        ));
    }

    #[test]
    fn a_devnet_mock_stamp_verifies_and_a_mismatch_is_refused() {
        let annex: Vec<AnnexEntry> = (0..4).map(entry).collect();
        let statements: Vec<Claim> = annex.iter().map(statement_of).collect();
        let stamped = [0usize, 1, 2, 3];
        let root = statements_root(&statements).expect("root");
        let backend = MockBackend;
        let frame = AggFrame {
            backend: MOCK_BACKEND,
            statements_root: root,
            tx_bitmap: AggFrame::bitmap(6, &stamped),
            proof: backend.prove(&root, 4),
        };
        assert_eq!(
            frame.verify(devnet(), 6, &stamped, &statements, &annex, &backend),
            Ok(())
        );
        let mut other = annex.clone();
        other[2].msg = [0; 32];
        assert_eq!(
            frame.verify(devnet(), 6, &stamped, &statements, &other, &backend),
            Err(StampError::AnnexMismatch)
        );
        let mut forged = frame.clone();
        forged.proof[0] ^= 1;
        assert_eq!(
            forged.verify(devnet(), 6, &stamped, &statements, &annex, &backend),
            Err(StampError::ProofRefused)
        );
        assert_eq!(
            frame.verify(
                devnet(),
                6,
                &[0, 1, 2],
                &statements[..3],
                &annex[..3],
                &backend
            ),
            Err(StampError::BitmapMismatch)
        );
    }

    /// The public key of an annex entry is the one the statement names. A key
    /// of junk bytes would otherwise outweigh any frame under the half rule.
    #[test]
    fn an_annex_entry_carries_the_key_it_names_or_none() {
        let backend = MockBackend;
        let public_key = vec![0x5A; 2_592];
        let mut keyed = entry(0);
        keyed.key_digest = crate::crypto::auth_policy::key_digest(&public_key);
        keyed.public_key = public_key;
        let statements = [statement_of(&keyed)];
        let root = statements_root(&statements).expect("root");
        let frame = AggFrame {
            backend: MOCK_BACKEND,
            statements_root: root,
            tx_bitmap: AggFrame::bitmap(1, &[0]),
            proof: backend.prove(&root, 1),
        };
        let verify =
            |annex: AnnexEntry| frame.verify(devnet(), 1, &[0], &statements, &[annex], &backend);
        assert_eq!(verify(keyed.clone()), Ok(()));
        let mut padded = keyed;
        padded.public_key.resize(1 << 20, 0);
        assert_eq!(verify(padded), Err(StampError::AnnexMismatch));
    }

    /// A true annex entry reported with another public key is no fault: the
    /// report would otherwise slash the lockers of an honest block.
    #[test]
    fn a_fault_report_cannot_swap_the_public_key() {
        let public_key = vec![0x5A; 2_592];
        let annex: Vec<AnnexEntry> = (0..3)
            .map(|i| AnnexEntry {
                public_key: public_key.clone(),
                ..entry(i)
            })
            .collect();
        let root = annex_root(&annex).expect("root");
        let locally_valid = |entry: &AnnexEntry| entry.public_key == public_key;
        let mut fault = ProofFault {
            block: 9,
            tx_index: 1,
            annex_entry: annex[1].clone(),
            path: annex_path(&annex, 1).expect("path"),
        };
        assert_eq!(
            fault.verify(&root, locally_valid),
            Err(StampError::NoFault("the raw signature verifies"))
        );
        for swapped in [vec![0xA5; 2_592], Vec::new()] {
            fault.annex_entry.public_key = swapped;
            assert_eq!(
                fault.verify(&root, locally_valid),
                Err(StampError::NoFault("the entry is not under the annex root"))
            );
        }
    }

    #[test]
    fn stamped_block_without_b_lock_is_invalid() {
        assert_eq!(check_stamped_block(&stamped_ctx()), Ok(()));
        let unlocked = StampedBlockContext {
            lane_b_lock: false,
            ..stamped_ctx()
        };
        assert_eq!(check_stamped_block(&unlocked), Err(StampError::NoLaneBLock));
        // A block with no stamped transaction needs no lock for it.
        let plain = StampedBlockContext {
            stamped: 0,
            ..unlocked
        };
        assert_eq!(check_stamped_block(&plain), Ok(()));
        let over = StampedBlockContext {
            stamped: crate::consensus::budget::MAX_STAMPED_TX_PER_BLOCK + 1,
            ..stamped_ctx()
        };
        assert_eq!(check_stamped_block(&over), Err(StampError::TooMany));
    }

    #[test]
    fn provisional_block_cannot_carry_stamped_tx() {
        let provisional = StampedBlockContext {
            provisional: true,
            ..stamped_ctx()
        };
        assert_eq!(
            check_stamped_block(&provisional),
            Err(StampError::Provisional)
        );
        let one_lane = StampedBlockContext {
            one_lane: true,
            ..stamped_ctx()
        };
        assert_eq!(check_stamped_block(&one_lane), Err(StampError::OneLaneMode));
        // FULL is always valid: the same transactions unstamped pass.
        assert!(mode_admitted(Mode::Full, false));
    }

    #[test]
    fn lock_binds_annex_root() {
        use crate::core::block::Block;
        let annex: Vec<AnnexEntry> = (0..3).map(entry).collect();
        let root = annex_root(&annex).expect("root");
        let mut block = Block::new_with_chain_id(7, "0".repeat(64), Vec::new(), DEVNET);
        let bare = block.proposal_commitment();
        block.annex_root = Some(root);
        let bound = block.proposal_commitment();
        assert_ne!(bare, bound, "the lock's commitment binds the annex root");
        let mut swapped = annex;
        swapped[1].raw_signature[0] ^= 1;
        block.annex_root = annex_root(&swapped);
        assert_ne!(
            block.proposal_commitment(),
            bound,
            "another annex is another commitment, so the lock no longer covers it"
        );
    }

    fn work_member(state: &mut AccountState, id: [u8; 32], bond: u128) {
        use crate::consensus::ldf::lanes::WorkMember;
        use crate::consensus::ldf::sig::LaneSigner;
        let key = LaneSigner::lms(budlum_budl::lms::LmsHeight::H5, id, [id[0]; 16]).key();
        state.settlement.work_lane.members.insert(
            id,
            WorkMember {
                bond,
                key,
                hcle_commitment: [0; 32],
                last_leaf: None,
                recent_leaves: Vec::new(),
                work_credit: 0,
                joined_epoch: 0,
                standby: None,
            },
        );
    }

    #[test]
    fn proof_fault_slashes_and_turns_agg_off() {
        let mut state = AccountState::new();
        let lockers = [[0x51; 32], [0x52; 32]];
        for id in lockers {
            work_member(&mut state, id, 50_000);
        }
        let aggregator = Address::from([0x61; 32]);
        state.add_validator_with_floor(aggregator, 1_000_000, 1);
        let annex: Vec<AnnexEntry> = (0..5).map(entry).collect();
        let root = annex_root(&annex).expect("root");
        let fault = ProofFault {
            block: 9,
            tx_index: 3,
            annex_entry: annex[3].clone(),
            path: annex_path(&annex, 3).expect("path"),
        };
        // A signature that verifies is no fault, and changes nothing.
        assert!(matches!(
            apply_proof_fault(&mut state, &fault, &root, &lockers, aggregator, |_| true),
            Err(StampError::NoFault(_))
        ));
        assert!(!crate::security::alarm_effects::stamp_closed(
            state.settlement.quantum.alarm()
        ));
        // An entry not under the root is no fault either.
        let mut stray = fault.clone();
        stray.annex_entry.raw_signature[0] ^= 1;
        assert!(stray.verify(&root, |_| false).is_err());

        let outcome = apply_proof_fault(&mut state, &fault, &root, &lockers, aggregator, |_| false)
            .expect("the fault holds");
        assert_eq!(outcome.lockers_slashed, lockers.to_vec());
        assert!(outcome.aggregator_slashed);
        assert_eq!(state.settlement.work_lane.slashes.len(), 2);
        assert!(state.settlement.work_lane.members.is_empty());
        let alarm = state.settlement.quantum.alarm();
        assert!(alarm.has(crate::security::quantum_canary::AlarmKind::ProofSoundness));
        assert!(crate::security::alarm_effects::stamp_closed(alarm));
        assert_eq!(
            apply_proof_fault(&mut state, &fault, &root, &lockers, aggregator, |_| false),
            Err(StampError::FaultReplay)
        );
        // The raised alarm survives a restart.
        let bytes = serde_json::to_vec(&state.settlement.quantum).expect("ser");
        let back: crate::security::quantum_canary::CanaryBook =
            serde_json::from_slice(&bytes).expect("de");
        assert_eq!(back.state_root(), state.settlement.quantum.state_root());
        assert!(crate::security::alarm_effects::stamp_closed(back.alarm()));
    }

    fn v10_tx(mode: Mode) -> crate::core::transaction::Transaction {
        let mut tx = crate::core::transaction::Transaction::new(
            Address::from([0x31; 32]),
            Address::from([0x32; 32]),
            1,
            Vec::new(),
        );
        tx.signature_version = crate::core::transaction::SIGNATURE_VERSION_V10;
        tx.signature = Some(vec![mode.byte(), 0, 0, 0]);
        tx
    }

    /// The block door: a `STAMPED` transaction or an annex root is refused
    /// while the stamp is closed, in one-lane mode and without a frame; a
    /// block of `FULL` and `SESSION` transactions passes.
    #[test]
    fn the_block_door_refuses_a_stamped_block_while_the_stamp_is_closed() {
        use crate::core::block::Block;
        let plain = Block::new_with_chain_id(
            5,
            "0".repeat(64),
            vec![v10_tx(Mode::Full), v10_tx(Mode::Session)],
            DEVNET,
        );
        assert_eq!(admit_stamped_block(&plain, false, false), Ok(()));
        assert_eq!(admit_stamped_block(&plain, true, true), Ok(()));

        let mut annexed = plain;
        annexed.annex_root = Some([1; 32]);
        assert_eq!(
            admit_stamped_block(&annexed, false, true),
            Err(StampError::AnnexMismatch)
        );

        let mut stamped = Block::new_with_chain_id(
            5,
            "0".repeat(64),
            vec![v10_tx(Mode::Full), v10_tx(Mode::Stamped)],
            DEVNET,
        );
        assert_eq!(
            admit_stamped_block(&stamped, false, false),
            Err(StampError::AggOff)
        );
        assert_eq!(
            admit_stamped_block(&stamped, true, true),
            Err(StampError::OneLaneMode)
        );
        assert_eq!(
            admit_stamped_block(&stamped, false, true),
            Err(StampError::AnnexMismatch)
        );
        stamped.annex_root = Some([1; 32]);
        assert_eq!(
            admit_stamped_block(&stamped, false, true),
            Err(StampError::NoFrame)
        );

        // The lock door: the child of a stamped block carries its lock.
        assert_eq!(check_stamped_parent_lock(false, false), Ok(()));
        assert_eq!(check_stamped_parent_lock(true, true), Ok(()));
        assert_eq!(
            check_stamped_parent_lock(true, false),
            Err(StampError::NoLaneBLock)
        );
    }

    #[test]
    fn agg_off_accepts_only_full_and_session() {
        assert!(mode_admitted(Mode::Full, false));
        assert!(mode_admitted(Mode::Session, false));
        assert!(!mode_admitted(Mode::Stamped, false));
        assert!(mode_admitted(Mode::Stamped, true));
        let off = StampedBlockContext {
            agg_on: false,
            ..stamped_ctx()
        };
        assert_eq!(check_stamped_block(&off), Err(StampError::AggOff));
    }

    #[test]
    fn annex_served_within_retention() {
        let mut store = AnnexStore::new();
        let annex: Vec<AnnexEntry> = (0..2).map(entry).collect();
        let root = annex_root(&annex).expect("root");
        store.insert(10, annex.clone());
        // Within the window the annex is served with its root.
        assert_eq!(store.prune(10, 10 + ANNEX_RETENTION_BLOCKS - 1), 0);
        let (served_root, served) = store.serve(10).expect("served");
        assert_eq!(*served_root, root);
        assert_eq!(served, annex.as_slice());
        // Not final yet: kept however far the tip is.
        assert_eq!(store.prune(9, 10 + 10 * ANNEX_RETENTION_BLOCKS), 0);
        // Final and a full window behind the tip: pruned.
        assert_eq!(store.prune(10, 10 + ANNEX_RETENTION_BLOCKS), 1);
        assert!(store.serve(10).is_none());
    }

    /// The lean block and the raw annex travel apart.
    #[test]
    fn the_annex_has_its_own_topic() {
        use crate::network::protocol::{TOPIC_AGG_FRAME, TOPIC_AGG_OBJECT, TOPIC_STAMP_ANNEX};
        for other in ["blocks", "transactions", TOPIC_AGG_FRAME, TOPIC_AGG_OBJECT] {
            assert_ne!(TOPIC_STAMP_ANNEX, other);
        }
    }

    #[test]
    fn non_dev_networks_refuse_mock_backend() {
        assert_eq!(backend_admitted(devnet(), &MockBackend), Ok(()));
        for network in [Network::Testnet, Network::Mainnet] {
            assert_eq!(
                backend_admitted(network.chain_id().value(), &MockBackend),
                Err(StampError::MockBackendOffDevnet)
            );
        }
    }

    #[test]
    fn agg_on_requires_recorded_gate() {
        assert!(!gate_recorded(Network::Testnet));
        assert!(!gate_recorded(Network::Mainnet));
        let record = StampGateRecord {
            network: Network::Testnet,
            backend: BUDZERO_V2_BACKEND,
            legs_per_proof: 256,
            proof_bytes: 262_144,
            proven_soundness_bits: 128,
            independent_verifiers_agree: true,
            fault_free_testnet_days: 30,
        };
        assert!(gate_recorded_in(&[record], Network::Testnet));
        assert!(!gate_recorded_in(&[record], Network::Mainnet));
        for weak in [
            StampGateRecord {
                legs_per_proof: 255,
                ..record
            },
            StampGateRecord {
                proof_bytes: 262_145,
                ..record
            },
            StampGateRecord {
                proven_soundness_bits: 127,
                ..record
            },
            StampGateRecord {
                independent_verifiers_agree: false,
                ..record
            },
            StampGateRecord {
                fault_free_testnet_days: 29,
                ..record
            },
        ] {
            assert!(!gate_recorded_in(&[weak], Network::Testnet));
        }
    }
}
