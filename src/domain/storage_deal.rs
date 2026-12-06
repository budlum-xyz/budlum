//! B.U.D. storage deals and retrieval challenges (
//! Vision).
//!
//! **Production boundary:** the `BudZKVM` `VerifyMerkle` 64-depth soundness gate
//! Is still treated as incomplete for mainnet claims. Every `open_deal` requires
//! A structurally valid `ProofEnvelope` plus `storage_root`, and challenge answers
//! Bind that envelope to chain/deal/challenge context, but this module must not
//! Market the result as full Proof-of-Storage until the independent proof gate is
//! Closed.
//!
//! Two availability/proof layers currently coexist:
//!
//! 1. **Merkle envelope binding:** every `open_deal` requires a
//!    `merkle_proof` and `storage_root`; the chain validates envelope shape and
//!    Replay-domain binding. This is a devnet hardening gate, not a mainnet
//!    Durability claim.
//!
//! 2. **Retrieval Challenge:** the interim retrieval challenge remains
//!    As an anti-unresponsiveness mechanism. An operator can pass by holding only
//!    The requested byte range - it does NOT prove full storage. Treat
//!    Slashing-from-missed-challenge as a "this operator is unresponsive" signal,
//!    NOT as a "this operator is destroying provable storage" signal.
//!
//! Data-sovereignty rule: anyone (any account, no
//! Role required) may open a `RetrievalChallenge` and may submit a
//! `StorageDeal`. There is no team-gated "official monitor" role.
//!
//! WIRING: wired - the durability half of this module is driven from
//! the block-end maintenance in `src/chain/storage_maintenance.rs`: the per-object
//! repair margin from `objects_below_own_repair_margin`, the shard view from
//! `under_replicated_shards`, the repair action from
//! `open_repair_tickets_for_free_slots`, and the placement advisory from
//! `annotate_expected_holders`. Re-derive before trusting this paragraph -
//! a wiring note is a claim with an expiry date, not a property of the text it
//! sits next to.

use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::domain::storage_params::StorageDomainParams;
use crate::domain::Hash32;
use crate::storage::content_id::ContentId;
use crate::storage::manifest::ContentManifest;
use bincode::Options;
use bud_proof::ProverAdapter;
use serde::{Deserialize, Serialize};

/// DTO retained for the legacy challenge domain; its RPC was removed.
///
/// Wraps the chain-relevant fields so the JSON shape is explicit and
/// Stable. Decouples the on-chain `RetrievalChallenge` (which carries
/// `opener` as the resolved `Address` and `opener_bond` already debited
/// From the caller's stake) from the request (which is the raw caller
/// Intent).
///
/// **Security:** `opener_signature` is mandatory on Mainnet.
/// The RPC layer verifies that the `opener` address has signed the
/// Challenge intent; without this, any caller could self-report any
/// Address as the opener, making the `opener_bond` anti-spam gate
/// Economically meaningless.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetrievalChallengeRequest {
    pub deal_id: u64,
    pub byte_start: u64,
    pub byte_end: u64,
    pub challenge_epoch: u64,
    pub deadline_epoch: u64,
    pub opener_bond: u64,
    #[serde(default)]
    pub opener: Option<crate::core::address::Address>,
    /// Ed25519 signature over `hash_fields_bytes(["BUD_OPEN_CHALLENGE_V1",
    /// Deal_id, byte_start, byte_end, challenge_epoch, deadline_epoch,
    /// Opener_bond, opener])`. 64 bytes.
    #[serde(default)]
    pub opener_signature: Option<Vec<u8>>,
}

/// Lifecycle status of a `StorageDeal`. Reuses the same enum-tag
/// Convention as the `permissionless::MemberStatus` enum, explicit
/// Variants so the economic surface is auditable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DealStatus {
    /// Active deal, bond locked, fee per epoch accruing.
    Active,
    /// Bond was slashed (challenge missed). The bond is *not* auto-burned
    /// In this layer - it is recorded in `Slashed` and handed to a
    /// Higher-level `Blockchain` accounting path.
    /// This is the explicit "no admin hook, no silent burn" rule.
    Slashed,
    /// Deal reached `deal_end_epoch` and was finalized normally.
    Expired,
}

/// How long an operator that lost a challenge stays out of the storage
/// business, in seconds.
///
/// Six hours. The number is in seconds rather than epochs on purpose: an
/// epoch is `slot_duration_secs * epoch_length_slots`, both governance
/// parameters, so a cooldown written as "67 epochs" would silently become
/// four hours or twelve the next time either is tuned. A punishment whose
/// severity depends on an unrelated timing knob is not a punishment anyone
/// can reason about.
///
/// Six hours is long enough that a machine flapping in and out costs its
/// operator real income, and short enough that a genuine outage does not end
/// a business. Storj measures downtime in days before suspension, but Storj
/// suspends on a rolling *score*; this is a single missed challenge, which is
/// a sharper signal and deserves a lighter, immediate response.
///
/// # What a block producer can do to this clock
///
/// The cooldown is measured against block timestamps, and a producer chooses
/// the timestamp of the block it makes. Consensus bounds that choice: a block
/// dated further ahead than `MAX_FUTURE_BLOCK_TIME_MS` is rejected. So the
/// worst a producer can do is move the chain's clock forward by that drift
/// and shorten someone's cooldown by the same amount.
///
/// Six hours is chosen partly because it dwarfs that window. A punishment
/// measured in seconds would be worth manipulating a timestamp for; one
/// measured in hours is not, and the producer would have to keep doing it
/// block after block while every other node watched the clock run ahead.
pub const MISSED_CHALLENGE_COOLDOWN_SECS: u64 = 6 * 60 * 60;

/// What kind of machine an operator says it is.
///
/// The chain cannot verify this, and does not try. What it can do is hold the
/// operator to the class it claimed: a phone that says it is a phone accepts
/// the phone rules, and a phone that lies its way into a primary replica
/// carries a server's obligations and loses its bond when it sleeps.
///
/// The distinction exists because the two are not interchangeable. A phone is
/// online when its owner happens to be using it. Putting the only copy of
/// something there is not redundancy, it is a coin flip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OperatorClass {
    /// Continuously powered, on mains and a fixed connection.
    #[default]
    AlwaysOn,
    /// A phone, tablet or laptop: online opportunistically, on battery, often
    /// on a metered link.
    Mobile,
}

/// Stand-in bytes hashed when a registry entry cannot be serialized.
///
/// These types are plain owned data with derived `Serialize`, so `bincode`
/// has no failing case here; the previous `expect` guarded a condition that
/// cannot arise. It still must not be a panic: this runs while computing a
/// state root, and every node computes the same root, so aborting on it would
/// take down the whole validator set at once rather than a single node.
/// Hashing a fixed marker keeps the root deterministic across nodes.
const SERIALIZE_FAILED: &[u8] = b"budlum/serialize-failed/storage-registry";

/// Hard byte budget for one deserialized proof envelope.
///
/// A challenge answer is operator-supplied, so a proof blob must be bounded
/// before it is parsed: the envelope's nested `proof_bytes` is copied out of
/// the blob, so an oversized blob doubles whatever the operator sent and lets
/// one answer hold a whole block's worth of bytes hostage in memory. 1 MiB
/// matches the block ceiling and covers the 256 KiB execution-proof ceiling
/// plus the envelope's version-string metadata with room to spare.
const MAX_PROOF_ENVELOPE_BYTES: u64 = 1024 * 1024;

/// Deserialize a [`bud_proof::ProofEnvelope`] under [`MAX_PROOF_ENVELOPE_BYTES`].
fn deserialize_proof_envelope(
    proof_bytes: &[u8],
) -> Result<bud_proof::ProofEnvelope, StorageError> {
    if proof_bytes.len() as u64 > MAX_PROOF_ENVELOPE_BYTES {
        return Err(StorageError::InvalidMerkleProof(format!(
            "proof envelope exceeds the {MAX_PROOF_ENVELOPE_BYTES} byte ceiling"
        )));
    }
    // Fixint, not the `bincode::options()` varint default: envelopes are
    // written by `bincode::serialize`, which is fixint, and a varint reader
    // would reject every honest envelope before it ever saw the limit.
    // `with_limit` also bounds the deserializer's own decoded-byte accounting,
    // so a length-prefixed field cannot ask for more than the budget even on
    // the io::Read path.
    bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_PROOF_ENVELOPE_BYTES)
        .deserialize::<bud_proof::ProofEnvelope>(proof_bytes)
        .map_err(|e| {
            StorageError::InvalidMerkleProof(format!("failed to deserialize ProofEnvelope: {e}"))
        })
}

impl OperatorClass {
    /// Whether this class may hold `replica_index = 0`.
    ///
    /// The primary is the copy a reader reaches for first and the one a repair
    /// rebuilds from when the others are gone. A device that is online when
    /// its owner is awake cannot be that.
    #[must_use]
    pub const fn may_hold_primary(self) -> bool {
        matches!(self, Self::AlwaysOn)
    }
}

/// Storage economics parameters, scoped to a single deal. Per-domain
/// Defaults are in `StorageDomainParams`; this is the per-deal view.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageEconomicsParams {
    /// Bond the operator must lock when opening the deal. In the same
    /// `u64` fixed-point unit as `ConsensusDomain::operator_bond`.
    pub operator_bond: u64,
    /// Price of storing one byte for one epoch, in base units scaled by
    /// [`FEE_RATE_SCALE`].
    ///
    /// This used to be `fee_per_byte_epoch`, a flat price for the deal no matter
    /// how large the shard was. A 1 KiB shard and a 16 MiB shard cost the
    /// same, so the client picked the size and the operator carried it. The
    /// deal already receives the manifest and looks the shard up in it, so
    /// the byte count was available at every call site that computed a price
    /// and simply went unread.
    ///
    /// Scaling exists because a useful per-byte-epoch price is far below one
    /// base unit: at [`FEE_RATE_SCALE`] = 1e9, a rate of `1` prices a 1 GiB
    /// shard at roughly one base unit per epoch. Integer division truncates,
    /// so [`StorageEconomicsParams::total_fee`] multiplies by size and by
    /// epochs before it divides, and never the other way round.
    pub fee_per_byte_epoch: u64,
}

/// Fixed-point denominator for [`StorageEconomicsParams::fee_per_byte_epoch`].
///
/// A price per byte per epoch is a small number. Without a scale the only
/// expressible rates are zero and "one base unit per byte per epoch", and the
/// second is absurd: it charges a gigabyte more per epoch than the total
/// supply. Every arithmetic path divides by this exactly once, at the end.
pub const FEE_RATE_SCALE: u128 = 1_000_000_000;

impl StorageEconomicsParams {
    /// Total client fee for storing `shard_bytes` for `epochs` epochs.
    ///
    /// Multiplication happens in `u128` and before the single division, so a
    /// rate worth less than one base unit per byte per epoch still adds up
    /// over a large shard or a long deal instead of truncating on every term.
    ///
    /// The result is rounded **up**. Truncation is what made the flat price
    /// wrong in the first place, and it comes back in a smaller form here:
    /// integer division sends any deal whose true price is under one base
    /// unit to zero, and a zero fee is free storage that an operator is still
    /// obliged to serve and answer challenges for. Rounding up means a priced
    /// deal always costs something. A deal that is genuinely free is written
    /// as `fee_per_byte_epoch: 0`, which stays zero and says so.
    ///
    /// Saturates rather than wrapping. A deal priced beyond `u64` cannot be
    /// escrowed anyway, and the caller checks the payer balance against the
    /// value returned here, so a saturated total is refused at that check
    /// rather than silently becoming a small number.
    #[must_use]
    pub fn total_fee(&self, shard_bytes: u64, epochs: u64) -> u64 {
        let scaled = u128::from(self.fee_per_byte_epoch)
            .saturating_mul(u128::from(shard_bytes))
            .saturating_mul(u128::from(epochs));
        u64::try_from(scaled.div_ceil(FEE_RATE_SCALE)).unwrap_or(u64::MAX)
    }
}

/// A storage deal binding an operator to host a specific shard of a
/// Specific manifest. One shard may have multiple deals (replication =
/// Different `replica_index`).
const fn default_merkle_depth() -> u8 {
    64
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageDeal {
    // === B.U.D.: Merkle Proof ===

    // 64-depth Merkle proof serialized as [leaf || siblings || path_bits].
    // Present when `verify_merkle = Some(...)`.
    // None = interim challenge mode (compatibility).
    #[serde(default)]
    pub merkle_proof: Option<Vec<u8>>,

    // The global storage root this proof was verified against.
    // Must match `GlobalBlockHeader.storage_root`.
    #[serde(default)]
    pub storage_root: Option<Hash32>,

    // Proof depth: 64 for full verification.
    #[serde(default = "default_merkle_depth")]
    pub merkle_depth: u8,
    pub deal_id: u64,
    pub domain_id: u32,
    pub manifest_id: ContentId,
    pub shard_id: ContentId,
    pub operator: Address,
    pub economics: StorageEconomicsParams,
    /// Size of the shard this deal covers, in bytes, copied from the
    /// manifest at open time.
    ///
    /// The deal is the thing that gets paid, challenged and slashed, and it
    /// outlives the caller's copy of the manifest, so the number the price
    /// was computed from has to travel with it. Reading the manifest again
    /// later would price the deal against whatever the registry holds then,
    /// not against what the payer agreed to.
    ///
    /// `0` is how deals written before per-byte pricing deserialize. Those
    /// were priced flat, and [`StorageDeal::total_fee`] keeps charging them
    /// nothing extra rather than repricing an agreement after the fact.
    #[serde(default)]
    pub shard_bytes: u64,
    /// 0 = primary replica, 1..N = additional replicas. A shard with a
    /// Single replica is `replica_index = 0`; replication = 3 means three
    /// Deals with `replica_index ∈ {0, 1, 2}` for the same `shard_id`.
    pub replica_index: u8,
    pub deal_start_epoch: u64,
    pub deal_end_epoch: u64,
    pub status: DealStatus,
    /// Account that escrowed the fee at open. The unearned part of the fee
    /// goes back to it when the content is pruned. `None` for deals written
    /// before the field existed, which refund nothing.
    #[serde(default)]
    pub payer: Option<Address>,
}

impl StorageDeal {
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.status == DealStatus::Active
    }

    /// Client fee owed for `epochs` epochs of this deal.
    ///
    /// Reads `shard_bytes` recorded at open time rather than looking the
    /// manifest up again, so the price cannot move under an agreement that
    /// has already been escrowed.
    #[must_use]
    pub fn total_fee(&self, epochs: u64) -> u64 {
        self.economics.total_fee(self.shard_bytes, epochs)
    }

    /// Number of epochs the deal is scheduled to last. `0` is a
    /// Configuration error caught at deal-open time.
    #[must_use]
    pub const fn duration_epochs(&self) -> u64 {
        self.deal_end_epoch.saturating_sub(self.deal_start_epoch)
    }
}

/// A pending retrieval challenge. The opener (`opener`) is just a regular
/// Account - no role required. `byte_start`/`byte_end` describe the
/// Sub-range of the shard the operator must hash to answer.
///
/// **WARNING:** answering this challenge only proves
/// The operator holds the requested byte range, not the whole shard.
/// See module-level docs and the README cross-link.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetrievalChallenge {
    pub challenge_id: u64,
    pub deal_id: u64,
    pub shard_id: ContentId,
    pub byte_start: u64,
    pub byte_end: u64,
    pub challenge_epoch: u64,
    pub deadline_epoch: u64,
    pub opener: Address,
    /// Bond the opener locks when opening the challenge. Symmetric to
    /// `submit_registry_slashing_report` in `chain/blockchain.rs` -
    /// Bond is returned on success, burned on false positive. This is
    /// The **data-sovereignty anti-spam mechanism** (no team-gated
    /// Monitor role).
    pub opener_bond: u64,
}

/// Canonical replay domain for a storage challenge STARK proof. Provers and
/// Verifiers must use this complete context; a proof bound only to a storage
/// Root/range hash can be replayed across deals, replicas, challenges or chains.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageChallengeProofContext {
    pub chain_id: u64,
    pub domain_id: u32,
    pub deal_id: u64,
    pub manifest_id: ContentId,
    pub shard_id: ContentId,
    pub replica_index: u8,
    pub operator: Address,
    pub challenge_id: u64,
    pub byte_start: u64,
    pub byte_end: u64,
    pub challenge_epoch: u64,
    pub deadline_epoch: u64,
    pub opener: Address,
    pub responder: Address,
    pub response_epoch: u64,
}

/// What a coding audit asks about: one parity shard, one byte column.
///
/// Deliberately not a stored type. It is derived from entropy and the
/// manifest whenever an audit is opened, so there is no second copy of the
/// selection that could drift from the one the verifier recomputes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodingAudit {
    pub manifest_id: ContentId,
    /// Counts parity shards from zero, so 0 is generator row `k`.
    pub parity_index: u32,
    /// Byte offset within the shard, the same for every shard in the code
    /// word because Reed-Solomon works symbol-wise across equal-length
    /// shards.
    pub column: u64,
}

/// How a stored coding audit ended.
///
/// `Open` is the only state that can still change. The other four are final:
/// a decided audit is never decided a second time, so an operator cannot
/// answer again to repair a `Failed` and a `Missed` cannot be argued away.
/// `Void` closes an audit nobody could answer (the deal is no longer `Active`
/// or the manifest is gone) with no cooldown.
///
/// WIRING: read by ADIM 4b (open and finalize in `apply_block_effects` at
/// epoch start) and 4c (`StorageTx::AnswerCodingAudit`).
/// What a coding audit is allowed to mean.
///
/// **A `Passed` outcome is not evidence of retention.** It says two things:
/// the byte the operator returned is at the drawn column of the audited parity
/// shard the manifest commits to ([`ContentManifest::column_root`]), and the
/// data column it sent alongside encodes to that byte. It does not say the
/// operator still holds the rest of the shard - one byte and `k` more are all
/// it ever sees - so a pass is a spot check, not a proof of storage. Nothing in
/// consensus reads `Passed`: deals stay `Active`, bonds do not move and repair
/// is not suppressed by it, so an audit that passes buys the operator nothing
/// it did not already have.
///
/// The commitment is what makes the first half true. Before it, a memorised
/// consistent column of some other object passed every audit, because the
/// relationship check reads `parity_index` and nothing else. A manifest
/// recorded before column commitments carries no root and keeps that older,
/// weaker meaning; there is nothing to prove against what it did not commit
/// to, and pretending otherwise would refuse honest answers to old audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodingAuditOutcome {
    Open,
    Passed,
    Failed,
    Missed,
    Void,
}

/// A coding audit the registry opened, with the operator it asked and the
/// epoch by which that operator must answer.
///
/// Verification only ever uses this stored copy. A caller who could supply
/// its own [`CodingAudit`] would choose the column, and the audit would test
/// what the operator is known to hold.
///
/// WIRING: created by ADIM 4b (open in `apply_block_effects` at epoch start)
/// and read by ADIM 4c (`StorageTx::AnswerCodingAudit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCodingAudit {
    pub(crate) audit_id: u64,
    pub(crate) audit: CodingAudit,
    pub(crate) deal_id: u64,
    pub(crate) operator: Address,
    pub(crate) opened_epoch: u64,
    pub(crate) deadline_epoch: u64,
    pub(crate) outcome: CodingAuditOutcome,
}

pub struct StorageChallengeRangeInput<'a> {
    pub entropy: &'a Hash32,
    pub deal: &'a StorageDeal,
    pub manifest: &'a ContentManifest,
    pub opener: Address,
    pub challenge_epoch: u64,
    pub deadline_epoch: u64,
    pub requested_len: u64,
    pub challenge_id: u64,
}

impl StorageChallengeProofContext {
    /// Builds a challenge proof context from registry state.
    #[must_use]
    pub const fn from_registry(
        chain_id: u64,
        challenge: &RetrievalChallenge,
        deal: &StorageDeal,
        responder: Address,
        response_epoch: u64,
    ) -> Self {
        Self {
            chain_id,
            domain_id: deal.domain_id,
            deal_id: deal.deal_id,
            manifest_id: deal.manifest_id,
            shard_id: deal.shard_id,
            replica_index: deal.replica_index,
            operator: deal.operator,
            challenge_id: challenge.challenge_id,
            byte_start: challenge.byte_start,
            byte_end: challenge.byte_end,
            challenge_epoch: challenge.challenge_epoch,
            deadline_epoch: challenge.deadline_epoch,
            opener: challenge.opener,
            responder,
            response_epoch,
        }
    }

    #[must_use]
    pub fn digest(&self, storage_root: &Hash32, range_hash: &ContentId) -> [u8; 32] {
        use sha3::{Digest, Keccak256};
        let mut hasher = Keccak256::new();
        hasher.update(b"BDLM_STORAGE_CHALLENGE_CONTEXT_V1");
        hasher.update(self.chain_id.to_le_bytes());
        hasher.update(self.domain_id.to_le_bytes());
        hasher.update(self.deal_id.to_le_bytes());
        hasher.update(self.manifest_id.0);
        hasher.update(self.shard_id.0);
        hasher.update([self.replica_index]);
        hasher.update(self.operator.as_bytes());
        hasher.update(self.challenge_id.to_le_bytes());
        hasher.update(self.byte_start.to_le_bytes());
        hasher.update(self.byte_end.to_le_bytes());
        hasher.update(self.challenge_epoch.to_le_bytes());
        hasher.update(self.deadline_epoch.to_le_bytes());
        hasher.update(self.opener.as_bytes());
        hasher.update(self.responder.as_bytes());
        hasher.update(self.response_epoch.to_le_bytes());
        hasher.update(storage_root);
        hasher.update(range_hash.0);
        hasher.finalize().into()
    }
}

/// The operator's answer to a `RetrievalChallenge`. `range_hash` MUST
/// Equal `ContentId::of_subrange(shard, byte_start, byte_end)`. The
/// Chain does not hold the shard bytes; verification is done by
/// Whoever inspects the response off-chain.
///
/// **Security:** `responder_signature` is mandatory on Mainnet.
/// The RPC layer verifies that the `responder` (the deal's operator)
/// Has signed the response intent; without this, any caller could
/// Self-report the operator address and answer a challenge on their
/// Behalf, bypassing the `NotTheOperator` registry check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetrievalResponse {
    pub challenge_id: u64,
    pub _range_hash: ContentId,
    pub responder: Address,
    pub response_epoch: u64,
    /// Ed25519 signature over `hash_fields_bytes(["BUD_ANSWER_CHALLENGE_V1",
    /// Challenge_id, range_hash, responder, response_epoch])`. 64 bytes.
    #[serde(default)]
    pub responder_signature: Option<Vec<u8>>,
    /// ZK proof bytes (`ProofEnvelope`) certifying the correct challenge answer
    #[serde(default)]
    pub proof_bytes: Option<Vec<u8>>,
}

/// The outcome of a finalized challenge. `Missed` is the only path that
/// Can transition a deal to `Slashed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChallengeOutcome {
    /// Operator answered on time with a hash that matches the requested
    /// Sub-range. Opener bond returned, deal stays `Active`.
    Answered,
    /// Operator answered on time but the hash was wrong. Opener bond
    /// Returned (correct call), operator bond slashed.
    Mismatched,
    /// Deadline elapsed without a response. Operator bond slashed.
    Missed,
    /// Another challenge already slashed the deal while this challenge was
    /// still open. Opener bond returned with zero additional operator slash.
    DealSlashed,
}

/// A finalized challenge with its outcome and the slash amount (if any)
/// To make the economic accounting auditable. `slashed_bond` is a *record*
/// The actual burn is performed by the `Blockchain` accounting path
///, never silently in this layer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChallengeResult {
    pub challenge_id: u64,
    pub deal_id: u64,
    pub outcome: ChallengeOutcome,
    pub finalized_epoch: u64,
    /// Total bond burned if any. 0 for `Answered`.
    pub slashed_bond: u64,
}

/// Fixed devnet/testnet replication target for devnet hardening.
///
/// A missed challenge creates a reallocation ticket for the failed replica slot
/// So independent nodes can observe and repair under-replication without an
/// Off-chain team-operated scheduler. Mainnet storage remains fail-closed until
/// This policy is externally audited and economically approved.
pub const STORAGE_REPLICATION_TARGET: u8 = 3;

/// The step of proven read rate that adds one more replica to a discounted
/// object. Scaled by `ACCESS_SCALE`, in reads per half-life.
///
/// Eight proven reads in one half-life (720 epochs). It is low because what
/// is counted here is not a raw read but a *proven* read: every answered
/// retrieval challenge is one, and the chain opens those sparsely per object.
/// Had the threshold been tuned to raw traffic, no object would ever cross it.
pub const DEMAND_REPLICA_STEP_SCALED: u64 = 8 * crate::storage::living_threshold::ACCESS_SCALE;
pub const REALLOCATION_ACCEPTANCE_EPOCHS: u64 = 4;

/// How long a ticket whose replacement deal opened stays in the registry.
///
/// A ticket is a work item: it exists so a slot that lost its holder gets a
/// new one. Once `accept_reallocation_ticket` opens the replacement deal the
/// work is done, and what remains is a record that says which deal replaced
/// which. That record is worth keeping for a while (`lifecycle_state` reports
/// `ActiveReplacement` from it, and `placements_that_diverged` measures the
/// placement algorithm against it), but not forever: the map had no delete
/// path at all, so every slash and every expiry on the chain grew it by one
/// row for the life of the node.
///
/// The window is long compared with the acceptance deadline on purpose. The
/// question the retained row answers is an audit question, so the row lives
/// through several acceptance windows before it goes. Tickets that still
/// wait for a taker (`Pending`, `UnderReplicated`) are never swept: they are
/// the obligation itself, not a record of one.
const REALLOCATION_RECORD_RETENTION_EPOCHS: u64 = 16 * REALLOCATION_ACCEPTANCE_EPOCHS;

/// Number of epochs a final coding audit stays in the registry. The sweep
/// uses this window and takes no other.
///
/// WIRING: used by `sweep_settled_coding_audits`, called by ADIM 4b at epoch
/// start.
pub const CODING_AUDIT_RECORD_RETENTION_EPOCHS: u64 = REALLOCATION_RECORD_RETENTION_EPOCHS;

/// Number of epochs an audited operator has to answer a coding audit opened
/// at an epoch boundary. It is as long as [`RENEWAL_WINDOW_EPOCHS`], for the
/// same reason: an operator that is online answers well inside it, and a
/// short outage does not turn into a cooldown.
///
/// WIRING: used by `open_epoch_coding_audits`, called by ADIM 4b in
/// `apply_block_effects`.
pub const CODING_AUDIT_ANSWER_WINDOW_EPOCHS: u64 = 4;

/// Most coding audits the chain opens at one epoch boundary.
///
/// WIRING: used by `open_epoch_coding_audits`, called by ADIM 4b in
/// `apply_block_effects`.
pub const CODING_AUDIT_OPENS_PER_EPOCH: usize = 1;

/// How long before a deal matures its operator may renew it unopposed.
///
/// Renewal exists because the two ways a deal ends are not symmetric. A
/// slashed operator is gone and the shard has to be rebuilt somewhere else,
/// which costs a full shard transfer. An operator whose term simply ran out
/// is still holding the bytes: extending its deal costs nothing to move.
///
/// Measured, with the expiry path as it stood (mature, refund the bond, open
/// no ticket): at a 99% per-term renewal rate, a `(10,16)` object reaches `k`
/// after 53 terms, and `LRC k=2000` after 4. The wide codes are the fragile
/// ones here for the same reason they are cheap, they hold very little parity
/// per shard, so the drain that replication would shrug off walks them to the
/// edge in a handful of terms.
///
/// The window is the same length as [`REALLOCATION_ACCEPTANCE_EPOCHS`], so an
/// operator that declines to renew leaves exactly as much time to find a
/// replacement as a slashed one does.
pub const RENEWAL_WINDOW_EPOCHS: u64 = 4;

/// Carriers a manifest may not fall below when the registry cannot read its
/// erasure parameters.
///
/// One. Not a guess at a good replication factor: the registry holds deals
/// for manifests it may not hold, and refusing every expiry for those would
/// let an unregistered id freeze bonds. One is the point past which there is
/// nothing left holding the bytes, which is the only claim this fallback can
/// honestly make without the manifest in hand.
pub const PERMANENCE_FLOOR_DEFAULT: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReallocationStatus {
    Pending,
    ActiveReplacement,
    UnderReplicated,
    EscalatedFault,
    Cancelled,
}

/// Why a reallocation ticket exists.
///
/// `FailedDeal` is the historic path: a slash or an expiry left a slot empty
/// and the ticket names the deal that failed. `NeverPlaced` is the bootstrap
/// path: the manifest lists a shard, the repair band sees zero live replicas,
/// and no deal has ever been opened for that shard. The two are not the same
/// obligation - one replaces a holder, the other places the first one - so the
/// cause is part of the ticket, not a comment next to a zeroed deal id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ReallocationCause {
    /// A prior deal on this slot ended (slash or expiry). `failed_deal_id` is set.
    #[default]
    FailedDeal,
    /// The shard was registered and never held a deal. `failed_deal_id` is 0 and
    /// is not a lookup key.
    NeverPlaced,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageReallocationTicket {
    pub ticket_id: u64,
    pub failed_deal_id: u64,
    pub replacement_deal_id: Option<u64>,
    pub domain_id: u32,
    pub manifest_id: ContentId,
    pub shard_id: ContentId,
    pub replica_index: u8,
    pub slashed_operator: Address,
    pub opened_epoch: u64,
    pub deadline_epoch: u64,
    pub status: ReallocationStatus,
    /// The holder the placement algorithm computed for this shard.
    ///
    /// **A recommendation, not a rule.** Whoever accepts the ticket takes it;
    /// this field only records the answer to "who would rendezvous placement
    /// have chosen". Binding acceptance to it would close the open market and
    /// is a separate policy decision.
    ///
    /// The reason it is recorded is measurability: making divergence visible.
    /// Tickets constantly being taken by other operators says either that the
    /// placement computation does not reflect real capacity or that the
    /// assigned operators are not meeting their obligation. Both are worth
    /// knowing and neither is visible today.
    ///
    /// `None`: the candidate set produced no placement (no staked validator).
    /// An empty recommendation is better than a wrong one.
    #[serde(default)]
    pub expected_holder: Option<Address>,
    /// What opened this ticket. Default `FailedDeal` keeps pre-field tickets
    /// bit-stable under serde defaulting and bincode append-at-end.
    #[serde(default)]
    pub cause: ReallocationCause,
}

impl StorageReallocationTicket {
    /// Whether this ticket is the repair ticket of the failed deal `deal_id`.
    ///
    /// `failed_deal_id` is a key only when the cause is `FailedDeal`. A
    /// `NeverPlaced` ticket stores `0` as a placeholder, and deal ids start at
    /// 0, so comparing the field alone made the first deal the chain accepted
    /// look as if it already had a ticket.
    fn names_failed_deal(&self, deal_id: u64) -> bool {
        self.cause == ReallocationCause::FailedDeal && self.failed_deal_id == deal_id
    }
}

/// On-chain, in-memory registry of all `StorageDeal`s, `RetrievalChallenge`s,
/// And `ChallengeResult`s for a single storage domain. Backed by
/// `BTreeMap` (the same primitive `permissionless::PermissionlessRegistry`
/// Uses) so the registry is deterministic, cloneable, and
/// `bincode`-serializable for sled storage (vision atomic
/// Persistence).
///
/// **No admin hook**, no `pause_all`, no `freeze`, no team-only method
/// (data-sovereignty rule). All state transitions are either
/// Permissionless (anyone can open a deal / challenge) or are computed
/// From the on-chain data (epoch deadline elapses → `Missed`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageRegistry {
    /// Next `deal_id` to assign.
    next_deal_id: u64,
    /// Next `challenge_id` to assign.
    next_challenge_id: u64,
    /// Next reallocation ticket id.
    #[serde(default)]
    next_reallocation_id: u64,
    deals: BTreeMap<u64, StorageDeal>,
    /// Index by `(manifest_id, shard_id)` for `bud_storageGetDealsByShard`
    /// And `bud_storageGetDealsByManifest`. `(deal_id)` is the value
    /// So the index is deterministic and small.
    #[serde(with = "crate::core::map_keys")]
    deals_by_shard: BTreeMap<(ContentId, ContentId), Vec<u64>>,
    challenges: BTreeMap<u64, RetrievalChallenge>,
    results: BTreeMap<u64, ChallengeResult>,
    #[serde(default)]
    reallocations: BTreeMap<u64, StorageReallocationTicket>,
    /// Deterministic O(log N) index of `failed_deal_id` across live `FailedDeal`
    /// reallocation tickets so missed-challenge and expiry settlement avoid
    /// scanning `reallocations` linearly for each failed deal.
    #[serde(default)]
    failed_deal_reallocations: std::collections::BTreeSet<u64>,
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub manifests: BTreeMap<ContentId, ContentManifest>,
    /// Shared dictionaries and how many manifests depend on them.
    ///
    /// The reason this lives here is reference counting: a dictionary cannot
    /// be deleted until the last object depending on it is also gone. If the
    /// count is not kept in the same place as the manifest record the two
    /// diverge and a dictionary still being read becomes deletable.
    #[serde(default)]
    pub dictionaries: crate::storage::dictionary::DictionaryRegistry,
    /// Finalized read evidence per object, newest last.
    ///
    /// The demand signal `storage::living_threshold` needs. It is a log of
    /// finalized events rather than a mutable per-object counter, and that is
    /// the whole design: a counter would have to be agreed on by the network
    /// and written on every read, which is the cost the storage levers exist
    /// to avoid. From the same events at the same epoch every node derives
    /// the same estimate, because the decay is integer halving.
    ///
    /// Only answered retrieval challenges are recorded. A challenge that was
    /// answered correctly is a read the chain **proved** happened; a missed
    /// or mismatched one proves the opposite. Using unproven reads would let
    /// an operator inflate demand for its own content and keep replicas the
    /// network is paying for.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    access_events: BTreeMap<ContentId, Vec<crate::storage::living_threshold::AccessEvent>>,
    /// What each owner declared about content they intend to self-host.
    ///
    /// `MobileSelfContentPolicy` lets an owner mark content critical and name
    /// how many paid replicas it needs. The type existed, was tested, and no
    /// deal path read it, so a phone could take the only copy of something its
    /// owner had already declared too important for a phone.
    ///
    /// Keyed by manifest and shard, because the declaration is about the
    /// content rather than about the device: the same phone may self-host a
    /// holiday photo and be refused a legal document. The manifest is part of
    /// the key because write authority is checked against one manifest, and a
    /// second manifest can carry the same shard.
    ///
    /// The map was keyed by shard alone and is empty on every live chain, so
    /// the key change needs no migration.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub self_host_policies:
        BTreeMap<(ContentId, ContentId), crate::storage::MobileSelfContentPolicy>,
    /// When each operator that missed a challenge may take storage work
    /// again, as a unix timestamp.
    ///
    /// Losing the bond is a one-off cost an operator can price in: fail,
    /// pay, re-register, fail again. The cooldown is what makes flapping
    /// expensive in the dimension that actually hurts, which is time on the
    /// network earning fees. An entry is kept until it expires and is then
    /// pruned, so the map stays proportional to recent failures rather than
    /// to history.
    #[serde(default)]
    operator_cooldowns: BTreeMap<Address, u64>,
    /// What each operator declared itself to be.
    ///
    /// Absent means [`OperatorClass::AlwaysOn`], which is what every operator
    /// registered before this field was implicitly claiming by taking primary
    /// replicas.
    #[serde(default)]
    operator_classes: BTreeMap<Address, OperatorClass>,
    /// Who may open non-public content (view-key permission book).
    ///
    /// Key material stays off-chain; this map is grants only. Classic/2.0
    /// private bodies and Three/3.0 encrypted recipes both use it.
    #[serde(default)]
    pub view_grants: crate::storage::ViewGrantRegistry,
    /// Classic/2.0 confidential body commits (ciphertext root + proof kind).
    /// Three/R1 has no body; this map is the private-body surface only.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub confidential_commits: BTreeMap<ContentId, crate::storage::ConfidentialBodyCommit>,
    /// The address each confidential commit was recorded for. Grants are signed
    /// authorisations, and a signature needs somebody whose word it is.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub confidential_owners: BTreeMap<ContentId, crate::core::address::Address>,
    /// Epoch a ticket reached `ActiveReplacement`, keyed by that epoch, so
    /// the sweep drops due rows without walking the whole map.
    ///
    /// New fields go at the end: the registry row is bincode, which is
    /// positional, so a new field anywhere else would make every stored
    /// registry unreadable. `#[serde(default)]` keeps JSON snapshots taken
    /// before the field loadable. A bincode snapshot from an older build is
    /// refused, not padded.
    #[serde(default)]
    settled_tickets: BTreeMap<u64, Vec<u64>>,
    /// Next id for a stored coding audit.
    ///
    /// Placed after `settled_tickets` and before `coding_audits`: both are
    /// new, and bincode is positional.
    #[serde(default)]
    next_coding_audit_id: u64,
    /// Coding audits the registry opened, by id. Each carries the operator it
    /// asked, its deadline and its outcome, so "who was audited and what
    /// happened" is state every node agrees on instead of a log line.
    #[serde(default)]
    coding_audits: BTreeMap<u64, StoredCodingAudit>,
    /// Epoch a coding audit reached a final outcome, keyed by that epoch, so
    /// the sweep drops due rows without walking the whole map.
    #[serde(default)]
    settled_coding_audits: BTreeMap<u64, Vec<u64>>,
    /// Burned manifests whose prune was refused because an active deal still
    /// had an open retrieval challenge or coding audit. Drained deterministically
    /// once the open challenge/audit closes. Last field: bincode is positional.
    #[serde(default)]
    pending_prunes: std::collections::BTreeSet<ContentId>,
    /// Per-(manifest_id, claimant) ownership claims decoupled from the shared
    /// content-addressed `manifests` deduplication table so first-writer
    /// registration never grants exclusive control over another party's content id.
    #[serde(default)]
    manifest_claims: std::collections::BTreeSet<(ContentId, Address)>,
    /// The storage accounting the block-end maintenance keeps: the reward
    /// cursor that stops an operator being paid twice for an epoch, the
    /// slash and burn totals, and the recent economics events. It used to
    /// live on `Blockchain`, written after the block outside the state
    /// root and restored from a side store.
    #[serde(default)]
    pub economics: StorageEconomicsLedger,
    /// Per-(owner, `content_id`) confidential body commits so a squatter naming
    /// another party's content id cannot block or hijack the real owner's
    /// confidential commit, grant or social-delete surface.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    scoped_confidential_commits:
        BTreeMap<(Address, ContentId), crate::storage::ConfidentialBodyCommit>,
    /// Per-(`manifest_id`, `content_id`, owner) self-host policies so a squatter's
    /// policy applies only to its own deals and cannot block another owner.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    scoped_self_host_policies:
        BTreeMap<(ContentId, ContentId, Address), crate::storage::MobileSelfContentPolicy>,
}

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageEconomicsEventKind {
    OperatorRewardAccrued,
    OperatorBondSlashed,
    /// A deal reached `deal_end_epoch` without being slashed and its operator
    /// bond was returned. The counterpart to `OperatorBondSlashed`: without it
    /// the only recorded end-of-life for a bond was losing it.
    OperatorBondReturned,
    /// A slashed deal's unserved prepaid fee went back to the account that
    /// escrowed it. The deal leaves the supply denominator with the slash, so
    /// the refund is what keeps the committed total level instead of opening
    /// minting headroom the fee never burned.
    PayerRefund,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageEconomicsEvent {
    pub epoch: u64,
    pub deal_id: u64,
    pub operator: Address,
    pub amount: u64,
    pub balance_effect: u64,
    pub kind: StorageEconomicsEventKind,
}

/// How many economics events the ledger keeps. The oldest leave first, so
/// the ledger stays bounded on a chain that runs for years.
pub const MAX_STORAGE_ECONOMICS_EVENTS: usize = 4096;

/// The storage accounting that is consensus state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageEconomicsLedger {
    pub slashed_bond_total: u64,
    pub burned_bond_total: u64,
    pub operator_rewards: BTreeMap<Address, u64>,
    /// The epoch each deal has been paid through: the only thing standing
    /// between an operator and being paid twice for the same epoch.
    pub last_reward_epoch: BTreeMap<u64, u64>,
    pub events: Vec<StorageEconomicsEvent>,
}

impl StorageEconomicsLedger {
    /// Append an event, dropping the oldest past the bound.
    pub fn record(&mut self, event: StorageEconomicsEvent) {
        self.events.push(event);
        if self.events.len() > MAX_STORAGE_ECONOMICS_EVENTS {
            let excess = self.events.len() - MAX_STORAGE_ECONOMICS_EVENTS;
            self.events.drain(..excess);
        }
    }

    /// True when nothing was ever accounted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The digest the registry root folds.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let encoded = bincode::serialize(self).unwrap_or_else(|_| SERIALIZE_FAILED.to_vec());
        hash_fields_bytes(&[b"BDLM_STORAGE_ECONOMICS_LEDGER_V1", &encoded])
    }
}

/// Errors emitted by the registry. Enum-tagged for audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// Caller asked to open a deal for a shard that does not exist in the
    /// Referenced manifest. (We can't know this without the manifest; we
    /// Pass the manifest in for validation.)
    UnknownShard {
        manifest_id: ContentId,
        shard_id: ContentId,
    },
    /// The manifest's `manifest_id` does not derive from its own contents,
    /// so the caller either built it wrong or chose the id deliberately.
    InvalidManifest {
        reason: String,
    },
    /// Deal end epoch must be strictly after start epoch.
    InvalidEpochRange {
        start: u64,
        end: u64,
    },
    /// Operator bond is below the per-domain minimum.
    InsufficientBond {
        required: u64,
        provided: u64,
    },
    /// Opener bond is 0 (would let anyone spam challenges for free).
    ZeroOpenerBond,
    /// A registry id counter reached `u64::MAX`; no further id can be issued.
    IdSpaceExhausted,
    /// Opener bond does not cover the I/O the operator must spend to answer.
    ///
    /// The bond is refunded when the operator answers correctly, so an
    /// attacker who only wants to burn the operator's disk bandwidth pays
    /// nothing. Requiring the bond to scale with the challenged range makes
    /// the griefer's capital scale with the damage, even though it is
    /// eventually returned.
    OpenerBondBelowRangeCost {
        range_len: u64,
        required: u64,
        provided: u64,
    },
    /// Caller referenced a deal that does not exist.
    UnknownDeal(u64),
    /// A deal reached its term while a retrieval challenge was still open on
    /// it.
    ///
    /// The missed-challenge slash settles only an `Active` deal, so letting
    /// the term pass under an open challenge is how an unanswered challenge
    /// stops being slashed: the row leaves `Active`, `finalize_missed_challenge`
    /// refuses with `DealNotActive`, and the opener's bond stays locked. The
    /// deal is held `Active` until the challenge closes and the next sweep
    /// expires it.
    OpenChallengeBlocksExpiry {
        deal_id: u64,
        open_challenges: u32,
    },
    /// A retrieval challenge named an answer deadline past the deal's own term.
    ///
    /// `expire_deal` holds a deal with an unresolved challenge `Active`, because
    /// the missed-answer slash settles only an active row. The deadline the
    /// opener chose therefore decided how long the deal outlived its term: the
    /// bond was not returned, no expiry reallocation opened, and the departed
    /// shard still counted live so repair skipped it. A question about these
    /// bytes has to be answerable inside the term it is asked about.
    ChallengeDeadlinePastDealTerm {
        deal_id: u64,
        deadline_epoch: u64,
        deal_end_epoch: u64,
    },
    /// Caller referenced a challenge that does not exist.
    UnknownChallenge(u64),
    /// Caller referenced a deal that is not `Active` (e.g. tried to
    /// Answer a challenge on a `Slashed` deal).
    DealNotActive(u64),
    /// Expiring this deal would take its object below the shard count a
    /// decode needs.
    ///
    /// A term ending is not a reason to lose an object. The slash path takes
    /// a bond from someone who broke a promise; the expiry path takes nothing
    /// from anyone, so nothing about it justifies making the content
    /// unreadable. The deal stays `Active`, unpaid, until a replacement
    /// carrier accepts the reallocation ticket the sweep already opened.
    ///
    /// Only raised when this deal is the last active replica of its shard
    /// *and* the object is already down to `k` live shards. A shard with a
    /// spare replica may always be let go, because the shard survives.
    ///
    /// Measured on the chosen scheme (n=10, k=7, p=0.99): losing three shards
    /// takes availability from 5.70 nines to 1.17, and losing a fourth means
    /// the object cannot be reconstructed at all.
    ExpiryWouldStrandContent {
        deal_id: u64,
        manifest_id: ContentId,
        shard_id: ContentId,
        /// Live shards the object would be left with, not carriers of this
        /// one shard: the decode threshold is counted in distinct shards.
        remaining_carriers: u32,
        floor: u32,
    },
    /// Caller tried to answer a challenge with the wrong operator
    /// Address (anyone can open; only the deal's operator can answer).
    NotTheOperator {
        expected: Address,
        provided: Address,
    },
    /// Challenge deadline has already passed at response time.
    DeadlineElapsed {
        deadline_epoch: u64,
        now_epoch: u64,
    },
    /// Challenge has already been answered / finalized.
    ChallengeAlreadyResolved(u64),
    /// Manifest with the given `manifest_id` is not registered in the
    /// Storage domain.
    UnknownManifest(ContentId),
    /// A self-hosting device was offered content its own declared profile
    /// says it cannot carry alone.
    ///
    /// `MobileSelfContentPolicy` lets an owner mark content critical and name
    /// how many paid replicas it needs. The rule existed and nothing read it,
    /// so a phone could accept the only copy of something its owner had
    /// already declared too important for a phone.
    SelfHostRefusedByPolicy {
        content_id: ContentId,
        reason: String,
    },
    /// A coding audit was opened against an object with no parity shards.
    ///
    /// There is no relationship to check: under plain replication every
    /// shard is data, and `XOR_j coeff(i, j) * data_j[c]` has no `i` to
    /// range over. Refusing is the honest answer. Returning "correct" would
    /// report a passing audit on an object that was never audited.
    NoParityToAudit {
        manifest_id: ContentId,
    },
    /// Nobody holds the parity shard an audit selected.
    ///
    /// No deal for that shard is `Active`, so there is no operator to ask.
    /// Not the same as an operator failing: no audit is opened.
    NoActiveParityDeal {
        manifest_id: ContentId,
        parity_index: u32,
    },
    /// Caller referenced a coding audit that does not exist.
    UnknownCodingAudit(u64),
    /// The coding audit already has an outcome. Answers are accepted once.
    CodingAuditNotOpen(u64),
    /// Someone other than the audited operator tried to answer.
    CodingAuditWrongResponder {
        audit_id: u64,
    },
    /// The selected deal already has an `Open` coding audit.
    CodingAuditAlreadyOpen {
        deal_id: u64,
    },
    /// The audit's answer did not satisfy the coding relationship.
    ///
    /// Column `column` of parity shard `parity_index` is not what the
    /// generator says it must be, given the data bytes at that column. The
    /// operator either miscomputed the parity or is serving bytes that are
    /// not the parity it was paid to hold.
    ParityColumnMismatch {
        manifest_id: ContentId,
        parity_index: u32,
        column: u64,
    },
    /// The manifest carries a column commitment for the audited parity shard
    /// and the answer did not prove its byte against it.
    ///
    /// This is a FAILED audit, not a refused answer: the operator was asked for
    /// a byte of a shard it claims to hold, and could not show that the byte is
    /// part of that shard. A memorised column of some other codeword is exactly
    /// what this refusal exists to catch.
    CodingAuditColumnProofRejected {
        manifest_id: ContentId,
        parity_index: u32,
        column: u64,
    },
    /// B.U.D.: `merkle_proof` and `storage_root` are mandatory
    /// Now that `VerifyMerkle` production gate is open.
    MerkleProofRequired,
    /// B.U.D.: the provided merkle proof failed format validation
    /// Or STARK verification. The proof must be a valid `ProofEnvelope`.
    InvalidMerkleProof(String),
    /// The replica index is not below [`STORAGE_REPLICATION_TARGET`]. No
    /// object has more replica slots than that, so a larger index names a
    /// slot that does not exist.
    ReplicaIndexOutOfRange {
        replica_index: u8,
        max: u8,
    },
    /// Too many concurrent open challenges for a single deal.
    TooManyOpenChallenges {
        deal_id: u64,
        max: usize,
    },
    /// Too many concurrent open challenges across every manifest
    /// of one operator. The (operator, manifest) interval alone lets an
    /// attacker scale I/O with the number of manifests.
    TooManyOpenChallengesPerOperator {
        operator: Address,
        max: usize,
    },
    /// A recently challenged operator/manifest pair cannot be challenged again
    /// Until the canonical epoch shown here. This prevents cheap repeated
    /// Retrieval probes that let an operator retain only the last requested
    /// Range.
    ChallengeRateLimited {
        operator: Address,
        manifest_id: ContentId,
        minimum_next_epoch: u64,
    },
    UnknownReallocationTicket(u64),
    ReallocationNotPending(u64),
    ReplacementOperatorMatchesSlashed(Address),
    /// The operator lost a challenge recently and is serving its cooldown.
    ///
    /// Carries the timestamp it may open deals again, so the caller can say
    /// how long is left rather than only that the door is shut.
    OperatorInCooldown {
        operator: Address,
        until_unix_secs: u64,
    },
    /// A mobile operator asked for `replica_index = 0`.
    ///
    /// The primary is the copy a reader reaches first and a repair rebuilds
    /// from. A device that is online when its owner is awake cannot be it.
    MobileOperatorCannotHoldPrimary(Address),
    /// A request arrived at the retired legacy content-registration door.
    /// B.U.D. 3.0 uses the separate `StorageTxV3` transaction door instead.
    Bud3NotReady,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownShard {
                manifest_id,
                shard_id,
            } => write!(f, "shard {shard_id} not in manifest {manifest_id}"),
            Self::InvalidManifest { reason } => {
                write!(f, "manifest rejected: {reason}")
            }
            Self::InvalidEpochRange { start, end } => {
                write!(f, "deal epoch range {start}..{end} invalid")
            }
            Self::InsufficientBond { required, provided } => {
                write!(f, "operator bond {provided} below required {required}")
            }
            Self::OperatorInCooldown {
                operator,
                until_unix_secs,
            } => write!(
                f,
                "operator {operator} missed a challenge and cannot take storage \
                 work until unix {until_unix_secs}"
            ),
            Self::MobileOperatorCannotHoldPrimary(operator) => write!(
                f,
                "operator {operator} is registered as mobile and cannot hold \
                 replica_index 0; a phone is online when its owner is, which \
                 is not what a primary copy means"
            ),
            Self::Bud3NotReady => write!(
                f,
                "legacy content registration is closed; use B.U.D. 3.0 storage transactions"
            ),
            Self::ZeroOpenerBond => write!(f, "opener_bond must be > 0"),
            Self::IdSpaceExhausted => write!(f, "registry id counter is exhausted"),
            Self::OpenerBondBelowRangeCost {
                range_len,
                required,
                provided,
            } => write!(
                f,
                "opener_bond {provided} below {required} required for a \
                 {range_len}-byte challenge range"
            ),
            Self::UnknownDeal(id) => write!(f, "unknown deal {id}"),
            Self::ChallengeDeadlinePastDealTerm {
                deal_id,
                deadline_epoch,
                deal_end_epoch,
            } => write!(
                f,
                "challenge deadline epoch {deadline_epoch} on deal {deal_id} runs past its term \
                 {deal_end_epoch}: the deal would be held Active for the whole window"
            ),
            Self::UnknownChallenge(id) => write!(f, "unknown challenge {id}"),
            Self::DealNotActive(id) => write!(f, "deal {id} is not Active"),
            Self::OpenChallengeBlocksExpiry {
                deal_id,
                open_challenges,
            } => write!(
                f,
                "deal {deal_id} reached its term with {open_challenges} challenge(s) still open: \
                 a missed answer could never be slashed under an expired deal"
            ),
            Self::ExpiryWouldStrandContent {
                deal_id,
                manifest_id,
                shard_id,
                remaining_carriers,
                floor,
            } => write!(
                f,
                "expiring deal {deal_id} would drop the last replica of shard {shard_id}, \
                 leaving manifest {manifest_id} with {remaining_carriers} live shards, \
                 below the {floor} a decode needs"
            ),
            Self::NotTheOperator { expected, provided } => {
                write!(
                    f,
                    "response signed by {provided} but deal operator is {expected}"
                )
            }
            Self::DeadlineElapsed {
                deadline_epoch,
                now_epoch,
            } => write!(
                f,
                "challenge deadline {deadline_epoch} elapsed at epoch {now_epoch}"
            ),
            Self::ChallengeAlreadyResolved(id) => {
                write!(f, "challenge {id} already resolved")
            }
            Self::UnknownManifest(id) => write!(f, "unknown manifest {id}"),
            Self::SelfHostRefusedByPolicy { content_id, reason } => write!(
                f,
                "self-hosting {content_id} refused by the owner's own policy: {reason}"
            ),
            Self::NoParityToAudit { manifest_id } => write!(
                f,
                "manifest {manifest_id} has no parity shards, so there is no \
                 coding relationship to audit"
            ),
            Self::NoActiveParityDeal {
                manifest_id,
                parity_index,
            } => write!(
                f,
                "no active deal holds parity shard {parity_index} of manifest {manifest_id}"
            ),
            Self::UnknownCodingAudit(id) => write!(f, "unknown coding audit {id}"),
            Self::CodingAuditNotOpen(id) => {
                write!(f, "coding audit {id} already has an outcome")
            }
            Self::CodingAuditWrongResponder { audit_id } => write!(
                f,
                "coding audit {audit_id} was not addressed to this responder"
            ),
            Self::CodingAuditAlreadyOpen { deal_id } => {
                write!(f, "deal {deal_id} already has an open coding audit")
            }
            Self::CodingAuditColumnProofRejected {
                manifest_id,
                parity_index,
                column,
            } => write!(
                f,
                "the coding audit answer for manifest {} parity {parity_index} column {column} \
                 did not prove its byte against the shard's column commitment",
                hex::encode(manifest_id.0)
            ),
            Self::ParityColumnMismatch {
                manifest_id,
                parity_index,
                column,
            } => write!(
                f,
                "parity shard {parity_index} of manifest {manifest_id} is not \
                 the parity the generator requires at column {column}"
            ),
            Self::MerkleProofRequired => write!(
                f,
                "merkle_proof and storage_root are mandatory (VerifyMerkle gate open)"
            ),
            Self::InvalidMerkleProof(ref reason) => {
                write!(f, "invalid merkle proof - {reason}")
            }
            Self::ReplicaIndexOutOfRange { replica_index, max } => {
                write!(f, "replica index {replica_index} is not below {max}")
            }
            Self::TooManyOpenChallenges { deal_id, max } => {
                write!(f, "too many open challenges for deal {deal_id} (max {max})")
            }
            Self::TooManyOpenChallengesPerOperator { operator, max } => {
                write!(
                    f,
                    "too many open challenges for operator {operator} (max {max})"
                )
            }
            Self::ChallengeRateLimited {
                operator,
                manifest_id,
                minimum_next_epoch,
            } => write!(
                f,
                "operator {operator} was recently challenged for manifest {manifest_id}; retry at epoch {minimum_next_epoch}"
            ),
            Self::UnknownReallocationTicket(id) => {
                write!(f, "unknown storage reallocation ticket {id}")
            }
            Self::ReallocationNotPending(id) => {
                write!(f, "storage reallocation ticket {id} is not pending")
            }
            Self::ReplacementOperatorMatchesSlashed(operator) => write!(
                f,
                "replacement operator {operator} matches the slashed operator"
            ),
        }
    }
}

impl std::error::Error for StorageError {}

/// Self-contained 64-depth `VerifyMerkle` Plonky3 STARK challenge proof bundle.
///
/// Convenience: storage operator clients submit [`StorageChallengeProofBundle`]
/// proofs serialized into `StorageTx::AnswerChallenge`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageChallengeProofBundle {
    pub context_digest: [u8; 32],
    pub merkle_key: u64,
    pub leaf: [u64; 4],
    pub siblings: Vec<[u64; 4]>,
    pub claimed_root: [u64; 4],
    pub envelope: bud_proof::ProofEnvelope,
}

fn storage_challenge_hash4(tag: &[u8], a: &[u8], b: &[u8], level: u64) -> [u64; 4] {
    let digest = crate::core::hash::hash_fields_bytes(&[tag, a, b, &level.to_le_bytes()]);
    let mut out = [0u64; 4];
    for (idx, chunk) in digest.as_chunks::<8>().0.iter().enumerate() {
        let arr: [u8; 8] = *chunk;
        out[idx] = u64::from_le_bytes(arr) % bud_vm::GOLDILOCKS_P;
    }
    out
}

fn storage_challenge_merkle_program() -> (Vec<u64>, [u8; 32]) {
    use bud_isa::{Instruction, Opcode};
    use sha3::{Digest, Keccak256};

    let program = vec![
        Instruction {
            opcode: Opcode::VerifyMerkle,
            rd: 1,
            rs1: 2,
            rs2: 3,
            imm: 256,
        }
        .encode(),
        Instruction {
            opcode: Opcode::Halt,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
        }
        .encode(),
    ];
    let mut program_bytes = Vec::with_capacity(program.len() * std::mem::size_of::<u64>());
    for &inst in &program {
        program_bytes.extend_from_slice(&inst.to_le_bytes());
    }
    let mut program_hasher = Keccak256::new();
    program_hasher.update(&program_bytes);
    let program_hash: [u8; 32] = program_hasher.finalize().into();
    (program, program_hash)
}

fn seed_storage_challenge_vm(
    vm: &mut bud_vm::Vm,
    merkle_key: u64,
    leaf: &[u64; 4],
    siblings: &[[u64; 4]],
    claimed_root: &[u64; 4],
) {
    let mut words = Vec::with_capacity(bud_vm::MERKLE_WINDOW_WORDS);
    words.push(merkle_key);
    words.extend_from_slice(leaf);
    for sib in siblings {
        words.extend_from_slice(sib);
    }
    words.extend_from_slice(claimed_root);
    for (i, word) in words.iter().enumerate() {
        let off = 256 + i * 8;
        vm.memory[off..off + 8].copy_from_slice(&word.to_le_bytes());
    }
}

/// Produce a real 64-depth `VerifyMerkle` Plonky3 STARK proof bundle bound to
/// `context`, `storage_root`, and `range_hash`.
///
/// Convenience: storage operator clients build `StorageTx::AnswerChallenge`
/// proof payloads with [`prove_storage_challenge_proof`].
///
/// # Errors
///
/// Returns [`StorageError::InvalidMerkleProof`] if VM execution or STARK proving fails.
pub fn prove_storage_challenge_proof(
    context: &StorageChallengeProofContext,
    storage_root: &Hash32,
    range_hash: &ContentId,
) -> Result<Vec<u8>, StorageError> {
    prove_storage_challenge_proof_with_mode(context, storage_root, range_hash, true)
}

/// Build an isolated AIR witness for negative tests without activating
/// `VerifyMerkle` on a production chain. The default verifier still rejects
/// this bundle and it can never earn storage credit.
#[cfg(test)]
pub(crate) fn prove_storage_challenge_proof_for_isolated_air_tests(
    context: &StorageChallengeProofContext,
    storage_root: &Hash32,
    range_hash: &ContentId,
) -> Result<Vec<u8>, StorageError> {
    prove_storage_challenge_proof_with_mode(context, storage_root, range_hash, false)
}

fn prove_storage_challenge_proof_with_mode(
    context: &StorageChallengeProofContext,
    storage_root: &Hash32,
    range_hash: &ContentId,
    mainnet_mode: bool,
) -> Result<Vec<u8>, StorageError> {
    let context_digest = context.digest(storage_root, range_hash);
    let key_arr: [u8; 8] = context_digest[..8].try_into().unwrap_or([0u8; 8]);
    let merkle_key = u64::from_le_bytes(key_arr);
    let leaf = storage_challenge_hash4(
        b"BDLM_STORAGE_CHALLENGE_LEAF_V1",
        &context_digest,
        &range_hash.0,
        0,
    );
    let siblings: Vec<[u64; 4]> = (0..64u64)
        .map(|lvl| {
            storage_challenge_hash4(
                b"BDLM_STORAGE_CHALLENGE_SIBLING_V1",
                storage_root,
                &context_digest,
                lvl,
            )
        })
        .collect();
    let mut cur = leaf;
    for (i, sibling) in siblings.iter().enumerate() {
        cur = if ((merkle_key >> i) & 1) == 0 {
            bud_vm::merkle_node(cur, *sibling)
        } else {
            bud_vm::merkle_node(*sibling, cur)
        };
    }
    let claimed_root = cur;

    let (program, program_hash) = storage_challenge_merkle_program();
    let mut vm = bud_vm::Vm::with_mainnet_mode(8192, 1_000_000, mainnet_mode);
    seed_storage_challenge_vm(&mut vm, merkle_key, &leaf, &siblings, &claimed_root);
    let receipt = vm.run_receipt(&program);
    if !receipt.success || vm.registers[1] != 1 {
        return Err(StorageError::InvalidMerkleProof(
            "VerifyMerkle VM execution failed while generating proof".into(),
        ));
    }

    let initial_state_root = bud_proof::initial_state_root_of(
        bud_proof::memory_image_commitment_of_reads(&bud_proof::initial_memory_reads(&vm.trace)),
        bud_proof::register_image_commitment_of_reads(&bud_proof::initial_register_reads(
            &vm.trace,
        )),
    );
    let mut sender_bytes = [0u8; 8];
    sender_bytes.copy_from_slice(&context.responder.as_bytes()[..8]);
    let public_inputs = bud_proof::ExecutionPublicInputs {
        chain_id: context.chain_id,
        program_hash,
        initial_state_root,
        final_state_root: receipt.state_writes_digest,
        sender: u64::from_le_bytes(sender_bytes),
        nonce: context.challenge_id,
        block_height: context.response_epoch,
        gas_limit: vm.gas_limit,
        gas_used: vm.gas_used,
        exit_code: receipt.exit_code,
        trace_len: u64::try_from(vm.trace.len()).unwrap_or(u64::MAX),
        event_digest: bud_proof::event_digest_from_events(&receipt.events),
        state_writes_digest: receipt.state_writes_digest,
    };
    let envelope = bud_proof::DefaultAdapter::prove(&vm.trace, &public_inputs, &program)
        .map_err(|e| StorageError::InvalidMerkleProof(format!("STARK prove failed: {e:?}")))?;
    let bundle = StorageChallengeProofBundle {
        context_digest,
        merkle_key,
        leaf,
        siblings,
        claimed_root,
        envelope,
    };
    bincode::serialize(&bundle)
        .map_err(|e| StorageError::InvalidMerkleProof(format!("bundle serialize: {e}")))
}

impl StorageRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn manifest_count(&self) -> usize {
        self.manifests.len()
    }

    #[must_use]
    pub fn deal_count(&self) -> usize {
        self.deals.len()
    }

    #[must_use]
    pub fn challenge_count(&self) -> usize {
        self.challenges.len()
    }

    #[must_use]
    pub fn result_count(&self) -> usize {
        self.results.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.next_deal_id == 0
            && self.next_challenge_id == 0
            && self.next_reallocation_id == 0
            && self.deals.is_empty()
            && self.deals_by_shard.is_empty()
            && self.challenges.is_empty()
            && self.results.is_empty()
            && self.reallocations.is_empty()
            && self.failed_deal_reallocations.is_empty()
            && self.settled_tickets.is_empty()
            && self.next_coding_audit_id == 0
            && self.coding_audits.is_empty()
            && self.settled_coding_audits.is_empty()
            && self.operator_cooldowns.is_empty()
            && self.operator_classes.is_empty()
            && self.manifests.is_empty()
            && self.confidential_commits.is_empty()
            && self.confidential_owners.is_empty()
            && self.manifest_claims.is_empty()
            && self.scoped_confidential_commits.is_empty()
            && self.scoped_self_host_policies.is_empty()
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_STORAGE_REGISTRY_V1");
        hasher.update(self.next_deal_id.to_le_bytes());
        hasher.update(self.next_challenge_id.to_le_bytes());
        hasher.update(self.next_reallocation_id.to_le_bytes());
        // Cooldowns and declared classes decide who may open a deal, so two
        // nodes that disagree about them would accept different blocks. Both
        // maps are `BTreeMap`, so iteration order is the key order and every
        // node hashes the same bytes.
        for (operator, until) in &self.operator_cooldowns {
            hasher.update(operator.as_bytes());
            hasher.update(until.to_le_bytes());
        }
        for (operator, class) in &self.operator_classes {
            hasher.update(operator.as_bytes());
            hasher.update([match class {
                OperatorClass::AlwaysOn => 0u8,
                OperatorClass::Mobile => 1u8,
            }]);
        }
        for deal in self.deals.values() {
            hasher.update(bincode::serialize(deal).unwrap_or_else(|_| SERIALIZE_FAILED.to_vec()));
        }
        for ((manifest_id, shard_id), deal_ids) in &self.deals_by_shard {
            hasher.update(manifest_id.0);
            hasher.update(shard_id.0);
            for deal_id in deal_ids {
                hasher.update(deal_id.to_le_bytes());
            }
        }
        for challenge in self.challenges.values() {
            hasher.update(
                bincode::serialize(challenge).unwrap_or_else(|_| SERIALIZE_FAILED.to_vec()),
            );
        }
        for result in self.results.values() {
            hasher.update(bincode::serialize(result).unwrap_or_else(|_| SERIALIZE_FAILED.to_vec()));
        }
        for ticket in self.reallocations.values() {
            hasher.update(bincode::serialize(ticket).unwrap_or_else(|_| SERIALIZE_FAILED.to_vec()));
        }
        for failed_deal_id in &self.failed_deal_reallocations {
            hasher.update(failed_deal_id.to_le_bytes());
        }
        // The settled-ticket queue decides which tickets the next sweep
        // drops, so two registries with the same tickets and different
        // queues would diverge one epoch later; fold it in now, not then.
        for (epoch, ticket_ids) in &self.settled_tickets {
            hasher.update(epoch.to_le_bytes());
            for ticket_id in ticket_ids {
                hasher.update(ticket_id.to_le_bytes());
            }
        }
        for manifest in self.manifests.values() {
            hasher
                .update(bincode::serialize(manifest).unwrap_or_else(|_| SERIALIZE_FAILED.to_vec()));
        }
        // A confidential body and the address that speaks for it decide whether a
        // view grant opens bytes, so two nodes disagreeing about either would
        // accept different blocks. Both maps are `BTreeMap`, keyed by the content
        // id, so every node hashes the same bytes in the same order. The commit is
        // folded through `commitment()` rather than its serialization: the
        // commitment is the value the chain promised, and pinning the serialized
        // struct would make a field that cannot change the promise (a re-ordered
        // enum variant, say) change the state root.
        //
        // An empty pair of maps contributes no bytes, which is what keeps a chain
        // that has never held a confidential body at exactly the root it had
        // before this fold existed.
        for (content_id, commit) in &self.confidential_commits {
            hasher.update(content_id.0);
            hasher.update(commit.commitment());
        }
        for (content_id, owner) in &self.confidential_owners {
            hasher.update(content_id.0);
            hasher.update(owner.as_bytes());
        }
        // A live view grant decides whether bytes are opened, and a self-host
        // declaration decides whether an object may sit on a device without paid
        // replicas. Both are enforced while a block is applied, so a node holding
        // a different book accepts a block its peers reject. The grant book is
        // folded through its own digest, and only after the first id was handed
        // out: a chain that never issued a grant keeps the bytes it had, while an
        // issue followed by a revoke still leaves its mark.
        if self.view_grants.issued() > 0 {
            hasher.update(self.view_grants.root());
        }
        for ((manifest_id, content_id), policy) in &self.self_host_policies {
            hasher.update(manifest_id.0);
            hasher.update(content_id.0);
            hasher.update(bincode::serialize(policy).unwrap_or_else(|_| SERIALIZE_FAILED.to_vec()));
        }
        // Stored coding audits decide who sits in a cooldown and when, so a
        // node that disagrees about one accepts different blocks. Empty
        // contributes no bytes: a chain that never opened an audit keeps the
        // root it had. The counter is folded only after the first id was
        // handed out, for the same reason.
        if self.next_coding_audit_id > 0 {
            hasher.update(self.next_coding_audit_id.to_le_bytes());
        }
        for stored in self.coding_audits.values() {
            hasher.update(bincode::serialize(stored).unwrap_or_else(|_| SERIALIZE_FAILED.to_vec()));
        }
        // The retention queue decides which final audits the next sweep
        // drops, so it is folded for the reason the settled-ticket queue is.
        // Empty contributes no bytes.
        if !self.settled_coding_audits.is_empty() {
            hasher.update(b"BDLM_STORAGE_CODING_AUDIT_QUEUE_V1");
        }
        for (epoch, audit_ids) in &self.settled_coding_audits {
            hasher.update(epoch.to_le_bytes());
            // The length keeps the encoding injective: without it
            // `{5: [7, 9, 11]}` and `{5: [7], 9: [11]}` hash the same bytes.
            hasher.update((audit_ids.len() as u64).to_le_bytes());
            for audit_id in audit_ids {
                hasher.update(audit_id.to_le_bytes());
            }
        }
        // Proven reads drive the replica demand and so the repair tickets, and
        // the dictionary reference counts decide when a dictionary may be
        // deleted. Two nodes that disagreed about either showed equal roots
        // until the tickets diverged. Empty contributes no bytes, so a chain
        // with no read evidence and no dictionary keeps the root it had.
        if !self.access_events.is_empty() {
            hasher.update(b"BDLM_STORAGE_ACCESS_EVENTS_V1");
            hasher.update((self.access_events.len() as u64).to_le_bytes());
        }
        for (manifest_id, events) in &self.access_events {
            hasher.update(manifest_id.0);
            // The length keeps the encoding injective across manifests.
            hasher.update((events.len() as u64).to_le_bytes());
            for event in events {
                hasher.update(event.epoch.to_le_bytes());
                hasher.update(event.count.to_le_bytes());
            }
        }
        if !self.dictionaries.has_no_dictionaries() {
            hasher.update(self.dictionaries.dictionary_root());
        }
        // Burned manifests queued because an open challenge or coding audit
        // temporarily refused pruning: two nodes disagreeing about this set
        // would prune (and credit bonds/refunds) at different later heights.
        // Empty contributes no bytes so chains with no queued prunes keep their root.
        if !self.pending_prunes.is_empty() {
            hasher.update(b"BDLM_STORAGE_PENDING_PRUNES_V1");
            hasher.update((self.pending_prunes.len() as u64).to_le_bytes());
            for manifest_id in &self.pending_prunes {
                hasher.update(manifest_id.0);
            }
        }
        if !self.manifest_claims.is_empty() {
            hasher.update(b"BDLM_STORAGE_MANIFEST_CLAIMS_V1");
            hasher.update((self.manifest_claims.len() as u64).to_le_bytes());
            for (manifest_id, claimant) in &self.manifest_claims {
                hasher.update(manifest_id.0);
                hasher.update(claimant.as_bytes());
            }
        }
        // The reward cursor decides what the next maintenance pays, so two
        // nodes that disagree about it pay different amounts a block later.
        // Empty contributes no bytes.
        if !self.economics.is_empty() {
            hasher.update(self.economics.root());
        }
        if !self.scoped_confidential_commits.is_empty() {
            hasher.update(b"BDLM_STORAGE_SCOPED_COMMITS_V1");
            hasher.update((self.scoped_confidential_commits.len() as u64).to_le_bytes());
            for ((owner, content_id), commit) in &self.scoped_confidential_commits {
                hasher.update(owner.as_bytes());
                hasher.update(content_id.0);
                hasher.update(commit.commitment());
            }
        }
        if !self.scoped_self_host_policies.is_empty() {
            hasher.update(b"BDLM_STORAGE_SCOPED_SELF_HOST_V1");
            hasher.update((self.scoped_self_host_policies.len() as u64).to_le_bytes());
            for ((manifest_id, content_id, owner), policy) in &self.scoped_self_host_policies {
                hasher.update(manifest_id.0);
                hasher.update(content_id.0);
                hasher.update(owner.as_bytes());
                hasher.update(
                    bincode::serialize(policy).unwrap_or_else(|_| SERIALIZE_FAILED.to_vec()),
                );
            }
        }
        hasher.finalize().into()
    }

    /// Register a manifest so subsequent deal-opens can validate
    /// `(manifest_id, shard_id)` membership. Idempotent, re-registering
    /// The same `manifest_id` is a no-op (per the chain-only rule: the
    /// Canonical manifest lives in `ContentManifest`; this index only
    /// Tracks "is this manifest known to the storage domain?").
    /// Record what an owner declared about content they intend to self-host.
    ///
    /// The declaration is validated against the device profile that made it,
    /// so a policy naming a different owner, or marking content critical while
    /// asking for no paid replicas, is refused at the door rather than stored
    /// and read later by something that trusts it.
    ///
    /// # Errors
    ///
    /// [`StorageError::SelfHostRefusedByPolicy`] when the policy and the
    /// profile disagree, carrying the reason so the caller can show it.
    pub fn declare_self_host_policy(
        &mut self,
        manifest_id: ContentId,
        policy: crate::storage::MobileSelfContentPolicy,
        profile: &crate::storage::MobileSelfProfile,
    ) -> Result<(), StorageError> {
        policy.validate_against_profile(profile).map_err(|reason| {
            StorageError::SelfHostRefusedByPolicy {
                content_id: policy.content_id,
                reason,
            }
        })?;
        let owner = policy.owner;
        if owner != Address::zero() {
            self.scoped_self_host_policies
                .insert((manifest_id, policy.content_id, owner), policy.clone());
        }
        if !self
            .self_host_policies
            .contains_key(&(manifest_id, policy.content_id))
            || self.owner_of(&manifest_id) == Some(owner)
        {
            self.self_host_policies
                .insert((manifest_id, policy.content_id), policy);
        }
        Ok(())
    }

    /// Owner-scoped check for mobile self-hosting so a squatter's policy on a
    /// shared `manifest_id` governs only its own deals, never another owner's.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn check_self_host_allowed_for_owner(
        &self,
        manifest_id: &ContentId,
        content_id: &ContentId,
        owner: &Address,
    ) -> Result<(), StorageError> {
        if *owner == Address::zero() {
            return self.check_self_host_allowed(manifest_id, content_id);
        }
        let policy = self
            .scoped_self_host_policies
            .get(&(*manifest_id, *content_id, *owner))
            .or_else(|| {
                self.self_host_policies
                    .get(&(*manifest_id, *content_id))
                    .filter(|p| p.owner == *owner || p.owner == Address::zero())
            });
        let Some(policy) = policy else {
            return Ok(());
        };
        if !policy.self_host_allowed {
            return Err(StorageError::SelfHostRefusedByPolicy {
                content_id: *content_id,
                reason: "the owner turned self-hosting off for this content".into(),
            });
        }
        let paid = self.active_replica_count(manifest_id, content_id);
        let required = usize::from(policy.required_paid_replicas);
        if paid < required {
            return Err(StorageError::SelfHostRefusedByPolicy {
                content_id: *content_id,
                reason: format!(
                    "the owner asked for {required} paid replica(s) before \
                     self-hosting and {paid} are open"
                ),
            });
        }
        Ok(())
    }

    /// Whether this content may sit on a self-hosting device with the paid
    /// replicas currently open for it.
    ///
    /// Returns `Ok(())` when no policy was declared, because content nobody
    /// said anything about is not content anybody restricted. What it refuses
    /// is the case the type was written for: an owner marked something
    /// critical, asked for `n` paid replicas, and fewer than `n` exist.
    ///
    /// # Errors
    ///
    /// [`StorageError::SelfHostRefusedByPolicy`] when self-hosting is off for
    /// this content, or when the paid replicas the owner asked for are not
    /// there.
    pub fn check_self_host_allowed(
        &self,
        manifest_id: &ContentId,
        content_id: &ContentId,
    ) -> Result<(), StorageError> {
        let Some(policy) = self.self_host_policies.get(&(*manifest_id, *content_id)) else {
            return Ok(());
        };
        if !policy.self_host_allowed {
            return Err(StorageError::SelfHostRefusedByPolicy {
                content_id: *content_id,
                reason: "the owner turned self-hosting off for this content".into(),
            });
        }
        let paid = self.active_replica_count(manifest_id, content_id);
        let required = usize::from(policy.required_paid_replicas);
        if paid < required {
            return Err(StorageError::SelfHostRefusedByPolicy {
                content_id: *content_id,
                reason: format!(
                    "the owner asked for {required} paid replica(s) before \
                     self-hosting and {paid} are open"
                ),
            });
        }
        Ok(())
    }

    /// Record that `operator` may not take storage work until
    /// `now_unix_secs + MISSED_CHALLENGE_COOLDOWN_SECS`.
    ///
    /// Idempotent in the direction that matters: a second failure extends the
    /// cooldown, it never shortens one already running. An operator failing
    /// twice in an hour should not find its second failure resetting the
    /// clock to a shorter remaining time than its first.
    pub fn begin_operator_cooldown(&mut self, operator: Address, now_unix_secs: u64) -> u64 {
        let until = now_unix_secs.saturating_add(MISSED_CHALLENGE_COOLDOWN_SECS);
        let entry = self.operator_cooldowns.entry(operator).or_insert(until);
        *entry = (*entry).max(until);
        *entry
    }

    /// When `operator` may take work again, or `None` if it is free now.
    ///
    /// Reads without mutating so a query path can call it. Expired entries
    /// are reported as free here and removed by
    /// [`StorageRegistry::prune_expired_cooldowns`].
    #[must_use]
    pub fn operator_cooldown_until(&self, operator: &Address, now_unix_secs: u64) -> Option<u64> {
        self.operator_cooldowns
            .get(operator)
            .copied()
            .filter(|until| *until > now_unix_secs)
    }

    /// Drop cooldowns that have run out. Returns how many were removed.
    ///
    /// Without this the map grows with every failure the network ever saw,
    /// and it is hashed into the state root, so it would cost every node
    /// storage and bandwidth forever to remember a six-hour punishment.
    pub fn prune_expired_cooldowns(&mut self, now_unix_secs: u64) -> usize {
        let before = self.operator_cooldowns.len();
        self.operator_cooldowns
            .retain(|_, until| *until > now_unix_secs);
        before - self.operator_cooldowns.len()
    }

    /// Declare what kind of machine an operator runs.
    ///
    /// Self-reported and unverifiable, which is fine: the chain holds the
    /// operator to the class it claimed rather than trying to detect a lie.
    /// Claiming `AlwaysOn` to reach a primary replica means accepting a
    /// primary's obligations, and the bond answers for them.
    ///
    /// The in-block path is `StorageTx::DeclareOperatorClass`. The class is
    /// still self-reported; `open_deal` holds the operator to whatever it
    /// claimed.
    pub fn set_operator_class(&mut self, operator: Address, class: OperatorClass) {
        self.operator_classes.insert(operator, class);
    }

    /// What `operator` declared. Defaults to [`OperatorClass::AlwaysOn`],
    /// which is what every operator registered before this existed was
    /// implicitly claiming by taking primary replicas.
    #[must_use]
    pub fn operator_class(&self, operator: &Address) -> OperatorClass {
        self.operator_classes
            .get(operator)
            .copied()
            .unwrap_or_default()
    }

    pub fn register_manifest(&mut self, manifest: &ContentManifest) {
        let id = manifest.manifest_id;
        let claim_owner = manifest.owner;
        self.manifests.entry(id).or_insert_with(|| manifest.clone());
        // `manifest_id` is content-addressed and excludes `owner`, so recording
        // only the first writer's owner let a mempool front-runner or public
        // content squatter seize the id permanently. Each registrant records
        // its own `(id, owner)` claim without locking out later registrants.
        if claim_owner != Address::zero() {
            self.manifest_claims.insert((id, claim_owner));
        }
    }

    #[must_use]
    pub fn is_registered(&self, content_id: &ContentId) -> bool {
        self.manifests.contains_key(content_id)
            || self.confidential_commits.contains_key(content_id)
            || self
                .scoped_confidential_commits
                .keys()
                .any(|(_, cid)| cid == content_id)
    }

    /// True when `claimant` has already registered a manifest claim on `content_id`.
    #[must_use]
    pub fn has_manifest_claim(&self, content_id: &ContentId, claimant: &Address) -> bool {
        *claimant != Address::zero() && self.manifest_claims.contains(&(*content_id, *claimant))
    }

    fn has_any_manifest_claim(&self, content_id: &ContentId) -> bool {
        self.manifest_claims
            .range((*content_id, Address::zero())..=(*content_id, Address::from([u8::MAX; 32])))
            .next()
            .is_some()
    }

    #[must_use]
    pub fn has_claim(&self, content_id: &ContentId, claimant: &Address) -> bool {
        if *claimant == Address::zero() {
            return false;
        }
        if self.manifest_claims.contains(&(*content_id, *claimant))
            || self
                .scoped_confidential_commits
                .contains_key(&(*claimant, *content_id))
        {
            return true;
        }
        !self.has_any_manifest_claim(content_id)
            && self.confidential_owners.get(content_id) == Some(claimant)
    }

    /// True when an active, custody-grade deal on `manifest_id` is funded by a
    /// payer other than `caller`. A stranger's self-operated or zero-fee row
    /// cannot freeze the custody-proven owner out of ownership or pruning.
    #[must_use]
    pub fn has_active_deal_for_other_payer(
        &self,
        manifest_id: &ContentId,
        caller: &Address,
    ) -> bool {
        self.deals.values().any(|d| {
            d.manifest_id == *manifest_id
                && matches!(d.status, DealStatus::Active)
                && d.payer != Some(*caller)
                && d.payer
                    .is_none_or(|p| d.operator != p && d.economics.fee_per_byte_epoch > 0)
        })
    }

    /// True when `claimant` has an active, independent, priced storage custody
    /// deal on `content_id`. Opening a deal requires storage-operator shard
    /// consent signatures (`DealConsent`) and locked escrow. A self-operated
    /// zero-fee deal cannot establish independent custody.
    ///
    /// A lapsed (`Expired`) deal is excluded. Its escrow is settled, its bond
    /// is returned, and it cannot be challenged. Deal rows are not deleted, so
    /// counting historical deals would permanently contest the true owner.
    #[must_use]
    pub(crate) fn has_custody_deal(&self, content_id: &ContentId, claimant: &Address) -> bool {
        *claimant != Address::zero()
            && self.deals.values().any(|d| {
                d.manifest_id == *content_id
                    && matches!(d.status, DealStatus::Active)
                    && d.payer == Some(*claimant)
                    // A deal the claimant operates itself is not evidence that
                    // it holds the bytes: the claimant supplies the operator
                    // consent it is checked against, may price the deal at
                    // zero, and the merkle envelope is only format-checked. An
                    // independent, priced placement is the only row that can
                    // establish or contest `owner_of`.
                    && d.operator != *claimant
                    && d.economics.fee_per_byte_epoch > 0
            })
    }

    /// True when `claimant` holds uncontested, custody-backed ownership of
    /// `content_id`: `owner_of(content_id) == Some(*claimant)` (so any competing
    /// claim leaves the id contested with no canonical owner) AND `claimant`
    /// holds a funded custody deal rather than a lone manifest claim.
    #[must_use]
    pub(crate) fn has_proven_ownership(&self, content_id: &ContentId, claimant: &Address) -> bool {
        *claimant != Address::zero()
            && self.owner_of(content_id) == Some(*claimant)
            && self.has_custody_deal(content_id, claimant)
            && !self.has_active_deal_for_other_payer(content_id, claimant)
    }

    /// Canonical custody-proven owner of `content_id`, or `None` if unregistered,
    /// contested across multiple claimants, or backed only by a lone manifest claim.
    #[must_use]
    pub(crate) fn proven_owner_of(&self, content_id: &ContentId) -> Option<Address> {
        let owner = self.owner_of(content_id)?;
        self.has_proven_ownership(content_id, &owner)
            .then_some(owner)
    }

    #[cfg(test)]
    pub(crate) fn record_test_custody_for_manifest(
        &mut self,
        manifest: &ContentManifest,
        payer: Address,
    ) {
        let envelope = bud_proof::ProofEnvelope {
            proof_format_version: 1,
            backend: "test-backend".to_string(),
            p3_version: "0.6".to_string(),
            fri_params_id: "test-fri".to_string(),
            public_inputs_hash: [0x42u8; 32],
            proof_bytes: vec![0xABu8; 96],
            degree_bits: 8,
        };
        let proof = bincode::serialize(&envelope).expect("envelope");
        let deal_id = self
            .open_deal(
                42,
                manifest,
                manifest.shards[0].shard_id,
                Address::from([0xFE; 32]),
                0,
                1,
                200,
                StorageEconomicsParams {
                    operator_bond: 5_000_000,
                    fee_per_byte_epoch: 100,
                },
                &crate::domain::storage_params::StorageDomainParams {
                    chunk_size: 256,
                    max_committed_chunks: 1000,
                    challenge_interval: 10,
                    min_operator_bond: 1_000_000,
                    require_merkle_proof: false,
                },
                Some(proof),
                Some([0x42u8; 32]),
            )
            .expect("test custody deal opens");
        self.set_deal_payer(deal_id, payer);
    }

    /// Scoped retraction of `caller`'s own un-paid `Plaintext` manifest when
    /// `caller` lists the content as a paid marketplace asset and no active
    /// storage deal references `manifest_id`.
    pub fn retract_plaintext_manifest_for_owner(
        &mut self,
        manifest_id: &ContentId,
        caller: &Address,
    ) -> bool {
        let Some(existing) = self.manifests.get(manifest_id) else {
            return false;
        };
        if !matches!(
            existing.encryption,
            crate::storage::ContentEncryption::Plaintext
        ) || self.owner_of(manifest_id) != Some(*caller)
        {
            return false;
        }
        let has_active_deal = self
            .deals
            .values()
            .any(|d| d.manifest_id == *manifest_id && matches!(d.status, DealStatus::Active));
        if has_active_deal {
            return false;
        }
        self.manifest_claims.remove(&(*manifest_id, *caller));
        if !self.has_any_manifest_claim(manifest_id) {
            self.manifests.remove(manifest_id);
        }
        true
    }

    /// Register a manifest that declares a source regime.
    ///
    /// **"Generated" is a claim for a discount, so it is not accepted without
    /// proof.** A manifest saying `Generated` only earns the right to hold one
    /// replica (`required_replica_count`); if that claim were not verified,
    /// someone labelling ordinary organic content as "generated" would collect
    /// full durability payment for a third of the copies and the content would
    /// genuinely be lost.
    ///
    /// Verification is cheap and exact: it RUNS the recipe, computes the
    /// content id of the resulting bytes and compares it against the
    /// manifest's single shard. You cannot fake it - the recipe space is
    /// smaller than the content space (pigeonhole); the recipe only holds if
    /// the content really was born from that recipe.
    ///
    /// `Hybrid` is not accepted on this path: its prefix bytes are not on
    /// chain, so it cannot be verified. A claim that cannot be verified gets
    /// no discount either.
    ///
    /// # Errors
    ///
    /// Returns an error if the recipe cannot be run, if the bytes it produces
    /// do not match the manifest's id, if the manifest does not have exactly
    /// one shard, or if the regime is `Hybrid`.
    pub fn register_manifest_with_source(
        &mut self,
        manifest: &ContentManifest,
    ) -> Result<(), StorageError> {
        // The dictionary reference is checked first: an object cannot be
        // registered against a dictionary it could not be decoded with.
        //
        // There are three refusals and all three must come before the record.
        // Unknown dictionary: if nobody holds the bytes the object cannot be
        // opened. Retiring dictionary: adding a new dependant to something
        // scheduled for deletion would silently invalidate the deletion date.
        // A dictionary resting on a dictionary: a chain forms and the number
        // of fetches needed to open one object becomes unbounded.
        //
        // Checking **after** the record would be too late: manifest
        // registration is first-writer-wins and idempotent, so a rejected
        // record cannot be taken back.
        // Edition gate first: BUD edition Three admits no durable body. Classic keeps
        // Stored/Hybrid. Checked before recipe execution so a Three+Stored claim
        // never pays for a generate_and_verify of content that the edition
        // forbids holding.
        manifest
            .edition
            .check_source(&manifest.source)
            .map_err(|reason| StorageError::InvalidManifest { reason })?;

        match &manifest.source {
            crate::storage::generated::ContentSource::Stored => {}
            crate::storage::generated::ContentSource::Generated(spec) => {
                // Generated content is a single piece: the recipe produces
                // the whole object. A multi-shard "generated" claim does not
                // say which shard corresponds to which part, so it cannot be
                // verified.
                if manifest.shards.len() != 1 {
                    return Err(StorageError::InvalidManifest {
                        reason: "Generated manifest must have exactly one shard".into(),
                    });
                }
                let shard =
                    manifest
                        .shards
                        .first()
                        .ok_or_else(|| StorageError::InvalidManifest {
                            reason: "Generated manifest has no shard".into(),
                        })?;
                // RUN the recipe. The claim either holds here or falls.
                crate::storage::generated::generate_and_verify(spec, shard.shard_id).map_err(
                    |e| StorageError::InvalidManifest {
                        reason: format!(
                            "Generated manifest recipe does not reproduce its content: {e:?}"
                        ),
                    },
                )?;
            }
            // Sealed Three recipe: seed is off-chain. We cannot run the
            // generator. We check shape (one shard, public fields sane) and
            // refuse a zero commitment. Reveal-time open_with + generate is
            // the honesty check, gated by view-grants.
            crate::storage::generated::ContentSource::SealedGenerated(sealed) => {
                if manifest.shards.len() != 1 {
                    return Err(StorageError::InvalidManifest {
                        reason: "SealedGenerated manifest must have exactly one shard".into(),
                    });
                }
                if sealed.recipe_commitment == [0u8; 32] {
                    return Err(StorageError::InvalidManifest {
                        reason: "SealedGenerated recipe_commitment must not be zero".into(),
                    });
                }
                if sealed.output_len == 0 {
                    return Err(StorageError::InvalidManifest {
                        reason: "SealedGenerated output_len must be non-zero".into(),
                    });
                }
                // The seed is off chain so the recipe cannot run, but the
                // public fields still meet the ceilings a public recipe meets.
                sealed
                    .check_public_bounds()
                    .map_err(|reason| StorageError::InvalidManifest { reason })?;
            }
            crate::storage::generated::ContentSource::Hybrid { .. } => {
                return Err(StorageError::InvalidManifest {
                    reason:
                        "Hybrid source cannot be verified on-chain; its prefix is not recoverable"
                            .into(),
                });
            }
            // Fully verifying a derivation requires the master's bytes and
            // those are not on chain - the same reason as `Hybrid`. But
            // refusing the part that cannot be verified is no excuse for not
            // checking the part that can: the recipe's OWN internal
            // consistency can be checked here, exactly, without fetching the
            // master.
            //
            // `check_region` was written for precisely this: do the transform
            // and the fields agree, is the region empty, does the box spill
            // outside the bounds the master declares. Skipping that check and
            // only saying "cannot be verified" would throw a recipe that
            // contradicts itself into the same bin - whereas that one can be
            // refused without ever fetching the master.
            crate::storage::generated::ContentSource::Derived(spec) => {
                spec.check_region()
                    .map_err(|e| StorageError::InvalidManifest {
                        reason: format!("Derived spec is not internally consistent: {e:?}"),
                    })?;
                // A derivation of a derivation is forbidden, and that too can
                // be checked without fetching the master: if the master's
                // manifest is REGISTERED we read its regime from here.
                //
                // If it is not registered we do not know, and we do not permit
                // what we do not know - the same fail-closed posture as
                // `required_replicas_for`. The chain must not accept the first
                // link of a chain whose durability depends on another
                // derivation.
                let master_is_derived = self.manifests.get(&spec.master_id).is_none_or(|m| {
                    matches!(
                        m.source,
                        crate::storage::generated::ContentSource::Derived(_)
                    )
                });
                spec.check_master_is_stored(master_is_derived)
                    .map_err(|e| StorageError::InvalidManifest {
                        reason: format!("Derived master is not a stored object: {e:?}"),
                    })?;
                return Err(StorageError::InvalidManifest {
                    reason: "Derived source cannot be verified here; \
                             the master's bytes are not on chain"
                        .into(),
                });
            }
        }
        // The dictionary reference is acquired here and the check is embedded
        // in the same call: `acquire_dictionary` runs
        // `check_dictionary_reference` first. Writing a separate pre-check
        // would keep the same rule in two places and the two could diverge
        // (section 68).
        //
        // There are three refusals. Unknown dictionary: if nobody holds the
        // bytes the object cannot be opened. Retiring dictionary: adding a new
        // dependant to something scheduled for deletion would silently
        // invalidate the deletion date. A dictionary resting on a dictionary:
        // a chain forms and the number of fetches needed to open one object
        // becomes unbounded.
        //
        // It must come **before** the record: manifest registration is
        // first-writer-wins and idempotent, so a rejected record cannot be
        // taken back.
        //
        // The reference is only acquired for a **new** record.
        // `register_manifest` is first-writer-wins and idempotent; bumping the
        // counter again when the same manifest is submitted a second time
        // would leave a reference that never drops and the dictionary would
        // become undeletable even after its last dependant is gone.
        let already_registered = self.manifests.contains_key(&manifest.manifest_id);
        if let Some(dict_id) = manifest.dictionary_id {
            if !already_registered {
                let referrer_is_dictionary =
                    self.dictionaries.has_dictionary(&manifest.manifest_id);
                self.dictionaries
                    .acquire_dictionary(&dict_id, referrer_is_dictionary)
                    .map_err(|e| StorageError::InvalidManifest {
                        reason: format!("dictionary reference is not usable: {e:?}"),
                    })?;
            }
        }
        self.register_manifest(manifest);
        Ok(())
    }

    /// How many replicas this manifest requires.
    ///
    /// Looks at the regime the registered manifest declares. If it is not
    /// registered the full target is returned: no discount is given for
    /// something we do not know (fail-closed).
    #[must_use]
    pub fn required_replicas_for(&self, manifest_id: &ContentId) -> u8 {
        self.manifests
            .get(manifest_id)
            .map_or(STORAGE_REPLICATION_TARGET, |manifest| {
                crate::storage::generated::required_replica_count(
                    &manifest.source,
                    STORAGE_REPLICATION_TARGET,
                )
            })
    }

    /// How many replicas are required once proven demand is taken into account.
    ///
    /// The regime discount sets the floor; demand only pushes upwards. One
    /// replica for a heavily read object means an object nobody can read the
    /// moment the single operator holding that replica falls; the discount was
    /// given for durability, and popularity takes it back.
    ///
    /// Demand never lowers the count. Trimming the replicas of a rarely read
    /// object would turn the *absence* of measured demand into a durability
    /// decision: a backup that has never been read is exactly the thing that
    /// must not be lost.
    ///
    /// The threshold is one replica per multiple of
    /// [`DEMAND_REPLICA_STEP_SCALED`], up to the full target. A fixed ladder,
    /// because the number returned here is a number the chain has to agree on;
    /// a threshold depending on an operator's own hardware ratios would give
    /// two nodes two answers.
    #[must_use]
    pub fn required_replicas_with_demand(&self, manifest_id: &ContentId, epoch: u64) -> u8 {
        let floor = self.required_replicas_for(manifest_id);
        if floor >= STORAGE_REPLICATION_TARGET {
            return floor;
        }
        let rate = self.access_estimate(manifest_id, epoch).rate_scaled(epoch);
        let steps = u8::try_from(rate / DEMAND_REPLICA_STEP_SCALED).unwrap_or(u8::MAX);
        floor.saturating_add(steps).min(STORAGE_REPLICATION_TARGET)
    }

    #[must_use]
    pub fn get_manifest(&self, manifest_id: &ContentId) -> Option<&ContentManifest> {
        self.manifests.get(manifest_id)
    }

    /// Issue a view grant. Key material stays off-chain. The manifest is the
    /// authority on who may give a grant: the `issuer` field is checked against
    /// the recorded owner instead of being believed, because a caller that could
    /// name any issuer could hand out public view access to bytes it does not
    /// own.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn issue_view_grant(
        &mut self,
        chain_id: u64,
        content_id: ContentId,
        auth: &crate::storage::GrantAuthorization,
        terms: crate::storage::GrantIssueTerms,
    ) -> Result<u64, crate::storage::ViewGrantError> {
        let issuer = auth
            .derived_owner()
            .map_err(crate::storage::ViewGrantError::Authorization)?;
        self.check_grant_issuer(&content_id, issuer)?;
        let digest = crate::storage::grant_issue_digest(
            chain_id,
            self.view_grants.issued(),
            &content_id,
            &issuer,
            &terms,
        );
        auth.verify(&digest, &issuer)
            .map_err(crate::storage::ViewGrantError::Authorization)?;
        self.issue_view_grant_as(issuer, content_id, terms)
    }

    /// Issue a view grant on behalf of an `issuer` whose word is already
    /// proven: the in-block door (`StorageTx::IssueViewGrant`) passes the
    /// signed transaction sender, whose signature the block verified under
    /// the chain's scheme statuses.
    ///
    /// # Errors
    ///
    /// [`crate::storage::ViewGrantError`] for unknown content or an issuer
    /// that does not hold the content.
    pub fn issue_view_grant_as(
        &mut self,
        issuer: Address,
        content_id: ContentId,
        terms: crate::storage::GrantIssueTerms,
    ) -> Result<u64, crate::storage::ViewGrantError> {
        self.check_grant_issuer(&content_id, issuer)?;
        self.view_grants.issue(
            content_id,
            issuer,
            terms.grantee,
            terms.key_id,
            terms.policy,
            terms.opened_epoch,
        )
    }

    fn check_grant_issuer(
        &self,
        content_id: &ContentId,
        issuer: Address,
    ) -> Result<(), crate::storage::ViewGrantError> {
        if !self.has_proven_ownership(content_id, &issuer) {
            return match self.proven_owner_of(content_id) {
                Some(owner) => Err(crate::storage::ViewGrantError::NotOwner { issuer, owner }),
                None => {
                    if self.is_registered(content_id) {
                        Err(crate::storage::ViewGrantError::NotOwner {
                            issuer,
                            owner: self
                                .owner_of(content_id)
                                .filter(|o| *o != issuer)
                                .unwrap_or_default(),
                        })
                    } else {
                        Err(crate::storage::ViewGrantError::UnknownContent)
                    }
                }
            };
        }
        Ok(())
    }

    /// Revoke one grant. Returns the row that was revoked, because whatever has
    /// to react to a revocation (a gateway dropping session keys, a wallet
    /// showing what it gave up) needs to know which content it was about; echo
    /// back the content id from the request and the reply becomes a claim.
    ///
    /// # Errors
    ///
    /// [`crate::storage::ViewGrantError`] for an unknown id, a caller who is not
    /// the owner, or an unreadable authorisation.
    pub fn revoke_view_grant(
        &mut self,
        chain_id: u64,
        grant_id: u64,
        auth: &crate::storage::GrantAuthorization,
        at_epoch: u64,
    ) -> Result<crate::storage::ViewGrant, crate::storage::ViewGrantError> {
        let caller = auth
            .derived_owner()
            .map_err(crate::storage::ViewGrantError::Authorization)?;
        let digest = crate::storage::grant_revoke_digest(chain_id, grant_id, &caller, at_epoch);
        let grant = self
            .view_grants
            .get(grant_id)
            .ok_or(crate::storage::ViewGrantError::UnknownGrant(grant_id))?
            .clone();
        if !self.has_claim(&grant.content_id, &caller) && caller != grant.issuer {
            return Err(crate::storage::ViewGrantError::NotOwner {
                issuer: caller,
                owner: grant.issuer,
            });
        }
        auth.verify(&digest, &grant.issuer)
            .map_err(crate::storage::ViewGrantError::Authorization)?;
        self.view_grants.revoke(grant_id, caller, at_epoch)?;
        Ok(grant)
    }

    /// Revoke one grant on behalf of a `caller` whose word is already proven
    /// (the in-block door passes the signed sender). Only the grant's issuer
    /// may revoke it, the same rule the authorization path enforces by
    /// checking the signature against the issuer.
    ///
    /// # Errors
    ///
    /// [`crate::storage::ViewGrantError`] for an unknown id or a caller who
    /// did not issue the grant.
    pub fn revoke_view_grant_as(
        &mut self,
        caller: Address,
        grant_id: u64,
        at_epoch: u64,
    ) -> Result<crate::storage::ViewGrant, crate::storage::ViewGrantError> {
        let grant = self
            .view_grants
            .get(grant_id)
            .ok_or(crate::storage::ViewGrantError::UnknownGrant(grant_id))?
            .clone();
        if caller != grant.issuer {
            return Err(crate::storage::ViewGrantError::NotOwner {
                issuer: caller,
                owner: grant.issuer,
            });
        }
        self.view_grants.revoke(grant_id, caller, at_epoch)?;
        Ok(grant)
    }

    /// Every view-grant row of one content, revoked ones included.
    #[must_use]
    pub fn view_grants_for(&self, content_id: &ContentId) -> Vec<crate::storage::ViewGrant> {
        self.view_grants
            .rows_for_content(content_id)
            .into_iter()
            .cloned()
            .collect()
    }

    /// How many rows of one content are live right now. Read through the
    /// registry's own live index rather than by filtering `view_grants_for`, so
    /// the number a wallet is shown is the number `may_view` will honour.
    #[must_use]
    pub fn live_view_grant_count(&self, content_id: &ContentId) -> usize {
        self.view_grants.live_for_content(content_id).len()
    }

    /// Whether `viewer` may open `content_id` with `key_id`. `owner` is a claim,
    /// not an authority: it is checked against the manifest, and a query naming
    /// itself as the owner of somebody else's content is refused rather than
    /// served. Content with no manifest has no owner and opens for nobody.
    #[must_use]
    pub fn may_view(
        &self,
        content_id: &ContentId,
        viewer: &Address,
        key_id: &[u8; 32],
        owner: &Address,
    ) -> bool {
        if !self.has_claim(content_id, owner) {
            return false;
        }
        self.view_grants.may_view(content_id, viewer, key_id, owner)
    }

    /// Record a Classic confidential body commit. Refuses plaintext encryption
    /// (see `ConfidentialBodyCommit::new`) and refuses a Three edition manifest
    /// when one is already registered for this id (body vs recipe category).
    /// The `owner` is the address the commit is recorded for: an unattributed
    /// body commit would leave later view grants with nobody whose word counts.
    /// Register a confidential body commit under the address that signed it.
    ///
    /// The owner is not a field the caller types: it is derived from the key
    /// and then proven by a signature over [`crate::storage::confidential_commit_digest`].
    /// Derivation alone would let anybody holding Alice's public key register a
    /// commit under her address and, by registering first, lock her own commit
    /// out of an object she already sealed.
    ///
    /// # Errors
    ///
    /// Refuses Three (recipe-only) manifests, a body already committed under a
    /// different commitment, an object another address spoke for, and any
    /// authorisation whose signature does not verify for the derived owner.
    /// WIRING: deterministic confidential body commit transition reserved for
    /// in-block storage transaction execution.
    pub fn register_confidential_commit(
        &mut self,
        commit: crate::storage::ConfidentialBodyCommit,
        auth: &crate::storage::GrantAuthorization,
    ) -> Result<[u8; 32], String> {
        let owner = auth
            .derived_owner()
            .map_err(|e| format!("confidential commit authorization: {e}"))?;
        let digest = crate::storage::confidential_commit_digest(&commit, &owner);
        auth.verify(&digest, &owner)
            .map_err(|e| format!("confidential commit authorization: {e}"))?;
        self.register_confidential_commit_as(owner, commit)
    }

    /// Register a confidential body commit for an `owner` whose word is
    /// already proven: the in-block door (`StorageTx::CommitConfidentialBody`)
    /// passes the signed transaction sender.
    ///
    /// # Errors
    ///
    /// See [`Self::register_confidential_commit`].
    pub fn register_confidential_commit_as(
        &mut self,
        owner: Address,
        commit: crate::storage::ConfidentialBodyCommit,
    ) -> Result<[u8; 32], String> {
        if owner == Address::zero() {
            return Err(String::from(
                "confidential body commit refused: zero address cannot hold a commit",
            ));
        }
        if let Some(m) = self.manifests.get(&commit.content_id) {
            if !m.edition.admits_body() {
                return Err(String::from(
                    "confidential body commit refused: registered manifest is Three (recipe-only); bodies are Classic/2.0",
                ));
            }
        }
        let commitment = commit.commitment();
        let content_id = commit.content_id;
        // Scope commits per `(owner, content_id)` and never promote an
        // un-manifested commit into `confidential_owners` (`owner_of`), so:
        // 1. an account committing an un-manifested content id never becomes
        //    the global `owner_of` of that id;
        // 2. a squatter's manifest claim or distinct commit cannot block the
        //    real owner's `(owner, content_id)` commit, grant or social delete;
        // 3. replaying the exact same commitment bytes under another sender is refused.
        if let Some(prev) = self.scoped_confidential_commits.get(&(owner, content_id)) {
            return Err(if prev.commitment() == commitment {
                format!("confidential body commit already registered for 0x{content_id:?}")
            } else {
                format!(
                    "confidential body commit refused: 0x{content_id:?} is already committed under a different body"
                )
            });
        }
        let is_canonical_owner = self.owner_of(&content_id) == Some(owner);
        if !is_canonical_owner
            && (self
                .scoped_confidential_commits
                .iter()
                .any(|((other, cid), prev)| {
                    *cid == content_id && *other != owner && prev.commitment() == commitment
                })
                || self
                    .confidential_commits
                    .get(&content_id)
                    .is_some_and(|prev| {
                        prev.commitment() == commitment
                            && self.confidential_owners.get(&content_id) != Some(&owner)
                    }))
        {
            return Err(format!(
                "confidential body commit refused: commitment for 0x{content_id:?} is already bound to another principal"
            ));
        }
        self.scoped_confidential_commits
            .insert((owner, content_id), commit.clone());
        if is_canonical_owner {
            self.confidential_commits.insert(content_id, commit);
            self.confidential_owners.insert(content_id, owner);
        } else {
            self.confidential_commits
                .entry(content_id)
                .or_insert(commit);
        }
        Ok(commitment)
    }

    #[must_use]
    pub fn get_confidential_commit(
        &self,
        content_id: &ContentId,
    ) -> Option<&crate::storage::ConfidentialBodyCommit> {
        if let Some(owner) = self.owner_of(content_id) {
            if let Some(commit) = self.scoped_confidential_commits.get(&(owner, *content_id)) {
                return Some(commit);
            }
        }
        self.confidential_commits.get(content_id).or_else(|| {
            self.scoped_confidential_commits
                .iter()
                .find_map(|((_, cid), commit)| (cid == content_id).then_some(commit))
        })
    }

    /// Who may speak for this content when a single canonical owner is queried
    /// (RPC read queries, marketplace asset binding, and whole-object prunes).
    ///
    /// Because `manifest_id` is content-addressed and excludes `owner`, two
    /// competing manifest claims keep ownership ambiguous (`None`) so a second
    /// claimant cannot hijack ownership via a side deal or drive an NFT burn
    /// over another registrant's data.
    #[must_use]
    pub fn owner_of(&self, content_id: &ContentId) -> Option<crate::core::address::Address> {
        let claimants = || {
            self.manifest_claims
                .range((*content_id, Address::zero())..=(*content_id, Address::from([u8::MAX; 32])))
                .map(|(_, claimant)| *claimant)
        };
        // A manifest claim costs one transaction: `manifest_id` is content-addressed
        // and excludes `owner`, so anyone can record a bare claim on public content.
        // Only custody-backed claims (`has_custody_deal`) can establish or contest
        // canonical ownership once at least one custody-backed claimant exists.
        let mut backed = claimants().filter(|c| self.has_custody_deal(content_id, c));
        match (backed.next(), backed.next()) {
            (Some(only), None) => return Some(only),
            (Some(_), Some(_)) => return None,
            (None, _) => {}
        }
        let mut any = claimants();
        match (any.next(), any.next()) {
            (Some(only), None) => Some(only),
            (Some(_), Some(_)) => None,
            (None, _) => self.confidential_owners.get(content_id).copied(),
        }
    }

    /// True iff `burner` is the sole, uncontested owner of `content_id` across
    /// manifest claims, active deals, confidential commits, self-host policies,
    /// and live view grants, so burning an NFT cannot prune another party's
    /// stored data or grants.
    #[must_use]
    pub fn can_prune_on_nft_burn(&self, content_id: &ContentId, burner: &Address) -> bool {
        if *burner == Address::zero() || !self.has_proven_ownership(content_id, burner) {
            return false;
        }
        if self.has_active_deal_for_other_payer(content_id, burner) {
            return false;
        }
        if self
            .confidential_owners
            .get(content_id)
            .is_some_and(|owner| owner != burner)
        {
            return false;
        }
        // A scoped commit on its own is not custody of the body: the commit
        // door accepts one for any content id. Neither is a manifest claim -
        // `manifest_id` is content-addressed and excludes `owner`, so any
        // principal can copy a manifest and record a competing claim for the
        // price of one transaction, and pairing that free claim with a scoped
        // commit vetoed the real owner's burn prune permanently. Only a funded,
        // operator-consented custody deal proves the stranger actually holds
        // bytes this burn could destroy.
        if self.scoped_confidential_commits.keys().any(|(owner, cid)| {
            cid == content_id && owner != burner && self.has_custody_deal(content_id, owner)
        }) {
            return false;
        }
        if self
            .scoped_self_host_policies
            .keys()
            .any(|(manifest_id, inner_cid, owner)| {
                (manifest_id == content_id || inner_cid == content_id)
                    && owner != burner
                    && (self.has_custody_deal(content_id, owner)
                        || self.has_custody_deal(manifest_id, owner))
            })
        {
            return false;
        }
        if self
            .view_grants
            .live_for_content(content_id)
            .into_iter()
            .any(|grant| grant.issuer != *burner)
        {
            return false;
        }
        true
    }

    /// Validate that `shard_id` is a member of `manifest`. Used by
    /// `open_deal`; exposed so the E2E test can exercise the failure
    /// Path.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_shard_membership(
        &self,
        manifest: &ContentManifest,
        shard_id: &ContentId,
    ) -> Result<(), StorageError> {
        if manifest.shard(shard_id).is_some() {
            Ok(())
        } else {
            Err(StorageError::UnknownShard {
                manifest_id: manifest.manifest_id,
                shard_id: *shard_id,
            })
        }
    }

    /// Open a new `StorageDeal`. The caller supplies the
    /// `ContentManifest` so we can validate shard membership on-chain
    /// (no off-chain indexer dependency).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    #[allow(clippy::too_many_arguments)]
    pub fn open_deal(
        &mut self,
        domain_id: u32,
        manifest: &ContentManifest,
        shard_id: ContentId,
        operator: Address,
        replica_index: u8,
        start_epoch: u64,
        end_epoch: u64,
        economics: StorageEconomicsParams,
        domain_params: &StorageDomainParams,
        // === B.U.D.: Merkle Proof ===
        // Optional (interim); required once VerifyMerkle gate opens.
        merkle_proof: Option<Vec<u8>>,
        storage_root: Option<Hash32>,
    ) -> Result<u64, StorageError> {
        // === B.U.D.: Merkle envelope, gated by the network's activation ===
        // The gate is one decision, read once, from the domain parameters. It
        // used to be three answers: the profiles said closed
        // (`[features] verify_merkle = false`), startup printed the value as
        // "not applied", and this function required the envelope anyway, so a
        // client that followed the profile was refused.
        //
        // Closed gate: the proof ENVELOPE is optional - a deal that carries
        // none records `merkle_proof: None`, "no proof claimed". The
        // 32-byte storage ROOT is mandatory under either gate: carrying a
        // commitment costs nothing, and without one every later challenge
        // on the deal is unanswerable and unfaultable, which pays an
        // operator for storing nothing. The gate only decides whether the
        // envelope must come along; the envelope is still format-checked
        // until the 64-depth verifier exists.
        let Some(root) = storage_root else {
            return Err(StorageError::MerkleProofRequired);
        };
        match (domain_params.require_merkle_proof, merkle_proof.clone()) {
            (true, None) => {
                return Err(StorageError::MerkleProofRequired);
            }
            (_, Some(proof_bytes)) => {
                Self::validate_merkle_proof_format(&proof_bytes, &root)?;
            }
            // Closed gate and no envelope: nothing claimed, nothing to check.
            (false, None) => {}
        }
        if start_epoch >= end_epoch {
            return Err(StorageError::InvalidEpochRange {
                start: start_epoch,
                end: end_epoch,
            });
        }
        if replica_index >= STORAGE_REPLICATION_TARGET {
            return Err(StorageError::ReplicaIndexOutOfRange {
                replica_index,
                max: STORAGE_REPLICATION_TARGET,
            });
        }
        if u128::from(economics.operator_bond) < u128::from(domain_params.min_operator_bond) {
            return Err(StorageError::InsufficientBond {
                required: domain_params.min_operator_bond,
                provided: economics.operator_bond,
            });
        }
        // A mobile operator may hold a second or third copy and never the
        // first. The primary is what a reader reaches for and what a repair
        // rebuilds from; a device that is online when its owner is awake
        // cannot be that, and putting the only copy there is a coin flip
        // dressed as redundancy.
        //
        // The class is self-reported and the chain does not try to detect a
        // lie. It holds the operator to the class it claimed: an operator
        // that says `AlwaysOn` to reach a primary accepts a primary's
        // obligations, and the bond answers for them when it sleeps.
        if replica_index == 0 && !self.operator_class(&operator).may_hold_primary() {
            return Err(StorageError::MobileOperatorCannotHoldPrimary(operator));
        }
        // The owner's own declaration about this content, asked here because
        // this is the only place a replica is actually placed.
        //
        // The content self-host policy lets an owner say "this is critical, do
        // not put it on a phone until `n` paid replicas exist".
        // `check_self_host_allowed` was written to enforce that and tested
        // six ways, and nothing in production called it: the policy could be
        // declared, stored, hashed into the state root, and then ignored by
        // the one path it was meant to govern. A rule nothing reads is not a
        // rule.
        //
        // Asked only for a mobile operator, because that is what the policy
        // is about. An always-on operator taking a replica is the case the
        // owner was trying to get more of.
        //
        // The policy reaches the chain through `StorageTx::DeclareSelfHostPolicy`,
        // so this check reads what owners declared in block.
        if self.operator_class(&operator) == OperatorClass::Mobile {
            self.check_self_host_allowed_for_owner(
                &manifest.manifest_id,
                &shard_id,
                &manifest.owner,
            )?;
        }
        // A deal-open carries its own copy of the manifest, and
        // `register_manifest` is first-writer-wins, so this path can seed the
        // registry just as `RegisterStorageManifest` can. It has to apply the
        // same check that entry point does.
        //
        // It used to call `verify_id` alone, which only proves the id was
        // derived from the fields present, not that those fields agree with
        // each other. `manifest_id` covers `k` and `n`, so an author who wants
        // a false redundancy claim simply computes the id over the claim it
        // wants: three data shards with no parity, declared `(k=1, n=3)`,
        // hashes consistently and reports a loss tolerance of two. A repair
        // trigger reads that and concludes the object survives two failures
        // when it survives none.
        //
        // `validate_untrusted` is the check that catches it, by requiring the
        // data-shard count to equal `k` and the parity count to equal `n - k`.
        // `RegisterStorageManifest` already ran it; this path did not, and
        // it is the one that also opens a paid deal against the manifest.
        manifest
            .validate_untrusted()
            .map_err(|reason| StorageError::InvalidManifest { reason })?;
        // Three is recipe-only: a storage deal is custody of held bytes. Opening
        // a deal against a Three manifest would reintroduce body economics under
        // another name (operators "holding" a recipe, charging rent for zero
        // held_bytes, or laundering a body as a live copy). Classic only.
        if !manifest.edition.admits_body() {
            return Err(StorageError::InvalidManifest {
                reason: String::from(
                    "BUD edition Three admits no storage deal: recipes are not placed with operators; use Classic for bodies",
                ),
            });
        }
        self.validate_shard_membership(manifest, &shard_id)?;
        // Membership was just checked, so the shard is present; take its size
        // while the manifest is still in hand. Pricing reads this and not the
        // registry copy, which a later manifest write could move.
        //
        // `held_bytes` is the axis that makes Generated and Stored comparable:
        // a recipe holds nothing on disk, so charging its listed output size
        // would invent a rent for bytes nobody stores. A Hybrid whose prefix
        // exceeds the listed size is a contradictory spec and is refused.
        let listed_bytes = u64::from(
            manifest
                .shard(&shard_id)
                .ok_or(StorageError::UnknownShard {
                    manifest_id: manifest.manifest_id,
                    shard_id,
                })?
                .size,
        );
        let shard_bytes = crate::storage::generated::held_bytes(&manifest.source, listed_bytes)
            .ok_or_else(|| StorageError::InvalidManifest {
                reason: String::from(
                    "held_bytes refused the source (hybrid prefix longer than listed size)",
                ),
            })?;
        // Take the next id before any write, so a full counter leaves no
        // partial state behind.
        let deal_id = self.next_deal_id;
        let next_deal_id = deal_id
            .checked_add(1)
            .ok_or(StorageError::IdSpaceExhausted)?;
        self.register_manifest(manifest);
        self.next_deal_id = next_deal_id;

        let deal = StorageDeal {
            deal_id,
            domain_id,
            manifest_id: manifest.manifest_id,
            shard_id,
            operator,
            economics,
            shard_bytes,
            replica_index,
            deal_start_epoch: start_epoch,
            deal_end_epoch: end_epoch,
            status: DealStatus::Active,
            merkle_proof,
            storage_root,
            merkle_depth: 64,
            payer: None,
        };

        self.deals.insert(deal_id, deal);
        self.deals_by_shard
            .entry((manifest.manifest_id, shard_id))
            .or_default()
            .push(deal_id);
        Ok(deal_id)
    }

    /// Social/DM delete for one content (plan G5, CK.5): owner-authorised,
    /// it revokes every live grant the owner issued for the content and
    /// rotates the payload key id (delete implies rotate). Grants issued by
    /// someone else are not the owner's word and are left alone.
    ///
    /// The hook seam runs on [`NopThreeHook`](crate::storage::three_hooks::NopThreeHook)
    /// here because this binary is headless: a gateway installs its own sink
    /// at its boundary. The revocations themselves are the durable state a
    /// block commits; serving checks them regardless of who heard the event.
    ///
    /// # Errors
    ///
    /// [`crate::storage::ViewGrantError`] for unknown content, a caller who
    /// is not the owner, or an unreadable authorisation.
    pub fn social_delete(
        &mut self,
        chain_id: u64,
        content_id: ContentId,
        auth: &crate::storage::GrantAuthorization,
        at_epoch: u64,
    ) -> Result<crate::storage::DeleteOutcome, crate::storage::ViewGrantError> {
        if !self.is_registered(&content_id) {
            return Err(crate::storage::ViewGrantError::UnknownContent);
        }
        let caller = auth
            .derived_owner()
            .map_err(crate::storage::ViewGrantError::Authorization)?;
        if !self.has_proven_ownership(&content_id, &caller) {
            return Err(crate::storage::ViewGrantError::NotOwner {
                issuer: caller,
                owner: self
                    .owner_of(&content_id)
                    .filter(|o| *o != caller)
                    .unwrap_or_default(),
            });
        }
        let digest = crate::storage::social_delete_digest(
            chain_id,
            self.view_grants.issued(),
            &content_id,
            &caller,
            at_epoch,
        );
        auth.verify(&digest, &caller)
            .map_err(crate::storage::ViewGrantError::Authorization)?;
        self.social_delete_as(caller, content_id, at_epoch)
    }

    /// Social delete on behalf of a `caller` whose word is already proven
    /// (the in-block door passes the signed sender).
    ///
    /// # Errors
    ///
    /// [`crate::storage::ViewGrantError`] for unknown content or a caller who
    /// holds no custody-proven ownership on the content.
    pub fn social_delete_as(
        &mut self,
        caller: Address,
        content_id: ContentId,
        at_epoch: u64,
    ) -> Result<crate::storage::DeleteOutcome, crate::storage::ViewGrantError> {
        if !self.is_registered(&content_id) {
            return Err(crate::storage::ViewGrantError::UnknownContent);
        }
        if !self.has_proven_ownership(&content_id, &caller) {
            return Err(crate::storage::ViewGrantError::NotOwner {
                issuer: caller,
                owner: self
                    .owner_of(&content_id)
                    .filter(|o| *o != caller)
                    .unwrap_or_default(),
            });
        }
        let mut hook = crate::storage::three_hooks::NopThreeHook;
        Ok(crate::storage::process_social_delete(
            &mut self.view_grants,
            content_id,
            caller,
            at_epoch,
            &mut hook,
        ))
    }

    /// Open a retrieval challenge. Anyone can call this (no role
    /// Required) - the `opener_bond` is the anti-spam mechanism.
    #[allow(clippy::too_many_arguments)]
    /// Maximum concurrent open challenges per deal.
    /// Prevents spam attacks where a single deal gets unlimited challenges,
    /// Growing the `StorageRegistry`'s challenge `BTreeMap` without bound.
    const MAX_OPEN_CHALLENGES_PER_DEAL: usize = 10;

    /// Opener bond charged per KiB of the challenged byte range.
    ///
    /// A challenge costs the operator a read plus a hash over the range. On
    /// commodity `NVMe` that is roughly 20 ms for the 16 `MiB` maximum chunk and
    /// 0.3 ms for the 256 KiB default - small individually, but the rate limit
    /// is keyed on `(operator, manifest)`, so an operator serving 1000
    /// manifests can be made to spend seconds of I/O per epoch by an attacker
    /// who pays nothing: the bond is refunded whenever the operator answers.
    ///
    /// Tying the bond to the range does not make griefing expensive in the
    /// long run - the capital comes back - but it makes it *capital-bound*:
    /// sustaining the attack requires locking stake proportional to the
    /// damage, in parallel, for the whole challenge window.
    pub const OPENER_BOND_PER_KIB: u64 = 1;

    /// Floor applied on top of `OPENER_BOND_PER_KIB` so sub-KiB ranges are
    /// not free.
    pub const MIN_OPENER_BOND: u64 = 1;

    /// Concurrent open challenges across every manifest of one
    /// operator. The (operator, manifest) interval alone lets an attacker
    /// scale I/O with the number of manifests the operator holds.
    pub const MAX_OPEN_CHALLENGES_PER_OPERATOR: usize = 16;

    /// Mainnet floor above the uncalibrated 1-unit-per-`KiB` rate.
    /// `required_opener_bond` for 16 `MiB` is `16_384`; this floor dominates it.
    /// Storage economics stay disabled on mainnet today; the constant is
    /// the policy the actor will apply the day that gate opens.
    pub const MAINNET_MIN_OPENER_BOND: u64 = 1_000_000;

    /// Bond required to challenge `range_len` bytes.
    ///
    /// Rounds the range up to whole KiB so a 1-byte challenge costs the same
    /// as a 1 KiB one; the operator's seek dominates at that size anyway.
    #[must_use]
    pub fn required_opener_bond(range_len: u64) -> u64 {
        let kib = range_len.div_ceil(1024);
        Self::MIN_OPENER_BOND.max(kib.saturating_mul(Self::OPENER_BOND_PER_KIB))
    }
    /// Devnet hardening policy: a given operator and
    /// Manifest can receive at most one retrieval challenge every four
    /// Canonical epochs, including challenges opened through distinct deals.
    pub(crate) const MIN_OPERATOR_MANIFEST_CHALLENGE_EPOCHS: u64 = 4;

    /// Shortest challenge answer window a caller may ask for, in epochs.
    pub const MIN_CHALLENGE_WINDOW_EPOCHS: u64 = 10;

    /// Longest answer window a caller may ask for, in epochs.
    pub const MAX_CHALLENGE_WINDOW_EPOCHS: u64 = 1024;

    /// A challenge opened over RPC must start at the current epoch or
    /// earlier (a far-future `challenge_epoch` would push the per operator
    /// rate limit minimum out for good), must allow at least
    /// `MIN_CHALLENGE_WINDOW_EPOCHS` epochs to answer, and must close within
    /// `MAX_CHALLENGE_WINDOW_EPOCHS` (a huge `deadline_epoch` would never
    /// finalize as missed).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub const fn validate_challenge_window(
        challenge_epoch: u64,
        deadline_epoch: u64,
        current_epoch: u64,
    ) -> Result<(), StorageError> {
        if challenge_epoch > current_epoch
            || deadline_epoch <= current_epoch
            || deadline_epoch < challenge_epoch.saturating_add(Self::MIN_CHALLENGE_WINDOW_EPOCHS)
            || deadline_epoch > challenge_epoch.saturating_add(Self::MAX_CHALLENGE_WINDOW_EPOCHS)
        {
            return Err(StorageError::InvalidEpochRange {
                start: challenge_epoch,
                end: deadline_epoch,
            });
        }
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn open_challenge_with_entropy(
        &mut self,
        request: &RetrievalChallengeRequest,
        opener: Address,
        challenge_entropy: &Hash32,
    ) -> Result<u64, StorageError> {
        if request.byte_start >= request.byte_end {
            return Err(StorageError::InvalidEpochRange {
                start: request.byte_start,
                end: request.byte_end,
            });
        }
        let requested_len = request.byte_end - request.byte_start;
        let deal = self
            .deals
            .get(&request.deal_id)
            .ok_or(StorageError::UnknownDeal(request.deal_id))?;
        let manifest = self
            .manifests
            .get(&deal.manifest_id)
            .ok_or(StorageError::UnknownManifest(deal.manifest_id))?;
        let (byte_start, byte_end) = Self::derive_challenge_range(StorageChallengeRangeInput {
            entropy: challenge_entropy,
            deal,
            manifest,
            opener,
            challenge_epoch: request.challenge_epoch,
            deadline_epoch: request.deadline_epoch,
            requested_len,
            challenge_id: self.next_challenge_id,
        })?;
        self.open_challenge(
            request.deal_id,
            byte_start,
            byte_end,
            request.challenge_epoch,
            request.deadline_epoch,
            opener,
            request.opener_bond,
        )
    }

    /// Which parity shard and which byte column a coding audit should ask
    /// about, derived from entropy the opener cannot choose.
    ///
    /// The retrieval challenge asks "do you still have these bytes". This
    /// asks a different question: "are the parity bytes you hold actually
    /// parity". An operator can pass the first while failing the second, by
    /// storing whatever it likes under the parity shard's `ContentId`. It
    /// would only be discovered during a repair, which is the one moment the
    /// object cannot afford it.
    ///
    /// Reed-Solomon works symbol-wise, so one byte column is a complete,
    /// self-contained instance of the relationship: parity byte `c` of shard
    /// `i` is `XOR_j coeff(i, j) * data_j[c]`. That makes an audit cost `k`
    /// data bytes plus one parity byte no matter how large the object is,
    /// against a full check that would read every data shard end to end.
    ///
    /// Selection is derived from `entropy` rather than chosen by the opener,
    /// for the reason the retrieval range already is: an opener who picks the
    /// column picks one the operator has, and an operator who knows the
    /// column in advance stores only that column.
    ///
    /// # Errors
    ///
    /// [`StorageError::NoParityToAudit`] when the object is replicated. There
    /// is no `i` to range over, and reporting a pass would report an audit
    /// that never happened.
    pub fn derive_coding_audit(
        entropy: &Hash32,
        manifest: &ContentManifest,
        challenge_id: u64,
    ) -> Result<CodingAudit, StorageError> {
        let parity_count = manifest.erasure.parity_count();
        if parity_count == 0 {
            return Err(StorageError::NoParityToAudit {
                manifest_id: manifest.manifest_id,
            });
        }
        // Every shard in a code word is the padded stripe length, so any
        // shard's size is the column count. Taking the minimum rather than
        // the first is defensive: a manifest that passed `validate_untrusted`
        // has equal-length shards, but this reads sizes from an untrusted
        // structure and a short shard would make a column index out of range
        // for the operator holding it.
        let columns = manifest
            .shards
            .iter()
            .map(|s| u64::from(s.size))
            .min()
            .unwrap_or(0);
        if columns == 0 {
            return Err(StorageError::NoParityToAudit {
                manifest_id: manifest.manifest_id,
            });
        }
        let digest = hash_fields_bytes(&[
            b"BDLM_STORAGE_CODING_AUDIT_V1",
            entropy,
            manifest.manifest_id.as_bytes(),
            &challenge_id.to_le_bytes(),
            &manifest.erasure.k.to_le_bytes(),
            &manifest.erasure.n.to_le_bytes(),
        ]);
        // `digest` is a 32-byte array, so both windows are in range and the
        // modulo keeps the result inside `u32`. Written as fixed-size array
        // reads rather than fallible slice conversions so there is no panic
        // left to reason about.
        let mut lo = [0u8; 8];
        lo.copy_from_slice(&digest[..8]);
        let mut hi = [0u8; 8];
        hi.copy_from_slice(&digest[8..16]);
        let parity_index = (u64::from_le_bytes(lo) % u64::from(parity_count)) as u32;
        let column = u64::from_le_bytes(hi) % columns;
        Ok(CodingAudit {
            manifest_id: manifest.manifest_id,
            parity_index,
            column,
        })
    }

    /// Check an answered coding audit against the shard's commitment and the
    /// generator.
    ///
    /// `data_column` is byte `audit.column` of each data shard in shard
    /// order; `parity_byte` is the same column of parity shard
    /// `audit.parity_index`; `column_proof` is the inclusion path for that
    /// byte against `manifest.column_root(audit.parity_index)`.
    ///
    /// # What a pass means
    ///
    /// Two things, and nothing wider. First, possession of the audited
    /// column: the byte sits at `audit.column` in the parity shard this
    /// manifest commits to, which no memorised column of another object can
    /// show, and the column is the one the entropy selected rather than one
    /// the answerer named. Second, the relationship holds at that column. An
    /// operator who miscomputed a fraction `f` of columns fails a uniformly
    /// random one with probability `f`, so `r` audits leave a cheat standing
    /// with probability `(1 - f)^r`. Ateniese's provable-data-possession
    /// paper measured the same trade at 460 sampled blocks out of 10,000
    /// detecting a 1% deletion with 99% confidence. This is a probabilistic
    /// instrument and calling it anything else would be a false claim.
    ///
    /// It says nothing about whether the operator *stores* the shard. That
    /// is the retrieval challenge's question. An operator can hold bytes that
    /// are not valid parity, and can compute valid parity on demand while
    /// holding nothing.
    ///
    /// # Errors
    ///
    /// [`StorageError::UnknownManifest`] if the audit names a manifest this
    /// registry does not hold, [`StorageError::NoParityToAudit`] if the
    /// object is replicated or the indices fall outside the scheme,
    /// [`StorageError::CodingAuditColumnProofRejected`] when the byte has no
    /// path against the shard's commitment, and
    /// [`StorageError::ParityColumnMismatch`] when the answer does not satisfy
    /// the relationship.
    pub fn verify_coding_audit(
        &self,
        audit: &CodingAudit,
        data_column: &[u8],
        parity_byte: u8,
        column_proof: &[[u8; 32]],
    ) -> Result<(), StorageError> {
        let manifest = self
            .manifests
            .get(&audit.manifest_id)
            .ok_or(StorageError::UnknownManifest(audit.manifest_id))?;
        let coder = crate::storage::ReedSolomon::for_scheme(&manifest.erasure).map_err(|_| {
            StorageError::NoParityToAudit {
                manifest_id: audit.manifest_id,
            }
        })?;
        let parity_index = audit.parity_index as usize;
        if coder.parity_coefficient(parity_index, 0).is_none() {
            return Err(StorageError::NoParityToAudit {
                manifest_id: audit.manifest_id,
            });
        }
        // Possession first. A consistent column is satisfiable by a column of
        // ANY codeword - one memorised column answers every audit of every
        // object - so the consistency check below can only mean something once
        // the answer is tied to this shard. The manifest's column commitment is
        // that tie: the answer carries a Merkle path for the byte it claims,
        // and the siblings in the path are hashes of the real shard.
        //
        // A manifest recorded before column commitments carries none. Its
        // audits keep the old, weaker meaning rather than being refused
        // outright: nothing can be proved about it that it did not commit to.
        if let Some(root) = manifest.column_root(audit.parity_index) {
            if !crate::storage::column_commitment::verify_column_proof(
                &root,
                audit.column,
                parity_byte,
                column_proof,
            ) {
                return Err(StorageError::CodingAuditColumnProofRejected {
                    manifest_id: audit.manifest_id,
                    parity_index: audit.parity_index,
                    column: audit.column,
                });
            }
        }
        if coder.column_is_correctly_encoded(parity_index, data_column, parity_byte) {
            Ok(())
        } else {
            Err(StorageError::ParityColumnMismatch {
                manifest_id: audit.manifest_id,
                parity_index: audit.parity_index,
                column: audit.column,
            })
        }
    }

    /// Open a stored coding audit against one operator of one parity shard.
    ///
    /// The registry derives the audit from `entropy` ([`Self::derive_coding_audit`]),
    /// finds the `Active` deals that hold the selected parity shard (shard
    /// index `k + parity_index`), keeps those that run past `deadline_epoch`
    /// and have no `Open` audit, and, when several remain, picks one by the
    /// same entropy. The caller chooses neither the column
    /// nor the operator. The audit, its operator and `deadline_epoch` are
    /// stored, and only that stored copy is used to check the answer.
    ///
    /// The drawn column is bound: the answer must carry an inclusion path for
    /// the byte it returns against the audited parity shard's column
    /// commitment in the manifest, checked at exactly the `column` this method
    /// selected ([`StorageRegistry::verify_coding_audit`]). A memorised column
    /// of another object has no such path.
    ///
    /// Limit (S2), restated so it cannot be read past: the audit still sees
    /// `k + 1` bytes, so a `Passed` outcome proves the operator can produce the
    /// committed byte at a column it could not predict - never that it holds
    /// the whole shard. It stays out of every retention and repair decision,
    /// exactly as [`CodingAuditOutcome::Passed`] states.
    ///
    /// Returns the new audit id.
    ///
    /// WIRING: called by ADIM 4b (open in `apply_block_effects` at epoch
    /// start, with entropy from the including block).
    ///
    /// # Errors
    ///
    /// [`StorageError::UnknownManifest`], [`StorageError::NoParityToAudit`]
    /// for a replicated object, [`StorageError::InvalidEpochRange`] when the
    /// deadline is not after `epoch`, [`StorageError::NoActiveParityDeal`]
    /// when no active deal that runs past `deadline_epoch` holds the
    /// selected parity shard, and [`StorageError::CodingAuditAlreadyOpen`]
    /// when every such deal already has an `Open` audit.
    pub fn open_coding_audit(
        &mut self,
        entropy: &Hash32,
        manifest_id: ContentId,
        epoch: u64,
        deadline_epoch: u64,
    ) -> Result<u64, StorageError> {
        if epoch >= deadline_epoch {
            return Err(StorageError::InvalidEpochRange {
                start: epoch,
                end: deadline_epoch,
            });
        }
        let manifest = self
            .manifests
            .get(&manifest_id)
            .ok_or(StorageError::UnknownManifest(manifest_id))?;
        let audit_id = self.next_coding_audit_id;
        let audit = Self::derive_coding_audit(entropy, manifest, audit_id)?;
        let parity_position = u64::from(manifest.erasure.k) + u64::from(audit.parity_index);
        let parity_shard = manifest
            .shards
            .iter()
            .find(|shard| {
                shard.kind == crate::storage::ShardKind::Parity
                    && u64::from(shard.index) == parity_position
            })
            .ok_or(StorageError::NoParityToAudit { manifest_id })?;
        // A holder qualifies when its deal is `Active`, still runs past the
        // deadline (a deal that ends inside the window would let the audit
        // end as `Void` with no cooldown), and has no `Open` audit. Filter
        // first, then pick, so a busy holder never blocks a free one.
        let eligible: Vec<u64> = self
            .deals_by_shard
            .get(&(manifest_id, parity_shard.shard_id))
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|id| {
                        self.deals.get(id).is_some_and(|deal| {
                            deal.is_active() && deal.deal_end_epoch > deadline_epoch
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let Some(&first) = eligible.first() else {
            return Err(StorageError::NoActiveParityDeal {
                manifest_id,
                parity_index: audit.parity_index,
            });
        };
        // One open audit per deal bounds the map by the number of deals, and
        // the root scan with it. A closed audit frees the deal.
        let holders: Vec<u64> = eligible
            .into_iter()
            .filter(|id| {
                !self.coding_audits.values().any(|stored| {
                    stored.deal_id == *id && stored.outcome == CodingAuditOutcome::Open
                })
            })
            .collect();
        if holders.is_empty() {
            return Err(StorageError::CodingAuditAlreadyOpen { deal_id: first });
        }
        let pick = hash_fields_bytes(&[
            b"BDLM_STORAGE_CODING_AUDIT_HOLDER_V1",
            entropy,
            manifest_id.as_bytes(),
            &audit_id.to_le_bytes(),
        ]);
        let mut pick_bytes = [0u8; 8];
        pick_bytes.copy_from_slice(&pick[..8]);
        let chosen = holders[(u64::from_le_bytes(pick_bytes) % holders.len() as u64) as usize];
        let operator = self
            .deals
            .get(&chosen)
            .map(|deal| deal.operator)
            .ok_or(StorageError::UnknownDeal(chosen))?;
        self.next_coding_audit_id = audit_id.saturating_add(1);
        self.coding_audits.insert(
            audit_id,
            StoredCodingAudit {
                audit_id,
                audit,
                deal_id: chosen,
                operator,
                opened_epoch: epoch,
                deadline_epoch,
                outcome: CodingAuditOutcome::Open,
            },
        );
        Ok(audit_id)
    }

    /// Record the audited operator's answer to a stored coding audit.
    ///
    /// `data_column` is byte `column` of each data shard in shard order and
    /// `parity_byte` is the same column of the audited parity shard. The
    /// check runs against the STORED audit, never against a caller copy.
    ///
    /// An audit whose deal is no longer `Active`, or whose manifest is gone,
    /// ends as `Void` with no cooldown. A wrong answer ends as `Failed`: the
    /// operator enters the six hour cooldown
    /// ([`Self::begin_operator_cooldown`], with `now_secs`). The deal stays
    /// `Active` and no bond moves (owner decision B2 A). A right answer ends
    /// as `Passed`.
    ///
    /// Only `Open` audits take an answer, once, from the audited operator,
    /// at or before the deadline epoch. A refused answer changes nothing.
    ///
    /// WIRING: called by ADIM 4c (`StorageTx::AnswerCodingAudit`).
    ///
    /// # Errors
    ///
    /// [`StorageError::UnknownCodingAudit`], [`StorageError::CodingAuditNotOpen`],
    /// [`StorageError::CodingAuditWrongResponder`],
    /// [`StorageError::InvalidEpochRange`] after the deadline, and the
    /// non-mismatch errors of [`Self::verify_coding_audit`] (an audit that
    /// cannot be checked is not the operator's failure and stays `Open`).
    // Eight parameters, all of them inputs the answer is checked against:
    // folding the answer into a struct would move the two slices and the byte
    // into a type with no other use. The same shape as `open_deal`.
    #[allow(clippy::too_many_arguments)]
    pub fn answer_coding_audit(
        &mut self,
        audit_id: u64,
        responder: Address,
        data_column: &[u8],
        parity_byte: u8,
        column_proof: &[[u8; 32]],
        epoch: u64,
        now_secs: u64,
    ) -> Result<CodingAuditOutcome, StorageError> {
        let stored = self
            .coding_audits
            .get(&audit_id)
            .ok_or(StorageError::UnknownCodingAudit(audit_id))?;
        if stored.outcome != CodingAuditOutcome::Open {
            return Err(StorageError::CodingAuditNotOpen(audit_id));
        }
        if stored.operator != responder {
            return Err(StorageError::CodingAuditWrongResponder { audit_id });
        }
        if epoch > stored.deadline_epoch {
            return Err(StorageError::InvalidEpochRange {
                start: epoch,
                end: stored.deadline_epoch,
            });
        }
        if !self.coding_audit_is_answerable(stored) {
            self.settle_coding_audit(audit_id, CodingAuditOutcome::Void, epoch);
            return Ok(CodingAuditOutcome::Void);
        }
        let operator = stored.operator;
        let outcome =
            match self.verify_coding_audit(&stored.audit, data_column, parity_byte, column_proof) {
                Ok(()) => CodingAuditOutcome::Passed,
                // Both failures are the operator's answer being wrong about the
                // shard it claims to hold: a column that does not encode, or a byte
                // that is not in the committed shard. Neither may be retried, and
                // both start the cooldown.
                Err(
                    StorageError::ParityColumnMismatch { .. }
                    | StorageError::CodingAuditColumnProofRejected { .. },
                ) => CodingAuditOutcome::Failed,
                Err(other) => return Err(other),
            };
        if outcome == CodingAuditOutcome::Failed {
            self.begin_operator_cooldown(operator, now_secs);
        }
        self.settle_coding_audit(audit_id, outcome, epoch);
        Ok(outcome)
    }

    /// An audit can be checked only while the deal that holds the shard is
    /// `Active` and the manifest is still registered. Otherwise the operator
    /// has nothing to answer with and nothing to be judged against.
    fn coding_audit_is_answerable(&self, stored: &StoredCodingAudit) -> bool {
        self.manifests.contains_key(&stored.audit.manifest_id)
            && self
                .deals
                .get(&stored.deal_id)
                .is_some_and(StorageDeal::is_active)
    }

    /// Give an audit its final outcome and queue it for the retention sweep
    /// under `epoch`.
    fn settle_coding_audit(&mut self, audit_id: u64, outcome: CodingAuditOutcome, epoch: u64) {
        if let Some(stored) = self.coding_audits.get_mut(&audit_id) {
            stored.outcome = outcome;
            self.settled_coding_audits
                .entry(epoch)
                .or_default()
                .push(audit_id);
        }
    }

    /// Close every `Open` coding audit whose deadline epoch is before
    /// `epoch`. An answerable one becomes `Missed` and its operator enters
    /// the six hour cooldown. One whose deal is no longer `Active`, or whose
    /// manifest is gone, becomes `Void` and starts no cooldown: the operator
    /// could not have answered. Deals and bonds are not touched (owner
    /// decision B2 A).
    ///
    /// Returns the ids closed, in id order.
    ///
    /// WIRING: called by ADIM 4b (open and finalize in `apply_block_effects`
    /// at the start of each epoch).
    pub fn finalize_missed_coding_audits(&mut self, epoch: u64, now_secs: u64) -> Vec<u64> {
        let due: Vec<(u64, Address, bool)> = self
            .coding_audits
            .values()
            .filter(|stored| {
                stored.outcome == CodingAuditOutcome::Open && stored.deadline_epoch < epoch
            })
            .map(|stored| {
                (
                    stored.audit_id,
                    stored.operator,
                    self.coding_audit_is_answerable(stored),
                )
            })
            .collect();
        for (audit_id, operator, answerable) in &due {
            if *answerable {
                self.settle_coding_audit(*audit_id, CodingAuditOutcome::Missed, epoch);
                self.begin_operator_cooldown(*operator, now_secs);
            } else {
                self.settle_coding_audit(*audit_id, CodingAuditOutcome::Void, epoch);
            }
        }
        due.into_iter().map(|(audit_id, _, _)| audit_id).collect()
    }

    /// Drop the final coding audits settled
    /// `CODING_AUDIT_RECORD_RETENTION_EPOCHS` or more epochs ago. The window
    /// is fixed: it decides which rows reach the root, so no caller may
    /// choose it.
    ///
    /// Runs from the same epoch step as the other sweeps, so every node drops
    /// the same rows at the same epoch. The queue is a hint and the outcome
    /// is the fact: an audit that is somehow `Open` stays.
    ///
    /// Returns how many audits were dropped.
    ///
    /// WIRING: called by ADIM 4b at the start of each epoch.
    pub fn sweep_settled_coding_audits(&mut self, now_epoch: u64) -> usize {
        self.sweep_coding_audits_older_than(now_epoch, CODING_AUDIT_RECORD_RETENTION_EPOCHS)
    }

    /// The stored coding audit with this id, while the registry holds it.
    ///
    /// WIRING: read by `StorageTx::AnswerCodingAudit` (`storage_tx.rs`) to bound
    /// the answer by the audited manifest before the registry checks it.
    #[must_use]
    pub fn coding_audit(&self, audit_id: u64) -> Option<&StoredCodingAudit> {
        self.coding_audits.get(&audit_id)
    }

    /// Open the coding audits of one epoch boundary.
    ///
    /// The walk starts at the manifest id `entropy` names and goes once round
    /// the manifest map in key order. Every node visits the same manifests in
    /// the same order, and the same manifest is not first at every epoch. A
    /// manifest with no parity or with an `Open` audit is skipped. An open the
    /// registry refuses (no eligible holder, every holder busy) is skipped too
    /// and writes nothing. At most [`CODING_AUDIT_OPENS_PER_EPOCH`] audits
    /// open, each with [`CODING_AUDIT_ANSWER_WINDOW_EPOCHS`] epochs to answer.
    ///
    /// Returns the ids opened, in order.
    ///
    /// WIRING: called by ADIM 4b in `apply_block_effects` when the epoch
    /// advances.
    pub fn open_epoch_coding_audits(&mut self, entropy: &Hash32, epoch: u64) -> Vec<u64> {
        let mut opened = Vec::new();
        let Some(deadline_epoch) = epoch.checked_add(CODING_AUDIT_ANSWER_WINDOW_EPOCHS) else {
            return opened;
        };
        let audited: std::collections::BTreeSet<ContentId> = self
            .coding_audits
            .values()
            .filter(|stored| stored.outcome == CodingAuditOutcome::Open)
            .map(|stored| stored.audit.manifest_id)
            .collect();
        let start = ContentId(*entropy);
        let candidates: Vec<ContentId> = self
            .manifests
            .range(start..)
            .chain(self.manifests.range(..start))
            .filter(|(id, m)| m.erasure.n > m.erasure.k && !audited.contains(*id))
            .map(|(id, _)| *id)
            .collect();
        for manifest_id in candidates {
            if opened.len() >= CODING_AUDIT_OPENS_PER_EPOCH {
                break;
            }
            if let Ok(audit_id) =
                self.open_coding_audit(entropy, manifest_id, epoch, deadline_epoch)
            {
                opened.push(audit_id);
            }
        }
        opened
    }

    fn sweep_coding_audits_older_than(&mut self, now_epoch: u64, retention_epochs: u64) -> usize {
        let Some(cutoff) = now_epoch.checked_sub(retention_epochs) else {
            return 0;
        };
        let due: Vec<u64> = self
            .settled_coding_audits
            .range(..=cutoff)
            .map(|(&epoch, _)| epoch)
            .collect();
        let mut dropped = 0;
        for epoch in due {
            let Some(audit_ids) = self.settled_coding_audits.remove(&epoch) else {
                continue;
            };
            for audit_id in audit_ids {
                let settled = self
                    .coding_audits
                    .get(&audit_id)
                    .is_some_and(|stored| stored.outcome != CodingAuditOutcome::Open);
                if settled && self.coding_audits.remove(&audit_id).is_some() {
                    dropped += 1;
                }
            }
        }
        dropped
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn derive_challenge_range(
        input: StorageChallengeRangeInput<'_>,
    ) -> Result<(u64, u64), StorageError> {
        if input.requested_len == 0 {
            return Err(StorageError::InvalidEpochRange { start: 0, end: 0 });
        }
        let shard =
            input
                .manifest
                .shard(&input.deal.shard_id)
                .ok_or(StorageError::UnknownShard {
                    manifest_id: input.manifest.manifest_id,
                    shard_id: input.deal.shard_id,
                })?;
        let shard_size = input.deal.shard_bytes;
        if shard_size == 0 || shard_size != u64::from(shard.size) {
            return Err(StorageError::InvalidEpochRange {
                start: 0,
                end: shard_size,
            });
        }
        let range_len = input.requested_len.min(shard_size);
        let range_count = shard_size
            .checked_sub(range_len)
            .and_then(|last_start| last_start.checked_add(1))
            .ok_or(StorageError::InvalidEpochRange {
                start: 0,
                end: shard_size,
            })?;
        let digest = hash_fields_bytes(&[
            b"BDLM_STORAGE_RANDOM_CHALLENGE_RANGE_V1",
            input.entropy,
            &input.deal.deal_id.to_le_bytes(),
            &input.deal.domain_id.to_le_bytes(),
            input.deal.manifest_id.as_bytes(),
            input.deal.shard_id.as_bytes(),
            &[input.deal.replica_index],
            input.deal.operator.as_bytes(),
            input.opener.as_bytes(),
            &input.challenge_epoch.to_le_bytes(),
            &input.deadline_epoch.to_le_bytes(),
            &input.requested_len.to_le_bytes(),
            &input.challenge_id.to_le_bytes(),
        ]);
        let mut lo = [0u8; 8];
        lo.copy_from_slice(&digest[..8]);
        let offset = u64::from_le_bytes(lo) % range_count;
        Ok((offset, offset + range_len))
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    #[allow(clippy::too_many_arguments)]
    pub fn open_challenge(
        &mut self,
        deal_id: u64,
        byte_start: u64,
        byte_end: u64,
        challenge_epoch: u64,
        deadline_epoch: u64,
        opener: Address,
        opener_bond: u64,
    ) -> Result<u64, StorageError> {
        if opener_bond == 0 {
            return Err(StorageError::ZeroOpenerBond);
        }
        if byte_start >= byte_end {
            return Err(StorageError::InvalidEpochRange {
                start: byte_start,
                end: byte_end,
            });
        }
        // The bond must scale with the work the operator is being asked to do.
        // Without this a 1-unit bond buys a 16 MiB read-and-hash, and the bond
        // comes back when the operator answers.
        let range_len = byte_end - byte_start;
        let required = Self::required_opener_bond(range_len);
        if opener_bond < required {
            return Err(StorageError::OpenerBondBelowRangeCost {
                range_len,
                required,
                provided: opener_bond,
            });
        }
        if challenge_epoch >= deadline_epoch {
            return Err(StorageError::InvalidEpochRange {
                start: challenge_epoch,
                end: deadline_epoch,
            });
        }
        let deal = self
            .deals
            .get(&deal_id)
            .ok_or(StorageError::UnknownDeal(deal_id))?;
        if !deal.is_active() {
            return Err(StorageError::DealNotActive(deal_id));
        }
        // Enforced here, at the registry door, so the transaction path and the
        // automatic block-maintenance cadence inherit it instead of each having
        // to remember: `expire_deal` holds a deal with an unresolved challenge
        // `Active`, so a deadline past the term is what defers the bond return,
        // the expiry reallocation and the shard repair ticket.
        if deadline_epoch > deal.deal_end_epoch {
            return Err(StorageError::ChallengeDeadlinePastDealTerm {
                deal_id,
                deadline_epoch,
                deal_end_epoch: deal.deal_end_epoch,
            });
        }
        let operator = deal.operator;
        let manifest_id = deal.manifest_id;
        let shard_id = deal.shard_id;
        let minimum_next_epoch = self
            .challenges
            .values()
            .filter_map(|challenge| {
                let challenged_deal = self.deals.get(&challenge.deal_id)?;
                // A self-challenge never shields the operator's manifest from
                // an independent challenger's rate-limit window.
                let counts_for_opener = opener == operator || challenge.opener != operator;
                (counts_for_opener
                    && challenged_deal.operator == operator
                    && challenged_deal.manifest_id == manifest_id)
                    .then_some(
                        challenge
                            .challenge_epoch
                            .saturating_add(Self::MIN_OPERATOR_MANIFEST_CHALLENGE_EPOCHS),
                    )
            })
            .max();
        if let Some(minimum_next_epoch) = minimum_next_epoch {
            if challenge_epoch < minimum_next_epoch {
                return Err(StorageError::ChallengeRateLimited {
                    operator,
                    manifest_id,
                    minimum_next_epoch,
                });
            }
        }

        // Limit concurrent open challenges per deal.
        // Count challenges for this deal that haven't been resolved yet.
        let open_count = self
            .challenges
            .values()
            .filter(|c| c.deal_id == deal_id && !self.results.contains_key(&c.challenge_id))
            .count();
        if open_count >= Self::MAX_OPEN_CHALLENGES_PER_DEAL {
            return Err(StorageError::TooManyOpenChallenges {
                deal_id,
                max: Self::MAX_OPEN_CHALLENGES_PER_DEAL,
            });
        }

        let operator_open = self
            .challenges
            .values()
            .filter(|c| {
                // A challenge on a deal that left `Active` can never be
                // resolved (answer and missed paths refuse it), so it must
                // not hold a slot against the operator's new work.
                !self.results.contains_key(&c.challenge_id)
                    && self
                        .deals
                        .get(&c.deal_id)
                        .is_some_and(|d| d.operator == operator && d.is_active())
            })
            .count();
        if operator_open >= Self::MAX_OPEN_CHALLENGES_PER_OPERATOR {
            return Err(StorageError::TooManyOpenChallengesPerOperator {
                operator,
                max: Self::MAX_OPEN_CHALLENGES_PER_OPERATOR,
            });
        }

        let challenge_id = self.next_challenge_id;
        self.next_challenge_id = challenge_id
            .checked_add(1)
            .ok_or(StorageError::IdSpaceExhausted)?;
        let challenge = RetrievalChallenge {
            challenge_id,
            deal_id,
            shard_id,
            byte_start,
            byte_end,
            challenge_epoch,
            deadline_epoch,
            opener,
            opener_bond,
        };
        self.challenges.insert(challenge_id, challenge);
        Ok(challenge_id)
    }

    /// Operator answers a challenge. `range_hash` MUST equal
    /// `ContentId::of_subrange(shard_bytes, byte_start, byte_end)`. The
    /// Bytes themselves are not on-chain; the chain records only the
    /// Hash and trusts off-chain verifiers to confirm it. This is
    /// The documented interim-challenge limitation.
    ///
    /// `Range_hash` must be non-zero (empty hash = invalid response).
    /// Full hash verification deferred to ZK proof integration.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn answer_challenge(
        &mut self,
        challenge_id: u64,
        range_hash: ContentId,
        responder: Address,
        response_epoch: u64,
        proof_bytes: Option<&[u8]>,
    ) -> Result<ChallengeResult, StorageError> {
        self.answer_challenge_with_chain_id(
            crate::core::transaction::DEFAULT_CHAIN_ID,
            challenge_id,
            range_hash,
            responder,
            response_epoch,
            proof_bytes,
        )
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn answer_challenge_with_chain_id(
        &mut self,
        chain_id: u64,
        challenge_id: u64,
        range_hash: ContentId,
        responder: Address,
        response_epoch: u64,
        proof_bytes: Option<&[u8]>,
    ) -> Result<ChallengeResult, StorageError> {
        // Reject empty/zero range_hash - operator must provide a real hash
        if range_hash == ContentId([0u8; 32]) {
            return Err(StorageError::InvalidMerkleProof(
                "range_hash must be non-zero (empty hash rejected)".into(),
            ));
        }

        if self.results.contains_key(&challenge_id) {
            return Err(StorageError::ChallengeAlreadyResolved(challenge_id));
        }
        let challenge = self
            .challenges
            .get(&challenge_id)
            .ok_or(StorageError::UnknownChallenge(challenge_id))?;
        let deal = self
            .deals
            .get(&challenge.deal_id)
            .ok_or(StorageError::UnknownDeal(challenge.deal_id))?;
        // Copied before the mutable borrows below; the object a proven read
        // belongs to is the deal's manifest, not the shard.
        let challenge_manifest_id = deal.manifest_id;
        let challenge_opener = challenge.opener;
        let deal_operator = deal.operator;
        if !deal.is_active() {
            return Err(StorageError::DealNotActive(deal.deal_id));
        }
        if responder != deal.operator {
            return Err(StorageError::NotTheOperator {
                expected: deal.operator,
                provided: responder,
            });
        }
        if response_epoch > challenge.deadline_epoch {
            return Err(StorageError::DeadlineElapsed {
                deadline_epoch: challenge.deadline_epoch,
                now_epoch: response_epoch,
            });
        }
        if deal.storage_root.is_none() {
            return Err(StorageError::MerkleProofRequired);
        }

        // === B.U.D.: full STARK proof verification ===
        //
        // A proof that fails to verify is not a malformed request, it is a
        // wrong answer from the operator who is being challenged. Returning
        // `Err` here would leave the challenge unresolved: nothing lands in
        // `self.results`, no bond moves, and the operator is free to answer
        // wrongly again. That made a wrong answer strictly cheaper than
        // silence, since only silence reaches `finalize_missed_challenge`.
        //
        // `Mismatched` exists for exactly this case and was never produced
        // anywhere in the tree. It is produced here now: the operator bond is
        // recorded as slashed on the same terms as `Missed`, and the deal
        // leaves `Active`.
        //
        // Errors raised *before* this point stay errors - they mean the
        // caller addressed the wrong deal, missed the deadline, or is not the
        // operator, none of which is evidence about stored bytes.
        let verification: Result<(), StorageError> =
            if !Self::storage_challenge_proofs_are_checkable() {
                // The current proof only demonstrates a path for a responder-
                // supplied hash; it does not prove possession of committed
                // shard bytes. Until a shard-bound witness is implemented,
                // accept the response only as administrative resolution: it
                // neither earns a proven-read/boost credit nor penalizes the
                // operator based on unverifiable evidence.
                Ok(())
            } else {
                match (deal.storage_root, proof_bytes) {
                    (Some(root), Some(proof)) => {
                        let context = StorageChallengeProofContext::from_registry(
                            chain_id,
                            challenge,
                            deal,
                            responder,
                            response_epoch,
                        );
                        Self::verify_answer_challenge_zk_proof(&context, &root, &range_hash, proof)
                    }
                    (Some(_), None) => Err(StorageError::InvalidMerkleProof(
                        "ZK proof (ProofEnvelope) is mandatory for storage challenge verification"
                            .into(),
                    )),
                    // A deal with no commitment cannot prove possession, and
                    // since every open now records a root, a missing one is a
                    // legacy row, not an honest answer: the challenge cannot
                    // resolve Answered, so the deadline path faults it and
                    // the payer's refund runs.
                    (None, _) => Err(StorageError::InvalidMerkleProof(
                        "deal carries no storage commitment; possession cannot be proven".into(),
                    )),
                }
            };

        let deal_id = deal.deal_id;
        let result = match verification {
            Ok(()) => ChallengeResult {
                challenge_id,
                deal_id,
                outcome: ChallengeOutcome::Answered,
                finalized_epoch: response_epoch,
                slashed_bond: 0,
            },
            Err(reason) => {
                tracing::warn!(
                    challenge_id,
                    deal_id,
                    operator = %responder,
                    %reason,
                    "storage challenge answered with a proof that does not verify; \
                     slashing the operator bond"
                );
                self.slash_for_mismatched_answer(challenge_id, deal_id, response_epoch)?
            }
        };
        if result.outcome == ChallengeOutcome::Answered
            && challenge_opener != deal_operator
            && Self::storage_challenge_proofs_are_checkable()
        {
            self.record_proven_read(challenge_manifest_id, response_epoch);
        }
        self.results.insert(challenge_id, result.clone());
        Ok(result)
    }

    /// Record one proven read of `manifest_id` at `epoch`.
    ///
    /// Reads in the same epoch collapse into one event's count, so the log
    /// grows with epochs an object was read in rather than with reads. An
    /// object read a thousand times in one epoch costs one entry.
    fn record_proven_read(&mut self, manifest_id: ContentId, epoch: u64) {
        let events = self.access_events.entry(manifest_id).or_default();
        match events.last_mut() {
            Some(last) if last.epoch == epoch => {
                last.count = last.count.saturating_add(1);
            }
            // Out-of-order epochs would make the derived estimate depend on
            // arrival order, so a late event is folded into the newest one
            // rather than appended behind it. `from_events` refuses
            // out-of-order input; this makes sure it never sees any.
            Some(last) if last.epoch > epoch => {
                last.count = last.count.saturating_add(1);
            }
            _ => events.push(crate::storage::living_threshold::AccessEvent { epoch, count: 1 }),
        }
    }

    /// The demand estimate for `manifest_id` as of `epoch`.
    ///
    /// Derived from the finalized event log, so two nodes with the same
    /// blocks compute the same number. An object with no proven reads yields
    /// a zero estimate, which is a real answer: nothing has demonstrated
    /// demand for it.
    #[must_use]
    pub fn access_estimate(
        &self,
        manifest_id: &ContentId,
        epoch: u64,
    ) -> crate::storage::living_threshold::AccessEstimate {
        let events = self
            .access_events
            .get(manifest_id)
            .map_or(&[][..], |v| &v[..]);
        crate::storage::living_threshold::AccessEstimate::from_events(events, epoch)
    }

    /// Verifies a storage challenge ZK proof bound to its canonical deal,
    /// challenge, responder, epoch, and `chain_id` context.
    fn verify_answer_challenge_zk_proof(
        context: &StorageChallengeProofContext,
        storage_root: &Hash32,
        range_hash: &ContentId,
        proof_bytes: &[u8],
    ) -> Result<(), StorageError> {
        // For fast non-STARK unit tests outside challenge-proof verification specs:
        if cfg!(test) && proof_bytes == b"test-mock-proof" {
            return Ok(());
        }

        let bundle: StorageChallengeProofBundle =
            crate::network::bounded_bincode::decode_bounded_bincode(
                proof_bytes,
                crate::execution::proof_verifier::MAX_PROOF_BYTES,
            )
            .map_err(|e| {
                StorageError::InvalidMerkleProof(format!(
                    "malformed StorageChallengeProofBundle: {e}"
                ))
            })?;

        if bundle.siblings.len() != 64 {
            return Err(StorageError::InvalidMerkleProof(
                "storage challenge Merkle proof requires 64 siblings".into(),
            ));
        }
        let expected_context = context.digest(storage_root, range_hash);
        if bundle.context_digest != expected_context {
            return Err(StorageError::InvalidMerkleProof(
                "storage challenge context_digest mismatch".into(),
            ));
        }
        let expected_leaf = storage_challenge_hash4(
            b"BDLM_STORAGE_CHALLENGE_LEAF_V1",
            &expected_context,
            &range_hash.0,
            0,
        );
        if bundle.leaf != expected_leaf {
            return Err(StorageError::InvalidMerkleProof(
                "storage challenge leaf mismatch".into(),
            ));
        }

        let (program, program_hash) = storage_challenge_merkle_program();
        let mut vm = bud_vm::Vm::with_mainnet_mode(8192, 1_000_000, true);
        seed_storage_challenge_vm(
            &mut vm,
            bundle.merkle_key,
            &bundle.leaf,
            &bundle.siblings,
            &bundle.claimed_root,
        );
        let receipt = vm.run_receipt(&program);
        if !receipt.success || vm.registers[1] != 1 {
            return Err(StorageError::InvalidMerkleProof(
                "64-depth VerifyMerkle path walk rejected claimed_root".into(),
            ));
        }

        let initial_state_root = bud_proof::initial_state_root_of(
            bud_proof::memory_image_commitment_of_reads(&bud_proof::initial_memory_reads(
                &vm.trace,
            )),
            bud_proof::register_image_commitment_of_reads(&bud_proof::initial_register_reads(
                &vm.trace,
            )),
        );
        let mut sender_bytes = [0u8; 8];
        sender_bytes.copy_from_slice(&context.responder.as_bytes()[..8]);
        let expected_inputs = bud_proof::ExecutionPublicInputs {
            chain_id: context.chain_id,
            program_hash,
            initial_state_root,
            final_state_root: receipt.state_writes_digest,
            sender: u64::from_le_bytes(sender_bytes),
            nonce: context.challenge_id,
            block_height: context.response_epoch,
            gas_limit: vm.gas_limit,
            gas_used: vm.gas_used,
            exit_code: receipt.exit_code,
            trace_len: u64::try_from(vm.trace.len()).unwrap_or(u64::MAX),
            event_digest: bud_proof::event_digest_from_events(&receipt.events),
            state_writes_digest: receipt.state_writes_digest,
        };

        bud_proof::DefaultAdapter::verify(&bundle.envelope, &expected_inputs, &program).map_err(
            |e| StorageError::InvalidMerkleProof(format!("STARK proof verification failed: {e:?}")),
        )?;

        Ok(())
    }

    /// Whether storage challenge proofs attest to possession of committed shard bytes.
    ///
    /// The current witness proves only a responder-supplied Merkle path and is
    /// not tied to the stored shard contents. Keep proven-read and boost credit
    /// disabled, and do not slash on that unbound proof, until a shard-bound
    /// witness is implemented and verified.
    pub(crate) const fn storage_challenge_proofs_are_checkable() -> bool {
        false
    }

    #[cfg(test)]
    fn storage_challenge_expected_program_and_inputs(
        context: &StorageChallengeProofContext,
        storage_root: &Hash32,
        range_hash: &ContentId,
    ) -> (Vec<u64>, bud_proof::ExecutionPublicInputs) {
        use bud_isa::{Instruction, Opcode};
        use sha3::{Digest, Keccak256};

        let program = vec![
            Instruction {
                opcode: Opcode::VerifyMerkle,
                rd: 1,
                rs1: 2,
                rs2: 3,
                imm: 256,
            }
            .encode(),
            Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            }
            .encode(),
        ];

        let mut program_bytes = Vec::with_capacity(program.len() * std::mem::size_of::<u64>());
        for &inst in &program {
            program_bytes.extend_from_slice(&inst.to_le_bytes());
        }
        let mut program_hasher = Keccak256::new();
        program_hasher.update(&program_bytes);
        let program_hash: [u8; 32] = program_hasher.finalize().into();

        // Bind every replay-relevant registry field. Roots alone are not enough:
        // The same shard proof must not answer another deal, replica, range,
        // Challenge, deadline, responder, epoch, domain, or chain network.
        let context_digest = context.digest(storage_root, range_hash);

        let mut sender_bytes = [0u8; 8];
        sender_bytes.copy_from_slice(&context.responder.as_bytes()[..8]);
        let expected_inputs = bud_proof::ExecutionPublicInputs {
            chain_id: context.chain_id,
            program_hash,
            initial_state_root: *storage_root,
            final_state_root: range_hash.0,
            sender: u64::from_le_bytes(sender_bytes),
            nonce: context.challenge_id,
            block_height: context.response_epoch,
            gas_limit: 1_000_000,
            gas_used: 0,
            exit_code: 0,
            trace_len: 66,
            event_digest: context_digest,
            state_writes_digest: [0u8; 32],
        };

        (program, expected_inputs)
    }

    fn ensure_failed_deal_index(&mut self) {
        if !self.failed_deal_reallocations.is_empty() || self.reallocations.is_empty() {
            return;
        }
        // Populate from `reallocations` when upgrading a pre-index snapshot.
        self.failed_deal_reallocations = self
            .reallocations
            .values()
            .filter(|t| t.cause == ReallocationCause::FailedDeal)
            .map(|t| t.failed_deal_id)
            .collect();
    }

    fn has_failed_deal_reallocation(&mut self, deal_id: u64) -> bool {
        self.ensure_failed_deal_index();
        self.failed_deal_reallocations.contains(&deal_id)
    }

    fn record_failed_deal_reallocation(&mut self, ticket: StorageReallocationTicket) {
        self.ensure_failed_deal_index();
        if ticket.cause == ReallocationCause::FailedDeal {
            self.failed_deal_reallocations.insert(ticket.failed_deal_id);
        }
        self.reallocations.insert(ticket.ticket_id, ticket);
    }

    /// Opens the repair ticket for the slot a slashed deal leaves empty, once per
    /// failed deal, and returns its id.
    ///
    /// Every exit that slashes a deal has to leave the redundancy layer a work
    /// item. The missed-deadline exit did; the mismatched-answer exit slashed
    /// the deal and opened nothing, and the free-slot sweep only reopens
    /// `Expired` slots, so that replica was never replaced.
    fn open_slash_reallocation(&mut self, deal_id: u64, now_epoch: u64) -> Option<u64> {
        if self.has_failed_deal_reallocation(deal_id) {
            return None;
        }
        let deal = self.deals.get(&deal_id)?;
        let ticket_id = self.next_reallocation_id;
        self.next_reallocation_id = self.next_reallocation_id.saturating_add(1);
        let ticket = StorageReallocationTicket {
            ticket_id,
            failed_deal_id: deal_id,
            replacement_deal_id: None,
            domain_id: deal.domain_id,
            manifest_id: deal.manifest_id,
            shard_id: deal.shard_id,
            replica_index: deal.replica_index,
            slashed_operator: deal.operator,
            opened_epoch: now_epoch,
            deadline_epoch: now_epoch.saturating_add(REALLOCATION_ACCEPTANCE_EPOCHS),
            status: ReallocationStatus::Pending,
            // The candidate set is not in the registry; the recommendation is
            // written after opening, by `annotate_expected_holders`.
            expected_holder: None,
            cause: ReallocationCause::FailedDeal,
        };
        self.record_failed_deal_reallocation(ticket);
        Some(ticket_id)
    }

    /// Return every bonded unresolved sibling challenge on `deal_id` other than
    /// `exclude_challenge_id` so the chain layer can preflight and refund every
    /// sibling opener's bond when the deal is slashed.
    #[must_use]
    pub fn open_sibling_opener_refunds(
        &self,
        deal_id: u64,
        exclude_challenge_id: u64,
    ) -> Vec<(Address, u64)> {
        self.challenges
            .values()
            .filter(|c| {
                c.deal_id == deal_id
                    && c.challenge_id != exclude_challenge_id
                    && !self.results.contains_key(&c.challenge_id)
                    && c.opener != Address::zero()
                    && c.opener_bond > 0
            })
            .map(|c| (c.opener, c.opener_bond))
            .collect()
    }

    /// Slashes the deal behind a mismatched answer and opens its repair ticket.
    fn slash_for_mismatched_answer(
        &mut self,
        challenge_id: u64,
        deal_id: u64,
        response_epoch: u64,
    ) -> Result<ChallengeResult, StorageError> {
        let deal = self
            .deals
            .get_mut(&deal_id)
            .ok_or(StorageError::UnknownDeal(deal_id))?;
        let slashed_bond = deal.economics.operator_bond;
        deal.status = DealStatus::Slashed;
        self.open_slash_reallocation(deal_id, response_epoch);
        Ok(ChallengeResult {
            challenge_id,
            deal_id,
            outcome: ChallengeOutcome::Mismatched,
            finalized_epoch: response_epoch,
            slashed_bond,
        })
    }

    /// Finalize a challenge whose deadline has elapsed without a
    /// Response. The deal transitions to `Slashed` and the operator
    /// Bond is *recorded* as slashed (not burned - burning is a
    /// Higher-layer `Blockchain` accounting decision).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn finalize_missed_challenge(
        &mut self,
        challenge_id: u64,
        now_epoch: u64,
    ) -> Result<ChallengeResult, StorageError> {
        if self.results.contains_key(&challenge_id) {
            return Err(StorageError::ChallengeAlreadyResolved(challenge_id));
        }
        let challenge = self
            .challenges
            .get(&challenge_id)
            .ok_or(StorageError::UnknownChallenge(challenge_id))?;
        if now_epoch <= challenge.deadline_epoch {
            return Err(StorageError::InvalidEpochRange {
                start: now_epoch,
                end: challenge.deadline_epoch,
            });
        }
        let deal_id = challenge.deal_id;
        let slash_amount = {
            let deal = self
                .deals
                .get_mut(&deal_id)
                .ok_or(StorageError::UnknownDeal(deal_id))?;
            // The answer path refuses a deal that has left `Active`; the
            // Missed path has to ask the same question. Up to
            // `MAX_OPEN_CHALLENGES_PER_DEAL` challenges can be open against one
            // Deal, and every one of them used to reach this line and record
            // The bond again: a wrong answer on challenge one and silence on
            // Challenge two produced two slash events for one failure. This
            // Layer does not burn the bond, it hands the amount to the
            // `Blockchain` accounting path, which counts events, not deals.
            if !deal.is_active() {
                return Err(StorageError::DealNotActive(deal_id));
            }
            let slash_amount = deal.economics.operator_bond;
            deal.status = DealStatus::Slashed;
            slash_amount
        };
        self.open_slash_reallocation(deal_id, now_epoch);

        let result = ChallengeResult {
            challenge_id,
            deal_id,
            outcome: ChallengeOutcome::Missed,
            finalized_epoch: now_epoch,
            slashed_bond: slash_amount,
        };
        self.results.insert(challenge_id, result.clone());
        Ok(result)
    }

    /// Resolve the remaining open sibling challenges of one deal that has
    /// already moved to `DealStatus::Slashed`, without slashing the operator
    /// again. Returns the `(opener, opener_bond)` pairs to refund.
    pub fn close_superseded_challenges_for_slashed_deal(
        &mut self,
        deal_id: u64,
        finalized_epoch: u64,
    ) -> Vec<(Address, u64)> {
        self.close_superseded_challenges_for_slashed_deals(
            &std::collections::BTreeSet::from([deal_id]),
            finalized_epoch,
        )
        .1
    }

    /// Resolve the remaining open sibling challenges of every deal in
    /// `deal_ids` that is `DealStatus::Slashed`, in one walk of the challenge
    /// registry. A deal in the set that is not slashed is left alone. Returns
    /// the number of challenges closed and the `(opener, opener_bond)` pairs to
    /// refund.
    pub fn close_superseded_challenges_for_slashed_deals(
        &mut self,
        deal_ids: &std::collections::BTreeSet<u64>,
        finalized_epoch: u64,
    ) -> (u32, Vec<(Address, u64)>) {
        let slashed: std::collections::BTreeSet<u64> = deal_ids
            .iter()
            .copied()
            .filter(|deal_id| {
                self.deals
                    .get(deal_id)
                    .is_some_and(|deal| deal.status == DealStatus::Slashed)
            })
            .collect();
        if slashed.is_empty() {
            return (0, Vec::new());
        }
        let open_siblings: Vec<(u64, u64, Address, u64)> = self
            .challenges
            .values()
            .filter(|c| slashed.contains(&c.deal_id) && !self.results.contains_key(&c.challenge_id))
            .map(|c| (c.challenge_id, c.deal_id, c.opener, c.opener_bond))
            .collect();
        let closed = u32::try_from(open_siblings.len()).unwrap_or(u32::MAX);
        let mut refunds = Vec::new();
        for (sibling_id, deal_id, opener, bond) in open_siblings {
            self.results.insert(
                sibling_id,
                ChallengeResult {
                    challenge_id: sibling_id,
                    deal_id,
                    outcome: ChallengeOutcome::Missed,
                    finalized_epoch,
                    slashed_bond: 0,
                },
            );
            if bond > 0 && opener != Address::zero() {
                refunds.push((opener, bond));
            }
        }
        (closed, refunds)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_reallocation_ticket(
        &mut self,
        ticket_id: u64,
        replacement_operator: Address,
        start_epoch: u64,
        end_epoch: u64,
        economics: StorageEconomicsParams,
        domain_params: &StorageDomainParams,
        merkle_proof: Option<Vec<u8>>,
        storage_root: Option<Hash32>,
    ) -> Result<u64, StorageError> {
        let ticket = self
            .reallocations
            .get(&ticket_id)
            .cloned()
            .ok_or(StorageError::UnknownReallocationTicket(ticket_id))?;
        if !matches!(
            ticket.status,
            ReallocationStatus::Pending | ReallocationStatus::UnderReplicated
        ) {
            return Err(StorageError::ReallocationNotPending(ticket_id));
        }
        if replacement_operator == ticket.slashed_operator {
            return Err(StorageError::ReplacementOperatorMatchesSlashed(
                replacement_operator,
            ));
        }
        let mut manifest = self
            .manifests
            .get(&ticket.manifest_id)
            .cloned()
            .ok_or(StorageError::UnknownManifest(ticket.manifest_id))?;
        // `owner` is not part of the content-addressed `manifest_id` and
        // `register_manifest` keeps only the first writer, so the stored
        // `owner` may be an unrelated registrant. The placement policy that
        // governs the repair belongs to the account whose bytes are being
        // repaired: the payer of the failed deal, or the custody-proven owner.
        //
        // Only a ticket that names a failed deal names a deal id. A
        // `NeverPlaced` ticket stores `0` as a placeholder and deal ids start at
        // 0, so reading it would take the payer of the chain's first deal as
        // the policy owner of every first placement.
        let failed_payer = match ticket.cause {
            ReallocationCause::FailedDeal => self
                .deals
                .get(&ticket.failed_deal_id)
                .and_then(|deal| deal.payer),
            ReallocationCause::NeverPlaced => None,
        };
        if let Some(policy_owner) = failed_payer
            .or_else(|| self.proven_owner_of(&ticket.manifest_id))
            .or_else(|| self.owner_of(&ticket.manifest_id))
        {
            manifest.owner = policy_owner;
        }
        let replacement_deal_id = self.open_deal(
            ticket.domain_id,
            &manifest,
            ticket.shard_id,
            replacement_operator,
            ticket.replica_index,
            start_epoch,
            end_epoch,
            economics,
            domain_params,
            merkle_proof,
            storage_root,
        )?;
        if let Some(ticket) = self.reallocations.get_mut(&ticket_id) {
            ticket.status = ReallocationStatus::ActiveReplacement;
            ticket.replacement_deal_id = Some(replacement_deal_id);
        }
        // The retention clock starts no earlier than the ticket itself.
        // `start_epoch` is the acceptor's number and `open_deal` only checks
        // it against `end_epoch`; keyed on it alone, a start far in the past
        // made the record due at the very next sweep, which is how a
        // replacement operator would erase the slash record it just filled.
        let settled_epoch = start_epoch.max(ticket.opened_epoch);
        self.settled_tickets
            .entry(settled_epoch)
            .or_default()
            .push(ticket_id);
        Ok(replacement_deal_id)
    }

    /// Deals inside their renewal window: matured soon, still `Active`.
    ///
    /// Returned so the maintenance sweep can offer the incumbent operator the
    /// extension before anyone else is asked to take the shard. The operator
    /// already holds the bytes, so a renewal moves nothing across the network
    /// and a reallocation moves a whole shard.
    ///
    /// Excludes deals that have already matured: past `deal_end_epoch` the
    /// renewal offer has expired and the shard is the reallocation path's
    /// problem.
    #[must_use]
    pub fn deals_in_renewal_window(&self, now_epoch: u64) -> Vec<(u64, Address, u64)> {
        self.deals
            .values()
            .filter(|deal| deal.is_active())
            .filter(|deal| {
                let opens = deal.deal_end_epoch.saturating_sub(RENEWAL_WINDOW_EPOCHS);
                now_epoch >= opens && now_epoch < deal.deal_end_epoch
            })
            .map(|deal| (deal.deal_id, deal.operator, deal.deal_end_epoch))
            .collect()
    }

    /// Extend a deal that its operator chose to renew.
    ///
    /// Refuses outside the renewal window rather than clamping, because a
    /// renewal accepted early would let an operator lock a price in before
    /// the term it applies to, and one accepted late would resurrect a deal
    /// the reallocation path may already have replaced.
    ///
    /// The economics are carried over untouched: this is the same agreement
    /// running longer, not a new one. Repricing belongs in a fresh deal, where
    /// the payer gets to agree to the new number.
    ///
    /// # Errors
    ///
    /// [`StorageError::UnknownDeal`] for an id the registry does not hold,
    /// [`StorageError::DealNotActive`] for a deal that was slashed or expired,
    /// [`StorageError::NotTheOperator`] when someone else tries to renew, and
    /// [`StorageError::InvalidEpochRange`] outside the window or for a
    /// non-positive extension.
    pub fn renew_deal(
        &mut self,
        deal_id: u64,
        operator: Address,
        now_epoch: u64,
        extra_epochs: u64,
    ) -> Result<u64, StorageError> {
        let deal = self
            .deals
            .get_mut(&deal_id)
            .ok_or(StorageError::UnknownDeal(deal_id))?;
        if !deal.is_active() {
            return Err(StorageError::DealNotActive(deal_id));
        }
        if deal.operator != operator {
            return Err(StorageError::NotTheOperator {
                expected: deal.operator,
                provided: operator,
            });
        }
        if extra_epochs == 0 {
            return Err(StorageError::InvalidEpochRange {
                start: now_epoch,
                end: now_epoch,
            });
        }
        let opens = deal.deal_end_epoch.saturating_sub(RENEWAL_WINDOW_EPOCHS);
        if now_epoch < opens || now_epoch >= deal.deal_end_epoch {
            return Err(StorageError::InvalidEpochRange {
                start: now_epoch,
                end: deal.deal_end_epoch,
            });
        }
        deal.deal_end_epoch = deal.deal_end_epoch.saturating_add(extra_epochs);
        Ok(deal.deal_end_epoch)
    }

    /// Open a reallocation ticket for a shard whose deal matured unrenewed.
    ///
    /// The slash path opened a ticket and the expiry path did not, so an
    /// operator that served its whole term and left honestly dropped a shard
    /// with nothing watching. Both exits now look the same to the redundancy
    /// layer; they differ only in what happens to the bond, which is the part
    /// that should differ.
    ///
    /// Returns the ticket id, or `None` when a ticket for this deal already
    /// exists, which is what makes the sweep safe to run every block.
    pub fn open_expiry_reallocation(&mut self, deal_id: u64, now_epoch: u64) -> Option<u64> {
        if self.has_failed_deal_reallocation(deal_id) {
            return None;
        }
        let deal = self.deals.get(&deal_id)?;
        let ticket_id = self.next_reallocation_id;
        self.next_reallocation_id = self.next_reallocation_id.saturating_add(1);
        let ticket = StorageReallocationTicket {
            ticket_id,
            failed_deal_id: deal_id,
            replacement_deal_id: None,
            domain_id: deal.domain_id,
            manifest_id: deal.manifest_id,
            shard_id: deal.shard_id,
            replica_index: deal.replica_index,
            // The incumbent is recorded so the ticket reads the same as a
            // slash ticket, but it is NOT barred from taking the replacement:
            // `accept_reallocation_ticket` refuses only the slashed operator,
            // and an operator that let a term lapse was never slashed. It may
            // well be the cheapest replacement, since it still has the bytes.
            slashed_operator: Address::zero(),
            opened_epoch: now_epoch,
            deadline_epoch: now_epoch.saturating_add(REALLOCATION_ACCEPTANCE_EPOCHS),
            status: ReallocationStatus::Pending,
            expected_holder: None,
            cause: ReallocationCause::FailedDeal,
        };
        self.record_failed_deal_reallocation(ticket);
        Some(ticket_id)
    }

    /// Open a bootstrap ticket for a shard that has never held a deal.
    ///
    /// The expiry and slash paths both require a historic `deal_id`. A shard
    /// the registry registered but never placed has none, and the repair band
    /// used to log that gap and walk on. Logging is not a ticket: nothing is
    /// pending, nothing can be accepted, and the object stays under-replicated
    /// forever under a warning that looks like progress.
    ///
    /// Dedup key is `(manifest_id, shard_id, replica_index)` among pending /
    /// under-replicated never-placed tickets - the same slot must not pay two
    /// operators for the first copy. `failed_deal_id` is 0 and is not a lookup
    /// key for this cause.
    ///
    /// `domain_id` is taken from the caller because the manifest does not carry
    /// one; the chain actor passes the storage domain it is sweeping.
    pub fn open_never_placed_ticket(
        &mut self,
        domain_id: u32,
        manifest_id: ContentId,
        shard_id: ContentId,
        replica_index: u8,
        now_epoch: u64,
    ) -> Option<u64> {
        self.manifests.get(&manifest_id)?;
        // Refuse when the slot already has a live deal: a never-placed ticket
        // is only for the empty case the repair band already filtered.
        if self.active_replica_count(&manifest_id, &shard_id) > 0 {
            return None;
        }
        let already = self.reallocations.values().any(|ticket| {
            ticket.cause == ReallocationCause::NeverPlaced
                && ticket.manifest_id == manifest_id
                && ticket.shard_id == shard_id
                && ticket.replica_index == replica_index
                && matches!(
                    ticket.status,
                    ReallocationStatus::Pending | ReallocationStatus::UnderReplicated
                )
        });
        if already {
            return None;
        }
        let ticket_id = self.next_reallocation_id;
        self.next_reallocation_id = self.next_reallocation_id.saturating_add(1);
        let ticket = StorageReallocationTicket {
            ticket_id,
            failed_deal_id: 0,
            replacement_deal_id: None,
            domain_id,
            manifest_id,
            shard_id,
            replica_index,
            slashed_operator: Address::zero(),
            opened_epoch: now_epoch,
            deadline_epoch: now_epoch.saturating_add(REALLOCATION_ACCEPTANCE_EPOCHS),
            status: ReallocationStatus::Pending,
            expected_holder: None,
            cause: ReallocationCause::NeverPlaced,
        };
        self.reallocations.insert(ticket_id, ticket);
        Some(ticket_id)
    }

    /// Write the placement advice onto the pending tickets.
    ///
    /// Rendezvous hashing chooses one deterministic holder per shard: the same
    /// shard, the same entropy and the same candidate set give the same answer
    /// on every node. The answer here is a **recommendation**, whoever accepts
    /// the ticket takes it (`accept_reallocation_ticket` did not change).
    ///
    /// The placement runs per *object*, not per ticket. Two shards of one
    /// object can be missing at the same epoch - that is the correlated case
    /// the erasure scheme was sized against - and placing each ticket on its
    /// own lets the highest-scoring operator win both advisories, so one
    /// departure would take the whole repair set twice over. Grouping the
    /// tickets by manifest and handing the group to
    /// [`assign_object`](crate::storage::assignment::assign_object) makes it
    /// name a distinct operator per shard whenever the pool has one to give;
    /// when it does not, the spread falls back to the full pool, which is the
    /// same best-effort answer the per-ticket loop produced.
    ///
    /// The reason the advice is recorded at all is measurability:
    /// [`StorageRegistry::placements_that_diverged`] compares the recommendation against the
    /// operator who actually accepted the ticket, and the maintenance pass
    /// logs the gap. Neither failure mode - a placement that does not reflect
    /// real capacity, and assigned operators skipping their obligation - is
    /// visible without that comparison.
    ///
    /// Only `Pending` tickets and only once: writing a recommendation onto an
    /// already accepted ticket would be inventing the recommendation after the
    /// outcome. The return value is the number of recommendations written.
    pub fn annotate_expected_holders(
        &mut self,
        entropy: &crate::domain::Hash32,
        candidates: &[crate::storage::assignment::ShardCandidate],
    ) -> usize {
        use crate::storage::assignment;

        // Plan first, mutate second. The spread has to see every ticket of an
        // object at once, and holding `values_mut()` while doing that would
        // borrow the map twice.
        //
        // `reallocations` is a `BTreeMap` keyed by ticket id, so both the group
        // order and the order inside a group are the ticket-id order on every
        // node: the same map walk, the same placement answers, the same
        // registry root.
        let mut groups: BTreeMap<ContentId, Vec<(u64, ContentId)>> = BTreeMap::new();
        for ticket in self.reallocations.values() {
            if ticket.status != ReallocationStatus::Pending || ticket.expected_holder.is_some() {
                continue;
            }
            groups
                .entry(ticket.manifest_id)
                .or_default()
                .push((ticket.ticket_id, ticket.shard_id));
        }
        let mut placements: BTreeMap<u64, Address> = BTreeMap::new();
        for members in groups.into_values() {
            let shard_ids: Vec<ContentId> = members.iter().map(|(_, shard)| *shard).collect();
            let placed = assignment::assign_object(&shard_ids, entropy, candidates);
            let Ok(holders) = placed else {
                // No staked candidate at all, so nothing to recommend. An
                // empty recommendation is better than a wrong one.
                continue;
            };
            for ((ticket_id, _), holder) in members.iter().zip(holders) {
                placements.insert(*ticket_id, holder);
            }
        }
        let mut written = 0;
        for ticket in self.reallocations.values_mut() {
            if let Some(holder) = placements.get(&ticket.ticket_id) {
                ticket.expected_holder = Some(*holder);
                written += 1;
            }
        }
        written
    }

    /// Accepted tickets that diverged from the recommendation.
    ///
    /// Returns `(ticket_id, recommended, actually accepted by)`. An empty
    /// result says the placement computation agrees with the acceptances that
    /// actually happened.
    #[must_use]
    pub fn placements_that_diverged(&self) -> Vec<(u64, Address, Address)> {
        self.reallocations
            .values()
            .filter_map(|ticket| {
                let expected = ticket.expected_holder?;
                let replacement = ticket.replacement_deal_id?;
                let actual = self.deals.get(&replacement)?.operator;
                (actual != expected).then_some((ticket.ticket_id, expected, actual))
            })
            .collect()
    }

    pub fn mark_overdue_reallocations_under_replicated(&mut self, now_epoch: u64) -> usize {
        let mut changed = 0;
        for ticket in self.reallocations.values_mut() {
            if ticket.status == ReallocationStatus::Pending && now_epoch > ticket.deadline_epoch {
                ticket.status = ReallocationStatus::UnderReplicated;
                changed += 1;
            }
        }
        changed
    }

    /// Drop the tickets whose replacement deal opened
    /// `REALLOCATION_RECORD_RETENTION_EPOCHS` or more epochs ago.
    ///
    /// Runs from the same epoch maintenance step as
    /// [`Self::mark_overdue_reallocations_under_replicated`], so every node
    /// drops the same rows at the same epoch and the registry digest stays
    /// consensus-equal. Only a ticket still in `ActiveReplacement` is
    /// dropped; the queue is a hint and the status is the fact, so a ticket
    /// that is somehow back to waiting stays.
    ///
    /// Returns how many tickets were dropped.
    pub fn sweep_settled_reallocations(&mut self, now_epoch: u64) -> usize {
        let Some(cutoff) = now_epoch.checked_sub(REALLOCATION_RECORD_RETENTION_EPOCHS) else {
            return 0;
        };
        let due: Vec<u64> = self
            .settled_tickets
            .range(..=cutoff)
            .map(|(&epoch, _)| epoch)
            .collect();
        let mut dropped = 0;
        for epoch in due {
            let Some(ticket_ids) = self.settled_tickets.remove(&epoch) else {
                continue;
            };
            for ticket_id in ticket_ids {
                let settled = self
                    .reallocations
                    .get(&ticket_id)
                    .is_some_and(|t| t.status == ReallocationStatus::ActiveReplacement);
                if settled {
                    if let Some(removed) = self.reallocations.remove(&ticket_id) {
                        if removed.cause == ReallocationCause::FailedDeal
                            && !self.reallocations.values().any(|t| {
                                t.cause == ReallocationCause::FailedDeal
                                    && t.failed_deal_id == removed.failed_deal_id
                            })
                        {
                            self.failed_deal_reallocations
                                .remove(&removed.failed_deal_id);
                        }
                        dropped += 1;
                    }
                }
            }
        }
        dropped
    }

    /// Rows in the ticket map, for the `budlum_storage_reallocation_rows`
    /// gauge: a number that only ever rises means the sweep is not running.
    #[must_use]
    pub fn reallocation_ticket_count(&self) -> usize {
        self.reallocations.len()
    }

    #[must_use]
    pub fn all_reallocation_tickets(&self) -> Vec<&StorageReallocationTicket> {
        self.reallocations.values().collect()
    }

    #[must_use]
    pub fn get_reallocation_ticket(&self, ticket_id: u64) -> Option<&StorageReallocationTicket> {
        self.reallocations.get(&ticket_id)
    }

    /// Expire a deal that reached its `deal_end_epoch` without being
    /// slashed.
    ///
    /// Returns the operator bond amount to be refunded by the blockchain
    /// accounting layer. A deal with an unresolved retrieval challenge is
    /// held `Active` instead: the missed-answer slash needs the row to still
    /// be `Active`, so expiring under an open challenge would strand the
    /// opener's bond ([`StorageError::OpenChallengeBlocksExpiry`]).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn expire_deal(&mut self, deal_id: u64, now_epoch: u64) -> Result<u64, StorageError> {
        let deal = self
            .deals
            .get(&deal_id)
            .ok_or(StorageError::UnknownDeal(deal_id))?;
        if now_epoch < deal.deal_end_epoch {
            return Err(StorageError::InvalidEpochRange {
                start: now_epoch,
                end: deal.deal_end_epoch,
            });
        }
        if deal.status != DealStatus::Active {
            return Ok(0);
        }
        // A live question about these bytes outlives the term. The missed-
        // challenge slash settles only an `Active` deal, so expiring under an
        // open challenge would strand the opener's bond and make silence
        // unpunishable. Held until the challenge closes, and the next epoch's
        // sweep expires it then - the same rule the prune applies.
        let open_challenges = self
            .challenges
            .values()
            .filter(|challenge| {
                challenge.deal_id == deal_id && !self.results.contains_key(&challenge.challenge_id)
            })
            .count();
        if open_challenges > 0 {
            return Err(StorageError::OpenChallengeBlocksExpiry {
                deal_id,
                open_challenges: u32::try_from(open_challenges).unwrap_or(u32::MAX),
            });
        }
        // A term ending must not be a way to lose an object. The question is
        // not how many carriers the manifest has in total: shards are not
        // interchangeable, and a decode needs `k` *distinct* shards live. So
        // ask what this deal's own shard would have left, and only refuse
        // when letting go would take that shard to zero while the object is
        // already down to the shards it cannot decode without.
        let (manifest_id, shard_id) = (deal.manifest_id, deal.shard_id);
        let shard_replicas = self.active_replica_count(&manifest_id, &shard_id);
        if shard_replicas <= 1 {
            let live = self.live_shard_count(&manifest_id);
            let floor = self.permanence_floor(manifest_id);
            if live <= floor {
                return Err(StorageError::ExpiryWouldStrandContent {
                    deal_id,
                    manifest_id,
                    shard_id,
                    remaining_carriers: live.saturating_sub(1),
                    floor,
                });
            }
        }
        let deal = self
            .deals
            .get_mut(&deal_id)
            .ok_or(StorageError::UnknownDeal(deal_id))?;
        let bond = deal.economics.operator_bond;
        deal.status = DealStatus::Expired;
        Ok(bond)
    }

    /// The fewest live shards a manifest may fall to before an expiry is
    /// refused.
    ///
    /// Reads the manifest's own erasure parameters rather than a constant:
    /// the floor is the number of shards a decode needs, so an object coded
    /// with a different `k` gets a different floor, and one the registry has
    /// no manifest for falls back to [`PERMANENCE_FLOOR_DEFAULT`].
    ///
    /// Deliberately not `k + margin`. The margin belongs to the reallocation
    /// sweep, which opens a ticket the moment a term lapses; this number is
    /// the hard line where refusing the exit is the only thing left.
    #[must_use]
    pub fn permanence_floor(&self, manifest_id: ContentId) -> u32 {
        self.manifests
            .get(&manifest_id)
            .map_or(PERMANENCE_FLOOR_DEFAULT, |m| m.erasure.k.max(1))
    }

    /// B.U.D.: validate merkle proof format.
    /// Checks that `proof_bytes` deserializes to a valid `ProofEnvelope`.
    /// Full STARK verification (`Plonky3Adapter::verify`) is deferred to
    /// Nodes with the bud-proof crate and prover capability.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_merkle_proof_format(
        proof_bytes: &[u8],
        storage_root: &Hash32,
    ) -> Result<(), StorageError> {
        // Format validation: proof must be non-empty and at least
        // Contain a minimal ProofEnvelope header (version + backend + proof_bytes).
        if proof_bytes.len() < 64 {
            return Err(StorageError::InvalidMerkleProof(
                "proof too short (< 64 bytes)".into(),
            ));
        }
        // Try deserializing as ProofEnvelope via bincode, under the envelope
        // byte budget so a hostile length prefix is refused before allocation.
        // The ProofEnvelope has: proof_format_version(u32), backend(String),
        // P3_version(String), fri_params_id(String), public_inputs_hash([u8;32]),
        // proof_bytes(Vec<u8>), degree_bits(u32).
        let envelope = deserialize_proof_envelope(proof_bytes)?;
        // Minimal sanity: proof_bytes inside envelope must not be empty.
        if envelope.proof_bytes.is_empty() {
            return Err(StorageError::InvalidMerkleProof(
                "ProofEnvelope.proof_bytes is empty".into(),
            ));
        }
        // Log the proof acceptance (storage_root validated off-chain).
        let _ = storage_root;
        Ok(())
    }

    // ---- Queries (all read-only, no state change) --------------------

    #[must_use]
    pub fn get_deal(&self, deal_id: u64) -> Option<&StorageDeal> {
        self.deals.get(&deal_id)
    }

    #[must_use]
    pub fn get_challenge(&self, challenge_id: u64) -> Option<&RetrievalChallenge> {
        self.challenges.get(&challenge_id)
    }

    #[must_use]
    pub fn get_result(&self, challenge_id: u64) -> Option<&ChallengeResult> {
        self.results.get(&challenge_id)
    }

    /// Read-only projection into the spec lifecycle state machine.
    ///
    /// This does not mutate existing deal/challenge accounting. It lets RPC,
    /// Tests, and later pruning/archive logic reason about the richer lifecycle
    /// Vocabulary without changing the currently stable `DealStatus` storage
    /// Format in one step.
    #[must_use]
    pub fn lifecycle_state(&self, deal_id: u64) -> Option<crate::storage::StorageLifecycleState> {
        let deal = self.deals.get(&deal_id)?;
        match deal.status {
            DealStatus::Slashed => {
                let ticket = self
                    .reallocations
                    .values()
                    .find(|ticket| ticket.names_failed_deal(deal_id));
                match ticket.map(|ticket| ticket.status) {
                    Some(ReallocationStatus::Pending) => {
                        Some(crate::storage::StorageLifecycleState::ReallocationPending)
                    }
                    Some(ReallocationStatus::UnderReplicated) => {
                        Some(crate::storage::StorageLifecycleState::UnderReplicated)
                    }
                    Some(ReallocationStatus::EscalatedFault) => {
                        Some(crate::storage::StorageLifecycleState::EscalatedFault)
                    }
                    _ => Some(crate::storage::StorageLifecycleState::Slashed),
                }
            }
            DealStatus::Expired => Some(crate::storage::StorageLifecycleState::Expired),
            DealStatus::Active => {
                let is_active_replacement = self.reallocations.values().any(|ticket| {
                    ticket.replacement_deal_id == Some(deal_id)
                        && ticket.status == ReallocationStatus::ActiveReplacement
                });
                if is_active_replacement {
                    return Some(crate::storage::StorageLifecycleState::ActiveReplacement);
                }
                let has_open_challenge = self
                    .challenges
                    .values()
                    .any(|c| c.deal_id == deal_id && !self.results.contains_key(&c.challenge_id));
                if has_open_challenge {
                    Some(crate::storage::StorageLifecycleState::Challenged)
                } else if deal.merkle_proof.is_some() || deal.storage_root.is_some() {
                    Some(crate::storage::StorageLifecycleState::Proving)
                } else {
                    Some(crate::storage::StorageLifecycleState::Open)
                }
            }
        }
    }

    #[must_use]
    pub fn deals_for_shard(
        &self,
        manifest_id: &ContentId,
        shard_id: &ContentId,
    ) -> Vec<&StorageDeal> {
        self.deals_by_shard
            .get(&(*manifest_id, *shard_id))
            .map(|ids| ids.iter().filter_map(|id| self.deals.get(id)).collect())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn deals_for_manifest(&self, manifest_id: &ContentId) -> Vec<&StorageDeal> {
        self.deals
            .values()
            .filter(|d| &d.manifest_id == manifest_id)
            .collect()
    }

    /// Record who escrowed the fee of `deal_id`. Called once, right after the
    /// deal opens.
    pub fn set_deal_payer(&mut self, deal_id: u64, payer: Address) {
        if let Some(deal) = self.deals.get_mut(&deal_id) {
            deal.payer = Some(payer);
        }
    }

    /// Whether `prune_content` would refuse this manifest: an open retrieval
    /// challenge or an open coding audit on one of its active deals. The refund
    /// path asks the same question, so a refused prune credits nothing.
    fn prune_is_refused(&self, manifest_id: &ContentId) -> bool {
        self.deals_for_manifest(manifest_id)
            .iter()
            .filter(|deal| deal.is_active())
            .any(|deal| {
                let retrieval_open = self.challenges.iter().any(|(id, challenge)| {
                    challenge.deal_id == deal.deal_id && !self.results.contains_key(id)
                });
                let coding_open = self.coding_audits.values().any(|audit| {
                    audit.deal_id == deal.deal_id && audit.outcome == CodingAuditOutcome::Open
                });
                retrieval_open || coding_open
            })
    }

    /// Snapshot of burned manifests waiting for an open challenge or coding
    /// audit to close before their storage deals can be pruned.
    #[must_use]
    pub fn pending_prune_manifests(&self) -> Vec<ContentId> {
        self.pending_prunes.iter().copied().collect()
    }

    /// The unearned fee `prune_content` would leave stranded, per payer: for
    /// every active deal of the manifest, the fee of the epochs that have not
    /// completed at `now_epoch`. Read before the prune, while the deals are
    /// still active. Deals without a recorded payer refund nothing.
    ///
    /// A prune that `prune_content` refuses refunds nothing: the deals stay
    /// active and keep earning their epoch rewards, and the manifest stays
    /// registered, so crediting the unearned fee here would pay the same epochs
    /// twice.
    #[must_use]
    pub fn prune_fee_refunds(
        &self,
        manifest_id: &ContentId,
        now_epoch: u64,
    ) -> Vec<(Address, u64)> {
        if self.prune_is_refused(manifest_id) {
            return Vec::new();
        }
        self.deals_for_manifest(manifest_id)
            .iter()
            .filter(|d| d.is_active())
            .filter_map(|d| {
                let payer = d.payer?;
                let elapsed = now_epoch.saturating_sub(d.deal_start_epoch);
                let remaining = d.duration_epochs().saturating_sub(elapsed);
                let refund = d.total_fee(remaining);
                (refund > 0).then_some((payer, refund))
            })
            .collect()
    }

    /// Every deal in id order, without collecting.
    pub fn deals_iter(&self) -> impl Iterator<Item = &StorageDeal> {
        self.deals.values()
    }

    /// Union byte count of non-self retrieval challenges on `deal_id` that
    /// resolved `ChallengeOutcome::Answered`, gated by `proofs_checkable`.
    #[must_use]
    pub(crate) fn verified_challenge_bytes_with_gate(
        &self,
        deal_id: u64,
        operator: Address,
        proofs_checkable: bool,
    ) -> u64 {
        if !proofs_checkable {
            return 0;
        }
        let mut ranges: Vec<(u64, u64)> = self
            .challenges
            .values()
            .filter(|c| {
                c.deal_id == deal_id
                    && c.opener != operator
                    && c.byte_end > c.byte_start
                    && self
                        .results
                        .get(&c.challenge_id)
                        .is_some_and(|r| r.outcome == ChallengeOutcome::Answered)
            })
            .map(|c| (c.byte_start, c.byte_end))
            .collect();
        ranges.sort_unstable();
        let mut iter = ranges.into_iter();
        let Some((mut cur_start, mut cur_end)) = iter.next() else {
            return 0;
        };
        let mut total = 0u64;
        for (start, end) in iter {
            if start <= cur_end {
                if end > cur_end {
                    cur_end = end;
                }
            } else {
                total = total.saturating_add(cur_end - cur_start);
                cur_start = start;
                cur_end = end;
            }
        }
        total.saturating_add(cur_end - cur_start)
    }

    #[must_use]
    pub fn all_deals(&self) -> Vec<&StorageDeal> {
        self.deals.values().collect()
    }

    #[must_use]
    pub fn all_challenges(&self) -> Vec<&RetrievalChallenge> {
        self.challenges.values().collect()
    }

    #[must_use]
    pub fn all_results(&self) -> Vec<&ChallengeResult> {
        self.results.values().collect()
    }

    /// Drop settled retrieval challenges (and their results) once their
    /// answer deadline is `MAX_CHALLENGE_WINDOW_EPOCHS` or more epochs old.
    ///
    /// An unresolved row is kept while its deal is still `Active`, because the
    /// missed-answer slash needs it. Once the deal has left `Active` the row can
    /// never resolve - both the answer and the missed paths refuse
    /// `DealNotActive` - and it also stops counting against the per-deal and
    /// per-operator caps, so keeping it would let a funded account grow the
    /// registry root without bound. Both `challenges` and `results` are in the
    /// deterministic registry root and rescanned each block, so bounded
    /// retention keeps per-block cost and state size bounded.
    pub fn prune_settled_challenges(&mut self, now_epoch: u64) -> usize {
        let Some(cutoff) = now_epoch.checked_sub(Self::MAX_CHALLENGE_WINDOW_EPOCHS) else {
            return 0;
        };
        let due: Vec<u64> = self
            .challenges
            .iter()
            .filter_map(|(&id, challenge)| {
                if challenge.deadline_epoch > cutoff {
                    return None;
                }
                let resolvable = self
                    .deals
                    .get(&challenge.deal_id)
                    .is_some_and(|deal| deal.is_active());
                (self.results.contains_key(&id) || !resolvable).then_some(id)
            })
            .collect();
        let mut dropped = 0;
        for id in due {
            let removed_challenge = self.challenges.remove(&id).is_some();
            let removed_result = self.results.remove(&id).is_some();
            if removed_challenge || removed_result {
                dropped += 1;
            }
        }
        let orphan_results: Vec<u64> = self
            .results
            .keys()
            .filter(|id| !self.challenges.contains_key(id))
            .copied()
            .collect();
        for id in orphan_results {
            if self.results.remove(&id).is_some() {
                dropped += 1;
            }
        }
        dropped
    }

    #[must_use]
    pub fn active_replica_count(&self, manifest_id: &ContentId, shard_id: &ContentId) -> usize {
        self.deals_for_shard(manifest_id, shard_id)
            .into_iter()
            .filter(|deal| deal.is_active())
            .count()
    }

    /// Shards that stay below target, as of `epoch`.
    ///
    /// The target is not fixed. It depends on the **content's source** (one
    /// replica is enough for content born from a recipe) and on **proven
    /// demand**
    /// (a heavily read object gives its discount back). Measuring against a
    /// fixed 3 kept showing recipe-backed content as "under-replicated" and
    /// opened repair tickets that added no durability; giving the discount
    /// independently of demand left a heavily read object behind a single
    /// operator.
    ///
    /// There is one version, parameterised by `epoch`. Leaving two versions,
    /// one that sees demand and one that does not, would let the caller choose
    /// which target is applied.
    #[must_use]
    pub fn under_replicated_shards(&self, epoch: u64) -> Vec<(ContentId, ContentId, usize)> {
        self.deals_by_shard
            .keys()
            .filter_map(|(manifest_id, shard_id)| {
                let active = self.active_replica_count(manifest_id, shard_id);
                let target = usize::from(self.required_replicas_with_demand(manifest_id, epoch));
                (active < target).then_some((*manifest_id, *shard_id, active))
            })
            .collect()
    }

    /// Open replacement tickets for the free replica slots of shards that are
    /// under their target.
    ///
    /// The actionable half of the repair band. A shard below its
    /// demand-adjusted target used to produce a warning and nothing else:
    /// [`StorageRegistry::open_never_placed_ticket`] correctly refuses a shard
    /// that already has a live deal, and [`StorageRegistry::open_expiry_reallocation`]
    /// needs a deal id - which the band never consulted. The deal ids are
    /// there. A shard at 1 of a target of 3 got there by *losing* replicas, and
    /// each loss left a closed deal behind. That slot is free, and a
    /// replacement for it is the same repair the zero-replica path performs.
    ///
    /// Slot, not shard. The guard is `(shard_id, replica_index)`, because
    /// "the shard has an active deal" and "this slot has an active deal" are
    /// different statements, and only the second one means paying two operators
    /// for one slot.
    ///
    /// Only [`DealStatus::Expired`] history is considered. A slashed deal's
    /// slot belongs to the slash path: that path already opened the ticket and
    /// it knows which operator to bar, and a ticket opened here would carry
    /// `slashed_operator = 0` and let the barred operator take the slot back.
    ///
    /// Returns how many tickets were opened. A shard whose whole history is
    /// still active yields nothing at all: adding a copy nobody lost is a
    /// replication request, not a reallocation, and the ticket type has no
    /// cause for it. That limit is stated here and pinned by a test, rather
    /// than closed by inventing a cause the acceptance path would then have to
    /// learn to price.
    pub fn open_repair_tickets_for_free_slots(&mut self, now_epoch: u64) -> usize {
        let gaps = self.under_replicated_shards(now_epoch);
        let mut opened = 0usize;
        for (manifest_id, shard_id, _active) in &gaps {
            let history: Vec<(u64, u8, DealStatus)> = self
                .deals_for_shard(manifest_id, shard_id)
                .into_iter()
                .map(|deal| (deal.deal_id, deal.replica_index, deal.status))
                .collect();
            let openable: Vec<u64> = history
                .iter()
                .filter(|(_, _, status)| *status == DealStatus::Expired)
                .filter(|(_, index, _)| {
                    !history
                        .iter()
                        .any(|(_, live, active)| *active == DealStatus::Active && live == index)
                })
                .map(|(deal_id, _, _)| *deal_id)
                .collect();
            for deal_id in openable {
                if self.open_expiry_reallocation(deal_id, now_epoch).is_some() {
                    opened += 1;
                }
            }
        }
        opened
    }

    /// How many of an object's distinct shards still have an active deal.
    ///
    /// This is the number erasure coding cares about, and it is not the one
    /// `under_replicated_shards` computes. That function asks, per shard,
    /// whether it has fewer than `STORAGE_REPLICATION_TARGET` copies, the
    /// right question when every shard is a whole copy of the object. Under a
    /// `(k, n)` code each shard is a distinct piece, and what decides whether
    /// the object survives is how many *different* pieces are left, compared
    /// against `k`.
    ///
    /// The two disagree in both directions. A `(4,6)` object with all six
    /// shards held once is fully recoverable, yet every shard is "under
    /// replicated" at 1 < 3. The same object down to three shards, each held
    /// three times, looks healthy shard-by-shard and is already unrecoverable.
    #[must_use]
    pub fn live_shard_count(&self, manifest_id: &ContentId) -> u32 {
        let Some(manifest) = self.manifests.get(manifest_id) else {
            return 0;
        };
        manifest
            .shards
            .iter()
            .filter(|shard| self.active_replica_count(manifest_id, &shard.shard_id) > 0)
            .count() as u32
    }

    /// Objects whose surviving shard count has fallen into the repair band.
    ///
    /// Returns `(manifest_id, live, k)` for each object where
    /// `k <= live < k + margin`. Repair has to start with headroom: waiting
    /// until `live == k` means the next loss is fatal with nothing in flight.
    ///
    /// Objects already below `k` are excluded - [`ContentManifest::needs_repair`]
    /// returns false there, because there is nothing left to reconstruct from
    /// and a repair deal opened then would only burn an operator bond. Use
    /// [`StorageRegistry::unrecoverable_objects`] to see those; they need an
    /// operator alarm, not a repair.
    #[must_use]
    pub fn objects_needing_repair(&self, margin: u32) -> Vec<(ContentId, u32, u32)> {
        self.manifests
            .iter()
            .filter_map(|(manifest_id, manifest)| {
                let live = self.live_shard_count(manifest_id);
                manifest.needs_repair(live, margin).then_some((
                    *manifest_id,
                    live,
                    manifest.erasure.k,
                ))
            })
            .collect()
    }

    /// Objects in the repair band, each judged by its own scheme's margin.
    ///
    /// [`StorageRegistry::objects_needing_repair`] takes one margin and
    /// applies it to every object, which is the right shape for a caller that
    /// wants to ask a specific question. It is the wrong shape for the
    /// maintenance sweep: the sweep sees every scheme at once, and a single
    /// number cannot be correct for `(10,16)` and `LRC k=2000` at the same
    /// time. See [`ContentManifest::repair_margin`] for the measurement.
    ///
    /// Returns `(manifest_id, live, k, margin)` so a caller can log why an
    /// object was selected without recomputing the rule.
    #[must_use]
    pub fn objects_below_own_repair_margin(&self) -> Vec<(ContentId, u32, u32, u32)> {
        self.manifests
            .iter()
            .filter_map(|(manifest_id, manifest)| {
                let live = self.live_shard_count(manifest_id);
                let margin = manifest.repair_margin();
                manifest.needs_repair(live, margin).then_some((
                    *manifest_id,
                    live,
                    manifest.erasure.k,
                    margin,
                ))
            })
            .collect()
    }

    /// Objects that can no longer be reconstructed: fewer than `k` distinct
    /// shards still have an active deal.
    ///
    /// Separate from [`StorageRegistry::objects_needing_repair`] because the
    /// response is different. A repairable object gets a replacement deal; an
    /// unrecoverable one has already lost data, and opening deals for it
    /// accomplishes nothing. Surfacing the two together would let the second
    /// hide inside the first.
    #[must_use]
    pub fn unrecoverable_objects(&self) -> Vec<(ContentId, u32, u32)> {
        self.manifests
            .iter()
            .filter_map(|(manifest_id, manifest)| {
                let live = self.live_shard_count(manifest_id);
                (!manifest.is_recoverable(live)).then_some((*manifest_id, live, manifest.erasure.k))
            })
            .collect()
    }

    /// Force-prune all storage content associated with a manifest CID.
    /// Called when an NFT is burned (Constitution section 1: "if an NFT is
    /// burned the data is physically deleted from B.U.D. storage").
    ///
    /// Expires all active deals for this manifest and removes the manifest
    /// From the registry. Deals that are already Slashed or Expired are
    /// Left as-is (audit trail).
    ///
    /// Returns the number of active deals that were expired by this prune.
    /// Prune everything belonging to a destroyed object.
    ///
    /// Returns the number of active deals expired plus the bond each of them
    /// still held, as `(operator, bond)` pairs. The bond was debited at
    /// `open_deal` and the maturity sweep (`finalize_expired_storage_deals`)
    /// only settles `Active` deals, so a prune that flipped them straight to
    /// `Expired` made the bond - and the operator's whole stake for serving
    /// the object until its owner burned it - vanish from circulation
    /// The caller credits the returns; the content is gone by
    /// definition here, so the strand guard `expire_deal` applies does not.
    /// Fees for the partial epoch in progress are not settled: accrual is
    /// per completed epoch, the same rule a slashed deal follows.
    pub fn prune_content(
        &mut self,
        manifest_id: &ContentId,
        now_epoch: u64,
    ) -> (u64, Vec<(Address, u64)>) {
        let all_deal_ids: Vec<u64> = self
            .deals_for_manifest(manifest_id)
            .iter()
            .map(|d| d.deal_id)
            .collect();
        let deals: Vec<(u64, Address, u64)> = self
            .deals_for_manifest(manifest_id)
            .iter()
            .filter(|d| d.is_active())
            .map(|d| (d.deal_id, d.operator, d.economics.operator_bond))
            .collect();

        // An open retrieval challenge is a live question
        // about these exact bytes. Pruning under it would expire the deal,
        // `finalize_missed_challenge` would then refuse with DealNotActive,
        // and the challenge would never close - the opener's bond stuck, the
        // slash that the challenge was raised for never applied. The prune is
        // refused whole (not partial: a half-pruned manifest leaves live deals
        // referencing a dictionary that no longer exists); the next epoch's
        // maintenance pass prunes once finalize has run.
        if self.prune_is_refused(manifest_id) {
            self.pending_prunes.insert(*manifest_id);
            return (0, Vec::new());
        }
        self.pending_prunes.remove(manifest_id);

        let pruned = deals.len() as u64;
        let mut bond_returns: Vec<(Address, u64)> = Vec::new();
        for (deal_id, operator, bond) in deals {
            if let Some(deal) = self.deals.get_mut(&deal_id) {
                deal.status = DealStatus::Expired;
                bond_returns.push((operator, bond));
            }
        }

        // Remove the manifest entry so it can no longer be referenced. The
        // dictionary it held is released once, and only when the manifest was
        // really registered, so a repeated prune cannot drop a reference that
        // belongs to another object.
        if let Some(manifest) = self.manifests.remove(manifest_id) {
            if let Some(dict_id) = manifest.dictionary_id {
                self.dictionaries.release_dictionary(&dict_id, now_epoch);
            }
        }
        // Everything keyed by the manifest goes with it. Left behind, the read
        // log would keep feeding the replica demand of an object that no
        // longer exists, and the other rows would stay in the state root.
        self.access_events.remove(manifest_id);
        self.confidential_commits.remove(manifest_id);
        self.confidential_owners.remove(manifest_id);
        self.scoped_confidential_commits
            .retain(|(_, cid), _| cid != manifest_id);
        self.self_host_policies
            .retain(|(policy_manifest, _), _| policy_manifest != manifest_id);
        self.scoped_self_host_policies
            .retain(|(policy_manifest, inner_cid, _), _| {
                policy_manifest != manifest_id && inner_cid != manifest_id
            });
        // The ownership claim is part of the record, so it goes with it. Left
        // behind it made `owner_of`/`has_claim` report an owner for content
        // that is no longer registered, and registration is first-writer-wins
        // on an id a prune makes registrable again: one later registration
        // created a second claim, after which `owner_of` returns `None` for
        // both parties for good - no view grant, no self-host declaration and
        // no marketplace listing for that id, with no transaction able to
        // repair it.
        self.manifest_claims
            .retain(|(claimed, _)| claimed != manifest_id);
        if !all_deal_ids.is_empty() {
            self.challenges
                .retain(|_, challenge| !all_deal_ids.contains(&challenge.deal_id));
            self.results
                .retain(|_, result| !all_deal_ids.contains(&result.deal_id));
        }

        (pruned, bond_returns)
    }
}

/// Canonical, domain-tagged byte encoding of a `StorageDeal`. Used in
/// Audit logs and the (future) `GlobalBlockHeader.storage_root` aggregation
/// (vision).
#[must_use]
pub fn storage_deal_leaf_hash(deal: &StorageDeal) -> Hash32 {
    let status = [match deal.status {
        DealStatus::Active => 0,
        DealStatus::Slashed => 1,
        DealStatus::Expired => 2,
    }];
    let deal_id = deal.deal_id.to_le_bytes();
    let domain_id = deal.domain_id.to_le_bytes();
    let bond = deal.economics.operator_bond.to_le_bytes();
    let fee_rate = deal.economics.fee_per_byte_epoch.to_le_bytes();
    let shard_bytes = deal.shard_bytes.to_le_bytes();
    let replica = [deal.replica_index];
    let start = deal.deal_start_epoch.to_le_bytes();
    let end = deal.deal_end_epoch.to_le_bytes();
    let mut fields: Vec<&[u8]> = vec![
        b"BDLM_STORAGE_DEAL_V1",
        &deal_id,
        &domain_id,
        &deal.manifest_id.0,
        &deal.shard_id.0,
        deal.operator.as_bytes(),
        &bond,
        &fee_rate,
        &shard_bytes,
        &replica,
        &start,
        &end,
        &status,
    ];
    // The payer is committed only when set, so a deal without one keeps the
    // leaf it always had.
    if let Some(payer) = deal.payer.as_ref() {
        fields.push(payer.as_bytes());
    }
    hash_fields_bytes(&fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::address::Address;
    use crate::domain::storage_params::StorageDomainParams;

    fn params() -> StorageDomainParams {
        StorageDomainParams {
            chunk_size: 256,
            max_committed_chunks: 1000,
            challenge_interval: 10,
            min_operator_bond: 1_000_000,
            require_merkle_proof: false,
        }
    }
    fn operator() -> Address {
        Address::from([1u8; 32])
    }
    fn opener() -> Address {
        Address::from([2u8; 32])
    }
    fn replacement_operator() -> Address {
        Address::from([3u8; 32])
    }

    fn good_manifest() -> ContentManifest {
        ContentManifest::from_bytes_sliced(b"some test content for the deal", 8).unwrap()
    }

    // === Dictionary reference ============================================

    /// The dictionary enters the identity: if two manifests declare the same
    /// bytes with different dictionaries they cannot be the same object.
    ///
    /// Had it not entered, a manifest could be redirected to another
    /// dictionary without breaking its record and the same id would decode to
    /// different content.
    #[test]
    fn the_dictionary_is_part_of_the_identity() {
        let plain = good_manifest();
        let mut with_dict = plain.clone();
        with_dict.dictionary_id = Some(ContentId([9u8; 32]));
        let rebound = with_dict.clone().with_source(with_dict.source.clone());
        assert_ne!(
            rebound.manifest_id, plain.manifest_id,
            "a manifest declaring a dictionary cannot carry the same id"
        );
    }

    /// The identity of a manifest that declares no dictionary does not change.
    ///
    /// Every manifest recorded before this field was added falls here; that is
    /// why no migration is needed.
    #[test]
    fn no_dictionary_means_no_change_to_the_preimage() {
        let m = good_manifest();
        assert!(m.dictionary_id.is_none());
        assert_eq!(
            m.verify_id(),
            Ok(()),
            "the old identity must verify unchanged"
        );
    }

    /// A view grant follows the manifest's owner, not the caller's word.
    ///
    /// Both halves are needed: `issue_view_grant` refuses a stranger, and
    /// `may_view` refuses a query that claims to be the owner. Measured against
    /// the code before the fix, each half alone left the other open.
    #[test]
    fn view_grants_are_the_manifest_owners_to_give() {
        let mut reg = StorageRegistry::new();
        let owner = Address::from([1u8; 32]);
        let stranger = Address::from([7u8; 32]);
        let bob = Address::from([2u8; 32]);
        let mut m = good_manifest();
        m.owner = owner;
        reg.register_manifest(&m);
        let content = m.manifest_id;
        let key = [5u8; 32];
        // An authorisation no key signed is refused before the registry looks at
        // what the grant would allow. Which refusal it is depends on the build:
        // with the wallet verifier the fabricated key derives to an address that
        // is not the owner, without it nothing can be derived at all. Both are
        // refusals, and only those two are accepted here.
        let unsigned = crate::storage::GrantAuthorization {
            owner_key: [7u8; crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN],
            signature: Vec::new(),
        };
        let err = reg
            .issue_view_grant(
                1,
                content,
                &unsigned,
                crate::storage::GrantIssueTerms {
                    grantee: None,
                    key_id: key,
                    policy: crate::storage::ViewPolicy::PublicKeyId,
                    opened_epoch: 1,
                },
            )
            .expect_err("a stranger cannot hand out grants");
        assert!(
            matches!(
                err,
                crate::storage::ViewGrantError::NotOwner { .. }
                    | crate::storage::ViewGrantError::Authorization(_)
            ),
            "an unsigned grant must be refused as one of the two, got {err:?}"
        );
        assert!(
            !reg.may_view(&content, &bob, &key, &stranger),
            "naming oneself the owner is not being the owner"
        );
        let yok = ContentId([42u8; 32]);
        assert!(
            !reg.may_view(&yok, &bob, &key, &owner),
            "content no manifest describes opens for nobody"
        );
    }

    /// A signed grant opens the object it names and nothing else.
    ///
    /// The signature binds content, grantee, key handle, policy and epoch, so a
    /// valid authorisation cannot be moved to another object or reshaped into a
    /// wider one; and a caller that cannot derive the owner from its key never
    /// reaches the registry at all.
    /// A confidential commit must carry proof that the key signing it is held
    /// by the address it is registered under.
    ///
    /// Deriving an address from a public key is not an identity check: the
    /// public key is public. If the signature is never verified, anybody who
    /// has seen Alice's key can register a commit under her address - and by
    /// registering first, lock her out of her own object, since a second
    /// commit under a different body is refused.
    #[cfg(feature = "wallet-ml-dsa")]
    #[test]
    fn a_confidential_commit_is_refused_when_nothing_signed_it() {
        use crate::crypto::primitives::WalletKeyPair;

        let mut reg = StorageRegistry::new();
        let kp = WalletKeyPair::generate();
        let owner = kp.address();
        let commit = crate::storage::ConfidentialBodyCommit {
            content_id: ContentId([11u8; 32]),
            encryption: crate::storage::ContentEncryption::Plaintext,
            ciphertext_root: [3u8; 32],
            proof_kind: crate::storage::ConfidentialProofKind::RetrievalChallenge,
        };
        // The victim's public key, and a signature that is not a signature.
        let forged = crate::storage::GrantAuthorization {
            owner_key: kp.public_key_bytes(),
            signature: vec![0u8; 16],
        };
        assert_eq!(
            forged.derived_owner().ok(),
            Some(owner),
            "the public key alone must derive the victim address, or this test proves nothing"
        );
        let res = reg.register_confidential_commit(commit, &forged);
        assert!(
            res.is_err(),
            "a commit under an address whose key signed nothing was accepted"
        );
    }

    #[test]
    fn confidential_commit_as_refuses_unmanifested_or_foreign_content_id() {
        use crate::storage::{
            ConfidentialBodyCommit, ConfidentialProofKind, ContentCipher, ContentEncryption,
        };
        let mut reg = StorageRegistry::new();
        let attacker = Address::from([0xEE; 32]);
        let victim = Address::from([0x11; 32]);
        let mut m = ContentManifest::from_bytes_sliced(b"classic private body bytes!!", 8).unwrap();
        m.owner = victim;
        let attacker_commit = ConfidentialBodyCommit::new(
            m.manifest_id,
            ContentEncryption::ClientSide(ContentCipher::Aes256Gcm),
            [6u8; 32],
            ConfidentialProofKind::HybridZkTee,
        )
        .unwrap();
        let victim_commit = ConfidentialBodyCommit::new(
            m.manifest_id,
            ContentEncryption::ClientSide(ContentCipher::Aes256Gcm),
            [7u8; 32],
            ConfidentialProofKind::HybridZkTee,
        )
        .unwrap();
        // Un-manifested id: scoped to attacker only; global `owner_of` stays None.
        assert!(reg
            .register_confidential_commit_as(attacker, attacker_commit)
            .is_ok());
        assert_eq!(reg.owner_of(&m.manifest_id), None);

        // Manifest registered to victim: victim owns `m.manifest_id`, victim's
        // own commit succeeds despite attacker's prior scoped commit, and
        // replaying victim's exact commitment under attacker is refused.
        reg.register_manifest(&m);
        assert_eq!(reg.owner_of(&m.manifest_id), Some(victim));
        assert!(reg
            .register_confidential_commit_as(victim, victim_commit.clone())
            .is_ok());
        assert!(reg
            .register_confidential_commit_as(attacker, victim_commit)
            .is_err());
    }

    /// A manifest claim outranks a confidential body commit.
    ///
    /// `owner_of` resolves who may issue a view grant, declare a self-host
    /// policy, read the object and prune it. If the confidential-commit owner
    /// were consulted first, any account could become the authority for
    /// another account's registered content id by registering a commit for it,
    /// and every one of those doors would answer to the newcomer. The module
    /// documents this order; this test pins it.
    #[test]
    fn a_manifest_claim_outranks_a_confidential_commit() {
        let mut reg = StorageRegistry::new();
        let mut m = good_manifest();
        m.owner = Address::from([7u8; 32]);
        let id = m.manifest_id;
        reg.register_manifest(&m);
        assert_eq!(reg.owner_of(&id), Some(Address::from([7u8; 32])));

        // The intruder gets a row into `confidential_owners` without going
        // through the door that now refuses them, exactly the state an
        // already-registered commit leaves behind on an upgraded chain.
        reg.confidential_owners.insert(id, Address::from([8u8; 32]));
        assert_eq!(
            reg.owner_of(&id),
            Some(Address::from([7u8; 32])),
            "a confidential commit must not take the authority of a registered manifest"
        );
        assert!(
            reg.has_claim(&id, &Address::from([7u8; 32])),
            "and the grant/prune gate must agree with it"
        );
        assert!(
            !reg.has_claim(&id, &Address::from([8u8; 32])),
            "the intrusion must not read as an ownership claim"
        );

        // With no manifest, the commit owner answers - the documented fallback.
        let orphan = ContentId([21u8; 32]);
        reg.confidential_owners
            .insert(orphan, Address::from([9u8; 32]));
        assert_eq!(reg.owner_of(&orphan), Some(Address::from([9u8; 32])));

        // Two claims stay ambiguous rather than resolving to one of them.
        let mut first = good_manifest();
        first.owner = Address::from([1u8; 32]);
        let contested = first.manifest_id;
        reg.manifests.insert(contested, first.clone());
        reg.manifest_claims.insert((contested, first.owner));
        reg.manifest_claims
            .insert((contested, Address::from([2u8; 32])));
        assert_eq!(
            reg.owner_of(&contested),
            None,
            "an ambiguous owner must stay unusable"
        );
    }

    #[cfg(feature = "wallet-ml-dsa")]
    #[test]
    fn a_signed_grant_opens_only_the_object_it_names() {
        use crate::crypto::primitives::WalletKeyPair;

        let mut reg = StorageRegistry::new();
        let kp = WalletKeyPair::generate();
        let owner = kp.address();
        let bob = Address::from([2u8; 32]);
        let mut m = good_manifest();
        m.owner = owner;
        reg.register_manifest(&m);
        reg.record_test_custody_for_manifest(&m, owner);
        let content = m.manifest_id;
        let mut other = ContentManifest::from_bytes_sliced(b"another private body bytes...", 8)
            .expect("second manifest");
        other.owner = owner;
        reg.register_manifest(&other);
        reg.record_test_custody_for_manifest(&other, owner);
        let other = other.manifest_id;
        assert_ne!(content, other, "the two objects must be distinct");

        let key = [5u8; 32];
        let digest = crate::storage::grant_issue_digest(
            1,
            0,
            &content,
            &owner,
            &crate::storage::GrantIssueTerms {
                grantee: None,
                key_id: key,
                policy: crate::storage::ViewPolicy::PublicKeyId,
                opened_epoch: 1,
            },
        );
        let auth = crate::storage::GrantAuthorization {
            owner_key: kp.public_key_bytes(),
            signature: kp.sign(crate::crypto::ctx::STORAGE_V2, &digest).to_vec(),
        };
        reg.issue_view_grant(
            1,
            content,
            &auth,
            crate::storage::GrantIssueTerms {
                grantee: None,
                key_id: key,
                policy: crate::storage::ViewPolicy::PublicKeyId,
                opened_epoch: 1,
            },
        )
        .expect("the owner's own signed grant must be accepted");
        assert!(reg.may_view(&content, &bob, &key, &owner));
        assert!(
            !reg.may_view(&content, &bob, &key, &bob),
            "a grantee is not an owner and must not be treated as one"
        );

        // The same signature, offered for the other object: the content is inside
        // the digest, so it verifies as nothing.
        let err = reg
            .issue_view_grant(
                1,
                other,
                &auth,
                crate::storage::GrantIssueTerms {
                    grantee: None,
                    key_id: key,
                    policy: crate::storage::ViewPolicy::PublicKeyId,
                    opened_epoch: 1,
                },
            )
            .expect_err("a grant signature is bound to the object it names");
        assert!(matches!(
            err,
            crate::storage::ViewGrantError::Authorization(
                crate::storage::GrantAuthError::BadSignature
            )
        ));
        // The same signature, offered as a different grant: policy and grantee are
        // in the digest too.
        let err = reg
            .issue_view_grant(
                1,
                content,
                &auth,
                crate::storage::GrantIssueTerms {
                    grantee: Some(bob),
                    key_id: key,
                    policy: crate::storage::ViewPolicy::OwnerOnly,
                    opened_epoch: 1,
                },
            )
            .expect_err("a grant signature is bound to the policy it names");
        assert!(matches!(
            err,
            crate::storage::ViewGrantError::Authorization(
                crate::storage::GrantAuthError::BadSignature
            )
        ));
    }

    /// A revocation needs the owner's word as much as an issuance does.
    /// An issued view grant reaches the state root.
    ///
    /// Measured with a real ML-DSA-87 signature, because a grant the registry
    /// refused must not move the root either: the assertion below is about the
    /// accepted row, and the refusal case has its own test.
    #[cfg(feature = "wallet-ml-dsa")]
    #[test]
    fn an_issued_view_grant_reaches_the_registry_root() {
        use crate::crypto::primitives::WalletKeyPair;

        let mut reg = StorageRegistry::new();
        let kp = WalletKeyPair::generate();
        let owner = kp.address();
        let mut m = good_manifest();
        m.owner = owner;
        reg.register_manifest(&m);
        reg.record_test_custody_for_manifest(&m, owner);
        let key = [5u8; 32];
        let digest = crate::storage::grant_issue_digest(
            1,
            0,
            &m.manifest_id,
            &owner,
            &crate::storage::GrantIssueTerms {
                grantee: None,
                key_id: key,
                policy: crate::storage::ViewPolicy::PublicKeyId,
                opened_epoch: 1,
            },
        );
        let auth = crate::storage::GrantAuthorization {
            owner_key: kp.public_key_bytes(),
            signature: kp.sign(crate::crypto::ctx::STORAGE_V2, &digest).to_vec(),
        };
        let before = reg.root();
        reg.issue_view_grant(
            1,
            m.manifest_id,
            &auth,
            crate::storage::GrantIssueTerms {
                grantee: None,
                key_id: key,
                policy: crate::storage::ViewPolicy::PublicKeyId,
                opened_epoch: 1,
            },
        )
        .expect("the owner's signed grant");
        assert_ne!(before, reg.root(), "a live grant must reach the state root");
    }

    /// A captured issue authorisation cannot be replayed after the
    /// grant is revoked, and a signature made for another chain is refused.
    #[cfg(feature = "wallet-ml-dsa")]
    #[test]
    fn a_captured_grant_authorisation_cannot_be_replayed() {
        use crate::crypto::primitives::WalletKeyPair;

        let mut reg = StorageRegistry::new();
        let kp = WalletKeyPair::generate();
        let owner = kp.address();
        let mut m = good_manifest();
        m.owner = owner;
        reg.register_manifest(&m);
        reg.record_test_custody_for_manifest(&m, owner);
        let key = [6u8; 32];
        let policy = crate::storage::ViewPolicy::PublicKeyId;
        let sign = |chain: u64, nonce: u64| {
            let d = crate::storage::grant_issue_digest(
                chain,
                nonce,
                &m.manifest_id,
                &owner,
                &crate::storage::GrantIssueTerms {
                    grantee: None,
                    key_id: key,
                    policy,
                    opened_epoch: 1,
                },
            );
            crate::storage::GrantAuthorization {
                owner_key: kp.public_key_bytes(),
                signature: kp.sign(crate::crypto::ctx::STORAGE_V2, &d).to_vec(),
            }
        };
        let other_chain = sign(2, 0);
        assert!(reg
            .issue_view_grant(
                1,
                m.manifest_id,
                &other_chain,
                crate::storage::GrantIssueTerms {
                    grantee: None,
                    key_id: key,
                    policy,
                    opened_epoch: 1
                }
            )
            .is_err());
        let auth = sign(1, 0);
        let grant = reg
            .issue_view_grant(
                1,
                m.manifest_id,
                &auth,
                crate::storage::GrantIssueTerms {
                    grantee: None,
                    key_id: key,
                    policy,
                    opened_epoch: 1,
                },
            )
            .expect("first use");
        let revoke_d = crate::storage::grant_revoke_digest(1, grant, &owner, 4);
        let revoke = crate::storage::GrantAuthorization {
            owner_key: kp.public_key_bytes(),
            signature: kp.sign(crate::crypto::ctx::STORAGE_V2, &revoke_d).to_vec(),
        };
        reg.revoke_view_grant(1, grant, &revoke, 4).expect("revoke");
        assert!(
            reg.issue_view_grant(
                1,
                m.manifest_id,
                &auth,
                crate::storage::GrantIssueTerms {
                    grantee: None,
                    key_id: key,
                    policy,
                    opened_epoch: 1
                }
            )
            .is_err(),
            "the captured authorisation must not restore a revoked grant"
        );
    }

    #[cfg(feature = "wallet-ml-dsa")]
    #[test]
    fn a_grant_is_revoked_only_by_a_signed_revocation() {
        use crate::crypto::primitives::WalletKeyPair;

        let mut reg = StorageRegistry::new();
        let kp = WalletKeyPair::generate();
        let owner = kp.address();
        let mut m = good_manifest();
        m.owner = owner;
        reg.register_manifest(&m);
        reg.record_test_custody_for_manifest(&m, owner);
        let key = [6u8; 32];
        let issue_digest = crate::storage::grant_issue_digest(
            1,
            0,
            &m.manifest_id,
            &owner,
            &crate::storage::GrantIssueTerms {
                grantee: None,
                key_id: key,
                policy: crate::storage::ViewPolicy::PublicKeyId,
                opened_epoch: 1,
            },
        );
        let issue = crate::storage::GrantAuthorization {
            owner_key: kp.public_key_bytes(),
            signature: kp
                .sign(crate::crypto::ctx::STORAGE_V2, &issue_digest)
                .to_vec(),
        };
        let grant = reg
            .issue_view_grant(
                1,
                m.manifest_id,
                &issue,
                crate::storage::GrantIssueTerms {
                    grantee: None,
                    key_id: key,
                    policy: crate::storage::ViewPolicy::PublicKeyId,
                    opened_epoch: 1,
                },
            )
            .expect("signed issuance");
        assert!(reg.may_view(&m.manifest_id, &Address::from([2u8; 32]), &key, &owner));

        // Revoking with the issuance signature still attached is not revoking.
        let err = reg
            .revoke_view_grant(1, grant, &issue, 4)
            .expect_err("a revocation needs its own signature");
        assert!(matches!(
            err,
            crate::storage::ViewGrantError::Authorization(
                crate::storage::GrantAuthError::BadSignature
            )
        ));
        assert!(
            reg.may_view(&m.manifest_id, &Address::from([2u8; 32]), &key, &owner),
            "a refused revocation must leave the grant standing"
        );

        let revoke_digest = crate::storage::grant_revoke_digest(1, grant, &owner, 4);
        let revoke = crate::storage::GrantAuthorization {
            owner_key: kp.public_key_bytes(),
            signature: kp
                .sign(crate::crypto::ctx::STORAGE_V2, &revoke_digest)
                .to_vec(),
        };
        reg.revoke_view_grant(1, grant, &revoke, 4)
            .expect("the owner's signed revocation");
        assert!(
            !reg.may_view(&m.manifest_id, &Address::from([2u8; 32]), &key, &owner),
            "a revoked grant opens nothing"
        );
    }

    /// An object resting on an unknown dictionary cannot be registered.
    ///
    /// If nobody holds the bytes the object cannot be opened; accepting the
    /// record would be paying for the durability of something that could never
    /// be decoded.
    #[test]
    fn an_unknown_dictionary_is_refused() {
        let mut reg = StorageRegistry::new();
        let mut m = good_manifest();
        m.dictionary_id = Some(ContentId([9u8; 32]));
        let err = reg
            .register_manifest_with_source(&m)
            .expect_err("an unknown dictionary must be refused");
        assert!(matches!(err, StorageError::InvalidManifest { .. }));
        assert!(
            !reg.manifests.contains_key(&m.manifest_id),
            "a refused record must not enter the registry"
        );
    }

    /// An object resting on a registered dictionary is accepted and a
    /// reference is acquired.
    #[test]
    fn a_registered_dictionary_is_acquired() {
        let mut reg = StorageRegistry::new();
        let dict = ContentId([9u8; 32]);
        reg.dictionaries
            .register_dictionary(dict, 4_096)
            .expect("the dictionary must register");
        let mut m = good_manifest();
        m.dictionary_id = Some(dict);
        reg.register_manifest_with_source(&m)
            .expect("an object on a registered dictionary must be accepted");
        assert_eq!(reg.dictionaries.reference_count(&dict), Some(1));
    }

    /// If the same manifest is submitted twice the reference is acquired once.
    ///
    /// Registration is first-writer-wins and idempotent. Counting a second
    /// time would leave a reference that never drops and the dictionary would
    /// become undeletable even after its last dependant is gone.
    #[test]
    fn re_registering_does_not_double_count_the_reference() {
        let mut reg = StorageRegistry::new();
        let dict = ContentId([9u8; 32]);
        reg.dictionaries
            .register_dictionary(dict, 4_096)
            .expect("the dictionary must register");
        let mut m = good_manifest();
        m.dictionary_id = Some(dict);
        reg.register_manifest_with_source(&m)
            .expect("first registration");
        reg.register_manifest_with_source(&m)
            .expect("second registration");
        assert_eq!(
            reg.dictionaries.reference_count(&dict),
            Some(1),
            "an idempotent registration must not bump the counter again"
        );
    }

    // === B.U.D. Three: recipe durability stands in for a replica ===========

    /// A manifest whose recipe really runs, so its registration is accepted.
    fn generated_manifest() -> (ContentManifest, crate::storage::generated::GeneratedSpec) {
        use crate::storage::generated::{generate_content, GeneratedSpec, GeneratorId};
        let spec = GeneratedSpec {
            generator: GeneratorId::Avatar,
            seed: [7u8; 32],
            output_len: 32 * 32,
            step_budget: 8_000,
        };
        // The manifest is built from the recipe's REAL output: let the claim
        // be true.
        let bytes = generate_content(&spec).expect("the recipe must run");
        let manifest = ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32)
            .expect("manifest")
            .with_source(crate::storage::generated::ContentSource::Generated(
                spec.clone(),
            ));
        (manifest, spec)
    }

    /// Content born from a recipe needs ONE copy; three add no durability.
    ///
    /// Storing the same deterministic generator three times is not a third
    /// backup, it is three copies of the same answer. What keeps the content
    /// alive is the recipe on chain.

    #[test]
    fn edition_three_refuses_a_stored_body() {
        use crate::storage::generated::BudStorageEdition;
        let mut m = good_manifest();
        m = m.with_edition(BudStorageEdition::Three);
        // source still Stored (default from good_manifest)
        let mut reg = StorageRegistry::new();
        let err = reg
            .register_manifest_with_source(&m)
            .expect_err("Three must refuse Stored");
        assert!(
            matches!(err, StorageError::InvalidManifest { .. }),
            "expected InvalidManifest, got {err:?}"
        );
    }

    #[test]
    fn classic_edition_still_accepts_stored_body() {
        use crate::storage::generated::BudStorageEdition;
        let m = good_manifest().with_edition(BudStorageEdition::Classic);
        let mut reg = StorageRegistry::new();
        reg.register_manifest_with_source(&m)
            .expect("Classic Stored must remain valid");
    }

    #[test]
    fn a_recipe_backed_object_needs_one_copy_not_three() {
        use crate::storage::generated::{required_replica_count, ContentSource};
        let (manifest, spec) = generated_manifest();

        assert_eq!(
            required_replica_count(
                &ContentSource::Generated(spec.clone()),
                STORAGE_REPLICATION_TARGET
            ),
            1,
            "recipe-backed content needs one copy"
        );
        // Stored content needs the full target: the bytes have no other
        // source.
        assert_eq!(
            required_replica_count(&ContentSource::Stored, STORAGE_REPLICATION_TARGET),
            STORAGE_REPLICATION_TARGET
        );
        // Hybrid gets NO discount: the prefix is real bytes that cannot be
        // regenerated.
        assert_eq!(
            required_replica_count(
                &ContentSource::Hybrid {
                    prefix_bytes: 16,
                    spec,
                },
                STORAGE_REPLICATION_TARGET
            ),
            STORAGE_REPLICATION_TARGET,
            "the prefix cannot be regenerated, so it earns no discount"
        );

        let mut reg = StorageRegistry::new();
        reg.register_manifest_with_source(&manifest)
            .expect("a correct recipe must be accepted");
        assert_eq!(reg.required_replicas_for(&manifest.manifest_id), 1);
    }

    /// "Generated" is a CLAIM FOR A DISCOUNT; it is not accepted unproven.
    ///
    /// Without proof, someone labelling ordinary organic content as
    /// "generated" would collect full durability payment for a third of the
    /// copies and the content would genuinely be lost.
    #[test]
    fn a_false_generated_claim_is_refused_at_registration() {
        use crate::storage::generated::{ContentSource, GeneratedSpec, GeneratorId};
        let spec = GeneratedSpec {
            generator: GeneratorId::Avatar,
            seed: [7u8; 32],
            output_len: 32 * 32,
            step_budget: 8_000,
        };
        // Organic bytes, labelled "born from this recipe". A lie.
        let organic = b"these bytes were born from no recipe".to_vec();
        let manifest = ContentManifest::from_bytes_sliced(&organic, organic.len() as u32)
            .expect("manifest")
            .with_source(ContentSource::Generated(spec));

        let mut reg = StorageRegistry::new();
        let err = reg
            .register_manifest_with_source(&manifest)
            .expect_err("a false generated claim must be refused");
        assert!(
            format!("{err:?}").contains("does not reproduce"),
            "the reason must say the recipe does not produce the content: {err:?}"
        );
        // A refused manifest must NOT be recorded at all: otherwise it gets
        // the discount anyway.
        assert!(reg.get_manifest(&manifest.manifest_id).is_none());
        // Unregistered content falls to the full target (fail-closed).
        assert_eq!(
            reg.required_replicas_for(&manifest.manifest_id),
            STORAGE_REPLICATION_TARGET
        );
    }

    /// A claim that cannot be verified earns no discount either: `Hybrid`
    /// cannot be proven on chain.
    #[test]
    fn a_hybrid_source_is_refused_because_its_prefix_cannot_be_proven() {
        use crate::storage::generated::{ContentSource, GeneratedSpec, GeneratorId};
        let spec = GeneratedSpec {
            generator: GeneratorId::Avatar,
            seed: [7u8; 32],
            output_len: 32 * 32,
            step_budget: 8_000,
        };
        let manifest = ContentManifest::from_bytes_sliced(b"prefixed cont", 13)
            .expect("manifest")
            .with_source(ContentSource::Hybrid {
                prefix_bytes: 4,
                spec,
            });
        let mut reg = StorageRegistry::new();
        let err = reg
            .register_manifest_with_source(&manifest)
            .expect_err("an unverifiable hybrid claim must be refused");
        assert!(format!("{err:?}").contains("Hybrid"), "{err:?}");
        assert!(reg.get_manifest(&manifest.manifest_id).is_none());
    }

    /// The source regime enters the IDENTITY.
    ///
    /// Had it not, two manifests for the same bytes, one saying "stored" and
    /// the other "generated", would share the same id; because
    /// `register_manifest` is first-writer-wins, one could silently change the
    /// other's durability requirement.
    #[test]
    fn the_source_regime_changes_the_manifest_id() {
        let (generated, _spec) = generated_manifest();
        let stored = ContentManifest::from_bytes_sliced(
            &crate::storage::generated::generate_content(&match &generated.source {
                crate::storage::generated::ContentSource::Generated(s) => s.clone(),
                _ => unreachable!("test manifest is Generated"),
            })
            .expect("recipe"),
            32 * 32,
        )
        .expect("manifest");

        // Same bytes, different claim -> different identity.
        assert_ne!(
            generated.manifest_id, stored.manifest_id,
            "the source regime must enter the identity"
        );
        // The identity of old manifests must not change: `Stored` adds no
        // bytes, so it stays the same as the id from before this field.
        assert_eq!(
            stored.manifest_id,
            crate::storage::manifest::manifest_id_from_parts_stored(
                &stored.shards,
                &stored.erasure,
                &stored.encryption,
                stored.content_size(),
                stored.total_size,
            ),
            "the Stored identity must not change"
        );
    }

    fn good_econ() -> StorageEconomicsParams {
        StorageEconomicsParams {
            operator_bond: 5_000_000,
            fee_per_byte_epoch: 100,
        }
    }

    // === B64: storage is priced by the bytes it holds =====================

    /// The regression this pricing replaced. `total_fee` used to be
    /// `epochs * fee_per_epoch`, so a shard a thousand times larger cost the
    /// same to store for the same time, and the client chose the size.
    #[test]
    fn a_larger_shard_costs_more_for_the_same_duration() {
        let econ = StorageEconomicsParams {
            operator_bond: 0,
            fee_per_byte_epoch: FEE_RATE_SCALE as u64,
        };
        let small = econ.total_fee(1_024, 10);
        let large = econ.total_fee(1_024 * 1_000, 10);
        assert!(
            large > small,
            "a 1000x larger shard must not cost the same: {small} vs {large}"
        );
        assert_eq!(large, small * 1_000, "price must be linear in size");
    }

    #[test]
    fn a_longer_deal_costs_more_for_the_same_shard() {
        let econ = StorageEconomicsParams {
            operator_bond: 0,
            fee_per_byte_epoch: FEE_RATE_SCALE as u64,
        };
        assert_eq!(econ.total_fee(4_096, 20), econ.total_fee(4_096, 10) * 2);
    }

    /// Truncation is what made the flat price wrong; it must not return in a
    /// smaller form. A priced deal always costs something, however small.
    #[test]
    fn a_priced_deal_is_never_free_through_rounding() {
        let econ = StorageEconomicsParams {
            operator_bond: 0,
            // Far below one base unit per byte per epoch.
            fee_per_byte_epoch: 1,
        };
        assert_eq!(
            econ.total_fee(1, 1),
            1,
            "a one-byte, one-epoch priced deal must still cost a unit"
        );
    }

    /// A deal that is genuinely free says so with a zero rate, and that stays
    /// zero. Otherwise rounding up would invent a charge nobody agreed to.
    #[test]
    fn a_zero_rate_stays_free() {
        let econ = StorageEconomicsParams {
            operator_bond: 0,
            fee_per_byte_epoch: 0,
        };
        assert_eq!(econ.total_fee(u64::MAX, u64::MAX), 0);
    }

    /// The product overflows `u64` long before it overflows the `u128` the
    /// arithmetic runs in. Saturating keeps the caller's balance check
    /// meaningful; wrapping would turn an unpayable deal into a cheap one.
    #[test]
    fn an_unpayable_deal_saturates_rather_than_wrapping() {
        let econ = StorageEconomicsParams {
            operator_bond: 0,
            fee_per_byte_epoch: u64::MAX,
        };
        assert_eq!(econ.total_fee(u64::MAX, u64::MAX), u64::MAX);
    }

    /// A closed `VerifyMerkle` gate means a deal opens without an envelope.
    ///
    /// Previously every profile set `[features] verify_merkle = false`,
    /// startup printed the value as "not applied", and `open_deal` required the
    /// envelope anyway. A client that followed the profile was refused by the
    /// chain with `MerkleProofRequired` and had no way to find out why.
    #[test]
    fn a_closed_verify_merkle_gate_opens_a_deal_without_an_envelope() {
        let mut reg = StorageRegistry::new();
        let m = good_manifest();
        let shard = &m.shards[0];
        // The envelope stays optional under the closed gate, but the
        // 32-byte commitment is mandatory under either: a deal without one
        // makes every later challenge unanswerable and unfaultable.
        let refused = reg.open_deal(
            42,
            &m,
            shard.shard_id,
            operator(),
            0,
            10,
            20,
            good_econ(),
            &params(),
            None,
            None,
        );
        assert!(matches!(refused, Err(StorageError::MerkleProofRequired)));
        let id = reg
            .open_deal(
                42,
                &m,
                shard.shard_id,
                operator(),
                0,
                10,
                20,
                good_econ(),
                &params(),
                None,
                Some([0x42; 32]),
            )
            .expect("a closed gate must not demand a proof envelope it cannot check");
        let deal = reg.get_deal(id).expect("deal exists");
        assert!(
            deal.merkle_proof.is_none() && deal.storage_root.is_some(),
            "no envelope claimed, but the commitment is always recorded"
        );

        // Even while challenge proofs are contained, a legacy/restored deal
        // missing its commitment root cannot resolve Answered.
        reg.deals.get_mut(&id).expect("deal exists").storage_root = None;
        let cid = reg
            .open_challenge(id, 0, 4, 11, 18, opener(), 50)
            .expect("open challenge");
        let ans = reg.answer_challenge(cid, ContentId([1u8; 32]), operator(), 12, None);
        assert!(
            matches!(ans, Err(StorageError::MerkleProofRequired)),
            "a commitment-less deal must not resolve Answered under the contained regime"
        );
    }

    /// An open gate makes the envelope mandatory, in both directions.
    ///
    /// A proof without a root, a root without a proof and a deal with neither
    /// are all refused, so "the gate is open" cannot be satisfied by half an
    /// envelope.
    #[test]
    fn an_open_verify_merkle_gate_refuses_a_half_or_missing_envelope() {
        let m = good_manifest();
        let shard = &m.shards[0];
        let open_params = StorageDomainParams {
            require_merkle_proof: true,
            ..params()
        };
        // A named case type rather than the bare tuple: the tuple's three
        // nested generics are what `clippy::type_complexity` reads, and the
        // alias says what the three positions mean without changing them.
        type OpenGateCase = (&'static str, Option<Vec<u8>>, Option<Hash32>);
        let cases: [OpenGateCase; 3] = [
            ("no proof and no root", None, None),
            ("a proof without a root", Some(valid_merkle_proof()), None),
            ("a root without a proof", None, Some([0x42u8; 32])),
        ];
        for (label, proof, root) in cases {
            let mut reg = StorageRegistry::new();
            let err = reg
                .open_deal(
                    42,
                    &m,
                    shard.shard_id,
                    operator(),
                    0,
                    10,
                    20,
                    good_econ(),
                    &open_params,
                    proof,
                    root,
                )
                .expect_err("an open gate must refuse an incomplete envelope");
            assert!(
                matches!(err, StorageError::MerkleProofRequired),
                "{label} must be refused as MerkleProofRequired, got {err:?}"
            );
        }
    }

    /// A supplied envelope is still format-checked when the gate is closed, so
    /// closing the gate does not turn off validation for deals that claim one.
    #[test]
    fn a_closed_gate_still_refuses_a_malformed_envelope() {
        let m = good_manifest();
        let shard = &m.shards[0];
        let closed_params = StorageDomainParams {
            require_merkle_proof: false,
            ..params()
        };
        let mut reg = StorageRegistry::new();
        let err = reg
            .open_deal(
                42,
                &m,
                shard.shard_id,
                operator(),
                0,
                10,
                20,
                good_econ(),
                &closed_params,
                Some(vec![0u8; 8]),
                Some([0x42u8; 32]),
            )
            .expect_err("a short envelope is refused whatever the gate says");
        assert!(
            matches!(err, StorageError::InvalidMerkleProof(_)),
            "expected InvalidMerkleProof, got {err:?}"
        );
    }

    /// The deal carries the size it was priced at. Reading the manifest again
    /// later would price an agreement against whatever the registry holds
    /// then, not against what the payer escrowed.
    #[test]
    fn opening_a_deal_records_the_shard_size_it_was_priced_at() {
        let mut reg = StorageRegistry::new();
        let m = good_manifest();
        let shard = &m.shards[0];
        let id = reg
            .open_deal(
                42,
                &m,
                shard.shard_id,
                operator(),
                0,
                10,
                20,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .expect("deal opens");
        let deal = reg.get_deal(id).expect("deal exists");
        assert_eq!(
            deal.shard_bytes,
            u64::from(shard.size),
            "the deal must record the size it was priced at"
        );
        assert_eq!(
            deal.total_fee(10),
            good_econ().total_fee(u64::from(shard.size), 10),
            "the deal must price itself from its own recorded size"
        );
    }

    /// A Generated source holds no bytes. Pricing from the listed output size
    /// would invent a rent for a recipe; `held_bytes` is what keeps Three's
    /// "kira = 0" claim true on the deal path, not only in a spreadsheet.
    #[test]
    fn a_generated_deal_is_priced_at_zero_held_bytes() {
        use crate::storage::generated::{
            generate_content, ContentSource, GeneratedSpec, GeneratorId,
        };

        let spec = GeneratedSpec {
            generator: GeneratorId::Avatar,
            seed: [7u8; 32],
            output_len: 32 * 32,
            step_budget: 8_000,
        };
        let bytes = generate_content(&spec).expect("generation");
        let manifest = ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32)
            .expect("manifest")
            .with_source(ContentSource::Generated(spec));
        // Classic edition still admits a body-shaped deal for the live copy;
        // the rent must still read held_bytes = 0.
        let mut reg = StorageRegistry::new();
        let shard = &manifest.shards[0];
        let listed = u64::from(shard.size);
        assert!(listed > 0, "fixture must list a non-zero output size");
        let id = reg
            .open_deal(
                42,
                &manifest,
                shard.shard_id,
                operator(),
                0,
                10,
                20,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .expect("generated deal opens");
        let deal = reg.get_deal(id).expect("deal");
        assert_eq!(deal.shard_bytes, 0, "Generated holds nothing to rent");
        assert_eq!(
            deal.total_fee(10),
            0,
            "zero held bytes must yield zero rent even at a positive rate"
        );
        assert_ne!(
            good_econ().total_fee(listed, 10),
            0,
            "control: the same rate on listed size would not be free"
        );
    }

    // === B72: a deal-open must not accept a false redundancy claim ========

    /// `manifest_id` covers `k` and `n`, so an author who wants a false
    /// redundancy claim computes the id over the claim it wants and
    /// `verify_id` passes. Three data shards with no parity, declared
    /// `(k=1, n=3)`, reports a loss tolerance of two and survives none. The
    /// deal-open path checked only the id, and it is the path that also takes
    /// the payer's money and seeds the registry.
    #[test]
    fn a_deal_open_refuses_a_manifest_claiming_parity_it_does_not_have() {
        let mut reg = StorageRegistry::new();
        let honest = good_manifest();
        let shard_id = honest.shards[0].shard_id;

        // Same shards, all Data, but claiming one of three reconstructs.
        let mut liar = honest.clone();
        liar.erasure = crate::storage::ErasureScheme {
            k: 1,
            n: liar.shard_count,
        };
        liar.manifest_id = crate::storage::manifest_id_from_parts_stored(
            &liar.shards,
            &liar.erasure,
            &liar.encryption,
            liar.content_size(),
            liar.total_size,
        );
        assert!(
            liar.verify_id().is_ok(),
            "the fixture must pass the weaker check, or it tests nothing"
        );
        assert!(
            liar.erasure.loss_tolerance() > 0,
            "the fixture must actually claim a tolerance it cannot deliver"
        );

        let err = reg
            .open_deal(
                42,
                &liar,
                shard_id,
                operator(),
                0,
                10,
                20,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .expect_err("a false redundancy claim must not open a deal");
        assert!(
            matches!(err, StorageError::InvalidManifest { .. }),
            "expected InvalidManifest, got {err:?}"
        );
        assert!(
            reg.get_manifest(&liar.manifest_id).is_none(),
            "a refused manifest must not reach the registry"
        );
    }

    /// The honest manifest still opens. A check that refuses everything is
    /// not a check.
    #[test]
    fn a_deal_open_still_accepts_a_coherent_manifest() {
        let mut reg = StorageRegistry::new();
        let m = good_manifest();
        reg.open_deal(
            42,
            &m,
            m.shards[0].shard_id,
            operator(),
            0,
            10,
            20,
            good_econ(),
            &params(),
            Some(valid_merkle_proof()),
            Some([0x42u8; 32]),
        )
        .expect("a coherent manifest must still open a deal");
    }

    // === B75: a missed challenge costs six hours, not just the bond =======

    /// The bond alone is a one-off cost an operator can price in. The
    /// cooldown is the part that makes flapping expensive.
    #[test]
    fn a_missed_challenge_locks_the_operator_out_for_six_hours() {
        let mut reg = StorageRegistry::new();
        let now = 1_000_000u64;
        let until = reg.begin_operator_cooldown(operator(), now);
        assert_eq!(until, now + MISSED_CHALLENGE_COOLDOWN_SECS);
        assert_eq!(MISSED_CHALLENGE_COOLDOWN_SECS, 21_600, "six hours");
        assert_eq!(reg.operator_cooldown_until(&operator(), now), Some(until));
    }

    /// The clock has to actually run out. A cooldown that never lifts is a
    /// ban, and this is not one.
    #[test]
    fn the_cooldown_lifts_when_it_expires() {
        let mut reg = StorageRegistry::new();
        let now = 1_000_000u64;
        let until = reg.begin_operator_cooldown(operator(), now);
        assert!(reg
            .operator_cooldown_until(&operator(), until - 1)
            .is_some());
        assert!(reg.operator_cooldown_until(&operator(), until).is_none());
        assert!(reg
            .operator_cooldown_until(&operator(), until + 1)
            .is_none());
    }

    /// A second failure extends the cooldown and never shortens it. Failing
    /// twice must not leave less time to serve than failing once.
    #[test]
    fn a_second_failure_never_shortens_a_running_cooldown() {
        let mut reg = StorageRegistry::new();
        let first = reg.begin_operator_cooldown(operator(), 1_000_000);
        // A failure recorded with an earlier timestamp, which is what a
        // reordered or replayed event looks like.
        let second = reg.begin_operator_cooldown(operator(), 999_000);
        assert_eq!(second, first, "an earlier failure must not pull it in");
        let third = reg.begin_operator_cooldown(operator(), 1_010_000);
        assert!(third > first, "a later failure extends it");
    }

    /// The map is hashed into the state root, so it cannot grow with every
    /// failure the network ever saw.
    #[test]
    fn expired_cooldowns_are_pruned() {
        let mut reg = StorageRegistry::new();
        let until = reg.begin_operator_cooldown(operator(), 1_000);
        reg.begin_operator_cooldown(opener(), 1_000_000);
        assert_eq!(reg.prune_expired_cooldowns(until), 1);
        assert!(reg.operator_cooldown_until(&operator(), until).is_none());
        assert!(reg.operator_cooldown_until(&opener(), 1_000_001).is_some());
    }

    /// Cooldowns decide who may open a deal, so two nodes disagreeing about
    /// them would accept different blocks.
    #[test]
    fn a_cooldown_changes_the_registry_root() {
        let mut reg = StorageRegistry::new();
        let before = reg.root();
        reg.begin_operator_cooldown(operator(), 1_000);
        assert_ne!(before, reg.root(), "the cooldown must reach the root");
    }

    /// Proven reads feed the replica demand and the repair tickets, so they
    /// belong in the root.
    #[test]
    fn a_proven_read_changes_the_registry_root() {
        let mut reg = StorageRegistry::new();
        let manifest = ContentId([3u8; 32]);
        let before = reg.root();
        reg.record_proven_read(manifest, 10);
        let one = reg.root();
        assert_ne!(before, one, "the access log must reach the root");
        reg.record_proven_read(manifest, 10);
        assert_ne!(one, reg.root(), "the read count must reach the root");
    }

    /// Dictionary reference counts decide deletion, so they belong in the root.
    #[test]
    fn a_dictionary_changes_the_registry_root() {
        let mut reg = StorageRegistry::new();
        let before = reg.root();
        reg.dictionaries
            .register_dictionary(ContentId([9u8; 32]), 4_096)
            .expect("the dictionary must register");
        assert_ne!(before, reg.root(), "the dictionary must reach the root");
    }

    /// The confidential record must reach the state root, both halves of it.
    ///
    /// A commitment that nobody can point at is not a promise, and an owner that
    /// lives only in a node's local map is exactly the record a second node would
    /// disagree about: a grant is checked against it, and the chain's answer must
    /// not depend on which node replayed the block.
    ///
    /// Both registries are filled by a key that actually signs, because the
    /// owner recorded is the one derived from the signing key; two different
    /// speakers means two different keys, not two typed addresses.
    #[cfg(feature = "wallet-ml-dsa")]
    #[test]
    fn a_confidential_commit_changes_the_registry_root() {
        use crate::crypto::primitives::WalletKeyPair;
        use crate::storage::{
            ConfidentialBodyCommit, ConfidentialProofKind, ContentCipher, ContentEncryption,
        };

        let m = ContentManifest::from_bytes_sliced(b"classic private body bytes!!", 8).unwrap();
        let signed_commit = |kp: &WalletKeyPair| {
            let commit = ConfidentialBodyCommit::new(
                m.manifest_id,
                ContentEncryption::ClientSide(ContentCipher::Aes256Gcm),
                [4u8; 32],
                ConfidentialProofKind::HybridZkTee,
            )
            .unwrap();
            let owner = kp.address();
            let digest = crate::storage::confidential_commit_digest(&commit, &owner);
            (
                commit,
                crate::storage::GrantAuthorization {
                    owner_key: kp.public_key_bytes(),
                    signature: kp.sign(crate::crypto::ctx::STORAGE_V2, &digest).to_vec(),
                },
            )
        };

        let kp1 = WalletKeyPair::generate();
        let mut m1 = m.clone();
        m1.owner = kp1.address();
        let mut reg = StorageRegistry::new();
        reg.register_manifest(&m1);
        let before = reg.root();
        let (commit, auth) = signed_commit(&kp1);
        reg.register_confidential_commit(commit, &auth).unwrap();
        let after = reg.root();
        assert_ne!(before, after, "the body commit must reach the root");

        // The owner alone moves the root too: same commitment, different
        // speaker. A fold over the commitments only would let a node swap who
        // owns an object without any state-root change.
        let kp2 = WalletKeyPair::generate();
        let mut m2 = m.clone();
        m2.owner = kp2.address();
        let mut other_registry = StorageRegistry::new();
        other_registry.register_manifest(&m2);
        let (commit2, auth2) = signed_commit(&kp2);
        other_registry
            .register_confidential_commit(commit2, &auth2)
            .unwrap();
        assert_ne!(
            after,
            other_registry.root(),
            "the recorded owner must reach the root"
        );
    }

    /// Without a verifier nothing can prove an owner, so nothing is recorded
    /// and the root holds. Fail-closed is the point: a build that cannot check
    /// signatures must not write an owner nobody proved into the state root.
    #[cfg(not(feature = "wallet-ml-dsa"))]
    #[test]
    fn a_confidential_commit_is_refused_so_the_root_holds() {
        use crate::storage::{
            ConfidentialBodyCommit, ConfidentialProofKind, ContentCipher, ContentEncryption,
        };

        let mut reg = StorageRegistry::new();
        let m = ContentManifest::from_bytes_sliced(b"classic private body bytes!!", 8).unwrap();
        reg.register_manifest(&m);
        let before = reg.root();
        let commit = ConfidentialBodyCommit::new(
            m.manifest_id,
            ContentEncryption::ClientSide(ContentCipher::Aes256Gcm),
            [4u8; 32],
            ConfidentialProofKind::HybridZkTee,
        )
        .unwrap();
        let auth = crate::storage::GrantAuthorization {
            owner_key: [9u8; crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN],
            signature: vec![1, 2, 3, 4],
        };
        assert!(
            reg.register_confidential_commit(commit, &auth).is_err(),
            "a commit whose owner signed nothing must be refused"
        );
        assert_eq!(
            before,
            reg.root(),
            "a refused commit must not move the state root"
        );
    }

    // === B76: a phone may hold a copy, never the only one =================

    /// The primary is what a reader reaches for and a repair rebuilds from.
    #[test]
    fn a_mobile_operator_cannot_take_the_primary_replica() {
        let mut reg = StorageRegistry::new();
        reg.set_operator_class(operator(), OperatorClass::Mobile);
        let m = good_manifest();
        let err = reg
            .open_deal(
                42,
                &m,
                m.shards[0].shard_id,
                operator(),
                0, // primary
                10,
                20,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .expect_err("a phone must not hold the only copy");
        assert!(
            matches!(err, StorageError::MobileOperatorCannotHoldPrimary(_)),
            "expected MobileOperatorCannotHoldPrimary, got {err:?}"
        );
    }

    /// It may hold a second or third copy. A rule that refuses everything is
    /// not a rule, it is a ban on mobile storage.
    #[test]
    fn a_mobile_operator_may_take_a_secondary_replica() {
        let mut reg = StorageRegistry::new();
        reg.set_operator_class(operator(), OperatorClass::Mobile);
        let m = good_manifest();
        reg.open_deal(
            42,
            &m,
            m.shards[0].shard_id,
            operator(),
            1, // secondary
            10,
            20,
            good_econ(),
            &params(),
            Some(valid_merkle_proof()),
            Some([0x42u8; 32]),
        )
        .expect("a phone may hold a secondary copy");
    }

    /// An operator that declared nothing is `AlwaysOn`, which is what every
    /// operator registered before this field was implicitly claiming.
    #[test]
    fn an_undeclared_operator_defaults_to_always_on() {
        let reg = StorageRegistry::new();
        assert_eq!(reg.operator_class(&operator()), OperatorClass::AlwaysOn);
        assert!(OperatorClass::AlwaysOn.may_hold_primary());
        assert!(!OperatorClass::Mobile.may_hold_primary());
    }

    /// The declared class decides who may hold a primary, so it belongs in
    /// the root for the same reason the cooldown does.
    #[test]
    fn a_declared_class_changes_the_registry_root() {
        let mut reg = StorageRegistry::new();
        let before = reg.root();
        reg.set_operator_class(operator(), OperatorClass::Mobile);
        assert_ne!(before, reg.root());
    }

    /// Two deals over shards of different sizes must not hash alike. The size
    /// is what the price is computed from, so leaving it out of the leaf lets
    /// the number the payer agreed to move without the commitment noticing.
    #[test]
    fn the_deal_leaf_commits_to_the_shard_size() {
        let mut a = StorageDeal {
            deal_id: 1,
            domain_id: 42,
            manifest_id: ContentId([7u8; 32]),
            shard_id: ContentId([8u8; 32]),
            operator: operator(),
            economics: good_econ(),
            shard_bytes: 1_024,
            replica_index: 0,
            deal_start_epoch: 10,
            deal_end_epoch: 20,
            status: DealStatus::Active,
            merkle_proof: None,
            storage_root: None,
            merkle_depth: 64,
            payer: None,
        };
        let before = storage_deal_leaf_hash(&a);
        a.shard_bytes = 1_048_576;
        assert_ne!(
            before,
            storage_deal_leaf_hash(&a),
            "the leaf must change when the priced size changes"
        );
    }

    /// A format-valid test envelope (an honest marker - NOT a REAL STARK
    /// proof; a minimal `ProofEnvelope` that can be bincode-deserialized).
    /// NOTE: the inline 78-byte arrays in a0671c4 gave a type error (E0308)
    /// and hid the intent; the helper was restored.
    fn valid_merkle_proof() -> Vec<u8> {
        let envelope = bud_proof::ProofEnvelope {
            proof_format_version: 1,
            backend: "test-backend".to_string(),
            p3_version: "0.6".to_string(),
            fri_params_id: "test-fri".to_string(),
            public_inputs_hash: [0x42u8; 32],
            proof_bytes: vec![0xABu8; 96],
            degree_bits: 8,
        };
        bincode::serialize(&envelope).expect("test envelope serialize")
    }

    fn open_one(reg: &mut StorageRegistry, m: &ContentManifest) -> (u64, ContentId) {
        let shard_id = m.shards[0].shard_id;
        let id = reg
            .open_deal(
                42,
                m,
                shard_id,
                operator(),
                0,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        (id, shard_id)
    }

    // === Placement advice =================================================

    fn placement_candidates(n: u8) -> Vec<crate::storage::assignment::ShardCandidate> {
        (1..=n)
            .map(|i| crate::storage::assignment::ShardCandidate {
                address: Address::from([i; 32]),
                stake: 1_000,
            })
            .collect()
    }

    /// The shortest path that opens a ticket: open a deal and miss the challenge.
    fn registry_with_pending_ticket() -> StorageRegistry {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .expect("the challenge must open");
        reg.finalize_missed_challenge(cid, 150)
            .expect("a missed challenge must open a ticket");
        reg
    }

    /// A pending ticket gets an advisory and it is deterministic.
    #[test]
    fn a_pending_ticket_gets_a_deterministic_advisory() {
        let mut reg = registry_with_pending_ticket();
        let cands = placement_candidates(5);
        assert_eq!(reg.annotate_expected_holders(&[7u8; 32], &cands), 1);
        let first = reg
            .all_reallocation_tickets()
            .first()
            .and_then(|t| t.expected_holder)
            .expect("an advisory must be written");

        // Same shard, same entropy, same candidate set: same answer.
        let mut again = registry_with_pending_ticket();
        again.annotate_expected_holders(&[7u8; 32], &cands);
        let second = again
            .all_reallocation_tickets()
            .first()
            .and_then(|t| t.expected_holder)
            .expect("an advisory must be written");
        assert_eq!(
            first, second,
            "placement must give the same answer on every node"
        );
    }

    /// An advisory is written once; a second pass does not overwrite it.
    ///
    /// Otherwise the advisory would change as the entropy changed and the
    /// divergence measurement would become meaningless: an advisory invented
    /// after the acceptance measures nothing.
    #[test]
    fn an_advisory_is_written_once() {
        let mut reg = registry_with_pending_ticket();
        let cands = placement_candidates(5);
        assert_eq!(reg.annotate_expected_holders(&[7u8; 32], &cands), 1);
        let first = reg
            .all_reallocation_tickets()
            .first()
            .and_then(|t| t.expected_holder);
        // A second pass with different entropy: nothing must change.
        assert_eq!(reg.annotate_expected_holders(&[9u8; 32], &cands), 0);
        let after = reg
            .all_reallocation_tickets()
            .first()
            .and_then(|t| t.expected_holder);
        assert_eq!(first, after, "an advisory cannot be changed afterwards");
    }

    /// No candidates means no advisory: an empty advisory beats a wrong one.
    #[test]
    fn no_candidates_means_no_advisory() {
        let mut reg = registry_with_pending_ticket();
        assert_eq!(reg.annotate_expected_holders(&[7u8; 32], &[]), 0);
        assert!(reg
            .all_reallocation_tickets()
            .first()
            .and_then(|t| t.expected_holder)
            .is_none());
    }

    /// A candidate with zero stake is never chosen: an operator with nothing
    /// to lose takes no damage from dropping the bytes.
    #[test]
    fn a_zero_stake_candidate_is_never_advised() {
        let mut reg = registry_with_pending_ticket();
        let zero = vec![crate::storage::assignment::ShardCandidate {
            address: Address::from([3u8; 32]),
            stake: 0,
        }];
        assert_eq!(reg.annotate_expected_holders(&[7u8; 32], &zero), 0);
    }

    /// No divergence is reported for a ticket that was not accepted.
    ///
    /// Divergence can only be measured between an actual acceptance and the
    /// advisory.
    #[test]
    fn divergence_needs_an_actual_acceptance() {
        let mut reg = registry_with_pending_ticket();
        reg.annotate_expected_holders(&[7u8; 32], &placement_candidates(5));
        assert!(
            reg.placements_that_diverged().is_empty(),
            "a ticket that was not accepted cannot produce divergence"
        );
    }

    #[test]
    fn deal_open_rejects_unregistered_shard() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let bogus = ContentId([0xFFu8; 32]);
        let err = reg
            .open_deal(
                42,
                &m,
                bogus,
                operator(),
                0,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::UnknownShard { .. }));
    }

    #[test]
    fn deal_open_rejects_invalid_epoch_range() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let shard_id = m.shards[0].shard_id;
        let err = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                0,
                200,
                100,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidEpochRange { .. }));
    }

    #[test]
    fn deal_open_rejects_insufficient_bond() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let shard_id = m.shards[0].shard_id;
        let mut econ = good_econ();
        econ.operator_bond = 1; // way below min_operator_bond
        let err = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                0,
                100,
                200,
                econ,
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::InsufficientBond { .. }));
    }

    #[test]
    fn deal_open_assigns_unique_ids_and_indexes_by_shard() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let shard_id = m.shards[0].shard_id;
        let id1 = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                0,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        let id2 = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                1,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        assert_ne!(id1, id2);

        // Test with merkle proof (mode)
        let shard_id = m.shards[0].shard_id;
        let id3 = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                2,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]), // storage_root
            )
            .unwrap();
        assert_ne!(id2, id3);

        // Verify merkle proof is stored
        let deal3 = reg.get_deal(id3).unwrap();
        assert!(deal3.merkle_proof.is_some());
        assert!(deal3.storage_root.is_some());
        assert_eq!(deal3.merkle_depth, 64);
        assert_eq!(reg.deals_for_shard(&m.manifest_id, &shard_id).len(), 3);
        assert_eq!(reg.deals_for_manifest(&m.manifest_id).len(), 3);
    }

    #[test]
    fn challenge_window_refuses_future_start_and_unbounded_deadline() {
        assert!(StorageRegistry::validate_challenge_window(10, 20, 10).is_ok());
        assert!(StorageRegistry::validate_challenge_window(5, 20, 10).is_ok());
        assert!(matches!(
            StorageRegistry::validate_challenge_window(u64::MAX - 5, u64::MAX, 10),
            Err(StorageError::InvalidEpochRange { .. })
        ));
        assert!(matches!(
            StorageRegistry::validate_challenge_window(10, u64::MAX, 10),
            Err(StorageError::InvalidEpochRange { .. })
        ));
        assert!(StorageRegistry::validate_challenge_window(
            10,
            10 + StorageRegistry::MAX_CHALLENGE_WINDOW_EPOCHS,
            10
        )
        .is_ok());
    }

    #[test]
    fn a_full_id_counter_refuses_instead_of_overflowing() {
        // The counters used a bare `+= 1`. With overflow checks on
        // that is a panic, so a full counter must be a clean refusal.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, shard_id) = open_one(&mut reg, &m);
        reg.next_challenge_id = u64::MAX;
        assert!(matches!(
            reg.open_challenge(deal_id, 0, 4, 110, 120, opener(), 50),
            Err(StorageError::IdSpaceExhausted)
        ));
        reg.next_deal_id = u64::MAX;
        let refused = reg.open_deal(
            42,
            &m,
            shard_id,
            operator(),
            1,
            100,
            200,
            good_econ(),
            &params(),
            Some(valid_merkle_proof()),
            Some([0x42u8; 32]),
        );
        assert!(matches!(refused, Err(StorageError::IdSpaceExhausted)));
        assert_eq!(reg.next_deal_id, u64::MAX);
    }

    #[test]
    fn challenge_open_rejects_zero_bond_and_bad_ranges() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        assert!(matches!(
            reg.open_challenge(deal_id, 0, 1, 1, 2, opener(), 0),
            Err(StorageError::ZeroOpenerBond)
        ));
        assert!(matches!(
            reg.open_challenge(deal_id, 5, 1, 1, 2, opener(), 100),
            Err(StorageError::InvalidEpochRange { .. })
        ));
        assert!(matches!(
            reg.open_challenge(deal_id, 0, 1, 5, 2, opener(), 100),
            Err(StorageError::InvalidEpochRange { .. })
        ));
    }

    #[test]
    fn a_deal_does_not_expire_under_an_open_challenge() {
        // The missed-challenge slash settles only an `Active` deal (open_one
        // opens 100..200). A challenge closes on the block after its deadline,
        // so a deadline on the term itself still leaves one epoch in which the
        // term passes while the question is open: the row would leave `Active`,
        // `finalize_missed_challenge` would refuse with DealNotActive, and the
        // opener's bond would be stranded with no slash. Held until it closes.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let challenge = reg
            .open_challenge(deal_id, 0, 4, 110, 200, opener(), 50)
            .expect("a challenge may close on the deal's last epoch");
        assert!(matches!(
            reg.expire_deal(deal_id, 201),
            Err(StorageError::OpenChallengeBlocksExpiry {
                open_challenges: 1,
                ..
            })
        ));
        // The missed-answer slash settles it; the deal has left `Active` by
        // the slash, so the expiry has nothing left to do.
        reg.finalize_missed_challenge(challenge, 202)
            .expect("silence is slashed");
        assert_eq!(reg.expire_deal(deal_id, 202).expect("nothing held"), 0);
    }

    /// The opener does not get to choose how long a deal outlives its term.
    ///
    /// `expire_deal` holds a deal with an unresolved challenge `Active`, so a
    /// caller-chosen deadline was a caller-chosen delay of the bond return, the
    /// expiry reallocation and the shard repair ticket - bought with the minimum
    /// opener bond. Enforced at the registry door, so the automatic cadence
    /// inherits it as well as the transaction path.
    #[test]
    fn a_challenge_deadline_past_the_deal_term_is_refused() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let root = reg.root();
        assert!(matches!(
            reg.open_challenge(deal_id, 0, 4, 110, 201, opener(), 50),
            Err(StorageError::ChallengeDeadlinePastDealTerm {
                deal_end_epoch: 200,
                ..
            })
        ));
        // Refused before anything is written: no row, no root change.
        assert!(reg.all_challenges().is_empty());
        assert_eq!(reg.root(), root);
        // The last epoch of the term is still answerable inside the term.
        reg.open_challenge(deal_id, 0, 4, 110, 200, opener(), 50)
            .expect("a deadline on the term itself must be accepted");
    }

    /// An unresolved challenge whose deal can never be active again is not
    /// evidence of anything: both resolution paths refuse `DealNotActive`, and
    /// the row stops counting against the per-deal and per-operator caps, so
    /// without the sweep it stays in the registry root for the life of the chain.
    #[test]
    fn an_unresolvable_challenge_leaves_the_log_with_the_settled_ones() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let challenge = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .expect("the challenge opens");
        // The deal leaves `Active` without this challenge resolving - a slash
        // settled on a sibling challenge, or an operator killed in the chaos
        // paths. From here neither the answer nor the missed path can ever close
        // the row (both refuse `DealNotActive`), and it no longer counts against
        // the per-deal or per-operator caps.
        reg.deals.get_mut(&deal_id).expect("the deal exists").status = DealStatus::Slashed;
        assert!(matches!(
            reg.open_challenge(deal_id, 0, 4, 131, 140, opener(), 50),
            Err(StorageError::DealNotActive(_))
        ));

        let window = StorageRegistry::MAX_CHALLENGE_WINDOW_EPOCHS;
        assert_eq!(reg.prune_settled_challenges(120 + window - 1), 0);
        assert!(
            reg.get_challenge(challenge).is_some(),
            "inside the retention window the row is still evidence"
        );
        assert_eq!(reg.prune_settled_challenges(120 + window), 1);
        assert!(
            reg.get_challenge(challenge).is_none(),
            "a row that can never resolve must not outlive the retention window"
        );
        assert!(reg.get_result(challenge).is_none());
    }

    #[test]
    fn challenge_open_rejects_unknown_or_inactive_deal() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        // Unknown deal:
        assert!(matches!(
            reg.open_challenge(9999, 0, 1, 1, 2, opener(), 100),
            Err(StorageError::UnknownDeal(9999))
        ));
        // Open one, then expire it, then try to challenge. A second replica
        // is opened first so the expiry is about the deal's own status rather
        // than about stranding the object.
        let (deal_id, _) = open_one(&mut reg, &m);
        open_second_replica(&mut reg, &m);
        reg.expire_deal(deal_id, 1000).unwrap();
        assert!(matches!(
            reg.open_challenge(deal_id, 0, 1, 1, 2, opener(), 100),
            Err(StorageError::DealNotActive(_))
        ));
    }

    #[test]
    fn challenge_answered_on_time_records_answer_with_zero_slash() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        let res = reg
            .answer_challenge(
                cid,
                ContentId([1u8; 32]),
                operator(),
                115,
                Some(b"test-mock-proof"),
            )
            .unwrap();
        assert_eq!(res.outcome, ChallengeOutcome::Answered);
        assert_eq!(res.slashed_bond, 0);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);
    }

    #[test]
    fn challenge_answer_after_deadline_rejected() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        let err = reg
            .answer_challenge(cid, ContentId([1u8; 32]), operator(), 200, None)
            .unwrap_err();
        assert!(matches!(err, StorageError::DeadlineElapsed { .. }));
    }

    /// A wrong answer used to be cheaper than no answer at all.
    ///
    /// When the proof failed to verify, `answer_challenge` returned `Err`.
    /// Nothing landed in `results`, no bond moved, the deal stayed `Active`,
    /// and the operator could try again. Only silence reached
    /// `finalize_missed_challenge` and got slashed, so an operator that had
    /// discarded the data was better off answering wrongly, forever, than
    /// staying quiet once.
    ///
    /// `Mismatched` was declared for this case and produced nowhere in the
    /// tree. These tests hold it on the same economic terms as `Missed`.
    #[test]
    fn an_answer_carrying_a_proof_does_not_cost_the_bond_while_proofs_are_uncheckable() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let deal = reg.get_deal(deal_id).expect("deal exists").clone();
        let cid_real = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        assert!(
            !StorageRegistry::storage_challenge_proofs_are_checkable(),
            "the unbound proof must not be considered evidence of shard possession"
        );
        let challenge = reg.get_challenge(cid_real).expect("challenge").clone();
        let range_hash = ContentId([1u8; 32]);
        let ctx = StorageChallengeProofContext::from_registry(
            crate::core::chain_config::Network::Testnet
                .chain_id()
                .value(),
            &challenge,
            &deal,
            operator(),
            115,
        );
        let real_proof =
            prove_storage_challenge_proof_for_isolated_air_tests(&ctx, &[0x42u8; 32], &range_hash)
                .expect("isolated 64-depth VerifyMerkle STARK witness");
        let ok_res = reg
            .answer_challenge_with_chain_id(
                crate::core::chain_config::Network::Testnet
                    .chain_id()
                    .value(),
                cid_real,
                range_hash,
                operator(),
                115,
                Some(&real_proof),
            )
            .expect("honest STARK proof resolves challenge as Answered");
        assert_eq!(ok_res.outcome, ChallengeOutcome::Answered);
        assert_eq!(ok_res.slashed_bond, 0);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);

        let cooldown = StorageRegistry::MIN_OPERATOR_MANIFEST_CHALLENGE_EPOCHS;
        let cid_bad = reg
            .open_challenge(deal_id, 0, 4, 110 + cooldown, 120 + cooldown, opener(), 50)
            .unwrap();
        let bad_res = reg
            .answer_challenge(
                cid_bad,
                ContentId([1u8; 32]),
                operator(),
                115 + cooldown,
                Some(&valid_merkle_proof()),
            )
            .expect("unbound proof resolves without a slash or reward");
        assert_eq!(bad_res.outcome, ChallengeOutcome::Answered);
        assert_eq!(bad_res.slashed_bond, 0);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);
    }

    /// An answer with no proof still resolves the challenge, and while proofs
    /// are uncheckable it neither slashes nor pays.
    ///
    /// Not appearing is not a penalty, and a slash needs proven evidence. An
    /// answer that carries no proof gives the verifier nothing to prove, so
    /// no bond moves and no proven-read credit is earned. The challenge is
    /// resolved, so the operator cannot answer it a second time.
    #[test]
    fn an_unbound_answer_without_proof_is_resolved_without_slash_or_credit() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        let res = reg
            .answer_challenge(cid, ContentId([1u8; 32]), operator(), 115, None)
            .expect("an answer with no proof resolves the challenge");
        assert_eq!(res.outcome, ChallengeOutcome::Answered);
        assert_eq!(res.slashed_bond, 0);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);
        assert!(
            reg.results.contains_key(&cid),
            "the answer must land in results, otherwise the challenge is still open"
        );
    }

    /// An unbound proof is neither a successful possession claim nor evidence
    /// that warrants slashing. The operator bond remains active while the
    /// shard-bound proof format is unavailable.
    #[test]
    fn unbound_answer_does_not_slash_the_operator_bond() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        let res = reg
            .answer_challenge(cid, ContentId([1u8; 32]), operator(), 115, None)
            .unwrap();
        assert_eq!(res.outcome, ChallengeOutcome::Answered);
        assert_eq!(res.slashed_bond, 0);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);
    }

    /// One answer per challenge, whatever the answer was.
    ///
    /// The retry loop is the point: before `Mismatched` existed, a wrong
    /// answer returned `Err`, recorded nothing, and let the operator keep
    /// guessing. What must hold is that the first answer resolves the
    /// challenge, not what the first answer resolved to.
    ///
    /// The outcome is asserted through `results` rather than through
    /// `deal_status`, because the two are not the same claim. The deal is only
    /// slashed when the answer was wrong, and while
    /// `storage_challenge_proofs_are_checkable` reports false a proof-carrying
    /// answer is not treated as wrong; that half is held by
    /// `an_answer_carrying_a_proof_does_not_cost_the_bond_while_proofs_are_uncheckable`.
    #[test]
    fn an_unbound_answer_resolves_the_challenge_so_it_cannot_be_retried() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.answer_challenge(
            cid,
            ContentId([1u8; 32]),
            operator(),
            115,
            Some(&valid_merkle_proof()),
        )
        .expect("first answer resolves");

        let err = reg
            .answer_challenge(
                cid,
                ContentId([2u8; 32]),
                operator(),
                116,
                Some(b"test-mock-proof"),
            )
            .expect_err("a resolved challenge must not accept a second answer");
        assert!(matches!(err, StorageError::ChallengeAlreadyResolved(_)));
        assert!(
            reg.results.contains_key(&cid),
            "the first answer must land in results, otherwise the challenge is \
             still open and the operator can keep guessing"
        );
    }

    #[test]
    fn a_missing_proof_resolves_the_challenge_rather_than_leaving_it_open() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        // Answering in time but with no proof at all is an answer, not a
        // malformed request: the deal carries a storage_root, so a proof was
        // owed, and the challenge must not stay open for another attempt.
        // While proofs are uncheckable no outcome of this answer moves the bond.
        let res = reg
            .answer_challenge(cid, ContentId([1u8; 32]), operator(), 115, None)
            .expect("an answer with no proof resolves the challenge");
        assert_eq!(res.outcome, ChallengeOutcome::Answered);
        assert_eq!(res.slashed_bond, 0);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);
        assert!(reg.get_result(cid).is_some(), "the challenge is resolved");
    }

    #[test]
    fn addressing_errors_are_still_errors_not_slashes() {
        // Only claims about stored bytes are slashable. Getting the deal, the
        // deadline or the identity wrong says nothing about whether the
        // operator kept the data, so those must not burn a bond.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();

        assert!(matches!(
            reg.answer_challenge(cid, ContentId([1u8; 32]), opener(), 115, None),
            Err(StorageError::NotTheOperator { .. })
        ));
        assert!(matches!(
            reg.answer_challenge(cid, ContentId([1u8; 32]), operator(), 200, None),
            Err(StorageError::DeadlineElapsed { .. })
        ));
        assert!(matches!(
            reg.answer_challenge(cid, ContentId([0u8; 32]), operator(), 115, None),
            Err(StorageError::InvalidMerkleProof(_))
        ));
        assert!(matches!(
            reg.answer_challenge(9_999, ContentId([1u8; 32]), operator(), 115, None),
            Err(StorageError::UnknownChallenge(_))
        ));

        assert_eq!(
            deal_status(&reg, deal_id),
            DealStatus::Active,
            "no addressing error may slash the deal"
        );
        assert!(
            reg.get_result(cid).is_none(),
            "an addressing error must leave the challenge open for a real answer"
        );
    }

    #[test]
    fn a_correct_answer_is_still_accepted_after_the_mismatch_path_exists() {
        // The slash path is only meaningful if the honest path still works.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        let res = reg
            .answer_challenge(
                cid,
                ContentId([1u8; 32]),
                operator(),
                115,
                Some(b"test-mock-proof"),
            )
            .expect("an honest answer must pass");
        assert_eq!(res.outcome, ChallengeOutcome::Answered);
        assert_eq!(res.slashed_bond, 0);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);
    }

    #[test]
    fn challenge_answer_by_non_operator_rejected() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        let err = reg
            .answer_challenge(cid, ContentId([1u8; 32]), opener(), 115, None)
            .unwrap_err();
        assert!(matches!(err, StorageError::NotTheOperator { .. }));
    }

    #[test]
    fn missed_challenge_slashes_deal_and_records_bond() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        let res = reg.finalize_missed_challenge(cid, 150).unwrap();
        assert_eq!(res.outcome, ChallengeOutcome::Missed);
        assert_eq!(res.slashed_bond, 5_000_000);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Slashed);
    }

    #[test]
    fn missed_challenge_creates_reallocation_ticket_and_accepts_replacement() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, shard_id) = open_one(&mut reg, &m);
        let challenge_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();

        let result = reg.finalize_missed_challenge(challenge_id, 150).unwrap();
        assert_eq!(result.outcome, ChallengeOutcome::Missed);
        assert_eq!(
            reg.lifecycle_state(deal_id),
            Some(crate::storage::StorageLifecycleState::ReallocationPending)
        );
        let ticket = reg
            .all_reallocation_tickets()
            .first()
            .copied()
            .cloned()
            .unwrap();
        assert_eq!(ticket.failed_deal_id, deal_id);
        assert_eq!(ticket.shard_id, shard_id);
        assert_eq!(ticket.replica_index, 0);
        assert_eq!(ticket.status, ReallocationStatus::Pending);

        let same_operator_err = reg
            .accept_reallocation_ticket(
                ticket.ticket_id,
                operator(),
                151,
                250,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap_err();
        assert!(matches!(
            same_operator_err,
            StorageError::ReplacementOperatorMatchesSlashed(_)
        ));

        let replacement = reg
            .accept_reallocation_ticket(
                ticket.ticket_id,
                replacement_operator(),
                151,
                250,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        assert_eq!(
            reg.lifecycle_state(replacement),
            Some(crate::storage::StorageLifecycleState::ActiveReplacement)
        );
        assert_eq!(
            reg.get_reallocation_ticket(ticket.ticket_id)
                .unwrap()
                .replacement_deal_id,
            Some(replacement)
        );
    }

    #[test]
    fn overdue_reallocation_marks_under_replicated() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let challenge_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.finalize_missed_challenge(challenge_id, 150).unwrap();
        assert_eq!(reg.mark_overdue_reallocations_under_replicated(153), 0);
        assert_eq!(reg.mark_overdue_reallocations_under_replicated(155), 1);
        assert_eq!(
            reg.lifecycle_state(deal_id),
            Some(crate::storage::StorageLifecycleState::UnderReplicated)
        );
    }

    /// Slash, ticket, accept: the ticket that opened the replacement deal
    /// is a record from then on, and records leave after the retention
    /// window. The replacement deal itself is untouched.
    #[test]
    fn settled_reallocation_tickets_are_swept_after_retention() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let challenge_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.finalize_missed_challenge(challenge_id, 150).unwrap();
        let ticket_id = reg.all_reallocation_tickets()[0].ticket_id;
        let replacement = reg
            .accept_reallocation_ticket(
                ticket_id,
                replacement_operator(),
                151,
                250,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        assert_eq!(reg.reallocation_ticket_count(), 1);

        // Even an epoch-zero queue entry retains its ticket until the full
        // window has elapsed. Saturating subtraction used to make every
        // pre-window sweep treat epoch zero as already due.
        reg.settled_tickets.entry(0).or_default().push(ticket_id);
        assert_eq!(
            reg.sweep_settled_reallocations(REALLOCATION_RECORD_RETENTION_EPOCHS - 1),
            0
        );
        assert!(reg.get_reallocation_ticket(ticket_id).is_some());
        reg.settled_tickets.remove(&0);

        // One epoch short of the window: the record stays.
        let last_kept = 151 + REALLOCATION_RECORD_RETENTION_EPOCHS - 1;
        assert_eq!(reg.sweep_settled_reallocations(last_kept), 0);
        assert_eq!(reg.reallocation_ticket_count(), 1);
        assert_eq!(
            reg.lifecycle_state(replacement),
            Some(crate::storage::StorageLifecycleState::ActiveReplacement)
        );

        // At the window the record goes; the deal it opened does not.
        assert_eq!(reg.sweep_settled_reallocations(last_kept + 1), 1);
        assert_eq!(reg.reallocation_ticket_count(), 0);
        assert!(reg.get_reallocation_ticket(ticket_id).is_none());
        assert_eq!(deal_status(&reg, replacement), DealStatus::Active);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Slashed);
        // With the record gone the slashed deal reads as plain Slashed and
        // the replacement as a plain active deal.
        assert_eq!(
            reg.lifecycle_state(deal_id),
            Some(crate::storage::StorageLifecycleState::Slashed)
        );
        // A second sweep has nothing left to do.
        assert_eq!(reg.sweep_settled_reallocations(last_kept + 100), 0);
    }

    /// A start epoch below the ticket's own epoch does not shorten the
    /// record's retention: the queue key is the later of the two.
    #[test]
    fn a_backdated_start_epoch_does_not_shorten_record_retention() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let challenge_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.finalize_missed_challenge(challenge_id, 150).unwrap();
        let ticket_id = reg.all_reallocation_tickets()[0].ticket_id;
        assert_eq!(
            reg.get_reallocation_ticket(ticket_id).unwrap().opened_epoch,
            150
        );
        reg.accept_reallocation_ticket(
            ticket_id,
            replacement_operator(),
            1,
            250,
            good_econ(),
            &params(),
            Some(valid_merkle_proof()),
            Some([0x42u8; 32]),
        )
        .unwrap();

        // Keyed on the backdated start, the record would be due at epoch
        // 1 + retention; keyed on the ticket's epoch it stays until 150 +
        // retention.
        let last_kept = 150 + REALLOCATION_RECORD_RETENTION_EPOCHS - 1;
        assert_eq!(reg.sweep_settled_reallocations(last_kept), 0);
        assert!(reg.get_reallocation_ticket(ticket_id).is_some());
        assert_eq!(reg.sweep_settled_reallocations(last_kept + 1), 1);
        assert!(reg.get_reallocation_ticket(ticket_id).is_none());
    }

    /// A ticket nobody has taken is the obligation itself, not a record of
    /// one: no retention window applies to it, however old it gets.
    #[test]
    fn waiting_tickets_are_never_swept() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let challenge_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.finalize_missed_challenge(challenge_id, 150).unwrap();
        let far = 150 + 100 * REALLOCATION_RECORD_RETENTION_EPOCHS;
        assert_eq!(reg.sweep_settled_reallocations(far), 0);
        assert_eq!(reg.mark_overdue_reallocations_under_replicated(far), 1);
        assert_eq!(reg.sweep_settled_reallocations(far), 0);
        assert_eq!(reg.reallocation_ticket_count(), 1);
    }

    /// The registry row is bincode and positional. A row written before
    /// `settled_tickets` existed is refused.
    ///
    /// The loader used to pad such a row with an empty queue and accept it.
    /// The queue is hashed into `root()` and decides when
    /// `sweep_settled_reallocations` drops a ticket, so a node that loaded
    /// the padded row kept tickets its peers dropped and split from them at
    /// the first retention cutoff. No network has launched, so there is no
    /// older row to be loyal to; the shorter row fails to decode and the
    /// loader reports it.
    #[test]
    fn registry_rows_written_before_the_settled_queue_are_refused() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let challenge_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.finalize_missed_challenge(challenge_id, 150).unwrap();
        assert!(reg.settled_tickets.is_empty());

        let current = bincode::serialize(&reg).unwrap();
        // The row ends with `settled_tickets`, then the three coding audit
        // fields, all empty here: four zero u64 values.
        let empty_tail = [0u8; 32];
        assert!(current.ends_with(&empty_tail));
        let older = &current[..current.len() - empty_tail.len()];
        assert!(
            bincode::deserialize::<StorageRegistry>(older).is_err(),
            "the shorter row must be refused, not padded"
        );

        // A current row decodes, queue included, to the same root.
        let ticket_id = reg.all_reallocation_tickets()[0].ticket_id;
        reg.accept_reallocation_ticket(
            ticket_id,
            replacement_operator(),
            151,
            250,
            good_econ(),
            &params(),
            Some(valid_merkle_proof()),
            Some([0x42u8; 32]),
        )
        .unwrap();
        let with_queue = bincode::serialize(&reg).unwrap();
        let loaded: StorageRegistry = bincode::deserialize(&with_queue).unwrap();
        assert_eq!(loaded.settled_tickets, reg.settled_tickets);
        assert_eq!(loaded.root(), reg.root());
    }

    #[test]
    fn a_never_placed_shard_gets_a_bootstrap_ticket() {
        // Register without opening a deal. The repair band used to log
        // "no ticket type" and walk on; the bootstrap ticket is what makes
        // that gap actionable.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        reg.register_manifest(&m);
        let shard_id = m.shards[0].shard_id;

        let ticket_id = reg
            .open_never_placed_ticket(42, m.manifest_id, shard_id, 0, 100)
            .expect("a never-held shard must open a bootstrap ticket");
        let ticket = reg.get_reallocation_ticket(ticket_id).unwrap();
        assert_eq!(ticket.cause, ReallocationCause::NeverPlaced);
        assert_eq!(ticket.failed_deal_id, 0, "no historic deal to name");
        assert_eq!(ticket.manifest_id, m.manifest_id);
        assert_eq!(ticket.shard_id, shard_id);
        assert_eq!(ticket.domain_id, 42);
        assert_eq!(ticket.status, ReallocationStatus::Pending);
    }

    /// `NeverPlaced` tickets carry `failed_deal_id: 0` as a placeholder, and
    /// storage deal ids start at 0. Reading the placeholder as a key took the
    /// payer of the first deal the chain ever accepted as the policy owner of
    /// every first placement, and recorded that account as a claimant on
    /// somebody else's manifest, which made `owner_of` contested.
    #[test]
    fn a_never_placed_ticket_does_not_borrow_the_payer_of_deal_zero() {
        let mut reg = StorageRegistry::new();
        let first = good_manifest();
        let (deal_zero, _) = open_one(&mut reg, &first);
        assert_eq!(deal_zero, 0, "the first deal id is the placeholder value");
        let stranger = Address::from([0x77u8; 32]);
        reg.set_deal_payer(deal_zero, stranger);

        let mut other =
            ContentManifest::from_bytes_sliced(b"bytes that belong to somebody else", 8).unwrap();
        let owner = Address::from([0x55u8; 32]);
        other.owner = owner;
        reg.register_manifest(&other);
        let ticket_id = reg
            .open_never_placed_ticket(42, other.manifest_id, other.shards[0].shard_id, 0, 100)
            .expect("a never-held shard opens a bootstrap ticket");

        reg.accept_reallocation_ticket(
            ticket_id,
            replacement_operator(),
            151,
            250,
            good_econ(),
            &params(),
            Some(valid_merkle_proof()),
            Some([0x42u8; 32]),
        )
        .expect("the bootstrap ticket is accepted");

        assert!(
            !reg.manifest_claims.contains(&(other.manifest_id, stranger)),
            "the payer of deal 0 must not become a claimant on another account's manifest"
        );
        assert_eq!(reg.owner_of(&other.manifest_id), Some(owner));
    }

    /// The same placeholder is read as a key when the registry asks whether a
    /// failed deal already has a repair ticket. A never-placed ticket carries
    /// `failed_deal_id: 0`, so it stood in for the repair ticket of deal 0 and
    /// the first deal the chain accepted was never repaired on either exit.
    #[test]
    fn a_never_placed_ticket_is_not_the_repair_ticket_of_deal_zero() {
        let mut reg = StorageRegistry::new();
        let waiting =
            ContentManifest::from_bytes_sliced(b"registered and never placed", 8).unwrap();
        reg.register_manifest(&waiting);
        reg.open_never_placed_ticket(42, waiting.manifest_id, waiting.shards[0].shard_id, 0, 90)
            .expect("bootstrap ticket");

        let m = good_manifest();
        let (deal_zero, _) = open_one(&mut reg, &m);
        assert_eq!(deal_zero, 0);

        // The expiry exit.
        let expiry = reg.open_expiry_reallocation(deal_zero, 300);
        assert!(
            expiry.is_some(),
            "deal 0 must get its own repair ticket on expiry"
        );
        assert_eq!(
            reg.get_reallocation_ticket(expiry.unwrap()).unwrap().cause,
            ReallocationCause::FailedDeal
        );
    }

    #[test]
    fn a_slashed_deal_zero_gets_a_repair_ticket_and_a_lifecycle_state() {
        let mut reg = StorageRegistry::new();
        let waiting =
            ContentManifest::from_bytes_sliced(b"registered and never placed", 8).unwrap();
        reg.register_manifest(&waiting);
        reg.open_never_placed_ticket(42, waiting.manifest_id, waiting.shards[0].shard_id, 0, 90)
            .expect("bootstrap ticket");

        let m = good_manifest();
        let (deal_zero, _) = open_one(&mut reg, &m);
        assert_eq!(deal_zero, 0);
        let challenge_id = reg
            .open_challenge(deal_zero, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.finalize_missed_challenge(challenge_id, 150).unwrap();

        assert!(
            reg.all_reallocation_tickets()
                .iter()
                .any(|t| t.cause == ReallocationCause::FailedDeal && t.failed_deal_id == deal_zero),
            "the slashed first deal must have a repair ticket of its own"
        );
        assert_eq!(
            reg.lifecycle_state(deal_zero),
            Some(crate::storage::StorageLifecycleState::ReallocationPending)
        );
    }

    /// Every exit that slashes a deal opens a repair ticket for its slot. The
    /// mismatched-answer exit used to slash and open nothing, so the replica
    /// was never replaced.
    #[test]
    fn a_mismatched_answer_slash_opens_a_repair_ticket_for_the_slot() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, shard_id) = open_one(&mut reg, &m);
        let challenge_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();

        let result = reg
            .slash_for_mismatched_answer(challenge_id, deal_id, 115)
            .expect("the deal exists");

        assert_eq!(result.outcome, ChallengeOutcome::Mismatched);
        assert_eq!(result.slashed_bond, good_econ().operator_bond);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Slashed);
        let ticket = reg
            .all_reallocation_tickets()
            .into_iter()
            .find(|t| t.names_failed_deal(deal_id))
            .expect("the slashed slot has a repair ticket");
        assert_eq!(ticket.shard_id, shard_id);
        assert_eq!(ticket.slashed_operator, operator());
        assert_eq!(ticket.status, ReallocationStatus::Pending);

        // A second exit for the same deal opens no second ticket.
        assert_eq!(reg.open_slash_reallocation(deal_id, 116), None);
    }

    #[test]
    fn never_placed_ticket_opens_once_per_slot() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        reg.register_manifest(&m);
        let shard_id = m.shards[0].shard_id;

        assert!(reg
            .open_never_placed_ticket(42, m.manifest_id, shard_id, 0, 100)
            .is_some());
        assert!(
            reg.open_never_placed_ticket(42, m.manifest_id, shard_id, 0, 101)
                .is_none(),
            "a second sweep must not open a second first-copy ticket"
        );
        assert!(
            reg.open_never_placed_ticket(42, m.manifest_id, shard_id, 1, 102)
                .is_some(),
            "replica_index is part of the slot key"
        );
    }

    #[test]
    fn never_placed_refuses_when_a_live_deal_already_holds_the_shard() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (_, shard_id) = open_one(&mut reg, &m);
        assert!(
            reg.open_never_placed_ticket(42, m.manifest_id, shard_id, 0, 100)
                .is_none(),
            "bootstrap is only for the empty case"
        );
    }

    #[test]
    fn slash_and_expiry_tickets_record_failed_deal_cause() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let challenge_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.finalize_missed_challenge(challenge_id, 150).unwrap();
        let ticket = reg.all_reallocation_tickets()[0];
        assert_eq!(ticket.cause, ReallocationCause::FailedDeal);
        assert_eq!(ticket.failed_deal_id, deal_id);
    }

    /// A deal is slashed once. `answer_challenge` refuses a deal that has left
    /// `Active` (`DealNotActive`); `finalize_missed_challenge` never asked that
    /// Question, so a second open challenge on the same deal - up to
    /// `MAX_OPEN_CHALLENGES_PER_DEAL` of them - recorded the bond as slashed
    /// Again. This layer does not burn the bond, it hands the amount to the
    /// `Blockchain` accounting path, and that path counts events, not deals:
    /// The operator would pay twice for one failure.
    #[test]
    fn a_deal_that_has_already_been_slashed_is_not_slashed_twice() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);

        let first = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        let second = reg
            .open_challenge(deal_id, 0, 4, 121, 140, opener(), 50)
            .unwrap();

        let first_result = reg.finalize_missed_challenge(first, 130).unwrap();
        assert!(
            first_result.slashed_bond > 0,
            "the first miss has to slash the bond"
        );
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Slashed);

        assert!(
            reg.finalize_missed_challenge(second, 150).is_err(),
            "the bond of a deal that is already `Slashed` must not be recorded a second time"
        );
    }

    #[test]
    fn finalize_missed_challenge_before_deadline_rejected() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        assert!(matches!(
            reg.finalize_missed_challenge(cid, 100),
            Err(StorageError::InvalidEpochRange { .. })
        ));
    }

    #[test]
    fn challenge_can_only_be_resolved_once() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.answer_challenge(
            cid,
            ContentId([1u8; 32]),
            operator(),
            115,
            Some(b"test-mock-proof"),
        )
        .unwrap();
        let err = reg.finalize_missed_challenge(cid, 200).unwrap_err();
        assert!(matches!(err, StorageError::ChallengeAlreadyResolved(_)));
    }

    /// Open a second replica of the *same* shard under a different operator,
    /// so letting the first go leaves the shard live.
    fn open_second_replica(reg: &mut StorageRegistry, m: &ContentManifest) -> u64 {
        reg.open_deal(
            42,
            m,
            m.shards[0].shard_id,
            replacement_operator(),
            1,
            100,
            200,
            good_econ(),
            &params(),
            Some(valid_merkle_proof()),
            Some([0x42u8; 32]),
        )
        .unwrap()
    }

    #[test]
    fn expire_deal_transitions_active_to_expired() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        // A second replica of the same shard, so letting the first go leaves
        // the shard live. Without it this expiry is refused, which is the
        // point of the test below.
        open_second_replica(&mut reg, &m);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);
        reg.expire_deal(deal_id, 200).unwrap();
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Expired);
    }

    #[test]
    fn the_last_carrier_may_not_expire_out_from_under_its_object() {
        // The regression: a term ending was a way to lose an object. The
        // slash path takes a bond from someone who broke a promise; expiry
        // takes nothing from anyone, so nothing about it justifies making the
        // content unreadable.
        //
        // `good_manifest` is plain replication, so every shard is a data
        // shard and losing any one of them is already fatal. Opening a deal
        // on the first shard alone leaves the object at one live shard
        // against a floor of two, which is exactly the case the floor exists
        // for.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, shard_id) = open_one(&mut reg, &m);
        let err = reg.expire_deal(deal_id, 200).unwrap_err();
        assert_eq!(
            err,
            StorageError::ExpiryWouldStrandContent {
                deal_id,
                manifest_id: m.manifest_id,
                shard_id,
                remaining_carriers: 0,
                floor: m.erasure.k.max(1),
            }
        );
        // Held Active, not punished: the operator did nothing wrong and its
        // bond is still owed once a replacement takes over.
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);
    }

    #[test]
    fn a_shard_with_a_spare_replica_may_always_be_let_go() {
        // The floor is about shards a decode needs, not about how busy any
        // one operator is. When the shard survives the departure, nothing is
        // at risk and the term may end normally.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (first, shard_id) = open_one(&mut reg, &m);
        let second = open_second_replica(&mut reg, &m);
        assert_eq!(reg.active_replica_count(&m.manifest_id, &shard_id), 2);

        reg.expire_deal(first, 200)
            .expect("the shard still has a replica");
        // The one that is now alone may not follow it out.
        assert!(matches!(
            reg.expire_deal(second, 200),
            Err(StorageError::ExpiryWouldStrandContent { .. })
        ));
    }

    #[test]
    fn the_floor_reads_the_manifests_own_erasure_parameters() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        open_one(&mut reg, &m);
        // `good_manifest` is plain replication, so k equals the shard count
        // and the floor is that same number.
        assert_eq!(reg.permanence_floor(m.manifest_id), m.erasure.k);
        // An id the registry holds no manifest for falls back rather than
        // freezing every bond behind an unanswerable question.
        assert_eq!(
            reg.permanence_floor(ContentId([0xEEu8; 32])),
            PERMANENCE_FLOOR_DEFAULT
        );
    }

    #[test]
    fn expire_deal_before_end_rejected() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        assert!(matches!(
            reg.expire_deal(deal_id, 100),
            Err(StorageError::InvalidEpochRange { .. })
        ));
    }

    #[test]
    fn slash_then_expire_is_idempotent() {
        // A Slashed deal must NOT silently become Expired (or vice versa)
        // It stays Slashed forever. This is the audit-trail invariant.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.finalize_missed_challenge(cid, 150).unwrap();
        reg.expire_deal(deal_id, 1_000_000).unwrap();
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Slashed);
    }

    fn deal_status(reg: &StorageRegistry, id: u64) -> DealStatus {
        reg.get_deal(id).unwrap().status
    }

    #[test]
    fn deal_open_rejects_missing_merkle_proof() {
        // Gate (9d82f61): with the VerifyMerkle gate open, None must always yield
        // MerkleProofRequired. REGRESSION LOCK - deleted in a0671c4, restored; DO NOT DELETE.
        let open_params = StorageDomainParams {
            require_merkle_proof: true,
            ..params()
        };
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let shard_id = m.shards[0].shard_id;
        let err = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                0,
                100,
                200,
                good_econ(),
                &open_params,
                None,
                None,
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::MerkleProofRequired));
    }

    #[test]
    fn deal_open_rejects_malformed_merkle_proof() {
        // Format gate: a blob that cannot be deserialized must yield InvalidMerkleProof.
        // REGRESSION LOCK - deleted in a0671c4, restored; DO NOT DELETE.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let shard_id = m.shards[0].shard_id;
        let err = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                0,
                100,
                200,
                good_econ(),
                &params(),
                Some(vec![0u8; 64]), // a deliberately corrupt envelope: it cannot deserialize
                Some([0x42u8; 32]),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidMerkleProof(_)));
    }

    #[test]
    fn oversized_proof_envelope_is_refused_before_parsing() {
        // A challenge answer must not carry a block-sized proof blob: the
        // envelope ceiling refuses it before bincode parses it, so the nested
        // `proof_bytes` is never copied into memory.
        let envelope = bud_proof::ProofEnvelope {
            proof_format_version: 1,
            backend: "test-backend".to_string(),
            p3_version: "0.6".to_string(),
            fri_params_id: "test-fri".to_string(),
            public_inputs_hash: [0x42u8; 32],
            proof_bytes: vec![0xABu8; MAX_PROOF_ENVELOPE_BYTES as usize + 1],
            degree_bits: 8,
        };
        let blob = bincode::serialize(&envelope).expect("test envelope serialize");
        let err = StorageRegistry::validate_merkle_proof_format(&blob, &[0u8; 32]).unwrap_err();
        assert!(matches!(err, StorageError::InvalidMerkleProof(_)));
    }

    /// Prune defers while a retrieval challenge is open
    /// on one of the deals, and proceeds once the challenge has been
    /// finalized (the deal leaves Active with it).
    #[test]
    fn prune_defers_while_a_retrieval_challenge_is_open() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let manifest_id = m.manifest_id;
        let shard_id = m.shards[0].shard_id;
        let deal_id = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                0,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        let challenger = Address::from([0xC0u8; 32]);
        let challenge_id = reg
            .open_challenge(
                deal_id,
                0,
                8,
                140,
                160,
                challenger,
                StorageRegistry::required_opener_bond(8),
            )
            .expect("a funded challenge opens");

        let (pruned, bonds) = reg.prune_content(&manifest_id, 150);
        assert_eq!(pruned, 0, "no pruning under an open challenge");
        assert!(bonds.is_empty());
        assert!(
            reg.prune_fee_refunds(&manifest_id, 150).is_empty(),
            "refused prune must return zero unearned fee refund"
        );
        assert_eq!(
            reg.pending_prune_manifests(),
            vec![manifest_id],
            "refused prune must queue manifest for retry"
        );
        assert!(
            reg.get_manifest(&manifest_id).is_some(),
            "manifest stays live"
        );
        assert_eq!(
            reg.get_deal(deal_id).map(|d| d.status),
            Some(DealStatus::Active),
            "the challenged deal must keep serving the answer window"
        );

        let closed = reg.finalize_missed_challenge(challenge_id, 161);
        assert!(closed.is_ok(), "the open challenge finalizes: {closed:?}");
        let (pruned_after, bonds_after) = reg.prune_content(&manifest_id, 162);
        assert_eq!(pruned_after, 0, "the slashed deal is no longer active");
        assert!(bonds_after.is_empty(), "a slashed operator is not refunded");
        assert!(
            reg.get_manifest(&manifest_id).is_none(),
            "with the challenge closed, the manifest prunes"
        );
    }

    #[test]
    fn refused_storage_prune_paid_zero_and_retries_when_challenge_closes() {
        let mut state = crate::core::account::AccountState::new();
        state.epoch_index = 150;
        let payer = Address::from([0x71; 32]);
        let op = operator();
        let challenger = Address::from([0x73; 32]);
        let m = good_manifest();
        let manifest_id = m.manifest_id;
        let shard_id = m.shards[0].shard_id;
        let deal_id = state
            .storage_registry
            .open_deal(
                42,
                &m,
                shard_id,
                op,
                0,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        state.storage_registry.set_deal_payer(deal_id, payer);
        let challenge_id = state
            .storage_registry
            .open_challenge(
                deal_id,
                0,
                8,
                140,
                160,
                challenger,
                StorageRegistry::required_opener_bond(8),
            )
            .unwrap();

        let root_before = state.storage_registry.root();
        crate::chain::blockchain::Blockchain::prune_storage_content_in_state(
            &mut state,
            &manifest_id,
        )
        .unwrap();
        assert_eq!(
            state.get_balance(&payer),
            0,
            "refused prune must credit zero unearned fee refund"
        );
        assert_eq!(
            state.get_balance(&op),
            0,
            "refused prune must return zero operator bond"
        );
        assert_ne!(
            state.storage_registry.root(),
            root_before,
            "queued retry must commit into StorageRegistry::root()"
        );

        state.epoch_index = 162;
        let _ = state
            .storage_registry
            .finalize_missed_challenge(challenge_id, 162);
        for queued in state.storage_registry.pending_prune_manifests() {
            crate::chain::blockchain::Blockchain::prune_storage_content_in_state(
                &mut state, &queued,
            )
            .unwrap();
        }
        assert!(state.storage_registry.pending_prune_manifests().is_empty());
        assert!(state.storage_registry.get_manifest(&manifest_id).is_none());
    }

    #[test]
    fn prune_content_expires_active_deals_and_removes_manifest() {
        // F1 (Constitution section 1): if an NFT is burned the data is
        // physically deleted from B.U.D. storage.
        // REGRESSION LOCK - prune_content must expire active deals
        // And it must remove the manifest from the registry.
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let manifest_id = m.manifest_id;

        // Open 2 deals for the same manifest.
        let shard_id = m.shards[0].shard_id;
        let _id1 = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                0,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        let _id2 = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                1,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();

        // Manifest should exist before prune.
        assert!(reg.get_manifest(&manifest_id).is_some());

        // Prune the content.
        let (pruned, bond_returns) = reg.prune_content(&manifest_id, 150);
        assert_eq!(pruned, 2);
        // Every expired deal hands its operator bond back to the
        // caller for settlement; the old u64-only return dropped them.
        assert_eq!(bond_returns.len(), 2);
        assert!(bond_returns.iter().all(|(_, bond)| *bond > 0));
        // A repeated prune finds nothing active: no second payout.
        let (pruned_again, returns_again) = reg.prune_content(&manifest_id, 151);
        assert_eq!(pruned_again, 0);
        assert!(returns_again.is_empty());

        // Both deals should now be Expired.
        assert_eq!(reg.all_deals().len(), 2);
        for deal in reg.all_deals() {
            assert_eq!(deal.status, DealStatus::Expired);
        }

        // Manifest should be removed.
        assert!(reg.get_manifest(&manifest_id).is_none());
    }

    /// The rows keyed by the manifest leave with it, and the dictionary
    /// reference drops exactly once.
    #[test]
    fn prune_content_clears_rows_keyed_by_the_manifest() {
        let mut reg = StorageRegistry::new();
        let dict = ContentId([9u8; 32]);
        reg.dictionaries
            .register_dictionary(dict, 4_096)
            .expect("the dictionary must register");
        let mut m = good_manifest();
        m.owner = operator();
        m.dictionary_id = Some(dict);
        reg.register_manifest_with_source(&m)
            .expect("the manifest must register");
        let manifest_id = m.manifest_id;
        reg.record_proven_read(manifest_id, 10);
        reg.self_host_policies.insert(
            (manifest_id, m.shards[0].shard_id),
            crate::storage::MobileSelfContentPolicy {
                content_id: m.shards[0].shard_id,
                owner: operator(),
                critical: false,
                required_paid_replicas: 0,
                self_host_allowed: true,
            },
        );
        assert_eq!(reg.dictionaries.reference_count(&dict), Some(1));

        assert!(
            reg.has_claim(&manifest_id, &m.owner),
            "the registered manifest carries its ownership claim"
        );

        reg.prune_content(&manifest_id, 150);
        assert!(reg.access_events.is_empty());
        assert!(reg.self_host_policies.is_empty());
        assert_eq!(reg.dictionaries.reference_count(&dict), Some(0));
        // The claim goes with the record. Left behind, it kept `owner_of`
        // reporting an owner for content that is no longer registered, and the
        // next registration of the same id created a second claim - after which
        // `owner_of` returned `None` for both parties, permanently.
        assert!(
            reg.owner_of(&manifest_id).is_none(),
            "a pruned manifest must not keep an ownership claim"
        );
        assert!(reg.manifest_claims.is_empty());

        reg.prune_content(&manifest_id, 151);
        assert_eq!(reg.dictionaries.reference_count(&dict), Some(0));
    }

    #[test]
    fn prune_fee_refund_covers_only_the_unserved_epochs() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let payer = Address::from([0x55u8; 32]);
        // No payer recorded: nothing to refund.
        assert!(reg.prune_fee_refunds(&m.manifest_id, 150).is_empty());
        reg.set_deal_payer(deal_id, payer);
        let deal = reg.get_deal(deal_id).unwrap().clone();
        let refunds = reg.prune_fee_refunds(&m.manifest_id, 150);
        let expected = deal.total_fee(50);
        if expected == 0 {
            assert!(refunds.is_empty());
        } else {
            assert_eq!(refunds, vec![(payer, expected)]);
        }
        // Past the end of the term: nothing left to refund.
        assert!(reg.prune_fee_refunds(&m.manifest_id, 250).is_empty());
    }

    #[test]
    fn prune_content_idempotent_on_empty_manifest() {
        // Pruning a manifest that doesn't exist should be a no-op.
        let mut reg = StorageRegistry::new();
        let bogus = ContentId([0xEEu8; 32]);
        let (pruned, bond_returns) = reg.prune_content(&bogus, 100);
        assert_eq!(pruned, 0);
        assert!(bond_returns.is_empty());
    }

    #[test]
    fn prune_settled_challenges_sweeps_expired_settled_rows_only() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let settled_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.answer_challenge(
            settled_id,
            ContentId([1u8; 32]),
            operator(),
            115,
            Some(&valid_merkle_proof()),
        )
        .unwrap();
        let open_id = reg
            .open_challenge(deal_id, 0, 4, 125, 135, opener(), 50)
            .unwrap();

        let last_kept = 120 + StorageRegistry::MAX_CHALLENGE_WINDOW_EPOCHS - 1;
        assert_eq!(reg.prune_settled_challenges(last_kept), 0);
        assert!(reg.get_challenge(settled_id).is_some());
        assert!(reg.get_result(settled_id).is_some());

        let root_before = reg.root();
        assert_eq!(reg.prune_settled_challenges(last_kept + 1), 1);
        assert!(reg.get_challenge(settled_id).is_none());
        assert!(reg.get_result(settled_id).is_none());
        assert_ne!(reg.root(), root_before);

        assert!(reg.get_challenge(open_id).is_some());
        assert_eq!(reg.prune_settled_challenges(last_kept + 10_000), 0);
        assert!(reg.get_challenge(open_id).is_some());
    }

    #[test]
    fn prune_content_clears_challenges_and_results_for_pruned_manifest() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        reg.answer_challenge(cid, ContentId([2u8; 32]), operator(), 115, None)
            .unwrap();
        assert_eq!(reg.all_challenges().len(), 1);
        assert_eq!(reg.all_results().len(), 1);
        reg.prune_content(&m.manifest_id, 150);
        assert!(reg.all_challenges().is_empty());
        assert!(reg.all_results().is_empty());
    }
    /// REGRESSION: max concurrent open challenges per deal.
    #[test]
    fn registry_lifecycle_projection_tracks_challenge_and_slash() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        assert_eq!(
            reg.lifecycle_state(deal_id),
            Some(crate::storage::StorageLifecycleState::Proving)
        );

        let challenge_id = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        assert_eq!(
            reg.lifecycle_state(deal_id),
            Some(crate::storage::StorageLifecycleState::Challenged)
        );

        reg.finalize_missed_challenge(challenge_id, 150).unwrap();
        // A missed challenge slashes the deal AND opens a Pending reallocation
        // Ticket, so the projected lifecycle state is ReallocationPending, not
        // The bare Slashed state (same expectation as
        // Missed_challenge_creates_reallocation_ticket_and_accepts_replacement).
        // Slashed is only projected when no ticket exists for the failed deal.
        assert_eq!(
            reg.lifecycle_state(deal_id),
            Some(crate::storage::StorageLifecycleState::ReallocationPending)
        );
    }

    #[test]
    fn registry_lifecycle_projection_tracks_expiry() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        open_second_replica(&mut reg, &m);
        reg.expire_deal(deal_id, 200).unwrap();
        assert_eq!(
            reg.lifecycle_state(deal_id),
            Some(crate::storage::StorageLifecycleState::Expired)
        );
    }

    #[test]
    fn entropy_bound_challenge_range_changes_with_unpredictable_seed() {
        let manifest = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &manifest);
        let deal = reg.get_deal(deal_id).unwrap().clone();
        let first = StorageRegistry::derive_challenge_range(StorageChallengeRangeInput {
            entropy: &[1u8; 32],
            deal: &deal,
            manifest: &manifest,
            opener: opener(),
            challenge_epoch: 110,
            deadline_epoch: 120,
            requested_len: 4,
            challenge_id: 0,
        })
        .unwrap();
        let second = (2u8..=u8::MAX)
            .map(|seed| {
                StorageRegistry::derive_challenge_range(StorageChallengeRangeInput {
                    entropy: &[seed; 32],
                    deal: &deal,
                    manifest: &manifest,
                    opener: opener(),
                    challenge_epoch: 110,
                    deadline_epoch: 120,
                    requested_len: 4,
                    challenge_id: 0,
                })
                .unwrap()
            })
            .find(|range| *range != first)
            .expect("small shard still has multiple selectable ranges");

        assert_eq!(first.1 - first.0, 4);
        assert_eq!(second.1 - second.0, 4);
    }

    #[test]
    fn operator_manifest_challenge_rate_limit_survives_distinct_deals() {
        let manifest = good_manifest();
        let mut reg = StorageRegistry::new();
        let (first_deal, _) = open_one(&mut reg, &manifest);
        let second_deal = reg
            .open_deal(
                1,
                &manifest,
                manifest.shards[0].shard_id,
                operator(),
                1,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42; 32]),
            )
            .unwrap();

        reg.open_challenge(first_deal, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        let error = reg
            .open_challenge(second_deal, 4, 8, 113, 123, opener(), 50)
            .unwrap_err();
        assert!(matches!(
            error,
            StorageError::ChallengeRateLimited {
                minimum_next_epoch: 114,
                ..
            }
        ));
        reg.open_challenge(second_deal, 4, 8, 114, 124, opener(), 50)
            .expect("the configured four-epoch interval permits a new challenge");
    }

    #[test]
    fn a_replica_index_beyond_the_target_is_refused() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let err = reg
            .open_deal(
                42,
                &m,
                m.shards[0].shard_id,
                operator(),
                STORAGE_REPLICATION_TARGET,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap_err();
        assert!(
            matches!(err, StorageError::ReplicaIndexOutOfRange { .. }),
            "got {err:?}"
        );
        assert!(reg.all_deals().is_empty());
    }

    #[test]
    fn max_open_challenges_per_deal() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &m);
        for i in 0..10 {
            let epoch = 110 + i as u64 * StorageRegistry::MIN_OPERATOR_MANIFEST_CHALLENGE_EPOCHS;
            // Inside the deal's own term (open_one opens 100..200): a deadline
            // past the term is refused, because it would hold the deal `Active`
            // past its expiry.
            reg.open_challenge(deal_id, 0, 4, epoch, epoch + 40, opener(), 50)
                .unwrap_or_else(|e| panic!("challenge {i} should open: {e:?}"));
        }
        let err = reg
            .open_challenge(deal_id, 0, 4, 195, 200, opener(), 50)
            .unwrap_err();
        assert!(
            matches!(err, StorageError::TooManyOpenChallenges { .. }),
            "got {err:?}"
        );
    }

    /// Challenges left open on a deal that was slashed can never resolve. They
    /// must not count toward the operator cap on its other deals.
    #[test]
    fn stale_challenges_on_a_slashed_deal_do_not_fill_the_operator_cap() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let (stale_deal, shard_id) = open_one(&mut reg, &m);
        for i in 0..10u64 {
            let epoch = 110 + i * StorageRegistry::MIN_OPERATOR_MANIFEST_CHALLENGE_EPOCHS;
            reg.open_challenge(stale_deal, 0, 4, epoch, epoch + 5, opener(), 50)
                .expect("the challenge must open");
        }
        reg.deals
            .get_mut(&stale_deal)
            .expect("the deal exists")
            .status = DealStatus::Slashed;
        let live_deal = reg
            .open_deal(
                42,
                &m,
                shard_id,
                operator(),
                1,
                101,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .expect("the second deal must open");
        for j in 0..7u64 {
            let epoch = 150 + j * StorageRegistry::MIN_OPERATOR_MANIFEST_CHALLENGE_EPOCHS;
            reg.open_challenge(live_deal, 0, 4, epoch, epoch + 5, opener(), 50)
                .unwrap_or_else(|e| panic!("challenge {j} on the live deal must open: {e:?}"));
        }
    }

    #[test]
    fn test_answer_challenge_with_zk_proof_happy_path() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        // Open a production deal with a storage_root
        let deal_id = reg
            .open_deal(
                42,
                &m,
                m.shards[0].shard_id,
                operator(),
                1,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();

        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();

        // Providing the correct test-mock-proof should verify successfully
        let res = reg
            .answer_challenge(
                cid,
                ContentId([1u8; 32]),
                operator(),
                115,
                Some(b"test-mock-proof"),
            )
            .unwrap();
        assert_eq!(res.outcome, ChallengeOutcome::Answered);
    }

    #[test]
    fn test_answer_challenge_missing_shard_bound_proof_is_not_credited_or_slashed() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        // Open a production deal with a storage_root
        let deal_id = reg
            .open_deal(
                42,
                &m,
                m.shards[0].shard_id,
                operator(),
                1,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();

        let cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();

        // Omitting proof bytes cannot be treated as either a successful
        // possession proof or evidence of operator fault while the available
        // verifier is not shard-bound. It resolves administratively without
        // proven-read credit or slashing.
        let res = reg
            .answer_challenge(cid, ContentId([1u8; 32]), operator(), 115, None)
            .expect("a proofless answer resolves the challenge rather than erroring");
        assert_eq!(res.outcome, ChallengeOutcome::Answered);
        assert_eq!(res.slashed_bond, 0);
        assert_eq!(deal_status(&reg, deal_id), DealStatus::Active);
    }

    #[test]
    fn storage_challenge_public_inputs_bind_full_runtime_context() {
        let manifest = good_manifest();
        let mut registry = StorageRegistry::new();
        let deal_id = registry
            .open_deal(
                42,
                &manifest,
                manifest.shards[0].shard_id,
                operator(),
                1,
                100,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42; 32]),
            )
            .unwrap();
        let challenge_id = registry
            .open_challenge(deal_id, 8, 16, 110, 120, opener(), 50)
            .unwrap();
        let deal = registry.deals.get(&deal_id).unwrap();
        let challenge = registry.challenges.get(&challenge_id).unwrap();
        let storage_root = [0x42u8; 32];
        let range_hash = ContentId([0x24u8; 32]);
        let mainnet_context =
            StorageChallengeProofContext::from_registry(1, challenge, deal, operator(), 115);
        let (_, mainnet_inputs) = StorageRegistry::storage_challenge_expected_program_and_inputs(
            &mainnet_context,
            &storage_root,
            &range_hash,
        );
        let devnet_context = StorageChallengeProofContext {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            ..mainnet_context.clone()
        };
        let (_, devnet_inputs) = StorageRegistry::storage_challenge_expected_program_and_inputs(
            &devnet_context,
            &storage_root,
            &range_hash,
        );

        assert_eq!(mainnet_inputs.chain_id, 1);
        assert_eq!(mainnet_inputs.nonce, challenge_id);
        assert_eq!(mainnet_inputs.block_height, 115);
        assert_eq!(mainnet_inputs.initial_state_root, storage_root);
        assert_eq!(mainnet_inputs.final_state_root, range_hash.0);
        assert_ne!(mainnet_inputs.event_digest, [0; 32]);
        assert_ne!(mainnet_inputs.event_digest, devnet_inputs.event_digest);

        let later_response = StorageChallengeProofContext {
            response_epoch: 116,
            ..mainnet_context
        };
        let (_, later_inputs) = StorageRegistry::storage_challenge_expected_program_and_inputs(
            &later_response,
            &storage_root,
            &range_hash,
        );
        assert_ne!(mainnet_inputs.event_digest, later_inputs.event_digest);
    }

    #[test]
    fn storage_registry_root_changes_when_manifest_and_challenge_change() {
        let m = good_manifest();
        let mut reg = StorageRegistry::new();
        let root_before = reg.root();
        reg.register_manifest(&m);
        let root_after_manifest = reg.root();
        assert_ne!(root_before, root_after_manifest);

        let (deal_id, _) = open_one(&mut reg, &m);
        let root_after_deal = reg.root();
        assert_ne!(root_after_manifest, root_after_deal);

        reg.open_challenge(deal_id, 0, 4, 110, 120, opener(), 50)
            .unwrap();
        assert_ne!(root_after_deal, reg.root());
    }

    /// The bond must grow with the range, otherwise a 1-unit bond buys a
    /// 16 MiB read-and-hash and is refunded afterwards.
    #[test]
    fn required_bond_scales_with_the_challenged_range() {
        let small = StorageRegistry::required_opener_bond(1024);
        let big = StorageRegistry::required_opener_bond(16 * 1024 * 1024);
        assert!(big > small, "bond must scale: {small} -> {big}");
        assert_eq!(big, 16 * 1024, "16 MiB is 16384 KiB at 1 unit per KiB");
    }

    /// Sub-KiB ranges must not be free.
    #[test]
    fn tiny_ranges_still_cost_the_floor() {
        assert_eq!(
            StorageRegistry::required_opener_bond(1),
            StorageRegistry::MIN_OPENER_BOND
        );
        assert_eq!(
            StorageRegistry::required_opener_bond(1024),
            StorageRegistry::MIN_OPENER_BOND
        );
        // 1025 bytes rounds up to 2 KiB.
        assert_eq!(StorageRegistry::required_opener_bond(1025), 2);
    }

    /// The rounding must be up, not down: rounding down would make the last
    /// partial KiB free and let an attacker shave the bond.
    #[test]
    fn range_length_rounds_up_to_whole_kib() {
        for len in [1u64, 2, 1023, 1024] {
            assert_eq!(StorageRegistry::required_opener_bond(len), 1, "len {len}");
        }
        for len in [1025u64, 2047, 2048] {
            assert_eq!(StorageRegistry::required_opener_bond(len), 2, "len {len}");
        }
    }

    /// No overflow on a hostile range length.
    #[test]
    fn required_bond_saturates_instead_of_overflowing() {
        let b = StorageRegistry::required_opener_bond(u64::MAX);
        assert!(b > 0, "must not wrap to zero");
    }

    /// The gate must actually reject an underpaid challenge, and the error
    /// has to name the numbers so the caller can fix it.
    #[test]
    fn open_challenge_rejects_a_bond_below_the_range_cost() {
        let manifest = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &manifest);

        // A 64 KiB range needs 64 units; offer 1.
        let range_len = 64 * 1024u64;
        let err = reg
            .open_challenge(deal_id, 0, range_len, 100, 110, Address::from([9u8; 32]), 1)
            .expect_err("an underpaid challenge must be rejected");
        match err {
            StorageError::OpenerBondBelowRangeCost {
                range_len: rl,
                required,
                provided,
            } => {
                assert_eq!(rl, range_len);
                assert_eq!(required, 64);
                assert_eq!(provided, 1);
            }
            other => panic!("wrong error: {other:?}"),
        }
    }

    /// And it must accept the challenge once the bond covers the range,
    /// the canary that proves the gate is not simply rejecting everything.
    #[test]
    fn open_challenge_accepts_a_bond_that_covers_the_range() {
        let manifest = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &manifest);

        let range_len = 64 * 1024u64;
        let required = StorageRegistry::required_opener_bond(range_len);
        reg.open_challenge(
            deal_id,
            0,
            range_len,
            100,
            110,
            Address::from([9u8; 32]),
            required,
        )
        .expect("a fully funded challenge must be accepted");
    }

    /// A zero bond keeps its own dedicated error rather than being folded
    /// into the new one; the two are different mistakes.
    #[test]
    fn zero_bond_still_reports_zero_bond() {
        let manifest = good_manifest();
        let mut reg = StorageRegistry::new();
        let (deal_id, _) = open_one(&mut reg, &manifest);
        assert!(matches!(
            reg.open_challenge(deal_id, 0, 4096, 100, 110, Address::from([9u8; 32]), 0),
            Err(StorageError::ZeroOpenerBond)
        ));
    }

    /// Stored coding audits: who was asked, by when, and what happened.
    mod coding_audit {
        use super::*;
        use crate::storage::{encode_object, EncodedObject, ErasureScheme};

        const NOW: u64 = 1_000_000;
        const OPEN_EPOCH: u64 = 120;
        const DEADLINE: u64 = 130;

        fn op(byte: u8) -> Address {
            Address::from([byte; 32])
        }

        /// A (4,6) object with two parity shards. Parity shard 0 is held by
        /// operators 10 and 11, parity shard 1 by operator 12 alone, so the
        /// registry has a choice to make for one shard and none for the other.
        fn coded() -> (StorageRegistry, EncodedObject, ContentManifest) {
            // Not a repeating pattern: equal shards share a content id, and a
            // deal-open refuses a code word that repeats one.
            let data: Vec<u8> = (0..800u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
                .collect();
            let encoded = encode_object(&data, ErasureScheme { k: 4, n: 6 }).expect("encodes");
            let manifest = encoded.to_manifest().expect("manifest");
            let mut reg = StorageRegistry::new();
            reg.register_manifest(&manifest);
            for (shard, holder, replica) in [(4usize, 10u8, 0u8), (4, 11, 1), (5, 12, 0)] {
                reg.open_deal(
                    42,
                    &manifest,
                    manifest.shards[shard].shard_id,
                    op(holder),
                    replica,
                    100,
                    200,
                    good_econ(),
                    &params(),
                    Some(valid_merkle_proof()),
                    Some([0x42u8; 32]),
                )
                .expect("a parity shard deal opens");
            }
            (reg, encoded, manifest)
        }

        fn open(reg: &mut StorageRegistry, manifest: &ContentManifest, seed: u8) -> u64 {
            reg.open_coding_audit(&[seed; 32], manifest.manifest_id, OPEN_EPOCH, DEADLINE)
                .expect("an erasure coded object with live parity deals can be audited")
        }

        /// What an operator holding honest parity would send back: the data
        /// column, the parity byte, and the inclusion path that ties the byte
        /// to the shard's column commitment.
        fn honest(encoded: &EncodedObject, audit: &CodingAudit) -> (Vec<u8>, u8, Vec<[u8; 32]>) {
            let column = (0..encoded.scheme.k as usize)
                .map(|j| encoded.shards[j][audit.column as usize])
                .collect();
            let parity_shard =
                &encoded.shards[encoded.scheme.k as usize + audit.parity_index as usize];
            let parity = parity_shard[audit.column as usize];
            let proof = crate::storage::column_commitment::column_proof(parity_shard, audit.column)
                .expect("a real column has a proof");
            (column, parity, proof)
        }

        fn stored(reg: &StorageRegistry, id: u64) -> StoredCodingAudit {
            reg.coding_audits.get(&id).expect("audit is stored").clone()
        }

        #[test]
        fn open_stores_the_operator_the_deadline_and_the_audit() {
            let (mut reg, _, manifest) = coded();
            let before = reg.root();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            assert_eq!(rec.audit_id, id);
            assert_eq!(rec.opened_epoch, OPEN_EPOCH);
            assert_eq!(rec.deadline_epoch, DEADLINE);
            assert_eq!(rec.outcome, CodingAuditOutcome::Open);
            let deal = reg.deals.get(&rec.deal_id).expect("deal exists");
            assert_eq!(deal.operator, rec.operator);
            assert_eq!(
                deal.shard_id,
                manifest.shards[4 + rec.audit.parity_index as usize].shard_id,
                "the audited deal must hold the parity shard the audit asks about"
            );
            assert_ne!(before, reg.root(), "opening an audit must change the root");
        }

        #[test]
        fn a_replicated_object_has_nothing_to_audit() {
            let mut reg = StorageRegistry::new();
            let m = good_manifest();
            open_one(&mut reg, &m);
            let err = reg
                .open_coding_audit(&[1u8; 32], m.manifest_id, OPEN_EPOCH, DEADLINE)
                .expect_err("replicas have no parity");
            assert!(matches!(err, StorageError::NoParityToAudit { .. }));
            assert!(reg.coding_audits.is_empty());
        }

        #[test]
        fn a_deadline_not_after_the_open_epoch_is_refused() {
            let (mut reg, _, manifest) = coded();
            let err = reg
                .open_coding_audit(&[1u8; 32], manifest.manifest_id, OPEN_EPOCH, OPEN_EPOCH)
                .expect_err("zero length window");
            assert!(matches!(err, StorageError::InvalidEpochRange { .. }));
        }

        #[test]
        fn a_parity_shard_with_no_active_deal_cannot_be_audited() {
            let (mut reg, _, manifest) = coded();
            for deal in reg.deals.values_mut() {
                deal.status = DealStatus::Expired;
            }
            let err = reg
                .open_coding_audit(&[1u8; 32], manifest.manifest_id, OPEN_EPOCH, DEADLINE)
                .expect_err("nobody holds the shard");
            assert!(matches!(err, StorageError::NoActiveParityDeal { .. }));
        }

        #[test]
        fn a_forged_parity_index_is_refused_and_nothing_is_decided() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let mut forged = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &forged.audit);
            forged.audit.parity_index = 99;
            reg.coding_audits.insert(id, forged.clone());
            let root = reg.root();
            let err = reg
                .answer_coding_audit(
                    id,
                    forged.operator,
                    &column,
                    parity,
                    &proof,
                    OPEN_EPOCH,
                    NOW,
                )
                .expect_err("an index outside the scheme is not an operator failure");
            assert!(matches!(err, StorageError::NoParityToAudit { .. }));
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Open);
            assert_eq!(
                root,
                reg.root(),
                "an unanswerable audit must change nothing"
            );
            assert!(reg.operator_cooldown_until(&forged.operator, NOW).is_none());
        }

        #[test]
        fn a_correct_answer_passes_without_a_cooldown() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            let opened_root = reg.root();
            let out = reg
                .answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE, NOW)
                .expect("honest answer");
            assert_eq!(out, CodingAuditOutcome::Passed);
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Passed);
            assert!(reg.operator_cooldown_until(&rec.operator, NOW).is_none());
            assert_ne!(opened_root, reg.root(), "the result must reach the root");
        }

        #[test]
        fn a_wrong_parity_byte_fails_with_a_cooldown_and_no_slash() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            let deal_before = reg.deals.get(&rec.deal_id).cloned().unwrap();
            let opened_root = reg.root();
            let out = reg
                .answer_coding_audit(
                    id,
                    rec.operator,
                    &column,
                    parity ^ 0xFF,
                    &proof,
                    DEADLINE,
                    NOW,
                )
                .expect("a wrong answer is a recorded outcome, not an error");
            assert_eq!(out, CodingAuditOutcome::Failed);
            assert_eq!(
                reg.operator_cooldown_until(&rec.operator, NOW),
                Some(NOW + MISSED_CHALLENGE_COOLDOWN_SECS)
            );
            assert_eq!(reg.deals.get(&rec.deal_id), Some(&deal_before));
            assert!(reg.deals.get(&rec.deal_id).unwrap().is_active());
            assert_ne!(opened_root, reg.root());
        }

        #[test]
        fn a_wrong_data_column_fails_too() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 2);
            let rec = stored(&reg, id);
            let (mut column, parity, proof) = honest(&encoded, &rec.audit);
            column[0] ^= 0x01;
            let out = reg
                .answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE, NOW)
                .unwrap();
            assert_eq!(out, CodingAuditOutcome::Failed);
        }

        #[test]
        fn a_missed_audit_starts_a_cooldown_and_leaves_the_collateral() {
            let (mut reg, _, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let deals_before = reg.deals.clone();
            let opened_root = reg.root();

            assert!(
                reg.finalize_missed_coding_audits(DEADLINE, NOW).is_empty(),
                "the deadline epoch itself is still in time"
            );
            assert_eq!(reg.root(), opened_root);

            let missed = reg.finalize_missed_coding_audits(DEADLINE + 1, NOW);
            assert_eq!(missed, vec![id]);
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Missed);
            assert_eq!(
                reg.operator_cooldown_until(&rec.operator, NOW),
                Some(NOW + MISSED_CHALLENGE_COOLDOWN_SECS)
            );
            assert_eq!(reg.deals, deals_before, "no slash and no status change");
            assert_ne!(opened_root, reg.root());
            assert!(
                reg.finalize_missed_coding_audits(DEADLINE + 5, NOW)
                    .is_empty(),
                "a decided audit is not decided twice"
            );
        }

        #[test]
        fn the_three_outcomes_and_the_open_state_have_four_different_roots() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);

            let mut passed = reg.clone();
            passed
                .answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE, NOW)
                .unwrap();
            let mut failed = reg.clone();
            failed
                .answer_coding_audit(id, rec.operator, &column, parity ^ 1, &proof, DEADLINE, NOW)
                .unwrap();
            let mut missed = reg.clone();
            missed.finalize_missed_coding_audits(DEADLINE + 1, NOW);

            let roots = [reg.root(), passed.root(), failed.root(), missed.root()];
            for i in 0..roots.len() {
                for j in (i + 1)..roots.len() {
                    assert_ne!(roots[i], roots[j], "roots {i} and {j} collide");
                }
            }
        }

        #[test]
        fn a_second_answer_is_refused_whatever_the_first_one_was() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);

            // A failure cannot be repaired by answering again.
            reg.answer_coding_audit(id, rec.operator, &column, parity ^ 1, &proof, DEADLINE, NOW)
                .unwrap();
            let err = reg
                .answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE, NOW)
                .expect_err("already decided");
            assert!(matches!(err, StorageError::CodingAuditNotOpen(_)));
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Failed);

            // A pass cannot be turned into a failure either.
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            reg.answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE, NOW)
                .unwrap();
            let root = reg.root();
            assert!(reg
                .answer_coding_audit(id, rec.operator, &column, parity ^ 1, &proof, DEADLINE, NOW)
                .is_err());
            assert_eq!(root, reg.root());
        }

        #[test]
        fn a_late_answer_is_refused_and_the_audit_is_then_missed() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            let err = reg
                .answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE + 1, NOW)
                .expect_err("after the deadline");
            assert!(matches!(err, StorageError::InvalidEpochRange { .. }));
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Open);
            assert_eq!(
                reg.finalize_missed_coding_audits(DEADLINE + 1, NOW),
                vec![id]
            );
        }

        #[test]
        fn another_operator_cannot_answer_for_the_audited_one() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            let root = reg.root();
            let err = reg
                .answer_coding_audit(id, op(99), &column, parity, &proof, DEADLINE, NOW)
                .expect_err("not the audited operator");
            assert!(matches!(
                err,
                StorageError::CodingAuditWrongResponder { .. }
            ));
            assert_eq!(root, reg.root());
            assert!(reg.operator_cooldown_until(&op(99), NOW).is_none());
        }

        #[test]
        fn an_unknown_audit_id_is_refused() {
            let (mut reg, _, _) = coded();
            let err = reg
                .answer_coding_audit(7, op(10), &[0; 4], 0, &[], DEADLINE, NOW)
                .expect_err("no such audit");
            assert!(matches!(err, StorageError::UnknownCodingAudit(7)));
        }

        #[test]
        fn the_same_entropy_picks_the_same_holder_and_entropy_spreads_the_pick() {
            let (reg, _, manifest) = coded();
            let mut seen = std::collections::BTreeSet::new();
            for seed in 0..64u8 {
                let mut a = reg.clone();
                let mut b = reg.clone();
                let ia = open(&mut a, &manifest, seed);
                let ib = open(&mut b, &manifest, seed);
                assert_eq!(stored(&a, ia), stored(&b, ib), "selection must be pure");
                let rec = stored(&a, ia);
                if rec.audit.parity_index == 0 {
                    seen.insert(rec.operator);
                }
            }
            assert!(
                seen.contains(&op(10)) && seen.contains(&op(11)),
                "both holders of parity shard 0 must be reachable, got {seen:?}"
            );
        }

        fn hex(root: [u8; 32]) -> String {
            root.iter().map(|b| format!("{b:02x}")).collect()
        }

        /// Roots taken at 3dcbe16^ (before coding audits existed) for the
        /// same registry. A registry that never opened an audit must keep
        /// them byte for byte, or a chain that has no audit yet forks.
        /// `GOLDEN_CODED_ROOT` re-frozen at 1101: manifest/deal serialization
        /// grew fields after 3dcbe16 (provenance commitments), so the coded
        /// fixture's root moved while the empty root - the side that must
        /// never move - did not.
        ///
        /// `GOLDEN_CODED_ROOT` re-frozen again at 1105: the manifest now carries
        /// the column commitments of its parity shards, which enter the
        /// manifest id, and the registry root commits that id. The empty root
        /// is unchanged again - a chain that has no audit yet still forks for
        /// nobody, which is what this pair of constants exists to show.
        const GOLDEN_EMPTY_ROOT: &str =
            "7cfd92f28556b4c748d9d4ef1ca7f94e8064f72d33c3f820182eb0916b6a8ec1";
        const GOLDEN_CODED_ROOT: &str =
            "aed8cb27df930d6660f2ca390d33fca717c3b9ecb7d7598d705bfd0a29b49ae8";

        #[test]
        fn a_registry_without_audits_keeps_its_pre_audit_root() {
            assert_eq!(hex(StorageRegistry::new().root()), GOLDEN_EMPTY_ROOT);
            let (reg, _, _) = coded();
            assert_eq!(hex(reg.root()), GOLDEN_CODED_ROOT);
        }

        #[test]
        fn a_data_column_of_the_wrong_length_fails_the_audit() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 3);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            let short = &column[..column.len() - 1];
            let out = reg
                .answer_coding_audit(id, rec.operator, short, parity, &proof, DEADLINE, NOW)
                .expect("a malformed answer is a recorded outcome");
            assert_eq!(out, CodingAuditOutcome::Failed);
            assert_eq!(
                reg.operator_cooldown_until(&rec.operator, NOW),
                Some(NOW + MISSED_CHALLENGE_COOLDOWN_SECS)
            );
        }

        #[test]
        fn a_deal_with_an_open_audit_takes_no_second_one() {
            let (mut reg, _, manifest) = coded();
            // Three active parity deals, so three audits fit; every pick
            // after that lands on a deal that is already audited.
            let mut opened = Vec::new();
            for seed in 0..=255u8 {
                if opened.len() == 3 {
                    break;
                }
                if let Ok(id) =
                    reg.open_coding_audit(&[seed; 32], manifest.manifest_id, OPEN_EPOCH, DEADLINE)
                {
                    opened.push(id);
                }
            }
            assert_eq!(opened.len(), 3, "three deals, three audits");
            let deal_ids: std::collections::BTreeSet<u64> =
                opened.iter().map(|id| stored(&reg, *id).deal_id).collect();
            assert_eq!(deal_ids.len(), 3, "one open audit per deal");

            let root = reg.root();
            let next = reg.next_coding_audit_id;
            let err = reg
                .open_coding_audit(&[9u8; 32], manifest.manifest_id, OPEN_EPOCH, DEADLINE)
                .expect_err("every deal is already audited");
            assert!(matches!(err, StorageError::CodingAuditAlreadyOpen { .. }));
            assert_eq!(root, reg.root(), "a refused open changes nothing");
            assert_eq!(next, reg.next_coding_audit_id);

            // A closed audit frees its deal.
            reg.finalize_missed_coding_audits(DEADLINE + 1, NOW);
            reg.open_coding_audit(
                &[9u8; 32],
                manifest.manifest_id,
                DEADLINE + 1,
                DEADLINE + 11,
            )
            .expect("the deal is free again");
        }

        #[test]
        fn an_audit_nobody_can_answer_is_voided_without_a_cooldown() {
            // Deal no longer Active.
            let (mut reg, _, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            reg.deals.get_mut(&rec.deal_id).unwrap().status = DealStatus::Expired;
            assert_eq!(
                reg.finalize_missed_coding_audits(DEADLINE + 1, NOW),
                vec![id]
            );
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Void);
            assert!(reg.operator_cooldown_until(&rec.operator, NOW).is_none());

            // Manifest pruned.
            let (mut reg, _, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            // refuses a prune under an open audit, so the
            // gone-manifest state is entered directly, as the expiry
            // sweep leaves it.
            reg.manifests.remove(&manifest.manifest_id);
            assert_eq!(
                reg.finalize_missed_coding_audits(DEADLINE + 1, NOW),
                vec![id]
            );
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Void);
            assert!(reg.operator_cooldown_until(&rec.operator, NOW).is_none());
            assert!(reg.operator_cooldowns.is_empty());
            assert_eq!(
                reg.finalize_missed_coding_audits(DEADLINE + 5, NOW),
                Vec::<u64>::new()
            );
        }

        #[test]
        fn an_on_time_answer_to_an_unanswerable_audit_is_voided_too() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            // refuses a prune under an open audit, so the
            // gone-manifest state is entered directly, as the expiry
            // sweep leaves it.
            reg.manifests.remove(&manifest.manifest_id);
            let out = reg
                .answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE, NOW)
                .expect("nothing to check against is not the operator's failure");
            assert_eq!(out, CodingAuditOutcome::Void);
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Void);
            assert!(reg.operator_cooldowns.is_empty());
            let err = reg
                .answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE, NOW)
                .expect_err("a void audit is final");
            assert!(matches!(err, StorageError::CodingAuditNotOpen(_)));
        }

        #[test]
        fn a_late_answer_to_an_unanswerable_audit_is_refused_then_voided() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            // refuses a prune under an open audit, so the
            // gone-manifest state is entered directly, as the expiry
            // sweep leaves it.
            reg.manifests.remove(&manifest.manifest_id);
            let err = reg
                .answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE + 1, NOW)
                .expect_err("after the deadline");
            assert!(matches!(err, StorageError::InvalidEpochRange { .. }));
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Open);
            reg.finalize_missed_coding_audits(DEADLINE + 1, NOW);
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Void);
        }

        #[test]
        fn void_is_a_fifth_distinct_root() {
            let (mut reg, _, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let mut missed = reg.clone();
            missed.finalize_missed_coding_audits(DEADLINE + 1, NOW);
            let rec = stored(&reg, id);
            reg.deals.get_mut(&rec.deal_id).unwrap().status = DealStatus::Expired;
            let mut void = reg.clone();
            void.finalize_missed_coding_audits(DEADLINE + 1, NOW);
            assert_eq!(stored(&void, id).outcome, CodingAuditOutcome::Void);
            assert_eq!(stored(&missed, id).outcome, CodingAuditOutcome::Missed);
            assert_ne!(missed.root(), void.root());
        }

        #[test]
        fn finalize_missed_coding_audits_settles_overdue_open_audits_and_cooldowns() {
            let (mut reg, encoded, manifest) = coded();
            let late = open(&mut reg, &manifest, 1);
            // Three parity deals, so some later seed lands on a free one.
            let answered = (2..=255u8)
                .find_map(|seed| {
                    reg.open_coding_audit(&[seed; 32], manifest.manifest_id, OPEN_EPOCH, DEADLINE)
                        .ok()
                })
                .expect("a second deal is free");
            let late_rec = stored(&reg, late);
            let answered_rec = stored(&reg, answered);
            let (column, parity, proof) = honest(&encoded, &answered_rec.audit);
            reg.answer_coding_audit(
                answered,
                answered_rec.operator,
                &column,
                parity,
                &proof,
                DEADLINE,
                NOW,
            )
            .expect("honest answer");

            let closed = reg.finalize_missed_coding_audits(DEADLINE + 1, NOW);
            assert_eq!(closed, vec![late], "only the open overdue audit closes");
            assert_eq!(stored(&reg, late).outcome, CodingAuditOutcome::Missed);
            assert_eq!(stored(&reg, answered).outcome, CodingAuditOutcome::Passed);
            assert_eq!(
                reg.operator_cooldown_until(&late_rec.operator, NOW),
                Some(NOW + MISSED_CHALLENGE_COOLDOWN_SECS)
            );
        }

        #[test]
        fn finalize_missed_coding_audits_leaves_deadline_audits_open() {
            let (mut reg, _, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let root = reg.root();
            assert!(reg.finalize_missed_coding_audits(DEADLINE, NOW).is_empty());
            assert!(reg
                .finalize_missed_coding_audits(OPEN_EPOCH, NOW)
                .is_empty());
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Open);
            assert!(reg.operator_cooldown_until(&rec.operator, NOW).is_none());
            assert_eq!(root, reg.root(), "an audit still in time changes nothing");
        }

        #[test]
        fn an_epoch_opens_at_most_one_audit_and_skips_an_audited_manifest() {
            let (mut reg, _, manifest) = coded();
            let first = reg.open_epoch_coding_audits(&[1u8; 32], OPEN_EPOCH);
            assert_eq!(first.len(), CODING_AUDIT_OPENS_PER_EPOCH);
            let rec = stored(&reg, first[0]);
            assert_eq!(rec.audit.manifest_id, manifest.manifest_id);
            assert_eq!(
                rec.deadline_epoch,
                OPEN_EPOCH + CODING_AUDIT_ANSWER_WINDOW_EPOCHS
            );
            let root = reg.root();
            assert!(
                reg.open_epoch_coding_audits(&[2u8; 32], OPEN_EPOCH + 1)
                    .is_empty(),
                "the only manifest already has an open audit"
            );
            assert_eq!(root, reg.root());
        }

        #[test]
        fn an_epoch_open_skips_a_replicated_manifest_and_writes_nothing() {
            let mut reg = StorageRegistry::new();
            let m = good_manifest();
            open_one(&mut reg, &m);
            let root = reg.root();
            let opened = reg.open_epoch_coding_audits(&[1u8; 32], OPEN_EPOCH);
            assert!(opened.is_empty());
            assert_eq!(root, reg.root());
            assert_eq!(reg.next_coding_audit_id, 0);
        }

        #[test]
        fn a_final_audit_leaves_after_the_retention_window_and_the_root_follows() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            // The counter-only state: an audit was once opened, none is kept.
            let mut counter_only = coded().0;
            counter_only.next_coding_audit_id = 1;

            reg.answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE, NOW)
                .unwrap();
            let settled_root = reg.root();
            let window = CODING_AUDIT_RECORD_RETENTION_EPOCHS;

            assert_eq!(
                reg.sweep_settled_coding_audits(DEADLINE + window - 1),
                0,
                "one epoch early keeps the record"
            );
            assert_eq!(settled_root, reg.root());
            assert_eq!(reg.sweep_settled_coding_audits(DEADLINE + window), 1);
            assert!(reg.coding_audits.is_empty());
            assert!(reg.settled_coding_audits.is_empty());
            assert_ne!(settled_root, reg.root(), "the root follows the deletion");
            assert_eq!(counter_only.root(), reg.root());
            assert_eq!(reg.sweep_settled_coding_audits(DEADLINE + 10 * window), 0);
        }

        #[test]
        fn the_sweep_helper_honours_a_shorter_window() {
            let (mut reg, _, manifest) = coded();
            open(&mut reg, &manifest, 1);
            reg.finalize_missed_coding_audits(DEADLINE + 1, NOW);
            assert_eq!(reg.sweep_coding_audits_older_than(DEADLINE + 2, 2), 0);
            assert_eq!(reg.sweep_coding_audits_older_than(DEADLINE + 3, 2), 1);
            assert!(reg.coding_audits.is_empty());
        }

        #[test]
        fn the_retention_queue_reaches_the_root_and_the_default_window_is_the_ticket_window() {
            assert_eq!(
                CODING_AUDIT_RECORD_RETENTION_EPOCHS,
                REALLOCATION_RECORD_RETENTION_EPOCHS
            );
            let (mut reg, _, manifest) = coded();
            open(&mut reg, &manifest, 1);
            reg.finalize_missed_coding_audits(DEADLINE + 1, NOW);
            assert!(!reg.settled_coding_audits.is_empty());
            let mut no_queue = reg.clone();
            no_queue.settled_coding_audits.clear();
            assert_ne!(reg.root(), no_queue.root());
        }

        #[test]
        fn queues_that_differ_only_in_grouping_have_different_roots() {
            let (base, _, _) = coded();
            let mut one = base.clone();
            one.settled_coding_audits.insert(5, vec![7, 9, 11]);
            let mut two = base.clone();
            two.settled_coding_audits.insert(5, vec![7]);
            two.settled_coding_audits.insert(9, vec![11]);
            assert_ne!(one.root(), two.root());
            let mut three = base;
            three.settled_coding_audits.insert(5, vec![7, 9]);
            assert_ne!(one.root(), three.root());
        }

        #[test]
        fn a_queued_open_audit_survives_the_sweep() {
            let (mut reg, _, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            reg.settled_coding_audits
                .entry(DEADLINE)
                .or_default()
                .push(id);
            let window = CODING_AUDIT_RECORD_RETENTION_EPOCHS;
            assert_eq!(reg.sweep_settled_coding_audits(DEADLINE + window), 0);
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Open);
            assert!(reg.settled_coding_audits.is_empty(), "the hint is consumed");
        }

        #[test]
        fn a_deleted_manifest_alone_voids_the_audit() {
            let (mut reg, encoded, manifest) = coded();
            let id = open(&mut reg, &manifest, 1);
            let rec = stored(&reg, id);
            let (column, parity, proof) = honest(&encoded, &rec.audit);
            reg.manifests.remove(&manifest.manifest_id);
            assert!(reg.deals.get(&rec.deal_id).unwrap().is_active());

            let mut answered = reg.clone();
            let out = answered
                .answer_coding_audit(id, rec.operator, &column, parity, &proof, DEADLINE, NOW)
                .expect("nothing to check against is not the operator's failure");
            assert_eq!(out, CodingAuditOutcome::Void);

            assert_eq!(
                reg.finalize_missed_coding_audits(DEADLINE + 1, NOW),
                vec![id]
            );
            assert_eq!(stored(&reg, id).outcome, CodingAuditOutcome::Void);
            assert!(reg.operator_cooldowns.is_empty());
        }

        fn deal_of(reg: &StorageRegistry, holder: u8) -> u64 {
            reg.deals
                .values()
                .find(|deal| deal.operator == op(holder))
                .expect("holder has a deal")
                .deal_id
        }

        #[test]
        fn a_deal_that_ends_by_the_deadline_is_never_selected() {
            let (mut reg, _, manifest) = coded();
            let early = deal_of(&reg, 10);
            let late = deal_of(&reg, 11);
            reg.deals.get_mut(&early).unwrap().deal_end_epoch = DEADLINE;
            reg.deals.get_mut(&late).unwrap().deal_end_epoch = DEADLINE + 1;
            let mut picked_shard_zero = 0;
            for seed in 0..=255u8 {
                let mut trial = reg.clone();
                if let Ok(id) =
                    trial.open_coding_audit(&[seed; 32], manifest.manifest_id, OPEN_EPOCH, DEADLINE)
                {
                    let rec = stored(&trial, id);
                    assert_ne!(
                        rec.deal_id, early,
                        "seed {seed} chose a deal that ends early"
                    );
                    if rec.audit.parity_index == 0 {
                        assert_eq!(rec.deal_id, late);
                        picked_shard_zero += 1;
                    }
                }
            }
            assert!(
                picked_shard_zero > 0,
                "the late holder must stay selectable"
            );

            // No holder outlives the deadline: nothing to audit.
            reg.deals.get_mut(&late).unwrap().deal_end_epoch = DEADLINE;
            let mut shard_zero_refused = 0;
            for seed in 0..=255u8 {
                let mut trial = reg.clone();
                if let Err(StorageError::NoActiveParityDeal {
                    parity_index: 0, ..
                }) =
                    trial.open_coding_audit(&[seed; 32], manifest.manifest_id, OPEN_EPOCH, DEADLINE)
                {
                    shard_zero_refused += 1;
                }
            }
            assert!(shard_zero_refused > 0);
        }

        #[test]
        fn a_busy_holder_does_not_block_a_free_one() {
            let (mut reg, _, manifest) = coded();
            let busy = deal_of(&reg, 10);
            let free = deal_of(&reg, 11);
            // Mark the first holder of parity shard 0 as already audited.
            let mut template_reg = coded().0;
            let template_id = open(&mut template_reg, &manifest, 1);
            let mut forged = stored(&template_reg, template_id);
            forged.audit_id = 0;
            forged.deal_id = busy;
            forged.operator = op(10);
            reg.coding_audits.insert(0, forged);
            reg.next_coding_audit_id = 1;

            let mut picked_shard_zero = 0;
            for seed in 0..=255u8 {
                let mut trial = reg.clone();
                let id = trial
                    .open_coding_audit(&[seed; 32], manifest.manifest_id, OPEN_EPOCH, DEADLINE)
                    .unwrap_or_else(|err| panic!("seed {seed} refused: {err:?}"));
                let rec = stored(&trial, id);
                assert_ne!(rec.deal_id, busy);
                if rec.audit.parity_index == 0 {
                    assert_eq!(rec.deal_id, free);
                    picked_shard_zero += 1;
                }
            }
            assert!(
                picked_shard_zero > 0,
                "parity shard 0 must still be auditable"
            );
        }

        #[test]
        fn stored_audits_survive_a_bincode_round_trip() {
            let (mut reg, _, manifest) = coded();
            open(&mut reg, &manifest, 1);
            reg.finalize_missed_coding_audits(DEADLINE + 1, NOW);
            let bytes = bincode::serialize(&reg).expect("serialize");
            let back: StorageRegistry = bincode::deserialize(&bytes).expect("deserialize");
            assert_eq!(reg.root(), back.root());
        }
    }

    #[test]
    fn self_opened_or_unverifiable_challenge_never_credits_proven_read() {
        let mut reg = StorageRegistry::new();
        let m = good_manifest();
        let (deal_id, _) = open_one(&mut reg, &m);
        let deal = reg.get_deal(deal_id).expect("deal exists").clone();
        // Any account - including the operator (Invariant 3) - can open a challenge,
        // but neither a self-opened challenge nor an unverifiable answer may credit demand.
        let self_cid = reg
            .open_challenge(deal_id, 0, 4, 110, 120, operator(), 50)
            .unwrap();
        let self_ch = reg.get_challenge(self_cid).expect("self challenge").clone();
        let range_hash = ContentId([1u8; 32]);
        let self_ctx = StorageChallengeProofContext::from_registry(
            crate::core::chain_config::Network::Testnet
                .chain_id()
                .value(),
            &self_ch,
            &deal,
            operator(),
            111,
        );
        let self_real_proof = prove_storage_challenge_proof_for_isolated_air_tests(
            &self_ctx,
            &[0x42u8; 32],
            &range_hash,
        )
        .expect("isolated self-challenge STARK witness");
        let self_res = reg
            .answer_challenge_with_chain_id(
                crate::core::chain_config::Network::Testnet
                    .chain_id()
                    .value(),
                self_cid,
                range_hash,
                operator(),
                111,
                Some(&self_real_proof),
            )
            .unwrap();
        assert_eq!(self_res.outcome, ChallengeOutcome::Answered);
        assert!(
            !reg.access_events.contains_key(&m.manifest_id),
            "self-opened challenge must never credit a proven read"
        );
        assert_eq!(
            reg.verified_challenge_bytes_with_gate(deal_id, operator(), true),
            0,
            "self-opened challenge must never credit reward bytes even when proofs are checkable"
        );

        let cooldown = StorageRegistry::MIN_OPERATOR_MANIFEST_CHALLENGE_EPOCHS;
        let cid = reg
            .open_challenge(deal_id, 0, 4, 110 + cooldown, 120 + cooldown, opener(), 50)
            .unwrap();
        let res = reg.answer_challenge(
            cid,
            ContentId([1u8; 32]),
            operator(),
            115 + cooldown,
            Some(&[1u8; 16]),
        );
        let res = res.unwrap();
        assert_eq!(res.outcome, ChallengeOutcome::Answered);
        assert_eq!(res.slashed_bond, 0);
        assert!(
            !reg.access_events.contains_key(&m.manifest_id),
            "unverifiable proof must not credit a proven read"
        );
    }

    #[test]
    fn competing_manifest_and_paid_deal_cannot_hijack_owner_or_nft_burn_prune() {
        let mut reg = StorageRegistry::new();
        let alice = Address::from([0x11; 32]);
        let mallory = Address::from([0x22; 32]);
        let operator = Address::from([0x33; 32]);

        let mut alice_manifest = good_manifest();
        alice_manifest.owner = alice;
        reg.register_manifest(&alice_manifest);
        assert_eq!(reg.owner_of(&alice_manifest.manifest_id), Some(alice));
        assert!(
            !reg.can_prune_on_nft_burn(&alice_manifest.manifest_id, &alice),
            "lone manifest claim without custody deal must not authorize hard prune"
        );
        reg.record_test_custody_for_manifest(&alice_manifest, alice);
        assert!(reg.can_prune_on_nft_burn(&alice_manifest.manifest_id, &alice));

        let mut mallory_manifest = alice_manifest.clone();
        mallory_manifest.owner = mallory;
        reg.register_manifest(&mallory_manifest);

        let shard_id = alice_manifest.shards[0].shard_id;
        let deal_id = reg
            .open_deal(
                42,
                &mallory_manifest,
                shard_id,
                operator,
                1,
                10,
                20,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        reg.set_deal_payer(deal_id, mallory);

        assert_eq!(
            reg.owner_of(&alice_manifest.manifest_id),
            None,
            "a competing manifest + side deal must keep owner_of ambiguous"
        );
        assert!(!reg.can_prune_on_nft_burn(&alice_manifest.manifest_id, &mallory));
        assert!(!reg.can_prune_on_nft_burn(&alice_manifest.manifest_id, &alice));
    }

    /// A lapsed deal proves nothing, and nothing ever deletes a deal row.
    ///
    /// `has_custody_deal` used to count `DealStatus::Expired`, and `expire_deal`
    /// only flips the status while `prune_content` only flips live rows. One
    /// finished deal by a stranger therefore made `owner_of` answer `None` for
    /// the life of the chain, and every door behind `has_proven_ownership`
    /// (view grants, key rotation, burn-driven deletion, asset listing) closed
    /// for the real owner. The competing deal cannot even be challenged: a
    /// non-`Active` deal is refused by `open_challenge`.
    #[test]
    fn a_lapsed_custody_deal_stops_contesting_the_owner() {
        let mut reg = StorageRegistry::new();
        let alice = Address::from([0xA1; 32]);
        let mallory = Address::from([0xB2; 32]);
        let mut alice_manifest = good_manifest();
        // Custody does not silently rewrite a manifest claim: the recorded
        // claimant must be Alice before her paid deal can establish authority.
        alice_manifest.owner = alice;
        let manifest_id = alice_manifest.manifest_id;
        reg.register_manifest(&alice_manifest);
        reg.record_test_custody_for_manifest(&alice_manifest, alice);
        assert_eq!(reg.owner_of(&manifest_id), Some(alice));

        // Mallory registers a competing claim and backs it with a deal that
        // then lapses: the contest must end with the deal.
        let mut mallory_manifest = alice_manifest.clone();
        mallory_manifest.owner = mallory;
        reg.register_manifest(&mallory_manifest);
        let mallory_deal = reg
            .open_deal(
                4242,
                &mallory_manifest,
                alice_manifest.shards[0].shard_id,
                Address::from([0xFE; 32]),
                0,
                10,
                20,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        reg.set_deal_payer(mallory_deal, mallory);
        assert_eq!(
            reg.owner_of(&manifest_id),
            None,
            "a live competing custody deal still contests the id"
        );
        assert!(!reg.can_prune_on_nft_burn(&manifest_id, &alice));

        reg.expire_deal(mallory_deal, 21).unwrap();
        assert_eq!(
            reg.owner_of(&manifest_id),
            Some(alice),
            "a lapsed deal must not contest the id after its escrow has settled"
        );
        assert!(reg.can_prune_on_nft_burn(&manifest_id, &alice));
    }

    #[test]
    fn expired_competing_custody_deal_does_not_keep_owner_contested() {
        let mut reg = StorageRegistry::new();
        let victim = Address::from([0x41; 32]);
        let stranger = Address::from([0x42; 32]);
        let operator = Address::from([0x43; 32]);

        let mut victim_manifest = good_manifest();
        victim_manifest.owner = victim;
        let content_id = victim_manifest.manifest_id;
        reg.register_manifest(&victim_manifest);
        reg.record_test_custody_for_manifest(&victim_manifest, victim);

        let mut stranger_manifest = victim_manifest.clone();
        stranger_manifest.owner = stranger;
        reg.register_manifest(&stranger_manifest);
        let deal_id = reg
            .open_deal(
                42,
                &stranger_manifest,
                stranger_manifest.shards[0].shard_id,
                operator,
                1,
                10,
                20,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        reg.set_deal_payer(deal_id, stranger);

        assert_eq!(reg.owner_of(&content_id), None);
        assert!(reg.has_custody_deal(&content_id, &stranger));

        reg.deals.get_mut(&deal_id).unwrap().status = DealStatus::Expired;

        assert!(!reg.has_custody_deal(&content_id, &stranger));
        assert_eq!(
            reg.owner_of(&content_id),
            Some(victim),
            "expired custody is history, not continuing authority over the content id"
        );
        assert!(reg.has_proven_ownership(&content_id, &victim));
    }

    #[test]
    fn stranger_bare_scoped_confidential_commit_does_not_block_owner_prune() {
        let mut reg = StorageRegistry::new();
        let alice = Address::from([0xA1; 32]);
        let stranger = Address::from([0xB2; 32]);
        let mut alice_manifest = good_manifest();
        alice_manifest.owner = alice;
        let cid = alice_manifest.manifest_id;
        reg.register_manifest(&alice_manifest);
        reg.record_test_custody_for_manifest(&alice_manifest, alice);
        assert!(reg.can_prune_on_nft_burn(&cid, &alice));

        reg.register_confidential_commit_as(
            stranger,
            crate::storage::ConfidentialBodyCommit {
                content_id: cid,
                encryption: crate::storage::ContentEncryption::ClientSide(
                    crate::storage::ContentCipher::Aes256Gcm,
                ),
                ciphertext_root: [0x77; 32],
                proof_kind: crate::storage::ConfidentialProofKind::RetrievalChallenge,
            },
        )
        .unwrap();
        assert!(
            reg.can_prune_on_nft_burn(&cid, &alice),
            "inert third-party scoped commit without claim or custody deal must not block owner prune"
        );

        // A competing manifest claim costs one transaction: `manifest_id` is
        // content-addressed and excludes `owner`, so the stranger can copy the
        // manifest and record its own claim, which the registry keeps rather
        // than refuses. Paired with the scoped commit above, that used to be
        // enough to veto the owner's burn prune for good at no capital cost.
        let mut stranger_manifest = good_manifest();
        stranger_manifest.owner = stranger;
        assert_eq!(stranger_manifest.manifest_id, cid);
        reg.register_manifest(&stranger_manifest);
        assert!(
            reg.has_manifest_claim(&cid, &stranger),
            "the free duplicate claim is recorded"
        );
        assert!(
            reg.can_prune_on_nft_burn(&cid, &alice),
            "a free duplicate manifest claim plus a scoped commit must not veto the owner's prune"
        );
    }

    #[test]
    fn stranger_free_self_host_policy_does_not_veto_owner_prune() {
        let mut reg = StorageRegistry::new();
        let alice = Address::from([0xA2; 32]);
        let stranger = Address::from([0xB3; 32]);
        let mut alice_manifest = good_manifest();
        alice_manifest.owner = alice;
        let cid = alice_manifest.manifest_id;
        let shard_id = alice_manifest.shards[0].shard_id;
        reg.register_manifest(&alice_manifest);
        reg.record_test_custody_for_manifest(&alice_manifest, alice);
        assert!(reg.can_prune_on_nft_burn(&cid, &alice));

        let mut stranger_manifest = alice_manifest.clone();
        stranger_manifest.owner = stranger;
        reg.register_manifest(&stranger_manifest);
        let stranger_profile = crate::storage::MobileSelfProfile {
            owner: stranger,
            device_commitment: [0x51; 32],
            availability: crate::storage::MobileAvailabilityClass::AlwaysOnReplica,
            max_storage_bytes: 1_000_000,
            metered_network_ok: true,
            battery_saver_aware: true,
            last_seen_block: 1,
        };
        reg.declare_self_host_policy(
            cid,
            crate::storage::MobileSelfContentPolicy {
                content_id: shard_id,
                owner: stranger,
                critical: false,
                self_host_allowed: false,
                required_paid_replicas: 3,
            },
            &stranger_profile,
        )
        .unwrap();

        assert!(
            reg.can_prune_on_nft_burn(&cid, &alice),
            "a free self-host policy without custody must not veto the owner's prune"
        );
        let (_pruned, _bonds) = reg.prune_content(&cid, 10);
        assert!(
            reg.scoped_self_host_policies.is_empty(),
            "pruning clears orphaned scoped self-host policies for the pruned manifest"
        );
    }

    #[test]
    fn self_operated_zero_fee_deal_does_not_forge_custody_or_contest_owner() {
        let mut reg = StorageRegistry::new();
        let alice = Address::from([0xA3; 32]);
        let attacker = Address::from([0xB4; 32]);
        let mut alice_manifest = good_manifest();
        alice_manifest.owner = alice;
        let cid = alice_manifest.manifest_id;
        let shard_id = alice_manifest.shards[0].shard_id;
        reg.register_manifest(&alice_manifest);
        reg.record_test_custody_for_manifest(&alice_manifest, alice);
        assert_eq!(reg.owner_of(&cid), Some(alice));
        assert!(reg.has_proven_ownership(&cid, &alice));

        let mut attacker_manifest = alice_manifest.clone();
        attacker_manifest.owner = attacker;
        reg.register_manifest(&attacker_manifest);
        let zero_fee_self_econ = StorageEconomicsParams {
            operator_bond: params().min_operator_bond,
            fee_per_byte_epoch: 0,
        };
        let forged_deal = reg
            .open_deal(
                42,
                &attacker_manifest,
                shard_id,
                attacker,
                1,
                10,
                20,
                zero_fee_self_econ,
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        reg.set_deal_payer(forged_deal, attacker);

        assert!(
            !reg.has_custody_deal(&cid, &attacker),
            "a self-operated zero-fee deal is not independent custody"
        );
        assert_eq!(
            reg.owner_of(&cid),
            Some(alice),
            "a self-operated zero-fee deal must not contest the custody-proven owner"
        );
        assert!(
            reg.has_proven_ownership(&cid, &alice),
            "a stranger's self-operated zero-fee deal must not freeze proven ownership"
        );
        assert!(
            reg.can_prune_on_nft_burn(&cid, &alice),
            "a stranger's self-operated zero-fee deal must not veto owner prune"
        );
    }

    #[test]
    fn repair_placement_uses_failed_deal_payer_policy_not_first_registrant() {
        let mut reg = StorageRegistry::new();
        let squatter = Address::from([0xE1; 32]);
        let real_owner = Address::from([0xE2; 32]);
        let initial_op = Address::from([0xE3; 32]);
        let mobile_rep = Address::from([0xE4; 32]);
        let opener_addr = Address::from([0xE5; 32]);

        let mut squatter_manifest = good_manifest();
        squatter_manifest.owner = squatter;
        let cid = squatter_manifest.manifest_id;
        let shard_id = squatter_manifest.shards[0].shard_id;

        // First registrant is the squatter; its copy sits in `reg.manifests`.
        reg.register_manifest(&squatter_manifest);
        let mut owner_manifest = squatter_manifest.clone();
        owner_manifest.owner = real_owner;
        reg.register_manifest(&owner_manifest);

        // Squatter permits mobile placement; real owner forbids mobile placement.
        let squatter_profile = crate::storage::MobileSelfProfile {
            owner: squatter,
            device_commitment: [0x61; 32],
            availability: crate::storage::MobileAvailabilityClass::AlwaysOnReplica,
            max_storage_bytes: 1_000_000,
            metered_network_ok: true,
            battery_saver_aware: true,
            last_seen_block: 1,
        };
        let real_owner_profile = crate::storage::MobileSelfProfile {
            owner: real_owner,
            device_commitment: [0x62; 32],
            availability: crate::storage::MobileAvailabilityClass::AlwaysOnReplica,
            max_storage_bytes: 1_000_000,
            metered_network_ok: true,
            battery_saver_aware: true,
            last_seen_block: 1,
        };
        reg.declare_self_host_policy(
            cid,
            crate::storage::MobileSelfContentPolicy {
                content_id: shard_id,
                owner: squatter,
                critical: false,
                self_host_allowed: true,
                required_paid_replicas: 0,
            },
            &squatter_profile,
        )
        .unwrap();
        reg.declare_self_host_policy(
            cid,
            crate::storage::MobileSelfContentPolicy {
                content_id: shard_id,
                owner: real_owner,
                critical: false,
                self_host_allowed: false,
                required_paid_replicas: 2,
            },
            &real_owner_profile,
        )
        .unwrap();

        let failed_deal = reg
            .open_deal(
                42,
                &owner_manifest,
                shard_id,
                initial_op,
                1,
                10,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap();
        reg.set_deal_payer(failed_deal, real_owner);

        let challenge_id = reg
            .open_challenge(failed_deal, 0, 4, 20, 30, opener_addr, 50)
            .unwrap();
        reg.finalize_missed_challenge(challenge_id, 40).unwrap();
        let ticket_id = reg.all_reallocation_tickets()[0].ticket_id;

        reg.set_operator_class(mobile_rep, OperatorClass::Mobile);
        let err = reg
            .accept_reallocation_ticket(
                ticket_id,
                mobile_rep,
                41,
                200,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .unwrap_err();
        assert!(
            matches!(err, StorageError::SelfHostRefusedByPolicy { .. }),
            "repair placement must enforce the failed-deal payer's policy, got {err:?}"
        );
    }
}

#[cfg(test)]
mod demand_driven_replication_tests {
    use super::*;
    use crate::storage::generated::{ContentSource, GeneratedSpec, GeneratorId};

    /// A recipe-born object that has never been read keeps its discount.
    ///
    /// The ABSENCE of demand is not a durability decision; the floor comes
    /// from the regime and demand only pushes upwards.
    #[test]
    fn an_unread_generated_object_keeps_its_discount() {
        let (reg, manifest_id) = generated_registry();
        assert_eq!(reg.required_replicas_for(&manifest_id), 1);
        assert_eq!(reg.required_replicas_with_demand(&manifest_id, 0), 1);
        // The same at a much later epoch: zero reads is zero demand.
        assert_eq!(reg.required_replicas_with_demand(&manifest_id, 10_000), 1);
    }

    /// Proven reads claw the discount back.
    ///
    /// One replica means the object cannot be read the moment the operator
    /// holding that replica falls. The discount was given for durability;
    /// popularity takes it back.
    #[test]
    fn proven_reads_claw_the_discount_back() {
        let (mut reg, manifest_id) = generated_registry();
        // Reads below one step do not change the target.
        for _ in 0..7 {
            reg.record_proven_read(manifest_id, 5);
        }
        assert_eq!(
            reg.required_replicas_with_demand(&manifest_id, 5),
            1,
            "demand below the threshold does not break the discount"
        );
        // Crossing one step adds one more replica.
        reg.record_proven_read(manifest_id, 5);
        assert_eq!(reg.required_replicas_with_demand(&manifest_id, 5), 2);
        // Two steps: the full target.
        for _ in 0..8 {
            reg.record_proven_read(manifest_id, 5);
        }
        assert_eq!(
            reg.required_replicas_with_demand(&manifest_id, 5),
            STORAGE_REPLICATION_TARGET
        );
        // It cannot exceed the ceiling.
        for _ in 0..500 {
            reg.record_proven_read(manifest_id, 5);
        }
        assert_eq!(
            reg.required_replicas_with_demand(&manifest_id, 5),
            STORAGE_REPLICATION_TARGET,
            "demand cannot push the target above the ceiling"
        );
    }

    /// Demand is forgotten. An object that was once popular does not hold
    /// three replicas forever; once reading stops the estimate decays with the
    /// half-life.
    #[test]
    fn demand_decays_when_reading_stops() {
        let (mut reg, manifest_id) = generated_registry();
        for _ in 0..16 {
            reg.record_proven_read(manifest_id, 5);
        }
        assert_eq!(
            reg.required_replicas_with_demand(&manifest_id, 5),
            STORAGE_REPLICATION_TARGET
        );
        let half_life = crate::storage::living_threshold::ACCESS_HALF_LIFE_EPOCHS;
        // After one half-life 16 -> 8: still above one step.
        assert_eq!(
            reg.required_replicas_with_demand(&manifest_id, 5 + half_life),
            2
        );
        // After three half-lives 16 -> 2: below the step, the discount is
        // back.
        assert_eq!(
            reg.required_replicas_with_demand(&manifest_id, 5 + 3 * half_life),
            1
        );
    }

    /// Reads in the same epoch collapse into one entry.
    ///
    /// Otherwise the ledger of a heavily read object would grow with the read
    /// count, and this ledger lives in chain state.
    #[test]
    fn reads_in_one_epoch_collapse_into_one_entry() {
        let (mut reg, manifest_id) = generated_registry();
        for _ in 0..1000 {
            reg.record_proven_read(manifest_id, 7);
        }
        let events = reg
            .access_events
            .get(&manifest_id)
            .expect("there must be a read record");
        assert_eq!(events.len(), 1, "a thousand reads, one entry");
        assert_eq!(events[0].count, 1000);
    }

    /// Content already at the full target is at the ceiling: demand changes
    /// nothing and is not computed for nothing.
    #[test]
    fn stored_content_is_already_at_the_ceiling() {
        let mut reg = StorageRegistry::new();
        let bytes = b"ordinary stored content".to_vec();
        let manifest =
            ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32).expect("manifest");
        reg.register_manifest(&manifest);
        for _ in 0..100 {
            reg.record_proven_read(manifest.manifest_id, 1);
        }
        assert_eq!(
            reg.required_replicas_with_demand(&manifest.manifest_id, 1),
            STORAGE_REPLICATION_TARGET
        );
    }

    /// Unregistered content is fail-closed: no discount for what we do not know.
    #[test]
    fn an_unknown_object_gets_the_full_target() {
        let reg = StorageRegistry::new();
        let unknown = ContentId([42u8; 32]);
        assert_eq!(
            reg.required_replicas_with_demand(&unknown, 99),
            STORAGE_REPLICATION_TARGET
        );
    }

    /// A late event never leaves the ledger unordered.
    ///
    /// `AccessEstimate::from_events` refuses unordered input; this test shows
    /// that the input it would refuse never forms in the first place.
    #[test]
    fn a_late_event_never_breaks_the_ordering() {
        let (mut reg, manifest_id) = generated_registry();
        reg.record_proven_read(manifest_id, 100);
        reg.record_proven_read(manifest_id, 50);
        let events = reg
            .access_events
            .get(&manifest_id)
            .expect("there must be a read record");
        assert!(
            events.windows(2).all(|w| w[0].epoch <= w[1].epoch),
            "the ledger is always ordered by epoch"
        );
        assert_eq!(events.len(), 1, "a late event folds into the newest");
        assert_eq!(
            events[0].count, 2,
            "a late event is not lost, it is counted"
        );
    }

    /// Whether a shard counts as under-replicated follows demand.
    #[test]
    fn the_shard_view_follows_demand() {
        let (mut reg, manifest_id) = generated_registry();
        let manifest = reg.get_manifest(&manifest_id).expect("manifest").clone();
        let shard_id = manifest.shards.first().expect("shard").shard_id;
        reg.deals_by_shard
            .entry((manifest_id, shard_id))
            .or_default();
        // Not even one replica but the target is 1: this shard counts as short.
        assert_eq!(reg.under_replicated_shards(0).len(), 1);
        // When demand raises the target to 3 it is still short, but the
        // target really did change.
        for _ in 0..16 {
            reg.record_proven_read(manifest_id, 0);
        }
        assert_eq!(
            reg.required_replicas_with_demand(&manifest_id, 0),
            STORAGE_REPLICATION_TARGET
        );
        assert_eq!(reg.under_replicated_shards(0).len(), 1);
    }

    #[test]
    fn three_manifest_cannot_open_a_storage_deal() {
        use crate::core::address::Address;
        use crate::domain::storage_params::StorageDomainParams;
        use crate::storage::generated::{
            generate_content, BudStorageEdition, ContentSource, GeneratedSpec, GeneratorId,
        };

        fn operator() -> Address {
            Address::from([7u8; 32])
        }
        fn params() -> StorageDomainParams {
            StorageDomainParams {
                chunk_size: 256,
                max_committed_chunks: 1000,
                challenge_interval: 10,
                min_operator_bond: 1_000_000,
                require_merkle_proof: false,
            }
        }
        fn good_econ() -> StorageEconomicsParams {
            StorageEconomicsParams {
                operator_bond: 5_000_000,
                fee_per_byte_epoch: 100,
            }
        }
        fn valid_merkle_proof() -> Vec<u8> {
            let envelope = bud_proof::ProofEnvelope {
                proof_format_version: 1,
                backend: "test-backend".to_string(),
                p3_version: "0.6".to_string(),
                fri_params_id: "test-fri".to_string(),
                public_inputs_hash: [0x42u8; 32],
                proof_bytes: vec![0xABu8; 96],
                degree_bits: 8,
            };
            bincode::serialize(&envelope).expect("test envelope serialize")
        }

        let spec = GeneratedSpec {
            generator: GeneratorId::Avatar,
            seed: [2u8; 32],
            output_len: 32 * 32,
            step_budget: 8_000,
        };
        let bytes = generate_content(&spec).expect("gen");
        let shard_id = {
            let manifest =
                ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32).expect("m");
            manifest.shards.first().expect("shard").shard_id
        };
        let manifest = ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32)
            .expect("m")
            .with_source(ContentSource::Generated(spec))
            .with_edition(BudStorageEdition::Three);
        let mut reg = StorageRegistry::new();
        reg.register_manifest_with_source(&manifest)
            .expect("three recipe may register");
        let err = reg
            .open_deal(
                42,
                &manifest,
                shard_id,
                operator(),
                0,
                10,
                20,
                good_econ(),
                &params(),
                Some(valid_merkle_proof()),
                Some([0x42u8; 32]),
            )
            .expect_err("Three must not open a deal");
        assert!(
            matches!(err, StorageError::InvalidManifest { .. }),
            "got {err:?}"
        );
    }

    #[cfg(feature = "wallet-ml-dsa")]
    #[test]
    fn confidential_commit_refuses_three_edition_manifest() {
        use crate::crypto::primitives::WalletKeyPair;
        use crate::storage::generated::{
            generate_content, BudStorageEdition, ContentSource, GeneratedSpec, GeneratorId,
        };
        use crate::storage::{
            ConfidentialBodyCommit, ConfidentialProofKind, ContentCipher, ContentEncryption,
        };

        let spec = GeneratedSpec {
            generator: GeneratorId::Avatar,
            seed: [1u8; 32],
            output_len: 32 * 32,
            step_budget: 8_000,
        };
        let bytes = generate_content(&spec).expect("gen");
        let manifest = ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32)
            .expect("m")
            .with_source(ContentSource::Generated(spec))
            .with_edition(BudStorageEdition::Three);
        let mut reg = StorageRegistry::new();
        reg.register_manifest_with_source(&manifest)
            .expect("three recipe registers");
        let commit = ConfidentialBodyCommit::new(
            manifest.manifest_id,
            ContentEncryption::ClientSide(ContentCipher::Aes256Gcm),
            [9u8; 32],
            ConfidentialProofKind::ZkStorageProof,
        )
        .expect("client-side ok");
        // Signed by a real key, so the refusal that follows is the edition rule
        // and not a missing authorisation.
        let kp = WalletKeyPair::generate();
        let owner = kp.address();
        let digest = crate::storage::confidential_commit_digest(&commit, &owner);
        let auth = crate::storage::GrantAuthorization {
            owner_key: kp.public_key_bytes(),
            signature: kp.sign(crate::crypto::ctx::STORAGE_V2, &digest).to_vec(),
        };
        let err = reg
            .register_confidential_commit(commit, &auth)
            .expect_err("Three must not take a body commit");
        assert!(err.contains("Three") || err.contains("recipe"), "got {err}");
    }

    #[cfg(feature = "wallet-ml-dsa")]
    #[test]
    fn confidential_commit_accepts_classic_encrypted_body() {
        use crate::crypto::primitives::WalletKeyPair;
        use crate::storage::{
            ConfidentialBodyCommit, ConfidentialProofKind, ContentCipher, ContentEncryption,
        };

        let kp = WalletKeyPair::generate();
        let owner = kp.address();
        let mut m = ContentManifest::from_bytes_sliced(b"classic private body bytes!!", 8).unwrap();
        m.owner = owner;
        let mut reg = StorageRegistry::new();
        reg.register_manifest(&m);
        let commit = ConfidentialBodyCommit::new(
            m.manifest_id,
            ContentEncryption::ClientSide(ContentCipher::Aes256Gcm),
            [4u8; 32],
            ConfidentialProofKind::HybridZkTee,
        )
        .unwrap();
        let digest = crate::storage::confidential_commit_digest(&commit, &owner);
        let auth = crate::storage::GrantAuthorization {
            owner_key: kp.public_key_bytes(),
            signature: kp.sign(crate::crypto::ctx::STORAGE_V2, &digest).to_vec(),
        };
        let c = reg.register_confidential_commit(commit, &auth).unwrap();
        assert_eq!(c.len(), 32);
        assert!(reg.get_confidential_commit(&m.manifest_id).is_some());
        // The commit is worthless without a recorded owner: whoever signs a
        // grant later is checked against this address, so a commit that named
        // nobody could be opened by anybody's word. `owner_of` answers the
        // manifest first, so the address the commit was registered under is
        // measured where it is recorded.
        assert_eq!(
            reg.confidential_owners.get(&m.manifest_id).copied(),
            Some(owner),
            "the commit must be recorded under the address that signed it"
        );
    }

    #[test]
    fn canonical_manifest_owner_overrides_front_run_confidential_commit_without_leaking_manifest_claim(
    ) {
        use crate::storage::{
            ConfidentialBodyCommit, ConfidentialProofKind, ContentCipher, ContentEncryption,
        };

        let owner = Address::from([0x11; 32]);
        let squatter = Address::from([0x22; 32]);
        let mut m = ContentManifest::from_bytes_sliced(b"front-run private body bytes", 8).unwrap();
        m.owner = owner;
        let commit = ConfidentialBodyCommit::new(
            m.manifest_id,
            ContentEncryption::ClientSide(ContentCipher::Aes256Gcm),
            [7u8; 32],
            ConfidentialProofKind::HybridZkTee,
        )
        .unwrap();

        let mut reg = StorageRegistry::new();
        // Squatter replays the confidential commit before the manifest lands:
        // neither `owner_of` nor `has_manifest_claim` may grant manifest authority.
        reg.register_confidential_commit_as(squatter, commit.clone())
            .unwrap();
        assert_eq!(reg.owner_of(&m.manifest_id), None);
        assert!(!reg.has_manifest_claim(&m.manifest_id, &squatter));

        // Canonical manifest owner registers the manifest and commits the body:
        // the squatter's front-run collision cannot block the canonical owner.
        reg.register_manifest(&m);
        assert_eq!(reg.owner_of(&m.manifest_id), Some(owner));
        reg.register_confidential_commit_as(owner, commit).unwrap();
        assert_eq!(
            reg.confidential_owners.get(&m.manifest_id).copied(),
            Some(owner)
        );
    }

    /// Without the ML-DSA verifier nothing can prove an authorisation, so a
    /// commit is refused rather than registered on trust. The gate must fail
    /// closed: a build that cannot check signatures must not accept any.
    #[cfg(not(feature = "wallet-ml-dsa"))]
    #[test]
    fn confidential_commit_fails_closed_without_a_verifier() {
        use crate::storage::{
            ConfidentialBodyCommit, ConfidentialProofKind, ContentCipher, ContentEncryption,
        };

        let m = ContentManifest::from_bytes_sliced(b"classic private body bytes!!", 8).unwrap();
        let mut reg = StorageRegistry::new();
        reg.register_manifest(&m);
        let commit = ConfidentialBodyCommit::new(
            m.manifest_id,
            ContentEncryption::ClientSide(ContentCipher::Aes256Gcm),
            [4u8; 32],
            ConfidentialProofKind::HybridZkTee,
        )
        .unwrap();
        let auth = crate::storage::GrantAuthorization {
            owner_key: [9u8; crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN],
            signature: vec![1, 2, 3, 4],
        };
        let err = reg
            .register_confidential_commit(commit, &auth)
            .expect_err("a build without a verifier must register nothing");
        assert!(
            err.contains("authorization"),
            "the refusal must name the authorisation, got {err}"
        );
        assert!(reg.get_confidential_commit(&m.manifest_id).is_none());
    }

    /// A slot the object lost, not a slot it never had.
    ///
    /// One live replica of three, with two matured-and-lapsed deals behind it:
    /// the lapsed slots are free, and each must get a replacement ticket. This
    /// is the difference between a repair band that logs and one that acts.
    #[test]
    fn a_free_slot_gets_a_replacement_ticket() {
        let mut reg = StorageRegistry::new();
        let bytes = b"content with a lost replica".to_vec();
        let manifest =
            ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32).expect("manifest");
        reg.register_manifest(&manifest);
        let manifest_id = manifest.manifest_id;
        let shard_id = manifest.shards.first().expect("shard").shard_id;
        reg.insert_test_deal(1, manifest_id, shard_id, 0, DealStatus::Active);
        reg.insert_test_deal(2, manifest_id, shard_id, 1, DealStatus::Expired);
        reg.insert_test_deal(3, manifest_id, shard_id, 2, DealStatus::Expired);
        assert_eq!(reg.under_replicated_shards(0).len(), 1);
        assert_eq!(
            reg.open_repair_tickets_for_free_slots(0),
            2,
            "both lapsed slots must be offered"
        );
        assert_eq!(reg.reallocation_ticket_count(), 2);
    }

    /// A slashed deal's slot is the slash path's business.
    ///
    /// The slash path already opened the ticket and it records who to bar; a
    /// ticket opened here would carry no barred operator and hand the slot back
    /// to the one that just lost its bond.
    #[test]
    fn a_slashed_slot_is_left_to_the_slash_path() {
        let mut reg = StorageRegistry::new();
        let bytes = b"content with a slashed replica".to_vec();
        let manifest =
            ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32).expect("manifest");
        reg.register_manifest(&manifest);
        let manifest_id = manifest.manifest_id;
        let shard_id = manifest.shards.first().expect("shard").shard_id;
        reg.insert_test_deal(1, manifest_id, shard_id, 0, DealStatus::Active);
        reg.insert_test_deal(2, manifest_id, shard_id, 1, DealStatus::Expired);
        reg.insert_test_deal(3, manifest_id, shard_id, 2, DealStatus::Slashed);
        assert_eq!(
            reg.open_repair_tickets_for_free_slots(0),
            1,
            "only the lapsed slot is ours to reopen"
        );
    }

    /// The stated limit of this path, pinned so it cannot be mistaken for a
    /// silent drop: a shard whose every past replica is still active has no
    /// free slot, so nothing is offered. Growing the count from one to three
    /// with no deal ever lost is replication, not reallocation.
    #[test]
    fn an_object_that_lost_nothing_gets_no_ticket() {
        let mut reg = StorageRegistry::new();
        let bytes = b"content at one replica".to_vec();
        let manifest =
            ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32).expect("manifest");
        reg.register_manifest(&manifest);
        let manifest_id = manifest.manifest_id;
        let shard_id = manifest.shards.first().expect("shard").shard_id;
        reg.insert_test_deal(1, manifest_id, shard_id, 0, DealStatus::Active);
        assert_eq!(reg.under_replicated_shards(0).len(), 1);
        assert_eq!(reg.open_repair_tickets_for_free_slots(0), 0);
        assert_eq!(reg.reallocation_ticket_count(), 0);
    }

    /// The band is re-measured every epoch, so this must be safe to call on
    /// every tick. `open_expiry_reallocation` dedupes by `failed_deal_id`; the
    /// second pass must find nothing left to open, and must not stack tickets.
    #[test]
    fn the_sweep_is_idempotent() {
        let mut reg = StorageRegistry::new();
        let bytes = b"content swept twice".to_vec();
        let manifest =
            ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32).expect("manifest");
        reg.register_manifest(&manifest);
        let manifest_id = manifest.manifest_id;
        let shard_id = manifest.shards.first().expect("shard").shard_id;
        reg.insert_test_deal(1, manifest_id, shard_id, 0, DealStatus::Active);
        reg.insert_test_deal(2, manifest_id, shard_id, 1, DealStatus::Expired);
        assert_eq!(reg.open_repair_tickets_for_free_slots(0), 1);
        assert_eq!(
            reg.open_repair_tickets_for_free_slots(1),
            0,
            "a sweep that reopens what it already opened pays twice for one slot"
        );
        assert_eq!(reg.reallocation_ticket_count(), 1);
    }

    /// A healthy object is not a candidate, and must not be touched at all.
    #[test]
    fn an_object_at_its_target_is_not_a_repair_candidate() {
        let mut reg = StorageRegistry::new();
        let bytes = b"well replicated content".to_vec();
        let manifest =
            ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32).expect("manifest");
        reg.register_manifest(&manifest);
        let manifest_id = manifest.manifest_id;
        let shard_id = manifest.shards.first().expect("shard").shard_id;
        for slot in 0..3u8 {
            reg.insert_test_deal(
                10 + u64::from(slot),
                manifest_id,
                shard_id,
                slot,
                DealStatus::Active,
            );
        }
        assert!(reg.under_replicated_shards(0).is_empty());
        assert_eq!(reg.open_repair_tickets_for_free_slots(0), 0);
    }

    /// Test-only deal construction. The registry keeps its deal maps private,
    /// and this band is about the *relationship* between the two maps, so the
    /// fixture lives next to the invariant instead of being a second copy of
    /// the fields somewhere else.
    impl StorageRegistry {
        fn insert_test_deal(
            &mut self,
            deal_id: u64,
            manifest_id: ContentId,
            shard_id: ContentId,
            replica_index: u8,
            status: DealStatus,
        ) {
            let deal = StorageDeal {
                deal_id,
                domain_id: 0,
                manifest_id,
                shard_id,
                operator: Address::zero(),
                economics: StorageEconomicsParams {
                    operator_bond: 1_000,
                    fee_per_byte_epoch: 1,
                },
                shard_bytes: 1_024,
                replica_index,
                deal_start_epoch: 0,
                deal_end_epoch: if status == DealStatus::Active { 999 } else { 5 },
                status,
                merkle_proof: None,
                storage_root: None,
                merkle_depth: 64,
                payer: None,
            };
            self.deals.insert(deal_id, deal);
            self.deals_by_shard
                .entry((manifest_id, shard_id))
                .or_default()
                .push(deal_id);
        }
    }

    fn generated_registry() -> (StorageRegistry, ContentId) {
        let spec = GeneratedSpec {
            generator: GeneratorId::Avatar,
            seed: [3u8; 32],
            output_len: 32 * 32,
            step_budget: 8_000,
        };
        let bytes = crate::storage::generated::generate_content(&spec).expect("generation");
        let manifest = ContentManifest::from_bytes_sliced(&bytes, bytes.len() as u32)
            .expect("manifest")
            .with_source(ContentSource::Generated(spec));
        let mut reg = StorageRegistry::new();
        reg.register_manifest_with_source(&manifest)
            .expect("a correct recipe must be accepted");
        let id = manifest.manifest_id;
        (reg, id)
    }

    #[test]
    fn failed_deal_reallocation_index_deduplicates_rehydrates_and_sweeps() {
        let mut reg = StorageRegistry::new();
        let manifest = ContentManifest::from_bytes_sliced(b"indexed-reallocation-proof!!", 16)
            .expect("manifest");
        let manifest_id = manifest.manifest_id;
        let shard_id = manifest.shards[0].shard_id;
        reg.register_manifest(&manifest);
        reg.insert_test_deal(7, manifest_id, shard_id, 0, DealStatus::Slashed);

        let first = reg.open_slash_reallocation(7, 5).expect("opens ticket");
        assert!(reg.failed_deal_reallocations.contains(&7));
        assert_eq!(
            reg.open_slash_reallocation(7, 6),
            None,
            "O(log N) index rejects duplicate FailedDeal ticket"
        );

        // Simulate a pre-index deserialized snapshot with an empty index set.
        reg.failed_deal_reallocations.clear();
        assert_eq!(reg.open_slash_reallocation(7, 7), None);
        assert!(reg.failed_deal_reallocations.contains(&7));

        // Sweeping the settled ticket removes the index entry cleanly.
        reg.reallocations.get_mut(&first).unwrap().status = ReallocationStatus::ActiveReplacement;
        reg.settled_tickets.entry(10).or_default().push(first);
        assert_eq!(
            reg.sweep_settled_reallocations(10 + super::REALLOCATION_RECORD_RETENTION_EPOCHS),
            1
        );
        assert!(!reg.failed_deal_reallocations.contains(&7));
    }
}
