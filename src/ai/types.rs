//! Canonical AI inference layer types.
//!
//! Provides deterministic model registry specifications, bounded execution reference
//! Payloads, attestation request/result primitives, and consensus agreement outcomes.
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::core::address::Address;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum allowed byte size for `input_ref` or `output_ref` payloads (`64 KiB`).
/// Prevents state/mempool/snapshot `DoS` vectors via oversize inference references.
pub const MAX_INFERENCE_REF_BYTES: usize = 65_536;

/// Highest whitelisted execution class id (1 = `FixedPointMlpV1`, 0 = none).
const MAX_EXECUTION_CLASS: u8 = 1;

/// Basis of the fixed-point reputation scores: one unit of trust is
/// `10_000` permyriad (basis points).  / .
///
/// The scores used to exist only as `f64`, and the registry sorted on them.
/// A float is not a safe ordering key: the last bit depends on how the node
/// was built, and `partial_cmp` turns a `NaN` into `Equal`, which silently
/// reorders a ranking. The integer score is now the ordering key and the
/// value that crosses the actor/RPC boundary; the `f64` stays as a display
/// column derived from the same counters.
pub const TRUST_SCORE_BASIS_POINTS: u64 = 10_000;

/// Equivocation penalty per event, in permyriad of the score.
/// Mirrors the `0.1` and `0.15` factors the display scores use.
const VERIFIER_EQUIVOCATION_PENALTY_PERMYRIAD: u64 = 1_000;
const AGENT_EQUIVOCATION_PENALTY_PERMYRIAD: u64 = 1_500;

/// Trust weights: 40% payment reliability, 60% inference quality.
const PAYMENT_WEIGHT_PERMYRIAD: u64 = 4_000;
const INFERENCE_WEIGHT_PERMYRIAD: u64 = 6_000;

/// `numerator / denominator` in permyriad, truncated toward zero.
///
/// Widens to `u128` before multiplying: the counters are `u64` and reach
/// `u64::MAX` in a long-lived registry, so `counter * 10_000` overflows in
/// `u64` ('s arithmetic leg). A ratio above one saturates at the basis
/// instead of wrapping, which keeps the score total over every counter pair.
fn permyriad_of_ratio(numerator: u64, denominator: u64) -> u64 {
    if denominator == 0 {
        return 0;
    }
    let scaled =
        u128::from(numerator) * u128::from(TRUST_SCORE_BASIS_POINTS) / u128::from(denominator);
    let capped = scaled.min(u128::from(TRUST_SCORE_BASIS_POINTS));
    u64::try_from(capped).unwrap_or(TRUST_SCORE_BASIS_POINTS)
}

/// Applies a permyriad factor to a permyriad score, truncating toward zero.
fn permyriad_scale(value: u64, factor_permyriad: u64) -> u64 {
    let scaled =
        u128::from(value) * u128::from(factor_permyriad) / u128::from(TRUST_SCORE_BASIS_POINTS);
    let capped = scaled.min(u128::from(TRUST_SCORE_BASIS_POINTS));
    u64::try_from(capped).unwrap_or(TRUST_SCORE_BASIS_POINTS)
}

/// Most verifiers a model may require for one request. A larger quorum could
/// never be met and would keep every request pending until its deadline.
const MAX_MODEL_VERIFIER_COUNT: u32 = 64;

/// Domain-separated AI Model Identifier (`[u8; 32]`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub struct AiModelId(pub [u8; 32]);

impl AiModelId {
    #[must_use]
    pub const fn new(id: [u8; 32]) -> Self {
        Self(id)
    }

    /// Compute canonical model id given owner address and model hash/preimage bytes.
    #[must_use]
    pub fn of(owner: &Address, model_hash: &[u8; 32], version: u32) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_MODEL_V1");
        hasher.update(owner.as_bytes());
        hasher.update(model_hash);
        hasher.update(version.to_le_bytes());
        Self(hasher.finalize().into())
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl crate::core::map_keys::MapKey for AiModelId {
    fn to_key_string(&self) -> String {
        self.to_hex()
    }
    fn from_key_string(s: &str) -> Result<Self, String> {
        crate::core::map_keys::parse_hex32(s).map(Self)
    }
}

/// Canonical AI Inference Request Identifier (`[u8; 32]`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub struct AiRequestId(pub [u8; 32]);

impl AiRequestId {
    #[must_use]
    pub const fn new(id: [u8; 32]) -> Self {
        Self(id)
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl crate::core::map_keys::MapKey for AiRequestId {
    fn to_key_string(&self) -> String {
        self.to_hex()
    }
    fn from_key_string(s: &str) -> Result<Self, String> {
        crate::core::map_keys::parse_hex32(s).map(Self)
    }
}

/// Bounded byte wrapper verifying length bounds (`<= MAX_INFERENCE_REF_BYTES`).
///
/// Deserialization goes through `try_new`, so a serde path (snapshot JSON,
/// RPC JSON, bincode) cannot build a value above the bound.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>")]
pub struct BoundedBytes(pub Vec<u8>);

impl TryFrom<Vec<u8>> for BoundedBytes {
    type Error = String;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::try_new(bytes)
    }
}

impl BoundedBytes {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn try_new(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() > MAX_INFERENCE_REF_BYTES {
            return Err(format!(
                "Payload length {} exceeds maximum allowed {}",
                bytes.len(),
                MAX_INFERENCE_REF_BYTES
            ));
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Default for BoundedBytes {
    fn default() -> Self {
        Self::empty()
    }
}

/// AI Model Specification registered on-chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelSpec {
    pub model_id: AiModelId,
    pub model_hash: [u8; 32],
    pub owner: Address,
    pub min_verifier_count: u32,
    pub agreement_threshold: u32,
    pub max_input_ref_bytes: u64,
    pub max_output_ref_bytes: u64,
    pub request_deadline_blocks: u64,
    pub result_deadline_blocks: u64,
    pub version: u32,
    pub active: bool,
    /// When set, results for this model SHOULD attach execution proofs.
    /// Default false = attestation-only (mainnet v1 compatible).
    #[serde(default)]
    pub require_execution_proof: bool,
    /// `BudZKVM` guest program hash when execution class is registered.
    #[serde(default)]
    pub execution_program_hash: Option<[u8; 32]>,
    /// Whitelisted execution class id (1 = `FixedPointMlpV1`). 0 = none.
    #[serde(default)]
    pub execution_class: u8,
    /// Digest of the model's weights and biases, as produced by
    /// `crate::ai::execution::weights_digest`.
    ///
    /// `execution_program_hash` binds the guest *program*, and for the
    /// fixed-point MLP guest the program depends only on the architecture:
    /// two models with the same layer shape and completely different weights
    /// compile to the same instructions, because the weights are read from
    /// memory rather than baked into immediates.
    ///
    /// The STARK does not bind that memory either, the AIR constrains the
    /// program, the gas counters, the exit code, the trace length and the
    /// event accumulator, but not the image the program starts from. So a
    /// prover can run the registered program over a *different* weight matrix
    /// and produce an equally valid proof.
    ///
    /// Registering the digest closes that gap from outside the proof system:
    /// the verifier re-derives it from the spec it already holds and refuses
    /// a proof that does not carry the same value. See
    /// `docs/AI_VERIFICATION_STATUS.md`.
    #[serde(default)]
    pub execution_weights_digest: Option<[u8; 32]>,
    /// Layer sizes of the registered guest, `[input, hidden.., output]`.
    ///
    /// The guest program for a fixed-point MLP is a function of the
    /// architecture alone, so this is what lets a verifier rebuild the exact
    /// instruction words a proof was produced against. Without it the node
    /// held a `program_hash` it could compare but no program it could verify
    /// against, which is why the transaction path could only check that an
    /// envelope deserialised.
    ///
    /// Weights are deliberately absent: they are the model owner's, they are
    /// far larger, and `execution_weights_digest` already binds them. Two
    /// models with the same dims share a program and are separated by that
    /// digest.
    ///
    /// `None` for models registered before this field existed; those cannot
    /// require execution proofs.
    #[serde(default)]
    pub execution_dims: Option<Vec<u16>>,
    /// The set of modalities the model declared at registration
    /// ([`crate::ai_inference::perception::ModalitySet`]).
    ///
    /// Default `text_only`: every model registered before this field read
    /// text, and re-reading them as declaring nothing (`ModalitySet::none`)
    /// would silently stop them serving. New models must declare explicitly;
    /// the registration RPC exposes the field, and a model that declares
    /// `none` refuses every request, which is the correct behavior for a
    /// declaration that was lost.
    #[serde(default = "crate::ai_inference::perception::ModalitySet::text_only")]
    pub modalities: crate::ai_inference::perception::ModalitySet,
}

impl AiModelSpec {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.min_verifier_count == 0 {
            return Err("min_verifier_count must be >= 1".into());
        }
        if self.min_verifier_count > MAX_MODEL_VERIFIER_COUNT {
            return Err(format!(
                "min_verifier_count exceeds allowed maximum {MAX_MODEL_VERIFIER_COUNT}"
            ));
        }
        if self.agreement_threshold == 0 || self.agreement_threshold > self.min_verifier_count {
            return Err("agreement_threshold must be between 1 and min_verifier_count".into());
        }
        if self.max_input_ref_bytes == 0 || self.max_output_ref_bytes == 0 {
            return Err("max_input_ref_bytes and max_output_ref_bytes must be >= 1".into());
        }
        if self.execution_class > MAX_EXECUTION_CLASS {
            return Err(format!(
                "execution_class {} is not a whitelisted class (max {MAX_EXECUTION_CLASS})",
                self.execution_class
            ));
        }
        if self.max_input_ref_bytes > MAX_INFERENCE_REF_BYTES as u64 {
            return Err(format!(
                "max_input_ref_bytes exceeds allowed maximum {MAX_INFERENCE_REF_BYTES}"
            ));
        }
        if self.max_output_ref_bytes > MAX_INFERENCE_REF_BYTES as u64 {
            return Err(format!(
                "max_output_ref_bytes exceeds allowed maximum {MAX_INFERENCE_REF_BYTES}"
            ));
        }
        if self.request_deadline_blocks == 0 || self.result_deadline_blocks == 0 {
            return Err("Deadlines must be >= 1 block".into());
        }
        if self.request_deadline_blocks > crate::ai::registry::MAX_DEADLINE_HORIZON_BLOCKS
            || self.result_deadline_blocks > crate::ai::registry::MAX_DEADLINE_HORIZON_BLOCKS
        {
            return Err(format!(
                "Deadline windows must be <= {} blocks",
                crate::ai::registry::MAX_DEADLINE_HORIZON_BLOCKS
            ));
        }
        // The execution_dims bounds: None means an old record (those cannot
        // ask for an execution proof, which is checked above). Some means at
        // least 2 layers (input plus output), at most 32 layers, and no layer
        // may be 0. An unbounded or corrupt dims vector would produce record
        // bloat and poisonous guest program shapes; because the guest program
        // depends only on the architecture, this validation happens at
        // registration time.
        if let Some(dims) = &self.execution_dims {
            if dims.len() < 2 {
                return Err(
                    "execution_dims must contain at least 2 layers (input plus output)".into(),
                );
            }
            if dims.len() > 32 {
                return Err("execution_dims may contain at most 32 layers".into());
            }
            if dims.contains(&0) {
                return Err("an execution_dims layer size may not be 0".into());
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_SPEC_LEAF_V1");
        hasher.update(self.model_id.0);
        hasher.update(self.model_hash);
        hasher.update(self.owner.as_bytes());
        hasher.update(self.min_verifier_count.to_le_bytes());
        hasher.update(self.agreement_threshold.to_le_bytes());
        hasher.update(self.max_input_ref_bytes.to_le_bytes());
        hasher.update(self.max_output_ref_bytes.to_le_bytes());
        hasher.update(self.request_deadline_blocks.to_le_bytes());
        hasher.update(self.result_deadline_blocks.to_le_bytes());
        hasher.update(self.version.to_le_bytes());
        hasher.update([u8::from(self.active)]);
        hasher.update([u8::from(self.require_execution_proof)]);
        hasher.update([self.execution_class]);
        match &self.execution_weights_digest {
            Some(d) => {
                hasher.update([1u8]);
                hasher.update(d);
            }
            None => hasher.update([0u8]),
        }
        match &self.execution_program_hash {
            Some(ph) => {
                hasher.update([1u8]);
                hasher.update(ph);
            }
            None => hasher.update([0u8]),
        }
        // Execution_dims select the guest program a proof is checked
        // against and modalities gate request admission. Both are behavior
        // controlling spec fields, so the registry root must commit to them.
        match &self.execution_dims {
            Some(dims) => {
                hasher.update([1u8]);
                hasher.update((dims.len() as u64).to_le_bytes());
                for d in dims {
                    hasher.update(d.to_le_bytes());
                }
            }
            None => hasher.update([0u8]),
        }
        hasher.update(self.modalities.bits().to_le_bytes());
        hasher.finalize().into()
    }
}

/// AI Inference Request submitted by a user/contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiInferenceRequest {
    pub request_id: AiRequestId,
    pub requester: Address,
    pub model_id: AiModelId,
    pub input_commitment: [u8; 32],
    pub input_ref: BoundedBytes,
    pub max_fee: u64,
    pub callback: Option<Address>,
    pub submitted_at_block: u64,
    pub deadline_block: u64,
    /// V3: the declared read - which object, what kind, how much.
    ///
    /// `None` means the request was built before the format carried a
    /// declaration. The executor refuses those fail-closed
    /// (`ai_perception_undeclared`): a request that does not say what it is
    /// reading cannot be admitted, because the whole point of the
    /// declaration is that a text model is never handed an image it would
    /// read as confident nonsense.
    ///
    /// The declaration is part of the request id (V3 tag): an operator
    /// cannot answer a different reading than the one the requester paid
    /// for, for the same reason the effort tier is inside the id.
    #[serde(default)]
    pub perception: Option<crate::ai_inference::perception::PerceptionRequest>,
    /// How much work the requester is paying for.
    ///
    /// `src/ai_inference/effort.rs` promised two rules and could keep neither while
    /// no request carried a tier. The second of them is why this field is
    /// inside `calculate_id`: without that, an operator could accept a `5.0x`
    /// request, answer it with `0.5x` work, and claim the higher fee, because
    /// nothing it signed bound the depth it was asked for.
    ///
    /// `#[serde(default)]` reads a request written before this field as
    /// `1.0x`, which is what those requests meant: the baseline was the only
    /// amount of work anyone could ask for.
    #[serde(default)]
    pub effort: crate::ai_inference::effort::EffortTier,
}

/// The canonical commitment over an input ref: `AI_INPUT_COMMIT_V1`
/// domain tag + the ref bytes.
///
/// Admission (`ai_inference::admit_inference_request`) verifies that a request's
/// `input_commitment` equals this value. Without that check, an attacker can
/// submit the same content under arbitrarily many distinct commitments -
/// each yielding a distinct request id - and multiply operator work without
/// paying for new content. The builder (`ai_inference::inference`) uses the same
/// function, so honest requests pass unchanged.
#[must_use]
pub fn canonical_input_commitment(input_ref: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"AI_INPUT_COMMIT_V1");
    hasher.update(input_ref);
    hasher.finalize().into()
}

/// The canonical commitment over an output ref: `AI_OUTPUT_COMMIT_V1`
/// domain tag + the ref bytes.
///
/// `AiRegistry::submit_result` verifies that a result's `output_commitment`
/// equals this value, the same binding request admission applies to a
/// request's `input_commitment`. Agreement, finalization and settlement all
/// group on `output_commitment` while the artifact the chain serves and mints
/// is the `output_ref` bytes, so without the check a verifier can agree on the
/// honest commitment and ship different content - and no dispute path covers
/// the mismatch, because equivocation is two commitments, not two payloads.
#[must_use]
pub fn canonical_output_commitment(output_ref: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"AI_OUTPUT_COMMIT_V1");
    hasher.update(output_ref);
    hasher.finalize().into()
}

impl AiInferenceRequest {
    /// The canonical identity of a request.
    ///
    /// V2 adds the effort tier. V1 hashed everything about a request except
    /// how much work it was paying for, which meant an operator could accept
    /// a `5.0x` request, do `0.5x` of work, and claim the `5.0x` fee: nothing
    /// it signed bound the depth. The tier is inside the commitment for the
    /// same reason `max_fee` is.
    ///
    /// The domain tag moves with it. Adding a field under the old tag would
    /// let a V1 id and a V2 id collide across different meanings, which is
    /// the failure the tag exists to prevent.
    #[must_use]
    pub fn calculate_id(&self) -> AiRequestId {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_REQUEST_ID_V3");
        hasher.update(self.requester.as_bytes());
        hasher.update(self.model_id.0);
        hasher.update(self.input_commitment);
        hasher.update(self.input_ref.as_slice());
        hasher.update(self.max_fee.to_le_bytes());
        if let Some(ref cb) = self.callback {
            hasher.update(b"cb");
            hasher.update(cb.as_bytes());
        } else {
            hasher.update(b"no_cb");
        }
        hasher.update(self.submitted_at_block.to_le_bytes());
        hasher.update(self.deadline_block.to_le_bytes());
        hasher.update(self.effort.as_bytes());
        match &self.perception {
            Some(p) => {
                hasher.update(b"perception");
                hasher.update(p.asset_id.0);
                hasher.update(p.content_id.digest);
                hasher.update([p.kind.perception_tag()]);
                hasher.update(p.declared_units.to_le_bytes());
            }
            None => hasher.update(b"no_perception"),
        }
        AiRequestId(hasher.finalize().into())
    }

    #[must_use]
    pub fn verify_id(&self) -> bool {
        self.request_id == self.calculate_id()
    }

    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_REQUEST_LEAF_V1");
        hasher.update(self.request_id.0);
        hasher.update(self.calculate_id().0);
        hasher.finalize().into()
    }
}

/// AI inference result submitted by an active bonded AI inference layer operator (`RoleId` 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiInferenceResult {
    pub request_id: AiRequestId,
    pub verifier: Address,
    pub output_commitment: [u8; 32],
    pub output_ref: BoundedBytes,
    pub result_nonce: u64,
    pub signature: Vec<u8>,
    pub submitted_at_block: u64,
}

impl AiInferenceResult {
    /// Digest an AI verifier would sign over its result.
    ///
    /// # Nothing calls this
    ///
    /// Zero call sites outside this file. The result reaches consensus wrapped
    /// In a `TransactionType::AiInferenceResult`, and it is the *transaction*
    /// Signature that is checked - `Transaction::signing_hash` commits to
    /// `chain_id`, so the envelope is bound to one network even though this
    /// Digest is not.
    ///
    /// That matters if this ever becomes load-bearing. The preimage below
    /// Commits to `request_id`, the verifier, the output and a nonce, and
    /// `AiInferenceRequest::calculate_id` does not fold in `chain_id` either -
    /// So an identical request submitted on testnet and mainnet derives the
    /// Same `request_id`, and a signature over this digest would verify on
    /// Both. Today the transaction envelope is what stops that.
    ///
    /// Anyone wiring this into verification must add `chain_id` to the
    /// Preimage first, or the inner signature will be replayable between
    /// Networks in a way the outer one is not.
    /// Convenience: exposed for envelope-verified AI result digest inspection once `chain_id` is folded in.
    #[must_use]
    pub fn calculate_signing_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_RESULT_SIG_V1");
        hasher.update(self.request_id.0);
        hasher.update(self.verifier.as_bytes());
        hasher.update(self.output_commitment);
        hasher.update(self.output_ref.as_slice());
        hasher.update(self.result_nonce.to_le_bytes());
        hasher.update(self.submitted_at_block.to_le_bytes());
        hasher.finalize().into()
    }

    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_RESULT_LEAF_V1");
        hasher.update(self.request_id.0);
        hasher.update(self.verifier.as_bytes());
        hasher.update(self.output_commitment);
        hasher.update((self.output_ref.len() as u64).to_le_bytes());
        hasher.update(self.output_ref.as_slice());
        hasher.update(self.result_nonce.to_le_bytes());
        hasher.update(self.submitted_at_block.to_le_bytes());
        hasher.finalize().into()
    }
}

/// Callback event recorded when an outcome is finalized
/// With a non-empty callback address. These events are queued in the registry
/// And queryable via `bud_aiCallbackQueue` RPC. Off-chain systems poll the
/// Queue to deliver inference results to the registered callback address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiCallbackEvent {
    /// The request that was finalized.
    pub request_id: AiRequestId,
    /// The output commitment (hash of the inference result).
    pub output_commitment: [u8; 32],
    /// Block at which the outcome was finalized.
    pub finalized_at_block: u64,
    /// The callback address that should be notified.
    pub callback_address: Address,
}

/// Dispute status info for a (request, verifier) pair.
/// Returned by `bud_aiSlashingStatus` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiDisputeStatusInfo {
    /// Whether the verifier has an equivocation record for this request.
    pub has_equivocated: bool,
    /// Whether the equivocation is still within the dispute window (slashable).
    pub is_disputable: bool,
    /// The block number when equivocation was detected, if any.
    pub detected_block: Option<u64>,
    /// Remaining blocks until the dispute window expires.
    pub dispute_window_remaining: Option<u64>,
    /// Whether the verifier has staked in the AI verifier stake registry.
    pub is_staked: bool,
    /// The verifier's current staked amount (0 if not staked).
    pub stake_amount: u64,
}

/// Verifier stake info for a single address.
/// Returned by `bud_aiVerifierStake` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiVerifierStakeInfo {
    /// The verifier address.
    pub verifier: Address,
    /// Whether the verifier has staked.
    pub is_staked: bool,
    /// The current staked amount.
    pub stake_amount: u64,
    /// Total equivocation events for this verifier across all requests.
    pub total_equivocations: usize,
}

/// AI Execution Proof - ZKVM-based verifiable inference.
///
/// When a verifier submits a result, they can optionally attach a ZKVM execution
/// Proof that cryptographically verifies the inference output was produced by
/// The claimed model on the claimed input. This bridges the gap between "verifier
/// Says so" (trust-based) and "mathematics prove it" (trustless), the core
/// Paradigm shift needed for Agentic Economy.
///
/// The proof binds three things:
/// 1. **Model identity** - `model_id` is embedded in the ZKVM `program_hash`
/// 2. **Input commitment** - `input_commitment` is a public input to the proof
/// 3. **Output commitment** - `output_commitment` is derived from the proof
///
/// Verification: `verify(model_id, input_commitment, output_commitment, proof)`
/// Returns true only if the output was produced by the model on the input.
///
/// This is the "AI execution layer" that the whitepaper describes as mainnet
/// blocker #5: "an AI execution layer beyond the primitives - in the
/// research and integration task."
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiExecutionProof {
    /// The model that produced this inference. The ZKVM `program_hash` must
    /// Match this model's registered `model_hash` - this is the cryptographic
    /// Binding between the proof and the model.
    pub model_id: AiModelId,
    /// The input commitment that was the preimage to this proof.
    /// This must match the `AiInferenceRequest`'s `input_commitment`.
    pub input_commitment: [u8; 32],
    /// The output commitment derived from the proof execution.
    /// This must match the `AiInferenceResult`'s `output_commitment`.
    pub output_commitment: [u8; 32],
    /// The ZKVM program hash - keccak256 of the model's bytecode.
    /// This binds the proof to a specific model implementation.
    pub program_hash: [u8; 32],
    /// The STARK proof envelope bytes produced by `BudZKVM`.
    /// Contains the actual mathematical proof that can be verified.
    pub proof_bytes: Vec<u8>,
    /// Number of execution steps in the ZKVM trace.
    pub steps: u64,
    /// Gas used during ZKVM execution.
    pub gas_used: u64,
    /// Digest of the weights the prover claims to have run.
    ///
    /// The guest reads its weights from a memory image that the STARK does
    /// not bind, so `program_hash` alone cannot distinguish two models with
    /// the same architecture. The verifier compares this against the digest
    /// registered in `AiModelSpec::execution_weights_digest`.
    ///
    /// This is a claim, not a proof: it tells the verifier *which* weights the
    /// prover says it used, and the registry says which ones it was allowed to
    /// use. Binding it inside the AIR is the remaining work.
    #[serde(default)]
    pub weights_digest: Option<[u8; 32]>,
    /// The public inputs the STARK was produced against, canonically encoded.
    ///
    /// Verifying a proof needs three things: the envelope, the guest program
    /// words, and the public inputs. The first travels in `proof_bytes` and
    /// the second is rebuildable from the registered model, but the third was
    /// missing - `AiInferenceRequest` carries an `input_commitment`, not the
    /// raw input, so a verifier cannot replay the guest to derive
    /// `initial_state_root` and the gas counters. That is what
    /// `executor.rs` meant by "no program/public-input bundle to pass to the
    /// verifier", and it is why proof-required models had to fail closed.
    ///
    /// Carrying them here does not make them trusted. `verify_execution_proof_stark`
    /// checks that `envelope.public_inputs_hash` equals `hash()` of this
    /// bundle, so a prover that ships inputs it did not prove against gets a
    /// mismatch; and the AIR binds every field in it to the trace. The claim
    /// is checkable, which is the same standing `weights_digest` has.
    ///
    /// `None` for proofs written before this field existed; those are
    /// structurally verifiable but cannot reach STARK verification.
    #[serde(default)]
    pub public_inputs: Option<AiExecutionPublicInputs>,
    /// The weights and biases the guest ran on, in registration order.
    ///
    /// The chain registers a digest of the weights, not the weights. A
    /// verifier that holds only the digest cannot rebuild the memory image the
    /// guest started from, so it cannot derive the initial-image public input
    /// itself and would have to take the prover's value. Carrying the weights
    /// here closes that: the verifier checks them against
    /// `AiModelSpec::execution_weights_digest`, rebuilds the image from them
    /// and the request input, and compares its own initial-image value with
    /// the proof's.
    ///
    /// Not part of `calculate_leaf`: the leaf already binds `weights_digest`,
    /// and these are accepted only when they hash to the registered digest.
    #[serde(default)]
    pub model_weights: Option<AiExecutionWeights>,
}

/// The weights and biases of a fixed-point MLP, as a proof carries them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AiExecutionWeights {
    /// Row-major weights, layer by layer.
    pub weights: Vec<i32>,
    /// Biases, layer by layer.
    pub biases: Vec<i32>,
}

/// `bud_proof::ExecutionPublicInputs` in a form that crosses the wire.
///
/// A mirror rather than a re-export: the proof-system type lives in the
/// `bud-proof` crate and is not `serde`-derived for consensus encoding, and
/// pinning the on-chain shape here means a change in the prover's struct shows
/// up as a compile error in [`AiExecutionPublicInputs::to_execution_inputs`]
/// instead of silently altering what nodes agree on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AiExecutionPublicInputs {
    pub chain_id: u64,
    pub program_hash: [u8; 32],
    pub initial_state_root: [u8; 32],
    pub final_state_root: [u8; 32],
    pub sender: u64,
    pub nonce: u64,
    pub block_height: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub exit_code: u64,
    pub trace_len: u64,
    pub event_digest: [u8; 32],
    pub state_writes_digest: [u8; 32],
    /// Size of the guest VM memory in 8-byte words; see
    /// `bud_proof::ExecutionPublicInputs::memory_words`.
    #[serde(default)]
    pub memory_words: u64,
}

impl AiExecutionPublicInputs {
    #[must_use]
    pub const fn from_execution_inputs(pi: &bud_proof::ExecutionPublicInputs) -> Self {
        Self {
            chain_id: pi.chain_id,
            program_hash: pi.program_hash,
            initial_state_root: pi.initial_state_root,
            final_state_root: pi.final_state_root,
            sender: pi.sender,
            nonce: pi.nonce,
            block_height: pi.block_height,
            memory_words: pi.memory_words,
            gas_limit: pi.gas_limit,
            gas_used: pi.gas_used,
            exit_code: pi.exit_code,
            trace_len: pi.trace_len,
            event_digest: pi.event_digest,
            state_writes_digest: pi.state_writes_digest,
        }
    }

    /// The statement the proof is checked against. `sender_words` are the four
    /// words of the sender the proof has to be for; they are not carried here,
    /// so the caller names them: the chain passes the attaching transaction's
    /// sender, never a value from the prover.
    #[must_use]
    pub const fn to_execution_inputs(
        &self,
        sender_words: [u64; 4],
    ) -> bud_proof::ExecutionPublicInputs {
        bud_proof::ExecutionPublicInputs {
            chain_id: self.chain_id,
            program_hash: self.program_hash,
            initial_state_root: self.initial_state_root,
            final_state_root: self.final_state_root,
            sender: self.sender,
            nonce: self.nonce,
            block_height: self.block_height,
            sender_words,
            memory_words: self.memory_words,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            exit_code: self.exit_code,
            trace_len: self.trace_len,
            event_digest: self.event_digest,
            state_writes_digest: self.state_writes_digest,
        }
    }
}

impl AiExecutionProof {
    /// Verify that this proof's commitments match the given request and result.
    /// This is a structural check - cryptographic verification happens in
    /// `ZkVmExecutor::verify_proof`.
    #[must_use]
    pub fn commitments_match(
        &self,
        request: &AiInferenceRequest,
        result: &AiInferenceResult,
    ) -> bool {
        self.input_commitment == request.input_commitment
            && self.output_commitment == result.output_commitment
            && self.model_id == request.model_id
    }

    /// Calculate domain-separated hash of this proof for state root inclusion.
    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_EXEC_PROOF_V3");
        hasher.update(self.model_id.0);
        hasher.update(self.input_commitment);
        hasher.update(self.output_commitment);
        hasher.update(self.program_hash);
        hasher.update(self.steps.to_le_bytes());
        hasher.update(self.gas_used.to_le_bytes());
        match &self.weights_digest {
            Some(digest) => {
                hasher.update([1u8]);
                hasher.update(digest);
            }
            None => hasher.update([0u8]),
        }
        match &self.public_inputs {
            Some(pi) => {
                hasher.update([1u8]);
                hasher.update(pi.chain_id.to_le_bytes());
                hasher.update(pi.program_hash);
                hasher.update(pi.initial_state_root);
                hasher.update(pi.final_state_root);
                hasher.update(pi.sender.to_le_bytes());
                hasher.update(pi.nonce.to_le_bytes());
                hasher.update(pi.block_height.to_le_bytes());
                hasher.update(pi.gas_limit.to_le_bytes());
                hasher.update(pi.gas_used.to_le_bytes());
                hasher.update(pi.exit_code.to_le_bytes());
                hasher.update(pi.trace_len.to_le_bytes());
                hasher.update(pi.event_digest);
                hasher.update(pi.state_writes_digest);
                hasher.update(pi.memory_words.to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        // Bind the exact proof envelope digest and byte length so two nodes holding
        // divergent proof_bytes for the same header never share a state root.
        hasher.update((self.proof_bytes.len() as u64).to_le_bytes());
        let proof_digest: [u8; 32] = Sha256::digest(&self.proof_bytes).into();
        hasher.update(proof_digest);
        hasher.finalize().into()
    }
}

/// Verifier Quality of Service (`QoS`) reputation.
///
/// In the Agentic Economy paradigm, verifier stake is not just a slashing
/// Deposit - it's also a service quality guarantee. Agents selecting verifiers
/// Need to know which verifiers are reliable. This struct tracks per-verifier
/// Performance metrics that enable QoS-aware verifier selection.
///
/// Future work: verifier selection algorithms will use these metrics to
/// Prioritize high-reputation verifiers, creating a market for quality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiVerifierQos {
    /// The verifier address.
    pub verifier: Address,
    /// Total number of inference results submitted.
    pub total_results_submitted: u64,
    /// Number of results that contributed to successful finalization.
    pub successful_finalizations: u64,
    /// Number of equivocation events (slashing events).
    pub equivocation_count: u64,
    /// Average response time in blocks (request submission to result submission).
    /// Computed as `sum_of_response_blocks` / `total_results_submitted`.
    pub avg_response_blocks: u64,
    /// Last block at which this verifier submitted a result.
    pub last_active_block: u64,
}

impl AiVerifierQos {
    /// Create a new `QoS` record with zero metrics.
    #[must_use]
    pub const fn new(verifier: Address) -> Self {
        Self {
            verifier,
            total_results_submitted: 0,
            successful_finalizations: 0,
            equivocation_count: 0,
            avg_response_blocks: 0,
            last_active_block: 0,
        }
    }

    /// Record a successful result submission.
    pub fn record_result(&mut self, response_blocks: u64, current_block: u64) {
        let total = self.total_results_submitted;
        // Running average: new_avg = (old_avg * old_count + new_value) / (old_count + 1)
        self.avg_response_blocks = if total == 0 {
            response_blocks
        } else {
            // Widen to u128: the product can pass u64 range. The quotient is at
            // most max(old_avg, new_value), so it always fits back into u64.
            let sum = u128::from(self.avg_response_blocks) * u128::from(total)
                + u128::from(response_blocks);
            u64::try_from(sum / (u128::from(total) + 1)).unwrap_or(u64::MAX)
        };
        self.total_results_submitted = total.saturating_add(1);
        self.last_active_block = current_block;
    }

    /// Record participation in a successful finalization.
    pub const fn record_finalization(&mut self) {
        self.successful_finalizations = self.successful_finalizations.saturating_add(1);
    }

    /// Record an equivocation event (slashing).
    pub const fn record_equivocation(&mut self) {
        self.equivocation_count = self.equivocation_count.saturating_add(1);
    }

    /// The reliability score in permyriad (`0..=10_000`), integer only.
    ///
    /// This is the ordering key `AiRegistry::verifiers_by_reliability` sorts
    /// on and the value a caller should carry across a process boundary
    /// ( / ). Same factors as [`Self::reliability_score`]:
    /// finalization rate, times one minus a saturating equivocation penalty.
    /// Every step truncates toward zero and widens before it multiplies, so
    /// the result is identical on every node and total over `u64` counters.
    #[must_use]
    pub fn reliability_score_permyriad(&self) -> u64 {
        if self.total_results_submitted == 0 {
            return 0;
        }
        let finalization_rate =
            permyriad_of_ratio(self.successful_finalizations, self.total_results_submitted);
        let penalty = self
            .equivocation_count
            .saturating_mul(VERIFIER_EQUIVOCATION_PENALTY_PERMYRIAD)
            .min(TRUST_SCORE_BASIS_POINTS);
        permyriad_scale(finalization_rate, TRUST_SCORE_BASIS_POINTS - penalty)
    }

    /// Calculate a reliability score (0.0 - 1.0).
    ///
    /// Display only (Z8): uses f64. It must never feed consensus, verifier
    /// selection or fees - the ranking sorts on
    /// [`Self::reliability_score_permyriad`]. The state root hashes the
    /// integer counters only.
    /// Higher is better. Factors in:
    /// - Finalization rate (successful / total)
    /// - Equivocation penalty
    /// - Response time efficiency
    #[must_use]
    pub fn reliability_score(&self) -> f64 {
        if self.total_results_submitted == 0 {
            return 0.0;
        }
        let finalization_rate =
            self.successful_finalizations as f64 / self.total_results_submitted as f64;
        let equivocation_penalty = (self.equivocation_count as f64 * 0.1).min(1.0);
        (finalization_rate * (1.0 - equivocation_penalty)).max(0.0)
    }

    /// Calculate domain-separated hash for state root inclusion.
    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_VERIFIER_QOS_V1");
        hasher.update(self.verifier.as_bytes());
        hasher.update(self.total_results_submitted.to_le_bytes());
        hasher.update(self.successful_finalizations.to_le_bytes());
        hasher.update(self.equivocation_count.to_le_bytes());
        hasher.update(self.avg_response_blocks.to_le_bytes());
        hasher.update(self.last_active_block.to_le_bytes());
        hasher.finalize().into()
    }
}

/// Finalized Consensus Outcome reaching agreement threshold among verifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiInferenceOutcome {
    pub request_id: AiRequestId,
    pub output_commitment: [u8; 32],
    pub output_ref: BoundedBytes,
    pub agreeing_verifiers: Vec<Address>,
    pub finalized_at_block: u64,
    /// Callback address from the original request.
    /// Set during finalization so consumers (RPC, event listeners) know
    /// Who to notify about the completed inference.
    pub callback: Option<Address>,
}

impl AiInferenceOutcome {
    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_OUTCOME_LEAF_V1");
        hasher.update(self.request_id.0);
        hasher.update(self.output_commitment);
        hasher.update((self.output_ref.len() as u64).to_le_bytes());
        hasher.update(self.output_ref.as_slice());
        hasher.update((self.agreeing_verifiers.len() as u64).to_le_bytes());
        for verifier in &self.agreeing_verifiers {
            hasher.update(verifier.as_bytes());
        }
        hasher.update(self.finalized_at_block.to_le_bytes());
        if let Some(ref cb) = self.callback {
            hasher.update(b"cb");
            hasher.update(cb.as_bytes());
        } else {
            hasher.update(b"no_cb");
        }
        hasher.finalize().into()
    }
}

/// Agent-to-Agent Payment - trustless value transfer
/// Between AI agents in the Agentic Economy.
///
/// In paradigm shift #5 (the convergence of AI and blockchain), the core
/// problem is: "AI agents cannot make secure value transfers with each other
/// or with humans." This type enables:
///
/// 1. **Inference-linked payments** - agent pays for inference results
///    (`request_id` binds the payment to a specific AI inference outcome)
/// 2. **Autonomous agent payments** - agent-to-agent value transfer without
///    Human intervention (the foundation of Agentic Economy)
/// 3. **Escrow-gated** - payments can be escrowed until a condition is met
///    (e.g., outcome finalization, execution proof verification)
///
/// The payment is atomic: either the full payment succeeds (recipient gets
/// Amount, sender loses amount + fee) or it fails (no state change).
///
/// Future: ZKVM verification gate - payment only releases if an
/// `AiExecutionProof` is attached and verified (trustless settlement).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiAgentPayment {
    /// Unique payment identifier.
    pub payment_id: [u8; 32],
    /// The agent sending the payment.
    pub from_agent: Address,
    /// The agent receiving the payment.
    pub to_agent: Address,
    /// Payment amount in base units.
    pub amount: u64,
    /// Optional: Link to an AI inference request that triggers this payment.
    /// If set, payment is escrowed until the outcome is finalized.
    pub request_id: Option<AiRequestId>,
    /// Optional: Require execution proof for payment release.
    /// If true, the recipient must attach an `AiExecutionProof` before
    /// The escrowed payment is released - this is the "trustless" path.
    pub require_proof: bool,
    /// Block when this payment was submitted.
    pub submitted_at_block: u64,
    /// Block after which the payment expires (if escrowed and not claimed).
    /// The sender can reclaim expired payments.
    pub expiry_block: u64,
}

impl AiAgentPayment {
    /// Calculate domain-separated hash for state root inclusion.
    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_AGENT_PAYMENT_V1");
        hasher.update(self.payment_id);
        hasher.update(self.from_agent.as_bytes());
        hasher.update(self.to_agent.as_bytes());
        hasher.update(self.amount.to_le_bytes());
        if let Some(ref rid) = self.request_id {
            hasher.update(b"rid");
            hasher.update(rid.0);
        } else {
            hasher.update(b"no_rid");
        }
        hasher.update(if self.require_proof { [1u8] } else { [0u8] });
        hasher.update(self.submitted_at_block.to_le_bytes());
        hasher.update(self.expiry_block.to_le_bytes());
        hasher.finalize().into()
    }

    /// Check if this payment is escrowed (linked to a request).
    #[must_use]
    pub const fn is_escrowed(&self) -> bool {
        self.request_id.is_some()
    }

    /// Check if this payment has expired.
    #[must_use]
    pub const fn is_expired(&self, current_block: u64) -> bool {
        current_block > self.expiry_block
    }
}

/// Agent Reputation Score - Agentic Economy primitive.
///
/// In the paradigm shift #5, agents need to build trust through verifiable
/// Track records. This struct tracks an agent's reputation across multiple
/// Dimensions: payment reliability, inference quality, and uptime.
///
/// Reputation is the currency of trust in the Agentic Economy, an agent
/// With high reputation can command higher fees and attract more requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiAgentReputation {
    /// The agent's address.
    pub agent: Address,
    /// Total successful payments (as payer).
    pub payments_completed: u64,
    /// Total payments defaulted/expired.
    pub payments_defaulted: u64,
    /// Total inference requests submitted.
    pub requests_submitted: u64,
    /// Total inference results submitted (as verifier).
    pub results_submitted: u64,
    /// Total results that contributed to finalization.
    pub results_finalized: u64,
    /// Total equivocations detected.
    pub equivocations: u64,
    /// Total blocks active (from first to last activity).
    pub active_block_span: u64,
    /// First block with activity.
    pub first_active_block: u64,
    /// Last block with activity.
    pub last_active_block: u64,
}

impl AiAgentReputation {
    /// Create a new reputation record.
    #[must_use]
    pub const fn new(agent: Address) -> Self {
        Self {
            agent,
            payments_completed: 0,
            payments_defaulted: 0,
            requests_submitted: 0,
            results_submitted: 0,
            results_finalized: 0,
            equivocations: 0,
            active_block_span: 0,
            first_active_block: 0,
            last_active_block: 0,
        }
    }

    /// Record a completed payment.
    pub fn record_payment_completed(&mut self, current_block: u64) {
        self.payments_completed = self.payments_completed.saturating_add(1);
        self.update_activity(current_block);
    }

    /// Record a defaulted/expired payment.
    pub fn record_payment_defaulted(&mut self, current_block: u64) {
        self.payments_defaulted = self.payments_defaulted.saturating_add(1);
        self.update_activity(current_block);
    }

    /// Record an inference request submission.
    pub fn record_request(&mut self, current_block: u64) {
        self.requests_submitted = self.requests_submitted.saturating_add(1);
        self.update_activity(current_block);
    }

    /// Update activity tracking.
    pub(crate) const fn update_activity(&mut self, current_block: u64) {
        if self.first_active_block == 0 {
            self.first_active_block = current_block;
        }
        self.last_active_block = current_block;
        self.active_block_span = current_block.saturating_sub(self.first_active_block);
    }

    /// The trust score in permyriad (`0..=10_000`), integer only.
    ///
    /// The ordering key behind `AiRegistry::agents_by_trust_score*` and the
    /// value the actor/RPC boundary carries ( / ). Weights and
    /// penalties match [`Self::trust_score`]: 40% payment reliability, 60%
    /// inference quality, a saturating equivocation penalty, and a neutral
    /// full score for a dimension with no data. An agent with neither
    /// agent with neither payments nor results scores zero, as the display score
    /// does.
    #[must_use]
    pub fn trust_score_permyriad(&self) -> u64 {
        let total_payments = self
            .payments_completed
            .saturating_add(self.payments_defaulted);
        if total_payments == 0 && self.results_submitted == 0 {
            return 0;
        }

        let payment_reliability = if total_payments > 0 {
            permyriad_of_ratio(self.payments_completed, total_payments)
        } else {
            TRUST_SCORE_BASIS_POINTS
        };

        let inference_quality = if self.results_submitted > 0 {
            let finalization_rate =
                permyriad_of_ratio(self.results_finalized, self.results_submitted);
            let penalty = self
                .equivocations
                .saturating_mul(AGENT_EQUIVOCATION_PENALTY_PERMYRIAD)
                .min(TRUST_SCORE_BASIS_POINTS);
            permyriad_scale(finalization_rate, TRUST_SCORE_BASIS_POINTS - penalty)
        } else {
            TRUST_SCORE_BASIS_POINTS
        };

        let weighted = u128::from(payment_reliability) * u128::from(PAYMENT_WEIGHT_PERMYRIAD)
            + u128::from(inference_quality) * u128::from(INFERENCE_WEIGHT_PERMYRIAD);
        u64::try_from(weighted / u128::from(TRUST_SCORE_BASIS_POINTS))
            .unwrap_or(TRUST_SCORE_BASIS_POINTS)
    }

    /// Calculate the agent's trust score (0.0 - 1.0).
    ///
    /// Display only (Z8): uses f64. It must never feed consensus, verifier
    /// selection or fees - the ranking sorts on
    /// [`Self::trust_score_permyriad`]. The state root hashes the integer
    /// counters only. Factors in payment reliability, inference quality, and
    /// equivocation rate.
    #[must_use]
    pub fn trust_score(&self) -> f64 {
        let total_payments = self
            .payments_completed
            .saturating_add(self.payments_defaulted);
        if total_payments == 0 && self.results_submitted == 0 {
            return 0.0;
        }

        // Payment reliability (0.0 - 1.0)
        let payment_reliability = if total_payments > 0 {
            self.payments_completed as f64 / total_payments as f64
        } else {
            1.0 // no payments → no data → neutral
        };

        // Inference quality (0.0 - 1.0)
        let inference_quality = if self.results_submitted > 0 {
            let finalization_rate = self.results_finalized as f64 / self.results_submitted as f64;
            let equivocation_penalty = (self.equivocations as f64 * 0.15).min(1.0);
            finalization_rate * (1.0 - equivocation_penalty)
        } else {
            1.0 // no results → neutral
        };

        // Weighted combination: 40% payment, 60% inference
        (payment_reliability * 0.4 + inference_quality * 0.6).clamp(0.0, 1.0)
    }

    /// Calculate domain-separated hash for state root inclusion.
    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_AGENT_REPUTATION_V2");
        hasher.update(self.agent.as_bytes());
        hasher.update(self.payments_completed.to_le_bytes());
        hasher.update(self.payments_defaulted.to_le_bytes());
        hasher.update(self.requests_submitted.to_le_bytes());
        hasher.update(self.results_submitted.to_le_bytes());
        hasher.update(self.results_finalized.to_le_bytes());
        hasher.update(self.equivocations.to_le_bytes());
        hasher.update(self.active_block_span.to_le_bytes());
        hasher.update(self.first_active_block.to_le_bytes());
        hasher.update(self.last_active_block.to_le_bytes());
        hasher.finalize().into()
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AiPaymentEscrowStatus {
    /// Payment is escrowed, waiting for condition (outcome finalization / proof).
    Pending,
    /// Payment released to recipient (condition met).
    Released,
    /// Payment reclaimed by sender (expired or cancelled).
    Reclaimed,
    /// Non-escrowed immediate settlement completed (audit trail retained).
    SettledImmediate,
}

/// Immutable settlement receipt kept after a payment leaves the live escrow map.
/// Prevents `payment_id` reuse and preserves audit/root inclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiAgentPaymentSettlement {
    pub payment_id: [u8; 32],
    pub from_agent: Address,
    pub to_agent: Address,
    pub amount: u64,
    pub request_id: Option<AiRequestId>,
    pub require_proof: bool,
    pub submitted_at_block: u64,
    pub expiry_block: u64,
    /// Block height when settlement was finalized on-chain.
    pub settled_at_block: u64,
    pub status: AiPaymentEscrowStatus,
}

impl AiPaymentEscrowStatus {
    /// Stable tag used by state leaves and public settlement receipts.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::Released => 1,
            Self::Reclaimed => 2,
            Self::SettledImmediate => 3,
        }
    }
}

impl AiAgentPaymentSettlement {
    #[must_use]
    pub const fn from_payment(
        payment: &AiAgentPayment,
        settled_at_block: u64,
        status: AiPaymentEscrowStatus,
    ) -> Self {
        Self {
            payment_id: payment.payment_id,
            from_agent: payment.from_agent,
            to_agent: payment.to_agent,
            amount: payment.amount,
            request_id: payment.request_id,
            require_proof: payment.require_proof,
            submitted_at_block: payment.submitted_at_block,
            expiry_block: payment.expiry_block,
            settled_at_block,
            status,
        }
    }

    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_AGENT_PAYMENT_SETTLEMENT_V1");
        hasher.update(self.payment_id);
        hasher.update(self.from_agent.as_bytes());
        hasher.update(self.to_agent.as_bytes());
        hasher.update(self.amount.to_le_bytes());
        if let Some(ref rid) = self.request_id {
            hasher.update(b"rid");
            hasher.update(rid.0);
        } else {
            hasher.update(b"no_rid");
        }
        hasher.update([u8::from(self.require_proof)]);
        hasher.update(self.submitted_at_block.to_le_bytes());
        hasher.update(self.expiry_block.to_le_bytes());
        hasher.update(self.settled_at_block.to_le_bytes());
        hasher.update([self.status.tag()]);
        hasher.finalize().into()
    }

    /// Build the public accountability receipt for this terminal settlement.
    #[must_use]
    pub fn accountability_receipt(&self) -> AiAgentPaymentReceipt {
        AiAgentPaymentReceipt::from_settlement(self)
    }
}

/// Public accountability receipt for an agent payment settlement.
///
/// The settled map remains the full on-chain audit trail. This receipt is the
/// portable view a wallet, explorer or off-chain bridge can hand around: it binds
/// the terminal settlement facts and the payer by a domain-separated commitment,
/// without requiring every consumer of the receipt to restate the raw payer
/// address in its transport format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiAgentPaymentReceipt {
    /// Domain-separated receipt id over every field below.
    pub receipt_id: [u8; 32],
    /// Payment id whose live entry can never be reused after settlement.
    pub payment_id: [u8; 32],
    /// Commitment to `(payment_id, payer)` for portable accountability views.
    pub payer_commitment: [u8; 32],
    /// Recipient / operator paid by the settlement.
    pub payee: Address,
    /// Settled amount in base units.
    pub amount: u64,
    /// Commitment to `(payment_id, request_id)` when the payment was request-bound.
    pub request_commitment: Option<[u8; 32]>,
    /// Whether an execution proof was required for release.
    pub require_proof: bool,
    /// Block when the payment entered the registry.
    pub submitted_at_block: u64,
    /// Expiry block copied from the payment terms.
    pub expiry_block: u64,
    /// Block when the terminal status was recorded.
    pub settled_at_block: u64,
    /// Terminal settlement status.
    pub status: AiPaymentEscrowStatus,
}

impl AiAgentPaymentReceipt {
    /// Build a public receipt from the canonical settlement record.
    ///
    /// Convenience: exposed for the RPC/CLI read path alongside
    /// `RegistryState::get_agent_payment_receipt`. Reached in-file through
    /// `AiAgentPaymentSettlement::accountability_receipt`; no other file
    /// names it yet, which is what the idle-code gate is reporting.
    #[must_use]
    pub fn from_settlement(settlement: &AiAgentPaymentSettlement) -> Self {
        let payer_commitment = payer_commitment(settlement.payment_id, settlement.from_agent);
        let request_commitment = settlement
            .request_id
            .map(|rid| request_commitment(settlement.payment_id, rid));
        let mut receipt = Self {
            receipt_id: [0u8; 32],
            payment_id: settlement.payment_id,
            payer_commitment,
            payee: settlement.to_agent,
            amount: settlement.amount,
            request_commitment,
            require_proof: settlement.require_proof,
            submitted_at_block: settlement.submitted_at_block,
            expiry_block: settlement.expiry_block,
            settled_at_block: settlement.settled_at_block,
            status: settlement.status.clone(),
        };
        receipt.receipt_id = receipt.calculate_receipt_id();
        receipt
    }

    /// Recompute the receipt id.
    ///
    /// Convenience: exposed so a consumer of a receipt can re-derive the id
    /// and compare, rather than trusting the field it was handed. The writer
    /// calls it in-file; a cross-file caller arrives with the RPC surface.
    #[must_use]
    pub fn calculate_receipt_id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_AGENT_PAYMENT_RECEIPT_V1");
        hasher.update(self.payment_id);
        hasher.update(self.payer_commitment);
        hasher.update(self.payee.as_bytes());
        hasher.update(self.amount.to_le_bytes());
        if let Some(commitment) = self.request_commitment {
            hasher.update(b"request");
            hasher.update(commitment);
        } else {
            hasher.update(b"no_request");
        }
        hasher.update([u8::from(self.require_proof)]);
        hasher.update(self.submitted_at_block.to_le_bytes());
        hasher.update(self.expiry_block.to_le_bytes());
        hasher.update(self.settled_at_block.to_le_bytes());
        hasher.update([self.status.tag()]);
        hasher.finalize().into()
    }
}

fn payer_commitment(payment_id: [u8; 32], payer: Address) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_AI_AGENT_PAYMENT_PAYER_COMMITMENT_V1");
    hasher.update(payment_id);
    hasher.update(payer.as_bytes());
    hasher.finalize().into()
}

fn request_commitment(payment_id: [u8; 32], request_id: AiRequestId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_AI_AGENT_PAYMENT_REQUEST_COMMITMENT_V1");
    hasher.update(payment_id);
    hasher.update(request_id.0);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_spec() -> AiModelSpec {
        AiModelSpec {
            model_id: AiModelId([9u8; 32]),
            model_hash: [8u8; 32],
            owner: addr(1),
            min_verifier_count: 2,
            agreement_threshold: 2,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: false,
            execution_program_hash: None,
            execution_class: 0,
            execution_weights_digest: None,
            execution_dims: None,
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        }
    }

    #[test]
    fn spec_validate_rejects_zero_ref_bytes_and_unknown_class() {
        assert!(valid_spec().validate().is_ok());
        let mut s = valid_spec();
        s.max_input_ref_bytes = 0;
        assert!(s.validate().is_err());
        let mut s = valid_spec();
        s.max_output_ref_bytes = 0;
        assert!(s.validate().is_err());
        let mut s = valid_spec();
        s.execution_class = 2;
        assert!(s.validate().is_err());
        let mut s = valid_spec();
        s.execution_class = 1;
        assert!(s.validate().is_ok());
    }

    #[test]
    fn spec_leaf_commits_to_execution_dims_and_modalities() {
        let base = valid_spec().calculate_leaf();
        let mut s = valid_spec();
        s.execution_dims = Some(vec![2, 1]);
        let with_dims = s.calculate_leaf();
        assert_ne!(base, with_dims, "dimensions must change the leaf");
        s.execution_dims = Some(vec![2, 2]);
        assert_ne!(
            with_dims,
            s.calculate_leaf(),
            "dims values must change the leaf"
        );
        let mut m = valid_spec();
        m.modalities = crate::ai_inference::perception::ModalitySet::none();
        assert_ne!(base, m.calculate_leaf(), "modalities must change the leaf");
    }

    #[test]
    fn bounded_bytes_deserialize_enforces_the_bound() {
        let ok = serde_json::to_string(&vec![1u8; 10]).unwrap();
        assert!(serde_json::from_str::<BoundedBytes>(&ok).is_ok());
        let big = serde_json::to_string(&vec![1u8; MAX_INFERENCE_REF_BYTES + 1]).unwrap();
        assert!(serde_json::from_str::<BoundedBytes>(&big).is_err());
    }

    #[test]
    fn qos_average_and_trust_score_do_not_overflow() {
        let mut q = AiVerifierQos::new(addr(1));
        q.avg_response_blocks = u64::MAX;
        q.total_results_submitted = 2;
        q.record_result(0, 5);
        let expected = u64::try_from(u128::from(u64::MAX) * 2 / 3).unwrap();
        assert_eq!(q.avg_response_blocks, expected);
        assert_eq!(q.total_results_submitted, 3);

        let mut r = AiAgentReputation::new(addr(2));
        r.payments_completed = u64::MAX;
        r.payments_defaulted = 1;
        let score = r.trust_score();
        assert!((0.0..=1.0).contains(&score));
    }

    fn addr(b: u8) -> Address {
        Address([b; 32])
    }

    fn settlement(status: AiPaymentEscrowStatus) -> AiAgentPaymentSettlement {
        AiAgentPaymentSettlement {
            payment_id: [9u8; 32],
            from_agent: addr(1),
            to_agent: addr(2),
            amount: 123,
            request_id: Some(AiRequestId([3u8; 32])),
            require_proof: true,
            submitted_at_block: 10,
            expiry_block: 99,
            settled_at_block: 40,
            status,
        }
    }

    #[test]
    fn payment_receipt_binds_terminal_settlement_fields() {
        let base = settlement(AiPaymentEscrowStatus::Released).accountability_receipt();
        assert_eq!(base.receipt_id, base.calculate_receipt_id());
        assert_eq!(base.payment_id, [9u8; 32]);
        assert_eq!(base.payee, addr(2));
        assert_eq!(base.amount, 123);
        assert!(base.request_commitment.is_some());
        assert_eq!(base.status, AiPaymentEscrowStatus::Released);

        let mut changed = settlement(AiPaymentEscrowStatus::Released);
        changed.amount += 1;
        assert_ne!(base.receipt_id, changed.accountability_receipt().receipt_id);

        let mut changed = settlement(AiPaymentEscrowStatus::Released);
        changed.to_agent = addr(7);
        assert_ne!(base.receipt_id, changed.accountability_receipt().receipt_id);

        let changed = settlement(AiPaymentEscrowStatus::Reclaimed);
        assert_ne!(base.receipt_id, changed.accountability_receipt().receipt_id);
    }

    #[test]
    fn payment_receipt_commits_to_payer_without_using_raw_address_as_id() {
        let base = settlement(AiPaymentEscrowStatus::Released).accountability_receipt();
        assert_ne!(base.payer_commitment, [1u8; 32]);

        let mut changed = settlement(AiPaymentEscrowStatus::Released);
        changed.from_agent = addr(4);
        let changed = changed.accountability_receipt();
        assert_ne!(base.payer_commitment, changed.payer_commitment);
        assert_ne!(base.receipt_id, changed.receipt_id);
    }

    #[test]
    fn payment_receipt_separates_missing_request_from_zero_request() {
        let mut no_request = settlement(AiPaymentEscrowStatus::SettledImmediate);
        no_request.request_id = None;
        no_request.require_proof = false;
        let no_request = no_request.accountability_receipt();

        let mut zero_request = settlement(AiPaymentEscrowStatus::Released);
        zero_request.request_id = Some(AiRequestId([0u8; 32]));
        let zero_request = zero_request.accountability_receipt();

        assert!(no_request.request_commitment.is_none());
        assert!(zero_request.request_commitment.is_some());
        assert_ne!(no_request.receipt_id, zero_request.receipt_id);
    }

    #[test]
    fn spec_rejects_unbounded_verifier_count() {
        let mut spec = valid_spec();
        spec.min_verifier_count = MAX_MODEL_VERIFIER_COUNT + 1;
        spec.agreement_threshold = MAX_MODEL_VERIFIER_COUNT + 1;
        assert!(spec.validate().is_err());
        spec.min_verifier_count = MAX_MODEL_VERIFIER_COUNT;
        spec.agreement_threshold = MAX_MODEL_VERIFIER_COUNT;
        assert!(spec.validate().is_ok());
    }

    fn sample_proof() -> AiExecutionProof {
        AiExecutionProof {
            model_id: AiModelId([1u8; 32]),
            input_commitment: [2u8; 32],
            output_commitment: [3u8; 32],
            program_hash: [4u8; 32],
            proof_bytes: vec![1],
            steps: 5,
            gas_used: 6,
            weights_digest: None,
            public_inputs: None,
            model_weights: None,
        }
    }

    #[test]
    fn exec_proof_leaf_binds_weights_digest_and_public_inputs() {
        let base = sample_proof();
        let mut with_weights = sample_proof();
        with_weights.weights_digest = Some([7u8; 32]);
        assert_ne!(base.calculate_leaf(), with_weights.calculate_leaf());

        let mut with_inputs = sample_proof();
        with_inputs.public_inputs = Some(AiExecutionPublicInputs::default());
        assert_ne!(base.calculate_leaf(), with_inputs.calculate_leaf());

        let mut other_inputs = with_inputs.clone();
        if let Some(pi) = other_inputs.public_inputs.as_mut() {
            pi.trace_len = 9;
        }
        assert_ne!(with_inputs.calculate_leaf(), other_inputs.calculate_leaf());
    }

    #[test]
    fn reputation_leaf_binds_activity_window() {
        let mut a = AiAgentReputation::new(addr(1));
        a.record_request(10);
        let mut b = AiAgentReputation::new(addr(1));
        b.record_request(11);
        assert_ne!(a.calculate_leaf(), b.calculate_leaf());
    }
}

#[cfg(test)]
mod permyriad_tests {
    //!  / : the integer scores are exact, bounded and total.
    use super::{AiAgentReputation, AiVerifierQos, TRUST_SCORE_BASIS_POINTS};
    use crate::core::address::Address;

    fn addr(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    #[test]
    fn reliability_permyriad_is_exact_and_bounded() {
        let mut qos = AiVerifierQos::new(addr(1));
        assert_eq!(qos.reliability_score_permyriad(), 0, "no data scores zero");
        qos.total_results_submitted = 3;
        qos.successful_finalizations = 1;
        // 1/3 = 3333.33.. bp, truncated toward zero, never rounded up.
        assert_eq!(qos.reliability_score_permyriad(), 3_333);
        qos.equivocation_count = 1;
        // 3333 * 9000 / 10000 = 2999.7 -> 2999
        assert_eq!(qos.reliability_score_permyriad(), 2_999);
        qos.equivocation_count = 10;
        assert_eq!(qos.reliability_score_permyriad(), 0, "penalty saturates");
        qos.equivocation_count = u64::MAX;
        assert_eq!(qos.reliability_score_permyriad(), 0, "no overflow");
    }

    #[test]
    fn trust_permyriad_weights_are_forty_sixty() {
        let mut rep = AiAgentReputation::new(addr(1));
        assert_eq!(rep.trust_score_permyriad(), 0, "no data scores zero");
        rep.payments_completed = 1;
        // Payments only: 1.0 * 0.4 + neutral 1.0 * 0.6 = 1.0
        assert_eq!(rep.trust_score_permyriad(), TRUST_SCORE_BASIS_POINTS);
        rep.results_submitted = 2;
        rep.results_finalized = 1;
        rep.equivocations = 1;
        // payment 10000; inference (5000 * 8500 / 10000) = 4250
        // trust = (10000*4000 + 4250*6000)/10000 = 6550
        assert_eq!(rep.trust_score_permyriad(), 6_550);
        rep.payments_defaulted = 1;
        // payment 5000 -> (5000*4000 + 4250*6000)/10000 = 4550
        assert_eq!(rep.trust_score_permyriad(), 4_550);
    }

    /// Determinism: the same counters give the same score on every node, and the
    /// score never leaves `0..=10_000`.
    #[test]
    fn permyriad_scores_are_total_over_extreme_counters() {
        for counter in [0u64, 1, 2, 7, u64::MAX / 2, u64::MAX] {
            let mut qos = AiVerifierQos::new(addr(1));
            qos.total_results_submitted = counter;
            qos.successful_finalizations = counter;
            qos.equivocation_count = counter;
            assert!(qos.reliability_score_permyriad() <= TRUST_SCORE_BASIS_POINTS);

            let mut rep = AiAgentReputation::new(addr(1));
            rep.payments_completed = counter;
            rep.payments_defaulted = counter;
            rep.results_submitted = counter;
            rep.results_finalized = counter;
            rep.equivocations = counter;
            assert!(rep.trust_score_permyriad() <= TRUST_SCORE_BASIS_POINTS);
        }
    }
}

#[cfg(test)]
mod permyriad_clamp_tests {
    //! A counter pair that claims more finalizations than submissions is a
    //! malformed row, not a score above one: the ratio caps at the basis.
    use super::{AiAgentReputation, AiVerifierQos, TRUST_SCORE_BASIS_POINTS};
    use crate::core::address::Address;

    #[test]
    fn a_ratio_above_one_caps_at_the_basis() {
        let mut qos = AiVerifierQos::new(Address::from([1u8; 32]));
        qos.total_results_submitted = 1;
        qos.successful_finalizations = 20_000;
        assert_eq!(qos.reliability_score_permyriad(), TRUST_SCORE_BASIS_POINTS);

        // The agent leg reaches the same cap through `results_finalized`:
        // a row that claims more finalizations than submissions must not
        // produce a trust score above one unit.
        let mut rep = AiAgentReputation::new(Address::from([1u8; 32]));
        rep.results_submitted = 1;
        rep.results_finalized = 20_000;
        assert_eq!(rep.trust_score_permyriad(), TRUST_SCORE_BASIS_POINTS);
    }
}
