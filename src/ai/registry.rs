//! Canonical AI registry and state tracking.
//!
//! Tracks active models, pending inference requests, accumulated verifier attestations,
//! And finalized consensus outcomes. Provides deterministic `state_root` calculation.
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::ai::types::{
    AiAgentPayment, AiAgentPaymentReceipt, AiAgentPaymentSettlement, AiAgentReputation,
    AiCallbackEvent, AiDisputeStatusInfo, AiExecutionProof, AiInferenceOutcome, AiInferenceRequest,
    AiInferenceResult, AiModelId, AiModelSpec, AiPaymentEscrowStatus, AiRequestId, AiVerifierQos,
    AiVerifierStakeInfo, BoundedBytes,
};
use crate::ai_inference::effort::{tier_is_servable, EffortTier};
use crate::core::address::Address;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Dispute window in blocks.
/// How long an operator stays answerable for a result, in blocks: about 17
/// hours at six-second slots.
///
/// Anybody may bring a recorded conflict forward with `AiDisputeSlash` until
/// the window closes. What nobody brought forward by then is settled against
/// the bond by the block that closes it (`closing_equivocations`).
pub const DISPUTE_WINDOW_BLOCKS: u64 = 10_080;

/// Furthest ahead a request deadline or a payment expiry may sit, in blocks
/// (about a year at six-second slots).
///
/// A deadline needs a ceiling as well as a floor. Without one a requester
/// pays `max_fee = 1` for `deadline_block = u64::MAX`, `prune_expired` never
/// reaches the row, `reclaim_escrow` never matures, and the request sits in
/// the state root for the life of the chain. The agent-payment path had this
/// bound already; requests and model deadline windows now share it.
pub const MAX_DEADLINE_HORIZON_BLOCKS: u64 = 5_256_000;
pub const EQUIVOCATION_ERROR_PREFIX: &str = "EQUIVOCATION:";

#[must_use]
pub fn is_equivocation_error(error: &str) -> bool {
    error.starts_with(EQUIVOCATION_ERROR_PREFIX)
}

/// Minimum verifier stake to participate in AI inference.
/// Prevents Sybil attacks - verifiers must have economic skin-in-the-game.
pub const MIN_VERIFIER_STAKE: u64 = 1_000;

/// The default effort ceiling for an operator that never declared one.
///
/// Baseline, `1.0x`. Defaulting to `DEEPEST` would treat a machine that has
/// declared nothing as eligible for a `10.0x` request, which is precisely the
/// case the gate exists to stop.
pub const DEFAULT_OPERATOR_CEILING: EffortTier = EffortTier::BASELINE;

/// Callback events retained per address.
///
/// `callback_queue` is drained by `consume_callback_events`, which nothing in
/// Production calls: the RPC path (`bud_aiCallbackQueue` ->
/// `get_ai_callback_queue`) only *reads* the queue. So for any callback
/// Address whose owner never consumes, the vector grew for the life of the
/// Chain - and it is hashed into `AiRegistry::root` under
/// `BDLM_AI_CALLBACK_QUEUE`, so every validator rehashes the whole backlog on
/// Every block.
///
/// Bounding it per address rather than in total keeps one noisy consumer from
/// Evicting another's events. Oldest-first, matching `record_slash`: a
/// Callback that has not been collected in 256 finalized inferences is not
/// Going to be.
pub const MAX_CALLBACK_EVENTS_PER_ADDRESS: usize = 256;

/// Maximum distinct verifier result submissions stored per pending request (`DoS` bound).
///
/// Convenience: exposed for AI registry capacity checks.
pub const MAX_RESULTS_PER_REQUEST: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiRegistry {
    #[serde(with = "crate::core::map_keys")]
    pub models: BTreeMap<AiModelId, AiModelSpec>,
    #[serde(with = "crate::core::map_keys")]
    pub requests: BTreeMap<AiRequestId, AiInferenceRequest>,
    #[serde(with = "crate::core::map_keys")]
    pub results: BTreeMap<AiRequestId, Vec<AiInferenceResult>>,
    #[serde(with = "crate::core::map_keys")]
    pub outcomes: BTreeMap<AiRequestId, AiInferenceOutcome>,
    /// Set of request IDs whose `max_fee` has been reclaimed
    /// After deadline expiry without finalization. Prevents double-reclaim.
    pub reclaimed_fees: BTreeSet<AiRequestId>,
    /// Equivocation event record with block timestamp.
    /// Maps (`request_id`, `verifier_bytes`) → `block_number` when detected.
    /// Dispute window enforcement - equivocation events
    /// Expire after `DISPUTE_WINDOW_BLOCKS` blocks, preventing stale slashing.
    #[serde(with = "crate::core::map_keys")]
    pub equivocation_events: BTreeMap<(AiRequestId, [u8; 32]), u64>,
    /// Set of request IDs that have been cancelled
    /// By the requester before the deadline. Prevents double-cancel and
    /// Blocks result submission for cancelled requests.
    pub cancelled_requests: BTreeSet<AiRequestId>,
    /// AI verifier stake registry.
    /// Maps verifier address → staked amount. Verifiers must stake to
    /// Participate in AI inference; slashed amount goes to zero on equivocation.
    /// This is separate from validator stake - AI verifiers have their own
    /// Economic commitment to the inference layer.
    pub verifier_stakes: BTreeMap<Address, u64>,

    /// The effort ceiling an operator declared: the deepest tier it can serve.
    ///
    /// `src/ai_inference/effort.rs` states two rules and marks the second one,
    /// "declared capability gates eligibility", as unenforceable, because there
    /// was nowhere for an operator to declare its ceiling. This is that place.
    ///
    /// No entry means the operator declared no ceiling, and
    /// `DEFAULT_OPERATOR_CEILING` (baseline `1.0x`) applies. Silently assuming
    /// `10.0x` would treat a machine with no declared ceiling as eligible for
    /// the deepest request there is.
    #[serde(default)]
    pub verifier_effort_ceilings: BTreeMap<Address, EffortTier>,
    /// Callback event queue.
    /// When an outcome is finalized with a non-empty callback address,
    /// An event is queued here. Indexed by callback address for efficient
    /// Querying. Off-chain systems poll `bud_aiCallbackQueue` to deliver
    /// Results to registered callback addresses.
    pub callback_queue: BTreeMap<Address, Vec<AiCallbackEvent>>,
    /// Execution proof registry.
    /// Maps (`request_id`, verifier) → `AiExecutionProof`. When a verifier
    /// Submits a ZKVM-verified inference result, the proof is stored here.
    /// This enables trustless verification - the paradigm shift from
    /// "verifier says so" to "mathematics prove it."
    #[serde(with = "crate::core::map_keys")]
    pub execution_proofs: BTreeMap<(AiRequestId, [u8; 32]), AiExecutionProof>,
    /// Proofs that cleared FULL STARK verification against the registered
    /// guest program (`verify_execution_proof_full`). Only these satisfy a
    /// `require_proof` escrow release; structural-only attaches live in
    /// `execution_proofs` alone and never unlock a proof-gated payment.
    pub fully_verified_proofs: BTreeSet<(AiRequestId, [u8; 32])>,
    /// Verifier Quality of Service registry.
    /// Maps verifier address → `QoS` metrics. Enables `QoS`-aware verifier
    /// Selection for the Agentic Economy.
    pub verifier_qos: BTreeMap<Address, AiVerifierQos>,
    /// Agent-to-Agent payment registry.
    /// Maps `payment_id` → `AiAgentPayment`. Enables trustless value transfer
    /// Between AI agents in the Agentic Economy.
    #[serde(with = "crate::core::map_keys")]
    pub agent_payments: BTreeMap<[u8; 32], AiAgentPayment>,
    /// Finalized payment receipts (`payment_id` never reusable).
    #[serde(with = "crate::core::map_keys")]
    pub settled_agent_payments: BTreeMap<[u8; 32], AiAgentPaymentSettlement>,
    /// Verifier whitelist - only whitelisted verifiers
    /// Can submit results. When empty, any staked verifier can submit
    /// (permissionless mode). When non-empty, only addresses in this set
    /// Are allowed (permissioned mode). This enables governance-controlled
    /// Verifier onboarding for the Agentic Economy.
    pub verifier_whitelist: BTreeSet<Address>,
    /// Agent reputation registry.
    /// Maps agent address → `AiAgentReputation`. Tracks payment reliability,
    /// Inference quality, and uptime for trust scoring in the Agentic Economy.
    pub agent_reputations: BTreeMap<Address, AiAgentReputation>,
}

impl AiRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            models: BTreeMap::new(),
            requests: BTreeMap::new(),
            results: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            reclaimed_fees: BTreeSet::new(),
            equivocation_events: BTreeMap::new(),
            cancelled_requests: BTreeSet::new(),
            verifier_stakes: BTreeMap::new(),
            verifier_effort_ceilings: BTreeMap::new(),
            callback_queue: BTreeMap::new(),
            execution_proofs: BTreeMap::new(),
            fully_verified_proofs: BTreeSet::new(),
            verifier_qos: BTreeMap::new(),
            agent_payments: BTreeMap::new(),
            settled_agent_payments: BTreeMap::new(),
            verifier_whitelist: BTreeSet::new(),
            agent_reputations: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn model_count(&self) -> usize {
        self.models.len()
    }

    #[must_use]
    pub fn request_count(&self) -> usize {
        self.requests.len()
    }

    #[must_use]
    pub fn result_count(&self) -> usize {
        self.results.values().map(Vec::len).sum()
    }

    #[must_use]
    pub fn outcome_count(&self) -> usize {
        self.outcomes.len()
    }

    #[must_use]
    pub fn verifier_stake_count(&self) -> usize {
        self.verifier_stakes.len()
    }

    #[must_use]
    pub fn callback_event_count(&self) -> usize {
        self.callback_queue.values().map(Vec::len).sum()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.models.is_empty()
            && self.requests.is_empty()
            && self.results.is_empty()
            && self.outcomes.is_empty()
            && self.reclaimed_fees.is_empty()
            && self.equivocation_events.is_empty()
            && self.cancelled_requests.is_empty()
            && self.verifier_stakes.is_empty()
            && self.verifier_effort_ceilings.is_empty()
            && self.callback_queue.is_empty()
            && self.execution_proofs.is_empty()
            && self.fully_verified_proofs.is_empty()
            && self.verifier_qos.is_empty()
            && self.agent_payments.is_empty()
            && self.settled_agent_payments.is_empty()
            && self.verifier_whitelist.is_empty()
            && self.agent_reputations.is_empty()
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn register_model(&mut self, spec: AiModelSpec) -> Result<AiModelId, String> {
        spec.validate()?;
        // A proof-required model cannot be satisfied while the
        // production verifier is not live. Refuse registration rather than
        // accept a model whose results will only ever fail-closed.
        if spec.require_execution_proof && !crate::ai::FULL_AI_STARK_VERIFICATION_LIVE {
            return Err(
                "require_execution_proof models are not accepted until full AI STARK verification is live"
                    .into(),
            );
        }
        if spec.require_execution_proof
            && (spec.execution_program_hash.is_none() || spec.execution_dims.is_none())
        {
            return Err(
                "require_execution_proof requires execution_program_hash and execution_dims".into(),
            );
        }
        // Both fields being PRESENT is not enough; they have to agree.
        //
        // `execution_program_hash` and `execution_dims` arrive separately, and
        // nothing up to this point checked that the two describe the same
        // program. Yet at verification time the program is **rebuilt from the
        // dims** (`guest_program_for_model`) and the proof is measured against
        // the recorded hash. If the two diverge, no valid proof can ever clear
        // that model: it is registered, and permanently unverifiable.
        //
        // This is not a forgery hole. The AI path is fail-closed because it
        // takes the program from the record, not from the sender. It is a
        // silent trap though: the mistake shows up months later at verification
        // rather than at the record that caused it. We reject the inconsistency
        // where it originates.
        if let (Some(registered_hash), Some(_)) =
            (spec.execution_program_hash, spec.execution_dims.as_ref())
        {
            let rebuilt = crate::ai::execution::guest_program_for_model(&spec).map_err(|e| {
                format!("execution_dims do not describe a buildable guest program: {e}")
            })?;
            let expected = crate::ai::execution::stark_program_hash_from_words(&rebuilt);
            if registered_hash != expected {
                return Err(format!(
                    "execution_program_hash {} does not match the program execution_dims build ({})",
                    hex::encode(registered_hash),
                    hex::encode(expected)
                ));
            }
        }
        if self.models.contains_key(&spec.model_id) {
            return Err(format!(
                "Model ID {} is already registered",
                spec.model_id.to_hex()
            ));
        }
        let id = spec.model_id;
        self.models.insert(id, spec);
        Ok(id)
    }

    /// Submit an inference request with deadline enforcement.
    /// `current_block` is provided by the executor layer (defense-in-depth:
    /// Both registry and executor check deadlines independently).
    ///
    /// The read declaration is checked here, not only in the executor:
    /// `verify_id` proves the fields are self-consistent, and a request that
    /// is consistent with itself can still carry no perception declaration
    /// or a non-canonical `input_commitment`. Every caller of this method
    /// passes the same gate as the transaction path, so there is no second
    /// door into the request table.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn submit_request(
        &mut self,
        request: AiInferenceRequest,
        current_block: u64,
    ) -> Result<AiRequestId, String> {
        if !request.verify_id() {
            return Err("Request ID does not match canonical preimage".into());
        }
        // The request's own clock field is untrusted input: an unchecked
        // `submitted_at_block = u64::MAX` would push every derived deadline
        // (pruning in `prune`, the result window in `submit_result`) to
        // `u64::MAX`, turning a one-time fee into permanent state and a
        // never-closing escrow. The bound is a window, not equality: the
        // locked lifecycle tests sign requests a few blocks away from the
        // applying block, and a signed transaction may land late. Beyond
        // one horizon in either direction the field stops being a clock
        // and becomes a bloat weapon, so it is refused.
        let horizon = MAX_DEADLINE_HORIZON_BLOCKS;
        let ahead = request.submitted_at_block > current_block.saturating_add(horizon);
        let behind = current_block > request.submitted_at_block.saturating_add(horizon);
        if ahead || behind {
            return Err(format!(
                "Request submitted_at_block {} is outside the {horizon}-block window around current block {current_block}",
                request.submitted_at_block
            ));
        }
        crate::ai_inference::admit_inference_request(self, &request)?;
        let spec = match self.models.get(&request.model_id) {
            Some(s) => s,
            None => {
                return Err(format!(
                    "Model ID {} not registered",
                    request.model_id.to_hex()
                ))
            }
        };
        if !spec.active {
            return Err("Model is inactive".into());
        }
        if request.input_ref.len() as u64 > spec.max_input_ref_bytes {
            return Err("input_ref exceeds model specification limits".into());
        }
        if self.requests.contains_key(&request.request_id) {
            return Err(format!(
                "Request ID {} already exists",
                request.request_id.to_hex()
            ));
        }
        // Max_fee must be >= 1.
        // Zero-fee requests incentivize spam: verifiers earn nothing,
        // And there is no economic deterrent against frivolous requests.
        if request.max_fee == 0 {
            return Err("max_fee must be >= 1 (zero-fee requests not allowed)".into());
        }
        // Deadline enforcement (registry layer):
        // Request must not be submitted after its own deadline_block.
        if current_block > request.deadline_block {
            return Err(format!(
                "Request deadline exceeded: current_block={current_block}, deadline_block={}",
                request.deadline_block
            ));
        }
        if request.deadline_block > current_block.saturating_add(MAX_DEADLINE_HORIZON_BLOCKS) {
            return Err(format!(
                "Request deadline too far in the future: deadline_block={}, maximum is {} blocks from current_block={current_block}",
                request.deadline_block, MAX_DEADLINE_HORIZON_BLOCKS
            ));
        }
        // effort.rs rule 2: a request that fits under no authorized operator's
        // ceiling is rejected fail-closed. The alternative, accepting it and
        // quietly settling for a cheaper, shallower answer, would mean charging
        // for the tier the requester signed without ever meeting it.
        if let Some(reason) = self.unservable_reason(request.effort) {
            return Err(format!("Request is unservable: {reason}"));
        }
        let id = request.request_id;
        self.requests.insert(id, request);
        Ok(id)
    }

    /// Submit an inference result with deadline + dispute enforcement.
    /// `current_block` is provided by the executor layer (defense-in-depth).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn submit_result(
        &mut self,
        result: AiInferenceResult,
        current_block: u64,
    ) -> Result<Option<AiInferenceOutcome>, String> {
        // Security review (HIGH): an outcome counted without the verifier's
        // identity being checked, so any address could contribute to
        // `agreement_threshold` under a made-up verifier. An outcome is now
        // accepted only from an authorized verifier: one that meets the stake
        // threshold, and is on the list when whitelist mode is on.
        if !self.is_verifier_authorized(&result.verifier) {
            return Err(format!(
                "Verifier {} is not authorized to submit AI results",
                result.verifier.to_hex()
            ));
        }
        let request = match self.requests.get(&result.request_id) {
            Some(r) => r.clone(),
            None => {
                return Err(format!(
                    "Request ID {} not found",
                    result.request_id.to_hex()
                ))
            }
        };
        // The result's block is the chain's block. The executor already
        // overwrites the payload field with the consensus height, but this
        // method is also reached by callers that do not; a verifier-chosen
        // value fed the QoS clock and `finalized_at_block`, and a value of
        // `u64::MAX` kept the outcome out of `prune_expired` forever.
        if result.submitted_at_block != current_block {
            return Err(format!(
                "Result submitted_at_block {} is not the current block {current_block}",
                result.submitted_at_block
            ));
        }
        let spec = match self.models.get(&request.model_id) {
            Some(s) => s.clone(),
            None => return Err("Associated model for request not found".into()),
        };
        // Enforce per-verifier effort ceiling so an operator whose hardware only
        // reaches a shallow tier cannot answer and finalize a deep-effort request
        // merely because another operator registered a higher ceiling.
        let verifier_ceiling = self.effort_ceiling(&result.verifier);
        if verifier_ceiling < request.effort {
            return Err(format!(
                "Verifier {} effort ceiling {} is below requested effort tier {}",
                result.verifier.to_hex(),
                verifier_ceiling,
                request.effort
            ));
        }
        if result.output_ref.len() as u64 > spec.max_output_ref_bytes {
            return Err("output_ref exceeds model specification limits".into());
        }
        // The commitment has to be the canonical one over the bytes it names,
        // which is the check request admission already makes on
        // `input_commitment`. Without it a verifier can group on the honest
        // commitment and ship different bytes: the outcome serves
        // `output_ref`, the output NFT and Data Market `DataAsset` are minted from
        // it, and no dispute path covers the mismatch.
        let canonical = crate::ai::types::canonical_output_commitment(result.output_ref.as_slice());
        if result.output_commitment != canonical {
            return Err(format!(
                "Result output_commitment {} does not commit to output_ref (canonical {})",
                hex::encode(result.output_commitment),
                hex::encode(canonical)
            ));
        }
        // Deadline enforcement (registry layer):
        // Result must arrive before the request's deadline_block AND
        // Within result_deadline_blocks of the request's submission.
        if current_block > request.deadline_block {
            return Err(format!(
                "Result submitted after request deadline: current_block={current_block}, deadline_block={}",
                request.deadline_block
            ));
        }
        let result_deadline = request
            .submitted_at_block
            .saturating_add(spec.result_deadline_blocks);
        if current_block > result_deadline {
            return Err(format!(
                "Result deadline exceeded: current_block={current_block}, result_deadline={result_deadline}"
            ));
        }

        // Result nonce enforcement:
        // Result_nonce must be >= 1 (zero is invalid - prevents accidental/ambiguous submissions).
        if result.result_nonce == 0 {
            return Err("result_nonce must be >= 1 (zero is invalid)".into());
        }

        // Equivocation detection:
        // If this verifier already submitted a result with a DIFFERENT
        // Commitment for the same request, that is equivocation.
        let already_submitted = self
            .results
            .get(&result.request_id)
            .and_then(|entries| entries.iter().find(|r| r.verifier == result.verifier));
        if let Some(existing) = already_submitted {
            if existing.output_commitment == result.output_commitment {
                return Err("Verifier has already submitted a result for this request".into());
            } else {
                // Record the equivocation event on-chain
                // With block timestamp (dispute window).
                // Before returning the error. This enables future slashing
                // Hooks and dispute resolution mechanisms.
                self.equivocation_events
                    .insert((result.request_id, result.verifier.0), current_block);

                // Record equivocation in QoS.
                self.verifier_qos
                    .entry(result.verifier)
                    .or_insert_with(|| AiVerifierQos::new(result.verifier))
                    .record_equivocation();
                return Err(format!(
                    "{} verifier {:?} submitted conflicting commitments for request {} - dispute flagged",
                    EQUIVOCATION_ERROR_PREFIX,
                    result.verifier,
                    result.request_id.to_hex()
                ));
            }
        }

        // Reject results for cancelled requests.
        // A cancelled request should never reach finalization.
        if self.cancelled_requests.contains(&result.request_id) {
            return Err(format!(
                "Request {} has been cancelled - results not accepted",
                result.request_id.to_hex()
            ));
        }
        // A reclaimed fee is terminal too. The deadline check above already
        // refuses a result this late; this names the state instead of
        // relying on the order of the two windows.
        if self.reclaimed_fees.contains(&result.request_id) {
            return Err(format!(
                "Request {} fee was reclaimed - results not accepted",
                result.request_id.to_hex()
            ));
        }
        // Once an outcome is finalized (and after equivocation check above has
        // caught any conflicting re-submission by an earlier participant), ignore
        // new late submissions without bloating result storage or inflating QoS.
        if self.outcomes.contains_key(&result.request_id) {
            return Ok(None);
        }
        let existing_len = self.results.get(&result.request_id).map_or(0, Vec::len);
        if existing_len >= MAX_RESULTS_PER_REQUEST {
            return Err(format!(
                "Request {} reached MAX_RESULTS_PER_REQUEST ({MAX_RESULTS_PER_REQUEST})",
                result.request_id.to_hex()
            ));
        }
        let entries = self.results.entry(result.request_id).or_default();
        entries.push(result.clone());

        // Record verifier QoS metrics.
        let response_blocks = result.submitted_at_block.saturating_sub(
            self.requests
                .get(&result.request_id)
                .map_or(0, |r| r.submitted_at_block),
        );
        self.verifier_qos
            .entry(result.verifier)
            .or_insert_with(|| AiVerifierQos::new(result.verifier))
            .record_result(response_blocks, result.submitted_at_block);

        // Check if we reached agreement threshold for this commitment.
        // Hardening: when model.require_execution_proof, only verifiers that
        // already attached a verified execution proof count toward agreement,
        // and any verifier flagged for equivocation on this request is excluded
        // from quorum, fee sharing, and finalization QoS credit.
        let first_output_ref = entries
            .iter()
            .find(|r| r.output_commitment == result.output_commitment)
            .map_or_else(|| result.output_ref.clone(), |r| r.output_ref.clone());
        let candidates: Vec<(Address, [u8; 32])> = entries
            .iter()
            .filter(|r| r.output_commitment == result.output_commitment)
            .map(|r| (r.verifier, r.output_commitment))
            .collect();
        // Drop mutable borrow of `results` before querying execution_proofs.
        let request_id_for_proof = result.request_id;
        let mut agreeing_verifiers = Vec::new();
        for (verifier, _) in candidates {
            if self.has_equivocated(&request_id_for_proof, &verifier) {
                continue;
            }
            if spec.require_execution_proof
                && !self.has_verified_execution_proof(&request_id_for_proof, &verifier)
            {
                continue;
            }
            agreeing_verifiers.push(verifier);
        }

        if agreeing_verifiers.len() as u32 >= spec.agreement_threshold
            && !self.outcomes.contains_key(&result.request_id)
        {
            agreeing_verifiers.sort();
            // Carry the callback address from the original request
            // Into the finalized outcome, so consumers can be notified.
            let callback = request.callback;
            let outcome = AiInferenceOutcome {
                request_id: result.request_id,
                output_commitment: result.output_commitment,
                output_ref: first_output_ref,
                agreeing_verifiers,
                finalized_at_block: result.submitted_at_block,
                callback,
            };
            self.outcomes.insert(result.request_id, outcome.clone());

            // Record finalization in QoS for agreeing verifiers.
            for verifier_addr in &outcome.agreeing_verifiers {
                if let Some(qos) = self.verifier_qos.get_mut(verifier_addr) {
                    qos.record_finalization();
                }
            }

            // Record callback event if callback address is set.
            // The callback queue allows off-chain systems to discover finalized
            // Outcomes that need to be delivered to registered callback addresses.
            if let Some(ref cb_addr) = outcome.callback {
                let event = AiCallbackEvent {
                    request_id: outcome.request_id,
                    output_commitment: outcome.output_commitment,
                    finalized_at_block: outcome.finalized_at_block,
                    callback_address: *cb_addr,
                };
                self.enqueue_callback_event(*cb_addr, event);
            }

            return Ok(Some(outcome));
        }

        Ok(None)
    }

    #[must_use]
    pub fn get_outcome(&self, request_id: &AiRequestId) -> Option<&AiInferenceOutcome> {
        self.outcomes.get(request_id)
    }

    /// Accessor: get a pending (non-finalized) request by ID.
    #[must_use]
    pub fn get_request(&self, request_id: &AiRequestId) -> Option<&AiInferenceRequest> {
        self.requests.get(request_id)
    }

    /// Deactivate a model. Only the model owner can deactivate.
    /// An inactive model rejects new inference requests, but existing pending
    /// Requests/results continue to be processed normally.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn deactivate_model(
        &mut self,
        model_id: &AiModelId,
        caller: &Address,
    ) -> Result<(), String> {
        let spec = self
            .models
            .get_mut(model_id)
            .ok_or_else(|| format!("Model ID {} not found", model_id.to_hex()))?;

        if spec.owner != *caller {
            return Err(format!(
                "Only the model owner can deactivate model {}",
                model_id.to_hex()
            ));
        }

        if !spec.active {
            return Err(format!("Model {} is already inactive", model_id.to_hex()));
        }

        spec.active = false;
        Ok(())
    }

    /// Reactivate a previously deactivated model. Only the model owner can reactivate.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn reactivate_model(
        &mut self,
        model_id: &AiModelId,
        caller: &Address,
    ) -> Result<(), String> {
        let spec = self
            .models
            .get_mut(model_id)
            .ok_or_else(|| format!("Model ID {} not found", model_id.to_hex()))?;

        if spec.owner != *caller {
            return Err(format!(
                "Only the model owner can reactivate model {}",
                model_id.to_hex()
            ));
        }

        if spec.active {
            return Err(format!("Model {} is already active", model_id.to_hex()));
        }

        spec.active = true;
        Ok(())
    }

    /// Update mutable model specification fields.
    /// Only the model owner can update. Immutable fields (`model_id`, `model_hash`,
    /// Owner, version) cannot be changed - those require registering a new model.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    #[allow(clippy::too_many_arguments)]
    pub fn update_model_spec(
        &mut self,
        model_id: &AiModelId,
        caller: &Address,
        min_verifier_count: u32,
        agreement_threshold: u32,
        max_input_ref_bytes: u64,
        max_output_ref_bytes: u64,
        request_deadline_blocks: u64,
        result_deadline_blocks: u64,
    ) -> Result<(), String> {
        let owner = self
            .models
            .get(model_id)
            .map(|spec| spec.owner)
            .ok_or_else(|| format!("Model ID {} not found", model_id.to_hex()))?;

        if owner != *caller {
            return Err(format!(
                "Only the model owner can update model {}",
                model_id.to_hex()
            ));
        }

        // A pending request binds only `model_id`; `submit_result` and
        // `reclaim_fee` read the thresholds, the output limit and the
        // deadline window from the current spec. An update while requests
        // are open would change the terms after the requester signed them,
        // and the version bump does not help because the request does not
        // carry the version. The terms stay fixed until every request on
        // the model has settled or been retired.
        //
        // Cancelled and reclaimed requests are terminal too: their escrow
        // already went back and `submit_result` refuses further results for
        // them. Counting them as pending kept the spec pinned until
        // `prune_expired` retired the row a full retention window later.
        let pending = self
            .requests
            .iter()
            .filter(|(id, req)| {
                req.model_id == *model_id
                    && !self.outcomes.contains_key(*id)
                    && !self.cancelled_requests.contains(*id)
                    && !self.reclaimed_fees.contains(*id)
            })
            .count();
        if pending > 0 {
            return Err(format!(
                "Model {} has {pending} pending request(s); its terms cannot change until they settle",
                model_id.to_hex()
            ));
        }
        let spec = self
            .models
            .get_mut(model_id)
            .ok_or_else(|| format!("Model ID {} not found", model_id.to_hex()))?;

        // Validate the candidate through the same `AiModelSpec::validate` that
        // registration uses, so an update cannot reach a state registration
        // would have refused (the ref-byte caps were missing from an earlier
        // hand-written copy of these checks).
        let mut candidate = spec.clone();
        candidate.min_verifier_count = min_verifier_count;
        candidate.agreement_threshold = agreement_threshold;
        candidate.max_input_ref_bytes = max_input_ref_bytes;
        candidate.max_output_ref_bytes = max_output_ref_bytes;
        candidate.request_deadline_blocks = request_deadline_blocks;
        candidate.result_deadline_blocks = result_deadline_blocks;
        candidate.validate()?;

        spec.min_verifier_count = min_verifier_count;
        spec.agreement_threshold = agreement_threshold;
        spec.max_input_ref_bytes = max_input_ref_bytes;
        spec.max_output_ref_bytes = max_output_ref_bytes;
        spec.request_deadline_blocks = request_deadline_blocks;
        spec.result_deadline_blocks = result_deadline_blocks;

        // Auto-increment version on spec update.
        // Every spec change produces a new version number, providing a clear
        // On-chain audit trail. External systems can detect spec mutations
        // By comparing version values. The version is immutable from the
        // Caller's perspective - only this method may increment it.
        spec.version = spec.version.saturating_add(1);

        Ok(())
    }

    /// Transfer model ownership to a new address.
    /// Only the current owner can transfer. The new owner gains full control
    /// (deactivation, reactivation, spec updates, further transfers).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn transfer_model_ownership(
        &mut self,
        model_id: &AiModelId,
        caller: &Address,
        new_owner: Address,
    ) -> Result<(), String> {
        let spec = self
            .models
            .get_mut(model_id)
            .ok_or_else(|| format!("Model ID {} not found", model_id.to_hex()))?;

        if spec.owner != *caller {
            return Err(format!(
                "Only the model owner can transfer ownership of model {}",
                model_id.to_hex()
            ));
        }

        if spec.owner == new_owner {
            return Err("New owner must be different from current owner".into());
        }

        spec.owner = new_owner;
        Ok(())
    }

    /// Prune expired requests, results, and reclaimed fees
    /// That are older than `current_block - retention_blocks`.
    /// This prevents unbounded state growth (state bloat) while preserving
    /// Recently-expired data for a configurable retention window.
    ///
    /// Prunable items:
    /// - Requests whose effective deadline has passed + `retention_blocks`,
    ///   reclaimed and cancelled ones included
    /// - Results associated with pruned requests
    /// - Outcomes that have been finalized + `retention_blocks`
    /// - Reclaimed and cancelled markers whose request row is gone
    ///
    /// Returns `(pruned, refunds)`. `refunds` holds one `(requester, max_fee)`
    /// entry for every pruned request row whose escrow was neither reclaimed
    /// nor cancelled. The row is the last on-chain reference to that escrow,
    /// so the caller must credit the requester; otherwise the fee vanishes
    /// from supply accounting without being returned, burned, or paid.
    pub fn prune_expired(
        &mut self,
        current_block: u64,
        retention_blocks: u64,
    ) -> (usize, Vec<(Address, u64)>) {
        let mut pruned = 0;
        let mut refunds: Vec<(Address, u64)> = Vec::new();

        // Prune expired, unfinalized requests (and their results). A
        // reclaimed or cancelled request is terminal: nothing can act on it
        // again, so it retires on the same schedule. Reclaimed rows used to
        // be kept, and their markers were swept only once the row was gone,
        // so both stayed in `state_root` forever.
        let expired_request_ids: Vec<AiRequestId> = self
            .requests
            .iter()
            .filter(|(id, req)| {
                if self.outcomes.contains_key(id) {
                    return false; // finalized requests retire with their outcome
                }
                // Check if deadline + retention has passed
                let model = self.models.get(&req.model_id);
                let result_deadline = model.map_or(0, |m| {
                    req.submitted_at_block
                        .saturating_add(m.result_deadline_blocks)
                });
                let effective_deadline = std::cmp::max(req.deadline_block, result_deadline);
                current_block > effective_deadline.saturating_add(retention_blocks)
            })
            .map(|(id, _)| *id)
            .collect();

        for id in &expired_request_ids {
            // An unfinalized row that was neither reclaimed nor cancelled
            // still holds the requester's escrowed max_fee (debited at
            // request time). Pruning it without a refund would silently
            // drop the fee out of supply accounting.
            if !self.reclaimed_fees.contains(id) && !self.cancelled_requests.contains(id) {
                if let Some(req) = self.requests.get(id) {
                    refunds.push((req.requester, req.max_fee));
                }
            }
            self.requests.remove(id);
            self.results.remove(id);
            pruned += 1;
        }

        // The terminal markers guard the refund paths of a request row.
        // Once the row is gone every path refuses with "not found", so a
        // marker without a row is dead weight in `state_root`.
        let requests = &self.requests;
        let before = self.reclaimed_fees.len() + self.cancelled_requests.len();
        self.reclaimed_fees.retain(|id| requests.contains_key(id));
        self.cancelled_requests
            .retain(|id| requests.contains_key(id));
        pruned += before - (self.reclaimed_fees.len() + self.cancelled_requests.len());

        // Prune finalized outcomes older than retention
        let prunable_outcomes: Vec<AiRequestId> = self
            .outcomes
            .iter()
            .filter(|(_, outcome)| {
                current_block > outcome.finalized_at_block.saturating_add(retention_blocks)
            })
            .map(|(id, _)| *id)
            .collect();

        for id in &prunable_outcomes {
            self.outcomes.remove(id);
            self.results.remove(id);
            self.requests.remove(id);
            pruned += 1;
        }

        // A callback event outlives its outcome only for a consumer that
        // never collects it. The per-address cap bounds one queue; it does
        // not bound how many addresses hold one, and every distinct
        // `callback` address in a request opened a new key that nothing
        // removed. An event retires on the same schedule as its outcome,
        // and an empty queue goes with it.
        let mut retired = 0usize;
        self.callback_queue.retain(|_, events| {
            let kept = events.len();
            events.retain(|event| {
                current_block <= event.finalized_at_block.saturating_add(retention_blocks)
            });
            retired += kept - events.len();
            !events.is_empty()
        });
        pruned += retired;

        // An execution proof is keyed by its request. Once the request is
        // gone (expired unfinalized, or its outcome retired) the proof has no
        // reader left, but up to 256 KiB of `proof_bytes` per verifier stayed
        // in the map and was rehashed into `state_root` on every block. The
        // settled agent-payment receipts are deliberately not swept here:
        // `submit_agent_payment` refuses a `payment_id` found among them,
        // and `payment_id` is caller-supplied rather than derived, so the
        // receipt is the replay guard, not a record of one.
        let retired_requests: BTreeSet<AiRequestId> = expired_request_ids
            .iter()
            .chain(prunable_outcomes.iter())
            .copied()
            .collect();
        let before = self.execution_proofs.len();
        self.execution_proofs
            .retain(|(request_id, _), _| !retired_requests.contains(request_id));
        pruned += before - self.execution_proofs.len();

        let before_verified = self.fully_verified_proofs.len();
        self.fully_verified_proofs
            .retain(|(request_id, _)| !retired_requests.contains(request_id));
        pruned += before_verified - self.fully_verified_proofs.len();

        (pruned, refunds)
    }
    ///
    /// After a request's deadline has passed without reaching agreement threshold,
    /// The requester can reclaim their escrowed `max_fee`. This prevents fee leaks
    /// Where `max_fee` is deducted but never distributed (no verifiers, insufficient
    /// Agreement, or deadline expiry before threshold reached).
    ///
    /// Returns `(requester_address, max_fee)` on success.
    /// Errors if: request not found, already finalized, not yet expired,
    /// already reclaimed, or already cancelled (the refund went out then).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn reclaim_fee(
        &mut self,
        request_id: &AiRequestId,
        current_block: u64,
    ) -> Result<(Address, u64), String> {
        let claim = self.check_reclaimable(request_id, current_block)?;
        self.reclaimed_fees.insert(*request_id);
        Ok(claim)
    }

    /// Read-only form of [`Self::reclaim_fee`]: applies every rule and changes nothing.
    /// The status query uses it, so no registry copy is needed.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn check_reclaimable(
        &self,
        request_id: &AiRequestId,
        current_block: u64,
    ) -> Result<(Address, u64), String> {
        let request = self
            .requests
            .get(request_id)
            .ok_or_else(|| format!("Request {} not found", request_id.to_hex()))?;

        // Must not already have an outcome (finalized request → fee belongs to verifiers)
        if self.outcomes.contains_key(request_id) {
            return Err(format!(
                "Request {} has been finalized - fee belongs to verifiers",
                request_id.to_hex()
            ));
        }

        // Must not have been already reclaimed
        if self.reclaimed_fees.contains(request_id) {
            return Err(format!(
                "Request {} fee already reclaimed",
                request_id.to_hex()
            ));
        }

        // A cancelled request has already had its max_fee refunded by
        // `cancel_request`; reclaiming it again would pay the same escrow twice.
        if self.cancelled_requests.contains(request_id) {
            return Err(format!(
                "Request {} was cancelled - fee already refunded",
                request_id.to_hex()
            ));
        }

        // Deadline must have passed (both request deadline and result deadline)
        let spec = self
            .models
            .get(&request.model_id)
            .ok_or_else(|| "Associated model for request not found".to_string())?;
        let result_deadline = request
            .submitted_at_block
            .saturating_add(spec.result_deadline_blocks);
        let effective_deadline = std::cmp::max(request.deadline_block, result_deadline);

        if current_block <= effective_deadline {
            return Err(format!(
                "Request {} not yet expired: current_block={current_block}, effective_deadline={effective_deadline}",
                request_id.to_hex()
            ));
        }

        Ok((request.requester, request.max_fee))
    }

    /// Cancel a pending inference request.
    /// Only the original requester can cancel, and only while no operator has
    /// answered. A cancelled request cannot receive results and its `max_fee`
    /// is refunded exactly once, here; `reclaim_fee` refuses a cancelled
    /// request afterwards. Cancellation is irreversible.
    ///
    /// Returns `(requester, max_fee)` on success for the executor to process refund.
    /// Errors if: request not found, not the requester, already finalized,
    /// already reclaimed, already cancelled, or already answered.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn cancel_request(
        &mut self,
        request_id: &AiRequestId,
        caller: &Address,
        _current_block: u64,
    ) -> Result<(Address, u64), String> {
        let request = self
            .requests
            .get(request_id)
            .ok_or_else(|| format!("Request {} not found", request_id.to_hex()))?;

        // Only the requester can cancel
        if request.requester != *caller {
            return Err(format!(
                "Only the requester can cancel request {}",
                request_id.to_hex()
            ));
        }

        // Cannot cancel an already-finalized request
        if self.outcomes.contains_key(request_id) {
            return Err(format!(
                "Request {} has been finalized - cannot cancel",
                request_id.to_hex()
            ));
        }

        // Cannot cancel an already-reclaimed request
        if self.reclaimed_fees.contains(request_id) {
            return Err(format!(
                "Request {} fee already reclaimed - cannot cancel",
                request_id.to_hex()
            ));
        }

        // Cannot cancel an already-cancelled request
        if self.cancelled_requests.contains(request_id) {
            return Err(format!("Request {} already cancelled", request_id.to_hex()));
        }

        // An answer is public the moment it is on chain: `output_ref` travels
        // in the result itself. A requester that could still cancel would
        // read the first answer, take the whole fee back and leave the
        // operator that did the work with nothing. From the first answer on,
        // the request ends in agreement or at its deadline, and the deadline
        // returns the fee.
        if self
            .results
            .get(request_id)
            .is_some_and(|entries| !entries.is_empty())
        {
            return Err(format!(
                "Request {} already has an answer - it ends in agreement or at its deadline",
                request_id.to_hex()
            ));
        }

        // No deadline check: cancellation is for a requester who no longer
        // wants to wait, so it is allowed for as long as nobody has answered.
        // Results submitted after this point are rejected by `submit_result`.
        let requester = request.requester;
        let max_fee = request.max_fee;

        self.cancelled_requests.insert(*request_id);

        Ok((requester, max_fee))
    }

    /// Check if a verifier has equivocated on a request.
    /// Returns true if the (`request_id`, verifier) pair is in the equivocation record
    /// AND the dispute window has not expired.
    #[must_use]
    pub fn has_equivocated(&self, request_id: &AiRequestId, verifier: &Address) -> bool {
        self.equivocation_events
            .contains_key(&(*request_id, verifier.0))
    }

    /// Whether an operator still has an observable inference or dispute duty.
    /// Scheduler assignments will extend this predicate when their state is
    /// Introduced; today it covers submitted results and live equivocation
    /// Windows so a participant cannot unbond while its work is unresolved.
    #[must_use]
    pub fn operator_has_open_obligations(&self, operator: &Address, current_block: u64) -> bool {
        let has_open_result = self.results.iter().any(|(request_id, results)| {
            if !results.iter().any(|result| &result.verifier == operator) {
                return false;
            }
            if results
                .iter()
                .filter(|result| &result.verifier == operator)
                .any(|result| {
                    current_block
                        <= result
                            .submitted_at_block
                            .saturating_add(DISPUTE_WINDOW_BLOCKS)
                })
            {
                return true;
            }
            if self.outcomes.contains_key(request_id)
                || self.cancelled_requests.contains(request_id)
                || self.reclaimed_fees.contains(request_id)
            {
                return false;
            }
            let Some(request) = self.requests.get(request_id) else {
                return false;
            };
            let result_deadline =
                self.models
                    .get(&request.model_id)
                    .map_or(request.deadline_block, |model| {
                        request
                            .submitted_at_block
                            .saturating_add(model.result_deadline_blocks)
                    });
            current_block <= request.deadline_block.max(result_deadline)
        });
        if has_open_result {
            return true;
        }

        self.equivocation_events
            .iter()
            .any(|((_, address), detected_block)| {
                *address == operator.0
                    && current_block <= detected_block.saturating_add(DISPUTE_WINDOW_BLOCKS)
            })
    }

    /// Check if an equivocation event is still within
    /// The dispute window. Returns false if the event expired.
    #[must_use]
    pub fn is_disputable(
        &self,
        request_id: &AiRequestId,
        verifier: &Address,
        current_block: u64,
    ) -> bool {
        match self.equivocation_events.get(&(*request_id, verifier.0)) {
            Some(&detected_block) => {
                current_block <= detected_block.saturating_add(DISPUTE_WINDOW_BLOCKS)
            }
            None => false,
        }
    }

    /// Get the total count of equivocation events
    /// For a specific verifier across all requests.
    #[must_use]
    pub fn equivocation_count_for_verifier(&self, verifier: &Address) -> usize {
        self.equivocation_events
            .iter()
            .filter(|((_, addr), _)| *addr == verifier.0)
            .count()
    }

    /// Check if a request has been cancelled.
    #[must_use]
    pub fn is_cancelled(&self, request_id: &AiRequestId) -> bool {
        self.cancelled_requests.contains(request_id)
    }

    /// Slash a verifier for equivocation.
    /// Now enforces dispute window - cannot slash after `DISPUTE_WINDOW_BLOCKS`
    /// Have passed since the equivocation was detected.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn slash_equivocator(
        &mut self,
        request_id: &AiRequestId,
        verifier: &Address,
        current_block: u64,
    ) -> Result<(Address, u64), String> {
        let key = (*request_id, verifier.0);
        match self.equivocation_events.get(&key) {
            Some(&detected_block) => {
                if current_block > detected_block.saturating_add(DISPUTE_WINDOW_BLOCKS) {
                    return Err(format!(
                        "Dispute window expired for verifier {} on request {} (detected at block {}, window {} blocks)",
                        verifier.to_hex(),
                        request_id.to_hex(),
                        detected_block,
                        DISPUTE_WINDOW_BLOCKS
                    ));
                }
            }
            None => {
                return Err(format!(
                    "No equivocation record for verifier {} on request {}",
                    verifier.to_hex(),
                    request_id.to_hex()
                ));
            }
        }
        // The bond that stood behind every answer of this operator is gone,
        // so none of them may count toward an agreement that is still open.
        // The event alone kept its answer to this request out of the quorum;
        // removing the event without the answer let the slashed operator vote
        // again and share the fee.
        let answered: Vec<AiRequestId> = self
            .results
            .iter()
            .filter(|(_, entries)| entries.iter().any(|entry| entry.verifier == *verifier))
            .map(|(id, _)| *id)
            .collect();
        for id in &answered {
            self.discard_open_answer(id, verifier);
        }
        self.equivocation_events.remove(&key);

        // Slash verifier stake if present.
        // Return the staked amount that was seized.
        let seized_stake = self.verifier_stakes.get(verifier).copied().unwrap_or(0);
        self.unseat_operator(verifier);
        // An explicit whitelist seat is revoked alongside the slashed stake,
        // so an equivocating verifier loses privileged status.
        self.verifier_whitelist.remove(verifier);

        Ok((*verifier, seized_stake))
    }

    /// Drops what `verifier` answered on `request_id`, with the proof beside
    /// it, unless an outcome already stands on the request.
    fn discard_open_answer(&mut self, request_id: &AiRequestId, verifier: &Address) {
        if self.outcomes.contains_key(request_id) {
            return;
        }
        if let Some(entries) = self.results.get_mut(request_id) {
            entries.retain(|entry| entry.verifier != *verifier);
            if entries.is_empty() {
                self.results.remove(request_id);
            }
        }
        let key = (*request_id, verifier.0);
        self.execution_proofs.remove(&key);
        self.fully_verified_proofs.remove(&key);
    }

    /// The operator's authority in this layer ends: its stake and the ceiling
    /// it declared with it. Called when the bond starts to leave and when it
    /// is slashed, so no row outlives the bond it speaks for. A row that did
    /// kept answering for the deepest tier the layer can serve.
    pub(crate) fn unseat_operator(&mut self, operator: &Address) {
        self.verifier_stakes.remove(operator);
        self.verifier_effort_ceilings.remove(operator);
    }

    /// Recorded conflicts whose window closes at `current_block`: the last
    /// block at which they can still be settled against the bond.
    pub(crate) fn closing_equivocations(&self, current_block: u64) -> Vec<(AiRequestId, Address)> {
        self.equivocation_events
            .iter()
            .filter(|(_, detected_block)| {
                current_block == detected_block.saturating_add(DISPUTE_WINDOW_BLOCKS)
            })
            .map(|((request_id, verifier), _)| (*request_id, Address(*verifier)))
            .collect()
    }

    // ===================== Verifier Stake =====================

    /// Lock stake for an AI verifier.
    /// Verifiers must stake to participate in AI inference.
    /// This stake is slashable on equivocation, economic skin-in-the-game.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn lock_verifier_stake(&mut self, verifier: &Address, amount: u64) -> Result<u64, String> {
        if amount == 0 {
            return Err("Verifier stake must be > 0".into());
        }
        let current = self.verifier_stakes.get(verifier).copied().unwrap_or(0);
        let new_stake = current
            .checked_add(amount)
            .ok_or_else(|| "Verifier stake overflow".to_string())?;
        self.verifier_stakes.insert(*verifier, new_stake);
        Ok(new_stake)
    }

    /// Declares an operator's effort ceiling.
    ///
    /// The ceiling is the deepest tier the operator's machine can actually
    /// serve. This is the declaration point rule 2 in `effort.rs` needs, and
    /// `AiOperatorBond` carries the declaration.
    ///
    /// Only an operator that meets the stake threshold may declare: otherwise
    /// an address with no stake could write a ceiling. The whitelist is not
    /// asked here, because `authorized_ceilings` counts only operators that
    /// are authorized when it is read, and an operator may be listed after it
    /// bonded.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn declare_effort_ceiling(
        &mut self,
        verifier: &Address,
        ceiling: EffortTier,
    ) -> Result<(), String> {
        if self.verifier_stake(verifier) < MIN_VERIFIER_STAKE {
            return Err(format!(
                "Verifier {} is not authorized to declare an effort ceiling",
                verifier.to_hex()
            ));
        }
        self.verifier_effort_ceilings.insert(*verifier, ceiling);
        Ok(())
    }

    /// The ceiling the operator declared, or `DEFAULT_OPERATOR_CEILING`.
    #[must_use]
    pub fn effort_ceiling(&self, verifier: &Address) -> EffortTier {
        self.verifier_effort_ceilings
            .get(verifier)
            .copied()
            .unwrap_or(DEFAULT_OPERATOR_CEILING)
    }

    /// The ceilings declared by the operators authorized right now.
    fn authorized_ceilings(&self) -> Vec<EffortTier> {
        self.verifier_stakes
            .keys()
            .filter(|v| self.is_verifier_authorized(v))
            .map(|v| self.effort_ceiling(v))
            .collect()
    }

    /// Returns why a request fits under no authorized operator's ceiling.
    ///
    /// `effort.rs` Rule 2: "a request above every declared ceiling must fail
    /// closed rather than be silently downgraded to a cheaper answer."
    /// `None` = serviceable.
    #[must_use]
    pub fn unservable_reason(&self, tier: EffortTier) -> Option<String> {
        let ceilings = self.authorized_ceilings();
        // With no authorized operator at all this is a liveness problem, not an
        // admission one: the request will not finalize, but rejecting it is not
        // right either, since operators can join after a request arrives. What
        // rule 2 guards is the case where operators DO exist and none of them
        // can reach the requested depth.
        if ceilings.is_empty() {
            return None;
        }
        if tier_is_servable(tier, ceilings.iter().copied()) {
            return None;
        }
        let best = ceilings
            .iter()
            .copied()
            .max()
            .unwrap_or(DEFAULT_OPERATOR_CEILING);
        Some(format!(
            "effort tier {tier} exceeds every declared operator ceiling (deepest {best})"
        ))
    }

    /// Withdraw verifier stake (only if no pending equivocation).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn withdraw_verifier_stake(
        &mut self,
        verifier: &Address,
        amount: u64,
        current_block: u64,
    ) -> Result<u64, String> {
        if amount == 0 {
            return Err("Withdrawal amount must be > 0".into());
        }
        // Cannot withdraw if there are active equivocation events
        let has_pending = self
            .equivocation_events
            .iter()
            .any(|((_, addr), &detected_block)| {
                *addr == verifier.0
                    && current_block <= detected_block.saturating_add(DISPUTE_WINDOW_BLOCKS)
            });
        if has_pending {
            return Err(format!(
                "Cannot withdraw stake: verifier {} has pending equivocation disputes",
                verifier.to_hex()
            ));
        }
        // Refuse unbonding while any submitted result is still inside its live
        // request or post-submission dispute window; otherwise a Byzantine
        // verifier submits a result and drains its slashable stake in the very
        // same block before a conflicting submission or fraud challenge lands.
        if self.operator_has_open_obligations(verifier, current_block) {
            return Err(format!(
                "Cannot withdraw stake: verifier {} has open inference or dispute obligations",
                verifier.to_hex()
            ));
        }
        let current = self
            .verifier_stakes
            .get(verifier)
            .copied()
            .ok_or_else(|| format!("No stake found for verifier {}", verifier.to_hex()))?;
        if amount > current {
            return Err(format!(
                "Withdrawal {amount} exceeds staked amount {current}"
            ));
        }
        let remaining = current.saturating_sub(amount);
        if remaining == 0 {
            self.verifier_stakes.remove(verifier);
            self.verifier_effort_ceilings.remove(verifier);
        } else {
            self.verifier_stakes.insert(*verifier, remaining);
            if !self.is_verifier_authorized(verifier) {
                self.verifier_effort_ceilings.remove(verifier);
            }
        }
        Ok(amount)
    }

    /// Check if a verifier has staked.
    #[must_use]
    pub fn is_staked_verifier(&self, verifier: &Address) -> bool {
        self.verifier_stakes.contains_key(verifier)
    }

    /// Get verifier's staked amount.
    #[must_use]
    pub fn verifier_stake(&self, verifier: &Address) -> u64 {
        self.verifier_stakes.get(verifier).copied().unwrap_or(0)
    }

    /// Expire old equivocation events past dispute window.
    /// Called during pruning to clean up stale events.
    ///
    /// The answer goes with the event: the event is what keeps it out of the
    /// quorum, and a request may stay open longer than the window.
    pub fn expire_dispute_window(&mut self, current_block: u64) -> usize {
        let expired: Vec<_> = self
            .equivocation_events
            .iter()
            .filter(|(_, &detected_block)| {
                current_block > detected_block.saturating_add(DISPUTE_WINDOW_BLOCKS)
            })
            .map(|(k, _)| *k)
            .collect();
        let count = expired.len();
        for (request_id, verifier) in expired {
            self.discard_open_answer(&request_id, &Address(verifier));
            self.equivocation_events.remove(&(request_id, verifier));
        }
        count
    }

    // ===================== Dispute Resolution RPC =====================

    /// Get comprehensive dispute status for a (request, verifier) pair.
    /// Returns whether the verifier equivocated, whether the dispute window is
    /// Still open, and verifier stake information. Used by `bud_aiSlashingStatus` RPC.
    #[must_use]
    pub fn get_dispute_status(
        &self,
        request_id: &AiRequestId,
        verifier: &Address,
        current_block: u64,
    ) -> AiDisputeStatusInfo {
        let key = (*request_id, verifier.0);
        let (has_equivocated, detected_block, is_disputable, dispute_window_remaining) =
            match self.equivocation_events.get(&key) {
                Some(&db) => {
                    let window_end = db.saturating_add(DISPUTE_WINDOW_BLOCKS);
                    let disputerable = current_block <= window_end;
                    let remaining = window_end.saturating_sub(current_block);
                    (true, Some(db), disputerable, Some(remaining))
                }
                None => (false, None, false, None),
            };

        AiDisputeStatusInfo {
            has_equivocated,
            is_disputable,
            detected_block,
            dispute_window_remaining,
            is_staked: self.is_staked_verifier(verifier),
            stake_amount: self.verifier_stake(verifier),
        }
    }

    /// Get verifier stake information.
    /// Returns stake amount, staking status, and total equivocation count.
    /// Used by `bud_aiVerifierStake` RPC.
    #[must_use]
    pub fn get_verifier_stake_info(&self, verifier: &Address) -> AiVerifierStakeInfo {
        AiVerifierStakeInfo {
            verifier: *verifier,
            is_staked: self.is_staked_verifier(verifier),
            stake_amount: self.verifier_stake(verifier),
            total_equivocations: self.equivocation_count_for_verifier(verifier),
        }
    }

    // ===================== Outcome Callback Execution =====================

    /// Get pending callback events for a callback address.
    /// Returns all events queued for the address since the last consumption.
    /// Off-chain systems poll this to deliver inference results.
    #[must_use]
    pub fn get_callback_queue(&self, callback_address: &Address) -> Vec<AiCallbackEvent> {
        self.callback_queue
            .get(callback_address)
            .cloned()
            .unwrap_or_default()
    }

    /// Queue a callback event, keeping the per-address backlog bounded.
    ///
    /// Both finalization paths route through here so the bound cannot be
    /// Enforced on one and forgotten on the other. Eviction is oldest-first:
    /// The newest result is the one a consumer coming back online wants.
    fn enqueue_callback_event(&mut self, callback_address: Address, event: AiCallbackEvent) {
        let queue = self.callback_queue.entry(callback_address).or_default();
        queue.push(event);
        if queue.len() > MAX_CALLBACK_EVENTS_PER_ADDRESS {
            let excess = queue.len() - MAX_CALLBACK_EVENTS_PER_ADDRESS;
            queue.drain(..excess);
        }
    }

    /// Consume (drain) callback events for an address.
    /// Called after off-chain system has delivered the callbacks.
    /// Returns the number of events consumed.
    pub fn consume_callback_events(&mut self, callback_address: &Address) -> usize {
        match self.callback_queue.remove(callback_address) {
            Some(events) => events.len(),
            None => 0,
        }
    }

    // ===================== Execution Proof =====================

    /// Attach a ZKVM execution proof to a result.
    /// The proof cryptographically verifies that the inference output was
    /// Produced by the claimed model on the claimed input, the core
    /// Primitive for trustless AI inference in the Agentic Economy.
    ///
    /// Returns Ok if the proof commitments match the existing result.
    /// Returns Err if no result exists for this (request, verifier) pair,
    /// Or if commitments don't match.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn attach_execution_proof(
        &mut self,
        request_id: &AiRequestId,
        verifier: &Address,
        proof: AiExecutionProof,
        fully_verified: bool,
    ) -> Result<(), String> {
        // Cancellation is terminal. `submit_result` already refuses results
        // for a cancelled request; a proof attached to a result that was
        // accepted before the cancellation must not reopen the request, or
        // `try_finalize_with_proofs` emits an outcome after the refund.
        if self.cancelled_requests.contains(request_id) {
            return Err(format!(
                "Request {} has been cancelled - proofs not accepted",
                request_id.to_hex()
            ));
        }
        // So is a reclaimed fee: the escrow went back to the requester, and
        // an outcome after that would pay verifiers from money that is gone.
        if self.reclaimed_fees.contains(request_id) {
            return Err(format!(
                "Request {} fee was reclaimed - proofs not accepted",
                request_id.to_hex()
            ));
        }
        if self.has_equivocated(request_id, verifier) {
            return Err(format!(
                "Verifier {} has equivocated on request {} - proofs not accepted",
                verifier.to_hex(),
                request_id.to_hex()
            ));
        }
        // Verification status only rises: once a (request, verifier) pair holds
        // a cryptographically verified STARK proof, a structural-only re-attach
        // cannot overwrite or downgrade it.
        if !fully_verified
            && self
                .fully_verified_proofs
                .contains(&(*request_id, verifier.0))
        {
            return Err(format!(
                "Cannot downgrade already fully verified execution proof for verifier {} on request {}",
                verifier.to_hex(),
                request_id.to_hex()
            ));
        }
        // Verify that a result exists for this verifier
        let results = self
            .results
            .get(request_id)
            .ok_or_else(|| format!("No results found for request {}", request_id.to_hex()))?;
        let result = results
            .iter()
            .find(|r| r.verifier == *verifier)
            .ok_or_else(|| {
                format!(
                    "No result from verifier {} for request {}",
                    verifier.to_hex(),
                    request_id.to_hex()
                )
            })?;

        let request = self
            .requests
            .get(request_id)
            .ok_or_else(|| format!("Request {} not found", request_id.to_hex()))?;

        let model = self.models.get(&request.model_id);
        let report = crate::ai::execution::verify_execution_proof_structural_with_model(
            &proof, request, result, model,
        );
        if !report.is_structurally_valid() {
            if proof.output_commitment != result.output_commitment {
                return Err(format!(
                    "Execution proof output_commitment mismatch: proof={:?} result={:?}",
                    proof.output_commitment, result.output_commitment
                ));
            }
            return Err(format!(
                "Execution proof structural validation failed: {report:?}"
            ));
        }

        // Store the proof
        self.execution_proofs
            .insert((*request_id, verifier.0), proof);
        if fully_verified {
            self.fully_verified_proofs.insert((*request_id, verifier.0));
        } else {
            // A structural-only re-attach must never leave a stale
            // full-verification mark behind for this (request, verifier).
            self.fully_verified_proofs
                .remove(&(*request_id, verifier.0));
        }
        Ok(())
    }

    /// Get the execution proof for a (request, verifier) pair.
    #[must_use]
    pub fn get_execution_proof(
        &self,
        request_id: &AiRequestId,
        verifier: &Address,
    ) -> Option<&AiExecutionProof> {
        self.execution_proofs.get(&(*request_id, verifier.0))
    }

    /// Re-evaluate agreement after execution proofs are attached.
    /// Used when `require_execution_proof` delayed finalization until proofs landed.
    pub fn try_finalize_with_proofs(
        &mut self,
        request_id: &AiRequestId,
    ) -> Option<AiInferenceOutcome> {
        if self.outcomes.contains_key(request_id)
            || self.cancelled_requests.contains(request_id)
            || self.reclaimed_fees.contains(request_id)
        {
            return None;
        }
        let request = self.requests.get(request_id)?.clone();
        let spec = self.models.get(&request.model_id)?.clone();
        let entries = self.results.get(request_id)?;
        if entries.is_empty() {
            return None;
        }
        // Group by output_commitment
        use std::collections::BTreeMap;
        let mut by_commit: BTreeMap<[u8; 32], Vec<Address>> = BTreeMap::new();
        for r in entries {
            if self.has_equivocated(request_id, &r.verifier) {
                continue;
            }
            if spec.require_execution_proof
                && !self.has_verified_execution_proof(request_id, &r.verifier)
            {
                continue;
            }
            by_commit
                .entry(r.output_commitment)
                .or_default()
                .push(r.verifier);
        }
        let mut best: Option<([u8; 32], Vec<Address>)> = None;
        let mut tied = false;
        for (c, vs) in by_commit {
            if vs.len() as u32 >= spec.agreement_threshold {
                match &best {
                    Some((_, bvs)) if vs.len() > bvs.len() => {
                        best = Some((c, vs));
                        tied = false;
                    }
                    Some((_, bvs)) if vs.len() == bvs.len() => {
                        tied = true;
                    }
                    Some(_) => {}
                    None => {
                        best = Some((c, vs));
                        tied = false;
                    }
                }
            }
        }
        if tied {
            return None;
        }
        let (output_commitment, mut agreeing_verifiers) = best?;
        agreeing_verifiers.sort();
        let output_ref = entries
            .iter()
            .find(|r| {
                r.output_commitment == output_commitment
                    && agreeing_verifiers.binary_search(&r.verifier).is_ok()
            })
            .map_or_else(BoundedBytes::empty, |r| r.output_ref.clone());
        let finalized_at_block = entries
            .iter()
            .filter(|r| {
                r.output_commitment == output_commitment
                    && agreeing_verifiers.binary_search(&r.verifier).is_ok()
            })
            .map(|r| r.submitted_at_block)
            .max()
            .unwrap_or(0);
        let outcome = AiInferenceOutcome {
            request_id: *request_id,
            output_commitment,
            output_ref,
            agreeing_verifiers: agreeing_verifiers.clone(),
            finalized_at_block,
            callback: request.callback,
        };
        self.outcomes.insert(*request_id, outcome.clone());
        for verifier_addr in &agreeing_verifiers {
            if let Some(qos) = self.verifier_qos.get_mut(verifier_addr) {
                qos.record_finalization();
            }
        }
        if let Some(ref cb_addr) = outcome.callback {
            let event = AiCallbackEvent {
                request_id: outcome.request_id,
                output_commitment: outcome.output_commitment,
                finalized_at_block: outcome.finalized_at_block,
                callback_address: *cb_addr,
            };
            self.enqueue_callback_event(*cb_addr, event);
        }
        Some(outcome)
    }

    /// Check if a result has an execution proof.
    /// Results with execution proofs are "trustless", verified by
    /// Mathematics rather than by verifier reputation.
    #[must_use]
    pub fn has_execution_proof(&self, request_id: &AiRequestId, verifier: &Address) -> bool {
        self.execution_proofs
            .contains_key(&(*request_id, verifier.0))
    }

    /// True only when the (request, verifier) proof cleared FULL STARK
    /// verification. `require_proof` escrow release gates on this, not on
    /// the structural-only `has_execution_proof`: a payer that asked for a
    /// verified proof must not be settled against envelope-shaped bytes.
    #[must_use]
    pub fn has_verified_execution_proof(
        &self,
        request_id: &AiRequestId,
        verifier: &Address,
    ) -> bool {
        self.execution_proofs
            .contains_key(&(*request_id, verifier.0))
            && self
                .fully_verified_proofs
                .contains(&(*request_id, verifier.0))
    }

    // ===================== Verifier QoS =====================

    /// Get `QoS` metrics for a verifier.
    #[must_use]
    pub fn get_verifier_qos(&self, verifier: &Address) -> Option<&AiVerifierQos> {
        self.verifier_qos.get(verifier)
    }

    /// Get all verifiers ordered by reliability score (descending).
    /// Used for QoS-aware verifier selection in the Agentic Economy.
    ///
    /// The sort key is the integer permyriad score, not the `f64` display
    /// score ( / ): a float key rounds differently between
    /// builds and `partial_cmp` hides a `NaN` as `Equal`. Ties break on the
    /// address, so the order is total and identical on every node.
    #[must_use]
    pub fn verifiers_by_reliability(&self) -> Vec<AiVerifierQos> {
        let mut qos_list: Vec<_> = self.verifier_qos.values().cloned().collect();
        qos_list.sort_by(|a, b| {
            b.reliability_score_permyriad()
                .cmp(&a.reliability_score_permyriad())
                .then_with(|| a.verifier.cmp(&b.verifier))
        });
        qos_list
    }

    // ===================== Agent-to-Agent Payment =====================

    /// Submit an agent-to-agent payment.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn submit_agent_payment(
        &mut self,
        payment: AiAgentPayment,
        current_block: u64,
    ) -> Result<(), String> {
        if payment.from_agent == payment.to_agent {
            return Err(String::from(
                "Agent payment: from_agent and to_agent must differ",
            ));
        }
        if payment.amount == 0 {
            return Err(String::from(
                "Agent payment: amount must be greater than zero",
            ));
        }
        // Expiry_block must not be unreasonably far in the
        // Future. Without a maximum, an attacker can create payments with
        // Expiry = u64::MAX, locking escrow forever. Cap at ~1 year (52560
        // Epochs × 100 blocks/epoch ≈ 5_256_000 blocks from current_block).
        if payment.expiry_block > current_block.saturating_add(MAX_DEADLINE_HORIZON_BLOCKS) {
            return Err(format!(
                "Agent payment: expiry_block too far in the future (max {MAX_DEADLINE_HORIZON_BLOCKS} blocks from current)"
            ));
        }
        if payment.is_expired(current_block) {
            return Err(String::from(
                "Agent payment: expiry_block already expired (must be in the future)",
            ));
        }
        if payment.require_proof {
            if let Some(ref rid) = payment.request_id {
                if !self.requests.contains_key(rid) {
                    return Err(format!(
                        "Agent payment: request {} not found for proof-gated escrow",
                        rid.to_hex()
                    ));
                }
            } else {
                return Err(String::from(
                    "Agent payment: require_proof requires a linked request_id",
                ));
            }
        }
        if self.is_payment_id_consumed(&payment.payment_id) {
            return Err(String::from(
                "Agent payment: payment_id already exists or was previously settled",
            ));
        }
        self.agent_payments.insert(payment.payment_id, payment);
        Ok(())
    }

    /// Release an escrowed payment to the recipient.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn release_agent_payment(
        &mut self,
        payment_id: &[u8; 32],
        current_block: u64,
    ) -> Result<Address, String> {
        // Validate (immutable borrows)
        {
            let payment = self
                .agent_payments
                .get(payment_id)
                .ok_or_else(|| String::from("Agent payment: payment_id not found"))?;
            if payment.is_expired(current_block) {
                return Err(String::from(
                    "Agent payment: payment has expired, use reclaim",
                ));
            }
            if let Some(ref rid) = payment.request_id {
                let outcome = self.outcomes.get(rid).ok_or_else(|| {
                    String::from("Agent payment: linked request has no finalized outcome yet")
                })?;
                if !outcome.agreeing_verifiers.contains(&payment.to_agent) {
                    return Err(String::from(
                        "Agent payment: recipient is not an agreeing verifier for this outcome",
                    ));
                }
                if payment.require_proof
                    && !self.has_verified_execution_proof(rid, &payment.to_agent)
                {
                    return Err(String::from(
                        "Agent payment: fully verified execution proof required but not attached",
                    ));
                }
            } else {
                return Err(String::from(
                    "Agent payment: cannot release non-escrowed payment (already available)",
                ));
            }
        }
        // Remove live entry and archive settlement (audit trail).
        let payment = self
            .agent_payments
            .remove(payment_id)
            .ok_or_else(|| String::from("Agent payment: entry vanished before release"))?;
        let to = payment.to_agent;
        self.archive_settled_payment(payment, current_block, AiPaymentEscrowStatus::Released);
        Ok(to)
    }

    /// Reclaim an expired escrowed payment.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn reclaim_agent_payment(
        &mut self,
        payment_id: &[u8; 32],
        claimant: &Address,
        current_block: u64,
    ) -> Result<u64, String> {
        // Both refusals are decided while the payment is still in the map,
        // and the payment is taken out exactly once.
        //
        // This used to `remove` up front and then check. A reclaim by the
        // wrong sender, or one made before expiry, returned `Err` with the
        // payment already gone: the funds could never be reclaimed afterwards,
        // because the entry the next attempt would look up no longer existed.
        // Nothing rolls that back, since `apply_block_checked` propagates the
        // error with `?`.
        //
        // The success path was worse. It removed a second time and unwrapped
        // the result, and by then the first removal had already emptied the
        // slot, so the `unwrap` was on a `None`. A reclaim that passed both
        // checks panicked the node. It survived review because the test that
        // covers it asserts the refusal and the success separately, on two
        // registries, and neither ordering reaches the second remove with the
        // first one still in effect.
        let payment = self
            .agent_payments
            .get(payment_id)
            .ok_or_else(|| String::from("Agent payment: payment_id not found"))?;
        if payment.from_agent != *claimant {
            return Err(String::from("Agent payment: only the sender can reclaim"));
        }
        if !payment.is_expired(current_block) {
            return Err(String::from(
                "Agent payment: payment has not expired yet, cannot reclaim",
            ));
        }
        let amount = payment.amount;
        // Past every refusal: one removal, and it cannot fail.
        let payment = self
            .agent_payments
            .remove(payment_id)
            .ok_or_else(|| String::from("Agent payment: payment_id not found"))?;
        self.archive_settled_payment(payment, current_block, AiPaymentEscrowStatus::Reclaimed);
        Ok(amount)
    }

    /// Record immediate (non-escrowed) settlement without dropping audit trail.
    /// Removes live escrow entry if present and inserts an immutable settlement receipt.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn settle_agent_payment_immediate(
        &mut self,
        payment_id: &[u8; 32],
        settled_at_block: u64,
    ) -> Result<(), String> {
        // Every refusal is decided before the payment leaves the live map.
        //
        // This used to `remove` first and then check. The escrowed branch put
        // the payment back; the already-settled branch did not, so a second
        // settle reported failure and consumed the live entry on its way out.
        // Nothing could release or reclaim it afterwards: the entry was gone
        // and the caller had been told the call failed.
        //
        // Reachable from `executor.rs`, which credits the recipient and then
        // calls this. `apply_block_checked` propagates the error with `?` and
        // rolls nothing back, so a torn write here stays torn.
        let payment = self
            .agent_payments
            .get(payment_id)
            .ok_or_else(|| String::from("Agent payment: payment_id not found for settle"))?;
        if payment.is_escrowed() {
            return Err(String::from(
                "Agent payment: escrowed payment cannot use immediate settle",
            ));
        }
        if self.settled_agent_payments.contains_key(payment_id) {
            return Err(String::from("Agent payment: already settled"));
        }
        // Past every refusal: now the removal cannot strand anything.
        let payment = self
            .agent_payments
            .remove(payment_id)
            .ok_or_else(|| String::from("Agent payment: payment_id not found for settle"))?;
        let receipt = AiAgentPaymentSettlement::from_payment(
            &payment,
            settled_at_block,
            AiPaymentEscrowStatus::SettledImmediate,
        );
        self.settled_agent_payments
            .insert(payment.payment_id, receipt);
        Ok(())
    }

    /// Move live payment to settled history with terminal status.
    fn archive_settled_payment(
        &mut self,
        payment: AiAgentPayment,
        settled_at_block: u64,
        status: AiPaymentEscrowStatus,
    ) {
        let id = payment.payment_id;
        let receipt = AiAgentPaymentSettlement::from_payment(&payment, settled_at_block, status);
        self.settled_agent_payments.insert(id, receipt);
    }

    #[must_use]
    pub fn get_settled_agent_payment(
        &self,
        payment_id: &[u8; 32],
    ) -> Option<&AiAgentPaymentSettlement> {
        self.settled_agent_payments.get(payment_id)
    }

    /// Return the portable accountability receipt for a settled agent payment.
    ///
    /// Convenience: exposed for the RPC/CLI read path. The receipt writer is
    /// wired; this is the matching reader and has no in-tree caller yet.
    #[must_use]
    pub fn get_agent_payment_receipt(
        &self,
        payment_id: &[u8; 32],
    ) -> Option<AiAgentPaymentReceipt> {
        self.settled_agent_payments
            .get(payment_id)
            .map(AiAgentPaymentSettlement::accountability_receipt)
    }

    /// The $BUD the layer holds in escrow: the `max_fee` of every request
    /// that has neither paid its verifiers nor been refunded, and every
    /// agent payment not yet released or reclaimed. Each was debited from a
    /// balance when it was submitted and is in no balance until it settles.
    #[must_use]
    pub fn total_escrowed_supply(&self) -> u128 {
        let requests = self
            .requests
            .iter()
            .filter(|(id, _)| {
                !self.outcomes.contains_key(*id)
                    && !self.cancelled_requests.contains(*id)
                    && !self.reclaimed_fees.contains(*id)
            })
            .map(|(_, request)| u128::from(request.max_fee));
        let payments = self.agent_payments.values().map(|p| u128::from(p.amount));
        requests.chain(payments).fold(0u128, u128::saturating_add)
    }

    #[must_use]
    pub fn is_payment_id_consumed(&self, payment_id: &[u8; 32]) -> bool {
        self.agent_payments.contains_key(payment_id)
            || self.settled_agent_payments.contains_key(payment_id)
    }

    /// Get a payment by ID.
    #[must_use]
    pub fn get_agent_payment(&self, payment_id: &[u8; 32]) -> Option<&AiAgentPayment> {
        self.agent_payments.get(payment_id)
    }

    /// Get escrow status of a payment.
    #[must_use]
    pub fn get_payment_escrow_status(
        &self,
        payment_id: &[u8; 32],
    ) -> Option<AiPaymentEscrowStatus> {
        if let Some(payment) = self.agent_payments.get(payment_id) {
            if payment.request_id.is_some() {
                return Some(AiPaymentEscrowStatus::Pending);
            }
            // Live non-escrowed should be rare settle path.
            return Some(AiPaymentEscrowStatus::Pending);
        }
        self.settled_agent_payments
            .get(payment_id)
            .map(|s| s.status.clone())
    }

    /// Get all payments from a specific agent.
    #[must_use]
    pub fn payments_from_agent(&self, agent: &Address) -> Vec<&AiAgentPayment> {
        self.agent_payments
            .values()
            .filter(|p| p.from_agent == *agent)
            .collect()
    }

    /// Get all payments to a specific agent.
    #[must_use]
    pub fn payments_to_agent(&self, agent: &Address) -> Vec<&AiAgentPayment> {
        self.agent_payments
            .values()
            .filter(|p| p.to_agent == *agent)
            .collect()
    }

    // ===================== Verifier Whitelist =====================

    /// Add a verifier to the whitelist.
    /// Only whitelisted verifiers can submit results when whitelist is active.
    pub fn whitelist_verifier(&mut self, verifier: Address) -> bool {
        self.verifier_whitelist.insert(verifier)
    }

    /// Remove a verifier from the whitelist.
    pub fn dewhitelist_verifier(&mut self, verifier: &Address) -> bool {
        self.verifier_whitelist.remove(verifier)
    }

    /// Check if a verifier is authorized to submit results.
    /// Verifiers must satisfy the minimum stake requirement in all modes.
    /// If whitelist is empty (permissionless mode), any sufficiently staked verifier is allowed.
    /// If whitelist is non-empty (permissioned mode), only whitelisted verifiers.
    #[must_use]
    pub fn is_verifier_authorized(&self, verifier: &Address) -> bool {
        // Security review (HIGH): the stake threshold is mandatory in every
        // mode. "Staked" only means an entry exists, and an entry below
        // `MIN_VERIFIER_STAKE` buys no Sybil resistance.
        if self.verifier_stake(verifier) < MIN_VERIFIER_STAKE {
            return false;
        }
        if self.verifier_whitelist.is_empty() {
            // Permissionless mode: staked verifier = authorized
            true
        } else {
            // Permissioned mode: must be in whitelist AND staked
            self.verifier_whitelist.contains(verifier)
        }
    }

    /// Check if whitelist mode is active.
    #[must_use]
    pub fn is_whitelist_mode(&self) -> bool {
        !self.verifier_whitelist.is_empty()
    }

    /// Get all whitelisted verifiers.
    #[must_use]
    pub fn get_whitelisted_verifiers(&self) -> &BTreeSet<Address> {
        &self.verifier_whitelist
    }

    /// Clear the whitelist (switch to permissionless mode).
    pub fn clear_whitelist(&mut self) {
        self.verifier_whitelist.clear();
    }

    // ─── Agent Reputation ────────────────────────────

    /// Get or create an agent's reputation record.
    /// Returns a mutable reference so the caller can record events.
    pub fn get_or_create_reputation(&mut self, agent: Address) -> &mut AiAgentReputation {
        self.agent_reputations
            .entry(agent)
            .or_insert_with(|| AiAgentReputation::new(agent))
    }

    /// Record a completed payment for an agent (as payer).
    pub fn record_reputation_payment_completed(&mut self, agent: &Address, current_block: u64) {
        let agent = *agent;
        self.get_or_create_reputation(agent)
            .record_payment_completed(current_block);
    }

    /// Record a defaulted/expired payment for an agent (as payer).
    pub fn record_reputation_payment_defaulted(&mut self, agent: &Address, current_block: u64) {
        let agent = *agent;
        self.get_or_create_reputation(agent)
            .record_payment_defaulted(current_block);
    }

    /// Record an inference request submission for an agent.
    pub fn record_reputation_request(&mut self, agent: &Address, current_block: u64) {
        let agent = *agent;
        self.get_or_create_reputation(agent)
            .record_request(current_block);
    }

    /// Record a result submission for a verifier agent.
    pub fn record_reputation_result_submitted(&mut self, verifier: &Address, current_block: u64) {
        let verifier = *verifier;
        let rep = self.get_or_create_reputation(verifier);
        rep.results_submitted = rep.results_submitted.saturating_add(1);
        rep.update_activity(current_block);
    }

    /// Record that a verifier's result contributed to finalization.
    pub fn record_reputation_result_finalized(&mut self, verifier: &Address, current_block: u64) {
        let verifier = *verifier;
        let rep = self.get_or_create_reputation(verifier);
        rep.results_finalized = rep.results_finalized.saturating_add(1);
        rep.update_activity(current_block);
    }

    /// Record an equivocation detection for a verifier.
    pub fn record_reputation_equivocation(&mut self, verifier: &Address, current_block: u64) {
        let verifier = *verifier;
        let rep = self.get_or_create_reputation(verifier);
        rep.equivocations = rep.equivocations.saturating_add(1);
        rep.update_activity(current_block);
    }

    /// Get an agent's reputation record.
    #[must_use]
    pub fn get_agent_reputation(&self, agent: &Address) -> Option<&AiAgentReputation> {
        self.agent_reputations.get(agent)
    }

    /// Get all agents sorted by trust score (descending - highest trust first).
    /// Returns Vec of (`agent_address`, `trust_score`) tuples.
    ///
    /// The returned score is the `f64` display column, but the *ordering*
    /// comes from the integer permyriad score ( / ), with the
    /// address breaking ties. Keeping the float in the signature keeps the
    /// RPC's display column stable while removing it from the decision.
    ///
    /// WIRING: the read model for ranking agents by trust; the operator
    /// surface that lists agents this way does not call it yet, so the
    /// ordering is pinned by this module's tests.
    #[must_use]
    pub fn agents_by_trust_score(&self) -> Vec<(Address, f64)> {
        let mut scored: Vec<(Address, u64, f64)> = self
            .agent_reputations
            .iter()
            .map(|(addr, rep)| (*addr, rep.trust_score_permyriad(), rep.trust_score()))
            .collect();
        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        scored
            .into_iter()
            .map(|(addr, _, score)| (addr, score))
            .collect()
    }

    /// The agent ranking as integers: `(address, permyriad score)`, ordered
    /// exactly as [`Self::agents_by_trust_score`] orders ( / ).
    ///
    /// This is the form a consensus or cross-process consumer should use.
    /// One permyriad is `1/10_000` of a unit of trust; the range is
    /// `0..=10_000`.
    #[must_use]
    pub fn agents_by_trust_score_permyriad(&self) -> Vec<(Address, u64)> {
        let mut scored: Vec<(Address, u64)> = self
            .agent_reputations
            .iter()
            .map(|(addr, rep)| (*addr, rep.trust_score_permyriad()))
            .collect();
        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        scored
    }

    /// Get the top-N agents by trust score.
    ///
    /// WIRING: the bounded cut of the ranking above, for the same
    /// unwired operator surface; pinned by tests beside it.
    #[must_use]
    pub fn top_agents(&self, n: usize) -> Vec<(Address, f64)> {
        self.agents_by_trust_score().into_iter().take(n).collect()
    }

    /// The ranking in fixed-point permyriad scores (`1/10_000` of a unit
    /// trust), ordered as `agents_by_trust_score` orders.
    /// The actor and RPC boundary carries this, not the raw
    /// `f64` - a float crossing process boundaries is the Z8 rule.
    ///
    ///  / : this used to re-quantize the display float
    /// (`(score * 10_000.0).round() as u64`), which put a float back on the
    /// boundary it was meant to keep off, and rounded where the ranking
    /// truncates. It now returns the integer score itself, so the value the
    /// boundary carries and the value the sort used are the same number.
    /// The name is kept because the actor command and the RPC reply are
    /// wired to it; the unit is permyriad, as the `trust_score_basis: 10_000`
    /// field already advertised.
    #[must_use]
    pub fn agents_by_trust_score_permille(&self) -> Vec<(Address, u64)> {
        self.agents_by_trust_score_permyriad()
    }

    /// Calculate deterministic Merkle/SHA256 root of all AI registry maps.
    /// Domain-separated map roots prevent cross-map
    /// Collision attacks. Each map gets a unique domain prefix
    /// Before its entries are hashed, so identical key+value pairs in
    /// Different maps produce different root contributions.
    #[must_use]
    pub fn state_root(&self) -> [u8; 32] {
        if self.is_empty() {
            return [0u8; 32];
        }
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_AI_REGISTRY_ROOT_V3");

        // Domain: models
        hasher.update(b"BDLM_AI_MODELS");
        hasher.update((self.models.len() as u64).to_le_bytes());
        for (id, spec) in &self.models {
            hasher.update(id.0);
            hasher.update(spec.calculate_leaf());
        }

        // Domain: requests
        hasher.update(b"BDLM_AI_REQUESTS");
        hasher.update((self.requests.len() as u64).to_le_bytes());
        for (id, req) in &self.requests {
            hasher.update(id.0);
            hasher.update(req.calculate_leaf());
        }

        // Domain: results
        hasher.update(b"BDLM_AI_RESULTS");
        hasher.update((self.results.len() as u64).to_le_bytes());
        for (id, res_list) in &self.results {
            hasher.update(id.0);
            let mut list_hasher = Sha256::new();
            list_hasher.update((res_list.len() as u64).to_le_bytes());
            for res in res_list {
                list_hasher.update(res.calculate_leaf());
            }
            hasher.update(list_hasher.finalize());
        }

        // Domain: outcomes
        hasher.update(b"BDLM_AI_OUTCOMES");
        hasher.update((self.outcomes.len() as u64).to_le_bytes());
        for (id, outcome) in &self.outcomes {
            hasher.update(id.0);
            hasher.update(outcome.calculate_leaf());
        }

        // Domain: reclaimed_fees
        hasher.update(b"BDLM_AI_RECLAIMED");
        hasher.update((self.reclaimed_fees.len() as u64).to_le_bytes());
        for id in &self.reclaimed_fees {
            hasher.update(id.0);
            hasher.update(b"RECLAIMED");
        }

        // Domain: equivocation_events
        hasher.update(b"BDLM_AI_EQUIVOCATIONS");
        hasher.update((self.equivocation_events.len() as u64).to_le_bytes());
        for ((req_id, verifier_bytes), detected_block) in &self.equivocation_events {
            hasher.update(req_id.0);
            hasher.update(verifier_bytes);
            hasher.update(detected_block.to_le_bytes());
        }

        // Domain: cancelled_requests
        hasher.update(b"BDLM_AI_CANCELLED");
        hasher.update((self.cancelled_requests.len() as u64).to_le_bytes());
        for id in &self.cancelled_requests {
            hasher.update(id.0);
        }

        // Domain: verifier_stakes
        hasher.update(b"BDLM_AI_VERIFIER_STAKES");
        hasher.update((self.verifier_stakes.len() as u64).to_le_bytes());
        for (verifier, stake) in &self.verifier_stakes {
            hasher.update(verifier.as_bytes());
            hasher.update(stake.to_le_bytes());
        }

        // Domain: verifier_effort_ceilings
        //
        // The ceiling is chain state: `submit_request` decides admission from
        // it, so if it stays out of `state_root` two nodes settle the same
        // request differently.
        hasher.update(b"BDLM_AI_VERIFIER_CEILINGS");
        hasher.update((self.verifier_effort_ceilings.len() as u64).to_le_bytes());
        for (verifier, ceiling) in &self.verifier_effort_ceilings {
            hasher.update(verifier.as_bytes());
            hasher.update(ceiling.as_bytes());
        }

        // Domain: callback_queue
        hasher.update(b"BDLM_AI_CALLBACK_QUEUE_V2");
        hasher.update((self.callback_queue.len() as u64).to_le_bytes());
        for (addr, events) in &self.callback_queue {
            hasher.update(addr.as_bytes());
            hasher.update((events.len() as u64).to_le_bytes());
            for event in events {
                hasher.update(event.request_id.0);
                hasher.update(event.output_commitment);
                hasher.update(event.finalized_at_block.to_le_bytes());
                hasher.update(event.callback_address.as_bytes());
            }
        }

        // Domain: execution_proofs
        hasher.update(b"BDLM_AI_EXEC_PROOFS");
        hasher.update((self.execution_proofs.len() as u64).to_le_bytes());
        for ((req_id, verifier_bytes), proof) in &self.execution_proofs {
            hasher.update(req_id.0);
            hasher.update(verifier_bytes);
            hasher.update(proof.calculate_leaf());
        }

        // Domain: fully_verified_proofs
        //
        // The verification verdict gates both AI inference finalization and
        // `require_proof` escrow release, and cannot be re-derived from
        // `execution_proofs` envelopes alone (CWE-345).
        hasher.update(b"BDLM_AI_FULLY_VERIFIED_PROOFS");
        hasher.update((self.fully_verified_proofs.len() as u64).to_le_bytes());
        for (req_id, verifier_bytes) in &self.fully_verified_proofs {
            hasher.update(req_id.0);
            hasher.update(verifier_bytes);
        }

        // Domain: verifier_qos
        hasher.update(b"BDLM_AI_VERIFIER_QOS");
        hasher.update((self.verifier_qos.len() as u64).to_le_bytes());
        for (verifier, qos) in &self.verifier_qos {
            hasher.update(verifier.as_bytes());
            hasher.update(qos.calculate_leaf());
        }

        // Domain: agent_payments
        hasher.update(b"BDLM_AI_AGENT_PAYMENTS");
        hasher.update((self.agent_payments.len() as u64).to_le_bytes());
        for (pid, payment) in &self.agent_payments {
            hasher.update(pid);
            hasher.update(payment.calculate_leaf());
        }
        // Domain: settled agent payments (audit trail)
        hasher.update(b"BDLM_AI_AGENT_PAYMENT_SETTLEMENTS_V1");
        hasher.update((self.settled_agent_payments.len() as u64).to_le_bytes());
        for (pid, settlement) in &self.settled_agent_payments {
            hasher.update(pid);
            hasher.update(settlement.calculate_leaf());
        }
        hasher.update(b"BDLM_AI_VERIFIER_WHITELIST");
        hasher.update((self.verifier_whitelist.len() as u64).to_le_bytes());
        for verifier in &self.verifier_whitelist {
            hasher.update(verifier.as_bytes());
        }

        // Domain: agent_reputations
        hasher.update(b"BDLM_AI_AGENT_REPUTATIONS");
        hasher.update((self.agent_reputations.len() as u64).to_le_bytes());
        for (addr, rep) in &self.agent_reputations {
            hasher.update(addr.as_bytes());
            hasher.update(rep.calculate_leaf());
        }

        hasher.finalize().into()
    }
}

impl Default for AiRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    //!  / : the ranking read models must order on integers.
    //!
    //! A float sort key is not a consensus-safe ordering: two nodes built
    //! with different optimization settings may round the last bit of a
    //! `f64` differently, and `partial_cmp` on a `NaN` silently degrades to
    //! `Equal`. The scores stay available as `f64` for display, but the
    //! *order* and the value that crosses the actor/RPC boundary come from
    //! the fixed-point permyriad functions.
    use super::AiRegistry;
    use crate::ai::types::{AiAgentReputation, AiVerifierQos};
    use crate::core::address::Address;

    fn addr(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    /// The card's named lock: both rankings are ordered by their integer
    /// score, and the integer score is what the boundary carries.
    #[test]
    fn ai_ranking_uses_integers() {
        let mut registry = AiRegistry::new();

        // Verifier QoS: 3/4 finalized with one equivocation beats 1/1 with
        // two equivocations, and the integer score pins both values.
        let mut strong = AiVerifierQos::new(addr(1));
        strong.total_results_submitted = 4;
        strong.successful_finalizations = 3;
        strong.equivocation_count = 1;
        let mut weak = AiVerifierQos::new(addr(2));
        weak.total_results_submitted = 4;
        weak.successful_finalizations = 4;
        weak.equivocation_count = 3;
        assert_eq!(strong.reliability_score_permyriad(), 6_750);
        assert_eq!(weak.reliability_score_permyriad(), 7_000);
        registry.verifier_qos.insert(addr(1), strong);
        registry.verifier_qos.insert(addr(2), weak);

        let by_reliability = registry.verifiers_by_reliability();
        let expected: Vec<u64> = {
            let mut scores: Vec<u64> = registry
                .verifier_qos
                .values()
                .map(AiVerifierQos::reliability_score_permyriad)
                .collect();
            scores.sort_by(|a, b| b.cmp(a));
            scores
        };
        let actual: Vec<u64> = by_reliability
            .iter()
            .map(AiVerifierQos::reliability_score_permyriad)
            .collect();
        assert_eq!(actual, expected, "QoS order must follow the integer score");
        assert_eq!(actual, vec![7_000, 6_750]);

        // Agent trust: the permille-named boundary accessor carries the
        // permyriad integer, never a re-quantized float.
        registry.record_reputation_payment_completed(&addr(3), 10);
        registry.record_reputation_payment_completed(&addr(3), 11);
        registry.record_reputation_payment_defaulted(&addr(4), 12);

        let integer_ranking = registry.agents_by_trust_score_permyriad();
        let displayed = registry.agents_by_trust_score();
        assert_eq!(integer_ranking.len(), displayed.len());
        for pair in integer_ranking.windows(2) {
            assert!(pair[0].1 >= pair[1].1, "descending integer order");
        }
        for (i, (address, score)) in displayed.iter().enumerate() {
            assert_eq!(*address, integer_ranking[i].0, "same order as integers");
            let rep = registry.get_agent_reputation(address).unwrap();
            assert_eq!(integer_ranking[i].1, rep.trust_score_permyriad());
            assert!(
                (*score - f64::from(u32::try_from(integer_ranking[i].1).unwrap()) / 10_000.0).abs()
                    < 0.01
            );
        }
        assert_eq!(
            registry.agents_by_trust_score_permille(),
            integer_ranking,
            "the actor/RPC boundary must carry the integer score itself"
        );
        let top: Vec<Address> = registry.top_agents(1).into_iter().map(|(a, _)| a).collect();
        assert_eq!(
            top,
            vec![integer_ranking[0].0],
            "top-N is the same ordering, cut"
        );
    }

    /// Equal integer scores keep the map's address order: no float compare,
    /// no `unwrap_or(Equal)` hiding a `NaN`, no platform-dependent tie order.
    #[test]
    fn ai_ranking_breaks_ties_by_address() {
        let mut registry = AiRegistry::new();
        for byte in [9u8, 3, 7] {
            let mut qos = AiVerifierQos::new(addr(byte));
            qos.total_results_submitted = 2;
            qos.successful_finalizations = 1;
            registry.verifier_qos.insert(addr(byte), qos);
            registry.record_reputation_payment_completed(&addr(byte), 1);
        }
        let qos_order: Vec<Address> = registry
            .verifiers_by_reliability()
            .into_iter()
            .map(|q| q.verifier)
            .collect();
        assert_eq!(qos_order, vec![addr(3), addr(7), addr(9)]);

        let agent_order: Vec<Address> = registry
            .agents_by_trust_score_permyriad()
            .into_iter()
            .map(|(a, _)| a)
            .collect();
        assert_eq!(agent_order, vec![addr(3), addr(7), addr(9)]);
    }

    ///  overflow leg: the score arithmetic widens before it
    /// multiplies. Counters at `u64::MAX` must produce a bounded score
    /// instead of wrapping (debug panic / release wrap).
    #[test]
    fn ai_ranking_saturates_instead_of_overflowing() {
        let mut qos = AiVerifierQos::new(addr(1));
        qos.total_results_submitted = u64::MAX;
        qos.successful_finalizations = u64::MAX;
        qos.equivocation_count = u64::MAX;
        assert_eq!(qos.reliability_score_permyriad(), 0);

        let mut rep = AiAgentReputation::new(addr(1));
        rep.payments_completed = u64::MAX;
        rep.payments_defaulted = u64::MAX;
        rep.results_submitted = u64::MAX;
        rep.results_finalized = u64::MAX;
        rep.equivocations = u64::MAX;
        let score = rep.trust_score_permyriad();
        assert!(score <= 10_000, "score must stay in basis points: {score}");
    }

    /// The display score and the ranking score are the same number to
    /// within one basis point, so the RPC's float column and the integer
    /// column can never tell two different stories about one agent.
    #[test]
    fn ai_ranking_integer_matches_display_within_one_basis_point() {
        for (completed, defaulted, submitted, finalized, equivocations) in [
            (0u64, 0u64, 0u64, 0u64, 0u64),
            (1, 1, 2, 1, 1),
            (7, 3, 11, 5, 2),
            (100, 0, 100, 99, 0),
            (0, 5, 0, 0, 0),
        ] {
            let mut rep = AiAgentReputation::new(addr(1));
            rep.payments_completed = completed;
            rep.payments_defaulted = defaulted;
            rep.results_submitted = submitted;
            rep.results_finalized = finalized;
            rep.equivocations = equivocations;
            let integer = f64::from(u32::try_from(rep.trust_score_permyriad()).unwrap()) / 10_000.0;
            assert!(
                (integer - rep.trust_score()).abs() <= 0.0002,
                "integer {integer} vs display {} for {rep:?}",
                rep.trust_score()
            );
        }
    }
}

#[cfg(test)]
mod registry_security_regression_tests {
    use super::*;
    use crate::ai::types::{
        AiExecutionProof, AiInferenceRequest, AiInferenceResult, AiModelId, AiModelSpec,
        AiRequestId, BoundedBytes,
    };
    use crate::ai_inference::effort::EffortTier;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    fn build_spec(owner: Address, threshold: u32) -> AiModelSpec {
        let model_id = AiModelId::of(&owner, &[0xAB; 32], 1);
        AiModelSpec {
            model_id,
            model_hash: [0xAB; 32],
            owner,
            min_verifier_count: threshold.max(2),
            agreement_threshold: threshold,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 200,
            result_deadline_blocks: 200,
            version: 1,
            active: true,
            require_execution_proof: false,
            execution_program_hash: None,
            execution_class: 0,
            execution_dims: None,
            execution_weights_digest: None,
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        }
    }

    fn build_req(
        requester: Address,
        model_id: AiModelId,
        effort: EffortTier,
        block: u64,
    ) -> AiInferenceRequest {
        let payload = b"prompt".to_vec();
        let mut req = AiInferenceRequest {
            request_id: AiRequestId([0; 32]),
            requester,
            model_id,
            input_commitment: crate::ai::types::canonical_input_commitment(&payload),
            input_ref: BoundedBytes::try_new(payload).unwrap(),
            max_fee: 500,
            callback: None,
            submitted_at_block: block,
            deadline_block: block + 150,
            perception: Some(crate::ai_inference::perception::PerceptionRequest {
                asset_id: Default::default(),
                content_id: crate::bud::ContentId::from_public_digest([2; 32], 0),
                kind: crate::ai_inference::perception::PerceptionKind::Text,
                declared_units: 6,
            }),
            effort,
        };
        req.request_id = req.calculate_id();
        req
    }

    fn build_res(
        request_id: AiRequestId,
        verifier: Address,
        body: &[u8],
        nonce: u64,
        block: u64,
    ) -> AiInferenceResult {
        AiInferenceResult {
            request_id,
            verifier,
            output_commitment: crate::ai::types::canonical_output_commitment(body),
            output_ref: BoundedBytes::try_new(body.to_vec()).unwrap(),
            result_nonce: nonce,
            signature: Vec::new(),
            submitted_at_block: block,
        }
    }

    #[test]
    fn withdraw_stake_is_blocked_until_result_dispute_window_closes() {
        let mut reg = AiRegistry::new();
        let owner = addr(0x50);
        let v1 = addr(0x51);
        let spec = build_spec(owner, 2);
        let model_id = reg.register_model(spec).unwrap();
        reg.lock_verifier_stake(&v1, MIN_VERIFIER_STAKE * 2)
            .unwrap();
        let req_id = reg
            .submit_request(build_req(owner, model_id, EffortTier::BASELINE, 10), 10)
            .unwrap();
        reg.submit_result(build_res(req_id, v1, b"out-a", 1, 20), 20)
            .unwrap();

        // Immediate same-block and in-window stake escape must fail closed.
        let err_now = reg
            .withdraw_verifier_stake(&v1, MIN_VERIFIER_STAKE, 20)
            .expect_err("same-block stake withdrawal after submit_result must fail");
        assert!(err_now.contains("open inference or dispute obligations"));
        let last_locked = 20 + DISPUTE_WINDOW_BLOCKS;
        assert!(reg
            .withdraw_verifier_stake(&v1, MIN_VERIFIER_STAKE, last_locked)
            .is_err());
        assert_eq!(reg.verifier_stake(&v1), MIN_VERIFIER_STAKE * 2);

        // Once both the dispute window and request deadline have passed, unbonding works.
        let free_block = (20 + DISPUTE_WINDOW_BLOCKS + 1).max(220);
        let withdrawn = reg
            .withdraw_verifier_stake(&v1, MIN_VERIFIER_STAKE, free_block)
            .expect("withdrawal after all obligations close succeeds");
        assert_eq!(withdrawn, MIN_VERIFIER_STAKE);
    }

    #[test]
    fn shallow_ceiling_verifier_cannot_answer_deep_effort_request() {
        let mut reg = AiRegistry::new();
        let owner = addr(0x60);
        let deep_op = addr(0x61);
        let shallow_op = addr(0x62);
        let spec = build_spec(owner, 1);
        let model_id = reg.register_model(spec).unwrap();

        reg.lock_verifier_stake(&deep_op, MIN_VERIFIER_STAKE)
            .unwrap();
        reg.declare_effort_ceiling(&deep_op, EffortTier::DEEPEST)
            .unwrap();
        reg.lock_verifier_stake(&shallow_op, MIN_VERIFIER_STAKE)
            .unwrap();
        // `shallow_op` stays at `DEFAULT_OPERATOR_CEILING` (1.0x).

        let deep = EffortTier::from_tenths(50).unwrap();
        let req_id = reg
            .submit_request(build_req(owner, model_id, deep, 5), 5)
            .unwrap();

        let err = reg
            .submit_result(build_res(req_id, shallow_op, b"cheap", 1, 6), 6)
            .expect_err("shallow operator must not finalize a deep request");
        assert!(err.contains("effort ceiling"), "{err}");
        assert!(reg.get_outcome(&req_id).is_none());

        let ok = reg
            .submit_result(build_res(req_id, deep_op, b"deep-ok", 1, 6), 6)
            .unwrap();
        assert!(ok.is_some());
    }

    #[test]
    fn equivocator_is_excluded_from_quorum_proofs_and_whitelist_and_no_proof_downgrade() {
        let mut reg = AiRegistry::new();
        let owner = addr(0x70);
        let v_byz = addr(0x71);
        let v_honest1 = addr(0x72);
        let v_honest2 = addr(0x73);
        let v_late = addr(0x74);
        let model_id = reg.register_model(build_spec(owner, 2)).unwrap();

        for v in [v_byz, v_honest1, v_honest2, v_late] {
            reg.lock_verifier_stake(&v, MIN_VERIFIER_STAKE).unwrap();
            reg.verifier_whitelist.insert(v);
        }

        let req = build_req(owner, model_id, EffortTier::BASELINE, 10);
        let in_c = req.input_commitment;
        let req_id = reg.submit_request(req, 10).unwrap();

        // Byzantine verifier submits "yes", then equivocates with "no".
        reg.submit_result(build_res(req_id, v_byz, b"yes", 1, 11), 11)
            .unwrap();
        assert!(reg
            .submit_result(build_res(req_id, v_byz, b"no", 2, 12), 12)
            .is_err());

        // First honest verifier submits "yes": must NOT reach quorum=2 with v_byz.
        let not_yet = reg
            .submit_result(build_res(req_id, v_honest1, b"yes", 1, 13), 13)
            .unwrap();
        assert!(
            not_yet.is_none(),
            "equivocator must not count toward quorum"
        );

        // Second honest verifier submits "yes": finalizes with ONLY honest verifiers.
        let outcome = reg
            .submit_result(build_res(req_id, v_honest2, b"yes", 1, 14), 14)
            .unwrap()
            .expect("two honest verifiers reach quorum");
        assert_eq!(outcome.agreeing_verifiers, vec![v_honest1, v_honest2]);

        // Late verifier after finalization neither appends state nor farms QoS.
        let stored_before = reg.results.get(&req_id).unwrap().len();
        assert!(reg
            .submit_result(build_res(req_id, v_late, b"yes", 1, 15), 15)
            .unwrap()
            .is_none());
        assert_eq!(reg.results.get(&req_id).unwrap().len(), stored_before);
        assert!(!reg.verifier_qos.contains_key(&v_late));

        // Proof attach from equivocator is refused; verified proof cannot be downgraded.
        let out_c = crate::ai::types::canonical_output_commitment(b"yes");
        let proof_a = AiExecutionProof {
            model_id,
            input_commitment: in_c,
            output_commitment: out_c,
            program_hash: [0x11; 32],
            proof_bytes: vec![1, 2, 3, 4],
            steps: 8,
            gas_used: 16,
            weights_digest: None,
            public_inputs: None,
            model_weights: None,
        };
        let mut proof_b = proof_a.clone();
        proof_b.proof_bytes = vec![9, 9, 9, 9];
        assert_ne!(
            proof_a.calculate_leaf(),
            proof_b.calculate_leaf(),
            "proof leaf must commit to proof_bytes"
        );
        assert!(reg
            .attach_execution_proof(&req_id, &v_byz, proof_a.clone(), true)
            .is_err());
        reg.attach_execution_proof(&req_id, &v_honest1, proof_a.clone(), true)
            .unwrap();
        let downgrade = reg
            .attach_execution_proof(&req_id, &v_honest1, proof_a, false)
            .expect_err("verified proof must not be downgraded");
        assert!(downgrade.contains("downgrade"), "{downgrade}");
        assert!(reg.has_verified_execution_proof(&req_id, &v_honest1));

        // Slashing revokes stake and removes the equivocator from the whitelist.
        let (_, seized) = reg.slash_equivocator(&req_id, &v_byz, 16).unwrap();
        assert_eq!(seized, MIN_VERIFIER_STAKE);
        assert!(!reg.verifier_whitelist.contains(&v_byz));
    }
}
