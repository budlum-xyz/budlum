//! Structural + cryptographic verification of AI execution proofs.

use crate::ai::execution::stark::verify_execution_proof_stark;
use crate::ai::types::{AiExecutionProof, AiInferenceRequest, AiInferenceResult, AiModelSpec};
use bud_proof::ExecutionPublicInputs;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionVerifyReport {
    pub commitments_ok: bool,
    pub model_bound: bool,
    pub has_proof_bytes: bool,
    pub program_hash_nonzero: bool,
    pub program_hash_matches_model: bool,
    /// The proof carries the weights digest the model registered.
    ///
    /// `program_hash_matches_model` only binds the guest program, which for
    /// the fixed-point MLP depends on the architecture alone, the weights
    /// live in a memory image the STARK does not constrain. Without this
    /// field a prover could run the registered program over any weights.
    pub weights_bound: bool,
    pub stark_ok: Option<bool>,
    /// Why the STARK attempt failed, kept verbatim from the verifier.
    ///
    /// `stark_ok` alone says that the proof was rejected; the string is what
    /// a block producer or a relayer has to see to know which half of the
    /// envelope to fix. `verify_execution_proof_full` fills it so the caller
    /// that rejects the transaction can name the reason instead of reporting a
    /// bare false.
    pub stark_error: Option<String>,
}

impl ExecutionVerifyReport {
    #[must_use]
    pub fn is_structurally_valid(&self) -> bool {
        self.commitments_ok
            && self.model_bound
            && self.has_proof_bytes
            && self.program_hash_nonzero
            && self.program_hash_matches_model
            && self.weights_bound
    }

    /// Structural + STARK: requires `stark_ok == Some(true)`.
    #[must_use]
    pub fn is_fully_valid(&self) -> bool {
        self.is_structurally_valid() && self.stark_ok == Some(true)
    }
}

/// Structural checks (no STARK). Used when guest bytecode is not available.
#[must_use]
pub fn verify_execution_proof_structural(
    proof: &AiExecutionProof,
    request: &AiInferenceRequest,
    result: &AiInferenceResult,
) -> ExecutionVerifyReport {
    verify_execution_proof_structural_with_model(proof, request, result, None)
}

#[must_use]
pub fn verify_execution_proof_structural_with_model(
    proof: &AiExecutionProof,
    request: &AiInferenceRequest,
    result: &AiInferenceResult,
    model: Option<&AiModelSpec>,
) -> ExecutionVerifyReport {
    let program_hash_matches_model = match model.and_then(|m| m.execution_program_hash) {
        Some(expected) => expected == proof.program_hash,
        // If model requires execution proof,
        // Program_hash must be registered. None bypass only allowed
        // When require_execution_proof is false or no model registered.
        None => model.is_none_or(|m| !m.require_execution_proof),
    };
    // The weights digest is checked on the same terms as the program hash: if
    // the model registered one, the proof has to carry exactly that value; if
    // it did not, only a model that does not require an execution proof may
    // pass. Two models with the same architecture share a program hash, so
    // without this a proof for one of them verifies against the other.
    let weights_bound = match model.and_then(|m| m.execution_weights_digest) {
        Some(expected) => proof.weights_digest == Some(expected),
        None => model.is_none_or(|m| !m.require_execution_proof),
    };
    ExecutionVerifyReport {
        commitments_ok: proof.commitments_match(request, result),
        model_bound: proof.model_id == request.model_id,
        has_proof_bytes: !proof.proof_bytes.is_empty(),
        program_hash_nonzero: proof.program_hash != [0u8; 32],
        program_hash_matches_model,
        weights_bound,
        stark_ok: None,
        stark_error: None,
    }
}

/// Deserialize postcard `bud_proof::ProofEnvelope` and STARK-verify against
/// `program` words. Public inputs are taken from the envelope hash check via
/// Adapter (`expected_inputs` must match what was proven).
/// Re-derive `initial_state_root` for a fixed-point MLP inference.
///
/// The AIR's initial-memory commitment is meaningful because the
/// AIR proves the trace folds to whatever `initial_state_root` says, but the
/// fold uses fixed constants - a prover that wants a particular accumulator
/// can solve for a set of reads that reaches it and run on different weights.
/// Demonstrated: for reads `[(16,2),(24,3),(32,1)]` a forged set
/// `[(16,9),(24,-9),(32,x)]` hits the same accumulator with one modular
/// multiplication.
///
/// The defence is not to make the fold collision-resistant, that needs a hash
/// in the AIR and the trace cannot afford one, but to stop trusting the
/// prover's value. The verifier holds the registered model, so it can rebuild
/// the memory image, replay the reads and compute the commitment itself. A
/// proof whose public input disagrees is rejected before the STARK is even
/// checked.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub(crate) fn expected_initial_state_root(
    spec: &crate::ai::execution::FixedPointMlpSpec,
    input: &[i32],
) -> Result<[u8; 32], String> {
    use crate::ai::execution::{
        build_matmul_guest_program, setup_guest_memory, GUEST_MEMORY_BYTES,
    };
    let program = build_matmul_guest_program(spec)?;
    let mut vm = bud_vm::Vm::with_gas_limit(GUEST_MEMORY_BYTES, u64::MAX);
    setup_guest_memory(&mut vm.memory, spec, input)?;
    let receipt = vm.run_receipt(&program);
    if !receipt.success {
        return Err(format!("guest re-execution failed: {:?}", receipt.error));
    }
    Ok(bud_proof::memory_image_commitment_of_reads(
        &bud_proof::initial_memory_reads(&vm.trace),
    ))
}

/// Derive the initial-image public input a proof must carry, from what the
/// chain holds and what the proof discloses.
///
/// The chain registers the model's architecture and a digest of its weights;
/// the request carries the input. The proof carries the weights. This
/// function refuses weights that do not hash to the registered digest, decodes
/// the request input, rebuilds the guest memory image and returns the
/// commitment the guest's reads fold to. The executor compares that value
/// with the proof's public input before the STARK is checked, so an operator
/// cannot run the registered program over other weights or another input.
///
/// # Errors
///
/// Returns an error when the model registers no architecture or no weights
/// digest, when the proof carries no weights or weights of the wrong shape or
/// digest, or when the request input is not the canonical limb encoding.
pub fn expected_initial_state_root_for_proof(
    model: &AiModelSpec,
    proof: &AiExecutionProof,
    request: &AiInferenceRequest,
) -> Result<[u8; 32], String> {
    let dims = model
        .execution_dims
        .as_ref()
        .ok_or("model registers no execution_dims; its memory image cannot be rebuilt")?;
    let registered = model
        .execution_weights_digest
        .ok_or("model registers no execution_weights_digest; its weights cannot be checked")?;
    let carried = proof
        .model_weights
        .as_ref()
        .ok_or("execution proof carries no model weights; the initial image cannot be derived")?;
    let spec = crate::ai::execution::FixedPointMlpSpec {
        dims: dims.clone(),
        weights: carried.weights.clone(),
        biases: carried.biases.clone(),
    };
    spec.validate()?;
    if crate::ai::execution::weights_digest(&spec) != registered {
        return Err("execution proof weights do not hash to the registered weights digest".into());
    }
    let input_bytes = request.input_ref.as_slice();
    if crate::ai::types::canonical_input_commitment(input_bytes) != request.input_commitment {
        return Err("request input_ref does not open the request input_commitment".into());
    }
    let (chunks, rest) = input_bytes.as_chunks::<4>();
    if !rest.is_empty() || chunks.len() != spec.input_dim() {
        return Err(format!(
            "request input is {} bytes; the registered model takes {} four-byte limbs",
            input_bytes.len(),
            spec.input_dim()
        ));
    }
    let input: Vec<i32> = chunks.iter().map(|c| i32::from_le_bytes(*c)).collect();
    expected_initial_state_root(&spec, &input)
}

/// Recompute the exact AIR-bound `ExecutionPublicInputs::event_digest` that the
/// canonical fixed-point MLP guest logs for `output_ref` when the model's final
/// layer has dimension `output_dim`.
///
/// The guest emits one `Opcode::Log` per final-layer neuron, in order, so the
/// digest is the 256-bit event chain over the outputs. A rolling 64-bit
/// register used to stand between the outputs and the log, and a second
/// output vector with the same 64-bit value would have shared the digest.
/// Comparing that derived digest against `pi.event_digest` stops
/// a prover from running the genuine guest on one input, keeping the valid
/// STARK, and substituting an arbitrary `AiInferenceResult::output_ref`.
///
/// # Errors
///
/// Returns an error if `output_dim == 0` or `output_ref.len() != output_dim * 4`.
fn expected_mlp_output_event_digest(
    output_ref: &[u8],
    output_dim: usize,
) -> Result<[u8; 32], String> {
    if output_dim == 0 {
        return Err("execution proof model output_dim cannot be zero".into());
    }
    let expected_len = output_dim
        .checked_mul(4)
        .ok_or_else(|| "execution proof output_ref byte length overflow".to_string())?;
    if output_ref.len() != expected_len {
        return Err(format!(
            "execution proof output_ref length {} != expected {} for output_dim {}",
            output_ref.len(),
            expected_len,
            output_dim
        ));
    }
    let mut chain = [0u64; 4];
    for chunk in output_ref.as_chunks::<4>().0 {
        let mut word = [0u8; 4];
        word.copy_from_slice(chunk);
        let limb = i32::from_le_bytes(word);
        let field_val = crate::ai::execution::guest::i32_to_field(limb);
        chain = bud_vm::event_chain_step(chain, field_val, 0, 1);
    }
    Ok(bud_vm::chain_lanes_to_bytes(chain))
}

/// Full chain path: structural checks plus the STARK, one call, `program` and the
/// public inputs supplied together.
///
/// This is the entry point the transaction path uses. It exists so the two
/// halves cannot be taken apart by a caller: an executor that reaches for the
/// structural function alone accepts a proof it never cryptographically
/// checked, and one that reaches for the STARK alone accepts a proof whose
/// commitments do not match the request it is attached to.
#[must_use]
pub fn verify_execution_proof_full(
    proof: &AiExecutionProof,
    request: &AiInferenceRequest,
    result: &AiInferenceResult,
    model: Option<&AiModelSpec>,
    program_and_pi: Option<(&[u64], &ExecutionPublicInputs)>,
) -> ExecutionVerifyReport {
    let mut rep = match model {
        Some(model) => {
            verify_execution_proof_structural_with_model(proof, request, result, Some(model))
        }
        None => verify_execution_proof_structural(proof, request, result),
    };
    if let Some((program, pi)) = program_and_pi {
        if let Some(claimed) = proof.public_inputs.as_ref() {
            if &claimed.to_execution_inputs(pi.sender_words) != pi {
                rep.stark_ok = Some(false);
                rep.stark_error = Some(
                    "execution proof carried public_inputs disagree with expected inputs".into(),
                );
                return rep;
            }
        }
        if let Some(spec) = model {
            if matches!(
                crate::ai::execution::AiExecutionModelClass::from_u8(spec.execution_class),
                Some(crate::ai::execution::AiExecutionModelClass::FixedPointMlpV1)
            ) {
                if let Some(out_dim) = spec
                    .execution_dims
                    .as_ref()
                    .and_then(|dims| dims.last().copied())
                {
                    match expected_mlp_output_event_digest(
                        result.output_ref.as_slice(),
                        usize::from(out_dim),
                    ) {
                        Ok(expected_event) if expected_event == pi.event_digest => {}
                        Ok(_) => {
                            rep.stark_ok = Some(false);
                            rep.stark_error = Some(
                                "execution proof event_digest does not match result output_ref"
                                    .into(),
                            );
                            return rep;
                        }
                        Err(e) => {
                            rep.stark_ok = Some(false);
                            rep.stark_error = Some(e);
                            return rep;
                        }
                    }
                }
            }
        }
        match verify_execution_proof_stark(proof, program, pi) {
            Ok(()) => rep.stark_ok = Some(true),
            Err(e) => {
                rep.stark_ok = Some(false);
                rep.stark_error = Some(e);
            }
        }
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai::types::*;
    use crate::core::address::Address;

    fn sample_req_res() -> (AiInferenceRequest, AiInferenceResult, AiModelId) {
        let owner = Address::from([1u8; 32]);
        let mid = AiModelId::of(&owner, &[9u8; 32], 1);
        let req = AiInferenceRequest {
            request_id: AiRequestId([2u8; 32]),
            requester: owner,
            model_id: mid,
            input_commitment: [3u8; 32],
            input_ref: BoundedBytes::empty(),
            max_fee: 0,
            callback: None,
            submitted_at_block: 0,
            deadline_block: 10,
            effort: crate::ai_inference::effort::EffortTier::default(),
            perception: None,
        };
        let res = AiInferenceResult {
            request_id: req.request_id,
            verifier: owner,
            output_commitment: crate::ai::types::canonical_output_commitment(&[]),
            output_ref: BoundedBytes::empty(),
            result_nonce: 0,
            signature: vec![],
            submitted_at_block: 1,
        };
        (req, res, mid)
    }

    #[test]
    fn structural_fail_on_empty_proof() {
        let (req, res, mid) = sample_req_res();
        let proof = AiExecutionProof {
            model_id: mid,
            input_commitment: req.input_commitment,
            output_commitment: res.output_commitment,
            program_hash: [5u8; 32],
            proof_bytes: vec![],
            steps: 0,
            gas_used: 0,
            weights_digest: None,
            public_inputs: None,
            model_weights: None,
        };
        let rep = verify_execution_proof_structural(&proof, &req, &res);
        assert!(!rep.is_structurally_valid());
    }

    #[test]
    fn structural_fail_on_model_program_hash_mismatch() {
        let (req, res, mid) = sample_req_res();
        let mut spec = AiModelSpec {
            model_id: mid,
            model_hash: [9u8; 32],
            owner: req.requester,
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some([7u8; 32]),
            execution_class: 1,
            execution_dims: None,
            execution_weights_digest: None,
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        let proof = AiExecutionProof {
            model_id: mid,
            input_commitment: req.input_commitment,
            output_commitment: res.output_commitment,
            program_hash: [5u8; 32],
            proof_bytes: vec![1, 2, 3],
            steps: 1,
            gas_used: 1,
            weights_digest: None,
            public_inputs: None,
            model_weights: None,
        };
        let rep = verify_execution_proof_structural_with_model(&proof, &req, &res, Some(&spec));
        assert!(!rep.program_hash_matches_model);
        assert!(!rep.is_structurally_valid());
        spec.execution_program_hash = Some(proof.program_hash);
        let rep2 = verify_execution_proof_structural_with_model(&proof, &req, &res, Some(&spec));
        assert!(rep2.program_hash_matches_model);
    }

    /// Architectural separation invariant: two models with the same layer shape
    /// compile to the same guest program, because the fixed-point MLP guest
    /// reads its weights from memory rather than baking them into immediates.
    /// The STARK does not bind that memory either. So without a weights digest
    /// a proof produced for one model could verify against the other.
    #[test]
    fn program_hash_alone_does_not_separate_two_models_of_the_same_shape() {
        use crate::ai::execution::{matmul_program_hash, weights_digest, FixedPointMlpSpec};

        let honest = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![0],
        };
        let swapped = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![9, -9],
            biases: vec![0],
        };

        assert_eq!(
            matmul_program_hash(&honest).unwrap(),
            matmul_program_hash(&swapped).unwrap(),
            "same architecture must produce the same program - this is the gap"
        );
        assert_ne!(
            weights_digest(&honest),
            weights_digest(&swapped),
            "the weights digest is what tells them apart"
        );
    }

    /// A registered model must reject a proof carrying a different weights
    /// digest, even when every other structural check passes.
    #[test]
    fn structural_check_rejects_a_proof_for_different_weights() {
        use crate::ai::execution::{weights_digest, FixedPointMlpSpec};

        let honest = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![0],
        };
        let swapped = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![9, -9],
            biases: vec![0],
        };

        let (req, res, mid) = sample_req_res();
        let spec = AiModelSpec {
            model_id: mid,
            model_hash: [9u8; 32],
            owner: req.requester,
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some([5u8; 32]),
            execution_class: 1,
            execution_dims: None,
            execution_weights_digest: Some(weights_digest(&honest)),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };

        // A proof that is correct in every other respect but claims the
        // swapped weights.
        let attacker = AiExecutionProof {
            model_id: mid,
            input_commitment: req.input_commitment,
            output_commitment: res.output_commitment,
            program_hash: [5u8; 32],
            proof_bytes: vec![1, 2, 3],
            steps: 1,
            gas_used: 1,
            weights_digest: Some(weights_digest(&swapped)),
            public_inputs: None,
            model_weights: None,
        };
        let rep = verify_execution_proof_structural_with_model(&attacker, &req, &res, Some(&spec));
        assert!(
            rep.program_hash_matches_model,
            "the program hash still matches - that is exactly why it is not enough"
        );
        assert!(!rep.weights_bound, "the weights digest must not match");
        assert!(!rep.is_structurally_valid());

        // The same proof with the registered digest passes.
        let honest_proof = AiExecutionProof {
            weights_digest: Some(weights_digest(&honest)),
            public_inputs: None,
            ..attacker
        };
        let rep =
            verify_execution_proof_structural_with_model(&honest_proof, &req, &res, Some(&spec));
        assert!(rep.weights_bound);
        assert!(
            rep.is_structurally_valid(),
            "the honest proof must still pass - the gate cannot just reject everything"
        );
    }

    /// A proof-required model that registered a digest must not accept a proof
    /// that simply omits one.
    #[test]
    fn missing_weights_digest_does_not_bypass_a_registered_one() {
        use crate::ai::execution::{weights_digest, FixedPointMlpSpec};

        let honest = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![0],
        };
        let (req, res, mid) = sample_req_res();
        let spec = AiModelSpec {
            model_id: mid,
            model_hash: [9u8; 32],
            owner: req.requester,
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some([5u8; 32]),
            execution_class: 1,
            execution_dims: None,
            execution_weights_digest: Some(weights_digest(&honest)),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        let proof = AiExecutionProof {
            model_id: mid,
            input_commitment: req.input_commitment,
            output_commitment: res.output_commitment,
            program_hash: [5u8; 32],
            proof_bytes: vec![1, 2, 3],
            steps: 1,
            gas_used: 1,
            weights_digest: None,
            public_inputs: None,
            model_weights: None,
        };
        let rep = verify_execution_proof_structural_with_model(&proof, &req, &res, Some(&spec));
        assert!(!rep.weights_bound, "omitting the digest must not bypass it");
        assert!(!rep.is_structurally_valid());
    }

    /// A model that does not require an execution proof keeps working without
    /// a digest - the binding is a requirement of the proof path, not a new
    /// obligation on every model.
    #[test]
    fn attestation_only_models_are_unaffected() {
        let (req, res, mid) = sample_req_res();
        let spec = AiModelSpec {
            model_id: mid,
            model_hash: [9u8; 32],
            owner: req.requester,
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: false,
            execution_program_hash: None,
            execution_class: 0,
            execution_dims: None,
            execution_weights_digest: None,
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        let proof = AiExecutionProof {
            model_id: mid,
            input_commitment: req.input_commitment,
            output_commitment: res.output_commitment,
            program_hash: [5u8; 32],
            proof_bytes: vec![1, 2, 3],
            steps: 1,
            gas_used: 1,
            weights_digest: None,
            public_inputs: None,
            model_weights: None,
        };
        let rep = verify_execution_proof_structural_with_model(&proof, &req, &res, Some(&spec));
        assert!(rep.weights_bound);
        assert!(rep.is_structurally_valid());
    }

    /// The digest must survive a round trip through the wire format,
    /// otherwise the check silently degrades to "absent" on every relayed
    /// transaction.
    #[test]
    fn weights_digest_survives_proto_round_trip() {
        use crate::ai::execution::{weights_digest, FixedPointMlpSpec};
        use crate::core::transaction::{Transaction, TransactionType};
        use crate::network::proto_conversions::pb;

        let spec = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![0],
        };
        let digest = weights_digest(&spec);
        let (req, res, mid) = sample_req_res();

        let proof = AiExecutionProof {
            model_id: mid,
            input_commitment: req.input_commitment,
            output_commitment: res.output_commitment,
            program_hash: [5u8; 32],
            proof_bytes: vec![1, 2, 3],
            steps: 1,
            gas_used: 1,
            weights_digest: Some(digest),
            public_inputs: None,
            model_weights: None,
        };
        let mut tx = Transaction::new(req.requester, req.requester, 0, Vec::new());
        tx.tx_type = TransactionType::AiAttachExecutionProof {
            request_id: res.request_id,
            proof,
        };
        let proto = pb::ProtoTransaction::from(&tx);
        let back = Transaction::try_from(proto).expect("round trip");
        match back.tx_type {
            TransactionType::AiAttachExecutionProof { proof: p, .. } => {
                assert_eq!(
                    p.weights_digest,
                    Some(digest),
                    "the digest must survive encoding; losing it turns the \
                     check into a no-op for every relayed proof"
                );
            }
            other => panic!("wrong tx type: {other:?}"),
        }
    }

    /// The fold the AIR uses is solvable, and this shows it.
    ///
    /// `acc' = acc * BETA + addr * GAMMA + val` with fixed constants is a
    /// polynomial evaluated at a known point. Given an honest accumulator, a
    /// prover can pick the first reads freely and solve the last one to land
    /// on the same value - one modular multiplication, no search.
    #[test]
    fn the_constant_fold_can_be_collided() {
        const P: u128 = 18_446_744_069_414_584_321;
        const BETA: u128 = 0x9E37_79B9_7F4A_7C15;
        const GAMMA: u128 = 0xC2B2_AE3D_27D4_EB4F;

        let fold = |reads: &[(u64, u64)]| -> u64 {
            let mut acc: u128 = 0;
            for (i, (a, v)) in reads.iter().enumerate() {
                let t = (u128::from(*a) * GAMMA + u128::from(*v)) % P;
                acc = if i == 0 { t } else { (acc * BETA + t) % P };
            }
            acc as u64
        };

        let honest = [(16u64, 2u64), (24, 3), (32, 1)];
        let target = fold(&honest);

        // Choose two different weights, solve for the third value.
        let (a0, v0) = (16u64, 9u64);
        let (a1, v1) = (24u64, (P - 9) as u64);
        let a2 = 32u64;
        let t0 = (u128::from(a0) * GAMMA + u128::from(v0)) % P;
        let t1 = (u128::from(a1) * GAMMA + u128::from(v1)) % P;
        let partial = (t0 * BETA + t1) % P;
        let t2 = (u128::from(target) + P - (partial * BETA) % P) % P;
        let v2 = (t2 + P - (u128::from(a2) * GAMMA) % P) % P;

        let forged = [(a0, v0), (a1, v1), (a2, v2 as u64)];
        assert_eq!(
            fold(&forged),
            target,
            "the collision must land exactly; if this stops holding the fold \
             changed and the defence below has to be re-argued"
        );
        assert_ne!(honest, forged, "the reads really are different");
    }

    /// Which is why the verifier does not trust the prover's value.
    ///
    /// It holds the registered model, so it rebuilds the image, replays the
    /// reads and computes the commitment itself.
    #[test]
    fn the_verifier_derives_the_commitment_itself() {
        use crate::ai::execution::FixedPointMlpSpec;

        let spec = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![1],
        };
        let root = expected_initial_state_root(&spec, &[4, 5]).unwrap();
        assert_ne!(root, [0u8; 32], "a seeded guest must commit to something");
        // Deterministic: the same model and input give the same root.
        assert_eq!(root, expected_initial_state_root(&spec, &[4, 5]).unwrap());
    }

    /// Different weights must give a different expected root, so a proof
    /// produced for one model cannot be presented for another.
    #[test]
    fn different_weights_give_a_different_expected_root() {
        use crate::ai::execution::FixedPointMlpSpec;

        let a = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![1],
        };
        let b = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![9, -9],
            biases: vec![1],
        };
        assert_ne!(
            expected_initial_state_root(&a, &[4, 5]).unwrap(),
            expected_initial_state_root(&b, &[4, 5]).unwrap()
        );
    }

    /// And a different input too - the input is part of the seeded image.
    #[test]
    fn different_inputs_give_a_different_expected_root() {
        use crate::ai::execution::FixedPointMlpSpec;

        let spec = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![1],
        };
        assert_ne!(
            expected_initial_state_root(&spec, &[4, 5]).unwrap(),
            expected_initial_state_root(&spec, &[6, 7]).unwrap()
        );
    }

    /// The re-derived root must equal what the prover actually produced,
    /// otherwise the check would reject every honest proof.
    #[test]
    fn the_expected_root_matches_a_real_proof() {
        use crate::ai::execution::{
            build_matmul_guest_program, guest::words_to_bytecode, setup_guest_memory,
            FixedPointMlpSpec, GUEST_MEMORY_BYTES,
        };

        let spec = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![1],
        };
        let input = [4i32, 5];
        let words = build_matmul_guest_program(&spec).unwrap();
        let (_, pi, _) = crate::execution::zkvm::prove_bytecode_with_memory(
            &words_to_bytecode(&words),
            10_000_000,
            |mem| setup_guest_memory(mem, &spec, &input).map(|_| ()),
        )
        .expect("the honest path must prove");
        let _ = GUEST_MEMORY_BYTES;

        assert_eq!(
            pi.initial_state_root,
            expected_initial_state_root(&spec, &input).unwrap(),
            "the verifier's independent derivation must agree with the prover \
             on an honest proof"
        );
    }
}

#[cfg(test)]
mod stark_path_e2e {
    use super::*;

    /// The whole AI execution path, end to end, with nothing stubbed:
    /// prove a real MLP forward pass, then verify its STARK the way the
    /// transaction path now does - rebuild the guest program from the
    /// registered model and check the proof against the public inputs it
    /// carries.
    #[test]
    fn a_real_inference_proof_verifies_against_the_registered_model() {
        use crate::ai::execution::{
            guest::prove_mlp_inference, guest_program_for_model, matmul_program_hash,
            weights_digest, FixedPointMlpSpec,
        };
        use crate::ai::types::{AiModelId, AiModelSpec};

        // 2 -> 2 -> 1 with a negative weight so ReLU actually fires.
        let spec = FixedPointMlpSpec {
            dims: vec![2, 2, 1],
            weights: vec![1, -1, -1, 1, 1, 1],
            biases: vec![0, 0, 0],
        };
        let input = vec![5, 10];
        let model_id = AiModelId([7u8; 32]);

        let (proof, host_output) = prove_mlp_inference(&spec, model_id, &input, 5_000_000)
            .expect("proving a real forward pass");

        // What a node holds: the registration, not the weights.
        let model = AiModelSpec {
            model_id,
            model_hash: [1u8; 32],
            owner: crate::core::address::Address::zero(),
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some(matmul_program_hash(&spec).unwrap()),
            execution_class: 1,
            execution_weights_digest: Some(weights_digest(&spec)),
            execution_dims: Some(spec.dims.clone()),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };

        // The verifier rebuilds the guest from `execution_dims` alone.
        let program = guest_program_for_model(&model).expect("rebuild guest program");
        let claimed = proof
            .public_inputs
            .as_ref()
            .expect("a proof from prove_mlp_inference carries its public inputs");

        assert_eq!(
            claimed.program_hash,
            model.execution_program_hash.unwrap(),
            "the public inputs must name the registered program"
        );
        assert_eq!(claimed.exit_code, 0, "the run must have succeeded");

        verify_execution_proof_stark(&proof, &program, &claimed.to_execution_inputs([0; 4]))
            .expect("the STARK must verify against the rebuilt program");

        assert_eq!(host_output, vec![5], "forward pass output");
    }

    /// A proof made for a real sender verifies against that sender's words,
    /// which the chain takes from the attaching transaction, and against no
    /// others. The chain used to put zeros there, so it refused every honest
    /// proof from an address.
    #[test]
    fn a_proof_for_a_sender_verifies_for_that_sender_only() {
        use crate::ai::execution::guest::ProveInferenceContext;
        use crate::execution::zkvm::{address_to_four_words, CONTRACT_MEMORY_WORDS};
        let spec = crate::ai::execution::FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![1],
        };
        let sender = crate::core::address::Address::from([0x11; 32]);
        let ctx = ProveInferenceContext {
            chain_id: 42,
            sender,
            nonce: 7,
            block_height: 9,
        };
        let (proof, _) = crate::ai::execution::prove_mlp_inference_with_context(
            &spec,
            crate::ai::types::AiModelId([7u8; 32]),
            &[4, 5],
            5_000_000,
            ctx,
        )
        .expect("prove");
        let program = crate::ai::execution::build_matmul_guest_program(&spec).unwrap();
        let claimed = proof.public_inputs.as_ref().unwrap();
        assert_eq!(claimed.memory_words, CONTRACT_MEMORY_WORDS);
        let words = address_to_four_words(&sender);
        let verify = |words| {
            verify_execution_proof_stark(&proof, &program, &claimed.to_execution_inputs(words))
        };
        verify(words).expect("the sender's own words");
        assert!(verify([0; 4]).is_err());
        let mut other = words;
        other[3] ^= 1;
        assert!(verify(other).is_err());
    }

    /// The initial image is the verifier's value. An operator who runs the
    /// registered program over other weights is refused whichever way it
    /// presents the proof: with the weights it really used (they do not hash
    /// to the registered digest), or with the registered weights attached to
    /// a run that never read them (the rebuilt image does not fold to the
    /// proof's public input). The honest proof passes the same check.
    #[test]
    fn ai_execution_proof_refuses_other_weights() {
        use crate::ai::execution::guest::encode_input_limbs;
        use crate::ai::execution::{
            expected_initial_state_root_for_proof, guest::prove_mlp_inference, matmul_program_hash,
            weights_digest, FixedPointMlpSpec,
        };
        use crate::ai::types::{
            canonical_input_commitment, AiExecutionWeights, AiInferenceRequest, AiModelId,
            AiModelSpec, AiRequestId, BoundedBytes,
        };

        let registered = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![1],
        };
        let other = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![9, -4],
            biases: vec![1],
        };
        let input = vec![4, 5];
        let model_id = AiModelId([0x21u8; 32]);
        let owner = crate::core::address::Address::zero();
        let model = AiModelSpec {
            model_id,
            model_hash: [1u8; 32],
            owner,
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some(matmul_program_hash(&registered).unwrap()),
            execution_class: 1,
            execution_weights_digest: Some(weights_digest(&registered)),
            execution_dims: Some(registered.dims.clone()),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        let raw_in = encode_input_limbs(&input);
        let request = AiInferenceRequest {
            request_id: AiRequestId([0x22u8; 32]),
            requester: owner,
            model_id,
            input_commitment: canonical_input_commitment(&raw_in),
            input_ref: BoundedBytes::try_new(raw_in).unwrap(),
            max_fee: 0,
            callback: None,
            submitted_at_block: 0,
            deadline_block: 10,
            effort: crate::ai_inference::effort::EffortTier::default(),
            perception: None,
        };

        // Honest: the derived image is the one the proof was produced against.
        let (honest, _) = prove_mlp_inference(&registered, model_id, &input, 5_000_000).unwrap();
        let derived = expected_initial_state_root_for_proof(&model, &honest, &request).unwrap();
        assert_eq!(
            derived,
            honest.public_inputs.as_ref().unwrap().initial_state_root
        );

        // The same program over other weights, presented as it was run.
        let (forged, _) = prove_mlp_inference(&other, model_id, &input, 5_000_000).unwrap();
        let err = expected_initial_state_root_for_proof(&model, &forged, &request).unwrap_err();
        assert!(err.contains("registered weights digest"), "{err}");

        // The same run with the registered weights attached instead.
        let mut relabelled = forged;
        relabelled.model_weights = Some(AiExecutionWeights {
            weights: registered.weights.clone(),
            biases: registered.biases,
        });
        let derived = expected_initial_state_root_for_proof(&model, &relabelled, &request).unwrap();
        assert_ne!(
            derived,
            relabelled
                .public_inputs
                .as_ref()
                .unwrap()
                .initial_state_root,
            "a run over other weights must not fold to the registered image"
        );

        // A proof that discloses no weights cannot be checked at all.
        let mut silent = honest.clone();
        silent.model_weights = None;
        assert!(expected_initial_state_root_for_proof(&model, &silent, &request).is_err());

        // A different request input is a different image.
        let raw_other = encode_input_limbs(&[6, 7]);
        let other_request = AiInferenceRequest {
            input_commitment: canonical_input_commitment(&raw_other),
            input_ref: BoundedBytes::try_new(raw_other).unwrap(),
            ..request
        };
        let derived =
            expected_initial_state_root_for_proof(&model, &honest, &other_request).unwrap();
        assert_ne!(
            derived,
            honest.public_inputs.as_ref().unwrap().initial_state_root
        );
    }

    /// A proof whose public inputs were edited must not verify. The envelope
    /// commits to `public_inputs_hash`, so this is what stops the carried
    /// bundle from being a free-form claim.
    #[test]
    fn tampering_with_the_carried_public_inputs_is_refused() {
        use crate::ai::execution::{
            guest::prove_mlp_inference, guest_program_for_model, matmul_program_hash,
            weights_digest, FixedPointMlpSpec,
        };
        use crate::ai::types::{AiModelId, AiModelSpec};

        let spec = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![1],
        };
        let input = vec![4, 5];
        let model_id = AiModelId([9u8; 32]);

        let (proof, _) = prove_mlp_inference(&spec, model_id, &input, 5_000_000).unwrap();

        let model = AiModelSpec {
            model_id,
            model_hash: [1u8; 32],
            owner: crate::core::address::Address::zero(),
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some(matmul_program_hash(&spec).unwrap()),
            execution_class: 1,
            execution_weights_digest: Some(weights_digest(&spec)),
            execution_dims: Some(spec.dims.clone()),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        let program = guest_program_for_model(&model).unwrap();

        let mut forged = proof.public_inputs.clone().unwrap();
        forged.gas_used = forged.gas_used.wrapping_add(1);
        assert!(
            verify_execution_proof_stark(&proof, &program, &forged.to_execution_inputs([0; 4]))
                .is_err(),
            "edited public inputs must not verify: the envelope commits to their hash"
        );
    }

    /// A model that registers different dims rebuilds a different program, so
    /// its proof must not verify. This is what makes `execution_dims` load
    /// bearing rather than decorative.
    fn model_for(
        spec: &crate::ai::execution::FixedPointMlpSpec,
        dims: Vec<u16>,
    ) -> crate::ai::types::AiModelSpec {
        use crate::ai::execution::{matmul_program_hash, weights_digest};
        crate::ai::types::AiModelSpec {
            model_id: crate::ai::types::AiModelId([3u8; 32]),
            model_hash: [1u8; 32],
            owner: crate::core::address::Address::zero(),
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some(matmul_program_hash(spec).unwrap()),
            execution_class: 1,
            execution_weights_digest: Some(weights_digest(spec)),
            execution_dims: Some(dims),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        }
    }

    #[test]
    fn a_proof_does_not_verify_against_a_different_architecture() {
        use crate::ai::execution::{
            guest::prove_mlp_inference, guest_program_for_model, FixedPointMlpSpec,
        };

        let spec = FixedPointMlpSpec {
            dims: vec![2, 2, 1],
            weights: vec![1, -1, -1, 1, 1, 1],
            biases: vec![0, 0, 0],
        };
        let input = vec![5, 10];
        let (proof, _) = prove_mlp_inference(
            &spec,
            crate::ai::types::AiModelId([3u8; 32]),
            &input,
            5_000_000,
        )
        .unwrap();

        // Same weights count, different shape: 2 -> 3 -> 1 needs more params,
        // so use a shape the validator accepts and that differs from the one
        // proved.
        let wrong = model_for(&spec, vec![2, 1]);
        let wrong_program = guest_program_for_model(&wrong).expect("rebuild");
        let claimed = proof.public_inputs.as_ref().unwrap();
        assert!(
            verify_execution_proof_stark(
                &proof,
                &wrong_program,
                &claimed.to_execution_inputs([0; 4])
            )
            .is_err(),
            "a proof must not verify against a program rebuilt from different dims"
        );
    }

    /// Weight values must not reach the rebuilt program: the guest loads them
    /// from memory. If they did, a verifier would need the weights to check a
    /// proof, and registering the architecture would not be enough.
    #[test]
    fn guest_program_for_model_ignores_weight_values() {
        use crate::ai::execution::{
            build_matmul_guest_program, guest_program_for_model, FixedPointMlpSpec,
        };

        let a = FixedPointMlpSpec {
            dims: vec![3, 2, 1],
            weights: vec![1, 2, 3, 4, 5, 6, 7, 8],
            biases: vec![9, 10, 11],
        };
        let b = FixedPointMlpSpec {
            dims: vec![3, 2, 1],
            weights: vec![-100, 100, -100, 100, -100, 100, -100, 100],
            biases: vec![-1, -2, -3],
        };
        assert_eq!(
            build_matmul_guest_program(&a).unwrap(),
            build_matmul_guest_program(&b).unwrap(),
            "the program depends on the architecture alone"
        );
        let model = model_for(&a, a.dims.clone());
        assert_eq!(
            guest_program_for_model(&model).unwrap(),
            build_matmul_guest_program(&a).unwrap(),
            "rebuilding from dims must reproduce the proved program"
        );
    }

    #[test]
    fn is_fully_valid_requires_stark_ok_true_and_clean_exit() {
        let mut rep = ExecutionVerifyReport {
            commitments_ok: true,
            model_bound: true,
            has_proof_bytes: true,
            program_hash_nonzero: true,
            program_hash_matches_model: true,
            weights_bound: true,
            stark_ok: None,
            stark_error: None,
        };
        assert!(rep.is_structurally_valid());
        assert!(
            !rep.is_fully_valid(),
            "unverified STARK must not count as full"
        );
        rep.stark_ok = Some(false);
        assert!(!rep.is_fully_valid());
        rep.stark_ok = Some(true);
        assert!(rep.is_fully_valid());
    }

    #[test]
    fn full_verifier_rejects_forged_result_output_and_trailing_envelope_bytes() {
        use crate::ai::execution::guest::encode_input_limbs;
        use crate::ai::execution::guest::encode_output_limbs;
        use crate::ai::execution::{
            guest::prove_mlp_inference, guest_program_for_model, matmul_program_hash,
            weights_digest, FixedPointMlpSpec,
        };
        use crate::ai::types::{
            canonical_input_commitment, canonical_output_commitment, AiModelId, AiRequestId,
            BoundedBytes,
        };
        use crate::core::address::Address;

        let spec = FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![1],
        };
        let input = vec![4i32, 5i32]; // y = 2*4 + 3*5 + 1 = 24
        let owner = Address::from([0x21u8; 32]);
        let model_id = AiModelId::of(&owner, &[0x44u8; 32], 1);
        let (proof, host_out) =
            prove_mlp_inference(&spec, model_id, &input, 5_000_000).expect("prove genuine MLP");
        assert_eq!(host_out, vec![24]);

        let model = AiModelSpec {
            model_id,
            model_hash: [0x44u8; 32],
            owner,
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some(matmul_program_hash(&spec).unwrap()),
            execution_class: 1,
            execution_weights_digest: Some(weights_digest(&spec)),
            execution_dims: Some(spec.dims.clone()),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };

        let raw_in = encode_input_limbs(&input);
        let raw_out = encode_output_limbs(&host_out);
        let req = AiInferenceRequest {
            request_id: AiRequestId([0x88u8; 32]),
            requester: owner,
            model_id,
            input_commitment: canonical_input_commitment(&raw_in),
            input_ref: BoundedBytes::try_new(raw_in).unwrap(),
            max_fee: 0,
            callback: None,
            submitted_at_block: 0,
            deadline_block: 10,
            effort: crate::ai_inference::effort::EffortTier::default(),
            perception: None,
        };
        let honest_res = AiInferenceResult {
            request_id: req.request_id,
            verifier: owner,
            output_commitment: canonical_output_commitment(&raw_out),
            output_ref: BoundedBytes::try_new(raw_out).unwrap(),
            result_nonce: 0,
            signature: vec![],
            submitted_at_block: 1,
        };
        let program = guest_program_for_model(&model).unwrap();
        let pi = proof
            .public_inputs
            .as_ref()
            .expect("public inputs present")
            .to_execution_inputs([0; 4]);

        // Honest proof and result pass full verification.
        let ok_rep = verify_execution_proof_full(
            &proof,
            &req,
            &honest_res,
            Some(&model),
            Some((program.as_slice(), &pi)),
        );
        assert!(ok_rep.is_fully_valid(), "unexpected failure: {ok_rep:?}");

        // Attacker reuses the genuine STARK proof and rewrites both result.output_ref
        // and proof.output_commitment to a forged prediction [999_999].
        let forged_bytes = encode_output_limbs(&[999_999]);
        let forged_commit = canonical_output_commitment(&forged_bytes);
        let forged_res = AiInferenceResult {
            output_commitment: forged_commit,
            output_ref: BoundedBytes::try_new(forged_bytes).unwrap(),
            ..honest_res.clone()
        };
        let mut forged_proof = proof.clone();
        forged_proof.output_commitment = forged_commit;
        let bad_rep = verify_execution_proof_full(
            &forged_proof,
            &req,
            &forged_res,
            Some(&model),
            Some((program.as_slice(), &pi)),
        );
        assert!(!bad_rep.is_fully_valid());
        assert_eq!(bad_rep.stark_ok, Some(false));
        assert!(
            bad_rep
                .stark_error
                .as_deref()
                .is_some_and(|e| e.contains("event_digest")),
            "expected event_digest mismatch, got {bad_rep:?}"
        );

        // Appending trailing malleable bytes to the postcard envelope is refused.
        let mut malleable = proof;
        malleable.proof_bytes.push(0xAA);
        let mal_rep = verify_execution_proof_full(
            &malleable,
            &req,
            &honest_res,
            Some(&model),
            Some((program.as_slice(), &pi)),
        );
        assert_eq!(mal_rep.stark_ok, Some(false));
        assert!(mal_rep
            .stark_error
            .as_deref()
            .is_some_and(|e| e.contains("trailing byte")));
    }
}
