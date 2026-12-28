//! # AI inference layer: admission of requests, and what an answer becomes
//!
//! What a request may ask for and what a finished answer leaves behind:
//!
//! - [`admit_inference_request`]: a request says what it reads, and the model
//!   must have declared that kind of reading.
//! - [`effort`]: how much work a request asks for, and what an operator can
//!   serve.
//! - [`perception`]: the kinds of reading, each with its own ceiling.
//! - [`social`]: a finalized answer becomes an NFT of the requester.
//!
//! The models, the operators' bonds, the requests and the answers themselves
//! live in [`crate::ai`]; grants on data live in [`crate::data_market`].
//!
//! **Scope boundary:** the layer stays closed on testnet until the AI opening
//! gates pass. Details: `docs/AI_VERIFICATION_STATUS.md`.

pub mod effort;
// What a model may read, and in what form. Reading only: AI inference layer does not
// generate images or video. Written as a plain comment rather than `///`:
// a doc comment here makes rustdoc resolve the module's own `//!` header in
// this file's scope instead of the module's, and an intra-doc link to a type
// defined next door then fails to resolve.
pub mod perception;
pub mod social;

/// The executor entry gate: is an inference request admissible with respect to its read
/// declaration and the model's registered modalities?
///
/// Fail-closed checks, in order:
/// 1. No declaration means refusal - a request that does not say what it reads is the way to feed
///    an image to a text model (pre-V3 requests).
/// 2. Refusal if the model did not declare this modality at registration. An unregistered
///    model defaults to the empty set (`ModalitySet::none`): everything is refused.
/// 3. Refusal if the declaration violates its own ceilings (`check_admissible`).
/// 4. If `input_ref` carries a data market reference it must point at the same asset as the
///    declaration - taking a grant for asset A and reading B is closed off.
///
/// The grant RULES are not duplicated here: the data market check already happens in the executor's
/// `validate_ai_read_ref` call; this gate only checks WHAT the read is
/// (modality + asset consistency).
///
/// # Errors
///
/// Errors if the request carries no perception declaration, the model did
/// not declare the modality, `input_ref` is a malformed data market reference or
/// names another asset, or the commitment is not canonical.
pub fn admit_inference_request(
    registry: &crate::ai::AiRegistry,
    req: &crate::ai::types::AiInferenceRequest,
) -> Result<(), String> {
    let perception = req.perception.clone().ok_or_else(|| {
        "an inference request must carry a perception declaration (V3)".to_string()
    })?;
    let modalities = registry
        .models
        .get(&req.model_id)
        .map_or(crate::ai_inference::perception::ModalitySet::none(), |m| {
            m.modalities
        });
    if !modalities.declares_modality(perception.kind) {
        return Err(format!(
            "model {} did not declare the {:?} modality",
            req.model_id.to_hex(),
            perception.kind
        ));
    }
    perception
        .check_admissible(modalities)
        .map_err(|e| e.to_string())?;
    // A reference that starts like a data market input_ref but does not decode is
    // refused, not skipped: `Ok(None)` (no data market prefix) and `Err` used to
    // take the same path, so a malformed reference passed with no asset
    // comparison at all.
    if let Some(data_ref) =
        crate::data_market::data_rights::AiDataInputRef::decode(req.input_ref.as_slice())?
    {
        if data_ref.asset_id != perception.asset_id {
            return Err(
                "the perception declaration and input_ref point at different assets".to_string(),
            );
        }
    }
    // Canonical commitment check: input_commitment must be the canonical preimage of
    // input_ref. Otherwise the same content produces distinct request ids under arbitrary
    // commitments and an attacker multiplies operator work for free
    // (the invariant dedup/replay protection rests on).
    if req.input_commitment
        != crate::ai::types::canonical_input_commitment(req.input_ref.as_slice())
    {
        return Err("input_commitment does not match the canonical preimage".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::ai::types::{AiModelId, AiModelSpec};
    use crate::ai::AiRegistry;
    use crate::core::address::Address;

    // --- admit_inference_request gate tests (V3) ---

    fn text_perception() -> crate::ai_inference::perception::PerceptionRequest {
        crate::ai_inference::perception::PerceptionRequest {
            asset_id: crate::data_market::AssetId([1; 32]),
            content_id: crate::bud::ContentId::from_public_digest([2; 32], 0),
            kind: crate::ai_inference::perception::PerceptionKind::Text,
            declared_units: 100,
        }
    }

    fn text_request(
        model_id: AiModelId,
        perception: Option<crate::ai_inference::perception::PerceptionRequest>,
    ) -> crate::ai::types::AiInferenceRequest {
        crate::ai::types::AiInferenceRequest {
            request_id: crate::ai::types::AiRequestId([0; 32]),
            requester: Address([2; 32]),
            model_id,
            input_commitment: crate::ai::types::canonical_input_commitment(&[]),
            input_ref: crate::ai::types::BoundedBytes::empty(),
            max_fee: 10,
            callback: None,
            submitted_at_block: 1,
            deadline_block: 100,
            effort: crate::ai_inference::effort::EffortTier::default(),
            perception,
        }
    }

    /// A model that reads text and nothing else.
    fn text_model() -> AiModelSpec {
        AiModelSpec {
            model_id: AiModelId([9u8; 32]),
            model_hash: [9u8; 32],
            owner: Address([1; 32]),
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 1000,
            result_deadline_blocks: 1000,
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

    fn registry_with_a_text_model() -> (AiRegistry, AiModelId) {
        let mut registry = AiRegistry::new();
        let model_id = registry.register_model(text_model()).unwrap();
        (registry, model_id)
    }

    #[test]
    fn admit_rejects_request_without_declaration() {
        let (registry, model_id) = registry_with_a_text_model();
        let req = text_request(model_id, None);
        let reason = super::admit_inference_request(&registry, &req)
            .expect_err("the request must be refused");
        assert!(
            reason.contains("must carry a perception declaration"),
            "{reason}"
        );
    }

    #[test]
    fn admit_rejects_modality_model_did_not_declare() {
        let (registry, model_id) = registry_with_a_text_model();
        let mut p = text_perception();
        p.kind = crate::ai_inference::perception::PerceptionKind::Image;
        let req = text_request(model_id, Some(p));
        let reason = super::admit_inference_request(&registry, &req)
            .expect_err("the request must be refused");
        assert!(reason.contains("did not declare"), "{reason}");
    }

    #[test]
    fn admit_accepts_declared_text_read() {
        let (registry, model_id) = registry_with_a_text_model();
        let req = text_request(model_id, Some(text_perception()));
        assert!(super::admit_inference_request(&registry, &req).is_ok());
    }

    #[test]
    fn admit_rejects_asset_mismatch_between_ref_and_declaration() {
        let (registry, model_id) = registry_with_a_text_model();
        // input_ref points at asset A; the declaration at asset B.
        let data_ref = crate::data_market::data_rights::AiDataInputRef {
            asset_id: crate::data_market::AssetId([7; 32]),
            grant_id: crate::data_market::AssetId([8; 32]),
        };
        let mut req = text_request(model_id, Some(text_perception()));
        req.input_ref = crate::ai::types::BoundedBytes::try_new(data_ref.encode()).unwrap();
        let reason = super::admit_inference_request(&registry, &req)
            .expect_err("the request must be refused");
        assert!(reason.contains("point at different assets"), "{reason}");
    }

    /// A reference with the data market prefix but the wrong length is malformed.
    /// It used to pass admission with no asset comparison, because the decode
    /// error was discarded on the same path as "not a data market reference".
    #[test]
    fn admit_rejects_a_malformed_pollen_input_ref() {
        let (registry, model_id) = registry_with_a_text_model();
        let mut truncated = crate::data_market::data_rights::POLLEN_AI_INPUT_REF_PREFIX.to_vec();
        truncated.extend_from_slice(&[7u8; 16]);
        let mut req = text_request(model_id, Some(text_perception()));
        req.input_ref = crate::ai::types::BoundedBytes::try_new(truncated.clone()).unwrap();
        req.input_commitment = crate::ai::types::canonical_input_commitment(&truncated);
        let err = super::admit_inference_request(&registry, &req).unwrap_err();
        assert!(err.contains("Malformed Pollen AI input_ref"), "{err}");
    }

    #[test]
    fn admit_rejects_non_canonical_input_commitment() {
        let (registry, model_id) = registry_with_a_text_model();
        // Passes with the canonical commitment.
        let mut req = text_request(model_id, Some(text_perception()));
        assert!(super::admit_inference_request(&registry, &req).is_ok());
        // The same content with an arbitrary commitment -> refused (the request multiplication invariant).
        req.input_commitment = [1; 32];
        let reason = super::admit_inference_request(&registry, &req)
            .expect_err("the request must be refused");
        assert!(reason.contains("canonical preimage"), "{reason}");
    }

    #[test]
    fn model_spec_rejects_poisoned_execution_dims() {
        let mut base = text_model();

        // A zero-sized layer is refused.
        let mut bad = base.clone();
        bad.execution_dims = Some(vec![0, 4]);
        assert!(
            bad.validate().is_err(),
            "a zero-sized layer must not be accepted"
        );

        // A single layer is refused.
        let mut bad = base.clone();
        bad.execution_dims = Some(vec![8]);
        assert!(
            bad.validate().is_err(),
            "a single layer must not be accepted"
        );

        // 33 layers are refused.
        let mut bad = base.clone();
        bad.execution_dims = Some(vec![4; 33]);
        assert!(bad.validate().is_err(), "33 layers must not be accepted");

        // A valid shape is accepted.
        base.execution_dims = Some(vec![8, 4, 4]);
        assert!(base.validate().is_ok(), "valid dims must be accepted");
    }
}
