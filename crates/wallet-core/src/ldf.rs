//! Dual-lane finality checkpoints, verified without a node.
//!
//! The wallet holds an [`LdfTrust`]: the chain, the finality policy and the
//! two lane sets it trusts, seeded from genesis. A `bud_getLdfCheckpointProof`
//! answer is checked against it with [`verify_ldf_checkpoint_json`]: both
//! member lists must hash to the trusted roots and each lane must hold two
//! thirds. The validators and the work committee can change every epoch, so
//! the wallet moves its trust with them: [`follow_checkpoint_json`] on every
//! `bud_getLdfRotationProof` answer until there is none, or
//! [`follow_deep_lock_json`] over a longer absence, which needs more than one
//! third of the committee it already trusts to have signed the bridge. No
//! checkpoint is taken on a server's word.
//!
//! The rules live in [`budlum_types::ldf`], shared with the mobile core and
//! cross-checked against the node's own certificates.

pub use budlum_types::ldf::{
    follow_checkpoint, follow_deep_lock, verify_certificate, verify_ldf_checkpoint,
    LdfCheckpointProof, LdfTrust, LdfVerifyError, VerifiedLdfCheckpoint,
};

/// Read a proof from a `bud_getLdfCheckpointProof` answer, bare or wrapped in
/// a JSON-RPC envelope.
fn read_proof(proof_json: &str) -> Result<LdfCheckpointProof, String> {
    let answer: serde_json::Value =
        serde_json::from_str(proof_json).map_err(|e| format!("proof is not JSON: {e}"))?;
    let proof = match answer.get("result") {
        Some(result) if result.is_object() => result.clone(),
        _ => answer,
    };
    serde_json::from_value(proof).map_err(|e| format!("proof does not decode: {e}"))
}

fn read_trust(trust_json: &str) -> Result<LdfTrust, String> {
    serde_json::from_str(trust_json).map_err(|e| format!("trust does not decode: {e}"))
}

/// Verify a checkpoint proof against the trust and return the checkpoint as
/// JSON (`height`, `blockHash`, `stateRoot`, `certificateDigest`).
///
/// # Errors
///
/// A trust or proof that does not decode, and every refusal of
/// [`verify_ldf_checkpoint`].
pub fn verify_ldf_checkpoint_json(trust_json: &str, proof_json: &str) -> Result<String, String> {
    let trust = read_trust(trust_json)?;
    let proof = read_proof(proof_json)?;
    verify_ldf_checkpoint(&trust, &proof)
        .map(|v| v.to_json())
        .map_err(|e| e.to_string())
}

/// Verify a checkpoint proof, move the trust with it and return the new
/// trust as JSON, ready to store in place of the old one. The proof is a
/// `bud_getLdfRotationProof` or a `bud_getLdfCheckpointProof` answer.
///
/// # Errors
///
/// A trust or proof that does not decode, and every refusal of
/// [`follow_checkpoint`].
pub fn follow_checkpoint_json(trust_json: &str, proof_json: &str) -> Result<String, String> {
    let trust = read_trust(trust_json)?;
    let proof = read_proof(proof_json)?;
    let (next, _) = follow_checkpoint(&trust, &proof).map_err(|e| e.to_string())?;
    serde_json::to_string(&next).map_err(|e| e.to_string())
}

/// Follow a deep lock and return the new trust as JSON, ready to store in
/// place of the old one.
///
/// # Errors
///
/// A trust or proof that does not decode, and every refusal of
/// [`follow_deep_lock`].
pub fn follow_deep_lock_json(trust_json: &str, proof_json: &str) -> Result<String, String> {
    let trust = read_trust(trust_json)?;
    let proof = read_proof(proof_json)?;
    let next = follow_deep_lock(&trust, &proof).map_err(|e| e.to_string())?;
    serde_json::to_string(&next).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRUST: &str = r#"{"chainId":45262,"policyId":1,"deepLockInterval":1200,"height":0,
        "laneARoot":"0000000000000000000000000000000000000000000000000000000000000001",
        "laneBRoot":"0000000000000000000000000000000000000000000000000000000000000002",
        "deepLock":null,"committee":[]}"#;

    #[test]
    fn a_proof_that_is_not_json_is_refused_before_any_check() {
        let err = verify_ldf_checkpoint_json(TRUST, "not json").unwrap_err();
        assert!(err.starts_with("proof is not JSON"), "{err}");
        let err = follow_deep_lock_json("{}", "{}").unwrap_err();
        assert!(err.starts_with("trust does not decode"), "{err}");
    }

    #[test]
    fn a_proof_for_another_chain_is_refused() {
        let proof = r#"{"result":{"certificate":{"subject":{"chainId":1,"height":1200,
            "blockHash":"0000000000000000000000000000000000000000000000000000000000000000",
            "lockHash":"0000000000000000000000000000000000000000000000000000000000000000",
            "stateRoot":"0000000000000000000000000000000000000000000000000000000000000000",
            "prevCertificate":"0000000000000000000000000000000000000000000000000000000000000000",
            "laneARoot":"0000000000000000000000000000000000000000000000000000000000000001",
            "laneBRoot":"0000000000000000000000000000000000000000000000000000000000000002",
            "policyId":1},"laneA":[],"laneB":[]},"laneASet":[],"laneBSet":[]}}"#;
        let err = verify_ldf_checkpoint_json(TRUST, proof).unwrap_err();
        assert_eq!(err, LdfVerifyError::WrongChain.to_string());
    }
}
