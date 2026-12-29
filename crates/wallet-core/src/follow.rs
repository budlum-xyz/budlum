//! Reading the `.bud` registry root of a checkpoint without a node.
//!
//! A name proof is checked against a registry root ([`crate::bns`]), and the
//! root has to come from somewhere the wallet can check. [`HeaderFollower`]
//! takes it from the chain's own finality: the node names a checkpoint and
//! the registry root at it (`bud_getModuleProof` for `bns_v1`), the follower
//! walks from the wallet's stored [`LdfTrust`] to that checkpoint, and the
//! root is taken only when it opens the state root both lanes certified.
//!
//! The host does the fetching: it sends each [`HeaderFollower::request`] body
//! to a node, hands the answer to [`HeaderFollower::answer`] until there is no
//! request left, stores [`HeaderFollower::trust_json`] and puts
//! [`HeaderFollower::header`] in its [`crate::bns::BnsHeaderBook`].

use budlum_types::follow::LdfFollower;
use budlum_types::ldf::{LdfCheckpointProof, LdfTrust, LdfVerifyError};
use budlum_types::module_proof::ModuleProof;

use crate::bns::{StaleProofHeader, TrustedBnsHeader, MAX_PROOF_LAG_BLOCKS};

/// The state module that holds the `.bud` names.
const BNS_MODULE: &str = "bns_v1";

/// One walk from the stored trust to the checkpoint a node proves names at.
#[derive(Debug, Clone)]
pub struct HeaderFollower {
    module: ModuleProof,
    walk: LdfFollower,
}

/// The `result` of a JSON-RPC answer, or the text itself when it is bare.
/// `null` for an answer that carries an error.
fn result_of(answer: &str) -> Result<serde_json::Value, String> {
    let mut value: serde_json::Value =
        serde_json::from_str(answer).map_err(|e| format!("the answer is not JSON: {e}"))?;
    let enveloped = value.get("jsonrpc").is_some();
    Ok(match value.get_mut("result") {
        Some(result) if enveloped => result.take(),
        _ if enveloped => serde_json::Value::Null,
        _ => value,
    })
}

/// Refuse a checkpoint at `height` that lies further below the highest one
/// `trust` has verified than a proof may lag.
const fn refuse_stale(height: u64, trust: &LdfTrust) -> Result<(), StaleProofHeader> {
    let tip = trust.verified_height;
    if height.saturating_add(MAX_PROOF_LAG_BLOCKS) < tip {
        return Err(StaleProofHeader {
            anchored_at: height,
            tip,
        });
    }
    Ok(())
}

impl HeaderFollower {
    /// Start from the stored trust and a node's `bud_getModuleProof` answer
    /// for `bns_v1`.
    ///
    /// # Errors
    ///
    /// A trust or proof that does not decode, a trust that does not say how
    /// long an epoch is, or a proof of another module.
    pub fn new(trust_json: &str, module_answer: &str) -> Result<Self, String> {
        let trust: LdfTrust =
            serde_json::from_str(trust_json).map_err(|e| format!("trust does not decode: {e}"))?;
        if trust.epoch_of(0).is_none() {
            return Err("the trust names no epoch length".into());
        }
        let module: ModuleProof = serde_json::from_value(result_of(module_answer)?)
            .map_err(|e| format!("module proof does not decode: {e}"))?;
        if module.tag != BNS_MODULE {
            return Err(format!("the proof is for module {:?}", module.tag));
        }
        let walk = LdfFollower::new(trust, module.height);
        Ok(Self { module, walk })
    }

    /// The JSON-RPC body to send next; `None` when the walk is over.
    #[must_use]
    pub fn request(&self) -> Option<String> {
        let ask = self.walk.request()?;
        Some(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": ask.method,
                "params": [ask.height],
            })
            .to_string(),
        )
    }

    /// Take the node's answer to [`Self::request`].
    ///
    /// # Errors
    ///
    /// The answer does not decode, or the checkpoint cannot be reached with
    /// what the node serves. [`Self::trust_json`] is good to store either way.
    pub fn answer(&mut self, answer: &str) -> Result<(), String> {
        let result = result_of(answer)?;
        let proof: Option<LdfCheckpointProof> = if result.is_null() {
            None
        } else {
            Some(
                serde_json::from_value(result)
                    .map_err(|e| format!("checkpoint proof does not decode: {e}"))?,
            )
        };
        self.walk
            .answer(proof.as_ref())
            .map_err(|refused: LdfVerifyError| refused.to_string())
    }

    /// The trust the walk reached, to store in place of the old one.
    ///
    /// # Errors
    ///
    /// The trust does not encode.
    pub fn trust_json(&self) -> Result<String, String> {
        serde_json::to_string(self.walk.trust()).map_err(|e| e.to_string())
    }

    /// The verified registry root, its height and its epoch.
    ///
    /// # Errors
    ///
    /// The walk is not over, the module proof does not open the state root
    /// the checkpoint certifies, or the checkpoint is further below the
    /// highest one the trust has verified than a proof may lag: a node that
    /// names an old checkpoint would have a name resolve to an owner the
    /// wallet has already seen the chain move past.
    pub fn header(&self) -> Result<TrustedBnsHeader, String> {
        let checkpoint = self
            .walk
            .verified()
            .ok_or("the checkpoint is not verified yet")?;
        let height = checkpoint.height;
        refuse_stale(height, self.walk.trust()).map_err(|stale| stale.to_string())?;
        let bns_root = self
            .module
            .verified_root(BNS_MODULE, height, &checkpoint.state_root)
            .ok_or("the registry root does not open the certified state root")?;
        let epoch = self
            .walk
            .trust()
            .epoch_of(height)
            .ok_or("the trust names no epoch length")?;
        Ok(TrustedBnsHeader {
            height,
            bns_root,
            epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRUST: &str = r#"{"chainId":45262,"policyId":1,"deepLockInterval":1200,"height":0,
        "laneARoot":"0000000000000000000000000000000000000000000000000000000000000001",
        "laneBRoot":"0000000000000000000000000000000000000000000000000000000000000002",
        "deepLock":null,"committee":[],"epochBlocks":50}"#;

    fn module(tag: &str) -> String {
        let zero = "00".repeat(32);
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"height":20,"tag":"{tag}","moduleRoot":"{zero}",
            "index":0,"leafCount":1,"siblings":[],"accountsRoot":"{zero}",
            "globalHeaderSummary":"{zero}"}}}}"#
        )
    }

    #[test]
    fn a_header_is_given_only_after_the_walk_verified_its_checkpoint() {
        let mut follower = HeaderFollower::new(TRUST, &module("bns_v1")).unwrap();
        let body = follower.request().unwrap();
        assert!(body.contains("bud_getLdfCheckpointProof"), "{body}");
        assert!(body.contains("[20]"), "{body}");
        assert!(follower.header().is_err());

        // A node that has no such checkpoint leaves the client where it was.
        let missing = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32004,"message":"none"}}"#;
        assert!(follower.answer(missing).is_err());
        assert!(follower.header().is_err());
        assert_eq!(follower.request(), None);
        let stored: LdfTrust = serde_json::from_str(&follower.trust_json().unwrap()).unwrap();
        assert_eq!(stored, serde_json::from_str(TRUST).unwrap());
    }

    /// The lane sets may not have changed since an older checkpoint, so its
    /// certificate still verifies: the wallet's own memory refuses it.
    #[test]
    fn a_checkpoint_far_below_the_newest_one_verified_is_stale() {
        let mut trust: LdfTrust = serde_json::from_str(TRUST).unwrap();
        assert_eq!(refuse_stale(0, &trust), Ok(()));
        trust.verified_height = 100;
        assert_eq!(refuse_stale(100 - MAX_PROOF_LAG_BLOCKS, &trust), Ok(()));
        assert_eq!(
            refuse_stale(100 - MAX_PROOF_LAG_BLOCKS - 1, &trust),
            Err(StaleProofHeader {
                anchored_at: 100 - MAX_PROOF_LAG_BLOCKS - 1,
                tip: 100,
            })
        );
        assert_eq!(refuse_stale(u64::MAX, &trust), Ok(()));
    }

    #[test]
    fn a_trust_without_an_epoch_or_a_proof_of_another_module_is_refused() {
        let no_epoch = TRUST.replace(",\"epochBlocks\":50", "");
        assert!(HeaderFollower::new(&no_epoch, &module("bns_v1")).is_err());
        assert!(HeaderFollower::new(TRUST, &module("bud_v1")).is_err());
        assert!(HeaderFollower::new(TRUST, "not json").is_err());
    }
}
