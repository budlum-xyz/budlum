use crate::core::address::Address;
use crate::core::hash::{hash_fields_bytes, presence_tagged};
use crate::domain::types::Hash32;
use serde::{Deserialize, Serialize};

/// Global settlement block header, version 12.
///
/// Every node builds the header inside the transition of each finality
/// checkpoint block from the state at the end of that block, so every node
/// produces the same bytes; the state root commits its hash through
/// `global_header_summary`.
///
/// V12 starts with the new testnet genesis, so there is no V11 decoder and no
/// migration: a V11 header does not deserialize (no field defaults) and does
/// not hash under the V12 tag. V12 removes the legacy `storage_root` and
/// appends, at fixed width, `bud_root`, `module_tree_root`, `ldf_root`,
/// `prev_ldf_root`, `final_height`, `finality_policy_id`, `lane_set_roots`,
/// `deep_lock_digest`, `echo_root` and `sidecar_hash`. The external intake
/// root is an ordered keyed Merkle root
/// ([`crate::core::module_tree::EXTERNAL_INTAKE_TREE_DOMAIN`]), so a light
/// client opens one external domain without the whole intake.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalBlockHeader {
    pub version: u16,
    pub global_height: u64,
    pub previous_global_hash: Hash32,
    pub chain_id: u64,
    pub timestamp_ms: u128,
    pub domain_registry_root: Hash32,
    pub domain_commitment_root: Hash32,
    pub message_root: Hash32,
    pub bridge_state_root: Hash32,
    pub replay_nonce_root: Hash32,
    pub proposer: Option<Address>,
    pub settlement_finality_root: Hash32,

    /// AI Inference Settlement Root.
    ///
    /// Merkle root of all finalized `AiInferenceOutcome`s in this block.
    /// This anchors the AI Inference Layer into the global settlement,
    /// This fulfils section 5 of the paradigm shift: the originality of an AI
    /// output becomes cryptographically provable.
    ///
    /// `None`: no AI outcomes were finalized in this block.
    /// `Some(root)`: `AiRegistry::state_root` snapshot at block seal time,
    /// Committing all models, requests, results, outcomes, equivocation events,
    /// And cancellations to the settlement chain.
    ///
    /// Domain separation: `BDLM_AI_SETTLEMENT_V1` tag prevents collision
    /// With any other root in this header.
    pub ai_root: Option<Hash32>,

    /// Identity master-registry root (identity architecture note Q2: reuse the roots,
    /// do not mint an anchor mechanism).
    ///
    /// `None`: the identity registry has no state, so it claims no anchor -
    /// the same empty-gate that keeps `ai_root` honest, and for the same
    /// reason: "no identity state" and "identity state hashing to zeros"
    /// must not share a header. `Some(root)`: [`crate::registry::
    /// IdentityRegistry::root`], the BTreeMap-ordered fold over DID records,
    /// credential ids and the revocation set - the exact fold the account
    /// state root commits under `identity_v1`, re-expressed at the
    /// settlement layer so a verification-only domain can check a credential
    /// against the finalized root without re-executing authority blocks.
    pub identity_root: Option<Hash32>,

    /// The height of the finality checkpoint block whose transition built
    /// this header (V6).
    pub checkpoint_height: u64,

    /// The external-domain intake root, when the intake holds any record: an
    /// ordered keyed Merkle root with one leaf per registered domain (its
    /// entry and registry record) and one leaf for the rest of the intake
    /// state ([`crate::cross_domain::external::intake::IntakeState::keyed_root`]).
    pub external_intake_root: Option<Hash32>,

    /// The `AppBinding` registry root (V7), when the registry holds any row:
    /// applications, the payment window, open intents. A payment proof opens
    /// it ([`crate::settlement::app_binding::AppBindingRootOpening`]).
    pub app_binding_root: Option<Hash32>,

    /// The delegation root (V7), when any delegation, exit or commission
    /// exists: [`crate::registry::PermissionlessRegistry::delegation_root`].
    pub delegation_root: Option<Hash32>,

    /// Object Layer commitment root (V8), presence-tagged.
    pub object_layer_root: Option<Hash32>,

    /// Proof-claim registry root (V8), presence-tagged.
    pub proof_root: Option<Hash32>,

    /// Highest checkpoint height with a recorded settlement proof claim (V8).
    pub proven_height: u64,

    /// Canonical `ULP-1` binary `Poseidon` Merkle root over active finalized
    /// external domains committed in `SettlementRegistries` (V10), presence-tagged.
    ///
    /// `None` when no active external domain holds a finalized commitment;
    /// `Some(root)` anchors [`crate::light_client::LightClient::verify_multi_hop_light_route`]
    /// directly to consensus state without requiring out-of-band root pinning.
    pub ulp_domains_root: Option<Hash32>,

    /// Canonical Keccak-256 digest of the checkpoint
    /// [`crate::consensus::universal_finality::GlobalFinalityCertificate`] over all registered
    /// consensus domains (V11), presence-tagged.
    ///
    /// `None` when no consensus domain is registered; `Some(digest)` anchors
    /// three-bucket (`established`, `pending`, `refuted`) Merkle inclusion
    /// proofs directly to the finalized global header.
    pub finality_certificate_root: Option<Hash32>,

    /// The B.U.D. registry root (V12, mandatory).
    pub bud_root: Hash32,

    /// The Module Root Tree root (V12): every module root of the state under
    /// its tag ([`crate::core::module_tree`]).
    pub module_tree_root: Hash32,

    /// Merkle root of the LDF certificates and epoch proof records in the
    /// window (V12).
    pub ldf_root: Hash32,

    /// The previous header's `ldf_root` (V12): the chain of LDF windows.
    pub prev_ldf_root: Hash32,

    /// The highest checkpoint finalized by LDF on both lanes (V12). It never
    /// decreases; a header whose `final_height` goes back is refused.
    pub final_height: u64,

    /// The finality policy applied (V12), so a threshold cannot be lowered
    /// silently.
    pub finality_policy_id: u32,

    /// The current set roots of lane A and lane B (V12).
    pub lane_set_roots: LaneSetRoots,

    /// Digest of the latest deep lock (V12).
    pub deep_lock_digest: Hash32,

    /// Merkle root of the echo attestations in the window (V12): the grade.
    pub echo_root: Hash32,

    /// Commitment to the sidecar carried beside the header (V12): large
    /// proofs, signature openings and witnesses travel in one sidecar format.
    pub sidecar_hash: Hash32,
}

/// The global header version this tree builds and accepts.
pub const GLOBAL_HEADER_VERSION: u16 = 12;

/// The current set roots of the two local lanes: lane A (the stake lane) and
/// lane B (the work lane).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaneSetRoots {
    pub lane_a: Hash32,
    pub lane_b: Hash32,
}

/// This type is exposed for callers of `push`, which name it in their signatures.
///
/// Why a header cannot follow its predecessor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderChainError {
    /// The header is not version [`GLOBAL_HEADER_VERSION`].
    Version(u16),
    /// `global_height` is not the predecessor's plus one.
    Height { expected: u64, got: u64 },
    /// `previous_global_hash` is not the predecessor's hash.
    PreviousHash,
    /// `prev_ldf_root` is not the predecessor's `ldf_root`.
    PrevLdfRoot,
    /// `final_height` went back.
    FinalHeightRegressed { previous: u64, got: u64 },
    /// `final_height` is above the checkpoint that built the header.
    FinalHeightAhead { checkpoint: u64, got: u64 },
    /// The finality policy changed without a governance decision.
    PolicyChanged { previous: u32, got: u32 },
}

/// The finality policy this tree applies: LDF over the two local lanes, each
/// lane at two thirds of its weight (see `crate::consensus::ldf`). A header whose policy
/// differs from its predecessor's is refused ([`HeaderChainError::PolicyChanged`]).
pub const FINALITY_POLICY_ID: u32 = 1;

/// Domain tag of the LDF window root carried in the header.
pub const LDF_WINDOW_DOMAIN: &[u8] = b"BDLM_LDF_WINDOW_V1";

/// Domain tag of the echo attestation root carried in the header.
pub const ECHO_WINDOW_DOMAIN: &[u8] = b"BDLM_ECHO_WINDOW_V1";

/// Domain tag of a lane set root.
pub const LANE_SET_DOMAIN: &[u8] = b"BDLM_LANE_SET_V1";

/// Domain tag of the sidecar commitment.
pub const SIDECAR_DOMAIN: &[u8] = b"BDLM_SIDECAR_V1";

/// The V12 roots of one header, read from the state that builds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V12Roots {
    pub bud_root: Hash32,
    pub module_tree_root: Hash32,
    pub ldf_root: Hash32,
    pub prev_ldf_root: Hash32,
    pub final_height: u64,
    pub finality_policy_id: u32,
    pub lane_set_roots: LaneSetRoots,
    pub deep_lock_digest: Hash32,
    pub echo_root: Hash32,
    pub sidecar_hash: Hash32,
}

impl V12Roots {
    /// Read the V12 roots from `state`, chained onto `previous`.
    #[must_use]
    pub fn from_state(
        state: &crate::core::account::AccountState,
        previous: Option<&GlobalBlockHeader>,
    ) -> Self {
        let view = state.ldf_header_view();
        Self {
            bud_root: state.bud.state_root(),
            module_tree_root: state.module_tree_root(),
            ldf_root: view.ldf_root,
            prev_ldf_root: previous.map_or_else(
                || crate::core::module_tree::empty_root(LDF_WINDOW_DOMAIN),
                |p| p.ldf_root,
            ),
            // Monotone by construction: never below the predecessor's.
            final_height: previous
                .map_or(view.final_height, |p| p.final_height.max(view.final_height)),
            finality_policy_id: FINALITY_POLICY_ID,
            lane_set_roots: view.lane_set_roots,
            deep_lock_digest: view.deep_lock_digest,
            echo_root: view.echo_root,
            sidecar_hash: view.sidecar_hash,
        }
    }
}

/// What the LDF state contributes to a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LdfHeaderView {
    pub ldf_root: Hash32,
    pub final_height: u64,
    pub lane_set_roots: LaneSetRoots,
    pub deep_lock_digest: Hash32,
    pub echo_root: Hash32,
    pub sidecar_hash: Hash32,
}

/// How many checkpoint headers the account state keeps. Older headers stay
/// committed through the `previous_global_hash` chain; nodes keep them in a
/// node-local archive for the read RPC.
pub const GLOBAL_HEADER_WINDOW: usize = 64;

/// The most recent checkpoint headers, by global height. Part of the
/// settlement registries, so the state root commits it and every path that
/// applies a block rebuilds it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalHeaderWindow {
    headers: std::collections::BTreeMap<u64, GlobalBlockHeader>,
}

impl GlobalHeaderWindow {
    /// The latest header, if a checkpoint has passed.
    #[must_use]
    pub fn latest(&self) -> Option<&GlobalBlockHeader> {
        self.headers.values().next_back()
    }

    /// The header at `global_height`, if the window still holds it.
    #[must_use]
    pub fn get(&self, global_height: u64) -> Option<&GlobalBlockHeader> {
        self.headers.get(&global_height)
    }

    /// The headers in global-height order.
    pub fn iter(&self) -> impl Iterator<Item = &GlobalBlockHeader> {
        self.headers.values()
    }

    /// Append a header, dropping the oldest past the window.
    ///
    /// # Errors
    ///
    /// [`HeaderChainError`] when the header cannot follow the latest one; the
    /// window is unchanged.
    pub fn push(&mut self, header: GlobalBlockHeader) -> Result<(), HeaderChainError> {
        header.check_successor(self.latest())?;
        self.headers.insert(header.global_height, header);
        while self.headers.len() > GLOBAL_HEADER_WINDOW {
            self.headers.pop_first();
        }
        Ok(())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// The fold the settlement root takes: every held header's hash in
    /// global-height order.
    #[must_use]
    pub fn root(&self) -> Hash32 {
        let mut hashes = Vec::with_capacity(self.headers.len() * 32);
        for header in self.headers.values() {
            hashes.extend_from_slice(&header.calculate_hash_bytes());
        }
        let count = u64::try_from(self.headers.len()).unwrap_or(u64::MAX);
        hash_fields_bytes(&[
            b"BDLM_GLOBAL_HEADER_WINDOW_V1",
            &count.to_le_bytes(),
            &hashes,
        ])
    }
}

impl GlobalBlockHeader {
    /// Check that `self` may follow `previous` (`None` for the first header).
    ///
    /// # Errors
    ///
    /// The first rule the header breaks.
    fn check_successor(&self, previous: Option<&Self>) -> Result<(), HeaderChainError> {
        if self.version != GLOBAL_HEADER_VERSION {
            return Err(HeaderChainError::Version(self.version));
        }
        if self.final_height > self.checkpoint_height {
            return Err(HeaderChainError::FinalHeightAhead {
                checkpoint: self.checkpoint_height,
                got: self.final_height,
            });
        }
        let Some(prev) = previous else {
            return Ok(());
        };
        let expected = prev.global_height.saturating_add(1);
        if self.global_height != expected {
            return Err(HeaderChainError::Height {
                expected,
                got: self.global_height,
            });
        }
        if self.previous_global_hash != prev.calculate_hash_bytes() {
            return Err(HeaderChainError::PreviousHash);
        }
        if self.prev_ldf_root != prev.ldf_root {
            return Err(HeaderChainError::PrevLdfRoot);
        }
        if self.final_height < prev.final_height {
            return Err(HeaderChainError::FinalHeightRegressed {
                previous: prev.final_height,
                got: self.final_height,
            });
        }
        if self.finality_policy_id != prev.finality_policy_id {
            return Err(HeaderChainError::PolicyChanged {
                previous: prev.finality_policy_id,
                got: self.finality_policy_id,
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn calculate_hash_bytes(&self) -> Hash32 {
        let proposer = self
            .proposer
            .map(|address| address.as_bytes().to_vec())
            .unwrap_or_default();

        // Optional roots are presence-tagged, so `None` and `Some(zeros)`
        // never hash alike. The V12 fields are fixed-width and appended.
        let ai_root_bytes = presence_tagged(self.ai_root);
        let identity_root_bytes = presence_tagged(self.identity_root);
        let external_intake_root_bytes = presence_tagged(self.external_intake_root);
        let app_binding_root_bytes = presence_tagged(self.app_binding_root);
        let delegation_root_bytes = presence_tagged(self.delegation_root);
        let object_layer_root_bytes = presence_tagged(self.object_layer_root);
        let proof_root_bytes = presence_tagged(self.proof_root);
        let ulp_domains_root_bytes = presence_tagged(self.ulp_domains_root);
        let finality_certificate_root_bytes = presence_tagged(self.finality_certificate_root);

        hash_fields_bytes(&[
            b"BDLM_GLOBAL_BLOCK_V12",
            &self.version.to_le_bytes(),
            &self.global_height.to_le_bytes(),
            &self.previous_global_hash,
            &self.chain_id.to_le_bytes(),
            &self.timestamp_ms.to_le_bytes(),
            &self.domain_registry_root,
            &self.domain_commitment_root,
            &self.message_root,
            &self.bridge_state_root,
            &self.replay_nonce_root,
            &proposer,
            &self.settlement_finality_root,
            &ai_root_bytes,
            &identity_root_bytes,
            &self.checkpoint_height.to_le_bytes(),
            &external_intake_root_bytes,
            &app_binding_root_bytes,
            &delegation_root_bytes,
            &object_layer_root_bytes,
            &proof_root_bytes,
            &self.proven_height.to_le_bytes(),
            &ulp_domains_root_bytes,
            &finality_certificate_root_bytes,
            &self.bud_root,
            &self.module_tree_root,
            &self.ldf_root,
            &self.prev_ldf_root,
            &self.final_height.to_le_bytes(),
            &self.finality_policy_id.to_le_bytes(),
            &self.lane_set_roots.lane_a,
            &self.lane_set_roots.lane_b,
            &self.deep_lock_digest,
            &self.echo_root,
            &self.sidecar_hash,
        ])
    }

    #[must_use]
    pub fn calculate_hash(&self) -> String {
        hex::encode(self.calculate_hash_bytes())
    }

    /// Classify the Phase-A proof status (`Proven`, `PendingProof`, or
    /// `DelayExceeded` beyond `D = 8` blocks) of this global block header.
    ///
    /// Convenience: exposed for header proof-lag inspection callers.
    #[must_use]
    pub fn proof_status(&self) -> crate::cross_domain::external::phase_a_dual::RootProofStatus {
        crate::cross_domain::external::phase_a_dual::classify_root_proof_status(
            self.global_height,
            self.proven_height,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header() -> GlobalBlockHeader {
        GlobalBlockHeader {
            version: GLOBAL_HEADER_VERSION,
            global_height: 0,
            previous_global_hash: [0u8; 32],
            chain_id: 1,
            timestamp_ms: 1000,
            domain_registry_root: [1u8; 32],
            domain_commitment_root: [2u8; 32],
            message_root: [3u8; 32],
            bridge_state_root: [4u8; 32],
            replay_nonce_root: [5u8; 32],
            proposer: None,
            settlement_finality_root: [6u8; 32],
            ai_root: None,
            identity_root: None,
            checkpoint_height: 10,
            external_intake_root: None,
            app_binding_root: None,
            delegation_root: None,
            object_layer_root: None,
            proof_root: None,
            proven_height: 0,
            ulp_domains_root: None,
            finality_certificate_root: None,
            bud_root: [7u8; 32],
            module_tree_root: [8u8; 32],
            ldf_root: [9u8; 32],
            prev_ldf_root: [0u8; 32],
            final_height: 0,
            finality_policy_id: 1,
            lane_set_roots: LaneSetRoots {
                lane_a: [10u8; 32],
                lane_b: [11u8; 32],
            },
            deep_lock_digest: [0u8; 32],
            echo_root: [12u8; 32],
            sidecar_hash: [13u8; 32],
        }
    }

    fn successor(prev: &GlobalBlockHeader) -> GlobalBlockHeader {
        let mut next = prev.clone();
        next.global_height = prev.global_height + 1;
        next.previous_global_hash = prev.calculate_hash_bytes();
        next.prev_ldf_root = prev.ldf_root;
        next.checkpoint_height = prev.checkpoint_height + 10;
        next.ldf_root = [0x21; 32];
        next
    }

    #[test]
    fn every_v12_field_moves_the_hash() {
        let base = sample_header();
        let h = base.calculate_hash_bytes();
        let mutations: Vec<fn(&mut GlobalBlockHeader)> = vec![
            |x| x.bud_root = [0xA0; 32],
            |x| x.module_tree_root = [0xA1; 32],
            |x| x.ldf_root = [0xA2; 32],
            |x| x.prev_ldf_root = [0xA3; 32],
            |x| x.final_height = 5,
            |x| x.finality_policy_id = 2,
            |x| x.lane_set_roots.lane_a = [0xA4; 32],
            |x| x.lane_set_roots.lane_b = [0xA5; 32],
            |x| x.deep_lock_digest = [0xA6; 32],
            |x| x.echo_root = [0xA7; 32],
            |x| x.sidecar_hash = [0xA8; 32],
        ];
        for m in mutations {
            let mut x = base.clone();
            m(&mut x);
            assert_ne!(x.calculate_hash_bytes(), h);
        }
    }

    #[test]
    fn absent_and_zero_roots_do_not_collide() {
        let none = sample_header();
        let mut zero = sample_header();
        zero.ai_root = Some([0u8; 32]);
        assert_ne!(none.calculate_hash_bytes(), zero.calculate_hash_bytes());
    }

    #[test]
    fn the_header_has_no_storage_root_and_no_v11_decoder() {
        let json = serde_json::to_value(sample_header()).unwrap();
        assert!(json.get("storage_root").is_none());
        assert!(json.get("bud_root").is_some());
        // A V11-shaped header (no V12 fields) does not decode: no defaults.
        let mut v11 = json.as_object().unwrap().clone();
        for k in [
            "bud_root",
            "module_tree_root",
            "ldf_root",
            "prev_ldf_root",
            "final_height",
            "finality_policy_id",
            "lane_set_roots",
            "deep_lock_digest",
            "echo_root",
            "sidecar_hash",
        ] {
            v11.remove(k);
        }
        v11.insert("storage_root".into(), serde_json::Value::Null);
        assert!(
            serde_json::from_value::<GlobalBlockHeader>(serde_json::Value::Object(v11)).is_err()
        );
        let round: GlobalBlockHeader = serde_json::from_value(json).unwrap();
        assert_eq!(round, sample_header());
    }

    #[test]
    fn a_successor_chains_heights_hashes_and_ldf_roots() {
        let first = sample_header();
        assert_eq!(first.check_successor(None), Ok(()));
        let next = successor(&first);
        assert_eq!(next.check_successor(Some(&first)), Ok(()));

        let mut bad = next.clone();
        bad.prev_ldf_root = [0xFF; 32];
        assert_eq!(
            bad.check_successor(Some(&first)),
            Err(HeaderChainError::PrevLdfRoot)
        );

        let mut bad = next.clone();
        bad.previous_global_hash = [0xFF; 32];
        assert_eq!(
            bad.check_successor(Some(&first)),
            Err(HeaderChainError::PreviousHash)
        );

        let mut bad = next.clone();
        bad.global_height = 7;
        assert!(matches!(
            bad.check_successor(Some(&first)),
            Err(HeaderChainError::Height { .. })
        ));

        let mut bad = next.clone();
        bad.version = 11;
        assert_eq!(
            bad.check_successor(Some(&first)),
            Err(HeaderChainError::Version(11))
        );
    }

    #[test]
    fn final_height_never_goes_back_and_never_runs_ahead() {
        let mut first = sample_header();
        first.final_height = 10;
        let mut next = successor(&first);
        next.final_height = 9;
        assert_eq!(
            next.check_successor(Some(&first)),
            Err(HeaderChainError::FinalHeightRegressed {
                previous: 10,
                got: 9
            })
        );
        next.final_height = next.checkpoint_height + 1;
        assert!(matches!(
            next.check_successor(Some(&first)),
            Err(HeaderChainError::FinalHeightAhead { .. })
        ));
        next.final_height = 10;
        assert_eq!(next.check_successor(Some(&first)), Ok(()));
    }

    #[test]
    fn the_policy_cannot_change_silently() {
        let first = sample_header();
        let mut next = successor(&first);
        next.finality_policy_id = 2;
        assert_eq!(
            next.check_successor(Some(&first)),
            Err(HeaderChainError::PolicyChanged {
                previous: 1,
                got: 2
            })
        );
    }

    #[test]
    fn the_window_refuses_a_header_that_does_not_follow() {
        let mut window = GlobalHeaderWindow::default();
        let first = sample_header();
        window.push(first.clone()).unwrap();
        let mut bad = successor(&first);
        bad.final_height = 0;
        bad.prev_ldf_root = [0xEE; 32];
        assert!(window.push(bad).is_err());
        assert_eq!(window.latest(), Some(&first));
        window.push(successor(&first)).unwrap();
        assert_eq!(window.latest().map(|h| h.global_height), Some(1));
    }
}
