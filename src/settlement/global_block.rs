use crate::core::address::Address;
use crate::core::hash::{hash_fields_bytes, presence_tagged};
use crate::domain::types::Hash32;
use serde::{Deserialize, Serialize};

/// Global settlement block header: the roots of every settlement module at
/// one finality checkpoint, chained by `previous_global_hash`.
///
/// Version 12 (tag `BDLM_GLOBAL_BLOCK_V12`). Every node builds the header
/// inside the transition of each finality checkpoint block from the state at
/// the end of that block, so every node produces the same bytes; the state
/// root commits its hash through `global_header_summary`.
///
/// V12 binds the Locked Dual Finality: `ldf_root`, `prev_ldf_root`,
/// `final_height`, `finality_policy_id`, `lane_set_roots`, `deep_lock_digest`
/// and `sidecar_hash` (`docs/pq/LDF_DESIGN.md`), the echo grade's `echo_root`,
/// and `bud_root` with `module_tree_root`. The old storage registry root is
/// gone, and `external_intake_root` is a sorted-key Merkle root. The wire
/// format starts from a new genesis: no decoder of an earlier version exists,
/// and every field is required on the wire.
///
/// The meaning of the older proof fields under V12: `finality_certificate_root`
/// is the digest of the universal finality certificate over the registered
/// consensus domains (the external side), `proof_root` the root of the
/// proof-claim registry, and `proven_height` the highest checkpoint with a
/// recorded proof claim. None of them is the hub's own finality, which is
/// `final_height` and `ldf_root`.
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

    /// AI inference settlement root, when the AI registry holds any state.
    pub ai_root: Option<Hash32>,

    /// Identity registry root, when the registry holds any state.
    pub identity_root: Option<Hash32>,

    /// The height of the finality checkpoint block whose transition built
    /// this header.
    pub checkpoint_height: u64,

    /// The sorted-key Merkle root of the external-domain intake, when the
    /// intake holds any record
    /// ([`crate::settlement::SettlementRegistries::external_intake_keyed_root`]).
    pub external_intake_root: Option<Hash32>,

    /// The `AppBinding` registry root, when the registry holds any row.
    pub app_binding_root: Option<Hash32>,

    /// The delegation root, when any delegation, exit or commission exists.
    pub delegation_root: Option<Hash32>,

    /// Object Layer commitment root, when the layer holds a record.
    pub object_layer_root: Option<Hash32>,

    /// Proof-claim registry root, when the registry holds a claim.
    pub proof_root: Option<Hash32>,

    /// Highest checkpoint height with a recorded settlement proof claim.
    pub proven_height: u64,

    /// `ULP-1` Merkle root over the active finalized external domains, when
    /// one holds a finalized commitment.
    pub ulp_domains_root: Option<Hash32>,

    /// Digest of the checkpoint's universal finality certificate over the
    /// registered consensus domains, when one is registered.
    pub finality_certificate_root: Option<Hash32>,

    /// The B.U.D. registry root. Always present.
    pub bud_root: Hash32,

    /// The ordered Merkle root over every module root of this header
    /// ([`GlobalBlockHeader::module_tree_root_of`]).
    pub module_tree_root: Hash32,

    /// The Merkle root of the LDF certificates and epoch evidence records of
    /// the ledger window, when the ledger holds any.
    pub ldf_root: Option<Hash32>,

    /// The previous header's `ldf_root`.
    pub prev_ldf_root: Option<Hash32>,

    /// The highest checkpoint finalized by LDF on both lanes. It never moves
    /// back along the header chain.
    pub final_height: u64,

    /// The finality policy the chain applies
    /// ([`crate::ldf::policy::FINALITY_POLICY_LDF_V1`]): a header under
    /// another policy is refused, so a threshold cannot be lowered silently.
    pub finality_policy_id: u32,

    /// The current set roots of the signing lane and the work lane, once a
    /// certificate fixed them.
    pub lane_set_roots: Option<(Hash32, Hash32)>,

    /// The digest of the latest deep lock.
    pub deep_lock_digest: Option<Hash32>,

    /// The Merkle root of the echo attestations of the window (the finality
    /// grade), when any echo was recorded.
    pub echo_root: Option<Hash32>,

    /// The commitment to the sidecar carried outside the header: the open
    /// blob of an epoch-end checkpoint.
    pub sidecar_hash: Option<Hash32>,
}

/// Why a header does not follow its predecessor.
/// exposed for: the stored-header loader in `src/chain/blockchain.rs`, which
/// logs the broken link, and light clients that walk a header chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderChainError {
    #[error("global height {got} does not follow {previous}")]
    Height { previous: u64, got: u64 },
    #[error("previous_global_hash does not bind the previous header")]
    PreviousHash,
    #[error("prev_ldf_root does not carry the previous header's ldf_root")]
    PrevLdfRoot,
    #[error("final height moved back from {previous} to {got}")]
    FinalHeightBack { previous: u64, got: u64 },
    #[error("finality policy {0} is not the chain's policy")]
    Policy(u32),
    #[error("module_tree_root does not commit the header's module roots")]
    ModuleTree,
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
    pub fn push(&mut self, header: GlobalBlockHeader) {
        self.headers.insert(header.global_height, header);
        while self.headers.len() > GLOBAL_HEADER_WINDOW {
            self.headers.pop_first();
        }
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
    #[must_use]
    pub fn calculate_hash_bytes(&self) -> Hash32 {
        let proposer = self
            .proposer
            .map(|address| address.as_bytes().to_vec())
            .unwrap_or_default();
        // Every optional field is presence-tagged, so `None` and
        // `Some([0; 32])` never hash alike.
        let ai_root_bytes = presence_tagged(self.ai_root);
        let identity_root_bytes = presence_tagged(self.identity_root);
        let external_intake_root_bytes = presence_tagged(self.external_intake_root);
        let app_binding_root_bytes = presence_tagged(self.app_binding_root);
        let delegation_root_bytes = presence_tagged(self.delegation_root);
        let object_layer_root_bytes = presence_tagged(self.object_layer_root);
        let proof_root_bytes = presence_tagged(self.proof_root);
        let ulp_domains_root_bytes = presence_tagged(self.ulp_domains_root);
        let finality_certificate_root_bytes = presence_tagged(self.finality_certificate_root);
        let ldf_root_bytes = presence_tagged(self.ldf_root);
        let prev_ldf_root_bytes = presence_tagged(self.prev_ldf_root);
        let lane_set_roots_bytes = self.lane_set_roots.map_or_else(
            || vec![0u8],
            |(a, b)| std::iter::once(1u8).chain(a).chain(b).collect(),
        );
        let deep_lock_digest_bytes = presence_tagged(self.deep_lock_digest);
        let echo_root_bytes = presence_tagged(self.echo_root);
        let sidecar_hash_bytes = presence_tagged(self.sidecar_hash);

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
            &ldf_root_bytes,
            &prev_ldf_root_bytes,
            &self.final_height.to_le_bytes(),
            &self.finality_policy_id.to_le_bytes(),
            &lane_set_roots_bytes,
            &deep_lock_digest_bytes,
            &echo_root_bytes,
            &sidecar_hash_bytes,
        ])
    }

    /// The ordered Merkle root over the module roots of this header: one leaf
    /// per module, binding its name and its presence-tagged root, in the
    /// order of the names. A light client opens one module root with a path
    /// instead of the whole header.
    #[must_use]
    pub fn module_tree_root_of(&self) -> Hash32 {
        let fixed = |root: Hash32| presence_tagged(Some(root));
        let mut modules: Vec<(&[u8], Vec<u8>)> = vec![
            (b"ai", presence_tagged(self.ai_root).to_vec()),
            (
                b"app_binding",
                presence_tagged(self.app_binding_root).to_vec(),
            ),
            (b"bridge_state", fixed(self.bridge_state_root).to_vec()),
            (b"bud", fixed(self.bud_root).to_vec()),
            (
                b"delegation",
                presence_tagged(self.delegation_root).to_vec(),
            ),
            (
                b"domain_commitment",
                fixed(self.domain_commitment_root).to_vec(),
            ),
            (
                b"domain_registry",
                fixed(self.domain_registry_root).to_vec(),
            ),
            (b"echo", presence_tagged(self.echo_root).to_vec()),
            (
                b"external_intake",
                presence_tagged(self.external_intake_root).to_vec(),
            ),
            (
                b"finality_certificate",
                presence_tagged(self.finality_certificate_root).to_vec(),
            ),
            (b"identity", presence_tagged(self.identity_root).to_vec()),
            (b"ldf", presence_tagged(self.ldf_root).to_vec()),
            (b"message", fixed(self.message_root).to_vec()),
            (
                b"object_layer",
                presence_tagged(self.object_layer_root).to_vec(),
            ),
            (b"proof", presence_tagged(self.proof_root).to_vec()),
            (b"replay_nonce", fixed(self.replay_nonce_root).to_vec()),
            (
                b"settlement_finality",
                fixed(self.settlement_finality_root).to_vec(),
            ),
            (
                b"ulp_domains",
                presence_tagged(self.ulp_domains_root).to_vec(),
            ),
        ];
        modules.sort_by(|a, b| a.0.cmp(b.0));
        let leaves: Vec<Hash32> = modules
            .iter()
            .map(|(name, root)| hash_fields_bytes(&[b"BDLM_MODULE_TREE_LEAF_V1", name, root]))
            .collect();
        crate::settlement::commitment_tree::merkle_root(&leaves)
    }

    /// Whether this header follows `previous`: the next global height, the
    /// hash link, the LDF root link, a final height that does not move back,
    /// the chain's finality policy and a module tree that commits the
    /// header's own module roots.
    ///
    /// # Errors
    ///
    /// [`HeaderChainError`] naming the first broken link.
    pub fn check_successor(&self, previous: &Self) -> Result<(), HeaderChainError> {
        self.check_self()?;
        if self.global_height != previous.global_height.saturating_add(1) {
            return Err(HeaderChainError::Height {
                previous: previous.global_height,
                got: self.global_height,
            });
        }
        if self.previous_global_hash != previous.calculate_hash_bytes() {
            return Err(HeaderChainError::PreviousHash);
        }
        if self.prev_ldf_root != previous.ldf_root {
            return Err(HeaderChainError::PrevLdfRoot);
        }
        if self.final_height < previous.final_height {
            return Err(HeaderChainError::FinalHeightBack {
                previous: previous.final_height,
                got: self.final_height,
            });
        }
        Ok(())
    }

    /// The checks a header passes on its own: the chain's finality policy
    /// and the module tree over its own roots.
    ///
    /// # Errors
    ///
    /// [`HeaderChainError::Policy`] or [`HeaderChainError::ModuleTree`].
    pub fn check_self(&self) -> Result<(), HeaderChainError> {
        if self.finality_policy_id != crate::ldf::policy::FINALITY_POLICY_LDF_V1 {
            return Err(HeaderChainError::Policy(self.finality_policy_id));
        }
        if self.module_tree_root != self.module_tree_root_of() {
            return Err(HeaderChainError::ModuleTree);
        }
        Ok(())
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
        let mut header = GlobalBlockHeader {
            version: 1,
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
            checkpoint_height: 0,
            external_intake_root: None,
            app_binding_root: None,
            delegation_root: None,
            object_layer_root: None,
            proof_root: None,
            proven_height: 0,
            ulp_domains_root: None,
            finality_certificate_root: None,
            bud_root: [7u8; 32],
            module_tree_root: [0u8; 32],
            ldf_root: None,
            prev_ldf_root: None,
            final_height: 0,
            finality_policy_id: crate::ldf::policy::FINALITY_POLICY_LDF_V1,
            lane_set_roots: None,
            deep_lock_digest: None,
            echo_root: None,
            sidecar_hash: None,
        };
        header.module_tree_root = header.module_tree_root_of();
        header
    }

    /// Every optional field: `None`, `Some(zeros)` and `Some(other)` give
    /// three different hashes, and every field changes the hash.
    #[test]
    fn every_optional_root_is_presence_tagged() {
        type Setter = fn(&mut GlobalBlockHeader, Option<Hash32>);
        let setters: [(&str, Setter); 14] = [
            ("ai_root", |h, v| h.ai_root = v),
            ("identity_root", |h, v| h.identity_root = v),
            ("external_intake_root", |h, v| h.external_intake_root = v),
            ("app_binding_root", |h, v| h.app_binding_root = v),
            ("delegation_root", |h, v| h.delegation_root = v),
            ("object_layer_root", |h, v| h.object_layer_root = v),
            ("proof_root", |h, v| h.proof_root = v),
            ("ulp_domains_root", |h, v| h.ulp_domains_root = v),
            ("finality_certificate_root", |h, v| {
                h.finality_certificate_root = v;
            }),
            ("ldf_root", |h, v| h.ldf_root = v),
            ("prev_ldf_root", |h, v| h.prev_ldf_root = v),
            ("deep_lock_digest", |h, v| h.deep_lock_digest = v),
            ("echo_root", |h, v| h.echo_root = v),
            ("sidecar_hash", |h, v| h.sidecar_hash = v),
        ];
        let mut seen = std::collections::BTreeSet::new();
        let none = sample_header().calculate_hash_bytes();
        seen.insert(none);
        for (name, set) in setters {
            for value in [[0u8; 32], [0x5a; 32]] {
                let mut header = sample_header();
                set(&mut header, Some(value));
                assert!(
                    seen.insert(header.calculate_hash_bytes()),
                    "{name} = {value:?} collides with another header"
                );
            }
        }
        let mut lanes = sample_header();
        lanes.lane_set_roots = Some(([0; 32], [0; 32]));
        assert!(seen.insert(lanes.calculate_hash_bytes()));
        let mut final_height = sample_header();
        final_height.final_height = 1;
        assert!(seen.insert(final_height.calculate_hash_bytes()));
        let mut bud = sample_header();
        bud.bud_root = [0; 32];
        assert!(seen.insert(bud.calculate_hash_bytes()));
    }

    #[test]
    fn the_header_round_trips_and_an_earlier_version_does_not_decode() {
        let mut header = sample_header();
        header.ldf_root = Some([9; 32]);
        header.lane_set_roots = Some(([1; 32], [2; 32]));
        header.module_tree_root = header.module_tree_root_of();
        let json = serde_json::to_string(&header).expect("serialize");
        let decoded: GlobalBlockHeader = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, header);
        assert_eq!(
            decoded.calculate_hash_bytes(),
            header.calculate_hash_bytes()
        );

        // A header of the previous version has none of the V12 fields and
        // carries a storage root: there is no decoder for it.
        let mut value = serde_json::to_value(&header).expect("value");
        let object = value.as_object_mut().expect("object");
        for field in [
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
            object.remove(field);
        }
        object.insert("storage_root".into(), serde_json::Value::Null);
        assert!(serde_json::from_value::<GlobalBlockHeader>(value).is_err());
    }

    #[test]
    fn a_successor_binds_its_predecessor_and_the_final_height_never_moves_back() {
        let first = sample_header();
        first.check_self().expect("the sample is a valid header");
        let follow = |prev: &GlobalBlockHeader| {
            let mut next = sample_header();
            next.global_height = prev.global_height + 1;
            next.previous_global_hash = prev.calculate_hash_bytes();
            next.prev_ldf_root = prev.ldf_root;
            next.final_height = prev.final_height;
            next.module_tree_root = next.module_tree_root_of();
            next
        };
        let mut second = follow(&first);
        second.ldf_root = Some([3; 32]);
        second.final_height = 10;
        second.module_tree_root = second.module_tree_root_of();
        second
            .check_successor(&first)
            .expect("second follows first");

        let mut third = follow(&second);
        third
            .check_successor(&second)
            .expect("third follows second");

        third.prev_ldf_root = None;
        assert_eq!(
            third.check_successor(&second),
            Err(HeaderChainError::PrevLdfRoot)
        );
        let mut back = follow(&second);
        back.final_height = 9;
        assert_eq!(
            back.check_successor(&second),
            Err(HeaderChainError::FinalHeightBack {
                previous: 10,
                got: 9
            })
        );
        let mut skip = follow(&second);
        skip.global_height += 1;
        assert!(matches!(
            skip.check_successor(&second),
            Err(HeaderChainError::Height { .. })
        ));
        let mut unlinked = follow(&second);
        unlinked.previous_global_hash = [0xff; 32];
        assert_eq!(
            unlinked.check_successor(&second),
            Err(HeaderChainError::PreviousHash)
        );
        let mut policy = follow(&second);
        policy.finality_policy_id = 0;
        assert_eq!(
            policy.check_successor(&second),
            Err(HeaderChainError::Policy(0))
        );
        let mut tree = follow(&second);
        tree.identity_root = Some([4; 32]);
        assert_eq!(
            tree.check_successor(&second),
            Err(HeaderChainError::ModuleTree)
        );
    }

    #[test]
    fn the_module_tree_moves_with_every_module_root() {
        let base = sample_header().module_tree_root_of();
        let mut changed = std::collections::BTreeSet::from([base]);
        let edits: [fn(&mut GlobalBlockHeader); 6] = [
            |h| h.bud_root = [0xee; 32],
            |h| h.ldf_root = Some([0; 32]),
            |h| h.echo_root = Some([0; 32]),
            |h| h.message_root = [0xee; 32],
            |h| h.external_intake_root = Some([0; 32]),
            |h| h.finality_certificate_root = Some([0; 32]),
        ];
        for edit in edits {
            let mut header = sample_header();
            edit(&mut header);
            assert!(changed.insert(header.module_tree_root_of()));
        }
        // Fields that are not module roots leave the tree alone.
        let mut header = sample_header();
        header.final_height = 77;
        header.timestamp_ms = 5;
        assert_eq!(header.module_tree_root_of(), base);
    }
}
