//! Budlum finality on a CosmWasm home chain: the `wasm-ldf` pull profile.
//!
//! The contract verifies the hub itself. It starts from the two lane set
//! roots `bud_getLdfTrust` answers (confirmed out of band at
//! instantiation) and records a checkpoint only when both lanes certify it:
//!
//! - lane A: two thirds of its weight signed the checkpoint's precommit
//!   message with BLS12-381; the keys are committed in the lane A set root
//!   and the aggregate is checked with the host's BLS12-381 pairing
//!   (`cosmwasm_2_1`);
//! - lane B: two thirds of the work-lane committee signed the certified
//!   subject with LMS (RFC 8554, SHA-256), checked in the contract.
//!
//! The proof is the node's `bud_getLdfExportProof` answer for the
//! `wasm-ldf` profile, verified by the same reference verifier the node
//! runs (`budlum_types::export`). A committee rotation is followed through
//! the block hash preimage that commits the next lane sets.
//!
//! A host without the BLS12-381 functions cannot store this contract (the
//! `cosmwasm_2_1` capability), and a pairing the host refuses refuses the
//! checkpoint: the verifier is closed there, never one-lane. There is no
//! admin key, no upgrade path, no pause switch, no fixed attesting key, no
//! optimistic window and no Ed25519 or ML-DSA path.
//!
//! A set is trusted for a fixed time after the block that committed it.
//! Members that left take their bonds out after Budlum's unbonding period
//! and then lose nothing by signing a second history, so that time has to be
//! shorter than the period. A verifier nobody rotated in time accepts nothing
//! more; what it recorded stays.

use budlum_types::export::{
    verify_export_proof, BlsBackend, ExportError, ExportProfile, ExportTrust, LdfExportProof,
    BLS_PUBLIC_KEY_LEN, BLS_SCHEME,
};
use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Api, HashFunction, HexBinary, StdError, StdResult, Storage};
use cw_storage_plus::{Item, Map};

/// The pull profile this verifier implements.
pub const PROFILE: &str = "wasm-ldf";

/// The compressed encoding of the identity point of G1 and G2: the
/// compression and infinity flags, nothing else.
const IDENTITY_FLAGS: u8 = 0xC0;

/// Verification mode recorded when a Budlum height becomes final.
/// Discriminants match Solidity `FinalityMode`. `wasm-ldf` records only
/// `Hybrid`: a hash-based lane (LMS) and a classical lane (BLS).
#[cw_serde]
#[derive(Copy)]
#[repr(u8)]
pub enum FinalityMode {
    None = 0,
    ClassicalOnly = 1,
    PostQuantumOnly = 2,
    Hybrid = 3,
}

/// Proof format accepted by this verifier.
#[cw_serde]
#[derive(Copy)]
#[repr(u8)]
pub enum ProofFormat {
    None = 0,
    /// The LDF certificate of both lanes (`wasm-ldf`).
    Signature = 1,
    /// A succinct proof of the LDF verification (closed).
    Succinct = 2,
}

/// The trust the verifier starts from: `bud_getLdfTrust` at instantiation.
#[cw_serde]
pub struct LdfTrustMsg {
    /// The Budlum chain id.
    pub chain_id: u64,
    /// The finality policy id.
    pub policy_id: u32,
    /// Lane A's set root (32 bytes).
    pub lane_a_root: HexBinary,
    /// The work-lane committee's set root (32 bytes).
    pub lane_b_root: HexBinary,
    /// The Unix time, in seconds, of the block that committed these sets.
    pub trusted_since: u64,
    /// Seconds a set is trusted for; shorter than the unbonding period of the
    /// Budlum chain.
    pub trust_window: u64,
}

/// Authenticated finalized checkpoint stored on-chain.
#[cw_serde]
pub struct CheckpointRecord {
    pub state_root: [u8; 32],
    pub block_hash: [u8; 32],
    pub mode: FinalityMode,
}

/// The trusted sets as stored: chain, policy, both roots, the height they
/// were committed at (0 for the instantiation trust) and that block's time.
#[cw_serde]
struct StoredTrust {
    chain_id: u64,
    policy_id: u32,
    lane_a_root: [u8; 32],
    lane_b_root: [u8; 32],
    committed_at: u64,
    trusted_since: u64,
    trust_window: u64,
}

/// Whether sets trusted since `since` still certify checkpoints at `now`.
fn in_window(now: u64, since: u64, window: u64) -> StdResult<()> {
    if now > since.saturating_add(window) {
        return Err(StdError::generic_err(
            "the trusted sets are too old to certify a checkpoint",
        ));
    }
    Ok(())
}

const TRUST: Item<StoredTrust> = Item::new("budlum_ldf_trust");
const CHECKPOINTS: Map<u64, CheckpointRecord> = Map::new("budlum_ldf_checkpoints");
const LATEST_FINAL_HEIGHT: Item<u64> = Item::new("budlum_ldf_latest_height");

/// Proof format accepted by this verifier.
#[must_use]
pub const fn accepted_proof_format() -> ProofFormat {
    ProofFormat::Signature
}

fn root32(bytes: &HexBinary, what: &str) -> StdResult<[u8; 32]> {
    let root: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| StdError::generic_err(format!("{what} must be 32 bytes")))?;
    if root == [0; 32] {
        return Err(StdError::generic_err(format!("{what} must not be zero")));
    }
    Ok(root)
}

/// Bind the trusted sets once, at instantiation, `now` in Unix seconds.
///
/// # Errors
///
/// A root that is not 32 nonzero bytes, a trust already bound, or one with no
/// window, from the future or already over.
pub fn initialize_trust(storage: &mut dyn Storage, now: u64, trust: &LdfTrustMsg) -> StdResult<()> {
    if TRUST.may_load(storage)?.is_some() {
        return Err(StdError::generic_err("the trust is bound once"));
    }
    if trust.trust_window == 0 || trust.trusted_since > now {
        return Err(StdError::generic_err(
            "a trust needs a window and a start that is not ahead of now",
        ));
    }
    in_window(now, trust.trusted_since, trust.trust_window)?;
    TRUST.save(
        storage,
        &StoredTrust {
            chain_id: trust.chain_id,
            policy_id: trust.policy_id,
            lane_a_root: root32(&trust.lane_a_root, "lane_a_root")?,
            lane_b_root: root32(&trust.lane_b_root, "lane_b_root")?,
            committed_at: 0,
            trusted_since: trust.trusted_since,
            trust_window: trust.trust_window,
        },
    )?;
    LATEST_FINAL_HEIGHT.save(storage, &0)
}

/// The host's BLS12-381 functions as the verifier's pairing.
pub struct HostBls<'a> {
    api: &'a dyn Api,
}

impl<'a> HostBls<'a> {
    /// The pairing of `api`.
    #[must_use]
    pub fn new(api: &'a dyn Api) -> Self {
        Self { api }
    }
}

impl BlsBackend for HostBls<'_> {
    fn verify_aggregate(
        &self,
        keys: &[[u8; BLS_PUBLIC_KEY_LEN]],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), ExportError> {
        if signature.first() == Some(&IDENTITY_FLAGS) && signature[1..].iter().all(|b| *b == 0) {
            return Err(ExportError::BadBlsSignature);
        }
        let concatenated: Vec<u8> = keys.iter().flatten().copied().collect();
        let aggregate = self
            .api
            .bls12_381_aggregate_g2(&concatenated)
            .map_err(|_| ExportError::BadBlsKey)?;
        if aggregate[0] == IDENTITY_FLAGS && aggregate[1..].iter().all(|b| *b == 0) {
            return Err(ExportError::BadBlsKey);
        }
        let hashed = self
            .api
            .bls12_381_hash_to_g1(HashFunction::Sha256, message, BLS_SCHEME.as_bytes())
            .map_err(|_| ExportError::NoPairing)?;
        // e(signature, g2) == e(H(message), aggregate key).
        match self.api.bls12_381_pairing_equality(
            signature,
            &cosmwasm_std::BLS12_381_G2_GENERATOR,
            &hashed,
            &aggregate,
        ) {
            Ok(true) => Ok(()),
            Ok(false) => Err(ExportError::BadBlsSignature),
            Err(_) => Err(ExportError::BadBlsSignature),
        }
    }
}

/// Verify a `wasm-ldf` export proof (the node's JSON) and record its
/// checkpoint at `now` in Unix seconds; a rotation it carries moves the
/// trusted sets. Returns the recorded height.
///
/// # Errors
///
/// No trust bound or one past its window, a proof for another profile, any
/// refusal of the
/// reference verifier, a stale rotation, or a conflicting state root.
pub fn submit(
    storage: &mut dyn Storage,
    api: &dyn Api,
    now: u64,
    proof_json: &[u8],
) -> StdResult<u64> {
    let stored = TRUST
        .may_load(storage)?
        .ok_or_else(|| StdError::generic_err("closed: no trust bound at instantiation"))?;
    in_window(now, stored.trusted_since, stored.trust_window)?;
    let proof: LdfExportProof = cosmwasm_std::from_json(proof_json)?;
    if proof.profile != ExportProfile::WasmLdf {
        return Err(StdError::generic_err("not a wasm-ldf proof"));
    }
    let trust = ExportTrust {
        chain_id: stored.chain_id,
        policy_id: stored.policy_id,
        lane_a_root: stored.lane_a_root,
        lane_b_root: stored.lane_b_root,
    };
    let verified = verify_export_proof(&trust, &proof, &HostBls::new(api))
        .map_err(|e| StdError::generic_err(format!("refused: {e}")))?;
    if verified.state_root == [0; 32] {
        return Err(StdError::generic_err("zero state root"));
    }
    if let Some(ms) = verified.sets_committed_ms {
        if verified.height <= stored.committed_at {
            return Err(StdError::generic_err("stale rotation"));
        }
        TRUST.save(
            storage,
            &StoredTrust {
                lane_a_root: verified.trust.lane_a_root,
                lane_b_root: verified.trust.lane_b_root,
                committed_at: verified.height,
                // The block's own time, not this call's: handed the hand-overs
                // of long ago, the verifier would trust each old set anew.
                trusted_since: u64::try_from(ms / 1_000).unwrap_or(u64::MAX).min(now),
                ..stored
            },
        )?;
    }
    let height = verified.height;
    if let Some(held) = CHECKPOINTS.may_load(storage, height)? {
        if held.state_root != verified.state_root || held.block_hash != verified.block_hash {
            return Err(StdError::generic_err(
                "conflicting checkpoint at this height",
            ));
        }
        return Ok(height);
    }
    CHECKPOINTS.save(
        storage,
        height,
        &CheckpointRecord {
            state_root: verified.state_root,
            block_hash: verified.block_hash,
            mode: FinalityMode::Hybrid,
        },
    )?;
    if height > LATEST_FINAL_HEIGHT.may_load(storage)?.unwrap_or(0) {
        LATEST_FINAL_HEIGHT.save(storage, &height)?;
    }
    Ok(height)
}

/// Whether `height` is final.
#[must_use]
pub fn height_final(storage: &dyn Storage, height: u64) -> bool {
    CHECKPOINTS.has(storage, height)
}

/// The state root recorded at `height`, zero when none.
#[must_use]
pub fn root_at_height(storage: &dyn Storage, height: u64) -> [u8; 32] {
    CHECKPOINTS
        .may_load(storage, height)
        .ok()
        .flatten()
        .map_or([0; 32], |r| r.state_root)
}

/// The latest final height.
#[must_use]
pub fn latest_final_height(storage: &dyn Storage) -> u64 {
    LATEST_FINAL_HEIGHT
        .may_load(storage)
        .ok()
        .flatten()
        .unwrap_or(0)
}

/// The finality mode at `height`.
#[must_use]
pub fn finality_mode_at_height(storage: &dyn Storage, height: u64) -> FinalityMode {
    CHECKPOINTS
        .may_load(storage, height)
        .ok()
        .flatten()
        .map_or(FinalityMode::None, |r| r.mode)
}

/// The trusted lane set roots and the height they were committed at.
#[must_use]
pub fn trusted_sets(storage: &dyn Storage) -> Option<([u8; 32], [u8; 32], u64)> {
    TRUST
        .may_load(storage)
        .ok()
        .flatten()
        .map(|t| (t.lane_a_root, t.lane_b_root, t.committed_at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmwasm_std::testing::{mock_dependencies, MockApi};

    /// The second the blocks of the fixture carry.
    const NOW: u64 = 1_700_000_000;
    const WINDOW: u64 = 9 * 86_400;

    fn trust() -> LdfTrustMsg {
        LdfTrustMsg {
            chain_id: 45262,
            policy_id: 1,
            lane_a_root: HexBinary::from([1u8; 32]),
            lane_b_root: HexBinary::from([2u8; 32]),
            trusted_since: NOW,
            trust_window: WINDOW,
        }
    }

    #[test]
    fn without_a_trust_every_proof_is_refused() {
        let mut deps = mock_dependencies();
        let err = submit(deps.as_mut().storage, &MockApi::default(), NOW, b"{}").unwrap_err();
        assert!(err.to_string().contains("closed"), "{err}");
        assert!(!height_final(&deps.storage, 1));
        assert_eq!(latest_final_height(&deps.storage), 0);
    }

    #[test]
    fn the_trust_is_bound_once_and_never_zero() {
        let mut deps = mock_dependencies();
        let mut zero = trust();
        zero.lane_b_root = HexBinary::from([0u8; 32]);
        assert!(initialize_trust(deps.as_mut().storage, NOW, &zero).is_err());
        initialize_trust(deps.as_mut().storage, NOW, &trust()).unwrap();
        assert!(initialize_trust(deps.as_mut().storage, NOW, &trust()).is_err());
        assert_eq!(trusted_sets(&deps.storage), Some(([1; 32], [2; 32], 0)));
    }

    #[test]
    fn a_proof_that_does_not_parse_or_names_another_profile_is_refused() {
        let mut deps = mock_dependencies();
        initialize_trust(deps.as_mut().storage, NOW, &trust()).unwrap();
        assert!(submit(deps.as_mut().storage, &MockApi::default(), NOW, b"not json").is_err());
        assert!(!height_final(&deps.storage, 25));
    }

    #[test]
    fn the_host_pairing_refuses_the_identity_signature_and_a_bad_key() {
        let api = MockApi::default();
        let bls = HostBls::new(&api);
        let mut identity = [0u8; 48];
        identity[0] = IDENTITY_FLAGS;
        assert_eq!(
            bls.verify_aggregate(&[[0x11; 96]], b"m", &identity),
            Err(ExportError::BadBlsSignature)
        );
        let sig = cosmwasm_std::BLS12_381_G1_GENERATOR;
        assert_eq!(
            bls.verify_aggregate(&[[0x11; 96]], b"m", &sig),
            Err(ExportError::BadBlsKey)
        );
    }

    // The node's own proofs, written by `src/tests/evm_ldf_fixture.rs` from
    // its lane keys and BLS signatures, verified here with the mock host's
    // BLS12-381 pairing (the same `cosmwasm-crypto` a chain runs).

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("testdata/wasm_ldf_fixture.json"))
            .expect("the fixture parses")
    }

    fn proof(f: &serde_json::Value, name: &str) -> Vec<u8> {
        serde_json::to_vec(&f[name]).expect("a proof serializes")
    }

    fn bound(
        f: &serde_json::Value,
    ) -> cosmwasm_std::OwnedDeps<
        cosmwasm_std::testing::MockStorage,
        MockApi,
        cosmwasm_std::testing::MockQuerier,
    > {
        let t: ExportTrust =
            serde_json::from_value(f["trust"].clone()).expect("the fixture names a trust");
        let mut deps = mock_dependencies();
        initialize_trust(
            deps.as_mut().storage,
            NOW,
            &LdfTrustMsg {
                chain_id: t.chain_id,
                policy_id: t.policy_id,
                lane_a_root: HexBinary::from(t.lane_a_root.to_vec()),
                lane_b_root: HexBinary::from(t.lane_b_root.to_vec()),
                trusted_since: NOW,
                trust_window: WINDOW,
            },
        )
        .expect("the trust binds");
        deps
    }

    #[test]
    fn the_nodes_checkpoint_with_both_lanes_is_final() {
        let f = fixture();
        let mut deps = bound(&f);
        let height = submit(&mut deps.storage, &deps.api, NOW, &proof(&f, "checkpoint"))
            .expect("both lanes certify the checkpoint");
        assert!(height_final(&deps.storage, height));
        assert_eq!(latest_final_height(&deps.storage), height);
        assert!(matches!(
            finality_mode_at_height(&deps.storage, height),
            FinalityMode::Hybrid
        ));
        let root = f["checkpoint"]["subject"]["stateRoot"]
            .as_str()
            .expect("a state root");
        assert_eq!(
            hex::encode(root_at_height(&deps.storage, height)),
            root.trim_start_matches("0x")
        );
        // A repeat changes nothing.
        assert_eq!(
            submit(&mut deps.storage, &deps.api, NOW, &proof(&f, "checkpoint")).unwrap(),
            height
        );
    }

    #[test]
    fn a_weak_lane_is_not_final() {
        let f = fixture();
        let mut deps = bound(&f);
        for name in ["weakLaneA", "weakLaneB"] {
            let err = submit(&mut deps.storage, &deps.api, NOW, &proof(&f, name)).unwrap_err();
            assert!(err.to_string().contains("two thirds"), "{name}: {err}");
        }
        assert_eq!(latest_final_height(&deps.storage), 0);
    }

    #[test]
    fn a_proof_for_the_evm_profile_is_refused() {
        let f = fixture();
        let mut deps = bound(&f);
        let err = submit(
            &mut deps.storage,
            &deps.api,
            NOW,
            &proof(&f, "evmCheckpoint"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not a wasm-ldf proof"), "{err}");
    }

    #[test]
    fn a_forged_aggregate_or_committee_signature_is_refused() {
        let f = fixture();
        let mut deps = bound(&f);
        let mut forged = f["checkpoint"].clone();
        forged["bls"]["epoch"] = serde_json::json!(forged["bls"]["epoch"].as_u64().unwrap() + 1);
        let err = submit(
            &mut deps.storage,
            &deps.api,
            NOW,
            &serde_json::to_vec(&forged).unwrap(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("BLS"), "{err}");

        let mut forged = f["checkpoint"].clone();
        let sig = forged["laneBSignatures"][0]["signature"]
            .as_str()
            .unwrap()
            .to_string();
        let flipped: String = sig
            .char_indices()
            .map(|(i, c)| {
                if i == 220 {
                    if c == '0' {
                        '1'
                    } else {
                        '0'
                    }
                } else {
                    c
                }
            })
            .collect();
        forged["laneBSignatures"][0]["signature"] = serde_json::json!(flipped);
        assert!(submit(
            &mut deps.storage,
            &deps.api,
            NOW,
            &serde_json::to_vec(&forged).unwrap()
        )
        .is_err());
        assert_eq!(latest_final_height(&deps.storage), 0);
    }

    /// The last checkpoint of the epoch missed its certificate: the next one
    /// the same sets certified leads back to its block through the headers, and
    /// a proof that leaves one out moves nothing.
    #[test]
    fn a_missed_checkpoint_does_not_end_the_verifier() {
        let f = fixture();
        let mut deps = bound(&f);
        let mut short = f["lateRotationCheckpoint"].clone();
        short["rotation"]["links"]
            .as_array_mut()
            .expect("the header links")
            .pop();
        let short = serde_json::to_vec(&short).expect("a proof");
        assert!(submit(&mut deps.storage, &deps.api, NOW, &short).is_err());
        submit(
            &mut deps.storage,
            &deps.api,
            NOW,
            &proof(&f, "lateRotationCheckpoint"),
        )
        .expect("the later checkpoint rotates");
        submit(
            &mut deps.storage,
            &deps.api,
            NOW,
            &proof(&f, "afterRotation"),
        )
        .expect("the next sets certify");
    }

    #[test]
    fn a_rotation_moves_the_trusted_sets() {
        let f = fixture();
        let mut deps = bound(&f);
        let at = submit(
            &mut deps.storage,
            &deps.api,
            NOW,
            &proof(&f, "rotationCheckpoint"),
        )
        .expect("the rotation checkpoint verifies");
        let next: ExportTrust =
            serde_json::from_value(f["nextTrust"].clone()).expect("the next trust");
        assert_eq!(
            trusted_sets(&deps.storage),
            Some((next.lane_a_root, next.lane_b_root, at))
        );
        submit(
            &mut deps.storage,
            &deps.api,
            NOW,
            &proof(&f, "afterRotation"),
        )
        .expect("the next sets certify");
        let err = submit(&mut deps.storage, &deps.api, NOW, &proof(&f, "checkpoint")).unwrap_err();
        assert!(err.to_string().contains("does not trust"), "{err}");
    }

    #[test]
    fn a_trust_without_a_window_from_the_future_or_already_over_is_refused() {
        let mut deps = mock_dependencies();
        for (since, window) in [(NOW, 0), (NOW + 1, WINDOW), (NOW - WINDOW - 1, WINDOW)] {
            let bad = LdfTrustMsg {
                trusted_since: since,
                trust_window: window,
                ..trust()
            };
            assert!(initialize_trust(deps.as_mut().storage, NOW, &bad).is_err());
        }
        assert_eq!(trusted_sets(&deps.storage), None);
    }

    /// Members that took their bonds out lose nothing by signing a second
    /// history, so a set certifies for its window only, and an old hand-over
    /// brings no new one.
    #[test]
    fn sets_trusted_too_long_ago_certify_nothing() {
        let f = fixture();
        let mut deps = bound(&f);
        let refused = |deps: &mut cosmwasm_std::OwnedDeps<_, MockApi, _>, now, name| {
            let err = submit(&mut deps.storage, &deps.api, now, &proof(&f, name)).unwrap_err();
            assert!(err.to_string().contains("too old"), "{name}: {err}");
        };
        let last = NOW + WINDOW;
        for name in ["checkpoint", "rotationCheckpoint"] {
            refused(&mut deps, last + 1, name);
        }
        let rotation = proof(&f, "rotationCheckpoint");
        submit(&mut deps.storage, &deps.api, last, &rotation).expect("the last second");
        refused(&mut deps, last + 1, "afterRotation");
        let next = proof(&f, "afterRotation");
        submit(&mut deps.storage, &deps.api, last, &next).expect("the next sets certify");
    }
}
