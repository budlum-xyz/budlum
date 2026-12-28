//! The fixtures the target verifiers replay: `contracts/test/LdfFixture.sol`
//! for the Foundry tests of the `evm-ldf` verifier and
//! `contracts/object-layer/cosmwasm/src/testdata/wasm_ldf_fixture.json` for
//! the `wasm-ldf` `CosmWasm` verifier. Both are built from the node's own lane
//! keys, certificate subjects, BLS signatures and block hash preimage, and
//! checked against the Rust reference verifier before they are written.
//!
//! `BUDLUM_WRITE_LDF_FIXTURE=1` rewrites the files; without it the tests
//! fail when a committed file differs from what the node produces, so the
//! target verifiers and the node cannot drift apart silently.

use crate::consensus::ldf::sig::LaneKey;
use crate::light_client::export_profile::tests::{signed, signed_for};
use crate::light_client::export_profile::{
    g1_neg_eip2537, g2_eip2537, lms_public_key, next_lane_set_root, verify_export_proof,
    ExportLaneAMember, ExportRotation, HexBytes, LdfExportProof,
};
use budlum_types::ldf::LaneMemberWire;
use std::fmt::Write as _;

const FIXTURE: &str = "contracts/test/LdfFixture.sol";
const WASM_FIXTURE: &str = "contracts/object-layer/cosmwasm/src/testdata/wasm_ldf_fixture.json";

fn b32(v: &[u8; 32]) -> String {
    format!("bytes32(0x{})", hex::encode(v))
}

fn hb(v: &[u8]) -> String {
    format!("hex\"{}\"", hex::encode(v))
}

/// A digest that may be absent: zero stands for none.
fn optional(digest: Option<[u8; 32]>) -> String {
    b32(&digest.unwrap_or_default())
}

fn lane_a_code(out: &mut String, target: &str, members: &[ExportLaneAMember]) {
    let _ = writeln!(
        out,
        "        {target} = new LaneAMember[]({});",
        members.len()
    );
    for (i, m) in members.iter().enumerate() {
        let _ = writeln!(
            out,
            "        {target}[{i}] = LaneAMember({}, {}, {}, {}, {}, {});",
            b32(&m.id),
            m.weight,
            b32(&m.key_digest),
            hb(&m.export_key),
            optional(m.next_digest),
            optional(m.standby_digest)
        );
    }
}

fn lane_b_code(out: &mut String, target: &str, members: &[LaneMemberWire]) {
    let _ = writeln!(
        out,
        "        {target} = new LaneBMember[]({});",
        members.len()
    );
    for (i, m) in members.iter().enumerate() {
        let (pk, start) = lms_public_key(&m.key).expect("a lane B member holds an LMS key");
        let (next, next_start) = lms_public_key(&m.next).unwrap_or_default();
        let standby = LaneKey::from_bytes(&m.standby).map(|key| key.digest()).ok();
        let _ = writeln!(
            out,
            "        {target}[{i}] = LaneBMember({}, {}, {}, {start}, {}, {next_start}, {});",
            b32(&m.id),
            m.weight,
            hb(&pk),
            hb(&next),
            optional(standby)
        );
    }
}

fn proof_fn(out: &mut String, name: &str, p: &LdfExportProof) {
    let s = &p.subject;
    let _ = writeln!(
        out,
        "    function {name}() internal pure returns (LdfProof memory p) {{"
    );
    let _ = writeln!(
        out,
        "        p.subject = BudlumLaneSet.Subject({}, {}, {}, {}, {}, {}, {}, {}, {});",
        s.chain_id,
        s.height,
        b32(&s.block_hash),
        b32(&s.lock_hash),
        b32(&s.state_root),
        b32(&s.prev_certificate),
        b32(&s.lane_a_root),
        b32(&s.lane_b_root),
        s.policy_id
    );
    lane_a_code(out, "p.laneA", &p.lane_a);
    lane_b_code(out, "p.laneB", &p.lane_b);
    let keys: Vec<Vec<u8>> = p
        .lane_a
        .iter()
        .enumerate()
        .filter(|(i, _)| p.bls.signers[i / 8] & (1 << (i % 8)) != 0)
        .map(|(_, m)| g2_eip2537(&m.export_key).expect("a signer holds a BLS key"))
        .collect();
    let _ = writeln!(
        out,
        "        bytes[] memory keys = new bytes[]({});",
        keys.len()
    );
    for (i, k) in keys.iter().enumerate() {
        let _ = writeln!(out, "        keys[{i}] = {};", hb(k));
    }
    let neg = g1_neg_eip2537(&p.bls.aggregate_signature).expect("a valid aggregate");
    let _ = writeln!(
        out,
        "        p.bls = BlsQuorum({}, {}, keys, {});",
        p.bls.epoch,
        hb(&p.bls.signers),
        hb(&neg)
    );
    let mut sigs: Vec<(usize, &[u8])> = p
        .lane_b_signatures
        .iter()
        .map(|sig| {
            let at = p
                .lane_b
                .iter()
                .position(|m| m.id == sig.member)
                .expect("a signer is a committee member");
            (at, sig.signature.as_slice())
        })
        .collect();
    sigs.sort_by_key(|(at, _)| *at);
    let _ = writeln!(
        out,
        "        p.laneBSignatures = new LaneBSignature[]({});",
        sigs.len()
    );
    for (i, (at, sig)) in sigs.iter().enumerate() {
        let _ = writeln!(
            out,
            "        p.laneBSignatures[{i}] = LaneBSignature({at}, {});",
            hb(sig)
        );
    }
    let _ = writeln!(out, "    }}\n");
}

fn rotation_fn(out: &mut String, name: &str, r: &ExportRotation) {
    let _ = writeln!(
        out,
        "    function {name}() internal pure returns (Rotation memory r) {{"
    );
    let _ = writeln!(out, "        r.links = new bytes[][]({});", r.links.len());
    for (i, link) in r.links.iter().enumerate() {
        let _ = writeln!(out, "        r.links[{i}] = new bytes[]({});", link.len());
        for (j, f) in link.iter().enumerate() {
            let _ = writeln!(out, "        r.links[{i}][{j}] = {};", hb(&f.0));
        }
    }
    let _ = writeln!(
        out,
        "        r.headerFields = new bytes[]({});",
        r.header_fields.len()
    );
    for (i, f) in r.header_fields.iter().enumerate() {
        let _ = writeln!(out, "        r.headerFields[{i}] = {};", hb(&f.0));
    }
    lane_a_code(out, "r.nextLaneA", &r.next_lane_a);
    lane_b_code(out, "r.nextLaneB", &r.next_lane_b);
    let _ = writeln!(out, "        r.seatsRoot = {};", b32(&r.seats_root));
    let _ = writeln!(out, "    }}\n");
}

/// The proofs both fixtures carry, each checked by the reference first.
struct Proofs {
    trust: crate::light_client::export_profile::ExportTrust,
    next_trust: crate::light_client::export_profile::ExportTrust,
    checkpoint: LdfExportProof,
    weak_a: LdfExportProof,
    weak_b: LdfExportProof,
    rotation_checkpoint: LdfExportProof,
    rotation: ExportRotation,
    /// The rotation again, reached from a later checkpoint because the one of
    /// the committing block missed its certificate.
    late_checkpoint: LdfExportProof,
    late_rotation: ExportRotation,
    after_rotation: LdfExportProof,
}

/// A block of the fixture. `Block::new` stamps the wall clock; the fixture pins
/// the time so the header it commits is the same on every run.
fn block_at(height: u64, previous: String) -> crate::core::block::Block {
    let mut block = crate::core::block::Block::new(height, previous, Vec::new());
    block.timestamp = 1_700_000_000_000 + u128::from(height);
    block
}

fn preimage(block: &crate::core::block::Block) -> Vec<HexBytes> {
    block
        .hash_preimage_fields()
        .into_iter()
        .map(HexBytes)
        .collect()
}

fn proofs() -> Proofs {
    // One set signs the heights of one era of the test keys (16 to 31).
    let checkpoint = signed(4, 18, 3, 3);
    let weak_a = signed(4, 20, 2, 4);
    let weak_b = signed(4, 22, 4, 2);
    let next = signed(5, 40, 4, 4);
    let seats_root = [0x33; 32];
    let committed = next_lane_set_root(
        &next.trust.lane_a_root,
        &next.trust.lane_b_root,
        &seats_root,
    );
    let mut block = block_at(24, String::new());
    block.next_lane_set_root = Some(committed);
    let rotation_checkpoint = signed_for(4, 24, 3, 3, block.calculate_hash_bytes());
    let rotation = ExportRotation {
        links: Vec::new(),
        header_fields: preimage(&block),
        next_lane_a: next.proof.lane_a.clone(),
        next_lane_b: next.proof.lane_b.clone(),
        seats_root,
    };
    let above = block_at(25, hex::encode(block.calculate_hash_bytes()));
    let certified = block_at(26, hex::encode(above.calculate_hash_bytes()));
    let late_checkpoint = signed_for(4, 26, 3, 3, certified.calculate_hash_bytes());
    let late_rotation = ExportRotation {
        links: vec![preimage(&certified), preimage(&above)],
        ..rotation.clone()
    };
    verify_export_proof(&checkpoint.trust, &checkpoint.proof).expect("checkpoint verifies");
    assert!(verify_export_proof(&weak_a.trust, &weak_a.proof).is_err());
    assert!(verify_export_proof(&weak_b.trust, &weak_b.proof).is_err());
    for (signed, rotation) in [
        (&rotation_checkpoint, &rotation),
        (&late_checkpoint, &late_rotation),
    ] {
        assert_eq!(signed.trust, checkpoint.trust);
        let mut with_rotation = signed.proof.clone();
        with_rotation.rotation = Some(rotation.clone());
        let moved = verify_export_proof(&signed.trust, &with_rotation).expect("rotation verifies");
        assert_eq!(moved.trust, next.trust);
    }
    verify_export_proof(&next.trust, &next.proof).expect("the next sets verify");
    Proofs {
        trust: checkpoint.trust,
        next_trust: next.trust,
        checkpoint: checkpoint.proof,
        weak_a: weak_a.proof,
        weak_b: weak_b.proof,
        rotation_checkpoint: rotation_checkpoint.proof,
        rotation,
        late_checkpoint: late_checkpoint.proof,
        late_rotation,
        after_rotation: next.proof,
    }
}

/// The `wasm-ldf` fixture: the trust and the proofs as the node's
/// `bud_getLdfExportProof` answers them for that profile.
fn wasm_fixture() -> String {
    use crate::light_client::export_profile::ExportProfile;
    let p = proofs();
    let wasm = |proof: &LdfExportProof| {
        let mut proof = proof.clone();
        proof.profile = ExportProfile::WasmLdf;
        proof
    };
    let mut rotation_checkpoint = wasm(&p.rotation_checkpoint);
    rotation_checkpoint.rotation = Some(p.rotation.clone());
    let mut late_rotation_checkpoint = wasm(&p.late_checkpoint);
    late_rotation_checkpoint.rotation = Some(p.late_rotation.clone());
    let value = serde_json::json!({
        "trust": p.trust,
        "nextTrust": p.next_trust,
        "checkpoint": wasm(&p.checkpoint),
        "evmCheckpoint": p.checkpoint,
        "weakLaneA": wasm(&p.weak_a),
        "weakLaneB": wasm(&p.weak_b),
        "rotationCheckpoint": rotation_checkpoint,
        "lateRotationCheckpoint": late_rotation_checkpoint,
        "afterRotation": wasm(&p.after_rotation),
    });
    let mut out = serde_json::to_string_pretty(&value).expect("the fixture serializes");
    out.push('\n');
    out
}

/// The fixture source the node produces.
fn fixture() -> String {
    let p = proofs();
    let lms_member = &p.checkpoint.lane_b[0];
    let lms_sig = p
        .checkpoint
        .lane_b_signatures
        .iter()
        .find(|s| s.member == lms_member.id)
        .expect("the first committee member signed");
    let lms_message = p.checkpoint.subject.message(budlum_types::ldf::LANE_B_TAG);

    let mut out = String::new();
    out.push_str(
        "// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0\n\
         // Generated by src/tests/evm_ldf_fixture.rs from the node's own keys and\n\
         // certificates (BUDLUM_WRITE_LDF_FIXTURE=1). Do not edit by hand.\n\
         pragma solidity ^0.8.24;\n\n\
         import {\n    BlsQuorum,\n    LaneAMember,\n    LaneBMember,\n    LaneBSignature,\n    LdfProof,\n    Rotation\n\
         } from \"../external-domain/BudlumFinalityVerifier.sol\";\n\
         import {BudlumLaneSet} from \"../lib/BudlumLaneSet.sol\";\n\n\
         library LdfFixture {\n",
    );
    let t = p.trust;
    let _ = writeln!(
        out,
        "    uint64 internal constant CHAIN_ID = {};",
        t.chain_id
    );
    let _ = writeln!(
        out,
        "    uint32 internal constant POLICY_ID = {};",
        t.policy_id
    );
    let _ = writeln!(
        out,
        "    bytes32 internal constant LANE_A_ROOT = 0x{};",
        hex::encode(t.lane_a_root)
    );
    let _ = writeln!(
        out,
        "    bytes32 internal constant LANE_B_ROOT = 0x{};",
        hex::encode(t.lane_b_root)
    );
    let _ = writeln!(
        out,
        "    bytes32 internal constant NEXT_LANE_A_ROOT = 0x{};",
        hex::encode(p.next_trust.lane_a_root)
    );
    let _ = writeln!(
        out,
        "    bytes32 internal constant NEXT_LANE_B_ROOT = 0x{};\n",
        hex::encode(p.next_trust.lane_b_root)
    );
    proof_fn(&mut out, "checkpoint", &p.checkpoint);
    proof_fn(&mut out, "weakLaneA", &p.weak_a);
    proof_fn(&mut out, "weakLaneB", &p.weak_b);
    proof_fn(&mut out, "rotationCheckpoint", &p.rotation_checkpoint);
    rotation_fn(&mut out, "rotation", &p.rotation);
    proof_fn(&mut out, "lateRotationCheckpoint", &p.late_checkpoint);
    rotation_fn(&mut out, "lateRotation", &p.late_rotation);
    proof_fn(&mut out, "afterRotation", &p.after_rotation);
    let _ = writeln!(
        out,
        "    function lmsVector()\n        internal\n        pure\n        returns (bytes memory pk, uint256 leaf, bytes memory message, bytes memory sig)\n    {{"
    );
    let (pk, start) = lms_public_key(&lms_member.key).expect("an LMS key");
    let _ = writeln!(out, "        pk = {};", hb(&pk));
    let _ = writeln!(
        out,
        "        leaf = {};",
        2 * (p.checkpoint.subject.height - start) + 1
    );
    let _ = writeln!(out, "        message = {};", hb(&lms_message));
    let _ = writeln!(out, "        sig = {};", hb(&lms_sig.signature));
    out.push_str("    }\n}\n");
    out
}

#[test]
fn the_evm_ldf_fixture_is_what_the_node_produces() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    let fresh = fixture();
    if std::env::var_os("BUDLUM_WRITE_LDF_FIXTURE").is_some() {
        std::fs::write(&path, &fresh).expect("write the fixture");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == fresh,
        "{FIXTURE} is stale: rerun with BUDLUM_WRITE_LDF_FIXTURE=1"
    );
}

#[test]
fn the_wasm_ldf_fixture_is_what_the_node_produces() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(WASM_FIXTURE);
    let fresh = wasm_fixture();
    if std::env::var_os("BUDLUM_WRITE_LDF_FIXTURE").is_some() {
        std::fs::write(&path, &fresh).expect("write the wasm fixture");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == fresh,
        "{WASM_FIXTURE} is stale: rerun with BUDLUM_WRITE_LDF_FIXTURE=1"
    );
}

#[test]
fn the_contract_pins_the_g2_generator_the_node_uses() {
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("contracts/external-domain/BudlumFinalityVerifier.sol"),
    )
    .expect("the evm-ldf verifier source");
    let generator = g2_eip2537(&bls12_381::G2Affine::generator().to_compressed()).unwrap();
    assert!(source.contains(&format!("hex\"{}\"", hex::encode(generator))));
    assert!(source.contains("\"evm-ldf\""));
    for forbidden in [
        "challengeWindow",
        "mlDsa",
        "ML-DSA verify",
        "Ed25519",
        "onlyOwner",
        "admin",
        "pause",
        "upgradeTo",
        "selfdestruct",
        "delegatecall",
    ] {
        let code: String = source
            .lines()
            .filter(|l| !l.trim_start().starts_with("///") && !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code.contains(forbidden),
            "the evm-ldf verifier must not carry `{forbidden}`"
        );
    }
}
