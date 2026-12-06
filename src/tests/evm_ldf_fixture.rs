//! The fixture the Foundry tests of the `evm-ldf` verifier replay
//! (`contracts/test/LdfFixture.sol`), built from the node's own lane keys,
//! certificate subjects, BLS signatures and block hash preimage, and checked
//! against the Rust reference verifier before it is written.
//!
//! `BUDLUM_WRITE_LDF_FIXTURE=1` rewrites the file; without it the test fails
//! when the committed file differs from what the node produces, so the
//! Solidity verifier and the node cannot drift apart silently.

use crate::light_client::export_profile::tests::{signed, signed_for};
use crate::light_client::export_profile::{
    g1_neg_eip2537, g2_eip2537, lms_public_key, next_lane_set_root, verify_export_proof,
    ExportLaneAMember, ExportRotation, HexBytes, LdfExportProof,
};
use budlum_types::ldf::LaneMemberWire;
use std::fmt::Write as _;

const FIXTURE: &str = "contracts/test/LdfFixture.sol";

fn b32(v: &[u8; 32]) -> String {
    format!("bytes32(0x{})", hex::encode(v))
}

fn hb(v: &[u8]) -> String {
    format!("hex\"{}\"", hex::encode(v))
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
            "        {target}[{i}] = LaneAMember({}, {}, {}, {});",
            b32(&m.id),
            m.weight,
            b32(&m.key_digest),
            hb(&m.export_key)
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
        let pk = lms_public_key(m).expect("a lane B member holds an LMS key");
        let _ = writeln!(
            out,
            "        {target}[{i}] = LaneBMember({}, {}, {});",
            b32(&m.id),
            m.weight,
            hb(&pk)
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

fn rotation_fn(out: &mut String, r: &ExportRotation) {
    let _ = writeln!(
        out,
        "    function rotation() internal pure returns (Rotation memory r) {{"
    );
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

/// The fixture source the node produces.
fn fixture() -> String {
    let checkpoint = signed(4, 25, 3, 3);
    let weak_a = signed(4, 30, 2, 4);
    let weak_b = signed(4, 35, 4, 2);
    let next = signed(5, 75, 4, 4);
    let seats_root = [0x33; 32];
    let committed = next_lane_set_root(
        &next.trust.lane_a_root,
        &next.trust.lane_b_root,
        &seats_root,
    );
    let mut block = crate::core::block::Block::new(50, String::new(), Vec::new());
    block.next_lane_set_root = Some(committed);
    let rotation_checkpoint = signed_for(4, 50, 3, 3, block.calculate_hash_bytes());
    let rotation = ExportRotation {
        header_fields: block
            .hash_preimage_fields()
            .into_iter()
            .map(HexBytes)
            .collect(),
        next_lane_a: next.proof.lane_a.clone(),
        next_lane_b: next.proof.lane_b.clone(),
        seats_root,
    };

    // Every proof the fixture carries is checked by the reference first.
    verify_export_proof(&checkpoint.trust, &checkpoint.proof).expect("checkpoint verifies");
    assert!(verify_export_proof(&weak_a.trust, &weak_a.proof).is_err());
    assert!(verify_export_proof(&weak_b.trust, &weak_b.proof).is_err());
    let mut with_rotation = rotation_checkpoint.proof.clone();
    with_rotation.rotation = Some(rotation.clone());
    let moved =
        verify_export_proof(&rotation_checkpoint.trust, &with_rotation).expect("rotation verifies");
    assert_eq!(moved.trust, next.trust);
    verify_export_proof(&next.trust, &next.proof).expect("the next sets verify");

    let lms_member = &checkpoint.proof.lane_b[0];
    let lms_sig = checkpoint
        .proof
        .lane_b_signatures
        .iter()
        .find(|s| s.member == lms_member.id)
        .expect("the first committee member signed");
    let lms_message = checkpoint
        .proof
        .subject
        .message(budlum_types::ldf::LANE_B_TAG);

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
    let t = checkpoint.trust;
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
        hex::encode(next.trust.lane_a_root)
    );
    let _ = writeln!(
        out,
        "    bytes32 internal constant NEXT_LANE_B_ROOT = 0x{};\n",
        hex::encode(next.trust.lane_b_root)
    );
    proof_fn(&mut out, "checkpoint", &checkpoint.proof);
    proof_fn(&mut out, "weakLaneA", &weak_a.proof);
    proof_fn(&mut out, "weakLaneB", &weak_b.proof);
    proof_fn(&mut out, "rotationCheckpoint", &rotation_checkpoint.proof);
    rotation_fn(&mut out, &rotation);
    proof_fn(&mut out, "afterRotation", &next.proof);
    let _ = writeln!(
        out,
        "    function lmsVector() internal pure returns (bytes memory pk, bytes memory message, bytes memory sig) {{"
    );
    let _ = writeln!(
        out,
        "        pk = {};",
        hb(&lms_public_key(lms_member).expect("an LMS key"))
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
