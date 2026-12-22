//! Export proof profiles: Budlum finality checked by another chain.
//!
//! A target chain verifies the hub itself (the pull mode). Each target asks
//! for the scheme it can check, so the hub serves one proof per profile:
//!
//! | Profile    | Target                       | Lane A                          | Lane B          |
//! |------------|------------------------------|---------------------------------|-----------------|
//! | `evm-ldf`  | EVM chains                   | BLS12-381 quorum (EIP-2537)     | LMS over SHA-256 |
//! | `wasm-ldf` | Cosmos chains (CosmWasm)     | BLS12-381 quorum (host pairing) | LMS over SHA-256 |
//!
//! Both profiles verify the same rule: two thirds of lane A weight signed
//! the checkpoint with BLS, and two thirds of the work-lane committee signed
//! its subject with LMS. Lane A's BLS keys are committed in the lane A set
//! root (each member's `export_key`), so the target checks them against the
//! root the certified subject names; the BUDL lane key enters only by its
//! digest. There is no BLS-only mode, no optimistic window, no fixed
//! attesting key, no ML-DSA and no Ed25519 path, and a target contract has
//! no admin key, no upgrade path and no pause switch. A target without a
//! BLS pairing keeps its verifier closed.
//!
//! The committee is followed through the `next_lane_set_root` of the last
//! checkpoint block of an epoch: the proof carries that block's hash
//! preimage and the next sets, the target recomputes the block hash the
//! certified subject names, reads the root from the lock fields and checks
//! the next sets against it.
//!
//! The wire types and the one reference verifier live in
//! `budlum_types::export`, which the CosmWasm verifier links too; this
//! module adds the proof builders and the EIP-2537 encodings. The node builds
//! export proofs and never verifies one; its tests verify them with a test
//! pairing (`NodeBls`) and generate the fixture the Foundry tests replay.

pub use budlum_types::export::{
    bls_message, bls_signers, lane_a_root, next_lane_set_root, rotation_root, BlsBackend,
    BlsQuorum, ExportError, ExportLaneAMember, ExportProfile, ExportRotation, ExportTrust,
    HexBytes, LdfExportProof, VerifiedExport, BLS_PUBLIC_KEY_LEN,
};

use crate::consensus::ldf::certificate::LdfCertificate;
use crate::consensus::ldf::lanes::LaneSet;
use crate::consensus::ldf::sig::LaneKey;

/// The node's pairing: the `bls12_381` crate, through the same
/// `verify_bls_sig` the node checks precommits with.
#[derive(Debug, Clone, Copy, Default)]
#[cfg(test)]
struct NodeBls;

#[cfg(test)]
impl BlsBackend for NodeBls {
    fn verify_aggregate(
        &self,
        keys: &[[u8; BLS_PUBLIC_KEY_LEN]],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), ExportError> {
        use bls12_381::{G2Affine, G2Projective};
        let mut aggregate = G2Projective::identity();
        for bytes in keys {
            let key = Option::<G2Affine>::from(G2Affine::from_compressed(bytes))
                .ok_or(ExportError::BadBlsKey)?;
            aggregate += G2Projective::from(key);
        }
        let key = G2Affine::from(aggregate).to_compressed();
        crate::chain::finality::verify_bls_sig(&key, message, signature)
            .map_err(|_| ExportError::BadBlsSignature)
    }
}

/// Verify an export proof with the node's pairing (the reference both
/// target verifiers mirror).
///
/// # Errors
///
/// [`ExportError`] naming the first check that fails.
#[cfg(test)]
pub(crate) fn verify_export_proof(
    trust: &ExportTrust,
    proof: &LdfExportProof,
) -> Result<VerifiedExport, ExportError> {
    budlum_types::export::verify_export_proof(trust, proof, &NodeBls)
}

/// A lane A set as a target reads it, in id order.
#[must_use]
pub fn export_lane_a(set: &LaneSet) -> Vec<ExportLaneAMember> {
    set.members
        .values()
        .map(|m| ExportLaneAMember {
            id: m.id,
            weight: m.weight,
            key_digest: m.key.digest(),
            export_key: m.export_key.clone(),
            next_digest: m.next.as_ref().map(LaneKey::digest),
            standby_digest: m.standby.as_ref().map(LaneKey::digest),
        })
        .collect()
}

/// Build an export proof from a certificate, the sets that signed it, lane
/// A's BLS quorum and (at the last checkpoint of an epoch) the rotation.
#[must_use]
pub fn export_proof(
    profile: ExportProfile,
    certificate: &LdfCertificate,
    lane_a: &LaneSet,
    committee: &LaneSet,
    bls: BlsQuorum,
    rotation: Option<ExportRotation>,
) -> LdfExportProof {
    use super::ldf_proof::{certificate_wire, lane_set_wire};
    let wire = certificate_wire(certificate);
    LdfExportProof {
        profile,
        subject: wire.subject,
        lane_a: export_lane_a(lane_a),
        lane_b: lane_set_wire(committee),
        bls,
        lane_b_signatures: wire.lane_b,
        rotation,
    }
}

/// Lane A's BLS quorum from a BLS finality certificate: the certificate's
/// signers (by address, from the snapshot it was counted under) re-indexed
/// over lane A in id order.
///
/// # Errors
///
/// A signer that is not a lane A member: the aggregate then holds a key the
/// target cannot account for.
pub fn bls_quorum_from(
    cert: &crate::chain::finality::FinalityCert,
    snapshot: &crate::chain::finality::ValidatorSetSnapshot,
    lane_a: &LaneSet,
) -> Result<BlsQuorum, String> {
    let order: Vec<[u8; 32]> = lane_a.members.keys().copied().collect();
    let mut bitmap = vec![0u8; order.len().div_ceil(8)];
    for (i, v) in snapshot.validators.iter().enumerate() {
        if cert
            .bitmap
            .get(i / 8)
            .is_some_and(|b| b & (1 << (i % 8)) != 0)
        {
            let at = order
                .binary_search(&v.address.0)
                .map_err(|_| format!("signer {} is not a lane A member", v.address))?;
            if let Some(byte) = bitmap.get_mut(at / 8) {
                *byte |= 1 << (at % 8);
            }
        }
    }
    Ok(BlsQuorum {
        epoch: cert.epoch,
        signers: bitmap,
        aggregate_signature: cert.agg_sig_bls.clone(),
    })
}

/// This function is exposed for the tests in `src/tests/evm_ldf_fixture.rs`.
///
/// A compressed G2 point in the EIP-2537 encoding: `x.c0 | x.c1 | y.c0 |
/// y.c1`, each coordinate left-padded to 64 bytes.
#[must_use]
pub fn g2_eip2537(compressed: &[u8]) -> Option<Vec<u8>> {
    use bls12_381::G2Affine;
    let bytes: [u8; 96] = compressed.try_into().ok()?;
    let p = Option::<G2Affine>::from(G2Affine::from_compressed(&bytes))?;
    let raw = p.to_uncompressed();
    // to_uncompressed is x.c1 | x.c0 | y.c1 | y.c0, 48 bytes each.
    let mut out = Vec::with_capacity(256);
    for src in [48usize, 0, 144, 96] {
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(raw.get(src..src + 48)?);
    }
    Some(out)
}

/// This function is exposed for the tests in `src/tests/evm_ldf_fixture.rs`.
///
/// The negation of a compressed G1 point in the EIP-2537 encoding: `x | y`,
/// each left-padded to 64 bytes.
#[must_use]
pub fn g1_neg_eip2537(compressed: &[u8]) -> Option<Vec<u8>> {
    use bls12_381::G1Affine;
    let bytes: [u8; 48] = compressed.try_into().ok()?;
    let p = Option::<G1Affine>::from(G1Affine::from_compressed(&bytes))?;
    let raw = (-p).to_uncompressed();
    let mut out = Vec::with_capacity(128);
    for half in [raw.get(..48)?, raw.get(48..96)?] {
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(half);
    }
    Some(out)
}

/// This function is exposed for the tests in `src/tests/evm_ldf_fixture.rs`.
///
/// The LMS public key and the first slot of the era in the canonical bytes of
/// a lane B key.
#[must_use]
pub fn lms_public_key(key: &[u8]) -> Option<(Vec<u8>, u64)> {
    match LaneKey::from_bytes(key).ok()? {
        LaneKey::Lms {
            public_key,
            era_start,
        } => Some((public_key, era_start)),
        LaneKey::Budl { .. } => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::consensus::global_block::{LaneSetRoots, FINALITY_POLICY_ID as P};
    use crate::consensus::ldf::certificate::{CheckpointSubject, LaneAttestation};
    use crate::consensus::ldf::lanes::LaneMember;
    use crate::consensus::ldf::sig::{Lane, LaneSigner};
    use bls12_381::{G1Affine, G1Projective, G2Affine, Scalar};
    use budlum_budl::lms::LmsHeight;

    /// A checkpoint signed by both lanes, with everything a target needs.
    pub(crate) struct Signed {
        pub proof: LdfExportProof,
        pub trust: ExportTrust,
        pub bls_secrets: Vec<Scalar>,
    }

    fn bls_secret(i: u8) -> Scalar {
        Scalar::from(u64::from(i) * 7919 + 13)
    }

    /// Lane A of `n` members with BLS keys, lane B of `n` LMS members, a
    /// subject at `height`, `a_sign` BLS signers and `b_sign` LMS signers.
    pub(crate) fn signed(n: u8, height: u64, a_sign: usize, b_sign: usize) -> Signed {
        signed_for(n, height, a_sign, b_sign, [0x5A; 32])
    }

    /// The slots an H5 test key signs.
    const ERA: u64 = 16;

    /// The LMS signer of committee member `i` for the era from `start` on.
    fn committee_signer(i: u8, start: u64) -> LaneSigner {
        let era = u8::try_from(start / ERA).unwrap();
        let seed = [0x40 | i, era].repeat(16).try_into().unwrap();
        LaneSigner::lms_in_era(LmsHeight::H5, seed, [i; 16], start, None)
    }

    /// [`signed`] for a checkpoint block with hash `block_hash`. The sets
    /// depend on `n` and on the era of `height` alone. The even members of the
    /// committee are past the era of their primary key and sign with the next
    /// one; the odd ones hold the key of the coming era and a standby. Lane A's
    /// first member holds both too.
    pub(crate) fn signed_for(
        n: u8,
        height: u64,
        a_sign: usize,
        b_sign: usize,
        block_hash: [u8; 32],
    ) -> Signed {
        let mut a = LaneSet::new(Lane::A);
        let mut b = LaneSet::new(Lane::B);
        let mut sb = Vec::new();
        let mut secrets = Vec::new();
        let era = height - height % ERA;
        let spare = |i: u8| LaneSigner::budl_test([0xC0 | i; 32], 5).unwrap().key();
        for i in 1..=n {
            let sk = bls_secret(i);
            let pk = G2Affine::from(G2Affine::generator() * sk).to_compressed();
            let lane_key = LaneSigner::budl_test([i; 32], 5).unwrap().key();
            a.insert(LaneMember {
                id: [i; 32],
                weight: 10,
                key: lane_key,
                export_key: pk.to_vec(),
                next: (i == 1).then(|| spare(0x21)),
                standby: (i == 1).then(|| committee_signer(0x31, 0).key()),
            })
            .unwrap();
            secrets.push(sk);
            let id = [0x80 | i; 32];
            let signer = committee_signer(i, era);
            let late = i % 2 == 0;
            let (key, next) = if late {
                (committee_signer(i, era - ERA).key(), signer.key())
            } else {
                (signer.key(), committee_signer(i, era + ERA).key())
            };
            b.insert(LaneMember {
                id,
                weight: 2,
                key,
                export_key: Vec::new(),
                next: Some(next),
                standby: (!late).then(|| spare(i)),
            })
            .unwrap();
            sb.push((id, signer));
        }
        let subject = CheckpointSubject {
            chain_id: 45_262,
            height,
            block_hash,
            lock_hash: [0x6B; 32],
            state_root: [0x7C; 32],
            prev_certificate: [0; 32],
            lane_set_roots: LaneSetRoots {
                lane_a: a.root(),
                lane_b: b.root(),
            },
            policy_id: P,
        };
        let mb = subject.message(Lane::B);
        let lane_b: Vec<LaneAttestation> = sb
            .iter_mut()
            .take(b_sign)
            .map(|(id, s)| LaneAttestation {
                member: *id,
                signature: s.sign(height, &mb).unwrap(),
            })
            .collect();
        let certificate = LdfCertificate {
            subject,
            lane_a: Vec::new(),
            lane_b,
        };
        let wire_subject = super::super::ldf_proof::subject_wire(&certificate.subject);
        let msg = bls_message(&wire_subject, 3);
        let mut agg = G1Projective::identity();
        let mut bitmap = vec![0u8; usize::from(n).div_ceil(8)];
        for (i, sk) in secrets.iter().enumerate().take(a_sign) {
            let sig = crate::chain::finality::sign_bls(sk, &msg);
            let p = Option::<G1Affine>::from(G1Affine::from_compressed(
                &<[u8; 48]>::try_from(sig.as_slice()).unwrap(),
            ))
            .unwrap();
            agg += G1Projective::from(p);
            bitmap[i / 8] |= 1 << (i % 8);
        }
        let bls = BlsQuorum {
            epoch: 3,
            signers: bitmap,
            aggregate_signature: G1Affine::from(agg).to_compressed().to_vec(),
        };
        let proof = export_proof(ExportProfile::EvmLdf, &certificate, &a, &b, bls, None);
        let trust = ExportTrust {
            chain_id: 45_262,
            policy_id: P,
            lane_a_root: a.root(),
            lane_b_root: b.root(),
        };
        Signed {
            proof,
            trust,
            bls_secrets: secrets,
        }
    }

    #[test]
    fn both_lanes_at_two_thirds_verify_and_the_target_reads_the_node_roots() {
        let s = signed(4, 25, 3, 3);
        assert_eq!(lane_a_root(&s.proof.lane_a).unwrap(), s.trust.lane_a_root);
        let v = verify_export_proof(&s.trust, &s.proof).unwrap();
        assert_eq!(v.height, 25);
        assert_eq!(v.state_root, [0x7C; 32]);
        assert_eq!(v.trust, s.trust);
        assert_eq!(s.bls_secrets.len(), 4);
        let json = serde_json::to_string(&s.proof).unwrap();
        assert!(json.contains("\"profile\":\"evm-ldf\""));
        let back: LdfExportProof = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s.proof);
    }

    #[test]
    fn either_lane_alone_never_verifies() {
        let s = signed(4, 25, 2, 4);
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::NoQuorum("lane A"))
        );
        let s = signed(4, 25, 4, 2);
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::NoQuorum("lane B"))
        );
    }

    #[test]
    fn a_forged_aggregate_or_a_foreign_set_is_refused() {
        let mut s = signed(4, 25, 3, 3);
        s.proof.bls.signers = vec![0b0111 ^ 0b1100];
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::BadBlsSignature)
        );
        let mut s = signed(4, 25, 3, 3);
        s.proof.bls.signers = vec![0b0001_0111];
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::Bitmap)
        );
        let mut s = signed(4, 25, 3, 3);
        s.proof.lane_a[0].weight = 1_000;
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::SetRootMismatch)
        );
        let s = signed(4, 25, 3, 3);
        let mut other = s.trust;
        other.chain_id = 1;
        assert_eq!(
            verify_export_proof(&other, &s.proof),
            Err(ExportError::WrongChain)
        );
    }

    #[test]
    fn the_rotation_follows_the_next_lane_set_root_of_the_certified_block() {
        let next = signed(5, 40, 4, 4);
        let seats_root = [0x33; 32];
        let committed = next_lane_set_root(
            &next.trust.lane_a_root,
            &next.trust.lane_b_root,
            &seats_root,
        );
        let mut block = crate::core::block::Block::new(25, String::new(), Vec::new());
        block.next_lane_set_root = Some(committed);
        let fields: Vec<HexBytes> = block
            .hash_preimage_fields()
            .into_iter()
            .map(HexBytes)
            .collect();
        assert_eq!(
            crate::core::hash::hash_fields_bytes(
                &fields.iter().map(|f| f.0.as_slice()).collect::<Vec<_>>()
            ),
            block.calculate_hash_bytes()
        );
        assert_eq!(
            rotation_root(&fields, &block.calculate_hash_bytes()),
            Ok(committed)
        );
        let rotation = ExportRotation {
            links: Vec::new(),
            header_fields: fields,
            next_lane_a: next.proof.lane_a.clone(),
            next_lane_b: next.proof.lane_b.clone(),
            seats_root,
        };
        // The rotation's block must be the certified one.
        let mut elsewhere = signed(4, 25, 3, 3);
        elsewhere.proof.rotation = Some(rotation.clone());
        assert_eq!(
            verify_export_proof(&elsewhere.trust, &elsewhere.proof),
            Err(ExportError::Rotation(
                "the preimage does not hash to the block"
            ))
        );
        let mut s = signed_for(4, 25, 3, 3, block.calculate_hash_bytes());
        s.proof.rotation = Some(rotation.clone());
        let v = verify_export_proof(&s.trust, &s.proof).unwrap();
        assert_eq!(v.trust, next.trust);
        // That checkpoint missed its certificate: the next one leads back to
        // the block through the headers between them, and only through all of
        // them.
        let mut links = Vec::new();
        let mut above = block.clone();
        for height in 26..=28 {
            let previous = hex::encode(above.calculate_hash_bytes());
            above = crate::core::block::Block::new(height, previous, Vec::new());
            links.insert(
                0,
                above
                    .hash_preimage_fields()
                    .into_iter()
                    .map(HexBytes)
                    .collect::<Vec<_>>(),
            );
        }
        let mut late = signed_for(4, 28, 3, 3, above.calculate_hash_bytes());
        late.proof.rotation = Some(ExportRotation {
            links,
            ..rotation.clone()
        });
        let v = verify_export_proof(&late.trust, &late.proof).unwrap();
        assert_eq!((v.height, v.trust), (28, next.trust));
        for gap in 0..3 {
            let mut late = late.proof.clone();
            late.rotation.as_mut().unwrap().links.remove(gap);
            assert!(matches!(
                verify_export_proof(&s.trust, &late),
                Err(ExportError::Rotation(_))
            ));
        }
        // Sets other than the committed ones are refused.
        let mut s = signed_for(4, 25, 3, 3, block.calculate_hash_bytes());
        let mut wrong = rotation;
        wrong.seats_root = [0x34; 32];
        s.proof.rotation = Some(wrong);
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::Rotation(
                "the next sets are not the committed ones"
            ))
        );
    }

    #[test]
    fn the_shared_verifier_frames_what_the_node_signs_and_hashes() {
        let subject = signed(4, 25, 3, 3).proof.subject;
        assert_eq!(
            bls_message(&subject, 9),
            crate::chain::finality::checkpoint_signing_message(
                subject.chain_id,
                9,
                subject.height,
                &hex::encode(subject.block_hash),
            )
        );
        assert_eq!(
            budlum_types::export::PREIMAGE_LOCK_FIELD,
            crate::core::block::PREIMAGE_LOCK_FIELD
        );
        assert_eq!(
            budlum_types::export::LOCK_NEXT_LANE_SET_ROOT_AT,
            crate::core::block::LOCK_NEXT_LANE_SET_ROOT_AT
        );
        // The constants are read against the preimage the node hashes, not
        // only against each other: a header field inserted before the lock
        // fields moves them, and every export target reads the rotation from
        // the index named here.
        let mut block = crate::core::block::Block::new(7, String::new(), Vec::new());
        block.next_lane_set_root = Some([0x5A; 32]);
        let fields = block.hash_preimage_fields();
        let at = crate::core::block::PREIMAGE_LOCK_FIELD;
        assert_eq!(fields[at - 1], b"BDLM_BLOCK_LOCK_FIELDS_V1".to_vec());
        let root_at = crate::core::block::LOCK_NEXT_LANE_SET_ROOT_AT;
        assert_eq!(fields[at][root_at], 1);
        assert_eq!(fields[at][root_at + 1..root_at + 33], [0x5A; 32]);
        let solidity = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("contracts/external-domain/BudlumFinalityVerifier.sol"),
        )
        .expect("the EVM verifier source");
        assert!(solidity.contains(&format!(
            "uint256 internal constant PREIMAGE_LOCK_FIELD = {at};"
        )));
        assert!(solidity.contains(&format!(
            "uint256 internal constant LOCK_NEXT_LANE_SET_ROOT_AT = {root_at};"
        )));
        assert_eq!(
            budlum_types::export::BLS_SCHEME,
            crate::chain::finality::BLS_SCHEME_RFC9380_V1
        );
    }

    #[test]
    fn the_eip2537_encodings_hold_the_same_points() {
        let pk = G2Affine::from(G2Affine::generator() * bls_secret(1)).to_compressed();
        let enc = g2_eip2537(&pk).unwrap();
        assert_eq!(enc.len(), 256);
        assert!(enc[..16].iter().all(|b| *b == 0));
        let generator = g2_eip2537(&G2Affine::generator().to_compressed()).unwrap();
        assert_eq!(
            hex::encode(&generator[16..64]),
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        );
        let sig = crate::chain::finality::sign_bls(&bls_secret(1), b"m");
        assert_eq!(g1_neg_eip2537(&sig).unwrap().len(), 128);
        assert!(ExportProfile::parse("evm-ldf").is_some());
        assert!(ExportProfile::parse("bls-only").is_none());
    }
}
