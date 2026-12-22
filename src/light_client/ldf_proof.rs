//! Checkpoint proofs for clients that run no node.
//!
//! A phone or a browser wallet verifies dual-lane finality with the rules in
//! `budlum_types::ldf`, which link neither the node nor its storage. This
//! module is the node's side of that contract: it turns a certificate, the
//! two lane sets that signed it and (at a deep lock height) the deep lock
//! record into the [`LdfCheckpointProof`](budlum_types::ldf::LdfCheckpointProof) those clients read, and builds the
//! [`LdfTrust`](budlum_types::ldf::LdfTrust) a client starts from. The tests below check every digest the
//! client recomputes against the node's own.

use budlum_types::export::HexBytes;
use budlum_types::ldf::{
    DeepLockWire, LaneMemberWire, LaneSignature, LdfCertificateWire, LdfCheckpointProof,
    LdfRotationWire, LdfSubject, LdfTrust, LdfVerifyError, VerifiedLdfCheckpoint,
};

use crate::consensus::ldf::certificate::{CheckpointSubject, LaneAttestation, LdfCertificate};
use crate::consensus::ldf::deep_lock::DeepLock;
use crate::consensus::ldf::lanes::LaneSet;
use crate::consensus::ldf::params::LdfParams;

/// This function is exposed for the tests in `src/light_client/export_profile.rs`.
///
/// The subject as the client reads it.
#[must_use]
pub fn subject_wire(subject: &CheckpointSubject) -> LdfSubject {
    LdfSubject {
        chain_id: subject.chain_id,
        height: subject.height,
        block_hash: subject.block_hash,
        lock_hash: subject.lock_hash,
        state_root: subject.state_root,
        prev_certificate: subject.prev_certificate,
        lane_a_root: subject.lane_set_roots.lane_a,
        lane_b_root: subject.lane_set_roots.lane_b,
        policy_id: subject.policy_id,
    }
}

fn signatures_wire(attestations: &[LaneAttestation]) -> Vec<LaneSignature> {
    attestations
        .iter()
        .map(|a| LaneSignature {
            member: a.member,
            signature: a.signature.clone(),
        })
        .collect()
}

/// The certificate as the client reads it.
#[must_use]
pub fn certificate_wire(certificate: &LdfCertificate) -> LdfCertificateWire {
    LdfCertificateWire {
        subject: subject_wire(&certificate.subject),
        lane_a: signatures_wire(&certificate.lane_a),
        lane_b: signatures_wire(&certificate.lane_b),
    }
}

/// A lane set's members as the client reads them: id, weight and the
/// canonical key encoding.
#[must_use]
pub fn lane_set_wire(set: &LaneSet) -> Vec<LaneMemberWire> {
    set.members
        .values()
        .map(|m| LaneMemberWire {
            id: m.id,
            weight: m.weight,
            key: m.key.to_bytes(),
            export_key: m.export_key.clone(),
        })
        .collect()
}

/// The proof of one checkpoint: its certificate with signatures, the two lane
/// sets that signed it and, at a deep lock height, the deep lock's link to the
/// previous one and its bridge.
#[must_use]
pub fn checkpoint_proof(
    certificate: &LdfCertificate,
    lane_a: &LaneSet,
    committee: &LaneSet,
    deep_lock: Option<&DeepLock>,
) -> LdfCheckpointProof {
    LdfCheckpointProof {
        certificate: certificate_wire(certificate),
        lane_a_set: lane_set_wire(lane_a),
        lane_b_set: lane_set_wire(committee),
        deep_lock: deep_lock.map(|d| DeepLockWire {
            previous: d.previous,
            bridge: signatures_wire(&d.bridge),
        }),
        rotation: None,
    }
}

/// The next lane sets `blocks[0]` commits, opened from the hash of the last
/// of `blocks`, a run of consecutive blocks. `None` for an empty run.
#[must_use]
pub fn rotation_wire(
    blocks: &[crate::core::block::Block],
    next: &crate::chain::client_proofs::LaneRotation,
) -> Option<LdfRotationWire> {
    let preimage = |block: &crate::core::block::Block| -> Vec<HexBytes> {
        block
            .hash_preimage_fields()
            .into_iter()
            .map(HexBytes)
            .collect()
    };
    let (committing, above) = blocks.split_first()?;
    Some(LdfRotationWire {
        links: above.iter().rev().map(preimage).collect(),
        header_fields: preimage(committing),
        next_lane_a_root: next.lane_a_root,
        next_lane_b_root: next.lane_b_root,
        seats_root: next.seats_root,
    })
}

/// The trust a client starts from: the lane sets of genesis (no deep lock
/// yet) or of the latest deep lock, with the committee whose bridge the next
/// deep lock needs. A client confirms it out of band (the genesis file, or
/// the deep lock digest a header carries) before it relies on it.
#[must_use]
pub fn trust_at(
    chain_id: u64,
    params: &LdfParams,
    height: u64,
    lane_a: &LaneSet,
    committee: &LaneSet,
    deep_lock: Option<[u8; 32]>,
) -> LdfTrust {
    LdfTrust {
        chain_id,
        policy_id: params.finality_policy_id,
        deep_lock_interval: params.deep_lock_interval,
        height,
        lane_a_root: lane_a.root(),
        lane_b_root: committee.root(),
        deep_lock,
        committee: lane_set_wire(committee),
        epoch_blocks: params.epoch_blocks(),
        verified_height: height,
        current_sets: None,
        next_sets: None,
    }
}

/// The trust of a client that starts from a genesis file: the lane sets every
/// node derives from it. It needs no node, so nobody but the publisher of the
/// file has to be believed.
///
/// # Errors
///
/// The genesis seats no lane A or no committee, so no checkpoint of its chain
/// can be certified.
pub fn trust_from_genesis(
    genesis: &crate::chain::genesis::GenesisConfig,
) -> Result<LdfTrust, String> {
    let state = genesis.build_state();
    let ldf = &state.settlement.ldf;
    if ldf.lane_a.members.is_empty() || ldf.committee.members.is_empty() {
        return Err("the genesis seats no lane A validator or no work committee".into());
    }
    Ok(trust_at(
        genesis.chain_id,
        &LdfParams::for_chain(genesis.chain_id),
        0,
        &ldf.lane_a,
        &ldf.committee,
        None,
    ))
}

/// Verify a checkpoint proof the way a client without a node does.
///
/// # Errors
///
/// Every refusal of `budlum_types::ldf::verify_ldf_checkpoint`.
pub fn verify_ldf_checkpoint(
    trust: &LdfTrust,
    proof: &LdfCheckpointProof,
) -> Result<VerifiedLdfCheckpoint, LdfVerifyError> {
    budlum_types::ldf::verify_ldf_checkpoint(trust, proof)
}

/// Follow a deep lock the way a client without a node does.
///
/// # Errors
///
/// Every refusal of `budlum_types::ldf::follow_deep_lock`.
pub fn follow_deep_lock(
    trust: &LdfTrust,
    proof: &LdfCheckpointProof,
) -> Result<LdfTrust, LdfVerifyError> {
    budlum_types::ldf::follow_deep_lock(trust, proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::global_block::FINALITY_POLICY_ID as P;
    use crate::consensus::ldf::certificate::tests::{certify, lanes, subject};
    use crate::consensus::ldf::sig::Lane;

    #[test]
    fn the_client_recomputes_every_digest_the_node_commits() {
        let mut l = lanes(3);
        let s = subject(&l, 20, 1);
        let c = certify(&mut l, s, 2, 2);
        let wire = certificate_wire(&c);
        assert_eq!(wire.subject.digest(), c.subject.digest());
        assert_eq!(wire.subject.message(0xA0), c.subject.message(Lane::A));
        assert_eq!(wire.subject.message(0xB0), c.subject.message(Lane::B));
        assert_eq!(wire.digest(), c.digest());
        assert_eq!(
            budlum_types::ldf::lane_root(&lane_set_wire(&l.a)).unwrap(),
            l.a.root()
        );
        assert_eq!(
            budlum_types::ldf::lane_root(&lane_set_wire(&l.b)).unwrap(),
            l.b.root()
        );
        let first = DeepLock {
            certificate: c.clone(),
            previous: None,
            bridge: Vec::new(),
        };
        assert_eq!(
            budlum_types::ldf::deep_lock_digest(&c.digest(), None),
            first.digest()
        );
        assert_eq!(
            budlum_types::ldf::bridge_message(&[7; 32], &c.subject.digest()),
            DeepLock::bridge_message(&[7; 32], &c.subject.digest())
        );
    }

    #[test]
    fn a_node_certificate_and_its_deep_locks_verify_on_the_client() {
        let mut l = lanes(3);
        let params = LdfParams {
            finality_policy_id: P,
            deep_lock_interval: 20,
            ..LdfParams::for_chain(1)
        };
        let trust = trust_at(1, &params, 0, &l.a, &l.b, None);

        let s = subject(&l, 15, 1);
        let c = certify(&mut l, s, 2, 2);
        let v = verify_ldf_checkpoint(&trust, &checkpoint_proof(&c, &l.a, &l.b, None)).unwrap();
        assert_eq!(v.height, 15);
        assert_eq!(v.certificate_digest, c.digest());

        // A lane A key signs once per leaf, so the weak certificate is the
        // same checkpoint with one lane B signature left out.
        let mut weak = c.clone();
        weak.lane_b.truncate(1);
        assert_eq!(
            verify_ldf_checkpoint(&trust, &checkpoint_proof(&weak, &l.a, &l.b, None)),
            Err(LdfVerifyError::NoQuorum)
        );

        let first = DeepLock {
            certificate: {
                let s = subject(&l, 20, 2);
                certify(&mut l, s, 2, 2)
            },
            previous: None,
            bridge: Vec::new(),
        };
        let proof = checkpoint_proof(&first.certificate, &l.a, &l.b, Some(&first));
        let trust = follow_deep_lock(&trust, &proof).unwrap();
        assert_eq!(trust.deep_lock, Some(first.digest()));
        assert_eq!(trust.height, 20);

        let s2 = subject(&l, 40, 3);
        let msg = DeepLock::bridge_message(&first.digest(), &s2.digest());
        let bridge = vec![LaneAttestation {
            member: l.sb[2].0,
            signature: l.sb[2].1.sign(40, &msg).unwrap(),
        }];
        let deep_certificate = certify(&mut l, s2, 2, 2);
        let thin = DeepLock {
            certificate: deep_certificate.clone(),
            previous: Some(first.digest()),
            bridge,
        };
        assert_eq!(
            follow_deep_lock(
                &trust,
                &checkpoint_proof(&thin.certificate, &l.a, &l.b, Some(&thin))
            ),
            Err(LdfVerifyError::NoQuorum)
        );

        let bridge = vec![
            LaneAttestation {
                member: l.sb[1].0,
                signature: l.sb[1].1.sign(40, &msg).unwrap(),
            },
            LaneAttestation {
                member: l.sb[0].0,
                signature: l.sb[0].1.sign(40, &msg).unwrap(),
            },
        ];
        let second = DeepLock {
            certificate: deep_certificate,
            previous: Some(first.digest()),
            bridge,
        };
        let next = follow_deep_lock(
            &trust,
            &checkpoint_proof(&second.certificate, &l.a, &l.b, Some(&second)),
        )
        .unwrap();
        assert_eq!(next.deep_lock, Some(second.digest()));

        let json = serde_json::to_string(&checkpoint_proof(&c, &l.a, &l.b, None)).unwrap();
        let back: LdfCheckpointProof = serde_json::from_str(&json).unwrap();
        assert_eq!(back.certificate.digest(), c.digest());
    }
}
