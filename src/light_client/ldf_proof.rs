//! Checkpoint proofs for clients that run no node.
//!
//! A phone or a browser wallet verifies dual-lane finality with the rules in
//! `budlum_types::ldf`, which link neither the node nor its storage. This
//! module is the node's side of that contract: it turns a certificate, the
//! two lane sets that signed it and (at a deep lock height) the deep lock
//! record into the [`LdfCheckpointProof`](budlum_types::ldf::LdfCheckpointProof) those clients read, and builds the
//! [`LdfTrust`](budlum_types::ldf::LdfTrust) a client starts from. The tests below check every digest the
//! client recomputes against the node's own.

use std::collections::BTreeSet;

use budlum_types::export::HexBytes;
use budlum_types::ldf::{
    DeepLockWire, LaneMemberWire, LaneSignature, LdfCertificateWire, LdfCheckpointProof,
    LdfRotationWire, LdfSubject, LdfTrust, LdfVerifyError, VerifiedLdfCheckpoint,
};

use crate::consensus::ldf::certificate::{CheckpointSubject, LaneAttestation, LdfCertificate};
use crate::consensus::ldf::deep_lock::DeepLock;
use crate::consensus::ldf::lanes::LaneSet;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::LaneKey;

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
/// canonical encoding of each key.
#[must_use]
pub fn lane_set_wire(set: &LaneSet) -> Vec<LaneMemberWire> {
    set.members
        .values()
        .map(|m| LaneMemberWire {
            id: m.id,
            weight: m.weight,
            key: m.key.to_bytes(),
            export_key: m.export_key.clone(),
            next: m.next.as_ref().map(LaneKey::to_bytes).unwrap_or_default(),
            standby: m
                .standby
                .as_ref()
                .map(LaneKey::to_bytes)
                .unwrap_or_default(),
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
        disabled_schemes: Vec::new(),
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
/// deep lock needs. `disabled_schemes` are the lane schemes the chain has
/// disabled by now. A client confirms the trust out of band (the genesis file,
/// or the deep lock digest a header carries) before it relies on it.
#[must_use]
pub fn trust_at(
    chain_id: u64,
    params: &LdfParams,
    height: u64,
    (lane_a, committee): (&LaneSet, &LaneSet),
    deep_lock: Option<[u8; 32]>,
    disabled_schemes: &BTreeSet<u16>,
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
        disabled_schemes: disabled_schemes.iter().copied().collect(),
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
        (&ldf.lane_a, &ldf.committee),
        None,
        &ldf.dead_lane_schemes,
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
    use crate::consensus::ldf::certificate::tests::{certify, lanes, lanes_with_window, subject};
    use crate::consensus::ldf::sig::Lane;

    #[test]
    fn the_client_recomputes_every_digest_the_node_commits() {
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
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
        let mut l = lanes_with_window(3, 2);
        let params = LdfParams {
            finality_policy_id: P,
            deep_lock_interval: 4,
            ..LdfParams::for_chain(1)
        };
        let trust = trust_at(1, &params, 0, (&l.a, &l.b), None, &BTreeSet::new());

        let s = subject(&l, 3, 1);
        let c = certify(&mut l, s, 2, 2);
        let v = verify_ldf_checkpoint(&trust, &checkpoint_proof(&c, &l.a, &l.b, None)).unwrap();
        assert_eq!(v.height, 3);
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
                let s = subject(&l, 4, 2);
                certify(&mut l, s, 2, 2)
            },
            previous: None,
            bridge: Vec::new(),
        };
        let proof = checkpoint_proof(&first.certificate, &l.a, &l.b, Some(&first));
        let trust = follow_deep_lock(&trust, &proof).unwrap();
        assert_eq!(trust.deep_lock, Some(first.digest()));
        assert_eq!(trust.height, 4);

        let s2 = subject(&l, 8, 3);
        let msg = DeepLock::bridge_message(&first.digest(), &s2.digest());
        // Each member spent the leaf of slot 8 on its attestation of the deep
        // lock: the bridge is signed at a slot after it.
        let deep_certificate = certify(&mut l, s2, 2, 2);
        let bridge = vec![LaneAttestation {
            member: l.sb[2].0,
            signature: l.sb[2].1.sign(9, &msg).unwrap(),
        }];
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
                signature: l.sb[1].1.sign(9, &msg).unwrap(),
            },
            LaneAttestation {
                member: l.sb[0].0,
                signature: l.sb[0].1.sign(11, &msg).unwrap(),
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

        // A signature on the leaf of the deep lock's own slot is the member's
        // attestation of something, never its bridge.
        let mut early = second.clone();
        let mut again = lanes_with_window(3, 2);
        early.bridge[0].signature = again.sb[1].1.sign(8, &msg).unwrap();
        assert_eq!(
            follow_deep_lock(
                &trust,
                &checkpoint_proof(&early.certificate, &l.a, &l.b, Some(&early))
            ),
            Err(LdfVerifyError::BadSignature)
        );

        let json = serde_json::to_string(&checkpoint_proof(&c, &l.a, &l.b, None)).unwrap();
        let back: LdfCheckpointProof = serde_json::from_str(&json).unwrap();
        assert_eq!(back.certificate.digest(), c.digest());
    }

    /// A member past the era of its key signs with its next key, and the client
    /// follows it there. A standby key counts only for a client whose trust
    /// names the scheme the chain disabled: taken from anyone else, the break
    /// of one hash family would forge both lanes.
    #[test]
    fn the_client_takes_the_key_a_member_signs_with_at_the_height() {
        use crate::consensus::ldf::lanes::{LaneMember, LaneSet};
        use crate::consensus::ldf::sig::LaneSigner;
        use budlum_budl::lms::LmsHeight;
        let lms = |seed: u8, start: u64| {
            LaneSigner::lms_in_era(LmsHeight::H5, [seed; 32], [seed; 16], start, None)
        };
        let budl = |seed: u8| LaneSigner::budl_test([seed; 32], 5).unwrap();
        let mut a = LaneSet::new(Lane::A);
        let mut b = LaneSet::new(Lane::B);
        a.insert(LaneMember {
            id: [1; 32],
            weight: 10,
            key: budl(0x11).key(),
            export_key: Vec::new(),
            next: None,
            standby: Some(lms(0x12, 16).key()),
        })
        .unwrap();
        b.insert(LaneMember {
            id: [2; 32],
            weight: 2,
            key: lms(0x21, 0).key(),
            export_key: Vec::new(),
            next: Some(lms(0x22, 16).key()),
            standby: Some(budl(0x23).key()),
        })
        .unwrap();
        let l = crate::consensus::ldf::certificate::tests::Lanes {
            a,
            b,
            sa: Vec::new(),
            sb: Vec::new(),
        };
        for set in [&l.a, &l.b] {
            assert_eq!(
                budlum_types::ldf::lane_root(&lane_set_wire(set)).unwrap(),
                set.root()
            );
        }
        let subject = subject(&l, 20, 1);
        let by = |member: u8, signer: LaneSigner, lane| {
            let mut signer = signer;
            vec![LaneAttestation {
                member: [member; 32],
                signature: signer.sign(20, &subject.message(lane)).unwrap(),
            }]
        };
        let proof = |lane_a, lane_b| {
            let certificate = LdfCertificate {
                subject: subject.clone(),
                lane_a,
                lane_b,
            };
            checkpoint_proof(&certificate, &l.a, &l.b, None)
        };
        let trust = |disabled: &[u16]| {
            let params = LdfParams::for_chain(1);
            let disabled = disabled.iter().copied().collect();
            trust_at(1, &params, 0, (&l.a, &l.b), None, &disabled)
        };
        let primary_a = by(1, budl(0x11), Lane::A);
        let next_b = by(2, lms(0x22, 16), Lane::B);
        let normal = proof(primary_a.clone(), next_b.clone());
        assert!(verify_ldf_checkpoint(&trust(&[]), &normal).is_ok());

        let standby_a = proof(by(1, lms(0x12, 16), Lane::A), next_b);
        let standby_b = proof(primary_a, by(2, budl(0x23), Lane::B));
        let budl_id = budl(0x11).key().scheme_id().0;
        let lms_id = lms(0x21, 0).key().scheme_id().0;
        for (standby, disabled) in [(&standby_a, budl_id), (&standby_b, lms_id)] {
            assert_eq!(
                verify_ldf_checkpoint(&trust(&[]), standby),
                Err(LdfVerifyError::SchemeDisabled)
            );
            assert!(verify_ldf_checkpoint(&trust(&[disabled]), standby).is_ok());
            assert_eq!(
                verify_ldf_checkpoint(&trust(&[disabled]), &normal),
                Err(LdfVerifyError::BadSignature)
            );
        }
    }

    /// The client names every lane key row by the identifier the chain's scheme
    /// table has for it: `LdfTrust::disabled_schemes` is that list.
    #[test]
    fn the_client_and_the_node_name_a_lane_scheme_alike() {
        use crate::consensus::ldf::sig::BudlRow;
        let budl = |row| LaneKey::Budl {
            row,
            param: [0; 16],
            root: [0; 32],
            window: 1,
            era_start: 0,
        };
        let lms = |lms_type: u8, ots: u8| {
            let mut public_key = vec![0u8; 56];
            public_key[3] = lms_type;
            public_key[7] = ots;
            LaneKey::Lms {
                public_key,
                era_start: 0,
            }
        };
        let rows = [
            BudlRow::L5,
            BudlRow::TestFast,
            BudlRow::L5W8,
            BudlRow::TestFastW8,
        ]
        .map(budl)
        .into_iter()
        .chain((5..=8).flat_map(|height| [lms(height, 3), lms(height, 4)]));
        for key in rows {
            assert_eq!(
                budlum_types::ldf::lane_key_scheme(&key.to_bytes()),
                Some(key.scheme_id().0),
                "{key:?}"
            );
        }
    }
}
