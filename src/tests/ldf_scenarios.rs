//! The acceptance scenarios of dual-lane finality, one test per row.
//!
//! | Row | Scenario | Expected |
//! |---|---|---|
//! | G1 | Two thirds of lane A turn, lane B honest | A conflicting checkpoint cannot be final |
//! | G2 | Two thirds of lane B turn, lane A honest | The same |
//! | G3 | More than a third of both lanes turn, two certificates | Evidence; both lanes slashed |
//! | G4 | A lane B member signs two locks for one height and round | Slashed |
//! | C1 | An echo domain stops or contradicts | The grade falls or the domain freezes; finality goes on |
//! | C2 | Lane B loses its quorum | No finality, the leak; the quorum returns |
//!
//! G3 runs end to end in `block_lock_chain` (a node records the conflict
//! and the next block slashes both lanes) and at the transaction door in
//! `consensus::ldf::lane_tx`; G4 at the same door.

use crate::consensus::ldf::certificate::tests::{certify, lanes, subject, Lanes};
use crate::consensus::ldf::certificate::CertificateError;
use crate::consensus::ldf::echo::EchoAttestation;
use crate::consensus::ldf::lanes::{WorkLaneState, WorkMember};
use crate::consensus::ldf::leak::LEAK_SPAN_CHECKPOINTS;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::Lane;
use crate::consensus::ldf::{LdfError, LdfState};
use crate::settlement::universal_finality::{FinalityFamily, FinalityGrade, FinalityGuarantee};

const P: u32 = crate::settlement::global_block::FINALITY_POLICY_ID;

fn cert(
    l: &mut Lanes,
    height: u64,
    block: u8,
    a: usize,
    b: usize,
) -> crate::consensus::ldf::certificate::LdfCertificate {
    let s = subject(l, height, block);
    certify(l, s, a, b)
}

fn state_with(l: &Lanes) -> (LdfState, WorkLaneState) {
    let mut s = LdfState::default();
    s.rotate_lanes(l.a.clone(), l.b.clone(), Vec::new());
    let mut w = WorkLaneState::default();
    for m in l.b.members.values() {
        w.members.insert(
            m.id,
            WorkMember {
                bond: 10_000,
                key: m.key.clone(),
                hcle_commitment: [0; 32],
                last_leaf: None,
                recent_leaves: Vec::new(),
                work_credit: 0,
                joined_epoch: 0,
            },
        );
    }
    (s, w)
}

#[test]
fn g1_a_turned_lane_a_cannot_finalize_a_conflicting_checkpoint() {
    let mut l = lanes(3);
    let (mut s, mut w) = state_with(&l);
    // Every lane A member signs the attacker's block; lane B signs only the
    // honest one, so the attacker's certificate holds no lane B half.
    let forged = cert(&mut l, 10, 0xBA, 3, 0);
    assert!(matches!(
        s.apply_certificate(&forged, &mut w, P),
        Err(LdfError::Certificate(CertificateError::NoQuorum {
            lane: Lane::B,
            ..
        }))
    ));
    assert_eq!(s.final_height, 0);
    // Lane A cannot borrow lane B weight from a minority either.
    let thin = cert(&mut l, 10, 0xBA, 3, 1);
    assert!(s.apply_certificate(&thin, &mut w, P).is_err());
    assert_eq!(s.final_height, 0);
}

#[test]
fn g2_a_turned_lane_b_cannot_finalize_a_conflicting_checkpoint() {
    let mut l = lanes(3);
    let (mut s, mut w) = state_with(&l);
    let forged = cert(&mut l, 10, 0xBB, 0, 3);
    assert!(matches!(
        s.apply_certificate(&forged, &mut w, P),
        Err(LdfError::Certificate(CertificateError::NoQuorum {
            lane: Lane::A,
            ..
        }))
    ));
    let thin = cert(&mut l, 10, 0xBB, 1, 3);
    assert!(s.apply_certificate(&thin, &mut w, P).is_err());
    assert_eq!(s.final_height, 0);
}

#[test]
fn g1_g2_the_honest_checkpoint_still_finalizes_and_the_attacker_cannot_overwrite_it() {
    let mut l = lanes(3);
    let (mut s, mut w) = state_with(&l);
    let honest = cert(&mut l, 10, 1, 2, 2);
    s.apply_certificate(&honest, &mut w, P).unwrap();
    assert_eq!(s.final_height, 10);
    // A second, quorate certificate for the same height is a conflict, not
    // a replacement: the recorded one stays.
    let other = cert(&mut l, 10, 2, 3, 3);
    assert!(s.apply_certificate(&other, &mut w, P).is_err());
    assert_eq!(s.certificates.get(&10), Some(&honest.digest()));
}

fn echo(checkpoint: u64, hash: [u8; 32], cert: [u8; 32], domain: u32) -> EchoAttestation {
    EchoAttestation {
        checkpoint,
        checkpoint_hash: hash,
        certificate_digest: cert,
        domain_id: domain,
        family: FinalityFamily::Authority,
        domain_height: 7,
        commitment_digest: [u8::try_from(domain).unwrap_or(u8::MAX); 32],
        domain_finality_digest: [0xEC; 32],
        confirmations: 0,
        guarantee: FinalityGuarantee::settlement_hub(),
    }
}

#[test]
fn c1_an_echo_domain_that_stops_or_freezes_lowers_the_grade_and_finality_goes_on() {
    let mut l = lanes(3);
    let (mut s, mut w) = state_with(&l);
    let c1 = cert(&mut l, 10, 1, 2, 2);
    let d1 = s.apply_certificate(&c1, &mut w, P).unwrap();
    s.record_echo_attestation(&echo(10, c1.subject.block_hash, d1, 4));
    assert_eq!(s.co_finality(10).unwrap().grade, FinalityGrade::DualFamily);

    // The domain stops: the next checkpoint gets no echo and stays at the
    // LDF floor, and still becomes final.
    let mut s2 = subject(&l, 20, 2);
    s2.prev_certificate = d1;
    let c2 = certify(&mut l, s2, 2, 2);
    s.apply_certificate(&c2, &mut w, P).unwrap();
    assert_eq!(s.final_height, 20);
    assert_eq!(s.co_finality(20).unwrap().grade, FinalityGrade::Dual);

    // The domain contradicts the hub and is frozen: it drops out of every
    // record, and the older checkpoint's grade is recomputed.
    s.drop_domain_echoes(4);
    assert_eq!(s.co_finality(10).unwrap().grade, FinalityGrade::Dual);
    assert_eq!(s.final_height, 20);
}

#[test]
fn c2_lane_b_loses_its_quorum_then_the_leak_brings_finality_back() {
    let params = LdfParams::for_chain(1);
    let mut l = lanes(3);
    let (mut s, mut w) = state_with(&l);
    // Only one of three lane B members is still signing.
    let short = cert(&mut l, 10, 1, 3, 1);
    assert!(s.apply_certificate(&short, &mut w, P).is_err());
    assert_eq!(s.final_height, 0);

    // Checkpoints pass without a certificate. Before the leak starts
    // nothing changes.
    for _ in 0..params.leak_start_checkpoints {
        s.note_missed_checkpoint();
    }
    let still = cert(&mut l, 10, 1, 3, 1);
    assert!(s.apply_certificate(&still, &mut w, P).is_err());

    // Once the absent weight has melted, the members that stayed certify.
    for _ in 0..LEAK_SPAN_CHECKPOINTS {
        s.note_missed_checkpoint();
    }
    let back = cert(&mut l, 10, 1, 3, 1);
    s.apply_certificate(&back, &mut w, P).unwrap();
    assert_eq!(s.final_height, 10);
    assert_eq!(s.checkpoints_without_quorum, 0);
}

#[test]
fn c2_the_leak_never_lets_a_forged_signature_through() {
    let mut l = lanes(3);
    let (mut s, mut w) = state_with(&l);
    for _ in 0..(LdfParams::for_chain(1).leak_start_checkpoints + LEAK_SPAN_CHECKPOINTS) {
        s.note_missed_checkpoint();
    }
    let mut forged = cert(&mut l, 10, 1, 1, 1);
    forged.lane_a[0].signature[20] ^= 1;
    assert!(s.apply_certificate(&forged, &mut w, P).is_err());
    assert_eq!(s.final_height, 0);
}
