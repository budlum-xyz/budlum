//! The acceptance scenarios of dual-lane finality, one test per row.
//!
//! | Scenario | Expected |
//! |---|---|
//! | Two thirds of lane A turn, lane B honest | A conflicting checkpoint cannot be final |
//! | Two thirds of lane B turn, lane A honest | The same |
//! | Just under a third of both lanes turn, honest votes split at random | At most one of two blocks is final |
//! | More than a third of both lanes turn, two certificates | Evidence; both lanes slashed |
//! | A lane B member signs two locks for one height and round | Slashed |
//! | An echo domain stops or contradicts | The grade falls or the domain freezes; finality goes on |
//! | Lane B loses its quorum | No finality, the leak; the quorum returns |
//! | Lock candidates and echo eligibility on one input | The same on every node (golden vectors) |
//! | Algebra and grade laws | The property tests pass |
//! | Lock record size and pruning | Inside the witness budget; after retention only the header fields stay |
//!
//! The scenario where both lanes turn runs end to end in `block_lock_chain`
//! (a node records the conflict and the next block slashes both lanes) and
//! at the transaction door in `consensus::ldf::lane_tx`; the double lock
//! signature at the same door. The algebra and grade laws run as the
//! property tests of `consensus::universal_finality::co_finality` and of
//! `universal_finality_properties`.

use crate::consensus::ldf::certificate::tests::{certify, lanes, lanes_in_era, subject, Lanes};
use crate::consensus::ldf::certificate::CertificateError;
use crate::consensus::ldf::echo::{
    check_echo, EchoAttestation, EchoContext, EchoDomain, EchoRefusal,
};
use crate::consensus::ldf::lanes::{
    intersection_bps, select_committee, LaneMember, LaneSet, WorkLaneState, WorkMember,
};
use crate::consensus::ldf::lock::lock_order;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::{Lane, LaneKey};
use crate::consensus::ldf::{LdfError, LdfState};
use crate::consensus::universal_finality::{FinalityFamily, FinalityGrade, FinalityGuarantee};
use std::collections::BTreeMap;

const P: u32 = crate::consensus::global_block::FINALITY_POLICY_ID;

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

/// The work lane of `l`: every lane B member registered with its bond.
fn work_lane(l: &Lanes) -> WorkLaneState {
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
                standby: None,
            },
        );
    }
    w
}

fn state_with(l: &Lanes) -> (LdfState, WorkLaneState) {
    let mut s = LdfState::default();
    s.rotate_lanes(l.a.clone(), l.b.clone(), Vec::new());
    (s, work_lane(l))
}

#[test]
fn a_turned_lane_a_cannot_finalize_a_conflicting_checkpoint() {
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
    // Lane A cannot borrow lane B weight from a minority either. A lane A key
    // signs once per leaf, so the thin certificate is the forged one with a
    // single lane B signature added.
    let mut thin = forged.clone();
    thin.lane_b = cert(&mut l, 10, 0xBA, 0, 1).lane_b;
    assert!(s.apply_certificate(&thin, &mut w, P).is_err());
    assert_eq!(s.final_height, 0);
}

#[test]
fn a_turned_lane_b_cannot_finalize_a_conflicting_checkpoint() {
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
    // A key signs once per leaf in this lane too: the thin certificate is the
    // forged one with a single lane A signature added.
    let mut thin = forged.clone();
    thin.lane_a = cert(&mut l, 10, 0xBB, 1, 0).lane_a;
    assert!(s.apply_certificate(&thin, &mut w, P).is_err());
    assert_eq!(s.final_height, 0);
}

#[test]
fn the_honest_checkpoint_still_finalizes_and_the_attacker_cannot_overwrite_it() {
    let mut l = lanes(3);
    let (mut s, mut w) = state_with(&l);
    let honest = cert(&mut l, 10, 1, 2, 2);
    s.apply_certificate(&honest, &mut w, P).unwrap();
    assert_eq!(s.final_height, 10);
    // A second, quorate certificate for the same height is a conflict, not
    // a replacement: the recorded one stays. An honest device refuses to sign
    // a leaf twice, so the attacker's comes from restored copies of the keys,
    // which have no memory of what the originals spent.
    let other = cert(&mut lanes(3), 10, 2, 3, 3);
    assert!(s.apply_certificate(&other, &mut w, P).is_err());
    assert_eq!(s.certificates.get(&10), Some(&honest.digest()));
}

/// Lanes of nine members each, of the weights `a` and `b`.
fn weighted(a: &[u128; 9], b: &[u128; 9]) -> Lanes {
    let mut l = lanes(9);
    for (set, weights) in [(&mut l.a, a), (&mut l.b, b)] {
        for (member, weight) in set.members.values_mut().zip(weights) {
            member.weight = *weight;
        }
    }
    l
}

/// The members of `all` whose place in `votes` is one of `sides`.
fn voted(
    all: &[crate::consensus::ldf::certificate::LaneAttestation],
    votes: &[u8],
    sides: &[u8],
) -> Vec<crate::consensus::ldf::certificate::LaneAttestation> {
    all.iter()
        .zip(votes)
        .filter(|(_, vote)| sides.contains(vote))
        .map(|(attestation, _)| attestation.clone())
        .collect()
}

/// The most members, in the order `priority` gives, whose weight stays below
/// a third: one more unit of weight and two conflicting quorums could share
/// only them.
fn turned_below_a_third(set: &LaneSet, priority: &[usize]) -> Vec<usize> {
    let weights: Vec<u128> = set.members.values().map(|m| m.weight).collect();
    let total: u128 = weights.iter().sum();
    let mut turned = Vec::new();
    let mut weight = 0;
    for index in priority {
        if 3 * (weight + weights[*index]) < total {
            weight += weights[*index];
            turned.push(*index);
        }
    }
    turned
}

/// Two blocks compete for one checkpoint. The turned members of both lanes
/// sign both, up to one unit below a third of each lane; every honest member
/// signs one of them or stays silent. However the honest votes fall, and
/// whichever certificate a node sees first, no two nodes finalize different
/// blocks.
#[test]
fn no_split_of_the_votes_finalizes_two_blocks_with_less_than_a_third_turned() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    const A: [u128; 9] = [1, 7, 3, 9, 4, 2, 8, 6, 5];
    const B: [u128; 9] = [2, 2, 1, 2, 1, 2, 2, 1, 2];
    // The second set of keys is a restored copy: a device signs a leaf once.
    let (mut one, mut two) = (weighted(&A, &B), weighted(&A, &B));
    let (all_one, all_two) = (cert(&mut one, 10, 1, 9, 9), cert(&mut two, 10, 2, 9, 9));
    let (left, right) = (std::cell::Cell::new(0u32), std::cell::Cell::new(0u32));

    let order = || Just((0usize..9).collect::<Vec<_>>()).prop_shuffle();
    // An honest vote: mostly for the first block, the second, or silence, so
    // that quorums on either side are common.
    let votes = || {
        prop_oneof![Just([8, 1, 1]), Just([1, 8, 1]), Just([4, 4, 1])].prop_flat_map(|[a, b, c]| {
            proptest::collection::vec(
                prop_oneof![a => Just(1u8), b => Just(2u8), c => Just(0u8)],
                9,
            )
        })
    };
    TestRunner::new(Config::with_cases(96))
        .run(
            &(order(), order(), votes(), votes()),
            |(order_a, order_b, mut votes_a, mut votes_b)| {
                for index in turned_below_a_third(&one.a, &order_a) {
                    votes_a[index] = 3;
                }
                for index in turned_below_a_third(&one.b, &order_b) {
                    votes_b[index] = 3;
                }
                let of = |all: &crate::consensus::ldf::certificate::LdfCertificate, side: u8| {
                    let mut c = all.clone();
                    c.lane_a = voted(&all.lane_a, &votes_a, &[side, 3]);
                    c.lane_b = voted(&all.lane_b, &votes_b, &[side, 3]);
                    c
                };
                let (first, second) = (of(&all_one, 1), of(&all_two, 2));
                let finalizes = |cert| {
                    let (mut s, mut w) = state_with(&one);
                    let done = s.apply_certificate(cert, &mut w, P).is_ok();
                    prop_assert_eq!(s.final_height, if done { 10 } else { 0 });
                    Ok(done)
                };
                let (first, second) = (finalizes(&first)?, finalizes(&second)?);
                prop_assert!(!(first && second));
                left.set(left.get() + u32::from(first));
                right.set(right.get() + u32::from(second));
                Ok(())
            },
        )
        .unwrap();
    // The run is not vacuous: both blocks were final in some of the splits.
    assert!(
        left.get() > 5 && right.get() > 5,
        "{} / {}",
        left.get(),
        right.get()
    );
}

/// The bound is exact: with a full third of both lanes turned, an even split
/// of the honest members gives two valid certificates.
#[test]
fn a_full_third_turned_in_both_lanes_is_where_safety_ends() {
    let even = [1u128; 9];
    let (mut one, mut two) = (weighted(&even, &even), weighted(&even, &even));
    let of = |all: crate::consensus::ldf::certificate::LdfCertificate, votes: [u8; 9], side| {
        let mut c = all.clone();
        c.lane_a = voted(&all.lane_a, &votes, &[side, 3]);
        c.lane_b = voted(&all.lane_b, &votes, &[side, 3]);
        c
    };
    let third = [3, 3, 3, 1, 1, 1, 2, 2, 2];
    let (all_one, all_two) = (cert(&mut one, 10, 1, 9, 9), cert(&mut two, 10, 2, 9, 9));
    let fork = [of(all_one.clone(), third, 1), of(all_two.clone(), third, 2)];
    for certificate in &fork {
        let (mut s, mut w) = state_with(&one);
        s.apply_certificate(certificate, &mut w, P).unwrap();
    }
    // Whoever holds both certificates holds the evidence against all six.
    assert_eq!(fork[0].double_signers(&fork[1]).len(), 6);
    // One turned member less in either lane, and only one side is left.
    let below = [3, 3, 1, 1, 1, 1, 2, 2, 2];
    for lane in [Lane::A, Lane::B] {
        let mut short = fork[1].clone();
        let fewer = of(all_two.clone(), below, 2);
        match lane {
            Lane::A => short.lane_a = fewer.lane_a,
            Lane::B => short.lane_b = fewer.lane_b,
        }
        let (mut s, mut w) = state_with(&one);
        assert!(matches!(
            s.apply_certificate(&short, &mut w, P),
            Err(LdfError::Certificate(CertificateError::NoQuorum { lane: short, .. })) if short == lane
        ));
    }
}

/// Certificates reach a node in any order, late, twice, and for two blocks of
/// one height: `final_height` never falls and a recorded checkpoint never
/// changes.
#[test]
fn final_height_never_falls_whatever_order_certificates_come_in() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    let arrivals = proptest::collection::vec((1u64..=80, 1u8..=2), 1..200);
    TestRunner::new(Config::with_cases(200))
        .run(&arrivals, |arrivals| {
            let mut s = LdfState::default();
            let mut recorded = BTreeMap::new();
            for (checkpoint, block) in arrivals {
                let (height, before) = (checkpoint * 5, s.final_height);
                let accepted = s.record_certificate(height, [block; 32]).is_ok();
                prop_assert!(s.final_height >= before);
                if accepted {
                    prop_assert_eq!(*recorded.entry(height).or_insert(block), block);
                }
                prop_assert_eq!(s.final_height, recorded.keys().last().copied().unwrap_or(0));
                for (height, digest) in &s.certificates {
                    prop_assert_eq!(digest, &[recorded[height]; 32]);
                }
            }
            Ok(())
        })
        .unwrap();
}

/// A chain at its first checkpoint, whose lanes are four members each.
fn a_chain_at_a_checkpoint_of_four() -> (crate::chain::blockchain::Blockchain, Lanes, u64) {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::global_block::LaneSetRoots;
    use crate::consensus::ldf::certificate::tests::lanes_with_window;
    use crate::core::address::Address;
    use crate::core::transaction::DEFAULT_CHAIN_ID;

    let interval =
        crate::core::chain_config::finality_checkpoint_interval_for_chain_id(DEFAULT_CHAIN_ID);
    let engine = std::sync::Arc::new(crate::consensus::pow::PoWEngine::new(0));
    let mut chain = Blockchain::new(engine, None, DEFAULT_CHAIN_ID, None);
    for _ in 0..interval {
        chain.produce_block(Address::from([1; 32])).unwrap();
    }
    let l = lanes_with_window(4, interval);
    chain
        .state
        .settlement
        .ldf
        .rotate_lanes(l.a.clone(), l.b.clone(), Vec::new());
    chain.state.settlement.work_lane = work_lane(&l);
    chain
        .ldf_subjects
        .get_mut(&interval)
        .expect("the checkpoint has a subject")
        .lane_set_roots = LaneSetRoots {
        lane_a: l.a.root(),
        lane_b: l.b.root(),
    };
    (chain, l, interval)
}

/// Once a block carried a checkpoint's certificate the chain has recorded its
/// digest. The deep lock record and a client's proof are made from the
/// certificate a node holds, and only the recorded one fits them: a node that
/// gathered other signers takes it over, and no other view replaces it.
#[test]
fn the_recorded_certificate_replaces_every_other_view_of_its_checkpoint() {
    let (mut chain, mut l, interval) = a_chain_at_a_checkpoint_of_four();
    let subject = chain.ldf_subjects[&interval].clone();
    let everyone = certify(&mut l, subject, 4, 4);
    // Three of four in both lanes, without the member at `left_out`.
    let view = |left_out: usize| {
        let mut cert = everyone.clone();
        cert.lane_a.remove(left_out);
        cert.lane_b.remove(left_out);
        cert
    };
    let (ours, recorded) = (view(3), view(0));
    chain.import_ldf_certificate(ours.clone()).unwrap();
    assert_eq!(chain.get_ldf_certificate(interval), Some(ours.clone()));

    let certificates = &mut chain.state.settlement.ldf.certificates;
    certificates.insert(interval, recorded.digest());
    for _ in 0..2 {
        chain.import_ldf_certificate(recorded.clone()).unwrap();
        for other in [&ours, &everyone] {
            chain.import_ldf_certificate(other.clone()).unwrap();
            assert_eq!(chain.get_ldf_certificate(interval), Some(recorded.clone()));
        }
    }
}

/// The certificate a block carries is the chain's record of who signed the
/// checkpoint. A node keeps adding the members that signed after the quorum,
/// and a peer's bare quorum of the same subject pushes none of them out.
#[test]
fn a_held_certificate_gains_late_signers_and_loses_none() {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::ldf::aggregate::LdfAttestation;

    let (mut chain, mut l, interval) = a_chain_at_a_checkpoint_of_four();
    let subject = chain.ldf_subjects[&interval].clone();
    let everyone = certify(&mut l, subject.clone(), 4, 4);
    let attest = |lane, index: usize| {
        let list = match lane {
            Lane::A => &everyone.lane_a,
            Lane::B => &everyone.lane_b,
        };
        LdfAttestation {
            lane,
            checkpoint_height: interval,
            subject_digest: subject.digest(),
            member: list[index].member,
            signature: list[index].signature.clone(),
        }
    };
    let mut gathered = None;
    for index in 0..3 {
        for lane in [Lane::A, Lane::B] {
            let round = chain.handle_ldf_attestation(attest(lane, index)).unwrap();
            gathered = round.or(gathered);
        }
    }
    let quorum = gathered.expect("three of four in both lanes");
    assert_eq!((quorum.lane_a.len(), quorum.lane_b.len()), (3, 3));

    // A late signature that does not verify is dropped, a good one is kept.
    let mut forged = attest(Lane::A, 3);
    forged.signature[40] ^= 1;
    chain.handle_ldf_attestation(forged).unwrap();
    let held = |chain: &Blockchain| chain.get_ldf_certificate(interval).unwrap();
    assert_eq!(held(&chain).digest(), quorum.digest());
    for lane in [Lane::A, Lane::B] {
        chain.handle_ldf_attestation(attest(lane, 3)).unwrap();
    }
    assert_eq!(held(&chain).digest(), everyone.digest());
    assert!(held(&chain).verify(&l.a, &l.b, P).is_ok());

    chain.import_ldf_certificate(quorum.clone()).unwrap();
    assert_eq!(held(&chain).digest(), everyone.digest());

    // A peer may list the signers in any order. Hearing each of them again
    // adds nobody twice: a repeated signer would make the certificate invalid.
    let mut shuffled = everyone.clone();
    shuffled.lane_a.reverse();
    shuffled.lane_b.rotate_left(1);
    chain.verified_ldf_certificates.clear();
    chain.import_ldf_certificate(shuffled).unwrap();
    for lane in [Lane::A, Lane::B] {
        for index in 0..4 {
            chain.handle_ldf_attestation(attest(lane, index)).unwrap();
        }
    }
    assert_eq!(held(&chain).digest(), everyone.digest());
    assert!(held(&chain).verify(&l.a, &l.b, P).is_ok());

    // The union stays inside the bound a block may carry.
    let capped = quorum.merged(&everyone, 7);
    assert_eq!(capped.lane_a.len() + capped.lane_b.len(), 7);
    assert!(capped.verify(&l.a, &l.b, P).is_ok());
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
fn an_echo_domain_that_stops_or_freezes_lowers_the_grade_and_finality_goes_on() {
    let mut l = lanes_in_era(3, 5, 10);
    let (mut s, mut w) = state_with(&l);
    let c1 = cert(&mut l, 10, 1, 2, 2);
    let d1 = s.apply_certificate(&c1, &mut w, P).unwrap();
    s.record_echo_attestation(
        &echo(10, c1.subject.block_hash, d1, 4),
        &std::collections::BTreeMap::new(),
    );
    assert_eq!(
        s.co_finality(10, |_| false).unwrap().grade,
        FinalityGrade::DualFamily
    );

    // The domain stops: the next checkpoint gets no echo and stays at the
    // LDF floor, and still becomes final.
    let mut s2 = subject(&l, 20, 2);
    s2.prev_certificate = d1;
    let c2 = certify(&mut l, s2, 2, 2);
    s.apply_certificate(&c2, &mut w, P).unwrap();
    assert_eq!(s.final_height, 20);
    assert_eq!(
        s.co_finality(20, |_| false).unwrap().grade,
        FinalityGrade::Dual
    );

    // The domain contradicts the hub and is frozen: it drops out of every
    // record, and the older checkpoint's grade is recomputed.
    s.drop_domain_echoes(4);
    assert_eq!(
        s.co_finality(10, |_| false).unwrap().grade,
        FinalityGrade::Dual
    );
    assert_eq!(s.final_height, 20);
}

#[test]
fn lane_b_loses_its_quorum_then_the_leak_brings_finality_back() {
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
    // The same certificate - a lane A key signs its leaf once - is refused
    // again.
    assert!(s.apply_certificate(&short, &mut w, P).is_err());

    // Once the absent weight has melted, the members that stayed certify.
    for _ in 0..params.leak_span_checkpoints {
        s.note_missed_checkpoint();
    }
    s.apply_certificate(&short, &mut w, P).unwrap();
    assert_eq!(s.final_height, 10);
    assert_eq!(s.checkpoints_without_quorum, 0);
}

#[test]
fn the_leak_never_lets_a_forged_signature_through() {
    let mut l = lanes(3);
    let (mut s, mut w) = state_with(&l);
    for _ in 0..(LdfParams::for_chain(1).leak_start_checkpoints
        + LdfParams::for_chain(1).leak_span_checkpoints)
    {
        s.note_missed_checkpoint();
    }
    let mut forged = cert(&mut l, 10, 1, 1, 1);
    forged.lane_a[0].signature[20] ^= 1;
    assert!(s.apply_certificate(&forged, &mut w, P).is_err());
    assert_eq!(s.final_height, 0);
}

// The golden vectors. Every node computes these from the same input. They
// were worked out by a second implementation of the same rules outside the
// node (plain SHA-256 and integer arithmetic), so a change to the committee
// draw, the lock ranking or the echo rules shows here. They are regenerated
// before genesis when a rule changes on purpose.

const GOLDEN_RANDOMNESS: [u8; 32] = [0x5a; 32];
const GOLDEN_EPOCH: u64 = 7;

/// The member of each committee seat, in seat order (member `i` is `[i; 32]`).
const GOLDEN_COMMITTEE: [u8; 32] = [
    8, 20, 8, 11, 18, 15, 16, 19, 7, 14, 13, 20, 10, 7, 12, 10, 12, 17, 19, 14, 16, 11, 15, 18, 9,
    17, 6, 6, 13, 9, 5, 4,
];

/// `(height, round, lock leaders in rank order)`.
const GOLDEN_LOCK_LEADERS: [(u64, u32, [u8; 3]); 4] = [
    (100, 0, [19, 18, 15]),
    (100, 1, [18, 16, 19]),
    (101, 0, [15, 18, 6]),
    (12_345, 2, [6, 8, 17]),
];

/// The digest of the attestation [`golden_attestation`] gives for domain 3.
/// Regenerated when the guarantee the attestation commits to gained its
/// fault-tolerance field.
const GOLDEN_ECHO_DIGEST: &str = "3fed8b552388653f4a92d8422338a993ad84f7e49b87cecf470e36704b138f85";

/// Lane B of the vectors: twenty members `[i; 32]`, `i = 1..=20`, with bonds
/// `1000 i + 7 i^2`. Members 1 to 3 draw no seat; 4 and 5 draw one.
fn golden_lane_b() -> LaneSet {
    let mut set = LaneSet::new(Lane::B);
    for i in 1..=20u8 {
        let n = u128::from(i);
        set.insert(LaneMember {
            id: [i; 32],
            weight: 1_000 * n + 7 * n * n,
            key: LaneKey::Lms {
                public_key: vec![i; 56],
                era_start: 0,
            },
            export_key: Vec::new(),
            next: None,
            standby: None,
        })
        .unwrap();
    }
    set
}

fn golden_set(pairs: &[(u8, u128)]) -> BTreeMap<[u8; 32], u128> {
    pairs.iter().map(|(i, w)| ([*i; 32], *w)).collect()
}

fn golden_domain(id: u32, family: FinalityFamily, signers: &[(u8, u128)]) -> EchoDomain {
    EchoDomain {
        domain_id: id,
        family,
        adapter: "bft-quorum-commit".into(),
        signers: golden_set(signers),
        shares_hub_engine: false,
    }
}

fn golden_attestation(domain: u32, checkpoint: u64, confirmations: u64) -> EchoAttestation {
    EchoAttestation {
        checkpoint,
        checkpoint_hash: [6; 32],
        certificate_digest: [7; 32],
        domain_id: domain,
        family: FinalityFamily::StakeQuorum,
        domain_height: 100,
        commitment_digest: [5; 32],
        domain_finality_digest: [8; 32],
        confirmations,
        guarantee: FinalityGuarantee::settlement_hub(),
    }
}

#[test]
fn the_committee_draw_matches_its_golden_vector() {
    let seats = select_committee(
        &golden_lane_b(),
        &GOLDEN_RANDOMNESS,
        GOLDEN_EPOCH,
        &LdfParams::testnet(),
    );
    let drawn: Vec<u8> = seats.iter().map(|s| s.member[0]).collect();
    assert_eq!(drawn, GOLDEN_COMMITTEE);
    for (i, seat) in seats.iter().enumerate() {
        assert_eq!(usize::try_from(seat.seat).unwrap(), i);
        assert_eq!(seat.member, [seat.member[0]; 32]);
    }
}

#[test]
fn lock_leaders_match_their_golden_vectors() {
    let params = LdfParams::testnet();
    let seats = select_committee(&golden_lane_b(), &GOLDEN_RANDOMNESS, GOLDEN_EPOCH, &params);
    for (height, round, leaders) in GOLDEN_LOCK_LEADERS {
        let expected: Vec<[u8; 32]> = leaders.iter().map(|i| [*i; 32]).collect();
        assert_eq!(
            lock_order(&seats, &GOLDEN_RANDOMNESS, height, round, &params),
            expected,
            "the lock leaders of height {height}, round {round}"
        );
    }
    // The mainnet target ranks the same way: the rank count is the same.
    let mainnet = LdfParams::mainnet();
    for (height, round, leaders) in GOLDEN_LOCK_LEADERS {
        let expected: Vec<[u8; 32]> = leaders.iter().map(|i| [*i; 32]).collect();
        assert_eq!(
            lock_order(&seats, &GOLDEN_RANDOMNESS, height, round, &mainnet),
            expected
        );
    }
}

#[test]
fn echo_overlaps_match_their_golden_vectors() {
    let lane_a = golden_set(&[(1, 10), (2, 10), (3, 10)]);
    let lane_b = golden_set(&[(4, 5), (5, 5)]);
    let apart = golden_set(&[(20, 7), (21, 9)]);
    // (signers, bps against lane A, lane B and `apart`)
    type OverlapVector = (&'static [(u8, u128)], u16, u16, u16);
    let vectors: [OverlapVector; 5] = [
        (&[(20, 7), (21, 9)], 0, 0, 10_000),
        (&[(1, 10), (20, 20)], 3_333, 0, 4_375),
        (&[(1, 10), (2, 10), (20, 5)], 8_000, 0, 3_125),
        (&[(4, 2), (22, 8)], 0, 2_000, 0),
        (&[(20, 7), (23, 9)], 0, 0, 4_375),
    ];
    for (signers, a, b, c) in vectors {
        let set = golden_set(signers);
        assert_eq!(
            (
                intersection_bps(&set, &lane_a),
                intersection_bps(&set, &lane_b),
                intersection_bps(&set, &apart)
            ),
            (a, b, c),
            "the overlaps of {signers:?}"
        );
    }
    assert_eq!(
        hex::encode(golden_attestation(3, 100, 0).digest()),
        GOLDEN_ECHO_DIGEST
    );
}

#[test]
fn echo_eligibility_matches_its_golden_vectors() {
    use EchoRefusal as R;
    use FinalityFamily::{StakeQuorum as S, Work as W};
    let testnet = LdfParams::testnet();
    let mainnet = LdfParams::mainnet();
    let lane_a = golden_set(&[(1, 10), (2, 10), (3, 10)]);
    let lane_b = golden_set(&[(4, 5), (5, 5)]);
    let apart = golden_domain(2, S, &[(20, 7), (21, 9)]);
    let touch_a = golden_domain(3, S, &[(1, 10), (20, 20)]);
    let heavy_a = golden_domain(4, S, &[(1, 10), (2, 10), (20, 5)]);
    let touch_b = golden_domain(5, S, &[(4, 2), (22, 8)]);
    let twin = golden_domain(6, S, &[(20, 7), (23, 9)]);
    let work = golden_domain(7, W, &[]);
    let mut hub = apart.clone();
    hub.shares_hub_engine = true;

    let counted = [&apart];
    let alone = EchoContext {
        lane_a: &lane_a,
        lane_b: &lane_b,
        counted: &[],
        current_checkpoint: 100,
        recorded_certificate: Some([7; 32]),
        params: &testnet,
    };
    let with_apart = EchoContext {
        counted: &counted,
        ..alone
    };
    let on_mainnet = EchoContext {
        params: &mainnet,
        ..alone
    };
    let mut other_certificate = golden_attestation(2, 100, 0);
    other_certificate.certificate_digest = [9; 32];

    // (case, attestation, domain, context, verdict)
    type EligibilityVector<'a> = (
        &'a str,
        EchoAttestation,
        &'a EchoDomain,
        &'a EchoContext<'a>,
        Result<(), EchoRefusal>,
    );
    let vectors: Vec<EligibilityVector<'_>> = vec![
        (
            "apart, counted itself",
            golden_attestation(2, 100, 0),
            &apart,
            &with_apart,
            Ok(()),
        ),
        (
            "touch_a alone",
            golden_attestation(3, 100, 0),
            &touch_a,
            &alone,
            Ok(()),
        ),
        (
            "touch_a next to apart",
            golden_attestation(3, 100, 0),
            &touch_a,
            &with_apart,
            Err(R::Overlap {
                bps: 4_375,
                cap: 3_334,
            }),
        ),
        (
            "heavy_a",
            golden_attestation(4, 100, 0),
            &heavy_a,
            &alone,
            Err(R::Overlap {
                bps: 8_000,
                cap: 3_334,
            }),
        ),
        (
            "touch_b next to apart",
            golden_attestation(5, 100, 0),
            &touch_b,
            &with_apart,
            Ok(()),
        ),
        (
            "twin next to apart",
            golden_attestation(6, 100, 0),
            &twin,
            &with_apart,
            Err(R::Overlap {
                bps: 4_375,
                cap: 3_334,
            }),
        ),
        (
            "work, five confirmations",
            golden_attestation(7, 100, 5),
            &work,
            &alone,
            Err(R::NotDeepEnough { have: 5, need: 6 }),
        ),
        (
            "work, six confirmations",
            golden_attestation(7, 100, 6),
            &work,
            &alone,
            Ok(()),
        ),
        (
            "forty blocks back",
            golden_attestation(2, 60, 0),
            &apart,
            &alone,
            Ok(()),
        ),
        (
            "forty-one blocks back",
            golden_attestation(2, 59, 0),
            &apart,
            &alone,
            Err(R::Stale {
                checkpoint: 59,
                current: 100,
            }),
        ),
        (
            "another certificate",
            other_certificate,
            &apart,
            &alone,
            Err(R::CertificateMismatch),
        ),
        (
            "the hub's engine",
            golden_attestation(2, 100, 0),
            &hub,
            &alone,
            Err(R::SharesHubEngine),
        ),
        (
            "another domain",
            golden_attestation(3, 100, 0),
            &apart,
            &alone,
            Err(R::DomainMismatch),
        ),
        (
            "touch_a on mainnet",
            golden_attestation(3, 100, 0),
            &touch_a,
            &on_mainnet,
            Err(R::Overlap {
                bps: 3_333,
                cap: 1_000,
            }),
        ),
        (
            "touch_b on mainnet",
            golden_attestation(5, 100, 0),
            &touch_b,
            &on_mainnet,
            Err(R::Overlap {
                bps: 2_000,
                cap: 1_000,
            }),
        ),
    ];
    for (name, attestation, domain, ctx, expected) in vectors {
        assert_eq!(check_echo(&attestation, domain, ctx), expected, "{name}");
    }
}

#[test]
fn a_lock_record_fits_the_witness_budget_and_leaves_only_header_fields() {
    use crate::consensus::budget::{BlockBudget, Section, WITNESS_BUDGET_BYTES};
    use crate::consensus::ldf::lock::BlockLock;
    use crate::consensus::ldf::sig::LaneSigner;
    use crate::core::block::Block;
    use budlum_budl::lms::LmsHeight;

    let mut signer = LaneSigner::lms(LmsHeight::H5, [0x41; 32], [0x42; 16]);
    let mut lock = BlockLock {
        chain_id: 45_262,
        height: 9,
        round: 0,
        proposal_commit: [0x43; 32],
        parent_lock_hash: [0x44; 32],
        ladder_index: 9,
        ladder_value: [0x45; 32],
        rank: 0,
        leader: [0x46; 32],
        hcle_reveal: [0x47; 32],
        signature: Vec::new(),
        pruned: None,
    };
    lock.signature = signer.sign(lock.height, &lock.message()).unwrap();
    // About 1.5 KB, most of it the LMS signature. A key of a public network
    // has a tree fifteen levels higher, 32 bytes a level.
    let record = lock.record_bytes();
    assert!(
        (1_024..=1_536).contains(&record),
        "a lock record of {record} bytes"
    );
    assert!(lock.signature.len() * 10 > record * 8);

    let mut block = Block::new(10, "00".repeat(32), vec![]);
    block.parent_lock_hash = lock.hash();
    block.ladder_index = lock.ladder_index;
    block.ladder_value = lock.ladder_value;
    block.parent_lock = Some(lock.clone());
    block.hash = block.calculate_hash();
    assert_eq!(block.witness_section_bytes(), record);
    let mut budget = BlockBudget::new();
    budget.charge(Section::Witness, record).unwrap();
    assert!(WITNESS_BUDGET_BYTES / record > 700);

    // After the retention window the witnesses go: the header fields and
    // the block hash stay, the lock keeps its leaf and hash.
    let pruned = block.without_witnesses();
    assert_eq!(pruned.calculate_hash(), block.hash);
    assert_eq!(pruned.parent_lock_hash, block.parent_lock_hash);
    assert_eq!(
        (pruned.ladder_index, pruned.ladder_value, pruned.lane_flags),
        (block.ladder_index, block.ladder_value, block.lane_flags)
    );
    let kept = pruned.parent_lock.as_ref().unwrap();
    assert!(kept.signature.is_empty());
    assert_eq!(kept.record_hash(), lock.hash());
    assert!(pruned.witness_section_bytes() < 256);
    assert_eq!(pruned.without_witnesses(), pruned);
}
