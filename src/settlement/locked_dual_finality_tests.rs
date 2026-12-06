use super::*;
use crate::settlement::locked_dual_finality_block::{
    check_header_succession, check_ldf_certificate, LaneTally, LdfCertificate, LdfHeaderFields,
};
use crate::settlement::universal_finality::FinalityReversibility;
use std::ops::Range;

const CHAIN: u64 = 7_001;

fn addr(byte: u8) -> Address {
    Address([byte; 32])
}

fn lane_set(lane: LocalLane, members: Range<u8>) -> LaneSet {
    LaneSet {
        lane,
        mechanism: lane.mechanism(),
        seats: members.map(addr).collect(),
    }
}

/// Eight seats in each lane, disjoint.
fn lanes() -> (LaneSet, LaneSet) {
    (
        lane_set(LocalLane::Signature, 1..9),
        lane_set(LocalLane::Work, 101..109),
    )
}

fn tally(lane: LocalLane, signed: Range<u32>) -> LaneTally {
    LaneTally {
        lane,
        chain_id: CHAIN,
        seats_total: 8,
        signed_seats: signed.collect(),
    }
}

/// Six of eight seats in each lane: exactly `floor(16/3) + 1`.
fn certificate() -> LdfCertificate {
    LdfCertificate {
        chain_id: CHAIN,
        checkpoint_height: 64,
        checkpoint_hash: [7; 32],
        signature_lane: Some(tally(LocalLane::Signature, 0..6)),
        work_lane: Some(tally(LocalLane::Work, 2..8)),
        lock_tip: Some([1; 32]),
        signature_commitment_root: Some([2; 32]),
    }
}

fn header(height: u64, ldf_root: u8, prev: u8, final_height: u64) -> LdfHeaderFields {
    LdfHeaderFields {
        height,
        ldf_root: [ldf_root; 32],
        prev_ldf_root: [prev; 32],
        final_height,
        finality_policy_id: Some(BASE_FINALITY_POLICY_ID),
    }
}

fn work_guarantee() -> FinalityGuarantee {
    FinalityGuarantee {
        reversibility: FinalityReversibility::ProbabilisticWork { confirmations: 6 },
        quantum_posture: QuantumClass::Hash,
        attestation: FINALITY_BINDS_ALL,
        slashable_backing: false,
        fault_tolerance_bps: 4_999,
    }
}

fn echo(domain_id: u32, kind: &ConsensusKind, members: &[u8], collateral: u128) -> EchoSource {
    EchoSource::internal(
        domain_id,
        kind,
        Some(members.iter().copied().map(addr).collect()),
        collateral,
        work_guarantee(),
    )
}

#[test]
fn an_honest_certificate_is_accepted() {
    assert_eq!(check_ldf_certificate(&certificate(), CHAIN), Ok(()));
}

#[test]
fn a_vote_or_attestation_under_another_chain_id_is_refused() {
    let mut cert = certificate();
    cert.chain_id = CHAIN + 1;
    assert_eq!(
        check_ldf_certificate(&cert, CHAIN),
        Err(LdfError::ChainIdMismatch {
            expected: CHAIN,
            found: CHAIN + 1
        })
    );

    for lane in [LocalLane::Signature, LocalLane::Work] {
        let mut cert = certificate();
        let slot = match lane {
            LocalLane::Signature => cert.signature_lane.as_mut(),
            LocalLane::Work => cert.work_lane.as_mut(),
        };
        if let Some(t) = slot {
            t.chain_id = CHAIN + 2;
        }
        assert_eq!(
            check_ldf_certificate(&cert, CHAIN),
            Err(LdfError::ChainIdMismatch {
                expected: CHAIN,
                found: CHAIN + 2
            }),
            "{lane:?} tally signed under another chain"
        );
    }
}

#[test]
fn a_certificate_without_either_mutual_lock_field_is_refused() {
    let mut cert = certificate();
    cert.lock_tip = None;
    assert_eq!(
        check_ldf_certificate(&cert, CHAIN),
        Err(LdfError::MutualLockMissing {
            lane: LocalLane::Signature
        })
    );

    let mut cert = certificate();
    cert.signature_commitment_root = None;
    assert_eq!(
        check_ldf_certificate(&cert, CHAIN),
        Err(LdfError::MutualLockMissing {
            lane: LocalLane::Work
        })
    );
}

#[test]
fn a_single_lane_certificate_is_refused() {
    let mut only_a = certificate();
    only_a.work_lane = None;
    assert_eq!(
        check_ldf_certificate(&only_a, CHAIN),
        Err(LdfError::LaneMissing {
            lane: LocalLane::Work
        })
    );

    let mut only_b = certificate();
    only_b.signature_lane = None;
    assert_eq!(
        check_ldf_certificate(&only_b, CHAIN),
        Err(LdfError::LaneMissing {
            lane: LocalLane::Signature
        })
    );

    // Both tallies present, but lane B one seat short: only A has a quorum.
    let mut a_quorum_only = certificate();
    a_quorum_only.work_lane = Some(tally(LocalLane::Work, 0..5));
    assert_eq!(
        check_ldf_certificate(&a_quorum_only, CHAIN),
        Err(LdfError::BelowQuorum {
            lane: LocalLane::Work,
            signed: 5,
            needed: 6
        })
    );

    let mut b_quorum_only = certificate();
    b_quorum_only.signature_lane = Some(tally(LocalLane::Signature, 0..5));
    assert_eq!(
        check_ldf_certificate(&b_quorum_only, CHAIN),
        Err(LdfError::BelowQuorum {
            lane: LocalLane::Signature,
            signed: 5,
            needed: 6
        })
    );

    // Lane A's tally offered twice, once in each slot: still one lane.
    let mut a_twice = certificate();
    a_twice.work_lane = Some(tally(LocalLane::Signature, 0..6));
    assert_eq!(
        check_ldf_certificate(&a_twice, CHAIN),
        Err(LdfError::LaneSlotMismatch {
            expected: LocalLane::Work,
            found: LocalLane::Signature
        })
    );
}

#[test]
fn a_tally_with_repeated_or_foreign_seats_is_refused() {
    for signed in [
        vec![0, 1, 2, 3, 4, 4, 5],
        vec![0, 1, 2, 3, 5, 4],
        vec![0, 1, 2, 3, 4, 8],
    ] {
        let mut cert = certificate();
        cert.signature_lane = Some(LaneTally {
            signed_seats: signed.clone(),
            ..tally(LocalLane::Signature, 0..0)
        });
        assert_eq!(
            check_ldf_certificate(&cert, CHAIN),
            Err(LdfError::MalformedTally {
                lane: LocalLane::Signature
            }),
            "{signed:?}"
        );
    }
}

#[test]
fn seat_quorum_is_two_thirds_floored_plus_one() {
    let reference = |seats: u32| (2 * u64::from(seats)) / 3 + 1;
    for seats in 0..=3_000 {
        assert_eq!(u64::from(seat_quorum(seats)), reference(seats), "{seats}");
    }
    assert_eq!(u64::from(seat_quorum(u32::MAX)), reference(u32::MAX));
    assert_eq!(seat_quorum(8), 6);
}

#[test]
fn an_address_seated_in_both_lanes_is_refused() {
    let (a, mut b) = lanes();
    b.seats.push(addr(3));
    assert_eq!(
        check_lane_independence(&a, &b),
        Err(LdfError::AddressInBothLanes { address: addr(3) })
    );
    assert_eq!(
        CoFinality::derive(&a, &b, 1, &[]),
        Err(LdfError::AddressInBothLanes { address: addr(3) })
    );
}

#[test]
fn two_keys_of_one_validator_set_are_one_lane() {
    // Today's pair: BLS and ML-DSA over the same validator set.
    let a = lane_set(LocalLane::Signature, 1..9);
    let pair = LaneSet {
        lane: LocalLane::Work,
        mechanism: LaneMechanism::MlDsa,
        seats: a.seats.clone(),
    };
    assert_eq!(
        check_lane_independence(&a, &pair),
        Err(LdfError::SingleLane)
    );
    assert_eq!(
        CoFinality::derive(&a, &pair, 1, &[]),
        Err(LdfError::SingleLane)
    );

    // Disjoint members are still not lane B unless they sign with its mechanism.
    let (a, mut b) = lanes();
    b.mechanism = LaneMechanism::MlDsa;
    assert_eq!(
        check_lane_independence(&a, &b),
        Err(LdfError::MechanismMismatch {
            lane: LocalLane::Work,
            found: LaneMechanism::MlDsa
        })
    );

    let (a, b) = lanes();
    assert_eq!(check_lane_independence(&a, &b), Ok(()));
    assert_eq!(
        check_lane_independence(&b, &a),
        Err(LdfError::LaneSlotMismatch {
            expected: LocalLane::Signature,
            found: LocalLane::Work
        })
    );
}

#[test]
fn a_header_whose_final_height_goes_back_is_refused() {
    let previous = header(100, 9, 8, 64);
    assert_eq!(
        check_header_succession(&previous, &header(101, 10, 9, 64)),
        Ok(())
    );
    assert_eq!(
        check_header_succession(&previous, &header(101, 10, 9, 96)),
        Ok(())
    );
    assert_eq!(
        check_header_succession(&previous, &header(101, 10, 9, 63)),
        Err(LdfError::FinalHeightRegressed {
            previous: 64,
            found: 63
        })
    );
    assert_eq!(
        check_header_succession(&previous, &header(101, 10, 9, 101)),
        Err(LdfError::FinalHeightAhead {
            height: 101,
            final_height: 101
        })
    );
    assert_eq!(
        check_header_succession(&previous, &header(102, 10, 9, 64)),
        Err(LdfError::HeightNotSuccessor {
            previous: 100,
            found: 102
        })
    );
}

#[test]
fn a_header_whose_prev_ldf_root_does_not_chain_is_refused() {
    let previous = header(100, 9, 8, 64);
    assert_eq!(
        check_header_succession(&previous, &header(101, 10, 8, 64)),
        Err(LdfError::PrevLdfRootMismatch)
    );
}

#[test]
fn a_header_without_a_known_finality_policy_is_refused() {
    let previous = header(100, 9, 8, 64);
    let mut next = header(101, 10, 9, 64);
    next.finality_policy_id = None;
    assert_eq!(
        check_header_succession(&previous, &next),
        Err(LdfError::PolicyMissing)
    );
    for id in [0, 3, u32::MAX] {
        next.finality_policy_id = Some(id);
        assert_eq!(
            check_header_succession(&previous, &next),
            Err(LdfError::PolicyUnknown { id })
        );
    }
    next.finality_policy_id = Some(2);
    assert_eq!(check_header_succession(&previous, &next), Ok(()));
}

#[test]
fn every_header_finality_field_moves_the_digest_and_absent_is_not_zero() {
    let base = header(101, 10, 9, 64);
    let digest = base.digest();
    let variants = [
        LdfHeaderFields {
            height: 102,
            ..base
        },
        LdfHeaderFields {
            ldf_root: [11; 32],
            ..base
        },
        LdfHeaderFields {
            prev_ldf_root: [12; 32],
            ..base
        },
        LdfHeaderFields {
            final_height: 65,
            ..base
        },
        LdfHeaderFields {
            finality_policy_id: Some(2),
            ..base
        },
        LdfHeaderFields {
            finality_policy_id: None,
            ..base
        },
    ];
    for variant in variants {
        assert_ne!(variant.digest(), digest, "{variant:?}");
    }
    let absent = LdfHeaderFields {
        finality_policy_id: None,
        ..base
    };
    let zero = LdfHeaderFields {
        finality_policy_id: Some(0),
        ..base
    };
    assert_ne!(absent.digest(), zero.digest());
}

#[test]
fn the_certificate_root_binds_every_field_and_absent_is_not_zero() {
    let cert = certificate();
    let root = cert.ldf_root();
    let mut changed = Vec::new();
    let mut c = cert.clone();
    c.chain_id += 1;
    changed.push(c);
    let mut c = cert.clone();
    c.checkpoint_height += 1;
    changed.push(c);
    let mut c = cert.clone();
    c.checkpoint_hash[0] ^= 1;
    changed.push(c);
    let mut c = cert.clone();
    c.signature_lane = Some(tally(LocalLane::Signature, 1..7));
    changed.push(c);
    let mut c = cert.clone();
    c.work_lane = None;
    changed.push(c);
    let mut c = cert.clone();
    c.lock_tip = None;
    changed.push(c);
    let mut c = cert.clone();
    c.signature_commitment_root = Some([0; 32]);
    changed.push(c);
    for c in &changed {
        assert_ne!(c.ldf_root(), root, "{c:?}");
    }
    let mut zero = cert.clone();
    zero.lock_tip = Some([0; 32]);
    let mut absent = cert;
    absent.lock_tip = None;
    assert_ne!(zero.ldf_root(), absent.ldf_root());
}

#[test]
fn echoes_with_intersecting_members_share_a_group_and_one_collateral() {
    let (a, b) = lanes();
    let base = 9_000;

    // Two proof-of-work domains whose registered keys intersect at 201.
    let joined = [
        echo(10, &ConsensusKind::PoW, &[200, 201], 1_000),
        echo(11, &ConsensusKind::PoW, &[201, 202], 400),
    ];
    let groups = derive_echo_groups(&a, &b, &joined).unwrap();
    assert_eq!(groups[&10], groups[&11]);
    assert_eq!(groups[&10], 1);
    let record = CoFinality::derive(&a, &b, base, &joined).unwrap();
    assert_eq!(record.independent_confirmations(), 3);
    assert_eq!(record.grade, FinalityGrade::DualFamily);
    assert_eq!(
        record.absolute_break.join,
        JoinWork {
            work: base + 400,
            population: 2
        }
    );

    // The same two domains with disjoint keys: two groups, two collaterals.
    let apart = [
        echo(10, &ConsensusKind::PoW, &[200, 201], 1_000),
        echo(11, &ConsensusKind::PoW, &[202, 203], 400),
    ];
    let record = CoFinality::derive(&a, &b, base, &apart).unwrap();
    assert_eq!(record.independent_confirmations(), 4);
    assert_eq!(
        record.absolute_break.join,
        JoinWork {
            work: base + 1_400,
            population: 3
        }
    );
}

#[test]
fn an_echo_sharing_a_lane_member_or_with_underivable_members_adds_nothing() {
    let (a, b) = lanes();
    let shares_a_lane = [echo(10, &ConsensusKind::PoW, &[104, 250], 1_000)];
    let record = CoFinality::derive(&a, &b, 5, &shares_a_lane).unwrap();
    assert_eq!(record.legs[2].group, LOCAL_LANE_GROUP);
    assert_eq!(record.grade, FinalityGrade::Dual);
    assert_eq!(record.independent_confirmations(), 2);
    assert_eq!(
        record.absolute_break.join,
        JoinWork {
            work: 5,
            population: 1
        }
    );

    let unknown = [EchoSource::internal(
        10,
        &ConsensusKind::PoW,
        None,
        1_000,
        work_guarantee(),
    )];
    let record = CoFinality::derive(&a, &b, 5, &unknown).unwrap();
    assert_eq!(record.legs[2].group, LOCAL_LANE_GROUP);
    assert_eq!(record.grade, FinalityGrade::Dual);
    assert_eq!(record.absolute_break.join.work, 5);

    let custom = [echo(10, &ConsensusKind::Custom("x".into()), &[250], 1_000)];
    let record = CoFinality::derive(&a, &b, 5, &custom).unwrap();
    assert_eq!(record.legs[2].family, ConsensusFamily::Underivable);
    assert_eq!(record.grade, FinalityGrade::Dual);
}

#[test]
fn an_echo_from_the_lanes_own_family_raises_no_family_grade() {
    let (a, b) = lanes();
    let stake = [echo(10, &ConsensusKind::PoS, &[250], 1_000)];
    let record = CoFinality::derive(&a, &b, 5, &stake).unwrap();
    assert_eq!(record.independent_confirmations(), 3);
    assert_eq!(record.grade, FinalityGrade::Dual);

    // A group mixing a stake domain and a work domain is not a different family.
    let mixed = [
        echo(10, &ConsensusKind::PoS, &[250, 251], 1_000),
        echo(11, &ConsensusKind::PoW, &[251], 1_000),
    ];
    let record = CoFinality::derive(&a, &b, 5, &mixed).unwrap();
    assert_eq!(record.grade, FinalityGrade::Dual);

    let authority = [echo(10, &ConsensusKind::PoA, &[250], 1_000)];
    let record = CoFinality::derive(&a, &b, 5, &authority).unwrap();
    assert_eq!(record.grade, FinalityGrade::DualFamily);
}

#[test]
fn group_numbering_does_not_depend_on_input_order() {
    let (a, b) = lanes();
    let echoes = [
        echo(30, &ConsensusKind::PoW, &[230], 3),
        echo(10, &ConsensusKind::PoW, &[210], 1),
        echo(20, &ConsensusKind::PoW, &[220, 230], 2),
    ];
    let mut reversed = echoes.clone();
    reversed.reverse();
    let forward = CoFinality::derive(&a, &b, 0, &echoes).unwrap();
    let backward = CoFinality::derive(&a, &b, 0, &reversed).unwrap();
    assert_eq!(forward, backward);
    assert_eq!(forward.digest(), backward.digest());
    let groups = derive_echo_groups(&a, &b, &echoes).unwrap();
    assert_eq!(groups[&10], 1);
    assert_eq!(groups[&20], 2);
    assert_eq!(groups[&30], 2);
}

#[test]
fn a_repeated_echo_domain_and_too_many_echoes_are_refused() {
    let (a, b) = lanes();
    let twice = [
        echo(10, &ConsensusKind::PoW, &[200], 1),
        echo(10, &ConsensusKind::PoA, &[201], 1),
    ];
    assert_eq!(
        derive_echo_groups(&a, &b, &twice),
        Err(LdfError::DuplicateEcho { domain_id: 10 })
    );
    let many: Vec<EchoSource> = (0..=u32::try_from(MAX_ECHOES).unwrap())
        .map(|id| echo(id, &ConsensusKind::PoW, &[200], 1))
        .collect();
    assert_eq!(
        derive_echo_groups(&a, &b, &many),
        Err(LdfError::TooManyEchoes)
    );
}

#[test]
fn the_grade_never_moves_the_guarantee() {
    let (a, b) = lanes();
    let lanes_meet = lane_guarantee(LocalLane::Signature).meet(&lane_guarantee(LocalLane::Work));
    let bare = CoFinality::derive(&a, &b, 1, &[]).unwrap();
    let echoed = CoFinality::derive(
        &a,
        &b,
        1,
        &[
            echo(10, &ConsensusKind::PoW, &[200], 1),
            echo(11, &ConsensusKind::PoA, &[201], 1),
        ],
    )
    .unwrap();
    assert_eq!(bare.grade, FinalityGrade::Dual);
    assert_eq!(echoed.grade, FinalityGrade::DualFamily);
    for record in [&bare, &echoed] {
        let guarantee = record.guarantee().unwrap();
        assert_eq!(guarantee, lanes_meet);
        assert_eq!(guarantee.fault_tolerance_bps, 3_333);
        // The weakest lane's posture, not the strongest: BLS is classical.
        assert_eq!(guarantee.quantum_posture, QuantumClass::Classical);
    }
}

#[test]
fn a_derived_record_validates_and_a_tampered_one_does_not() {
    let (a, b) = lanes();
    let record = CoFinality::derive(
        &a,
        &b,
        1,
        &[
            echo(10, &ConsensusKind::PoW, &[200], 1),
            echo(11, &ConsensusKind::PoS, &[201], 1),
        ],
    )
    .unwrap();
    assert_eq!(record.validate(), Ok(()));

    let mut tampered = Vec::new();
    let mut r = record.clone();
    r.grade = FinalityGrade::TripleFamily;
    tampered.push(r);
    let mut r = record.clone();
    r.legs.swap(0, 1);
    tampered.push(r);
    let mut r = record.clone();
    r.legs.swap(2, 3);
    tampered.push(r);
    let mut r = record.clone();
    r.legs[3].group = 5;
    tampered.push(r);
    let mut r = record.clone();
    r.legs[0].guarantee.fault_tolerance_bps = 6_666;
    tampered.push(r);
    let mut r = record.clone();
    r.absolute_break.join.population = 9;
    tampered.push(r);
    let mut r = record.clone();
    r.absolute_break.lanes_to_double_sign = 1;
    tampered.push(r);
    let mut r = record.clone();
    r.legs.truncate(1);
    tampered.push(r);
    for r in &tampered {
        assert_eq!(r.validate(), Err(LdfError::MalformedCoFinality), "{r:?}");
        assert_ne!(r.digest(), record.digest());
    }
}

#[test]
fn the_policy_table_holds_the_base_policy_and_refuses_unknown_ids() {
    assert_eq!(
        finality_policy(BASE_FINALITY_POLICY_ID).map(|p| p.min_grade),
        Some(FinalityGrade::Dual)
    );
    assert_eq!(check_policy(1, FinalityGrade::Dual), Ok(()));
    assert_eq!(check_policy(1, FinalityGrade::DualFamily), Ok(()));
    assert_eq!(
        check_policy(2, FinalityGrade::Dual),
        Err(LdfError::GradeBelowPolicy {
            id: 2,
            grade: FinalityGrade::Dual
        })
    );
    assert_eq!(check_policy(2, FinalityGrade::DualFamily), Ok(()));
    // Three confirmations from one family do not meet a policy that asks for another family.
    assert!(check_policy(2, FinalityGrade::Triple).is_err());
    assert_eq!(check_policy(2, FinalityGrade::TripleFamily), Ok(()));
    assert_eq!(
        check_policy(3, FinalityGrade::TripleFamily),
        Err(LdfError::PolicyUnknown { id: 3 })
    );
    let ids: Vec<u32> = GENESIS_FINALITY_POLICIES.iter().map(|p| p.id).collect();
    assert_eq!(ids, vec![1, 2]);
}

#[test]
fn grade_discriminants_match_the_published_read_surface() {
    let standard = include_str!("../../docs/standards/04-ibudlum-finality.md");
    assert!(standard.contains("| 0 | `None` |"));
    for grade in [
        FinalityGrade::Dual,
        FinalityGrade::DualFamily,
        FinalityGrade::Triple,
        FinalityGrade::TripleFamily,
    ] {
        let row = format!("| {} | `{grade:?}` |", grade.discriminant());
        assert!(standard.contains(&row), "standard 4 lacks {row}");
    }
}
