//! End-to-end tests of locked dual finality. Whole checkpoints are built
//! with real BPQS-2 and LMS keys on small test parameters (a BPQS-2 tree of
//! height 7, an LMS tree of height 5).
//!
//! WIRING: the fixtures are `pub(crate)` for the recovery tests of
//! `src/domain/pq_canonical.rs`; the rest is reached by the tests below.

use std::collections::BTreeMap;

use budlum_bpqs::{EraKey, MemoryStore, Profile, Signer};

use super::attest::DoubleAttestationEvidence;
use super::cert::{
    indices, sample_indices, EvidenceField, LdfCertificate, SampledOpening, SigningMember, WorkSeat,
};
use super::commit_tree;
use super::deep_lock::{
    bridge, is_deep_lock_height, BridgeOutcome, DeepLockRecord, LightClient, SigningSnapshotMember,
    WorkSnapshotSeat,
};
use super::evidence_mode::{
    EpochRecordStatus, EvidenceModeMachine, LdfEvidenceMode, ModeTrigger, ProvenConditions,
};
use super::fork_choice::{choose, BranchTip};
use super::grade::{
    derive_grade, CoFinality, EchoLeg, EchoRules, FinalityGrade, LegFamily, VerifierClass,
};
use super::keys::{ConsensusKey, KeyRegistry};
use super::lock::{
    apply_catch_up, check_header_lock, check_parent_lock_fields, may_vote_on, proposal_attempt,
    sealed_digest, verify_lock, BlockLock, DoubleLockEvidence, HeaderLdfFields, HeaderLockContext,
    LaneFlags, LockContext, LockState, NextLaneSets, ParentLockFields,
};
use super::params::{quorum, LaneParam, LaneParams};
use super::slashing::{OffenceKind, SlashQueue};
use super::vote::{vote_commitment, VoteOpening, VotePhase};
use super::witness::{BlobStore, EpochBlob, OpeningStore};
use super::work_lane::{
    draw_committee, opening_seats, rank_candidates, split_work_reward, work_next_link,
    work_reveal_matches, CreditTask, Lane, LaneRegistry, WorkValidator,
};
use super::LdfError;
use crate::consensus::poh::{ladder_seed, run_ladder, LadderParams};
use crate::crypto::ctx;
use crate::crypto::lms::counter::CounterState;
use crate::crypto::lms::params::{LmsType, OtsType};
use crate::crypto::lms::tree::{PrivateKey as LmsPrivateKey, PublicKey as LmsPublicKey};

pub(crate) const CHAIN: u64 = 7;
const WEIGHT: u64 = 10;
const LOCK_TIP: [u8; 32] = [9; 32];

fn profile() -> Profile {
    Profile::test_only(7).expect("test profile")
}

pub(crate) struct SigningValidator {
    id: [u8; 32],
    key: ConsensusKey,
    signer: Signer<MemoryStore>,
}

pub(crate) fn signing_validator(n: u8, era: u32, era_start: u64) -> SigningValidator {
    let era_key = EraKey::generate(profile(), &[n; 32], era);
    let pk = era_key.public_key();
    let signer = Signer::open(era_key, MemoryStore::default(), None).expect("open signer");
    SigningValidator {
        id: [n; 32],
        key: ConsensusKey::new(profile(), pk, era, era_start),
        signer,
    }
}

pub(crate) struct WorkMember {
    id: [u8; 32],
    sk: LmsPrivateKey,
    pub(crate) pk: LmsPublicKey,
}

pub(crate) fn work_member(n: u8) -> WorkMember {
    let mut i = [0u8; 16];
    i[0] = n;
    let sk = LmsPrivateKey::generate(LmsType::H5, OtsType::W8, i, &[n.wrapping_add(100); 32]);
    let pk = sk.public_key();
    WorkMember {
        id: [n.wrapping_add(100); 32],
        sk,
        pk,
    }
}

pub(crate) fn members(set: &[SigningValidator]) -> Vec<SigningMember> {
    set.iter()
        .map(|v| SigningMember {
            weight: WEIGHT,
            key: v.key.voter_key().expect("voter key"),
        })
        .collect()
}

pub(crate) fn seats(committee: &[WorkMember]) -> Vec<WorkSeat> {
    committee
        .iter()
        .enumerate()
        .map(|(i, m)| WorkSeat {
            validator: u32::try_from(i).expect("seat"),
            key: m.pk,
        })
        .collect()
}

fn bitmap(signers: &[u32]) -> Vec<u8> {
    let mut b = vec![0u8; 1];
    for i in signers {
        b[(*i / 8) as usize] |= 1 << (i % 8);
    }
    b
}

/// Build a certificate for `height` signed by `signers` (signing-lane set
/// indices) and attested by `attesters` (committee seats).
pub(crate) fn certify(
    set: &mut [SigningValidator],
    committee: &mut [WorkMember],
    signers: &[u32],
    attesters: &[u32],
    height: u64,
    deep_lock: bool,
) -> (LdfCertificate, BTreeMap<u32, VoteOpening>) {
    let mut cert = LdfCertificate {
        chain_id: CHAIN,
        epoch: height / 2,
        checkpoint_height: height,
        checkpoint_hash: [u8::try_from(height).expect("small height"); 32],
        checkpoint_header_shake: [1; 32],
        checkpoint_header_sha: [2; 32],
        lock_tip: LOCK_TIP,
        signing_set_hash: [3; 32],
        work_set_hash: [4; 32],
        next_lane_set_roots: None,
        vote_commit_root: [0; 32],
        ldf_bitmap: bitmap(signers),
        verified_kinds: BTreeMap::new(),
        bls_bitmap: None,
        attestations: Vec::new(),
        evidence: EvidenceField::None,
        deep_lock,
    };
    let mut openings = BTreeMap::new();
    let mut commits = Vec::new();
    for i in signers {
        let v = &mut set[*i as usize];
        let key = v.key.voter_key().expect("voter key");
        let message = cert.vote_message(*i);
        let digest = message.digest();
        let leaf = key.vote_leaf(VotePhase::Precommit, height).expect("leaf");
        let sig = v
            .signer
            .sign(leaf, ctx::LDF_VOTE_V1, &digest)
            .expect("sign")
            .to_bytes();
        commits.push((
            *i,
            vote_commitment(&key.pk.pk_root, key.era, leaf, &digest, &sig),
        ));
        openings.insert(
            *i,
            VoteOpening {
                epoch: cert.epoch,
                checkpoint_height: height,
                voter: *i,
                phase: VotePhase::Precommit,
                signature: sig,
            },
        );
    }
    let set_size = u32::try_from(set.len()).expect("set size");
    cert.vote_commit_root = commit_tree::root(set_size, &commits);
    let weight = WEIGHT * signers.len() as u64;
    for s in attesters {
        let m = &mut committee[*s as usize];
        let message = cert.attestation_message(weight, LOCK_TIP);
        let q = m.sk.next_q();
        let signature = m.sk.sign_at(q, &message.digest()).expect("lms sign");
        cert.attestations.push(super::attest::WorkAttestation {
            message,
            seat: *s,
            signature,
        });
    }
    (cert, openings)
}

pub(crate) fn four_and_four() -> (Vec<SigningValidator>, Vec<WorkMember>) {
    (
        (0..4).map(|n| signing_validator(n, 0, 0)).collect(),
        (0..4).map(work_member).collect(),
    )
}

#[test]
fn a_checkpoint_is_final_with_both_lanes_at_quorum() {
    let (mut set, mut committee) = four_and_four();
    assert_eq!(quorum(40), 27);
    assert_eq!(quorum(4), 3);
    let (cert, openings) = certify(&mut set, &mut committee, &[0, 1, 2], &[0, 1, 3], 10, false);
    let counters = cert
        .verify_structure(CHAIN, &members(&set), &seats(&committee), false)
        .expect("both lanes at quorum");
    assert_eq!(counters.keys().copied().collect::<Vec<_>>(), vec![0, 1, 3]);
    cert.verify_openings(&members(&set), &openings)
        .expect("D1 openings");

    // D2: a sample of openings with their tree paths.
    let sample = d2_sample(&set, &cert, &openings, &[5; 32], 2);
    assert_eq!(sample.len(), 2);
    cert.verify_sample(&members(&set), &sample)
        .expect("D2 sample");
}

#[test]
fn neither_lane_alone_finalises_and_both_quorums_bind() {
    let (mut set, mut committee) = four_and_four();
    let m = members(&set);

    let (below_a, _) = certify(&mut set, &mut committee, &[0, 1], &[0, 1, 2], 10, false);
    assert_eq!(
        below_a.verify_structure(CHAIN, &m, &seats(&committee), false),
        Err(LdfError::Cert("signing lane below its quorum"))
    );

    let (below_b, _) = certify(&mut set, &mut committee, &[0, 1, 2], &[0, 1], 12, false);
    assert_eq!(
        below_b.verify_structure(CHAIN, &m, &seats(&committee), false),
        Err(LdfError::Cert("work lane below its quorum"))
    );

    let (mut signing_only, _) = certify(&mut set, &mut committee, &[0, 1, 2, 3], &[0], 14, false);
    signing_only.attestations.clear();
    assert_eq!(
        signing_only.verify_structure(CHAIN, &m, &seats(&committee), false),
        Err(LdfError::Cert("a single-lane certificate is never valid"))
    );

    let (mut work_only, _) = certify(&mut set, &mut committee, &[0], &[0, 1, 2, 3], 16, false);
    work_only.ldf_bitmap = vec![0];
    assert_eq!(
        work_only.verify_structure(CHAIN, &m, &seats(&committee), false),
        Err(LdfError::Cert("a single-lane certificate is never valid"))
    );

    let (mut no_tip, _) = certify(&mut set, &mut committee, &[0, 1, 2], &[0, 1, 2], 18, false);
    no_tip.lock_tip = [0; 32];
    assert!(no_tip
        .verify_structure(CHAIN, &m, &seats(&committee), false)
        .is_err());
    assert!(no_tip
        .verify_structure(CHAIN + 1, &m, &seats(&committee), false)
        .is_err());
}

#[test]
fn attestations_bind_the_signing_lane_state_and_openings_bind_the_root() {
    let (mut set, mut committee) = four_and_four();
    let m = members(&set);
    let (cert, openings) = certify(&mut set, &mut committee, &[0, 1, 2], &[0, 1, 2], 10, false);

    // Adding a signer after the attestations changes the state they named.
    let mut widened = cert.clone();
    widened.ldf_bitmap = bitmap(&[0, 1, 2, 3]);
    assert_eq!(
        widened.verify_structure(CHAIN, &m, &seats(&committee), false),
        Err(LdfError::Cert(
            "an attestation names another signing-lane state"
        ))
    );

    // One seat counted twice.
    let mut doubled = cert.clone();
    let first = doubled.attestations[0].clone();
    doubled.attestations.push(first);
    assert_eq!(
        doubled.verify_structure(CHAIN, &m, &seats(&committee), false),
        Err(LdfError::Cert("one seat attests twice in a certificate"))
    );

    // A missing or flipped opening fails D1.
    let mut missing = openings.clone();
    missing.remove(&1);
    assert!(cert.verify_openings(&m, &missing).is_err());
    let mut flipped = openings.clone();
    if let Some(o) = flipped.get_mut(&2) {
        o.signature[100] ^= 1;
    }
    assert!(cert.verify_openings(&m, &flipped).is_err());
}

#[test]
fn with_bls_enabled_the_ldf_bitmap_is_a_subset_of_the_bls_bitmap() {
    let (mut set, mut committee) = four_and_four();
    let m = members(&set);
    let (mut cert, _) = certify(&mut set, &mut committee, &[0, 1, 2], &[0, 1, 2], 10, false);
    assert_eq!(
        cert.verify_structure(CHAIN, &m, &seats(&committee), true),
        Err(LdfError::Cert(
            "BLS is enabled and the BLS bitmap is missing"
        ))
    );
    cert.bls_bitmap = Some(bitmap(&[0, 1, 3]));
    assert_eq!(
        cert.verify_structure(CHAIN, &m, &seats(&committee), true),
        Err(LdfError::Cert(
            "LDF bitmap is not a subset of the BLS bitmap"
        ))
    );
    cert.bls_bitmap = Some(bitmap(&[0, 1, 2, 3]));
    assert!(cert
        .verify_structure(CHAIN, &m, &seats(&committee), true)
        .is_ok());
}

#[test]
fn a_second_attestation_is_evidence_only_for_another_checkpoint_hash() {
    let (mut set, mut committee) = four_and_four();
    let (a, _) = certify(&mut set, &mut committee, &[0, 1, 2], &[0], 10, false);
    let (mut b, _) = certify(&mut set, &mut committee, &[0, 1, 2], &[0], 10, false);
    let same = DoubleAttestationEvidence {
        a: a.attestations[0].clone(),
        b: b.attestations[0].clone(),
    };
    assert!(matches!(
        same.check(&committee[0].pk),
        Err(LdfError::NotEvidence(_))
    ));

    b.checkpoint_hash = [0xEE; 32];
    let message = b.attestation_message(30, LOCK_TIP);
    let q = committee[0].sk.next_q();
    let signature = committee[0].sk.sign_at(q, &message.digest()).expect("sign");
    let conflicting = DoubleAttestationEvidence {
        a: a.attestations[0].clone(),
        b: super::attest::WorkAttestation {
            message,
            seat: 0,
            signature,
        },
    };
    assert_eq!(conflicting.check(&committee[0].pk), Ok(0));
}

pub(crate) fn small_ladder() -> LadderParams {
    LadderParams {
        ticks: 1 << 16,
        checkpoints: 16,
    }
}

/// A D2 sample of `count` openings of `cert`, drawn with `seed`, each with
/// its vote commitment and tree path.
pub(crate) fn d2_sample(
    set: &[SigningValidator],
    cert: &LdfCertificate,
    openings: &BTreeMap<u32, VoteOpening>,
    seed: &[u8; 32],
    count: usize,
) -> Vec<SampledOpening> {
    let commits: Vec<(u32, [u8; 32])> = indices(&cert.ldf_bitmap)
        .into_iter()
        .map(|i| {
            let member = set.get(i as usize).expect("signer in the set");
            let key = member.key.voter_key().expect("key");
            let leaf = key
                .vote_leaf(VotePhase::Precommit, cert.checkpoint_height)
                .expect("leaf");
            let digest = cert.vote_message(i).digest();
            let opening = openings.get(&i).expect("opening");
            (
                i,
                vote_commitment(&key.pk.pk_root, key.era, leaf, &digest, &opening.signature),
            )
        })
        .collect();
    let set_size = u32::try_from(set.len()).expect("small set");
    sample_indices(&cert.ldf_bitmap, seed, count)
        .into_iter()
        .map(|i| SampledOpening {
            index: i,
            commit: commits.iter().find(|(j, _)| *j == i).expect("commit").1,
            opening: openings.get(&i).expect("opening").clone(),
            path: commit_tree::path(set_size, &commits, i),
        })
        .collect()
}

pub(crate) fn lock_for(
    member: &mut WorkMember,
    signer: u32,
    rank: u8,
    header: &[u8],
    parent: crate::consensus::poh::LadderTip,
) -> BlockLock {
    let commit = [3u8; 32];
    let sealed = sealed_digest(header, &commit);
    let ladder = run_ladder(&small_ladder(), parent, sealed).expect("ladder");
    let mut lock = BlockLock {
        chain_id: CHAIN,
        height: 5,
        round: 0,
        rank,
        block_hash: [5; 32],
        sealed_digest: sealed,
        catch_up_from: None,
        ladder,
        signer,
        signature: Vec::new(),
    };
    let q = member.sk.next_q();
    lock.signature = member.sk.sign_at(q, &lock.message()).expect("lms sign");
    lock
}

#[test]
fn a_block_lock_verifies_its_rank_seal_ladder_and_signature() {
    let mut leader = work_member(2);
    let parent = ladder_seed(CHAIN, &[0; 32]);
    let header = b"header bytes of block 5".to_vec();
    let lock = lock_for(&mut leader, 2, 0, &header, parent);
    let ranked = [2u32, 0, 1];
    let ctx_ = LockContext {
        chain_id: CHAIN,
        ladder: small_ladder(),
        parent_tip: parent,
        header_bytes: &header,
        proposal_commit: [3; 32],
        block_hash: [5; 32],
        signer_key: &leader.pk,
        ranked_candidates: &ranked,
        max_ranks: 3,
    };
    verify_lock(&lock, &ctx_).expect("valid lock");

    let mut wrong_rank = lock.clone();
    wrong_rank.rank = 1;
    assert_eq!(
        verify_lock(&wrong_rank, &ctx_),
        Err(LdfError::Lock("signer is not the candidate of this rank"))
    );
    let mut wrong_block = lock.clone();
    wrong_block.block_hash = [6; 32];
    assert!(verify_lock(&wrong_block, &ctx_).is_err());
    let mut wrong_ladder = lock.clone();
    wrong_ladder.ladder.end.value[0] ^= 1;
    assert!(matches!(
        verify_lock(&wrong_ladder, &ctx_),
        Err(LdfError::Ladder(_))
    ));
    let other_header = ParentLockFields {
        parent_lock_hash: lock.digest(),
        ladder_index: lock.tip().index,
        ladder_value: lock.tip().value,
        lane_flags: LaneFlags(0),
    };
    assert_eq!(
        check_parent_lock_fields(&other_header, Some(&lock), 0, 2),
        Ok(())
    );
    let provisional = ParentLockFields {
        parent_lock_hash: [0; 32],
        ladder_index: 0,
        ladder_value: [0; 32],
        lane_flags: LaneFlags(LaneFlags::PROVISIONAL),
    };
    assert!(check_parent_lock_fields(&provisional, None, 1, 2).is_err());
    assert_eq!(check_parent_lock_fields(&provisional, None, 2, 2), Ok(()));

    // Two locks for one (height, round) over different seals: evidence.
    let second = lock_for(&mut leader, 2, 0, b"another header", parent);
    let evidence = DoubleLockEvidence {
        a: lock.clone(),
        b: second,
    };
    assert_eq!(evidence.check(&leader.pk), Ok(2));
    let not_evidence = DoubleLockEvidence {
        a: lock.clone(),
        b: lock,
    };
    assert!(matches!(
        not_evidence.check(&leader.pk),
        Err(LdfError::NotEvidence(_))
    ));
}

#[test]
fn the_header_lock_rule_binds_the_body_lock_to_the_parent() {
    let mut leader = work_member(1);
    let parent_tip = ladder_seed(CHAIN, &[0; 32]);
    let lock = lock_for(&mut leader, 1, 0, b"header of block 5", parent_tip);
    let ctx_ = HeaderLockContext {
        chain_id: CHAIN,
        parent_height: 5,
        parent_hash: [5; 32],
        round: 0,
        provisional_min_round: 2,
        checkpoint: false,
        required: false,
    };
    let locked = HeaderLdfFields {
        proposal_commit: [9; 32],
        parent: ParentLockFields {
            parent_lock_hash: lock.digest(),
            ladder_index: lock.tip().index,
            ladder_value: lock.tip().value,
            lane_flags: LaneFlags(0),
        },
        next_sets: None,
    };
    // R5: the locked child binds the lock's digest and ladder tip.
    assert_eq!(check_header_lock(Some(&locked), Some(&lock), &ctx_), Ok(()));
    // Before the lanes run, a block may carry nothing; once required, not.
    assert_eq!(check_header_lock(None, None, &ctx_), Ok(()));
    let required = HeaderLockContext {
        required: true,
        ..ctx_
    };
    assert_eq!(
        check_header_lock(None, None, &required),
        Err(LdfError::Lock("the block carries no LDF fields"))
    );
    // A body lock the header does not bind is refused.
    assert_eq!(
        check_header_lock(None, Some(&lock), &ctx_),
        Err(LdfError::Lock(
            "a parent lock in the body needs the header's LDF fields"
        ))
    );
    // The lock must lock the parent: chain, height and hash.
    for wrong in [
        HeaderLockContext {
            parent_height: 4,
            ..ctx_
        },
        HeaderLockContext {
            parent_hash: [6; 32],
            ..ctx_
        },
    ] {
        assert_eq!(
            check_header_lock(Some(&locked), Some(&lock), &wrong),
            Err(LdfError::Lock("the body lock does not lock the parent"))
        );
    }
    assert_eq!(
        check_header_lock(
            Some(&locked),
            Some(&lock),
            &HeaderLockContext {
                chain_id: CHAIN + 1,
                ..ctx_
            }
        ),
        Err(LdfError::Lock("the parent lock is for another chain"))
    );
    let mut wrong_tip = locked;
    wrong_tip.parent.ladder_index += 1;
    assert_eq!(
        check_header_lock(Some(&wrong_tip), Some(&lock), &ctx_),
        Err(LdfError::Lock("ladder fields do not carry the lock's tip"))
    );
    // R6: a provisional child only from the provisional round on.
    let provisional = HeaderLdfFields {
        proposal_commit: [9; 32],
        parent: ParentLockFields {
            parent_lock_hash: [0; 32],
            ladder_index: 0,
            ladder_value: [0; 32],
            lane_flags: LaneFlags(LaneFlags::PROVISIONAL),
        },
        next_sets: None,
    };
    assert!(check_header_lock(Some(&provisional), None, &ctx_).is_err());
    let late = HeaderLockContext { round: 2, ..ctx_ };
    assert_eq!(check_header_lock(Some(&provisional), None, &late), Ok(()));
    // S8: the next lane sets ride only on a checkpoint block.
    let mut epoch_end = locked;
    epoch_end.next_sets = Some(NextLaneSets {
        next_validator_set_hash: [7; 32],
        next_lane_set_root: [8; 32],
    });
    assert_eq!(
        check_header_lock(Some(&epoch_end), Some(&lock), &ctx_),
        Err(LdfError::Lock(
            "the next lane sets ride only on a checkpoint block"
        ))
    );
    let checkpoint = HeaderLockContext {
        checkpoint: true,
        ..ctx_
    };
    assert_eq!(
        check_header_lock(Some(&epoch_end), Some(&lock), &checkpoint),
        Ok(())
    );
    // The canonical encoding moves with every field.
    let mut encodings = std::collections::BTreeSet::new();
    for fields in [locked, wrong_tip, provisional, epoch_end] {
        assert!(encodings.insert(fields.encode()));
    }
}

#[test]
fn provisional_blocks_need_a_catch_up_before_a_vote() {
    let mut states = vec![
        LockState::Locked,
        LockState::Provisional,
        LockState::Provisional,
        LockState::Locked,
    ];
    assert!(!may_vote_on(&states));
    assert!(apply_catch_up(&mut states, 100, 100, 103).is_err());
    apply_catch_up(&mut states, 100, 101, 103).expect("catch-up");
    assert!(may_vote_on(&states));
    assert_eq!(proposal_attempt(0), Some(0));
    assert_eq!(proposal_attempt(1), Some(1));
    assert_eq!(proposal_attempt(2), None);
}

fn key_params() -> LaneParams {
    let mut params = LaneParams::default();
    params
        .set(LaneParam::KeyChangeDelayEpochs, 4, 2, 3_000)
        .expect("in bounds");
    params
}

#[test]
fn registration_needs_a_leaf_zero_ownership_proof() {
    let mut v = signing_validator(1, 0, 0);
    let mut reg = KeyRegistry::default();
    let wrong = v
        .signer
        .authorise_handover(profile(), 1, &v.key.public_key(), 15)
        .expect("leaf 1")
        .to_bytes();
    assert_eq!(
        reg.register(v.id, v.key, &wrong),
        Err(LdfError::Keys("an ownership proof uses leaf 0 only"))
    );
    let proof = v.signer.ownership_proof().expect("leaf 0").to_bytes();
    reg.register(v.id, v.key, &proof).expect("registered");
    assert!(reg.register(v.id, v.key, &proof).is_err());
    assert!(reg.key_at(&v.id, 3, 2).is_some());
}

#[test]
fn ordinary_handover_lands_before_the_delay_and_the_root_may_veto() {
    let params = key_params();
    let epoch_len = 2;
    let mut old = signing_validator(1, 0, 0);
    let era_end = old.key.era_end(epoch_len).expect("era end");
    assert_eq!(era_end, 30);
    let mut new = signing_validator(51, 1, era_end);
    let mut reg = KeyRegistry::default();
    let proof = old.signer.ownership_proof().expect("proof").to_bytes();
    reg.register(old.id, old.key, &proof).expect("registered");

    let auth = old
        .signer
        .authorise_handover(profile(), 1, &new.key.public_key(), 15)
        .expect("leaf 1")
        .to_bytes();
    let new_proof = new.signer.ownership_proof().expect("proof").to_bytes();

    // Epoch 12 + 4 > 15: too late.
    assert!(matches!(
        reg.ordinary_handover(&old.id, new.key, &auth, &new_proof, 12, epoch_len, &params),
        Err(LdfError::Keys(_))
    ));
    assert_eq!(
        reg.ordinary_handover(&old.id, new.key, &auth, &new_proof, 10, epoch_len, &params),
        Ok(15)
    );
    assert!(reg.veto(&old.id, false, 12).is_err());
    reg.veto(&old.id, true, 12).expect("root veto");
    assert!(reg.record(&old.id).expect("record").pending.is_none());

    assert_eq!(
        reg.ordinary_handover(&old.id, new.key, &auth, &new_proof, 11, epoch_len, &params),
        Ok(15)
    );
    assert!(reg.enter_epoch(14, epoch_len).is_empty());
    assert!(reg.enter_epoch(15, epoch_len).is_empty());
    assert_eq!(reg.record(&old.id).expect("record").current, new.key);
    assert!(reg.key_at(&old.id, 29, epoch_len).is_none());
    assert!(reg.key_at(&old.id, 30, epoch_len).is_some());
}

#[test]
fn an_era_without_a_handover_suspends_the_seat() {
    let mut v = signing_validator(2, 0, 0);
    let mut reg = KeyRegistry::default();
    let proof = v.signer.ownership_proof().expect("proof").to_bytes();
    reg.register(v.id, v.key, &proof).expect("registered");
    assert!(reg.enter_epoch(14, 2).is_empty());
    assert_eq!(reg.enter_epoch(15, 2), vec![v.id]);
    assert!(reg.key_at(&v.id, 30, 2).is_none());
    assert!(reg.record(&v.id).expect("record").suspended);
}

#[test]
fn emergency_handover_needs_the_root_and_cuts_the_old_era() {
    let params = key_params();
    let mut v = signing_validator(3, 0, 0);
    let mut next = signing_validator(53, 1, 0);
    let mut reg = KeyRegistry::default();
    let proof = v.signer.ownership_proof().expect("proof").to_bytes();
    reg.register(v.id, v.key, &proof).expect("registered");
    let next_proof = next.signer.ownership_proof().expect("proof").to_bytes();
    assert!(reg
        .emergency_handover(&v.id, next.key, &next_proof, false, 5, &params)
        .is_err());
    assert_eq!(
        reg.emergency_handover(&v.id, next.key, &next_proof, true, 5, &params),
        Ok(7)
    );
    reg.enter_epoch(7, 2);
    let rec = reg.record(&v.id).expect("record");
    assert_eq!(rec.current.era_start, 14);
    assert!(reg.key_at(&v.id, 13, 2).is_none());
    assert!(reg.key_at(&v.id, 14, 2).is_some());
}

fn work_record(n: u8, bond: u128) -> WorkValidator {
    WorkValidator {
        address: [n; 32],
        lms_pk: work_member(n).pk.to_bytes().to_vec(),
        counter: CounterState::fresh(),
        pending_lms_pk: None,
        hcle_anchor: [0; 32],
        bond,
        credit: BTreeMap::new(),
    }
}

#[test]
fn an_address_is_never_in_both_lanes_and_moves_only_at_an_epoch_boundary() {
    let mut reg = LaneRegistry::default();
    reg.join_signing([1; 32]).expect("signing");
    assert!(reg.join_work(work_record(1, 1_000), 1_000).is_err());
    assert!(reg.join_work(work_record(2, 999), 1_000).is_err());
    reg.join_work(work_record(2, 1_000), 1_000).expect("work");
    assert!(reg.join_signing([2; 32]).is_err());
    assert_eq!(reg.lane_of(&[2; 32]), Some(Lane::Work));

    assert!(reg.request_lane_change([1; 32], Lane::Work, 3, 3).is_err());
    assert!(reg
        .request_lane_change([1; 32], Lane::Signing, 3, 4)
        .is_err());
    reg.request_lane_change([1; 32], Lane::Work, 3, 4)
        .expect("requested");
    assert!(reg
        .enter_epoch(3, |_| Some(work_record(1, 1_000)))
        .is_empty());
    assert_eq!(reg.lane_of(&[1; 32]), Some(Lane::Signing));
    assert_eq!(
        reg.enter_epoch(4, |_| Some(work_record(1, 1_000))),
        vec![([1; 32], Lane::Work)]
    );
    assert_eq!(reg.lane_of(&[1; 32]), Some(Lane::Work));
}

#[test]
fn seats_need_bond_and_after_bootstrap_protocol_work_credit() {
    let params = LaneParams::default();
    let mut reg = LaneRegistry::default();
    reg.join_work(work_record(1, 1_000), 1_000).expect("work");
    reg.join_work(work_record(2, 1_000), 1_000).expect("work");
    assert_eq!(reg.eligible(5, 1_000, &params).len(), 2);
    assert!(reg.eligible(20, 1_000, &params).is_empty());
    reg.credit(&[1; 32], 19, CreditTask::AttestationInLedger)
        .expect("credit");
    assert!(reg.credit(&[9; 32], 19, CreditTask::LockInLedger).is_err());
    let eligible = reg.eligible(20, 1_000, &params);
    assert_eq!(eligible.len(), 1);
    assert_eq!(eligible[0].address, [1; 32]);
    reg.prune_credit(40, 16);
    assert!(reg.eligible(41, 1_000, &params).is_empty());
}

#[test]
fn the_committee_is_bond_weighted_and_caps_seats_per_validator() {
    let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let committee = draw_committee(&[7; 32], 4, &[(&a, 100), (&b, 1), (&c, 1)], 6, 2);
    assert_eq!(committee.len(), 6);
    for who in [a, b, c] {
        assert!(committee.iter().filter(|x| **x == who).count() <= 2);
    }
    assert_eq!(
        committee,
        draw_committee(&[7; 32], 4, &[(&c, 1), (&a, 100), (&b, 1)], 6, 2)
    );
    assert_eq!(
        draw_committee(&[7; 32], 4, &[(&a, 5), (&b, 5)], 6, 2).len(),
        4
    );
    assert_eq!(opening_seats(8), 16);
    assert_eq!(opening_seats(20), 32);
}

#[test]
fn lock_candidates_come_from_sha256_hash_chains_and_the_seed_only() {
    let v = [4u8; 32];
    let x0 = [8u8; 32];
    let x1 = work_next_link(&v, &x0);
    assert!(work_reveal_matches(&v, &x1, &x0));
    assert!(!work_reveal_matches(&v, &x0, &x1));
    let reveals = [
        ([1u8; 32], [11u8; 32]),
        ([2u8; 32], [12u8; 32]),
        ([3u8; 32], [13u8; 32]),
    ];
    let ranked = rank_candidates(&[6; 32], 50, 0, &reveals, 2);
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked, rank_candidates(&[6; 32], 50, 0, &reveals, 2));
    let all = rank_candidates(&[6; 32], 50, 0, &reveals, 8);
    assert_eq!(all.len(), 3);
    assert_eq!(&all[..2], &ranked[..]);
}

#[test]
fn the_work_reward_splits_without_new_issuance() {
    let params = LaneParams::default();
    for (fee, cons) in [(1_000_000u128, 400_000u128), (7, 3), (123_456_789, 0)] {
        let income = fee * 2_500 / 10_000 + cons * 2_500 / 10_000;
        let with = split_work_reward(fee, cons, &params, true);
        assert_eq!(with.total(), income);
        assert_eq!(with.proposers, income / 8);
        let without = split_work_reward(fee, cons, &params, false);
        assert_eq!(without.total(), income);
        assert_eq!(without.prover, 0);
        assert_eq!(without.attesters, with.attesters + with.prover);
    }
}

#[test]
fn hash_double_signatures_wait_out_the_delay_and_any_alarm() {
    let mut q = SlashQueue::default();
    assert!(q.record([1; 32], OffenceKind::DoubleVote, 10, 10, 2));
    assert!(!q.record([1; 32], OffenceKind::DoubleVote, 10, 10, 2));
    assert!(q.record([2; 32], OffenceKind::WrongKindAttestation, 10, 10, 2));
    assert!(q.take_due(11, false).is_empty());
    let under_alarm = q.take_due(12, true);
    assert_eq!(under_alarm.len(), 1);
    assert_eq!(under_alarm[0].kind, OffenceKind::WrongKindAttestation);
    assert_eq!(q.len(), 1);
    // Evidence never expires: much later, once the alarm clears, it runs.
    let later = q.take_due(10_000, false);
    assert_eq!(later.len(), 1);
    assert!(q.is_empty());
}

pub(crate) fn record(
    set: &mut [SigningValidator],
    committee: &mut [WorkMember],
    height: u64,
    previous: [u8; 32],
) -> DeepLockRecord {
    let (certificate, openings) = certify(set, committee, &[0, 1, 2], &[0, 1, 2], height, true);
    DeepLockRecord {
        certificate,
        openings,
        signing: set
            .iter()
            .map(|v| SigningSnapshotMember {
                id: v.id,
                weight: WEIGHT,
                key: v.key,
            })
            .collect(),
        work: committee
            .iter()
            .map(|m| WorkSnapshotSeat {
                id: m.id,
                lms_pk: m.pk.to_bytes().to_vec(),
            })
            .collect(),
        bridge: Vec::new(),
        handovers: Vec::new(),
        previous,
    }
}

#[test]
fn deep_locks_bridge_on_a_third_of_the_previous_sets_and_fall_back_otherwise() {
    assert!(is_deep_lock_height(1_200, 1_200));
    assert!(!is_deep_lock_height(600, 1_200));
    assert!(!is_deep_lock_height(0, 1_200));

    let (mut set, mut committee) = four_and_four();
    let first = record(&mut set, &mut committee, 10, [0; 32]);
    first.verify_self(CHAIN).expect("first deep lock");
    let second = record(&mut set, &mut committee, 20, first.digest());
    assert_eq!(bridge(&first, &second, CHAIN), Ok(BridgeOutcome::Bridged));

    let mut client = LightClient::new(first.clone(), CHAIN);
    client.advance(second.clone()).expect("bridged");

    // A wholly new set carries its own quorum but no bridge.
    let mut new_set: Vec<SigningValidator> = (20..24).map(|n| signing_validator(n, 0, 0)).collect();
    let mut new_committee: Vec<WorkMember> = (20..24).map(work_member).collect();
    let third = record(&mut new_set, &mut new_committee, 22, second.digest());
    assert_eq!(
        bridge(&second, &third, CHAIN),
        Ok(BridgeOutcome::PromoteEpochBlobs)
    );
    assert!(client.advance(third).is_err());

    let unchained = record(&mut set, &mut committee, 24, [0xAB; 32]);
    assert!(bridge(&second, &unchained, CHAIN).is_err());
    let mut not_deep = record(&mut set, &mut committee, 26, second.digest());
    not_deep.certificate.deep_lock = false;
    assert!(not_deep.verify_self(CHAIN).is_err());
}

#[test]
fn openings_and_epoch_blobs_are_kept_for_their_windows() {
    let (mut set, mut committee) = four_and_four();
    let (cert, openings) = certify(&mut set, &mut committee, &[0, 1, 2], &[0, 1, 2], 10, false);
    let mut store = OpeningStore::default();
    for o in openings.values() {
        assert!(store.insert(o.clone()));
    }
    assert!(!store.insert(openings[&0].clone()));
    assert_eq!(store.precommits(10).len(), 3);
    assert!(store.get(10, 1, VotePhase::Precommit).is_some());

    let blob = EpochBlob::collect(&store, cert.epoch, &[10]);
    assert_eq!(blob.openings.len(), 3);

    // The ledger state of both lanes writes as JSON and reads back.
    let json = serde_json::to_string(&store).expect("opening store as JSON");
    assert_eq!(
        serde_json::from_str::<OpeningStore>(&json).expect("read back"),
        store
    );
    let json = serde_json::to_string(&blob).expect("epoch blob as JSON");
    assert_eq!(
        serde_json::from_str::<EpochBlob>(&json).expect("read back"),
        blob
    );
    let mut queue = SlashQueue::default();
    assert!(queue.record([7; 32], OffenceKind::DoubleLock, 5, 1, 2));
    let json = serde_json::to_string(&queue).expect("slash queue as JSON");
    assert_eq!(
        serde_json::from_str::<SlashQueue>(&json).expect("read back"),
        queue
    );
    let params = LaneParams::default();
    let json = serde_json::to_string(&params).expect("lane params as JSON");
    assert_eq!(
        serde_json::from_str::<LaneParams>(&json).expect("read back"),
        params
    );
    let mut blobs = BlobStore::default();
    assert!(!blobs.insert(blob.clone(), &[0; 32]));
    assert!(blobs.insert(blob.clone(), &blob.commitment()));
    blobs.prune(5 + 999, 1_000);
    assert!(blobs.get(5).is_some());
    blobs.prune(5 + 1_000, 1_000);
    assert!(blobs.get(5).is_none());
    assert!(blobs.insert(blob.clone(), &blob.commitment()));
    blobs.promote([5]);
    blobs.prune(1_000_000, 1_000);
    assert!(blobs.get(5).is_some());

    store.prune(10 + 100_000, 100_000);
    assert_eq!(store.heights(), 1);
    store.prune(11 + 100_000, 100_000);
    assert_eq!(store.heights(), 0);
}

#[test]
fn proofs_decide_only_after_every_condition_and_fall_back_on_their_own() {
    let mut m = EvidenceModeMachine::default();
    let none = ProvenConditions::default();
    let every = ProvenConditions {
        proof_under_half_the_openings: true,
        proving_under_half_an_epoch: true,
        memory_under_bound: true,
        soundness_recomputed: true,
        shadow_epochs_clean: true,
        external_audit: true,
        dual_lane_decision: true,
        recursion_criteria: true,
    };
    assert!(m
        .transition(LdfEvidenceMode::Proven, ModeTrigger::Decision, true, &every)
        .is_err());
    assert!(m
        .transition(LdfEvidenceMode::Shadow, ModeTrigger::Decision, false, &none)
        .is_err());
    m.transition(LdfEvidenceMode::Shadow, ModeTrigger::Decision, true, &none)
        .expect("shadow");
    assert!(m.set_native_archive(false).is_err());
    assert!(m
        .transition(LdfEvidenceMode::Proven, ModeTrigger::Decision, true, &none)
        .is_err());
    m.transition(LdfEvidenceMode::Proven, ModeTrigger::Decision, true, &every)
        .expect("proven");
    m.set_native_archive(false).expect("archive off in proven");
    assert_eq!(m.record_epoch(true, 3), EpochRecordStatus::Proven);
    assert_eq!(
        m.record_epoch(false, 3),
        EpochRecordStatus::OpenBlobAfterDelay
    );
    assert_eq!(
        m.record_epoch(false, 3),
        EpochRecordStatus::OpenBlobAfterDelay
    );
    assert_eq!(m.mode, LdfEvidenceMode::Proven);
    assert_eq!(
        m.record_epoch(false, 3),
        EpochRecordStatus::OpenBlobAfterDelay
    );
    assert_eq!(m.mode, LdfEvidenceMode::Open);
    assert!(m.native_archive);
}

fn echo(domain_id: u64, family: LegFamily) -> EchoLeg {
    EchoLeg {
        domain_id,
        family,
        shares_hub_engine: false,
        confirmations: 10,
        age_checkpoints: 1,
        overlap_bps: 0,
    }
}

#[test]
fn the_grade_is_derived_from_echoes_and_never_replaces_a_lane() {
    let rules = EchoRules {
        stale_checkpoints: 8,
        work_min_conf: 6,
        overlap_cap_bps: 3_334,
    };
    assert_eq!(derive_grade(&[], &rules), FinalityGrade::Dual);
    assert_eq!(
        derive_grade(&[echo(1, LegFamily::Authority)], &rules),
        FinalityGrade::DualFamily
    );
    assert_eq!(
        derive_grade(
            &[
                echo(1, LegFamily::StakedQuorum),
                echo(2, LegFamily::StakedQuorum)
            ],
            &rules
        ),
        FinalityGrade::Triple
    );
    assert_eq!(
        derive_grade(
            &[echo(1, LegFamily::StakedQuorum), echo(2, LegFamily::Work)],
            &rules
        ),
        FinalityGrade::TripleFamily
    );
    let mut shallow = echo(3, LegFamily::Work);
    shallow.confirmations = 2;
    let mut stale = echo(4, LegFamily::Authority);
    stale.age_checkpoints = 9;
    let mut same_engine = echo(5, LegFamily::Authority);
    same_engine.shares_hub_engine = true;
    assert_eq!(
        derive_grade(&[shallow, stale, same_engine], &rules),
        FinalityGrade::Dual
    );

    let record = CoFinality::for_checkpoint(
        &[echo(1, LegFamily::Authority)],
        &rules,
        VerifierClass::D1,
        false,
        true,
    );
    assert_eq!(record.grade, FinalityGrade::DualFamily);
    assert!(!record.hash_based());
    assert!(!record.work_lane.trusted);
    assert!(record.signing_lane.trusted);
}

#[test]
fn fork_choice_prefers_finality_then_locks_then_low_rounds() {
    let base = BranchTip {
        final_checkpoint: 10,
        locked_after_final: 3,
        height: 13,
        provisional: false,
        round: 0,
        lock_rank: 0,
        ladder_index: 1_000,
        hash: [1; 32],
    };
    let more_final = BranchTip {
        final_checkpoint: 15,
        locked_after_final: 0,
        height: 15,
        ..base
    };
    assert_eq!(choose(&[base, more_final]), Some(&more_final));
    let provisional = BranchTip {
        provisional: true,
        ladder_index: 9_999,
        hash: [0; 32],
        ..base
    };
    assert_eq!(choose(&[provisional, base]), Some(&base));
    let later_round = BranchTip {
        round: 1,
        hash: [0; 32],
        ..base
    };
    assert_eq!(choose(&[later_round, base]), Some(&base));
}

#[test]
fn the_scheme_table_matches_the_lane_implementations() {
    use crate::crypto::scheme::SchemeId;
    for (id, profile) in [
        (SchemeId::BPQS2_L5_H24, Profile::H24),
        (SchemeId::BPQS2_L5_H20, Profile::H20),
        (SchemeId::BPQS2_L5_H16, Profile::H16),
        (SchemeId::BPQS2_L5_H12, Profile::H12),
    ] {
        assert_eq!(profile.scheme_id(), id.0);
        assert_eq!(
            id.info().and_then(|i| i.signature_len),
            Some(profile.signature_len())
        );
    }
    use crate::crypto::lms::params::{WORK_LANE_LMS, WORK_LANE_OTS};
    assert_eq!(
        SchemeId::LMS_SHA256_M32_H20_W8
            .info()
            .and_then(|i| i.signature_len),
        Some(WORK_LANE_LMS.signature_len(WORK_LANE_OTS))
    );
}

#[test]
fn the_leak_ranks_and_proposal_commitment_follow_the_rules() {
    use super::cert::leaked_weight;
    use super::lock::{earliest_publish_ms, proposal_commitment};

    // No leak before the start, then one step of `leak_bps` per checkpoint.
    assert_eq!(leaked_weight(10_000, 3, 4, 100), 10_000);
    assert_eq!(leaked_weight(10_000, 5, 4, 100), 9_900);
    assert_eq!(leaked_weight(10_000, 6, 4, 100), 9_801);
    assert_eq!(leaked_weight(10_000, 40, 4, 10_000), 0);

    // Rank k waits k timeouts after the proposal was seen.
    assert_eq!(earliest_publish_ms(0, 400), 0);
    assert_eq!(earliest_publish_ms(2, 400), 800);

    // The proposal commitment binds every input and is the vote
    // commitment's construction under the same tag family.
    let base = proposal_commitment(&[1; 32], 2, 3, &[4; 32], b"sig");
    assert_eq!(
        base,
        vote_commitment(&[1; 32], 2, 3, &[4; 32], b"sig"),
        "one tag family for proposal and vote commitments"
    );
    assert_ne!(base, proposal_commitment(&[1; 32], 2, 4, &[4; 32], b"sig"));
    assert_ne!(base, proposal_commitment(&[1; 32], 3, 3, &[4; 32], b"sig"));
    assert_ne!(base, proposal_commitment(&[1; 32], 2, 3, &[4; 32], b"sig2"));
}
