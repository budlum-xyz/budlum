//! The offline notary proof, end to end: a document digest proves into a
//! batch root, the batch root into the on-chain notary registry, the registry
//! into the Module Root Tree, the tree into the state root, and the state root
//! into an LDF deep lock signed by both lanes (BUDL over SHAKE-256 and LMS
//! over SHA-256). Nothing in the chain is a lattice signature.

use budlum_budl::lms::LmsHeight;
use budlum_core::consensus::global_block::{LaneSetRoots, FINALITY_POLICY_ID};
use budlum_core::consensus::ldf::certificate::{
    CheckpointSubject, LaneAttestation, LdfCertificate,
};
use budlum_core::consensus::ldf::deep_lock::DeepLock;
use budlum_core::consensus::ldf::lanes::{LaneMember, LaneSet};
use budlum_core::consensus::ldf::sig::{Lane, LaneSigner};
use budlum_core::consensus::notary::{
    build_notary_batch, verify_notary_proof_offline, NotaryEntry, NotaryError, NotaryTimestampProof,
};
use budlum_core::core::account::AccountState;

/// The deep lock interval of these tests, in blocks.
const INTERVAL: u64 = 10;

fn must<T, E: std::fmt::Debug>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{msg}: {e:?}"),
    }
}

struct Lanes {
    a: LaneSet,
    b: LaneSet,
    sa: Vec<([u8; 32], LaneSigner)>,
    sb: Vec<([u8; 32], LaneSigner)>,
}

fn lanes(n: u8) -> Lanes {
    let mut a = LaneSet::new(Lane::A);
    let mut b = LaneSet::new(Lane::B);
    let mut sa = Vec::new();
    let mut sb = Vec::new();
    for i in 1..=n {
        let s = must(LaneSigner::budl_test([i; 32], 5), "budl test key");
        must(
            a.insert(LaneMember {
                id: [i; 32],
                weight: 10,
                key: s.key(),
                export_key: Vec::new(),
                next: None,
                standby: None,
            }),
            "lane A member",
        );
        sa.push(([i; 32], s));
        let id = [0x80 | i; 32];
        // The sixteen slots of the test key hold the deep lock's height.
        let s = LaneSigner::lms_in_era(LmsHeight::H5, [0x40 | i; 32], [i; 16], INTERVAL * 2, None);
        must(
            b.insert(LaneMember {
                id,
                weight: 2,
                key: s.key(),
                export_key: Vec::new(),
                next: None,
                standby: None,
            }),
            "lane B member",
        );
        sb.push((id, s));
    }
    Lanes { a, b, sa, sb }
}

fn certify(l: &mut Lanes, subject: CheckpointSubject, a: usize, b: usize) -> LdfCertificate {
    let h = subject.height;
    let ma = subject.message(Lane::A);
    let mb = subject.message(Lane::B);
    let lane_a =
        l.sa.iter_mut()
            .take(a)
            .map(|(id, s)| LaneAttestation {
                member: *id,
                signature: must(s.sign(h, &ma), "lane A signs"),
            })
            .collect();
    let lane_b =
        l.sb.iter_mut()
            .take(b)
            .map(|(id, s)| LaneAttestation {
                member: *id,
                signature: must(s.sign(h, &mb), "lane B signs"),
            })
            .collect();
    LdfCertificate {
        subject,
        lane_a,
        lane_b,
    }
}

fn entries(count: u8, height: u64) -> Vec<NotaryEntry> {
    (1..=count)
        .map(|i| NotaryEntry {
            document_digest: [i; 32],
            height,
            label: format!("release-v1.{i}"),
        })
        .collect()
}

struct Fixture {
    lanes: Lanes,
    proof: NotaryTimestampProof,
}

/// A notary batch of `count` entries anchored at height 7, proven against a
/// deep lock at height `INTERVAL * 2` that `a` lane A and `b` lane B members
/// sign. `pick` selects the entry the proof is for.
fn fixture(count: u8, pick: usize, a: usize, b: usize) -> Fixture {
    fixture_anchored_as(count, u64::from(count), pick, a, b)
}

/// The same, where the anchoring transaction says the batch holds `said`
/// entries.
fn fixture_anchored_as(count: u8, said: u64, pick: usize, a: usize, b: usize) -> Fixture {
    let mut lanes = lanes(3);
    let batch = must(build_notary_batch(&entries(count, 5)), "batch builds");
    let mut state = AccountState::new();
    must(
        state.settlement.notary.anchor(batch.root, said, 7),
        "the batch root anchors",
    );
    let (anchor, registry_proof, module, opening) = must(
        state.prove_notary_root(&batch.root).ok_or("no proof"),
        "the anchored root proves",
    );
    let height = INTERVAL * 2;
    let subject = CheckpointSubject {
        chain_id: 1,
        height,
        block_hash: [9; 32],
        lock_hash: [0xF6; 32],
        state_root: opening.state_root(),
        prev_certificate: [0; 32],
        lane_set_roots: LaneSetRoots {
            lane_a: lanes.a.root(),
            lane_b: lanes.b.root(),
        },
        policy_id: FINALITY_POLICY_ID,
    };
    let certificate = certify(&mut lanes, subject, a, b);
    let proof = NotaryTimestampProof {
        entry: batch.proofs[pick].clone(),
        notary_root: batch.root,
        anchor,
        registry_proof,
        module,
        state: opening,
        deep_lock: DeepLock {
            certificate,
            previous: None,
            bridge: Vec::new(),
        },
        lane_a: lanes.a.clone(),
        committee: lanes.b.clone(),
    };
    Fixture { lanes, proof }
}

fn trusted(f: &Fixture) -> LaneSetRoots {
    LaneSetRoots {
        lane_a: f.lanes.a.root(),
        lane_b: f.lanes.b.root(),
    }
}

#[test]
fn a_notarised_digest_verifies_offline_to_the_deep_lock() {
    for (count, pick) in [(1u8, 0usize), (2, 1), (5, 4), (8, 3)] {
        let f = fixture(count, pick, 2, 2);
        let digest = f.proof.entry.entry.document_digest;
        let verified = must(
            verify_notary_proof_offline(
                &f.proof,
                Some(digest),
                &trusted(&f),
                FINALITY_POLICY_ID,
                INTERVAL,
            ),
            "the proof verifies offline",
        );
        assert_eq!(verified.document_digest, digest);
        assert_eq!(verified.entry_height, 5);
        assert_eq!(verified.anchored_height, 7);
        assert_eq!(verified.deep_lock_height, INTERVAL * 2);
        assert_eq!(verified.deep_lock_digest, f.proof.deep_lock.digest());
    }
}

/// A stranger who sees the root first can only timestamp it earlier: the size
/// they put next to it does not stop the batch from proving.
#[test]
fn a_root_anchored_by_a_stranger_with_another_size_still_proves() {
    for said in [1, 4, u64::MAX] {
        let f = fixture_anchored_as(5, said, 2, 2, 2);
        let digest = f.proof.entry.entry.document_digest;
        must(
            verify_notary_proof_offline(
                &f.proof,
                Some(digest),
                &trusted(&f),
                FINALITY_POLICY_ID,
                INTERVAL,
            ),
            "the batch still proves",
        );
        let mut resized = f.proof.clone();
        resized.entry.leaf_count = said;
        assert!(matches!(
            verify_notary_proof_offline(&resized, None, &trusted(&f), FINALITY_POLICY_ID, INTERVAL),
            Err(NotaryError::InvalidMerkleProof(_))
        ));
    }
}

#[test]
fn another_digest_is_refused() {
    let f = fixture(4, 2, 2, 2);
    assert_eq!(
        verify_notary_proof_offline(
            &f.proof,
            Some([0xEE; 32]),
            &trusted(&f),
            FINALITY_POLICY_ID,
            INTERVAL
        ),
        Err(NotaryError::DigestMismatch)
    );
}

#[test]
fn a_tampered_entry_breaks_the_batch_path() {
    let mut f = fixture(4, 1, 2, 2);
    f.proof.entry.entry.label.push('!');
    assert!(matches!(
        verify_notary_proof_offline(&f.proof, None, &trusted(&f), FINALITY_POLICY_ID, INTERVAL),
        Err(NotaryError::InvalidMerkleProof(_))
    ));
}

#[test]
fn a_root_that_was_never_anchored_is_refused() {
    let mut f = fixture(3, 0, 2, 2);
    let other = must(build_notary_batch(&entries(3, 6)), "other batch");
    f.proof.entry = other.proofs[0].clone();
    f.proof.notary_root = other.root;
    assert_eq!(
        verify_notary_proof_offline(&f.proof, None, &trusted(&f), FINALITY_POLICY_ID, INTERVAL),
        Err(NotaryError::NotInRegistry)
    );
}

#[test]
fn a_state_opening_that_is_not_the_signed_state_is_refused() {
    let mut f = fixture(3, 0, 2, 2);
    f.proof.state.accounts_root[0] ^= 1;
    assert_eq!(
        verify_notary_proof_offline(&f.proof, None, &trusted(&f), FINALITY_POLICY_ID, INTERVAL),
        Err(NotaryError::StateRootMismatch)
    );
}

#[test]
fn untrusted_lane_sets_are_refused() {
    let f = fixture(3, 0, 2, 2);
    let stranger = LaneSetRoots {
        lane_a: [1; 32],
        lane_b: f.lanes.b.root(),
    };
    assert_eq!(
        verify_notary_proof_offline(&f.proof, None, &stranger, FINALITY_POLICY_ID, INTERVAL),
        Err(NotaryError::UntrustedLaneSets)
    );
}

#[test]
fn a_height_off_the_deep_lock_grid_is_refused() {
    let f = fixture(3, 0, 2, 2);
    assert_eq!(
        verify_notary_proof_offline(
            &f.proof,
            None,
            &trusted(&f),
            FINALITY_POLICY_ID,
            INTERVAL * 3
        ),
        Err(NotaryError::NotDeepLockHeight(INTERVAL * 2))
    );
}

#[test]
fn one_lane_alone_never_timestamps() {
    let only_a = fixture(3, 0, 3, 1);
    assert!(matches!(
        verify_notary_proof_offline(
            &only_a.proof,
            None,
            &trusted(&only_a),
            FINALITY_POLICY_ID,
            INTERVAL
        ),
        Err(NotaryError::Certificate(_))
    ));
    let only_b = fixture(3, 0, 1, 3);
    assert!(matches!(
        verify_notary_proof_offline(
            &only_b.proof,
            None,
            &trusted(&only_b),
            FINALITY_POLICY_ID,
            INTERVAL
        ),
        Err(NotaryError::Certificate(_))
    ));
}
