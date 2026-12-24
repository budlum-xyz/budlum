//! Multi-node / adversarial finality tests.
//!
//! Without standing up a real libp2p network, this suite calls `FinalityAggregator` + `sign_bls` +
//! `FinalityCert::verify` directly to simulate several
//! "virtual" validator identities, each with its own REAL BLS keypair.
//! It is a natural extension of the existing test-harness pattern in
//! `src/chain/finality.rs` (`make_test_key`, `make_snapshot_with_keys`, real `sign_bls`
//! signatures) - NO mock/placeholder signature is used.
//!
//! ## Behaviour after the fixes
//!
//! * **1.1 Equivocation:** a vote the same voter casts for a DIFFERENT hash still
//!   does not count, BUT a `DoubleSign` slashing evidence is now
//!   PRODUCED and rides in the next block this node produces,
//!   leading to a real slash (see `equivocation_generates_slashing_evidence`).
//! * **1.3 Invalid signature:** `add_prevote`/`add_precommit` now verify the individual BLS
//!   signature AT INGEST (Option A). An invalid signature
//!   NEVER enters the aggregate; the honest subset can always finalize and a single
//!   bad actor cannot stall the round (see
//!   `finality_recovers_honest_subset_after_invalid_signature`).

use crate::chain::blockchain::Blockchain;
use crate::chain::finality::{
    checkpoint_signing_message, pop_signing_message, sign_bls, sign_bls_pop, FinalityAggregator,
    Precommit, Prevote, ValidatorEntry, ValidatorSetSnapshot,
};
use crate::consensus::pow::PoWEngine;
use crate::core::address::Address;
use crate::core::transaction::DEFAULT_CHAIN_ID;
#[cfg(test)]
fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
    let mut b = [0u8; 32];
    b[0] = byte;
    crate::core::address::Address::from(b)
}

use crate::crypto::primitives::ValidatorKeys;
use crate::registry::role::roles;
use crate::registry::MemberStatus;
use bls12_381::{G2Affine, G2Projective, Scalar};
use std::sync::Arc;

// --- Test harness: real BLS keypairs --------------------------------

/// Produces a deterministic but real BLS keypair (NOT a mock).
fn make_test_key(seed: u8) -> (Scalar, Vec<u8>) {
    let mut sk_bytes = [0u8; 64];
    sk_bytes[0] = seed + 1;
    let sk = Scalar::from_bytes_wide(&sk_bytes);
    let pk = G2Affine::from(G2Projective::generator() * sk);
    (sk, pk.to_compressed().to_vec())
}

fn addr_for(i: usize) -> Address {
    let mut b = [0u8; 32];
    b[0] = (i + 1) as u8;
    Address::from(b)
}

fn install_consensus_keys(
    blockchain: &mut Blockchain,
    address: Address,
    bls_secret: &Scalar,
    bls_public: Vec<u8>,
) {
    let support_keys = ValidatorKeys::generate().unwrap();
    let pop_message = pop_signing_message(
        crate::core::transaction::DEFAULT_CHAIN_ID,
        &address,
        &bls_public,
    );
    let validator = blockchain.state.validators.get_mut(&address).unwrap();
    validator.bls_public_key = bls_public;
    validator.pop_signature = sign_bls_pop(bls_secret, &pop_message);
    validator.lane_key = support_keys
        .lane_key_bytes(crate::core::transaction::DEFAULT_CHAIN_ID)
        .expect("the fixture has a lane key");
    validator.active = true;
}

/// A snapshot of `n` validators, each carrying a real BLS key and a valid `PoP`.
fn make_snapshot_with_keys(n: usize, stake_each: u64) -> (ValidatorSetSnapshot, Vec<Scalar>) {
    let mut sks = Vec::new();
    let validators: Vec<ValidatorEntry> = (0..n)
        .map(|i| {
            let (sk, pk_bytes) = make_test_key(i as u8);
            sks.push(sk);
            let addr = addr_for(i);
            let pop_msg =
                pop_signing_message(crate::core::transaction::DEFAULT_CHAIN_ID, &addr, &pk_bytes);
            let pop_sig = sign_bls_pop(&sk, &pop_msg);
            ValidatorEntry {
                address: addr,
                stake: stake_each,
                bls_public_key: pk_bytes,
                pop_signature: pop_sig,
                lane_key: Vec::new(),
            }
        })
        .collect();
    (ValidatorSetSnapshot::new(1, validators), sks)
}

/// Produces a prevote with a real BLS signature.
fn signed_prevote(sk: &Scalar, epoch: u64, height: u64, hash: &str, voter: Address) -> Prevote {
    let mut v = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: height,
        checkpoint_hash: hash.to_string(),
        voter_id: voter,
        sig_bls: vec![],
        auth_sig: Vec::new(),
    };
    v.sig_bls = sign_bls(sk, &v.signing_message());
    v
}

/// Produces a precommit with a real BLS signature (signed over `hash`).
fn signed_precommit(sk: &Scalar, epoch: u64, height: u64, hash: &str, voter: Address) -> Precommit {
    let msg = checkpoint_signing_message(
        crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        height,
        hash,
    );
    Precommit {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: height,
        checkpoint_hash: hash.to_string(),
        voter_id: voter,
        sig_bls: sign_bls(sk, &msg),
        auth_sig: Vec::new(),
        lane_sig: Vec::new(),
    }
}

/// Produces a prevote signed under an explicit chain id.
fn signed_prevote_with_chain(
    sk: &Scalar,
    chain_id: u64,
    epoch: u64,
    height: u64,
    hash: &str,
    voter: Address,
) -> Prevote {
    let mut v = Prevote {
        chain_id,
        epoch,
        checkpoint_height: height,
        checkpoint_hash: hash.to_string(),
        voter_id: voter,
        sig_bls: vec![],
        auth_sig: Vec::new(),
    };
    v.sig_bls = sign_bls(sk, &v.signing_message());
    v
}

/// Produces a precommit signed under an explicit chain id.
fn signed_precommit_with_chain(
    sk: &Scalar,
    chain_id: u64,
    epoch: u64,
    height: u64,
    hash: &str,
    voter: Address,
) -> Precommit {
    let msg = checkpoint_signing_message(chain_id, epoch, height, hash);
    Precommit {
        chain_id,
        epoch,
        checkpoint_height: height,
        checkpoint_hash: hash.to_string(),
        voter_id: voter,
        sig_bls: sign_bls(sk, &msg),
        auth_sig: Vec::new(),
        lane_sig: Vec::new(),
    }
}

/// Casts prevotes with the first `count` validators until the prevote quorum is reached.
fn drive_prevote_quorum(
    agg: &mut FinalityAggregator,
    snap: &ValidatorSetSnapshot,
    sks: &[Scalar],
    count: usize,
    epoch: u64,
    height: u64,
    hash: &str,
) {
    for (sk, v) in sks.iter().zip(snap.validators.iter()).take(count) {
        let pv = signed_prevote(sk, epoch, height, hash, v.address);
        agg.add_prevote(pv).expect("prevote must be accepted");
    }
}

// 1.1 - Equivocation (conflicting vote)

/// A voter signs prevotes for two DIFFERENT checkpoint hashes at the same height/epoch.
/// The conflicting vote DOES NOT count (the aggregator is bound to a single hash) BUT an
/// equivocation slashing evidence is now PRODUCED rather than silently swallowed.
/// A repeat vote for the same hash becomes "Duplicate" and produces no new evidence.
#[test]
fn finality_rejects_equivocating_voter() {
    let (snap, sks) = make_snapshot_with_keys(4, 1000);
    let epoch = 1;
    let height = 10;
    let mut agg = FinalityAggregator::new(
        DEFAULT_CHAIN_ID,
        epoch,
        height,
        "HASH_A".into(),
        snap.clone(),
    );

    // Voter 0 votes for the correct hash (HASH_A) -> accepted, no evidence.
    let pv_a = signed_prevote(&sks[0], epoch, height, "HASH_A", snap.validators[0].address);
    agg.add_prevote(pv_a).expect("first (honest) vote accepted");
    assert!(
        agg.detected_equivocations.is_empty(),
        "a single honest vote must produce no evidence"
    );

    // The same voter votes for a CONFLICTING hash (HASH_B) -> does not count but
    // produces equivocation evidence.
    let pv_b = signed_prevote(&sks[0], epoch, height, "HASH_B", snap.validators[0].address);
    let err = agg
        .add_prevote(pv_b)
        .expect_err("equivocating (conflicting-hash) vote must not count");
    assert!(err.contains("hash mismatch"));
    assert_eq!(
        agg.detected_equivocations.len(),
        1,
        "a conflicting vote must produce exactly one slashing evidence"
    );

    // If the same voter votes a second time for the SAME hash -> Duplicate, NO new evidence.
    let pv_a2 = signed_prevote(&sks[0], epoch, height, "HASH_A", snap.validators[0].address);
    let err2 = agg
        .add_prevote(pv_a2)
        .expect_err("duplicate vote must be rejected");
    assert!(
        err2.contains("Duplicate"),
        "expected 'Duplicate', got: {err2}"
    );
    assert_eq!(
        agg.detected_equivocations.len(),
        1,
        "a duplicate must produce no new evidence"
    );

    // Only the single honest vote counted; the equivocation could not force a quorum.
    assert_eq!(agg.prevotes.len(), 1);
    assert!(!agg.prevote_quorum_reached);
}

// 1.2 - Below-quorum scenario

/// N=4, quorum 2/3 -> 2667 required. If only 2 validators (2000 stake) sign,
/// no cert is produced and finality stays Pending.
#[test]
fn finality_stays_pending_below_quorum() {
    let (snap, sks) = make_snapshot_with_keys(4, 1000);
    let epoch = 1;
    let height = 10;
    let hash = "cp";
    let mut agg =
        FinalityAggregator::new(DEFAULT_CHAIN_ID, epoch, height, hash.into(), snap.clone());

    // Only 2/4 prevotes -> 2000 < 2667.
    drive_prevote_quorum(&mut agg, &snap, &sks, 2, epoch, height, hash);
    assert!(!agg.prevote_quorum_reached, "2/4 must not meet the quorum");

    // Without a prevote quorum the precommit is refused.
    let pc = signed_precommit(&sks[0], epoch, height, hash, snap.validators[0].address);
    assert!(agg.add_precommit(pc).is_err());

    // No cert can be produced.
    assert!(agg.try_produce_cert().is_none());
}

// 1.3 - Mixed invalid signature (Option A: ingest-time verification)

/// **DELIBERATE behaviour change** (NOT a regression):
/// the old `finality_invalid_signature_poisons_aggregate` test verified that a single invalid
/// signature brought down the whole aggregation (fail-closed).
/// With Option A an invalid signature NEVER ENTERS THE AGGREGATE; it is refused at
/// ingest. So the honest subset (3/4) can still finalize and a single
/// bad actor cannot stall the round (`DoS` prevented).
#[test]
fn finality_recovers_honest_subset_after_invalid_signature() {
    // 4 validators, quorum 3 (2667). Pass the prevote quorum with 4 honest prevotes.
    let (snap, sks) = make_snapshot_with_keys(4, 1000);
    let epoch = 1;
    let height = 10;
    let hash = "cp";
    let mut agg =
        FinalityAggregator::new(DEFAULT_CHAIN_ID, epoch, height, hash.into(), snap.clone());

    drive_prevote_quorum(&mut agg, &snap, &sks, 4, epoch, height, hash);
    assert!(agg.prevote_quorum_reached);

    // Validator 3 sends a precommit with an INVALID signature (signed over the wrong message).
    let wrong_msg = checkpoint_signing_message(
        crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        height,
        "WRONG_HASH",
    );
    let bad_pc = Precommit {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: height,
        checkpoint_hash: hash.to_string(),
        voter_id: snap.validators[3].address,
        sig_bls: sign_bls(&sks[3], &wrong_msg),
        auth_sig: Vec::new(),
        lane_sig: Vec::new(),
    };
    // REFUSED at ingest, never enters the aggregate.
    let err = agg
        .add_precommit(bad_pc)
        .expect_err("an invalid signature must be refused at ingest");
    assert!(err.contains("Invalid precommit signature"));

    // Honest 3/4 precommits -> quorum met.
    for (sk, v) in sks.iter().zip(snap.validators.iter()).take(3) {
        let pc = signed_precommit(sk, epoch, height, hash, v.address);
        agg.add_precommit(pc).expect("honest precommit accepted");
    }
    assert!(
        agg.precommit_quorum_reached,
        "an honest 3/4 must meet the quorum"
    );

    // The cert is produced AND verifies - the honest subset finalized despite the bad actor.
    let cert = agg.try_produce_cert().expect("honest subset cert produced");
    assert_eq!(
        cert.signer_count(4),
        3,
        "only the 3 honest signatures must count"
    );
    cert.verify(&snap)
        .expect("the honest subset certificate must verify");
}

/// Counter-evidence: if all 3 of the same validators sign validly the cert verifies.
/// This proves the failure in 1.3 really came from the invalid signature and
/// not from the harness.
#[test]
fn finality_valid_quorum_produces_verifiable_cert() {
    let (snap, sks) = make_snapshot_with_keys(4, 1000);
    let epoch = 1;
    let height = 10;
    let hash = "cp";
    let mut agg =
        FinalityAggregator::new(DEFAULT_CHAIN_ID, epoch, height, hash.into(), snap.clone());

    drive_prevote_quorum(&mut agg, &snap, &sks, 3, epoch, height, hash);
    for (sk, v) in sks.iter().zip(snap.validators.iter()).take(3) {
        let pc = signed_precommit(sk, epoch, height, hash, v.address);
        agg.add_precommit(pc).expect("precommit accepted");
    }
    let cert = agg.try_produce_cert().expect("cert produced");
    assert_eq!(cert.signer_count(4), 3);
    cert.verify(&snap).expect("valid quorum cert must verify");
}

// 1.4 - Network partition (split quorum) / split-brain

/// 4 validators, quorum 3 (2667). Two subgroups split 2-2, each voting for a DIFFERENT
/// checkpoint hash. Neither side reaches a quorum on its own,
/// so two conflicting certs at the same height (split-brain) CANNOT form.
#[test]
fn finality_prevents_split_brain_on_partition() {
    let (snap, sks) = make_snapshot_with_keys(4, 1000);
    let epoch = 1;
    let height = 10;

    // Grup A: validator 0,1 -> HASH_A
    let mut agg_a = FinalityAggregator::new(
        DEFAULT_CHAIN_ID,
        epoch,
        height,
        "HASH_A".into(),
        snap.clone(),
    );
    for (sk, v) in sks.iter().zip(snap.validators.iter()).take(2) {
        let pv = signed_prevote(sk, epoch, height, "HASH_A", v.address);
        agg_a.add_prevote(pv).expect("group A prevote");
    }

    // Grup B: validator 2,3 -> HASH_B
    let mut agg_b = FinalityAggregator::new(
        DEFAULT_CHAIN_ID,
        epoch,
        height,
        "HASH_B".into(),
        snap.clone(),
    );
    for (sk, v) in sks.iter().zip(snap.validators.iter()).skip(2).take(2) {
        let pv = signed_prevote(sk, epoch, height, "HASH_B", v.address);
        agg_b.add_prevote(pv).expect("group B prevote");
    }

    // Both sides are below quorum -> no cert at all.
    assert!(
        !agg_a.prevote_quorum_reached,
        "group A must not finalize on its own"
    );
    assert!(
        !agg_b.prevote_quorum_reached,
        "group B must not finalize on its own"
    );
    assert!(agg_a.try_produce_cert().is_none());
    assert!(agg_b.try_produce_cert().is_none());
}

// 1.5 - Late votes (after the cert is produced)

/// Votes arriving after the cert do not break the system: (a) a repeat vote from an
/// already counted voter is refused as "Duplicate", (b) even if a new late vote is
/// added, the first cert's checkpoint context does not change and stays verifiable.
#[test]
fn finality_ignores_late_votes_after_cert() {
    let (snap, sks) = make_snapshot_with_keys(4, 1000);
    let epoch = 1;
    let height = 10;
    let hash = "cp";
    let mut agg =
        FinalityAggregator::new(DEFAULT_CHAIN_ID, epoch, height, hash.into(), snap.clone());

    drive_prevote_quorum(&mut agg, &snap, &sks, 3, epoch, height, hash);
    for (sk, v) in sks.iter().zip(snap.validators.iter()).take(3) {
        let pc = signed_precommit(sk, epoch, height, hash, v.address);
        agg.add_precommit(pc).expect("precommit accepted");
    }
    let cert = agg.try_produce_cert().expect("cert produced");
    cert.verify(&snap).expect("cert verifies");
    let original_hash = cert.checkpoint_hash.clone();
    let original_height = cert.checkpoint_height;

    // (a) A late/repeat vote from an already counted voter -> Duplicate, safely refused.
    let dup = signed_precommit(&sks[0], epoch, height, hash, snap.validators[0].address);
    assert!(
        agg.add_precommit(dup).is_err(),
        "a late repeat vote must be refused"
    );

    // (b) A late vote from a new (4th) validator; state must not break, cert context fixed.
    let late = signed_precommit(&sks[3], epoch, height, hash, snap.validators[3].address);
    agg.add_precommit(late)
        .expect("new late precommit ingested");
    let cert2 = agg.try_produce_cert().expect("cert still producible");
    assert_eq!(
        cert2.checkpoint_hash, original_hash,
        "the checkpoint hash must not change"
    );
    assert_eq!(
        cert2.checkpoint_height, original_height,
        "the height must not change"
    );
    cert2.verify(&snap).expect("post-late cert still verifies");
}

// 1.6 - Honest quorum under noise

/// 7 validators, quorum 2/3 -> 4667. 5 honest validators vote for the HONEST hash
/// (5000 >= 4667). 2 byzantine validators send a "noise" vote for a CONFLICTING
/// hash; these are refused by the honest aggregator and do NOT block honest
/// finality - the honest quorum still produces a verifiable cert.
#[test]
fn finality_honest_quorum_survives_byzantine_noise() {
    let (snap, sks) = make_snapshot_with_keys(7, 1000);
    let epoch = 1;
    let height = 10;
    let honest_hash = "HONEST";
    let byz_hash = "BYZANTINE";
    let mut agg = FinalityAggregator::new(
        DEFAULT_CHAIN_ID,
        epoch,
        height,
        honest_hash.into(),
        snap.clone(),
    );

    // Let the byzantine noise arrive FIRST (conflicting hash) -> must be refused.
    for (sk, v) in sks.iter().zip(snap.validators.iter()).skip(5).take(2) {
        let noise = signed_prevote(sk, epoch, height, byz_hash, v.address);
        assert!(
            agg.add_prevote(noise).is_err(),
            "byzantine (conflicting-hash) noise must be refused"
        );
    }

    // 5 honest prevotes.
    drive_prevote_quorum(&mut agg, &snap, &sks, 5, epoch, height, honest_hash);
    assert!(
        agg.prevote_quorum_reached,
        "an honest 5/7 must meet the quorum"
    );

    // Let the byzantine noise try again in the precommit phase -> refused again.
    for (sk, v) in sks.iter().zip(snap.validators.iter()).skip(5).take(2) {
        let noise = Precommit {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch,
            checkpoint_height: height,
            checkpoint_hash: byz_hash.to_string(),
            voter_id: v.address,
            sig_bls: sign_bls(
                sk,
                &checkpoint_signing_message(
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    epoch,
                    height,
                    byz_hash,
                ),
            ),
            auth_sig: Vec::new(),
            lane_sig: Vec::new(),
        };
        assert!(
            agg.add_precommit(noise).is_err(),
            "the byzantine precommit must be refused"
        );
    }

    // 5 honest precommits -> quorum, the cert is produced and VERIFIES.
    for (sk, v) in sks.iter().zip(snap.validators.iter()).take(5) {
        let pc = signed_precommit(sk, epoch, height, honest_hash, v.address);
        agg.add_precommit(pc).expect("honest precommit accepted");
    }
    assert!(agg.precommit_quorum_reached);
    let cert = agg.try_produce_cert().expect("honest cert produced");
    assert_eq!(cert.signer_count(7), 5);
    cert.verify(&snap)
        .expect("honest quorum cert must verify despite noise");
}

// End to end: equivocation -> evidence -> slash (Blockchain flow)

/// Sets up a Blockchain, produces real blocks up to `checkpoint_height`,
/// and starts the prevote phase. With a real BLS key, `voter` signs the correct hash first,
/// then a conflicting one. `Blockchain::handle_prevote` passes the detected
/// equivocation evidence through the existing `submit_registry_slashing_report`
/// path and applies a real slash.
#[test]
fn equivocation_generates_slashing_evidence() {
    // Two validators: `honest` produces the blocks, `equivocator` will double-sign.
    let mut hsk = [0u8; 64];
    hsk[0] = 11;
    let honest_bls = Scalar::from_bytes_wide(&hsk);
    let honest_pk = G2Affine::from(G2Projective::generator() * honest_bls)
        .to_compressed()
        .to_vec();
    let honest = test_addr_from_byte(1u8);

    let mut esk = [0u8; 64];
    esk[0] = 22;
    let equiv_bls = Scalar::from_bytes_wide(&esk);
    let equiv_pk = G2Affine::from(G2Projective::generator() * equiv_bls)
        .to_compressed()
        .to_vec();
    let equivocator = test_addr_from_byte(2u8);

    let consensus = Arc::new(PoWEngine::new(0));
    let mut bc = Blockchain::new(consensus, None, 45262, None);
    bc.state.add_balance(&honest, 10_000);
    bc.state.add_validator(honest, 10_000);
    bc.state.add_validator(equivocator, 10_000);
    install_consensus_keys(&mut bc, honest, &honest_bls, honest_pk);
    install_consensus_keys(&mut bc, equivocator, &equiv_bls, equiv_pk);

    // Before the slash: the equivocator is registered, active, at full stake.
    let before = bc
        .state
        .registry
        .get(&equivocator, roles::VALIDATOR)
        .expect("equivocator registered")
        .clone();
    assert_eq!(before.stake, 10_000);
    assert!(matches!(before.status, MemberStatus::Active));

    let cp = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
    for _ in 1..cp {
        let _ = bc.produce_block(honest).unwrap();
    }
    let block = bc.produce_block(honest).unwrap();
    assert_eq!(block.index, cp);

    bc.start_prevote_task(block.index, block.hash.clone());
    let epoch = bc
        .finality_aggregator
        .as_ref()
        .expect("aggregator active")
        .epoch;

    // The equivocator signs the CANONICAL hash first (counts), then a CONFLICTING one.
    let mut pv1 = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: cp,
        checkpoint_hash: block.hash,
        voter_id: equivocator,
        sig_bls: vec![],
        auth_sig: Vec::new(),
    };
    pv1.sig_bls = sign_bls(&equiv_bls, &pv1.signing_message());
    pv1.auth_sig = sign_bls(&equiv_bls, &pv1.auth_signing_message());
    bc.handle_prevote(pv1).expect("canonical prevote accepted");

    let mut pv2 = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: cp,
        checkpoint_hash: "CONFLICTING_HASH".to_string(),
        voter_id: equivocator,
        sig_bls: vec![],
        auth_sig: Vec::new(),
    };
    pv2.sig_bls = sign_bls(&equiv_bls, &pv2.signing_message());
    pv2.auth_sig = sign_bls(&equiv_bls, &pv2.auth_signing_message());
    let root_before_gossip = bc.state.calculate_state_root();
    // The conflicting vote does not count (hash mismatch); it queues evidence for the next block
    // without mutating committed AccountState on P2P gossip.
    let _ = bc.handle_prevote(pv2);
    assert_eq!(
        bc.state.calculate_state_root(),
        root_before_gossip,
        "gossip equivocation must not mutate state_root outside block execution"
    );
    let _ = bc
        .produce_block(honest)
        .expect("commit block carrying slashing report");

    // After the slash: the equivocator is jailed (Slashed) and 50% of the stake is cut.
    let after = bc
        .state
        .registry
        .get(&equivocator, roles::VALIDATOR)
        .expect("still present after slash");
    assert!(
        matches!(after.status, MemberStatus::Slashed),
        "the equivocator must be jailed, got: {:?}",
        after.status
    );
    assert_eq!(
        after.stake, 5_000,
        "double-sign must slash 50 percent (10000 -> 5000)"
    );
    // The honest validator is unaffected.
    let honest_reg = bc.state.registry.get(&honest, roles::VALIDATOR).unwrap();
    assert!(matches!(honest_reg.status, MemberStatus::Active));
    assert_eq!(honest_reg.stake, 10_000);
}

// Equivocation -> slash -> KALICILIK (snapshot round-trip)

/// A snapshot is taken AFTER the equivocation is produced and the slash applied
/// (`try_to_bytes`) and restored (`from_snapshot_v2`). It verifies the persistent slashing
/// history record survives and is byte-identical.
#[test]
fn equivocation_slashing_record_survives_snapshot_roundtrip() {
    use crate::chain::snapshot::{StateSnapshotV2, StateSnapshotV2Params};
    use crate::core::account::AccountState;
    use crate::registry::evidence::SlashingProof;

    // A BLS-keyed equivocator + an honest producer.
    let mut esk = [0u8; 64];
    esk[0] = 44;
    let equiv_bls = Scalar::from_bytes_wide(&esk);
    let equiv_pk = G2Affine::from(G2Projective::generator() * equiv_bls)
        .to_compressed()
        .to_vec();
    let equivocator = test_addr_from_byte(2u8);
    let honest = test_addr_from_byte(1u8);
    let (honest_bls, honest_pk) = make_test_key(55);

    let consensus = Arc::new(PoWEngine::new(0));
    let dir = tempfile::tempdir().expect("temp dir");
    let store = crate::persistence::db::Storage::new(dir.path().to_str().unwrap()).expect("store");
    let metrics = Arc::new(crate::core::metrics::Metrics::new().expect("metrics"));
    let mut bc =
        Blockchain::new(consensus, Some(store), 45262, None).with_metrics(Arc::clone(&metrics));
    bc.state.add_balance(&honest, 10_000);
    bc.state.add_validator(honest, 10_000);
    bc.state.add_validator(equivocator, 10_000);
    install_consensus_keys(&mut bc, honest, &honest_bls, honest_pk);
    install_consensus_keys(&mut bc, equivocator, &equiv_bls, equiv_pk);

    let cp = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
    for _ in 1..cp {
        let _ = bc.produce_block(honest).unwrap();
    }
    let block = bc.produce_block(honest).unwrap();
    bc.start_prevote_task(block.index, block.hash.clone());
    let epoch = bc.finality_aggregator.as_ref().unwrap().epoch;

    let mut pv1 = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: cp,
        checkpoint_hash: block.hash.clone(),
        voter_id: equivocator,
        sig_bls: vec![],
        auth_sig: Vec::new(),
    };
    pv1.sig_bls = sign_bls(&equiv_bls, &pv1.signing_message());
    pv1.auth_sig = sign_bls(&equiv_bls, &pv1.auth_signing_message());
    bc.handle_prevote(pv1).expect("canonical prevote accepted");

    let mut pv2 = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: cp,
        checkpoint_hash: "CONFLICTING_HASH".to_string(),
        voter_id: equivocator,
        sig_bls: vec![],
        auth_sig: Vec::new(),
    };
    pv2.sig_bls = sign_bls(&equiv_bls, &pv2.signing_message());
    pv2.auth_sig = sign_bls(&equiv_bls, &pv2.auth_signing_message());
    let _ = bc.handle_prevote(pv2);
    let _ = bc
        .produce_block(honest)
        .expect("commit block carrying slashing report");

    // The slash was applied AND written to the persistent history.
    let history_before = bc.state.registry.slashing_history_for(&equivocator);
    assert_eq!(
        history_before.len(),
        1,
        "the equivocation must be written to the persistent history"
    );
    let rec_penalty = history_before[0].penalty;
    let rec_remaining = history_before[0].remaining_stake;
    assert!(matches!(
        history_before[0].report.proof,
        SlashingProof::DoubleSign { .. }
    ));

    // The operator reads of it: the counter, and an alarm row that a restart
    // finds again.
    assert_eq!(metrics.slashing_events_total.get(), 1);
    let logged = bc.quarantine_ledger.clone();
    let row = logged
        .quarantined_entities
        .get(equivocator.as_bytes())
        .expect("the offender is on the ledger");
    assert!(matches!(
        row.reason,
        crate::registry::QuarantineReason::OperatorSlash(_)
    ));
    assert_eq!(logged.alarms.len(), 1);
    assert_eq!(
        logged.alarms.values().next().unwrap().code,
        "OPERATOR_SLASH"
    );
    let _ = bc.produce_block(honest).expect("a block without a slash");
    assert_eq!(metrics.slashing_events_total.get(), 1);
    assert_eq!(bc.quarantine_ledger, logged);

    // Take a snapshot -> restore it.
    let params = StateSnapshotV2Params {
        height: cp,
        block_hash: block.hash,
        genesis_hash: "aa".repeat(32),
        chain_id: 45262,
        finalized_height: 0,
        finalized_hash: String::new(),
        finality_certificates: vec![],
    };
    let v2 = StateSnapshotV2::from_state(&bc.state, params);
    let bytes = v2.try_to_bytes().expect("snapshot serialize must succeed");
    let restored = StateSnapshotV2::from_bytes(&bytes).expect("snapshot deserialize");
    let restored_state = AccountState::from_snapshot_v2(&restored);

    // The record survives and is byte-identical.
    let history_after = restored_state.registry.slashing_history_for(&equivocator);
    assert_eq!(
        history_after.len(),
        1,
        "the record must not be lost after restore"
    );
    assert_eq!(history_after[0].report.offender, equivocator);
    assert_eq!(history_after[0].penalty, rec_penalty);
    assert_eq!(history_after[0].remaining_stake, rec_remaining);
    assert!(matches!(
        history_after[0].report.proof,
        SlashingProof::DoubleSign { .. }
    ));

    // A start reads the ledger back from the store. (The balances of this
    // chain were set by hand, so no replay reaches its state.)
    let stored = bc
        .storage
        .as_ref()
        .and_then(|store| store.load_quarantine_ledger().expect("readable"));
    assert_eq!(stored, Some(logged));
}

// Repeated invalid signatures -> rate-limit based slash

/// A validator sends as many invalid-signature votes as the threshold
/// (`max_invalid_votes_per_epoch`) allows -> a slash is triggered through the end-to-end `handle_prevote` flow.
#[test]
fn repeated_invalid_signatures_trigger_slash() {
    use crate::registry::params::RegistryParams;

    let honest = test_addr_from_byte(1u8);
    let spammer = test_addr_from_byte(2u8);
    // Give the spammer a real BLS key (so it passes the membership check) but let it send
    // an invalid signature.
    let mut ssk = [0u8; 64];
    ssk[0] = 55;
    let spammer_bls = Scalar::from_bytes_wide(&ssk);
    let spammer_pk = G2Affine::from(G2Projective::generator() * spammer_bls)
        .to_compressed()
        .to_vec();

    let consensus = Arc::new(PoWEngine::new(0));
    let mut bc = Blockchain::new(consensus, None, 45262, None);
    bc.state.add_balance(&honest, 10_000);
    bc.state.add_validator(honest, 10_000);
    bc.state.add_validator(spammer, 10_000);
    bc.state
        .validators
        .get_mut(&spammer)
        .unwrap()
        .bls_public_key = spammer_pk;

    // Speed the test up with a small threshold.
    let threshold = 3u64;
    bc.state.registry.set_params(RegistryParams {
        max_invalid_votes_per_epoch: threshold,
        ..RegistryParams::default()
    });

    let cp = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
    for _ in 1..cp {
        let _ = bc.produce_block(honest).unwrap();
    }
    let block = bc.produce_block(honest).unwrap();
    bc.start_prevote_task(block.index, block.hash.clone());
    let epoch = bc.finality_aggregator.as_ref().unwrap().epoch;

    // Threshold-1 invalid signatures: no slash yet.: the
    // spam is self-authenticated under the spammer's key - only distinct votes
    // the validator's own key vouches for can count against the validator.
    for i in 0..(threshold - 1) {
        let mut bad_sig = vec![0u8; 48];
        bad_sig[0] = i as u8;
        let mut bad = Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch,
            checkpoint_height: cp,
            checkpoint_hash: block.hash.clone(),
            voter_id: spammer,
            sig_bls: bad_sig, // invalid
            auth_sig: Vec::new(),
        };
        bad.auth_sig = crate::chain::finality::sign_bls(&spammer_bls, &bad.auth_signing_message());
        let _ = bc.handle_prevote(bad);
    }
    let mid = bc.state.registry.get(&spammer, roles::VALIDATOR).unwrap();
    assert!(
        matches!(mid.status, MemberStatus::Active),
        "there must be no slash below the threshold"
    );
    assert_eq!(mid.stake, 10_000);

    // An invalid signature past the threshold -> slash (the spam
    // authenticates itself under the spammer's key).
    let mut final_bad_sig = vec![0u8; 48];
    final_bad_sig[0] = threshold as u8;
    let mut bad = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: cp,
        checkpoint_hash: block.hash,
        voter_id: spammer,
        sig_bls: final_bad_sig,
        auth_sig: Vec::new(),
    };
    bad.auth_sig = crate::chain::finality::sign_bls(&spammer_bls, &bad.auth_signing_message());
    let _ = bc.handle_prevote(bad);
    let _ = bc
        .produce_block(honest)
        .expect("commit block carrying spam report");

    let after = bc.state.registry.get(&spammer, roles::VALIDATOR).unwrap();
    assert!(
        matches!(after.status, MemberStatus::Slashed),
        "crossing the threshold must slash and jail, got: {:?}",
        after.status
    );
    // The MaliciousBehaviour rate is 100% (approved decision): the stake is zeroed.
    assert_eq!(
        after.stake, 0,
        "invalid-sig spam must slash 100 percent as MaliciousBehaviour"
    );
    // There is an InvalidSignatureSpam record in the persistent history.
    let hist = bc.state.registry.slashing_history_for(&spammer);
    assert_eq!(hist.len(), 1);
    assert!(matches!(
        hist[0].report.proof,
        crate::registry::evidence::SlashingProof::InvalidSignatureSpam { .. }
    ));
    // The honest validator is unaffected.
    assert!(matches!(
        bc.state
            .registry
            .get(&honest, roles::VALIDATOR)
            .unwrap()
            .status,
        MemberStatus::Active
    ));
}

/// A number of invalid signatures BELOW the threshold does not trigger a slash (false-positive
/// Yok).
#[test]
fn invalid_signatures_below_threshold_do_not_slash() {
    use crate::registry::params::RegistryParams;

    let honest = test_addr_from_byte(1u8);
    let spammer = test_addr_from_byte(2u8);
    let mut ssk = [0u8; 64];
    ssk[0] = 66;
    let spammer_bls = Scalar::from_bytes_wide(&ssk);
    let spammer_pk = G2Affine::from(G2Projective::generator() * spammer_bls)
        .to_compressed()
        .to_vec();

    let consensus = Arc::new(PoWEngine::new(0));
    let mut bc = Blockchain::new(consensus, None, 45262, None);
    bc.state.add_balance(&honest, 10_000);
    bc.state.add_validator(honest, 10_000);
    bc.state.add_validator(spammer, 10_000);
    bc.state
        .validators
        .get_mut(&spammer)
        .unwrap()
        .bls_public_key = spammer_pk;

    let threshold = 5u64;
    bc.state.registry.set_params(RegistryParams {
        max_invalid_votes_per_epoch: threshold,
        ..RegistryParams::default()
    });

    let cp = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
    for _ in 1..cp {
        let _ = bc.produce_block(honest).unwrap();
    }
    let block = bc.produce_block(honest).unwrap();
    bc.start_prevote_task(block.index, block.hash.clone());
    let epoch = bc.finality_aggregator.as_ref().unwrap().epoch;

    // Threshold-1 invalid signatures: NO slash.
    for i in 0..(threshold - 1) {
        let mut bad_sig = vec![0u8; 48];
        bad_sig[0] = i as u8;
        let mut bad = Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch,
            checkpoint_height: cp,
            checkpoint_hash: block.hash.clone(),
            voter_id: spammer,
            sig_bls: bad_sig,
            auth_sig: Vec::new(),
        };
        // Authenticated, so the vote may incriminate its own sender:
        // the vote signature is the invalid part.
        bad.auth_sig = sign_bls(&spammer_bls, &bad.auth_signing_message());
        let _ = bc.handle_prevote(bad);
    }

    let reg = bc.state.registry.get(&spammer, roles::VALIDATOR).unwrap();
    assert!(
        matches!(reg.status, MemberStatus::Active),
        "there must be no slash below the threshold"
    );
    assert_eq!(reg.stake, 10_000);
    assert!(bc.state.registry.slashing_history_for(&spammer).is_empty());
    assert_eq!(
        bc.local_invalid_votes.invalid_count(&spammer),
        threshold - 1
    );
}

/// End to end: `Blockchain::handle_prevote` refuses a vote with an invalid BLS
/// signature at ingest - it never enters the aggregate and state does not change.
#[test]
fn blockchain_rejects_invalid_vote_signature_at_ingest() {
    let mut hsk = [0u8; 64];
    hsk[0] = 33;
    let honest_bls = Scalar::from_bytes_wide(&hsk);
    let honest_pk = G2Affine::from(G2Projective::generator() * honest_bls)
        .to_compressed()
        .to_vec();
    let honest = test_addr_from_byte(1u8);

    let consensus = Arc::new(PoWEngine::new(0));
    let mut bc = Blockchain::new(consensus, None, 45262, None);
    bc.state.add_balance(&honest, 10_000);
    bc.state.add_validator(honest, 10_000);
    bc.state.validators.get_mut(&honest).unwrap().bls_public_key = honest_pk;

    let cp = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
    for _ in 1..cp {
        let _ = bc.produce_block(honest).unwrap();
    }
    let block = bc.produce_block(honest).unwrap();
    bc.start_prevote_task(block.index, block.hash.clone());
    let epoch = bc.finality_aggregator.as_ref().unwrap().epoch;

    // A garbage vote WITHOUT authentication is dropped
    // without attributing anything to the named validator - anybody can put
    // any name in a message, so the tick is only reachable through the
    // voter's own authenticated signature (self-incrimination).
    let spoofed = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: cp,
        checkpoint_hash: block.hash.clone(),
        voter_id: honest,
        sig_bls: vec![0u8; 48],
        auth_sig: Vec::new(),
    };
    let err = bc
        .handle_prevote(spoofed)
        .expect_err("unauthenticated garbage must be rejected");
    assert!(err.contains("Unauthenticated"));
    assert_eq!(
        bc.local_invalid_votes.invalid_count(&honest),
        0,
        "a spoofed vote must not tick the named validator"
    );

    // The same vote AUTHENTICATED under the victim's key is self-incriminating:
    // the vote signature is still garbage, so it is refused and the tick counts.
    let mut hsk = [0u8; 64];
    hsk[0] = 33;
    let honest_sk = Scalar::from_bytes_wide(&hsk);
    let mut bad = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: cp,
        checkpoint_hash: block.hash,
        voter_id: honest,
        sig_bls: vec![0u8; 48],
        auth_sig: Vec::new(),
    };
    bad.auth_sig = crate::chain::finality::sign_bls(&honest_sk, &bad.auth_signing_message());
    let err = bc
        .handle_prevote(bad)
        .expect_err("authenticated garbage must be rejected");
    assert!(err.contains("Invalid prevote signature"));
    assert_eq!(bc.local_invalid_votes.invalid_count(&honest), 1);
    assert_eq!(
        bc.finality_aggregator.as_ref().unwrap().prevotes.len(),
        0,
        "an invalid vote must not enter the aggregate"
    );
}

#[test]
fn gossip_equivocation_orders_converge_and_forged_reports_fail_block_validation() {
    use crate::chain::finality::sign_bls;

    let mut esk = [0u8; 64];
    esk[0] = 55;
    let equiv_bls = Scalar::from_bytes_wide(&esk);
    let equiv_pk = G2Affine::from(G2Projective::generator() * equiv_bls)
        .to_compressed()
        .to_vec();
    let equivocator = test_addr_from_byte(21u8);
    let honest = test_addr_from_byte(22u8);

    let mut hsk = [0u8; 64];
    hsk[0] = 66;
    let honest_bls = Scalar::from_bytes_wide(&hsk);
    let honest_pk = G2Affine::from(G2Projective::generator() * honest_bls)
        .to_compressed()
        .to_vec();

    let mut node_a = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    node_a.state.add_balance(&equivocator, 10_000);
    node_a.state.add_balance(&honest, 10_000);
    node_a.state.add_validator(equivocator, 10_000);
    node_a.state.add_validator(honest, 10_000);
    install_consensus_keys(&mut node_a, equivocator, &equiv_bls, equiv_pk);
    install_consensus_keys(&mut node_a, honest, &honest_bls, honest_pk);

    let cp = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
    for _ in 1..=cp {
        let _ = node_a.produce_block(honest).unwrap();
    }
    let mut node_b = node_a.clone();
    let tip_hash = node_a.chain.last().unwrap().hash.clone();
    node_a.start_prevote_task(cp, tip_hash.clone());
    node_b.start_prevote_task(cp, tip_hash.clone());
    let epoch = node_a.finality_aggregator.as_ref().unwrap().epoch;

    let mut pv1 = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: cp,
        checkpoint_hash: tip_hash,
        voter_id: equivocator,
        sig_bls: Vec::new(),
        auth_sig: Vec::new(),
    };
    pv1.sig_bls = sign_bls(&equiv_bls, &pv1.signing_message());
    pv1.auth_sig = sign_bls(&equiv_bls, &pv1.auth_signing_message());

    let mut pv2 = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch,
        checkpoint_height: cp,
        checkpoint_hash: "CONFLICTING_FORK_HASH".to_string(),
        voter_id: equivocator,
        sig_bls: Vec::new(),
        auth_sig: Vec::new(),
    };
    pv2.sig_bls = sign_bls(&equiv_bls, &pv2.signing_message());
    pv2.auth_sig = sign_bls(&equiv_bls, &pv2.auth_signing_message());

    // Asymmetric P2P gossip: Node A observes both conflicting votes (equivocation),
    // whereas Node B only receives the canonical prevote. Neither mutates state_root out-of-block.
    let root_before = node_a.state.calculate_state_root();
    node_a.handle_prevote(pv1.clone()).unwrap();
    let _ = node_a.handle_prevote(pv2);
    node_b.handle_prevote(pv1).unwrap();
    assert_eq!(node_a.state.calculate_state_root(), root_before);
    assert_eq!(node_b.state.calculate_state_root(), root_before);

    // Block produced by Node A carries self-verifying slashing report; Node B converges identically.
    let slash_block = node_a.produce_block(honest).unwrap();
    let mut forged = slash_block.clone();
    if let Some(ref mut reports) = forged.slashing_reports {
        if let crate::registry::evidence::SlashingProof::DoubleSign {
            ref mut signature_2,
            ..
        } = reports[0].proof
        {
            signature_2[0] ^= 0xFF;
        }
    }
    forged.hash = forged.calculate_hash();
    let err = node_b
        .validate_and_add_block(forged)
        .expect_err("forged slashing signature in block must be rejected");
    assert!(err.contains("failed verification"), "unexpected err: {err}");

    node_b.validate_and_add_block(slash_block).unwrap();
    assert_eq!(
        node_a.state.calculate_state_root(),
        node_b.state.calculate_state_root()
    );
}

#[test]
fn forged_or_duplicated_invalid_signature_spam_reports_fail_block_validation() {
    use crate::registry::params::RegistryParams;

    let mut hsk = [0u8; 64];
    hsk[0] = 41;
    let honest_bls = Scalar::from_bytes_wide(&hsk);
    let honest_pk = G2Affine::from(G2Projective::generator() * honest_bls)
        .to_compressed()
        .to_vec();
    let honest = test_addr_from_byte(21u8);
    let producer = test_addr_from_byte(22u8);

    let mut node_a = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    node_a.state.add_balance(&honest, 50_000);
    node_a.state.add_balance(&producer, 50_000);
    node_a.state.add_validator(honest, 10_000);
    node_a.state.add_validator(producer, 10_000);
    install_consensus_keys(&mut node_a, honest, &honest_bls, honest_pk);
    node_a.state.registry.set_params(RegistryParams {
        max_invalid_votes_per_epoch: 3,
        ..RegistryParams::default()
    });
    let mut node_b = node_a.clone();
    let template = node_a.produce_block(producer).unwrap();

    // Case 1: honest gossiped vote lifted with unrelated garbage signature fails binding check.
    let mut honest_vote = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch: 0,
        checkpoint_height: 10,
        checkpoint_hash: "ab".repeat(32),
        voter_id: honest,
        sig_bls: Vec::new(),
        auth_sig: Vec::new(),
    };
    honest_vote.sig_bls = sign_bls(&honest_bls, &honest_vote.signing_message());
    honest_vote.auth_sig = sign_bls(&honest_bls, &honest_vote.auth_signing_message());

    let forged_samples: Vec<_> = (0..3u8)
        .map(|i| {
            let mut garbage = vec![0u8; 48];
            garbage[0] = i;
            (
                honest_vote.auth_signing_message(),
                honest_vote.auth_sig.clone(),
                honest_vote.signing_message(),
                garbage,
            )
        })
        .collect();
    let mut forged_block = template.clone();
    forged_block.slashing_reports = Some(vec![
        crate::registry::evidence::SlashingReport::consensus_invalid_signature_spam_with_samples(
            honest,
            roles::VALIDATOR,
            0,
            3,
            3,
            forged_samples,
            None,
        ),
    ]);
    forged_block.hash = forged_block.calculate_hash();
    let err = node_b
        .validate_and_add_block(forged_block)
        .expect_err("honest vote auth_sig lifted with garbage sig_bls must be rejected");
    assert!(err.contains("does not bind"), "got: {err}");

    // Case 2: one genuine invalid vote repeated `threshold` times fails duplicate check.
    let mut one_bad = Prevote {
        chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
        epoch: 0,
        checkpoint_height: 10,
        checkpoint_hash: "cd".repeat(32),
        voter_id: honest,
        sig_bls: vec![7u8; 48],
        auth_sig: Vec::new(),
    };
    one_bad.auth_sig = sign_bls(&honest_bls, &one_bad.auth_signing_message());
    let sample = (
        one_bad.auth_signing_message(),
        one_bad.auth_sig.clone(),
        one_bad.signing_message(),
        one_bad.sig_bls,
    );
    let mut dup_block = template.clone();
    dup_block.slashing_reports = Some(vec![
        crate::registry::evidence::SlashingReport::consensus_invalid_signature_spam_with_samples(
            honest,
            roles::VALIDATOR,
            0,
            3,
            3,
            vec![sample.clone(), sample.clone(), sample],
            None,
        ),
    ]);
    dup_block.hash = dup_block.calculate_hash();
    let dup_err = node_b
        .validate_and_add_block(dup_block)
        .expect_err("duplicate spam samples must be rejected");
    assert!(dup_err.contains("duplicate"), "got: {dup_err}");

    // A complete, distinct and genuinely authenticated set from another
    // chain is not evidence of a local-chain offence.
    let foreign_samples: Vec<_> = (0..3u64)
        .map(|i| {
            let mut vote = Prevote {
                chain_id: OTHER_CHAIN_ID,
                epoch: 0,
                checkpoint_height: 10 + i,
                checkpoint_hash: "ef".repeat(32),
                voter_id: honest,
                sig_bls: vec![7u8; 48],
                auth_sig: Vec::new(),
            };
            vote.auth_sig = sign_bls(&honest_bls, &vote.auth_signing_message());
            let auth_message = vote.auth_signing_message();
            let vote_message = vote.signing_message();
            (auth_message, vote.auth_sig, vote_message, vote.sig_bls)
        })
        .collect();
    let mut foreign_block = template;
    foreign_block.slashing_reports =
        Some(vec![
        crate::registry::evidence::SlashingReport::consensus_invalid_signature_spam_with_samples(
            honest, roles::VALIDATOR, 0, 3, 3, foreign_samples, None,
        ),
    ]);
    foreign_block.hash = foreign_block.calculate_hash();
    let foreign_err = node_b
        .validate_and_add_block(foreign_block)
        .expect_err("foreign-chain votes cannot slash on this chain");
    assert!(
        foreign_err.contains("does not bind this chain"),
        "got: {foreign_err}"
    );
    assert_eq!(node_b.state.validators[&honest].stake, 10_000);
}

#[test]
fn block_header_double_sign_without_full_headers_is_rejected_in_slashing_reports() {
    let mut node_a = Blockchain::new(
        std::sync::Arc::new(crate::consensus::PoWEngine::new(0)),
        None,
        45262,
        None,
    );
    let kp = crate::crypto::primitives::KeyPair::from_seed(&[0x33; 32]).unwrap();
    let victim = Address::from(kp.public_key_bytes());
    let producer = Address::from([0xAA; 32]);
    node_a.state.add_balance(&victim, 50_000);
    node_a.state.add_balance(&producer, 50_000);
    node_a.state.add_validator(victim, 10_000);
    node_a.state.add_validator(producer, 10_000);
    let mut node_b = node_a.clone();

    let h1 = [0x11u8; 32];
    let h2 = [0x22u8; 32];
    let sig1 = kp.sign(&h1).to_vec();
    let sig2 = kp.sign(&h2).to_vec();
    let report = crate::registry::evidence::SlashingReport::consensus_double_sign(
        victim,
        crate::registry::evidence::SlashingProof::DoubleSign {
            height: 1,
            kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
            epoch: None,
            block_hash_1: hex::encode(h1),
            block_hash_2: hex::encode(h2),
            signature_1: sig1,
            signature_2: sig2,
        },
        None,
    );

    let mut malicious_block = node_a.produce_block(producer).expect("build template");
    malicious_block.slashing_reports = Some(vec![report]);
    malicious_block.hash = malicious_block.calculate_hash();
    let err = node_b
        .validate_and_add_block(malicious_block)
        .expect_err("bare BlockHeader double-sign in slashing_reports must be rejected");
    assert!(err.contains("slashing_evidence"), "got: {err}");
    assert_eq!(node_b.state.validators[&victim].stake, 10_000);
    assert!(node_b.state.validators[&victim].active);
}

#[test]
fn oversized_checkpoint_hash_is_refused_and_oversized_pending_report_is_dropped() {
    let mut node = Blockchain::new(
        std::sync::Arc::new(crate::consensus::PoWEngine::new(0)),
        None,
        45262,
        None,
    );
    let voter = Address::from([0x44; 32]);
    let producer = Address::from([0xBB; 32]);
    node.state.add_balance(&producer, 50_000);
    node.state.add_validator(producer, 10_000);
    let prevote_err = node
        .handle_prevote(Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: "a".repeat(129),
            voter_id: voter,
            sig_bls: vec![0; 48],
            auth_sig: vec![0; 48],
        })
        .expect_err("oversized prevote checkpoint_hash must be refused");
    assert!(
        prevote_err.contains("checkpoint_hash"),
        "got: {prevote_err}"
    );

    let precommit_err = node
        .handle_precommit(Precommit {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: "b".repeat(129),
            voter_id: voter,
            sig_bls: vec![0; 48],
            auth_sig: vec![0; 48],
            lane_sig: Vec::new(),
        })
        .expect_err("oversized precommit checkpoint_hash must be refused");
    assert!(
        precommit_err.contains("checkpoint_hash"),
        "got: {precommit_err}"
    );

    // A kept early vote must not carry a megabyte in its lane half.
    let long_lane = node
        .handle_precommit(Precommit {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: "b".repeat(64),
            voter_id: voter,
            sig_bls: vec![0; 48],
            auth_sig: vec![0; 48],
            lane_sig: vec![0; crate::consensus::ldf::wire::MAX_LANE_SIGNATURE_BYTES + 1],
        })
        .expect_err("an oversized lane half must be refused");
    assert!(long_lane.contains("lane A signature"), "got: {long_lane}");

    // Seed an oversized report (> 65,536 bytes) directly into the local queue:
    // block production must drop the un-embeddable entry rather than wedging.
    node.pending_registry_slashing_reports.push(
        crate::registry::evidence::SlashingReport::consensus_invalid_signature_spam_with_samples(
            voter,
            roles::VALIDATOR,
            0,
            1,
            1,
            vec![(vec![0x55; 70_000], vec![0; 48], vec![1; 32], vec![0; 48])],
            None,
        ),
    );
    let built = node
        .produce_block(producer)
        .expect("block production self-heals when dropping oversized queued report");
    assert!(built.slashing_reports.is_none());
    assert!(node.pending_registry_slashing_reports.is_empty());
}

// 1.8 - Chain binding of votes and certificates
//
// A vote's preimage commits to the chain id it was minted for, so a vote signed
// on chain A never verifies on chain B. These tests pin the second half of that
// property: the ingest paths must refuse the vote by its chain id *before* it
// can be recorded as equivocation evidence, so an operator running the same
// validator keys on two networks cannot be slashed by replaying their honest
// votes from the other one.

/// The chain id the tests below treat as "the other network".
const OTHER_CHAIN_ID: u64 = 45262 + 1;

#[test]
fn votes_signed_for_another_chain_are_refused_at_ingest() {
    let (bls_sk, bls_pk) = make_test_key(41);
    let voter = test_addr_from_byte(7u8);

    let consensus = Arc::new(PoWEngine::new(0));
    let mut bc = Blockchain::new(consensus, None, 45262, None);
    assert_eq!(bc.chain_id, 45262);
    bc.state.add_balance(&voter, 10_000);
    bc.state.add_validator(voter, 10_000);
    install_consensus_keys(&mut bc, voter, &bls_sk, bls_pk);

    let cp = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
    for _ in 1..cp {
        let _ = bc.produce_block(voter).unwrap();
    }
    let block = bc.produce_block(voter).unwrap();
    bc.start_prevote_task(block.index, block.hash.clone());
    let epoch = bc.finality_aggregator.as_ref().unwrap().epoch;

    // Correctly signed, but for another chain: the preimage carries the other
    // chain id, so it would verify nowhere on this one.
    let mut foreign_prevote =
        signed_prevote_with_chain(&bls_sk, OTHER_CHAIN_ID, epoch, cp, &block.hash, voter);
    foreign_prevote.auth_sig = sign_bls(&bls_sk, &foreign_prevote.auth_signing_message());
    let err = bc
        .handle_prevote(foreign_prevote)
        .expect_err("a vote for another chain must be refused");
    assert!(err.contains("signed for chain"), "unexpected error: {err}");
    assert_eq!(
        bc.finality_aggregator.as_ref().unwrap().prevotes.len(),
        0,
        "a foreign vote must not enter the aggregate"
    );

    let mut foreign_precommit =
        signed_precommit_with_chain(&bls_sk, OTHER_CHAIN_ID, epoch, cp, &block.hash, voter);
    foreign_precommit.auth_sig = sign_bls(&bls_sk, &foreign_precommit.auth_signing_message());
    let err = bc
        .handle_precommit(foreign_precommit)
        .expect_err("a precommit for another chain must be refused");
    assert!(err.contains("signed for chain"), "unexpected error: {err}");

    // The same vote minted for THIS chain still lands, so the gate above is
    // the chain id and not the vote shape.
    let mut honest = signed_prevote_with_chain(&bls_sk, bc.chain_id, epoch, cp, &block.hash, voter);
    honest.auth_sig = sign_bls(&bls_sk, &honest.auth_signing_message());
    bc.handle_prevote(honest).expect("a local vote must land");
    assert_eq!(bc.finality_aggregator.as_ref().unwrap().prevotes.len(), 1);
}

#[test]
fn a_cross_chain_vote_pair_is_not_equivocation() {
    let (bls_sk, bls_pk) = make_test_key(43);
    let voter = test_addr_from_byte(9u8);

    let consensus = Arc::new(PoWEngine::new(0));
    let mut bc = Blockchain::new(consensus, None, 45262, None);
    bc.state.add_balance(&voter, 10_000);
    bc.state.add_validator(voter, 10_000);
    install_consensus_keys(&mut bc, voter, &bls_sk, bls_pk);

    let cp = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
    for _ in 1..cp {
        let _ = bc.produce_block(voter).unwrap();
    }
    let block = bc.produce_block(voter).unwrap();
    bc.start_prevote_task(block.index, block.hash.clone());
    let epoch = bc.finality_aggregator.as_ref().unwrap().epoch;

    // Vote 1: this chain, this checkpoint. Counts.
    let mut local = signed_prevote_with_chain(&bls_sk, bc.chain_id, epoch, cp, &block.hash, voter);
    local.auth_sig = sign_bls(&bls_sk, &local.auth_signing_message());
    bc.handle_prevote(local).expect("local vote lands");

    // Vote 2: the SAME voter and height, a DIFFERENT hash, but minted for the
    // other chain. An honest operator running both networks produces exactly
    // this pair; it must be refused as foreign, never booked as a double-sign.
    let mut foreign =
        signed_prevote_with_chain(&bls_sk, OTHER_CHAIN_ID, epoch, cp, &block.hash, voter);
    foreign.checkpoint_hash = "another-chain-checkpoint".to_string();
    foreign.sig_bls = sign_bls(&bls_sk, &foreign.signing_message());
    foreign.auth_sig = sign_bls(&bls_sk, &foreign.auth_signing_message());
    let err = bc
        .handle_prevote(foreign)
        .expect_err("foreign vote must be refused");
    assert!(err.contains("signed for chain"), "unexpected error: {err}");

    let evidence = bc
        .finality_aggregator
        .as_mut()
        .expect("aggregator running")
        .take_detected_equivocations();
    assert!(
        evidence.is_empty(),
        "a cross-chain pair is two honest votes, not equivocation; got {evidence:?}"
    );
    assert_eq!(
        bc.local_invalid_votes.invalid_count(&voter),
        0,
        "a foreign vote must not tick the honest voter either"
    );
}

#[test]
fn a_finality_cert_from_another_chain_is_refused() {
    use crate::core::chain_config::FINALITY_CHECKPOINT_INTERVAL;

    let voter = test_addr_from_byte(11u8);
    let consensus = Arc::new(PoWEngine::new(0));
    let mut bc = Blockchain::new(consensus, None, 45262, None);
    bc.state.add_balance(&voter, 10_000);
    bc.state.add_validator(voter, 10_000);

    let cp = FINALITY_CHECKPOINT_INTERVAL;
    for _ in 1..cp {
        let _ = bc.produce_block(voter).unwrap();
    }
    let block = bc.produce_block(voter).unwrap();

    // The certificate is refused on its chain id before any aggregate BLS work,
    // so the signature contents do not have to be valid for this test.
    let cert = crate::chain::finality::FinalityCert {
        epoch: 1,
        checkpoint_height: block.index,
        checkpoint_hash: block.hash,
        chain_id: OTHER_CHAIN_ID,
        agg_sig_bls: vec![0u8; 48],
        bitmap: vec![1],
        set_hash: String::new(),
        seat_table_version: 0,
    };
    let err = bc
        .handle_finality_cert(cert)
        .expect_err("a certificate for another chain must be refused");
    assert!(err.contains("for chain"), "unexpected error: {err}");
    assert_eq!(
        bc.finalized_height, 0,
        "a foreign certificate must not advance finality"
    );
}

#[test]
fn stale_epoch_cert_is_refused_for_later_checkpoint() {
    let voter = test_addr_from_byte(0x77);
    let consensus = Arc::new(PoWEngine::new(0));
    let mut bc = Blockchain::new(consensus, None, 45262, None);
    bc.state.add_balance(&voter, 10_000);
    bc.state.add_validator(voter, 10_000);

    let epoch_len = crate::core::chain_config::epoch_len_for_chain_id(bc.chain_id);
    let interval =
        crate::core::chain_config::finality_checkpoint_interval_for_chain_id(bc.chain_id);
    assert!(epoch_len > 0 && interval > 0);
    let checkpoint_height = epoch_len.div_ceil(interval) * interval;
    for _ in 0..checkpoint_height {
        bc.produce_block(voter).expect("produce checkpoint history");
    }
    let block = bc.chain.last().expect("checkpoint").clone();
    assert_eq!(block.index, checkpoint_height);
    // The protocol derives the epoch from the height, not an edited block
    // field. Exercise a genuine later checkpoint without forging its metadata.
    let expected_epoch = block.index / epoch_len;
    assert!(expected_epoch > 0);
    let stale_epoch = expected_epoch - 1;

    let stale_cert = crate::chain::finality::FinalityCert {
        epoch: stale_epoch,
        checkpoint_height: block.index,
        checkpoint_hash: block.hash,
        chain_id: 45262,
        agg_sig_bls: vec![0u8; 48],
        bitmap: vec![1],
        set_hash: String::new(),
        seat_table_version: 0,
    };
    let cert_err = bc
        .handle_finality_cert(stale_cert)
        .expect_err("stale-epoch finality certificate must be refused");
    assert!(
        cert_err.contains(&format!(
            "epoch {stale_epoch} does not match epoch {expected_epoch}"
        )),
        "unexpected error: {cert_err}"
    );
    assert_eq!(bc.finalized_height, 0);
}

/// Real BLS keys and lane A (BUDL) keys for the precommit ingress
/// regressions. Every validator sits in lane A; `committee` holds the lane B
/// (LMS) signers when the harness was built with a committee.
struct PqPrecommitHarness {
    node: Blockchain,
    keys: Vec<(Address, ValidatorKeys)>,
    snapshot: ValidatorSetSnapshot,
    height: u64,
    hash: String,
    committee: Vec<([u8; 32], crate::consensus::ldf::sig::LaneSigner)>,
}

impl PqPrecommitHarness {
    fn new() -> Result<Self, String> {
        Self::build(false)
    }

    /// A harness whose state also holds a four-seat lane B committee, so the
    /// checkpoint needs its LDF certificate to finalize.
    fn with_committee() -> Result<Self, String> {
        Self::build(true)
    }

    fn build(with_committee: bool) -> Result<Self, String> {
        use crate::consensus::ldf::lanes::{LaneMember, WorkMember};
        use crate::consensus::ldf::sig::LaneSigner;
        let mut node = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let mut keys = Vec::new();
        for index in 0..4 {
            let address = addr_for(index);
            let validator_keys = ValidatorKeys::generate().map_err(|error| error.to_string())?;
            node.state.add_balance(&address, 50_000);
            node.state.add_validator(address, 10_000);
            let validator = node.state.validators.get_mut(&address).ok_or("validator")?;
            let bls = validator_keys.bls_key.as_ref().ok_or("BLS key")?;
            validator.bls_public_key = bls.public_key.clone();
            validator.pop_signature = sign_bls_pop(
                &bls.secret_key,
                &pop_signing_message(node.chain_id, &address, &validator.bls_public_key),
            );
            let lane_key = validator_keys
                .lane_signer(node.chain_id)
                .map_err(|error| error.to_string())?
                .key();
            validator.lane_key = lane_key.to_bytes();
            validator.active = true;
            node.state
                .settlement
                .ldf
                .lane_a
                .insert(LaneMember {
                    id: address.0,
                    weight: 10_000,
                    key: lane_key,
                    export_key: Vec::new(),
                    next: None,
                    standby: None,
                })
                .map_err(|error| format!("{error:?}"))?;
            keys.push((address, validator_keys));
        }
        let mut committee = Vec::new();
        if with_committee {
            for seat in 0..4u8 {
                let id = [0xB0 | seat; 32];
                let signer = LaneSigner::lms(
                    budlum_budl::lms::LmsHeight::H5,
                    [0x50 | seat; 32],
                    [seat; 16],
                );
                node.state
                    .settlement
                    .ldf
                    .committee
                    .insert(LaneMember {
                        id,
                        weight: 1,
                        key: signer.key(),
                        export_key: Vec::new(),
                        next: None,
                        standby: None,
                    })
                    .map_err(|error| format!("{error:?}"))?;
                node.state.settlement.work_lane.members.insert(
                    id,
                    WorkMember {
                        bond: 10_000,
                        key: signer.key(),
                        hcle_commitment: [0; 32],
                        last_leaf: None,
                        recent_leaves: Vec::new(),
                        work_credit: 0,
                        joined_epoch: 0,
                        standby: None,
                    },
                );
                committee.push((id, signer));
            }
        }
        let height =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(node.chain_id);
        let producer = keys.first().ok_or("producer")?.0;
        for _ in 0..height {
            node.produce_block(producer)
                .ok_or("checkpoint production refused")?;
        }
        let hash = node.chain.last().ok_or("checkpoint")?.hash.clone();
        node.start_prevote_task(height, hash.clone());
        let snapshot = node
            .finality_aggregator
            .as_ref()
            .ok_or("round")?
            .validator_snapshot
            .clone();
        assert_eq!(snapshot.validators.len(), 4);
        // This harness jumps straight to checkpoint 10 instead of applying
        // the epoch-boundary block that persists the validator snapshot in a
        // real chain. Record the exact round snapshot explicitly so changing
        // the alarm cannot make the test depend on the current-set fallback.
        node.validator_snapshots
            .insert(snapshot.epoch, snapshot.clone());
        Ok(Self {
            node,
            keys,
            snapshot,
            height,
            hash,
            committee,
        })
    }

    /// Hand the node the lane B attestations of the first `seats` committee
    /// members over the checkpoint subject.
    fn attest_lane_b(&mut self, seats: usize) -> Result<(), String> {
        use crate::consensus::ldf::sig::Lane;
        let subject = self
            .node
            .ldf_subjects
            .get(&self.height)
            .cloned()
            .ok_or("checkpoint subject")?;
        for (member, signer) in self.committee.iter_mut().take(seats) {
            let signature = signer.sign(self.height, &subject.message(Lane::B))?;
            self.node
                .handle_ldf_attestation(crate::consensus::ldf::aggregate::LdfAttestation {
                    lane: Lane::B,
                    checkpoint_height: self.height,
                    subject_digest: subject.digest(),
                    member: *member,
                    signature,
                })?;
        }
        Ok(())
    }

    fn drive_prevotes(&mut self) -> Result<(), String> {
        for (address, keys) in self.keys.iter().take(3) {
            let bls = keys.bls_key.as_ref().ok_or("BLS key")?;
            let mut vote = signed_prevote(
                &bls.secret_key,
                self.snapshot.epoch,
                self.height,
                &self.hash,
                *address,
            );
            vote.auth_sig = sign_bls(&bls.secret_key, &vote.auth_signing_message());
            self.node.handle_prevote(vote)?;
        }
        Ok(())
    }

    fn precommit(&self, key_index: usize) -> Result<Precommit, String> {
        let (address, keys) = self.keys.get(key_index).ok_or("key index")?;
        let bls = keys.bls_key.as_ref().ok_or("BLS key")?;
        let mut vote = signed_precommit(
            &bls.secret_key,
            self.snapshot.epoch,
            self.height,
            &self.hash,
            *address,
        );
        let subject = self
            .node
            .ldf_subjects
            .get(&self.height)
            .ok_or("checkpoint subject")?;
        vote.lane_sig = keys
            .lane_signer(self.node.chain_id)
            .map_err(|error| error.to_string())?
            .sign(
                self.height,
                &subject.message(crate::consensus::ldf::sig::Lane::A),
            )?;
        vote.auth_sig = sign_bls(&bls.secret_key, &vote.auth_signing_message());
        Ok(vote)
    }
}

#[test]
fn a_forged_certificate_cannot_buy_sync_work_before_signature_verification() -> Result<(), String> {
    let mut harness = PqPrecommitHarness::new()?;
    // The certificate names a sibling of the checkpoint block this node holds.
    // A sibling hash is a sync hint, so availability must not be consulted
    // before the invalid aggregate signature is.
    let sibling = "ee".repeat(32);
    assert_ne!(sibling, harness.hash);
    let cert = crate::chain::finality::FinalityCert {
        epoch: harness.snapshot.epoch,
        checkpoint_height: harness.height,
        checkpoint_hash: sibling,
        chain_id: harness.node.chain_id,
        agg_sig_bls: vec![0u8; 48],
        bitmap: vec![0b0000_0111],
        set_hash: harness.snapshot.set_hash.clone(),
        seat_table_version: 0,
    };
    let error = harness
        .node
        .handle_finality_cert(cert)
        .expect_err("a forged certificate must fail authentication");
    assert!(
        !error.contains("We don't have block") && !error.contains("mismatch with our block hash"),
        "an unauthenticated certificate became a sync hint: {error}"
    );
    assert!(
        harness.node.pending_finality_certs.is_empty(),
        "a forged certificate must not enter a deferred queue"
    );
    Ok(())
}

#[test]
fn quantum_alarm_requires_an_ldf_certificate_before_a_sync_hint() -> Result<(), String> {
    let mut harness = PqPrecommitHarness::new()?;
    harness.node.state.settlement.quantum.force_solved(
        crate::security::quantum_canary::CanaryId::EccK1,
        crate::security::quantum_canary::CanaryClaim {
            commit_height: 1,
            claimer: harness.keys[0].0,
            accepted_height: 2,
        },
    );
    let cert = crate::chain::finality::FinalityCert {
        epoch: harness.snapshot.epoch,
        checkpoint_height: harness.height,
        checkpoint_hash: harness.hash.clone(),
        chain_id: harness.node.chain_id,
        agg_sig_bls: vec![0u8; 48],
        bitmap: vec![0b0000_0111],
        set_hash: harness.snapshot.set_hash.clone(),
        seat_table_version: 0,
    };
    let error = harness
        .node
        .handle_finality_cert(cert)
        .expect_err("the alarm path has no LDF certificate to authenticate the hint");
    assert!(
        error.contains("Missing verified LDF certificate"),
        "{error}"
    );
    assert!(
        !error.contains("We don't have block"),
        "an unauthenticated alarm-mode certificate became a sync hint: {error}"
    );
    Ok(())
}

#[test]
fn a_stripped_precommit_cannot_win_the_duplicate_race() -> Result<(), String> {
    let mut harness = PqPrecommitHarness::new()?;
    harness.drive_prevotes()?;
    let authentic = harness.precommit(0)?;
    let mut stripped = authentic.clone();
    stripped.lane_sig.clear();
    let result = harness.node.handle_precommit(stripped);
    assert!(result.is_err(), "a stripped precommit entered the round");
    assert!(result
        .err()
        .ok_or("missing error")?
        .contains("lane A attestation"));
    assert!(harness
        .node
        .finality_aggregator
        .as_ref()
        .ok_or("round")?
        .precommits
        .is_empty());
    assert!(harness.node.handle_precommit(authentic)?.is_none());
    assert_eq!(
        harness
            .node
            .finality_aggregator
            .as_ref()
            .ok_or("round")?
            .precommits
            .len(),
        1
    );
    Ok(())
}

#[test]
fn a_stripped_early_precommit_is_not_replayed() -> Result<(), String> {
    // The lane A signature is only owed where the checkpoint needs its LDF
    // certificate: a chain with a lane B committee. There the early buffer
    // must not keep a copy a relay stripped of it.
    let mut harness = PqPrecommitHarness::with_committee()?;
    assert!(harness.node.ldf_required());
    let authentic = harness.precommit(0)?;
    let mut stripped = authentic.clone();
    stripped.lane_sig.clear();
    let result = harness.node.handle_precommit(stripped);
    assert!(result.is_err());
    let error = result.err().ok_or("missing error")?;
    assert!(error.contains("lane A attestation"), "{error}");
    harness.drive_prevotes()?;
    assert!(harness.node.handle_precommit(authentic)?.is_none());
    assert_eq!(
        harness
            .node
            .finality_aggregator
            .as_ref()
            .ok_or("round")?
            .precommits
            .len(),
        1
    );
    Ok(())
}

#[test]
fn the_aggregator_rejects_a_stripped_precommit() -> Result<(), String> {
    let mut harness = PqPrecommitHarness::new()?;
    harness.drive_prevotes()?;
    let authentic = harness.precommit(0)?;
    let mut stripped = authentic.clone();
    stripped.lane_sig.clear();
    let round = harness.node.finality_aggregator.as_mut().ok_or("round")?;
    assert!(round.add_precommit(stripped).is_err());
    assert!(round.precommits.is_empty());
    round.add_precommit(authentic)?;
    assert_eq!(round.precommits.len(), 1);
    Ok(())
}

#[test]
fn no_checkpoint_finalizes_without_its_ldf_certificate() -> Result<(), String> {
    // The state holds a lane B committee, so the BLS quorum alone does not
    // finalize: the committee never attested and no LDF certificate exists.
    let mut harness = PqPrecommitHarness::with_committee()?;
    assert!(harness.node.ldf_required());
    harness.drive_prevotes()?;
    for index in 0..3 {
        let vote = harness.precommit(index)?;
        let _ = harness.node.handle_precommit(vote);
    }
    assert!(harness.node.get_ldf_certificate(harness.height).is_none());
    assert_eq!(harness.node.finalized_height, 0);
    Ok(())
}

/// A reorg judges the certificates that wait for their lane certificate again.
/// They used to go with the old fork, though the checkpoint may lie below it.
#[test]
fn a_certificate_that_waits_for_the_lanes_waits_on_when_it_is_judged_again() -> Result<(), String> {
    let mut harness = PqPrecommitHarness::with_committee()?;
    harness.drive_prevotes()?;
    for index in 0..3 {
        let vote = harness.precommit(index)?;
        harness.node.handle_precommit(vote)?;
    }
    for _ in 0..2 {
        assert_eq!(harness.node.pending_finality_certs.len(), 1);
        assert_eq!(harness.node.finalized_height, 0);
        harness.node.retry_pending_finality_certs();
    }
    harness.attest_lane_b(3)?;
    assert_eq!(harness.node.finalized_height, harness.height);
    assert!(harness.node.pending_finality_certs.is_empty());
    Ok(())
}

#[test]
fn a_valid_hybrid_quorum_still_finalizes() -> Result<(), String> {
    let mut harness = PqPrecommitHarness::with_committee()?;
    let checkpoint = harness.node.chain.last().ok_or("checkpoint")?.clone();
    assert_eq!(checkpoint.index, harness.height);
    harness.attest_lane_b(3)?;
    harness.drive_prevotes()?;
    for index in 0..2 {
        let vote = harness.precommit(index)?;
        assert!(harness.node.handle_precommit(vote)?.is_none());
    }
    let vote = harness.precommit(2)?;
    let cert = harness
        .node
        .handle_precommit(vote)?
        .ok_or("hybrid certificate")?;
    assert_eq!(cert.checkpoint_height, harness.height);
    assert_eq!(harness.node.finalized_height, harness.height);
    let ldf = harness
        .node
        .get_ldf_certificate(harness.height)
        .ok_or("LDF certificate")?;
    assert_eq!(ldf.lane_a.len(), 3);
    assert_eq!(ldf.lane_b.len(), 3);
    assert!(harness.node.finality_aggregator.is_none());
    Ok(())
}

#[test]
fn an_invalid_nonempty_lane_attestation_cannot_claim_a_slot() -> Result<(), String> {
    let mut harness = PqPrecommitHarness::new()?;
    harness.drive_prevotes()?;
    let authentic = harness.precommit(0)?;
    let mut corrupted = authentic.clone();
    *corrupted.lane_sig.last_mut().ok_or("lane signature")? ^= 1;
    let error = harness
        .node
        .handle_precommit(corrupted)
        .err()
        .ok_or("an invalid lane signature was accepted")?;
    assert!(error.contains("Invalid lane A attestation"), "{error}");
    assert!(harness
        .node
        .finality_aggregator
        .as_ref()
        .ok_or("round")?
        .precommits
        .is_empty());
    assert!(harness.node.handle_precommit(authentic)?.is_none());
    Ok(())
}

/// A round opened over a subject the node no longer holds starts over on the
/// subject it holds, and a refusal that only reflects the node's view of the
/// checkpoint is told apart from misbehaviour. On the rehearsal network a node
/// that had just reorged refused every honest attestation as another subject,
/// banned the RPC node relaying them, and every B.U.D. push that node relayed
/// from then on closed with `ConnectionClosed`.
#[test]
fn a_superseded_round_starts_over_and_a_view_difference_is_not_misbehaviour() -> Result<(), String>
{
    use crate::consensus::ldf::aggregate::{LdfAttestation, LdfRound};
    use crate::consensus::ldf::sig::Lane;

    let mut harness = PqPrecommitHarness::with_committee()?;
    let height = harness.height;
    let held = harness
        .node
        .ldf_subjects
        .get(&height)
        .cloned()
        .ok_or("checkpoint subject")?;
    let mut superseded = held.clone();
    superseded.block_hash[0] ^= 1;
    harness
        .node
        .ldf_rounds
        .insert(height, LdfRound::new(superseded.clone()));

    harness.attest_lane_b(1)?;
    assert_eq!(
        harness.node.ldf_rounds.get(&height).map(LdfRound::digest),
        Some(held.digest())
    );

    let (member, signer) = harness.committee.get_mut(1).ok_or("seat 1")?;
    let other_subject = LdfAttestation {
        lane: Lane::B,
        checkpoint_height: height,
        subject_digest: superseded.digest(),
        member: *member,
        signature: signer.sign(height, &superseded.message(Lane::B))?,
    };
    let refusal = harness
        .node
        .handle_ldf_attestation(other_subject.clone())
        .err()
        .ok_or("another subject was taken")?;
    assert!(
        Blockchain::ldf_refusal_is_a_view_difference(&refusal),
        "{refusal}"
    );

    let ahead = LdfAttestation {
        checkpoint_height: height + 1,
        ..other_subject
    };
    let refusal = harness
        .node
        .handle_ldf_attestation(ahead)
        .err()
        .ok_or("an attestation without a subject was taken")?;
    assert!(
        Blockchain::ldf_refusal_is_a_view_difference(&refusal),
        "{refusal}"
    );

    let (member, signer) = harness.committee.get_mut(2).ok_or("seat 2")?;
    let mut forged = LdfAttestation {
        lane: Lane::B,
        checkpoint_height: height,
        subject_digest: held.digest(),
        member: *member,
        signature: signer.sign(height, &held.message(Lane::B))?,
    };
    forged.signature[5] ^= 1;
    let refusal = harness
        .node
        .handle_ldf_attestation(forged)
        .err()
        .ok_or("a forged attestation was taken")?;
    assert!(
        !Blockchain::ldf_refusal_is_a_view_difference(&refusal),
        "{refusal}"
    );
    Ok(())
}
