//! Locked blocks and certified checkpoints end to end (T0 and T1).
//!
//! A node that leads the lane B lock order locks its own tip; the next block
//! carries that lock over its parent, writes the lock hash and the ladder
//! step into its header, and a follower that holds no lane key accepts the
//! chain by verifying every lock against its own state. Once both lanes
//! attest a checkpoint, the next block carries its LDF certificate and every
//! node raises `final_height` from it.

use std::sync::Arc;

use budlum_budl::lms::LmsHeight;

use crate::chain::blockchain::Blockchain;
use crate::consensus::ldf::aggregate::LdfAttestation;
use crate::consensus::ldf::lanes::{
    committee_set, select_committee, LaneMember, WorkHcleChain, MIN_WORK_BOND,
};
use crate::consensus::ldf::lock::LaneFlags;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::{Lane, LaneKey, LaneRole, LaneSigner};
use crate::consensus::ldf::work_key::{self, WorkKeySecret};
use crate::consensus::pos::{PoSConfig, PoSEngine};
use crate::core::account::Validator;
use crate::core::address::Address;
use crate::crypto::primitives::ValidatorKeys;

const DEV: u64 = 45_262;
const MEMBER: [u8; 32] = [0xB7; 32];

/// A devnet chain with one validator and one work-lane member that holds
/// every committee seat. `leader` gives the engine the member's lane B key
/// and HCLE chain.
fn chain(keys: &ValidatorKeys, leader: bool) -> (Blockchain, Address) {
    chain_as(keys, if leader { Role::Leader } else { Role::Follower })
}

/// What the node's engine holds.
enum Role {
    /// The validator keys and the work-lane member's lane B key.
    Leader,
    /// The validator keys only: it produces, but no lane B member locks.
    ProducerOnly,
    /// The work-lane member's lane B key only, as a work-lane operator runs
    /// its node.
    WorkerOnly,
    /// The validator keys and the work-lane member's key file, as a node
    /// loads it ([`work_key_file`]).
    KeyFile(Box<work_key::WorkLaneKey>),
    /// No key at all.
    Follower,
}

fn chain_as(keys: &ValidatorKeys, role: Role) -> (Blockchain, Address) {
    let signer = LaneSigner::lms(LmsHeight::H5, [0x51; 32], [1; 16]);
    let hcle = WorkHcleChain::new(MEMBER, [0x52; 32], 16);
    chain_with(keys, role, signer.key(), hcle.commitment())
}

/// [`chain_as`] with the work-lane member registered under `lane_key` and
/// the HCLE head `commitment`.
fn chain_with(
    keys: &ValidatorKeys,
    role: Role,
    lane_key: LaneKey,
    commitment: [u8; 32],
) -> (Blockchain, Address) {
    let pubkey = Address::from(keys.sig_key.public_key_bytes());
    let signer = LaneSigner::lms(LmsHeight::H5, [0x51; 32], [1; 16]);
    let hcle = WorkHcleChain::new(MEMBER, [0x52; 32], 16);
    // The validator leads its lane A slots with the HCLE chain of its keys,
    // registered at genesis so that it is active from the first block.
    let slot_chains = || keys.hcle_chains(DEV).expect("the validator's HCLE chains");
    let engine = match role {
        Role::Leader => PoSEngine::new(PoSConfig::default(), Some(keys.clone()))
            .with_lane_b_signer(MEMBER, signer, hcle)
            .with_hcle_chains(slot_chains()),
        Role::ProducerOnly => {
            PoSEngine::new(PoSConfig::default(), Some(keys.clone())).with_hcle_chains(slot_chains())
        }
        Role::KeyFile(key) => PoSEngine::new(PoSConfig::default(), Some(keys.clone()))
            .with_work_lane_key(*key)
            .with_hcle_chains(slot_chains()),
        Role::WorkerOnly => {
            PoSEngine::new(PoSConfig::default(), None).with_lane_b_signer(MEMBER, signer, hcle)
        }
        Role::Follower => PoSEngine::new(PoSConfig::default(), None),
    };
    let mut blockchain = Blockchain::new(Arc::new(engine), None, DEV, None);
    blockchain.state.validators.clear();
    let member = lane_member(keys, keys.lane_signer(DEV).unwrap().key());
    seat_validator(&mut blockchain, keys, member);

    let settlement = &mut blockchain.state.settlement;
    let lane_a = settlement.ldf.lane_a.clone();
    settlement
        .work_lane
        .register(MEMBER, MIN_WORK_BOND, lane_key, commitment, 0, &lane_a)
        .unwrap();
    let lane_b = settlement.work_lane.lane_set();
    let seats = select_committee(
        &lane_b,
        &settlement.ldf.last_certificate,
        0,
        &LdfParams::for_chain(DEV),
    );
    settlement.ldf.committee = committee_set(&lane_b, &seats);
    settlement.ldf.committee_seats = seats;
    (blockchain, pubkey)
}

/// The lane A seat of `keys` with `key`.
fn lane_member(keys: &ValidatorKeys, key: LaneKey) -> LaneMember {
    LaneMember {
        id: keys.sig_key.public_key_bytes(),
        weight: 1000,
        key,
        export_key: Vec::new(),
        next: None,
        standby: None,
    }
}

/// Make `keys` a validator of the chain from its genesis, with the lane A
/// seat `member`.
fn seat_validator(blockchain: &mut Blockchain, keys: &ValidatorKeys, member: LaneMember) {
    let pubkey = Address::from(keys.sig_key.public_key_bytes());
    blockchain
        .fund_development_account(&pubkey)
        .expect("devnet faucet");
    let slot_chain = keys.hcle_chain(DEV).expect("the validator's HCLE chain");
    let mut validator = Validator::new(pubkey, 1000);
    validator.hcle = Some(
        crate::consensus::hash_chain_election::HcleRegistration::genesis(
            pubkey.0,
            slot_chain.commitment(),
            slot_chain.length(),
        )
        .expect("genesis HCLE registration"),
    );
    // A validator counts toward the consensus set only with its BLS key, a
    // proof of possession bound to this chain and its lane A key.
    let bls = keys.bls_key.as_ref().expect("the keys hold a BLS key");
    validator.bls_public_key = bls.public_key.clone();
    validator.pop_signature = bls.generate_pop(DEV, &pubkey);
    validator.lane_key = keys.lane_key_bytes(DEV).expect("the keys hold a lane key");
    validator.active = true;
    blockchain.state.validators.insert(pubkey, validator);
    blockchain
        .state
        .settlement
        .ldf
        .lane_a
        .insert(member)
        .unwrap();
}

#[test]
fn a_lock_leader_locks_the_tip_and_a_follower_accepts_the_locked_chain() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    assert!(leader.state.settlement.ldf.locks_active());

    let mut blocks = Vec::new();
    for height in 1..=6u64 {
        let block = leader
            .produce_block(producer)
            .unwrap_or_else(|| panic!("block {height} was not produced"));
        let lock = block
            .parent_lock
            .as_ref()
            .unwrap_or_else(|| panic!("block {height} carries no lock"));
        assert_eq!(lock.height, height - 1);
        assert_eq!(lock.leader, MEMBER);
        assert!(block.lane_flags.has(LaneFlags::LOCKED));
        assert!(!block.lane_flags.has(LaneFlags::PROVISIONAL));
        assert_eq!(block.parent_lock_hash, lock.hash());
        assert_eq!(block.ladder_index, height);
        assert_eq!(block.proposal_commit, block.proposal_commitment());
        blocks.push(block);
    }
    let member = &leader.state.settlement.work_lane.members[&MEMBER];
    assert_eq!(member.work_credit, 6);
    assert!(member.last_leaf.is_some());
    assert_eq!(leader.state.settlement.ldf.ladder.0, 6);

    // A follower without any lane key verifies every lock on its own state.
    for block in &blocks {
        follower
            .validate_and_add_block(block.clone())
            .unwrap_or_else(|e| panic!("follower refused block {}: {e}", block.index));
    }
    assert_eq!(
        follower.state.settlement.ldf.ladder,
        leader.state.settlement.ldf.ladder
    );
    assert_eq!(
        follower.state.settlement.ldf.last_lock_hash(),
        leader.state.settlement.ldf.last_lock_hash()
    );
}

/// No lane B member locks the tip (in the compose rehearsal the only lock
/// leader had locked the losing sibling of a fork and would not lock a
/// second proposal at that height). The producer waits out the rounds the
/// lock leaders get, then claims a later leader round and goes on with a
/// provisional block that a follower accepts. Before, the round was read from
/// the slot distance to the parent, which is always one on the `PoS` chain, so
/// no unlocked block ever qualified and the chain stopped.
#[test]
fn without_a_lock_over_the_parent_the_chain_goes_on_provisionally() {
    use crate::consensus::{MIN_BLOCK_INTERVAL_MS, ROUND_TIMEOUT_MS};
    let keys = ValidatorKeys::generate().unwrap();
    let (mut producer_chain, producer) = chain_as(&keys, Role::ProducerOnly);
    let (mut follower, _) = chain(&keys, false);
    assert!(producer_chain.state.settlement.ldf.locks_active());

    // Height 1 never needs a lock.
    let first = producer_chain.produce_block(producer).expect("block 1");
    follower.validate_and_add_block(first).unwrap();
    let adopted = std::time::Instant::now();

    // Nothing locks block 1: no block before the provisional round.
    assert!(producer_chain.produce_block(producer).is_none());

    let min_round = LdfParams::for_chain(DEV).provisional_min_round;
    let wait = MIN_BLOCK_INTERVAL_MS + ROUND_TIMEOUT_MS * u128::from(min_round);
    let deadline = adopted + std::time::Duration::from_secs(30);
    let second = loop {
        if let Some(block) = producer_chain.produce_block(producer) {
            break block;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the chain stopped without a lock over its parent"
        );
        std::thread::sleep(std::time::Duration::from_millis(250));
    };
    assert!(adopted.elapsed().as_millis() >= wait);
    assert!(second.parent_lock.is_none());
    assert!(second.lane_flags.has(LaneFlags::PROVISIONAL));
    assert!(
        second.nonce >= u64::from(min_round),
        "round {}",
        second.nonce
    );
    follower
        .validate_and_add_block(second.clone())
        .unwrap_or_else(|e| panic!("follower refused the provisional block: {e}"));

    // A round below the minimum is refused without a lock, so a producer
    // cannot skip the lock leaders' rounds by claiming an early one.
    let (mut fresh, _) = chain(&keys, false);
    fresh
        .validate_and_add_block(producer_chain.chain[1].clone())
        .unwrap();
    let mut early = second;
    early.nonce = 0;
    early.proposal_commit = early.proposal_commitment();
    early.sign(&keys.sig_key);
    let refused = fresh.validate_and_add_block(early).unwrap_err();
    assert!(refused.contains("MissingLock { round: 0 }"), "{refused}");
}

#[test]
fn a_block_whose_lock_was_swapped_for_a_forged_one_is_refused() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    let first = leader.produce_block(producer).unwrap();
    follower.validate_and_add_block(first).unwrap();
    let mut second = leader.produce_block(producer).unwrap();
    let lock = second.parent_lock.as_mut().unwrap();
    lock.signature[10] ^= 0xFF;
    // The lock is in the hash preimage: the tampered block no longer hashes
    // to itself, and re-hashing it breaks the producer signature.
    assert!(follower.validate_and_add_block(second.clone()).is_err());
    second.hash = second.calculate_hash();
    assert!(follower.validate_and_add_block(second).is_err());
}

#[test]
fn a_checkpoint_certificate_rides_in_the_next_block_and_raises_final_height() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    let interval = LdfParams::for_chain(DEV).checkpoint_blocks;
    let mut blocks = Vec::new();
    for _ in 0..interval {
        blocks.push(leader.produce_block(producer).unwrap());
    }
    let checkpoint = blocks.last().unwrap().clone();
    assert_eq!(checkpoint.index, interval);
    assert!(checkpoint.ldf_certificate.is_none());

    // Lane A attests in this node's precommit, lane B on its own; the round
    // gathers the certificate.
    leader
        .sign_precommit(checkpoint.epoch, interval, &checkpoint.hash, &producer)
        .unwrap();
    leader.produce_lane_b_attestation(interval).unwrap();
    let gathered = leader
        .get_ldf_certificate(interval)
        .expect("both lanes attested the checkpoint");

    let next = leader.produce_block(producer).unwrap();
    let carried = next
        .ldf_certificate
        .as_deref()
        .expect("the next block carries the certificate");
    assert_eq!(*carried, gathered);
    assert_eq!(next.ldf_certificate_digest, Some(gathered.digest()));
    let shown = crate::rpc::server::RpcServer::block_json(next.clone());
    assert_eq!(shown["ldfCertificate"]["checkpoint"], interval);
    assert_eq!(
        shown["ldfCertificate"]["digest"],
        format!("0x{}", hex::encode(gathered.digest()))
    );
    let shown = crate::rpc::server::RpcServer::block_json(checkpoint);
    assert!(shown["ldfCertificate"].is_null());
    let ldf = &leader.state.settlement.ldf;
    assert_eq!(ldf.final_height, interval);
    assert_eq!(ldf.last_certificate, gathered.digest());
    blocks.push(next);

    // The block after carries none: the certificate is recorded once.
    let after = leader.produce_block(producer).unwrap();
    assert!(after.ldf_certificate.is_none());
    blocks.push(after);

    for block in &blocks {
        follower
            .validate_and_add_block(block.clone())
            .unwrap_or_else(|e| panic!("follower refused block {}: {e}", block.index));
    }
    assert_eq!(follower.state.settlement.ldf.final_height, interval);
    assert_eq!(
        follower.state.settlement.ldf.last_certificate,
        gathered.digest()
    );
}

#[test]
fn a_block_whose_certificate_was_dropped_from_the_body_is_refused() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    let interval = LdfParams::for_chain(DEV).checkpoint_blocks;
    for _ in 0..interval {
        let block = leader.produce_block(producer).unwrap();
        follower.validate_and_add_block(block).unwrap();
    }
    let checkpoint = leader.chain[usize::try_from(interval).unwrap()].clone();
    leader
        .sign_precommit(checkpoint.epoch, interval, &checkpoint.hash, &producer)
        .unwrap();
    leader.produce_lane_b_attestation(interval).unwrap();
    let mut next = leader.produce_block(producer).unwrap();
    assert!(next.ldf_certificate.is_some());
    // The header still commits the digest; the body no longer holds it.
    next.ldf_certificate = None;
    assert!(follower.validate_and_add_block(next).is_err());
    assert_eq!(follower.state.settlement.ldf.final_height, 0);
}

#[test]
fn a_conflicting_certificate_becomes_evidence_that_slashes_both_lanes() {
    use crate::consensus::ldf::certificate::{LaneAttestation, LdfCertificate};
    use crate::core::transaction::TransactionType;

    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let interval = LdfParams::for_chain(DEV).checkpoint_blocks;
    for _ in 0..interval {
        leader.produce_block(producer).unwrap();
    }
    let checkpoint = leader.chain[usize::try_from(interval).unwrap()].clone();
    leader
        .sign_precommit(checkpoint.epoch, interval, &checkpoint.hash, &producer)
        .unwrap();
    leader.produce_lane_b_attestation(interval).unwrap();
    let ours = leader.get_ldf_certificate(interval).unwrap();

    // The same two members sign another block at the checkpoint height: a
    // restored lane A key and a lane B key whose leaf counter was reset.
    let mut subject = ours.subject;
    subject.block_hash = [0xEE; 32];
    let mut lane_a = keys.lane_signer(DEV).unwrap();
    let mut lane_b = LaneSigner::lms(LmsHeight::H5, [0x51; 32], [1; 16]);
    let other = LdfCertificate {
        lane_a: vec![LaneAttestation {
            member: producer.0,
            signature: lane_a.sign(interval, &subject.message(Lane::A)).unwrap(),
        }],
        lane_b: vec![LaneAttestation {
            member: MEMBER,
            signature: lane_b.sign(interval, &subject.message(Lane::B)).unwrap(),
        }],
        subject,
    };
    let refused = leader.import_ldf_certificate(other.clone()).unwrap_err();
    assert!(refused.contains("recorded as evidence"), "{refused}");
    assert_eq!(leader.pending_certificate_conflicts.len(), 1);
    // A second sighting records nothing more.
    assert!(leader.import_ldf_certificate(other).is_err());
    assert_eq!(leader.pending_certificate_conflicts.len(), 1);

    // The next block carries the certificate and the evidence; both lanes
    // lose their double signer.
    let block = leader.produce_block(producer).unwrap();
    assert!(block
        .transactions
        .iter()
        .any(|tx| matches!(tx.tx_type, TransactionType::Lane(_))));
    assert!(leader.pending_certificate_conflicts.is_empty());
    assert!(leader.state.validators[&producer].slashed);
    let work = &leader.state.settlement.work_lane;
    assert!(!work.members.contains_key(&MEMBER));
    assert_eq!(work.slashes.len(), 1);
    assert_eq!(work.slashes[0].member, MEMBER);
}

/// The keys of a genesis all start at slot 0, so their eras end together. No
/// validator handed its key over by itself: the operator had to run a command
/// in the last minutes of the era, and a set that did not lost its finality.
#[test]
fn a_validator_hands_its_lane_a_key_over_before_the_era_ends() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    let key_of = |chain: &Blockchain| {
        LaneKey::from_bytes(&chain.state.validators[&producer].lane_key).expect("a lane key")
    };
    let first = key_of(&leader);
    let window = LdfParams::lane_a_window(DEV);
    let last = first.era_end() * window;
    let mut sent = 0;
    for height in 1..last {
        let block = leader
            .produce_block(producer)
            .unwrap_or_else(|| panic!("no block at height {height}"));
        sent += block
            .transactions
            .iter()
            .filter(|tx| {
                matches!(
                    tx.tx_type,
                    crate::core::transaction::TransactionType::Lane(
                        crate::consensus::ldf::lane_tx::LaneTx::HandoverLaneA { .. }
                    )
                )
            })
            .count();
        follower
            .validate_and_add_block(block)
            .unwrap_or_else(|e| panic!("follower refused block {height}: {e}"));
    }
    assert_eq!(sent, 1, "one handover, not one for every block");
    let next = follower.state.settlement.ldf.lane_a_next[&producer.0].clone();
    assert_eq!(next.era_start(), first.era_end());
    assert!(next.same_signer(&first), "the same lane seed and parameter");
    assert_eq!(key_of(&follower), first);
}

/// Leave the validator of `keys` with the last `left` links of its first HCLE
/// chain.
fn with_hcle_links(node: &mut Blockchain, keys: &ValidatorKeys, left: u64) {
    let chain = keys.hcle_chain(DEV).expect("the validator's HCLE chain");
    // The reveal of `left + 1` is the head the last `left` links hang on.
    let head = chain.reveal_for_remaining(left + 1).expect("a link");
    let validator = node.state.validators.get_mut(&keys.address()).unwrap();
    validator.hcle = Some(
        crate::consensus::hash_chain_election::HcleRegistration::genesis(
            keys.address().0,
            head,
            left,
        )
        .expect("a shortened chain registers"),
    );
}

/// The chains of a genesis have one length and end together. A validator whose
/// chain ran out leads no slot, a new one counts three epochs after it is
/// registered, and nothing registered one or said that it was time: a set of
/// equal validators stopped producing within hours of each other.
#[test]
fn a_validator_registers_its_next_hcle_chain_before_the_last_link() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    let low_water = crate::consensus::hash_chain_election::chain_length_for_network(DEV) / 16;
    // Too few links for the blocks below: without a next chain they end.
    let left = 40;
    assert!(left < low_water);
    for node in [&mut leader, &mut follower] {
        with_hcle_links(node, &keys, left);
        // The work lane is not in question here, and its fixture key signs
        // sixteen blocks only.
        let settlement = &mut node.state.settlement;
        settlement.work_lane.members.clear();
        settlement.ldf.committee_seats.clear();
        settlement.ldf.committee = committee_set(&settlement.work_lane.lane_set(), &[]);
    }
    let mut chains = keys.hcle_chains(DEV).unwrap();
    let (second, length) = chains.registration(1).unwrap();
    let mut sent = Vec::new();
    for height in 1..=2 * left {
        let block = leader
            .produce_block(producer)
            .unwrap_or_else(|| panic!("no block at height {height}: the HCLE chain ran out"));
        sent.extend(block.transactions.iter().filter_map(|tx| match tx.tx_type {
            crate::core::transaction::TransactionType::RegisterHcle { commitment, length } => {
                Some((commitment, length))
            }
            _ => None,
        }));
        follower
            .validate_and_add_block(block)
            .unwrap_or_else(|e| panic!("follower refused block {height}: {e}"));
    }
    assert_eq!(
        sent,
        vec![(second, length)],
        "one registration, of the next chain"
    );
    let state = &follower.state;
    let registered = state.validators[&producer].hcle.as_ref().unwrap();
    let in_force = registered.at_epoch(state.epoch_index).unwrap();
    assert_eq!(chains.find(in_force), Some(1), "the second chain leads now");
    assert!(registered.waiting(state.epoch_index).is_none());
}

/// A validator whose account cannot pay for the registration leads until the
/// last link and then stops.
#[test]
fn a_validator_without_a_next_hcle_chain_stops_at_the_last_link() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    with_hcle_links(&mut leader, &keys, 3);
    leader.state.accounts.get_mut(&producer).unwrap().balance = 0;
    for height in 1..=3u64 {
        assert!(leader.produce_block(producer).is_some(), "block {height}");
    }
    assert!(leader.produce_block(producer).is_none());
    let registered = leader.state.validators[&producer].hcle.as_ref().unwrap();
    assert_eq!(registered.links_left(leader.state.epoch_index), Some(0));
}

/// Lane A is dead on this chain: the fallback comes in the next slot.
fn without_lane_a(mut node: Blockchain) -> Blockchain {
    node.state.settlement.ldf.succession.dead = Some(Lane::A);
    node
}

/// A work-lane operator without a validator key, whose turn it is at once:
/// the devnet genesis is long past and the node has watched it since.
fn waiting_worker(keys: &ValidatorKeys) -> Blockchain {
    let (mut worker, _) = chain_as(keys, Role::WorkerOnly);
    assert!(
        worker.produce_fallback_block().is_none(),
        "a node that just saw the tip waits out the gap itself"
    );
    worker.tip_first_seen = Some((worker.chain[0].hash.clone(), 0));
    worker
}

#[test]
fn a_silent_lane_a_leaves_the_block_to_the_lock_leader() {
    let keys = ValidatorKeys::generate().unwrap();
    let mut worker = without_lane_a(chain_as(&keys, Role::WorkerOnly).0);
    let (follower, _) = chain(&keys, false);
    let mut follower = without_lane_a(follower);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    for height in 1..=3u64 {
        let block = loop {
            if let Some(block) = worker.produce_fallback_block() {
                break block;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no fallback block at height {height}"
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        };
        assert!(block.is_fallback());
        assert!(block.lane_flags.has(LaneFlags::ONE_LANE));
        assert_eq!(block.producer, Some(Address(MEMBER)));
        assert!(block.signature.as_ref().is_none_or(Vec::is_empty));
        // The seal of the parent is the lock this block carries.
        let lock = block.parent_lock.as_ref().expect("the lock of the parent");
        if height > 1 {
            let parent = worker.chain[usize::try_from(height).unwrap() - 1].clone();
            assert_eq!(lock.signature, parent.seal);
            assert_eq!(lock.proposal_commit, parent.proposal_commit);
        }
        assert!(block.lane_flags.has(LaneFlags::LOCKED));
        follower
            .validate_and_add_block(block)
            .unwrap_or_else(|e| panic!("follower refused block {height}: {e}"));
    }
    assert_eq!(
        follower.state.settlement.ldf.ladder,
        worker.state.settlement.ldf.ladder
    );
    assert_eq!(
        follower.state.calculate_state_root(),
        worker.state.calculate_state_root()
    );
}

/// A node that has just started derives its lane B signer for a while. Its
/// turn came in that time, and it had written the height down as signed: it
/// neither proposed the block when it could nor locked it afterwards.
#[test]
fn a_fallback_turn_waits_for_the_signer() {
    let keys = ValidatorKeys::generate().unwrap();
    let mut worker = waiting_worker(&keys);
    let seat = |node: &mut Blockchain, key: LaneKey| {
        let seat = node.state.settlement.ldf.committee.members.get_mut(&MEMBER);
        std::mem::replace(&mut seat.unwrap().key, key)
    };
    // No signer for the key the lane takes: what a derivation still running
    // looks like to the chain.
    let other = LaneSigner::lms(LmsHeight::H5, [0x7a; 32], [0x7b; 16]).key();
    let own = seat(&mut worker, other);
    assert!(worker.produce_fallback_block().is_none());
    assert!(worker.block_locks_signed.is_empty(), "nothing was signed");
    seat(&mut worker, own);
    let block = worker.produce_fallback_block().expect("its turn stands");
    assert_eq!(block.index, 1);
    assert!(worker.block_locks_signed.contains_key(&1));
}

/// A chain falls behind its schedule, and its blocks were stamped with it: an
/// hour behind, the parent of every block was an hour old the moment it was
/// made. A lock leader could then take the next height from lane A at once,
/// and an elected validator had all its leader rounds at once.
#[test]
fn a_block_of_a_late_chain_is_as_old_as_it_is() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let now = crate::consensus::now_millis();
    assert!(now - leader.genesis_time > 3_600_000, "late");
    let block = leader.produce_block_at(producer, now).expect("block 1");
    assert_eq!(block.timestamp, now);
    let ldf = &leader.state.settlement.ldf;
    let turn = |at| ldf.fallback_rank(DEV, 2, block.timestamp, at, &MEMBER);
    assert_eq!(turn(now + 1_000), None, "lane A is not silent");
    let params = LdfParams::for_chain(DEV);
    let gap = u128::from(params.fallback_gap_slots * params.slot_secs) * 1_000;
    assert_eq!(turn(now + gap), Some(0));
    let round = crate::consensus::affordable_leader_round(block.timestamp, now + 1_000);
    assert_eq!(round, 0, "one round for every timeout");

    let (mut follower, _) = chain(&keys, false);
    follower.validate_and_add_block(block).expect("the block");
}

/// The other side: a chain is never ahead of its schedule.
#[test]
fn a_block_waits_for_its_slot() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let slot =
        leader.genesis_time + u128::from(crate::core::chain_config::slot_ms_for_chain_id(DEV));
    assert!(leader.produce_block_at(producer, slot - 1).is_none());
    let block = leader.produce_block_at(producer, slot).expect("block 1");
    assert_eq!(block.timestamp, slot);
}

/// While lane A may still come, the block of its producer goes first.
#[test]
fn a_fallback_block_waits_for_the_gap_and_yields_to_lane_a() {
    let keys = ValidatorKeys::generate().unwrap();
    let mut worker = waiting_worker(&keys);
    let (mut leader, producer) = chain(&keys, true);
    let own = leader.produce_block(producer).expect("lane A's block 1");
    let fallback = worker.produce_fallback_block().expect("a fallback block 1");
    // The next one has to wait for its own gap.
    assert!(worker.produce_fallback_block().is_none());

    // Whichever came first, both nodes end on lane A's block.
    assert!(worker.prefers_fork(1, &[own]));
    assert!(!leader.prefers_fork(1, &[fallback]));
}

#[test]
fn a_fallback_block_is_bound_by_its_one_signature() {
    let keys = ValidatorKeys::generate().unwrap();
    let block = waiting_worker(&keys)
        .produce_fallback_block()
        .expect("a fallback block");
    type Change = Box<dyn Fn(&mut crate::core::block::Block)>;
    let changes: Vec<(&str, Change)> = vec![
        ("round", Box::new(|b| b.nonce = 1)),
        ("time", Box::new(|b| b.timestamp -= 1)),
        ("reveal", Box::new(|b| b.hcle_reveal[0] ^= 1)),
        (
            "producer",
            Box::new(|b| b.producer = Some(Address([9; 32]))),
        ),
        ("evidence", Box::new(|b| b.slashing_evidence = Some(vec![]))),
        ("seal", Box::new(|b| b.seal[40] ^= 1)),
        ("no seal", Box::new(|b| b.seal.clear())),
        ("identity", Box::new(|b| b.signature = Some(vec![1; 64]))),
        (
            "lane A's block",
            Box::new(|b| b.lane_flags.0 &= !LaneFlags::FALLBACK),
        ),
    ];
    for (what, change) in changes {
        let mut forged = block.clone();
        change(&mut forged);
        // As an attacker would: every unsigned commitment made anew.
        forged.proposal_commit = forged.proposal_commitment();
        forged.hash = forged.calculate_hash();
        let (mut follower, _) = chain(&keys, false);
        assert!(follower.validate_and_add_block(forged).is_err(), "{what}");
    }
    let (mut follower, _) = chain(&keys, false);
    follower.validate_and_add_block(block).unwrap();
}

/// A lock leader that seals two fallback blocks of one height has locked
/// twice, and pays for it.
#[test]
fn two_fallback_blocks_of_one_leader_are_a_lock_equivocation() {
    let keys = ValidatorKeys::generate().unwrap();
    let first = waiting_worker(&keys)
        .produce_fallback_block()
        .expect("a fallback block");
    std::thread::sleep(std::time::Duration::from_millis(5));
    let second = waiting_worker(&keys)
        .produce_fallback_block()
        .expect("another one from a copy of the key");
    assert_ne!(first.hash, second.hash);
    let (mut follower, _) = chain(&keys, false);
    follower.validate_and_add_block(first).unwrap();
    assert!(follower.validate_and_add_block(second).is_err());
    assert_eq!(follower.pending_lock_equivocations.len(), 1);
    assert_eq!(follower.pending_lock_equivocations[0].first.leader, MEMBER);
}

/// The leader at its first checkpoint, before either lane attested it.
fn leader_at_a_checkpoint() -> (Blockchain, Address, u64) {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let interval = LdfParams::for_chain(DEV).checkpoint_blocks;
    for _ in 0..interval {
        leader.produce_block(producer).unwrap();
    }
    (leader, producer, interval)
}

/// The lane A key signs a checkpoint once. A vote that went out again asked
/// it a second time, got nothing and left without its lane half: every peer
/// refused it and held it against the voter.
#[test]
fn a_vote_that_goes_out_again_carries_the_same_signatures() {
    let (mut node, producer, interval) = leader_at_a_checkpoint();
    let checkpoint = node.chain[usize::try_from(interval).unwrap()].clone();
    let vote = |node: &mut Blockchain| {
        node.sign_precommit(checkpoint.epoch, interval, &checkpoint.hash, &producer)
    };
    let first = vote(&mut node).unwrap();
    assert!(!first.lane_sig.is_empty());
    let again = vote(&mut node).unwrap();
    assert_eq!(again.lane_sig, first.lane_sig);
    assert_eq!(again.sig_bls, first.sig_bls);
    assert_eq!(again.auth_sig, first.auth_sig);

    // The work lane's attestation is one signature too: asked again, the node
    // gives the same one and spends no further leaf.
    let attested = node.produce_lane_b_attestation(interval).unwrap();
    let leaves = node.consensus.lane_b_leaves();
    let same = node.produce_lane_b_attestation(interval).unwrap();
    assert_eq!(same, attested);
    assert_eq!(node.consensus.lane_b_leaves(), leaves);

    // A process that restarted remembers no signature of its own. Both are in
    // the certificate, and the lane A key must not sign again: a block has
    // recorded its epoch as spent.
    node.produce_block(producer).unwrap();
    assert_eq!(node.state.settlement.ldf.final_height, interval);
    node.ldf_signed.clear();
    let leaves = node.consensus.lane_b_leaves();
    assert_eq!(vote(&mut node).unwrap().lane_sig, first.lane_sig);
    let same = node.produce_lane_b_attestation(interval).unwrap();
    assert_eq!(same, attested);
    assert_eq!(node.consensus.lane_b_leaves(), leaves);
}

/// Without a signature to attach the vote waits. It used to be cast without
/// its lane half, which no node takes.
#[test]
fn no_vote_is_cast_without_its_lane_half() {
    let (mut node, producer, interval) = leader_at_a_checkpoint();
    let checkpoint = node.chain[usize::try_from(interval).unwrap()].clone();
    let vote = |node: &mut Blockchain| {
        node.sign_precommit(checkpoint.epoch, interval, &checkpoint.hash, &producer)
    };
    // No subject for the checkpoint yet.
    let subject = node.ldf_subjects.remove(&interval).unwrap();
    let refused = vote(&mut node).unwrap_err();
    assert!(refused.contains("the vote waits for it"), "{refused}");
    // The next try has one.
    node.ldf_subjects.insert(interval, subject);
    assert!(!vote(&mut node).unwrap().lane_sig.is_empty());
    node.produce_lane_b_attestation(interval).unwrap();
    // A reorg put another block at the height: neither lane signs again.
    node.verified_ldf_certificates.clear();
    node.ldf_subjects.get_mut(&interval).unwrap().block_hash = [0xEE; 32];
    assert!(vote(&mut node).is_err());
    assert!(node.produce_lane_b_attestation(interval).is_none());
}

/// A validator votes from the epoch it joined in; its lane A seat comes with
/// the next rotation. Until then its precommits left without a lane half and
/// no round counted them.
#[test]
fn a_voter_without_a_lane_seat_is_counted() {
    let (mut node, producer, interval) = leader_at_a_checkpoint();
    let checkpoint = node.chain[usize::try_from(interval).unwrap()].clone();
    let (epoch, hash) = (checkpoint.epoch, checkpoint.hash);
    node.state.settlement.ldf.lane_a.members.clear();
    node.start_prevote_task(interval, hash.clone());
    let prevote = node
        .sign_prevote(epoch, interval, &hash, &producer)
        .unwrap();
    node.handle_prevote(prevote).unwrap();
    let vote = node
        .sign_precommit(epoch, interval, &hash, &producer)
        .unwrap();
    assert!(!vote.lane_sig.is_empty());
    assert!(
        node.ldf_rounds.is_empty(),
        "the signature of a member without a seat counts in no LDF round"
    );
    assert!(node.handle_precommit(vote).unwrap().is_some());
    assert_eq!(node.finalized_height, interval);
}

/// A precommit may stand in a certificate its signer never saw. A prevote on
/// a branch without that checkpoint would help a second finality, and no
/// member would have signed two hashes of one height.
#[tokio::test]
async fn a_validator_does_not_vote_on_a_branch_without_its_precommitted_checkpoint() {
    let (node, producer, interval) = leader_at_a_checkpoint();
    let checkpoint = node.chain[usize::try_from(interval).unwrap()].clone();
    let (epoch, hash) = (checkpoint.epoch, checkpoint.hash);
    let held = Some((interval, hash.clone()));
    let left = Some((interval, "11".repeat(32)));
    let ahead = Some((interval * 1_000, hash.clone()));

    assert!(node.check_vote_lock(None).is_ok());
    assert!(node.check_vote_lock(held.as_ref()).is_ok());
    assert!(node.check_vote_lock(left.as_ref()).is_err());
    assert!(node.check_vote_lock(ahead.as_ref()).is_err());

    // The door the node loop signs through.
    let (actor, handle) = crate::chain::chain_actor::ChainActor::new(node);
    let actor = tokio::spawn(actor.run());
    let vote = |lock| handle.sign_prevote(epoch, interval, hash.clone(), producer, lock);
    let refused = vote(left.clone()).await.unwrap_err();
    assert!(refused.contains("vote lock"), "{refused}");
    vote(held).await.unwrap();
    vote(None).await.unwrap();
    actor.abort();

    // Finality at or above the height ends the lock: two thirds signed there.
    let (mut node, _, interval) = leader_at_a_checkpoint();
    node.finalized_height = interval - 1;
    assert!(node.check_vote_lock(left.as_ref()).is_err());
    node.finalized_height = interval;
    assert!(node.check_vote_lock(left.as_ref()).is_ok());
}

/// A node off the committee holds a work-lane key as well. Asking it for an
/// attestation used to spend a leaf of that key on every beat of the round.
#[test]
fn a_member_without_a_seat_spends_no_leaf_on_an_attestation() {
    let (mut node, _, interval) = leader_at_a_checkpoint();
    node.state.settlement.ldf.committee.members.clear();
    let leaves = node.consensus.lane_b_leaves();
    for _ in 0..40 {
        assert!(node.produce_lane_b_attestation(interval).is_none());
    }
    assert_eq!(node.consensus.lane_b_leaves(), leaves);
}

/// The leader once the chain carries the certificate of its first
/// checkpoint, in the state of a deep lock that waits for its bridge. The
/// real interval between two deep locks is half a day of blocks.
fn leader_that_owes_a_bridge() -> (Blockchain, u64) {
    use crate::consensus::ldf::deep_lock::DeepLock;
    use crate::consensus::ldf::PendingDeepLock;
    let (mut node, producer, interval) = leader_at_a_checkpoint();
    let checkpoint = node.chain[usize::try_from(interval).unwrap()].clone();
    node.sign_precommit(checkpoint.epoch, interval, &checkpoint.hash, &producer)
        .unwrap();
    node.produce_lane_b_attestation(interval).unwrap();
    let certificate = node.get_ldf_certificate(interval).unwrap();
    node.produce_block(producer).unwrap();
    let ldf = &mut node.state.settlement.ldf;
    assert_eq!(ldf.final_height, interval);
    ldf.deep_lock_committee = Some(ldf.committee.clone());
    ldf.pending_deep_lock = Some(PendingDeepLock {
        height: interval,
        certificate: certificate.digest(),
        subject: certificate.subject.digest(),
        lane_a: ldf.lane_a.clone(),
        committee: ldf.committee.clone(),
    });
    ldf.deep_lock = Some(DeepLock {
        certificate,
        previous: None,
        bridge: Vec::new(),
    });
    (node, interval)
}

/// A deep lock checkpoint is final, and its certificate on the chain, before
/// anybody signs the bridge to it. The network dropped every attestation of
/// a final checkpoint, the bridge signatures among them: no deep lock after
/// the first could gather a third of the previous committee over gossip.
#[test]
fn a_recorded_checkpoint_takes_a_bridge_and_no_more_attestations() {
    let (mut node, interval) = leader_that_owes_a_bridge();
    let bridge = node.produce_deep_lock_bridge().unwrap();
    // A peer that signed nothing itself hears it from the mesh.
    node.deep_lock_bridges.clear();
    node.finalized_height = interval;
    assert!(node
        .handle_ldf_attestation(bridge.clone())
        .unwrap()
        .is_none());
    let held: Vec<_> = node.deep_lock_bridges.values().collect();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].get(&MEMBER), Some(&bridge.signature));

    // The checkpoint itself takes nobody in any more, and says so without
    // blaming the peer that was late.
    let late = node.produce_lane_b_attestation(interval).unwrap();
    let refused = node.handle_ldf_attestation(late).unwrap_err();
    assert!(
        Blockchain::ldf_refusal_is_a_view_difference(&refused),
        "{refused}"
    );
    // A forged bridge is still judged.
    let mut forged = bridge;
    forged.member = [0xEE; 32];
    let refused = node.handle_ldf_attestation(forged).unwrap_err();
    assert!(
        !Blockchain::ldf_refusal_is_a_view_difference(&refused),
        "{refused}"
    );
}

/// Every honest lock of the other side of a fork counted as an invalid
/// message of the peer that relayed it. A dozen of them within the hour and
/// gossipsub stops listening to that peer.
#[test]
fn a_lock_over_the_sibling_of_the_tip_is_no_fault() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, _) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    let lock = leader.produce_block_lock().unwrap();
    let mut sibling = lock.clone();
    sibling.proposal_commit = [0xEE; 32];
    assert_eq!(follower.handle_block_lock(sibling), Ok(false));
    assert!(follower.pending_block_locks.is_empty());
    let mut forged = lock.clone();
    forged.signature[10] ^= 0xFF;
    assert!(follower.handle_block_lock(forged).is_err());
    assert_eq!(follower.handle_block_lock(lock), Ok(true));
}

/// The member's lane B signer from the start of its key again: what a restored
/// copy of the key file holds.
fn first_copy_of_the_key() -> LaneSigner {
    LaneSigner::lms(LmsHeight::H5, [0x51; 32], [1; 16])
}

/// A reorg put another block at the height a pooled lock covers. The lock of
/// the new tip was refused as no better in rank, so the next block had none
/// and waited for its provisional round. And one leader that signed both is
/// kept as evidence, once, without a word against the peer that relayed it.
#[test]
fn a_lock_over_the_tip_replaces_one_over_the_block_a_reorg_dropped() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, _) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    let lock = leader.produce_block_lock().unwrap();
    let mut dropped = lock.clone();
    dropped.proposal_commit = [0xEE; 32];
    dropped.signature = first_copy_of_the_key()
        .sign_role(lock.height, LaneRole::Block, &dropped.message())
        .unwrap();
    for _ in 0..2 {
        follower
            .pending_block_locks
            .insert(lock.height, dropped.clone());
        assert_eq!(follower.handle_block_lock(lock.clone()), Ok(true));
        assert_eq!(follower.pending_block_locks.get(&lock.height), Some(&lock));
        assert_eq!(follower.pending_lock_equivocations.len(), 1);
    }
    // The other way round the tip's lock stays.
    assert_eq!(follower.handle_block_lock(dropped), Ok(false));
    assert_eq!(follower.pending_block_locks.get(&lock.height), Some(&lock));
    assert_eq!(follower.pending_lock_equivocations.len(), 1);
}

/// A key file restored from a backup starts behind the chain, and the chain
/// knows only the leaves blocks carried: the old copy may have signed more.
/// The restored signer passes over some slots and then goes on.
#[test]
fn a_restored_work_key_signs_above_the_leaves_the_chain_took() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let (mut restored, _) = chain_as(&keys, Role::WorkerOnly);
    for _ in 0..3 {
        let block = leader.produce_block(producer).unwrap();
        restored.validate_and_add_block(block).unwrap();
    }
    let spent = |node: &Blockchain| {
        node.state.settlement.work_lane.members[&MEMBER]
            .last_leaf
            .expect("every block carried a lock")
    };
    // The chain took the lock over block 2. The slot after it and one more, a
    // sixteenth of the key's sixteen slots, stay free.
    assert_eq!(spent(&restored), 4);
    assert!(restored.produce_block_lock().is_none());
    let block = leader.produce_block(producer).unwrap();
    restored.validate_and_add_block(block).unwrap();
    let lock = restored.produce_block_lock().expect("it leads the tip");
    assert_eq!(lock.height, 4);
    assert_eq!(budlum_budl::lms::signature_leaf(&lock.signature), Ok(8));
    assert_eq!(leader.handle_block_lock(lock), Ok(true));
}

/// A member's own signature in a block is no other copy of its key. The
/// signer stood at the first leaf of the slot it had signed the checkpoint
/// of, the chain took the second one, and the member was silent for 32 slots
/// after each checkpoint it had attested.
#[test]
fn a_member_signs_on_after_the_chain_took_its_attestation() {
    let (mut node, producer, interval) = leader_at_a_checkpoint();
    let mut checkpoint = interval;
    for _ in 0..3 {
        let block = node.chain[usize::try_from(checkpoint).unwrap()].clone();
        node.sign_precommit(block.epoch, checkpoint, &block.hash, &producer)
            .unwrap();
        node.produce_lane_b_attestation(checkpoint).unwrap();
        for _ in 0..interval {
            let block = node.produce_block(producer).expect("a block");
            assert!(block.parent_lock.is_some(), "no lock over {}", block.index);
        }
        assert_eq!(node.state.settlement.ldf.final_height, checkpoint);
        // The BLS round of the votes above; the next vote waits for it.
        node.finalized_height = checkpoint;
        checkpoint += interval;
    }
}

/// A member that locks the block after a checkpoint has attested the
/// checkpoint first: its key signs no earlier slot afterwards. The round of a
/// checkpoint opens four blocks above it, when each member that had led a
/// lock in between had lost its attestation.
/// Every round ends when the next checkpoint stands already, as on a testnet
/// whose blocks come a second apart. Each certificate left the checkpoint
/// after its own without a place on the chain: every other one was never
/// final.
#[test]
fn every_checkpoint_is_certified_when_the_certificates_come_late() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    let interval = LdfParams::for_chain(DEV).checkpoint_blocks;
    let mut certified = Vec::new();
    for height in 1..=6 * interval {
        let block = leader.produce_block(producer).unwrap();
        follower
            .validate_and_add_block(block.clone())
            .unwrap_or_else(|e| panic!("follower refused block {height}: {e}"));
        certified.extend(block.ldf_certificate.map(|cert| cert.subject.height));
        let late = height.saturating_sub(interval);
        if late == 0 || late % interval != 0 {
            continue;
        }
        let voted = leader.chain[usize::try_from(late).unwrap()].clone();
        leader
            .sign_precommit(voted.epoch, late, &voted.hash, &producer)
            .unwrap_or_else(|e| panic!("no vote at {late}: {e}"));
        leader.produce_lane_b_attestation(late).unwrap();
        leader.finalized_height = late;
    }
    let every: Vec<u64> = (1..5).map(|nth| nth * interval).collect();
    assert_eq!(certified, every);
    for node in [&leader, &follower] {
        assert_eq!(node.state.settlement.ldf.final_height, 4 * interval);
    }
}

#[test]
fn a_lock_does_not_cost_its_leader_the_attestation() {
    let (mut node, _, interval) = leader_at_a_checkpoint();
    assert!(node.ldf_signed.is_empty());
    let lock = node.produce_block_lock().expect("it leads the tip");
    assert_eq!(lock.height, interval);
    let attested = node.ldf_signed[&(interval, Lane::B)].clone();
    let leaves = node.consensus.lane_b_leaves();
    // The round that opens later gets that signature.
    assert_eq!(node.produce_lane_b_attestation(interval), Some(attested));
    assert_eq!(node.consensus.lane_b_leaves(), leaves);
}

/// Three validators whose lane A keys seal every block, as on a public
/// network, and the work-lane member on the first of them.
fn sealing_validators() -> Vec<(Blockchain, Address)> {
    use crate::consensus::ldf::sig::BudlRow;
    // A test tree covers a few slots: two eras and a standby reach slot 32.
    let keys: Vec<(ValidatorKeys, LaneMember)> = (0..3)
        .map(|_| {
            let keys = ValidatorKeys::generate().unwrap();
            let seed = **keys.lane_seed.as_ref().expect("the keys hold a lane seed");
            let first = LaneSigner::lane_a(BudlRow::TestFast, seed, 1).unwrap();
            let next = first.next_era().unwrap().expect("BUDL has a next era");
            let standby = keys.lane_standby_signer(DEV, next.key().era_end());
            let member = LaneMember {
                next: Some(next.key()),
                standby: Some(standby.unwrap().key()),
                ..lane_member(&keys, first.key())
            };
            assert_eq!(member.keys().last().unwrap().era_end(), 32);
            (keys, member)
        })
        .collect();
    let mut nodes = Vec::new();
    for (own, _) in &keys {
        let role = if nodes.is_empty() {
            Role::Leader
        } else {
            Role::ProducerOnly
        };
        let (mut node, address) = chain_as(own, role);
        node.state.validators.clear();
        node.state.settlement.ldf.lane_a.members.clear();
        for (keys, member) in &keys {
            seat_validator(&mut node, keys, member.clone());
        }
        nodes.push((node, address));
    }
    nodes
}

/// Give the election to validator `leader` alone, or to all of them alike.
fn weigh(nodes: &mut [(Blockchain, Address)], leader: Option<Address>) {
    for (node, _) in nodes {
        for (address, validator) in &mut node.state.validators {
            validator.stake = match leader {
                Some(leader) if leader != *address => 1,
                _ => 1_000_000_000,
            };
        }
    }
}

/// The next block on every node, made by validator `leader`.
fn next_block(nodes: &mut [(Blockchain, Address)], leader: usize) -> u64 {
    let address = nodes[leader].1;
    weigh(nodes, Some(address));
    let block = nodes[leader]
        .0
        .produce_block(address)
        .expect("the validator with the stake leads");
    for (node, _) in nodes.iter_mut() {
        if node.chain.last().unwrap().index < block.index {
            node.validate_and_add_block(block.clone())
                .unwrap_or_else(|e| panic!("block {} refused: {e}", block.index));
        }
    }
    let locks: Vec<_> = nodes
        .iter_mut()
        .filter_map(|(node, _)| node.produce_block_lock())
        .collect();
    for lock in locks {
        for (node, _) in nodes.iter_mut() {
            let _ = node.handle_block_lock(lock.clone());
        }
    }
    block.index
}

/// One round of votes: every node votes on the checkpoint its round names,
/// and every node hears every vote.
fn vote_round(nodes: &mut [(Blockchain, Address)]) {
    let mut prevotes = Vec::new();
    for (node, address) in nodes.iter_mut() {
        node.start_pending_finality_round();
        let Some(round) = &node.finality_aggregator else {
            return;
        };
        let (epoch, height) = (round.epoch, round.checkpoint_height);
        let hash = round.checkpoint_hash.clone();
        prevotes.push(node.sign_prevote(epoch, height, &hash, address).unwrap());
    }
    for vote in &prevotes {
        for (node, _) in nodes.iter_mut() {
            node.handle_prevote(vote.clone()).unwrap();
        }
    }
    let mut precommits = Vec::new();
    for (node, address) in nodes.iter_mut() {
        let vote = &prevotes[0];
        let signed = node.sign_precommit(
            vote.epoch,
            vote.checkpoint_height,
            &vote.checkpoint_hash,
            address,
        );
        precommits.push(signed.expect("every member has its half of the vote"));
    }
    let attested = nodes[0]
        .0
        .produce_lane_b_attestation(prevotes[0].checkpoint_height)
        .expect("lane B attests");
    for (node, _) in nodes.iter_mut() {
        node.handle_ldf_attestation(attested.clone()).unwrap();
        for vote in &precommits {
            node.handle_precommit(vote.clone()).unwrap();
        }
    }
}

/// A lane that was away for some minutes comes back. The votes had stayed on
/// a checkpoint ever further behind the tip, the members had sealed later
/// blocks since, and a lane key signs no earlier slot: no vote had a lane A
/// half, and nothing became final any more.
#[test]
fn finality_returns_after_a_long_stretch_without_votes() {
    let mut nodes = sealing_validators();
    // No member votes: one of the lanes has no quorum. Each validator leads
    // five blocks in a row, so the others miss some checkpoints whole.
    let mut tip = 0;
    while tip < 15 {
        let leader = usize::try_from(tip / 5 % 3).unwrap();
        tip = next_block(&mut nodes, leader);
        // Whatever a round may still name, each member that sealed this
        // block has kept its signature of it.
        for (node, address) in &nodes {
            let sealed = node.chain[usize::try_from(tip).unwrap()].producer;
            if sealed != Some(*address) {
                continue;
            }
            let named = node.next_finality_checkpoint();
            for (height, _) in node.ldf_subjects.range(named..tip) {
                assert!(
                    node.ldf_signed.contains_key(&(*height, Lane::A)),
                    "block {tip} was sealed without the attestation of {height}"
                );
            }
        }
    }
    let stood = nodes[0].0.state.settlement.ldf.final_height;
    assert_eq!(stood, 0);
    // The lane is back: the first round is about a recent checkpoint, every
    // member has its half of the vote, and the next block carries it.
    weigh(&mut nodes, None);
    vote_round(&mut nodes);
    next_block(&mut nodes, 0);
    for (node, _) in &nodes {
        assert_eq!(node.state.settlement.ldf.final_height, 10);
    }
}

/// The key file of the work-lane member `MEMBER` with the seed `[0x51; 32]`,
/// loaded from `dir` as a node loads it.
fn work_key_file(dir: &std::path::Path) -> work_key::WorkLaneKey {
    let path = dir.join("work.key");
    let body = format!(
        "member={}\nseed={}\nheight=5\n",
        hex::encode(MEMBER),
        "51".repeat(32)
    );
    work_key::write_new(&path, &body, None).expect("writes");
    work_key::load_for_signing(&path, 1).expect("loads")
}

/// The lane keys of a genesis all end at one slot, in the middle of an epoch.
/// The set of that epoch named the ended keys only, so no checkpoint after
/// that slot got a certificate, the next set never took over, and finality
/// was gone for good, with every member's next key registered in time.
#[test]
fn finality_goes_on_across_the_end_of_an_era() {
    use crate::consensus::ldf::lanes::WorkHandover;
    let dir = tempfile::tempdir().expect("temp dir");
    let mut key = work_key_file(dir.path());
    let secret: WorkKeySecret = key.secret.clone();
    let first = secret.signer(0, 0).unwrap().key();
    let head = key.hcle.commitment(0).unwrap();
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) =
        chain_with(&keys, Role::KeyFile(Box::new(key)), first.clone(), head);
    let (mut follower, _) = chain_with(&keys, Role::Follower, first.clone(), head);
    // What `bud work handover --eras 2` registers from the member's wallet.
    let mut eras = Vec::new();
    let mut start = first.era_end();
    for _ in 0..2 {
        let key = secret.signer(start, 0).unwrap().key();
        start = key.era_end();
        eras.push(WorkHandover { key, standby: None });
    }
    for node in [&mut leader, &mut follower] {
        let work = &mut node.state.settlement.work_lane;
        work.next_keys.insert(MEMBER, eras.clone());
    }

    let params = LdfParams::for_chain(DEV);
    let interval = params.checkpoint_blocks;
    assert_ne!(
        first.era_end() % params.epoch_blocks(),
        0,
        "inside an epoch"
    );
    let last = first.era_end() * 2 + 6;
    for height in 1..=last {
        let block = leader
            .produce_block(producer)
            .unwrap_or_else(|| panic!("no block at height {height}"));
        assert!(block.parent_lock.is_some(), "no lock over {}", height - 1);
        follower
            .validate_and_add_block(block.clone())
            .unwrap_or_else(|e| panic!("follower refused block {height}: {e}"));
        if height % interval == 0 {
            leader
                .sign_precommit(block.epoch, height, &block.hash, &producer)
                .unwrap_or_else(|e| panic!("no vote at {height}: {e}"));
            assert!(
                leader.produce_lane_b_attestation(height).is_some(),
                "no lane B attestation at {height}"
            );
            // The BLS round of the vote above; the next vote waits for it.
            leader.finalized_height = height;
        }
    }
    for node in [&leader, &follower] {
        let settlement = &node.state.settlement;
        assert_eq!(
            settlement.ldf.final_height,
            last / interval * interval - interval
        );
        let member = &settlement.work_lane.members[&MEMBER];
        assert_eq!(member.key, eras[0].key, "the second era runs");
        assert_eq!(settlement.work_lane.next_keys[&MEMBER], eras[1..]);
        assert!(settlement.work_lane.key_is_retired(&first));
        assert!(settlement.ldf.past_keys[&MEMBER]
            .iter()
            .any(|past| past.key == first));
    }
    // The counter on disk went on along the lane.
    let stored = work_key::load(&dir.path().join("work.key")).unwrap();
    assert!(
        stored.next_leaf > 2 * first.era_end(),
        "{}",
        stored.next_leaf
    );
}

/// The signature verifies and its leaf was taken long ago. The round counted
/// it, reached a quorum with it, and every block that carried the certificate
/// was refused.
#[test]
fn an_attestation_with_a_spent_leaf_enters_no_round() {
    let (mut node, _, interval) = leader_at_a_checkpoint();
    let subject = node.ldf_subjects[&interval].clone();
    let signature = first_copy_of_the_key()
        .sign(interval, &subject.message(Lane::B))
        .unwrap();
    let before = node.state.settlement.work_lane.clone();
    let taken = node
        .state
        .settlement
        .ldf
        .lane_b_leaf(&MEMBER, interval, LaneRole::Finality)
        .unwrap();
    node.state
        .settlement
        .work_lane
        .accept_leaf(&MEMBER, taken)
        .unwrap();
    let refused = node
        .handle_ldf_attestation(LdfAttestation {
            lane: Lane::B,
            checkpoint_height: interval,
            subject_digest: subject.digest(),
            member: MEMBER,
            signature,
        })
        .unwrap_err();
    assert!(
        Blockchain::ldf_refusal_is_a_view_difference(&refused),
        "{refused}"
    );
    assert!(node.ldf_rounds.is_empty());
    node.state.settlement.work_lane = before;
    assert!(node.produce_lane_b_attestation(interval).is_some());
    assert_eq!(node.ldf_rounds.len(), 1);
}

/// A leader that signs two locks at one height loses its bond. The evidence
/// was checked as a finality signature, which a lock is not, so none ever
/// stood and nobody was slashed.
#[test]
fn a_leader_that_locked_two_blocks_at_one_height_is_slashed() {
    use crate::core::transaction::TransactionType;
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let lock = leader.produce_block_lock().unwrap();
    let mut second = lock.clone();
    second.proposal_commit = [0xEE; 32];
    second.signature = first_copy_of_the_key()
        .sign_role(lock.height, LaneRole::Block, &second.message())
        .unwrap();
    let _ = leader.handle_block_lock(second);
    assert_eq!(leader.pending_lock_equivocations.len(), 1);
    let block = leader.produce_block(producer).unwrap();
    assert!(block
        .transactions
        .iter()
        .any(|tx| matches!(tx.tx_type, TransactionType::Lane(_))));
    let work = &leader.state.settlement.work_lane;
    assert!(!work.members.contains_key(&MEMBER));
    assert_eq!(work.slashes.len(), 1);
}

/// The deep lock record and a client's proof are made from the certificate a
/// node holds. A node that was catching up while the lanes attested held none.
#[test]
fn a_node_holds_the_certificate_of_a_block_it_synced() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let (mut follower, _) = chain(&keys, false);
    let interval = LdfParams::for_chain(DEV).checkpoint_blocks;
    for _ in 0..interval {
        let block = leader.produce_block(producer).unwrap();
        follower.validate_and_add_block(block).unwrap();
    }
    let checkpoint = leader.chain[usize::try_from(interval).unwrap()].clone();
    leader
        .sign_precommit(checkpoint.epoch, interval, &checkpoint.hash, &producer)
        .unwrap();
    leader.produce_lane_b_attestation(interval).unwrap();
    let carrying = leader.produce_block(producer).unwrap();
    let certificate = carrying.ldf_certificate.as_deref().cloned();
    assert!(certificate.is_some());
    assert_eq!(follower.get_ldf_certificate(interval), None);
    follower.validate_and_add_block(carrying).unwrap();
    assert_eq!(follower.get_ldf_certificate(interval), certificate);
}

/// A client that verified a checkpoint reads the chain's state at it: the
/// certificate gives the state root, the module proof opens the name registry
/// root under it and the name proof opens the name under that. A node used to
/// prove names at the tip only, which no certificate covers.
#[test]
fn a_name_is_proven_under_the_state_root_a_certificate_signs() {
    let keys = ValidatorKeys::generate().unwrap();
    let (mut leader, producer) = chain(&keys, true);
    let interval = LdfParams::for_chain(DEV).checkpoint_blocks;
    let owner = Address::from([0x77; 32]);
    leader
        .state
        .bns_registry
        .force_record_for_tests("alpha.bud", owner, 1_000);
    let trust = leader.ldf_trust();
    for _ in 0..interval {
        leader.produce_block(producer).unwrap();
    }
    let checkpoint = leader.last_block().clone();
    assert!(leader.module_proof("bns_v1", None).is_err());
    leader
        .sign_precommit(checkpoint.epoch, interval, &checkpoint.hash, &producer)
        .unwrap();
    leader.produce_lane_b_attestation(interval).unwrap();
    leader.produce_block(producer).unwrap();

    let proof = leader.ldf_checkpoint_proof(Some(interval)).unwrap();
    let (trust, verified) = budlum_types::ldf::follow_checkpoint(&trust, &proof).unwrap();
    let module = leader.module_proof("bns_v1", None).unwrap();
    let root = module
        .verified_root("bns_v1", verified.height, &verified.state_root)
        .expect("the module proof opens the certified state root");
    let named = leader.prove_name_at("alpha.bud", Some(interval)).unwrap();
    assert_eq!(named.height, interval);
    assert_eq!(named.state_root, checkpoint.state_root);
    assert_eq!(trust.epoch_of(interval), Some(named.proof.epoch));
    let entry = crate::bns::BnsRegistry::verify_state_proof(&named.proof, &root, 0)
        .unwrap()
        .expect("the name is held");
    assert_eq!(entry.owner, owner);
    assert!(leader
        .prove_name_at("alpha.bud", Some(interval + 1))
        .is_err());
}

/// The open round says who votes in it. A node used to ask the validator set
/// once, and went on voting after it had left the set.
#[test]
fn a_node_votes_in_the_rounds_that_count_it() {
    let (mut node, producer, interval) = leader_at_a_checkpoint();
    assert_eq!(node.get_aggregator_state().voter, None, "no round is open");
    let hash = node.chain[usize::try_from(interval).unwrap()].hash.clone();
    node.start_prevote_task(interval, hash);
    assert_eq!(node.get_aggregator_state().voter, Some(producer));
    // It leaves the set: the round that was opened with it still counts it.
    node.state.validators.clear();
    assert_eq!(node.get_aggregator_state().voter, Some(producer));
    // The next one is opened without it.
    let round = node.finality_aggregator.as_mut().unwrap();
    round.validator_snapshot.validators.clear();
    assert_eq!(node.get_aggregator_state().voter, None);
}

/// Block production asks for the deep lock bridge first and has nobody to
/// send it to. The network beat that asked next was told nothing is left to
/// sign, so the signature of a member that produces blocks never went out.
#[test]
fn a_bridge_signed_while_producing_is_still_there_to_publish() {
    let (mut node, _) = leader_that_owes_a_bridge();
    let made = node.produce_deep_lock_bridge().unwrap();
    let leaves = node.consensus.lane_b_leaves();
    assert_eq!(node.produce_deep_lock_bridge().unwrap(), made);
    assert_eq!(node.consensus.lane_b_leaves(), leaves);
    assert_eq!(made.member, MEMBER);
    // Another message at the same height is another signature: refused.
    if let Some(pending) = node.state.settlement.ldf.pending_deep_lock.as_mut() {
        pending.subject = [0xEE; 32];
    }
    assert!(node.produce_deep_lock_bridge().is_none());
    assert_eq!(node.consensus.lane_b_leaves(), leaves);
}

/// A chain and its network node, running on localhost.
struct RunningNode {
    chain: crate::chain::chain_actor::ChainHandle,
    address: String,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl RunningNode {
    async fn start(blockchain: Blockchain, bootstrap: Vec<String>) -> Self {
        let loopback = std::net::Ipv4Addr::LOCALHOST;
        let port = std::net::TcpListener::bind((loopback, 0))
            .and_then(|listener| listener.local_addr())
            .expect("an ephemeral port")
            .port();
        let (actor, chain) = crate::chain::chain_actor::ChainActor::new(blockchain);
        let actor_task = tokio::spawn(async move {
            actor.run().await;
        });
        let mut node = crate::network::node::Node::new(chain.clone()).expect("node");
        node.bootstrap_peers = bootstrap;
        node.listen_on(std::net::IpAddr::V4(loopback), port)
            .expect("listen on loopback");
        let client = node.get_client();
        let address = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", node.peer_id);
        let node_task = tokio::spawn(async move {
            node.run().await;
        });
        client.subscribe("blocks".to_string()).await;
        Self {
            chain,
            address,
            tasks: [actor_task, node_task],
        }
    }
}

/// The validator guide runs a lane B operator with a work-lane key and no
/// validator key. The finality beat skipped such a node altogether: it locked
/// nothing and attested nothing, so a committee of such nodes left the chain
/// without locks and without finality.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_only_a_work_lane_key_locks_and_attests_over_gossip() {
    use std::time::{Duration, Instant};
    let keys = ValidatorKeys::generate().unwrap();
    let (producing, producer) = chain_as(&keys, Role::ProducerOnly);
    let (working, _) = chain_as(&keys, Role::WorkerOnly);
    let validator = RunningNode::start(producing, Vec::new()).await;
    let worker = RunningNode::start(working, vec![validator.address.clone()]).await;
    // Above the first checkpoint far enough for its round to open.
    let enough = LdfParams::for_chain(DEV).checkpoint_blocks + 6;
    let deadline = Instant::now() + Duration::from_secs(150);
    let mut locks = 0u32;
    loop {
        let final_at = [
            validator.chain.get_finalized_height().await,
            worker.chain.get_finalized_height().await,
        ];
        if final_at.iter().all(|height| *height > 0) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no finality: {final_at:?} with {locks} locks"
        );
        if validator.chain.get_height().await < enough {
            if let Some(block) = validator.chain.produce_block(producer).await {
                locks += u32::from(block.parent_lock.is_some());
                // The block goes by hand; the locks and the attestations of
                // the worker have only the mesh to come back on.
                let taken = worker.chain.validate_and_add_block(block.clone()).await;
                let held = worker.chain.get_block(block.index).await;
                assert_eq!(held.map(|held| held.hash), Some(block.hash), "{taken:?}");
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(locks > 0, "no lock of the worker reached a block");
    for task in validator.tasks.into_iter().chain(worker.tasks) {
        task.abort();
    }
}

/// A suspended validator that runs and follows the chain looks healthy from
/// outside. Its own node says so, and stops saying it once the seat is back.
#[test]
fn a_node_reports_the_suspension_of_its_own_validator() {
    let keys = ValidatorKeys::generate().expect("keys");
    let (chain, own) = chain(&keys, true);
    let metrics = std::sync::Arc::new(crate::core::metrics::Metrics::new().expect("metrics"));
    let mut node = chain.with_metrics(metrics.clone());
    let absent = Address::from([0x5A; 32]);
    let suspend = |node: &mut Blockchain, epoch, who| {
        let params = crate::registry::params::RegistryParams {
            liveness_max_missed_epochs: 1,
            ..Default::default()
        };
        let away = node
            .state
            .liveness
            .record_epoch(epoch, &[who], |_| false, &params);
        assert_eq!(away, vec![who]);
        node.emit_chain_metrics();
    };
    suspend(&mut node, 1, absent);
    assert_eq!(metrics.validator_suspended.get(), 0, "another validator's");
    suspend(&mut node, 2, own);
    assert_eq!(metrics.validator_suspended.get(), 1);

    node.state.liveness.request_resume(&own, 2);
    assert_eq!(node.state.liveness.activate_due_resumes(3, 20), vec![own]);
    node.emit_chain_metrics();
    assert_eq!(metrics.validator_suspended.get(), 0);
}
