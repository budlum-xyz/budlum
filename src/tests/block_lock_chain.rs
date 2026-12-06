//! Locked blocks end to end (T0).
//!
//! A node that leads the lane B lock order locks its own tip; the next block
//! carries that lock over its parent, writes the lock hash and the ladder
//! step into its header, and a follower that holds no lane key accepts the
//! chain by verifying every lock against its own state.

use std::sync::Arc;

use budlum_bpqs::lms::LmsHeight;

use crate::chain::blockchain::Blockchain;
use crate::consensus::ldf::lanes::{committee_set, select_committee, WorkHcleChain, MIN_WORK_BOND};
use crate::consensus::ldf::lock::LaneFlags;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::LaneSigner;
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
    let pubkey = Address::from(keys.sig_key.public_key_bytes());
    let signer = LaneSigner::lms(LmsHeight::H5, [0x51; 32], [1; 16]);
    let lane_key = signer.key();
    let hcle = WorkHcleChain::new(MEMBER, [0x52; 32], 16);
    let commitment = hcle.commitment();
    let engine = if leader {
        PoSEngine::new(PoSConfig::default(), Some(keys.clone()))
            .with_lane_b_signer(MEMBER, signer, hcle)
    } else {
        PoSEngine::new(PoSConfig::default(), None)
    };
    let mut blockchain = Blockchain::new(Arc::new(engine), None, DEV, None);
    blockchain
        .fund_development_account(&pubkey)
        .expect("devnet faucet");
    blockchain.state.validators.clear();
    let mut validator = Validator::new(pubkey, 1000);
    validator.active = true;
    validator.vrf_public_key = keys.vrf_key.public.to_bytes().to_vec();
    blockchain.state.validators.insert(pubkey, validator);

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
