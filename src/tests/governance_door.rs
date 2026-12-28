//! Governance ballots of both lanes, carried by produced blocks.
//!
//! A decision needs two thirds of each lane. The executor counted a work-lane
//! ballot, but admission refused every voter that was not a validator, so the
//! pool, the producer and block validation all turned the ballot away and no
//! proposal could pass on a live chain. A test that calls the executor alone
//! cannot see that; these go through the pool and a block.

use crate::consensus::ldf::lane_tx::LaneTx;
use crate::consensus::ldf::sig::LaneSigner;
use crate::core::address::Address;
use crate::core::governance::{ProposalStatus, ProposalType};
use crate::core::transaction::{Transaction, TransactionType};
use crate::crypto::primitives::KeyPair;
use crate::tests::block_door_harness::{BlockHarness, CHAIN_ID, FEE};
use budlum_budl::lms::LmsHeight;

/// The stake of the one validator.
const STAKE: u64 = 1_000;

fn signed(
    harness: &BlockHarness,
    key: &KeyPair,
    amount: u64,
    data: Vec<u8>,
    tx_type: TransactionType,
) -> Transaction {
    let from = Address::from(key.public_key_bytes());
    let mut tx = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        amount,
        FEE,
        harness.chain.state.get_nonce(&from),
        data,
        CHAIN_ID,
        tx_type,
    );
    tx.sign(key);
    tx
}

/// Put `tx` in the pool, produce a block and require it there.
fn carry(harness: &mut BlockHarness, tx: Transaction) {
    let hash = tx.hash.clone();
    let verdict = harness.chain.tx_precheck(&tx);
    assert_eq!(verdict["accepted"], true, "{verdict}");
    harness.chain.add_transaction(tx).expect("the pool admits");
    let block = harness
        .chain
        .produce_block(Address::zero())
        .expect("a block is produced");
    assert!(
        block.transactions.iter().any(|t| t.hash == hash),
        "the block carries the transaction"
    );
}

fn ballot(proposal: u64, vote_for: bool) -> Vec<u8> {
    Transaction::new_vote(Address::zero(), proposal, vote_for, 0).data
}

/// A chain with one validator, one work-lane member (the harness sender,
/// bonded through a block) and one open proposal.
fn two_lane_chain(path: &str) -> (BlockHarness, KeyPair, KeyPair, u64, u64) {
    let mut harness = BlockHarness::open(path);
    let worker = harness.key.clone();
    let validator = KeyPair::generate().expect("a key pair generates");
    let seat = Address::from(validator.public_key_bytes());
    harness.chain.state.add_validator(seat, STAKE);
    harness.chain.state.add_balance(&seat, 100 * FEE);

    let bond = u64::try_from(crate::consensus::ldf::lanes::work_bond_floor(CHAIN_ID))
        .expect("the bond floor fits");
    let headroom = harness.chain.state.supply_capacity_remaining();
    let register = signed(
        &harness,
        &worker,
        bond,
        Vec::new(),
        TransactionType::Lane(LaneTx::RegisterWork {
            key: LaneSigner::lms(
                LmsHeight::H5,
                [7; 32],
                crate::consensus::ldf::work_key::lms_identifier(
                    &Address::from(worker.public_key_bytes()).0,
                    0,
                    &[7; 32],
                ),
            )
            .key(),
            hcle_commitment: [7; 32],
        }),
    );
    carry(&mut harness, register);
    assert!(
        harness.chain.state.supply_capacity_remaining() <= headroom,
        "a bond must not open mint headroom"
    );

    let payload =
        Transaction::new_proposal(Address::zero(), ProposalType::ChangeBaseFee(10), 10, 0).data;
    let proposal = signed(&harness, &validator, 0, payload, TransactionType::Vote);
    carry(&mut harness, proposal);
    let id = harness.chain.state.governance.proposals[0].id;
    (harness, validator, worker, id, bond)
}

#[test]
fn both_lanes_vote_through_blocks_and_the_proposal_passes() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("chain");
    let (mut harness, validator, worker, id, bond) =
        two_lane_chain(path.to_str().expect("a utf-8 path"));

    let lane_a = signed(
        &harness,
        &validator,
        0,
        ballot(id, true),
        TransactionType::Vote,
    );
    carry(&mut harness, lane_a);
    let lane_b = signed(
        &harness,
        &worker,
        0,
        ballot(id, true),
        TransactionType::Vote,
    );
    carry(&mut harness, lane_b);

    let proposal = &harness.chain.state.governance.proposals[0];
    assert_eq!(proposal.votes_for, STAKE);
    assert_eq!(proposal.lane_b_for, u128::from(bond));

    let mut state = harness.chain.state.clone();
    while state.governance.proposals[0].status == ProposalStatus::Active {
        assert!(
            state.epoch_index <= state.governance.proposals[0].end_epoch,
            "the window closes"
        );
        state.advance_epoch(1_000, CHAIN_ID);
    }
    assert_eq!(state.governance.proposals[0].status, ProposalStatus::Passed);
}

#[test]
fn a_seatless_ballot_and_a_second_ballot_reach_no_block() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("chain");
    let (mut harness, _validator, worker, id, bond) =
        two_lane_chain(path.to_str().expect("a utf-8 path"));

    // No seat in either lane: the precheck and the pool both refuse.
    let stranger = KeyPair::generate().expect("a key pair generates");
    let address = Address::from(stranger.public_key_bytes());
    harness.chain.state.add_balance(&address, 100 * FEE);
    let refused = signed(
        &harness,
        &stranger,
        0,
        ballot(id, true),
        TransactionType::Vote,
    );
    let verdict = harness.chain.tx_precheck(&refused);
    assert_eq!(verdict["accepted"], false, "{verdict}");
    assert!(harness.chain.add_transaction(refused).is_err());

    // A second ballot of a seated member never enters a block, and the
    // weight of the first one stays as it was cast.
    let first = signed(
        &harness,
        &worker,
        0,
        ballot(id, true),
        TransactionType::Vote,
    );
    carry(&mut harness, first);
    let second = signed(
        &harness,
        &worker,
        0,
        ballot(id, true),
        TransactionType::Vote,
    );
    let hash = second.hash.clone();
    let _ = harness.chain.add_transaction(second);
    if let Some(block) = harness.chain.produce_block(Address::zero()) {
        assert!(block.transactions.iter().all(|t| t.hash != hash));
    }
    let proposal = &harness.chain.state.governance.proposals[0];
    assert_eq!(proposal.lane_b_for, u128::from(bond));
    assert_eq!(proposal.voters.len(), 1);
}
