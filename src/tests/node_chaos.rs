//! Two nodes and random transactions of every kind.
//!
//! The nodes take turns producing. Each block reaches the other one in its
//! wire form, and what one node produced the other has to accept, with the
//! same state root. Then a third node with blocks of its own moves over to
//! their chain, and one of the two starts again from its disk.
//!
//! This is the run that finds a door that is open on one path and closed on
//! another: the pool, block production, block validation, the wire, the
//! replay of a reorg and the replay of a restart all judge the same
//! transactions here.

use std::path::Path;
use std::sync::Arc;

use super::chaos_values::Values;
use super::execution_chaos::{random_transaction, CHAIN, WORDS};
use crate::chain::blockchain::Blockchain;
use crate::chain::genesis::GenesisConfig;
use crate::consensus::pow::PoWEngine;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::block::Block;
use crate::crypto::primitives::KeyPair;
use crate::execution::executor::Executor;
use crate::network::proto_conversions::pb;
use crate::persistence::db::Storage;

const ROUNDS: usize = 36;
const PER_ROUND: usize = 50;

/// The senders. The last two put anything into the pool; the others only
/// what runs on the state they see, so a queue of theirs never stops at a
/// transaction that cannot run.
fn senders() -> Vec<KeyPair> {
    (1..=8u8)
        .map(|n| KeyPair::from_seed(&[n; 32]).unwrap())
        .collect()
}

fn open(path: Option<&Path>, pool: &[[u8; 32]]) -> Blockchain {
    let mut genesis = GenesisConfig::new(CHAIN);
    for account in pool {
        genesis = genesis.with_allocation(Address::from(*account), 1_000_000_000_000);
    }
    let storage = path.map(|path| Storage::new(path.to_str().unwrap()).unwrap());
    Blockchain::new_with_genesis(
        Arc::new(PoWEngine::new(0)),
        storage,
        CHAIN,
        None,
        Some(genesis),
    )
}

/// `block` as a peer receives it.
fn across_the_wire(block: &Block) -> Block {
    let received = Block::try_from(pb::ProtoBlock::from(block))
        .unwrap_or_else(|e| panic!("block {} does not decode at a peer: {e}", block.index));
    assert_eq!(
        &received, block,
        "block {} changed on the wire",
        block.index
    );
    received
}

fn run(seed: u64) {
    let dir = tempfile::tempdir().unwrap();
    let keys = senders();
    let pool: Vec<[u8; 32]> = keys.iter().map(KeyPair::public_key_bytes).collect();
    let mut values = Values::new(seed, &pool).with_words(WORDS);
    let mut left = open(None, &pool);
    let mut right = open(Some(&dir.path().join("right")), &pool);
    // The third node is on a branch of its own.
    let mut third = open(Some(&dir.path().join("third")), &pool);
    for _ in 0..4 {
        third.produce_block(Address::from([0x77; 32])).unwrap();
    }

    let mut carried = 0usize;
    for round in 0..ROUNDS {
        let (producer, follower) = if round % 2 == 0 {
            (&mut left, &mut right)
        } else {
            (&mut right, &mut left)
        };
        let mut scratch: AccountState = producer.state.clone();
        for _ in 0..PER_ROUND {
            let at = values.below(keys.len());
            let from = Address::from(pool[at]);
            let careful = at < keys.len() - 2;
            let mut nonce = producer.state.get_nonce(&from);
            if careful || values.below(4) > 0 {
                let waiting = producer.mempool.sender_transactions(&from).len();
                nonce += u64::try_from(waiting).unwrap();
            }
            let mut tx = random_transaction(from, nonce, &pool, &mut values);
            tx.sign(&keys[at]);
            let mut next = scratch.clone();
            let runs = Executor::apply_transaction_checked(&mut next, &tx).is_ok();
            if careful && !runs {
                continue;
            }
            let here = producer.add_transaction(tx.clone());
            let there = follower.add_transaction(tx.clone());
            if here.is_ok() && runs {
                scratch = next;
            }
            assert_eq!(
                here.is_ok(),
                there.is_ok(),
                "seed {seed}, round {round}: two pools over one state judge {:?} apart: \
                 {here:?} and {there:?}",
                tx.tx_type
            );
        }
        let block = producer
            .produce_block(Address::from([0x99; 32]))
            .unwrap_or_else(|| panic!("seed {seed}, round {round}: the pool stopped production"));
        carried += block.transactions.len();
        follower
            .validate_and_add_block(across_the_wire(&block))
            .unwrap_or_else(|e| {
                let kinds: Vec<_> = block.transactions.iter().map(|tx| &tx.tx_type).collect();
                panic!("seed {seed}, round {round}: a peer refuses the block: {e}\n{kinds:#?}")
            });
        assert_eq!(
            left.state.calculate_state_root(),
            right.state.calculate_state_root(),
            "seed {seed}, round {round}: the nodes hold different states"
        );
        if round == 7 {
            // Deeper than the branch it leaves.
            assert_eq!(third.try_reorg(left.chain.clone()), Ok(true), "seed {seed}");
            assert_eq!(
                third.state.calculate_state_root(),
                left.state.calculate_state_root(),
                "seed {seed}: a reorg gives another state than the blocks it took"
            );
        }
    }
    // Seeds 1 and 2 carry 71 and 73: random payloads mostly name objects
    // this world does not hold, and their doors refuse them.
    assert!(
        carried >= ROUNDS * 3 / 2,
        "seed {seed}: only {carried} transactions ran"
    );

    let height = right.chain.len();
    let root = right.state.calculate_state_root();
    drop(right);
    let mut right = open(Some(&dir.path().join("right")), &pool);
    assert_eq!(right.chain.len(), height, "seed {seed}");
    assert_eq!(
        right.state.calculate_state_root(),
        root,
        "seed {seed}: a restart gives another state"
    );
    let block = left.produce_block(Address::from([0x99; 32])).unwrap();
    right
        .validate_and_add_block(across_the_wire(&block))
        .unwrap_or_else(|e| panic!("seed {seed}: a restarted node refuses the next block: {e}"));
}

#[test]
fn two_nodes_agree_on_random_transactions() {
    for seed in 1..=2 {
        run(super::random_history::salt() ^ seed);
    }
}
