//! Header-only pruning end to end: what a node gives up, what it keeps, and
//! that it starts again.
//!
//! A pruned node used to delete whole blocks. The stored chain then began in
//! the middle, no start could load it, and the node was lost at its next
//! restart.

use crate::chain::blockchain::Blockchain;
use crate::chain::genesis::GenesisConfig;
use crate::chain::snapshot::PruningManager;
use crate::consensus::pow::PoWEngine;
use crate::core::address::Address;
use crate::core::block::Block;
use crate::core::transaction::Transaction;
use crate::crypto::primitives::KeyPair;
use crate::persistence::db::Storage;
use std::path::Path;
use std::sync::Arc;

/// Devnet: ten blocks to an epoch, so the shortest retention is 120 blocks.
const CHAIN_ID: u64 = 45262;
/// The chain length the tests grow to.
const TIP: u64 = 140;
/// The block that carries the one transaction.
const PAID_AT: u64 = 3;
/// Two epochs and the reorg depth behind [`TIP`], where a snapshot lies too.
const PRUNED_THROUGH: u64 = 20;

/// The sled lock is released a moment after the last handle goes.
fn open_store(dir: &Path) -> Storage {
    let path = dir.join("chain").to_string_lossy().into_owned();
    for _ in 0..100 {
        if let Ok(store) = Storage::new(&path) {
            return store;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    Storage::new(&path).expect("the store opens")
}

fn snapshots(dir: &Path) -> PruningManager {
    PruningManager::new(10, 10, dir.join("snapshots").to_string_lossy().into_owned())
}

fn genesis(owner: Address) -> GenesisConfig {
    GenesisConfig::new(CHAIN_ID).with_allocation(owner, 10_000_000)
}

fn open(dir: &Path, owner: Address, pruning: Option<PruningManager>) -> Blockchain {
    Blockchain::new_with_genesis(
        Arc::new(PoWEngine::new(0)),
        Some(open_store(dir)),
        CHAIN_ID,
        pruning,
        Some(genesis(owner)),
    )
}

fn at(chain: &Blockchain, height: u64) -> &Block {
    chain
        .chain
        .iter()
        .find(|block| block.index == height)
        .expect("the chain holds the height")
}

/// A chain of [`TIP`] blocks, final ten blocks below its tip, with one paid
/// transfer in block [`PAID_AT`]. Returns the hash of that transfer.
fn grow(chain: &mut Blockchain, key: &KeyPair) -> String {
    let owner = Address::from(key.public_key_bytes());
    let mut tx =
        Transaction::new_with_fee(owner, Address::from([0x44; 32]), 10, 100_000, 0, Vec::new());
    tx.sign(key);
    let hash = tx.hash.clone();
    let mut waiting = Some(tx);
    for height in 1..=TIP {
        if height == PAID_AT {
            let tx = waiting.take().expect("added once");
            chain.mempool.add_transaction(tx).expect("pooled");
        }
        chain
            .produce_block(Address::from([7; 32]))
            .expect("a block follows");
    }
    chain.finalized_height = TIP - 10;
    chain.finalized_hash = at(chain, TIP - 10).hash.clone();
    assert!(
        at(chain, PAID_AT)
            .transactions
            .iter()
            .any(|t| t.hash == hash),
        "the transfer is in its block"
    );
    hash
}

fn root(chain: &mut Blockchain) -> String {
    chain.state.calculate_state_root()
}

/// The whole promise: old bodies go, every header stays, and the next start
/// has the same state and goes on.
#[test]
fn a_pruned_node_starts_again_with_the_same_state() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = KeyPair::generate().expect("key");
    let owner = Address::from(key.public_key_bytes());
    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    let tx_hash = grow(&mut chain, &key);

    assert_eq!(chain.prune_old_bodies(None), Ok(PRUNED_THROUGH));
    assert_eq!(chain.bodies_pruned_through(), PRUNED_THROUGH);
    assert!(at(&chain, PAID_AT).body_is_pruned());
    assert!(chain.get_transaction_by_hash(&tx_hash).is_none());
    // Nothing more can go until the chain grows.
    assert_eq!(chain.prune_old_bodies(None), Ok(0));
    let expected_root = root(&mut chain);
    let expected_tip = at(&chain, TIP).hash.clone();
    drop(chain);

    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    assert_eq!(chain.bodies_pruned_through(), PRUNED_THROUGH);
    assert_eq!(at(&chain, TIP).hash, expected_tip);
    assert_eq!(root(&mut chain), expected_root);
    for pair in chain.chain.windows(2) {
        if let [parent, child] = pair {
            assert_eq!(child.previous_hash, parent.hash);
            assert_eq!(child.calculate_hash(), child.hash);
        }
    }
    chain
        .produce_block(Address::from([7; 32]))
        .expect("the restarted node goes on");
}

/// Mainnet asked its startup snapshot for a manifest signed by a validator,
/// and no code signs one: a node with pruning on stopped at its first restart
/// after a snapshot, and never gave a body up. What binds a snapshot is the
/// node's own chain: the genesis, the block and the state root of that block.
#[test]
fn a_mainnet_node_starts_again_from_its_own_snapshot() {
    let mainnet = crate::core::chain_config::Network::Mainnet
        .chain_id()
        .value();
    let dir = tempfile::tempdir().expect("temp dir");
    let open = || {
        Blockchain::new_with_genesis(
            Arc::new(PoWEngine::new(0)),
            Some(open_store(dir.path())),
            mainnet,
            Some(snapshots(dir.path())),
            Some(GenesisConfig::new(mainnet)),
        )
    };
    let mut chain = open();
    let tip = 340;
    for _ in 1..=tip {
        chain
            .produce_block(Address::from([7; 32]))
            .expect("a block follows");
    }
    chain.finalized_height = tip - 10;
    chain.finalized_hash = at(&chain, tip - 10).hash.clone();
    let pruned = chain.prune_old_bodies(None).expect("its snapshots restore");
    assert!(pruned > 0, "two epochs of 100 blocks behind the tip can go");
    let expected_root = root(&mut chain);
    drop(chain);

    let mut chain = open();
    assert_eq!(root(&mut chain), expected_root);
    assert_eq!(chain.bodies_pruned_through(), pruned);
    chain
        .produce_block(Address::from([7; 32]))
        .expect("the restarted node goes on");
}

/// A crash while the newest snapshots were written, or a bad disk: the oldest
/// kept one still starts the node, because the bodies above it stayed.
#[test]
fn a_pruned_node_starts_from_its_oldest_spare_snapshot() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = KeyPair::generate().expect("key");
    let owner = Address::from(key.public_key_bytes());
    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    let _ = grow(&mut chain, &key);
    assert_eq!(chain.prune_old_bodies(None), Ok(PRUNED_THROUGH));
    let expected_root = root(&mut chain);
    // What the node votes on next to the state: the subjects of the
    // checkpoints it holds, from the snapshot's own height up.
    let subjects = chain.ldf_subjects.split_off(&PRUNED_THROUGH);
    assert!(subjects.contains_key(&PRUNED_THROUGH) && subjects.contains_key(&TIP));
    drop(chain);

    for height in (PRUNED_THROUGH + 10..=TIP).step_by(10) {
        let file = dir
            .path()
            .join("snapshots")
            .join(format!("snapshot_{height}.json"));
        let whole = std::fs::read(&file).expect("the snapshot is there");
        let half = whole.get(..whole.len() / 2).unwrap_or(&[]);
        std::fs::write(&file, half).expect("cut");
    }

    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    assert_eq!(root(&mut chain), expected_root);
    assert_eq!(chain.ldf_subjects, subjects);
}

/// The old rule looked at file names. A snapshot that does not read back
/// released the blocks all the same.
#[test]
fn nothing_goes_while_no_snapshot_restores() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = KeyPair::generate().expect("key");
    let owner = Address::from(key.public_key_bytes());
    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    let tx_hash = grow(&mut chain, &key);
    for height in (10..=TIP).step_by(10) {
        let file = dir
            .path()
            .join("snapshots")
            .join(format!("snapshot_{height}.json"));
        std::fs::write(&file, b"{\"schema_version\":").expect("damaged");
    }

    assert_eq!(chain.prune_old_bodies(None), Ok(0));
    assert_eq!(chain.bodies_pruned_through(), 0);
    assert!(chain.get_transaction_by_hash(&tx_hash).is_some());
}

/// What is not final stays, whatever the retention says, and so does what an
/// operator asks to keep. An archive node keeps every body.
#[test]
fn finality_the_operator_and_an_archive_node_hold_bodies_back() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = KeyPair::generate().expect("key");
    let owner = Address::from(key.public_key_bytes());
    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    let _ = grow(&mut chain, &key);
    let final_height = chain.finalized_height;

    chain.finalized_height = 0;
    assert_eq!(chain.prune_old_bodies(None), Ok(0));
    chain.finalized_height = final_height;
    assert_eq!(chain.prune_old_bodies(Some(TIP)), Ok(0));
    chain.pruning_manager = Some(snapshots(dir.path()).with_archive_mode(true));
    assert_eq!(chain.prune_old_bodies(Some(0)), Ok(0));
    assert_eq!(chain.bodies_pruned_through(), 0);
}

/// A block whose witnesses this node pruned is whole for the node, which
/// remembers that it checked them, and forged for everybody else. A peer that
/// was offered one refused it and counted it against the node.
#[test]
fn a_node_offers_no_block_whose_witnesses_it_pruned() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = KeyPair::generate().expect("key");
    let owner = Address::from(key.public_key_bytes());
    let mut chain = open(dir.path(), owner, None);
    grow(&mut chain, &key);
    // A second transfer above every state a replay can start from.
    let paid = TIP + 1;
    let mut tx =
        Transaction::new_with_fee(owner, Address::from([0x44; 32]), 10, 100_000, 1, Vec::new());
    tx.sign(&key);
    chain.mempool.add_transaction(tx).expect("pooled");
    for _ in 0..3 {
        chain
            .produce_block(Address::from([7; 32]))
            .expect("a block follows");
    }
    assert_eq!(chain.servable_blocks(paid - 2, 5).len(), 5);
    drop(chain);

    let store = open_store(dir.path());
    assert!(store.prune_block_witnesses(paid, None).expect("pruned"));
    drop(store);

    let mut chain = open(dir.path(), owner, None);
    assert!(at(&chain, paid).witness_is_stripped());
    assert!(chain.is_valid(), "the node's own replay takes its block");
    let offered = chain.servable_blocks(paid - 2, 5);
    assert_eq!(offered.last().map(|block| block.index), Some(paid - 1));
    assert_eq!(chain.servable_blocks(paid + 1, 5).len(), 2);

    // What the node remembers is the body it checked, not the height.
    let height = usize::try_from(paid).expect("small");
    let tx = chain.chain[height]
        .transactions
        .iter_mut()
        .find(|tx| tx.amount == 10)
        .expect("the transfer");
    tx.amount += 1;
    assert!(!chain.is_valid());
}

/// A header is not a block a peer can use: the answer ends before it.
#[test]
fn a_pruned_node_serves_no_block_it_holds_only_the_header_of() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = KeyPair::generate().expect("key");
    let owner = Address::from(key.public_key_bytes());
    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    let _ = grow(&mut chain, &key);
    let served = |chain: &Blockchain, from: u64, count: usize| -> Vec<u64> {
        chain
            .servable_blocks(from, count)
            .iter()
            .map(|block| block.index)
            .collect()
    };
    assert_eq!(served(&chain, 1, 9).len(), 9);

    assert_eq!(chain.prune_old_bodies(None), Ok(PRUNED_THROUGH));
    // Blocks 1 and 2 never had a transaction and are still whole.
    assert_eq!(served(&chain, 1, 9), vec![1, 2]);
    assert!(served(&chain, PAID_AT, 9).is_empty());
    assert_eq!(served(&chain, PRUNED_THROUGH + 1, 9).len(), 9);
    assert_eq!(served(&chain, TIP, 9), vec![TIP]);
    assert!(served(&chain, TIP + 1, 9).is_empty());
    assert!(served(&chain, u64::MAX, 9).is_empty());
    assert!(served(&chain, 1, 0).is_empty());
}

/// A state below the pruned range cannot be computed any more. The answer is
/// an error, not the state that executing the headers would give.
#[test]
fn a_state_below_the_pruned_range_is_refused() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = KeyPair::generate().expect("key");
    let owner = Address::from(key.public_key_bytes());
    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    let _ = grow(&mut chain, &key);
    assert_eq!(chain.prune_old_bodies(None), Ok(PRUNED_THROUGH));
    drop(chain);

    let chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    let refused = chain
        .get_state_snapshot(PAID_AT + 1)
        .expect_err("the body of block 3 is gone");
    assert!(refused.contains("only the header"), "{refused}");
    let held = chain
        .get_state_snapshot(TIP - 5)
        .expect("above the snapshot the node started from")
        .expect("the height exists");
    assert_eq!(held.block_hash, at(&chain, TIP - 5).hash);
}

/// The state before a fork point used to come from genesis when no anchor was
/// near. After a pruned start only the snapshot can give it.
#[test]
fn a_reorg_right_after_a_pruned_start_works() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = KeyPair::generate().expect("key");
    let owner = Address::from(key.public_key_bytes());
    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    let _ = grow(&mut chain, &key);

    // A peer that agrees up to four blocks below the tip, then went on alone.
    let mut peer = Blockchain::new_with_genesis(
        Arc::new(PoWEngine::new(0)),
        None,
        CHAIN_ID,
        None,
        Some(genesis(owner)),
    );
    let shared = TIP - 4;
    for block in chain.chain.iter().skip(1) {
        if block.index <= shared {
            peer.validate_and_add_block(block.clone())
                .expect("the shared prefix is valid");
        }
    }
    for _ in 0..8 {
        peer.produce_block(Address::from([9; 32]))
            .expect("the peer goes on");
    }
    let suffix = peer.servable_blocks(shared + 1, 8).to_vec();
    assert_eq!(suffix.len(), 8);

    assert_eq!(chain.prune_old_bodies(None), Ok(PRUNED_THROUGH));
    drop(chain);
    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    assert_eq!(chain.try_reorg_suffix(suffix), Ok(true));
    assert_eq!(at(&chain, shared + 8).hash, at(&peer, shared + 8).hash);
    assert_eq!(root(&mut chain), root(&mut peer));
    drop(chain);

    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    assert_eq!(root(&mut chain), root(&mut peer));
}

/// Started without the snapshots, a pruned store cannot give a state. Going on
/// from genesis would replay headers as empty blocks.
#[test]
#[should_panic(expected = "No usable snapshot at or above the pruned height")]
fn a_pruned_store_without_its_snapshots_refuses_to_start() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = KeyPair::generate().expect("key");
    let owner = Address::from(key.public_key_bytes());
    let mut chain = open(dir.path(), owner, Some(snapshots(dir.path())));
    let _ = grow(&mut chain, &key);
    assert_eq!(chain.prune_old_bodies(None), Ok(PRUNED_THROUGH));
    drop(chain);
    let _ = open(dir.path(), owner, None);
}

/// What the RPC says about such a block: no transaction list at all. An empty
/// one would tell a client that the block had no transactions.
#[test]
fn the_block_view_tells_a_pruned_body_from_an_empty_block() {
    let transfer = Transaction::new(
        Address::from([1; 32]),
        Address::from([2; 32]),
        5,
        Vec::new(),
    );
    let whole = Block::new(1, "0".repeat(64), vec![transfer]);
    let mut pruned = whole.clone();
    pruned.strip_body();
    let empty = Block::new(1, "0".repeat(64), Vec::new());

    let view = crate::rpc::server::RpcServer::block_json;
    let listed = |block: Block| {
        let json = view(block);
        (
            json.get("bodyPruned").and_then(serde_json::Value::as_bool),
            json.get("transactions")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
        )
    };
    assert_eq!(listed(whole), (Some(false), Some(1)));
    assert_eq!(listed(pruned), (Some(true), None));
    assert_eq!(listed(empty), (Some(false), Some(0)));
}
