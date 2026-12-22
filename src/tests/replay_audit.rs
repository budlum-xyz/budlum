//! Replay and State Audit Tests.
//! Ensures that state recovery from DB is bit-for-bit identical to live execution.

use crate::chain::blockchain::Blockchain;
use crate::consensus::pow::PoWEngine;
use crate::core::address::Address;

use crate::core::transaction::Transaction;
use crate::crypto::primitives::KeyPair;
use crate::persistence::db::Storage;
use std::sync::Arc;
use tempfile::tempdir;

#[tokio::test]
async fn test_state_bit_identical_after_reload() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("replay_audit.db");
    let db_str = db_path.to_str().unwrap();

    let alice_kp = KeyPair::generate().unwrap();
    let alice = Address::from(alice_kp.public_key_bytes());
    let bob = Address::from([0xBB; 32]);

    let root_live;

    // Funding must be part of the chain (genesis allocations): reload
    // Replays blocks against the deterministic genesis state, so direct
    // In-memory add_balance would render the chain unreplayable (init
    // Hard-exits the process, blockchain.rs:339).
    let funded_genesis = || {
        let mut g = crate::chain::genesis::GenesisConfig::new(45262);
        g = g.with_allocation(alice, 1000);
        g.base_fee = 0;
        g
    };

    // 1. Live Execution
    {
        let storage = Storage::new(db_str).unwrap();
        let mut bc = Blockchain::new_with_genesis(
            Arc::new(PoWEngine::new(0)),
            Some(storage),
            45262,
            None,
            Some(funded_genesis()),
        );
        // Dev-environment fixture: zero-fee mempool admission (fee=0 txs).
        bc.mempool.set_min_fee(0);

        // Each produce_block REBUILDS the mempool with the DEFAULT config
        // (min_fee=1, blockchain.rs:3089), so txs must carry fee >= 1 to
        // Survive admission across multiple production rounds. fee=1 still
        // Executes deterministically above genesis base_fee=0.
        for i in 0..5 {
            let mut tx = Transaction::new_with_fee(alice, bob, 10, 1, 0, vec![]);
            tx.nonce = i;
            tx.sign(&alice_kp);
            bc.mempool.add_transaction(tx).unwrap();
            let _ = bc.produce_block(Address::zero());
        }

        // The full root, overlay fields included. Zeroing them would hide a
        // fork after restart.
        let mut live_state = bc.state.clone();
        root_live = live_state.calculate_state_root();
        assert_ne!(root_live, "0".repeat(64));
        // Drop and close DB
    }

    // 2. Reload and Replay from Storage
    {
        let storage = Storage::new(db_str).unwrap();
        // The constructor new_with_genesis loads the chain and rebuilds the
        // State; it must receive the SAME funded genesis (identical genesis
        // Hash, identical initial balances).
        let bc_reloaded = Blockchain::new_with_genesis(
            Arc::new(PoWEngine::new(0)),
            Some(storage),
            45262,
            None,
            Some(funded_genesis()),
        );

        let mut state_reloaded = bc_reloaded.state.clone();
        let root_reloaded = state_reloaded.calculate_state_root();

        assert_eq!(
            root_live, root_reloaded,
            "Reloaded state root must match live state root exactly"
        );
        // Alice spent 5x(amount 10 + fee 1); bob received 5x10.
        assert_eq!(bc_reloaded.state.get_balance(&alice), 945);
        assert_eq!(bc_reloaded.state.get_balance(&bob), 50);
    }
}

/// Sub-registry recovery across a restart.
///
/// This test carried `#[ignore]` with the note "V3 sub-registry persistence is
/// not implemented: `Blockchain::new` reloads blocks but rebuilds BNS/NFT
/// registries empty". The note is wrong, and the ignore was hiding a broken
/// test rather than a missing feature.
///
/// The old body wrote straight into `bc.state.bns_registry` and
/// `bc.state.nft_registry`, then produced a block and expected the entries to
/// come back. They could not. Restart recovery replays blocks through
/// `apply_block_effects`, so state that never entered a transaction is not
/// part of the chain and there is nothing to replay. The test was asserting
/// that an in-memory mutation survives a restart, which is not a property this
/// system has or should have.
///
/// BNS state does persist, by both routes that exist: a name enters the
/// registry through `BnsCreateOffer` and `BnsBuyName`, transactions the
/// executor applies to `state.bns_registry`, so replay reconstructs it; and
/// `bns_registry` is carried in the snapshot and covered by its digest.
///
/// This version drives the real path: fund the accounts at genesis, open a
/// Primary offer and buy the name with signed transactions, produce the
/// block, drop the chain, reopen it against the same database and ask the
/// rebuilt registry to resolve the name.
#[tokio::test]
async fn a_bns_name_registered_by_transaction_survives_a_restart() {
    let dir = tempdir().unwrap();
    let db_str = dir
        .path()
        .join("registry_audit.db")
        .to_str()
        .unwrap()
        .to_string();

    let seller_kp = KeyPair::generate().unwrap();
    let seller = Address::from(seller_kp.public_key_bytes());
    let alice_kp = KeyPair::generate().unwrap();
    let alice = Address::from(alice_kp.public_key_bytes());
    let bns_name = "recovery.bud".to_string();

    // Funding and primary-seller authorization come from genesis so replay
    // rebuilds the exact same state from block zero.
    let funded_genesis = || {
        let mut g = crate::chain::genesis::GenesisConfig::new(45262)
            .with_allocation(seller, 100_000)
            .with_allocation(alice, 1_000_000);
        g.bns_primary_sellers = vec![seller];
        g.base_fee = 0;
        g
    };

    let price_atoms = 50_000u64;

    // 1. Open a Primary offer and buy the name through signed transactions.
    {
        let storage = Storage::new(&db_str).unwrap();
        let mut bc = Blockchain::new_with_genesis(
            Arc::new(PoWEngine::new(0)),
            Some(storage),
            45262,
            None,
            Some(funded_genesis()),
        );
        bc.mempool.set_min_fee(0);

        let offer_data = bincode::serialize(&crate::bns::CreateNameOffer {
            name: bns_name.clone(),
            price_atoms,
            duration: 1000,
            kind: crate::bns::OfferKind::Primary,
            expires_at_epoch: 500,
        })
        .expect("ser");
        let mut offer_tx = Transaction::new_with_chain_id(
            seller,
            Address::zero(),
            0,
            1,
            0,
            offer_data,
            45262,
            crate::core::transaction::TransactionType::BnsCreateOffer,
        );
        offer_tx.sign(&seller_kp);
        bc.mempool.add_transaction(offer_tx).unwrap();
        assert!(bc.produce_block(Address::zero()).is_some());

        let buy_data = bincode::serialize(&0u64).expect("ser");
        let mut tx = Transaction::new_with_chain_id(
            alice,
            Address::zero(),
            price_atoms,
            1,
            0,
            buy_data,
            45262,
            crate::core::transaction::TransactionType::BnsBuyName,
        );
        tx.sign(&alice_kp);
        bc.mempool.add_transaction(tx).unwrap();
        let produced = bc.produce_block(Address::zero());
        assert!(produced.is_some(), "the purchasing block must be produced");

        assert_eq!(
            bc.state.bns_registry.resolve(&bns_name, 10),
            Some(alice),
            "the name must resolve while the chain is still live, or the \
             restart half of this test proves nothing"
        );
    }

    // 2. Reopen against the same database and replay.
    {
        let storage = Storage::new(&db_str).unwrap();
        let bc = Blockchain::new_with_genesis(
            Arc::new(PoWEngine::new(0)),
            Some(storage),
            45262,
            None,
            Some(funded_genesis()),
        );

        assert!(
            bc.chain.len() > 1,
            "the reopened chain must carry the registering block, or replay had \
             nothing to apply"
        );
        assert_eq!(
            bc.state.bns_registry.resolve(&bns_name, 10),
            Some(alice),
            "a name registered by transaction must survive a restart"
        );
    }
}

/// A start rebuilds the checkpoint subjects from the blocks it holds. It used
/// to begin with none, so a restarted validator could neither attest nor take
/// an attestation of the checkpoint the network was still voting on.
#[test]
fn a_restart_keeps_the_subjects_of_the_checkpoints() {
    use crate::tests::block_door_harness::{BlockHarness, CHAIN_ID};
    let dir = tempdir().unwrap();
    let path = dir.path().join("subjects.db");
    let mut node = BlockHarness::open(path.to_str().unwrap());
    let interval = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(CHAIN_ID);
    for _ in 0..interval * 3 + 1 {
        node.chain.produce_block(Address::zero()).unwrap();
    }
    let held = node.chain.ldf_subjects.clone();
    let heights: Vec<u64> = held.keys().copied().collect();
    assert_eq!(heights, [interval, interval * 2, interval * 3]);
    assert_eq!(node.restart().chain.ldf_subjects, held);
}
