#[cfg(test)]
mod chaos_tests {
    use crate::chain::blockchain::{Blockchain, MAX_REORG_DEPTH};
    use crate::consensus::pow::PoWEngine;
    use crate::core::address::Address;
    #[cfg(test)]
    fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
        let mut b = [0u8; 32];
        b[0] = byte;
        crate::core::address::Address::from(b)
    }

    use crate::core::transaction::Transaction;
    use crate::crypto::primitives::KeyPair;
    use std::sync::Arc;

    #[test]
    fn test_chaos_network_partition_recovery() {
        let consensus_a = Arc::new(PoWEngine::new(0));
        let mut chain_a = Blockchain::new(consensus_a, None, 45262, None);

        let consensus_b = Arc::new(PoWEngine::new(0));
        let mut chain_b = Blockchain::new(consensus_b, None, 45262, None);

        assert_eq!(chain_a.chain.len(), 1);
        assert_eq!(chain_b.chain.len(), 1);

        let producer_a = Address::from_hex(&"01".repeat(32)).unwrap();
        for _ in 0..3 {
            let _ = chain_a.produce_block(producer_a);
        }

        let producer_b = Address::from_hex(&"02".repeat(32)).unwrap();
        for _ in 0..5 {
            let _ = chain_b.produce_block(producer_b);
        }

        assert_eq!(chain_a.chain.len(), 4);
        assert_eq!(chain_b.chain.len(), 6);

        let result = chain_a.try_reorg(chain_b.chain.clone());

        assert!(
            result.is_ok(),
            "Reorg should be successful: {:?}",
            result.err()
        );
        assert!(result.unwrap(), "Should have performed reorg");
        assert_eq!(chain_a.chain.len(), 6, "Chain A should now be length 6");
        assert_eq!(
            chain_a.chain.last().unwrap().hash,
            chain_b.chain.last().unwrap().hash
        );
    }

    #[test]
    fn test_chaos_mempool_flood_stress() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);

        println!("Flooding mempool with 1000 transactions from 1000 senders...");
        for i in 0..1000 {
            let sender = KeyPair::generate().unwrap();
            let sender_pub = Address::from(sender.public_key_bytes());
            blockchain.state.add_balance(&sender_pub, 100);

            let mut recipient_bytes = [0u8; 32];
            recipient_bytes[0] = ((i % 250) + 1) as u8;
            let recipient = Address::from(recipient_bytes);
            let mut tx = Transaction::new(sender_pub, recipient, 1, vec![]);
            tx.nonce = 0;
            tx.fee = 1;
            tx.sign(&sender);
            blockchain.add_transaction(tx).unwrap();
        }

        assert_eq!(blockchain.mempool.len(), 1000);

        let miner = Address::from_hex(&"03".repeat(32)).unwrap();
        let _ = blockchain.produce_block(miner);

        println!("Mempool size after block: {}", blockchain.mempool.len());
        assert_eq!(
            blockchain.mempool.len(),
            0,
            "Mempool should be empty after processing all txs"
        );
        assert_eq!(blockchain.chain.last().unwrap().transactions.len(), 1000);
    }

    #[test]
    fn test_chaos_reorg_depth_protection() {
        let pow_config = crate::consensus::PoWConfig {
            difficulty: 0,
            adjustment_interval: 10000,
            ..Default::default()
        };

        let consensus_a = Arc::new(PoWEngine::with_config(pow_config.clone()));
        let mut chain_a = Blockchain::new(consensus_a, None, 45262, None);

        let consensus_b = Arc::new(PoWEngine::with_config(pow_config));
        let mut chain_b = Blockchain::new(consensus_b, None, 45262, None);

        let producer_a = Address::from_hex(&"01".repeat(32)).unwrap();
        for _ in 0..(MAX_REORG_DEPTH + 10) {
            let _ = chain_a.produce_block(producer_a);
        }

        let producer_b = Address::from_hex(&"02".repeat(32)).unwrap();
        for _ in 0..(MAX_REORG_DEPTH + 20) {
            let _ = chain_b.produce_block(producer_b);
        }

        let result = chain_a.try_reorg(chain_b.chain.clone());
        println!("Reorg result: {result:?}");

        assert!(result.is_err(), "Deep reorg should be rejected with Err");
        assert!(result.unwrap_err().contains("exceeds max"));
    }

    #[test]
    fn test_chaos_invalid_tx_rejection() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);

        let alice = Address::from_hex(&"01".repeat(32)).unwrap();
        let bob = Address::from_hex(&"02".repeat(32)).unwrap();
        let mut invalid_tx = Transaction::new(alice, bob, 100, vec![]);
        invalid_tx.signature = Some(vec![0; 64]);

        let result = blockchain.add_transaction(invalid_tx);
        assert!(
            result.is_err(),
            "Invalid signature should be rejected immediately"
        );
    }

    #[test]
    fn test_chaos_cross_domain_replay_and_tamper_resistance() {
        use crate::core::hash::hash_fields_bytes;
        use crate::cross_domain::{AssetId, BridgeState};

        let mut bridge = BridgeState::new();
        let owner = test_addr_from_byte(7u8);
        let recipient = test_addr_from_byte(8u8);

        for i in 0..64u8 {
            let asset = AssetId(hash_fields_bytes(&[b"asset", &[i]]));
            bridge.register_asset(asset, 1).unwrap();

            let (_transfer, event) = bridge
                .lock(
                    1,
                    2,
                    100 + u64::from(i),
                    u32::from(i),
                    asset,
                    owner,
                    recipient,
                    10,
                    10_000,
                )
                .unwrap();
            let message = event.message.expect("lock event should carry message");

            let mut tampered = message.clone();
            tampered.target_domain = 3;
            assert!(
                bridge.mint(&tampered, 0).is_err(),
                "tampered message must not mint"
            );

            bridge.mint(&message, 0).unwrap();
            assert!(
                bridge.mint(&message, 0).is_err(),
                "replayed message must not mint twice"
            );
        }
    }

    #[test]
    fn test_chaos_domain_event_proof_rejects_wrong_root_and_index() {
        use crate::core::hash::hash_fields_bytes;
        use crate::cross_domain::message::CrossDomainMessageParams;
        use crate::cross_domain::{
            CrossDomainMessage, DomainEvent, DomainEventKind, DomainEventTree, MessageKind,
        };

        let owner = test_addr_from_byte(9u8);
        let recipient = test_addr_from_byte(10u8);
        let mut tree = DomainEventTree::new();

        for i in 0..32u32 {
            let payload_hash = hash_fields_bytes(&[b"payload", &i.to_le_bytes()]);
            let message = CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: 500,
                event_index: i,
                nonce: u64::from(i),
                sender: owner,
                recipient,
                payload_hash,
                kind: MessageKind::BridgeLock,
                expiry_height: 2_000,
            });
            tree.push(DomainEvent {
                domain_id: 1,
                domain_height: 500,
                event_index: i,
                kind: DomainEventKind::BridgeLocked,
                emitter: owner,
                message: Some(message),
                payload_hash,
            });
        }

        let root = tree.root();
        let proof = tree.proof(17).unwrap();
        assert!(proof.verify(root));

        let mut wrong_index = proof.clone();
        wrong_index.index = 18;
        assert!(!wrong_index.verify(root));
        assert!(!proof.verify(hash_fields_bytes(&[b"foreign root"])));
    }

    #[test]
    fn test_chaos_global_header_tracks_domain_commitment_root() {
        use crate::core::block::Block;
        use crate::domain::plugin::default_domain;
        use crate::domain::{ConsensusKind, DomainCommitment};

        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let domain = default_domain(1, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 0);

        blockchain
            .register_consensus_domain(domain.clone())
            .unwrap();
        let before = blockchain.build_global_header(None);

        let mut block = Block::new(1, blockchain.last_block().hash.clone(), vec![]);
        block.state_root = "11".repeat(32);
        block.tx_root = block.calculate_tx_root();
        block.hash = block.calculate_hash();

        let commitment =
            DomainCommitment::from_block(&domain, &block, [2u8; 32], [3u8; 32], 0).unwrap();
        blockchain
            .submit_domain_commitment(commitment.clone())
            .unwrap();
        assert!(blockchain.submit_domain_commitment(commitment).is_ok());

        let after = blockchain.build_global_header(None);
        assert_ne!(
            before.domain_commitment_root, after.domain_commitment_root,
            "domain commitment root must change after a commitment is accepted"
        );
        assert_eq!(
            after.domain_registry_root,
            blockchain.state.settlement.domains.root(),
            "global header must bind the active domain registry root"
        );
    }

    /// The settlement registries are account state. A domain registered
    /// by a `SettlementTx` in a block is rebuilt by the block replay after a
    /// restart, and the settlement root comes back byte for byte.
    #[test]
    fn test_chaos_settlement_state_survives_storage_reload() {
        use crate::tests::block_door_harness::BlockHarness;

        let tempdir = tempfile::tempdir().unwrap();
        let db_path = tempdir.path().join("settlement-state");
        let db_path = db_path.to_str().unwrap();

        let mut harness = BlockHarness::open(db_path);
        let domain = harness.operated_domain(107);
        harness.register_domain(domain);
        assert!(harness.chain.state.settlement.domains.get(107).is_some());
        let live_root = harness.chain.state.settlement.root();

        let harness = harness.restart();
        assert!(harness.chain.state.settlement.domains.get(107).is_some());
        assert_eq!(harness.chain.state.settlement.root(), live_root);
    }

    #[test]
    fn test_chaos_mixed_consensus_rejects_unknown_duplicate_and_wrong_kind_commitments() {
        use crate::core::block::Block;
        use crate::domain::plugin::default_domain;
        use crate::domain::{ConsensusKind, DomainCommitment};

        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let pow = default_domain(1, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 0);
        let pos = default_domain(2, ConsensusKind::PoS, 1338, "pos-qc-finality", 0);
        let poa = default_domain(3, ConsensusKind::PoA, 1339, "poa-authority-quorum", 0);

        for domain in [poa.clone(), pow.clone(), pos.clone()] {
            blockchain.register_consensus_domain(domain).unwrap();
        }

        let make_commitment = |domain: &crate::domain::ConsensusDomain, height: u64, seed: u8| {
            let mut block = Block::new(height, "bb".repeat(32), vec![]);
            block.state_root = format!("{seed:02x}").repeat(32);
            block.tx_root = block.calculate_tx_root();
            block.hash = block.calculate_hash();
            DomainCommitment::from_block(domain, &block, [seed; 32], [seed + 1; 32], 0).unwrap()
        };

        let pow_commitment = make_commitment(&pow, 100, 1);
        blockchain
            .submit_domain_commitment(pow_commitment.clone())
            .unwrap();
        assert!(blockchain.submit_domain_commitment(pow_commitment).is_ok());

        let mut unknown = make_commitment(&pos, 101, 2);
        unknown.domain_id = 99;
        assert!(blockchain.submit_domain_commitment(unknown).is_err());

        let mut wrong_kind = make_commitment(&poa, 102, 3);
        wrong_kind.consensus_kind = ConsensusKind::PoW;
        assert!(blockchain.submit_domain_commitment(wrong_kind).is_err());

        blockchain
            .submit_domain_commitment(make_commitment(&pos, 103, 4))
            .unwrap();
        blockchain
            .submit_domain_commitment(make_commitment(&poa, 104, 5))
            .unwrap();
        assert_eq!(blockchain.state.settlement.commitments.len(), 3);
    }

    #[test]
    fn test_chaos_global_roots_are_stable_for_same_multiconsensus_inputs() {
        use crate::core::block::Block;
        use crate::domain::plugin::default_domain;
        use crate::domain::{ConsensusKind, DomainCommitment};

        fn fill(order: &[u32]) -> Blockchain {
            let consensus = Arc::new(PoWEngine::new(0));
            let mut blockchain = Blockchain::new(consensus, None, 45262, None);
            let domains = [
                default_domain(1, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 0),
                default_domain(2, ConsensusKind::PoS, 1338, "pos-qc-finality", 0),
                default_domain(3, ConsensusKind::PoA, 1339, "poa-authority-quorum", 0),
            ];

            for id in order {
                let domain = domains.iter().find(|domain| domain.id == *id).unwrap();
                blockchain
                    .register_consensus_domain(domain.clone())
                    .unwrap();
            }

            for domain in domains {
                let mut block = Block::new(u64::from(domain.id), "cc".repeat(32), vec![]);
                block.timestamp = 1_000 + u128::from(domain.id);
                block.state_root = format!("{:02x}", domain.id).repeat(32);
                block.tx_root = block.calculate_tx_root();
                block.hash = block.calculate_hash();
                let commitment = DomainCommitment::from_block(
                    &domain,
                    &block,
                    [domain.id as u8; 32],
                    [domain.id as u8 + 10; 32],
                    0,
                )
                .unwrap();
                blockchain.submit_domain_commitment(commitment).unwrap();
            }
            blockchain
        }

        let a = fill(&[1, 2, 3]);
        let b = fill(&[3, 1, 2]);

        assert_eq!(
            a.state.settlement.domains.root(),
            b.state.settlement.domains.root()
        );
        assert_eq!(
            a.build_global_header(None).domain_commitment_root,
            b.build_global_header(None).domain_commitment_root
        );
    }

    #[test]
    fn test_chaos_event_proof_rejects_foreign_domain_and_payload_tamper() {
        use crate::core::hash::hash_fields_bytes;
        use crate::cross_domain::message::CrossDomainMessageParams;
        use crate::cross_domain::{
            CrossDomainMessage, DomainEvent, DomainEventKind, DomainEventTree, MessageKind,
        };
        use crate::domain::plugin::default_domain;
        use crate::domain::{ConsensusKind, DomainCommitment};

        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let pow = default_domain(1, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 0);
        blockchain.register_consensus_domain(pow.clone()).unwrap();

        let owner = test_addr_from_byte(31u8);
        let recipient = test_addr_from_byte(32u8);
        let payload_hash = hash_fields_bytes(&[b"payload"]);
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: pow.id,
            target_domain: 2,
            source_height: 77,
            event_index: 0,
            nonce: 0,
            sender: owner,
            recipient,
            payload_hash,
            kind: MessageKind::BridgeLock,
            expiry_height: 999,
        });
        let event = DomainEvent {
            domain_id: pow.id,
            domain_height: 77,
            event_index: 0,
            kind: DomainEventKind::BridgeLocked,
            emitter: owner,
            message: Some(message),
            payload_hash,
        };

        let mut tree = DomainEventTree::new();
        tree.push(event.clone());
        let mut block = crate::core::block::Block::new(77, "dd".repeat(32), vec![]);
        block.state_root = "44".repeat(32);
        block.tx_root = block.calculate_tx_root();
        block.hash = block.calculate_hash();
        let mut commitment =
            DomainCommitment::from_block(&pow, &block, tree.root(), [9u8; 32], 0).unwrap();
        commitment.event_root = tree.root();
        let block_hash = commitment.domain_block_hash;
        blockchain.submit_domain_commitment(commitment).unwrap();

        let proof = tree.proof(0).unwrap();
        assert!(blockchain
            .verify_domain_event_proof(pow.id, 77, 0, block_hash, event.clone(), &proof)
            .is_ok());

        let mut foreign_domain = event.clone();
        foreign_domain.domain_id = 99;
        assert!(blockchain
            .verify_domain_event_proof(pow.id, 77, 0, block_hash, foreign_domain, &proof)
            .is_err());

        let mut payload_tampered = event;
        payload_tampered.payload_hash = hash_fields_bytes(&[b"tampered"]);
        assert!(blockchain
            .verify_domain_event_proof(pow.id, 77, 0, block_hash, payload_tampered, &proof,)
            .is_err());
    }

    #[test]
    fn test_chaos_verified_submission_rejects_wrong_proof_type_for_each_domain() {
        use crate::domain::finality_adapter::{hash_finality_proof, FinalityProof};
        use crate::domain::plugin::default_domain;
        use crate::domain::{ConsensusKind, DomainCommitment};

        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let pow = default_domain(1, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 0);
        let poa = default_domain(2, ConsensusKind::PoA, 1338, "poa-authority-quorum", 0);
        blockchain.register_consensus_domain(pow.clone()).unwrap();
        blockchain.register_consensus_domain(poa.clone()).unwrap();

        let make_commitment = |domain: &crate::domain::ConsensusDomain, proof: &FinalityProof| {
            let mut block = crate::core::block::Block::new(1, "ee".repeat(32), vec![]);
            block.state_root = "55".repeat(32);
            block.tx_root = block.calculate_tx_root();
            block.hash = block.calculate_hash();
            let mut commitment =
                DomainCommitment::from_block(domain, &block, [1u8; 32], [2u8; 32], 0).unwrap();
            commitment.finality_proof_hash = hash_finality_proof(proof).unwrap();
            commitment
        };

        let wrong_for_pow = FinalityProof::PoA {
            authorities: vec![],
            signatures: vec![],
        };
        let err = blockchain
            .submit_verified_domain_commitment(make_commitment(&pow, &wrong_for_pow), wrong_for_pow)
            .unwrap_err();
        assert!(
            err.contains("Expected PoWHeaderChain finality proof"),
            "{err}"
        );

        let wrong_for_poa = FinalityProof::PoWHeaderChain { headers: vec![] };
        let err = blockchain
            .submit_verified_domain_commitment(make_commitment(&poa, &wrong_for_poa), wrong_for_poa)
            .unwrap_err();
        assert!(err.contains("Expected PoA finality proof"), "{err}");
    }

    #[test]
    fn test_chaos_many_global_headers_preserve_hash_chain_under_root_changes() {
        use crate::core::hash::hash_fields_bytes;
        use crate::cross_domain::{AssetId, BridgeState};

        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let mut bridge = BridgeState::new();

        let mut previous_hash = [0u8; 32];
        for round in 0..16u8 {
            let asset = AssetId(hash_fields_bytes(&[b"asset", &[round]]));
            let owner = Address::from([round.saturating_add(1); 32]);
            let recipient = Address::from([round.saturating_add(33); 32]);
            bridge.register_asset(asset, 1).unwrap();
            let (_transfer, _event) = bridge
                .lock(1, 2, u64::from(round), 0, asset, owner, recipient, 1, 1000)
                .unwrap();
            blockchain.state.bridge_state = bridge.clone();

            let header = blockchain.seal_global_header(None).unwrap();
            assert_eq!(header.global_height, u64::from(round));
            assert_eq!(header.previous_global_hash, previous_hash);
            previous_hash = header.calculate_hash_bytes();
        }

        assert_eq!(blockchain.global_headers.len(), 16);
    }

    #[tokio::test]
    async fn test_chaos_multi_consensus_concurrent_validation_and_settlement() {
        use crate::core::block::Block;
        use crate::cross_domain::message::{
            CrossDomainMessage, CrossDomainMessageParams, MessageKind,
        };
        use crate::domain::finality_adapter::{hash_finality_proof, FinalityProof};
        use crate::domain::plugin::default_domain;
        use crate::domain::{ConsensusKind, DomainCommitment};

        let consensus_settlement = Arc::new(PoWEngine::new(0));
        let mut settlement_node = Blockchain::new(consensus_settlement, None, 45262, None);

        let pow_domain = default_domain(1, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 0);
        let pos_domain = default_domain(2, ConsensusKind::PoS, 1338, "pos-qc-finality", 0);
        let poa_domain = default_domain(3, ConsensusKind::PoA, 1339, "poa-authority-quorum", 0);

        settlement_node
            .register_consensus_domain(pow_domain.clone())
            .unwrap();
        settlement_node
            .register_consensus_domain(pos_domain.clone())
            .unwrap();
        settlement_node
            .register_consensus_domain(poa_domain.clone())
            .unwrap();

        let mut commitments_to_submit = Vec::new();
        let mut messages_to_submit = Vec::new();

        let num_blocks = 50;

        // Commitments per domain must chain: height N+1 names N as parent.
        // `from_block` takes the parent from `block.previous_hash`, so the
        // blocks are linked here. They previously all shared one placeholder
        // parent, which passed only because the continuity check was compiled
        // out under `#[cfg(test)]`.
        let mut prev_pow = "pow".repeat(32);
        let mut prev_pos = "pos".repeat(32);
        let mut prev_poa = "poa".repeat(32);

        for i in 1..=num_blocks {
            let mut block_pow = Block::new(i, prev_pow.clone(), vec![]);
            block_pow.state_root = format!("pow_state_{i}").repeat(32)[0..64].to_string();
            block_pow.tx_root = block_pow.calculate_tx_root();
            block_pow.hash = block_pow.calculate_hash();
            let mut pow_com =
                DomainCommitment::from_block(&pow_domain, &block_pow, [1u8; 32], [2u8; 32], i)
                    .unwrap();
            let pow_proof = FinalityProof::PoWHeaderChain { headers: vec![] };
            pow_com.finality_proof_hash = hash_finality_proof(&pow_proof).unwrap();
            prev_pow = block_pow.hash.clone();
            commitments_to_submit.push((pow_com, pow_proof));

            let mut block_pos = Block::new(i, prev_pos.clone(), vec![]);
            block_pos.state_root = format!("pos_state_{i}").repeat(32)[0..64].to_string();
            block_pos.tx_root = block_pos.calculate_tx_root();
            block_pos.hash = block_pos.calculate_hash();
            let mut pos_com =
                DomainCommitment::from_block(&pos_domain, &block_pos, [3u8; 32], [4u8; 32], i)
                    .unwrap();
            use crate::chain::finality::{FinalityCert, ValidatorSetSnapshot};
            let pos_proof = FinalityProof::PoS {
                cert: FinalityCert {
                    chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                    epoch: i,
                    checkpoint_height: i,
                    checkpoint_hash: format!("pos_hash_{i}"),
                    agg_sig_bls: vec![0u8; 48],
                    bitmap: vec![255],
                    set_hash: "snap_hash".to_string(),
                    seat_table_version: 0,
                },
                validator_snapshot: ValidatorSetSnapshot {
                    epoch: i,
                    validators: vec![],
                    set_hash: "snap_hash".to_string(),
                    total_stake: 100,
                },
            };
            pos_com.finality_proof_hash = hash_finality_proof(&pos_proof).unwrap();
            prev_pos = block_pos.hash.clone();
            commitments_to_submit.push((pos_com, pos_proof));

            let mut block_poa = Block::new(i, prev_poa.clone(), vec![]);
            block_poa.state_root = format!("poa_state_{i}").repeat(32)[0..64].to_string();
            block_poa.tx_root = block_poa.calculate_tx_root();
            block_poa.hash = block_poa.calculate_hash();
            let mut poa_com =
                DomainCommitment::from_block(&poa_domain, &block_poa, [5u8; 32], [6u8; 32], i)
                    .unwrap();
            let poa_proof = FinalityProof::PoA {
                authorities: vec![],
                signatures: vec![],
            };
            poa_com.finality_proof_hash = hash_finality_proof(&poa_proof).unwrap();
            prev_poa = block_poa.hash.clone();
            commitments_to_submit.push((poa_com, poa_proof));

            let msg = CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: i,
                event_index: 0,
                nonce: i,
                sender: test_addr_from_byte(7u8),
                recipient: test_addr_from_byte(8u8),
                payload_hash: [i as u8; 32],
                kind: MessageKind::BridgeLock,
                expiry_height: 1000 + i,
            });
            messages_to_submit.push(msg);
        }

        for (com, _proof) in commitments_to_submit {
            assert!(settlement_node
                .submit_domain_commitment(com.clone())
                .is_ok());
            assert!(settlement_node.submit_domain_commitment(com).is_ok());
        }

        for msg in messages_to_submit {
            assert!(settlement_node.state.message_registry.insert(msg).is_ok());
        }

        let global_header = settlement_node.seal_global_header(None).unwrap();

        assert_eq!(global_header.global_height, 0);
        assert_eq!(
            settlement_node.state.settlement.commitments.len(),
            (num_blocks * 3) as usize
        );
        assert_eq!(
            settlement_node.state.message_registry.len(),
            num_blocks as usize
        );

        let global_header_2 = settlement_node.seal_global_header(None).unwrap();
        assert_eq!(global_header_2.global_height, 1);
        assert_eq!(
            global_header_2.previous_global_hash,
            global_header.calculate_hash_bytes()
        );
    }

    #[tokio::test]
    async fn test_chaos_end_to_end_cross_domain_concurrent_transfers() {
        use crate::core::block::Block;
        use crate::core::hash::hash_fields_bytes;
        use crate::cross_domain::{AssetId, DomainEventTree};
        use crate::domain::plugin::default_domain;
        use crate::domain::{ConsensusKind, DomainCommitment};

        let consensus_settlement = Arc::new(PoWEngine::new(0));
        let mut settlement_node = Blockchain::new(consensus_settlement, None, 45262, None);

        // The source is a work domain six confirmations deep with its
        // ceiling installed: an authority domain's finality admits no
        // cross-domain value, so lock-and-mint never opens from one.
        let source_domain = default_domain(
            2,
            ConsensusKind::PoW,
            1338,
            crate::domain::POW_HEADER_CHAIN_ADAPTER,
            6,
        );
        let poa_domain = default_domain(3, ConsensusKind::PoA, 1339, "poa-authority-quorum", 0);

        settlement_node
            .register_consensus_domain(source_domain.clone())
            .unwrap();
        settlement_node
            .register_consensus_domain(poa_domain.clone())
            .unwrap();
        crate::cross_domain::bridge_tx::install_test_ceiling(
            &mut settlement_node.state,
            source_domain.id,
        );
        let num_transfers = 100;
        let mut source_event_tree = DomainEventTree::new();
        let mut transfers_data = Vec::new();

        for i in 1..=num_transfers {
            let asset = AssetId(hash_fields_bytes(&[
                b"test-asset",
                &(i as u64).to_le_bytes(),
            ]));
            settlement_node
                .state
                .bridge_state
                .register_asset(asset, source_domain.id)
                .unwrap();

            let sender = Address::from([i as u8; 32]);
            let recipient = Address::from([(i + 1) as u8; 32]);

            let (transfer, lock_event) = settlement_node
                .state
                .bridge_state
                .lock(
                    source_domain.id,
                    poa_domain.id,
                    1,
                    (i - 1) as u32,
                    asset,
                    sender,
                    recipient,
                    100,
                    50000,
                )
                .unwrap();

            source_event_tree.push(lock_event.clone());
            transfers_data.push((transfer, lock_event));
        }

        let mut source_block = Block::new(1, "source_prev".repeat(32), vec![]);
        source_block.state_root = "source_state_root".repeat(32)[0..64].to_string();
        source_block.tx_root = source_block.calculate_tx_root();
        source_block.hash = source_block.calculate_hash();

        let mut source_com =
            DomainCommitment::from_block(&source_domain, &source_block, [2u8; 32], [3u8; 32], 1)
                .unwrap();
        source_com.event_root = source_event_tree.root();
        // (security audit) capture the commitment block hash so the
        // Bridge-mint forgery gate has a concrete value to bind against.
        let source_com_block_hash = source_com.domain_block_hash;

        settlement_node
            .submit_domain_commitment(source_com)
            .unwrap();

        for (_transfer, event) in &transfers_data {
            let msg = event.message.clone().unwrap();
            settlement_node.state.message_registry.insert(msg).unwrap();
        }

        let global_header = settlement_node.seal_global_header(None).unwrap();
        assert_eq!(
            global_header.domain_commitment_root,
            settlement_node.state.settlement.commitments.root()
        );
        assert_eq!(
            global_header.message_root,
            settlement_node.state.message_registry.root()
        );

        for (i, (_transfer, lock_event)) in transfers_data.iter().enumerate() {
            let proof = source_event_tree.proof(i).unwrap();

            let mint_result = settlement_node.mint_bridge_transfer_from_verified_event(
                source_domain.id,
                1,
                1,
                Some(source_com_block_hash),
                lock_event.clone(),
                &proof,
                Address::from([0x99; 32]), // relayer
            );
            assert!(
                mint_result.is_ok(),
                "Mint failed for transfer {}: {:?}",
                i,
                mint_result.unwrap_err()
            );

            let duplicate_mint_result = settlement_node.mint_bridge_transfer_from_verified_event(
                source_domain.id,
                1,
                1,
                Some(source_com_block_hash),
                lock_event.clone(),
                &proof,
                Address::from([0x99; 32]),
            );
            assert!(
                duplicate_mint_result.is_err(),
                "Replay attack should be prevented for transfer {i}"
            );
        }

        let final_header = settlement_node.seal_global_header(None).unwrap();
        assert_ne!(final_header.bridge_state_root, [0u8; 32]);
    }

    /// Chaos v2:
    /// The conflicting-nonce attack: if the same sender submits the same nonce
    /// with two different payloads, the pool must keep only the RBF winner, the
    /// block must contain ONLY the winner, the old conflicting transaction must
    /// not be able to come back once the chain nonce has advanced, and a nonce
    /// with a gap must be refused outright.
    #[test]
    fn test_chaos_v2_mempool_poison_conflicting_nonce_serves_latest_fee() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);

        let sender = KeyPair::generate().unwrap();
        let sender_pub = Address::from(sender.public_key_bytes());
        blockchain.state.add_balance(&sender_pub, 10_000);

        // tx_old: nonce=0, fee=1, payload=[1] - this one enters first.
        let mut tx_old = Transaction::new(sender_pub, Address::from([0x99; 32]), 1, vec![1]);
        tx_old.nonce = 0;
        tx_old.fee = 1;
        tx_old.sign(&sender);
        let old_hash = tx_old.hash.clone();
        blockchain.add_transaction(tx_old).unwrap();
        assert_eq!(blockchain.mempool.len(), 1);

        // tx_new: the same nonce=0 but fee=5, payload=[2] - the RBF winner; the
        // old one is dropped.
        let mut tx_new = Transaction::new(sender_pub, Address::from([0x99; 32]), 1, vec![2]);
        tx_new.nonce = 0;
        tx_new.fee = 5;
        tx_new.sign(&sender);
        blockchain.add_transaction(tx_new).unwrap();
        assert_eq!(
            blockchain.mempool.len(),
            1,
            "only the RBF winner must remain"
        );

        // Produce a block: ONLY the winner (fee=5, data=[2]) may enter the chain.
        let _ = blockchain.produce_block(Address::from([0x03; 32]));
        let blk = blockchain.chain.last().unwrap();
        assert_eq!(blk.transactions.len(), 1);
        assert_eq!(blk.transactions[0].fee, 5);
        assert_eq!(blk.transactions[0].data, vec![2u8]);
        assert!(
            !blk.transactions.iter().any(|tx| tx.hash == old_hash),
            "poisoned replace: the old tx must never enter the chain"
        );

        // The chain nonce is now 1, so the old conflicting transaction cannot come back.
        let mut tx_back = Transaction::new(sender_pub, Address::from([0x88; 32]), 1, vec![3]);
        tx_back.nonce = 0;
        tx_back.fee = 10;
        tx_back.sign(&sender);
        let res = blockchain.add_transaction(tx_back);
        assert!(
            res.is_err(),
            "a nonce=0 tx must not be accepted while the chain is at nonce=1"
        );

        // A nonce with a gap (the chain is at 1 and the transaction says 5) is refused outright.
        let mut tx_gap = Transaction::new(sender_pub, Address::from([0x77; 32]), 1, vec![4]);
        tx_gap.nonce = 5;
        tx_gap.fee = 10;
        tx_gap.sign(&sender);
        let res = blockchain.add_transaction(tx_gap);
        assert!(res.is_err(), "a nonce with a gap must not be accepted");
    }

    /// Chaos v2: a spam flood has to be evicted entirely by honest fee payers.
    /// While the pool is full, `evict_lowest_fee` runs whenever new.fee is above the
    /// lowest; once all the spam has been thrown out, a new low-fee transaction is
    /// refused with `PoolFull` because it does not beat the lowest honest fee.
    #[test]
    fn test_chaos_v2_mempool_poison_flooder_evicted_by_honest_fees() {
        use crate::mempool::pool::{Mempool, MempoolConfig};

        let cfg = MempoolConfig {
            max_size: 100,
            max_per_sender: 100,
            min_fee: 0,
            tx_ttl_secs: 3600,
            rbf_bump_percent: 10,
            max_pool_bytes: crate::mempool::pool::DEFAULT_MAX_POOL_BYTES,
            duty_block_bytes: crate::mempool::pool::DEFAULT_DUTY_BLOCK_BYTES,
        };
        let mut pool = Mempool::new(cfg);

        // Helper: Create signed transaction
        let create_signed_tx = |seed_byte: u8, fee: u64| -> Transaction {
            let mut seed = [0u8; 32];
            seed[0] = seed_byte;
            let keypair = KeyPair::from_seed(&seed).unwrap();
            let from = Address::from(keypair.public_key_bytes());
            let mut tx = Transaction::new(from, Address::from([0x09; 32]), 1, vec![]);
            tx.nonce = 0;
            tx.fee = fee;
            tx.sign(&keypair);
            tx
        };

        // 1) The flooder: 100 different senders, all at fee=1.
        for i in 0..100u8 {
            let tx = create_signed_tx(i, 1);
            pool.add_transaction(tx).unwrap();
        }
        assert_eq!(pool.len(), 100);

        // 2) The honest flow: 100 senders at fee=2, each evicting one spam entry.
        for i in 0..100u8 {
            let tx = create_signed_tx(i | 0x80, 2);
            pool.add_transaction(tx).unwrap();
        }
        assert_eq!(pool.len(), 100);

        // 3) The seal: the lowest fee in the pool is now 2, so a new fee=1 spam
        //    entry can evict nothing and gets PoolFull; at fee=3 it does evict.
        let spam = create_signed_tx(0x7E, 1);
        assert!(matches!(
            pool.add_transaction(spam),
            Err(crate::mempool::pool::MempoolError::PoolFull)
        ));

        let rich = create_signed_tx(0x7F, 3);
        pool.add_transaction(rich).unwrap();
        assert_eq!(pool.len(), 100);
    }

    // ─── Chaos: double-lock, state determinism, genesis mismatch ───

    /// **Double-spend protection:** the same asset cannot be locked twice.
    /// `asset_locations` in `BridgeState` is a single-state map: after the first
    /// lock the asset moves from Active to Locked and a second lock is refused.
    /// This is the fundamental protection against a cross-domain double spend.
    #[test]
    fn test_chaos_bridge_double_lock_same_asset_rejected() {
        use crate::cross_domain::bridge::BridgeState;

        let mut bridge = BridgeState::new();
        let asset = crate::cross_domain::bridge::AssetId::from([0xAB; 32]);
        let owner = test_addr_from_byte(1u8);
        let recipient = test_addr_from_byte(2u8);

        // The first lock succeeds.
        bridge.register_asset(asset, 1).unwrap();
        let (_transfer1, _event1) = bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, 1000)
            .expect("first lock must succeed");

        // A second lock on the SAME asset has to be refused - double-spend protection.
        let result = bridge.lock(1, 2, 11, 0, asset, owner, recipient, 100, 1000);
        assert!(
            result.is_err(),
            "double-lock of same asset must be rejected (double-spend protection)"
        );
    }

    /// **State determinism:** when the same set of operations is applied in
    /// different orders the balances must not change - consensus requires the
    /// conservation of funds.
    #[test]
    fn test_chaos_state_determinism_under_tx_reordering() {
        use crate::core::transaction::Transaction;
        use crate::crypto::primitives::KeyPair;
        use crate::execution::executor::Executor;

        let alice_kp = KeyPair::generate().unwrap();
        let bob_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let bob = Address::from(bob_kp.public_key_bytes());

        let mut to_bob = Transaction::new_with_fee(alice, bob, 100, 1, 0, vec![]);
        to_bob.sign(&alice_kp);
        let mut to_alice = Transaction::new_with_fee(bob, alice, 50, 1, 0, vec![]);
        to_alice.sign(&bob_kp);

        let seeded = || {
            let mut state = crate::core::account::AccountState::new();
            state.add_balance(&alice, 1000);
            state.add_balance(&bob, 1000);
            state
        };
        let mut forward = seeded();
        let mut reverse = seeded();
        let supply_before = forward.circulating_supply();

        Executor::apply_transaction(&mut forward, &to_bob).unwrap();
        Executor::apply_transaction(&mut forward, &to_alice).unwrap();
        Executor::apply_transaction(&mut reverse, &to_alice).unwrap();
        Executor::apply_transaction(&mut reverse, &to_bob).unwrap();

        // The two senders are independent, so the order must not matter.
        assert_eq!(forward.get_balance(&alice), reverse.get_balance(&alice));
        assert_eq!(forward.get_balance(&bob), reverse.get_balance(&bob));
        assert_eq!(
            forward.calculate_state_root(),
            reverse.calculate_state_root()
        );
        // Funds are conserved: whatever left the accounts is the fees only.
        assert!(forward.circulating_supply() <= supply_before);
        assert_eq!(
            forward.get_balance(&alice) + forward.get_balance(&bob) + 2,
            2000,
            "two fees of 1 are the only difference"
        );
    }

    /// **Genesis mismatch:** two chains with different genesis hashes cannot be
    /// merged by a reorg - a cross-chain fork is refused. This test verifies that
    /// a fork or reorg attempt between chains with different genesis is refused.
    #[test]
    fn test_chaos_genesis_mismatch_reorg_rejected() {
        let consensus_a = Arc::new(PoWEngine::new(0));
        let mut chain_a = Blockchain::new(consensus_a, None, 45262, None);

        let consensus_b = Arc::new(PoWEngine::new(0));
        let mut chain_b = Blockchain::new(consensus_b, None, 9999, None); // a different chain_id

        let producer = Address::from_hex(&"01".repeat(32)).unwrap();
        for _ in 0..3 {
            let _ = chain_a.produce_block(producer);
        }
        for _ in 0..5 {
            let _ = chain_b.produce_block(producer);
        }

        // A different chain_id means the reorg has to fail - a genesis mismatch.
        let result = chain_a.try_reorg(chain_b.chain.clone());
        assert!(
            result.is_err() || !result.unwrap(),
            "reorg across different chain_id must be rejected (genesis mismatch)"
        );
    }

    /// **Transaction replay after a reorg:** if a transaction already applied on
    /// one chain is applied again after a reorg, the nonce and replay protection
    /// has to fire. This exercises the validity of transactions after a fork.
    #[test]
    fn test_chaos_tx_validity_survives_reorg() {
        let consensus_a = Arc::new(PoWEngine::new(0));
        let mut chain_a = Blockchain::new(consensus_a.clone(), None, 45262, None);

        let consensus_b = Arc::new(PoWEngine::new(0));
        let mut chain_b = Blockchain::new(consensus_b, None, 45262, None);

        let producer = Address::from_hex(&"01".repeat(32)).unwrap();

        // Chain A: produce 3 blocks.
        for _ in 0..3 {
            let _ = chain_a.produce_block(producer);
        }
        assert_eq!(chain_a.chain.len(), 4);

        // Chain B: produce 5 blocks, so it is longer.
        for _ in 0..5 {
            let _ = chain_b.produce_block(producer);
        }
        assert_eq!(chain_b.chain.len(), 6);

        // Reorg: A must accept B's chain (longer = canonical).
        let result = chain_a.try_reorg(chain_b.chain.clone());
        assert!(result.is_ok(), "reorg must succeed for longer chain");

        // After the reorg the length of chain_a has to equal that of B.
        assert_eq!(
            chain_a.chain.len(),
            6,
            "chain A must adopt chain B's length after reorg"
        );
        assert_eq!(
            chain_a.chain.last().unwrap().hash,
            chain_b.chain.last().unwrap().hash,
            "chain A's tip must match chain B's tip"
        );

        // A transaction applied once on the adopted chain's state cannot be
        // applied a second time: the nonce moved, so the replay is refused and
        // the balances stay where the first application left them.
        use crate::core::transaction::Transaction;
        use crate::crypto::primitives::KeyPair;
        use crate::execution::executor::Executor;

        let alice_kp = KeyPair::generate().unwrap();
        let bob_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let bob = Address::from(bob_kp.public_key_bytes());
        chain_a.state.add_balance(&alice, 1000);
        let mut tx = Transaction::new_with_fee(alice, bob, 100, 1, 0, vec![]);
        tx.sign(&alice_kp);

        // The executor deliberately does not compare nonces: the
        // ingest gate owns that invariant and `validate_and_add_block` runs
        // it before every application. A caller bypassing the gate owns the
        // nonce, so the honest replay check goes through the same door block
        // application uses: validate, then apply.
        chain_a.state.validate_transaction(&tx).unwrap();
        Executor::apply_transaction(&mut chain_a.state, &tx).unwrap();
        let alice_after = chain_a.state.get_balance(&alice);
        let bob_after = chain_a.state.get_balance(&bob);
        assert_eq!(bob_after, 100);
        assert!(
            chain_a.state.validate_transaction(&tx).is_err(),
            "replaying an applied transaction must be refused"
        );
        assert_eq!(chain_a.state.get_balance(&alice), alice_after);
        assert_eq!(chain_a.state.get_balance(&bob), bob_after);
    }
}
