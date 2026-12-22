#[cfg(test)]
mod integration_tests {
    use crate::chain::blockchain::Blockchain;
    use crate::chain::finality::{
        checkpoint_signing_message, is_checkpoint_height_for_chain, sign_bls, verify_bls_sig,
        FinalityAggregator, Precommit, Prevote, ValidatorEntry, ValidatorSetSnapshot,
    };
    use crate::consensus::poa::PoAConfig;
    use crate::consensus::pos::PoSConfig;
    use crate::consensus::{poa::PoAEngine, pos::PoSEngine, pow::PoWEngine, ConsensusEngine};
    use crate::core::account::{AccountState, Validator};
    use crate::core::address::Address;
    #[cfg(test)]
    fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
        let mut b = [0u8; 32];
        b[0] = byte;
        crate::core::address::Address::from(b)
    }

    use crate::core::block::Block;
    use crate::core::governance::ProposalType;
    use crate::core::transaction::Transaction;
    use crate::core::transaction::DEFAULT_CHAIN_ID;
    use crate::crypto::primitives::BlsKeypair;
    use crate::crypto::primitives::KeyPair;
    use crate::crypto::primitives::ValidatorKeys;
    use crate::execution::executor::Executor;
    use std::sync::Arc;

    fn install_finality_keys(
        state: &mut AccountState,
        address: Address,
        bls_secret: &bls12_381::Scalar,
        bls_public: Vec<u8>,
        lane_public: Vec<u8>,
    ) {
        let pop_message = crate::chain::finality::pop_signing_message(
            crate::core::transaction::DEFAULT_CHAIN_ID,
            &address,
            &bls_public,
        );
        let validator = state.validators.get_mut(&address).unwrap();
        validator.bls_public_key = bls_public;
        validator.pop_signature = crate::chain::finality::sign_bls_pop(bls_secret, &pop_message);
        validator.lane_key = lane_public;
        validator.active = true;
    }

    /// `bud_estimateGas` answers with `AccountState::required_fee`.
    /// That number must be exactly the admission floor: the estimate passes,
    /// one unit less is refused, for a proportionally priced transfer and an
    /// escalated governance proposal alike.
    #[test]
    fn required_fee_is_the_admission_floor() {
        let mut state = AccountState::new();
        let sender_kp = crate::crypto::primitives::KeyPair::generate().unwrap();
        let sender = Address::from(sender_kp.public_key_bytes());
        state.add_balance(&sender, 10_000_000);
        let mut params = *state.registry.params();
        params.transfer_fee_ppm = 200;
        state.registry.set_params(params);

        let probe = Transaction::new(sender, Address::from([0x6C; 32]), 1_000_000, Vec::new());
        let floor = state.required_fee(&probe);
        assert_eq!(
            floor,
            state.base_fee + 200,
            "base plus 200 ppm of 1_000_000"
        );
        let signed = |fee: u64| {
            let mut tx = Transaction::new_with_fee(
                sender,
                Address::from([0x6C; 32]),
                1_000_000,
                fee,
                0,
                vec![],
            );
            tx.sign(&sender_kp);
            tx
        };
        let at_floor = state.validate_transaction(&signed(floor));
        assert!(at_floor.is_ok(), "{at_floor:?}");
        assert!(state.validate_transaction(&signed(floor - 1)).is_err());

        let proposer = Address::from([0x6A; 32]);
        state.add_balance(&proposer, 100);
        state.add_validator(proposer, 1_000);
        let first = Transaction::new_proposal(proposer, ProposalType::ChangeBaseFee(10), 10, 0);
        Executor::apply_transaction(&mut state, &first).expect("first proposal at 1x");
        let mut second =
            Transaction::new_proposal(proposer, ProposalType::ChangeBaseFee(11), 10, 1);
        let floor = state.required_fee(&second);
        assert_eq!(floor, 2, "the second proposal pays the escalated fee");
        second.fee = floor - 1;
        assert!(Executor::apply_transaction(&mut state.clone(), &second).is_err());
        second.fee = floor;
        assert!(Executor::apply_transaction(&mut state, &second).is_ok());
    }

    /// `bud_txPrecheck` reports the admission floor, not the bare base fee.
    ///
    /// With a proportional transfer cut in force, as on testnet, a transfer
    /// that carries only the base fee is refused by the pool. The precheck
    /// compared the fee with `base_fee` and answered that it would be
    /// accepted.
    #[test]
    fn precheck_reports_a_fee_below_the_admission_floor() {
        let mut chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, DEFAULT_CHAIN_ID, None);
        let mut params = *chain.state.registry.params();
        params.transfer_fee_ppm = 200;
        chain.state.registry.set_params(params);
        let sender_kp = KeyPair::generate().unwrap();
        let sender = Address::from(sender_kp.public_key_bytes());
        chain.state.add_balance(&sender, 10_000_000);
        let signed = |fee: u64| {
            let mut tx = Transaction::new_with_fee(
                sender,
                Address::from([0x6C; 32]),
                1_000_000,
                fee,
                0,
                vec![],
            );
            tx.sign(&sender_kp);
            tx
        };
        let base_fee = chain.state.base_fee;
        let floor = chain.state.required_fee(&signed(base_fee));
        assert!(floor > base_fee, "the proportional cut raises the floor");
        assert!(chain.state.validate_transaction(&signed(base_fee)).is_err());

        let low = chain.tx_precheck(&signed(base_fee));
        assert_eq!(low["accepted"], false, "{low}");
        assert!(
            low["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason == "fee_too_low"),
            "{low}"
        );
        let at_floor = chain.tx_precheck(&signed(floor));
        assert_eq!(at_floor["accepted"], true, "{at_floor}");
    }

    /// The precheck names the executor's own refusal: the pool takes a burn
    /// of a transfer that does not exist, and no block ever would. A node
    /// executes only so many between two blocks, and then says it did not.
    #[test]
    fn precheck_names_what_execution_refuses_and_runs_a_bounded_number() {
        use crate::core::transaction::TransactionType;
        use crate::cross_domain::bridge_tx::{BridgeTx, BurnRequest};
        let mut chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, DEFAULT_CHAIN_ID, None);
        let key = KeyPair::generate().unwrap();
        let sender = Address::from(key.public_key_bytes());
        chain.state.add_balance(&sender, 10_000_000);
        let signed = |tx_type: TransactionType| {
            let mut tx = Transaction::new_with_chain_id(
                sender,
                Address::zero(),
                0,
                1_000,
                0,
                vec![],
                DEFAULT_CHAIN_ID,
                tx_type,
            );
            tx.sign(&key);
            tx
        };
        let burn = signed(TransactionType::Bridge(BridgeTx::BurnWithEvent(
            BurnRequest {
                message_id: [7; 32],
                domain: 4,
                domain_height: 9,
                event_index: 0,
                expiry_height: 100,
                recipient_eth: [1; 20],
            },
        )));
        let balance = chain.state.get_balance(&sender);
        let refused = chain.tx_precheck(&burn);
        assert_eq!(refused["accepted"], false, "{refused}");
        assert_eq!(refused["executed"], true, "{refused}");
        assert!(
            refused["reasons"][0]
                .as_str()
                .unwrap()
                .starts_with("refused: "),
            "{refused}"
        );
        assert_eq!(
            chain.state.get_balance(&sender),
            balance,
            "nothing is written"
        );

        for _ in 0..200 {
            chain.tx_precheck(&burn);
        }
        let late = chain.tx_precheck(&burn);
        assert_eq!(late["executed"], false, "{late}");
        assert_eq!(
            late["accepted"], true,
            "the pool alone would take it: {late}"
        );
        chain.produce_block(Address::zero()).unwrap();
        assert_eq!(chain.tx_precheck(&burn)["executed"], true);
    }

    #[test]
    fn governance_proposal_fee_escalates_without_hidden_second_debit() {
        let mut state = AccountState::new();
        let proposer = Address::from([0x6A; 32]);
        state.add_balance(&proposer, 100);
        state.add_validator(proposer, 1_000);

        let first = Transaction::new_proposal(proposer, ProposalType::ChangeBaseFee(10), 10, 0);
        Executor::apply_transaction(&mut state, &first).expect("first proposal at 1x");
        assert_eq!(state.get_balance(&proposer), 99);
        assert_eq!(state.required_governance_proposal_fee(&proposer), 2);

        let low = Transaction::new_proposal(proposer, ProposalType::ChangeBaseFee(11), 10, 1);
        let balance_before = state.get_balance(&proposer);
        let error = Executor::apply_transaction(&mut state, &low)
            .expect_err("second proposal must pay 2x fee");
        assert!(error.contains("escalating requirement"));
        assert_eq!(state.get_balance(&proposer), balance_before);

        let mut second = low;
        second.fee = 2;
        Executor::apply_transaction(&mut state, &second).expect("second proposal at 2x");
        assert_eq!(state.get_balance(&proposer), 97);
        assert_eq!(state.governance.proposals.len(), 2);
        assert_eq!(state.required_governance_proposal_fee(&proposer), 4);
    }

    #[test]
    fn test_governance_full_lifecycle() {
        let mut state = AccountState::new();
        let val_kp = KeyPair::generate().unwrap();
        let val_addr = Address::from(val_kp.public_key_bytes());

        state.add_balance(&val_addr, 1000);
        state.add_validator(val_addr, 1000);

        let p_type = ProposalType::ChangeBaseFee(10);
        let mut prop_tx = Transaction::new_proposal(val_addr, p_type, 10, 0);
        prop_tx.sign(&val_kp);

        // Every transaction of this lifecycle passes admission first, as it
        // must to enter a block. The lane B vote once passed here and nowhere
        // else: this test called the executor alone, and admission refused
        // every voter that was not a validator, so no block could carry it.
        let admit_and_apply = |state: &mut AccountState, tx: &Transaction| {
            state
                .validate_transaction(tx)
                .expect("a block can carry the transaction");
            Executor::apply_transaction(state, tx).unwrap();
        };
        admit_and_apply(&mut state, &prop_tx);
        assert_eq!(state.governance.proposals.len(), 1);
        let prop_id = state.governance.proposals[0].id;

        let mut vote_tx = Transaction::new_vote(val_addr, prop_id, true, 1);
        vote_tx.sign(&val_kp);

        admit_and_apply(&mut state, &vote_tx);

        // A decision needs both lanes: the work lane votes with its bond.
        let worker_kp = KeyPair::generate().unwrap();
        let worker = Address::from(worker_kp.public_key_bytes());
        state.settlement.work_lane.members.insert(
            worker.0,
            crate::consensus::ldf::lanes::WorkMember {
                bond: 10_000,
                key: crate::consensus::ldf::sig::LaneKey::Lms {
                    public_key: vec![0; 56],
                    era_start: 0,
                },
                hcle_commitment: [0; 32],
                last_leaf: None,
                recent_leaves: Vec::new(),
                work_credit: 0,
                joined_epoch: 0,
                standby: None,
            },
        );
        // The worker pays its vote's fee like any sender.
        state.add_balance(&worker, 1_000);
        let mut lane_b_vote = Transaction::new_vote(worker, prop_id, true, 0);
        lane_b_vote.sign(&worker_kp);
        admit_and_apply(&mut state, &lane_b_vote);
        // An account with no seat in either lane is refused at both doors.
        let stranger_kp = KeyPair::generate().unwrap();
        let stranger = Address::from(stranger_kp.public_key_bytes());
        state.add_balance(&stranger, 1_000);
        let mut stranger_vote = Transaction::new_vote(stranger, prop_id, true, 0);
        stranger_vote.sign(&stranger_kp);
        assert!(state
            .validate_transaction(&stranger_vote)
            .unwrap_err()
            .contains("work-lane members can vote"));
        assert!(Executor::apply_transaction(&mut state.clone(), &stranger_vote).is_err());
        // A work-lane member votes; it does not propose.
        let mut worker_proposal =
            Transaction::new_proposal(worker, ProposalType::ChangeBaseFee(11), 10, 1);
        worker_proposal.sign(&worker_kp);
        assert!(state
            .validate_transaction(&worker_proposal)
            .unwrap_err()
            .contains("create proposals"));
        assert!(Executor::apply_transaction(&mut state.clone(), &worker_proposal).is_err());

        // MIN_PROPOSAL_DURATION=10 → end_epoch=10. advance_epoch does its
        // check before incrementing, so 11 calls reach the close of voting
        // (epoch 0→10, the 11th sees 10>=10 and finalises the tally).
        for _ in 0..11 {
            state.advance_epoch(1000, crate::core::transaction::DEFAULT_CHAIN_ID);
        }

        // Voting is over and the proposal carried, but it is not applied yet.
        // Every proposal type now waits out an activation delay, so there is a
        // window in which a passed vote is visible before it binds. This used
        // to be `Executed` here because `ChangeBaseFee` had no delay at all.
        assert_eq!(
            state.governance.proposals[0].status,
            crate::core::governance::ProposalStatus::Passed,
            "a proposal must not execute in the same epoch its vote closes"
        );

        // Walk out the delay; then it applies.
        let delay =
            crate::core::governance::activation_delay_epochs(&state.governance.proposals[0].p_type);
        for _ in 0..delay {
            state.advance_epoch(1000, crate::core::transaction::DEFAULT_CHAIN_ID);
        }

        assert_eq!(
            state.governance.proposals[0].status,
            crate::core::governance::ProposalStatus::Executed,
            "a passed proposal must apply once its activation delay has elapsed"
        );
    }

    #[test]
    fn test_poa_rejects_unsigned_block() {
        let keypair = KeyPair::generate().unwrap();
        let validator_pubkey = Address::from(keypair.public_key_bytes());

        let mut state = AccountState::new();
        state
            .validators
            .insert(validator_pubkey, Validator::new(validator_pubkey, 0));
        state.validators.get_mut(&validator_pubkey).unwrap().active = true;

        let config = PoAConfig::default();
        let engine = PoAEngine::new(config, Some(keypair));
        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.hash = block.calculate_hash();

        let result = engine.validate_block(&block, &[], &state);
        assert!(result.is_err(), "Unsigned block should be rejected in PoA");
    }

    #[test]
    fn test_poa_rejects_forged_signature() {
        let validator_keypair = KeyPair::generate().unwrap();
        let validator_pubkey = Address::from(validator_keypair.public_key_bytes());

        let mut state = AccountState::new();
        state
            .validators
            .insert(validator_pubkey, Validator::new(validator_pubkey, 0));
        state.validators.get_mut(&validator_pubkey).unwrap().active = true;

        let config = PoAConfig::default();
        let engine = PoAEngine::new(config, Some(validator_keypair));

        let attacker_keypair = KeyPair::generate().unwrap();
        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.producer = Some(validator_pubkey);
        block.sign(&attacker_keypair);

        let result = engine.validate_block(&block, &[], &state);
        assert!(result.is_err(), "Forged signature should be rejected");
    }

    #[test]
    fn test_pos_requires_signature() {
        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let keypair = keys.sig_key.clone();
        let validator_pubkey = Address::from(keypair.public_key_bytes());

        let mut state = AccountState::new();
        state.add_balance(&validator_pubkey, 2000);
        let mut validator = Validator::new(validator_pubkey, 1000);
        validator.active = true;
        state.validators.insert(validator_pubkey, validator);

        let config = PoSConfig {
            min_stake: 100,
            ..Default::default()
        };
        let engine = PoSEngine::new(config, Some(keys));

        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.producer = Some(validator_pubkey);
        // Slot and epoch match the index, so the block cannot fail on them.
        block.epoch = 0;
        block.slot = 1;
        block.hash = block.calculate_hash();

        let error = engine
            .validate_block(&block, &[], &state)
            .expect_err("PoS should reject unsigned blocks");
        assert!(
            error.0.contains("Invalid block signature"),
            "rejected for the wrong reason: {}",
            error.0
        );
    }

    #[test]
    fn test_signed_transaction_flow() {
        let sender_keypair = KeyPair::generate().unwrap();
        let sender_pubkey = Address::from(sender_keypair.public_key_bytes());
        let consensus = Arc::new(PoWEngine::new(1));
        let genesis = crate::chain::genesis::GenesisConfig::new(45262)
            .with_allocation(sender_pubkey, crate::core::account::GENESIS_BALANCE);
        let mut blockchain =
            Blockchain::new_with_genesis(consensus, None, 45262, None, Some(genesis));

        let recipient = test_addr_from_byte(2);
        let mut tx = Transaction::new(sender_pubkey, recipient, 100, vec![]);
        tx.fee = 1;
        tx.nonce = 0;
        tx.sign(&sender_keypair);

        let result = blockchain.add_transaction(tx);
        assert!(result.is_ok(), "Signed TX with balance should be accepted");

        let miner = test_addr_from_byte(3);
        let _ = blockchain.produce_block(miner);
        assert!(blockchain.is_valid());
        assert_eq!(blockchain.chain.len(), 2);
    }

    #[test]
    fn test_unsigned_transaction_rejected() {
        let consensus = Arc::new(PoWEngine::new(1));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let alice = test_addr_from_byte(1);
        let bob = test_addr_from_byte(2);
        let tx = Transaction::new(alice, bob, 100, vec![]);
        let result = blockchain.add_transaction(tx);
        assert!(result.is_err(), "Unsigned TX should be rejected");
    }

    #[test]
    fn test_insufficient_balance_rejected() {
        let keypair = KeyPair::generate().unwrap();
        let pubkey = Address::from(keypair.public_key_bytes());
        let consensus = Arc::new(PoWEngine::new(1));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);

        let recipient = test_addr_from_byte(2);
        let mut tx = Transaction::new(pubkey, recipient, 100, vec![]);
        tx.fee = 1;
        tx.nonce = 0;
        tx.sign(&keypair);

        let result = blockchain.add_transaction(tx);
        assert!(
            result.is_err(),
            "TX with insufficient balance should be rejected"
        );
    }

    #[test]
    fn test_replay_attack_protection() {
        let keypair = KeyPair::generate().unwrap();
        let pubkey = Address::from(keypair.public_key_bytes());
        let consensus = Arc::new(PoWEngine::new(1));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        blockchain
            .fund_development_account(&pubkey)
            .expect("devnet faucet");

        let recipient = test_addr_from_byte(2);
        let mut tx1 = Transaction::new(pubkey, recipient, 10, vec![]);
        tx1.fee = 1;
        tx1.nonce = 0;
        tx1.sign(&keypair);

        blockchain.add_transaction(tx1.clone()).unwrap();
        let miner = test_addr_from_byte(3);
        let _ = blockchain.produce_block(miner);
        assert!(
            blockchain.chain.len() > 1,
            "the transaction must be included in a block before the replay"
        );
        assert_eq!(blockchain.state.get_nonce(&pubkey), 1);

        let result = blockchain.add_transaction(tx1);
        assert!(result.is_err(), "Replay attack should be prevented");
    }

    #[test]
    fn test_invalid_nonce_rejected() {
        let keypair = KeyPair::generate().unwrap();
        let pubkey = Address::from(keypair.public_key_bytes());
        let consensus = Arc::new(PoWEngine::new(1));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        blockchain
            .fund_development_account(&pubkey)
            .expect("devnet faucet");

        let recipient = test_addr_from_byte(2);
        let mut tx = Transaction::new(pubkey, recipient, 10, vec![]);
        tx.fee = 1;
        tx.nonce = 1;
        tx.sign(&keypair);

        let result = blockchain.add_transaction(tx);
        assert!(result.is_err(), "TX with invalid nonce should be rejected");
    }

    #[test]
    fn test_block_signature_verification() {
        let keypair = KeyPair::generate().unwrap();
        let pubkey = Address::from(keypair.public_key_bytes());
        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.sign(&keypair);

        assert_eq!(block.producer.as_ref().unwrap(), &pubkey);
        assert!(block.verify_signature());

        let attacker = test_addr_from_byte(4);
        block
            .transactions
            .push(Transaction::new(attacker, attacker, 1000000, vec![]));
        block.tx_root = block.calculate_tx_root();
        block.hash = block.calculate_hash();

        assert!(
            !block.verify_signature(),
            "Signature for old hash should fail verification"
        );
    }

    #[test]
    fn test_poa_round_robin_signed() {
        let keypair1 = KeyPair::generate().unwrap();
        let keypair2 = KeyPair::generate().unwrap();
        let pubkey1 = Address::from(keypair1.public_key_bytes());
        let pubkey2 = Address::from(keypair2.public_key_bytes());

        let mut state = AccountState::new();
        state.validators.insert(pubkey1, Validator::new(pubkey1, 0));
        state.validators.insert(pubkey2, Validator::new(pubkey2, 0));
        state.validators.get_mut(&pubkey1).unwrap().active = true;
        state.validators.get_mut(&pubkey2).unwrap().active = true;

        let config = PoAConfig {
            quorum_numerator: 2,
            quorum_denominator: 3,
            ..PoAConfig::default()
        };

        let engine = PoAEngine::new(config, Some(keypair1));

        let validators = state.get_active_validators();

        assert_eq!(validators.len(), 2, "both validators are active");

        let expected = engine.expected_proposer(0, &validators).unwrap();

        assert!(state.validators.contains_key(&expected.address));

        let mut block = Block::new(0, "0".repeat(64), vec![]);

        // The leader is an entropy draw (V5-SECURITY-12), not a rotation:
        // slots 0 and 1 can name the same validator, so "the other slot goes
        // to the other validator" is a coin flip as a premise. What must
        // hold is that both validators win the draw somewhere and the local
        // key signs exactly on its own slots. 64 draws make a one-sided run
        // a 2^-63 event, not a flake source.
        let my_slot = (0..64)
            .find(|&slot| engine.expected_proposer(slot, &validators).unwrap().address == pubkey1)
            .expect("the draw reaches the first validator within 64 slots");
        assert!(
            (0..64).any(|slot| {
                engine.expected_proposer(slot, &validators).unwrap().address == pubkey2
            }),
            "the draw reaches the second validator within 64 slots"
        );
        block.index = my_slot;

        let expected_my_slot = engine.expected_proposer(my_slot, &validators).unwrap();

        assert_eq!(
            expected_my_slot.address, pubkey1,
            "the slot drawn for the local key names the local key"
        );
        let result = engine.prepare_block(&mut block, &state);
        assert!(result.is_ok());
        assert!(block.signature.is_some());
    }
    /// Seat `member` alone in lane A with `lane_key` and a one-seat LMS
    /// committee in lane B, so a checkpoint needs its LDF certificate.
    fn install_ldf_lanes(
        blockchain: &mut Blockchain,
        member: Address,
        lane_key: crate::consensus::ldf::sig::LaneKey,
    ) -> Vec<([u8; 32], crate::consensus::ldf::sig::LaneSigner)> {
        use crate::consensus::ldf::lanes::LaneMember;
        use crate::consensus::ldf::sig::LaneSigner;
        let ldf = &mut blockchain.state.settlement.ldf;
        ldf.lane_a
            .insert(LaneMember {
                id: member.0,
                weight: 1_000,
                key: lane_key,
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .unwrap();
        let id = [0xB1; 32];
        let signer = LaneSigner::lms(budlum_budl::lms::LmsHeight::H5, [0x51; 32], [1; 16]);
        ldf.committee
            .insert(LaneMember {
                id,
                weight: 1,
                key: signer.key(),
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .unwrap();
        vec![(id, signer)]
    }

    /// The LDF certificate of the checkpoint at `height`, signed by the lane A
    /// member and every committee seat over the subject the node recorded.
    fn ldf_certificate(
        blockchain: &Blockchain,
        height: u64,
        member: Address,
        lane_signer: &mut crate::consensus::ldf::sig::LaneSigner,
        committee: &mut [([u8; 32], crate::consensus::ldf::sig::LaneSigner)],
    ) -> crate::consensus::ldf::certificate::LdfCertificate {
        use crate::consensus::ldf::aggregate::{LdfAttestation, LdfRound};
        use crate::consensus::ldf::sig::Lane;
        let subject = blockchain.ldf_subjects.get(&height).unwrap().clone();
        let ldf = &blockchain.state.settlement.ldf;
        let mut round = LdfRound::new(subject.clone());
        let lane_a = LdfAttestation {
            lane: Lane::A,
            checkpoint_height: height,
            subject_digest: subject.digest(),
            member: member.0,
            signature: lane_signer.sign(height, &subject.message(Lane::A)).unwrap(),
        };
        round.add(&lane_a, &ldf.lane_a, &ldf.committee).unwrap();
        for (seat, signer) in committee.iter_mut() {
            let lane_b = LdfAttestation {
                lane: Lane::B,
                checkpoint_height: height,
                subject_digest: subject.digest(),
                member: *seat,
                signature: signer.sign(height, &subject.message(Lane::B)).unwrap(),
            };
            round.add(&lane_b, &ldf.lane_a, &ldf.committee).unwrap();
        }
        round.certificate(&ldf.lane_a, &ldf.committee).unwrap()
    }

    /// The HCLE chain `keys` lead their `PoS` slots with on the development
    /// chain, and its genesis registration: a validator without an active
    /// registration leads no slot, and `produce_block` then yields nothing.
    fn genesis_hcle(
        keys: &ValidatorKeys,
    ) -> (
        crate::consensus::hash_chain_election::HcleChain,
        crate::consensus::hash_chain_election::HcleRegistration,
    ) {
        let chain = keys.hcle_chain(45262).expect("the validator's HCLE chain");
        let registration = crate::consensus::hash_chain_election::HcleRegistration::genesis(
            keys.address().0,
            chain.commitment(),
            chain.length(),
        )
        .expect("genesis HCLE registration");
        (chain, registration)
    }

    #[test]
    fn test_finality_checkpoint_enforcement() {
        use crate::chain::finality::FinalityCert;

        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let sig_key = keys.sig_key.clone();
        let pubkey = Address::from(sig_key.public_key_bytes());
        let mut lane_signer = keys.lane_signer(45262).unwrap();

        let (slot_chain, hcle) = genesis_hcle(&keys);
        let consensus =
            Arc::new(PoSEngine::new(PoSConfig::default(), Some(keys)).with_hcle_chain(slot_chain));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        blockchain
            .fund_development_account(&pubkey)
            .expect("devnet faucet");
        blockchain.state.validators.clear();

        let mut validator = crate::core::account::Validator::new(pubkey, 1000);
        validator.active = true;
        validator.hcle = Some(hcle.clone());

        let mut sk_bytes = [0u8; 64];
        sk_bytes[0] = 42;
        let bls_sk = bls12_381::Scalar::from_bytes_wide(&sk_bytes);
        let bls_pk_point = bls12_381::G2Affine::from(bls12_381::G2Projective::generator() * bls_sk);
        let bls_pk = bls_pk_point.to_compressed().to_vec();

        validator.bls_public_key = bls_pk.clone();
        // Produce a real BLS PoP. A fake zero vector used to be used here, which
        // was open to the rogue-key attack closed under item 3 of the security
        // review. The IETF PoP is sk * H(bls_pk).
        // Under the dedicated BLS_POP_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_ DST.
        let pop_msg = crate::chain::finality::pop_signing_message(
            crate::core::transaction::DEFAULT_CHAIN_ID,
            &pubkey,
            &bls_pk,
        );
        let h_pop = crate::chain::finality::hash_pop_to_g1(&pop_msg);
        let pop_sig_point = bls12_381::G1Projective::from(h_pop) * bls_sk;
        validator.pop_signature = bls12_381::G1Affine::from(pop_sig_point)
            .to_compressed()
            .to_vec();
        validator.lane_key = lane_signer.key().to_bytes();
        blockchain.state.validators.insert(pubkey, validator);
        let mut committee = install_ldf_lanes(&mut blockchain, pubkey, lane_signer.key());

        for _ in 1..=10 {
            blockchain
                .produce_block(pubkey)
                .expect("the validator leads every slot");
        }

        let checkpoint_block = blockchain.chain[10].clone();

        let mut cert = FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 1,
            checkpoint_height: 10,
            checkpoint_hash: checkpoint_block.hash.clone(),
            agg_sig_bls: Vec::new(),
            bitmap: vec![0b0000_0001],
            set_hash: blockchain
                .validator_snapshots
                .get(&1)
                .unwrap()
                .set_hash
                .clone(),
            seat_table_version: 0,
        };

        let msg = cert.signing_message();
        cert.agg_sig_bls = crate::chain::finality::sign_bls(&bls_sk, &msg);

        let ldf = ldf_certificate(&blockchain, 10, pubkey, &mut lane_signer, &mut committee);
        let pending_result = blockchain.handle_finality_cert(cert.clone());
        assert!(pending_result.is_err());
        assert!(pending_result
            .unwrap_err()
            .contains("Missing verified LDF certificate"));
        assert_eq!(blockchain.finalized_height, 0);
        assert_eq!(
            blockchain
                .pending_finality_certs
                .get(&cert.checkpoint_height)
                .map(std::vec::Vec::len),
            Some(1)
        );

        blockchain.import_ldf_certificate(ldf).unwrap();
        assert_eq!(blockchain.finalized_height, 10);
        assert_eq!(blockchain.finalized_hash, checkpoint_block.hash);
        assert!(!blockchain
            .pending_finality_certs
            .contains_key(&cert.checkpoint_height));

        let mut conflicting_block = Block::new(10, "wrong_prev".into(), vec![]);
        conflicting_block.hash = "conflicting_hash".into();
        conflicting_block.producer = Some(pubkey);
        conflicting_block.sign(&sig_key);

        let result = blockchain
            .validate_and_add_block(conflicting_block)
            .map(|_| ());
        assert!(result.is_err());
        // The finality conflict is checked before tip continuity.
        let err = result.unwrap_err();
        assert!(
            err.contains("conflicts with finalized checkpoint"),
            "the finalized checkpoint rule must refuse the block: {err}"
        );
    }

    #[test]
    fn test_invalid_ldf_certificate_import_does_not_slash_validator() {
        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let sig_key = keys.sig_key.clone();
        let pubkey = Address::from(sig_key.public_key_bytes());
        let mut lane_signer = keys.lane_signer(45262).unwrap();

        let (slot_chain, hcle) = genesis_hcle(&keys);
        let consensus =
            Arc::new(PoSEngine::new(PoSConfig::default(), Some(keys)).with_hcle_chain(slot_chain));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        blockchain
            .fund_development_account(&pubkey)
            .expect("devnet faucet");
        blockchain.state.validators.clear();

        let mut validator = crate::core::account::Validator::new(pubkey, 2_000);
        validator.active = true;
        validator.hcle = Some(hcle.clone());
        validator.lane_key = lane_signer.key().to_bytes();
        // Block production needs a fully consensus-ready validator. Without the
        // VRF key PoS rejects the producer outright, and without a real BLS key
        // + PoP the block is not accepted either; in both cases the
        // Produce_block loop below silently produces nothing and the chain index
        // Used for the checkpoint panics with index out of bounds. This mirrors
        // The setup of the passing tests in this module.
        let mut sk_bytes = [0u8; 64];
        sk_bytes[0] = 7;
        let bls_sk = bls12_381::Scalar::from_bytes_wide(&sk_bytes);
        let bls_pk_point = bls12_381::G2Affine::from(bls12_381::G2Projective::generator() * bls_sk);
        validator.bls_public_key = bls_pk_point.to_compressed().to_vec();
        let pop_msg = crate::chain::finality::pop_signing_message(
            crate::core::transaction::DEFAULT_CHAIN_ID,
            &pubkey,
            &validator.bls_public_key,
        );
        let h_pop = crate::chain::finality::hash_pop_to_g1(&pop_msg);
        let pop_sig_point = bls12_381::G1Projective::from(h_pop) * bls_sk;
        validator.pop_signature = bls12_381::G1Affine::from(pop_sig_point)
            .to_compressed()
            .to_vec();
        blockchain.state.validators.insert(pubkey, validator);
        let mut committee = install_ldf_lanes(&mut blockchain, pubkey, lane_signer.key());

        for _ in 1..=10 {
            blockchain
                .produce_block(pubkey)
                .expect("the validator leads every slot");
        }

        let mut ldf = ldf_certificate(&blockchain, 10, pubkey, &mut lane_signer, &mut committee);
        *ldf.lane_a[0].signature.last_mut().unwrap() ^= 0x5A;

        let result = blockchain.import_ldf_certificate(ldf);

        assert!(result.is_err());
        assert!(blockchain.get_ldf_certificate(10).is_none());
        let validator = blockchain.state.get_validator(&pubkey).unwrap();
        assert!(!validator.slashed);
        assert_eq!(validator.stake, 2_000);
    }

    #[test]
    fn test_ldf_certificate_import_rejects_non_checkpoint_height() {
        let keys = crate::crypto::primitives::ValidatorKeys::generate().unwrap();
        let sig_key = keys.sig_key.clone();
        let pubkey = Address::from(sig_key.public_key_bytes());
        let lane_key = keys.lane_key_bytes(45262).unwrap();

        let (slot_chain, hcle) = genesis_hcle(&keys);
        let consensus =
            Arc::new(PoSEngine::new(PoSConfig::default(), Some(keys)).with_hcle_chain(slot_chain));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        blockchain
            .fund_development_account(&pubkey)
            .expect("devnet faucet");
        blockchain.state.validators.clear();

        let mut validator = crate::core::account::Validator::new(pubkey, 2_000);
        validator.active = true;
        validator.hcle = Some(hcle.clone());
        validator.lane_key = lane_key;
        // Block production needs a fully consensus-ready validator. Without the
        // VRF key PoS rejects the producer outright, and without a real BLS key
        // + PoP the block is not accepted either; in both cases the
        // Produce_block loop below silently produces nothing and the chain index
        // Used for the checkpoint panics with index out of bounds. This mirrors
        // The setup of the passing tests in this module.
        let mut sk_bytes = [0u8; 64];
        sk_bytes[0] = 7;
        let bls_sk = bls12_381::Scalar::from_bytes_wide(&sk_bytes);
        let bls_pk_point = bls12_381::G2Affine::from(bls12_381::G2Projective::generator() * bls_sk);
        validator.bls_public_key = bls_pk_point.to_compressed().to_vec();
        let pop_msg = crate::chain::finality::pop_signing_message(
            crate::core::transaction::DEFAULT_CHAIN_ID,
            &pubkey,
            &validator.bls_public_key,
        );
        let h_pop = crate::chain::finality::hash_pop_to_g1(&pop_msg);
        let pop_sig_point = bls12_381::G1Projective::from(h_pop) * bls_sk;
        validator.pop_signature = bls12_381::G1Affine::from(pop_sig_point)
            .to_compressed()
            .to_vec();
        blockchain.state.validators.insert(pubkey, validator);

        for _ in 1..=9 {
            blockchain
                .produce_block(pubkey)
                .expect("the validator leads every slot");
        }

        let block = blockchain.chain[9].clone();
        let ldf = crate::consensus::ldf::certificate::LdfCertificate {
            subject: crate::consensus::ldf::certificate::CheckpointSubject {
                chain_id: 45262,
                height: 9,
                block_hash: hex::decode(&block.hash).unwrap().try_into().unwrap(),
                lock_hash: [0; 32],
                state_root: [0; 32],
                prev_certificate: [0; 32],
                lane_set_roots: Default::default(),
                policy_id: crate::consensus::ldf::params::LdfParams::for_chain(45262)
                    .finality_policy_id,
            },
            lane_a: Vec::new(),
            lane_b: Vec::new(),
        };

        let result = blockchain.import_ldf_certificate(ldf);

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("not a valid checkpoint height"));
        assert!(blockchain.get_ldf_certificate(9).is_none());
    }

    #[test]
    #[should_panic(expected = "Startup Chain ID mismatch!")]
    fn test_startup_chain_id_verification_fails() {
        use crate::persistence::db::Storage;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap();

        let storage = Storage::new(path).unwrap();
        let mut genesis_block = Block::new(0, "0".repeat(64), vec![]);
        genesis_block.chain_id = 100;
        genesis_block.hash = genesis_block.calculate_hash();
        storage.insert_block(&genesis_block).unwrap();
        storage.save_last_hash(&genesis_block.hash).unwrap();
        storage.save_canonical_height(0).unwrap();

        drop(storage);

        let consensus = Arc::new(PoAEngine::new(PoAConfig::default(), None));
        let storage2 = Storage::new(path).unwrap();
        let _bc = Blockchain::new(consensus, Some(storage2), 45262, None);
    }

    #[test]
    fn test_prevote_precommit_full_lifecycle() {
        use crate::chain::finality::sign_bls;
        let keypair = KeyPair::generate().unwrap();
        let validator_addr = Address::from(keypair.public_key_bytes());

        // votes now carry a real BLS signature verified at ingest,
        // So the validator must have a registered BLS public key.
        let mut sk_bytes = [0u8; 64];
        sk_bytes[0] = 7;
        let bls_sk = bls12_381::Scalar::from_bytes_wide(&sk_bytes);
        let bls_pk = bls12_381::G2Affine::from(bls12_381::G2Projective::generator() * bls_sk)
            .to_compressed()
            .to_vec();

        let mut state = AccountState::new();
        state.add_balance(&validator_addr, 10000);
        state.add_validator(validator_addr, 5000);
        let lane_keys = ValidatorKeys::generate().unwrap();
        let lane_public = lane_keys.lane_key_bytes(45262).unwrap();
        install_finality_keys(&mut state, validator_addr, &bls_sk, bls_pk, lane_public);

        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        bc.state = state;

        let cp_height = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        for _ in 1..cp_height {
            let _ = bc.produce_block(validator_addr);
        }
        let block = bc.produce_block(validator_addr).unwrap();
        assert_eq!(block.index, cp_height);
        assert!(is_checkpoint_height_for_chain(block.index, 45262));

        bc.start_prevote_task(block.index, block.hash.clone());
        assert!(bc.finality_aggregator.is_some());

        let epoch = bc.finality_aggregator.as_ref().unwrap().epoch;
        let hash = block.hash.clone();

        let mut vote1 = Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch,
            checkpoint_height: cp_height,
            checkpoint_hash: hash.clone(),
            voter_id: validator_addr,
            sig_bls: vec![],
            auth_sig: Vec::new(),
        };
        vote1.sig_bls = sign_bls(&bls_sk, &vote1.signing_message());
        vote1.auth_sig = sign_bls(&bls_sk, &vote1.auth_signing_message());
        assert!(bc.handle_prevote(vote1).is_ok());

        let subject = bc.ldf_subjects.get(&cp_height).unwrap();
        let lane_sig = lane_keys
            .lane_signer(45262)
            .unwrap()
            .sign(
                cp_height,
                &subject.message(crate::consensus::ldf::sig::Lane::A),
            )
            .unwrap();
        let mut vote2 = Precommit {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch,
            checkpoint_height: cp_height,
            checkpoint_hash: hash.clone(),
            voter_id: validator_addr,
            sig_bls: vec![],
            auth_sig: Vec::new(),
            lane_sig,
        };
        vote2.sig_bls = sign_bls(&bls_sk, &vote2.signing_message());
        vote2.auth_sig = sign_bls(&bls_sk, &vote2.auth_signing_message());
        let result = bc.handle_precommit(vote2);
        assert!(
            result.is_ok(),
            "single validator should reach both prevote and precommit quorum"
        );
    }

    #[test]
    fn test_prevote_rejects_wrong_checkpoint_hash() {
        use crate::chain::finality::sign_bls;
        let keypair = KeyPair::generate().unwrap();
        let v_addr = Address::from(keypair.public_key_bytes());

        let mut sk_bytes = [0u8; 64];
        sk_bytes[0] = 9;
        let bls_sk = bls12_381::Scalar::from_bytes_wide(&sk_bytes);
        let bls_pk = bls12_381::G2Affine::from(bls12_381::G2Projective::generator() * bls_sk)
            .to_compressed()
            .to_vec();

        let consensus = Arc::new(PoWEngine::new(0));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        bc.state.add_balance(&v_addr, 10000);
        bc.state.add_validator(v_addr, 5000);
        let lane_public = ValidatorKeys::generate()
            .unwrap()
            .lane_key_bytes(45262)
            .unwrap();
        install_finality_keys(&mut bc.state, v_addr, &bls_sk, bls_pk, lane_public);

        let cp_height = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        for _ in 1..cp_height {
            let _ = bc.produce_block(v_addr);
        }
        let _block = bc.produce_block(v_addr).unwrap();

        bc.start_prevote_task(cp_height, "correct_hash".to_string());
        let epoch = bc.finality_aggregator.as_ref().unwrap().epoch;

        // Validly signed over the WRONG hash: passes ingest signature check, then
        // is rejected for hash mismatch (sig verified before hash check).
        let mut wrong_vote = Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch,
            checkpoint_height: cp_height,
            checkpoint_hash: "wrong_hash".to_string(),
            voter_id: v_addr,
            sig_bls: vec![],
            auth_sig: Vec::new(),
        };
        wrong_vote.sig_bls = sign_bls(&bls_sk, &wrong_vote.signing_message());
        wrong_vote.auth_sig = sign_bls(&bls_sk, &wrong_vote.auth_signing_message());
        let result = bc.handle_prevote(wrong_vote);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("hash mismatch"));
    }

    fn make_validator_keys_with_bls() -> ValidatorKeys {
        let mut keys = ValidatorKeys::generate().unwrap();
        // Ensure BLS key exists
        if keys.bls_key.is_none() {
            keys.bls_key = Some(BlsKeypair::generate().unwrap());
        }
        keys
    }

    fn make_validator_snapshot(
        addrs: &[(Address, u64)],
        bls_keys: &[BlsKeypair],
    ) -> ValidatorSetSnapshot {
        let entries: Vec<ValidatorEntry> = addrs
            .iter()
            .enumerate()
            .map(|(i, (addr, stake))| {
                let pop_msg = crate::chain::finality::pop_signing_message(
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    addr,
                    &bls_keys[i].public_key,
                );
                let pop_sig =
                    crate::chain::finality::sign_bls_pop(&bls_keys[i].secret_key, &pop_msg);
                ValidatorEntry {
                    address: *addr,
                    stake: *stake,
                    bls_public_key: bls_keys[i].public_key.clone(),
                    pop_signature: pop_sig,
                    lane_key: vec![],
                }
            })
            .collect();
        ValidatorSetSnapshot::new(1, entries)
    }

    #[test]
    fn test_bls_sign_prevote_and_verify() {
        let bls_key = BlsKeypair::generate().unwrap();
        let voter = test_addr_from_byte(1u8);

        let vote = Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 1,
            checkpoint_height: 10,
            checkpoint_hash: "test_cp_hash".to_string(),
            voter_id: voter,
            sig_bls: vec![],
            auth_sig: Vec::new(),
        };

        let msg = vote.signing_message();
        let sig = sign_bls(&bls_key.secret_key, &msg);
        assert_eq!(sig.len(), 48);

        let result = verify_bls_sig(&bls_key.public_key, &msg, &sig);
        assert!(result.is_ok());

        // Wrong message should fail verification
        let wrong_msg = b"wrong message";
        let result = verify_bls_sig(&bls_key.public_key, wrong_msg, &sig);
        assert!(result.is_err());
    }

    #[test]
    fn test_bls_sign_precommit_and_verify() {
        let bls_key = BlsKeypair::generate().unwrap();

        let msg = checkpoint_signing_message(
            crate::core::transaction::DEFAULT_CHAIN_ID,
            1,
            10,
            "test_cp_hash",
        );
        let sig = sign_bls(&bls_key.secret_key, &msg);
        assert_eq!(sig.len(), 48);

        assert!(verify_bls_sig(&bls_key.public_key, &msg, &sig).is_ok());
    }

    #[test]
    fn test_bls_signer_in_pos_engine() {
        let keys = make_validator_keys_with_bls();
        let bls_sk = keys.bls_key.as_ref().unwrap().secret_key;
        let bls_pk = keys.bls_key.as_ref().unwrap().public_key.clone();

        let engine = PoSEngine::new(PoSConfig::default(), Some(keys));

        let retrieved_sk = engine.bls_secret_key();
        assert!(retrieved_sk.is_some());
        assert_eq!(retrieved_sk.unwrap(), bls_sk);

        let retrieved_pk = engine.bls_public_key();
        assert!(retrieved_pk.is_some());
        assert_eq!(retrieved_pk.unwrap(), bls_pk);
    }

    #[test]
    fn test_blockchain_sign_prevote_with_bls() {
        let keys = make_validator_keys_with_bls();
        let bls_pk = keys.bls_key.as_ref().unwrap().public_key.clone();
        let voter = Address::from(keys.sig_key.public_key_bytes());

        let consensus = Arc::new(PoSEngine::new(PoSConfig::default(), Some(keys)));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        // Sequential finality (7.4.5): height 10 is voteable once 8 is final.
        bc.finalized_height = 8;

        let prevote = bc.sign_prevote(1, 10, "test_cp_hash", &voter).unwrap();

        assert_eq!(prevote.epoch, 1);
        assert_eq!(prevote.checkpoint_height, 10);
        assert_eq!(prevote.checkpoint_hash, "test_cp_hash");
        assert_eq!(prevote.voter_id, voter);
        assert_eq!(prevote.sig_bls.len(), 48);

        // Verify the BLS signature
        let msg = prevote.signing_message();
        assert!(verify_bls_sig(&bls_pk, &msg, &prevote.sig_bls).is_ok());
    }

    #[test]
    fn test_blockchain_sign_precommit_with_bls() {
        let keys = make_validator_keys_with_bls();
        let bls_pk = keys.bls_key.as_ref().unwrap().public_key.clone();
        let voter = Address::from(keys.sig_key.public_key_bytes());

        let consensus = Arc::new(PoSEngine::new(PoSConfig::default(), Some(keys)));
        let mut bc = Blockchain::new(consensus, None, 45262, None);
        // Sequential finality (7.4.5): height 10 is voteable once 8 is final.
        bc.finalized_height = 8;

        let precommit = bc.sign_precommit(1, 10, "test_cp_hash", &voter).unwrap();

        assert_eq!(precommit.epoch, 1);
        assert_eq!(precommit.checkpoint_height, 10);
        assert_eq!(precommit.checkpoint_hash, "test_cp_hash");
        assert_eq!(precommit.voter_id, voter);
        assert_eq!(precommit.sig_bls.len(), 48);

        let msg = precommit.signing_message();
        assert!(verify_bls_sig(&bls_pk, &msg, &precommit.sig_bls).is_ok());
    }

    #[test]
    fn test_full_finality_flow_with_bls_signatures() {
        let n_validators = 4;
        let mut bls_keys = Vec::new();
        let mut addrs = Vec::new();

        for i in 0..n_validators {
            let bls_key = BlsKeypair::generate().unwrap();
            let mut addr_bytes = [0u8; 32];
            addr_bytes[0] = (i + 1) as u8;
            let addr = Address::from(addr_bytes);
            bls_keys.push(bls_key);
            addrs.push((addr, 1000u64));
        }

        let snapshot = make_validator_snapshot(&addrs, &bls_keys);

        let mut agg =
            FinalityAggregator::new(DEFAULT_CHAIN_ID, 1, 10, "cp_hash".into(), snapshot.clone());

        // 3 out of 4 validators send BLS-signed prevotes (meets 2/3 quorum)
        for i in 0..3 {
            let vote = Prevote {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 1,
                checkpoint_height: 10,
                checkpoint_hash: "cp_hash".into(),
                voter_id: addrs[i].0,
                sig_bls: vec![],
                auth_sig: Vec::new(),
            };
            let msg = vote.signing_message();
            let sig = sign_bls(&bls_keys[i].secret_key, &msg);

            let signed_vote = Prevote {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                sig_bls: sig,
                auth_sig: Vec::new(),
                ..vote
            };
            agg.add_prevote(signed_vote).unwrap();
        }

        assert!(agg.prevote_quorum_reached);

        // 3 validators send BLS-signed precommits
        for i in 0..3 {
            let pc = Precommit {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 1,
                checkpoint_height: 10,
                checkpoint_hash: "cp_hash".into(),
                voter_id: addrs[i].0,
                sig_bls: vec![],
                auth_sig: Vec::new(),
                lane_sig: Vec::new(),
            };
            let msg = pc.signing_message();
            let sig = sign_bls(&bls_keys[i].secret_key, &msg);

            let signed_pc = Precommit { sig_bls: sig, ..pc };
            agg.add_precommit(signed_pc).unwrap();
        }

        assert!(agg.precommit_quorum_reached);

        let cert = agg.try_produce_cert().unwrap();
        assert_eq!(cert.epoch, 1);
        assert_eq!(cert.checkpoint_height, 10);
        assert_eq!(cert.checkpoint_hash, "cp_hash");
        assert_eq!(cert.signer_count(4), 3);

        // Verify the produced certificate
        assert!(cert.verify(&snapshot).is_ok());

        // Verify signer bitmap
        for (i, (addr, _stake)) in addrs.iter().enumerate().take(3) {
            let idx = snapshot.validator_index(addr).unwrap();
            let byte_idx = idx / 8;
            let bit_idx = idx % 8;
            assert!(
                cert.bitmap[byte_idx] & (1 << bit_idx) != 0,
                "Validator {i} should be in bitmap"
            );
        }
    }

    #[test]
    fn test_aggregator_state_reporting() {
        let bls_key = BlsKeypair::generate().unwrap();
        let mut addr_bytes = [0u8; 32];
        addr_bytes[0] = 1;
        let addr = Address::from(addr_bytes);

        let snapshot = make_validator_snapshot(&[(addr, 2000)], std::slice::from_ref(&bls_key));

        let mut agg = FinalityAggregator::new(DEFAULT_CHAIN_ID, 1, 10, "cp_hash".into(), snapshot);

        let state = agg.get_state();
        assert!(state.active);
        assert_eq!(state.epoch, 1);
        assert_eq!(state.checkpoint_height, 10);
        assert!(!state.prevote_quorum_reached);
        assert!(!state.precommit_quorum_reached);
        assert_eq!(state.prevote_count, 0);
        assert_eq!(state.precommit_count, 0);

        // Add prevote
        let vote = Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 1,
            checkpoint_height: 10,
            checkpoint_hash: "cp_hash".into(),
            voter_id: addr,
            sig_bls: vec![],
            auth_sig: Vec::new(),
        };
        let msg = vote.signing_message();
        let sig = sign_bls(&bls_key.secret_key, &msg);
        agg.add_prevote(Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            sig_bls: sig,
            auth_sig: Vec::new(),
            ..vote
        })
        .unwrap();

        let state = agg.get_state();
        assert!(state.prevote_quorum_reached);
        assert_eq!(state.prevote_count, 1);
    }

    #[test]
    fn test_byzantine_equivocating_prevote_rejected() {
        let bls_key = BlsKeypair::generate().unwrap();
        let mut addr_bytes = [0u8; 32];
        addr_bytes[0] = 1;
        let addr = Address::from(addr_bytes);

        let snapshot = make_validator_snapshot(&[(addr, 1000)], std::slice::from_ref(&bls_key));

        let mut agg = FinalityAggregator::new(DEFAULT_CHAIN_ID, 1, 10, "cp_hash".into(), snapshot);

        let vote1 = Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 1,
            checkpoint_height: 10,
            checkpoint_hash: "cp_hash".into(),
            voter_id: addr,
            sig_bls: vec![],
            auth_sig: Vec::new(),
        };
        let msg = vote1.signing_message();
        let sig = sign_bls(&bls_key.secret_key, &msg);

        agg.add_prevote(Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            sig_bls: sig.clone(),
            auth_sig: Vec::new(),
            ..vote1.clone()
        })
        .unwrap();

        // Duplicate prevote from same validator should be rejected
        let result = agg.add_prevote(Prevote {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            sig_bls: sig,
            auth_sig: Vec::new(),
            ..vote1
        });
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Duplicate"));
    }

    #[test]
    fn test_precommit_before_prevote_quorum_rejected() {
        let bls_key = BlsKeypair::generate().unwrap();
        let mut addr_bytes = [0u8; 32];
        addr_bytes[0] = 1;
        let addr = Address::from(addr_bytes);

        let snapshot = make_validator_snapshot(&[(addr, 1000)], std::slice::from_ref(&bls_key));

        let mut agg = FinalityAggregator::new(DEFAULT_CHAIN_ID, 1, 10, "cp_hash".into(), snapshot);

        let pc = Precommit {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 1,
            checkpoint_height: 10,
            checkpoint_hash: "cp_hash".into(),
            voter_id: addr,
            sig_bls: vec![],
            auth_sig: Vec::new(),
            lane_sig: Vec::new(),
        };
        let msg = pc.signing_message();
        let sig = sign_bls(&bls_key.secret_key, &msg);

        let result = agg.add_precommit(Precommit { sig_bls: sig, ..pc });
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("Cannot precommit before prevote quorum"));
    }

    #[test]
    fn test_finality_cert_rejects_tampered_aggregate_signature() {
        let n = 4;
        let mut bls_keys = Vec::new();
        let mut addrs = Vec::new();
        for i in 0..n {
            let bls_key = BlsKeypair::generate().unwrap();
            let mut addr_bytes = [0u8; 32];
            addr_bytes[0] = (i + 1) as u8;
            addrs.push((Address::from(addr_bytes), 1000u64));
            bls_keys.push(bls_key);
        }
        let snapshot = make_validator_snapshot(&addrs, &bls_keys);

        let mut agg =
            FinalityAggregator::new(DEFAULT_CHAIN_ID, 1, 10, "cp_hash".into(), snapshot.clone());

        for i in 0..3 {
            let vote = Prevote {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 1,
                checkpoint_height: 10,
                checkpoint_hash: "cp_hash".into(),
                voter_id: addrs[i].0,
                sig_bls: vec![],
                auth_sig: Vec::new(),
            };
            let msg = vote.signing_message();
            let sig = sign_bls(&bls_keys[i].secret_key, &msg);
            agg.add_prevote(Prevote {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                sig_bls: sig,
                auth_sig: Vec::new(),
                ..vote
            })
            .unwrap();
        }

        for i in 0..3 {
            let pc = Precommit {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 1,
                checkpoint_height: 10,
                checkpoint_hash: "cp_hash".into(),
                voter_id: addrs[i].0,
                sig_bls: vec![],
                auth_sig: Vec::new(),
                lane_sig: Vec::new(),
            };
            let msg = pc.signing_message();
            let sig = sign_bls(&bls_keys[i].secret_key, &msg);
            agg.add_precommit(Precommit { sig_bls: sig, ..pc }).unwrap();
        }

        let mut cert = agg.try_produce_cert().unwrap();
        assert!(cert.verify(&snapshot).is_ok());

        // Tamper with the aggregated signature (modify middle bytes of the G1 compressed point)
        if cert.agg_sig_bls.len() > 16 {
            cert.agg_sig_bls[10] ^= 0xFF;
        }
        let result = cert.verify(&snapshot);
        assert!(
            result.is_err(),
            "Tampered cert should fail verification, got: {result:?}"
        );
    }

    #[test]
    fn test_no_bls_key_returns_none() {
        // PoW engine has no BLS key
        let engine = PoWEngine::new(0);
        assert!(engine.bls_secret_key().is_none());
        assert!(engine.bls_public_key().is_none());

        // PoA engine without keys has no BLS key
        let poa = PoAEngine::new(PoAConfig::default(), None);
        assert!(poa.bls_secret_key().is_none());
    }

    #[test]
    fn test_sign_prevote_fails_without_bls_key() {
        let keypair = KeyPair::generate().unwrap();
        let voter = Address::from(keypair.public_key_bytes());

        // PoW has no BLS key
        let consensus = Arc::new(PoWEngine::new(0));
        let bc = Blockchain::new(consensus, None, 45262, None);

        // Vote at the round the chain is on, so the refusal is about the missing
        // key and not about sequential finality.
        let interval = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(45262);
        let result = bc.sign_prevote(0, interval, "test", &voter);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("No BLS signing capability"));
    }

    // --- P2P Hardening Tests ---

    #[test]
    fn test_peer_manager_durable_ban_roundtrip() {
        use crate::network::peer_manager::PeerManager;
        let mut pm = PeerManager::new();

        let banned_ids: Vec<String> = (0..3)
            .map(|_| libp2p::PeerId::random().to_base58())
            .collect();

        pm.reload_banned_peers_legacy(&banned_ids);

        let persisted = pm.get_persisted_banned_peers();
        assert_eq!(persisted.len(), 3);
        for id in &banned_ids {
            let pid = id.parse::<libp2p::PeerId>().unwrap();
            assert!(pm.is_banned(&pid));
            assert!(persisted.iter().any(|b| b.peer_id == *id));
        }
    }

    #[test]
    fn test_peer_manager_unban_clears_ban() {
        use crate::network::peer_manager::PeerManager;
        let mut pm = PeerManager::new();
        let pid = libp2p::PeerId::random();

        let banned = vec![pid.to_base58()];
        pm.reload_banned_peers_legacy(&banned);
        assert!(pm.is_banned(&pid));

        pm.unban_peer(&pid);
        assert!(!pm.is_banned(&pid));
        assert_eq!(pm.get_score(&pid), 0);
    }

    #[test]
    fn test_persistent_identity_load_or_generate() {
        use crate::network::node::load_or_generate_identity_key;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let path = dir.path().join("test-node-id.key");
        let path_str = path.to_str().unwrap();

        // First call: generates and saves
        let key1 = load_or_generate_identity_key(Some(path_str));
        let peer_id1 = libp2p::PeerId::from(key1.public());

        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "the identity key must be private");
        }

        // Second call: loads existing key
        let key2 = load_or_generate_identity_key(Some(path_str));
        let peer_id2 = libp2p::PeerId::from(key2.public());

        assert_eq!(
            peer_id1, peer_id2,
            "Persistent identity should survive reload"
        );
    }

    #[test]
    fn test_dns_seed_resolution_resolves_addresses() {
        use crate::network::node::resolve_dns_seeds;

        // A literal address needs no resolver, so the result is fixed.
        let addrs = resolve_dns_seeds(&["127.0.0.1".to_string()], 4001);
        assert_eq!(addrs, vec!["/ip4/127.0.0.1/tcp/4001".to_string()]);
    }

    #[test]
    fn test_dns_seed_resolution_handles_invalid() {
        use crate::network::node::resolve_dns_seeds;

        // An empty seed never reaches the network resolver.
        let addrs = resolve_dns_seeds(&[String::new()], 4001);
        // Should not panic, returns empty
        assert!(addrs.is_empty());
    }

    #[test]
    fn test_rpc_operator_default_local_only() {
        let config = crate::rpc::RpcSecurityConfig::operator_default();
        assert!(config.allowed_ips.contains(&"127.0.0.1".to_string()));
        assert!(config.allowed_ips.contains(&"::1".to_string()));
        assert!(!config.auth_required);
        assert!(config.max_connections.is_some());
        assert!(config.max_connections.unwrap() > 0);
    }

    // --- V2 Snapshot / Replay Equivalence Tests ---

    #[test]
    fn test_v2_snapshot_preserves_consensus_metadata() {
        use crate::chain::snapshot::{
            StateSnapshotV2, StateSnapshotV2Params, CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION,
        };
        use crate::core::account::AccountState;

        let mut state = AccountState::new();
        let addr = test_addr_from_byte(1u8);
        state.add_balance(&addr, 5000);
        state.epoch_index = 42;
        state.base_fee = 15;
        state.tokenomics.block_reward = 100;
        state.bridge_root = [0xAB; 32];
        state.message_root = [0xCD; 32];

        let params = StateSnapshotV2Params {
            height: 200,
            block_hash: "block_hash_v2".into(),
            genesis_hash: "genesis_hash".into(),
            chain_id: 45262,
            finalized_height: 100,
            finalized_hash: "final_hash".into(),
            finality_certificates: vec![],
        };

        let v2 = StateSnapshotV2::from_state(&state, params);
        assert_eq!(v2.schema_version, CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION);
        assert_eq!(v2.height, 200);
        assert_eq!(v2.epoch_index, 42);
        assert_eq!(v2.base_fee, 15);
        assert_eq!(v2.block_reward, 100);
        assert_eq!(v2.bridge_root, [0xAB; 32]);
        assert_eq!(v2.message_root, [0xCD; 32]);
        assert!(v2.verify());
    }

    #[test]
    fn test_v2_snapshot_restore_replay_equivalent() {
        use crate::chain::snapshot::{StateSnapshotV2, StateSnapshotV2Params};
        use crate::core::account::AccountState;

        let mut original = AccountState::new();
        let addr = test_addr_from_byte(1u8);
        original.add_balance(&addr, 10000);
        original.epoch_index = 10;
        original.base_fee = 20;
        // `block_reward` is no longer a top-level `AccountState` field;
        // It now lives on `state.tokenomics`.
        original.tokenomics.block_reward = 75;
        original
            .unbonding_queue
            .push(crate::core::account::UnbondingEntry {
                address: addr,
                amount: 500,
                release_epoch: 15,
            });

        let params = StateSnapshotV2Params {
            height: 100,
            block_hash: "h".into(),
            genesis_hash: "g".into(),
            chain_id: 1,
            finalized_height: 50,
            finalized_hash: "fh".into(),
            finality_certificates: vec![],
        };

        let v2 = StateSnapshotV2::from_state(&original, params);
        let mut restored = AccountState::from_snapshot_v2(&v2);

        assert_eq!(restored.epoch_index, original.epoch_index);
        assert_eq!(restored.base_fee, original.base_fee);
        // `block_reward` is mirrored on `state.tokenomics` in the live
        // State. The V2 snapshot still carries a top-level `block_reward`
        // Field for wire-compat (see `StateSnapshotV2::from_state`), and
        // `from_snapshot_v2` writes it back into `tokenomics.block_reward`.
        assert_eq!(
            restored.tokenomics.block_reward,
            original.tokenomics.block_reward
        );
        assert_eq!(restored.unbonding_queue.len(), 1);
        assert_eq!(restored.unbonding_queue[0].amount, 500);
        assert_eq!(restored.unbonding_queue[0].release_epoch, 15);
        assert_eq!(restored.get_balance(&addr), 10000);

        let state_root_original = original.calculate_state_root();
        let state_root_restored = restored.calculate_state_root();
        assert_eq!(
            state_root_original, state_root_restored,
            "State root must be identical after V2 snapshot roundtrip"
        );
    }

    #[test]
    fn test_v1_snapshot_roundtrip() {
        use crate::chain::snapshot::StateSnapshot;

        let mut state = crate::core::account::AccountState::new();
        let addr = test_addr_from_byte(1u8);
        state.add_balance(&addr, 3000);

        let snapshot =
            StateSnapshot::from_state(50, "test_hash".into(), 45262, &state, 10, "fin_hash".into());

        assert!(snapshot.verify());
        let bytes = snapshot.to_bytes();
        let parsed = StateSnapshot::from_bytes(&bytes).unwrap();
        assert!(parsed.verify());
        assert_eq!(parsed.height, 50);
    }

    #[test]
    fn test_v2_snapshot_serialization_roundtrip() {
        use crate::chain::snapshot::{
            StateSnapshotV2, StateSnapshotV2Params, CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION,
        };

        let mut state = crate::core::account::AccountState::new();
        state.add_balance(&test_addr_from_byte(2u8), 7000);

        let params = StateSnapshotV2Params {
            height: 300,
            block_hash: "bh".into(),
            genesis_hash: "gh".into(),
            chain_id: 42,
            finalized_height: 200,
            finalized_hash: "fh".into(),
            finality_certificates: vec![],
        };

        let v2 = StateSnapshotV2::from_state(&state, params);
        let bytes = v2.to_bytes();
        let parsed = StateSnapshotV2::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.schema_version, CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION);
        assert_eq!(parsed.height, 300);
        assert_eq!(parsed.chain_id, 42);
        assert!(parsed.verify());
    }

    #[test]
    fn test_pruning_manager_v2_save_and_load() {
        use crate::chain::snapshot::{PruningManager, StateSnapshotV2, StateSnapshotV2Params};
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let pm = PruningManager::new(100, 10, dir.path().to_str().unwrap().to_string());

        let mut state = crate::core::account::AccountState::new();
        state.add_balance(&test_addr_from_byte(3u8), 5000);

        let params = StateSnapshotV2Params {
            height: 100,
            block_hash: "test".into(),
            genesis_hash: "gen".into(),
            chain_id: 45262,
            finalized_height: 50,
            finalized_hash: "fin".into(),
            finality_certificates: vec![],
        };

        let v2 = StateSnapshotV2::from_state(&state, params);
        pm.save_snapshot_v2(&v2).unwrap();

        let loaded = pm.load_latest_snapshot_v2(u64::MAX).unwrap().unwrap();
        assert_eq!(loaded.height, 100);
        assert_eq!(loaded.chain_id, 45262);
        assert!(loaded.verify());
    }

    // --- RpcMode / Health Endpoint Tests ---

    #[test]
    fn test_rpc_mode_public_vs_operator_defaults() {
        use crate::rpc::RpcSecurityConfig;

        let public_default = RpcSecurityConfig::default();
        let operator_default = RpcSecurityConfig::operator_default();

        assert!(operator_default
            .allowed_ips
            .contains(&"127.0.0.1".to_string()));
        assert!(!operator_default.auth_required);
        assert_eq!(operator_default.max_connections, Some(10));
        assert!(operator_default.max_request_body_size.is_some());

        // (security audit) public/Default config is now
        // Auth-required out of the box. Operators that want an
        // Unauthenticated RPC must opt in via `operator_default` (which
        // Also emits a loud startup warning).
        assert!(public_default.auth_required);
        assert!(public_default
            .allowed_ips
            .contains(&"127.0.0.1".to_string()));
    }

    #[test]
    fn test_rpc_security_config_with_body_limits() {
        use crate::rpc::RpcSecurityConfig;

        let config = RpcSecurityConfig {
            max_request_body_size: Some(1024),
            max_connections: Some(50),
            ..Default::default()
        };

        assert_eq!(config.max_request_body_size, Some(1024));
        assert_eq!(config.max_connections, Some(50));
    }

    // --- mDNS Policy / Node Construction Tests ---

    #[tokio::test]
    async fn test_mdns_policy_flag_is_stored() {
        use crate::chain::blockchain::Blockchain;
        use crate::consensus::pow::PoWEngine;
        use crate::network::node::Node;

        let consensus = std::sync::Arc::new(PoWEngine::new(0));
        let bc = Blockchain::new(consensus, None, 45262, None);
        let (_actor, handle) = crate::chain::chain_actor::ChainActor::new(bc);

        let mdns_on = Node::with_key(
            handle.clone(),
            libp2p::identity::Keypair::generate_ed25519(),
            true,
            false,
        )
        .unwrap();
        assert_eq!(mdns_on.mdns_enabled, cfg!(feature = "p2p-mdns"));

        let mdns_off = Node::with_key(
            handle,
            libp2p::identity::Keypair::generate_ed25519(),
            false,
            false,
        )
        .unwrap();
        assert!(!mdns_off.mdns_enabled);
    }

    #[tokio::test]
    async fn test_node_with_identity_sets_path() {
        use crate::chain::blockchain::Blockchain;
        use crate::consensus::pow::PoWEngine;
        use crate::network::node::Node;

        let consensus = std::sync::Arc::new(PoWEngine::new(0));
        let bc = Blockchain::new(consensus, None, 45262, None);
        let (_actor, handle) = crate::chain::chain_actor::ChainActor::new(bc);

        let node = Node::new(handle)
            .unwrap()
            .with_identity(Some("/tmp/test-id.key".to_string()));

        assert!(node.identity_path.is_some());
        assert_eq!(
            node.identity_path.unwrap().to_str().unwrap(),
            "/tmp/test-id.key"
        );
    }

    // --- Metrics Wiring Tests ---

    #[test]
    fn test_blockchain_emit_chain_metrics_updates_gauges() {
        use crate::chain::blockchain::Blockchain;
        use crate::consensus::pow::PoWEngine;
        use crate::core::metrics::Metrics;
        use std::sync::Arc;

        let consensus = Arc::new(PoWEngine::new(0));
        let metrics = Arc::new(Metrics::new().expect("metric names are literals"));
        let bc =
            Blockchain::new(consensus.clone(), None, 45262, None).with_metrics(metrics.clone());

        bc.emit_chain_metrics();
        assert_eq!(metrics.chain_height.get(), 1); // genesis block
        assert_eq!(metrics.blocks_produced.get(), 1);
        // Gauges bound in the metrics-are-written pass must move on the same
        // production emit path, not only when a test writes them by hand.
        assert_eq!(
            metrics.mempool_size.get(),
            0,
            "empty pool still reports a size"
        );
        assert_eq!(metrics.mempool_bytes.get(), 0);
        assert_eq!(metrics.mempool_sender_count.get(), 0);
        assert_eq!(
            metrics.bridge_amount_locked.get(),
            0,
            "no locked bridge inventory at genesis"
        );
        // finality_lag = tip.index - finalized, from the same scrape.
        assert_eq!(
            metrics.finality_lag.get(),
            metrics.chain_height.get().saturating_sub(1) - metrics.finalized_height.get()
        );
    }

    /// Prometheus text scrape must list every registered series after a real
    /// emit, including the fields bound in the metrics-are-written pass.
    ///
    /// A gauge that exists in the registry but never appears in `encode()` is
    /// still a dashboard lie: the operator scrapes and sees nothing. This is
    /// the live-scrape half of the bar; the gate is the static half.
    #[test]
    fn prometheus_scrape_lists_bound_series_after_emit() {
        use crate::chain::blockchain::Blockchain;
        use crate::consensus::pow::PoWEngine;
        use crate::core::metrics::Metrics;
        use std::sync::Arc;

        let consensus = Arc::new(PoWEngine::new(0));
        let metrics = Arc::new(Metrics::new().expect("metric names are literals"));
        let bc = Blockchain::new(consensus, None, 45262, None).with_metrics(metrics.clone());
        bc.emit_chain_metrics();

        let scrape = metrics.encode();
        assert!(
            !scrape.is_empty(),
            "encode must produce a body after registration"
        );
        for name in [
            "budlum_chain_height",
            "budlum_mempool_size",
            "budlum_mempool_bytes",
            "budlum_mempool_sender_count",
            "budlum_bridge_amount_locked",
            "budlum_storage_db_size_bytes",
            "budlum_p2p_peers_connected",
            "budlum_p2p_gossip_duplicates",
            "budlum_p2p_sync_requests",
            "budlum_peer_connection_quality",
            "budlum_bns_names_registered",
            "budlum_ai_requests_total",
            "budlum_ai_outcomes_finalized",
            "budlum_slashing_events_total",
            "budlum_settlement_equivocations_detected",
            "budlum_bridge_transfers_total",
        ] {
            assert!(
                scrape.contains(name),
                "scrape missing series {name}; body starts: {}",
                scrape.chars().take(200).collect::<String>()
            );
        }
        // peer_count was deleted as a duplicate of p2p_peers_connected.
        assert!(
            !scrape.contains("budlum_peer_count"),
            "deleted duplicate gauge must not reappear in scrapes"
        );
    }

    /// The counter has to rise on the real production path, not only when it is
    /// called by hand.
    ///
    /// The counter must advance on the production path, not only when called
    /// directly. This test submits a transaction, produces a block and reads
    /// the counter.
    #[test]
    fn transactions_processed_counts_a_block_produced_through_the_normal_path() {
        use crate::chain::blockchain::Blockchain;
        use crate::consensus::pow::PoWEngine;
        use crate::core::address::Address;
        use crate::core::metrics::Metrics;
        use crate::core::transaction::{Transaction, TransactionType};
        use crate::crypto::primitives::KeyPair;
        use std::sync::Arc;

        let consensus = Arc::new(PoWEngine::new(0));
        let metrics = Arc::new(Metrics::new().expect("metric names are literals"));
        let mut bc = Blockchain::new(consensus, None, 45262, None).with_metrics(metrics.clone());

        let sender_key = KeyPair::generate().expect("keypair");
        let sender = Address::from(sender_key.public_key_bytes());
        bc.state.add_balance(&sender, 1_000);

        let mut tx = Transaction::new_with_chain_id(
            sender,
            Address::from([0x66; 32]),
            1,
            100,
            0,
            Vec::new(),
            45262,
            TransactionType::Transfer,
        );
        tx.sign(&sender_key);
        bc.add_transaction(tx)
            .expect("mempool accepts the transfer");

        assert_eq!(
            metrics.transactions_processed.get(),
            0,
            "nothing is applied until a block is produced"
        );

        let block = bc
            .produce_block(Address::from([0x77; 32]))
            .expect("a block is produced");

        assert_eq!(
            metrics.transactions_processed.get(),
            block.transactions.len() as u64,
            "the counter must equal the transactions the block actually applied"
        );
        assert!(
            metrics.transactions_processed.get() > 0,
            "a block carrying a transfer must move the counter off zero"
        );
    }

    #[test]
    fn test_blockchain_emit_tx_processed_increments_counter() {
        use crate::chain::blockchain::Blockchain;
        use crate::consensus::pow::PoWEngine;
        use crate::core::metrics::Metrics;
        use std::sync::Arc;

        let consensus = Arc::new(PoWEngine::new(0));
        let metrics = Arc::new(Metrics::new().expect("metric names are literals"));
        let bc =
            Blockchain::new(consensus.clone(), None, 45262, None).with_metrics(metrics.clone());

        bc.emit_tx_processed(5);
        assert_eq!(metrics.transactions_processed.get(), 5);

        bc.emit_tx_processed(3);
        assert_eq!(metrics.transactions_processed.get(), 8);
    }

    #[test]
    fn test_blockchain_emit_reorg_increments() {
        use crate::chain::blockchain::Blockchain;
        use crate::consensus::pow::PoWEngine;
        use crate::core::metrics::Metrics;
        use std::sync::Arc;

        let consensus = Arc::new(PoWEngine::new(0));
        let metrics = Arc::new(Metrics::new().expect("metric names are literals"));
        let bc =
            Blockchain::new(consensus.clone(), None, 45262, None).with_metrics(metrics.clone());

        assert_eq!(metrics.reorgs_total.get(), 0);
        bc.emit_reorg();
        assert_eq!(metrics.reorgs_total.get(), 1);
    }

    #[test]
    fn test_blockchain_emit_mempool_events() {
        use crate::chain::blockchain::Blockchain;
        use crate::consensus::pow::PoWEngine;
        use crate::core::metrics::Metrics;
        use std::sync::Arc;

        let consensus = Arc::new(PoWEngine::new(0));
        let metrics = Arc::new(Metrics::new().expect("metric names are literals"));
        let bc =
            Blockchain::new(consensus.clone(), None, 45262, None).with_metrics(metrics.clone());

        bc.emit_mempool_eviction();
        bc.emit_mempool_eviction();
        assert_eq!(metrics.mempool_evictions.get(), 2);

        bc.emit_mempool_cleanup();
        assert_eq!(metrics.mempool_expired_cleanups.get(), 1);
    }

    #[test]
    fn test_metrics_default_encodes_help_text() {
        use crate::core::metrics::Metrics;

        let metrics = Metrics::new().expect("metric names are literals");
        metrics.chain_height.set(42);
        let encoded = metrics.encode();

        assert!(encoded.contains("budlum_chain_height 42"));
        assert!(encoded.contains("# HELP budlum_chain_height"));
    }

    // --- ConsensusEngine bls_secret_key defaults ---

    #[test]
    fn test_pow_engine_bls_key_is_none() {
        use crate::consensus::pow::PoWEngine;
        use crate::consensus::ConsensusEngine;

        let engine = PoWEngine::new(2);
        assert!(engine.bls_secret_key().is_none());
        assert!(engine.bls_public_key().is_none());
    }

    #[test]
    fn test_poa_engine_bls_key_is_none_by_default() {
        use crate::consensus::poa::{PoAConfig, PoAEngine};
        use crate::consensus::ConsensusEngine;

        let engine = PoAEngine::new(PoAConfig::default(), None);
        assert!(engine.bls_secret_key().is_none());
        assert!(engine.bls_public_key().is_none());
    }

    #[test]
    fn test_pos_engine_bls_key_is_some_when_validator_keys_have_bls() {
        use crate::consensus::pos::{PoSConfig, PoSEngine};
        use crate::consensus::ConsensusEngine;
        use crate::crypto::primitives::ValidatorKeys;

        let keys = ValidatorKeys::generate().unwrap();
        assert!(keys.bls_key.is_some());

        let engine = PoSEngine::new(PoSConfig::default(), Some(keys));
        assert!(engine.bls_secret_key().is_some());
        assert!(engine.bls_public_key().is_some());
    }
}
