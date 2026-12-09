//! Consensus-round boundary behaviour and negative-validation tests.
//!
//! The round rule is shared by `PoS` and `PoA`: the block nonce carries the
//! leader round, the round is capped at [`MAX_LEADER_ROUNDS`], and a round
//! `r > 0` must sit at least `MIN_BLOCK_INTERVAL_MS + r * ROUND_TIMEOUT_MS`
//! after its parent. These tests pin the pieces the older suite never
//! exercised: the round binding in the seed and threshold, the cap and floor
//! refusals, checkpoint parking until quorum finality, and the missing
//! negative boundary cases.

#[cfg(test)]
mod consensus_round_boundary_tests {
    use crate::consensus::poa::{PoAConfig, PoAEngine};
    use crate::consensus::pos::{PoSConfig, PoSEngine};
    use crate::consensus::pow::{PoWConfig, PoWEngine};
    use crate::consensus::ConsensusEngine;
    use crate::consensus::{MAX_LEADER_ROUNDS, MIN_BLOCK_INTERVAL_MS, ROUND_TIMEOUT_MS};
    use crate::core::account::{AccountState, Validator};
    use crate::core::address::Address;
    use crate::core::block::Block;
    use crate::crypto::primitives::ValidatorKeys;

    /// A state holding exactly one fully consensus-ready validator (real leader chain,
    /// BLS + `PoP` and PQ keys), so validation reaches the round logic instead of
    /// failing at the key checks.
    fn ready_validator_state(keys: &ValidatorKeys) -> (AccountState, Address) {
        let address = Address::from(keys.sig_key.public_key_bytes());
        let mut state = AccountState::new();
        state.add_validator(address, 2_000);
        let bls = keys.bls_key.as_ref().expect("fixture has BLS keys");
        let pop = bls.generate_pop(crate::core::transaction::DEFAULT_CHAIN_ID, &address);
        if let Some(validator) = state.get_validator_mut(&address) {
            validator.leader_election =
                Some(keys.genesis_leader_registration(crate::core::transaction::DEFAULT_CHAIN_ID));
            validator.bls_public_key = bls.public_key.clone();
            validator.pop_signature = pop;
            validator.pq_public_key = keys
                .pq_key
                .as_ref()
                .expect("fixture has PQ keys")
                .public_key_bytes()
                .to_vec();
            validator.active = true;
        }
        (state, address)
    }

    /// A one-validator state with only what leader selection needs (`PoA`).
    fn poa_state_with(addresses: &[Address]) -> AccountState {
        let mut state = AccountState::new();
        for address in addresses {
            state
                .validators
                .insert(*address, Validator::new(*address, 1_000));
            state.validators.get_mut(address).unwrap().active = true;
        }
        state
    }

    #[test]
    fn pos_seed_binds_the_round() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let chain = vec![Block::genesis()];
        let chain_id = crate::core::transaction::DEFAULT_CHAIN_ID;
        let round0 = engine
            .calculate_seed_with_chain(chain_id, 0, 1, 0, &chain)
            .unwrap();
        let round1 = engine
            .calculate_seed_with_chain(chain_id, 0, 1, 1, &chain)
            .unwrap();
        let round1_again = engine
            .calculate_seed_with_chain(chain_id, 0, 1, 1, &chain)
            .unwrap();
        assert_ne!(round0, round1, "the round must re-roll the leader seed");
        assert_eq!(round1, round1_again, "the seed must stay deterministic");
    }

    #[test]
    fn pos_validate_rejects_round_above_the_cap() {
        let keys = ValidatorKeys::generate().unwrap();
        let (state, address) = ready_validator_state(&keys);
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let parent = Block::genesis();

        let mut block = Block::new(1, parent.hash.clone(), vec![]);
        block.slot = block.index;
        block.producer = Some(address);
        block.nonce = MAX_LEADER_ROUNDS + 1;
        block.validator_set_hash = state
            .consensus_validator_set_hash(block.chain_id)
            .expect("fixture keys are consensus-ready");
        block.sign(&keys.sig_key);

        let error = engine
            .validate_block(&block, &[parent], &state)
            .expect_err("a round above the cap must be refused");
        assert!(
            error.0.contains("exceeds the cap"),
            "the refusal must name the cap, got: {error:?}"
        );
    }

    #[test]
    fn pos_validate_rejects_a_premature_round_timestamp() {
        let keys = ValidatorKeys::generate().unwrap();
        let (state, address) = ready_validator_state(&keys);
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let mut parent = Block::genesis();
        parent.timestamp = 1_000_000;
        parent.hash = parent.calculate_hash();

        // Round 2 prices at parent + 1s + 2x3s. One second after the parent is
        // far too early.
        let mut block = Block::new(1, parent.hash.clone(), vec![]);
        block.slot = block.index;
        block.timestamp = parent.timestamp + MIN_BLOCK_INTERVAL_MS;
        block.producer = Some(address);
        block.nonce = 2;
        block.validator_set_hash = state
            .consensus_validator_set_hash(block.chain_id)
            .expect("fixture keys are consensus-ready");
        block.sign(&keys.sig_key);

        let error = engine
            .validate_block(&block, &[parent], &state)
            .expect_err("a premature round must be refused");
        assert!(
            error.0.contains("claimed too early"),
            "the refusal must name the timing floor, got: {error:?}"
        );
    }

    /// A round claim costs wall time, and a header cannot buy it.
    ///
    /// The floor rule ("the block timestamp sits `MIN + r * ROUND_TIMEOUT_MS`
    /// after the parent") compares two numbers the producer writes, so it
    /// prices nothing on its own: a timestamp up to `MAX_FUTURE_BLOCK_TIME_MS`
    /// ahead of the verifier makes rounds 0..=5 affordable the instant the
    /// parent lands, and every validator elected in one of those rounds could
    /// publish a valid competing block for a slot it does not lead (CWE-807).
    /// The claim is now priced against the verifier's clock, with the same
    /// `affordable_leader_round` the producer clamps itself with.
    ///
    /// Both directions are pinned here: a future-dated parent plus a header
    /// that satisfies the floor is refused, and an old-enough parent lets the
    /// same claim through the pricing gate.
    #[test]
    fn a_round_claim_is_priced_by_wall_time_not_by_the_header_alone() {
        let keys = ValidatorKeys::generate().unwrap();
        let (state, address) = ready_validator_state(&keys);
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let now_ms = crate::consensus::now_millis();
        let round = 2u64;

        let fixture = |parent_ts: u128| {
            let mut parent = Block::genesis();
            parent.timestamp = parent_ts;
            parent.hash = parent.calculate_hash();
            let floor = parent
                .timestamp
                .saturating_add(MIN_BLOCK_INTERVAL_MS)
                .saturating_add(ROUND_TIMEOUT_MS.saturating_mul(u128::from(round)));
            let mut block = Block::new(1, parent.hash.clone(), vec![]);
            block.slot = block.index;
            block.timestamp = floor;
            block.producer = Some(address);
            block.nonce = round;
            block.validator_set_hash = state
                .consensus_validator_set_hash(block.chain_id)
                .expect("fixture keys are consensus-ready");
            block.sign(&keys.sig_key);
            (parent, block)
        };

        // The producer's own header rule is satisfied by `floor`, but the
        // parent is an hour in the future: round 2 has not elapsed anywhere.
        let (parent, block) = fixture(now_ms + 3_600_000);
        let error = engine
            .validate_block(&block, &[parent], &state)
            .expect_err("a future-dated parent must not buy an unearned round");
        assert!(
            error.0.contains("claimed before it elapsed"),
            "the refusal must be the wall-clock price of the round, got: {error:?}"
        );

        // Same claim, a parent this node watched land a minute ago: round 2
        // has genuinely elapsed, so the pricing gate lets it through and any
        // later refusal is about something else.
        let (parent, block) = fixture(now_ms.saturating_sub(60_000));
        if let Err(error) = engine.validate_block(&block, &[parent], &state) {
            assert!(
                !error.0.contains("claimed before it elapsed")
                    && !error.0.contains("claimed too early"),
                "an elapsed round must clear the pricing gates, got: {error:?}"
            );
        }
    }

    #[test]
    fn pos_round_floor_matches_the_pricing_formula() {
        // The floor is part of consensus now: parent + MIN_BLOCK_INTERVAL_MS +
        // round * ROUND_TIMEOUT_MS. Pin the constants so a silent change cannot
        // reprice every round.
        assert_eq!(MIN_BLOCK_INTERVAL_MS, 1_000);
        assert_eq!(ROUND_TIMEOUT_MS, 3_000);
        assert_eq!(MAX_LEADER_ROUNDS, 16);
    }

    #[test]
    fn pos_checkpoint_parks_until_finalized() {
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let chain_id = crate::core::transaction::DEFAULT_CHAIN_ID;
        let epoch_length = crate::core::chain_config::epoch_len_for_chain_id(chain_id);

        // A chain across two epoch boundaries (indices epoch_length and
        // 2 * epoch_length) recorded the way the commit path does.
        let producer_keys = crate::crypto::primitives::KeyPair::generate().unwrap();
        let producer = Address::from(producer_keys.public_key_bytes());
        let mut chain = vec![Block::genesis()];
        for i in 1..=(2 * epoch_length) {
            let previous = chain.last().unwrap().hash.clone();
            let mut block = Block::new(i, previous, vec![]);
            block.slot = block.index;
            block.producer = Some(producer);
            chain.push(block);
        }
        let first_boundary = chain[epoch_length as usize].clone();
        let second_boundary = chain[(2 * epoch_length) as usize].clone();

        engine
            .record_block(&first_boundary, None)
            .expect("recording the boundary block must succeed");
        assert!(
            engine.get_checkpoints().unwrap().is_empty(),
            "the boundary checkpoint must stay parked until quorum finality"
        );

        // A finalised height whose chain does not hold the block must drop it,
        // not promote it.
        engine.note_finalized_height(first_boundary.index, &chain[..1], None);
        assert!(
            engine.get_checkpoints().unwrap().is_empty(),
            "a checkpoint on a losing fork must be dropped, not promoted"
        );

        // The next boundary, finalised against the chain that holds it, is
        // promoted - and only it.
        engine
            .record_block(&second_boundary, None)
            .expect("recording the boundary block must succeed");
        engine.note_finalized_height(second_boundary.index, &chain, None);
        let checkpoints = engine.get_checkpoints().unwrap();
        assert_eq!(
            checkpoints.len(),
            1,
            "only the finalised checkpoint is promoted"
        );
        assert_eq!(checkpoints[0].block_index, second_boundary.index);
        assert_eq!(checkpoints[0].block_hash, second_boundary.hash);
    }

    #[test]
    fn poa_leader_round_changes_the_expected_proposer() {
        let mut addresses = Vec::new();
        for i in 1..=4u8 {
            let mut bytes = [0u8; 32];
            bytes[0] = i;
            addresses.push(Address::from(bytes));
        }
        let state = poa_state_with(&addresses);
        let engine = PoAEngine::new(PoAConfig::default(), None);
        let active = state.get_active_validators();
        let entropy = [7u8; 32];

        // Over a run of slots the round must actually re-roll someone: if the
        // round term did nothing, every (slot, round) pair would name the same
        // leader.
        let mut changed = false;
        for slot in 0..32u64 {
            let round0 = engine
                .expected_proposer_with_entropy(slot, &active, &entropy, 0)
                .expect("active set is non-empty");
            for round in 1..=MAX_LEADER_ROUNDS {
                let later = engine
                    .expected_proposer_with_entropy(slot, &active, &entropy, round)
                    .expect("active set is non-empty");
                if later.address != round0.address {
                    changed = true;
                    break;
                }
            }
            if changed {
                break;
            }
        }
        assert!(
            changed,
            "no slot saw a leader change across rounds - the round term is not bound"
        );
    }

    #[test]
    fn pow_mining_budget_aborts_and_reports() {
        // Difficulty 32 is 2^128 work: only the budget can end this search.
        let engine = PoWEngine::with_config(PoWConfig {
            difficulty: 32,
            mine_time_budget_ms: 0,
            ..Default::default()
        });
        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.hash = block.calculate_hash();
        let error = engine
            .prepare_block(&mut block, &AccountState::new())
            .expect_err("an exhausted mining budget must abort the attempt");
        assert!(
            error.0.contains("mining budget exhausted"),
            "the refusal must name the budget, got: {error:?}"
        );
    }

    #[test]
    fn pos_validate_rejects_wrong_validator_set_hash() {
        let keys = ValidatorKeys::generate().unwrap();
        let (state, address) = ready_validator_state(&keys);
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let parent = Block::genesis();

        let mut block = Block::new(1, parent.hash.clone(), vec![]);
        block.slot = block.index;
        block.producer = Some(address);
        block.validator_set_hash = "deadbeef".repeat(8);
        block.sign(&keys.sig_key);

        let error = engine
            .validate_block(&block, &[parent], &state)
            .expect_err("a wrong validator set hash must be refused");
        assert!(
            error.0.contains("Validator set hash mismatch"),
            "got: {error:?}"
        );
    }

    #[test]
    fn pos_validate_rejects_unknown_producer() {
        let keys = ValidatorKeys::generate().unwrap();
        let (state, _address) = ready_validator_state(&keys);
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let parent = Block::genesis();

        let stranger = crate::crypto::primitives::KeyPair::generate().unwrap();
        let mut block = Block::new(1, parent.hash.clone(), vec![]);
        block.slot = block.index;
        block.producer = Some(Address::from(stranger.public_key_bytes()));
        block.validator_set_hash = state
            .consensus_validator_set_hash(block.chain_id)
            .expect("fixture keys are consensus-ready");
        block.sign(&stranger);

        let error = engine
            .validate_block(&block, &[parent], &state)
            .expect_err("an unknown producer must be refused");
        assert!(error.0.contains("Unknown block producer"), "got: {error:?}");
    }

    #[test]
    fn pos_validate_rejects_invalid_slashing_evidence() {
        let keys = ValidatorKeys::generate().unwrap();
        let (state, address) = ready_validator_state(&keys);
        let engine = PoSEngine::new(PoSConfig::default(), None);
        let parent = Block::genesis();

        let mut block = Block::new(1, parent.hash.clone(), vec![]);
        block.slot = block.index;
        block.producer = Some(address);
        block.validator_set_hash = state
            .consensus_validator_set_hash(block.chain_id)
            .expect("fixture keys are consensus-ready");
        // A real election proof so validation reaches the evidence checks behind it.
        let seed = engine
            .calculate_seed_with_chain(
                block.chain_id,
                block.epoch,
                block.slot,
                0,
                std::slice::from_ref(&parent),
            )
            .expect("seed derivation succeeds");
        let remaining = state
            .get_validator(&address)
            .and_then(|v| v.leader_election.as_ref())
            .and_then(|r| r.at_epoch(block.epoch))
            .expect("fixture validator has an active leader chain")
            .remaining();
        let reveal = keys
            .leader_chain(block.chain_id)
            .expect("leader chain")
            .reveal_for_remaining(remaining)
            .expect("reveal");
        block.eligibility_output = crate::consensus::hash_chain_election::eligibility_output(
            &address.0,
            &reveal,
            &seed,
            block.chain_id,
            block.slot,
        )
        .to_vec();
        block.eligibility_proof = reveal.to_vec();
        // Evidence over two different heights is structurally invalid.
        use crate::consensus::pos::SlashingEvidence;
        use crate::core::block::BlockHeader;
        let mut header1 = BlockHeader::from_block(&parent);
        header1.index = 5;
        let mut header2 = BlockHeader::from_block(&parent);
        header2.index = 6;
        block.slashing_evidence = Some(vec![SlashingEvidence::new(
            header1,
            header2,
            vec![0u8; 64],
            vec![1u8; 64],
        )]);
        block.sign(&keys.sig_key);

        let error = engine
            .validate_block(&block, &[parent], &state)
            .expect_err("invalid slashing evidence must be refused");
        assert!(
            error.0.contains("Invalid slashing evidence"),
            "got: {error:?}"
        );
    }

    #[test]
    fn pos_preview_binds_the_nonce_to_the_round() {
        let keys = ValidatorKeys::generate().unwrap();
        let (mut state, address) = ready_validator_state(&keys);
        state.add_balance(&address, 1);
        let engine = PoSEngine::new(
            PoSConfig {
                min_stake: 1,
                ..Default::default()
            },
            None,
        );
        let mut parent = Block::genesis();
        parent.timestamp = 1_000_000;
        parent.hash = parent.calculate_hash();

        let mut block = Block::new(1, parent.hash.clone(), vec![]);
        block.timestamp = parent.timestamp + MIN_BLOCK_INTERVAL_MS;
        block.producer = Some(address);
        let result =
            engine.preview_block_with_chain(&mut block, &state, std::slice::from_ref(&parent));
        if result.is_ok() {
            assert!(
                block.nonce <= MAX_LEADER_ROUNDS,
                "preview must never claim a round above the cap, got {}",
                block.nonce
            );
        }
    }
}

/// `PoA` applies the same round pricing as `PoS` (CWE-807).
///
/// The two engines duplicate the round rule; a fix in one of them is not a
/// fix. An authority that leads round 0 must not be able to publish a valid
/// block for round 2 just because it dated the parent an hour ahead.
#[cfg(test)]
mod poa_round_pricing_tests {
    use crate::consensus::poa::{PoAConfig, PoAEngine};
    use crate::consensus::ConsensusEngine;
    use crate::consensus::{MIN_BLOCK_INTERVAL_MS, ROUND_TIMEOUT_MS};
    use crate::core::account::{AccountState, Validator};
    use crate::core::address::Address;
    use crate::core::block::Block;

    fn single_authority_state() -> (AccountState, Address) {
        let keys = crate::crypto::primitives::KeyPair::generate().unwrap();
        let address = Address::from(keys.public_key_bytes());
        let mut state = AccountState::new();
        state
            .validators
            .insert(address, Validator::new(address, 1_000));
        state.validators.get_mut(&address).unwrap().active = true;
        (state, address)
    }

    /// The round rule prices a `PoA` claim identically on every node.
    ///
    /// The price used to be read off "when this node saw the parent land".
    /// That is a value only one node has - its boot time for genesis, its load
    /// instant for a tip restored from disk - so the same claim cleared the
    /// gate on the node that committed the parent and was refused on the node
    /// that joined a second later. A refused claim is a block refused for
    /// good: the devnet mesh answered it by keeping two chains at height 1.
    /// The parent's stamp is the value every node holding the block reads the
    /// same way, so it is the only anchor the price may use.
    #[test]
    fn poa_prices_a_round_by_the_shared_stamp_whatever_this_node_saw() {
        let (state, address) = single_authority_state();
        let now_ms = crate::consensus::now_millis();
        let round = 6u64;

        let fixture = |parent_ts: u128| {
            let mut parent = Block::genesis();
            parent.timestamp = parent_ts;
            parent.hash = parent.calculate_hash();
            let mut block = Block::new(1, parent.hash.clone(), vec![]);
            block.timestamp = parent
                .timestamp
                .saturating_add(MIN_BLOCK_INTERVAL_MS)
                .saturating_add(ROUND_TIMEOUT_MS.saturating_mul(u128::from(round)));
            block.producer = Some(address);
            block.nonce = round;
            (parent, block)
        };

        // Within ROUND_LADDER_SPAN_MS (49 s) and past round 6 (19 s): mesh
        // sightings seconds apart agree on the shared parent stamp.
        let (parent, block) = fixture(now_ms.saturating_sub(30_000));
        for seen in [Some(parent.timestamp), Some(now_ms), None] {
            let engine = PoAEngine::new(PoAConfig::default(), None);
            if let Some(at) = seen {
                engine.note_block_seen(&parent.hash, at);
            }
            if let Err(error) = engine.validate_block(&block, std::slice::from_ref(&parent), &state)
            {
                assert!(
                    !error.0.contains("claimed before it elapsed"),
                    "within the active ladder window the stamp is the shared anchor; \
                     sighting {seen:?} must not change the price, got: {error:?}"
                );
            }
        }

        // A parent stamped an hour ahead prices at round 0 here and at every
        // other node: the stamp anchors the price on every node alike, so the
        // claim buys nothing until the moment it names has passed.
        let engine = PoAEngine::new(PoAConfig::default(), None);
        let (parent, block) = fixture(now_ms.saturating_add(3_600_000));
        let error = engine
            .validate_block(&block, std::slice::from_ref(&parent), &state)
            .expect_err("a future-dated parent must not buy a PoA round");
        assert!(
            error.0.contains("claimed before it elapsed"),
            "the refusal must be the wall-clock price of the round, got: {error:?}"
        );
    }

    /// A schedule-lagged parent is priced from its stamp on every node.
    ///
    /// RT-001 forked an eight-validator network here: the price of a retry round
    /// was read from the adopting node's own record of when the parent landed,
    /// so the node that had just committed it refused the peer's block for good
    /// and the two branches could never merge. Same parent, same block, one
    /// verdict - and round 16 has demonstrably elapsed for a parent ten minutes
    /// behind the clock, so the verdict is "not priced out".
    #[test]
    fn poa_prices_round_16_from_the_shared_stamp_whatever_this_node_saw() {
        let (state, address) = single_authority_state();
        let now_ms = crate::consensus::now_millis();
        let round = crate::consensus::MAX_LEADER_ROUNDS;

        let mut stale_parent = Block::genesis();
        stale_parent.timestamp = now_ms.saturating_sub(120_000);
        stale_parent.hash = stale_parent.calculate_hash();

        let mut block = Block::new(1, stale_parent.hash.clone(), vec![]);
        block.timestamp = stale_parent
            .timestamp
            .saturating_add(MIN_BLOCK_INTERVAL_MS)
            .saturating_add(ROUND_TIMEOUT_MS.saturating_mul(u128::from(round)));
        block.producer = Some(address);
        block.nonce = round;

        let mut verdicts = Vec::new();
        for seen in [Some(now_ms), Some(stale_parent.timestamp), None] {
            let engine = PoAEngine::new(PoAConfig::default(), None);
            if let Some(at) = seen {
                engine.note_block_seen(&stale_parent.hash, at);
            }
            let priced =
                match engine.validate_block(&block, std::slice::from_ref(&stale_parent), &state) {
                    Ok(()) => false,
                    Err(error) => error.0.contains("claimed before it elapsed"),
                };
            verdicts.push(priced);
        }
        assert_eq!(
            verdicts[0], verdicts[1],
            "a schedule-lagged parent must be priced from its stamp, not from this \
             node's adoption time: {verdicts:?}"
        );
        assert_eq!(
            verdicts[0], verdicts[2],
            "a schedule-lagged parent must be priced from its stamp: {verdicts:?}"
        );
        assert!(
            !verdicts[0],
            "a parent two minutes behind the clock prices round {round} as elapsed"
        );
    }

    /// The `PoS` half of the same rule: one parent, one block, one verdict.
    #[test]
    fn pos_prices_round_16_from_the_shared_stamp_whatever_this_node_saw() {
        use crate::consensus::pos::{PoSConfig, PoSEngine};
        use crate::crypto::primitives::ValidatorKeys;

        let keys = ValidatorKeys::generate().unwrap();
        let address = Address::from(keys.sig_key.public_key_bytes());
        let mut state = AccountState::new();
        state.add_validator(address, 2_000);
        let bls = keys.bls_key.as_ref().expect("fixture has BLS keys");
        let pop = bls.generate_pop(crate::core::transaction::DEFAULT_CHAIN_ID, &address);
        if let Some(validator) = state.get_validator_mut(&address) {
            validator.leader_election =
                Some(keys.genesis_leader_registration(crate::core::transaction::DEFAULT_CHAIN_ID));
            validator.bls_public_key = bls.public_key.clone();
            validator.pop_signature = pop;
            validator.pq_public_key = keys
                .pq_key
                .as_ref()
                .expect("fixture has PQ keys")
                .public_key_bytes()
                .to_vec();
            validator.active = true;
        }

        let now_ms = crate::consensus::now_millis();
        let round = crate::consensus::MAX_LEADER_ROUNDS;

        let mut stale_parent = Block::genesis();
        stale_parent.timestamp = now_ms.saturating_sub(120_000);
        stale_parent.hash = stale_parent.calculate_hash();

        let mut block = Block::new(1, stale_parent.hash.clone(), vec![]);
        block.slot = block.index;
        block.timestamp = stale_parent
            .timestamp
            .saturating_add(MIN_BLOCK_INTERVAL_MS)
            .saturating_add(ROUND_TIMEOUT_MS.saturating_mul(u128::from(round)));
        block.producer = Some(address);
        block.nonce = round;
        block.validator_set_hash = state
            .consensus_validator_set_hash(block.chain_id)
            .expect("fixture keys are consensus-ready");
        block.eligibility_output = vec![0u8; 32];
        block.eligibility_proof = vec![0u8; 64];
        block.sign(&keys.sig_key);

        let mut verdicts = Vec::new();
        for seen in [Some(now_ms), Some(stale_parent.timestamp), None] {
            let engine = PoSEngine::new(PoSConfig::default(), None);
            if let Some(at) = seen {
                engine.note_block_seen(&stale_parent.hash, at);
            }
            let priced =
                match engine.validate_block(&block, std::slice::from_ref(&stale_parent), &state) {
                    Ok(()) => false,
                    Err(error) => error.0.contains("claimed before it elapsed"),
                };
            verdicts.push(priced);
        }
        assert_eq!(
            verdicts[0], verdicts[1],
            "the PoS price must not move with this node's adoption time: {verdicts:?}"
        );
        assert_eq!(
            verdicts[0], verdicts[2],
            "the PoS price must not move with this node's adoption time: {verdicts:?}"
        );
        assert!(
            !verdicts[0],
            "a parent two minutes behind the clock prices round {round} as elapsed"
        );
    }

    #[test]
    fn poa_refuses_a_round_the_verifier_clock_has_not_reached() {
        let (state, address) = single_authority_state();
        let engine = PoAEngine::new(PoAConfig::default(), None);
        let now_ms = crate::consensus::now_millis();
        let round = 2u64;

        let mut parent = Block::genesis();
        parent.timestamp = now_ms + 3_600_000;
        parent.hash = parent.calculate_hash();
        let mut block = Block::new(1, parent.hash.clone(), vec![]);
        block.timestamp = parent
            .timestamp
            .saturating_add(MIN_BLOCK_INTERVAL_MS)
            .saturating_add(ROUND_TIMEOUT_MS.saturating_mul(u128::from(round)));
        block.producer = Some(address);
        block.nonce = round;

        let error = engine
            .validate_block(&block, &[parent], &state)
            .expect_err("a future-dated parent must not buy an unearned PoA round");
        assert!(
            error.0.contains("claimed before it elapsed"),
            "the PoA refusal must be the wall-clock price of the round, got: {error:?}"
        );
    }
}
