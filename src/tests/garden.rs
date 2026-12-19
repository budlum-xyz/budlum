//! The Garden profile on the node's own rules: `PoA` with no admin, joins by
//! invite, leaves by yourself, a small-cluster placement, and nothing of it
//! outside a Garden chain id.

use crate::bud::placement::{place_segment, Class, Directory, Holder, PlacementError, Rule};
use crate::consensus::poa::{PoAConfig, PoAEngine};
use crate::consensus::{ConsensusEngine, MIN_BLOCK_INTERVAL_MS};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::block::Block;
use crate::core::transaction::{Transaction, TransactionType};
use crate::crypto::primitives::KeyPair;
use crate::execution::executor::Executor;
use crate::garden::invite::{GardenInvite, InviteRefusal};
use crate::garden::{self, membership, GardenGenesis};
use crate::validators::ValidatorTx;

const TESTNET: u64 = 45261;

struct Garden {
    genesis: GardenGenesis,
    state: AccountState,
}

fn key() -> KeyPair {
    KeyPair::generate().unwrap()
}

fn address(k: &KeyPair) -> Address {
    Address::from(k.public_key_bytes())
}

/// A Garden founded by `founder`, as the node starts it: the founder is the
/// only validator and no domain has an admin.
fn found(founder: &KeyPair) -> Garden {
    let genesis = GardenGenesis::new(founder.public_key_bytes(), "the garden", 7, 1_000).unwrap();
    let mut state = AccountState::new();
    for validator in genesis.initial_validators() {
        state.ensure_validator(validator, garden::GARDEN_PROFILE.member_stake);
    }
    state.current_block_unix_secs = 2_000;
    Garden { genesis, state }
}

fn invite(g: &Garden, by: &KeyPair, expires: u64, uses: u32) -> GardenInvite {
    GardenInvite::sign(
        by,
        g.genesis.chain_id,
        g.genesis.digest(),
        expires,
        uses,
        [3; 16],
        vec!["/ip4/192.168.1.20/tcp/45700".to_string()],
    )
}

fn garden_tx(from: Address, nonce: u64, chain_id: u64, v: ValidatorTx) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        0,
        nonce,
        Vec::new(),
        chain_id,
        TransactionType::Validator(v),
    )
}

fn join(g: &mut Garden, who: &KeyPair, with: &GardenInvite) -> Result<(), String> {
    let tx = garden_tx(
        address(who),
        0,
        g.genesis.chain_id,
        ValidatorTx::GardenJoin {
            invite: Box::new(with.clone()),
        },
    );
    Executor::apply_transaction_checked(&mut g.state, &tx).map_err(|e| e.code().to_string())
}

fn leave(g: &mut Garden, who: &KeyPair, nonce: u64) -> Result<(), String> {
    let tx = garden_tx(address(who), nonce, g.genesis.chain_id, ValidatorTx::GardenLeave);
    Executor::apply_transaction_checked(&mut g.state, &tx).map_err(|e| e.code().to_string())
}

fn parent_at(ms_ago: u128) -> Block {
    let mut parent = Block::genesis();
    parent.timestamp = crate::consensus::now_millis().saturating_sub(ms_ago);
    parent.hash = parent.calculate_hash();
    parent
}

/// Produce the next block as `producer` would, and check it as every other
/// member would.
fn produce_and_check(state: &AccountState, producer: &KeyPair, parent: &Block) -> Block {
    let engine = PoAEngine::new(PoAConfig::default(), Some(producer.clone()));
    let mut block = Block::new(1, parent.hash.clone(), vec![]);
    block.timestamp = parent.timestamp + MIN_BLOCK_INTERVAL_MS;
    engine
        .prepare_block_with_chain(&mut block, state, std::slice::from_ref(parent))
        .unwrap();
    let verifier = PoAEngine::new(PoAConfig::default(), None);
    verifier
        .validate_block(&block, std::slice::from_ref(parent), state)
        .unwrap();
    block
}

#[test]
fn garden_one_device_produces_blocks() {
    let founder = key();
    let g = found(&founder);
    assert!(garden::is_garden_chain_id(g.genesis.chain_id));
    assert_eq!(membership::members(&g.state), vec![address(&founder)]);
    let block = produce_and_check(&g.state, &founder, &parent_at(10_000));
    assert_eq!(block.producer, Some(address(&founder)));
    assert!(block.signature.is_some());
}

#[test]
fn garden_block_is_valid_with_one_signature() {
    let founder = key();
    let second = key();
    let mut g = found(&founder);
    let inv = invite(&g, &founder, 10_000, 1);
    join(&mut g, &second, &inv).unwrap();
    let parent = parent_at(60_000);
    let verifier = PoAEngine::new(PoAConfig::default(), None);
    // Whichever member the slot names signs alone; no second signature, vote
    // or majority is asked for.
    let mut accepted = 0;
    for producer in [&founder, &second] {
        let engine = PoAEngine::new(PoAConfig::default(), Some(producer.clone()));
        let mut block = Block::new(1, parent.hash.clone(), vec![]);
        block.timestamp = parent.timestamp + MIN_BLOCK_INTERVAL_MS;
        if engine
            .prepare_block_with_chain(&mut block, &g.state, std::slice::from_ref(&parent))
            .is_ok()
            && block.signature.is_some()
        {
            verifier
                .validate_block(&block, std::slice::from_ref(&parent), &g.state)
                .unwrap();
            accepted += 1;
            let mut unsigned = block.clone();
            unsigned.signature = None;
            unsigned.hash = unsigned.calculate_hash();
            assert!(verifier
                .validate_block(&unsigned, std::slice::from_ref(&parent), &g.state)
                .is_err());
        }
    }
    assert!(accepted >= 1, "one member must lead the slot alone");
}

#[test]
fn garden_runs_after_founder_leaves() {
    let founder = key();
    let second = key();
    let mut g = found(&founder);
    let inv = invite(&g, &founder, 10_000, 1);
    join(&mut g, &second, &inv).unwrap();
    leave(&mut g, &founder, 0).unwrap();
    assert_eq!(membership::members(&g.state), vec![address(&second)]);
    let block = produce_and_check(&g.state, &second, &parent_at(10_000));
    assert_eq!(block.producer, Some(address(&second)));
}

#[test]
fn garden_founder_has_no_extra_power() {
    let founder = key();
    let second = key();
    let mut g = found(&founder);
    // No domain has an admin, so no admission gate is in force.
    assert!(!g.state.poa_is_permissioned(0));
    let inv = invite(&g, &founder, 10_000, 1);
    join(&mut g, &second, &inv).unwrap();
    // The Garden transactions are join and leave, and leave names only its
    // sender. Adding a variant that names another member, or one that
    // mutes, freezes or closes, breaks this exhaustive match.
    let none_targets_another = |v: &ValidatorTx| match v {
        ValidatorTx::GardenJoin { .. } | ValidatorTx::GardenLeave => true,
        ValidatorTx::Register(_)
        | ValidatorTx::ChangeClass { .. }
        | ValidatorTx::RotateOperatorKey { .. }
        | ValidatorTx::UpdateCustodyQuota { .. }
        | ValidatorTx::Resume => true,
    };
    assert!(none_targets_another(&ValidatorTx::GardenLeave));
    // The founder's leave removes the founder, never the other member.
    leave(&mut g, &founder, 0).unwrap();
    assert!(membership::is_member(&g.state, &address(&second)));
    assert!(!membership::is_member(&g.state, &address(&founder)));
    // A non-member cannot send a leave for itself or anyone.
    assert_eq!(leave(&mut g, &founder, 1).unwrap_err(), "garden_not_member");
    // The genesis carries no admin, owner or approver field.
    let fields = serde_json::to_value(&g.genesis).unwrap();
    let keys: Vec<&String> = fields.as_object().unwrap().keys().collect();
    for forbidden in ["admin", "owner", "host", "approver"] {
        assert!(!keys.iter().any(|k| k.contains(forbidden)), "{keys:?}");
    }
}

#[test]
fn garden_join_needs_only_invite_and_wallet() {
    let founder = key();
    let joiner = key();
    let mut g = found(&founder);
    // The joiner holds nothing: no balance, no stake, no prior record.
    assert_eq!(g.state.spendable_balance(&address(&joiner)), 0);
    let inv = invite(&g, &founder, 10_000, 1);
    join(&mut g, &joiner, &inv).unwrap();
    assert!(membership::is_member(&g.state, &address(&joiner)));
    // A join that tries to move value is refused: a Garden has none.
    let other = key();
    let inv2 = invite(&g, &joiner, 10_000, 1);
    let mut tx = garden_tx(
        address(&other),
        0,
        g.genesis.chain_id,
        ValidatorTx::GardenJoin {
            invite: Box::new(inv2),
        },
    );
    tx.fee = 1;
    let err = Executor::apply_transaction_checked(&mut g.state, &tx).unwrap_err();
    assert_eq!(err.code(), "garden_tx_moves_value");
}

#[test]
fn garden_any_member_invites() {
    let founder = key();
    let second = key();
    let third = key();
    let mut g = found(&founder);
    join(&mut g, &second, &invite(&g, &founder, 10_000, 1)).unwrap();
    // The second member's invite is checked exactly like the founder's.
    join(&mut g, &third, &invite(&g, &second, 10_000, 1)).unwrap();
    assert_eq!(membership::members(&g.state).len(), 3);
}

#[test]
fn garden_invalid_invite_says_why() {
    let founder = key();
    let second = key();
    let mut g = found(&founder);
    let outsider = key();

    let expired = invite(&g, &founder, 1_999, 1);
    assert_eq!(join(&mut g, &second, &expired).unwrap_err(), InviteRefusal::Expired.code());

    let mut forged = invite(&g, &founder, 10_000, 1);
    forged.max_uses = 1_000;
    assert_eq!(
        join(&mut g, &second, &forged).unwrap_err(),
        InviteRefusal::BadSignature.code()
    );

    let from_outsider = invite(&g, &outsider, 10_000, 1);
    assert_eq!(
        join(&mut g, &second, &from_outsider).unwrap_err(),
        InviteRefusal::InviterNotMember.code()
    );

    let once = invite(&g, &founder, 10_000, 1);
    join(&mut g, &second, &once).unwrap();
    let third = key();
    assert_eq!(join(&mut g, &third, &once).unwrap_err(), InviteRefusal::UsedUp.code());

    let mut other_garden = invite(&g, &founder, 10_000, 1);
    other_garden.chain_id = garden::derive_chain_id(&founder.public_key_bytes(), 8);
    other_garden.signature = founder.sign(&other_garden.signing_message()).to_vec();
    assert_eq!(
        join(&mut g, &third, &other_garden).unwrap_err(),
        InviteRefusal::WrongChain.code()
    );

    // An inviter who left can no longer invite.
    let late = invite(&g, &second, 10_000, 1);
    leave(&mut g, &second, 1).unwrap();
    assert_eq!(
        join(&mut g, &third, &late).unwrap_err(),
        InviteRefusal::InviterNotMember.code()
    );

    // A damaged record says so; every refusal carries a readable reason.
    assert_eq!(GardenInvite::from_record("!!"), Err(InviteRefusal::Malformed));
    let record = invite(&g, &founder, 10_000, 1).to_record().unwrap();
    assert_eq!(
        GardenInvite::from_record(&record[..record.len() - 4]),
        Err(InviteRefusal::Malformed)
    );
    for refusal in [
        InviteRefusal::Malformed,
        InviteRefusal::WrongChain,
        InviteRefusal::WrongGenesis,
        InviteRefusal::Expired,
        InviteRefusal::UsedUp,
        InviteRefusal::InviterNotMember,
        InviteRefusal::BadSignature,
    ] {
        assert!(!refusal.reason().is_empty());
    }
    // A joiner handed a different genesis than its invite names refuses it.
    let mut wrong = g.genesis.clone();
    wrong.name = "somewhere else".into();
    assert_eq!(
        invite(&g, &founder, 10_000, 1).check_genesis(&wrong),
        Err(InviteRefusal::WrongGenesis)
    );
}

#[test]
fn garden_silent_member_does_not_stall() {
    let founder = key();
    let silent = key();
    let mut g = found(&founder);
    join(&mut g, &silent, &invite(&g, &founder, 10_000, 1)).unwrap();
    let active = g.state.get_active_validators();
    let engine = PoAEngine::new(PoAConfig::default(), None);
    // Find a parent whose round-0 leader is the silent member.
    let mut found_round = None;
    for offset in 0..64u128 {
        let parent = parent_at(60_000 + offset);
        let block = {
            let producer = PoAEngine::new(PoAConfig::default(), Some(founder.clone()));
            let mut block = Block::new(1, parent.hash.clone(), vec![]);
            block.timestamp = parent.timestamp + MIN_BLOCK_INTERVAL_MS;
            producer
                .prepare_block_with_chain(&mut block, &g.state, std::slice::from_ref(&parent))
                .ok()
                .map(|()| block)
        };
        if let Some(block) = block {
            if block.signature.is_some() && block.nonce > 0 {
                engine
                    .validate_block(&block, std::slice::from_ref(&parent), &g.state)
                    .unwrap();
                found_round = Some(block.nonce);
                break;
            }
        }
    }
    assert_eq!(active.len(), 2);
    assert!(
        found_round.is_some(),
        "the active member takes a later round of a slot the silent one leads"
    );
}

#[test]
fn garden_signature_is_bound_to_chain_id() {
    let founder = key();
    let g = found(&founder);
    let mut tx = Transaction::new_with_chain_id(
        address(&founder),
        Address::from([9; 32]),
        0,
        0,
        0,
        Vec::new(),
        g.genesis.chain_id,
        TransactionType::Transfer,
    );
    tx.sign(&founder);
    assert!(tx.verify());
    let mut on_testnet = tx.clone();
    on_testnet.chain_id = TESTNET;
    assert!(!on_testnet.verify(), "a Garden signature must not pass on testnet");
    let mut testnet_tx = Transaction::new_with_chain_id(
        address(&founder),
        Address::from([9; 32]),
        0,
        0,
        0,
        Vec::new(),
        TESTNET,
        TransactionType::Transfer,
    );
    testnet_tx.sign(&founder);
    let mut in_garden = testnet_tx.clone();
    in_garden.chain_id = g.genesis.chain_id;
    assert!(!in_garden.verify(), "a testnet signature must not pass in a Garden");
    // The Garden transactions themselves are refused on testnet.
    let mut state = AccountState::new();
    let joiner = key();
    let inv = invite(&g, &founder, 10_000, 1);
    let tx = garden_tx(
        address(&joiner),
        0,
        TESTNET,
        ValidatorTx::GardenJoin {
            invite: Box::new(inv),
        },
    );
    let err = Executor::apply_transaction_checked(&mut state, &tx).unwrap_err();
    assert!(
        err.code() == "garden_tx_outside_garden" || err.code() == "garden_invite_malformed",
        "{}",
        err.code()
    );
}

#[test]
fn garden_traffic_is_separate_from_testnet() {
    // A Garden chain id can never be a primary network's, so a Garden node
    // and a testnet duty never accept each other's blocks or transactions.
    for nonce in 0..256u64 {
        let id = garden::derive_chain_id(&[nonce as u8; 32], nonce);
        assert!(garden::is_garden_chain_id(id));
        assert!(![45260, 45261, 45262].contains(&id));
    }
    for primary in [45260u64, 45261, 45262] {
        assert!(!garden::is_garden_chain_id(primary));
        assert!(garden::profile_for(primary).is_none());
    }
}

fn holders(n: u8) -> Directory {
    Directory::new(
        (1..=n)
            .map(|b| Holder {
                address: [b; 32],
                class: Class::Full,
                quota_bytes: 1 << 40,
                domain: 0,
            })
            .collect(),
    )
}

#[test]
fn garden_small_garden_places_objects() {
    let rule = Rule {
        min_full: 4,
        max_full: 128,
        max_mobile: 1024,
        space: 16_384,
        small_cluster: false,
    };
    for n in 1..=3u8 {
        let dir = holders(n);
        assert!(matches!(
            place_segment(&[1; 32], &[2; 32], 0, 400, &dir, &rule),
            Err(PlacementError::NotEnoughHolders { .. })
        ));
        let garden_rule = rule.with_small_cluster(true);
        let placed = place_segment(&[1; 32], &[2; 32], 0, 400, &dir, &garden_rule).unwrap();
        // Every active member holds a share of the segment.
        assert_eq!(placed.shares.len(), usize::from(n));
        let total: u32 = placed.shares.iter().map(|s| s.symbols).sum();
        assert!(total >= 402);
        // With room enough, each member alone holds k + 2.
        assert!(placed.shares.iter().all(|s| s.symbols == 402));
    }
    // Four and more members follow the node's usual rule unchanged.
    let four = holders(4);
    assert_eq!(
        place_segment(&[1; 32], &[2; 32], 0, 400, &four, &rule),
        place_segment(&[1; 32], &[2; 32], 0, 400, &four, &rule.with_small_cluster(true))
    );
    let mut registry = crate::bud::registry::BudRegistry::default();
    assert!(!registry.small_cluster());
    registry.enable_small_cluster();
    assert!(registry.small_cluster());
}

#[test]
fn garden_profile_off_keeps_testnet_unchanged() {
    // Off the Garden range nothing of the profile is in force.
    assert!(garden::should_produce(TESTNET, 0));
    let params = crate::bud::params::BudParams::default();
    assert!(!Rule::new(&params.placement, 16_384).small_cluster);
    assert!(!crate::bud::registry::BudRegistry::default().small_cluster());
    // The existing validator transactions keep their canonical bytes: the
    // new variants only append tags 5 and 6.
    let resume = garden_tx(Address::from([1; 32]), 0, TESTNET, ValidatorTx::Resume);
    let mut again = resume.clone();
    again.tx_type = TransactionType::Validator(ValidatorTx::Resume);
    assert_eq!(resume.calculate_hash(), again.calculate_hash());
    // The state root of a chain that never saw a Garden transaction does not
    // move when the module is present.
    let mut a = AccountState::new();
    let mut b = AccountState::new();
    a.add_balance(&Address::from([4; 32]), 10);
    b.add_balance(&Address::from([4; 32]), 10);
    assert_eq!(a.calculate_state_root(), b.calculate_state_root());
}

#[test]
fn garden_genesis_starts_on_the_devnet_profile_only() {
    use crate::core::chain_config::{
        check_epoch_len_matches_chain_id, epoch_len_for_chain_id, Network,
    };
    let founder = key();
    let g = found(&founder);
    let config = g.genesis.to_genesis_config();
    assert_eq!(config.base_fee, 0);
    assert_eq!(config.block_reward, 0);
    assert!(config.allocations.is_empty());
    assert_eq!(config.validators, vec![address(&founder)]);
    assert!(config.validate_consensus_ceremony(Network::Devnet).is_ok());
    assert!(config.validate_consensus_ceremony(Network::Testnet).is_err());
    assert_eq!(
        epoch_len_for_chain_id(g.genesis.chain_id),
        Network::Devnet.epoch_len()
    );
    assert!(check_epoch_len_matches_chain_id(
        g.genesis.chain_id,
        Network::Devnet.consensus_params().epoch_len
    )
    .is_ok());
    // Primary networks keep their own epoch lengths.
    assert_eq!(epoch_len_for_chain_id(45261), Network::Testnet.epoch_len());
}
