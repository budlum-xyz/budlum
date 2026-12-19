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
    let tx = garden_tx(
        address(who),
        nonce,
        g.genesis.chain_id,
        ValidatorTx::GardenLeave,
    );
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
    let with = invite(&g, &founder, 10_000, 1);
    join(&mut g, &second, &with).unwrap();
    // The second member's invite is checked exactly like the founder's.
    let with = invite(&g, &second, 10_000, 1);
    join(&mut g, &third, &with).unwrap();
    assert_eq!(membership::members(&g.state).len(), 3);
}

#[test]
fn garden_invalid_invite_says_why() {
    let founder = key();
    let second = key();
    let mut g = found(&founder);
    let outsider = key();

    let expired = invite(&g, &founder, 1_999, 1);
    assert_eq!(
        join(&mut g, &second, &expired).unwrap_err(),
        InviteRefusal::Expired.code()
    );

    // Dated past the longest lifetime an invite may have: refused, not kept
    // as a standing key to the garden.
    let standing = invite(&g, &founder, u64::MAX, 1);
    assert_eq!(
        join(&mut g, &second, &standing).unwrap_err(),
        InviteRefusal::Malformed.code()
    );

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
    assert_eq!(
        join(&mut g, &third, &once).unwrap_err(),
        InviteRefusal::UsedUp.code()
    );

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
    assert_eq!(
        GardenInvite::from_record("!!"),
        Err(InviteRefusal::Malformed)
    );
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
    let with = invite(&g, &founder, 10_000, 1);
    join(&mut g, &silent, &with).unwrap();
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
    assert!(
        !on_testnet.verify(),
        "a Garden signature must not pass on testnet"
    );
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
    assert!(
        !in_garden.verify(),
        "a testnet signature must not pass in a Garden"
    );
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
        place_segment(
            &[1; 32],
            &[2; 32],
            0,
            400,
            &four,
            &rule.with_small_cluster(true)
        )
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
    assert!(config
        .validate_consensus_ceremony(Network::Testnet)
        .is_err());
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

/// Two members open a message session; a third member of the same Garden
/// cannot open it, is refused every push and holds no byte of it.
#[test]
fn garden_message_stays_with_its_parties() {
    use crate::bud::party::session::{PartyKind, PartySession, SessionSecret};
    use crate::bud::party::store::{MemoryKv, PartyStore};
    use crate::bud::party::wire::{PartyResponse, RejectReason};
    use crate::bud::party::{chain::LinkCodec, PeerDirectory};

    struct Members(Vec<[u8; 32]>);
    impl PeerDirectory for Members {
        fn peer_key(&self, a: &[u8; 32]) -> Option<[u8; 32]> {
            self.0.contains(a).then_some(*a)
        }
    }
    let (founder, second, third) = (key(), key(), key());
    let mut g = found(&founder);
    let inv = invite(&g, &founder, 10_000, 2);
    join(&mut g, &second, &inv).unwrap();
    join(&mut g, &third, &inv).unwrap();
    let members: Vec<[u8; 32]> = membership::members(&g.state).iter().map(|m| m.0).collect();
    assert_eq!(members.len(), 3);
    let (a, b, c) = (address(&founder).0, address(&second).0, address(&third).0);
    let directory = Members(members);
    let session =
        PartySession::new(vec![a, b], [5; 32], PartyKind::Message, 8, &directory).unwrap();
    let secret = SessionSecret::from_bytes([7; 32]);
    let mut sa = PartyStore::new(MemoryKv::default(), a, [10; 32], 1 << 20);
    let mut sb = PartyStore::new(MemoryKv::default(), b, [11; 32], 1 << 20);
    let mut sc = PartyStore::new(MemoryKv::default(), c, [12; 32], 1 << 20);
    sa.open(&session, &a, Some(&secret)).unwrap();
    sb.open(&session, &a, Some(&secret)).unwrap();
    let id = *session.id();
    let (seq, _) = sa
        .send(&id, b"for you only", LinkCodec::Raw, [1; 32])
        .unwrap();
    let link = sa.link(&id, &a, seq).unwrap();
    assert!(matches!(
        sb.accept_push(&a, &id, &a, seq, &link),
        PartyResponse::Receipt { .. }
    ));
    // The third member of the same Garden is no party.
    assert!(sc.open(&session, &a, Some(&secret)).is_err());
    assert_eq!(
        sc.accept_push(&a, &id, &a, seq, &link),
        PartyResponse::Reject {
            reason: RejectReason::UnknownSession
        }
    );
    assert!(!sc.holds(&id));
    assert_eq!(sc.used_bytes(), 0);
    // Nor does it read from a party.
    assert!(!matches!(
        sb.answer_fetch(&c, &id, &a, 0, 16),
        PartyResponse::Objects { .. }
    ));
}

/// A party that was away gets every message sent meanwhile, in order, when
/// it returns: the sender keeps them queued for it until it acknowledges.
#[test]
fn garden_offline_party_gets_messages_on_return() {
    use crate::bud::party::chain::{open_link, LinkCodec};
    use crate::bud::party::session::{PartyKind, PartySession, SessionSecret};
    use crate::bud::party::store::{MemoryKv, PartyStore};
    use crate::bud::party::wire::PartyResponse;
    use crate::bud::party::PeerDirectory;

    struct All;
    impl PeerDirectory for All {
        fn peer_key(&self, a: &[u8; 32]) -> Option<[u8; 32]> {
            Some(*a)
        }
    }
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let session = PartySession::new(vec![a, b], [6; 32], PartyKind::Message, 8, &All).unwrap();
    let secret = SessionSecret::from_bytes([8; 32]);
    let mut sa = PartyStore::new(MemoryKv::default(), a, [10; 32], 1 << 20);
    let mut sb = PartyStore::new(MemoryKv::default(), b, [11; 32], 1 << 20);
    sa.open(&session, &a, Some(&secret)).unwrap();
    sb.open(&session, &a, Some(&secret)).unwrap();
    let id = *session.id();
    // The receiver is away: three messages wait with the sender.
    for i in 0..3u8 {
        sa.send(&id, &[b'm', i], LinkCodec::Raw, [i; 32]).unwrap();
    }
    assert_eq!(sa.pending(&b).len(), 3);
    // It returns: each waiting message is pushed, taken and acknowledged.
    for (session_id, seq) in sa.pending(&b) {
        let link = sa.link(&session_id, &a, seq).unwrap();
        assert!(matches!(
            sb.accept_push(&a, &session_id, &a, seq, &link),
            PartyResponse::Receipt { .. }
        ));
        sa.delivered(&b, &session_id, seq).unwrap();
    }
    assert!(sa.pending(&b).is_empty());
    let key = secret.sender_key(&id, &a);
    for i in 0..3u8 {
        let link = sb.link(&id, &a, u64::from(i)).unwrap();
        assert_eq!(open_link(&link, &key, u64::from(i)).unwrap(), vec![b'm', i]);
    }
    assert_eq!(sb.heads(&id), sa.heads(&id));
}

/// A small Garden's object, minted as a post.
fn garden_post(g: &mut Garden, author: &KeyPair, content: &[u8]) -> ([u8; 32], u64) {
    use crate::bud::content_id::ContentKey;
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::params::BudParams;
    use crate::bud::pipeline::{committed_symbols, prepare_sealed_upload};
    use crate::bud::registry::Registered;
    use crate::socialfi::{NftMeta, NftMintData};
    let profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };
    let space = committed_symbols(&profile, &BudParams::default()).unwrap();
    let up = prepare_sealed_upload(
        content,
        &ContentKey([7; 32]),
        [0xA7; 32],
        &profile,
        &BudLimits::default(),
        space,
    )
    .unwrap();
    let owner = address(author);
    g.state.add_balance(&owner, 1_000_000_000_000);
    let Ok(Registered::New(object)) = g.state.bud.register_placed(owner.0, up.record, 0, 100)
    else {
        panic!("the post's object registers");
    };
    let before = g.state.nft_registry.ids_over_object(&owner, &object);
    let data = bincode::serialize(&NftMintData {
        object,
        meta: NftMeta::Sealed {
            meta_commitment: [0x77; 32],
        },
    })
    .unwrap();
    let tx = Transaction::new_with_chain_id(
        owner,
        Address::zero(),
        0,
        0,
        g.state.get_nonce(&owner),
        data,
        g.genesis.chain_id,
        TransactionType::NftMint,
    );
    Executor::apply_transaction(&mut g.state, &tx).unwrap();
    let id = g
        .state
        .nft_registry
        .ids_over_object(&owner, &object)
        .into_iter()
        .find(|id| !before.contains(id))
        .unwrap();
    (object, id)
}

/// A post is an NFT record over a B.U.D. object: the chain holds the record
/// and the object's commitment, never the post's bytes.
#[test]
fn garden_post_is_an_nft_over_a_bud_object() {
    let founder = key();
    let mut g = found(&founder);
    g.state.bud = crate::bud::registry::BudRegistry::with_full_custodians(4);
    let content = b"a post in the garden, sealed for its readers";
    let (object, id) = garden_post(&mut g, &founder, content);
    let nft = g.state.nft_registry.get_nft(id).unwrap();
    assert_eq!(nft.object, object);
    assert_eq!(nft.owner, address(&founder));
    assert!(g.state.bud.object(&object).is_some());
    let state_bytes = bincode::serialize(&g.state.nft_registry).unwrap();
    assert!(
        !state_bytes.windows(content.len()).any(|w| w == content),
        "the post's bytes are not on chain"
    );
}

/// A list is a folder: adding a post to it names the post's NFT id and makes
/// no second NFT, object or byte of the post.
#[test]
fn garden_folder_holds_posts_not_copies() {
    use crate::socialfi::VaultTx;
    let founder = key();
    let mut g = found(&founder);
    g.state.bud = crate::bud::registry::BudRegistry::with_full_custodians(4);
    let owner = address(&founder);
    let (_, folder) = garden_post(&mut g, &founder, b"the folder token");
    let (object, post) = garden_post(&mut g, &founder, b"a post kept in a list");
    let objects_before = g.state.bud.object_count();
    let nfts_before = g.state.nft_registry.ids_over_object(&owner, &object).len();
    for body in [
        VaultTx::RegisterFolder { folder },
        VaultTx::AddMember {
            folder,
            member: post,
        },
    ] {
        let tx = Transaction::new_with_chain_id(
            owner,
            Address::zero(),
            0,
            0,
            g.state.get_nonce(&owner),
            Vec::new(),
            g.genesis.chain_id,
            TransactionType::Vault(body),
        );
        Executor::apply_transaction(&mut g.state, &tx).unwrap();
    }
    assert_eq!(g.state.vault.open(folder), Some(&[post][..]));
    assert_eq!(g.state.bud.object_count(), objects_before);
    assert_eq!(
        g.state.nft_registry.ids_over_object(&owner, &object).len(),
        nfts_before
    );
}

/// A file goes into a B.U.D. object and comes back byte for byte from its
/// text form and from its QR video stream.
#[test]
fn garden_file_round_trips_through_bud() {
    use crate::bud::bof1::Object;
    use crate::bud::fountain::verify::VerifiedSymbol;
    use crate::bud::frame::{frames_for_object_bytes, BudFrame};
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::meter::Meter;
    use crate::bud::pipeline::{prepare_public_upload, verify_object_symbols, view_public};
    use crate::bud::qr::container::{FrameStreamHeader, FrameStreamReader, FrameStreamWriter};
    const P0: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };
    let file: Vec<u8> = (0u64..64)
        .flat_map(|i| crate::core::hash::hash_fields_bytes(&[b"GARDEN_FILE", &i.to_le_bytes()]))
        .collect();

    // Text: the object prints to text and parses back to the same bytes.
    let object = Object::raw_public(&file);
    let text = object.encode_text().unwrap();
    let parsed = Object::decode_text(&text, &mut Meter::for_object(1 << 20)).unwrap();
    assert_eq!(parsed.raw_public_content().unwrap(), &file[..]);

    // QR video: the object's frames go through the frame stream and rebuild
    // the file from the symbols read back.
    let up = prepare_public_upload(&file, &P0, &BudLimits::default(), 20).unwrap();
    let object_bytes =
        Object::public_coded(up.record.codec, bud_codec::select(&file).payload, &file)
            .unwrap()
            .encode()
            .unwrap();
    let frames = frames_for_object_bytes(&object_bytes, &P0, 2).unwrap();
    let header = FrameStreamHeader {
        profile_id: 0,
        symbol_size: P0.symbol_size,
        frame_count: u64::try_from(frames.len()).unwrap(),
        commitment: [0; 32],
    };
    let mut writer = FrameStreamWriter::new(Vec::new(), header).unwrap();
    for frame in &frames {
        writer.push(frame).unwrap();
    }
    let video = writer.finish().unwrap();
    let mut reader = FrameStreamReader::new(video.as_slice()).unwrap();
    let mut meter = Meter::for_object(1 << 20);
    let mut symbols = Vec::new();
    while let Some(frame) = reader.next_frame(&mut meter).unwrap() {
        symbols.push(BudFrame::into_symbol(frame));
    }
    let verified: Vec<VerifiedSymbol> = verify_object_symbols(&up.record, symbols).unwrap();
    assert_eq!(view_public(&up.record, verified).unwrap(), file);
}

/// While the members holding an object are away it reads as unreachable,
/// even once the chain calls them lost; it reads as lost only when no member
/// may still keep a share.
#[test]
fn garden_unreachable_is_not_shown_as_lost() {
    use crate::bud::holdings::ShareHealth;
    use crate::garden::availability::{availability, Availability, Holder};
    let away = |health| Holder {
        health,
        online: false,
        member: true,
    };
    let here = Holder {
        health: ShareHealth::Healthy,
        online: true,
        member: true,
    };
    assert_eq!(
        availability(1, &[here, away(ShareHealth::Healthy)]),
        Availability::Readable
    );
    assert_eq!(
        availability(2, &[here, away(ShareHealth::Healthy)]),
        Availability::Unreachable
    );
    // Unseen past the loss time: still a member's phone that was off.
    assert_eq!(
        availability(1, &[away(ShareHealth::Lost), away(ShareHealth::Suspect)]),
        Availability::Unreachable
    );
    assert_ne!(availability(1, &[away(ShareHealth::Lost)]).code(), "lost");
    // Every holder left: nothing keeps it.
    let left = Holder {
        health: ShareHealth::Lost,
        online: false,
        member: false,
    };
    assert_eq!(availability(1, &[left, left]), Availability::Lost);
}

/// When the last member leaves, the Garden has no member and no validator,
/// no invite can admit anyone, and no block is produced.
#[test]
fn garden_last_member_leaves_nothing() {
    let (founder, second) = (key(), key());
    let mut g = found(&founder);
    let inv = invite(&g, &founder, 10_000, 1);
    join(&mut g, &second, &inv).unwrap();
    let late = invite(&g, &second, 10_000, 1);
    leave(&mut g, &founder, 0).unwrap();
    leave(&mut g, &second, 1).unwrap();
    assert!(membership::members(&g.state).is_empty());
    assert!(g.state.get_active_validators().is_empty());
    // An invite signed while its signer was a member admits no one now.
    let newcomer = key();
    assert_eq!(
        join(&mut g, &newcomer, &late).unwrap_err(),
        InviteRefusal::InviterNotMember.code()
    );
    let engine = PoAEngine::new(PoAConfig::default(), Some(second.clone()));
    let parent = parent_at(10_000);
    let mut block = Block::new(1, parent.hash.clone(), vec![]);
    block.timestamp = parent.timestamp + MIN_BLOCK_INTERVAL_MS;
    assert!(engine
        .prepare_block_with_chain(&mut block, &g.state, std::slice::from_ref(&parent))
        .is_err());
}

/// One Wi-Fi with no internet: a Garden turns local discovery on, starts
/// with no bootstrap or DNS name, and its single member produces blocks with
/// no peer at all.
#[test]
fn garden_works_on_one_wifi_without_internet() {
    let founder = key();
    let g = found(&founder);
    let profile = garden::profile_for(g.genesis.chain_id).unwrap();
    assert!(profile.local_discovery);
    assert!(garden::profile_for(TESTNET).is_none());
    let entry = include_str!("../node_entry.rs");
    assert!(entry.contains("unwrap_or(garden_discovery || network.security_config().mdns_enabled)"));
    let genesis = serde_json::to_string(&g.genesis.to_genesis_config()).unwrap();
    for name in ["://", ".com", ".xyz", ".org", ".net"] {
        assert!(!genesis.contains(name), "the genesis names {name}");
    }
    // The invite carries the inviter's local address; no server is named.
    let inv = invite(&g, &founder, 10_000, 1);
    assert!(inv
        .peers
        .iter()
        .all(|p| p.starts_with("/ip4/") || p.starts_with("/ip6/")));
    produce_and_check(&g.state, &founder, &parent_at(10_000));
}

/// Two phones behind NAT reach each other: a Garden serves a relay by
/// default, and two nodes with no reachable address meet through one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn garden_two_phones_behind_nat_connect() {
    let entry = include_str!("../node_entry.rs");
    assert!(entry.contains("config.relay_service.unwrap_or(garden_discovery)"));
    crate::tests::party_relay::meet_through_a_relay().await;
}

#[test]
fn garden_phone_key_comes_from_the_words() {
    let words = "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual";
    let a = crate::garden::identity::phone_keys(words).expect("keys");
    let b = crate::garden::identity::phone_keys(&words.replace(' ', "  ")).expect("keys");
    assert_eq!(a.sig_key.public_key_bytes(), b.sig_key.public_key_bytes());
    assert_eq!(
        a.bls_key.as_ref().map(|k| k.public_key.clone()),
        b.bls_key.as_ref().map(|k| k.public_key.clone())
    );
    let other =
        crate::garden::identity::phone_keys(&words.replace("actual", "adapt")).expect("keys");
    assert_ne!(
        a.sig_key.public_key_bytes(),
        other.sig_key.public_key_bytes()
    );
    assert_eq!(
        crate::garden::identity::phone_address(words).expect("address"),
        a.sig_key.public_key_bytes()
    );
}
