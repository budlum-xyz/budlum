//! Party records on chain: registered by one party, confirmed by each other
//! party's own transaction, paid by the year into the custody endowment,
//! dropped unconfirmed or at their end, and carrying at most one NFT a party
//! that does not transfer while bound. Every case runs through the executor,
//! so the fee, the validator directory and the NFT registry are the chain's
//! own.

use crate::bud::fees::custody_endowment_account;
use crate::bud::party::chain::PartyHead;
use crate::bud::registry::{party_record_key, Address as BudAddress};
use crate::bud::tx::BudTx;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType};
use crate::execution::executor::Executor;
use crate::socialfi::derive_bud_nft_id;
use crate::socialfi::{NftMeta, NftMintData};
use crate::validators::{ValidatorClass, ValidatorRegistration};

const CHAIN: u64 = 45262;
const FUNDS: u64 = 1_000_000_000_000;

fn addr(i: u8) -> BudAddress {
    [0xA0 + i; 32]
}

fn account(i: u8) -> Address {
    Address(addr(i))
}

/// A state whose validator directory holds `validators`; every account in
/// `funded` holds funds.
fn state_with(validators: &[u8], funded: &[u8]) -> AccountState {
    let mut state = AccountState::new();
    for &i in validators {
        let reg = ValidatorRegistration {
            owner: account(i),
            class: ValidatorClass::Full,
            operator_key: vec![i; 64],
            bls_key: vec![i; crate::validators::BLS_KEY_LEN],
            bls_pop: vec![i; crate::validators::BLS_POP_LEN],
            seat: None,
            custody_quota_bytes: 0,
            relay_offer: None,
            gateway_offer: None,
            peer_id: [i; 32],
        };
        state
            .validator_directory
            .register(&reg, 100_000, 1, 0)
            .unwrap();
    }
    for &i in validators.iter().chain(funded) {
        state.add_balance(&account(i), FUNDS);
    }
    state
}

fn send(
    state: &mut AccountState,
    from: u8,
    tx_type: TransactionType,
    data: Vec<u8>,
) -> Result<(), String> {
    let tx = Transaction::new_with_chain_id(
        account(from),
        Address::zero(),
        0,
        0,
        state.get_nonce(&account(from)),
        data,
        CHAIN,
        tx_type,
    );
    Executor::apply_transaction(state, &tx)
}

fn bud(state: &mut AccountState, from: u8, tx: BudTx) -> Result<(), String> {
    send(state, from, TransactionType::Bud(Box::new(tx)), Vec::new())
}

fn heads(n: u8) -> Vec<PartyHead> {
    (0..n)
        .map(|i| PartyHead {
            head: [0x50 + i; 32],
            objects: 3,
            bytes: 900,
        })
        .collect()
}

/// Party `registrar` registers the record of `parties`; its key.
fn register(
    state: &mut AccountState,
    registrar: u8,
    parties: &[u8],
    lifetime_epochs: u64,
) -> Result<[u8; 32], String> {
    let parties: Vec<BudAddress> = parties.iter().map(|&i| addr(i)).collect();
    let heads = heads(u8::try_from(parties.len()).unwrap());
    let key = party_record_key(&[0x33; 32], &parties, &heads);
    bud(
        state,
        registrar,
        BudTx::RegisterPartyRecord {
            session_id: [0x33; 32],
            parties,
            heads,
            lifetime_epochs,
        },
    )?;
    Ok(key)
}

fn confirm(state: &mut AccountState, party: u8, record: [u8; 32]) -> Result<(), String> {
    bud(state, party, BudTx::ConfirmPartyRecord { record })
}

/// Party `party` mints an NFT over `record`; its NFT registry id.
fn mint(state: &mut AccountState, party: u8, record: [u8; 32]) -> Result<u64, String> {
    let before = state.nft_registry.ids_over_object(&account(party), &record);
    let data = bincode::serialize(&NftMintData {
        object: record,
        meta: NftMeta::Sealed {
            meta_commitment: [0x77; 32],
        },
    })
    .unwrap();
    send(state, party, TransactionType::NftMint, data)?;
    state
        .nft_registry
        .ids_over_object(&account(party), &record)
        .into_iter()
        .find(|id| !before.contains(id))
        .ok_or_else(|| "no new NFT".to_string())
}

fn bind(state: &mut AccountState, party: u8, id: u64, record: [u8; 32]) -> Result<(), String> {
    bud(
        state,
        party,
        BudTx::BindPartyNft {
            nft: derive_bud_nft_id(id),
            record,
        },
    )
}

fn transfer(state: &mut AccountState, from: u8, id: u64, to: u8) -> Result<(), String> {
    let data = bincode::serialize(&(id, account(to))).unwrap();
    send(state, from, TransactionType::NftTransfer, data)
}

/// Run the registry's epoch step at `epoch`.
fn step_to(state: &mut AccountState, epoch: u64) {
    state.epoch_index = epoch;
    let directory = state.bud.directory().clone();
    state.bud.begin_epoch(epoch, [1; 32], [2; 32], directory);
}

/// Two parties registered and confirmed a record; its key.
fn confirmed_pair(state: &mut AccountState, lifetime_epochs: u64) -> [u8; 32] {
    let key = register(state, 1, &[1, 2], lifetime_epochs).unwrap();
    confirm(state, 2, key).unwrap();
    assert!(state.bud.party_record(&key).unwrap().is_confirmed());
    key
}

#[test]
fn a_party_record_is_confirmed_only_by_every_party() {
    let mut state = state_with(&[1, 2, 3], &[4]);
    let endowment = custody_endowment_account();
    let paid_before = state.get_balance(&account(1));
    let endowment_before = state.get_balance(&endowment);
    let pool_before = state.bud.forfeited_security_pool_total();

    let key = register(&mut state, 1, &[1, 2, 3], 10).unwrap();
    // Ten epochs are inside the first year, which costs the minimum fee.
    let fee = state.bud.params().fees.min_fee;
    assert_eq!(
        fee,
        state.bud.params().fees.min_fee,
        "a short record pays one year"
    );
    assert_eq!(state.get_balance(&account(1)), paid_before - fee);
    assert_eq!(state.get_balance(&endowment), endowment_before + fee);
    assert_eq!(state.bud.forfeited_security_pool_total(), pool_before + fee);

    let record = state.bud.party_record(&key).unwrap();
    assert_eq!(
        record.confirmed.len(),
        1,
        "the registrar confirms by registering"
    );
    assert!(!record.is_confirmed());

    // The registrar cannot confirm twice, and a stranger cannot confirm.
    assert!(confirm(&mut state, 1, key).is_err());
    assert!(confirm(&mut state, 4, key).is_err());
    confirm(&mut state, 2, key).unwrap();
    assert!(!state.bud.party_record(&key).unwrap().is_confirmed());
    confirm(&mut state, 3, key).unwrap();
    assert!(state.bud.party_record(&key).unwrap().is_confirmed());

    // The same record cannot be registered twice.
    assert!(register(&mut state, 2, &[1, 2, 3], 10).is_err());
}

#[test]
fn a_record_naming_a_non_validator_is_refused() {
    let mut state = state_with(&[1, 2], &[9]);
    let root = state.bud.state_root();
    let balance = state.get_balance(&account(1));
    let refused = register(&mut state, 1, &[1, 9], 10).unwrap_err();
    assert!(refused.contains("not a validator"), "{refused}");
    // A signer outside the parties, an unsorted list and a missing head are
    // refused too, and no refusal changes the registry or charges a fee.
    assert!(register(&mut state, 9, &[1, 2], 10).is_err());
    let unsorted = bud(
        &mut state,
        1,
        BudTx::RegisterPartyRecord {
            session_id: [0x33; 32],
            parties: vec![addr(2), addr(1)],
            heads: heads(2),
            lifetime_epochs: 10,
        },
    );
    assert!(unsorted.is_err());
    let short = bud(
        &mut state,
        1,
        BudTx::RegisterPartyRecord {
            session_id: [0x33; 32],
            parties: vec![addr(1), addr(2)],
            heads: heads(1),
            lifetime_epochs: 10,
        },
    );
    assert!(short.is_err());
    assert_eq!(state.bud.state_root(), root);
    assert_eq!(state.get_balance(&account(1)), balance);
}

#[test]
fn an_unconfirmed_record_expires() {
    let mut state = state_with(&[1, 2], &[]);
    let waiting = register(&mut state, 1, &[1, 2], 1_000_000).unwrap();
    let pending_until = state.bud.party_record(&waiting).unwrap().pending_until;
    assert_eq!(pending_until, state.bud.params().party_pending_epochs());

    step_to(&mut state, pending_until);
    assert!(
        state.bud.party_record(&waiting).is_some(),
        "the window is still open"
    );
    step_to(&mut state, pending_until + 1);
    assert!(state.bud.party_record(&waiting).is_none());
    assert!(confirm(&mut state, 2, waiting).is_err());

    // A record every party confirmed outlives the same window.
    let confirmed = confirmed_pair(&mut state, 1_000_000);
    let until = state.bud.party_record(&confirmed).unwrap().pending_until;
    step_to(&mut state, until + 1);
    assert!(state.bud.party_record(&confirmed).is_some());
}

#[test]
fn each_party_binds_one_nft_to_a_confirmed_record() {
    let mut state = state_with(&[1, 2, 3], &[4]);
    let key = register(&mut state, 1, &[1, 2], 1_000).unwrap();
    // Before every party confirmed, the record mints no NFT.
    assert!(mint(&mut state, 1, key).is_err());
    confirm(&mut state, 2, key).unwrap();
    // A validator that is not a party mints none either.
    assert!(mint(&mut state, 3, key).is_err());

    let first = mint(&mut state, 1, key).unwrap();
    bind(&mut state, 1, first, key).unwrap();
    assert_eq!(
        state.bud.party_nft(&derive_bud_nft_id(first)),
        Some((key, addr(1)))
    );
    // One NFT a party: the same party's second NFT is refused.
    let second = mint(&mut state, 1, key).unwrap();
    assert!(bind(&mut state, 1, second, key).is_err());
    // Another party cannot bind an NFT it does not own.
    assert!(bind(&mut state, 2, second, key).is_err());
    // The other party binds its own.
    let theirs = mint(&mut state, 2, key).unwrap();
    bind(&mut state, 2, theirs, key).unwrap();
    // A bound NFT binds nowhere else.
    assert!(bind(&mut state, 2, theirs, key).is_err());

    // Leaving takes the party's confirmation and its NFT off the record.
    bud(&mut state, 1, BudTx::LeavePartyRecord { record: key }).unwrap();
    assert!(state.bud.party_nft(&derive_bud_nft_id(first)).is_none());
    // The record every party confirmed outlives its confirmation window for
    // the others: one party cannot take it from them.
    let past = state.bud.params().party_pending_epochs() + 2;
    assert!(past < 1_000);
    step_to(&mut state, past);
    assert_eq!(
        state.bud.party_nft(&derive_bud_nft_id(theirs)),
        Some((key, addr(2)))
    );
    bud(&mut state, 2, BudTx::LeavePartyRecord { record: key }).unwrap();
    assert!(
        state.bud.party_record(&key).is_none(),
        "no confirmation is left"
    );
    assert!(state.bud.party_nft(&derive_bud_nft_id(theirs)).is_none());
}

/// Naming somebody as a party takes none of its room: only what an account
/// confirmed counts against its limit.
#[test]
fn a_record_written_over_somebody_takes_none_of_its_room() {
    let mut state = state_with(&[1, 2, 3], &[4]);
    let mut params = *state.bud.params();
    params.party.max_records_per_account = 1;
    state.bud.set_params(params);
    register(&mut state, 1, &[1, 2], 1_000).unwrap();
    // The registrar is at its limit, the party it named is not.
    assert!(register(&mut state, 1, &[1, 3], 1_000).is_err());
    let own = register(&mut state, 2, &[2, 3], 1_000).unwrap();
    confirm(&mut state, 3, own).unwrap();
    // Confirming counts as registering does.
    let more = {
        let mut params = *state.bud.params();
        params.party.max_records_per_account = 2;
        state.bud.set_params(params);
        register(&mut state, 1, &[1, 3], 1_000).unwrap()
    };
    params.party.max_records_per_account = 1;
    state.bud.set_params(params);
    let refused = confirm(&mut state, 3, more).unwrap_err();
    assert!(refused.contains("as many records"), "{refused}");
}

#[test]
fn a_party_bound_nft_does_not_transfer() {
    let mut state = state_with(&[1, 2], &[5]);
    let key = confirmed_pair(&mut state, 1_000);
    let id = mint(&mut state, 1, key).unwrap();
    bind(&mut state, 1, id, key).unwrap();

    let refused = transfer(&mut state, 1, id, 5).unwrap_err();
    assert!(refused.contains("PartyBound"), "{refused}");
    assert!(state
        .nft_registry
        .ids_over_object(&account(1), &key)
        .contains(&id));

    // Another party cannot unbind it; its holder can, and then it moves.
    assert!(bud(
        &mut state,
        2,
        BudTx::UnbindPartyNft {
            nft: derive_bud_nft_id(id)
        }
    )
    .is_err());
    bud(
        &mut state,
        1,
        BudTx::UnbindPartyNft {
            nft: derive_bud_nft_id(id),
        },
    )
    .unwrap();
    transfer(&mut state, 1, id, 5).unwrap();
    assert!(state
        .nft_registry
        .ids_over_object(&account(5), &key)
        .contains(&id));
}

#[test]
fn a_record_past_its_lifetime_drops_with_its_bindings() {
    let mut state = state_with(&[1, 2], &[5]);
    let key = confirmed_pair(&mut state, 40);
    let id = mint(&mut state, 1, key).unwrap();
    bind(&mut state, 1, id, key).unwrap();

    // A renewal pays the registration rate and moves the end.
    let end = state.bud.party_record(&key).unwrap().expires_at;
    let balance = state.get_balance(&account(2));
    bud(
        &mut state,
        2,
        BudTx::RenewPartyRecord {
            record: key,
            extra_epochs: 20,
        },
    )
    .unwrap();
    assert_eq!(state.bud.party_record(&key).unwrap().expires_at, end + 20);
    assert_eq!(
        state.get_balance(&account(2)),
        balance - state.bud.params().fees.min_fee
    );

    step_to(&mut state, end + 19);
    assert!(state.bud.party_record(&key).is_some());
    step_to(&mut state, end + 20);
    assert!(state.bud.party_record(&key).is_none());
    assert!(state.bud.party_nft(&derive_bud_nft_id(id)).is_none());
    transfer(&mut state, 1, id, 5).unwrap();
}

/// The party transactions and a reference map as the transaction fuzz
/// target's seeds: each seed decodes to its transaction, so the fuzzer
/// starts from every new door's shape.
#[test]
fn the_party_record_fuzz_seeds_decode_to_their_transactions() {
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::params::BudParams;
    use crate::bud::pipeline::{committed_symbols, prepare_public_upload};

    let profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };
    let space = committed_symbols(&profile, &BudParams::default()).unwrap();
    let record = prepare_public_upload(b"a map seed", &profile, &BudLimits::default(), space)
        .unwrap()
        .record;
    let seeds: Vec<(&str, BudTx)> = vec![
        (
            "register_map",
            BudTx::RegisterMap {
                record,
                bases: vec![[1; 32], [2; 32]],
                parts: vec![1],
                lifetime_epochs: 50,
                gateway: Some([3; 32]),
                max_fee: None,
                ticket: None,
            },
        ),
        (
            "register_party_record",
            BudTx::RegisterPartyRecord {
                session_id: [0x33; 32],
                parties: vec![addr(1), addr(2)],
                heads: heads(2),
                lifetime_epochs: 100,
            },
        ),
        (
            "confirm_party_record",
            BudTx::ConfirmPartyRecord { record: [4; 32] },
        ),
        (
            "bind_party_nft",
            BudTx::BindPartyNft {
                nft: [5; 32],
                record: [4; 32],
            },
        ),
        ("unbind_party_nft", BudTx::UnbindPartyNft { nft: [5; 32] }),
        (
            "renew_party_record",
            BudTx::RenewPartyRecord {
                record: [4; 32],
                extra_epochs: 20,
            },
        ),
        (
            "leave_party_record",
            BudTx::LeavePartyRecord { record: [4; 32] },
        ),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/corpus/transaction_deserialize");
    for (name, tx) in seeds {
        let kind = TransactionType::Bud(Box::new(tx));
        let path = dir.join(format!("seed_bud_{name}"));
        if std::env::var_os("BUD_WRITE_FUZZ_SEEDS").is_some() {
            let mut t = Transaction::new_with_chain_id(
                account(1),
                Address::zero(),
                0,
                1,
                0,
                Vec::new(),
                CHAIN,
                kind.clone(),
            );
            t.timestamp = 0;
            std::fs::write(&path, bincode::serialize(&t).unwrap()).unwrap();
        }
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let decoded: Transaction = bincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded.tx_type, kind, "{name}");
    }
}

/// A sealed object `owner` registered: its key.
fn sealed_object(state: &mut AccountState, owner: u8, content: &[u8]) -> [u8; 32] {
    use crate::bud::content_id::ContentKey;
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::params::BudParams;
    use crate::bud::pipeline::{committed_symbols, prepare_sealed_upload};
    use crate::bud::registry::Registered;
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
        &ContentKey([owner; 32]),
        [0xA7; 32],
        &profile,
        &BudLimits::default(),
        space,
    )
    .unwrap();
    let Ok(Registered::New(key)) = state.bud.register_placed(addr(owner), up.record, 0, 100) else {
        panic!("the object registers");
    };
    key
}

#[test]
fn a_promoted_nft_moves_from_the_record_to_the_object() {
    use crate::bud::lineage::{verify_chain, TransitionKind};
    let mut state = state_with(&[1, 2], &[5]);
    state.bud = crate::bud::registry::BudRegistry::with_full_custodians(4).into();
    let key = confirmed_pair(&mut state, 1_000);
    let id = mint(&mut state, 1, key).unwrap();
    bind(&mut state, 1, id, key).unwrap();
    let nft = derive_bud_nft_id(id);
    let archive = sealed_object(&mut state, 1, b"the session's sealed archive");
    let theirs = sealed_object(&mut state, 2, b"another wallet's object");

    // While bound to the record the NFT binds to no object.
    let bound = bud(
        &mut state,
        1,
        BudTx::BindNft {
            nft,
            object: archive,
        },
    )
    .unwrap_err();
    assert!(bound.contains("PartyBound"), "{bound}");
    bud(&mut state, 1, BudTx::UnbindPartyNft { nft }).unwrap();
    // It moves only to a sealed object of its holder.
    assert!(bud(
        &mut state,
        1,
        BudTx::BindNft {
            nft,
            object: theirs
        }
    )
    .is_err());
    bud(
        &mut state,
        1,
        BudTx::BindNft {
            nft,
            object: archive,
        },
    )
    .unwrap();

    assert_eq!(state.bud.nft_object(&nft), Some(archive));
    let held = state.nft_registry.get_nft(id).unwrap();
    assert_eq!(held.object, archive);
    let links = state.nft_registry.lineage(id).unwrap().to_vec();
    assert_eq!(links.last().map(|l| l.kind), Some(TransitionKind::Promote));
    assert_eq!(links.first().map(|l| l.new_object), Some(key));
    verify_chain(&links, &held.lineage_head).unwrap();
    // Bound to an object, it transfers like any NFT.
    transfer(&mut state, 1, id, 5).unwrap();
}

/// Party custody is open on the testnet chain: every party transaction
/// passes the launch boundary, the chain's party parameters are the
/// launch ones, and the node serves the party protocol.
#[test]
fn party_custody_is_open_on_testnet() {
    use crate::core::chain_config::Network;
    use crate::execution::executor::check_transaction_features;
    let testnet = Network::Testnet.chain_id().value();
    for tx in [
        BudTx::RegisterPartyRecord {
            session_id: [1; 32],
            parties: vec![addr(1), addr(2)],
            heads: heads(2),
            lifetime_epochs: 10,
        },
        BudTx::ConfirmPartyRecord { record: [2; 32] },
        BudTx::BindPartyNft {
            nft: [3; 32],
            record: [2; 32],
        },
        BudTx::UnbindPartyNft { nft: [3; 32] },
        BudTx::RenewPartyRecord {
            record: [2; 32],
            extra_epochs: 10,
        },
        BudTx::LeavePartyRecord { record: [2; 32] },
    ] {
        let kind = TransactionType::Bud(Box::new(tx));
        assert!(
            check_transaction_features(testnet, &kind).is_ok(),
            "{kind:?}"
        );
    }
    let genesis: serde_json::Value =
        serde_json::from_str(include_str!("../../config/testnet-genesis.json")).unwrap();
    let party = &genesis["bud"]["party"];
    assert_eq!(party["max_parties"], 8);
    assert_eq!(party["max_records_per_account"], 4_096);
    assert_eq!(party["pending_secs"], 86_400);
    assert_eq!(
        crate::bud::party::wire::PARTY_PROTOCOL,
        "/budlum/bud/party/1"
    );
    assert!(crate::network::party::PartyConfig::default()
        .validate()
        .is_ok());
}

/// A party call is a sealed live chain: its first link is an object a testnet
/// node reads from the first block on, and only its sender's key opens it.
#[test]
fn bud_live_is_open_on_testnet() {
    use crate::bud::party::chain::{open_link, seal_link, LinkCodec, PartyHead};
    use crate::bud::party::session::SessionSecret;
    use crate::bud::{bof1::Flags, live::ACTIVATION, meter::Meter, Object};
    assert!(ACTIVATION.is_open_at(0));
    let (secret, id) = (SessionSecret::from_bytes([3; 32]), [1; 32]);
    let key = secret.sender_key(&id, &[4; 32]);
    let origin = PartyHead::origin(&id, &[4; 32]).head;
    let (link, _) = seal_link(b"a word", &key, 0, &origin, [1; 32], LinkCodec::Chosen).unwrap();
    let object = Object::decode(&link, &mut Meter::for_object(link.len() as u64)).unwrap();
    assert_eq!(object.validate_testnet(), Ok(()));
    assert!(object.header.is_sealed() && object.header.flags.has(Flags::LIVE));
    assert_eq!(object.header.prev_object, Some(origin));
    assert_eq!(open_link(&link, &key, 0).unwrap(), b"a word");
    assert!(open_link(&link, &secret.sender_key(&id, &[5; 32]), 0).is_err());
}
