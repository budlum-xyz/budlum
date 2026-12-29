//! The B.U.D. storage door end to end: the transaction envelope, the
//! wire codec, the executor and the state root.

use crate::bud::fees::custody_endowment_account;
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::pipeline::{prepare_public_upload, view_public};
use crate::bud::tx::BudTx;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::execution::executor::Executor;
use crate::network::proto_conversions::pb;

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};

fn storage_tx(from: Address, nonce: u64, fee: u64, amount: u64, inner: BudTx) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        amount,
        fee,
        nonce,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        TransactionType::Bud(Box::new(inner)),
    )
}

fn apply(state: &mut AccountState, t: &Transaction) -> Result<(), String> {
    Executor::apply_transaction_checked(state, t).map_err(|e| e.code().to_string())
}

/// Bond `ids` as validators and install them as the custody directory, as
/// genesis does.
fn bond_custodians(state: &mut AccountState, ids: &[u8]) {
    for id in ids {
        state.add_validator(Address::from([*id; 32]), 50_000);
    }
    state.install_bud_directory();
}

/// The symbols a segment commits under the default chain parameters.
fn space() -> u32 {
    crate::bud::pipeline::committed_symbols(&P, &crate::bud::BudParams::default()).unwrap()
}

/// Run the epoch boundary at the seed epoch of what was registered in the
/// current epoch, so its placement is drawn.
fn place(state: &mut AccountState) {
    let epoch = state.epoch_index + state.bud.params().placement.seed_lag_epochs;
    state.step_bud_epoch(epoch);
}

/// Mint a `SocialFi` NFT over the registered object `key`: sealed metadata over
/// a sealed object, public metadata over a public one.
fn mint_bud_nft(state: &mut AccountState, owner: Address, key: [u8; 32]) -> [u8; 32] {
    let content_id = state
        .bud
        .object(&key)
        .expect("registered object")
        .record
        .content_id;
    let meta = if content_id.kind == crate::bud::ContentIdKind::Sealed {
        crate::socialfi::NftMeta::Sealed {
            meta_commitment: [0x4d; 32],
        }
    } else {
        crate::socialfi::NftMeta::Public {
            author_name: None,
            tags: Vec::new(),
        }
    };
    let req = crate::socialfi::NftMint {
        object: key,
        content_id,
        meta,
    };
    let id = state
        .nft_registry
        .mint(owner, req, state.epoch_index)
        .expect("mint nft");
    crate::socialfi::derive_bud_nft_id(id)
}

#[test]
fn a_sealed_object_is_minted_only_by_its_owner() {
    let owner = Address::from([1u8; 32]);
    let stranger = Address::from([2u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&owner, 10_000);
    state.add_balance(&stranger, 10_000);
    bond_custodians(&mut state, &[10, 11, 12, 13]);
    let up = crate::bud::pipeline::prepare_sealed_upload(
        &b"a private letter".repeat(20),
        &crate::bud::content_id::ContentKey([7u8; 32]),
        [8u8; crate::bud::seal::SEAL_SALT_LEN],
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let key = up.record.commitment;
    let register = BudTx::RegisterObject {
        record: up.record,
        lifetime_epochs: 100,
        gateway: None,
        max_fee: None,
        ticket: None,
    };
    apply(&mut state, &storage_tx(owner, 0, 1, 0, register)).unwrap();
    place(&mut state);

    let mint = |from: Address, nonce: u64, object: [u8; 32]| {
        let meta = crate::socialfi::NftMeta::Sealed {
            meta_commitment: [0x4d; 32],
        };
        let data = crate::socialfi::NftMintData { object, meta };
        Transaction::new_with_chain_id(
            from,
            Address::zero(),
            0,
            1,
            nonce,
            bincode::serialize(&data).unwrap(),
            DEFAULT_CHAIN_ID,
            TransactionType::NftMint,
        )
    };
    for (object, code) in [
        ([0xEE; 32], "nft_unknown_object"),
        (key, "nft_sealed_not_owner"),
    ] {
        let refused = apply(&mut state, &mint(stranger, 0, object)).expect_err("refused");
        assert_eq!(refused, code);
    }
    assert!(state.nft_registry.nfts.is_empty());
    apply(&mut state, &mint(owner, 1, key)).expect("the owner mints over their own object");
    assert_eq!(state.nft_registry.nfts.len(), 1);
}

#[test]
fn register_bind_and_view_through_the_executor() {
    let uploader = Address::from([1u8; 32]);
    let holder = Address::from([10u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 10_000);
    state.add_balance(&holder, 1_000);
    bond_custodians(&mut state, &[10, 11, 12, 13]);
    let empty_root = state.calculate_state_root();

    let content = b"stored on the testnet".repeat(20);
    let up = prepare_public_upload(&content, &P, &BudLimits::default(), space()).unwrap();
    let key = up.record.commitment;
    let register = storage_tx(
        uploader,
        0,
        1,
        0,
        BudTx::RegisterObject {
            record: up.record.clone(),
            lifetime_epochs: 100,
            gateway: None,
            max_fee: None,
            ticket: None,
        },
    );

    // The transaction survives the wire codec unchanged.
    let wire = pb::ProtoTransaction::from(&register);
    assert_eq!(
        Transaction::try_from(wire).unwrap().tx_type,
        register.tx_type
    );

    apply(&mut state, &register).unwrap();
    assert!(state.bud.object(&key).is_some());
    assert_ne!(
        state.calculate_state_root(),
        empty_root,
        "the registry is rooted"
    );
    assert_eq!(
        state.get_balance(&uploader),
        8_999,
        "tx fee (1) + min storage fee (1_000) are charged"
    );
    // No gateway is named, so its share stays in the endowment; nothing
    // goes to a general reward pool.
    assert_eq!(
        state.get_balance(&crate::bud::fees::custody_endowment_account()),
        1_000
    );
    assert_eq!(
        state.get_balance(&crate::tokenomics::reward_pool::reward_pool_account()),
        0
    );

    // A holder cannot acknowledge before the placement is drawn.
    assert!(apply(
        &mut state,
        &storage_tx(holder, 0, 1, 0, BudTx::CustodyAck { object: key }),
    )
    .is_err());
    place(&mut state);
    apply(
        &mut state,
        &storage_tx(holder, 0, 1, 0, BudTx::CustodyAck { object: key }),
    )
    .unwrap();
    state.bud.ack_all(&key);
    let bound_nft = mint_bud_nft(&mut state, uploader, key);
    apply(
        &mut state,
        &storage_tx(
            uploader,
            1,
            1,
            0,
            BudTx::BindNft {
                nft: bound_nft,
                object: key,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.bud.refcount(&key), 1);

    // The RPC reads.
    use crate::bud::registry::BudQuery;
    let obj = state.bud.query_json(&BudQuery::Object(key));
    assert_eq!(obj["status"], "live");
    assert_eq!(obj["references"], 1);
    let custody = state.bud.query_json(&BudQuery::Custody([10; 32]));
    assert_eq!(custody["objects"][0]["shares"][0]["acked"], true);
    assert!(state.bud.query_json(&BudQuery::Object([0; 32])).is_null());

    // A viewer rebuilds the content from the holders' symbols.
    let symbols = up.segments.concat().into_iter().filter(|s| s.esi % 4 != 0);
    let verified = crate::bud::pipeline::verify_object_symbols(&up.record, symbols).unwrap();
    assert_eq!(view_public(&up.record, verified).unwrap(), content);
}

#[test]
fn the_door_refuses_value_and_bad_steps_without_writing() {
    let from = Address::from([2u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&from, 1_000);
    let root = state.calculate_state_root();
    let burn = BudTx::BurnReference { nft: [9; 32] };
    assert_eq!(
        apply(&mut state, &storage_tx(from, 0, 1, 5, burn.clone())),
        Err("bud_amount_nonzero".to_string())
    );
    assert_eq!(
        apply(&mut state, &storage_tx(from, 0, 1, 0, burn)),
        Err("bud_refused".to_string())
    );
    assert_eq!(state.calculate_state_root(), root);
    assert_eq!(state.get_balance(&from), 1_000);
}

#[test]
fn the_epoch_boundary_expires_and_audits() {
    let uploader = Address::from([3u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 10_000);
    bond_custodians(&mut state, &[11, 12, 13, 14]);
    let up = prepare_public_upload(b"short lease", &P, &BudLimits::default(), space()).unwrap();
    let key = up.record.commitment;
    let t = storage_tx(
        uploader,
        0,
        1,
        0,
        BudTx::RegisterObject {
            record: up.record,
            lifetime_epochs: 5,
            gateway: None,
            max_fee: None,
            ticket: None,
        },
    );
    apply(&mut state, &t).unwrap();
    let start = state.epoch_index;
    // The placement is drawn at the boundary into the seed epoch, from the
    // directory the validator set builds there.
    for _ in 0..3 {
        assert!(state.bud.object(&key).unwrap().custody.placement.is_none());
        state.advance_epoch(0, DEFAULT_CHAIN_ID);
    }
    assert!(state.bud.object(&key).unwrap().custody.placement.is_some());
    // Confirm custody from every holder so the expired object earns a deletion tombstone.
    for id in [11u8, 12, 13, 14] {
        let holder = Address::from([id; 32]);
        state.add_balance(&holder, 1_000);
        apply(
            &mut state,
            &storage_tx(holder, 0, 1, 0, BudTx::CustodyAck { object: key }),
        )
        .unwrap();
    }
    assert!(state.bud.object(&key).unwrap().custody_stands());
    for _ in 0..3 {
        state.advance_epoch(0, DEFAULT_CHAIN_ID);
    }
    assert!(state.epoch_index > start + 5);
    assert!(
        state.bud.object(&key).is_none(),
        "the unpaid object expired"
    );
    assert!(state.bud.tombstone(&key).is_some());
}

#[test]
fn closed_codecs_refuse_on_testnet() {
    use crate::core::chain_config::Network;

    let uploader = Address::from([4u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 1_000);
    bond_custodians(&mut state, &[10, 11, 12, 13]);
    let root = state.calculate_state_root();
    let content = b"closed codecs carry no content".repeat(20);
    let up = prepare_public_upload(&content, &P, &BudLimits::default(), space()).unwrap();
    // Closed (9, 13), reserved (23) and unregistered (99) codec ids are
    // refused with CodecNotOpen.
    for closed in [9u16, 13, 23, 99] {
        let mut record = up.record.clone();
        record.codec = closed;
        let tx = Transaction::new_with_chain_id(
            uploader,
            Address::zero(),
            0,
            1,
            0,
            Vec::new(),
            Network::Testnet.chain_id().value(),
            TransactionType::Bud(Box::new(BudTx::RegisterObject {
                record,
                lifetime_epochs: 100,
                gateway: None,
                max_fee: None,
                ticket: None,
            })),
        );
        let err = Executor::apply_transaction(&mut state, &tx)
            .expect_err("a closed codec must not register");
        assert!(
            err.contains("CodecNotOpen"),
            "id {closed} refused for the wrong reason: {err}"
        );
    }
    assert_eq!(
        state.calculate_state_root(),
        root,
        "a refusal writes nothing"
    );
    assert_eq!(state.get_balance(&uploader), 1_000, "no fee, no write");
    assert_eq!(state.get_nonce(&uploader), 0);
}

#[test]
fn endowment_settles_custody_rewards_and_renewal_across_epochs() {
    use crate::bud::registry::BudQuery;

    let uploader = Address::from([21u8; 32]);
    let confirmed_holder = Address::from([30u8; 32]);
    let unconfirmed_holder = Address::from([31u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 10_000);
    state.add_balance(&confirmed_holder, 1_000);
    bond_custodians(&mut state, &[30, 31, 32, 33]);

    let up = prepare_public_upload(
        b"endowment-priced payload",
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let key = up.record.commitment;

    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: up.record,
                lifetime_epochs: 10,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();

    // No gateway served the upload, so the whole minimum fee (1,000 base
    // units) is the object's.
    let obj = state.bud.query_json(&BudQuery::Object(key));
    assert_eq!(obj["endowment"]["total_deposited"], 1_000);
    assert_eq!(obj["endowment"]["gateway_paid"], 0);

    // Only holder 30 acknowledges its share; the others remain pending.
    place(&mut state);
    apply(
        &mut state,
        &storage_tx(confirmed_holder, 0, 1, 0, BudTx::CustodyAck { object: key }),
    )
    .unwrap();

    // The boundary pays out of the endowment account what the epoch unlocked:
    // the confirmed holder its part, the security pool the rest.
    let pool = crate::tokenomics::reward_pool::reward_pool_account();
    let accounts = [
        confirmed_holder,
        unconfirmed_holder,
        pool,
        custody_endowment_account(),
    ];
    let before = accounts.map(|a| state.get_balance(&a));
    let unlocked =
        |state: &AccountState| state.bud.object(&key).unwrap().endowment.remaining_balance;
    let held = unlocked(&state);
    assert_eq!(
        before[3], held,
        "the account holds what the object has left"
    );
    state.advance_epoch(0, DEFAULT_CHAIN_ID);
    let [confirmed, unconfirmed, pooled, endowment] = accounts.map(|a| state.get_balance(&a));
    assert!(confirmed > before[0]);
    assert_eq!(unconfirmed, before[1]);
    assert!(pooled > before[2]);
    let paid = (confirmed - before[0]) + (pooled - before[2]);
    assert_eq!(endowment, before[3] - paid);
    assert_eq!(endowment, unlocked(&state));
    assert_eq!(state.bud.validator_custody_credit(&[30; 32]), 0);
    assert_eq!(state.bud.forfeited_security_pool_total(), 0);

    // Renewing adds another 1,000 base units to the object's Custody Endowment.
    apply(
        &mut state,
        &storage_tx(
            uploader,
            1,
            1,
            0,
            BudTx::RenewObject {
                object: key,
                extra_epochs: 10,
                max_fee: None,
            },
        ),
    )
    .unwrap();
    let obj_after = state.bud.query_json(&BudQuery::Object(key));
    assert_eq!(obj_after["endowment"]["total_deposited"], 2_000);
    assert_eq!(obj_after["endowment"]["gateway_paid"], 0);
}

/// Every atom a storage fee paid leaves the endowment account by the end of
/// the object's life: to its holders, to the gateway that served it, and the
/// rest to the security pool. A holder that cannot be paid stays owed. All of
/// it used to stay in an account nobody holds the key of.
#[test]
fn a_storage_fee_is_all_paid_out_by_the_end_of_the_objects_life() {
    let uploader = Address::from([21u8; 32]);
    let gateway = Address::from([22u8; 32]);
    let holders = [30u8, 31, 32, 33].map(|id| Address::from([id; 32]));
    let pool = crate::tokenomics::reward_pool::reward_pool_account();
    let endowment = custody_endowment_account();
    for named in [None, Some([22u8; 32]), Some([21u8; 32])] {
        let mut state = AccountState::new();
        state.add_balance(&uploader, 10_000);
        bond_custodians(&mut state, &[30, 31, 32, 33]);
        let up = prepare_public_upload(b"paid for", &P, &BudLimits::default(), space()).unwrap();
        let key = up.record.commitment;
        let register = BudTx::RegisterObject {
            record: up.record,
            lifetime_epochs: 10,
            gateway: named,
            max_fee: None,
            ticket: None,
        };
        apply(&mut state, &storage_tx(uploader, 0, 1, 0, register)).unwrap();
        let fee = 10_000 - 1 - state.get_balance(&uploader);
        let gateway_share = if named == Some([22; 32]) { fee / 20 } else { 0 };
        assert_eq!(state.get_balance(&gateway), gateway_share);
        assert_eq!(state.get_balance(&endowment), fee - gateway_share);
        place(&mut state);
        state.bud.ack_all(&key);

        // A full account cannot take its reward: it stays owed.
        let full = holders[0];
        let own = state.get_balance(&full);
        state.get_or_create(&full).balance = u64::MAX;
        state.advance_epoch(0, DEFAULT_CHAIN_ID);
        let owed = state.bud.validator_custody_credit(full.as_bytes());
        assert_eq!(state.get_balance(&full), u64::MAX);
        let left = state.bud.object(&key).unwrap().endowment.remaining_balance;
        assert_eq!(state.get_balance(&endowment), left + owed);
        state.get_or_create(&full).balance = own;

        let before = holders.map(|h| state.get_balance(&h));
        for epoch in 0..20 {
            state.advance_epoch(0, DEFAULT_CHAIN_ID);
            let left = state
                .bud
                .object(&key)
                .map_or(0, |o| o.endowment.remaining_balance);
            assert_eq!(state.get_balance(&endowment), left, "boundary {epoch}");
        }
        assert!(state.bud.object(&key).is_none(), "its lifetime ended");
        assert_eq!(state.get_balance(&endowment), 0);
        assert!(state.get_balance(&pool) > 0);
        let gained = |at: usize| state.get_balance(&holders[at]) - before[at];
        assert!((0..4).any(|at| gained(at) > 0), "the holders were paid");
        assert!(gained(0) >= owed);
    }
}

#[test]
fn bud_sealed_grant_issue_revoke_and_not_served() {
    use crate::bud::grants::{
        build_grant, check_capsule, compute_grant_tag, Capsule, GrantPolicy, GrantTerms,
        GRANT_ROW_BYTES,
    };
    use crate::bud::keys::{derive_grant_revoke_secret, derive_object_content_key};
    use crate::bud::pipeline::{prepare_sealed_upload, view_sealed};
    use crate::bud::registry::BudQuery;
    use crate::crypto::hpke::HpkeKeyPair;

    let owner = Address::from([41u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&owner, 50_000);
    bond_custodians(&mut state, &[50, 51, 52, 53]);

    let owner_secret = [0x91u8; 32];
    let content_key = derive_object_content_key(&owner_secret, 1);
    let plaintext = b"confidential sealed post shared via unlinkable X-Wing grant";
    let up = prepare_sealed_upload(
        plaintext,
        &content_key,
        [0x77; 32],
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let obj_commitment = up.record.commitment;

    apply(
        &mut state,
        &storage_tx(
            owner,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: up.record.clone(),
                lifetime_epochs: 20,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();

    let nft_id = mint_bud_nft(&mut state, owner, obj_commitment);
    apply(
        &mut state,
        &storage_tx(
            owner,
            1,
            1,
            0,
            BudTx::BindNft {
                nft: nft_id,
                object: obj_commitment,
            },
        ),
    )
    .unwrap();

    // Build an unlinkable view grant sealed to the grantee's X-Wing (0x647a) key.
    let grantee_hpke = HpkeKeyPair::from_seed(&[0xB3u8; 32]).unwrap();
    let grant_nonce = [0x33; 32];
    let grant_tag = compute_grant_tag(&nft_id, &grant_nonce);
    let revoke_secret = derive_grant_revoke_secret(&owner_secret, &nft_id, &grant_nonce);
    let capsule = Capsule::direct(
        grantee_hpke.public_key(),
        &grant_tag,
        &obj_commitment,
        &content_key,
    )
    .unwrap();
    let (row, capsule_bytes) = build_grant(
        &nft_id,
        &grant_nonce,
        &GrantTerms {
            revoke_secret: &revoke_secret,
            capsule: &capsule,
            policy: GrantPolicy::DIRECT,
            expires_at_epoch: 15,
            opens_at_epoch: 0,
        },
        0,
    )
    .unwrap();
    apply(
        &mut state,
        &storage_tx(
            owner,
            2,
            1,
            0,
            BudTx::IssueViewGrant {
                nft: nft_id,
                grant_nonce,
                row,
                capsule: capsule_bytes.clone(),
            },
        ),
    )
    .unwrap();

    // The live row names no content, issuer or grantee, and the state keeps
    // its 112 bytes, not the capsule.
    let active_json = state.bud.query_json(&BudQuery::Grant(grant_tag));
    assert_eq!(active_json["status"], "active");
    assert!(active_json.get("content_id").is_none());
    assert!(active_json.get("issuer").is_none());
    assert!(active_json.get("grantee").is_none());

    let served = state
        .bud
        .grant_row(&grant_tag)
        .expect("active grant must be served");
    assert_eq!(served.to_bytes().len(), GRANT_ROW_BYTES);
    const { assert!(GRANT_ROW_BYTES < 128) };
    // The grantee checks the capsule it was handed against the row and opens it.
    let (opened_obj, opened_key) = check_capsule(served, &capsule_bytes)
        .and_then(|c| c.open_direct(&grantee_hpke, &grant_tag))
        .unwrap();
    assert_eq!(opened_obj, obj_commitment);
    let verified =
        crate::bud::pipeline::verify_object_symbols(&up.record, up.segments.concat()).unwrap();
    let viewed = view_sealed(&up.record, &opened_key, verified).unwrap();
    assert_eq!(viewed, plaintext);

    let mut rpc = crate::bud::rpc::BudRpcService::default();
    let network = crate::bud::view::MemorySymbolNetwork::default();
    for (epoch, expected) in [(14, "active"), (15, "expired")] {
        let response = rpc
            .handle(
                "bud_storageGetGrant",
                &serde_json::json!({
                    "grant_tag": hex::encode(grant_tag),
                    "current_epoch": epoch,
                }),
                &state.bud,
                &network,
                0,
            )
            .unwrap();
        assert_eq!(response["status"], expected);
        assert_eq!(response["capsule"], hex::encode(row.capsule));
    }

    // A wrong secret does not revoke; the right one deletes the row, and its
    // capsule is no longer served.
    assert!(apply(
        &mut state,
        &storage_tx(
            owner,
            3,
            1,
            0,
            BudTx::RevokeViewGrant {
                grant_tag,
                revoke_secret: [0u8; 32],
            },
        ),
    )
    .is_err());
    apply(
        &mut state,
        &storage_tx(
            owner,
            3,
            1,
            0,
            BudTx::RevokeViewGrant {
                grant_tag,
                revoke_secret,
            },
        ),
    )
    .unwrap();
    assert!(
        state.bud.grant_row(&grant_tag).is_none(),
        "a revoked grant's capsule must never be served"
    );
    let revoked_json = state.bud.query_json(&BudQuery::Grant(grant_tag));
    assert_eq!(revoked_json["status"], "revoked");
    assert!(revoked_json.get("capsule").is_none());
}

#[cfg(not(miri))]
#[test]
fn bud_social_delete_crypto_shredding_and_tombstone() {
    use crate::bud::delete::GrantShredAuth;
    use crate::bud::grants::{build_grant, compute_grant_tag, Capsule, GrantPolicy, GrantTerms};
    use crate::bud::keys::{derive_grant_revoke_secret, derive_object_content_key};
    use crate::bud::pipeline::prepare_sealed_upload;
    use crate::crypto::hpke::HpkeKeyPair;

    let owner = Address::from([42u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&owner, 50_000);
    bond_custodians(&mut state, &[60, 61, 62, 63]);

    let owner_secret = [0x82u8; 32];
    let content_key = derive_object_content_key(&owner_secret, 1);
    let up = prepare_sealed_upload(
        b"social post with cryptographic erasure on delete",
        &content_key,
        [0x55; 32],
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let obj_commitment = up.record.commitment;

    apply(
        &mut state,
        &storage_tx(
            owner,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: up.record,
                lifetime_epochs: 20,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    place(&mut state);
    for holder_byte in [60u8, 61, 62, 63] {
        let holder = Address::from([holder_byte; 32]);
        state.add_balance(&holder, 1_000);
        apply(
            &mut state,
            &storage_tx(
                holder,
                0,
                1,
                0,
                BudTx::CustodyAck {
                    object: obj_commitment,
                },
            ),
        )
        .unwrap();
    }
    let nft_id = mint_bud_nft(&mut state, owner, obj_commitment);
    apply(
        &mut state,
        &storage_tx(
            owner,
            1,
            1,
            0,
            BudTx::BindNft {
                nft: nft_id,
                object: obj_commitment,
            },
        ),
    )
    .unwrap();

    let grantee = HpkeKeyPair::from_seed(&[0xB4u8; 32]).unwrap();
    let grant_nonce = [0x99; 32];
    let grant_tag = compute_grant_tag(&nft_id, &grant_nonce);
    let revoke_secret = derive_grant_revoke_secret(&owner_secret, &nft_id, &grant_nonce);
    let capsule = Capsule::direct(
        grantee.public_key(),
        &grant_tag,
        &obj_commitment,
        &content_key,
    )
    .unwrap();
    let (row, capsule) = build_grant(
        &nft_id,
        &grant_nonce,
        &GrantTerms {
            revoke_secret: &revoke_secret,
            capsule: &capsule,
            policy: GrantPolicy::DIRECT,
            expires_at_epoch: 20,
            opens_at_epoch: 0,
        },
        0,
    )
    .unwrap();
    apply(
        &mut state,
        &storage_tx(
            owner,
            2,
            1,
            0,
            BudTx::IssueViewGrant {
                nft: nft_id,
                grant_nonce,
                row,
                capsule,
            },
        ),
    )
    .unwrap();

    apply(
        &mut state,
        &storage_tx(
            owner,
            3,
            1,
            0,
            BudTx::SocialDelete {
                nft: nft_id,
                grant_shreds: vec![GrantShredAuth {
                    grant_tag,
                    revoke_secret,
                }],
            },
        ),
    )
    .unwrap();

    assert!(state.bud.grant_row(&grant_tag).is_none());
    assert!(state.bud.object(&obj_commitment).is_none());
    assert!(state.bud.is_tombstoned(&obj_commitment));
}

#[test]
fn bud_public_dedup_sealed_isolation_and_dependency_rules() {
    use crate::bud::keys::derive_object_content_key;
    use crate::bud::pipeline::prepare_sealed_upload;
    use crate::bud::registry::RegistryError;

    let alice = Address::from([71u8; 32]);
    let bob = Address::from([72u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&alice, 50_000);
    state.add_balance(&bob, 50_000);
    bond_custodians(&mut state, &[80, 81, 82, 83]);

    // Public dedup across two uploaders shares one physical object commitment
    // once the initial custody shares are confirmed.
    let pub_up =
        prepare_public_upload(b"shared public content", &P, &BudLimits::default(), space())
            .unwrap();
    let pub_key = pub_up.record.commitment;
    for holder in [80u8, 81, 82, 83] {
        state.add_balance(&Address::from([holder; 32]), 1_000);
    }
    apply(
        &mut state,
        &storage_tx(
            alice,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: pub_up.record.clone(),
                lifetime_epochs: 10,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    place(&mut state);
    for holder in [80u8, 81, 82, 83] {
        apply(
            &mut state,
            &storage_tx(
                Address::from([holder; 32]),
                0,
                1,
                0,
                BudTx::CustodyAck { object: pub_key },
            ),
        )
        .unwrap();
    }
    let bob_before = state.get_balance(&bob);
    apply(
        &mut state,
        &storage_tx(
            bob,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: pub_up.record,
                lifetime_epochs: 15,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    assert_eq!(
        state.get_balance(&bob),
        bob_before - 1,
        "deduplicated registration pays only the tx fee"
    );
    let alice_nft = mint_bud_nft(&mut state, alice, pub_key);
    let bob_nft = mint_bud_nft(&mut state, bob, pub_key);
    apply(
        &mut state,
        &storage_tx(
            alice,
            1,
            1,
            0,
            BudTx::BindNft {
                nft: alice_nft,
                object: pub_key,
            },
        ),
    )
    .unwrap();
    apply(
        &mut state,
        &storage_tx(
            bob,
            1,
            1,
            0,
            BudTx::BindNft {
                nft: bob_nft,
                object: pub_key,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.bud.refcount(&pub_key), 2);

    // Burning Bob's NFT leaves Alice's reference alive; a non-owner cannot burn
    // another account's sole remaining reference, and Alice's last burn tombstones.
    apply(
        &mut state,
        &storage_tx(bob, 2, 1, 0, BudTx::BurnReference { nft: bob_nft }),
    )
    .unwrap();
    assert_eq!(state.bud.refcount(&pub_key), 1);
    assert!(state.bud.object(&pub_key).is_some());

    assert!(apply(
        &mut state,
        &storage_tx(bob, 3, 1, 0, BudTx::BurnReference { nft: alice_nft }),
    )
    .is_err());
    assert_eq!(state.bud.refcount(&pub_key), 1);
    assert!(state.bud.object(&pub_key).is_some());
    assert!(!state.bud.is_tombstoned(&pub_key));
    apply(
        &mut state,
        &storage_tx(alice, 2, 1, 0, BudTx::BurnReference { nft: alice_nft }),
    )
    .unwrap();
    assert!(state.bud.is_tombstoned(&pub_key));

    // Sealed isolation: identical plaintext from Alice and Bob produces isolated objects.
    let alice_sealed = prepare_sealed_upload(
        b"identical secret bytes",
        &derive_object_content_key(&[0xAA; 32], 1),
        [0x11; 32],
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let bob_sealed = prepare_sealed_upload(
        b"identical secret bytes",
        &derive_object_content_key(&[0xBB; 32], 1),
        [0x22; 32],
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    assert_ne!(alice_sealed.record.commitment, bob_sealed.record.commitment);
    let alice_base = alice_sealed.record.commitment;
    let bob_obj = bob_sealed.record.commitment;
    apply(
        &mut state,
        &storage_tx(
            alice,
            3,
            1,
            0,
            BudTx::RegisterObject {
                record: alice_sealed.record,
                lifetime_epochs: 10,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    place(&mut state);
    for holder in [80u8, 81, 82, 83] {
        apply(
            &mut state,
            &storage_tx(
                Address::from([holder; 32]),
                1,
                1,
                0,
                BudTx::CustodyAck { object: alice_base },
            ),
        )
        .unwrap();
    }
    apply(
        &mut state,
        &storage_tx(
            bob,
            3,
            1,
            0,
            BudTx::RegisterObject {
                record: bob_sealed.record,
                lifetime_epochs: 10,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();

    // Cross-owner base dependency is refused.
    assert_eq!(
        state.bud.register_dependency(bob_obj, alice_base),
        Err(RegistryError::CrossOwnerDependency)
    );

    // Same-owner base dependency protects the base object until detached.
    let alice_delta = prepare_sealed_upload(
        b"alice delta edit",
        &derive_object_content_key(&[0xAA; 32], 2),
        [0x33; 32],
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let delta_key = alice_delta.record.commitment;
    apply(
        &mut state,
        &storage_tx(
            alice,
            4,
            1,
            0,
            BudTx::RegisterObject {
                record: alice_delta.record,
                lifetime_epochs: 10,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    let base_nft = mint_bud_nft(&mut state, alice, alice_base);
    apply(
        &mut state,
        &storage_tx(
            alice,
            5,
            1,
            0,
            BudTx::BindNft {
                nft: base_nft,
                object: alice_base,
            },
        ),
    )
    .unwrap();
    state
        .bud
        .register_dependency(delta_key, alice_base)
        .unwrap();
    assert_eq!(state.bud.refcount(&alice_base), 2);
    // Under the testnet handover rule, an owner whose base carries only its
    // own dependents is refused: there is nobody to hand it to.
    assert!(
        apply(
            &mut state,
            &storage_tx(alice, 6, 1, 0, BudTx::BurnReference { nft: base_nft }),
        )
        .is_err(),
        "a base carrying only its owner's dependents is not handed over"
    );
    assert!(!state.bud.is_burning(&base_nft));
    // Under rebasing, the last reference of a base with a live dependent
    // retires it: the base stays, the NFT is `Burning`, and it burns once.
    let mut rebase = *state.bud.params();
    rebase.reference.retire_mode = crate::bud::params::RetireMode::Rebase;
    state.bud.set_params(rebase);
    apply(
        &mut state,
        &storage_tx(alice, 6, 1, 0, BudTx::BurnReference { nft: base_nft }),
    )
    .unwrap();
    assert!(state.bud.is_retiring(&alice_base));
    assert!(state.bud.is_burning(&base_nft));
    assert!(!state.bud.is_tombstoned(&alice_base));
    assert!(
        apply(
            &mut state,
            &storage_tx(alice, 7, 1, 0, BudTx::BurnReference { nft: base_nft }),
        )
        .is_err(),
        "a burning NFT does not burn twice"
    );
    assert!(
        apply(
            &mut state,
            &storage_tx(
                alice,
                7,
                1,
                0,
                BudTx::CompleteRetire {
                    object: alice_base,
                    evidence: Vec::new(),
                },
            ),
        )
        .is_err(),
        "a retirement completes only once no dependent stands on the base"
    );
    state.bud.detach_dependency(&delta_key, &alice_base, 0);
    apply(
        &mut state,
        &storage_tx(
            alice,
            7,
            1,
            0,
            BudTx::CompleteRetire {
                object: alice_base,
                evidence: Vec::new(),
            },
        ),
    )
    .unwrap();
    assert!(state.bud.is_tombstoned(&alice_base));
    assert!(!state.bud.is_burning(&base_nft));
}

/// A token that leaves the NFT registry through a completed retirement never
/// passes the burn door's folder checks. It used to stay listed: the folder
/// that held it could never close again, and the folder it was kept its
/// members locked for good, since every way out of a listing needs the
/// deleted token's holder. Its listings now go with it.
#[test]
fn a_retirement_that_deletes_a_listed_nft_frees_its_folders() {
    use crate::bud::keys::derive_object_content_key;
    use crate::bud::pipeline::prepare_sealed_upload;
    use crate::socialfi::{execute_vault_tx, VaultTx};

    fn id_of(state: &AccountState, owner: &Address, nft: &[u8; 32]) -> u64 {
        state
            .nft_registry
            .owned_id_for_bud_nft(owner, nft)
            .expect("the owner's token")
    }

    let alice = Address::from([71u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&alice, 50_000);
    bond_custodians(&mut state, &[80, 81, 82, 83]);
    for holder in [80u8, 81, 82, 83] {
        state.add_balance(&Address::from([holder; 32]), 1_000);
    }

    let base = prepare_sealed_upload(
        b"a base that a folder lists",
        &derive_object_content_key(&[0xAA; 32], 1),
        [0x11; 32],
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let base_key = base.record.commitment;
    apply(
        &mut state,
        &storage_tx(
            alice,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: base.record,
                lifetime_epochs: 10,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    place(&mut state);
    for holder in [80u8, 81, 82, 83] {
        apply(
            &mut state,
            &storage_tx(
                Address::from([holder; 32]),
                0,
                1,
                0,
                BudTx::CustodyAck { object: base_key },
            ),
        )
        .unwrap();
    }
    let delta = prepare_sealed_upload(
        b"a delta that stands on the base",
        &derive_object_content_key(&[0xAA; 32], 2),
        [0x33; 32],
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let delta_key = delta.record.commitment;
    apply(
        &mut state,
        &storage_tx(
            alice,
            1,
            1,
            0,
            BudTx::RegisterObject {
                record: delta.record,
                lifetime_epochs: 10,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    let base_nft = mint_bud_nft(&mut state, alice, base_key);
    apply(
        &mut state,
        &storage_tx(
            alice,
            2,
            1,
            0,
            BudTx::BindNft {
                nft: base_nft,
                object: base_key,
            },
        ),
    )
    .unwrap();

    // The base NFT sits in Alice's outer folder and is a folder itself,
    // holding another of her tokens.
    let outer_nft = mint_bud_nft(&mut state, alice, delta_key);
    let inner_nft = mint_bud_nft(&mut state, alice, delta_key);
    let base_id = id_of(&state, &alice, &base_nft);
    let outer = id_of(&state, &alice, &outer_nft);
    let inner = id_of(&state, &alice, &inner_nft);
    for step in [
        VaultTx::RegisterFolder { folder: outer },
        VaultTx::RegisterFolder { folder: base_id },
        VaultTx::AddMember {
            folder: outer,
            member: base_id,
        },
        VaultTx::AddMember {
            folder: base_id,
            member: inner,
        },
    ] {
        execute_vault_tx(&mut state.vault, &state.nft_registry, &alice, step).unwrap();
    }

    // The last reference of a base with a live dependent retires it, and the
    // NFT is deleted when the retirement completes.
    state.bud.register_dependency(delta_key, base_key).unwrap();
    let mut rebase = *state.bud.params();
    rebase.reference.retire_mode = crate::bud::params::RetireMode::Rebase;
    state.bud.set_params(rebase);
    apply(
        &mut state,
        &storage_tx(alice, 3, 1, 0, BudTx::BurnReference { nft: base_nft }),
    )
    .unwrap();
    assert!(state.bud.is_burning(&base_nft));
    state.bud.detach_dependency(&delta_key, &base_key, 0);
    apply(
        &mut state,
        &storage_tx(
            alice,
            4,
            1,
            0,
            BudTx::CompleteRetire {
                object: base_key,
                evidence: Vec::new(),
            },
        ),
    )
    .unwrap();
    assert!(
        state.nft_registry.get_nft(base_id).is_none(),
        "the completed retirement deletes the NFT"
    );

    assert!(
        !state.vault.is_folder(base_id),
        "the deleted token is no folder"
    );
    assert_eq!(state.vault.referenced_by(base_id), None);
    assert_eq!(
        state.vault.referenced_by(inner),
        None,
        "the member of the deleted folder is free again"
    );
    execute_vault_tx(
        &mut state.vault,
        &state.nft_registry,
        &alice,
        VaultTx::CloseFolder { folder: outer },
    )
    .expect("the folder that listed the deleted token closes again");
}

#[test]
fn bud_decline_content_renews_elsewhere_and_release_shares_lowers_quota_without_penalty() {
    use crate::bud::repair::{build_segment_repair, verify_renewal_symbol};
    use crate::bud::segment::Segmentation;

    let uploader = Address::from([90u8; 32]);
    let ids = [91u8, 92, 93, 94, 95, 96];
    let mut state = AccountState::new();
    state.add_balance(&uploader, 20_000);
    for id in ids {
        state.add_balance(&Address::from([id; 32]), 20_000);
    }
    bond_custodians(&mut state, &ids);

    let payload = b"content subject to voluntary decline and share release";
    let up = prepare_public_upload(payload, &P, &BudLimits::default(), space()).unwrap();
    let obj_key = up.record.commitment;
    let content_id = up.record.content_id;
    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: up.record.clone(),
                lifetime_epochs: 20,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    place(&mut state);
    state.bud.ack_all(&obj_key);
    assert!(state.bud.object(&obj_key).unwrap().custody_stands());
    let holders: Vec<[u8; 32]> = state
        .bud
        .object_view(&obj_key)
        .unwrap()
        .first_holders()
        .into_iter()
        .collect();
    let holder_a = Address::from(holders[0]);
    let holder_b = Address::from(holders[1]);
    state.bud.set_validator_quota(holders[1], 100_000);
    // Every custodian holds a share of every segment, so the renewal goes
    // to one that joined after the placement.
    let late = Address::from([97u8; 32]);
    state.add_balance(&late, 20_000);
    bond_custodians(&mut state, &[97u8]);

    // Holder A declines the content: no penalty beyond the tx fee; its
    // shares are lost and renewed on other holders with fresh ESIs.
    let bal_before = state.get_balance(&holder_a);
    apply(
        &mut state,
        &storage_tx(
            holder_a,
            0,
            1,
            0,
            BudTx::DeclineContent {
                content: content_id,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.get_balance(&holder_a), bal_before - 1);
    let obj = state.bud.object(&obj_key).unwrap();
    assert!(obj.custody.is_lost(holders.first().unwrap()));
    assert!(!obj.custody_stands());
    assert_eq!(state.bud.repairs_due(&obj_key), vec![0]);
    let renewals = obj.custody.renewals.clone();
    assert!(!renewals.is_empty());
    let first_end = state
        .bud
        .object_view(&obj_key)
        .unwrap()
        .first_placement(0)
        .unwrap()
        .end_esi();
    for renewal in &renewals {
        assert_ne!(
            renewal.share.validator, holders[0],
            "a decliner is never picked"
        );
        assert!(
            renewal.share.first_esi >= first_end,
            "renewals take fresh ESIs past the first placement"
        );
    }

    // Each renewal holder rebuilds its fresh symbols from live ones, checks
    // them against the segment root, and acknowledges.
    let seg_len = Segmentation::new(up.record.object_len, &P)
        .unwrap()
        .len(0)
        .unwrap();
    for renewal in &renewals {
        let package = build_segment_repair(
            0,
            seg_len,
            &P,
            space(),
            &up.segment_roots[0],
            renewal.share.first_esi..renewal.share.first_esi + renewal.share.symbols,
            up.segments[0].iter().skip(3).cloned(),
        )
        .unwrap();
        assert_eq!(package.symbols.len(), renewal.share.symbols as usize);
        for (symbol, path) in &package.symbols {
            assert!(verify_renewal_symbol(
                &up.segment_roots[0],
                space(),
                symbol,
                path
            ));
        }
    }
    let new_holders: std::collections::BTreeSet<[u8; 32]> =
        renewals.iter().map(|r| r.share.validator).collect();
    for holder in new_holders {
        let new_holder = Address::from(holder);
        let nonce = state.get_nonce(&new_holder);
        apply(
            &mut state,
            &storage_tx(
                new_holder,
                nonce,
                1,
                0,
                BudTx::CustodyAck { object: obj_key },
            ),
        )
        .unwrap();
    }
    assert!(state.bud.repairs_due(&obj_key).is_empty());
    assert!(state.bud.object(&obj_key).unwrap().custody_stands());

    // Holder B voluntarily releases its share of segment 0 and lowers its
    // quota without penalty.
    let holder_b_before = state.get_balance(&holder_b);
    let nonce_b = state.get_nonce(&holder_b);
    apply(
        &mut state,
        &storage_tx(
            holder_b,
            nonce_b,
            1,
            0,
            BudTx::ReleaseShares {
                object: obj_key,
                segment: Some(0),
                lower_quota_bytes: 40_000,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.get_balance(&holder_b), holder_b_before - 1);
    assert_eq!(state.bud.validator_quota(holder_b.as_bytes()), 60_000);
}

#[test]
fn bud_missed_audit_does_not_slash_and_custody_proof_verifies() {
    use crate::bud::custody::{prove, symbol_leaf, PPM};
    use crate::bud::holdings::ShareHealth;

    let uploader = Address::from([101u8; 32]);
    let honest_holder = Address::from([102u8; 32]);
    let sleepy_holder = Address::from([103u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 50_000);
    let ids = [102u8, 103, 104, 105];
    for id in ids {
        state.add_balance(&Address::from([id; 32]), 50_000);
    }
    bond_custodians(&mut state, &ids);
    // Audit every acknowledged holder every epoch.
    let mut params = *state.bud.params();
    params.audit.full_ppm = PPM;
    state.bud.set_params(params);

    let up = prepare_public_upload(
        b"audited custody payload",
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let obj_key = up.record.commitment;
    // The audit window is two hours of 150-second epochs (48), so the
    // object lives past the missed deadline. A short lifetime keeps each
    // epoch's endowment unlock large enough that a holder's share does not
    // round to zero.
    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: up.record.clone(),
                lifetime_epochs: 60,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    place(&mut state);
    for holder in [honest_holder, sleepy_holder] {
        apply(
            &mut state,
            &storage_tx(holder, 0, 1, 0, BudTx::CustodyAck { object: obj_key }),
        )
        .unwrap();
    }
    state.bud.ack_all(&obj_key);

    // The next boundary opens one audit per acknowledged holder.
    let next = state.epoch_index + 1;
    state.step_bud_epoch(next);
    let open_honest = state.bud.open_audits_for(honest_holder.as_bytes());
    assert_eq!(open_honest.len(), 1);
    assert_eq!(state.bud.open_audits_for(sleepy_holder.as_bytes()).len(), 1);

    // The honest holder proves the named sub-block against the segment root
    // and the record's segments root.
    let (_, audit, deadline) = open_honest[0];
    let seg = usize::try_from(audit.segment).unwrap();
    let leaves: Vec<(u32, [u8; 32])> = up.segments[seg]
        .iter()
        .map(|s| (s.esi, symbol_leaf(&s.data)))
        .collect();
    let pos = usize::try_from(audit.position).unwrap();
    let sub = usize::try_from(audit.sub_block).unwrap();
    let proof = prove(
        audit.segment,
        &leaves,
        pos,
        &up.segments[seg][pos].data,
        sub,
    )
    .unwrap()
    .with_segment_path(up.segment_path(audit.segment).unwrap());
    apply(
        &mut state,
        &storage_tx(
            honest_holder,
            1,
            1,
            0,
            BudTx::CustodyProofBatch {
                proofs: vec![(obj_key, proof)],
            },
        ),
    )
    .unwrap();

    // The sleepy holder misses its window: its balance is untouched (no
    // slash), it turns Suspect, and that epoch's reward routes to the
    // security pool while the honest holder is paid.
    let sleepy_balance_before = state.get_balance(&sleepy_holder);
    let honest_balance_before = state.get_balance(&honest_holder);
    let pool = crate::tokenomics::reward_pool::reward_pool_account();
    let pool_before = state.get_balance(&pool);
    state.step_bud_epoch(deadline + 1);
    let view = state.bud.object_view(&obj_key).unwrap();
    assert_eq!(view.health(sleepy_holder.as_bytes()), ShareHealth::Suspect);
    assert_eq!(view.health(honest_holder.as_bytes()), ShareHealth::Healthy);
    assert_eq!(state.get_balance(&sleepy_holder), sleepy_balance_before);
    assert!(state.get_balance(&honest_holder) > honest_balance_before);
    assert!(state.get_balance(&pool) > pool_before);
}

#[test]
fn bud_e2e_upload_register_view() {
    use crate::bud::rpc::BudRpcService;
    use crate::bud::upload::UploadSessionManager;
    use crate::bud::view::{view_from_network, MemorySymbolNetwork, MIN_PAID_VIEW_FEE_ATOMS};

    let uploader = Address::from([111u8; 32]);
    let payer = Address::from([112u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 100_000);
    state.add_balance(&payer, 100_000);
    bond_custodians(&mut state, &[120, 121, 122, 123]);

    let original = b"full B.U.D. upload -> block register -> second-device network view".repeat(25);
    let mut upload_mgr = UploadSessionManager::new(BudLimits::default());
    let sid = upload_mgr
        .open_session(
            (*uploader.as_bytes(), [1; 16]),
            original.len() as u64,
            0,
            25,
            false,
            1_000,
        )
        .unwrap();
    for chunk in original.chunks(199) {
        upload_mgr.append_chunk(sid, chunk, 1_001).unwrap();
    }
    let finished = upload_mgr
        .finish_session(sid, &P, &state.bud, 1_002)
        .unwrap();
    let obj_key = finished.record.commitment;

    // Commit RegisterObject on chain through Executor::apply_transaction.
    apply(
        &mut state,
        &storage_tx(uploader, 0, 1, 0, finished.unsigned_tx.clone()),
    )
    .unwrap();

    // The placement is drawn at the seed epoch; each holder then receives
    // its share and its segment's root.
    place(&mut state);
    state.bud.ack_all(&obj_key);
    let mut net = MemorySymbolNetwork::default();
    net.store_segment_roots(obj_key, &finished.segment_roots);
    let view = state.bud.object_view(&obj_key).unwrap();
    for seg in 0..view.segments() {
        for live in view.live_shares(seg) {
            let start = live.share.first_esi as usize;
            let end = start + live.share.symbols as usize;
            net.store_holder_share(
                live.share.validator,
                obj_key,
                seg,
                finished.segments[seg as usize][start..end].to_vec(),
            );
        }
    }

    // Second device reconstructs bit-identical content from network holders.
    let recovered = view_from_network(&state.bud, &obj_key, None, &net).unwrap();
    assert_eq!(recovered, original);

    // RPC service serves `bud_storageGetContent` only after on-chain PayFallbackView and runs reveal sessions from network.
    let receipt_id = [0x5A; 32];
    let mut rpc = BudRpcService::default();
    assert!(rpc
        .handle(
            "bud_storageGetContent",
            &serde_json::json!({
                "payer": hex::encode(payer.as_bytes()),
                "object": hex::encode(obj_key),
                "receipt_id": hex::encode(receipt_id),
                "fee_paid_atoms": 0
            }),
            &state.bud,
            &net,
            1_005,
        )
        .is_err());
    // Spoofed off-chain receipt without an on-chain PayFallbackView tx must also fail.
    assert!(rpc
        .handle(
            "bud_storageGetContent",
            &serde_json::json!({
                "payer": hex::encode(payer.as_bytes()),
                "object": hex::encode(obj_key),
                "receipt_id": hex::encode(receipt_id),
                "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS
            }),
            &state.bud,
            &net,
            1_005,
        )
        .is_err());

    let payer_before = state.get_balance(&payer);
    let endow_before = state.get_balance(&custody_endowment_account());
    apply(
        &mut state,
        &storage_tx(
            payer,
            0,
            1,
            0,
            BudTx::PayFallbackView {
                object: obj_key,
                receipt_id,
                amount_atoms: MIN_PAID_VIEW_FEE_ATOMS,
            },
        ),
    )
    .unwrap();
    assert_eq!(
        state.get_balance(&payer),
        payer_before - 1 - MIN_PAID_VIEW_FEE_ATOMS
    );
    // The whole view fee funds the custody endowment the holders are paid
    // from; with no gateway named, none of it goes anywhere else.
    assert_eq!(
        state.get_balance(&custody_endowment_account()),
        endow_before + MIN_PAID_VIEW_FEE_ATOMS
    );

    let paid_resp = rpc
        .handle(
            "bud_storageGetContent",
            &serde_json::json!({
                "payer": hex::encode(payer.as_bytes()),
                "object": hex::encode(obj_key),
                "receipt_id": hex::encode(receipt_id),
                "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS
            }),
            &state.bud,
            &net,
            1_005,
        )
        .unwrap();
    assert_eq!(
        hex::decode(paid_resp["content_hex"].as_str().unwrap()).unwrap(),
        original
    );
}

#[test]
fn bud_e2e_replace_object_preserves_nft_binding_and_slashes_mismatch() {
    use crate::bud::pipeline::prepare_public_upload;
    use crate::bud::replace::sign_replace_attestation;

    let alice = Address::from([131u8; 32]);
    let proposer = Address::from([201u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&alice, 100_000);
    state.add_balance(&proposer, 100_000);
    for id in [201u8, 202, 203, 204] {
        let v_addr = Address::from([id; 32]);
        state.add_validator(v_addr, 50_000);
        state.validator_directory.seat_operator_for_test(
            v_addr,
            crate::validators::operator_public_key(&[id; 32]).unwrap(),
        );
    }
    state.install_bud_directory();

    let body: Vec<u8> = (0..750u32)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes())
        .collect();
    let old_up = prepare_public_upload(&body, &P, &BudLimits::default(), space()).unwrap();
    let old_key = old_up.record.commitment;
    apply(
        &mut state,
        &storage_tx(
            alice,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: old_up.record.clone(),
                lifetime_epochs: 20,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    // The NFT names a registered object, so it is minted after the upload.
    let nft = mint_bud_nft(&mut state, alice, old_key);
    apply(
        &mut state,
        &storage_tx(
            alice,
            1,
            1,
            0,
            BudTx::BindNft {
                nft,
                object: old_key,
            },
        ),
    )
    .unwrap();
    place(&mut state);
    state.bud.ack_all(&old_key);

    // Build a valid replacement record for the identical ContentId under a distinct coding layout.
    let p_alt = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 256,
        fps: 10,
        k_max: 64,
    };
    let alt_space = crate::bud::pipeline::committed_symbols(&p_alt, state.bud.params()).unwrap();
    let new_up = prepare_public_upload(&body, &p_alt, &BudLimits::default(), alt_space).unwrap();
    let new_key = new_up.record.commitment;
    assert_ne!(old_key, new_key);
    assert_eq!(old_up.record.content_id, new_up.record.content_id);

    let attestations: Vec<_> = [201u8, 202, 203]
        .into_iter()
        .map(|id| sign_replace_attestation([id; 32], &[id; 32], &old_key, &new_up.record).unwrap())
        .collect();
    let proposer_bal_before = state.get_balance(&proposer);
    let endowment_acct = crate::bud::fees::custody_endowment_account();
    let endowment_bal_before = state.get_balance(&endowment_acct);
    let expected_replace_fee = state
        .bud
        .replacement_fee(&old_key, &new_up.record, state.epoch_index)
        .unwrap();
    assert!(expected_replace_fee > 0);
    apply(
        &mut state,
        &storage_tx(
            proposer,
            0,
            1,
            0,
            BudTx::ReplaceObject {
                old_object: old_key,
                new_record: new_up.record,
                attestations,
                proposer_stake: 50_000,
            },
        ),
    )
    .unwrap();
    // ReplaceObject must debit the full replacement storage fee + tx fee from
    // proposer and credit the Custody Endowment with it (no unbacked
    // endowment mint). With no gateway named, the gateway share stays in
    // the endowment too.
    assert_eq!(
        state.get_balance(&proposer),
        proposer_bal_before - 1 - expected_replace_fee
    );
    assert_eq!(
        state.get_balance(&endowment_acct),
        endowment_bal_before + expected_replace_fee
    );
    assert!(
        state.bud.object(&old_key).is_some(),
        "old shares stay until replacement custody ack"
    );
    // The new object is placed by rule at its seed epoch; once every holder
    // acknowledges, the old one retires and the references follow.
    place(&mut state);
    assert!(state.bud.object(&old_key).is_some());
    apply(
        &mut state,
        &storage_tx(proposer, 1, 1, 0, BudTx::CustodyAck { object: new_key }),
    )
    .unwrap();
    state.bud.ack_all(&new_key);

    assert!(state.bud.object(&old_key).is_none());
    assert_eq!(state.bud.object(&new_key).unwrap().references.len(), 1);
}

#[test]
fn registration_needs_four_full_custodians_and_only_holders_acknowledge() {
    let uploader = Address::from([0xD1; 32]);
    let sockpuppet = Address::from([0xD2; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 50_000);
    state.add_balance(&sockpuppet, 10_000);
    bond_custodians(&mut state, &[0xD3, 0xD4, 0xD5]);

    let up = prepare_public_upload(
        b"custody comes from the custodian directory",
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let key = up.record.commitment;
    let register = storage_tx(
        uploader,
        0,
        1,
        0,
        BudTx::RegisterObject {
            record: up.record,
            lifetime_epochs: 10,
            gateway: None,
            max_fee: None,
            ticket: None,
        },
    );
    // Three Full holders are below the floor of four: refused, nothing written.
    let root_before = state.calculate_state_root();
    let err = apply(&mut state, &register).expect_err("three holders are too few");
    assert_eq!(err, "bud_refused");
    assert_eq!(state.calculate_state_root(), root_before);
    assert_eq!(state.get_balance(&uploader), 50_000);

    // A fourth Full validator joins the directory: the same transaction passes.
    bond_custodians(&mut state, &[0xD6]);
    apply(&mut state, &register).expect("four Full holders place the object");
    place(&mut state);
    let holders = state.bud.object_view(&key).unwrap().first_holders();
    assert_eq!(holders.len(), 4);
    assert!(!holders.contains(sockpuppet.as_bytes()));

    // An account holding no share cannot acknowledge one.
    assert!(
        apply(
            &mut state,
            &storage_tx(sockpuppet, 0, 1, 0, BudTx::CustodyAck { object: key }),
        )
        .is_err(),
        "a CustodyAck from a non-holder must be refused"
    );
    assert_eq!(state.get_balance(&sockpuppet), 10_000);
}

#[test]
fn bind_nft_through_executor_requires_minted_nft_ownership() {
    let uploader = Address::from([0xE1; 32]);
    let owner = Address::from([0xE2; 32]);
    let squatter = Address::from([0xE3; 32]);
    let mut state = AccountState::new();
    for acct in [uploader, owner, squatter] {
        state.add_balance(&acct, 50_000);
    }
    bond_custodians(&mut state, &[0xE4, 0xE5, 0xE6, 0xE7]);

    let up = prepare_public_upload(
        b"nft ownership must be verified before BindNft",
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let key = up.record.commitment;
    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: up.record,
                lifetime_epochs: 20,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();

    // Unminted caller-chosen NFT id is refused.
    assert!(
        apply(
            &mut state,
            &storage_tx(
                squatter,
                0,
                1,
                0,
                BudTx::BindNft {
                    nft: [0xFA; 32],
                    object: key,
                },
            ),
        )
        .is_err(),
        "unminted NFT id must be refused"
    );

    // Minted NFT owned by `owner` cannot be squatted by `squatter`, but binds for `owner`.
    let owner_nft = mint_bud_nft(&mut state, owner, key);
    assert!(
        apply(
            &mut state,
            &storage_tx(
                squatter,
                0,
                1,
                0,
                BudTx::BindNft {
                    nft: owner_nft,
                    object: key,
                },
            ),
        )
        .is_err(),
        "non-owner must not squat another account's minted NFT"
    );
    apply(
        &mut state,
        &storage_tx(
            owner,
            0,
            1,
            0,
            BudTx::BindNft {
                nft: owner_nft,
                object: key,
            },
        ),
    )
    .expect("verified NFT owner binds cleanly");
    assert_eq!(state.bud.refcount(&key), 1);
}

#[test]
fn register_object_scoped_claimant_dedup_waives_duplicate_storage_fee() {
    use crate::bud::content_id::ContentKey;
    use crate::bud::pipeline::prepare_sealed_upload;
    use crate::bud::seal::SEAL_SALT_LEN;

    let squatter = Address::from([0xF1; 32]);
    let alice = Address::from([0xF2; 32]);
    let val_a = [0xF3; 32];
    let val_b = [0xF4; 32];
    let mut state = AccountState::new();
    state.add_balance(&squatter, 50_000);
    state.add_balance(&alice, 50_000);
    bond_custodians(&mut state, &[val_a[0], val_b[0], 0xF5, 0xF6]);

    let up = prepare_sealed_upload(
        b"scoped claimant dedup payload for exact pre_storage_fee accounting",
        &ContentKey([0xA7; 32]),
        [0x13; SEAL_SALT_LEN],
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap();
    let raw_key = up.record.commitment;

    // Squatter places an unconfirmed entry at `raw_key`.
    apply(
        &mut state,
        &storage_tx(
            squatter,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: up.record.clone(),
                lifetime_epochs: 20,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();

    // Legitimate claimant `alice` is admitted under her claimant-scoped key.
    apply(
        &mut state,
        &storage_tx(
            alice,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: up.record.clone(),
                lifetime_epochs: 20,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    let scoped = crate::bud::registry::BudRegistry::claimant_scoped_key(&raw_key, &alice.0);
    assert!(state.bud.object(&scoped).is_some());

    // Drain `alice` to a single tx fee (`1`) so any non-zero `pre_storage_fee` fails.
    state.accounts.get_mut(&alice).unwrap().balance = 1;
    let alice_nonce = state.get_nonce(&alice);
    apply(
        &mut state,
        &storage_tx(
            alice,
            alice_nonce,
            1,
            0,
            BudTx::RegisterObject {
                record: up.record,
                lifetime_epochs: 20,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .expect("deduplicating already-registered claimant-scoped object must waive storage fee");
    assert_eq!(state.get_balance(&alice), 0);
}

#[test]
fn renew_and_pay_fallback_view_follow_finalized_replacement_fees_accurately() {
    use crate::bud::fees::renewal_fee_epochs;
    use crate::bud::replace::sign_replace_attestation;
    use crate::bud::view::MIN_PAID_VIEW_FEE_ATOMS;

    let uploader = Address::from([0xE1; 32]);
    let proposer = Address::from([205u8; 32]);
    let second_holder = Address::from([206u8; 32]);
    let third_holder = Address::from([207u8; 32]);
    let fourth_holder = Address::from([208u8; 32]);
    let viewer = Address::from([0xE2; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 5_000_000);
    state.add_balance(&proposer, 5_000_000);
    state.add_balance(&second_holder, 100_000);
    state.add_balance(&third_holder, 100_000);
    state.add_balance(&fourth_holder, 100_000);
    state.add_balance(&viewer, 5_000_000);
    for id in [205u8, 206, 207, 208] {
        let v_addr = Address::from([id; 32]);
        state.add_validator(v_addr, 50_000);
        state.validator_directory.seat_operator_for_test(
            v_addr,
            crate::validators::operator_public_key(&[id; 32]).unwrap(),
        );
    }
    state.install_bud_directory();

    let body: Vec<u8> = (0..750u32)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes())
        .collect();
    let old_up = prepare_public_upload(&body, &P, &BudLimits::default(), space()).unwrap();
    let old_key = old_up.record.commitment;
    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: old_up.record,
                lifetime_epochs: 20,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();
    place(&mut state);
    for holder in [proposer, second_holder, third_holder, fourth_holder] {
        apply(
            &mut state,
            &storage_tx(holder, 0, 1, 0, BudTx::CustodyAck { object: old_key }),
        )
        .unwrap();
    }

    let p_alt = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 256,
        fps: 10,
        k_max: 64,
    };
    let alt_space = crate::bud::pipeline::committed_symbols(&p_alt, state.bud.params()).unwrap();
    let new_up = prepare_public_upload(&body, &p_alt, &BudLimits::default(), alt_space).unwrap();
    let new_key = new_up.record.commitment;
    assert_ne!(old_key, new_key);
    let attestations: Vec<_> = [205u8, 206, 207]
        .into_iter()
        .map(|id| sign_replace_attestation([id; 32], &[id; 32], &old_key, &new_up.record).unwrap())
        .collect();
    apply(
        &mut state,
        &storage_tx(
            proposer,
            1,
            1,
            0,
            BudTx::ReplaceObject {
                old_object: old_key,
                new_record: new_up.record,
                attestations,
                proposer_stake: 50_000,
            },
        ),
    )
    .unwrap();
    place(&mut state);
    for (holder, nonce) in [
        (proposer, 2u64),
        (second_holder, 1u64),
        (third_holder, 1u64),
        (fourth_holder, 1u64),
    ] {
        apply(
            &mut state,
            &storage_tx(holder, nonce, 1, 0, BudTx::CustodyAck { object: new_key }),
        )
        .unwrap();
    }
    assert!(state.bud.object(&old_key).is_none());

    // Renewing against finalized `old_key` must charge exact renewal fee and extend `new_key`.
    let new_phys = state
        .bud
        .object(&new_key)
        .unwrap()
        .endowment
        .fee_record
        .user_physical_bytes;
    let expected_renew_fee =
        renewal_fee_epochs(new_phys, 5, &state.bud.params().fee_schedule()).unwrap();
    assert!(expected_renew_fee > 0);
    let viewer_bal_0 = state.get_balance(&viewer);
    let end_bal_0 = state.get_balance(&custody_endowment_account());
    let old_expires = state.bud.object(&new_key).unwrap().expires_at;
    apply(
        &mut state,
        &storage_tx(
            viewer,
            0,
            1,
            0,
            BudTx::RenewObject {
                object: old_key,
                extra_epochs: 5,
                max_fee: None,
            },
        ),
    )
    .unwrap();
    assert_eq!(
        state.get_balance(&viewer),
        viewer_bal_0 - 1 - expected_renew_fee
    );
    // No gateway is named, so the whole fee stays in the endowment.
    assert_eq!(
        state.get_balance(&custody_endowment_account()),
        end_bal_0 + expected_renew_fee
    );
    assert_eq!(
        state.bud.object(&new_key).unwrap().expires_at,
        old_expires + 5
    );

    // Paying fallback view against finalized `old_key` must collect the full fee & credit endowment.
    let viewer_bal_1 = state.get_balance(&viewer);
    let end_bal_1 = state.get_balance(&custody_endowment_account());
    let paid_amt = MIN_PAID_VIEW_FEE_ATOMS;
    apply(
        &mut state,
        &storage_tx(
            viewer,
            1,
            1,
            0,
            BudTx::PayFallbackView {
                object: old_key,
                receipt_id: [0x9F; 32],
                amount_atoms: paid_amt,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.get_balance(&viewer), viewer_bal_1 - 1 - paid_amt);
    assert_eq!(
        state.get_balance(&custody_endowment_account()),
        end_bal_1 + paid_amt
    );
}

/// A registration on a public chain id.
fn testnet_register(
    from: Address,
    nonce: u64,
    record: crate::bud::pipeline::ObjectRecord,
    lifetime_epochs: u64,
) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        1,
        nonce,
        Vec::new(),
        crate::core::chain_config::Network::Testnet
            .chain_id()
            .value(),
        TransactionType::Bud(Box::new(BudTx::RegisterObject {
            record,
            lifetime_epochs,
            gateway: None,
            max_fee: None,
            ticket: None,
        })),
    )
}

/// Content of `n` bytes no codec shrinks.
fn incompressible(tag: u8, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut i = 0u64;
    while out.len() < n {
        out.extend_from_slice(&crate::core::hash::hash_fields_bytes(&[
            &[tag],
            &i.to_le_bytes(),
        ]));
        i += 1;
    }
    out.truncate(n);
    out
}

fn p0_upload(content: &[u8]) -> crate::bud::pipeline::PreparedUpload {
    let space =
        crate::bud::pipeline::committed_symbols(&Profile::P0, &crate::bud::BudParams::default())
            .unwrap();
    prepare_public_upload(content, &Profile::P0, &BudLimits::default(), space).unwrap()
}

#[test]
fn a_record_with_a_foreign_profile_is_refused_on_testnet() {
    let uploader = Address::from([41u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 1_000_000);
    bond_custodians(&mut state, &[10, 11, 12, 13]);
    let root = state.calculate_state_root();
    let small =
        prepare_public_upload(b"a small profile", &P, &BudLimits::default(), space()).unwrap();
    let err = Executor::apply_transaction(
        &mut state,
        &testnet_register(uploader, 0, small.record.clone(), 100),
    )
    .expect_err("a foreign profile must not register on testnet");
    assert!(err.contains("ForeignProfile"), "{err}");
    assert_eq!(
        state.calculate_state_root(),
        root,
        "a refusal writes nothing"
    );
    assert_eq!(state.get_balance(&uploader), 1_000_000);

    // The same record registers on devnet, where unit profiles stay usable.
    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            BudTx::RegisterObject {
                record: small.record,
                lifetime_epochs: 100,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
        ),
    )
    .unwrap();

    // The canonical profile registers on testnet.
    let canonical = p0_upload(b"the canonical profile");
    Executor::apply_transaction(
        &mut state,
        &testnet_register(uploader, 1, canonical.record, 100),
    )
    .expect("a P0 record registers on testnet");
}

#[test]
fn a_lifetime_below_the_placement_window_is_refused_on_testnet() {
    let uploader = Address::from([42u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 1_000_000);
    bond_custodians(&mut state, &[10, 11, 12, 13]);
    let floor = state.bud.params().min_lifetime_epochs();
    assert_eq!(floor, 16, "40 minutes of 150-second epochs");
    let up = p0_upload(b"forty minutes");
    let err = Executor::apply_transaction(
        &mut state,
        &testnet_register(uploader, 0, up.record.clone(), floor - 1),
    )
    .expect_err("below the floor");
    assert!(err.contains("LifetimeTooShort { min_epochs: 16 }"), "{err}");
    assert_eq!(state.get_balance(&uploader), 1_000_000, "no fee is taken");
    Executor::apply_transaction(&mut state, &testnet_register(uploader, 0, up.record, floor))
        .expect("the floor itself registers");
}

#[test]
fn the_documented_lifetime_examples_hold_on_testnet() {
    let uploader = Address::from([43u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 1_000 * crate::tokenomics::BUD_UNIT);
    bond_custodians(&mut state, &[10, 11, 12, 13]);
    let up = p0_upload(b"ten thousand years of storage");
    let lifetime = 10_000 * 365 * state.bud.params().epochs_per_day();
    let fee = state.bud.registration_fee(&up.record, lifetime).unwrap();
    let before = state.get_balance(&uploader);
    Executor::apply_transaction(
        &mut state,
        &testnet_register(uploader, 0, up.record.clone(), lifetime),
    )
    .expect("ten thousand years are accepted");
    assert_eq!(
        before - state.get_balance(&uploader),
        fee + 1,
        "priced and paid"
    );
    let key = up.record.commitment;
    assert_eq!(
        state.bud.object(&key).unwrap().expires_at,
        state.epoch_index + lifetime
    );
}

#[test]
fn a_registration_beyond_capacity_is_refused_on_testnet_and_charges_nothing() {
    let uploader = Address::from([44u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 1_000_000);
    bond_custodians(&mut state, &[10, 11, 12, 13]);
    let mut params = *state.bud.params();
    params.placement.capacity_fill_ppm = 1;
    state.bud.set_params(params);
    let left = state.bud.capacity_left();
    let up = p0_upload(&incompressible(3, usize::try_from(left).unwrap() + 4096));
    assert!(up.record.object_len > left);
    let root = state.calculate_state_root();
    let err =
        Executor::apply_transaction(&mut state, &testnet_register(uploader, 0, up.record, 100))
            .expect_err("the network cannot hold it");
    assert!(err.contains("CapacityExceeded"), "{err}");
    assert_eq!(state.calculate_state_root(), root);
    assert_eq!(state.get_balance(&uploader), 1_000_000, "no fee is taken");
}

#[test]
fn object_replacement_is_closed_on_testnet() {
    use crate::core::chain_config::Network;
    assert!(!crate::bud::replace::replace_object_is_open(
        Network::Testnet.chain_id().value(),
        u64::MAX
    ));
    assert!(!crate::bud::replace::replace_object_is_open(
        Network::Mainnet.chain_id().value(),
        0
    ));
    assert!(crate::bud::replace::replace_object_is_open(
        Network::Devnet.chain_id().value(),
        0
    ));
    let sender = Address::from([45u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&sender, 1_000_000);
    bond_custodians(&mut state, &[10, 11, 12, 13]);
    let up = p0_upload(b"replacement door");
    let tx = Transaction::new_with_chain_id(
        sender,
        Address::zero(),
        0,
        1,
        0,
        Vec::new(),
        Network::Testnet.chain_id().value(),
        TransactionType::Bud(Box::new(BudTx::ReplaceObject {
            old_object: [7u8; 32],
            new_record: up.record,
            attestations: Vec::new(),
            proposer_stake: 0,
        })),
    );
    let err = Executor::apply_transaction(&mut state, &tx).expect_err("closed");
    assert!(err.contains("object replacement is closed"), "{err}");
    assert_eq!(state.get_balance(&sender), 1_000_000);
}

#[test]
fn the_executor_charges_the_reference_share_and_the_handover_fee() {
    let (alice, bob) = (Address::from([1u8; 32]), Address::from([2u8; 32]));
    let mut state = AccountState::new();
    state.add_balance(&alice, 1_000_000);
    state.add_balance(&bob, 1_000_000);
    bond_custodians(&mut state, &[10, 11, 12, 13]);
    let content = b"a public object others refer to".repeat(30);
    let up = prepare_public_upload(&content, &P, &BudLimits::default(), space()).unwrap();
    let key = up.record.commitment;
    let register = BudTx::RegisterObject {
        record: up.record,
        lifetime_epochs: 400,
        gateway: None,
        max_fee: None,
        ticket: None,
    };
    apply(&mut state, &storage_tx(alice, 0, 1, 0, register)).unwrap();
    place(&mut state);
    state.bud.ack_all(&key);
    let endowment = custody_endowment_account();

    // Bob binds his NFT to Alice's public object: he pays its share.
    let nft = mint_bud_nft(&mut state, bob, key);
    let share = state
        .bud
        .reference_fee(bob.as_bytes(), &key, state.epoch_index)
        .unwrap();
    assert!(share > 0);
    let (bob_before, pool_before) = (state.get_balance(&bob), state.get_balance(&endowment));
    let deposited = state.bud.object(&key).unwrap().endowment.total_deposited;
    let bind = BudTx::BindNft { nft, object: key };
    apply(&mut state, &storage_tx(bob, 0, 1, 0, bind)).unwrap();
    assert_eq!(bob_before - state.get_balance(&bob), 1 + share);
    assert_eq!(state.get_balance(&endowment) - pool_before, share);
    assert!(state.bud.object(&key).unwrap().endowment.total_deposited > deposited);

    // Alice deletes it: it is handed over, and she pays the handover fee.
    let fee = state.bud.params().fees.min_fee;
    let (alice_before, pool_before) = (state.get_balance(&alice), state.get_balance(&endowment));
    let delete = BudTx::DeleteObject { object: key };
    apply(&mut state, &storage_tx(alice, 1, 1, 0, delete)).unwrap();
    assert!(state.bud.is_retiring(&key));
    assert_eq!(alice_before - state.get_balance(&alice), 1 + fee);
    assert_eq!(state.get_balance(&endowment) - pool_before, fee);

    // At the seed epoch Bob owns it.
    place(&mut state);
    assert_eq!(state.bud.object(&key).unwrap().owner, *bob.as_bytes());
}

/// A grant may name any last epoch and a catalog pointer never goes, so for a
/// base fee each they filled the tables every later root hashes. Past the
/// free rows each locks a deposit, and a grant's comes back when it ended.
#[cfg(not(miri))]
#[test]
fn a_lasting_storage_row_locks_a_deposit_once_the_table_is_large() {
    use crate::bud::grants::{build_grant, compute_grant_tag, Capsule, GrantPolicy, GrantTerms};
    use crate::bud::keys::{derive_grant_revoke_secret, derive_object_content_key};
    use crate::bud::pipeline::prepare_sealed_upload;
    use crate::crypto::hpke::HpkeKeyPair;

    let deposit = crate::tokenomics::pool_deposit::crowding_floor(1, 2);
    let owner = Address::from([42u8; 32]);
    let mut state = AccountState::new();
    let start = 50_000 + 3 * deposit;
    state.add_balance(&owner, start);
    bond_custodians(&mut state, &[60, 61, 62, 63]);
    let secret = [0x82u8; 32];
    let content_key = derive_object_content_key(&secret, 1);
    let limits = BudLimits::default();
    let up = prepare_sealed_upload(b"a catalog", &content_key, [5; 32], &P, &limits, space());
    let record = up.unwrap().record;
    let object = record.commitment;
    let mut nonce = 0;
    let mut send = |state: &mut AccountState, inner: BudTx| {
        let before = state.get_balance(&owner);
        apply(state, &storage_tx(owner, nonce, 1, 0, inner))?;
        nonce += 1;
        // What it cost beside the fee.
        Ok::<_, String>(before - 1 - state.get_balance(&owner))
    };
    let register = BudTx::RegisterObject {
        record,
        lifetime_epochs: 20,
        gateway: None,
        max_fee: None,
        ticket: None,
    };
    send(&mut state, register).unwrap();
    place(&mut state);
    for holder in [60u8, 61, 62, 63].map(|id| Address::from([id; 32])) {
        state.add_balance(&holder, 1_000);
        let ack = BudTx::CustodyAck { object };
        apply(&mut state, &storage_tx(holder, 0, 1, 0, ack)).unwrap();
    }
    let nft = mint_bud_nft(&mut state, owner, object);
    send(&mut state, BudTx::BindNft { nft, object }).unwrap();

    let grant = |n: u8| {
        let nonce = [n; 32];
        let tag = compute_grant_tag(&nft, &nonce);
        let revoke_secret = derive_grant_revoke_secret(&secret, &nft, &nonce);
        let reader = HpkeKeyPair::from_seed(&[0xB4; 32]).unwrap();
        let capsule = Capsule::direct(reader.public_key(), &tag, &object, &content_key).unwrap();
        let terms = GrantTerms {
            revoke_secret: &revoke_secret,
            capsule: &capsule,
            policy: GrantPolicy::DIRECT,
            expires_at_epoch: 18,
            opens_at_epoch: 0,
        };
        let (row, capsule) = build_grant(&nft, &nonce, &terms, 0).unwrap();
        let issue = BudTx::IssueViewGrant {
            nft,
            grant_nonce: nonce,
            row,
            capsule,
        };
        let revoke = BudTx::RevokeViewGrant {
            grant_tag: tag,
            revoke_secret,
        };
        (issue, revoke)
    };
    let catalog = |n: u8| BudTx::SetCatalog {
        tag: [n; 32],
        object,
    };
    let held = |state: &AccountState| state.total_pool_deposit_supply();
    let earlier = held(&state);

    // Quiet tables ask for nothing.
    assert_eq!(send(&mut state, grant(1).0), Ok(0));
    assert_eq!(send(&mut state, catalog(1)), Ok(0));

    state.bud.crowd_lasting_rows(1_000);
    let (issue, revoke) = grant(2);
    assert_eq!(send(&mut state, issue), Ok(deposit));
    assert_eq!(send(&mut state, catalog(2)), Ok(deposit));
    // A pointer that moves takes no new row, and a revoked grant keeps its
    // place until it would have ended.
    assert_eq!(send(&mut state, catalog(1)), Ok(0));
    assert_eq!(send(&mut state, catalog(2)), Ok(0));
    assert_eq!(send(&mut state, revoke), Ok(0));
    state.advance_epoch(0, DEFAULT_CHAIN_ID);
    assert_eq!(held(&state) - earlier, u128::from(2 * deposit));

    // Whoever cannot pay the deposit opens no row.
    state.get_or_create(&owner).balance = deposit;
    assert_eq!(
        send(&mut state, grant(3).0),
        Err("crowded_table_deposit".to_string())
    );

    // The grant's last epoch passed: its deposit is back, the catalog's stays.
    let before = state.get_balance(&owner);
    state.bud.expire(18);
    state.advance_epoch(0, DEFAULT_CHAIN_ID);
    assert_eq!(held(&state) - earlier, u128::from(deposit));
    assert_eq!(state.get_balance(&owner), before + deposit);
}
