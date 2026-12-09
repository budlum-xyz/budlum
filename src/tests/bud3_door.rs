//! The B.U.D. 3.0 storage door end to end: the transaction envelope, the
//! wire codec, the executor and the state root.

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::execution::executor::Executor;
use crate::network::proto_conversions::pb;
use crate::storage::bud3::fees::custody_endowment_account;
use crate::storage::bud3::limits::{Bud3Limits, Profile};
use crate::storage::bud3::pipeline::{prepare_public_upload, view_public};
use crate::storage::bud3::placement::{Class, Share};
use crate::storage::bud3::tx::StorageTxV3;
use crate::tokenomics::reward_pool::reward_pool_account;

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};

fn storage_tx(from: Address, nonce: u64, fee: u64, amount: u64, inner: StorageTxV3) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        amount,
        fee,
        nonce,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        TransactionType::StorageV3(Box::new(inner)),
    )
}

fn apply(state: &mut AccountState, t: &Transaction) -> Result<(), String> {
    Executor::apply_transaction_checked(state, t).map_err(|e| e.code().to_string())
}

fn mint_bud3_nft(state: &mut AccountState, owner: Address, key: [u8; 32]) -> [u8; 32] {
    let id = state
        .nft_registry
        .mint(
            owner,
            crate::storage::content_id::ContentId(key),
            state.epoch_index,
            None,
        )
        .expect("mint nft");
    crate::socialfi::nft_folders::derive_bud3_nft_id(id)
}

#[test]
fn register_bind_and_view_through_the_executor() {
    let uploader = Address::from([1u8; 32]);
    let holder = Address::from([10u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 10_000);
    state.add_balance(&holder, 1_000);
    for id in [10u8, 11] {
        state.add_validator(Address::from([id; 32]), 50_000);
    }
    let empty_root = state.calculate_state_root();

    let content = b"stored on the testnet".repeat(20);
    let up = prepare_public_upload(&content, &P, &Bud3Limits::default(), 12).unwrap();
    let key = up.record.commitment;
    let shares = (0..up.segments.len() as u64)
        .flat_map(|seg| {
            (0..2u8).map(move |h| {
                (
                    seg,
                    Share {
                        validator: [10 + h; 32],
                        class: Class::Full,
                        first_esi: u32::from(h) * 6,
                        symbols: 6,
                    },
                )
            })
        })
        .collect();
    let register = storage_tx(
        uploader,
        0,
        1,
        0,
        StorageTxV3::RegisterObject {
            record: up.record.clone(),
            shares,
            lifetime_epochs: 100,
        },
    );

    // The transaction survives the wire codec unchanged.
    let wire = pb::ProtoTransaction::from(&register);
    assert_eq!(
        Transaction::try_from(wire).unwrap().tx_type,
        register.tx_type
    );

    apply(&mut state, &register).unwrap();
    assert!(state.bud3_registry.object(&key).is_some());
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
    assert_eq!(
        state.get_balance(&crate::storage::bud3::fees::custody_endowment_account()),
        950
    );
    assert_eq!(
        state.get_balance(&crate::tokenomics::reward_pool::reward_pool_account()),
        50
    );

    apply(
        &mut state,
        &storage_tx(holder, 0, 1, 0, StorageTxV3::CustodyAck { object: key }),
    )
    .unwrap();
    let bound_nft = mint_bud3_nft(&mut state, uploader, key);
    apply(
        &mut state,
        &storage_tx(
            uploader,
            1,
            1,
            0,
            StorageTxV3::BindNft {
                nft: bound_nft,
                object: key,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.bud3_registry.refcount(&key), 1);

    // The RPC reads.
    use crate::storage::bud3::registry::Bud3Query;
    let obj = state.bud3_registry.query_json(&Bud3Query::Object(key));
    assert_eq!(obj["status"], "live");
    assert_eq!(obj["references"], 1);
    let custody = state
        .bud3_registry
        .query_json(&Bud3Query::Custody([10; 32]));
    assert_eq!(custody["shares"][0]["confirmed"], true);
    assert!(state
        .bud3_registry
        .query_json(&Bud3Query::Object([0; 32]))
        .is_null());

    // A viewer rebuilds the content from the holders' symbols.
    let symbols = up.segments.concat().into_iter().filter(|s| s.esi % 4 != 0);
    assert_eq!(view_public(&up.record, symbols).unwrap(), content);
}

#[test]
fn the_door_refuses_value_and_bad_steps_without_writing() {
    let from = Address::from([2u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&from, 1_000);
    let root = state.calculate_state_root();
    let burn = StorageTxV3::BurnReference { nft: [9; 32] };
    assert_eq!(
        apply(&mut state, &storage_tx(from, 0, 1, 5, burn.clone())),
        Err("storage_v3_amount_nonzero".to_string())
    );
    assert_eq!(
        apply(&mut state, &storage_tx(from, 0, 1, 0, burn)),
        Err("storage_v3_refused".to_string())
    );
    assert_eq!(state.calculate_state_root(), root);
    assert_eq!(state.get_balance(&from), 1_000);
}

#[test]
fn the_epoch_boundary_expires_and_audits() {
    let uploader = Address::from([3u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 10_000);
    state.add_validator(Address::from([11u8; 32]), 50_000);
    state.add_validator(Address::from([12u8; 32]), 50_000);
    let up = prepare_public_upload(b"short lease", &P, &Bud3Limits::default(), 6).unwrap();
    let key = up.record.commitment;
    let shares = vec![
        (
            0,
            Share {
                validator: [11; 32],
                class: Class::Full,
                first_esi: 0,
                symbols: 3,
            },
        ),
        (
            0,
            Share {
                validator: [12; 32],
                class: Class::Full,
                first_esi: 3,
                symbols: 3,
            },
        ),
    ];
    let t = storage_tx(
        uploader,
        0,
        1,
        0,
        StorageTxV3::RegisterObject {
            record: up.record,
            shares,
            lifetime_epochs: 2,
        },
    );
    apply(&mut state, &t).unwrap();
    // Confirm custody from both validators so the expired object earns a deletion tombstone.
    for id in [11u8, 12] {
        let holder = Address::from([id; 32]);
        state.add_balance(&holder, 1_000);
        apply(
            &mut state,
            &storage_tx(holder, 0, 1, 0, StorageTxV3::CustodyAck { object: key }),
        )
        .unwrap();
    }
    let start = state.epoch_index;
    for _ in 0..3 {
        state.advance_epoch(0, DEFAULT_CHAIN_ID);
    }
    assert!(state.epoch_index > start + 2);
    assert!(
        state.bud3_registry.object(&key).is_none(),
        "the unpaid object expired"
    );
    assert!(state.bud3_registry.tombstone(&key).is_some());
}

#[test]
fn closed_codecs_refuse_on_testnet() {
    use crate::core::chain_config::Network;

    let uploader = Address::from([4u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 1_000);
    for id in [10u8, 11] {
        state.add_validator(Address::from([id; 32]), 50_000);
    }
    let root = state.calculate_state_root();
    let content = b"closed codecs carry no content".repeat(20);
    let up = prepare_public_upload(&content, &P, &Bud3Limits::default(), 12).unwrap();
    let shares: Vec<(u64, Share)> = (0..up.segments.len() as u64)
        .flat_map(|seg| {
            (0..2u8).map(move |h| {
                (
                    seg,
                    Share {
                        validator: [10 + h; 32],
                        class: Class::Full,
                        first_esi: u32::from(h) * 6,
                        symbols: 6,
                    },
                )
            })
        })
        .collect();
    // Reserved (9) and unregistered (27+) codec ids are refused with CodecNotOpen.
    for closed in [9u16, 27, 99] {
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
            TransactionType::StorageV3(Box::new(StorageTxV3::RegisterObject {
                record,
                shares: shares.clone(),
                lifetime_epochs: 100,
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
    use crate::storage::bud3::registry::Bud3Query;

    let uploader = Address::from([21u8; 32]);
    let confirmed_holder = Address::from([30u8; 32]);
    let unconfirmed_holder = Address::from([31u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 10_000);
    state.add_balance(&confirmed_holder, 1_000);
    for v_addr in [confirmed_holder, unconfirmed_holder] {
        state.add_validator(v_addr, 50_000);
    }

    let up =
        prepare_public_upload(b"endowment-priced payload", &P, &Bud3Limits::default(), 12).unwrap();
    let key = up.record.commitment;
    let shares = vec![
        (
            0,
            Share {
                validator: [30; 32],
                class: Class::Full,
                first_esi: 0,
                symbols: 6,
            },
        ),
        (
            0,
            Share {
                validator: [31; 32],
                class: Class::Full,
                first_esi: 6,
                symbols: 6,
            },
        ),
    ];

    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: up.record,
                shares,
                lifetime_epochs: 10,
            },
        ),
    )
    .unwrap();

    // 0.001 BUD minimum fee (1,000 base units) splits 950 to Custody Endowment and 50 to gateway.
    let obj = state.bud3_registry.query_json(&Bud3Query::Object(key));
    assert_eq!(obj["endowment"]["total_deposited"], 950);
    assert_eq!(obj["endowment"]["gateway_paid"], 50);

    // Only holder 30 acknowledges its share; holder 31 remains pending.
    apply(
        &mut state,
        &storage_tx(
            confirmed_holder,
            0,
            1,
            0,
            StorageTxV3::CustodyAck { object: key },
        ),
    )
    .unwrap();

    state.advance_epoch(0, DEFAULT_CHAIN_ID);
    let earned_confirmed = state.bud3_registry.validator_custody_credit(&[30; 32]);
    let earned_unconfirmed = state
        .bud3_registry
        .validator_custody_credit(unconfirmed_holder.as_bytes());
    let forfeited = state.bud3_registry.forfeited_security_pool_total();
    assert!(earned_confirmed > 0);
    assert_eq!(earned_unconfirmed, 0);
    assert!(forfeited > 0);

    // Renewing adds another 950 base units to the object's Custody Endowment.
    apply(
        &mut state,
        &storage_tx(
            uploader,
            1,
            1,
            0,
            StorageTxV3::RenewObject {
                object: key,
                extra_epochs: 10,
            },
        ),
    )
    .unwrap();
    let obj_after = state.bud3_registry.query_json(&Bud3Query::Object(key));
    assert_eq!(obj_after["endowment"]["total_deposited"], 1_900);
    assert_eq!(obj_after["endowment"]["gateway_paid"], 100);
}

#[test]
fn bud3_sealed_grant_issue_revoke_and_not_served() {
    use crate::crypto::hpke::HpkeKeyPair;
    use crate::storage::bud3::grants::{compute_grant_tag, grant_revoke_digest, GrantRow};
    use crate::storage::bud3::keys::{
        derive_grant_one_time_keypair, derive_object_content_key, open_key_package,
        seal_key_package, sign_with_grant_one_time_key,
    };
    use crate::storage::bud3::pipeline::{prepare_sealed_upload, view_sealed};
    use crate::storage::bud3::registry::Bud3Query;

    let owner = Address::from([41u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&owner, 50_000);
    for id in [50u8, 51] {
        state.add_validator(Address::from([id; 32]), 50_000);
    }

    let owner_secret = [0x91u8; 32];
    let content_key = derive_object_content_key(&owner_secret, 1);
    let plaintext = b"confidential sealed post shared via unlinkable X-Wing grant";
    let up = prepare_sealed_upload(
        plaintext,
        &content_key,
        [0x77; 24],
        &P,
        &Bud3Limits::default(),
        12,
    )
    .unwrap();
    let obj_commitment = up.record.commitment;
    let shares = vec![
        (
            0,
            Share {
                validator: [50; 32],
                class: Class::Full,
                first_esi: 0,
                symbols: 6,
            },
        ),
        (
            0,
            Share {
                validator: [51; 32],
                class: Class::Full,
                first_esi: 6,
                symbols: 6,
            },
        ),
    ];

    apply(
        &mut state,
        &storage_tx(
            owner,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: up.record.clone(),
                shares,
                lifetime_epochs: 20,
            },
        ),
    )
    .unwrap();

    let nft_id = mint_bud3_nft(&mut state, owner, obj_commitment);
    apply(
        &mut state,
        &storage_tx(
            owner,
            1,
            1,
            0,
            StorageTxV3::BindNft {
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
    let (one_time_seed, one_time_pk) =
        derive_grant_one_time_keypair(&owner_secret, &nft_id, &grant_nonce).unwrap();
    let sealed_pkg = seal_key_package(
        grantee_hpke.public_key(),
        &grant_tag,
        &obj_commitment,
        &content_key,
    )
    .unwrap();

    let row = GrantRow {
        grant_tag,
        one_time_pk,
        sealed_key_package: sealed_pkg,
        expires_at_epoch: 15,
    };
    apply(
        &mut state,
        &storage_tx(
            owner,
            2,
            1,
            0,
            StorageTxV3::IssueViewGrant {
                nft: nft_id,
                grant_nonce,
                row,
            },
        ),
    )
    .unwrap();

    // Active grant serves HPKE key package with zero content_id / issuer / grantee fields.
    let active_json = state.bud3_registry.query_json(&Bud3Query::Grant(grant_tag));
    assert_eq!(active_json["status"], "active");
    assert!(active_json.get("content_id").is_none());
    assert!(active_json.get("issuer").is_none());
    assert!(active_json.get("grantee").is_none());

    let served = state
        .bud3_registry
        .grant_row(&grant_tag)
        .expect("active grant must be served");
    let (opened_obj, opened_key) =
        open_key_package(&grantee_hpke, &grant_tag, &served.sealed_key_package).unwrap();
    assert_eq!(opened_obj, obj_commitment);
    let viewed = view_sealed(&up.record, &opened_key, up.segments.concat()).unwrap();
    assert_eq!(viewed, plaintext);

    let mut rpc = crate::storage::bud3::rpc::Bud3RpcService::default();
    let network = crate::storage::bud3::view::MemorySymbolNetwork::default();
    let placement = crate::storage::bud3::placement::PlacementRow {
        n_full: 0,
        s_full: 0,
        n_mobile: 0,
        s_mobile: 0,
    };
    for (epoch, expected) in [(14, true), (15, false)] {
        let response = rpc
            .handle(
                "bud_storageMayView",
                &serde_json::json!({
                    "grant_tag": hex::encode(grant_tag),
                    "current_epoch": epoch,
                }),
                &state.bud3_registry,
                &network,
                (&placement, &[], 0),
            )
            .unwrap();
        assert_eq!(response["may_view"], serde_json::json!(expected));
    }

    // RevokeViewGrant deletes the HPKE capsule so it is never served again.
    let revoke_sig =
        sign_with_grant_one_time_key(&one_time_seed, &grant_revoke_digest(&grant_tag)).unwrap();
    apply(
        &mut state,
        &storage_tx(
            owner,
            3,
            1,
            0,
            StorageTxV3::RevokeViewGrant {
                grant_tag,
                one_time_signature: revoke_sig,
            },
        ),
    )
    .unwrap();
    assert!(
        state.bud3_registry.grant_row(&grant_tag).is_none(),
        "revoked grant key package must never be served"
    );
    let revoked_json = state.bud3_registry.query_json(&Bud3Query::Grant(grant_tag));
    assert_eq!(revoked_json["status"], "revoked");
    assert!(revoked_json.get("sealed_key_package").is_none());
}

#[cfg(not(miri))]
#[test]
fn bud3_social_delete_crypto_shredding_and_tombstone() {
    use crate::crypto::hpke::HpkeKeyPair;
    use crate::storage::bud3::delete::GrantShredAuth;
    use crate::storage::bud3::grants::{compute_grant_tag, grant_revoke_digest, GrantRow};
    use crate::storage::bud3::keys::{
        derive_grant_one_time_keypair, derive_object_content_key, seal_key_package,
        sign_with_grant_one_time_key,
    };
    use crate::storage::bud3::pipeline::prepare_sealed_upload;

    let owner = Address::from([42u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&owner, 50_000);
    for id in [60u8, 61] {
        state.add_validator(Address::from([id; 32]), 50_000);
    }

    let owner_secret = [0x82u8; 32];
    let content_key = derive_object_content_key(&owner_secret, 1);
    let up = prepare_sealed_upload(
        b"social post with cryptographic erasure on delete",
        &content_key,
        [0x55; 24],
        &P,
        &Bud3Limits::default(),
        12,
    )
    .unwrap();
    let obj_commitment = up.record.commitment;
    let shares = vec![
        (
            0,
            Share {
                validator: [60; 32],
                class: Class::Full,
                first_esi: 0,
                symbols: 6,
            },
        ),
        (
            0,
            Share {
                validator: [61; 32],
                class: Class::Full,
                first_esi: 6,
                symbols: 6,
            },
        ),
    ];

    apply(
        &mut state,
        &storage_tx(
            owner,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: up.record,
                shares,
                lifetime_epochs: 20,
            },
        ),
    )
    .unwrap();
    for holder_byte in [60u8, 61] {
        let holder = Address::from([holder_byte; 32]);
        state.add_balance(&holder, 1_000);
        apply(
            &mut state,
            &storage_tx(
                holder,
                0,
                1,
                0,
                StorageTxV3::CustodyAck {
                    object: obj_commitment,
                },
            ),
        )
        .unwrap();
    }
    let nft_id = mint_bud3_nft(&mut state, owner, obj_commitment);
    apply(
        &mut state,
        &storage_tx(
            owner,
            1,
            1,
            0,
            StorageTxV3::BindNft {
                nft: nft_id,
                object: obj_commitment,
            },
        ),
    )
    .unwrap();

    let grantee = HpkeKeyPair::from_seed(&[0xB4u8; 32]).unwrap();
    let grant_nonce = [0x99; 32];
    let grant_tag = compute_grant_tag(&nft_id, &grant_nonce);
    let (one_time_seed, one_time_pk) =
        derive_grant_one_time_keypair(&owner_secret, &nft_id, &grant_nonce).unwrap();
    let sealed_pkg = seal_key_package(
        grantee.public_key(),
        &grant_tag,
        &obj_commitment,
        &content_key,
    )
    .unwrap();
    apply(
        &mut state,
        &storage_tx(
            owner,
            2,
            1,
            0,
            StorageTxV3::IssueViewGrant {
                nft: nft_id,
                grant_nonce,
                row: GrantRow {
                    grant_tag,
                    one_time_pk,
                    sealed_key_package: sealed_pkg,
                    expires_at_epoch: 20,
                },
            },
        ),
    )
    .unwrap();

    let shred_sig =
        sign_with_grant_one_time_key(&one_time_seed, &grant_revoke_digest(&grant_tag)).unwrap();
    apply(
        &mut state,
        &storage_tx(
            owner,
            3,
            1,
            0,
            StorageTxV3::SocialDelete {
                nft: nft_id,
                grant_shreds: vec![GrantShredAuth {
                    grant_tag,
                    one_time_signature: shred_sig,
                }],
            },
        ),
    )
    .unwrap();

    assert!(state.bud3_registry.grant_row(&grant_tag).is_none());
    assert!(state.bud3_registry.object(&obj_commitment).is_none());
    assert!(state.bud3_registry.is_tombstoned(&obj_commitment));
}

#[test]
fn bud3_public_dedup_sealed_isolation_and_dependency_rules() {
    use crate::storage::bud3::keys::derive_object_content_key;
    use crate::storage::bud3::pipeline::prepare_sealed_upload;
    use crate::storage::bud3::registry::RegistryError;

    let alice = Address::from([71u8; 32]);
    let bob = Address::from([72u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&alice, 50_000);
    state.add_balance(&bob, 50_000);
    for id in [80u8, 81] {
        state.add_validator(Address::from([id; 32]), 50_000);
    }

    let shares = vec![
        (
            0,
            Share {
                validator: [80; 32],
                class: Class::Full,
                first_esi: 0,
                symbols: 6,
            },
        ),
        (
            0,
            Share {
                validator: [81; 32],
                class: Class::Full,
                first_esi: 6,
                symbols: 6,
            },
        ),
    ];

    // Public dedup across two uploaders shares one physical object commitment
    // once the initial custody shares are confirmed.
    let pub_up =
        prepare_public_upload(b"shared public content", &P, &Bud3Limits::default(), 12).unwrap();
    let pub_key = pub_up.record.commitment;
    for holder in [80u8, 81] {
        state.add_balance(&Address::from([holder; 32]), 1_000);
    }
    apply(
        &mut state,
        &storage_tx(
            alice,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: pub_up.record.clone(),
                shares: shares.clone(),
                lifetime_epochs: 10,
            },
        ),
    )
    .unwrap();
    for holder in [80u8, 81] {
        apply(
            &mut state,
            &storage_tx(
                Address::from([holder; 32]),
                0,
                1,
                0,
                StorageTxV3::CustodyAck { object: pub_key },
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
            StorageTxV3::RegisterObject {
                record: pub_up.record,
                shares: shares.clone(),
                lifetime_epochs: 15,
            },
        ),
    )
    .unwrap();
    assert_eq!(
        state.get_balance(&bob),
        bob_before - 1,
        "deduplicated registration pays only the tx fee"
    );
    let alice_nft = mint_bud3_nft(&mut state, alice, pub_key);
    let bob_nft = mint_bud3_nft(&mut state, bob, pub_key);
    apply(
        &mut state,
        &storage_tx(
            alice,
            1,
            1,
            0,
            StorageTxV3::BindNft {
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
            StorageTxV3::BindNft {
                nft: bob_nft,
                object: pub_key,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.bud3_registry.refcount(&pub_key), 2);

    // Burning Bob's NFT leaves Alice's reference alive; a non-owner cannot burn
    // another account's sole remaining reference, and Alice's last burn tombstones.
    apply(
        &mut state,
        &storage_tx(bob, 2, 1, 0, StorageTxV3::BurnReference { nft: bob_nft }),
    )
    .unwrap();
    assert_eq!(state.bud3_registry.refcount(&pub_key), 1);
    assert!(state.bud3_registry.object(&pub_key).is_some());

    assert!(apply(
        &mut state,
        &storage_tx(bob, 3, 1, 0, StorageTxV3::BurnReference { nft: alice_nft }),
    )
    .is_err());
    assert_eq!(state.bud3_registry.refcount(&pub_key), 1);
    assert!(state.bud3_registry.object(&pub_key).is_some());
    assert!(!state.bud3_registry.is_tombstoned(&pub_key));
    apply(
        &mut state,
        &storage_tx(
            alice,
            2,
            1,
            0,
            StorageTxV3::BurnReference { nft: alice_nft },
        ),
    )
    .unwrap();
    assert!(state.bud3_registry.is_tombstoned(&pub_key));

    // Sealed isolation: identical plaintext from Alice and Bob produces isolated objects.
    let alice_sealed = prepare_sealed_upload(
        b"identical secret bytes",
        &derive_object_content_key(&[0xAA; 32], 1),
        [0x11; 24],
        &P,
        &Bud3Limits::default(),
        12,
    )
    .unwrap();
    let bob_sealed = prepare_sealed_upload(
        b"identical secret bytes",
        &derive_object_content_key(&[0xBB; 32], 1),
        [0x22; 24],
        &P,
        &Bud3Limits::default(),
        12,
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
            StorageTxV3::RegisterObject {
                record: alice_sealed.record,
                shares: shares.clone(),
                lifetime_epochs: 10,
            },
        ),
    )
    .unwrap();
    for holder in [80u8, 81] {
        apply(
            &mut state,
            &storage_tx(
                Address::from([holder; 32]),
                1,
                1,
                0,
                StorageTxV3::CustodyAck { object: alice_base },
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
            StorageTxV3::RegisterObject {
                record: bob_sealed.record,
                shares: shares.clone(),
                lifetime_epochs: 10,
            },
        ),
    )
    .unwrap();

    // Cross-owner base dependency is refused.
    assert_eq!(
        state.bud3_registry.register_dependency(bob_obj, alice_base),
        Err(RegistryError::CrossOwnerDependency)
    );

    // Same-owner base dependency protects the base object until detached.
    let alice_delta = prepare_sealed_upload(
        b"alice delta edit",
        &derive_object_content_key(&[0xAA; 32], 2),
        [0x33; 24],
        &P,
        &Bud3Limits::default(),
        12,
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
            StorageTxV3::RegisterObject {
                record: alice_delta.record,
                shares,
                lifetime_epochs: 10,
            },
        ),
    )
    .unwrap();
    let base_nft = mint_bud3_nft(&mut state, alice, alice_base);
    apply(
        &mut state,
        &storage_tx(
            alice,
            5,
            1,
            0,
            StorageTxV3::BindNft {
                nft: base_nft,
                object: alice_base,
            },
        ),
    )
    .unwrap();
    state
        .bud3_registry
        .register_dependency(delta_key, alice_base)
        .unwrap();
    assert_eq!(state.bud3_registry.refcount(&alice_base), 2);
    assert!(
        apply(
            &mut state,
            &storage_tx(alice, 6, 1, 0, StorageTxV3::BurnReference { nft: base_nft }),
        )
        .is_err(),
        "base object with live dependent must refuse deletion"
    );
    state
        .bud3_registry
        .detach_dependency(&delta_key, &alice_base, 0);
    apply(
        &mut state,
        &storage_tx(alice, 6, 1, 0, StorageTxV3::BurnReference { nft: base_nft }),
    )
    .unwrap();
    assert!(state.bud3_registry.is_tombstoned(&alice_base));
}

#[test]
fn bud3_decline_content_reassigns_and_release_shares_lowers_quota_without_penalty() {
    use crate::storage::bud3::repair::build_segment_repair;

    let uploader = Address::from([90u8; 32]);
    let holder_a = Address::from([91u8; 32]);
    let holder_b = Address::from([92u8; 32]);
    let repairer = Address::from([93u8; 32]);
    let replacement = Address::from([94u8; 32]);

    let mut state = AccountState::new();
    for addr in [uploader, holder_a, holder_b, repairer, replacement] {
        state.add_balance(&addr, 20_000);
    }
    for v_addr in [holder_a, holder_b, repairer, replacement] {
        state.add_validator(v_addr, 50_000);
    }
    state
        .bud3_registry
        .set_validator_quota(*holder_b.as_bytes(), 100_000);

    let payload = b"content subject to voluntary decline and share release";
    let up = prepare_public_upload(payload, &P, &Bud3Limits::default(), 16).unwrap();
    let obj_key = up.record.commitment;
    let content_id = up.record.content_id;

    let shares = vec![
        (
            0,
            Share {
                validator: *holder_a.as_bytes(),
                class: Class::Full,
                first_esi: 0,
                symbols: 8,
            },
        ),
        (
            0,
            Share {
                validator: *holder_b.as_bytes(),
                class: Class::Full,
                first_esi: 8,
                symbols: 8,
            },
        ),
    ];

    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: up.record.clone(),
                shares,
                lifetime_epochs: 20,
            },
        ),
    )
    .unwrap();

    // Holder A declines the content: no balance penalty beyond tx fee, and segment 0 becomes due for repair.
    let bal_before = state.get_balance(&holder_a);
    apply(
        &mut state,
        &storage_tx(
            holder_a,
            0,
            1,
            0,
            StorageTxV3::DeclineContent {
                content: content_id,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.get_balance(&holder_a), bal_before - 1);
    assert_eq!(state.bud3_registry.repairs_due(&obj_key), vec![0]);

    // Advance block height to the rendezvous handover slot assigned to `repairer`.
    let candidates: Vec<_> = [holder_a, holder_b, repairer, replacement]
        .into_iter()
        .map(|a| crate::storage::bud3::placement::Candidate {
            validator: *a.as_bytes(),
            account: *a.as_bytes(),
            class: Class::Full,
            stake: 50_000,
            free_quota_bytes: u64::MAX,
            network: None,
        })
        .collect();
    let repair_height = (0u64..8)
        .map(|slot| slot * crate::storage::bud3::repair::REPAIR_HANDOVER_BLOCKS)
        .find(|&h| {
            crate::storage::bud3::repair::assign_repairer(&obj_key, 0, &candidates, h)
                == Some(*repairer.as_bytes())
        })
        .expect("repairer is assigned a handover slot");
    state.current_block_height = repair_height;

    // An unauthorized non-validator (uploader) cannot submit RecordRepair.
    let rogue_prep = build_segment_repair(
        uploader.as_bytes(),
        0,
        up.record.object_len,
        &P,
        16,
        &[(*replacement.as_bytes(), Class::Full, 8)],
        up.segments[0].clone(),
    )
    .unwrap();
    assert!(apply(
        &mut state,
        &storage_tx(
            uploader,
            1,
            1,
            0,
            StorageTxV3::RecordRepair {
                object: obj_key,
                segment: 0,
                new_shares: rogue_prep.new_shares,
                new_symbols: rogue_prep.new_symbols,
                new_root: rogue_prep.new_root,
                witness: crate::storage::bud3::repair::RepairWitness::ProvenSymbols(
                    rogue_prep.witness
                ),
            },
        ),
    )
    .is_err());

    // Repairer reconstructs segment 0 and assigns fresh ESIs (16..24) to `replacement`.
    let prep = build_segment_repair(
        repairer.as_bytes(),
        0,
        up.record.object_len,
        &P,
        16,
        &[(*replacement.as_bytes(), Class::Full, 8)],
        up.segments[0].clone(),
    )
    .unwrap();
    apply(
        &mut state,
        &storage_tx(
            repairer,
            0,
            1,
            0,
            StorageTxV3::RecordRepair {
                object: obj_key,
                segment: 0,
                new_shares: prep.new_shares,
                new_symbols: prep.new_symbols,
                new_root: prep.new_root,
                witness: crate::storage::bud3::repair::RepairWitness::ProvenSymbols(prep.witness),
            },
        ),
    )
    .unwrap();

    // Replacement confirms its share; Holder B voluntarily releases its share and lowers quota without penalty.
    apply(
        &mut state,
        &storage_tx(
            replacement,
            0,
            1,
            0,
            StorageTxV3::CustodyAck { object: obj_key },
        ),
    )
    .unwrap();
    let holder_b_before = state.get_balance(&holder_b);
    apply(
        &mut state,
        &storage_tx(
            holder_b,
            0,
            1,
            0,
            StorageTxV3::ReleaseShares {
                object: obj_key,
                segment: Some(0),
                lower_quota_bytes: 40_000,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.get_balance(&holder_b), holder_b_before - 1);
    assert_eq!(
        state.bud3_registry.validator_quota(holder_b.as_bytes()),
        60_000
    );
}

#[test]
fn bud3_missed_audit_does_not_slash_and_custody_proof_verifies() {
    use crate::storage::bud3::custody::{prove, symbol_leaf, PPM};
    use crate::storage::bud3::registry::AuditParams;

    let uploader = Address::from([101u8; 32]);
    let honest_holder = Address::from([102u8; 32]);
    let sleepy_holder = Address::from([103u8; 32]);
    let mut state = AccountState::new();
    for addr in [uploader, honest_holder, sleepy_holder] {
        state.add_balance(&addr, 50_000);
    }
    for v_addr in [honest_holder, sleepy_holder] {
        state.add_validator(v_addr, 50_000);
    }

    let up =
        prepare_public_upload(b"audited custody payload", &P, &Bud3Limits::default(), 12).unwrap();
    let obj_key = up.record.commitment;
    let shares = vec![
        (
            0,
            Share {
                validator: *honest_holder.as_bytes(),
                class: Class::Full,
                first_esi: 0,
                symbols: 6,
            },
        ),
        (
            0,
            Share {
                validator: *sleepy_holder.as_bytes(),
                class: Class::Full,
                first_esi: 6,
                symbols: 6,
            },
        ),
    ];
    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: up.record,
                shares,
                lifetime_epochs: 20,
            },
        ),
    )
    .unwrap();
    apply(
        &mut state,
        &storage_tx(
            honest_holder,
            0,
            1,
            0,
            StorageTxV3::CustodyAck { object: obj_key },
        ),
    )
    .unwrap();
    apply(
        &mut state,
        &storage_tx(
            sleepy_holder,
            0,
            1,
            0,
            StorageTxV3::CustodyAck { object: obj_key },
        ),
    )
    .unwrap();

    // Open guaranteed audits (100% probability, 1-epoch window) for both confirmed holders.
    let opened = state.bud3_registry.open_audits(
        &[0x55; 32],
        1,
        &AuditParams {
            full_ppm: PPM,
            mobile_ppm: PPM,
            full_window: 1,
            mobile_window: 1,
        },
    );
    assert_eq!(opened, 2);

    // Honest holder builds and submits a valid CustodyProofBatch.
    let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
        .iter()
        .map(|s| (s.esi, symbol_leaf(&s.data)))
        .collect();
    let open_honest = state
        .bud3_registry
        .open_audits_for(honest_holder.as_bytes());
    assert_eq!(open_honest.len(), 1);
    let (_, audit, _) = open_honest[0];
    let pos = usize::try_from(audit.position).unwrap();
    let sub = usize::try_from(audit.sub_block).unwrap();
    let proof = prove(0, &leaves, pos, &up.segments[0][pos].data, sub).unwrap();
    apply(
        &mut state,
        &storage_tx(
            honest_holder,
            1,
            1,
            0,
            StorageTxV3::CustodyProofBatch {
                proofs: vec![(obj_key, proof)],
            },
        ),
    )
    .unwrap();

    // Sleepy holder misses its window at epoch 3: balance is untouched (zero slash!),
    // while its missed-window reward routes to the security pool.
    let sleepy_balance_before = state.get_balance(&sleepy_holder);
    let missed = state.bud3_registry.close_windows(3);
    assert_eq!(missed, 1);
    assert_eq!(state.get_balance(&sleepy_holder), sleepy_balance_before);
    assert!(
        state
            .bud3_registry
            .validator_custody_credit(honest_holder.as_bytes())
            > 0
    );
    assert_eq!(
        state
            .bud3_registry
            .validator_custody_credit(sleepy_holder.as_bytes()),
        0
    );
}

#[test]
fn bud3_e2e_upload_register_view() {
    use crate::storage::bud3::placement::Candidate;
    use crate::storage::bud3::placement::PlacementRow;
    use crate::storage::bud3::rpc::Bud3RpcService;
    use crate::storage::bud3::upload::UploadSessionManager;
    use crate::storage::bud3::view::{
        view_from_network, MemorySymbolNetwork, MIN_PAID_VIEW_FEE_ATOMS,
    };

    let uploader = Address::from([111u8; 32]);
    let payer = Address::from([112u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 100_000);
    state.add_balance(&payer, 100_000);
    for i in 0..4u8 {
        state.add_validator(Address::from([120 + i; 32]), 50_000);
    }

    let candidates: Vec<Candidate> = (0..4u8)
        .map(|i| Candidate {
            validator: [120 + i; 32],
            account: [120 + i; 32],
            class: Class::Full,
            stake: 5_000,
            free_quota_bytes: u64::MAX,
            network: None,
        })
        .collect();
    let row = PlacementRow {
        n_full: 2,
        s_full: 6,
        n_mobile: 0,
        s_mobile: 0,
    };

    let original =
        b"full B.U.D. 3.0 upload -> block register -> second-device network view".repeat(25);
    let mut upload_mgr = UploadSessionManager::new(Bud3Limits::default());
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
        .finish_session(sid, &P, &row, &candidates, &state.bud3_registry, 1_002)
        .unwrap();
    let obj_key = finished.record.commitment;

    // Commit RegisterObject on chain through Executor::apply_transaction.
    apply(
        &mut state,
        &storage_tx(uploader, 0, 1, 0, finished.unsigned_tx.clone()),
    )
    .unwrap();

    // Distribute coded symbols to the assigned custody holders on the network.
    let mut net = MemorySymbolNetwork::default();
    if let StorageTxV3::RegisterObject { shares, .. } = &finished.unsigned_tx {
        for (seg, sh) in shares {
            let start = sh.first_esi as usize;
            let end = start + sh.symbols as usize;
            net.store_holder_share(
                sh.validator,
                obj_key,
                *seg,
                finished.segments[*seg as usize][start..end].to_vec(),
            );
        }
    }

    // Second device reconstructs bit-identical content from network holders.
    let recovered = view_from_network(&state.bud3_registry, &obj_key, None, &net).unwrap();
    assert_eq!(recovered, original);

    // RPC service serves `bud_storageGetContent` only after on-chain PayFallbackView and runs reveal sessions from network.
    let receipt_id = [0x5A; 32];
    let mut rpc = Bud3RpcService::default();
    assert!(rpc
        .handle(
            "bud_storageGetContent",
            &serde_json::json!({
                "payer": hex::encode(payer.as_bytes()),
                "object": hex::encode(obj_key),
                "receipt_id": hex::encode(receipt_id),
                "fee_paid_atoms": 0
            }),
            &state.bud3_registry,
            &net,
            (&row, &candidates, 1_005),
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
            &state.bud3_registry,
            &net,
            (&row, &candidates, 1_005),
        )
        .is_err());

    let payer_before = state.get_balance(&payer);
    let endow_before = state.get_balance(&custody_endowment_account());
    let pool_before = state.get_balance(&reward_pool_account());
    apply(
        &mut state,
        &storage_tx(
            payer,
            0,
            1,
            0,
            StorageTxV3::PayFallbackView {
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
    assert!(state.get_balance(&custody_endowment_account()) > endow_before);
    assert!(state.get_balance(&reward_pool_account()) > pool_before);

    let paid_resp = rpc
        .handle(
            "bud_storageGetContent",
            &serde_json::json!({
                "payer": hex::encode(payer.as_bytes()),
                "object": hex::encode(obj_key),
                "receipt_id": hex::encode(receipt_id),
                "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS
            }),
            &state.bud3_registry,
            &net,
            (&row, &candidates, 1_005),
        )
        .unwrap();
    assert_eq!(
        hex::decode(paid_resp["content_hex"].as_str().unwrap()).unwrap(),
        original
    );
}

#[test]
fn bud3_e2e_replace_object_preserves_nft_binding_and_slashes_mismatch() {
    use crate::crypto::pq::ml_dsa_public_key;
    use crate::crypto::scheme::SchemeId;
    use crate::storage::bud3::pipeline::prepare_public_upload;
    use crate::storage::bud3::replace::sign_replace_attestation;

    let alice = Address::from([131u8; 32]);
    let proposer = Address::from([201u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&alice, 100_000);
    state.add_balance(&proposer, 100_000);
    for id in [201u8, 202, 203] {
        let v_addr = Address::from([id; 32]);
        state.add_validator(v_addr, 50_000);
        state.get_validator_mut(&v_addr).unwrap().pq_public_key =
            ml_dsa_public_key(SchemeId::ML_DSA_65, &[id; 32]).unwrap();
    }

    let body: Vec<u8> = (0..750u32)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes())
        .collect();
    let old_up = prepare_public_upload(&body, &P, &Bud3Limits::default(), 48).unwrap();
    let old_key = old_up.record.commitment;
    let old_shares: Vec<(u64, Share)> = (0..old_up.segments.len() as u64)
        .flat_map(|seg| {
            [
                (
                    seg,
                    Share {
                        validator: [201; 32],
                        class: Class::Full,
                        first_esi: 0,
                        symbols: 16,
                    },
                ),
                (
                    seg,
                    Share {
                        validator: [202; 32],
                        class: Class::Full,
                        first_esi: 16,
                        symbols: 16,
                    },
                ),
                (
                    seg,
                    Share {
                        validator: [203; 32],
                        class: Class::Full,
                        first_esi: 32,
                        symbols: 16,
                    },
                ),
            ]
        })
        .collect();
    let nft = mint_bud3_nft(&mut state, alice, old_key);
    apply(
        &mut state,
        &storage_tx(
            alice,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: old_up.record.clone(),
                shares: old_shares,
                lifetime_epochs: 20,
            },
        ),
    )
    .unwrap();
    apply(
        &mut state,
        &storage_tx(
            alice,
            1,
            1,
            0,
            StorageTxV3::BindNft {
                nft,
                object: old_key,
            },
        ),
    )
    .unwrap();

    // Build a valid replacement record for the identical ContentId under a distinct coding layout.
    let p_alt = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 256,
        fps: 10,
        k_max: 64,
    };
    let new_up = prepare_public_upload(&body, &p_alt, &Bud3Limits::default(), 24).unwrap();
    let new_key = new_up.record.commitment;
    assert_ne!(old_key, new_key);
    assert_eq!(old_up.record.content_id, new_up.record.content_id);

    let half_new = new_up.record.symbols_per_segment / 2;
    let new_shares = vec![
        (
            0,
            Share {
                validator: [201; 32],
                class: Class::Full,
                first_esi: 0,
                symbols: half_new,
            },
        ),
        (
            0,
            Share {
                validator: [202; 32],
                class: Class::Full,
                first_esi: half_new,
                symbols: new_up.record.symbols_per_segment - half_new,
            },
        ),
    ];
    let attestations: Vec<_> = [201u8, 202, 203]
        .into_iter()
        .map(|id| {
            sign_replace_attestation([id; 32], &[id; 32], &old_key, &new_up.record, &new_shares)
                .unwrap()
        })
        .collect();
    let proposer_bal_before = state.get_balance(&proposer);
    let endowment_acct = crate::storage::bud3::fees::custody_endowment_account();
    let endowment_bal_before = state.get_balance(&endowment_acct);
    let expected_replace_fee = {
        let fee_rec =
            crate::storage::bud3::fees::FeeRecord::from_placed_shares(&new_up.record, &new_shares);
        crate::storage::bud3::fees::storage_fee_for_epochs(
            fee_rec.user_physical_bytes,
            20,
            &crate::storage::bud3::fees::FeeParams::TESTNET_DEFAULT,
        )
        .unwrap()
    };
    assert!(expected_replace_fee > 0);
    apply(
        &mut state,
        &storage_tx(
            proposer,
            0,
            1,
            0,
            StorageTxV3::ReplaceObject {
                old_object: old_key,
                new_record: new_up.record,
                new_shares,
                attestations,
                proposer_stake: 50_000,
            },
        ),
    )
    .unwrap();
    // ReplaceObject must debit the full replacement storage fee + tx fee from
    // proposer and credit the Custody Endowment share (no unbacked endowment mint).
    assert_eq!(
        state.get_balance(&proposer),
        proposer_bal_before - 1 - expected_replace_fee
    );
    let replace_split = crate::storage::bud3::fees::split_storage_fee(expected_replace_fee);
    assert_eq!(
        state.get_balance(&endowment_acct),
        endowment_bal_before + replace_split.endowment_share
    );
    assert!(
        state.bud3_registry.object(&old_key).is_some(),
        "old shares stay until replacement custody ack"
    );
    apply(
        &mut state,
        &storage_tx(
            proposer,
            1,
            1,
            0,
            StorageTxV3::CustodyAck { object: new_key },
        ),
    )
    .unwrap();
    let second_holder = Address::from([202u8; 32]);
    state.add_balance(&second_holder, 1_000);
    apply(
        &mut state,
        &storage_tx(
            second_holder,
            0,
            1,
            0,
            StorageTxV3::CustodyAck { object: new_key },
        ),
    )
    .unwrap();

    assert!(state.bud3_registry.object(&old_key).is_none());
    assert_eq!(
        state
            .bud3_registry
            .object(&new_key)
            .unwrap()
            .references
            .len(),
        1
    );
}

#[test]
fn testnet_sealed_field_native_remote_view_and_blind_compute_stays_closed() {
    use crate::ai::execution::{
        blind_compute_scope_tag, encode_input_limbs, encode_output_limbs, guest_program_for_model,
        matmul_program_hash, prove_mlp_inference, verify_compute_without_seeing, weights_digest,
        ComputeWithoutSeeingBundle, ComputeWithoutSeeingPermit, FixedPointMlpSpec,
    };
    use crate::ai::types::{
        AiInferenceRequest, AiInferenceResult, AiModelId, AiModelSpec, AiRequestId, BoundedBytes,
    };
    use crate::light_client::{RemoteMerkleStep, RemoteStateView, VerifiedCheckpoint};
    use crate::privacy::{EscrowCommittee, ThresholdEscrow, THRESHOLD_ESCROW_N};
    use crate::settlement::GlobalBlockHeader;
    use crate::storage::bud3::{
        open_sealed_object_with_profile, seal_object_with_profile, sealed_key_commitment,
        sealed_plaintext_root, Bud3RpcService, CipherProfile, ConsentProof, ContentKey,
        DeletionSet, Meter, ObjectVisibility, SealBud3Error, SEAL_SALT_LEN,
    };
    use bud_proof::predicates::{prove_predicate, PredicateKind, PredicateStatement};

    // 1. Sealed object manifest + FieldNative cipher round-trip + archival candidates wiring.
    let key = ContentKey([0x61u8; 32]);
    let owner_secret = [0x62u8; 32];
    let raw = b"end-to-end testnet sealed record for blind AI and archival tracking";
    let (obj, manifest) = seal_object_with_profile(
        raw,
        &key,
        &owner_secret,
        ObjectVisibility::Consented,
        CipherProfile::FieldNative,
        [0x63u8; SEAL_SALT_LEN],
    )
    .expect("field-native seal succeeds");
    assert_eq!(manifest.key_commitment, sealed_key_commitment(&key));
    assert_eq!(manifest.plaintext_root, sealed_plaintext_root(raw));
    let mut meter = Meter::for_object(1 << 20);
    assert_eq!(
        open_sealed_object_with_profile(&obj, &manifest, &key, &mut meter).unwrap(),
        raw
    );
    let rpc = Bud3RpcService::default();
    assert!(rpc.archival_candidates(100).is_empty());

    // 2. ThresholdEscrow open on testnet committee.
    let testnet_chain = crate::core::chain_config::Network::Testnet
        .chain_id()
        .value();
    let members: Vec<_> = (0..THRESHOLD_ESCROW_N)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0] = (i as u8) + 1;
            seed[31] = 0x5A;
            EscrowCommittee::member_from_seed(i as u8, &seed).expect("escrow member")
        })
        .collect();
    let committee = EscrowCommittee {
        escrow_id: [0x19u8; 32],
        chain_id: testnet_chain,
        epoch: 1,
        nonce: 0,
        members,
    };
    let escrow = ThresholdEscrow::open(committee, manifest.object_commitment)
        .expect("escrow committee opens cleanly");
    assert_eq!(escrow.amount_commitment, manifest.object_commitment);

    // 3. RemoteStateView against verified GlobalBlockHeader on chain 45261.
    let state_key = b"bud3:manifest".to_vec();
    let state_val = manifest.object_commitment.to_vec();
    let path = vec![RemoteMerkleStep {
        sibling: [0x64u8; 32],
        sibling_is_right: true,
    }];
    let remote_root = RemoteStateView::compute_merkle_root(&state_key, &state_val, &path);
    let mut acct_state = crate::core::account::AccountState::new();
    let header = GlobalBlockHeader {
        version: 2,
        global_height: 0,
        previous_global_hash: [0u8; 32],
        chain_id: testnet_chain,
        timestamp_ms: 1,
        domain_registry_root: [1u8; 32],
        domain_commitment_root: RemoteStateView::expected_domain_commitment(7, &remote_root),
        message_root: [3u8; 32],
        bridge_state_root: [4u8; 32],
        replay_nonce_root: [5u8; 32],
        proposer: None,
        settlement_finality_root: [6u8; 32],
        ai_root: None,
        identity_root: None,
        checkpoint_height: 10,
        external_intake_root: None,
        app_binding_root: None,
        delegation_root: None,
        object_layer_root: None,
        proof_root: Some([7u8; 32]),
        proven_height: 10,
        ulp_domains_root: None,
        finality_certificate_root: None,
        bud_root: [0u8; 32],
        module_tree_root: [0u8; 32],
        ldf_root: None,
        prev_ldf_root: None,
        final_height: 0,
        finality_policy_id: crate::ldf::policy::FINALITY_POLICY_LDF_V1,
        lane_set_roots: None,
        deep_lock_digest: None,
        echo_root: None,
        sidecar_hash: None,
    };
    acct_state.global_header_summary = header.calculate_hash_bytes();
    let checkpoint = VerifiedCheckpoint {
        height: 10,
        block_hash: "aa".repeat(32),
        set_hash: "bb".repeat(32),
        epoch: 1,
        state_root: acct_state.calculate_state_root(),
    };
    let remote_view = RemoteStateView {
        remote_domain_id: 7,
        remote_state_root: remote_root,
        header,
        state_key,
        state_value: state_val,
        inclusion_path: path,
        predicate_proof: None,
    };
    let testnet_refused = remote_view
        .verify_for_chain(&checkpoint, &acct_state.state_root_body(), testnet_chain)
        .expect_err("the remote state view stays closed on testnet");
    assert!(
        testnet_refused.to_string().contains("app binding disabled"),
        "got {testnet_refused}"
    );
    let devnet_chain = crate::core::chain_config::Network::Devnet
        .chain_id()
        .value();
    remote_view
        .verify_for_chain(&checkpoint, &acct_state.state_root_body(), devnet_chain)
        .expect("the remote state view is enabled on devnet");
    let mainnet_chain = crate::core::chain_config::Network::Mainnet
        .chain_id()
        .value();
    let refused = remote_view
        .verify_for_chain(&checkpoint, &acct_state.state_root_body(), mainnet_chain)
        .expect_err("the remote state view stays closed on mainnet");
    assert!(
        refused.to_string().contains("app binding disabled"),
        "got {refused}"
    );

    // 4. The MLP guest still proves in isolation; the unsigned owner-consent
    // and proof-required AI doors do not open on the production testnet.
    let mlp = FixedPointMlpSpec {
        dims: vec![2, 2, 1],
        weights: vec![1, -1, -1, 1, 1, 1],
        biases: vec![0, 0, 0],
    };
    let inputs = vec![5i32, 10i32];
    let requester = Address::from([0x65u8; 32]);
    let model_id = AiModelId::of(&requester, &[0x66u8; 32], 1);
    let (proof, output) = prove_mlp_inference(&mlp, model_id, &inputs, 5_000_000).unwrap();
    let model = AiModelSpec {
        model_id,
        model_hash: [0x66u8; 32],
        owner: requester,
        min_verifier_count: 1,
        agreement_threshold: 1,
        max_input_ref_bytes: 1024,
        max_output_ref_bytes: 1024,
        request_deadline_blocks: 10,
        result_deadline_blocks: 10,
        version: 1,
        active: true,
        require_execution_proof: true,
        execution_program_hash: Some(matmul_program_hash(&mlp).unwrap()),
        execution_class: 1,
        execution_weights_digest: Some(weights_digest(&mlp)),
        execution_dims: Some(mlp.dims.clone()),
        modalities: crate::ai_inference::perception::ModalitySet::text_only(),
    };
    let input_ref = encode_input_limbs(&inputs);
    let req = AiInferenceRequest {
        request_id: AiRequestId([0x67u8; 32]),
        requester,
        model_id,
        input_commitment: crate::ai::types::canonical_input_commitment(&input_ref),
        input_ref: BoundedBytes::try_new(input_ref).unwrap(),
        max_fee: 0,
        callback: None,
        submitted_at_block: 0,
        deadline_block: 10,
        effort: crate::ai_inference::effort::EffortTier::default(),
        perception: None,
    };
    let res = AiInferenceResult {
        request_id: req.request_id,
        verifier: requester,
        output_commitment: proof.output_commitment,
        output_ref: BoundedBytes::try_new(encode_output_limbs(&output)).unwrap(),
        result_nonce: 1,
        signature: vec![],
        submitted_at_block: 1,
    };
    let grant_tag = [0x68u8; 32];
    let scope = blind_compute_scope_tag(&model_id, &req.input_commitment);
    assert_eq!(
        ConsentProof::issue(
            &manifest,
            grant_tag,
            *requester.as_bytes(),
            scope,
            testnet_chain,
            500,
        )
        .unwrap_err(),
        SealBud3Error::ConsentDenied
    );
    let unrelated = prove_predicate(&PredicateStatement {
        kind: PredicateKind::Yk6ThresholdQuorum,
        lhs: 4,
        rhs: 4,
        aux: 1,
        chain_id: testnet_chain,
    })
    .expect("independent quorum STARK");
    let consent = ConsentProof {
        grant_tag,
        object_commitment: manifest.object_commitment,
        plaintext_root: manifest.plaintext_root,
        key_commitment: manifest.key_commitment,
        grantee_commitment: *requester.as_bytes(),
        scope_tag: scope,
        chain_id: testnet_chain,
        expires_at_epoch: 500,
        predicate_proof: unrelated,
    };
    let bundle = ComputeWithoutSeeingBundle {
        manifest: manifest.clone(),
        permit: ComputeWithoutSeeingPermit {
            sealed_object: manifest.object_commitment,
            plaintext_root: manifest.plaintext_root,
            key_commitment: manifest.key_commitment,
            model_id,
            consent_proof: consent,
        },
        request: req,
        result: res,
        proof: proof.clone(),
    };
    let program = guest_program_for_model(&model).unwrap();
    let pi = proof.public_inputs.as_ref().unwrap().to_execution_inputs();
    let mut deletion_set = DeletionSet::default();
    assert_eq!(bundle.request.input_commitment, proof.input_commitment);
    assert_eq!(bundle.result.output_commitment, proof.output_commitment);
    let err =
        verify_compute_without_seeing(&bundle, &deletion_set, &model, Some((&program, &pi)), 100)
            .expect_err("unsigned consent and unbound AI proof must remain closed");
    assert!(err.contains("closed"), "{err}");
    deletion_set.tombstone_object(manifest.object_commitment);
    assert!(deletion_set.is_revoked(&grant_tag, &manifest.object_commitment));
    assert!(verify_compute_without_seeing(
        &bundle,
        &deletion_set,
        &model,
        Some((&program, &pi)),
        100,
    )
    .is_err());
}

#[test]
fn non_validator_share_holder_and_custody_ack_are_refused() {
    let uploader = Address::from([0xD1; 32]);
    let sockpuppet = Address::from([0xD2; 32]);
    let validator = Address::from([0xD3; 32]);
    let validator2 = Address::from([0xD4; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 50_000);
    state.add_balance(&sockpuppet, 10_000);
    state.add_balance(&validator, 10_000);
    state.add_balance(&validator2, 10_000);
    state.add_validator(validator, 50_000);
    state.add_validator(validator2, 50_000);

    let up = prepare_public_upload(
        b"custody must come from consensus validators",
        &P,
        &Bud3Limits::default(),
        6,
    )
    .unwrap();
    let key = up.record.commitment;
    let fake_shares = vec![
        (
            0,
            Share {
                validator: *sockpuppet.as_bytes(),
                class: Class::Full,
                first_esi: 0,
                symbols: 3,
            },
        ),
        (
            0,
            Share {
                validator: *validator.as_bytes(),
                class: Class::Full,
                first_esi: 3,
                symbols: 3,
            },
        ),
    ];
    let root_before = state.calculate_state_root();
    assert!(
        apply(
            &mut state,
            &storage_tx(
                uploader,
                0,
                1,
                0,
                StorageTxV3::RegisterObject {
                    record: up.record.clone(),
                    shares: fake_shares,
                    lifetime_epochs: 10,
                },
            ),
        )
        .is_err(),
        "non-validator share holder must be refused at RegisterObject"
    );
    assert_eq!(state.calculate_state_root(), root_before);

    // A single active validator holding all symbols of a segment cannot self-certify custody.
    let solo_shares = vec![(
        0,
        Share {
            validator: *validator.as_bytes(),
            class: Class::Full,
            first_esi: 0,
            symbols: 6,
        },
    )];
    assert!(
        apply(
            &mut state,
            &storage_tx(
                uploader,
                0,
                1,
                0,
                StorageTxV3::RegisterObject {
                    record: up.record.clone(),
                    shares: solo_shares,
                    lifetime_epochs: 10,
                },
            ),
        )
        .is_err(),
        "single-validator placement must be refused"
    );
    assert_eq!(state.calculate_state_root(), root_before);

    // Two distinct active validators succeed, and a non-validator CustodyAck is refused.
    let valid_shares = vec![
        (
            0,
            Share {
                validator: *validator.as_bytes(),
                class: Class::Full,
                first_esi: 0,
                symbols: 3,
            },
        ),
        (
            0,
            Share {
                validator: *validator2.as_bytes(),
                class: Class::Full,
                first_esi: 3,
                symbols: 3,
            },
        ),
    ];
    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: up.record,
                shares: valid_shares,
                lifetime_epochs: 10,
            },
        ),
    )
    .expect("two distinct active validators placement succeeds");
    assert!(
        apply(
            &mut state,
            &storage_tx(sockpuppet, 0, 1, 0, StorageTxV3::CustodyAck { object: key }),
        )
        .is_err(),
        "non-validator CustodyAck must be refused"
    );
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
    state.add_validator(Address::from([0xE4; 32]), 50_000);
    state.add_validator(Address::from([0xE5; 32]), 50_000);

    let up = prepare_public_upload(
        b"nft ownership must be verified before BindNft",
        &P,
        &Bud3Limits::default(),
        6,
    )
    .unwrap();
    let key = up.record.commitment;
    let shares = vec![
        (
            0,
            Share {
                validator: [0xE4; 32],
                class: Class::Full,
                first_esi: 0,
                symbols: 3,
            },
        ),
        (
            0,
            Share {
                validator: [0xE5; 32],
                class: Class::Full,
                first_esi: 3,
                symbols: 3,
            },
        ),
    ];
    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: up.record,
                shares,
                lifetime_epochs: 20,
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
                StorageTxV3::BindNft {
                    nft: [0xFA; 32],
                    object: key,
                },
            ),
        )
        .is_err(),
        "unminted NFT id must be refused"
    );

    // Minted NFT owned by `owner` cannot be squatted by `squatter`, but binds for `owner`.
    let owner_nft = mint_bud3_nft(&mut state, owner, key);
    assert!(
        apply(
            &mut state,
            &storage_tx(
                squatter,
                0,
                1,
                0,
                StorageTxV3::BindNft {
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
            StorageTxV3::BindNft {
                nft: owner_nft,
                object: key,
            },
        ),
    )
    .expect("verified NFT owner binds cleanly");
    assert_eq!(state.bud3_registry.refcount(&key), 1);
}

#[test]
fn register_object_scoped_claimant_dedup_waives_duplicate_storage_fee() {
    use crate::storage::bud3::content_id::ContentKey;
    use crate::storage::bud3::pipeline::prepare_sealed_upload;
    use crate::storage::bud3::seal::SEAL_SALT_LEN;

    let squatter = Address::from([0xF1; 32]);
    let alice = Address::from([0xF2; 32]);
    let val_a = [0xF3; 32];
    let val_b = [0xF4; 32];
    let mut state = AccountState::new();
    state.add_balance(&squatter, 50_000);
    state.add_balance(&alice, 50_000);
    state.add_validator(Address::from(val_a), 50_000);
    state.add_validator(Address::from(val_b), 50_000);

    let up = prepare_sealed_upload(
        b"scoped claimant dedup payload for exact pre_storage_fee accounting",
        &ContentKey([0xA7; 32]),
        [0x13; SEAL_SALT_LEN],
        &P,
        &Bud3Limits::default(),
        6,
    )
    .unwrap();
    let raw_key = up.record.commitment;
    let shares = vec![
        (
            0,
            Share {
                validator: val_a,
                class: Class::Full,
                first_esi: 0,
                symbols: 3,
            },
        ),
        (
            0,
            Share {
                validator: val_b,
                class: Class::Full,
                first_esi: 3,
                symbols: 3,
            },
        ),
    ];

    // Squatter places an unconfirmed entry at `raw_key`.
    apply(
        &mut state,
        &storage_tx(
            squatter,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: up.record.clone(),
                shares: shares.clone(),
                lifetime_epochs: 20,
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
            StorageTxV3::RegisterObject {
                record: up.record.clone(),
                shares: shares.clone(),
                lifetime_epochs: 20,
            },
        ),
    )
    .unwrap();
    let scoped =
        crate::storage::bud3::registry::Bud3Registry::claimant_scoped_key(&raw_key, &alice.0);
    assert!(state.bud3_registry.object(&scoped).is_some());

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
            StorageTxV3::RegisterObject {
                record: up.record,
                shares,
                lifetime_epochs: 20,
            },
        ),
    )
    .expect("deduplicating already-registered claimant-scoped object must waive storage fee");
    assert_eq!(state.get_balance(&alice), 0);
}

#[test]
fn renew_and_pay_fallback_view_follow_finalized_replacement_fees_accurately() {
    use crate::crypto::pq::ml_dsa_public_key;
    use crate::crypto::scheme::SchemeId;
    use crate::storage::bud3::fees::{renewal_fee_epochs, split_storage_fee, FeeParams};
    use crate::storage::bud3::replace::sign_replace_attestation;
    use crate::storage::bud3::view::MIN_PAID_VIEW_FEE_ATOMS;

    let uploader = Address::from([0xE1; 32]);
    let proposer = Address::from([205u8; 32]);
    let second_holder = Address::from([206u8; 32]);
    let third_holder = Address::from([207u8; 32]);
    let viewer = Address::from([0xE2; 32]);
    let mut state = AccountState::new();
    state.add_balance(&uploader, 5_000_000);
    state.add_balance(&proposer, 5_000_000);
    state.add_balance(&second_holder, 100_000);
    state.add_balance(&third_holder, 100_000);
    state.add_balance(&viewer, 5_000_000);
    for id in [205u8, 206, 207] {
        let v_addr = Address::from([id; 32]);
        state.add_validator(v_addr, 50_000);
        state.get_validator_mut(&v_addr).unwrap().pq_public_key =
            ml_dsa_public_key(SchemeId::ML_DSA_65, &[id; 32]).unwrap();
    }

    let body: Vec<u8> = (0..750u32)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes())
        .collect();
    let old_up = prepare_public_upload(&body, &P, &Bud3Limits::default(), 48).unwrap();
    let old_key = old_up.record.commitment;
    let t_old = old_up.record.symbols_per_segment / 3;
    let old_shares: Vec<(u64, Share)> = (0..old_up.segments.len() as u64)
        .flat_map(|seg| {
            [
                (
                    seg,
                    Share {
                        validator: [205; 32],
                        class: Class::Full,
                        first_esi: 0,
                        symbols: t_old,
                    },
                ),
                (
                    seg,
                    Share {
                        validator: [206; 32],
                        class: Class::Full,
                        first_esi: t_old,
                        symbols: t_old,
                    },
                ),
                (
                    seg,
                    Share {
                        validator: [207; 32],
                        class: Class::Full,
                        first_esi: t_old * 2,
                        symbols: old_up.record.symbols_per_segment - t_old * 2,
                    },
                ),
            ]
        })
        .collect();
    apply(
        &mut state,
        &storage_tx(
            uploader,
            0,
            1,
            0,
            StorageTxV3::RegisterObject {
                record: old_up.record.clone(),
                shares: old_shares,
                lifetime_epochs: 20,
            },
        ),
    )
    .unwrap();
    for holder in [proposer, second_holder, third_holder] {
        apply(
            &mut state,
            &storage_tx(holder, 0, 1, 0, StorageTxV3::CustodyAck { object: old_key }),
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
    let new_up = prepare_public_upload(&body, &p_alt, &Bud3Limits::default(), 24).unwrap();
    let new_key = new_up.record.commitment;
    assert_ne!(old_key, new_key);
    let t_new = new_up.record.symbols_per_segment / 3;
    let new_shares: Vec<(u64, Share)> = (0..new_up.segments.len() as u64)
        .flat_map(|seg| {
            [
                (
                    seg,
                    Share {
                        validator: [205; 32],
                        class: Class::Full,
                        first_esi: 0,
                        symbols: t_new,
                    },
                ),
                (
                    seg,
                    Share {
                        validator: [206; 32],
                        class: Class::Full,
                        first_esi: t_new,
                        symbols: t_new,
                    },
                ),
                (
                    seg,
                    Share {
                        validator: [207; 32],
                        class: Class::Full,
                        first_esi: t_new * 2,
                        symbols: new_up.record.symbols_per_segment - t_new * 2,
                    },
                ),
            ]
        })
        .collect();
    let attestations: Vec<_> = [205u8, 206, 207]
        .into_iter()
        .map(|id| {
            sign_replace_attestation([id; 32], &[id; 32], &old_key, &new_up.record, &new_shares)
                .unwrap()
        })
        .collect();
    apply(
        &mut state,
        &storage_tx(
            proposer,
            1,
            1,
            0,
            StorageTxV3::ReplaceObject {
                old_object: old_key,
                new_record: new_up.record,
                new_shares,
                attestations,
                proposer_stake: 50_000,
            },
        ),
    )
    .unwrap();
    for (holder, nonce) in [
        (proposer, 2u64),
        (second_holder, 1u64),
        (third_holder, 1u64),
    ] {
        apply(
            &mut state,
            &storage_tx(
                holder,
                nonce,
                1,
                0,
                StorageTxV3::CustodyAck { object: new_key },
            ),
        )
        .unwrap();
    }
    assert!(state.bud3_registry.object(&old_key).is_none());

    // Renewing against finalized `old_key` must charge exact renewal fee and extend `new_key`.
    let new_phys = state
        .bud3_registry
        .object(&new_key)
        .unwrap()
        .endowment
        .fee_record
        .user_physical_bytes;
    let expected_renew_fee = renewal_fee_epochs(new_phys, 5, &FeeParams::TESTNET_DEFAULT).unwrap();
    assert!(expected_renew_fee > 0);
    let viewer_bal_0 = state.get_balance(&viewer);
    let end_bal_0 = state.get_balance(&custody_endowment_account());
    let old_expires = state.bud3_registry.object(&new_key).unwrap().expires_at;
    apply(
        &mut state,
        &storage_tx(
            viewer,
            0,
            1,
            0,
            StorageTxV3::RenewObject {
                object: old_key,
                extra_epochs: 5,
            },
        ),
    )
    .unwrap();
    assert_eq!(
        state.get_balance(&viewer),
        viewer_bal_0 - 1 - expected_renew_fee
    );
    assert_eq!(
        state.get_balance(&custody_endowment_account()),
        end_bal_0 + split_storage_fee(expected_renew_fee).endowment_share
    );
    assert_eq!(
        state.bud3_registry.object(&new_key).unwrap().expires_at,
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
            StorageTxV3::PayFallbackView {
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
        end_bal_1 + split_storage_fee(paid_amt).endowment_share
    );
}
