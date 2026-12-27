use crate::ai::types::{AiInferenceRequest, AiModelId, AiModelSpec, BoundedBytes};
use crate::core::account::AccountState;
use crate::core::address::Address;

use crate::bud::ContentId;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::data_market::{AccessGrant, AiDataInputRef, DataAsset, GrantId, Signature64};
use crate::execution::executor::Executor;

fn test_keypair(byte: u8) -> crate::crypto::primitives::KeyPair {
    crate::crypto::primitives::KeyPair::from_seed(&[byte; 32]).expect("deterministic test keypair")
}

fn addr(byte: u8) -> Address {
    Address::from(test_keypair(byte).public_key_bytes())
}

fn model_spec(owner: Address) -> AiModelSpec {
    let model_hash = [0xA1; 32];
    let model_id = AiModelId::of(&owner, &model_hash, 1);
    AiModelSpec {
        model_id,
        model_hash,
        owner,
        min_verifier_count: 1,
        agreement_threshold: 1,
        max_input_ref_bytes: 1024,
        max_output_ref_bytes: 1024,
        request_deadline_blocks: 10,
        result_deadline_blocks: 10,
        version: 1,
        active: true,
        require_execution_proof: false,
        execution_program_hash: None,
        execution_class: 0,
        execution_dims: None,
        execution_weights_digest: None,
        modalities: crate::ai_inference::perception::ModalitySet::text_only(),
    }
}

fn request(
    requester: Address,
    model_id: AiModelId,
    input_ref: Vec<u8>,
    _seed: u8,
) -> AiInferenceRequest {
    // The V3 read declaration: if the Pollen reference resolves, the
    // declaration carries the same asset, and the executor's acceptance gate
    // checks that the assets match; for opaque inputs a neutral text
    // declaration is carried instead.
    let perception = match crate::data_market::data_rights::AiDataInputRef::decode(&input_ref) {
        Ok(Some(r)) => Some(crate::ai_inference::perception::PerceptionRequest {
            asset_id: r.asset_id,
            content_id: crate::bud::ContentId::from_public_digest([0; 32], 0),
            kind: crate::ai_inference::perception::PerceptionKind::Text,
            declared_units: 100,
        }),
        _ => Some(crate::ai_inference::perception::PerceptionRequest {
            asset_id: crate::data_market::AssetId([0xEE; 32]),
            content_id: crate::bud::ContentId::from_public_digest([0; 32], 0),
            kind: crate::ai_inference::perception::PerceptionKind::Text,
            declared_units: 100,
        }),
    };
    let mut req = AiInferenceRequest {
        request_id: Default::default(),
        requester,
        model_id,
        input_commitment: crate::ai::types::canonical_input_commitment(&input_ref),
        input_ref: BoundedBytes::try_new(input_ref).unwrap(),
        max_fee: 10,
        callback: None,
        submitted_at_block: 0,
        deadline_block: 10,
        effort: crate::ai_inference::effort::EffortTier::default(),
        perception,
    };
    req.request_id = req.calculate_id();
    req
}

/// The request with the content of the asset it names declared.
fn of_asset(mut req: AiInferenceRequest, state: &AccountState) -> AiInferenceRequest {
    if let Some(perception) = req.perception.as_mut() {
        if let Some(asset) = state.marketplace.data_assets.get(&perception.asset_id) {
            perception.content_id = asset.manifest_id;
        }
    }
    req.request_id = req.calculate_id();
    req
}

fn ai_request_tx(from: Address, req: AiInferenceRequest, nonce: u64) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        1,
        nonce,
        vec![],
        DEFAULT_CHAIN_ID,
        TransactionType::AiInferenceRequest(req),
    )
}

fn signed_grant(asset: &DataAsset, grantee: Address, max_reads: u32) -> AccessGrant {
    signed_grant_on(asset, grantee, max_reads, [0u8; 32])
}

/// A live B.U.D. grant row of `owner` over the object holding `content`:
/// the one grant system an access record has to stand on.
fn live_bud_row(state: &mut AccountState, owner: Address, content: &ContentId) -> [u8; 32] {
    use crate::bud::content_id::ContentKey;
    use crate::bud::grants::{build_grant, compute_grant_tag, Capsule, GrantPolicy, GrantTerms};
    let object = content.digest;
    let nft = [0x3c; 32];
    state
        .bud
        .bind_nft(nft, owner.0, Some(owner.0), &object)
        .expect("bind the NFT");
    let nonce = [0x4d; 32];
    let tag = compute_grant_tag(&nft, &nonce);
    let receive = crate::crypto::hpke::HpkeKeyPair::from_seed(&[0x5e; 32]).expect("receive key");
    let capsule = Capsule::direct(receive.public_key(), &tag, &object, &ContentKey([0x6f; 32]))
        .expect("capsule");
    let terms = GrantTerms {
        revoke_secret: &[0x70; 32],
        capsule: &capsule,
        policy: GrantPolicy::DIRECT,
        expires_at_epoch: 1_000,
        opens_at_epoch: 0,
    };
    let (row, bytes) = build_grant(&nft, &nonce, &terms, 0).expect("grant row");
    state
        .bud
        .issue_view_grant(&nft, &nonce, &owner.0, (row, &bytes), 0)
        .expect("issue the row");
    tag
}

fn signed_grant_on(
    asset: &DataAsset,
    grantee: Address,
    max_reads: u32,
    bud_grant_tag: [u8; 32],
) -> AccessGrant {
    let mut grant = AccessGrant::new_unsigned(
        asset.asset_id,
        asset.owner,
        grantee,
        grantee,
        42,
        0,
        10,
        max_reads,
        [0xD7; 32],
    )
    .bound_to_bud_grant(bud_grant_tag);
    // Owner signature: asset.owner = addr(1), with the test keypair.
    let signer = test_keypair(1);
    grant.owner_signature = Signature64::from(signer.sign(&grant.signing_hash()));
    grant
}

#[test]
fn pollen_ai_data_ref_without_access_grant_is_rejected() {
    let requester = addr(2);
    let model_owner = addr(9);
    let mut state = AccountState::new();
    state.add_balance(&requester, 100);
    let spec = model_spec(model_owner);
    let model_id = spec.model_id;
    state.ai_registry.register_model(spec).unwrap();

    let asset = DataAsset::new(
        addr(1),
        ContentId::public(b"private data"),
        [0x11; 32],
        true,
    );
    let asset_id = asset.asset_id;
    state.marketplace.register_data_asset(asset).unwrap();
    let input = AiDataInputRef {
        asset_id,
        grant_id: GrantId::from([0x44; 32]),
    }
    .encode();
    let req = of_asset(request(requester, model_id, input, 1), &state);
    let tx = ai_request_tx(requester, req, 0);

    let err = Executor::apply_transaction_checked(&mut state, &tx).unwrap_err();
    assert_eq!(err.code(), "ai_data_access_denied");
    assert_eq!(state.get_balance(&requester), 100);
}

#[test]
fn pollen_ai_data_ref_with_access_grant_is_consumed_once() {
    let requester = addr(2);
    let model_owner = addr(9);
    let mut state = AccountState::new();
    state.add_balance(&requester, 100);
    let spec = model_spec(model_owner);
    let model_id = spec.model_id;
    state.ai_registry.register_model(spec).unwrap();

    let asset = DataAsset::new(
        addr(1),
        ContentId::public(b"private data"),
        [0x22; 32],
        true,
    );
    let asset_id = asset.asset_id;
    state
        .marketplace
        .register_data_asset(asset.clone())
        .unwrap();
    let held = registered_plaintext_content(&mut state, addr(1), 0x22);
    let row = live_bud_row(&mut state, addr(1), &held);
    let grant_id = state
        .marketplace
        .create_access_grant(signed_grant_on(&asset, requester, 1, row))
        .unwrap();
    let input = AiDataInputRef { asset_id, grant_id }.encode();

    // The grant opens the asset's own content, not whatever is named next
    // to it.
    let wrong = request(requester, model_id, input.clone(), 1);
    let err = Executor::apply_transaction_checked(&mut state, &ai_request_tx(requester, wrong, 0))
        .unwrap_err();
    assert_eq!(err.code(), "ai_data_access_denied");
    let first_req = of_asset(request(requester, model_id, input.clone(), 1), &state);
    let first_tx = ai_request_tx(requester, first_req, 0);
    Executor::apply_transaction_checked(&mut state, &first_tx).unwrap();
    assert_eq!(
        state
            .marketplace
            .access_grants
            .get(&grant_id)
            .unwrap()
            .reads_used,
        1
    );

    let second_req = of_asset(request(requester, model_id, input, 2), &state);
    let second_tx = ai_request_tx(requester, second_req, 1);
    let err = Executor::apply_transaction_checked(&mut state, &second_tx).unwrap_err();
    assert_eq!(err.code(), "ai_data_access_denied");
}

#[test]
fn non_pollen_ai_input_ref_still_uses_legacy_opaque_path() {
    let requester = addr(2);
    let model_owner = addr(9);
    let mut state = AccountState::new();
    state.add_balance(&requester, 100);
    let spec = model_spec(model_owner);
    let model_id = spec.model_id;
    state.ai_registry.register_model(spec).unwrap();

    let req = request(requester, model_id, b"plain prompt".to_vec(), 1);
    let tx = ai_request_tx(requester, req, 0);
    Executor::apply_transaction_checked(&mut state, &tx).unwrap();
}

fn signed_sale_authorization(asset: &DataAsset) -> crate::data_market::SaleAuthorization {
    let mut authorization = crate::data_market::SaleAuthorization::new_unsigned(
        asset.asset_id,
        asset.owner,
        42,
        0,
        10,
        2,
        [0xA4; 32],
    );
    // Seller signature: asset.owner = addr(1), with the test keypair.
    let signer = test_keypair(1);
    authorization.seller_signature = Signature64::from(signer.sign(&authorization.signing_hash()));
    authorization
}

/// Register a plaintext manifest owned by `owner` and return its content id.
///
/// `PollenRegisterDataAsset` requires positive ownership: the content id must
/// already be registered to the sender. Without that precondition any funded
/// account could bind - and permanently paywall - an id it does not own, so
/// every test that lists a paid asset registers its content first.
fn registered_plaintext_content(state: &mut AccountState, owner: Address, seed: u8) -> ContentId {
    let bytes: Vec<u8> = (0..4096u32)
        .map(|i| ((i % 251) as u8).wrapping_add(seed))
        .collect();
    let content_id = ContentId::public(&bytes);
    let record = crate::bud::pipeline::ObjectRecord {
        content_id,
        object_len: bytes.len() as u64,
        commitment: content_id.digest,
        profile: crate::bud::limits::Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 1_024,
            fps: 10,
            k_max: 64,
        },
        codec: crate::bud::bof1::CODEC_RAW,
        symbols_per_segment: 6,
        segments_root: [seed; 32],
        reference: Default::default(),
        class: Default::default(),
        placement_rule: 1,
        tail_symbols: 0,
    };
    state
        .bud
        .insert_confirmed_object_for_test(owner.0, record, u64::MAX);
    content_id
}

fn market_tx(from: Address, tx_type: TransactionType, nonce: u64) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        1,
        nonce,
        vec![],
        DEFAULT_CHAIN_ID,
        tx_type,
    )
}

#[test]
fn tx_backed_pollen_asset_and_grant_unlock_ai_read() {
    let owner = addr(1);
    let requester = addr(2);
    let model_owner = addr(9);
    let mut state = AccountState::new();
    state.add_balance(&owner, 100);
    state.add_balance(&requester, 100);
    let spec = model_spec(model_owner);
    let model_id = spec.model_id;
    state.ai_registry.register_model(spec).unwrap();

    let content_id = registered_plaintext_content(&mut state, owner, 0x44);
    let asset = DataAsset::new(owner, content_id, [0x44; 32], true);
    let asset_id = asset.asset_id;
    Executor::apply_transaction_checked(
        &mut state,
        &market_tx(
            owner,
            TransactionType::PollenRegisterDataAsset(asset.clone()),
            0,
        ),
    )
    .unwrap();

    // An access that stands on no B.U.D. grant row is refused.
    let unbound = signed_grant(&asset, requester, 1);
    let err = Executor::apply_transaction_checked(
        &mut state,
        &market_tx(owner, TransactionType::PollenGrantAccess(unbound), 1),
    )
    .unwrap_err();
    assert_eq!(err.code(), "pollen_grant_without_bud_grant");

    let row = live_bud_row(&mut state, owner, &content_id);
    let grant = signed_grant_on(&asset, requester, 1, row);
    let grant_id = grant.grant_id;
    Executor::apply_transaction_checked(
        &mut state,
        &market_tx(owner, TransactionType::PollenGrantAccess(grant), 1),
    )
    .unwrap();

    let input = AiDataInputRef { asset_id, grant_id }.encode();
    let req = of_asset(request(requester, model_id, input, 1), &state);
    Executor::apply_transaction_checked(&mut state, &ai_request_tx(requester, req, 0)).unwrap();
    assert_eq!(
        state
            .marketplace
            .access_grants
            .get(&grant_id)
            .unwrap()
            .reads_used,
        1
    );
}

#[test]
fn tx_backed_pollen_rejects_non_owner_grant_submission() {
    let owner = addr(1);
    let requester = addr(2);
    let mut state = AccountState::new();
    state.add_balance(&owner, 100);
    state.add_balance(&requester, 100);

    let asset = DataAsset::new(owner, ContentId::public(b"private data"), [0x55; 32], true);
    state
        .marketplace
        .register_data_asset(asset.clone())
        .unwrap();
    let grant = signed_grant(&asset, requester, 1);

    let err = Executor::apply_transaction_checked(
        &mut state,
        &market_tx(requester, TransactionType::PollenGrantAccess(grant), 0),
    )
    .unwrap_err();
    assert_eq!(err.code(), "pollen_grant_owner_mismatch");
}

#[test]
fn tx_backed_pollen_revoke_asset_blocks_ai_reads() {
    let owner = addr(1);
    let requester = addr(2);
    let mut state = AccountState::new();
    state.add_balance(&owner, 100);
    let asset = DataAsset::new(owner, ContentId::public(b"private data"), [0x66; 32], true);
    let asset_id = state
        .marketplace
        .register_data_asset(asset.clone())
        .unwrap();
    let grant_id = state
        .marketplace
        .create_access_grant(signed_grant(&asset, requester, 3))
        .unwrap();

    Executor::apply_transaction_checked(
        &mut state,
        &market_tx(owner, TransactionType::PollenRevokeDataAsset(asset_id), 0),
    )
    .unwrap();
    let reference = AiDataInputRef { asset_id, grant_id }.encode();
    assert!(state
        .marketplace
        .validate_ai_read_ref(&reference, &requester, 0)
        .is_err());
}

#[test]
fn tx_backed_pollen_sale_authorization_registers_and_roundtrips_proto() {
    let owner = addr(1);
    let asset = DataAsset::new(owner, ContentId::public(b"private data"), [0x77; 32], true);
    let authorization = signed_sale_authorization(&asset);
    let tx = market_tx(
        owner,
        TransactionType::PollenAuthorizeSale(authorization.clone()),
        0,
    );

    let proto = crate::network::proto_conversions::pb::ProtoTransaction::from(&tx);
    let back = Transaction::try_from(proto).unwrap();
    assert_eq!(back.tx_type, tx.tx_type);

    let mut state = AccountState::new();
    state.add_balance(&owner, 100);
    state.marketplace.register_data_asset(asset).unwrap();
    Executor::apply_transaction_checked(&mut state, &back).unwrap();
    assert!(state
        .marketplace
        .get_sale_authorization(&authorization.authorization_id)
        .is_some());
}

#[test]
fn ai_request_by_a_requester_who_is_not_the_grantee_is_refused() {
    let owner = addr(1);
    let grantee = addr(2);
    let stranger = addr(3);
    let model_owner = addr(9);
    let mut state = AccountState::new();
    state.add_balance(&stranger, 100);
    let spec = model_spec(model_owner);
    let model_id = spec.model_id;
    state.ai_registry.register_model(spec).unwrap();

    let asset = DataAsset::new(owner, ContentId::public(b"private data"), [0x77; 32], true);
    let asset_id = state
        .marketplace
        .register_data_asset(asset.clone())
        .unwrap();
    let grant_id = state
        .marketplace
        .create_access_grant(signed_grant(&asset, grantee, 3))
        .unwrap();

    let input = AiDataInputRef { asset_id, grant_id }.encode();
    let req = of_asset(request(stranger, model_id, input, 1), &state);
    let outcome = Executor::apply_transaction_checked(&mut state, &ai_request_tx(stranger, req, 0));
    assert!(outcome.is_err(), "a grant belongs to its grantee only");
    assert_eq!(
        state
            .marketplace
            .access_grants
            .get(&grant_id)
            .unwrap()
            .reads_used,
        0
    );
}

#[test]
fn ai_request_after_the_asset_is_revoked_is_refused_by_the_executor() {
    let owner = addr(1);
    let requester = addr(2);
    let model_owner = addr(9);
    let mut state = AccountState::new();
    state.add_balance(&owner, 100);
    state.add_balance(&requester, 100);
    let spec = model_spec(model_owner);
    let model_id = spec.model_id;
    state.ai_registry.register_model(spec).unwrap();

    let asset = DataAsset::new(owner, ContentId::public(b"private data"), [0x88; 32], true);
    let asset_id = state
        .marketplace
        .register_data_asset(asset.clone())
        .unwrap();
    let grant_id = state
        .marketplace
        .create_access_grant(signed_grant(&asset, requester, 3))
        .unwrap();
    Executor::apply_transaction_checked(
        &mut state,
        &market_tx(owner, TransactionType::PollenRevokeDataAsset(asset_id), 0),
    )
    .unwrap();

    let input = AiDataInputRef { asset_id, grant_id }.encode();
    let req = of_asset(request(requester, model_id, input, 1), &state);
    let outcome =
        Executor::apply_transaction_checked(&mut state, &ai_request_tx(requester, req, 0));
    assert!(outcome.is_err(), "a revoked asset cannot be read");
}

#[test]
fn tx_backed_pollen_rejects_a_backdated_or_expired_grant() {
    let owner = addr(1);
    let requester = addr(2);
    let mut state = AccountState::new();
    state.add_balance(&owner, 100);
    let content_id = registered_plaintext_content(&mut state, owner, 0x66);
    let asset = DataAsset::new(owner, content_id, [0x66; 32], true);
    Executor::apply_transaction_checked(
        &mut state,
        &market_tx(
            owner,
            TransactionType::PollenRegisterDataAsset(asset.clone()),
            0,
        ),
    )
    .unwrap();
    state.current_block_height = 1_000;

    let grant = signed_grant(&asset, requester, 1);
    let err = Executor::apply_transaction_checked(
        &mut state,
        &market_tx(owner, TransactionType::PollenGrantAccess(grant), 1),
    )
    .unwrap_err();
    assert_eq!(err.code(), "pollen_grant_window");
}

#[test]
fn revoking_the_bud_grant_row_closes_the_ai_read() {
    let owner = addr(1);
    let requester = addr(2);
    let model_owner = addr(9);
    let mut state = AccountState::new();
    state.add_balance(&owner, 100);
    state.add_balance(&requester, 100);
    let spec = model_spec(model_owner);
    let model_id = spec.model_id;
    state.ai_registry.register_model(spec).unwrap();

    let content_id = registered_plaintext_content(&mut state, owner, 0x99);
    let asset = DataAsset::new(owner, content_id, [0x99; 32], true);
    let asset_id = state
        .marketplace
        .register_data_asset(asset.clone())
        .unwrap();
    let row = live_bud_row(&mut state, owner, &content_id);
    let grant_id = state
        .marketplace
        .create_access_grant(signed_grant_on(&asset, requester, 3, row))
        .unwrap();
    // The row is the authority: once it is revoked, the access record
    // alone opens nothing.
    state
        .bud
        .revoke_view_grant(&row, &[0x70; 32])
        .expect("revoke the row");
    let input = AiDataInputRef { asset_id, grant_id }.encode();
    let req = of_asset(request(requester, model_id, input, 1), &state);
    let err = Executor::apply_transaction_checked(&mut state, &ai_request_tx(requester, req, 0))
        .unwrap_err();
    assert_eq!(err.code(), "ai_data_access_denied");
}

/// Rows of other accounts that live as long as their writer likes close no
/// table for the price of a base fee each: past half full a row locks a
/// deposit, and it comes back once the row can sell or read nothing.
#[test]
fn a_crowded_market_table_asks_for_a_deposit() {
    use crate::data_market::offers::{MAX_ACCESS_GRANTS, MAX_DATA_ASSETS, MAX_SALE_AUTHORIZATIONS};
    let deposit = crate::tokenomics::pool_deposit::crowding_floor(1, 2);
    let start = 10 * crate::tokenomics::BUD_UNIT;
    let owner = addr(1);
    let mut state = AccountState::new();
    state.add_balance(&owner, start);
    let id = |n: usize| {
        let mut id = [0xD5; 32];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        crate::data_market::AssetId(id)
    };
    let mut nonce = 0;
    let mut send = |state: &mut AccountState, tx_type: TransactionType| {
        let before = state.get_balance(&owner);
        let done = Executor::apply_transaction_checked(state, &market_tx(owner, tx_type, nonce));
        done.expect("the owner pays");
        nonce += 1;
        // What it cost beside the fee.
        before - 1 - state.get_balance(&owner)
    };

    let content = registered_plaintext_content(&mut state, owner, 0x44);
    let asset = DataAsset::new(owner, content, [0x44; 32], true);
    let other = DataAsset::new(addr(8), ContentId::public(b"other"), [1; 32], true);
    for n in 0..MAX_DATA_ASSETS / 2 {
        state.marketplace.data_assets.insert(id(n), other.clone());
    }
    let register = TransactionType::PollenRegisterDataAsset(asset.clone());
    assert_eq!(send(&mut state, register), deposit);

    let authorization = signed_sale_authorization(&asset);
    let authorize = TransactionType::PollenAuthorizeSale(authorization.clone());
    let mut quiet = state.clone();
    let rows = &mut state.marketplace.sale_authorizations;
    rows.extend((0..MAX_SALE_AUTHORIZATIONS / 2).map(|n| (id(n), authorization.clone())));
    rows.values_mut().for_each(|row| row.seller = addr(8));
    state.marketplace.forget_index();
    assert_eq!(send(&mut state, authorize.clone()), deposit);
    // In a quiet table the same row locks nothing.
    let held = quiet.total_pool_deposit_supply();
    Executor::apply_transaction_checked(&mut quiet, &market_tx(owner, authorize, 1)).unwrap();
    assert_eq!(quiet.total_pool_deposit_supply(), held);

    let tag = live_bud_row(&mut state, owner, &content);
    let grant = signed_grant_on(&asset, addr(2), 1, tag);
    let rows = &mut state.marketplace.access_grants;
    rows.extend((0..MAX_ACCESS_GRANTS / 2).map(|n| (id(n), grant.clone())));
    rows.values_mut().for_each(|row| row.owner = addr(8));
    state.marketplace.forget_index();
    let access = TransactionType::PollenGrantAccess(grant.clone());
    assert_eq!(send(&mut state, access), deposit);

    // All three stand: the epoch step returns nothing.
    assert_eq!(state.total_pool_deposit_supply(), u128::from(3 * deposit));
    state.advance_epoch(0, DEFAULT_CHAIN_ID);
    assert_eq!(state.total_pool_deposit_supply(), u128::from(3 * deposit));
    // The grant is revoked, then the authorization runs out. The asset keeps
    // its deposit: its content stays bound to it for good.
    let revoke = TransactionType::PollenRevokeGrant(grant.grant_id);
    assert_eq!(send(&mut state, revoke), 0);
    state.advance_epoch(0, DEFAULT_CHAIN_ID);
    assert_eq!(state.total_pool_deposit_supply(), u128::from(2 * deposit));
    state.current_block_height = authorization.expires_at_block + 1;
    state.advance_epoch(0, DEFAULT_CHAIN_ID);
    assert_eq!(state.total_pool_deposit_supply(), u128::from(deposit));
    assert_eq!(state.get_balance(&owner), start - 4 - deposit);
}
