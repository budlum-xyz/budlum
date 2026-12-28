use crate::core::account::AccountState;
use crate::execution::coordinator::alias::{derive_foreign_account, ForeignScheme};
use crate::execution::coordinator::foreign::ethereum::{
    evm_address_from_secret_key, sign_eip1559_tx, BUDLUM_EVM_CHAIN_ID,
};
use crate::execution::coordinator::state::NS_WASM_STORE;
use crate::rpc::compat::aptos::{AptosCompatGateway, APTOS_REST_ROUTES};
use crate::rpc::compat::cosmos::{CosmosCompatGateway, ABCI_QUERY_PATHS, COMETBFT_RPC_METHODS};
use crate::rpc::compat::ethereum::{EthereumCompatGateway, EE_UNAVAILABLE, ETH_METHOD_CLASSES};
use crate::rpc::compat::solana::{SolanaCompatGateway, SOLANA_METHOD_CLASSES};
use crate::rpc::compat::{
    AptosCompatConfig, CompatListener, CosmosCompatConfig, EthereumCompatConfig, JsonRpcRequest,
    SolanaCompatConfig, JSONRPC_LIMIT_EXCEEDED, JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_OPERATOR_REQUIRED,
};

fn rpc_req(method: &str, params: serde_json::Value) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: serde_json::json!(1),
        method: String::from(method),
        params,
    }
}

#[test]
fn eth_rpc_method_table_is_complete() {
    let required_public = [
        "web3_clientVersion",
        "net_version",
        "net_listening",
        "eth_chainId",
        "eth_syncing",
        "eth_blockNumber",
        "eth_getBalance",
        "eth_getCode",
        "eth_getStorageAt",
        "eth_getTransactionCount",
        "eth_call",
        "eth_estimateGas",
        "eth_createAccessList",
        "eth_gasPrice",
        "eth_maxPriorityFeePerGas",
        "eth_feeHistory",
        "eth_sendRawTransaction",
        "eth_getBlockByNumber",
        "eth_getBlockByHash",
        "eth_getBlockTransactionCountByNumber",
        "eth_getBlockTransactionCountByHash",
        "eth_getTransactionByHash",
        "eth_getTransactionByBlockNumberAndIndex",
        "eth_getTransactionReceipt",
        "eth_getBlockReceipts",
        "eth_getLogs",
        "eth_newFilter",
        "eth_newBlockFilter",
        "eth_getFilterChanges",
        "eth_getFilterLogs",
        "eth_uninstallFilter",
        "eth_subscribe",
        "eth_unsubscribe",
        "eth_accounts",
    ];
    for name in required_public {
        let entry = ETH_METHOD_CLASSES
            .iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("missing public Ethereum RPC method `{name}`"));
        assert_eq!(entry.listener, CompatListener::Public);
    }

    for op_name in ["debug_traceTransaction", "debug_traceCall"] {
        let entry = ETH_METHOD_CLASSES
            .iter()
            .find(|m| m.name == op_name)
            .expect("operator method present");
        assert_eq!(entry.listener, CompatListener::Operator);
    }

    // Verify the default listener port. A method that needs EVM execution
    // answers a refusal naming the Budlum door, never an invented shape.
    let cfg = EthereumCompatConfig::default();
    assert_eq!(cfg.listen_addr, "127.0.0.1:18547");
    let mut gw = EthereumCompatGateway::new(cfg);
    let state = AccountState::new();
    for (method, params, door) in [
        (
            "eth_getBlockByNumber",
            serde_json::json!(["latest", false]),
            "bud_getBlockByNumber",
        ),
        (
            "eth_call",
            serde_json::json!([{}, "latest"]),
            "bud_txPrecheck",
        ),
        (
            "eth_estimateGas",
            serde_json::json!([{}]),
            "bud_estimateGas",
        ),
        (
            "eth_createAccessList",
            serde_json::json!([{}]),
            "bud_txPrecheck",
        ),
        (
            "eth_getBlockReceipts",
            serde_json::json!(["latest"]),
            "bud_getBlockByNumber",
        ),
        (
            "eth_feeHistory",
            serde_json::json!(["0x1", "latest", []]),
            "bud_gasPrice",
        ),
    ] {
        let resp = gw.handle_request(
            CompatListener::Public,
            "127.0.0.1",
            100,
            &rpc_req(method, params),
            &state,
        );
        assert!(resp.result.is_none(), "{method} must not invent an answer");
        let err = resp.error.expect("a refusal");
        assert_eq!(err.code, EE_UNAVAILABLE, "{method}");
        assert!(err.message.contains(door), "{method} names {door}");
    }

    // Operator methods must be refused on the Public listener.
    let denied = gw.handle_request(
        CompatListener::Public,
        "127.0.0.1",
        100,
        &rpc_req("debug_traceTransaction", serde_json::json!(["0x00"])),
        &state,
    );
    assert_eq!(denied.error.expect("err").code, JSONRPC_OPERATOR_REQUIRED);
}

#[test]
fn eth_get_proof_returns_method_not_found() {
    let mut gw = EthereumCompatGateway::new(EthereumCompatConfig::default());
    let state = AccountState::new();
    let resp = gw.handle_request(
        CompatListener::Public,
        "127.0.0.1",
        100,
        &rpc_req(
            "eth_getProof",
            serde_json::json!(["0x0000000000000000000000000000000000000001", [], "latest"]),
        ),
        &state,
    );
    let err = resp.error.expect("eth_getProof must return JSON-RPC error");
    assert_eq!(err.code, JSONRPC_METHOD_NOT_FOUND);
    assert!(err.message.contains("bud_getAccountProof"));
}

#[test]
fn eth_filters_are_bounded() {
    let cfg = EthereumCompatConfig {
        max_filters_per_peer: 2,
        max_total_filters: 3,
        filter_ttl_secs: 60,
        max_log_block_range: 100,
        ..EthereumCompatConfig::default()
    };
    let mut gw = EthereumCompatGateway::new(cfg);
    let state = AccountState::new();

    // Peer A installs 2 filters -> succeeds; 3rd from Peer A hits per-peer bound!
    for _ in 0..2 {
        let r = gw.handle_request(
            CompatListener::Public,
            "peer-a",
            1_000,
            &rpc_req("eth_newBlockFilter", serde_json::json!([])),
            &state,
        );
        assert!(r.result.is_some());
    }
    let r_over_peer = gw.handle_request(
        CompatListener::Public,
        "peer-a",
        1_000,
        &rpc_req("eth_newBlockFilter", serde_json::json!([])),
        &state,
    );
    assert_eq!(
        r_over_peer.error.expect("peer cap").code,
        JSONRPC_LIMIT_EXCEEDED
    );

    // Peer B installs 1 filter -> hits global total cap (3) on its 2nd filter!
    let r_b1 = gw.handle_request(
        CompatListener::Public,
        "peer-b",
        1_000,
        &rpc_req("eth_newBlockFilter", serde_json::json!([])),
        &state,
    );
    assert!(r_b1.result.is_some());
    let r_b2 = gw.handle_request(
        CompatListener::Public,
        "peer-b",
        1_000,
        &rpc_req("eth_newBlockFilter", serde_json::json!([])),
        &state,
    );
    assert_eq!(r_b2.error.expect("global cap").code, JSONRPC_LIMIT_EXCEEDED);

    // Advance clock past TTL (`1_000 + 61`): expired filters are evicted automatically!
    let r_after_ttl = gw.handle_request(
        CompatListener::Public,
        "peer-a",
        1_061,
        &rpc_req("eth_newBlockFilter", serde_json::json!([])),
        &state,
    );
    assert!(r_after_ttl.result.is_some());
    assert_eq!(gw.filters().len(), 1);
}

#[test]
fn eth_send_raw_transaction_and_other_compat_gateways_work() {
    let sk = [0x33u8; 32];
    let addr20 = evm_address_from_secret_key(&sk).expect("evm addr");
    let mut state = AccountState::new();
    let sender_bud = derive_foreign_account(ForeignScheme::EthereumSecp256k1, &addr20);
    state.credit_account(&sender_bud, 5_000);

    let raw = sign_eip1559_tx(
        &sk,
        BUDLUM_EVM_CHAIN_ID,
        0,
        (1_000_000_000, 2_000_000_000, 21_000),
        Some([0xAB; 20]),
        1_000,
        (&[], &[]),
    )
    .expect("sign eip1559");

    let mut eth_gw = EthereumCompatGateway::new(EthereumCompatConfig::default());
    let send_resp = eth_gw.handle_request(
        CompatListener::Public,
        "127.0.0.1",
        200,
        &rpc_req(
            "eth_sendRawTransaction",
            serde_json::json!([format!("0x{}", hex::encode(raw))]),
        ),
        &state,
    );
    assert_eq!(
        send_resp.error.as_ref().map(|e| e.code),
        Some(-32004),
        "valid envelope on read-only compat gateway refuses with EE_UNAVAILABLE (-32004)"
    );

    // Solana, Aptos, and Cosmos route tables are complete and responsive.
    assert_eq!(SOLANA_METHOD_CLASSES.len(), 35);
    assert_eq!(APTOS_REST_ROUTES.len(), 18);
    assert_eq!(COMETBFT_RPC_METHODS.len(), 12);
    assert_eq!(ABCI_QUERY_PATHS.len(), 10);

    let mut sol_gw = SolanaCompatGateway::new(SolanaCompatConfig::default(), 50, [0x99; 32]);
    let health_req = rpc_req("getHealth", serde_json::json!([]));
    let sol_health = sol_gw.handle_request(&health_req, &state);
    assert_eq!(sol_health.result, Some(serde_json::json!("ok")));

    let mut faucet_gw = SolanaCompatGateway::new(
        SolanaCompatConfig {
            testnet_faucet_enabled: true,
            ..SolanaCompatConfig::default()
        },
        50,
        [0x99; 32],
    );
    let airdrop = faucet_gw.handle_request(
        &rpc_req(
            "requestAirdrop",
            serde_json::json!([hex::encode([7u8; 32]), 1]),
        ),
        &state,
    );
    assert!(airdrop.result.is_none());
    assert!(airdrop
        .error
        .expect("unwired airdrop must fail")
        .message
        .contains("no grant was queued"));

    let mut apt_gw = AptosCompatGateway::new(AptosCompatConfig::default(), 50, 1_700_000_000);
    let apt_info = apt_gw.handle_rest("GET", "/v1", None, &state);
    assert_eq!(apt_info.status, 200);
    assert_eq!(apt_info.body["chain_id"], serde_json::json!(205));

    state
        .execution_state
        .write(NS_WASM_STORE, b"bud1contract:kv:greeting", Some(b"merhaba"))
        .expect("w");
    let mut cos_gw = CosmosCompatGateway::new(CosmosCompatConfig::default(), 50);
    let q_data = hex::encode(
        serde_json::to_vec(&serde_json::json!({
            "contract": "bud1contract",
            "key": "greeting"
        }))
        .expect("json"),
    );
    let abci = cos_gw.handle_rpc(
        &rpc_req(
            "abci_query",
            serde_json::json!({
                "path": "/cosmwasm.wasm.v1.Query/SmartContractState",
                "data": q_data
            }),
        ),
        &state,
    );
    assert_eq!(
        abci.result.expect("abci")["response"]["value"].as_str(),
        Some(hex::encode(b"merhaba").as_str())
    );
}

#[test]
fn eth_filters_are_peer_isolated_and_bud_execution_proof_verifies() {
    let mut gw = EthereumCompatGateway::new(EthereumCompatConfig::default());
    let mut state = AccountState::new();
    state
        .execution_state
        .write(NS_WASM_STORE, b"k1", Some(b"v1"))
        .expect("write");

    // Peer A creates filter 0x1; Peer B cannot poll or uninstall Peer A's filter (#76).
    let created = gw.handle_request(
        CompatListener::Public,
        "10.0.0.1",
        100,
        &rpc_req("eth_newBlockFilter", serde_json::json!([])),
        &state,
    );
    let fid = created
        .result
        .expect("filter id")
        .as_str()
        .expect("str")
        .to_string();

    let poll_other_peer = gw.handle_request(
        CompatListener::Public,
        "10.0.0.2",
        101,
        &rpc_req("eth_getFilterChanges", serde_json::json!([fid])),
        &state,
    );
    assert!(poll_other_peer.error.is_some());

    let uninst_other = gw.handle_request(
        CompatListener::Public,
        "10.0.0.2",
        102,
        &rpc_req("eth_uninstallFilter", serde_json::json!([fid])),
        &state,
    );
    assert_eq!(uninst_other.result, Some(serde_json::json!(false)));

    let poll_owner = gw.handle_request(
        CompatListener::Public,
        "10.0.0.1",
        103,
        &rpc_req("eth_getFilterChanges", serde_json::json!([fid])),
        &state,
    );
    assert_eq!(poll_owner.error.as_ref().map(|e| e.code), Some(-32004));

    // `bud_getExecutionProof` returns a verifiable `UelExecutionProof` anchored at
    // `execution_root`.
    let proof_resp = gw.handle_request(
        CompatListener::Public,
        "10.0.0.1",
        104,
        &rpc_req(
            "bud_getExecutionProof",
            serde_json::json!([NS_WASM_STORE, format!("0x{}", hex::encode(b"k1"))]),
        ),
        &state,
    );
    let res = proof_resp.result.expect("proof result");
    let proof: crate::execution::coordinator::state::UelExecutionProof =
        serde_json::from_value(res["proof"].clone()).expect("decode proof");
    assert!(
        crate::execution::coordinator::state::uel_proof_matches_root(
            &proof,
            &state.execution_state.execution_root(),
        )
    );
}

#[test]
fn solana_unimplemented_methods_never_return_invented_success() {
    let state = AccountState::default();
    let mut gateway = SolanaCompatGateway::new(SolanaCompatConfig::default(), 50, [0x99; 32]);
    for method in [
        "getGenesisHash",
        "getEpochInfo",
        "getLatestBlockhash",
        "isBlockhashValid",
        "getBalance",
        "getAccountInfo",
        "getMultipleAccounts",
        "getProgramAccounts",
        "getTokenAccountsByOwner",
        "getTokenAccountBalance",
        "getTokenSupply",
        "getMinimumBalanceForRentExemption",
        "getFeeForMessage",
        "getRecentPrioritizationFees",
        "simulateTransaction",
        "getSignatureStatuses",
        "getSignaturesForAddress",
        "getTransaction",
        "getBlock",
        "accountSubscribe",
        "signatureSubscribe",
        "slotSubscribe",
        "logsSubscribe",
        "programSubscribe",
        "accountUnsubscribe",
        "signatureUnsubscribe",
        "slotUnsubscribe",
        "logsUnsubscribe",
        "programUnsubscribe",
    ] {
        let response = gateway.handle_request(&rpc_req(method, serde_json::json!([])), &state);
        assert!(
            response.result.is_none(),
            "{method} returned an invented result"
        );
        let error = response.error.expect("unimplemented method must fail");
        assert_eq!(error.code, -32004, "{method}");
        assert!(
            error.message.contains(method),
            "{method}: {}",
            error.message
        );
    }

    for method in ["getHealth", "getVersion", "getSlot", "getBlockHeight"] {
        let response = gateway.handle_request(&rpc_req(method, serde_json::json!([])), &state);
        assert!(response.error.is_none(), "{method} must remain served");
        assert!(response.result.is_some(), "{method} lost its chain answer");
    }
    let configured = gateway.handle_request(
        &rpc_req("getSlot", serde_json::json!([{"commitment": "finalized"}])),
        &state,
    );
    assert!(configured.result.is_none());
    assert_eq!(
        configured.error.expect("unsupported commitment").code,
        -32602
    );
}

/// A response goes out as its own JSON, and the text used when one does not
/// encode is itself a well-formed JSON-RPC internal error, never an empty body.
#[test]
fn a_response_that_does_not_encode_goes_out_as_an_internal_error() {
    let ok = crate::rpc::compat::JsonRpcResponse::ok(serde_json::json!(7), serde_json::json!("x"));
    let wire: serde_json::Value = serde_json::from_str(&ok.to_wire()).expect("json");
    assert_eq!(wire["result"], "x");
    assert_eq!(wire["id"], 7);

    let fallback: serde_json::Value =
        serde_json::from_str(super::UNENCODABLE_RESPONSE).expect("the fallback is JSON");
    assert_eq!(fallback["jsonrpc"], "2.0");
    assert_eq!(
        fallback["error"]["code"],
        crate::rpc::compat::JSONRPC_INTERNAL_ERROR
    );
    assert!(fallback.get("result").is_none());
}

/// A good envelope is not a sent transaction: none of these gateways owns a
/// mempool, so none of them may answer with a hash or a success code.
#[test]
fn a_gateway_without_a_mempool_never_says_a_transaction_was_sent() {
    use crate::execution::coordinator::foreign::aptos::{
        sign_aptos_ed25519_tx, AptosPayloadKind, BUDLUM_APTOS_CHAIN_ID,
    };
    use crate::execution::coordinator::foreign::cosmos::{
        sign_cosmos_tx_direct, BUDLUM_COSMOS_CHAIN_ID,
    };
    const NOW: u64 = 1_700_000_000;
    let state = AccountState::new();

    let tx = sign_cosmos_tx_direct(
        &[0x31; 32],
        BUDLUM_COSMOS_CHAIN_ID,
        0,
        0,
        200_000,
        500,
        vec![(
            String::from("/cosmos.bank.v1beta1.MsgSend"),
            b"send-payload".to_vec(),
        )],
    )
    .expect("sign cosmos");
    let mut cosmos = CosmosCompatGateway::new(CosmosCompatConfig::default(), 50);
    for method in [
        "broadcast_tx_sync",
        "broadcast_tx_async",
        "broadcast_tx_commit",
        "tx",
        "tx_search",
        "validators",
        "block",
        "block_results",
        "blockchain",
    ] {
        let params = serde_json::json!({ "tx": hex::encode(&tx) });
        let resp = cosmos.handle_rpc(&rpc_req(method, params), &state);
        assert!(resp.result.is_none(), "{method} must not invent an answer");
        let error = resp.error.expect("a refusal");
        assert_eq!(error.code, EE_UNAVAILABLE, "{method}: {}", error.message);
        assert!(error.message.contains("bud_"), "{method} names a door");
    }
    let balance = cosmos.handle_rpc(
        &rpc_req(
            "abci_query",
            serde_json::json!({ "path": "/cosmos.bank.v1beta1.Query/Balance", "data": "" }),
        ),
        &state,
    );
    assert_eq!(balance.error.expect("a refusal").code, EE_UNAVAILABLE);

    let payload = AptosPayloadKind::EntryFunction {
        module_address: [0; 32],
        module_name: String::from("aptos_account"),
        function_name: String::from("transfer"),
        args_bcs: vec![1, 2, 3, 4],
    };
    let raw = sign_aptos_ed25519_tx(
        &[0x51; 32],
        0,
        &payload,
        100_000,
        100,
        NOW + 60,
        BUDLUM_APTOS_CHAIN_ID,
    );
    let mut aptos = AptosCompatGateway::new(AptosCompatConfig::default(), 50, NOW);
    for (verb, path) in [
        ("POST", "/v1/transactions"),
        ("POST", "/v1/transactions/simulate"),
        ("POST", "/v1/view"),
        ("GET", "/v1/estimate_gas_price"),
    ] {
        let resp = aptos.handle_rest(verb, path, Some(&raw), &state);
        assert_eq!(resp.status, 503, "{path}: {}", resp.body);
        assert!(resp.body.get("hash").is_none(), "{path}");
    }

    let mut eth = EthereumCompatGateway::new(EthereumCompatConfig::default());
    for method in ["debug_traceTransaction", "debug_traceCall"] {
        let resp = eth.handle_request(
            CompatListener::Operator,
            "127.0.0.1",
            NOW,
            &rpc_req(method, serde_json::json!(["0x00"])),
            &state,
        );
        assert_eq!(resp.error.expect("a refusal").code, EE_UNAVAILABLE);
    }
}
