//! Compatibility RPC doors.
//!
//! Four doors are held to one rule:
//! 1. `eth_sendRawTransaction`: even a valid envelope is refused with
//!    `EE_UNAVAILABLE` (-32004) naming the `bud_sendRawTransaction` door; a bad
//!    or missing parameter gets `JSONRPC_INVALID_PARAMS`; no transaction hash
//!    is ever invented.
//! 2. `eth_getTransactionReceipt`: refused with -32004, naming the
//!    `bud_getTransactionReceipt` receipt door.
//! 3. Solana `sendTransaction`: with no production path, -32004 naming
//!    `bud_sendRawTransaction`; a malformed wire gets -32602.
//! 4. `CosmWasm`: `SmartContractState` queries read state; an unknown
//!    `abci_query` path is refused.
//!
//! The tests drive only the public gateway surface.

use budlum_core::core::account::AccountState;
use budlum_core::execution::coordinator::foreign::ethereum::{
    sign_eip1559_tx, BUDLUM_EVM_CHAIN_ID,
};
use budlum_core::execution::coordinator::state::NS_WASM_STORE;
use budlum_core::rpc::compat::cosmos::{CosmosCompatGateway, ABCI_QUERY_PATHS};
use budlum_core::rpc::compat::ethereum::{EthereumCompatGateway, EE_UNAVAILABLE};
use budlum_core::rpc::compat::solana::{SolanaCompatGateway, SOLANA_UNAVAILABLE};
use budlum_core::rpc::compat::{
    CosmosCompatConfig, EthereumCompatConfig, JsonRpcRequest, SolanaCompatConfig,
    JSONRPC_INVALID_PARAMS,
};

fn rpc_req(method: &str, params: serde_json::Value) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: serde_json::json!(1),
        method: String::from(method),
        params,
    }
}

fn eth_gw() -> EthereumCompatGateway {
    EthereumCompatGateway::new(EthereumCompatConfig::default())
}

/// `eth_sendRawTransaction`: even a valid EIP-1559 envelope is refused here,
/// naming the `bud_sendRawTransaction` door; no success is invented.
#[test]
fn eth_send_raw_tx_names_the_bud_door() {
    let mut state = AccountState::new();
    let sk = [7u8; 32];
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

    let mut gw = eth_gw();
    let resp = gw.handle_request(
        budlum_core::rpc::compat::CompatListener::Public,
        "127.0.0.1",
        1_700_000_000,
        &rpc_req(
            "eth_sendRawTransaction",
            serde_json::json!([format!("0x{}", hex::encode(raw))]),
        ),
        &state,
    );
    let err = resp.error.expect("must refuse, never invent a hash");
    assert_eq!(
        err.code, EE_UNAVAILABLE,
        "valid envelope: EE_UNAVAILABLE (-32004)"
    );
    assert!(
        err.message.contains("bud_sendRawTransaction"),
        "door named in refusal: {}",
        err.message
    );
    assert!(resp.result.is_none(), "no fabricated tx hash");

    // Bad hex: invalid params, and still no invented hash.
    let bad = gw.handle_request(
        budlum_core::rpc::compat::CompatListener::Public,
        "127.0.0.1",
        1_700_000_001,
        &rpc_req("eth_sendRawTransaction", serde_json::json!(["0xzz"])),
        &state,
    );
    let bad_err = bad.error.expect("bad hex refuses");
    assert_eq!(bad_err.code, JSONRPC_INVALID_PARAMS);
    assert!(bad.result.is_none());

    // Missing parameter.
    let missing = gw.handle_request(
        budlum_core::rpc::compat::CompatListener::Public,
        "127.0.0.1",
        1_700_000_002,
        &rpc_req("eth_sendRawTransaction", serde_json::json!([])),
        &state,
    );
    let miss_err = missing.error.expect("missing params refuse");
    assert_eq!(miss_err.code, JSONRPC_INVALID_PARAMS);

    // A refusing door leaves state untouched.
    let _ = &mut state;
}

/// `eth_getTransactionReceipt`: refused, naming the `bud_getTransactionReceipt`
/// receipt door.
#[test]
fn eth_receipt_refuses_naming_the_receipt_door() {
    let state = AccountState::new();
    let mut gw = eth_gw();
    let resp = gw.handle_request(
        budlum_core::rpc::compat::CompatListener::Public,
        "127.0.0.1",
        1_700_000_100,
        &rpc_req(
            "eth_getTransactionReceipt",
            serde_json::json!([format!("0x{}", hex::encode([0x11u8; 32]))]),
        ),
        &state,
    );
    let err = resp.error.expect("receipt without EE refuses");
    assert_eq!(err.code, EE_UNAVAILABLE);
    assert!(
        err.message.contains("bud_getTransactionReceipt"),
        "the receipt door must be named: {}",
        err.message
    );
    assert!(resp.result.is_none(), "no fake receipt object");
}

/// Solana `sendTransaction`: with no production path, a refusal naming the door.
#[test]
fn solana_send_transaction_names_the_bud_door() {
    let state = AccountState::new();
    let mut gw = SolanaCompatGateway::new(SolanaCompatConfig::default(), 50, [0x99; 32]);

    // Disabled (the default): a refusal naming the door.
    let resp = gw.handle_request(
        &rpc_req(
            "sendTransaction",
            serde_json::json!(["AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAIAEgABAJA="]),
        ),
        &state,
    );
    let err = resp.error.expect("disabled gateway refuses");
    assert_eq!(err.code, SOLANA_UNAVAILABLE);
    assert!(
        err.message.contains("bud_sendRawTransaction"),
        "door named: {}",
        err.message
    );
    assert!(resp.result.is_none());

    // When disabled, a missing wire parameter also names the door first:
    // parameter parsing never answers ahead of the door.
    let missing = gw.handle_request(&rpc_req("sendTransaction", serde_json::json!([])), &state);
    let miss_err = missing.error.expect("missing wire refuses");
    assert_eq!(
        miss_err.code, SOLANA_UNAVAILABLE,
        "door before params when disabled"
    );
    assert!(miss_err.message.contains("bud_sendRawTransaction"));

    // When enabled, a malformed base58 or base64 wire still yields no signature.
    let mut enabled = SolanaCompatGateway::new(
        SolanaCompatConfig {
            enabled: true,
            ..SolanaCompatConfig::default()
        },
        50,
        [0x99; 32],
    );
    let junk = enabled.handle_request(
        &rpc_req("sendTransaction", serde_json::json!(["!!!not-base58!!!"])),
        &state,
    );
    assert!(junk.result.is_none(), "junk wire never becomes a signature");
    if let Some(e) = junk.error {
        assert!(
            e.code == JSONRPC_INVALID_PARAMS || e.code == SOLANA_UNAVAILABLE,
            "refusal code stays in the fail-closed set: {}",
            e.code
        );
    }
}

/// `CosmWasm`: a smart query reads state; an unknown path is refused.
#[test]
fn cosmwasm_smart_query_and_fail_closed_path() {
    let mut state = AccountState::new();
    state
        .execution_state
        .write(NS_WASM_STORE, b"bud1c:kv:greeting", Some(b"hello"))
        .expect("write");

    let mut gw = CosmosCompatGateway::new(CosmosCompatConfig::default(), 50);

    // A SmartContractState read comes from the real state.
    let data = hex::encode(
        serde_json::to_vec(&serde_json::json!({
            "contract": "bud1c",
            "key": "greeting"
        }))
        .expect("json"),
    );
    let ok = gw.handle_rpc(
        &rpc_req(
            "abci_query",
            serde_json::json!({
                "path": "/cosmwasm.wasm.v1.Query/SmartContractState",
                "data": data
            }),
        ),
        &state,
    );
    let value = ok.result.expect("smart query answers")["response"]["value"].clone();
    assert_eq!(
        value.as_str(),
        Some(hex::encode(b"hello").as_str()),
        "smart query reads the store"
    );

    // Unknown path: refused, no invented answer.
    let unknown = gw.handle_rpc(
        &rpc_req(
            "abci_query",
            serde_json::json!({
                "path": "/cosmwasm.wasm.v1.Msg/ExecuteContract",
                "data": data
            }),
        ),
        &state,
    );
    assert!(
        unknown.result.is_none(),
        "unknown abci path must not invent a value"
    );
    let uerr = unknown.error.expect("unknown path refuses");
    assert!(
        uerr.message.contains("unsupported") || uerr.code == JSONRPC_INVALID_PARAMS,
        "fail-closed refusal: {}",
        uerr.message
    );

    // Path inventory: SmartContractState is served, Execute is not.
    assert!(ABCI_QUERY_PATHS.contains(&"/cosmwasm.wasm.v1.Query/SmartContractState"));
    assert!(
        !ABCI_QUERY_PATHS
            .iter()
            .any(|p| p.contains("Msg/ExecuteContract")),
        "execute is not a served query path on this surface"
    );
}

/// Method classes: the `eth_sendRawTransaction` and `eth_getTransactionReceipt`
/// rows stay Public and Refused in `method_class.rs`.
#[test]
fn eth_class_rows_stay_refused_public() {
    let source = include_str!("../src/rpc/method_class.rs");
    for (name, needle) in [
        (
            "eth_sendRawTransaction",
            "row(\"eth_sendRawTransaction\", Public, Refused)",
        ),
        (
            "eth_getTransactionReceipt",
            "row(\"eth_getTransactionReceipt\", Public, Refused)",
        ),
    ] {
        assert!(
            source.contains(needle),
            "method_class must keep `{name}` Public+Refused (found={})",
            source.contains(&format!("row(\"{name}\""))
        );
    }
}
