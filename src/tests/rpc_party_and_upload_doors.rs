//! The RPC doors of party sessions and gateway uploads, each called once
//! with a request it answers and once with one it refuses.
//!
//! The party doors run against two live nodes: the RPC server stands over
//! node A's party service, node B is the other party. The upload doors and
//! the party-record read run through the storage service that serves them.

use crate::bud::registry::BudRegistry;
use crate::bud::rpc::BudRpcService;
use crate::bud::view::MemorySymbolNetwork;
use crate::network::party::tests::{addr, eventually, up, SharedKv};
use crate::network::party::PartyConfig;
use crate::rpc::api::BudlumApiServer;
use crate::rpc::server::{RpcMode, RpcSecurityConfig, RpcServer};
use serde_json::json;

/// An operator RPC server over node `node`.
fn server(node: &crate::network::party::tests::Up) -> RpcServer {
    RpcServer::with_security_and_mode(
        node.chain.clone(),
        node.client.clone(),
        RpcSecurityConfig::operator_default(),
        RpcMode::Operator,
    )
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

#[tokio::test]
async fn the_party_message_doors_answer_and_refuse() {
    let ids = [1, 2];
    let (ka, kb) = (SharedKv::default(), SharedKv::default());
    let cfg = PartyConfig::default();
    let a = up(1, &ids, &ka, &cfg, &[]);
    let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
    let (sa, sb) = (server(&a), server(&b));
    let with = vec![hex0x(&addr(2))];

    // Open: a session with B, and a party that is no address refused.
    let opened = sa.party_open(with.clone(), None).await.unwrap();
    let session = opened["session"].as_str().unwrap().to_owned();
    assert!(sa.party_open(vec!["zz".into()], None).await.is_err());
    let odd_kind = Some(String::from("video"));
    assert!(sa.party_open(with.clone(), odd_kind).await.is_err());

    // Send and read: B reads A's message once A's hello reached it.
    let content = hex0x(b"only for B");
    let sent = sa.party_send(session.clone(), content, None).await.unwrap();
    assert_eq!(sent["first_seq"], 0);
    let not_hex = String::from("not hex");
    assert!(sa.party_send(session.clone(), not_hex, None).await.is_err());
    eventually("B knows the session", || {
        b.party.status(&decode(&session)).is_ok()
    })
    .await;
    let mut heard = serde_json::Value::Null;
    for _ in 0..300 {
        heard = sb.party_next(session.clone()).await.unwrap();
        if !heard.is_null() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(heard["sender"], hex0x(&addr(1)));
    assert!(sb.party_next("0x00".into()).await.is_err());

    // Status, list and refill.
    let status = sa.party_status(session.clone()).await.unwrap();
    assert_eq!(status["kind"], "message");
    assert!(sa.party_status("0x01".into()).await.is_err());
    let listed = sa.party_list().await.unwrap();
    assert!(listed
        .to_string()
        .contains(session.trim_start_matches("0x")));
    let refilled = sb.party_refill(session.clone()).await.unwrap();
    assert!(refilled["taken"].is_u64());
    assert!(sb.party_refill("0x02".into()).await.is_err());

    // Export, open and sealed, and the archive checks against the session.
    let open_export = sa.party_export(session.clone(), None).await.unwrap();
    assert!(open_export["messages"].is_array());
    assert!(sa.party_export("0x03".into(), None).await.is_err());
    let sealed = sa.party_export(session.clone(), Some(true)).await.unwrap();
    let archive = sealed["archive_hex"].as_str().unwrap().to_owned();
    let checked = sa
        .party_check_archive(session.clone(), archive)
        .await
        .unwrap();
    assert!(checked.is_object());
    let broken = String::from("zz");
    assert!(sa
        .party_check_archive(session.clone(), broken)
        .await
        .is_err());

    // Close, then delete what is closed.
    let closed = sa.party_close(session.clone()).await.unwrap();
    assert_eq!(closed["state"], "Closed");
    assert!(sa.party_close("0x04".into()).await.is_err());
    let deleted = sa.party_delete(session.clone()).await.unwrap();
    assert_eq!(deleted["deleted"], session);
    assert!(sa.party_delete("0x05".into()).await.is_err());
}

#[tokio::test]
async fn the_party_call_doors_answer_and_refuse() {
    let ids = [1, 2];
    let (ka, kb) = (SharedKv::default(), SharedKv::default());
    let cfg = PartyConfig::default();
    let a = up(1, &ids, &ka, &cfg, &[]);
    let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
    let (sa, sb) = (server(&a), server(&b));
    let call = Some(String::from("call"));
    let opened = sa.party_open(vec![hex0x(&addr(2))], call).await.unwrap();
    let session = opened["session"].as_str().unwrap().to_owned();
    eventually("B knows the call", || {
        b.party.status(&decode(&session)).is_ok()
    })
    .await;

    let segment = hex0x(&[0xA5; 320]);
    let pushed = sa.party_call_push(session.clone(), segment).await.unwrap();
    assert!(pushed["seq"].is_u64());
    let not_hex = String::from("not hex");
    assert!(sa.party_call_push(session.clone(), not_hex).await.is_err());

    let mut got = serde_json::Value::Null;
    for _ in 0..300 {
        got = sb.party_call_next(session.clone(), None).await.unwrap();
        if got.to_string().contains("a5a5") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(got.to_string().contains("a5a5"), "{got}");
    assert!(sb.party_call_next("0x06".into(), None).await.is_err());
}

/// The 32 bytes a session id names.
fn decode(session: &str) -> [u8; 32] {
    let bytes = hex::decode(session.trim_start_matches("0x")).unwrap();
    bytes.try_into().unwrap()
}

#[test]
fn the_upload_doors_and_the_party_record_read_answer_and_refuse() {
    let registry = BudRegistry::with_full_custodians(4);
    let network = MemorySymbolNetwork::default();
    let mut service = BudRpcService::default();
    let account = hex::encode([2u8; 32]);

    let open_ask = json!({ "account": account, "declared_len": 64 });
    let opened = service
        .handle("bud_storageUploadOpen", &open_ask, &registry, &network, 100)
        .unwrap();
    assert!(opened["session_id"].is_u64());
    let no_account = json!({ "account": "zz", "declared_len": 64 });
    assert!(service
        .handle(
            "bud_storageUploadOpen",
            &no_account,
            &registry,
            &network,
            100
        )
        .is_err());

    // A session the service never opened takes no chunk and finishes nothing.
    let stray = json!({ "session_id": 999_999, "chunk_hex": "00" });
    assert!(service
        .handle("bud_storageUploadAppend", &stray, &registry, &network, 101)
        .is_err());
    assert!(service
        .handle("bud_storageUploadFinish", &stray, &registry, &network, 102)
        .is_err());

    // An object the gateway never took is unknown to its delivery queue.
    let object = json!({ "object": hex::encode([7u8; 32]) });
    let status = service
        .handle("bud_storageUploadStatus", &object, &registry, &network, 103)
        .unwrap();
    assert_eq!(status["delivery"], "unknown");
    let no_object = json!({ "object": "zz" });
    assert!(service
        .handle(
            "bud_storageUploadStatus",
            &no_object,
            &registry,
            &network,
            103
        )
        .is_err());

    // An account with no party record reads an empty list.
    let by_account = json!({ "address": account });
    let records = service
        .handle(
            "bud_storageGetPartyRecords",
            &by_account,
            &registry,
            &network,
            104,
        )
        .unwrap();
    assert!(records.to_string().contains('['), "{records}");
    let no_address = json!({ "address": "zz" });
    assert!(service
        .handle(
            "bud_storageGetPartyRecords",
            &no_address,
            &registry,
            &network,
            104
        )
        .is_err());
}
