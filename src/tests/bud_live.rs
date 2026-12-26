//! A live stream from its publisher to the content it becomes: slices in
//! the chain's registry, viewers at two nodes, one map at the end.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use bud_codec::{BaseReader, CodecError};

use crate::bud::composite::rebuild_public_map;
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::live::{read_slice, stream_id, LiveStream};
use crate::bud::live_broadcast::LIVE_PROTOCOL;
use crate::bud::params::BudParams;
use crate::bud::pipeline::{PreparedUpload, SpacePlan};
use crate::bud::placement::Durability;
use crate::bud::registry::{BudRegistry, ObjectKey, Registered, RegistryError};
use crate::chain::blockchain::Blockchain;
use crate::chain::chain_actor::{ChainActor, ChainHandle};
use crate::consensus::pow::PoWEngine;
use crate::network::node::Node;
use crate::rpc::api::BudlumApiServer;
use crate::rpc::server::{RpcMode, RpcSecurityConfig, RpcServer};

const OWNER: [u8; 32] = [7; 32];
const NONCE: [u8; 32] = [9; 32];

fn space() -> SpacePlan {
    SpacePlan::of(&Profile::P0, &BudParams::NEW_CHAIN, 0, Durability::Kale).unwrap()
}

/// The bytes of a one-segment object.
fn bytes_of(up: &PreparedUpload) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for symbol in &up.segments[0] {
        out.extend_from_slice(&symbol.data);
    }
    out.truncate(up.record.object_len as usize);
    out
}

/// What the publisher's camera saw: each slice, and all of them.
fn film(slices: u8) -> (Vec<Vec<u8>>, Vec<u8>) {
    let cut: Vec<Vec<u8>> = (0..slices)
        .map(|n| (0..9_000u32).map(|i| (i % 251) as u8 ^ n).collect())
        .collect();
    let whole = cut.concat();
    (cut, whole)
}

struct Whole(Vec<Vec<u8>>);

impl BaseReader for Whole {
    fn read(&mut self, base: u64, offset: u64, buf: &mut [u8]) -> Result<(), CodecError> {
        let from = offset as usize;
        buf.copy_from_slice(&self.0[base as usize][from..from + buf.len()]);
        Ok(())
    }
}

#[test]
fn a_finished_stream_reads_back_as_one_content() {
    let (cut, whole) = film(5);
    let mut r = BudRegistry::with_full_custodians(60);
    r.set_params(BudParams::NEW_CHAIN);
    let mut stream = LiveStream::begin(stream_id(&OWNER, &NONCE));
    let mut slices: BTreeMap<ObjectKey, Vec<u8>> = BTreeMap::new();
    for content in &cut {
        let up = stream.push(content, &BudLimits::TESTNET, space()).unwrap();
        let slice = read_slice(&bytes_of(&up)).unwrap();
        slices.insert(slice.commitment, slice.object.public_content().unwrap());
        assert!(matches!(
            r.register_placed(OWNER, up.record, 0, 164),
            Ok(Registered::New(_))
        ));
    }
    let maps = stream.finish(space()).unwrap();
    assert_eq!(maps.len(), 1);
    let map = &maps[0];
    // Nobody else makes the slices parts of a content of theirs.
    assert!(matches!(
        r.register_map(
            [8; 32],
            map.upload.record.clone(),
            &map.bases,
            &map.parts,
            0,
            100
        ),
        Err(RegistryError::BadBase(_))
    ));
    let record = map.upload.record.clone();
    let Ok(Registered::New(key)) =
        r.register_map(OWNER, record.clone(), &map.bases, &map.parts, 0, 100)
    else {
        panic!("the finished stream registers");
    };
    for slice in slices.keys() {
        assert_eq!(r.map_of_part(slice), Some(key));
    }
    // One content of the stream's whole length and digest, byte for byte.
    assert_eq!(record.content_id.len, whole.len() as u64);
    let mut out = Vec::new();
    rebuild_public_map(
        Cursor::new(bytes_of(&map.upload)),
        &record.content_id.digest,
        &mut Whole(map.bases.iter().map(|b| slices[b].clone()).collect()),
        &mut out,
    )
    .unwrap();
    assert_eq!(out, whole);
}

fn chain() -> ChainHandle {
    let blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    let (actor, chain) = ChainActor::new(blockchain);
    tokio::spawn(async move { actor.run().await });
    chain
}

fn server(chain: ChainHandle, node: &Node) -> RpcServer {
    RpcServer::with_security_and_mode(
        chain,
        node.get_client(),
        RpcSecurityConfig::operator_default(),
        RpcMode::Operator,
    )
}

/// The publisher's node shows slices; another node takes the stream from it
/// and hands the same bytes to its own viewers, to the end.
#[tokio::test]
async fn a_stream_crosses_from_node_to_node() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (chain_a, chain_b) = (chain(), chain());
    let mut a = Node::new(chain_a.clone()).unwrap();
    a.listen_multiaddr(&format!("/ip4/127.0.0.1/tcp/{port}"))
        .unwrap();
    let (peer_a, peers_a) = (a.peer_id, a.peer_manager.clone());
    let rpc_a = server(chain_a, &a);
    let task_a = tokio::spawn(async move { a.run().await });
    let mut b = Node::new(chain_b.clone()).unwrap();
    let (peer_b, peers_b) = (b.peer_id, b.peer_manager.clone());
    let rpc_b = server(chain_b, &b);
    let addr = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer_a}");
    b.bootstrap_peers = vec![addr.clone()];
    let _ = b.dial(&addr);
    let task_b = tokio::spawn(async move { b.run().await });
    for _ in 0..200 {
        if peers_b.lock().unwrap().is_handshaked(&peer_a)
            && peers_a.lock().unwrap().is_handshaked(&peer_b)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let id = stream_id(&OWNER, &NONCE);
    let (hex_id, peer) = (hex::encode(id), peer_a.to_string());
    let viewer = "0b".repeat(16);
    // Nothing to follow yet.
    assert!(rpc_b
        .live_follow(hex_id.clone(), peer.clone())
        .await
        .is_err());
    // A slice that is no slice, the end of no stream, a viewer with no name.
    let odd = "0b".to_owned();
    assert!(rpc_a.live_push(hex_id.clone(), 0, odd).await.is_err());
    let none = "5a".repeat(32);
    assert!(rpc_a.live_end(hex_id.clone(), none).await.is_err());
    let nobody = "zz".to_owned();
    assert!(rpc_a.live_next(hex_id.clone(), nobody, None).await.is_err());
    let (cut, _) = film(3);
    let mut stream = LiveStream::begin(id);
    let mut shown = Vec::new();
    for (n, content) in cut.iter().enumerate() {
        let up = stream.push(content, &BudLimits::TESTNET, space()).unwrap();
        shown.push(hex::encode(bytes_of(&up)));
        rpc_a
            .live_push(hex_id.clone(), n as u64, shown[n].clone())
            .await
            .unwrap();
        if n == 0 {
            // The refused attempt left no place taken.
            tokio::time::sleep(Duration::from_millis(150)).await;
            rpc_b
                .live_follow(hex_id.clone(), peer.clone())
                .await
                .unwrap();
            assert!(rpc_b
                .live_follow(hex_id.clone(), peer.clone())
                .await
                .is_err());
        }
    }
    rpc_a
        .live_end(hex_id.clone(), "5a".repeat(32))
        .await
        .unwrap();

    // A viewer starts at the newest slice and misses none after it.
    let mut seen: Vec<String> = Vec::new();
    let mut from = None;
    let mut ended = None;
    for _ in 0..100 {
        let after = from.map(|f: u64| f + seen.len() as u64 - 1);
        let answer = rpc_b
            .live_next(hex_id.clone(), viewer.clone(), after)
            .await
            .unwrap();
        let first = answer["first"].as_u64().unwrap();
        let from = *from.get_or_insert(first);
        assert_eq!(first, from + seen.len() as u64);
        for slice in answer["slices"].as_array().unwrap() {
            seen.push(slice.as_str().unwrap().to_owned());
        }
        if let Some(content) = answer["content"].as_str() {
            ended = Some(content.to_owned());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(seen, shown[from.unwrap() as usize..]);
    assert_eq!(ended, Some("5a".repeat(32)));
    task_a.abort();
    task_b.abort();
}

#[test]
fn live_stream_is_open_on_testnet() {
    use crate::bud::live::ACTIVATION;
    use crate::core::chain_config::Network;
    use crate::core::transaction::TransactionType;
    use crate::execution::executor::check_transaction_features;
    assert_eq!(LIVE_PROTOCOL, "/budlum/bud/live/1");
    assert!(ACTIVATION.is_open_at(0));
    let mut stream = LiveStream::begin(stream_id(&OWNER, &NONCE));
    let up = stream
        .push(b"a slice", &BudLimits::TESTNET, space())
        .unwrap();
    let tx = crate::bud::tx::BudTx::RegisterObject {
        record: up.record,
        lifetime_epochs: 100,
        gateway: None,
        max_fee: None,
        ticket: None,
    };
    let kind = TransactionType::Bud(Box::new(tx));
    assert!(check_transaction_features(Network::Testnet.chain_id().value(), &kind).is_ok());
    let public = crate::rpc::method_class::METHOD_CLASSES
        .iter()
        .any(|r| r.name == "bud_liveNext");
    assert!(public, "viewers have a method");
}
