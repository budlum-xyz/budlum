//! `bud_vaultFolders`: the folders an address owns, answered from state and
//! refused for an address that cannot be read.

use crate::chain::blockchain::Blockchain;
use crate::chain::chain_actor::ChainActor;
use crate::consensus::pow::PoWEngine;
use crate::network::node::Node;
use crate::rpc::api::BudlumApiServer;
use crate::rpc::server::RpcServer;
use std::sync::Arc;

async fn server() -> RpcServer {
    let consensus = Arc::new(PoWEngine::new(0));
    let blockchain = Blockchain::new(consensus, None, 45262, None);
    let (chain_actor, chain) = ChainActor::new(blockchain);
    tokio::spawn(async move {
        chain_actor.run().await;
    });
    let node = Node::new(chain.clone()).expect("node");
    RpcServer::new(chain, node.get_client())
}

#[tokio::test]
async fn vault_folders_answers_an_owner_with_no_folders() {
    let server = server().await;
    let folders = server.vault_folders(format!("0x{}", "11".repeat(32))).await.expect("an owner is answered");
    assert_eq!(folders, serde_json::json!([]));
}

#[tokio::test]
async fn vault_folders_refuses_an_unreadable_address() {
    let server = server().await;
    let refused = server.vault_folders("not-an-address".to_string()).await.expect_err("refused");
    assert_eq!(refused.code(), -32602);
}

#[tokio::test]
async fn garden_members_is_empty_off_a_garden() {
    let server = server().await;
    let members = server.garden_members().await.expect("answered");
    assert_eq!(members, serde_json::json!([]));
}
