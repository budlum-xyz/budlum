//! The gateway's delivery loop: once a slot, the node takes the pushes its
//! delivery queue has due ([`crate::bud::delivery::DeliveryQueue::due`]) and
//! hands each holder its share on `/budlum/bud/custody/1`. A share this node
//! holds itself is checked and kept as the holder keeps it. Each outcome
//! goes back to the queue; a failed push is sent again on a later round.

use crate::bud::delivery::Push;
use crate::chain::chain_actor::ChainHandle;
use crate::network::bud_protocol::{ed25519_key_to_peer_id, BudCustodyRequest};
use crate::network::node::NodeClient;

/// Send one push: to this node's own store when it is the holder, else to
/// the holder's peer. The symbols the holder took.
async fn send(chain: &ChainHandle, client: &NodeClient, push: &Push) -> Result<usize, String> {
    let bytes = chain
        .validator_peer_id(push.holder)
        .await
        .map_err(std::string::ToString::to_string)?
        .ok_or_else(|| format!("holder {} names no peer", hex::encode(push.holder)))?;
    let peer = ed25519_key_to_peer_id(&bytes)?;
    if peer == client.peer_id {
        return chain
            .bud_store_verified_symbols(
                push.holder,
                push.object,
                push.segment,
                push.items.clone(),
                true,
            )
            .await
            .map_err(std::string::ToString::to_string)?;
    }
    client
        .bud_push_custody(
            peer,
            BudCustodyRequest {
                holder: push.holder,
                object: push.object,
                segment: push.segment,
                items: push.items.clone(),
            },
        )
        .await
}

/// Run the delivery loop for ever, one round every `slot_ms`.
pub async fn run(chain: ChainHandle, client: NodeClient, slot_ms: u64) {
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(slot_ms.max(250)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        for push in chain.bud_take_deliveries().await {
            let outcome = send(&chain, &client, &push).await;
            if let Err(e) = &outcome {
                tracing::debug!(
                    "gateway delivery of {} segment {} to {} failed: {e}",
                    hex::encode(push.object),
                    push.segment,
                    hex::encode(push.holder)
                );
            }
            chain.bud_report_delivery(push, outcome).await;
        }
    }
}
