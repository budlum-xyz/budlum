//! The gateway's delivery loop: once a slot, the node takes the pushes its
//! delivery queue has due ([`crate::bud::delivery::DeliveryQueue::due`]) and
//! hands each holder its share on `/budlum/bud/custody/1`. A share this node
//! holds itself is checked and kept as the holder keeps it. Each outcome
//! goes back to the queue; a failed push is sent again on a later round.
//!
//! The holders are served side by side, one share at a time to each: a
//! holder that does not answer costs its own shares their timeout and nobody
//! else's.

use crate::bud::delivery::Push;
use crate::bud::registry::Address;
use crate::chain::chain_actor::ChainHandle;
use crate::network::bud_protocol::{ed25519_key_to_peer_id, BudCustodyRequest};
use crate::network::node::NodeClient;
use std::collections::BTreeMap;
use std::future::Future;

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

/// The pushes of one round, by holder and then by share, in the order the
/// queue gave them.
fn lanes(pushes: Vec<Push>) -> BTreeMap<Address, Vec<Vec<Push>>> {
    let mut lanes: BTreeMap<Address, Vec<Vec<Push>>> = BTreeMap::new();
    for push in pushes {
        let lane = lanes.entry(push.holder).or_default();
        match lane.last_mut() {
            Some(share)
                if share
                    .first()
                    .is_some_and(|p| (p.object, p.segment) == (push.object, push.segment)) =>
            {
                share.push(push);
            }
            _ => lane.push(vec![push]),
        }
    }
    lanes
}

/// Send one share's batches in order, and the outcome of each. The first
/// failure ends the share and is the only outcome reported: the whole share
/// goes out again, so a batch sent before it must not count for the next
/// round.
async fn send_share<F, Fut>(share: Vec<Push>, send: &F) -> Vec<(Push, Result<usize, String>)>
where
    F: Fn(Push) -> Fut,
    Fut: Future<Output = Result<usize, String>>,
{
    let mut outcomes = Vec::with_capacity(share.len());
    for push in share {
        match send(push.clone()).await {
            Ok(taken) => outcomes.push((push, Ok(taken))),
            Err(e) => return vec![(push, Err(e))],
        }
    }
    outcomes
}

/// Run the delivery loop for ever, one round every `slot_ms`. A round does
/// not wait for the one before it: a share is handed out once, so what is
/// still being sent is not in the next round.
pub async fn run(chain: ChainHandle, client: NodeClient, slot_ms: u64) {
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(slot_ms.max(250)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        for lane in lanes(chain.bud_take_deliveries().await).into_values() {
            let (chain, client) = (chain.clone(), client.clone());
            tokio::spawn(async move {
                let send = |push: Push| {
                    let (chain, client) = (chain.clone(), client.clone());
                    async move { send(&chain, &client, &push).await }
                };
                for share in lane {
                    for (push, outcome) in send_share(share, &send).await {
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
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(holder: u8, object: u8, segment: u64) -> Push {
        Push {
            upload: ([object; 32], [0; 32]),
            holder: [holder; 32],
            object: [object; 32],
            segment,
            items: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_failed_batch_fails_its_whole_share_once() {
        let made = lanes(vec![
            push(1, 1, 0),
            push(1, 1, 0),
            push(2, 1, 0),
            push(1, 1, 1),
        ]);
        let sizes: Vec<Vec<usize>> = made
            .values()
            .map(|lane| lane.iter().map(Vec::len).collect())
            .collect();
        assert_eq!(sizes, vec![vec![2, 1], vec![1]]);

        // The second batch of three fails: one failure, no success with it.
        let sent = std::sync::atomic::AtomicUsize::new(0);
        let send = |_: Push| {
            let n = sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if n == 1 {
                    Err(String::from("no route"))
                } else {
                    Ok(4)
                }
            }
        };
        let out = send_share(vec![push(1, 1, 0); 3], &send).await;
        assert_eq!(out.len(), 1);
        assert!(out.iter().all(|(_, o)| o.is_err()));
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Without a failure every batch is reported.
        assert_eq!(send_share(vec![push(1, 1, 0); 3], &send).await.len(), 3);
    }
}
