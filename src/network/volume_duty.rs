//! The gateway's volume loop: it closes and codes the volumes its desk
//! fills ([`crate::bud::volume_desk`]), registers and compacts them, and
//! redeems upload tickets, all under the gateway's own key
//! (`[gateway] key_file`). Coding runs on a blocking thread, so a full
//! segment never holds the chain actor.
//!
//! The account sends one transaction at a time: the next one waits until the
//! chain took the last, or for [`WAIT_BLOCKS`] blocks when it never lands.

use crate::chain::chain_actor::ChainHandle;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::core::transaction::{Transaction, TransactionType};
use crate::network::node::NodeClient;
use crate::network::protocol::NetworkMessage;
use crate::wallet::SigningKey;

/// Blocks a sent transaction is waited for.
const WAIT_BLOCKS: u64 = 40;

/// Open the gateway key the volume loop signs with. `None` without one: the
/// node then takes no volume members.
///
/// # Errors
///
/// A key that does not open, or any key on disk on the main network.
pub fn gateway_key(
    network: Network,
    key_file: Option<&str>,
    password_file: Option<&str>,
) -> Result<Option<SigningKey>, String> {
    let Some(path) = key_file.filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    if network == Network::Mainnet {
        return Err(String::from(
            "mainnet refuses a signing key on disk; the volume loop does not start",
        ));
    }
    crate::wallet::open_key_file(
        std::path::Path::new(path),
        password_file.map(std::path::Path::new),
    )
    .map(Some)
    .map_err(|e| format!("the gateway key {path} does not open ({e})"))
}

/// Whether the account may send its next transaction at `nonce`: nothing was
/// sent, the chain took it, or it never landed.
const fn may_send(sent: Option<(u64, u64)>, nonce: u64, height: u64) -> bool {
    match sent {
        Some((at, since)) => nonce > at || height >= since.saturating_add(WAIT_BLOCKS),
        None => true,
    }
}

/// Run the volume loop for ever, one round every `slot_ms`. `more` are the
/// transactions other workers of the gateway want sent under its key.
pub async fn run(
    chain: ChainHandle,
    client: NodeClient,
    key: SigningKey,
    slot_ms: u64,
    mut more: tokio::sync::mpsc::Receiver<crate::bud::tx::BudTx>,
) {
    let gateway = key.address();
    tracing::info!("volume gateway active for {gateway}");
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(slot_ms.max(250)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut job: Option<tokio::task::JoinHandle<crate::bud::volume_desk::VolumeDone>> = None;
    let mut sent: Option<(u64, u64)> = None;
    let mut waiting = None;
    loop {
        tick.tick().await;
        let done = match job.take() {
            Some(running) if running.is_finished() => match running.await {
                Ok(done) => Some(Box::new(done)),
                Err(e) => {
                    tracing::error!("a volume job stopped: {e}");
                    None
                }
            },
            Some(running) => {
                job = Some(running);
                None
            }
            None => None,
        };
        // A transaction not sent yet keeps its place; nothing new is asked
        // for until it went.
        let Some(round) = chain
            .bud_volume_work(gateway, done, job.is_none() && waiting.is_none())
            .await
        else {
            continue;
        };
        if let Some(next) = round.work.job {
            job = Some(tokio::task::spawn_blocking(move || next.run()));
        }
        waiting = waiting.or(round.work.send).or_else(|| more.try_recv().ok());
        if !may_send(sent, round.nonce, round.height) {
            continue;
        }
        let Some(tx) = waiting.take() else {
            continue;
        };
        let mut signed = Transaction::new_with_chain_id(
            gateway,
            Address::zero(),
            0,
            round.base_fee,
            round.nonce,
            Vec::new(),
            round.chain_id,
            TransactionType::Bud(Box::new(tx)),
        );
        if let Err(e) = key.sign(&mut signed) {
            tracing::error!("volume gateway: the key cannot sign: {e}");
            continue;
        }
        if let Err(e) = chain.add_transaction(signed.clone()).await {
            tracing::warn!("volume gateway transaction refused by the pool: {e}");
            continue;
        }
        sent = Some((round.nonce, round.height));
        client
            .broadcast(
                "transactions".to_string(),
                NetworkMessage::Transaction(signed),
            )
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gateway_waits_for_its_last_transaction() {
        assert!(may_send(None, 0, 10));
        assert!(!may_send(Some((5, 10)), 5, 11));
        assert!(may_send(Some((5, 10)), 6, 11));
        assert!(may_send(Some((5, 10)), 5, 10 + WAIT_BLOCKS));
    }

    #[test]
    fn a_gateway_key_on_disk_is_refused_on_mainnet() {
        assert!(gateway_key(Network::Mainnet, Some("key.json"), None).is_err());
        assert!(matches!(
            gateway_key(Network::Mainnet, None, None),
            Ok(None)
        ));
    }
}
