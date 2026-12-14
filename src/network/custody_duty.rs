//! The custody duty loop: once per new block, the node plans its custody
//! duties ([`crate::bud::duty::plan`]), signs at most one duty transaction
//! with the validator account's wallet key and hands it to the pool and to
//! the `transactions` topic.
//!
//! The worker runs only with a duty key. A node without one says so once at
//! startup and does no duty; nothing else about the node changes. On the
//! main network a key on disk is refused by the same rule that refuses a
//! validator key on disk, and the worker does not start.

use crate::bud::duty::{DutyStep, DutyTask, DutyWorker};
use crate::chain::chain_actor::ChainHandle;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::core::metrics::Metrics;
use crate::core::transaction::{Transaction, TransactionType};
use crate::network::node::NodeClient;
use crate::network::protocol::NetworkMessage;
use crate::wallet::SigningKey;
use std::sync::Arc;

/// The custody settings a node was started with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustodySettings {
    /// The validator account's wallet key file.
    pub duty_key_file: Option<String>,
    /// The file holding its password; else `BUD_WALLET_PASSWORD`.
    pub duty_password_file: Option<String>,
    /// Whether the worker runs; on by default when a key file is set.
    pub enabled: Option<bool>,
}

/// Whether the worker runs, and why not.
pub enum DutySetup {
    /// No duty: the reason, written to the log once.
    Off(String),
    /// The key the worker signs with.
    On(Box<SigningKey>),
}

impl std::fmt::Debug for DutySetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off(reason) => f.debug_tuple("Off").field(reason).finish(),
            Self::On(key) => f.debug_tuple("On").field(&key.address()).finish(),
        }
    }
}

/// Decide whether the duty worker runs on `network` with `settings`, and
/// open its key.
#[must_use]
pub fn duty_setup(network: Network, settings: &CustodySettings) -> DutySetup {
    if settings.enabled == Some(false) {
        return DutySetup::Off(String::from(
            "custody duty is off ([custody] enabled = false): this node acknowledges no share \
             and answers no audit",
        ));
    }
    let Some(key_file) = settings
        .duty_key_file
        .as_deref()
        .filter(|path| !path.is_empty())
    else {
        return DutySetup::Off(String::from(
            "no custody duty key ([custody] duty_key_file): this node acknowledges no share \
             and answers no audit, and its shares are renewed elsewhere once lost",
        ));
    };
    if network == Network::Mainnet {
        return DutySetup::Off(String::from(
            "mainnet refuses a signing key on disk; the custody duty worker does not start",
        ));
    }
    match crate::wallet::open_key_file(
        std::path::Path::new(key_file),
        settings
            .duty_password_file
            .as_deref()
            .map(std::path::Path::new),
    ) {
        Ok(key) => DutySetup::On(Box::new(key)),
        Err(e) => DutySetup::Off(format!(
            "the custody duty key {key_file} does not open ({e}); the worker does not start"
        )),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// How many shares and proofs a duty transaction carries, for the metrics.
const fn counted(task: &DutyTask) -> (u64, u64) {
    match task {
        DutyTask::Ack(objects) => (objects.len() as u64, 0),
        DutyTask::Prove(proofs) => (0, proofs.len() as u64),
        DutyTask::Reclaim { proofs, .. } => (0, proofs.len() as u64),
        DutyTask::Repair { .. } => (0, 0),
    }
}

/// Run the duty loop for ever: one step per new block, checked every
/// `slot_ms`.
pub async fn run(
    chain: ChainHandle,
    client: NodeClient,
    key: Box<SigningKey>,
    metrics: Arc<Metrics>,
    slot_ms: u64,
) {
    let node = key.address();
    let mut worker = DutyWorker::new();
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(slot_ms.max(250)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tracing::info!("custody duty worker active for {node}");
    loop {
        tick.tick().await;
        let view = match chain.bud_duty_view(node).await {
            Ok(view) => view,
            Err(e) => {
                metrics.bud_duty_last_error.set(unix_now());
                tracing::warn!("custody duty: {e}");
                continue;
            }
        };
        let waiting = view.plan.tasks.len().saturating_add(view.plan.withheld);
        metrics
            .bud_duty_pending
            .set(i64::try_from(waiting).unwrap_or(i64::MAX));
        let step = worker.step(view.height, view.nonce, &view.plan);
        let DutyStep::Send { tx, nonce } = step else {
            continue;
        };
        if !view.duty_signer {
            metrics.bud_duty_last_error.set(unix_now());
            tracing::warn!(
                "custody duty: {node} is not an active validator, so its duty transactions are \
                 not free; nothing sent"
            );
            continue;
        }
        let first = view
            .plan
            .tasks
            .iter()
            .find(|t| t.transaction().as_ref() == Some(&tx))
            .map_or((0, 0), counted);
        let mut signed = Transaction::new_with_chain_id(
            node,
            Address::zero(),
            0,
            0,
            nonce,
            Vec::new(),
            view.chain_id,
            TransactionType::Bud(Box::new(tx)),
        );
        if let Err(e) = key.sign(&mut signed) {
            metrics.bud_duty_last_error.set(unix_now());
            tracing::error!("custody duty: the duty key cannot sign: {e}");
            continue;
        }
        match chain.add_transaction(signed.clone()).await {
            Ok(()) => {
                worker.sent(nonce, view.height);
                metrics.bud_duty_acks_total.inc_by(first.0);
                metrics.bud_duty_proofs_total.inc_by(first.1);
                client
                    .broadcast(
                        "transactions".to_string(),
                        NetworkMessage::Transaction(signed),
                    )
                    .await;
            }
            Err(e) => {
                metrics.bud_duty_last_error.set(unix_now());
                tracing::warn!("custody duty transaction refused by the pool: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_without_a_duty_key_does_no_duty_and_says_so() {
        let none = duty_setup(Network::Testnet, &CustodySettings::default());
        let DutySetup::Off(reason) = none else {
            panic!("no key, no worker");
        };
        assert!(reason.contains("no custody duty key"), "{reason}");
        let off = duty_setup(
            Network::Testnet,
            &CustodySettings {
                duty_key_file: Some("/nonexistent/key.json".into()),
                enabled: Some(false),
                ..CustodySettings::default()
            },
        );
        assert!(matches!(off, DutySetup::Off(ref r) if r.contains("enabled = false")));
        let missing = duty_setup(
            Network::Testnet,
            &CustodySettings {
                duty_key_file: Some("/nonexistent/key.json".into()),
                ..CustodySettings::default()
            },
        );
        assert!(matches!(missing, DutySetup::Off(ref r) if r.contains("does not open")));
        let mainnet = duty_setup(
            Network::Mainnet,
            &CustodySettings {
                duty_key_file: Some("/nonexistent/key.json".into()),
                ..CustodySettings::default()
            },
        );
        assert!(matches!(mainnet, DutySetup::Off(ref r) if r.contains("mainnet")));
    }
}
