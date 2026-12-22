//! The custody duty loop: once per new block, the node plans its custody
//! duties ([`crate::bud::duty::plan`](fn@crate::bud::duty::plan)), signs at most one duty transaction
//! with the validator account's wallet key and hands it to the pool and to
//! the `transactions` topic. A renewal it is the named repairer of is
//! rebuilt from checked live symbols and pushed to the new holder
//! (`repair`); one it cannot decode is counted and left for the next
//! repairer.
//!
//! The worker signs with the validator's account key, the one its
//! `--validator-key-file` holds, or with the wallet key `[custody]
//! duty_key_file` names. A node with neither says so once at startup and
//! does no duty; nothing else about the node changes. On the main network a
//! key on disk is refused by the same rule that refuses a validator key on
//! disk, and the worker does not start.

use crate::bud::duty::{rebuild_renewal, DutyStep, DutyTask, DutyWorker, RepairJob};
use crate::bud::registry::ObjectKey;
use crate::bud::repair::{RepairError, REPAIR_HANDOVER_BLOCKS};
use crate::bud::symbol_protocol::{
    SymbolRangeRequest, VerifiedSymbolItem, MAX_SYMBOLS_PER_REQUEST,
};
use crate::chain::chain_actor::ChainHandle;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::core::metrics::Metrics;
use crate::core::transaction::{Transaction, TransactionType};
use crate::crypto::primitives::KeyPair;
use crate::network::bud_protocol::{ed25519_key_to_peer_id, BudCustodyRequest, BudSymbolsRequest};
use crate::network::node::NodeClient;
use crate::network::protocol::NetworkMessage;
use crate::wallet::handover::{ListedDevices, ServiceKey};
use std::collections::BTreeMap;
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

/// The key a duty transaction is signed with.
///
/// Convenience: held by `DutySetup::On`, which `src/main.rs` matches to start the worker.
pub enum DutySigner {
    /// The validator's account key (`--validator-key-file`).
    Validator(Box<KeyPair>),
    /// A wallet key (`[custody] duty_key_file`).
    Wallet(Box<ServiceKey>),
}

impl DutySigner {
    /// The account the duty transactions are sent from.
    #[must_use]
    pub fn address(&self) -> Address {
        match self {
            Self::Validator(key) => Address::from(key.public_key_bytes()),
            Self::Wallet(key) => key.address(),
        }
    }

    /// Sign `tx`, sent from [`Self::address`].
    ///
    /// # Errors
    ///
    /// The wallet key's signing error.
    pub fn sign(&self, tx: &mut Transaction) -> Result<(), String> {
        match self {
            Self::Validator(key) => {
                tx.sign(key);
                Ok(())
            }
            Self::Wallet(key) => key.sign(tx),
        }
    }

    /// The policy change a wallet key's device handover needs before the next
    /// duty is signed, if any. A validator's account key has no device.
    async fn handover(
        &mut self,
        chain: &ChainHandle,
        chain_id: u64,
        nonce: u64,
    ) -> Result<Option<Transaction>, String> {
        let Self::Wallet(key) = self else {
            return Ok(None);
        };
        if !key.handover_due()? {
            return Ok(None);
        }
        let policy = chain
            .get_auth_policy(key.address())
            .await
            .ok_or("the chain did not answer for the account policy")?;
        let Some(change) = key.handover(&ListedDevices::of(policy.as_ref()), chain_id)? else {
            return Ok(None);
        };
        Ok(Some(
            self.policy_change(chain, chain_id, nonce, change).await?,
        ))
    }

    async fn policy_change(
        &self,
        chain: &ChainHandle,
        chain_id: u64,
        nonce: u64,
        change: TransactionType,
    ) -> Result<Transaction, String> {
        let mut tx = Transaction::new_with_chain_id(
            self.address(),
            Address::zero(),
            0,
            0,
            nonce,
            Vec::new(),
            chain_id,
            change,
        );
        tx.fee = chain
            .get_required_fee(tx.clone())
            .await
            .ok_or("the chain did not answer for the fee")?;
        tx.max_fee = tx.fee;
        Ok(tx)
    }
}

/// Whether the worker runs, and why not.
pub enum DutySetup {
    /// No duty: the reason, written to the log once.
    Off(String),
    /// The key the worker signs with.
    On(Box<DutySigner>),
}

impl std::fmt::Debug for DutySetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off(reason) => f.debug_tuple("Off").field(reason).finish(),
            Self::On(key) => f.debug_tuple("On").field(&key.address()).finish(),
        }
    }
}

/// Decide whether the duty worker runs on `network` with `settings` and
/// the validator account key the node loaded, and open its key. A wallet
/// key named in `settings` is preferred to the validator's.
#[must_use]
pub fn duty_setup(
    network: Network,
    settings: &CustodySettings,
    validator: Option<KeyPair>,
) -> DutySetup {
    if settings.enabled == Some(false) {
        return DutySetup::Off(String::from(
            "custody duty is off ([custody] enabled = false): this node acknowledges no share \
             and answers no audit",
        ));
    }
    if network == Network::Mainnet {
        return DutySetup::Off(String::from(
            "mainnet refuses a signing key on disk; the custody duty worker does not start",
        ));
    }
    let Some(key_file) = settings
        .duty_key_file
        .as_deref()
        .filter(|path| !path.is_empty())
    else {
        return match validator {
            Some(key) => DutySetup::On(Box::new(DutySigner::Validator(Box::new(key)))),
            None => DutySetup::Off(String::from(
                "no custody duty key (a validator key or [custody] duty_key_file): this node \
                 acknowledges no share and answers no audit, and its shares are renewed \
                 elsewhere once lost",
            )),
        };
    };
    match ServiceKey::open(
        std::path::Path::new(key_file),
        settings
            .duty_password_file
            .as_deref()
            .map(std::path::Path::new),
    ) {
        Ok(key) => DutySetup::On(Box::new(DutySigner::Wallet(Box::new(key)))),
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

/// Why a repair sent nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RepairFailure {
    /// The checked symbols gathered did not decode to the committed root.
    Undecodable(RepairError),
    /// The new holder has no known peer to push to.
    NoRoute,
    /// The push failed.
    Push(String),
}

impl std::fmt::Display for RepairFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Undecodable(e) => write!(f, "the segment does not rebuild ({e:?})"),
            Self::NoRoute => f.write_str("the new holder has no known peer"),
            Self::Push(e) => write!(f, "the push to the new holder failed: {e}"),
        }
    }
}

/// The renewals this node already rebuilt and sent, by object, segment and
/// first fresh ESI, with the height they were sent at. A renewal is sent
/// again only after [`REPAIR_HANDOVER_BLOCKS`] blocks without its
/// acknowledgement.
#[derive(Debug, Default)]
struct RepairLog(BTreeMap<(ObjectKey, u64, u32), u64>);

impl RepairLog {
    /// Whether `job` is due at `height`.
    #[must_use]
    pub fn due(&self, job: &RepairJob, height: u64) -> bool {
        self.0
            .get(&(job.object, job.segment, job.fresh.start))
            .is_none_or(|sent| height >= sent.saturating_add(REPAIR_HANDOVER_BLOCKS))
    }

    /// Record `job` as sent at `height`, forgetting entries older than a
    /// handover window.
    pub fn sent(&mut self, job: &RepairJob, height: u64) {
        self.0
            .retain(|_, sent| height < sent.saturating_add(2 * REPAIR_HANDOVER_BLOCKS));
        self.0
            .insert((job.object, job.segment, job.fresh.start), height);
    }
}

async fn peer_of(chain: &ChainHandle, holder: [u8; 32]) -> Option<libp2p::PeerId> {
    let bytes = chain.validator_peer_id(holder).await.ok()??;
    ed25519_key_to_peer_id(&bytes).ok()
}

/// Rebuild `job` from `own` symbols and those of the other live holders, and
/// push the new holder its share. Returns the symbols pushed.
///
/// # Errors
///
/// [`RepairFailure`]: nothing was sent.
async fn repair(
    chain: &ChainHandle,
    client: &NodeClient,
    job: &RepairJob,
    own: Vec<VerifiedSymbolItem>,
) -> Result<usize, RepairFailure> {
    let needed = job.needed_symbols() as usize;
    let mut live = own;
    for source in &job.sources {
        if live.len() >= needed {
            break;
        }
        let Some(peer) = peer_of(chain, source.holder).await else {
            continue;
        };
        if peer == client.peer_id {
            continue;
        }
        let end = source.first_esi.saturating_add(source.symbols);
        let mut at = source.first_esi;
        while at < end && live.len() < needed {
            let count = (end - at).min(MAX_SYMBOLS_PER_REQUEST);
            let request = BudSymbolsRequest {
                holder: source.holder,
                range: SymbolRangeRequest {
                    object: job.object,
                    segment: job.segment,
                    first_esi: at,
                    count,
                },
            };
            match client
                .bud_fetch_symbols(peer, request, job.profile.symbol_size, job.roots.clone())
                .await
            {
                Ok(items) => live.extend(items),
                Err(_) => break,
            }
            at = at.saturating_add(count);
        }
    }
    let items = rebuild_renewal(job, &live).map_err(RepairFailure::Undecodable)?;
    let target = peer_of(chain, job.target)
        .await
        .ok_or(RepairFailure::NoRoute)?;
    let mut pushed = 0usize;
    for chunk in items.chunks(MAX_SYMBOLS_PER_REQUEST as usize) {
        let request = BudCustodyRequest {
            holder: job.target,
            object: job.object,
            segment: job.segment,
            items: chunk.to_vec(),
        };
        pushed = pushed.saturating_add(
            client
                .bud_push_custody(target, request)
                .await
                .map_err(RepairFailure::Push)?,
        );
    }
    Ok(pushed)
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
    mut key: Box<DutySigner>,
    metrics: Arc<Metrics>,
    slot_ms: u64,
) {
    let node = key.address();
    if let DutySigner::Wallet(wallet) = &*key {
        // A key file restored from a backup counts from an earlier leaf.
        let caught_up = match chain.get_auth_policy(node).await {
            Some(policy) => wallet.catch_up(&ListedDevices::of(policy.as_ref())),
            None => Err("the chain did not answer for the account policy".into()),
        };
        if let Err(e) = caught_up {
            metrics.bud_duty_last_error.set(unix_now());
            tracing::error!("custody duty: {e}; the worker does not start");
            return;
        }
    }
    let mut worker = DutyWorker::new();
    let mut repairs = RepairLog::default();
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(slot_ms.max(250)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tracing::info!("custody duty worker active for {node}");
    loop {
        tick.tick().await;
        let mut view = match chain.bud_duty_view(node).await {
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
        for (job, own) in std::mem::take(&mut view.repairs) {
            if !repairs.due(&job, view.height) {
                continue;
            }
            match repair(&chain, &client, &job, own).await {
                Ok(pushed) => {
                    repairs.sent(&job, view.height);
                    metrics
                        .bud_repair_symbols_pushed_total
                        .inc_by(u64::try_from(pushed).unwrap_or(u64::MAX));
                }
                Err(e) => {
                    if matches!(e, RepairFailure::Undecodable(_)) {
                        metrics.bud_repair_undecodable_total.inc();
                    }
                    metrics.bud_duty_last_error.set(unix_now());
                    tracing::warn!(
                        "custody repair of {} segment {}: {e}; nothing sent",
                        hex::encode(job.object),
                        job.segment
                    );
                }
            }
        }
        let step = worker.step(view.height, view.nonce, &view.plan);
        let DutyStep::Send { tx, nonce } = step else {
            continue;
        };
        if !view.duty_signer {
            metrics.bud_duty_last_error.set(unix_now());
            tracing::warn!(
                "custody duty: {node} is not an active validator, so the duty lane does not \
                 admit its transactions; nothing sent"
            );
            continue;
        }
        let first = view
            .plan
            .tasks
            .iter()
            .find(|t| t.transaction().as_ref() == Some(&*tx))
            .map_or((0, 0), counted);
        // A change of the account policy takes the turn of this duty, which
        // the next block plans again.
        let (mut signed, first) = match key.handover(&chain, view.chain_id, nonce).await {
            Ok(Some(change)) => (change, (0, 0)),
            Ok(None) => (view.transaction(node, tx, nonce), first),
            Err(e) => {
                metrics.bud_duty_last_error.set(unix_now());
                tracing::warn!("custody duty: the duty key's device handover waits: {e}");
                (view.transaction(node, tx, nonce), first)
            }
        };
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
        let none = duty_setup(Network::Testnet, &CustodySettings::default(), None);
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
            None,
        );
        assert!(matches!(off, DutySetup::Off(ref r) if r.contains("enabled = false")));
        let missing = duty_setup(
            Network::Testnet,
            &CustodySettings {
                duty_key_file: Some("/nonexistent/key.json".into()),
                ..CustodySettings::default()
            },
            None,
        );
        assert!(matches!(missing, DutySetup::Off(ref r) if r.contains("does not open")));
        let mainnet = duty_setup(
            Network::Mainnet,
            &CustodySettings {
                duty_key_file: Some("/nonexistent/key.json".into()),
                ..CustodySettings::default()
            },
            None,
        );
        assert!(matches!(mainnet, DutySetup::Off(ref r) if r.contains("mainnet")));
    }

    #[test]
    fn a_validator_signs_its_duty_with_its_account_key() {
        let key = KeyPair::generate().expect("key");
        let address = Address::from(key.public_key_bytes());
        let DutySetup::On(signer) =
            duty_setup(Network::Testnet, &CustodySettings::default(), Some(key))
        else {
            panic!("a validator key runs the worker");
        };
        assert_eq!(signer.address(), address);
        let mut tx = Transaction::new_with_chain_id(
            address,
            Address::zero(),
            0,
            0,
            0,
            Vec::new(),
            Network::Testnet.chain_id().value(),
            crate::core::transaction::TransactionType::Bud(Box::new(
                crate::bud::tx::BudTx::CustodyAckBatch {
                    objects: vec![[1; 32]],
                },
            )),
        );
        signer.sign(&mut tx).expect("signs");
        assert!(tx.verify());
        let off = duty_setup(
            Network::Mainnet,
            &CustodySettings::default(),
            KeyPair::generate().ok(),
        );
        assert!(matches!(off, DutySetup::Off(ref r) if r.contains("mainnet")));
    }
}
