//! The custody duty loop: once per new block, the node plans its custody
//! duties ([`crate::bud::duty::plan`](fn@crate::bud::duty::plan)), signs the duty transactions the
//! duty lane takes from it with the validator account's wallet key and hands it to the pool and to
//! the `transactions` topic. A renewal it is the named repairer of is
//! rebuilt from checked live symbols and pushed to the new holder
//! (`repair`); one it cannot decode is counted and left for the next
//! repairer. A segment that lost its own holders is rebuilt from its group
//! of the outer code (`repair_group`), beside the loop, because reading a
//! group takes longer than a block.
//!
//! The worker signs with the validator's account key, the one its
//! `--validator-key-file` holds, or with the wallet key `[custody]
//! duty_key_file` names. A node with neither says so once at startup and
//! does no duty; nothing else about the node changes. On the main network a
//! key on disk is refused by the same rule that refuses a validator key on
//! disk, and the worker does not start.

use crate::bud::duty::{
    rebuild_renewal, DutyStep, DutyWorker, GroupRebuild, MemberSource, RebuiltSegment, RepairJob,
};
use crate::bud::pipeline::ObjectRecord;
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
use crate::network::film_duty::Judge;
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

/// What the last repair gathered and decoded, kept for the next renewal of
/// the same segment.
#[derive(Default)]
struct Gathered {
    at: Option<(ObjectKey, u64)>,
    live: Vec<VerifiedSymbolItem>,
    segment: Option<RebuiltSegment>,
}

/// Rebuild `job` from `own` symbols and those of the other live holders, and
/// push the new holder its share. Returns the symbols pushed. `kept` carries
/// one segment's symbols from one renewal to the next.
///
/// # Errors
///
/// [`RepairFailure`]: nothing was sent.
async fn repair(
    chain: &ChainHandle,
    client: &NodeClient,
    job: &RepairJob,
    own: Vec<VerifiedSymbolItem>,
    kept: &mut Gathered,
) -> Result<usize, RepairFailure> {
    let needed = job.needed_symbols() as usize;
    if kept.at != Some((job.object, job.segment)) {
        *kept = Gathered {
            at: Some((job.object, job.segment)),
            live: own,
            segment: None,
        };
    }
    let live = &mut kept.live;
    // The whole share at hand needs nobody else's symbols.
    let whole = job
        .fresh
        .clone()
        .all(|esi| live.iter().any(|i| i.symbol.esi == esi));
    for source in &job.sources {
        if whole || live.len() >= needed {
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
    let items =
        rebuild_renewal(job, live, &mut kept.segment).map_err(RepairFailure::Undecodable)?;
    push_share(chain, client, job, &items).await
}

/// Hand the new holder of `job` its share. Returns the symbols pushed.
async fn push_share(
    chain: &ChainHandle,
    client: &NodeClient,
    job: &RepairJob,
    items: &[VerifiedSymbolItem],
) -> Result<usize, RepairFailure> {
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

/// The symbols of a segment of `object`, from its holders and from this
/// node's own store; the first one alone when `one` is set.
pub(super) async fn gather_member(
    chain: &ChainHandle,
    client: &NodeClient,
    node: &[u8; 32],
    (object, record): &(ObjectKey, ObjectRecord),
    member: &MemberSource,
    one: bool,
) -> Vec<VerifiedSymbolItem> {
    let roots = crate::bud::registry::ObjectRoots::of_record(record);
    let enough = |items: &[VerifiedSymbolItem]| {
        if one {
            !items.is_empty()
        } else {
            member.is_gathered(record, items)
        }
    };
    let mut out: Vec<VerifiedSymbolItem> = Vec::new();
    for source in &member.sources {
        let own = source.holder == *node;
        let peer = if own {
            None
        } else {
            match peer_of(chain, source.holder).await {
                Some(peer) if peer != client.peer_id => Some(peer),
                _ => continue,
            }
        };
        let end = source.first_esi.saturating_add(source.symbols);
        let mut at = source.first_esi;
        while at < end && !enough(&out) {
            let page = if one { 1 } else { MAX_SYMBOLS_PER_REQUEST };
            let count = (end - at).min(page);
            let found = match peer {
                None => chain
                    .bud_get_symbols(source.holder, *object, member.segment, at, count)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map(|page| page.items),
                Some(peer) => {
                    let request = BudSymbolsRequest {
                        holder: source.holder,
                        range: SymbolRangeRequest {
                            object: *object,
                            segment: member.segment,
                            first_esi: at,
                            count,
                        },
                    };
                    client
                        .bud_fetch_symbols(peer, request, record.profile.symbol_size, roots.clone())
                        .await
                        .ok()
                }
            };
            match found {
                Some(items) if !items.is_empty() => out.extend(items),
                _ => break,
            }
            at = at.saturating_add(count);
        }
        if enough(&out) {
            break;
        }
    }
    out
}

/// Rebuild the segment of `job` from its group. Segments are read one at a
/// time and dropped once they are in the sum.
async fn rebuild_group(
    chain: &ChainHandle,
    client: &NodeClient,
    node: &[u8; 32],
    job: &RepairJob,
) -> Result<RebuiltSegment, RepairFailure> {
    let lost = || RepairFailure::Undecodable(RepairError::SegmentUnrecoverable);
    let group = job.group.clone().ok_or_else(lost)?;
    let mut rebuild = GroupRebuild::new(group.clone()).ok_or_else(lost)?;
    for member in &group.members {
        if rebuild.is_enough() {
            break;
        }
        let items =
            gather_member(chain, client, node, group.object_of(member), member, false).await;
        if items.is_empty() {
            continue;
        }
        let member = member.clone();
        rebuild = tokio::task::spawn_blocking(move || {
            rebuild.take(&member, items);
            rebuild
        })
        .await
        .map_err(|_| lost())?;
    }
    if let Some(witness) = &group.witness {
        let items =
            gather_member(chain, client, node, group.object_of(witness), witness, true).await;
        rebuild.take_witness(&items);
    }
    let job = job.clone();
    tokio::task::spawn_blocking(move || rebuild.finish(&job))
        .await
        .map_err(|_| lost())?
        .map_err(RepairFailure::Undecodable)
}

/// The renewals of one lost segment, all served from one rebuilding of it.
/// Its own holders are asked first: a lost one may still answer.
async fn repair_group(
    chain: ChainHandle,
    client: NodeClient,
    node: [u8; 32],
    jobs: Vec<(RepairJob, Vec<VerifiedSymbolItem>)>,
) -> Vec<(RepairJob, Result<usize, RepairFailure>)> {
    let mut out = Vec::with_capacity(jobs.len());
    let mut segment: Option<RebuiltSegment> = None;
    let mut kept = Gathered::default();
    for (job, own) in jobs {
        if segment.is_none() {
            match repair(&chain, &client, &job, own, &mut kept).await {
                Err(RepairFailure::Undecodable(_)) => {}
                done => {
                    out.push((job, done));
                    continue;
                }
            }
            match rebuild_group(&chain, &client, &node, &job).await {
                Ok(made) => segment = Some(made),
                Err(e) => {
                    out.push((job, Err(e)));
                    break;
                }
            }
        }
        let share = segment
            .as_mut()
            .ok_or(RepairError::SegmentUnrecoverable)
            .and_then(|made| made.share(&job))
            .map_err(RepairFailure::Undecodable);
        let done = match share {
            Ok(items) => push_share(&chain, &client, &job, &items).await,
            Err(e) => Err(e),
        };
        out.push((job, done));
    }
    out
}

/// Count what became of one repair and say why one failed.
fn note_repair(
    metrics: &Metrics,
    repairs: &mut RepairLog,
    height: u64,
    job: &RepairJob,
    done: Result<usize, RepairFailure>,
) {
    match done {
        Ok(pushed) => {
            repairs.sent(job, height);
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
                job.name(),
                job.segment
            );
        }
    }
}

/// Run the duty loop for ever: one step per new block, checked every
/// `slot_ms`. Re-encodings it was drawn to open are played in the
/// directory `films`.
pub async fn run(
    chain: ChainHandle,
    client: NodeClient,
    mut key: Box<DutySigner>,
    metrics: Arc<Metrics>,
    slot_ms: u64,
    films: std::path::PathBuf,
    board_key: std::path::PathBuf,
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
    let board = match crate::network::board_duty::BoardSecrets::open(&board_key) {
        Ok(secrets) => Some(Arc::new(secrets)),
        Err(e) => {
            tracing::error!("this node sits on no board: {e}");
            None
        }
    };
    serve_people(
        &chain,
        &client,
        *node.as_bytes(),
        board.as_deref(),
        &board_key,
    )
    .await;
    let mut judge = Judge::new(films);
    let mut worker = DutyWorker::new();
    let mut repairs = RepairLog::default();
    let mut signed_at = None;
    let mut group_repair: Option<tokio::task::JoinHandle<_>> = None;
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
        let mut kept = Gathered::default();
        if group_repair.as_ref().is_some_and(|task| task.is_finished()) {
            if let Some(task) = group_repair.take() {
                for (job, done) in task.await.unwrap_or_default() {
                    note_repair(&metrics, &mut repairs, view.height, &job, done);
                }
            }
        }
        let mut grouped: Vec<(RepairJob, Vec<VerifiedSymbolItem>)> = Vec::new();
        for (job, own) in std::mem::take(&mut view.repairs) {
            if !repairs.due(&job, view.height) {
                continue;
            }
            if job.group.is_some() {
                let same = grouped
                    .first()
                    .is_none_or(|(f, _)| (f.object, f.segment) == (job.object, job.segment));
                if same && group_repair.is_none() {
                    grouped.push((job, own));
                }
                continue;
            }
            let done = repair(&chain, &client, &job, own, &mut kept).await;
            note_repair(&metrics, &mut repairs, view.height, &job, done);
        }
        if !grouped.is_empty() {
            group_repair = Some(tokio::spawn(repair_group(
                chain.clone(),
                client.clone(),
                *node.as_bytes(),
                grouped,
            )));
        }
        let votes = judge
            .votes(
                (&chain, &client),
                *node.as_bytes(),
                &view.votes_due,
                view.height,
            )
            .await;
        view.plan.tasks.splice(0..0, votes);
        let fresh = signed_at.replace(view.height) != Some(view.height);
        if let Some(secrets) = board.clone().filter(|_| fresh) {
            let (chain_id, work) = (view.chain_id, std::mem::take(&mut view.board));
            // Thousands of points take a second to sign.
            let signed = tokio::task::spawn_blocking(move || {
                crate::network::board_duty::tasks(&secrets, chain_id, &work)
            });
            view.plan
                .tasks
                .splice(0..0, signed.await.unwrap_or_default());
        }
        if fresh {
            let people = client.people().clone();
            let owed = chain
                .bud_read(move |registry| people.to_report(registry))
                .await
                .unwrap_or_default();
            view.plan.tasks.extend(owed.into_iter().map(|grant_tag| {
                let tx = crate::bud::tx::BudTx::ReportRelease { grant_tag };
                crate::bud::duty::DutyTask::Board(Box::new(tx))
            }));
        }
        // The lane of a relay is bought like any ticket: from the open
        // account, among the duties so that no nonce is used twice.
        let mut buys = if fresh {
            crate::network::shared_lane::relay_duty(&chain, client.people()).await
        } else {
            None
        };
        if let Some((season, class, blinded)) = buys.clone() {
            let quote = chain
                .bud_read(|r| r.ticket_quote(crate::bud::ticket::Ticket::Lane, 1))
                .await;
            if let Some(Ok(max_fee)) = quote {
                let tx = crate::bud::tx::BudTx::BuyTickets {
                    season,
                    class,
                    blinded,
                    max_fee: Some(max_fee),
                    nonce: 0,
                };
                view.plan
                    .tasks
                    .insert(0, crate::bud::duty::DutyTask::Board(Box::new(tx)));
            }
        }
        let step = worker.step(view.height, view.nonce, &view.plan, view.batches);
        let DutyStep::Send { txs, nonce } = step else {
            forget_purchase(&client, buys.is_some()).await;
            continue;
        };
        if !view.duty_signer {
            forget_purchase(&client, buys.is_some()).await;
            metrics.bud_duty_last_error.set(unix_now());
            tracing::warn!(
                "custody duty: {node} is not an active validator, so the duty lane does not \
                 admit its transactions; nothing sent"
            );
            continue;
        }
        // A change of the account policy takes the turn of this duty, which
        // the next block plans again.
        match key.handover(&chain, view.chain_id, nonce).await {
            Ok(Some(mut change)) => {
                forget_purchase(&client, buys.is_some()).await;
                if let Err(e) = key.sign(&mut change) {
                    metrics.bud_duty_last_error.set(unix_now());
                    tracing::error!("custody duty: the duty key cannot sign: {e}");
                    continue;
                }
                match chain.add_transaction(change.clone()).await {
                    Ok(()) => {
                        worker.sent(nonce, view.height);
                        client.broadcast_tx_sync(change);
                    }
                    Err(e) => {
                        metrics.bud_duty_last_error.set(unix_now());
                        tracing::warn!("custody duty transaction refused by the pool: {e}");
                    }
                }
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                metrics.bud_duty_last_error.set(unix_now());
                tracing::warn!("custody duty: the duty key's device handover waits: {e}");
            }
        }
        for (at, duty) in (nonce..).zip(&txs) {
            let mut signed = view.transaction(node, duty, at);
            let purchase = matches!(duty.tx, crate::bud::tx::BudTx::BuyTickets { .. });
            if !crate::mempool::duty_lane::is_duty(&signed) {
                // What is no duty pays the pool's floor.
                signed.fee = signed.fee.max(1);
            }
            if let Err(e) = key.sign(&mut signed) {
                metrics.bud_duty_last_error.set(unix_now());
                tracing::error!("custody duty: the duty key cannot sign: {e}");
                break;
            }
            // A refused transaction leaves a nonce gap, so the ones after it
            // wait for the next plan.
            if let Err(e) = chain.add_transaction(signed.clone()).await {
                metrics.bud_duty_last_error.set(unix_now());
                tracing::warn!("custody duty transaction refused by the pool: {e}");
                break;
            }
            worker.sent(at, view.height);
            if purchase && buys.take().is_some() {
                let id = crate::bud::ticket::purchase_id(node.as_bytes(), at);
                if let Some(lane) = client.people().lane().await.as_mut() {
                    lane.bought(id, view.height);
                }
            }
            metrics.bud_duty_acks_total.inc_by(duty.acks);
            metrics.bud_duty_proofs_total.inc_by(duty.answers);
            client
                .broadcast(
                    "transactions".to_string(),
                    NetworkMessage::Transaction(signed),
                )
                .await;
        }
        forget_purchase(&client, buys.is_some()).await;
    }
}

/// The lane's points did not go out: they are drawn again at the next block.
async fn forget_purchase(client: &NodeClient, waits: bool) {
    if waits {
        if let Some(lane) = client.people().lane().await.as_mut() {
            lane.not_bought();
        }
    }
}

/// Opens this validator's desk for people: sealed questions and envelopes,
/// and, on a node that offers a relay, the shared lane and the meters. Their
/// files lie beside the board key.
async fn serve_people(
    chain: &ChainHandle,
    client: &NodeClient,
    node: [u8; 32],
    board: Option<&crate::network::board_duty::BoardSecrets>,
    board_key: &std::path::Path,
) {
    let people = client.people();
    let beside = |kind: &str| board_key.with_extension(kind);
    if let Some(board) = board {
        let served = board.receive_keys().and_then(|keys| {
            people
                .serve(node, keys, &beside("mail"), Some(chain.clone()))
                .map_err(|e| e.to_string())
        });
        if let Err(e) = served {
            tracing::error!("this node answers no sealed question: {e}");
        }
    }
    if !people.is_relay() {
        return;
    }
    let Some(chain_id) = chain.chain_read(|chain| chain.chain_id).await else {
        return;
    };
    let offered = people
        .offer(chain_id, node, &beside("lane"), &beside("carry"))
        .await;
    if let Err(e) = offered {
        tracing::error!("this node carries nothing for pay: {e}");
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
