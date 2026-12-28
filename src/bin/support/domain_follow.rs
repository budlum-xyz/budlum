//! `--follow`: the blocks of an echo domain, for as long as the hub runs.
//!
//! The loop reads the domain's record, the newest certified checkpoint and the
//! waiting messages from the hub node the operator runs, builds the next block
//! (`budlum_core::domain::follow`), and carries it with the wallet key. A
//! work domain mines its header chain. The signers of a `PoA` or BFT domain
//! meet in a work directory they all see:
//!
//! - the process with the wallet key writes the next block to
//!   `block-<height>.json`;
//! - every process with signing keys checks that block against its own hub
//!   node and says so in `ready-<height>-<hash>-<member>.json`;
//! - once two thirds of the set are ready, each of them signs and writes its
//!   signatures to `share-<height>-<hash>-<member>.json`;
//! - the process with the wallet key carries the block when the signatures
//!   finalize it.
//!
//! A signer signs one block per height. That is why it waits until enough
//! others are there: a block the hub would refuse by the time the others come
//! back can still be replaced while nobody signed it. A block somebody signed
//! is offered again after a restart. The files hold public data.
//!
//! A block commits the bridge events the hub recorded for its height. A block
//! without any sends the messages of `--outbox` (`outbox_dir`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use budlum_core::core::address::Address;
use budlum_core::cross_domain::hub_events::EventList;
use budlum_core::crypto::facts::QuantumClass;
use budlum_core::crypto::scheme::SchemeStatusRegistry;
use budlum_core::domain::follow::{
    check_quorum_block, quorum_block, FinalCheckpoint, HubDomain, SignerView, WorkChain,
};
use budlum_core::domain::outbox::{BlockEvents, Source};
use budlum_core::domain::producer::{
    combine_bft_commitment, combine_poa_commitment, finalized, sign_bft_share, sign_poa_shares,
    BftShare, QuorumBlockSpec,
};
use budlum_core::domain::quorum_keys::{
    authority_signers, bft_members, bft_validator_set_hash, held_validators, lane_blocks_left,
    poa_authority_keys, DomainQuorumRecord, QuorumKeys,
};
use budlum_core::domain::{ConsensusDomain, ConsensusKind, VerifiedDomainCommitment};
use budlum_core::settlement::delivery::WaitingList;
use serde_json::{json, Value};

use super::outbox_dir::{Committed, OutboxDir};
use super::{http_client, quantity, rpc_call, BlockShare, Cli, Wallet};

/// How often the loop asks the hub again while nothing changed.
const PAUSE: Duration = Duration::from_secs(1);
/// How many pauses a carried block may take to move the domain's tip.
const CARRY_PAUSES: u32 = 60;
/// How long a signer's word that it is ready counts, and how often it gives it
/// again.
const READY_FOR_MS: u128 = 30_000;
const READY_AGAIN_MS: u128 = 10_000;
/// Heights whose files stay in the work directory behind the tip.
const KEPT_HEIGHTS: u64 = 64;
/// After how many checkpoints an unsigned block that sends messages is
/// replaced by one that sends none.
const OUTBOX_PATIENCE: u64 = 2;
/// The largest block or share file the loop reads.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// The blocks a lane key has left when the producer starts to say so.
const LEAVES_TO_WARN: u64 = 8_192;
/// Files read for one block.
const MAX_SHARES: usize = 256;

#[derive(Debug, Default, clap::Args)]
pub struct FollowArgs {
    /// Produce the blocks of this echo domain until stopped: each new hub
    /// checkpoint is echoed and waiting hub messages are taken in. Point
    /// `--rpc-url` at a hub node you run yourself.
    #[arg(
        long,
        value_name = "DOMAIN",
        conflicts_with_all = [
            "payload", "pow_spec", "bitcoin_spec", "bft_spec", "poa_spec", "dag_spec",
            "poh_spec", "pospace_spec", "shares", "write_payload", "write_share"
        ]
    )]
    pub follow: Option<u32>,
    /// With `--follow` on a `PoA` or BFT domain: the directory where its
    /// signers leave the proposed block and their signatures.
    #[arg(long, requires = "follow")]
    work_dir: Option<PathBuf>,
    /// With `--follow` on a `PoA` or BFT domain: the public records of its
    /// signers (`bud domain quorum-init --record-out`); repeatable, one file
    /// for each operator that made keys.
    #[arg(long, requires = "follow")]
    quorum_record: Vec<PathBuf>,
    /// Echo every n-th checkpoint. A BFT signer's lane key signs a fixed
    /// number of blocks, so a larger step makes it last longer.
    #[arg(long, requires = "follow", default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=8))]
    every: u64,
    /// Blocks a work domain mines per echo: the echo counts after six more
    /// blocks, so three blocks per checkpoint raise the grade two checkpoints
    /// later.
    #[arg(long, requires = "follow", default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=16))]
    work_blocks: u32,
    /// Stop after this many blocks.
    #[arg(long, requires = "follow")]
    blocks: Option<u64>,
    /// Another hub node that has to name the same certificate for a
    /// checkpoint before it is echoed; repeatable.
    #[arg(long, requires = "follow")]
    witness_rpc: Vec<String>,
    /// A directory of messages this domain sends to other domains, one JSON
    /// file each; every signer needs the same files. What was sent moves to
    /// `sent/` with a file for `bud domain deliver`.
    #[arg(long, requires = "follow", value_name = "DIR")]
    outbox: Option<PathBuf>,
}

/// The hub as its nodes answer.
struct Hub<'a> {
    client: reqwest::Client,
    url: &'a str,
    witnesses: &'a [String],
    chain_id: u64,
    domain: u32,
    /// The checkpoint verified last: a proof is checked once.
    seen: Option<FinalCheckpoint>,
}

impl Hub<'_> {
    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        rpc_call(&self.client, self.url, method, params).await
    }

    async fn record(&self) -> Result<ConsensusDomain, String> {
        self.held().await.map(|held| held.record)
    }

    async fn held(&self) -> Result<HubDomain, String> {
        HubDomain::from_info(&self.call("bud_getDomainInfo", json!([self.domain])).await?)
    }

    /// The bridge events the hub recorded for block `height` of the domain.
    async fn recorded(&self, height: u64) -> Result<EventList, String> {
        EventList::from_json(
            &self
                .call("bud_getDomainEvents", json!([self.domain, height]))
                .await?,
        )
    }

    /// The events of block `height`, built on hub checkpoint `checkpoint`.
    async fn events(
        &self,
        height: u64,
        checkpoint: u64,
        outbox: Option<&OutboxDir>,
    ) -> Result<BlockEvents, String> {
        let sent = outbox.map_or_else(|| Ok(Vec::new()), |outbox| outbox.events(height))?;
        Ok(BlockEvents::new(
            &self.recorded(height).await?,
            checkpoint,
            sent,
        ))
    }

    /// File the messages of the blocks the hub has judged since.
    async fn settle(&self, outbox: &mut OutboxDir, tip: u64) -> Result<(), String> {
        for height in outbox.passed(tip) {
            let answer = self
                .call("bud_getDomainCommitment", json!([self.domain, height]))
                .await;
            let block = match answer.and_then(|answer| committed(&answer)) {
                Ok(block) => block,
                Err(why) => {
                    eprintln!(
                        "domain {}: whether block {height} sent its messages is not known: {why}",
                        self.domain
                    );
                    outbox.leave(height);
                    continue;
                }
            };
            for path in outbox.settle(height, block)? {
                println!(
                    "domain {}: block {height} sent a message; deliver it with {}",
                    self.domain,
                    path.display()
                );
            }
        }
        Ok(())
    }

    async fn waiting(&self) -> Result<WaitingList, String> {
        WaitingList::from_json(
            &self
                .call("bud_getPendingDeliveries", json!([self.domain]))
                .await?,
        )
    }

    /// The certified checkpoint at `height`, or the newest one.
    async fn checkpoint(&mut self, height: Option<u64>) -> Result<FinalCheckpoint, String> {
        const METHOD: &str = "bud_getLdfCheckpointProof";
        let read = |answer: Value| -> Result<budlum_types::ldf::LdfCheckpointProof, String> {
            serde_json::from_value(answer).map_err(|e| format!("{METHOD}: {e}"))
        };
        let proof = read(self.call(METHOD, json!([height])).await?)?;
        if let Some(seen) = self.seen {
            if seen.height == proof.certificate.subject.height
                && seen.certificate_digest == proof.certificate.digest()
            {
                return Ok(seen);
            }
        }
        let checkpoint = FinalCheckpoint::from_proof(self.chain_id, &proof)?;
        for witness in self.witnesses {
            let answer =
                rpc_call(&self.client, witness, METHOD, json!([checkpoint.height])).await?;
            if FinalCheckpoint::from_proof(self.chain_id, &read(answer)?)? != checkpoint {
                return Err(format!(
                    "{witness} names another certificate for checkpoint {}",
                    checkpoint.height
                ));
            }
        }
        self.seen = Some(checkpoint);
        Ok(checkpoint)
    }

    /// Carry `built` and wait until the domain's tip reaches its height.
    async fn carry(&self, wallet: &Wallet, built: VerifiedDomainCommitment) -> Result<(), String> {
        let height = built.commitment.domain_height;
        let hash = built.commitment.domain_block_hash;
        let echoed = built.commitment.hub_echo.map(|echo| echo.checkpoint_height);
        wallet.submit(&self.client, self.url, built).await?;
        for _ in 0..CARRY_PAUSES {
            tokio::time::sleep(PAUSE).await;
            let record = self.record().await?;
            if record.last_committed_height < height {
                continue;
            }
            if record.last_committed_height == height && record.last_committed_hash != hash {
                println!(
                    "domain {}: another block came first at height {height}",
                    self.domain
                );
                return Ok(());
            }
            let echoes = echoed.map_or_else(String::new, |at| format!(", echoes checkpoint {at}"));
            println!(
                "domain {}: block {height} committed{echoes} ({})",
                self.domain,
                hex::encode(hash)
            );
            return Ok(());
        }
        Err(format!(
            "the hub did not commit block {height} within {} seconds",
            u64::from(CARRY_PAUSES) * PAUSE.as_secs()
        ))
    }
}

/// The block an answer of `bud_getDomainCommitment` names.
fn committed(answer: &Value) -> Result<Committed, String> {
    let field = |name: &str| {
        answer
            .get("commitment")
            .and_then(|commitment| commitment.get(name))
            .ok_or_else(|| format!("bud_getDomainCommitment answered no {name}"))
    };
    let hash = field("domainBlockHash")?
        .as_str()
        .and_then(|hash| hex::decode(hash.trim_start_matches("0x")).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("the committed block hash is not 32 bytes")?;
    Ok(Committed {
        block_hash: hash,
        sequence: quantity(field("sequence")?, "sequence")?,
    })
}

/// What one pass of the loop did.
enum Pass {
    /// Nothing to do until the hub moves.
    Idle(Option<String>),
    /// A block went to the hub, or a co-signer signed one.
    Block,
}

fn now_ms() -> Result<u128, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_millis())
        .map_err(|_| "the clock stands before 1970".into())
}

/// Whether `newest` is far enough past the checkpoint echoed last.
fn echo_is_due(echoed: Option<u64>, newest: u64, every: u64, interval: u64) -> bool {
    echoed.is_none_or(|at| newest >= at.saturating_add(every.saturating_mul(interval)))
}

fn require_active(record: &ConsensusDomain) -> Result<(), String> {
    if record.is_active() {
        return Ok(());
    }
    Err(format!(
        "domain {} is {:?}; the hub takes no block of it",
        record.id, record.status
    ))
}

/// The producer of a work domain.
struct Work {
    chain: WorkChain,
    echoed: Option<u64>,
    outbox: Option<OutboxDir>,
}

impl Work {
    async fn pass(
        &mut self,
        hub: &mut Hub<'_>,
        args: &FollowArgs,
        interval: u64,
        wallet: &Wallet,
    ) -> Result<Pass, String> {
        let HubDomain { record, class, .. } = hub.held().await?;
        require_active(&record)?;
        if let Some(outbox) = self.outbox.as_mut() {
            outbox.set_class(class);
            hub.settle(outbox, record.last_committed_height).await?;
        }
        let dropped = self.chain.follow(record);
        if dropped > 0 {
            println!(
                "domain {}: the hub committed another miner's block; {dropped} blocks start again",
                hub.domain
            );
            self.echoed = None;
        }
        let waiting = hub.waiting().await?;
        let newest = hub.checkpoint(None).await?;
        if echo_is_due(self.echoed, newest.height, args.every, interval) {
            let delivered = waiting.next(&self.chain.named());
            self.mine(hub, newest, Some(delivered)).await?;
            for _ in 1..args.work_blocks {
                self.mine(hub, newest, None).await?;
            }
            self.echoed = Some(newest.height);
        }
        match self.chain.next_commitment(&waiting) {
            Ok(None) => Ok(Pass::Idle(None)),
            Ok(Some(built)) => {
                hub.carry(wallet, built).await?;
                Ok(Pass::Block)
            }
            Err(why) => {
                self.echoed = None;
                Err(format!(
                    "{why}; {} blocks start again",
                    self.chain.abandon()
                ))
            }
        }
    }
}

impl Work {
    /// Mine the next block with the events of its height. With `delivered` it
    /// echoes `newest` and takes the messages in.
    async fn mine(
        &mut self,
        hub: &Hub<'_>,
        newest: FinalCheckpoint,
        delivered: Option<Vec<budlum_core::cross_domain::message::MessageId>>,
    ) -> Result<(), String> {
        let height = self.chain.next_height();
        let outbox = self.outbox.as_ref().filter(|_| height > 1);
        let events = hub.events(height, newest.height, outbox).await?;
        let echo = delivered.is_some().then_some(&newest);
        let delivered = delivered.unwrap_or_default();
        let hash = self.chain.mine(echo, delivered, events.root(), now_ms()?)?;
        if let Some(outbox) = self.outbox.as_mut() {
            outbox.note(height, hash, events.sent())?;
        }
        Ok(())
    }
}

/// The keys of a quorum domain's whole set, public.
enum Members {
    Poa(Vec<budlum_core::domain::finality_adapter::PoAAuthorityKey>),
    Bft(Vec<budlum_core::chain::finality::ValidatorEntry>),
}

impl Members {
    fn of(kind: &ConsensusKind, paths: &[PathBuf]) -> Result<Self, String> {
        let record = DomainQuorumRecord::load_all(paths)?;
        match kind {
            ConsensusKind::PoA => Ok(Self::Poa(poa_authority_keys(&record.poa_authority_keys)?)),
            ConsensusKind::Bft => record
                .bft_validators
                .iter()
                .map(budlum_core::domain::quorum_keys::DomainValidatorRecord::entry)
                .collect::<Result<_, _>>()
                .map(Self::Bft),
            other => Err(format!(
                "--follow produces PoW, PoA and BFT domains, not {other:?}"
            )),
        }
    }

    /// The hash the domain of `record` registers for this set.
    fn set_hash(&self, record: &ConsensusDomain) -> Result<[u8; 32], String> {
        match self {
            Self::Poa(authorities) => {
                budlum_core::domain::finality_adapter::poa_pq_authority_set_hash(
                    record,
                    authorities,
                )
                .map_err(|e| e.0)
            }
            Self::Bft(entries) => bft_validator_set_hash(entries),
        }
    }

    fn addresses(&self) -> Vec<Address> {
        match self {
            Self::Poa(authorities) => authorities.iter().map(|key| key.authority).collect(),
            Self::Bft(entries) => entries.iter().map(|entry| entry.address).collect(),
        }
    }

    /// The members whose keys `key_file` holds.
    fn held(&self, key_file: &Path) -> Result<Vec<Address>, String> {
        match self {
            Self::Bft(entries) => held_validators(key_file, entries),
            Self::Poa(_) => {
                let set = self.addresses();
                let held: Vec<Address> = QuorumKeys::load(key_file)?
                    .authority_keypairs()?
                    .iter()
                    .map(|pair| Address::from(pair.public_key().ed))
                    .collect();
                if held.is_empty() || held.iter().any(|authority| !set.contains(authority)) {
                    return Err("the key file holds no key, or one outside the domain's set".into());
                }
                Ok(held)
            }
        }
    }

    /// The signatures of the keys in `key_file` over `block`, the admitted
    /// authorities' alone when the domain admits its authorities.
    fn sign(
        &self,
        key_file: &Path,
        block: &QuorumBlockSpec,
        admitted: Option<&BTreeSet<Address>>,
        schemes: &SchemeStatusRegistry,
    ) -> Result<BlockShare, String> {
        match self {
            Self::Poa(authorities) => {
                // The journal keeps the key file locked until the block is
                // signed.
                let (signers, _journal) = authority_signers(key_file, block, admitted)?;
                sign_poa_shares(schemes, block, authorities, &signers).map(BlockShare::Poa)
            }
            Self::Bft(entries) => {
                let everyone: Vec<usize> = (0..entries.len()).collect();
                let message = budlum_core::domain::finality_adapter::domain_checkpoint_lane_message(
                    block.domain.domain_chain_id,
                    0,
                    block.height,
                    &hex::encode(block.block_hash),
                );
                let (mut members, _journal) =
                    bft_members(key_file, entries, &everyone, block.height, &message)?;
                members
                    .iter_mut()
                    .map(|member| sign_bft_share(block, block.domain.domain_chain_id, 0, member))
                    .collect::<Result<_, _>>()
                    .map(BlockShare::Bft)
            }
        }
    }

    /// The commitment of `block` from the signatures in `shares`. A signature
    /// that does not belong to the block is left out: it came from a file
    /// anyone with access to the directory may write. So is one of an
    /// authority the domain admits no longer: the hub refuses a block that
    /// carries it.
    fn combine(
        &self,
        block: &QuorumBlockSpec,
        shares: Vec<BlockShare>,
        admitted: Option<&BTreeSet<Address>>,
        schemes: &SchemeStatusRegistry,
    ) -> Result<VerifiedDomainCommitment, String> {
        match self {
            Self::Poa(authorities) => {
                let combine = |signatures: &[_]| {
                    combine_poa_commitment(schemes, block, authorities, signatures)
                };
                let good: BTreeMap<_, _> = shares
                    .into_iter()
                    .filter_map(|share| match share {
                        BlockShare::Poa(signatures) => Some(signatures),
                        BlockShare::Bft(_) => None,
                    })
                    .flatten()
                    .filter(|signature| {
                        admitted.is_none_or(|admitted| admitted.contains(&signature.authority))
                            && combine(std::slice::from_ref(signature)).is_ok()
                    })
                    .map(|signature| (signature.authority, signature))
                    .collect();
                combine(&good.into_values().collect::<Vec<_>>())
            }
            Self::Bft(entries) => {
                let combine = |shares: &[BftShare]| {
                    combine_bft_commitment(
                        block,
                        block.domain.domain_chain_id,
                        0,
                        0,
                        entries,
                        shares,
                    )
                };
                let good: BTreeMap<_, _> = shares
                    .into_iter()
                    .filter_map(|share| match share {
                        BlockShare::Bft(shares) => Some(shares),
                        BlockShare::Poa(_) => None,
                    })
                    .flatten()
                    .filter(|share| {
                        share.lane_signature.is_some()
                            && combine(std::slice::from_ref(share)).is_ok()
                    })
                    .map(|share| (share.member, share))
                    .collect();
                combine(&good.into_values().collect::<Vec<_>>())
            }
        }
        .and_then(|built| finalized(schemes, &block.domain, built, admitted))
    }

    /// The fewest blocks a lane key of the set still signs after `height`.
    fn blocks_left(&self, height: u64) -> Option<u64> {
        match self {
            Self::Poa(_) => None,
            Self::Bft(entries) => entries
                .iter()
                .map(|entry| lane_blocks_left(entry, height).unwrap_or(0))
                .min(),
        }
    }
}

/// A signer's word that it would sign a block now.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Ready {
    member: Address,
    at_ms: u128,
}

/// The name a share file carries for the first member that signed it.
fn share_owner(share: &BlockShare) -> Option<String> {
    match share {
        BlockShare::Poa(signatures) => signatures.first().map(|s| s.authority.to_hex()),
        BlockShare::Bft(shares) => shares.first().map(|s| s.member.to_hex()),
    }
}

/// The work directory of a quorum domain's signers.
struct WorkDir<'a>(&'a Path);

impl WorkDir<'_> {
    fn block_file(&self, height: u64) -> PathBuf {
        self.0.join(format!("block-{height}.json"))
    }

    fn prefix(what: &str, block: &QuorumBlockSpec) -> String {
        format!("{what}-{}-{}-", block.height, hex::encode(block.block_hash))
    }

    /// Write `value` under `path` in one step: another signer polls the
    /// directory and must never read half a file.
    fn write<T: serde::Serialize>(&self, path: &Path, value: &T) -> Result<(), String> {
        use std::io::Write as _;
        let name = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .ok_or("a work file has no name")?;
        let part = self.0.join(format!(".{name}.{}", std::process::id()));
        let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        std::fs::File::create(&part)
            .and_then(|mut file| {
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&part, path))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
        use std::io::Read as _;
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| {
                file.take(MAX_FILE_BYTES.saturating_add(1))
                    .read_to_end(&mut bytes)
            })
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
            return Err(format!("{} is too large", path.display()));
        }
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn proposal(&self, height: u64) -> Result<Option<QuorumBlockSpec>, String> {
        let path = self.block_file(height);
        if path.exists() {
            Self::read(&path).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Every share of `block` that reads. One that does not is skipped: it is
    /// another signer's file, and it must not stop the others.
    fn shares(&self, block: &QuorumBlockSpec) -> Result<Vec<BlockShare>, String> {
        self.read_all(&Self::prefix("share", block))
    }

    fn read_all<T: serde::de::DeserializeOwned>(&self, prefix: &str) -> Result<Vec<T>, String> {
        Ok(self
            .names()?
            .into_iter()
            .filter(|name| name.starts_with(prefix))
            .take(MAX_SHARES)
            .filter_map(|name| Self::read(&self.0.join(name)).ok())
            .collect())
    }

    /// How many of `set` said lately that they would sign `block`.
    fn ready(&self, block: &QuorumBlockSpec, set: &[Address], now: u128) -> Result<usize, String> {
        let members: std::collections::BTreeSet<Address> = self
            .read_all::<Ready>(&Self::prefix("ready", block))?
            .into_iter()
            .filter(|word| word.at_ms.abs_diff(now) <= READY_FOR_MS && set.contains(&word.member))
            .map(|word| word.member)
            .collect();
        Ok(members.len())
    }

    fn say_ready(
        &self,
        block: &QuorumBlockSpec,
        members: &[Address],
        now: u128,
    ) -> Result<(), String> {
        let prefix = Self::prefix("ready", block);
        for member in members {
            let path = self.0.join(format!("{prefix}{}.json", member.to_hex()));
            let word = Ready {
                member: *member,
                at_ms: now,
            };
            self.write(&path, &word)?;
        }
        Ok(())
    }

    fn names(&self) -> Result<Vec<String>, String> {
        let entries = std::fs::read_dir(self.0)
            .map_err(|e| format!("cannot read {}: {e}", self.0.display()))?;
        let mut names: Vec<String> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect();
        names.sort_unstable();
        Ok(names)
    }

    /// Remove the files of heights far behind `tip`.
    fn forget_below(&self, tip: u64) -> Result<(), String> {
        for name in self.names()? {
            let height = name
                .strip_prefix("block-")
                .or_else(|| name.strip_prefix("ready-"))
                .or_else(|| name.strip_prefix("share-"))
                .and_then(|rest| rest.split(['-', '.']).next())
                .and_then(|height| height.parse::<u64>().ok());
            if height.is_some_and(|height| height.saturating_add(KEPT_HEIGHTS) < tip) {
                let path = self.0.join(name);
                std::fs::remove_file(&path)
                    .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
            }
        }
        Ok(())
    }
}

/// What a process signed last, and what it signed under. It signs the same
/// block again when either changed.
#[derive(PartialEq, Eq)]
struct Signed {
    block: [u8; 32],
    /// The schemes the hub had disabled: a signature made before a scheme
    /// died is none the hub takes after it.
    disabled: Vec<u16>,
    /// The members whose signatures counted: the admin of a domain may admit
    /// another key of this process before the block is finalized.
    counted: Vec<Address>,
}

/// The signing keys this process holds.
struct Signer<'a> {
    key_file: &'a Path,
    members: Vec<Address>,
    signed: Option<Signed>,
    /// When the signer last said it was ready, and for which block.
    ready_at: Option<([u8; 32], u128)>,
}

/// A signer, a carrier or both of a `PoA` or BFT domain.
struct Quorum<'a> {
    members: Members,
    set_hash: [u8; 32],
    dir: WorkDir<'a>,
    signer: Option<Signer<'a>>,
    echoed: Option<u64>,
    /// The age in checkpoints at which the hub stops counting an echo.
    stale_after: u64,
    outbox: Option<OutboxDir>,
    /// No block below this height sends messages: too few signers held the
    /// ones of an earlier proposal.
    outbox_from: u64,
}

impl Quorum<'_> {
    async fn pass(
        &mut self,
        hub: &mut Hub<'_>,
        args: &FollowArgs,
        interval: u64,
        wallet: Option<&Wallet>,
    ) -> Result<Pass, String> {
        let HubDomain {
            record,
            class,
            admitted,
            schemes,
            ..
        } = hub.held().await?;
        require_active(&record)?;
        if let Some(outbox) = self.outbox.as_mut() {
            outbox.set_class(class);
            hub.settle(outbox, record.last_committed_height).await?;
        }
        if record.validator_set_hash != self.set_hash {
            return Err(format!(
                "domain {} has another signer set than --quorum-record; start with the records and keys of its set",
                record.id
            ));
        }
        let height = record.last_committed_height.saturating_add(1);
        let proposal = match (self.dir.proposal(height)?, wallet) {
            (Some(block), Some(_)) => self.keep(hub, &record, interval, block).await?,
            (proposal, _) => proposal,
        };
        let block = match (proposal, wallet) {
            (Some(block), _) => block,
            (None, None) => return Ok(Pass::Idle(None)),
            (None, Some(_)) => {
                let newest = hub.checkpoint(None).await?;
                if !echo_is_due(self.echoed, newest.height, args.every, interval) {
                    return Ok(Pass::Idle(None));
                }
                let delivered = hub
                    .waiting()
                    .await?
                    .next(&std::collections::BTreeSet::new());
                let outbox = self.outbox.as_ref().filter(|_| height >= self.outbox_from);
                let events = hub.events(height, newest.height, outbox).await?;
                let block = quorum_block(&record, &newest, &delivered, &events, now_ms()?)?;
                if let Some(outbox) = self.outbox.as_mut() {
                    outbox.note(height, block.block_hash, &block.sent)?;
                }
                self.dir.write(&self.dir.block_file(height), &block)?;
                block
            }
        };
        let holds_counted = self.signer.as_ref().is_none_or(|signer| {
            let counts = |member| admitted.as_ref().is_none_or(|set| set.contains(member));
            signer.members.iter().any(counts)
        });
        let signed = if holds_counted {
            self.sign(hub, &record, admitted.as_ref(), &schemes, &block)
                .await?
        } else if wallet.is_some() {
            // The others may finalize the block without this process's keys.
            Pass::Idle(None)
        } else {
            Pass::Idle(Some(format!(
                "block {height} is not signed: the domain admits no authority of the key file"
            )))
        };
        let Some(wallet) = wallet else {
            return Ok(signed);
        };
        if let Pass::Idle(Some(note)) = signed {
            return Ok(Pass::Idle(Some(note)));
        }
        let shares = self.dir.shares(&block)?;
        match self
            .members
            .combine(&block, shares, admitted.as_ref(), &schemes)
        {
            Err(why) => Ok(Pass::Idle(Some(format!(
                "block {height} waits for signatures: {why}"
            )))),
            Ok(built) => {
                self.echoed = block.hub_echo.map(|echo| echo.checkpoint_height);
                hub.carry(wallet, built).await?;
                self.dir.forget_below(height)?;
                Ok(Pass::Block)
            }
        }
    }

    /// The proposed `block`, unless the hub refuses it by now and nobody
    /// signed it: then the carrier proposes another one.
    async fn keep(
        &mut self,
        hub: &mut Hub<'_>,
        record: &ConsensusDomain,
        interval: u64,
        block: QuorumBlockSpec,
    ) -> Result<Option<QuorumBlockSpec>, String> {
        if !self.dir.shares(&block)?.is_empty() {
            return Ok(Some(block));
        }
        let newest = hub.checkpoint(None).await?;
        let echoed = block.hub_echo.map_or(0, |echo| echo.checkpoint_height);
        let why = if echo_is_due(Some(echoed), newest.height, self.stale_after, interval) {
            Some(format!("its echo of checkpoint {echoed} is stale"))
        } else if !block.sent.is_empty()
            && echo_is_due(Some(echoed), newest.height, OUTBOX_PATIENCE, interval)
        {
            self.outbox_from = block.height.saturating_add(KEPT_HEIGHTS);
            Some(format!(
                "too few signers hold the messages it sends; no block before {} sends any",
                self.outbox_from
            ))
        } else {
            self.refusal(hub, record, &block).await?
        };
        let Some(why) = why else {
            return Ok(Some(block));
        };
        println!(
            "domain {}: block {} is proposed again: {why}",
            record.id, block.height
        );
        Ok(None)
    }

    /// Sign `block` with this process's keys once two thirds of the signers
    /// that count are ready to.
    async fn sign(
        &mut self,
        hub: &mut Hub<'_>,
        record: &ConsensusDomain,
        admitted: Option<&BTreeSet<Address>>,
        schemes: &SchemeStatusRegistry,
        block: &QuorumBlockSpec,
    ) -> Result<Pass, String> {
        let counts = |member: &Address| admitted.is_none_or(|set| set.contains(member));
        let Some(signer) = &self.signer else {
            return Ok(Pass::Idle(None));
        };
        let signs = Some(Signed {
            block: block.block_hash,
            disabled: schemes.disabled(),
            counted: signer
                .members
                .iter()
                .filter(|member| counts(member))
                .copied()
                .collect(),
        });
        if signer.signed == signs {
            return Ok(Pass::Idle(None));
        }
        let height = block.height;
        if let Some(why) = self.refusal(hub, record, block).await? {
            return Err(format!("block {height} is not signed: {why}"));
        }
        let now = now_ms()?;
        let Some(signer) = self.signer.as_mut() else {
            return Ok(Pass::Idle(None));
        };
        let said = signer
            .ready_at
            .is_some_and(|(hash, at)| hash == block.block_hash && now < at + READY_AGAIN_MS);
        if !said {
            self.dir.say_ready(block, &signer.members, now)?;
            signer.ready_at = Some((block.block_hash, now));
        }
        let mut set = self.members.addresses();
        set.retain(counts);
        let ready = self.dir.ready(block, &set, now)?;
        // One signer alone is no quorum on a public network.
        let needed = (set.len() * 2).div_ceil(3).max(2);
        if ready < needed {
            return Ok(Pass::Idle(Some(format!(
                "block {height} waits for its signers: {needed} are needed, not enough are ready"
            ))));
        }
        if let Some(outbox) = self.outbox.as_mut() {
            outbox.note(height, block.block_hash, &block.sent)?;
        }
        let share = self
            .members
            .sign(signer.key_file, block, admitted, schemes)?;
        let owner = share_owner(&share).ok_or("the key file signed nothing")?;
        let name = format!("{}{owner}.json", WorkDir::prefix("share", block));
        self.dir.write(&self.dir.0.join(name), &share)?;
        let again = signer
            .signed
            .as_ref()
            .is_some_and(|last| last.block == block.block_hash);
        signer.signed = signs;
        println!(
            "domain {}: signed block {height} ({})",
            record.id,
            hex::encode(block.block_hash)
        );
        // The set change needs a quorum of the current keys and time for the
        // operators to exchange records.
        if let Some(left) = self.members.blocks_left(height) {
            if left <= LEAVES_TO_WARN && left.is_multiple_of(256) {
                println!(
                    "domain {}: a lane key of the set signs {left} more blocks; plan a set change",
                    record.id
                );
            }
        }
        Ok(if again { Pass::Idle(None) } else { Pass::Block })
    }

    /// Why this process would not build `block` on its own hub, or `None`.
    async fn refusal(
        &self,
        hub: &mut Hub<'_>,
        record: &ConsensusDomain,
        block: &QuorumBlockSpec,
    ) -> Result<Option<String>, String> {
        let Some(echo) = block.hub_echo else {
            return Ok(Some("it carries no hub echo".into()));
        };
        let checkpoint = hub.checkpoint(Some(echo.checkpoint_height)).await?;
        let messages = self
            .outbox
            .as_ref()
            .map_or_else(|| Ok(Vec::new()), |outbox| outbox.messages(block.height))?;
        let view = SignerView {
            waiting: &hub.waiting().await?,
            recorded: &hub.recorded(block.height).await?,
            outbox: &messages,
            // Without an outbox a block that sends anything is refused.
            class: self
                .outbox
                .as_ref()
                .map_or(QuantumClass::Classical, |outbox| outbox.source().class),
        };
        Ok(check_quorum_block(block, record, &checkpoint, &view, now_ms()?).err())
    }
}

/// Open `--outbox` for the domain of `record`.
fn open_outbox(
    dir: &Path,
    record: &ConsensusDomain,
    class: QuantumClass,
) -> Result<OutboxDir, String> {
    use budlum_core::settlement::domains::CommitmentAttestation;
    if !CommitmentAttestation::for_domain(record).event_root {
        return Err(format!(
            "domain {} cannot send messages: its finality proof binds no events",
            record.id
        ));
    }
    if !record.bridge_enabled {
        return Err(format!(
            "domain {} cannot send messages: it is registered without a bridge",
            record.id
        ));
    }
    let source = Source {
        domain: record.id,
        class,
    };
    OutboxDir::open(dir, source)
}

enum Producer<'a> {
    Work(Box<Work>),
    Quorum(Box<Quorum<'a>>),
}

/// Produce the blocks of the domain `--follow` names.
///
/// A failed pass is reported and tried again: the hub node restarts, a
/// witness lags, a block is refused. What no retry mends ends the run before
/// the loop starts.
pub(super) async fn run(cli: &Cli, id: u32) -> Result<(), String> {
    let args = &cli.follow;
    let requested = cli
        .signing_chain_id
        .ok_or("--signing-chain-id is required with --follow")?;
    let client = http_client()?;
    let wallet = Wallet::open(cli)?;
    let chain_id = super::hub_chain_id(&client, &cli.rpc_url, requested).await?;
    if let Some(wallet) = &wallet {
        wallet.catch_up(&client, &cli.rpc_url).await?;
    }
    let params = budlum_core::consensus::ldf::params::LdfParams::for_chain(chain_id);
    let interval = params.checkpoint_blocks.max(1);
    let mut hub = Hub {
        client,
        url: &cli.rpc_url,
        witnesses: &args.witness_rpc,
        chain_id,
        domain: id,
        seen: None,
    };
    let HubDomain { record, class, .. } = hub.held().await?;
    let outbox = args
        .outbox
        .as_deref()
        .map(|dir| open_outbox(dir, &record, class))
        .transpose()?;
    let mut producer = if record.kind == ConsensusKind::PoW {
        if wallet.is_none() {
            return Err("--key-file is required: a work domain has no co-signers".into());
        }
        Producer::Work(Box::new(Work {
            chain: WorkChain::at(record, chain_id)?,
            echoed: None,
            outbox,
        }))
    } else {
        let key_file = cli.quorum_keys.as_deref();
        if key_file.is_none() && wallet.is_none() {
            return Err("--quorum-keys signs the blocks, --key-file carries them; give one".into());
        }
        let dir = args
            .work_dir
            .as_deref()
            .ok_or("--work-dir is required for a PoA or BFT domain")?;
        if args.quorum_record.is_empty() {
            return Err("--quorum-record is required for a PoA or BFT domain".into());
        }
        let members = Members::of(&record.kind, &args.quorum_record)?;
        let set_hash = members.set_hash(&record)?;
        if set_hash != record.validator_set_hash {
            return Err(format!(
                "the --quorum-record files do not hold the set domain {id} registered"
            ));
        }
        let signer = key_file
            .map(|key_file| {
                Ok::<_, String>(Signer {
                    key_file,
                    members: members.held(key_file)?,
                    signed: None,
                    ready_at: None,
                })
            })
            .transpose()?;
        Producer::Quorum(Box::new(Quorum {
            members,
            set_hash,
            dir: WorkDir(dir),
            signer,
            echoed: None,
            stale_after: params.echo_stale_checkpoints,
            outbox,
            outbox_from: 2,
        }))
    };
    let mut done = 0u64;
    let mut said = None;
    while args.blocks.is_none_or(|limit| done < limit) {
        let pass = match &mut producer {
            Producer::Work(work) => match &wallet {
                Some(wallet) => work.pass(&mut hub, args, interval, wallet).await,
                None => Err("no wallet".into()),
            },
            Producer::Quorum(quorum) => {
                quorum.pass(&mut hub, args, interval, wallet.as_ref()).await
            }
        };
        let note = match pass {
            Ok(Pass::Block) => {
                done = done.saturating_add(1);
                said = None;
                continue;
            }
            Ok(Pass::Idle(note)) => note,
            Err(why) => Some(why),
        };
        if note.is_some() && note != said {
            if let Some(note) = &note {
                eprintln!("domain {id}: {note}");
            }
            said = note;
        }
        tokio::time::sleep(PAUSE).await;
    }
    Ok(())
}
