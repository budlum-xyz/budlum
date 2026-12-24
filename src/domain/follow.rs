//! What a producer builds that follows the hub, block after block.
//!
//! An echo domain has to write a block for every checkpoint the hub
//! finalizes, for as long as the hub runs. The blocks here are the ones of a
//! domain that runs nothing else: they carry the echo, take in the hub
//! messages that wait for the domain, and commit the bridge events the hub
//! recorded for them or the messages the domain sends
//! ([`crate::domain::outbox`]). Everything in such a block follows from the
//! domain's record on the hub, the checkpoint, the two lists and the
//! operators' outbox, so a co-signer rebuilds the block it is asked to sign
//! instead of trusting it ([`check_quorum_block`]).
//!
//! A work domain keeps a header chain of its own ([`WorkChain`]): the
//! confirmations of a block are the domain's next blocks, and a block goes to
//! the hub once enough of them stand on it.
//!
//! Nothing here reads a key, a file or a clock.

use std::collections::{BTreeSet, VecDeque};

use crate::consensus::ldf::params::LdfParams;
use crate::core::address::Address;
use crate::core::block::{Block, BlockHeader};
use crate::cross_domain::hub_events::EventList;
use crate::cross_domain::message::MessageId;
use crate::crypto::facts::QuantumClass;
use crate::crypto::scheme::SchemeStatusRegistry;
use crate::domain::finality_adapter::PoWHeader;
use crate::domain::outbox::{BlockEvents, OutboxMessage, Source};
use crate::domain::producer::{mine_pow_header, work_commitment, QuorumBlockSpec};
use crate::domain::types::{
    ConsensusDomain, ConsensusKind, Hash32, HubEcho, VerifiedDomainCommitment,
    POW_HEADER_CHAIN_ADAPTER,
};
use crate::settlement::delivery::{delivered_root, MAX_DELIVERIES_PER_COMMITMENT};

/// A hub checkpoint whose LDF certificate the producer checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalCheckpoint {
    pub hub_chain_id: u64,
    pub height: u64,
    pub block_hash: Hash32,
    pub certificate_digest: Hash32,
}

impl FinalCheckpoint {
    /// The checkpoint `proof` certifies on the hub `hub_chain_id`: both lanes'
    /// signatures are checked against the sets the certificate names.
    ///
    /// That those sets are the hub's, and which lane schemes it disabled, is
    /// the word of the node that answered, so a producer asks the hub node it
    /// runs itself.
    ///
    /// # Errors
    ///
    /// Another chain or finality policy, or a certificate that does not
    /// verify.
    pub fn from_proof(
        hub_chain_id: u64,
        proof: &budlum_types::ldf::LdfCheckpointProof,
    ) -> Result<Self, String> {
        let subject = &proof.certificate.subject;
        let policy = LdfParams::for_chain(hub_chain_id).finality_policy_id;
        if subject.chain_id != hub_chain_id || subject.policy_id != policy {
            return Err(format!(
                "the certificate is for chain {} under policy {}, not chain {hub_chain_id} under policy {policy}",
                subject.chain_id, subject.policy_id
            ));
        }
        let certificate_digest = budlum_types::ldf::verify_certificate(
            &proof.certificate,
            &proof.lane_a_set,
            &proof.lane_b_set,
            &proof.disabled_schemes,
        )
        .map_err(|e| format!("the certificate at {}: {e:?}", subject.height))?;
        Ok(Self {
            hub_chain_id,
            height: subject.height,
            block_hash: subject.block_hash,
            certificate_digest,
        })
    }

    /// The echo of this checkpoint in a block that takes in `delivered`.
    #[must_use]
    pub fn echo(&self, delivered: &[MessageId]) -> HubEcho {
        HubEcho {
            hub_chain_id: self.hub_chain_id,
            checkpoint_height: self.height,
            checkpoint_hash: self.block_hash,
            certificate_digest: self.certificate_digest,
            delivered_root: delivered_root(delivered),
        }
    }
}

/// A domain as the hub holds it: what a signer, a carrier or the author of a
/// set change reads before it acts.
#[derive(Debug, Clone)]
pub struct HubDomain {
    pub record: ConsensusDomain,
    /// How often the domain changed its signer set.
    pub set_changes: u64,
    /// The quantum class the hub derives for it.
    pub class: QuantumClass,
    /// The authorities whose signature counts; `None` for the whole set.
    pub admitted: Option<BTreeSet<Address>>,
    /// The schemes the hub disabled. A signature half of one of them has to
    /// be zero.
    pub schemes: SchemeStatusRegistry,
    /// The writes behind the root of a zk domain, when its last proof
    /// published them.
    pub zk_state: Option<crate::prover::ZkState>,
}

impl HubDomain {
    /// Read an answer of `bud_getDomainInfo`.
    ///
    /// # Errors
    ///
    /// A domain the hub does not hold, or a field that is missing or does not
    /// parse.
    pub fn from_info(info: &serde_json::Value) -> Result<Self, String> {
        let bad = |field: &str| format!("bud_getDomainInfo: {field} is missing or malformed");
        let text = |field: &str| info.get(field).and_then(serde_json::Value::as_str);
        let list = |field: &str| info.get(field).and_then(serde_json::Value::as_array);
        let record = text("record").ok_or("the hub does not hold this domain")?;
        let disabled = list("disabledSchemes")
            .and_then(|ids| {
                ids.iter()
                    .map(|id| u16::try_from(id.as_u64()?).ok())
                    .collect::<Option<Vec<u16>>>()
            })
            .ok_or_else(|| bad("disabledSchemes"))?;
        let quantity = |word: &serde_json::Value| {
            u64::from_str_radix(word.as_str()?.strip_prefix("0x")?, 16).ok()
        };
        let write = |pair: &serde_json::Value| match pair.as_array()?.as_slice() {
            [slot, value] => Some((quantity(slot)?, quantity(value)?)),
            _ => None,
        };
        let zk_state = match info.get("zkState") {
            None => return Err(bad("zkState")),
            Some(serde_json::Value::Null) => None,
            Some(_) => Some(
                list("zkState")
                    .and_then(|writes| writes.iter().map(write).collect())
                    .ok_or_else(|| bad("zkState"))?,
            ),
        };
        let admitted = match info.get("admittedAuthorities") {
            None => return Err(bad("admittedAuthorities")),
            Some(serde_json::Value::Null) => None,
            Some(_) => Some(
                list("admittedAuthorities")
                    .and_then(|members| {
                        members
                            .iter()
                            .map(|member| Address::from_hex(member.as_str()?).ok())
                            .collect::<Option<BTreeSet<_>>>()
                    })
                    .ok_or_else(|| bad("admittedAuthorities"))?,
            ),
        };
        Ok(Self {
            record: serde_json::from_str(record)
                .map_err(|e| format!("the domain's record: {e}"))?,
            set_changes: text("signerSetChanges")
                .and_then(|count| u64::from_str_radix(count.trim_start_matches("0x"), 16).ok())
                .ok_or_else(|| bad("signerSetChanges"))?,
            class: [QuantumClass::Classical, QuantumClass::Hash]
                .into_iter()
                .find(|class| text("quantumClass") == Some(class.as_str()))
                .ok_or_else(|| bad("quantumClass"))?,
            admitted,
            schemes: SchemeStatusRegistry::with_disabled(&disabled)?,
            zk_state,
        })
    }
}

/// How long before its due height a message counts as due: the block still has
/// to be signed and carried, and the hub asks again when it lands.
const DUE_LEAD_CHECKPOINTS: u64 = 2;

/// The hub messages that wait for a domain, oldest first, as
/// `bud_getPendingDeliveries` answers, each with whether the domain's next
/// block has to take it in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaitingMessages(Vec<(MessageId, bool)>);

impl WaitingMessages {
    /// Read the answer of `bud_getPendingDeliveries` of the hub
    /// `hub_chain_id`.
    ///
    /// # Errors
    ///
    /// An answer without a height or a message list, or an entry that names no
    /// message.
    pub fn from_json(answer: &serde_json::Value, hub_chain_id: u64) -> Result<Self, String> {
        let lead = DUE_LEAD_CHECKPOINTS
            .saturating_mul(LdfParams::for_chain(hub_chain_id).checkpoint_blocks);
        let lands_by = answer
            .get("hubHeight")
            .and_then(serde_json::Value::as_u64)
            .ok_or("the hub answered no height")?
            .saturating_add(lead);
        let entries = answer
            .get("waiting")
            .and_then(serde_json::Value::as_array)
            .ok_or("the hub answered no list of waiting messages")?;
        entries
            .iter()
            .map(|entry| {
                let id = entry
                    .get("messageId")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|text| hex::decode(text.trim_start_matches("0x")).ok())
                    .and_then(|bytes| MessageId::try_from(bytes.as_slice()).ok())
                    .ok_or("a waiting message has no id")?;
                let due_at = entry
                    .get("dueAt")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or("a waiting message does not say when it is due")?;
                Ok((id, due_at <= lands_by))
            })
            .collect::<Result<_, String>>()
            .map(Self)
    }

    /// What the next block takes in, leaving out `named`, the messages blocks
    /// on their way already take in.
    #[must_use]
    pub fn next(&self, named: &BTreeSet<MessageId>) -> Vec<MessageId> {
        self.0
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| !named.contains(id))
            .take(MAX_DELIVERIES_PER_COMMITMENT)
            .collect()
    }

    /// Check that the hub takes a block with the list `delivered` when it lands:
    /// every message waits, none is named twice and none that falls due by
    /// then is missing.
    ///
    /// # Errors
    ///
    /// The first message that breaks the rule.
    pub fn check(&self, delivered: &[MessageId]) -> Result<(), String> {
        let named: BTreeSet<&MessageId> = delivered.iter().collect();
        if named.len() != delivered.len() || delivered.len() > MAX_DELIVERIES_PER_COMMITMENT {
            return Err("the block's message list is too long or names a message twice".into());
        }
        let waiting: BTreeSet<&MessageId> = self.0.iter().map(|(id, _)| id).collect();
        if let Some(id) = named.difference(&waiting).next() {
            return Err(format!(
                "the block takes in {}, which does not wait for the domain",
                hex::encode(id)
            ));
        }
        self.0
            .iter()
            .find(|(id, due)| *due && !named.contains(id))
            .map_or(Ok(()), |(id, _)| {
                Err(format!(
                    "the block leaves out {}, which is due",
                    hex::encode(id)
                ))
            })
    }
}

/// The state root of a block that runs nothing but the echo: the block's
/// place in the domain and what it took over from the hub.
fn echo_state_root(domain: u32, height: u64, parent: &Hash32, echo: Option<&HubEcho>) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_ECHO_DOMAIN_STATE_V1",
        &domain.to_le_bytes(),
        &height.to_le_bytes(),
        parent,
        &echo.map_or([0u8; 32], HubEcho::digest),
    ])
}

/// The transaction root of a block without transactions.
fn empty_tx_root(block: &Block) -> Result<Hash32, String> {
    hex::decode(block.calculate_tx_root())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "the transaction root is not 32 bytes".into())
}

/// The block after the committed tip of the `PoA` or BFT domain `domain`,
/// with the echo of `checkpoint`, the messages `delivered` it takes in and
/// its `events`.
///
/// # Errors
///
/// A domain of another kind, or one at the end of its heights.
pub fn quorum_block(
    domain: &ConsensusDomain,
    checkpoint: &FinalCheckpoint,
    delivered: &[MessageId],
    events: &BlockEvents,
    timestamp_ms: u128,
) -> Result<QuorumBlockSpec, String> {
    if !matches!(domain.kind, ConsensusKind::PoA | ConsensusKind::Bft) {
        return Err(format!(
            "domain {} is a {:?} domain; its blocks are not signed by a quorum",
            domain.id, domain.kind
        ));
    }
    let height = domain
        .last_committed_height
        .checked_add(1)
        .ok_or("the domain is at the end of its heights")?;
    let parent = domain.last_committed_hash;
    let echo = checkpoint.echo(delivered);
    let state_root = echo_state_root(domain.id, height, &parent, Some(&echo));
    let mut block = Block::new_with_chain_id(
        height,
        hex::encode(parent),
        Vec::new(),
        domain.domain_chain_id,
    );
    let tx_root = empty_tx_root(&block)?;
    block.timestamp = timestamp_ms;
    block.state_root = hex::encode(state_root);
    block.tx_root = hex::encode(tx_root);
    let mut header = BlockHeader::from_block(&block);
    header.hub_echo = Some(echo.digest());
    let block_hash = header.calculate_hash_bytes();
    header.hash = hex::encode(block_hash);
    Ok(QuorumBlockSpec {
        domain: domain.clone(),
        height,
        block_hash,
        parent_hash: parent,
        state_root,
        tx_root,
        event_root: events.root(),
        timestamp_ms,
        sequence: 0,
        producer: None,
        hub_echo: Some(echo),
        echo_header: Some(header),
        delivered: delivered.to_vec(),
        sent: events.sent().to_vec(),
    })
}

/// What a co-signer reads by itself to judge a proposed block.
#[derive(Debug, Clone, Copy)]
pub struct SignerView<'a> {
    /// The hub messages that wait for the domain.
    pub waiting: &'a WaitingMessages,
    /// The bridge events the hub recorded for the block.
    pub recorded: &'a EventList,
    /// The messages the signer's operator wants the domain to send.
    pub outbox: &'a [OutboxMessage],
    /// The quantum class the hub derives for the domain.
    pub class: QuantumClass,
}

/// How far a proposed block's time may run ahead of the signer's clock. A
/// block may be old: a proposer that was away offers the same block again,
/// because its co-signers sign one block per height.
const MAX_CLOCK_LEAD_MS: u128 = 10 * 60 * 1_000;

/// Check a block another signer of the domain proposed before signing it:
/// it is the one [`quorum_block`] builds on the signer's own view of the hub.
/// `checkpoint` is the certified checkpoint at the height the block echoes.
///
/// # Errors
///
/// What differs, a time far ahead of `now_ms`, a message list the hub
/// refuses, or a message that is not in the signer's outbox.
pub fn check_quorum_block(
    proposed: &QuorumBlockSpec,
    domain: &ConsensusDomain,
    checkpoint: &FinalCheckpoint,
    view: &SignerView<'_>,
    now_ms: u128,
) -> Result<(), String> {
    if proposed.height != domain.last_committed_height.saturating_add(1)
        || proposed.parent_hash != domain.last_committed_hash
    {
        return Err(format!(
            "the block at height {} does not continue the domain's tip at {}",
            proposed.height, domain.last_committed_height
        ));
    }
    if proposed.timestamp_ms > now_ms.saturating_add(MAX_CLOCK_LEAD_MS) {
        return Err("the block's time is more than ten minutes ahead of this clock".into());
    }
    view.waiting.check(&proposed.delivered)?;
    let events = BlockEvents::check(
        view.recorded,
        checkpoint.height,
        &proposed.sent,
        view.outbox,
        Source {
            domain: domain.id,
            class: view.class,
        },
        proposed.height,
    )?;
    if proposed.event_root != events.root() {
        return Err("the block's event root is not the one of the events it has to carry".into());
    }
    let mut expected = quorum_block(
        domain,
        checkpoint,
        &proposed.delivered,
        &events,
        proposed.timestamp_ms,
    )?;
    // The signature binds the domain through its id, chain and set. The rest
    // of the record moves on the hub while a proposal is on its way.
    expected.domain = proposed.domain.clone();
    if expected != *proposed
        || proposed.domain.id != domain.id
        || proposed.domain.domain_chain_id != domain.domain_chain_id
        || proposed.domain.validator_set_hash != domain.validator_set_hash
        || proposed.domain.kind != domain.kind
    {
        return Err("the block is not the one the hub's checkpoint and lists give".to_string());
    }
    Ok(())
}

/// One mined block of a work domain that the hub has not committed yet.
#[derive(Debug, Clone)]
struct WorkBlock {
    header: PoWHeader,
    hash: Hash32,
    hub_echo: Option<HubEcho>,
    delivered: Vec<MessageId>,
}

/// The header chain of a work domain past the tip the hub committed.
///
/// It lives in memory: a producer that restarts mines on from the committed
/// tip, and the blocks it abandons were final nowhere.
#[derive(Debug, Clone)]
pub struct WorkChain {
    domain: ConsensusDomain,
    difficulty_bits: u32,
    /// Headers a block needs, itself included, before the hub finalizes it.
    depth: usize,
    /// Headers an echo block needs before its echo counts.
    echo_depth: usize,
    blocks: VecDeque<WorkBlock>,
}

impl WorkChain {
    /// A chain at the committed tip of `domain`, mined at the domain's
    /// difficulty floor. `hub_chain_id` names the hub whose echo depth counts.
    ///
    /// # Errors
    ///
    /// A domain that is not a header-chain work domain, or one whose floor
    /// needs more headers than a proof may carry.
    pub fn at(domain: ConsensusDomain, hub_chain_id: u64) -> Result<Self, String> {
        if domain.kind != ConsensusKind::PoW || domain.finality_adapter != POW_HEADER_CHAIN_ADAPTER
        {
            return Err(format!(
                "domain {} is not a {POW_HEADER_CHAIN_ADAPTER} work domain",
                domain.id
            ));
        }
        let params = domain
            .pow_parameters
            .as_ref()
            .ok_or("the domain has no work parameters")?;
        let bits = params.min_difficulty_bits;
        let per_header = 1u128
            .checked_shl(bits)
            .ok_or("the domain's difficulty floor is out of range")?;
        let for_work = params.min_cumulative_work.div_ceil(per_header);
        let depth = for_work.max(u128::from(domain.min_confirmations)).max(1);
        let echo_depth = depth.max(
            u128::from(LdfParams::for_chain(hub_chain_id).work_echo_min_conf).saturating_add(1),
        );
        if echo_depth > u128::from(params.max_headers) {
            return Err(format!(
                "an echo needs {echo_depth} headers; the domain's proof carries at most {}",
                params.max_headers
            ));
        }
        let depth = usize::try_from(depth).map_err(|_| "the confirmation depth is out of range")?;
        let echo_depth =
            usize::try_from(echo_depth).map_err(|_| "the confirmation depth is out of range")?;
        Ok(Self {
            difficulty_bits: bits,
            depth,
            echo_depth,
            domain,
            blocks: VecDeque::new(),
        })
    }

    /// Take over the domain's record as the hub holds it now. Blocks the hub
    /// committed leave the chain. When the hub's tip is not on this chain,
    /// another miner's block came first and every block here is abandoned.
    /// Returns how many were.
    pub fn follow(&mut self, domain: ConsensusDomain) -> usize {
        let (height, tip) = (domain.last_committed_height, domain.last_committed_hash);
        let was = self.domain.last_committed_hash;
        self.domain = domain;
        if tip == was {
            return 0;
        }
        let ours = self
            .blocks
            .iter()
            .position(|block| block.header.height == height && block.hash == tip);
        let Some(at) = ours else {
            return self.abandon();
        };
        self.blocks.drain(..=at);
        0
    }

    /// Drop every block the hub has not committed. Returns how many.
    pub fn abandon(&mut self) -> usize {
        let dropped = self.blocks.len();
        self.blocks.clear();
        dropped
    }

    /// The hub messages the uncommitted blocks take in.
    #[must_use]
    pub fn named(&self) -> BTreeSet<MessageId> {
        self.blocks
            .iter()
            .flat_map(|block| block.delivered.iter().copied())
            .collect()
    }

    /// The height [`Self::mine`] gives the next block.
    #[must_use]
    pub fn next_height(&self) -> u64 {
        self.blocks
            .back()
            .map_or(self.domain.last_committed_height, |last| last.header.height)
            .saturating_add(1)
    }

    /// Mine the next block with the event root `event_root` and return its
    /// hash. A block takes in messages only with an echo, whose digest commits
    /// their list.
    ///
    /// # Errors
    ///
    /// Messages without a checkpoint, or a header that cannot be mined.
    pub fn mine(
        &mut self,
        checkpoint: Option<&FinalCheckpoint>,
        delivered: Vec<MessageId>,
        event_root: Hash32,
        now_ms: u128,
    ) -> Result<Hash32, String> {
        if checkpoint.is_none() && !delivered.is_empty() {
            return Err("a block that takes in hub messages must carry a hub echo".into());
        }
        let (parent, below, not_before) = self.blocks.back().map_or(
            (
                self.domain.last_committed_hash,
                self.domain.last_committed_height,
                0,
            ),
            |last| (last.hash, last.header.height, last.header.timestamp_ms),
        );
        let height = below
            .checked_add(1)
            .ok_or("the domain is at the end of its heights")?;
        let hub_echo = checkpoint.map(|checkpoint| checkpoint.echo(&delivered));
        let empty = Block::new_with_chain_id(
            height,
            hex::encode(parent),
            Vec::new(),
            self.domain.domain_chain_id,
        );
        let (header, hash) = mine_pow_header(
            &self.domain,
            PoWHeader {
                height,
                parent_hash: parent,
                state_root: echo_state_root(self.domain.id, height, &parent, hub_echo.as_ref()),
                tx_root: empty_tx_root(&empty)?,
                event_root,
                timestamp_ms: now_ms.max(not_before),
                nonce: 0,
                difficulty_bits: self.difficulty_bits,
                hub_echo: hub_echo.map(|echo| echo.digest()),
            },
        )?;
        self.blocks.push_back(WorkBlock {
            header,
            hash,
            hub_echo,
            delivered,
        });
        Ok(hash)
    }

    /// The hub messages of the block that goes to the hub next, or `None`
    /// while its confirmations are missing.
    fn ready(&self) -> Option<(&WorkBlock, usize)> {
        let block = self.blocks.front()?;
        let depth = if block.hub_echo.is_some() {
            self.echo_depth
        } else {
            self.depth
        };
        (self.blocks.len() >= depth).then_some((block, depth))
    }

    /// The commitment of the first uncommitted block once enough headers
    /// stand on it: an echo block waits until its echo counts. `waiting` is
    /// the domain's message list on the hub now.
    ///
    /// # Errors
    ///
    /// A message list the hub refuses by now: the producer was away, and the
    /// chain has to be mined again ([`Self::abandon`]).
    pub fn next_commitment(
        &self,
        waiting: &WaitingMessages,
    ) -> Result<Option<VerifiedDomainCommitment>, String> {
        let Some((block, depth)) = self.ready() else {
            return Ok(None);
        };
        waiting.check(&block.delivered)?;
        let headers = self
            .blocks
            .iter()
            .take(depth)
            .map(|block| block.header.clone())
            .collect();
        work_commitment(
            &self.domain,
            headers,
            block.hash,
            block.hub_echo,
            block.delivered.clone(),
        )
        .map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::universal_finality::FinalityGrade;
    use crate::core::account::AccountState;
    use crate::core::address::Address;
    use crate::cross_domain::event_tree::{DomainEvent, DomainEventKind};
    use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams, MessageKind};
    use crate::domain::finality_adapter::empty_event_root;
    use crate::domain::plugin::default_domain;
    use crate::domain::types::PoWDomainParameters;
    use crate::settlement::domains::{execute_settlement_tx, SettlementTx, SettlementTxContext};

    const HUB: u64 = 45_261;

    fn no_events() -> BlockEvents {
        BlockEvents::default()
    }

    fn checkpoint(height: u64) -> FinalCheckpoint {
        FinalCheckpoint {
            hub_chain_id: HUB,
            height,
            block_hash: [6; 32],
            certificate_digest: [7; 32],
        }
    }

    fn domain(id: u32, kind: ConsensusKind, adapter: &str) -> ConsensusDomain {
        let mut domain = default_domain(id, kind, HUB, adapter, 6);
        domain.bridge_enabled = false;
        if let Some(params) = domain.pow_parameters.as_mut() {
            *params = PoWDomainParameters {
                min_difficulty_bits: 4,
                max_difficulty_bits: 8,
                min_cumulative_work: 6 * (1 << 4),
                max_headers: 64,
            };
        }
        domain
    }

    /// A hub with a work domain and certificates at the checkpoints 5 to 50.
    fn hub() -> AccountState {
        let mut state = AccountState::new();
        let work = domain(1, ConsensusKind::PoW, POW_HEADER_CHAIN_ADAPTER);
        state.settlement.domains.register(work).unwrap();
        for height in (5..=50).step_by(5) {
            let ldf = &mut state.settlement.ldf;
            ldf.record_certificate(height, [7; 32]).unwrap();
            ldf.checkpoint_hashes.insert(height, [6; 32]);
        }
        state
    }

    fn record(state: &AccountState) -> ConsensusDomain {
        state.settlement.domains.get(1).unwrap().clone()
    }

    fn submit(
        state: &mut AccountState,
        at: u64,
        built: VerifiedDomainCommitment,
    ) -> Result<(), String> {
        state.current_block_height = at;
        execute_settlement_tx(
            state,
            &SettlementTxContext {
                sender: crate::core::address::Address::from([9; 32]),
                chain_id: HUB,
                fee: 0,
                bls: crate::cross_domain::external::intake::IntakeState::production_bls,
            },
            &SettlementTx::SubmitCommitment(Box::new(built)),
        )
        .map_err(|e| e.to_string())
    }

    fn waiting(state: &AccountState) -> WaitingMessages {
        WaitingMessages::from_json(
            &crate::settlement::delivery::pending_deliveries_json(state, HUB, 1),
            HUB,
        )
        .unwrap()
    }

    /// The producer mines three blocks per checkpoint and carries each one as
    /// soon as it is deep enough. The echo of a checkpoint raises its grade
    /// only when six more of the domain's own blocks stand on it, and every
    /// later block continues the ones that confirmed it.
    #[test]
    fn a_work_chain_echoes_every_checkpoint_after_six_of_its_own_blocks() {
        let mut state = hub();
        let mut chain = WorkChain::at(record(&state), HUB).unwrap();
        let grade = |state: &AccountState, at| state.settlement.ldf.co_finality(at).unwrap().grade;
        let mut hashes = Vec::new();
        for (round, height) in (5..=50).step_by(5).enumerate() {
            chain
                .mine(
                    Some(&checkpoint(height)),
                    Vec::new(),
                    empty_event_root(),
                    1_000 + u128::from(height),
                )
                .unwrap();
            chain
                .mine(None, Vec::new(), empty_event_root(), 1_000)
                .unwrap();
            chain
                .mine(None, Vec::new(), empty_event_root(), 1_000)
                .unwrap();
            if round < 2 {
                assert!(
                    chain.next_commitment(&waiting(&state)).unwrap().is_none(),
                    "five blocks on the first echo are not six"
                );
            }
            while let Some(built) = chain.next_commitment(&waiting(&state)).unwrap() {
                hashes.push(built.commitment.domain_block_hash);
                submit(&mut state, height + 1, built).unwrap();
                assert_eq!(chain.follow(record(&state)), 0, "the hub took our block");
            }
        }
        // Ten rounds of three blocks; the last echo with six blocks on it is
        // the one of round eight.
        for height in (5..=40).step_by(5) {
            assert_eq!(grade(&state, height), FinalityGrade::DualFamily, "{height}");
        }
        assert_eq!(grade(&state, 45), FinalityGrade::Dual);
        assert_eq!(record(&state).last_committed_height, hashes.len() as u64);
        assert_eq!(hashes.len(), 24, "blocks 1 to 24 have the depth they need");
    }

    #[test]
    fn a_work_chain_starts_again_from_a_tip_another_miner_wrote() {
        let mut state = hub();
        let mut ours = WorkChain::at(record(&state), HUB).unwrap();
        let mut theirs = ours.clone();
        for (chain, now) in [(&mut ours, 1_000), (&mut theirs, 2_000)] {
            chain
                .mine(Some(&checkpoint(5)), Vec::new(), empty_event_root(), now)
                .unwrap();
            for _ in 0..6 {
                chain
                    .mine(None, Vec::new(), empty_event_root(), now)
                    .unwrap();
            }
        }
        let first = theirs.next_commitment(&waiting(&state)).unwrap().unwrap();
        submit(&mut state, 6, first).unwrap();
        // The hub keeps the other block; ours is refused and freezes nothing.
        let late = ours.next_commitment(&waiting(&state)).unwrap().unwrap();
        assert!(submit(&mut state, 6, late).is_err());
        assert!(record(&state).is_active());
        assert_eq!(ours.follow(record(&state)), 7);
        ours.mine(Some(&checkpoint(10)), Vec::new(), empty_event_root(), 3_000)
            .unwrap();
        for _ in 0..6 {
            ours.mine(None, Vec::new(), empty_event_root(), 3_000)
                .unwrap();
        }
        let next = ours.next_commitment(&waiting(&state)).unwrap().unwrap();
        submit(&mut state, 11, next).unwrap();
        assert_eq!(record(&state).last_committed_height, 2);
    }

    /// A message queued for the domain goes into the next echo block, once,
    /// and a chain mined before the producer went away is not carried past a
    /// message that fell due meanwhile.
    #[test]
    fn a_work_chain_takes_in_each_waiting_message_once() {
        let mut state = hub();
        state.settlement.delivery.enqueue(1, [5; 32], 1);
        let mut chain = WorkChain::at(record(&state), HUB).unwrap();
        let mut away = chain.clone();
        for _ in 0..6 {
            away.mine(None, Vec::new(), empty_event_root(), 1).unwrap();
        }
        assert!(
            away.mine(None, vec![[5; 32]], empty_event_root(), 1)
                .is_err(),
            "no echo commits the list"
        );
        state.current_block_height = 6;
        let list = waiting(&state).next(&chain.named());
        assert_eq!(list, vec![[5; 32]]);
        chain
            .mine(Some(&checkpoint(5)), list, empty_event_root(), 1)
            .unwrap();
        assert!(waiting(&state).next(&chain.named()).is_empty());
        for _ in 0..6 {
            chain.mine(None, Vec::new(), empty_event_root(), 1).unwrap();
        }

        // Queued at 1, due at 41: the block that leaves it out is refused two
        // checkpoints earlier, because it would land too late.
        state.current_block_height = 30;
        assert!(away.next_commitment(&waiting(&state)).unwrap().is_some());
        state.current_block_height = 31;
        assert!(away
            .next_commitment(&waiting(&state))
            .unwrap_err()
            .contains("due"));
        assert_eq!(away.abandon(), 6);
        let built = chain.next_commitment(&waiting(&state)).unwrap().unwrap();
        submit(&mut state, 41, built).unwrap();
        assert_eq!(waiting(&state), WaitingMessages::default());
    }

    #[test]
    fn a_co_signer_rebuilds_the_block_it_signs() {
        let poa = domain(4, ConsensusKind::PoA, "poa-authority-quorum");
        let list = WaitingMessages(vec![([1; 32], true), ([2; 32], false)]);
        let now = 1_800_000_000_000;
        let good = quorum_block(&poa, &checkpoint(10), &[[1; 32]], &no_events(), now).unwrap();
        let check = |block: &QuorumBlockSpec| {
            let view = SignerView {
                waiting: &list,
                recorded: &EventList::default(),
                outbox: &[],
                class: QuantumClass::Classical,
            };
            check_quorum_block(block, &poa, &checkpoint(10), &view, now + 5_000)
        };
        check(&good).unwrap();
        // A co-signer whose hub record moved in a field the block does not
        // bind still signs.
        let mut moved = good.clone();
        moved.domain.operator_bond += 1;
        check(&moved).unwrap();

        type Refusal = (&'static str, fn(&mut QuorumBlockSpec));
        let refused: [Refusal; 8] = [
            ("events", |b| b.event_root = [1; 32]),
            ("height", |b| b.height += 1),
            ("parent", |b| b.parent_hash = [1; 32]),
            ("hash", |b| b.block_hash = [1; 32]),
            ("state", |b| b.state_root = [1; 32]),
            ("echo", |b| b.hub_echo = None),
            ("set", |b| b.domain.validator_set_hash = [1; 32]),
            ("clock", |b| b.timestamp_ms += 3_600_000),
        ];
        for (what, change) in refused {
            let mut bad = good.clone();
            change(&mut bad);
            assert!(check(&bad).is_err(), "{what}");
        }
        // Another checkpoint, a due message left out, one that does not wait.
        let other = quorum_block(&poa, &checkpoint(15), &[[1; 32]], &no_events(), now).unwrap();
        assert!(check(&other).is_err());
        let short = quorum_block(&poa, &checkpoint(10), &[], &no_events(), now).unwrap();
        assert!(check(&short).unwrap_err().contains("due"));
        let extra = quorum_block(
            &poa,
            &checkpoint(10),
            &[[1; 32], [3; 32]],
            &no_events(),
            now,
        )
        .unwrap();
        assert!(check(&extra).unwrap_err().contains("does not wait"));
        assert!(quorum_block(
            &domain(1, ConsensusKind::PoW, POW_HEADER_CHAIN_ADAPTER),
            &checkpoint(10),
            &[],
            &no_events(),
            now
        )
        .is_err());
    }

    /// A lock the hub recorded for a block is proven against that block, and a
    /// block without one sends the domain's own messages, which the hub then
    /// hands to their target.
    #[test]
    fn a_domains_block_carries_the_hubs_events_or_its_own_messages() {
        use crate::cross_domain::hub_events::prove_event;
        use crate::settlement::domains::DeliverMessage;

        let mut state = hub();
        let mut source = record(&state);
        source.bridge_enabled = true;
        *state.settlement.domains.get_mut(1).unwrap() = source;
        let target = default_domain(4, ConsensusKind::PoA, HUB, "poa-authority-quorum", 1);
        state.settlement.domains.register(target).unwrap();

        let lock = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 4,
            source_height: 1,
            event_index: 0,
            nonce: 0,
            sender: Address::from([3; 32]),
            recipient: Address::from([4; 32]),
            payload_hash: [5; 32],
            kind: MessageKind::BridgeLock,
            expiry_height: 900,
        });
        let event = DomainEvent {
            domain_id: 1,
            domain_height: 1,
            event_index: 0,
            kind: DomainEventKind::BridgeLocked,
            emitter: lock.sender,
            message: Some(lock.clone()),
            payload_hash: lock.payload_hash,
        };
        let relayer = &mut state.settlement.relayer;
        relayer.enqueue_relay(event, &lock, 4).unwrap();
        let own = OutboxMessage {
            target_domain: 4,
            sender: Address::from([6; 32]),
            recipient: Address::from([7; 32]),
            topic: "statement/v1".into(),
            payload_hash: [8; 32],
            nonce: 0,
            expiry_height: 900,
        };
        let class = crate::crypto::facts::domain_quantum_class(&ConsensusKind::PoW);
        let source = Source { domain: 1, class };

        let mut chain = WorkChain::at(record(&state), HUB).unwrap();
        let mut sent = Vec::new();
        for height in 1..=2 {
            let events = BlockEvents::new(
                &EventList::read(&state, 1, height),
                5,
                crate::domain::outbox::send(std::slice::from_ref(&own), source, height),
            );
            assert_eq!(chain.next_height(), height);
            let hash = chain.mine(None, Vec::new(), events.root(), 1).unwrap();
            if height == 2 {
                sent = events.sent().to_vec();
                assert_eq!(sent.len(), 1, "no bridge event waits for block 2");
            } else {
                assert!(events.sent().is_empty(), "block 1 carries the lock alone");
            }
            assert_ne!(hash, [0; 32]);
        }
        for _ in 0..6 {
            chain.mine(None, Vec::new(), empty_event_root(), 1).unwrap();
        }
        let mut roots = Vec::new();
        while let Some(built) = chain.next_commitment(&waiting(&state)).unwrap() {
            roots.push((
                built.commitment.event_root,
                built.commitment.domain_block_hash,
            ));
            submit(&mut state, 11, built).unwrap();
            chain.follow(record(&state));
        }
        let (event, proof) = EventList::read(&state, 1, 1)
            .prove(&lock.message_id, &roots[0].0)
            .unwrap();
        assert_eq!(event.message, Some(lock));
        assert!(proof.verify(roots[0].0));

        let delivery = DeliverMessage {
            domain_id: 1,
            domain_height: 2,
            sequence: 0,
            block_hash: roots[1].1,
            proof: prove_event(&sent, 0).unwrap(),
            event: sent.remove(0),
        };
        let id = delivery.event.message.as_ref().unwrap().message_id;
        execute_settlement_tx(
            &mut state,
            &SettlementTxContext {
                sender: Address::from([9; 32]),
                chain_id: HUB,
                fee: 0,
                bls: crate::cross_domain::external::intake::IntakeState::production_bls,
            },
            &SettlementTx::DeliverMessage(Box::new(delivery)),
        )
        .unwrap();
        let queued = WaitingMessages::from_json(
            &crate::settlement::delivery::pending_deliveries_json(&state, HUB, 4),
            HUB,
        )
        .unwrap();
        assert_eq!(queued.next(&BTreeSet::new()), vec![id]);
    }
}
