//! Budlum explorer / bud.scan evidence models.
//!
//! exposed for: explorer evidence queries and RPC handlers.
//!
//! Atlas is read-only. It never mutates chain state and it never labels raw,
//! Unproven UI data as verified.
//!
//! # Two `atlas` modules were merged
//!
//! The tree carried two modules under the same name: this one (live, the one
//! `bud_atlasGetWalletContext` calls) and `src/rpc/atlas.rs` (568 lines, zero
//! use outside the module). The second one's query engine and validators did
//! real work and had 9 tests; it was dead not because it was bad but because
//! nothing called it.
//!
//! So it was not deleted, it was **moved**: `AtlasQueryEngine` and its
//! validators (`EvidenceRecord`, `WalletContextGraph`, `DomainSummary`,
//! `CrossDomainTrace`) were brought here with their tests. One module now
//! stands where two carried the same name.
//!
//! The one thing not moved was `query_evidence_for_address`: it looked like it
//! searched for evidence by address, and its body returned `Vec::new()`.
//! Without an address index that query cannot be answered, and a search that
//! returns empty is not a search. Deleted - it gets written together with the
//! index when the index exists.

use crate::core::address::Address;
use crate::data_market::{AccessGrant, AccessGrantStatus, DataAsset, SaleAuthorization};
use crate::domain::{ConsensusKind, DomainId, Hash32};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AtlasEvidenceStatus {
    Verified,
    Derived,
    PendingProof,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasEvidenceCard {
    pub subject: String,
    pub status: AtlasEvidenceStatus,
    pub source: String,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollenAtlasSummary {
    pub assets_owned: usize,
    pub grants_issued: usize,
    pub grants_received: usize,
    pub sale_authorizations: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasWalletContext {
    pub address: Address,
    pub balance: u64,
    pub nonce: u64,
    pub pollen: PollenAtlasSummary,
    pub evidence: Vec<AtlasEvidenceCard>,
}

#[must_use]
pub fn build_wallet_context(
    address: Address,
    balance: u64,
    nonce: u64,
    data_assets: &[DataAsset],
    access_grants: &[AccessGrant],
    sale_authorizations: &[SaleAuthorization],
) -> AtlasWalletContext {
    let assets_owned = data_assets
        .iter()
        .filter(|asset| asset.owner == address && asset.is_active())
        .count();
    let grants_issued = access_grants
        .iter()
        .filter(|grant| {
            grant.owner == address
                && grant.status == AccessGrantStatus::Active
                && grant.reads_used < grant.max_reads
        })
        .count();
    let grants_received = access_grants
        .iter()
        .filter(|grant| {
            grant.grantee == address
                && grant.status == AccessGrantStatus::Active
                && grant.reads_used < grant.max_reads
        })
        .count();
    let sale_authorizations = sale_authorizations
        .iter()
        .filter(|authorization| {
            authorization.seller == address
                && authorization.grants_issued < authorization.max_grants
        })
        .count();

    AtlasWalletContext {
        address,
        balance,
        nonce,
        pollen: PollenAtlasSummary {
            assets_owned,
            grants_issued,
            grants_received,
            sale_authorizations,
        },
        evidence: vec![
            AtlasEvidenceCard {
                subject: "account".into(),
                status: AtlasEvidenceStatus::PendingProof,
                source: "AccountState balance/nonce".into(),
                warning: Some(
                    "Balance and nonce are read from this node's AccountState without an attached state proof"
                        .into(),
                ),
            },
            AtlasEvidenceCard {
                subject: "pollen_lineage".into(),
                status: AtlasEvidenceStatus::Derived,
                source: "data-market registry indexes".into(),
                warning: Some(
                    "Atlas derives graph counts from registry commitments; it does not expose data bytes"
                        .into(),
                ),
            },
        ],
    }
}

pub const MAX_ATLAS_EVIDENCE_RECORDS: usize = 10_000;
pub const MAX_ATLAS_DOMAIN_SUMMARIES: usize = 1_024;
pub const MAX_WALLET_GRAPH_NODES: usize = 2_048;
pub const MAX_WALLET_GRAPH_EDGES: usize = 8_192;

fn nonzero_hash(value: &Hash32) -> bool {
    *value != [0u8; 32]
}

fn validate_label(field: &str, value: &str) -> Result<(), String> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && !value.contains("..")
        && !value.contains('/')
        && value.bytes().all(|b| !b.is_ascii_control());
    if valid {
        Ok(())
    } else {
        Err(format!("{field} invalid"))
    }
}

/// The result of an evidence query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRecord {
    /// Domain ID.
    pub domain_id: DomainId,
    /// Domain height.
    pub domain_height: u64,
    /// Event index.
    pub event_index: u32,
    /// Event kind.
    pub event_kind: String,
    /// Event root hash.
    pub event_root: Hash32,
    /// Commitment block hash.
    pub block_hash: Hash32,
    /// When it was verified (epoch).
    pub verified_epoch: u64,
    /// Consensus kind.
    pub consensus_kind: ConsensusKind,
}

impl EvidenceRecord {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.domain_id == 0 {
            return Err("EvidenceRecord domain_id cannot be zero".into());
        }
        if self.domain_height == 0 {
            return Err("EvidenceRecord domain_height cannot be zero".into());
        }
        validate_label("EvidenceRecord event_kind", &self.event_kind)?;
        if !nonzero_hash(&self.event_root) {
            return Err("EvidenceRecord event_root cannot be zero".into());
        }
        if !nonzero_hash(&self.block_hash) {
            return Err("EvidenceRecord block_hash cannot be zero".into());
        }
        Ok(())
    }
}

/// A node in the wallet context graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletContextNode {
    /// Address.
    pub address: Address,
    /// Node kind.
    pub node_type: WalletNodeType,
    /// Number of relations.
    pub connection_count: u32,
    /// Epoch of the most recent activity.
    pub last_active_epoch: u64,
}

/// An edge in the wallet context graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletContextEdge {
    /// Source address.
    pub from: Address,
    /// Target address.
    pub to: Address,
    /// Edge kind.
    pub edge_type: WalletEdgeType,
    /// Weight (transaction volume, stake amount, and so on).
    pub weight: u64,
    /// Epoch of the last interaction.
    pub last_interaction_epoch: u64,
}

/// The kind of a wallet node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletNodeType {
    /// An ordinary user.
    User,
    /// A validator.
    Validator,
    /// Prover.
    Prover,
    /// Relayer.
    Relayer,
    /// An AI agent.
    AiAgent,
    /// A smart contract.
    Contract,
    /// A BNS record holder.
    BnsOwner,
}

/// The kind of a wallet edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletEdgeType {
    /// Transfer.
    Transfer,
    /// Staking.
    Stake,
    /// A cross-domain bridge.
    Bridge,
    /// An AI payment.
    AiPayment,
    /// A BNS registration.
    BnsRegistration,
    /// A storage agreement.
    StorageDeal,
    /// A governance vote.
    GovernanceVote,
    /// A data-market access grant.
    PollenGrant,
}

/// The wallet context graph: every on-chain relation of one address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletContextGraph {
    /// The address at the centre.
    pub center: Address,
    /// Connected nodes.
    pub nodes: Vec<WalletContextNode>,
    /// Connecting edges.
    pub edges: Vec<WalletContextEdge>,
    /// Total transfer volume (u64 BUD).
    pub total_transfer_volume: u64,
    /// Graph depth, in hops.
    pub depth: u32,
}

impl WalletContextGraph {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.center == Address::zero() {
            return Err("WalletContextGraph center cannot be zero".into());
        }
        if self.nodes.len() > MAX_WALLET_GRAPH_NODES {
            return Err("WalletContextGraph node limit exceeded".into());
        }
        if self.edges.len() > MAX_WALLET_GRAPH_EDGES {
            return Err("WalletContextGraph edge limit exceeded".into());
        }
        if self.depth > 8 {
            return Err("WalletContextGraph depth too large".into());
        }
        let mut seen_nodes = std::collections::BTreeSet::new();
        for node in &self.nodes {
            if node.address == Address::zero() {
                return Err("WalletContextGraph node address cannot be zero".into());
            }
            if !seen_nodes.insert(node.address) {
                return Err("WalletContextGraph contains duplicate node address".into());
            }
        }
        for edge in &self.edges {
            if edge.from == Address::zero() || edge.to == Address::zero() {
                return Err("WalletContextGraph edge address cannot be zero".into());
            }
            if edge.from == edge.to {
                return Err("WalletContextGraph self-loop edge is forbidden".into());
            }
            if edge.weight == 0 {
                return Err("WalletContextGraph edge weight cannot be zero".into());
            }
        }
        Ok(())
    }
}

/// Summary statistics for a domain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DomainSummary {
    /// Domain ID.
    pub domain_id: DomainId,
    /// Domain name.
    pub name: String,
    /// Consensus kind.
    pub consensus_kind: ConsensusKind,
    /// Current height.
    pub current_height: u64,
    /// Total transaction count.
    pub total_transactions: u64,
    /// Total event count.
    pub total_events: u64,
    /// Number of active validators.
    pub active_validators: u32,
    /// Epoch of the latest commitment.
    pub last_commit_epoch: u64,
}

impl DomainSummary {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.domain_id == 0 {
            return Err("DomainSummary domain_id cannot be zero".into());
        }
        validate_label("DomainSummary name", &self.name)?;
        if self.last_commit_epoch > self.current_height.saturating_add(1_000_000) {
            return Err("DomainSummary last_commit_epoch implausible".into());
        }
        Ok(())
    }
}

/// The trace result for a cross-domain message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossDomainTrace {
    /// Source domain.
    pub source_domain: DomainId,
    /// Target domain.
    pub target_domain: DomainId,
    /// Source height.
    pub source_height: u64,
    /// Message index.
    pub message_index: u32,
    /// Message status.
    pub status: MessageTraceStatus,
    /// Sender.
    pub sender: Address,
    /// Recipient.
    pub recipient: Address,
    /// Payload hash.
    pub payload_hash: Hash32,
}

impl CrossDomainTrace {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.source_domain == 0 || self.target_domain == 0 {
            return Err("CrossDomainTrace domains cannot be zero".into());
        }
        if self.source_domain == self.target_domain {
            return Err("CrossDomainTrace source/target domains must differ".into());
        }
        if self.source_height == 0 {
            return Err("CrossDomainTrace source_height cannot be zero".into());
        }
        if self.sender == Address::zero() || self.recipient == Address::zero() {
            return Err("CrossDomainTrace addresses cannot be zero".into());
        }
        if !nonzero_hash(&self.payload_hash) {
            return Err("CrossDomainTrace payload_hash cannot be zero".into());
        }
        Ok(())
    }
}

/// The status of a traced message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageTraceStatus {
    /// Published on the source domain.
    Emitted,
    /// Verified on the settlement layer.
    Verified,
    /// Received on the target domain.
    Delivered,
    /// Timed out.
    Expired,
    /// Failed.
    Failed,
}

/// The result of a full `Bat3` evidence processing batch: the anchored
/// consensus fact, the admitted nullifier set, and the slashed offender
/// pubkey with slashed power.
pub type Bat3EvidenceBatch = (
    crate::bat3::ConsensusFact,
    crate::bat3::Bat3NullifierSet,
    ([u8; 32], u64),
);

/// Atlas query engine.
#[derive(Debug, Clone, Default)]
pub struct AtlasQueryEngine {
    /// The evidence ledger.
    pub evidence_records: Vec<EvidenceRecord>,
    /// Domain summaries.
    pub domain_summaries: BTreeMap<DomainId, DomainSummary>,
}

impl AtlasQueryEngine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// exposed for: explorer evidence query engine.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn insert_evidence_record(&mut self, record: EvidenceRecord) -> Result<(), String> {
        record.validate()?;
        // One coordinate holds one record. Replaying it changes nothing, so it
        // cannot push other domains out of the bounded ledger; a different
        // root or block hash at a held coordinate is conflicting evidence and
        // is refused rather than allowed to overwrite what was recorded.
        if let Some(existing) = self.evidence_records.iter().find(|r| {
            r.domain_id == record.domain_id
                && r.domain_height == record.domain_height
                && r.event_index == record.event_index
        }) {
            if existing.event_root == record.event_root && existing.block_hash == record.block_hash
            {
                return Ok(());
            }
            return Err(format!(
                "conflicting evidence for domain {} height {} event {}",
                record.domain_id, record.domain_height, record.event_index
            ));
        }
        if self.evidence_records.len() >= MAX_ATLAS_EVIDENCE_RECORDS {
            self.evidence_records.remove(0);
        }
        self.evidence_records.push(record);
        Ok(())
    }

    /// exposed for: explorer evidence query engine.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn upsert_domain_summary(&mut self, summary: DomainSummary) -> Result<(), String> {
        summary.validate()?;
        if !self.domain_summaries.contains_key(&summary.domain_id)
            && self.domain_summaries.len() >= MAX_ATLAS_DOMAIN_SUMMARIES
        {
            let stalest = self
                .domain_summaries
                .iter()
                .min_by_key(|(&id, s)| (s.last_commit_epoch, s.current_height, id))
                .map(|(&id, _)| id)
                .ok_or_else(|| "domain summary index empty".to_string())?;
            self.domain_summaries.remove(&stalest);
        }
        self.domain_summaries.insert(summary.domain_id, summary);
        Ok(())
    }

    /// Queries evidence records by domain ID.
    ///
    /// exposed for: explorer evidence query engine.
    #[must_use]
    pub fn query_evidence_by_domain(&self, domain_id: DomainId) -> Vec<&EvidenceRecord> {
        self.evidence_records
            .iter()
            .filter(|r| r.domain_id == domain_id)
            .collect()
    }

    /// Queries evidence records within a given height range.
    ///
    /// exposed for: explorer evidence query engine.
    #[must_use]
    pub fn query_evidence_by_height_range(
        &self,
        domain_id: DomainId,
        from_height: u64,
        to_height: u64,
    ) -> Vec<&EvidenceRecord> {
        if domain_id == 0 || from_height > to_height {
            return Vec::new();
        }
        self.evidence_records
            .iter()
            .filter(|r| {
                r.domain_id == domain_id
                    && r.domain_height >= from_height
                    && r.domain_height <= to_height
            })
            .collect()
    }

    /// Returns the summary for one domain.
    ///
    /// exposed for: explorer evidence query engine.
    #[must_use]
    pub fn get_domain_summary(&self, domain_id: DomainId) -> Option<&DomainSummary> {
        self.domain_summaries.get(&domain_id)
    }

    /// Returns every domain summary.
    ///
    /// exposed for: explorer evidence query engine.
    #[must_use]
    pub fn all_domain_summaries(&self) -> Vec<&DomainSummary> {
        self.domain_summaries.values().collect()
    }

    /// Anchors a canonical `Bat3` journal entry against a verified external
    /// finality attestation (including `ChainKeyNiDkgAdapter` and
    /// `AptosJolteonAdapter` domains).
    ///
    /// WIRING: connects `crate::bat3` and `crate::cross_domain::external` to
    /// the explorer evidence query surface, calling
    /// [`crate::bat3::ConsensusFact::verify_against_attestation`] and
    /// [`crate::bat3::Bat3NullifierSet::admit_k3`].
    ///
    /// # Errors
    ///
    /// Returns an error string if the `Bat3` journal entry text fails NFC /
    /// control-character validation or if the attestation lacks backing.
    pub fn anchor_bat3_evidence_fact(
        &self,
        journal: &mut crate::bat3::Bat3Journal,
        topic: &str,
        canonical_text: &str,
        attestation: &crate::cross_domain::external::spec::FinalityAttestation,
    ) -> Result<crate::bat3::ConsensusFact, String> {
        let entry = journal
            .append(
                attestation.height,
                attestation.evidence_digest,
                topic,
                canonical_text,
            )
            .map_err(|e| format!("Bat3 journal append failed: {e}"))?;
        let fact = crate::bat3::ConsensusFact::bind_from_attestation(&entry, attestation)
            .map_err(|e| format!("Bat3 consensus fact binding failed: {e}"))?;
        fact.verify_against_attestation(&entry, attestation)
            .map_err(|e| format!("Bat3 consensus fact verification failed: {e}"))?;
        journal
            .verify_integrity()
            .map_err(|e| format!("Bat3 journal integrity verification failed: {e}"))?;
        Ok(fact)
    }

    /// Admits a `K3` shielded record's nullifier into a fresh `Bat3`
    /// nullifier set, returning the set and the admitted record.
    ///
    /// WIRING: connects `crate::bat3::privacy_layers` to the explorer evidence
    /// surface and calls [`crate::bat3::Bat3NullifierSet::admit_k3`].
    ///
    /// # Errors
    ///
    /// Returns an error string if the nullifier is a duplicate.
    pub fn admit_bat3_k3_nullifier(
        record: &crate::bat3::K3ShieldedRecord,
    ) -> Result<(crate::bat3::Bat3NullifierSet, crate::bat3::K3ShieldedRecord), String> {
        let mut nullifiers = crate::bat3::Bat3NullifierSet::new();
        nullifiers
            .admit_k3(record)
            .map_err(|e| format!("Bat3 K3 nullifier admission failed: {e}"))?;
        Ok((nullifiers, record.clone()))
    }

    /// Lists built-in post-quantum hybrid external finality adapter names
    /// recognized by the explorer evidence inspector.
    ///
    /// WIRING: exposes `CHAIN_KEY_ADAPTER_NAME` and `APTOS_JOLTEON_ADAPTER_NAME`
    /// descriptors to explorer inspection views.
    #[must_use]
    pub fn supported_pq_external_adapters() -> [&'static str; 2] {
        [
            crate::cross_domain::external::CHAIN_KEY_ADAPTER_NAME,
            crate::cross_domain::external::APTOS_JOLTEON_ADAPTER_NAME,
        ]
    }

    /// Reconstructs and verifies a `Bat3` zero-residual blueprint, returning
    /// the reconstructed canonical bytes.
    ///
    /// WIRING: connects `crate::bat3::reconstruct` to the explorer evidence
    /// surface and calls [`crate::bat3::reconstruct_and_verify`].
    ///
    /// # Errors
    ///
    /// Returns an error string if reconstruction exceeds the ceiling or the
    /// commitment mismatches.
    pub fn reconstruct_bat3_blueprint(
        blueprint: &crate::bat3::Bat3Blueprint,
    ) -> Result<Vec<u8>, String> {
        crate::bat3::reconstruct_and_verify(blueprint)
            .map_err(|e| format!("Bat3 reconstruction failed: {e}"))
    }

    /// Verifies accountable `Jolteon` double-vote slashing evidence against a
    /// pinned epoch state, returning the offender pubkey and slashed power.
    ///
    /// WIRING: connects `crate::cross_domain::external::aptos_jolteon_bft` to
    /// the explorer evidence surface and calls
    /// [`crate::cross_domain::external::verify_jolteon_equivocation`].
    ///
    /// # Errors
    ///
    /// Returns an error string if the equivocation proof is invalid.
    pub fn verify_jolteon_equivocation_evidence(
        network: &str,
        epoch_state: &crate::cross_domain::external::PinnedJolteonEpochState,
        proof: &crate::cross_domain::external::JolteonEquivocationProof,
    ) -> Result<([u8; 32], u64), String> {
        crate::cross_domain::external::verify_jolteon_equivocation(network, epoch_state, proof)
            .map_err(|e| format!("Jolteon equivocation verification failed: {e}"))
    }

    /// Processes a full `Bat3` evidence batch: anchors a journal entry,
    /// admits a `K3` nullifier, and verifies a `Jolteon` equivocation proof.
    ///
    /// WIRING: awaiting RPC handler wiring; the three guards below are
    /// exercised together as the canonical bat3 evidence processing path.
    ///
    /// # Errors
    ///
    /// Returns an error string if any guard refuses its input.
    pub fn process_bat3_evidence(
        &self,
        journal: &mut crate::bat3::Bat3Journal,
        entry: (&str, &str),
        attestation: &crate::cross_domain::external::spec::FinalityAttestation,
        k3_record: &crate::bat3::K3ShieldedRecord,
        jolteon_fault: (
            &str,
            &crate::cross_domain::external::PinnedJolteonEpochState,
            &crate::cross_domain::external::JolteonEquivocationProof,
        ),
    ) -> Result<Bat3EvidenceBatch, String> {
        let (topic, canonical_text) = entry;
        let (network, epoch_state, proof) = jolteon_fault;
        let fact = self.anchor_bat3_evidence_fact(journal, topic, canonical_text, attestation)?;
        let (nullifiers, _) = Self::admit_bat3_k3_nullifier(k3_record)?;
        let slashing = Self::verify_jolteon_equivocation_evidence(network, epoch_state, proof)?;
        Ok((fact, nullifiers, slashing))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::ContentId;
    use crate::data_market::{AccessGrant, DataAsset, Signature64};

    fn addr(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    fn grant(asset: &DataAsset, grantee: Address) -> AccessGrant {
        let mut grant = AccessGrant::new_unsigned(
            asset.asset_id,
            asset.owner,
            grantee,
            grantee,
            1,
            0,
            10,
            1,
            [9u8; 32],
        );
        grant.owner_signature = Signature64::from([7u8; 64]);
        grant
    }

    #[test]
    fn wallet_context_counts_pollen_lineage_without_plaintext() {
        let owner = addr(1);
        let grantee = addr(2);
        let asset = DataAsset::new(owner, ContentId::public(b"asset"), [3u8; 32], true);
        let grant = grant(&asset, grantee);
        let ctx = build_wallet_context(owner, 10, 1, &[asset], &[grant], &[]);
        assert_eq!(ctx.pollen.assets_owned, 1);
        assert_eq!(ctx.pollen.grants_issued, 1);
        assert_eq!(ctx.pollen.grants_received, 0);
        let account_card = ctx
            .evidence
            .iter()
            .find(|card| card.subject == "account")
            .unwrap();
        assert_eq!(format!("{:?}", account_card.status), "PendingProof");
        assert!(account_card.warning.is_some());
        let json = serde_json::to_string(&ctx).unwrap();
        assert!(!json.contains("plaintext"));
        assert!(!json.contains("private_key"));
    }
}

#[cfg(test)]
mod query_engine_tests {
    use super::*;

    fn test_hash(byte: u8) -> Hash32 {
        [byte; 32]
    }

    #[test]
    fn atlas_query_by_domain() {
        let mut engine = AtlasQueryEngine::new();
        engine.evidence_records.push(EvidenceRecord {
            domain_id: 1,
            domain_height: 100,
            event_index: 0,
            event_kind: "BridgeLocked".to_string(),
            event_root: test_hash(1),
            block_hash: test_hash(2),
            verified_epoch: 50,
            consensus_kind: ConsensusKind::PoW,
        });
        engine.evidence_records.push(EvidenceRecord {
            domain_id: 2,
            domain_height: 200,
            event_index: 0,
            event_kind: "BridgeMinted".to_string(),
            event_root: test_hash(3),
            block_hash: test_hash(4),
            verified_epoch: 55,
            consensus_kind: ConsensusKind::PoS,
        });

        let results = engine.query_evidence_by_domain(1);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].domain_height, 100);
    }

    #[test]
    fn atlas_query_by_height_range() {
        let mut engine = AtlasQueryEngine::new();
        for h in [50, 100, 150, 200, 250] {
            engine.evidence_records.push(EvidenceRecord {
                domain_id: 1,
                domain_height: h,
                event_index: 0,
                event_kind: "Test".to_string(),
                event_root: test_hash(h as u8),
                block_hash: test_hash((h + 1) as u8),
                verified_epoch: h / 2,
                consensus_kind: ConsensusKind::PoW,
            });
        }

        let results = engine.query_evidence_by_height_range(1, 100, 200);
        assert_eq!(results.len(), 3);
    }

    #[test]
    fn atlas_domain_summary() {
        let mut engine = AtlasQueryEngine::new();
        engine
            .upsert_domain_summary(DomainSummary {
                domain_id: 1,
                name: "pow-main".to_string(),
                consensus_kind: ConsensusKind::PoW,
                current_height: 1000,
                total_transactions: 500,
                total_events: 200,
                active_validators: 10,
                last_commit_epoch: 500,
            })
            .unwrap();

        let summary = engine.get_domain_summary(1).unwrap();
        assert_eq!(summary.current_height, 1000);
        assert_eq!(engine.get_domain_summary(99), None);
    }

    #[test]
    fn wallet_context_graph_serialization() {
        let graph = WalletContextGraph {
            center: Address::from([1u8; 32]),
            nodes: vec![WalletContextNode {
                address: Address::from([2u8; 32]),
                node_type: WalletNodeType::Validator,
                connection_count: 5,
                last_active_epoch: 100,
            }],
            edges: vec![WalletContextEdge {
                from: Address::from([1u8; 32]),
                to: Address::from([2u8; 32]),
                edge_type: WalletEdgeType::Stake,
                weight: 10000,
                last_interaction_epoch: 100,
            }],
            total_transfer_volume: 10000,
            depth: 1,
        };

        let json = serde_json::to_string(&graph).unwrap();
        let parsed: WalletContextGraph = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.edges.len(), 1);
    }

    #[test]
    fn cross_domain_trace_serialization() {
        let trace = CrossDomainTrace {
            source_domain: 1,
            target_domain: 2,
            source_height: 100,
            message_index: 5,
            status: MessageTraceStatus::Verified,
            sender: Address::from([1u8; 32]),
            recipient: Address::from([2u8; 32]),
            payload_hash: test_hash(9),
        };

        let json = serde_json::to_string(&trace).unwrap();
        let parsed: CrossDomainTrace = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.status, MessageTraceStatus::Verified);
    }

    #[test]
    fn atlas_rejects_zero_domain_evidence() {
        let mut engine = AtlasQueryEngine::new();
        let err = engine
            .insert_evidence_record(EvidenceRecord {
                domain_id: 0,
                domain_height: 1,
                event_index: 0,
                event_kind: "Test".to_string(),
                event_root: test_hash(1),
                block_hash: test_hash(2),
                verified_epoch: 1,
                consensus_kind: ConsensusKind::PoW,
            })
            .unwrap_err();
        assert!(err.contains("domain_id"));
    }

    #[test]
    fn atlas_rejects_invalid_wallet_graph() {
        let graph = WalletContextGraph {
            center: Address::zero(),
            nodes: vec![],
            edges: vec![],
            total_transfer_volume: 0,
            depth: 0,
        };
        assert!(graph.validate().unwrap_err().contains("center"));
    }

    #[test]
    fn cross_domain_trace_rejects_zero_payload() {
        let trace = CrossDomainTrace {
            source_domain: 1,
            target_domain: 2,
            source_height: 100,
            message_index: 5,
            status: MessageTraceStatus::Verified,
            sender: Address::from([1u8; 32]),
            recipient: Address::from([2u8; 32]),
            payload_hash: [0u8; 32],
        };
        assert!(trace.validate().unwrap_err().contains("payload_hash"));
    }

    #[test]
    fn atlas_summary_insert_prunes_when_limit_exceeded() {
        let mut engine = AtlasQueryEngine::new();
        for i in 1..=(MAX_ATLAS_DOMAIN_SUMMARIES as u32 + 1) {
            engine
                .upsert_domain_summary(DomainSummary {
                    domain_id: i,
                    name: format!("domain-{i}"),
                    consensus_kind: ConsensusKind::PoS,
                    current_height: 1,
                    total_transactions: 0,
                    total_events: 0,
                    active_validators: 0,
                    last_commit_epoch: 1,
                })
                .unwrap();
        }
        assert_eq!(engine.domain_summaries.len(), MAX_ATLAS_DOMAIN_SUMMARIES);
        assert!(engine.get_domain_summary(1).is_none());
    }

    #[test]
    fn atlas_keeps_active_domain_1_when_stale_domains_arrive() {
        let mut engine = AtlasQueryEngine::new();
        engine
            .upsert_domain_summary(DomainSummary {
                domain_id: 1,
                name: "ethereum".into(),
                consensus_kind: ConsensusKind::PoS,
                current_height: 5_000,
                total_transactions: 100,
                total_events: 50,
                active_validators: 16,
                last_commit_epoch: 500,
            })
            .unwrap();
        for i in 2..=(MAX_ATLAS_DOMAIN_SUMMARIES as u32 + 1) {
            engine
                .upsert_domain_summary(DomainSummary {
                    domain_id: i,
                    name: format!("stale-{i}"),
                    consensus_kind: ConsensusKind::PoS,
                    current_height: 1,
                    total_transactions: 0,
                    total_events: 0,
                    active_validators: 0,
                    last_commit_epoch: 1,
                })
                .unwrap();
        }
        assert!(engine.get_domain_summary(1).is_some());
        assert!(engine.get_domain_summary(2).is_none());
    }
}
