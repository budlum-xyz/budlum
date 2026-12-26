//! The settlement registries that are consensus state.
//!
//! Budlum settles the finality of other domains, and the registries that
//! record that work used to live on `Blockchain`, outside the account state:
//! written by operator RPCs on one node, persisted beside the chain, and in
//! no block root. Two nodes could disagree on
//! them while agreeing on every block.
//!
//! This struct is where they move. It is a field of `AccountState`, so it is
//! written only by block execution (the executor's transaction doors and the
//! block-end maintenance), rebuilt by block replay, carried whole in the
//! state snapshot, and folded into the state root through
//! [`SettlementRegistries::root`].
//! Each registry joins in the change that gives it a transaction door.

use crate::aggregation::domain_finality::ClaimedDomainFinalityAdapter;
use crate::consensus::global_block::GlobalHeaderWindow;
use crate::core::hash::hash_fields_bytes;
use crate::core::shared::Shared;
use crate::cross_domain::external::IntakeState;
use crate::cross_domain::UniversalRelayer;
use crate::domain::{ConsensusDomainRegistry, DomainCommitmentRegistry, SovereignDomainRegistry};
use crate::object_layer::ObjectLayerRegistry;
use crate::prover::ProofClaimRegistry;
use crate::security::quantum_canary::CanaryBook;
use serde::{Deserialize, Serialize};

/// The digest folded in place of a registry that cannot be encoded.
///
/// It differs from every real digest, so a node that cannot encode its state
/// cannot agree with one that can - and, in the header, it differs from
/// `None`, so "could not encode" does not read as "absent".
#[must_use]
fn unencodable_marker() -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_SETTLEMENT_UNENCODABLE_V1"])
}

/// The settlement registries, one field per registry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SettlementRegistries {
    /// The external-domain intake: registrations, prover bonds, version
    /// policies, quorum rounds and accepted attestations. Written by the
    /// `ExternalDomain` transaction door; its clock is advanced at block end.
    pub external_intake: IntakeState,
    /// The consensus domains Budlum settles: genesis bootstrap domains and
    /// the ones registered by the `Settlement` door since.
    pub domains: Shared<ConsensusDomainRegistry>,
    /// Every accepted domain commitment, applied or staged ahead of its
    /// domain's tip.
    pub commitments: Shared<DomainCommitmentRegistry>,
    /// Sovereign templates bound to the domains they describe.
    pub sovereign: Shared<SovereignDomainRegistry>,
    /// Accepted ZK proof claims, first valid claim per domain height.
    pub proof_claims: Shared<ProofClaimRegistry>,
    /// The universal relayer: the pending relays bridge locks and burns
    /// enqueue, and the ledger of completed relays. Written by the `Bridge`
    /// door; swept at block end.
    pub relayer: Shared<UniversalRelayer>,
    /// User intents, solver bids, explicit fee escrow and settlement rows.
    /// Written only by `SettlementTx::RelayerIntent`.
    #[serde(default)]
    pub relayer_policy: Shared<crate::relayer::RelayerPolicyRegistry>,
    /// `AppBinding` applications, mirror payments, externally proven claims, and
    /// solver-intent bindings. Every write enters through `SettlementTx::AppBinding`.
    #[serde(default)]
    pub app_binding: Shared<crate::settlement::app_binding::AppBindingRegistry>,
    /// The finality checkpoint headers: built by the transition of
    /// every checkpoint block from the state at its end.
    pub global_headers: GlobalHeaderWindow,
    /// LDF: the dual-lane finality state (certificates, `final_height`,
    /// deep lock, echoes, lane sets). Snapshotted with the registries; its
    /// root is its own `ldf_v1` leaf of the Module Root Tree, not part of
    /// [`Self::root`].
    #[serde(default)]
    pub ldf: crate::consensus::ldf::LdfState,
    /// The work lane (lane B): `WORK_VALIDATOR` members, their bonds, LMS
    /// leaf counters and work credit. Its root is the `work_lane_v1` leaf of
    /// the Module Root Tree, not part of [`Self::root`].
    #[serde(default)]
    pub work_lane: crate::consensus::ldf::lanes::WorkLaneState,
    /// Anchored notary batch roots. Its root is the `notary_v1` leaf of the
    /// Module Root Tree, not part of [`Self::root`].
    #[serde(default)]
    pub notary: crate::core::shared::Shared<crate::consensus::notary::NotaryRegistry>,
    /// Shared security: registrar contracts, restaked validators and the
    /// allocation events already used. Written only by
    /// `SettlementTx::SharedSecurity`; folded into the root once it holds
    /// anything.
    #[serde(default)]
    pub shared_security: Shared<crate::settlement::shared_security::SharedSecurityRegistry>,
    /// The quantum canary book: pending commits and the solved
    /// canaries that drive the alarm. Written by the `CanaryCommit` and
    /// `CanaryReveal` doors; empty on a chain that never saw one, and then
    /// absent from the serialization and from the root.
    #[serde(default, skip_serializing_if = "CanaryBook::is_empty")]
    pub quantum: Shared<CanaryBook>,
    /// The Universal Object Layer. Written only by
    /// `ObjectLayerTx`; closed on the testnet until its activation height.
    /// Empty: absent from the serialization and from the root.
    #[serde(default, skip_serializing_if = "ObjectLayerRegistry::is_empty")]
    pub object_layer: Shared<ObjectLayerRegistry>,
    /// Verified Phase 4 `Claim::Prog` domain-transition finality adapter backing
    /// proven rows in [`Self::universal_finality_certificate`].
    /// Empty: absent from the serialization and from the root.
    #[serde(
        default,
        skip_serializing_if = "ClaimedDomainFinalityAdapter::is_empty"
    )]
    pub claimed_domain_finality: Shared<ClaimedDomainFinalityAdapter>,
    /// Hub messages waiting for their in-tree target domain (mandatory
    /// inclusion). Empty: absent from the serialization and from the root.
    #[serde(
        default,
        skip_serializing_if = "crate::settlement::delivery::DeliveryQueue::is_empty"
    )]
    pub delivery: Shared<crate::settlement::delivery::DeliveryQueue>,
    /// The Fact Ledger: facts verified once, used by id. Empty: absent from
    /// the serialization and from the root.
    #[serde(default, skip_serializing_if = "FactLedger::is_empty")]
    pub facts: Shared<FactLedger>,
    /// Hash-locked and fact-closed swaps with chains that cannot verify the
    /// hub. Empty: absent from the serialization and from the root.
    #[serde(
        default,
        skip_serializing_if = "crate::settlement::swap::SwapBook::is_empty"
    )]
    pub swaps: Shared<crate::settlement::swap::SwapBook>,
    /// Messages in flight to external domains, settled by delivery or
    /// absence facts. Empty: absent from the serialization and from the root.
    #[serde(
        default,
        skip_serializing_if = "crate::settlement::outbox::ExternalOutbox::is_empty"
    )]
    pub outbox: Shared<crate::settlement::outbox::ExternalOutbox>,
    /// Mirrors of B.U.D. objects on other chains and the deletion notices
    /// waiting for them. Empty: absent from the serialization and from the
    /// root.
    #[serde(
        default,
        skip_serializing_if = "crate::settlement::content_facts::MirrorRegistry::is_empty"
    )]
    pub mirrors: Shared<crate::settlement::content_facts::MirrorRegistry>,
    /// Atomic bundles across domains, open and decided. Empty: absent from
    /// the serialization and from the root.
    #[serde(
        default,
        skip_serializing_if = "crate::settlement::bundle::BundleBook::is_empty"
    )]
    pub bundles: Shared<crate::settlement::bundle::BundleBook>,
    /// The objects that hold domains' block data and the custody proofs
    /// behind them. Empty: absent from the serialization and from the root.
    #[serde(
        default,
        skip_serializing_if = "crate::settlement::content_facts::DomainDataRegistry::is_empty"
    )]
    pub domain_data: Shared<crate::settlement::content_facts::DomainDataRegistry>,
    /// Parts of proofs posted ahead of the submissions that name them. Empty:
    /// absent from the serialization and from the root.
    #[serde(
        default,
        skip_serializing_if = "crate::settlement::proof_parts::ProofParts::is_empty"
    )]
    pub proof_parts: crate::settlement::proof_parts::ProofParts,
}

impl SettlementRegistries {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// True when the external intake holds any record - including governance-
    /// pinned sync committees submitted before the first external domain
    /// registers. The block clock does not count: every node at a height holds
    /// the same clock value, so it carries nothing a root has to witness.
    #[must_use]
    fn has_external_intake(&self) -> bool {
        let intake = &self.external_intake;
        !(intake.entries.is_empty()
            && intake.registry.is_empty()
            && intake.quorum.policies.is_empty()
            && intake.quorum.rounds.is_empty()
            && intake.pinned_ethereum_committees.is_empty()
            && intake.pinned_bitcoin_anchors.is_empty()
            && intake.pinned_tendermint_anchors.is_empty()
            && intake.pinned_da_committees.is_empty()
            && intake.pinned_hotstuff_committees.is_empty()
            && intake.pinned_dag_committees.is_empty()
            && intake.pinned_casper_ffg_committees.is_empty()
            && intake.pinned_mysticeti_committees.is_empty()
            && intake.pinned_bitvm_anchors.is_empty())
    }

    /// Advance the registries' block clocks. Called once per block, at block
    /// end, by every path that applies a block (production, validation,
    /// replay), so every node sees the same clock at the same height.
    pub fn on_block_end(&mut self, height: u64) {
        self.external_intake.on_block_committed(height);
        self.relayer.change_if(
            |relayer| relayer.holds_retired(height),
            |relayer| {
                relayer.sweep_retired(height);
            },
        );
        // Facts whose time ran out leave the ledger; the proof archive
        // proves them again.
        self.facts.change_if(
            |facts| facts.holds_expired(height),
            |facts| {
                facts.expire(height);
            },
        );
        self.bundles.change_if(
            |bundles| bundles.holds_expired(height),
            |bundles| bundles.prune(height),
        );
        crate::settlement::bundle::decide_overdue(self, height);
        // The payment of a swap cannot be shown while its domain is frozen,
        // and the swap does not run out on it.
        if !self.swaps.is_empty() {
            let frozen: std::collections::BTreeSet<u32> = self
                .domains
                .domains()
                .iter()
                .map(|domain| domain.id)
                .filter(|id| self.domain_frozen(*id))
                .collect();
            self.swaps.change_if(
                |swaps| swaps.holds_any(height, |id| frozen.contains(&id)),
                |swaps| swaps.hold(height, |id| frozen.contains(&id)),
            );
        }
        self.proof_parts.sweep(height);
    }

    /// Whether `domain` is quarantined: frozen, or the external chain it
    /// reads is out of service. The hub is never.
    #[must_use]
    pub fn domain_frozen(&self, domain: u32) -> bool {
        domain != crate::consensus::universal_finality::co_finality::HUB_DOMAIN
            && self.domains.get(domain).is_some_and(|d| {
                d.status == crate::domain::DomainStatus::Frozen || self.external_chain_stopped(d)
            })
    }

    /// Whether `domain` reads an external chain the intake took out of
    /// service: its provers dispute one height, or the quantum alarm isolated
    /// it. It ends when the intake readmits the chain, or registers it anew
    /// after its registrant retired it. A proven contradiction
    /// freezes the domain itself, and that ends by governance alone.
    fn external_chain_stopped(&self, domain: &crate::domain::ConsensusDomain) -> bool {
        use crate::cross_domain::external::{DomainKey, EXTERNAL_DOMAIN_FINALITY_ADAPTER};
        domain.finality_adapter == EXTERNAL_DOMAIN_FINALITY_ADAPTER
            && self
                .external_intake
                .registry
                .domain(&DomainKey(domain.config_hash))
                .is_some_and(|chain| chain.record.is_stopped())
    }

    /// Whether hub height `height` is LDF-final: always on a chain whose
    /// work lane seats no committee (no LDF runs there).
    #[must_use]
    pub fn hub_final(&self, height: u64) -> bool {
        !self.ldf.locks_active() || height <= self.ldf.final_height
    }

    /// `guarantee`, the base guarantee of a fact of `domain` at domain
    /// height `height`, with `data_availability` set when the domain's block
    /// data at that height sits in B.U.D. under a custody a proof found
    /// standing.
    #[must_use]
    pub fn domain_guarantee(
        &self,
        domain: u32,
        height: u64,
        guarantee: crate::consensus::universal_finality::FinalityGuarantee,
    ) -> crate::consensus::universal_finality::FinalityGuarantee {
        crate::consensus::universal_finality::FinalityGuarantee {
            data_availability: self.domain_data.available(domain, height),
            ..guarantee
        }
    }

    /// The live record of `id` at `height`, refused while its domain is
    /// frozen: a quarantined domain's facts are neither named nor consumed,
    /// and nothing that rests on them leaves the hub, until the dual-lane
    /// vote thaws the domain. The freeze takes effect at once, without
    /// waiting for an epoch boundary. A B.U.D. content fact of the hub
    /// (`ContentRecord`, `ContentCustody`, `Deletion`) is refused as well
    /// until the checkpoint that recorded it is LDF-final: those facts leave
    /// the hub only from final checkpoints.
    ///
    /// # Errors
    ///
    /// [`FactError::Unknown`] for no live fact, [`FactError::Frozen`] for a
    /// fact of a frozen domain, [`FactError::NotFinal`] for a content fact
    /// whose checkpoint is not final yet.
    pub fn usable_fact(&self, id: &FactId, height: u64) -> Result<&FactRecord, FactError> {
        let record = self
            .facts
            .live(id, height)
            .ok_or_else(|| FactError::Unknown(hex::encode(id)))?;
        if self.domain_frozen(record.fact.domain) {
            return Err(FactError::Frozen {
                id: hex::encode(id),
                domain: record.fact.domain,
            });
        }
        if !self.fact_final(record) {
            return Err(FactError::NotFinal(hex::encode(id)));
        }
        Ok(record)
    }

    /// Whether `record` may leave the hub as far as finality goes: a hub
    /// content fact once its checkpoint is LDF-final, every other fact at
    /// once (its own domain's finality stands behind it).
    #[must_use]
    pub fn fact_final(&self, record: &FactRecord) -> bool {
        record.fact.domain != crate::consensus::universal_finality::co_finality::HUB_DOMAIN
            || !record.fact.kind.is_content()
            || self.hub_final(record.verified_at)
    }

    /// Consume the single-use fact `id`, unless its domain is frozen.
    ///
    /// # Errors
    ///
    /// As [`Self::usable_fact`], or [`FactError::Consumed`].
    pub fn consume_fact(&mut self, id: &FactId, height: u64) -> Result<(), FactError> {
        self.usable_fact(id, height)?;
        self.facts.consume(id, height)
    }

    /// Take back what rests on the blocks of `domain` above `height`, blocks a
    /// tip reset left behind: their facts, consumed or not, the locks they
    /// showed for undecided bundles, their echoes and their stored data. The
    /// restored chain proves its own, at the same places.
    ///
    /// A bundle keeps only the ids of its lock facts, so every lock of the
    /// domain is withdrawn. One that still stands is shown again.
    pub(crate) fn take_back_above(&mut self, domain: u32, height: u64) {
        self.facts.forget_above(domain, height);
        self.bundles.withdraw_locks_of(domain);
        self.ldf.drop_domain_echoes(domain);
        self.domain_data.cap(domain, height);
    }

    /// The co-finality record of `checkpoint` as the hub reads it: every
    /// frozen echo domain is dropped and the grade recomputed, whichever
    /// path froze it.
    #[must_use]
    pub fn co_finality(
        &self,
        checkpoint: u64,
    ) -> Option<crate::consensus::universal_finality::CoFinality> {
        self.ldf
            .co_finality(checkpoint, |domain| self.domain_frozen(domain))
    }

    /// The external intake's digest, for the RPC surface and the root below.
    ///
    /// # Errors
    ///
    /// The serializer's message when the intake cannot be encoded.
    pub fn external_intake_digest(&self) -> Result<[u8; 32], String> {
        self.external_intake.state_digest()
    }

    /// The root a header carries for the external intake.
    ///
    /// Three states, not two: no intake (`None`), an intake with a digest, and
    /// an intake whose digest could not be produced. The third state is not
    /// "no intake" - a light client reading the header would then see an
    /// absent component where the truth is a node that could not encode its
    /// own state - so it folds the private `unencodable_marker`, the same marker
    /// [`Self::root`] folds, because two markers for one meaning would let a
    /// node disagree with itself.
    ///
    /// The empty intake is decided by the caller (`Self::has_external_intake`):
    /// this function only answers what to put in the field once the intake is
    /// known to hold a record.
    #[must_use]
    pub(crate) fn intake_root_for_header(digest: Result<[u8; 32], String>) -> Option<[u8; 32]> {
        Some(digest.unwrap_or_else(|_| unencodable_marker()))
    }

    /// The external-intake root the global header carries: `None` with no
    /// intake, otherwise the ordered keyed Merkle root of the intake
    /// ([`IntakeState::keyed_root`]), or the unencodable marker when the
    /// intake cannot be encoded.
    #[must_use]
    pub fn external_intake_header_root(&self) -> Option<[u8; 32]> {
        if !self.has_external_intake() {
            return None;
        }
        Self::intake_root_for_header(self.external_intake.keyed_root())
    }

    /// The fold of every registry's own root under one tag. A registry whose
    /// root cannot be computed folds a fixed marker instead of failing the
    /// block: the marker differs from every real digest, so a node that
    /// cannot encode its state cannot agree with one that can.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let intake = self
            .external_intake_digest()
            .unwrap_or_else(|_| unencodable_marker());
        let domains = self.domains.root_of(|rows| rows.root());
        let progress = self.domains.progress_root();
        let commitments = self.commitments.root_of(|rows| rows.state_root());
        let sovereign = self.sovereign.root_of(|rows| rows.root());
        let proof_claims = self.proof_claims.root_of(|rows| rows.root());
        let relayer = self.relayer.root_of(|rows| rows.state_root());
        let relayer_policy = self.relayer_policy.root_of(|rows| rows.root());
        let app_binding = self.app_binding.root_of(|rows| rows.root());
        let headers = self.global_headers.root();
        let mut fields: Vec<&[u8]> = vec![
            b"BDLM_SETTLEMENT_REGISTRIES_V1",
            &intake,
            &domains,
            &progress,
            &commitments,
            &sovereign,
            &proof_claims,
            &relayer,
            &relayer_policy,
            &app_binding,
            &headers,
        ];
        // Shared security joins only once it holds something, like the canary book.
        let shared_security = self.shared_security.root_of(|rows| rows.root());
        if !self.shared_security.is_empty() {
            fields.push(b"BDLM_SHARED_SECURITY_V1");
            fields.push(&shared_security);
        }
        // The canary book joins only once it holds something, so a chain that
        // never saw a canary transaction keeps its pinned roots.
        let quantum = self.quantum.root_of(|rows| rows.state_root());
        if !self.quantum.is_empty() {
            fields.push(&quantum);
        }
        // The object layer joins only once it holds a record, so a chain that
        // never chartered a domain keeps its pinned roots.
        let object_layer = self.object_layer.root_of(|rows| rows.root());
        if !self.object_layer.is_empty() {
            fields.push(b"BDLM_OBJECT_LAYER_V1");
            fields.push(&object_layer);
        }
        let claimed_domain_finality = self.claimed_domain_finality.root_of(|rows| rows.root());
        if !self.claimed_domain_finality.is_empty() {
            fields.push(b"BDLM_CLAIMED_DOMAIN_FINALITY_V1");
            fields.push(&claimed_domain_finality);
        }
        let delivery = self.delivery.root_of(|rows| rows.root());
        if !self.delivery.is_empty() {
            fields.push(b"BDLM_DELIVERY_V1");
            fields.push(&delivery);
        }
        let facts = self.facts.root_of(|rows| rows.root());
        if !self.facts.is_empty() {
            fields.push(b"BDLM_FACTS_V1");
            fields.push(&facts);
        }
        let swaps = self.swaps.root_of(|rows| rows.root());
        if !self.swaps.is_empty() {
            fields.push(b"BDLM_SWAPS_V1");
            fields.push(&swaps);
        }
        let outbox = self.outbox.root_of(|rows| rows.root());
        if !self.outbox.is_empty() {
            fields.push(b"BDLM_OUTBOX_V1");
            fields.push(&outbox);
        }
        let mirrors = self.mirrors.root_of(|rows| rows.root());
        if !self.mirrors.is_empty() {
            fields.push(b"BDLM_MIRRORS_V1");
            fields.push(&mirrors);
        }
        let bundles = self.bundles.root_of(|rows| rows.root());
        if !self.bundles.is_empty() {
            fields.push(b"BDLM_BUNDLES_V1");
            fields.push(&bundles);
        }
        let domain_data = self.domain_data.root_of(|rows| rows.root());
        if !self.domain_data.is_empty() {
            fields.push(b"BDLM_DOMAIN_DATA_V1");
            fields.push(&domain_data);
        }
        let proof_parts = self.proof_parts.root();
        if !self.proof_parts.is_empty() {
            fields.push(b"BDLM_PROOF_PARTS_V1");
            fields.push(&proof_parts);
        }
        hash_fields_bytes(&fields)
    }

    /// Computes the canonical `ULP-1` binary `Poseidon` Merkle root over all
    /// active external domains that hold a verified commitment at their
    /// `last_committed_height`.
    ///
    /// Returns `None` when no active external domain holds a finalized
    /// commitment, matching the empty-gate convention of the other optional
    /// roots in [`crate::consensus::global_block::GlobalBlockHeader`].
    #[must_use]
    pub fn ulp_domains_root(&self) -> Option<[u8; 32]> {
        let snapshots = self.ulp_domain_snapshots();
        if snapshots.is_empty() {
            None
        } else {
            Some(crate::aggregation::universal_light_proof::ulp_domains_root(
                &snapshots,
            ))
        }
    }

    /// What `domain` stands on at `checkpoint_height`: the commitment of its
    /// tip, the guarantee it carries and the verdict of the certificate. Only
    /// evidence that already existed at that height counts: a later commitment
    /// would settle an earlier height, and one checkpoint could carry
    /// different certificates.
    fn domain_verdict(
        &self,
        domain: &crate::domain::ConsensusDomain,
        checkpoint_height: u64,
    ) -> (
        Option<&crate::domain::types::DomainCommitment>,
        crate::consensus::universal_finality::FinalityGuarantee,
        crate::consensus::universal_finality::FinalityVerdict,
    ) {
        use crate::consensus::universal_finality::{
            FinalityGuarantee, FinalityPendingReason, FinalityVerdict, FINALITY_TRUST_PERIOD_BLOCKS,
        };
        use crate::domain::types::DomainStatus;

        let tip = (
            domain.id,
            domain.last_committed_height,
            domain.last_committed_hash,
        );
        let evidence = if tip.1 > 0 && tip.2 != [0u8; 32] {
            self.commitments.evidence_by(tip, checkpoint_height)
        } else {
            None
        };
        let guarantee = self.claimed_domain_finality.certify_guarantee_for_domain(
            domain,
            evidence,
            FinalityGuarantee::for_domain(domain),
        );
        // Settlement blocks since the commitment this row stands on was
        // accepted. A commitment the registry cannot date is as old as
        // the chain, so it falls past the trust period instead of passing
        // as fresh. Counted in blocks, never wall-clock time.
        let staleness = evidence.map_or(checkpoint_height, |c| {
            self.commitments
                .accepted_height(c.domain_id, c.domain_height, c.sequence)
                .map_or(checkpoint_height, |accepted| {
                    checkpoint_height.saturating_sub(accepted)
                })
        });
        let verdict = match domain.status {
            DomainStatus::Frozen => FinalityVerdict::Refuted { code: 1 },
            DomainStatus::Retired => FinalityVerdict::Pending {
                reason: FinalityPendingReason::RuleNotSatisfied,
            },
            DomainStatus::Active if self.external_chain_stopped(domain) => {
                FinalityVerdict::Pending {
                    reason: FinalityPendingReason::RuleNotSatisfied,
                }
            }
            DomainStatus::Active => match evidence {
                Some(c) if c.state_root != [0u8; 32] => {
                    if !guarantee.attestation.binds_every_commitment() {
                        FinalityVerdict::Pending {
                            reason: FinalityPendingReason::AttestationUnbound,
                        }
                    } else if guarantee.fault_tolerance_bps == 0 {
                        FinalityVerdict::Pending {
                            reason: FinalityPendingReason::RuleNotSatisfied,
                        }
                    } else if staleness > FINALITY_TRUST_PERIOD_BLOCKS {
                        // The domain stopped bringing evidence: its last
                        // commitment no longer carries value.
                        FinalityVerdict::Pending {
                            reason: FinalityPendingReason::EvidenceMissing,
                        }
                    } else {
                        FinalityVerdict::Established
                    }
                }
                _ => FinalityVerdict::Pending {
                    reason: FinalityPendingReason::EvidenceMissing,
                },
            },
        };
        (evidence, guarantee, verdict)
    }

    /// Whether the certificate of `checkpoint_height` takes `domain` for
    /// settled: no value moves over one it leaves pending or refutes.
    pub(crate) fn is_established(
        &self,
        domain: &crate::domain::ConsensusDomain,
        checkpoint_height: u64,
    ) -> bool {
        self.domain_verdict(domain, checkpoint_height).2
            == crate::consensus::universal_finality::FinalityVerdict::Established
    }

    /// Derive the canonical three-bucket [`crate::consensus::universal_finality::GlobalFinalityCertificate`]
    /// for `checkpoint_height` strictly from on-chain settlement state.
    ///
    /// Guarantees are always re-derived from registered consensus domains and
    /// their observed cryptographic posture, never accepted from callers.
    /// Returns `None` when no consensus domain is registered (empty-gate rule).
    #[must_use]
    pub fn universal_finality_certificate(
        &self,
        checkpoint_height: u64,
    ) -> Option<crate::consensus::universal_finality::GlobalFinalityCertificate> {
        use crate::consensus::universal_finality::{compose, DomainFinalityEntry};

        if self.domains.is_empty() {
            return None;
        }
        let mut entries = Vec::new();
        for domain in self.domains.domains() {
            let (evidence, guarantee, verdict) = self.domain_verdict(&domain, checkpoint_height);
            let (state_root, finality_proof_hash) = evidence.map_or(([0u8; 32], [0u8; 32]), |c| {
                (c.state_root, c.finality_proof_hash)
            });
            let guarantee_backing_hash = if domain.validator_set_hash != [0u8; 32] {
                domain.validator_set_hash
            } else {
                domain.config_hash
            };
            entries.push(DomainFinalityEntry {
                domain_id: domain.id,
                height: domain.last_committed_height,
                checkpoint_height,
                state_root,
                adapter_id: domain.finality_adapter.clone(),
                adapter_version: 1,
                finality_proof_hash,
                guarantee_backing_hash,
                bond_atoms: u128::from(domain.operator_bond),
                // Bindings this row actually carries: derived from the adapter's
                // attestation, not asserted. A row can therefore never claim a
                // binding it did not compute.
                binds: crate::consensus::universal_finality::attestation_bits(
                    guarantee.attestation,
                ),
                guarantee,
                // Derived from the registered validator set, never declared:
                // two domains with the same set share a group.
                independence_group_id: crate::consensus::universal_finality::independence_group_of(
                    &domain.validator_set_hash,
                ),
                verdict,
            });
        }
        match compose(&entries) {
            Ok(certificate) => Some(certificate),
            // Unreachable while this derivation holds its own preconditions:
            // the registry map cannot repeat a domain id, every row carries
            // the same checkpoint height, and Established is only assigned
            // after the exact checks compose re-applies. If a future compose
            // rule breaks that pairing, the header must fall back to carrying
            // no certificate (light clients then refuse) rather than a wrong
            // one - and debug builds must fail loudly instead of drifting.
            Err(err) => {
                debug_assert!(
                    false,
                    "state-derived finality certificate failed to compose: {err:?}"
                );
                None
            }
        }
    }

    /// Canonical Keccak-256 digest of the checkpoint
    /// [`crate::consensus::universal_finality::GlobalFinalityCertificate`], or `None` when no
    /// consensus domain is registered.
    #[must_use]
    pub fn finality_certificate_root(&self, checkpoint_height: u64) -> Option<[u8; 32]> {
        self.universal_finality_certificate(checkpoint_height)
            .map(|cert| cert.certificate_digest)
    }

    fn ulp_domain_snapshots(
        &self,
    ) -> Vec<crate::aggregation::universal_light_proof::UlpDomainSnapshot> {
        use crate::aggregation::universal_light_proof::UlpDomainSnapshot;
        use crate::crypto::facts::QuantumClass;

        if self.commitments.is_empty() || self.domains.is_empty() {
            return Vec::new();
        }
        let all_commitments = self.commitments.commitments_for_global_block();
        let mut snapshots = Vec::new();
        for domain in self.domains.active_domains() {
            if domain.id == 0
                || domain.last_committed_height == 0
                || domain.last_committed_hash == [0u8; 32]
            {
                continue;
            }
            let Some(kind) = ulp_domain_kind_for(domain) else {
                continue;
            };
            let Some(commitment) = all_commitments.iter().find(|c| {
                c.domain_id == domain.id
                    && c.domain_height == domain.last_committed_height
                    && c.domain_block_hash == domain.last_committed_hash
            }) else {
                continue;
            };
            if commitment.state_root == [0u8; 32] {
                continue;
            }
            let prev_height = all_commitments
                .iter()
                .filter(|c| {
                    c.domain_id == domain.id && c.domain_height < domain.last_committed_height
                })
                .map(|c| c.domain_height)
                .max()
                .unwrap_or(0);
            let anchor_hash = if domain.validator_set_hash != [0u8; 32] {
                domain.validator_set_hash
            } else {
                domain.config_hash
            };
            if anchor_hash == [0u8; 32] {
                continue;
            }
            let pow_weight = domain.pow_parameters.as_ref().map_or(0u64, |p| {
                u64::try_from(p.min_cumulative_work).unwrap_or(u64::MAX)
            });
            let security_weight = domain.operator_bond.max(pow_weight);
            if security_weight == 0 {
                continue;
            }
            let pq_attested = matches!(
                self.domains.observed(domain.id).quantum_class(),
                Some(QuantumClass::Hash)
            );
            let snapshot = UlpDomainSnapshot {
                domain_id: domain.id,
                external_chain_id: domain.domain_chain_id,
                kind,
                prev_height,
                finalized_height: domain.last_committed_height,
                state_root: commitment.state_root,
                event_root: commitment.event_root,
                anchor_hash,
                security_weight,
                pq_attested,
                outflow_bps: 0,
                verification_mode:
                    crate::aggregation::universal_light_proof::UlpVerificationMode::HubVerified,
            };
            if snapshot.validate().is_ok() {
                snapshots.push(snapshot);
            }
        }
        snapshots
    }
}

fn ulp_domain_kind_for(
    domain: &crate::domain::types::ConsensusDomain,
) -> Option<crate::aggregation::universal_light_proof::UlpDomainKind> {
    use crate::aggregation::universal_light_proof::UlpDomainKind;
    use crate::domain::types::ConsensusKind;

    match &domain.kind {
        ConsensusKind::PoW => {
            if domain.finality_adapter == "auxpow-pop-v1" {
                Some(UlpDomainKind::AuxPowPop)
            } else {
                Some(UlpDomainKind::BitcoinSpv)
            }
        }
        ConsensusKind::PoS => Some(UlpDomainKind::EthereumSync),
        ConsensusKind::Bft | ConsensusKind::PoA => Some(UlpDomainKind::TendermintBft),
        ConsensusKind::Dag => Some(UlpDomainKind::DagBft),
        ConsensusKind::Pospace => Some(UlpDomainKind::PoSpaceVdf),
        ConsensusKind::Zk => Some(UlpDomainKind::ZkValidityRollup),
        ConsensusKind::Poh => Some(UlpDomainKind::SimplexBft),
        ConsensusKind::Custom(name) => match name.as_str() {
            "succinct-recursive" => Some(UlpDomainKind::SuccinctRecursive),
            "based-preconf" => Some(UlpDomainKind::BasedPreconf),
            "ton-catchain" => Some(UlpDomainKind::TonCatchain),
            "stellar-scp" => Some(UlpDomainKind::StellarScp),
            "restaking-avs" => Some(UlpDomainKind::RestakingAvs),
            "auxpow-pop" => Some(UlpDomainKind::AuxPowPop),
            "simplex-bft" => Some(UlpDomainKind::SimplexBft),
            "tendermint" | "cometbft" => Some(UlpDomainKind::TendermintBft),
            "ethereum-sync" => Some(UlpDomainKind::EthereumSync),
            "bitcoin-spv" => Some(UlpDomainKind::BitcoinSpv),
            "dag-bft" | "mysticeti" => Some(UlpDomainKind::DagBft),
            "pospace-vdf" => Some(UlpDomainKind::PoSpaceVdf),
            "zk-validity-rollup" | "zkvm" => Some(UlpDomainKind::ZkValidityRollup),
            _ => None,
        },
        ConsensusKind::AiInference => None,
    }
}

// ---------------------------------------------------------------------------
// Fact Ledger
// ---------------------------------------------------------------------------
//
// A fact is one thing a domain's finality established: a state root, a
// storage slot, an event, a hub checkpoint. Whoever proves it first with a
// `BindingProof` (`crate::settlement::binding_proof`) pays for the
// verification; the fact then lives here under its 32-byte id, and every
// later transaction names the id instead of sending the proof again. The
// ledger is a part of the settlement registries, not a ledger of its own:
// its root enters the settlement root, and through it the Module Root Tree.

/// A fact's 32-byte id.
pub type FactId = [u8; 32];

/// Blocks a fact stays usable after it was verified. The state stays
/// bounded: an expired fact is dropped, and its proof, kept in the proof
/// archive, proves it again.
pub const FACT_TTL_BLOCKS: u64 = 100_800;

/// The facts the ledger holds before a prover locks a deposit for a new one.
const FREE_FACTS: usize = 16_384;

/// The size the deposit of a fact is measured against. It is no limit: a
/// ledger that turned a fact away would hold up a bridge mint or a deletion,
/// so a full one asks the highest deposit instead.
const CROWDED_FACTS: usize = 1_048_576;

/// The share of a fact's usage fee that goes to its first prover, in basis
/// points; the rest is burned. There is no pool: the protocol owes no one.
const FACT_PROVER_SHARE_BPS: u64 = 5_000;

/// What a fact is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FactKind {
    /// A committed state root.
    StateRoot,
    /// One storage slot under a committed state root.
    StorageSlot,
    /// A transaction under a committed transaction root.
    Transaction,
    /// An event under a committed event root.
    Event,
    /// A cross-domain message.
    Message,
    /// A B.U.D. content record.
    ContentRecord,
    /// A custody confirmation of B.U.D. content.
    ContentCustody,
    /// A deletion of B.U.D. content.
    Deletion,
    /// An identity binding.
    Identity,
    /// A hub checkpoint and its LDF certificate.
    HubCheckpoint,
    /// The hub's decision on an atomic bundle.
    BundleDecision,
}

impl FactKind {
    /// Whether the kind is a B.U.D. content fact the hub writes from its own
    /// state.
    #[must_use]
    const fn is_content(self) -> bool {
        matches!(
            self,
            Self::ContentRecord | Self::ContentCustody | Self::Deletion
        )
    }

    /// The kind's one-byte tag in a fact id.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::StateRoot => 1,
            Self::StorageSlot => 2,
            Self::Transaction => 3,
            Self::Event => 4,
            Self::Message => 5,
            Self::ContentRecord => 6,
            Self::ContentCustody => 7,
            Self::Deletion => 8,
            Self::Identity => 9,
            Self::HubCheckpoint => 10,
            Self::BundleDecision => 11,
        }
    }
}

/// `fact_id = H(tag ‖ domain ‖ kind ‖ subject ‖ height)`.
#[must_use]
pub fn fact_id(
    domain: crate::domain::types::DomainId,
    kind: FactKind,
    subject: &[u8; 32],
    height: u64,
) -> FactId {
    hash_fields_bytes(&[
        b"BDLM_FACT_ID_V1",
        &domain.to_le_bytes(),
        &[kind.tag()],
        subject,
        &height.to_le_bytes(),
    ])
}

/// A fact: where, what, its value, and the finality it stands on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    /// The domain (0: the hub).
    pub domain: crate::domain::types::DomainId,
    /// The height it was established at.
    pub height: u64,
    /// What it is about.
    pub kind: FactKind,
    /// The subject (a slot key, an event position, a checkpoint hash).
    pub subject: [u8; 32],
    /// The value's hash.
    pub value_hash: [u8; 32],
    /// The established commitment it rests on (the commitment digest, or the
    /// LDF certificate digest of a hub checkpoint).
    pub finality_ref: [u8; 32],
    /// The guarantee of that finality.
    pub guarantee: crate::consensus::universal_finality::FinalityGuarantee,
}

impl Fact {
    /// The fact's id.
    #[must_use]
    pub fn id(&self) -> FactId {
        fact_id(self.domain, self.kind, &self.subject, self.height)
    }
}

/// A verified fact as the ledger keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactRecord {
    /// The fact.
    pub fact: Fact,
    /// Who proved it first: the usage fee share goes here.
    pub first_prover: crate::core::address::Address,
    /// The hub height it was verified at.
    pub verified_at: u64,
    /// Whether a single-use fact was used.
    pub consumed: bool,
    /// The public B.U.D. object that archives the proof, if the prover
    /// archived it (its content id is the opening's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive: Option<[u8; 32]>,
}

impl FactRecord {
    /// Whether the record is still usable at `height`.
    #[must_use]
    pub const fn live_at(&self, height: u64) -> bool {
        height < self.verified_at.saturating_add(FACT_TTL_BLOCKS)
    }

    fn row(&self, id: &FactId) -> [u8; 32] {
        let guarantee = bincode::serialize(&self.fact.guarantee)
            .unwrap_or_else(|_| b"budlum/serialize-failed/guarantee".to_vec());
        let archive = self.archive.map_or([0u8; 33], |a| {
            let mut tagged = [1u8; 33];
            for (slot, byte) in tagged.iter_mut().skip(1).zip(a) {
                *slot = byte;
            }
            tagged
        });
        hash_fields_bytes(&[
            b"BDLM_FACT_ROW_V1",
            id,
            &self.fact.value_hash,
            &self.fact.finality_ref,
            &guarantee,
            self.first_prover.as_bytes(),
            &self.verified_at.to_le_bytes(),
            &[u8::from(self.consumed)],
            &archive,
        ])
    }
}

/// This type is exposed for the tests in `src/tests/content_facts.rs`, `src/tests/quarantine.rs`.
///
/// Why the ledger refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FactError {
    /// The id names no live fact.
    #[error("no live fact {0}")]
    Unknown(String),
    /// The same subject was proven with another value: one of the two
    /// finalities is contradicted.
    #[error("fact {0} is already recorded with another value")]
    Contradicted(String),
    /// A single-use fact was used already.
    #[error("fact {0} was already consumed")]
    Consumed(String),
    /// The fact's domain is frozen: the fact is quarantined.
    #[error("fact {id} is quarantined: domain {domain} is frozen")]
    Frozen { id: String, domain: u32 },
    /// A hub content fact whose checkpoint is not LDF-final yet.
    #[error("fact {0} waits for the hub checkpoint that recorded it to be LDF-final")]
    NotFinal(String),
}

/// This type is exposed for readers of the `facts` field(s) that carry it.
///
/// The Fact Ledger: verified facts by id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactLedger {
    #[serde(with = "crate::core::map_keys")]
    facts: std::collections::BTreeMap<FactId, FactRecord>,
    /// Single-use facts that were consumed and have since expired. An
    /// expired fact is proven again from its archive, so without this set a
    /// consumed fact came back unconsumed one TTL later and could close a
    /// second swap or settlement with the same payment. Ids only: 32 bytes a
    /// consumed fact, never iterated per block.
    #[serde(default)]
    spent: std::collections::BTreeSet<FactId>,
    /// A running digest over `spent` in the order ids joined it, so the
    /// ledger's root commits the set without hashing all of it every block.
    #[serde(default)]
    spent_digest: [u8; 32],
}

impl FactLedger {
    /// Whether no fact is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.facts.is_empty() && self.spent.is_empty()
    }

    /// The number of recorded facts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.facts.len()
    }

    /// What a prover locks for one more fact.
    pub(crate) fn row_deposit(&self) -> u64 {
        crate::tokenomics::pool_deposit::occupancy_floor(
            self.facts.len(),
            FREE_FACTS,
            CROWDED_FACTS,
        )
    }

    /// The record of `id`, live or not.
    #[must_use]
    pub fn get(&self, id: &FactId) -> Option<&FactRecord> {
        self.facts.get(id)
    }

    /// The record of `id` if it is live at `height`.
    #[must_use]
    pub fn live(&self, id: &FactId, height: u64) -> Option<&FactRecord> {
        self.facts.get(id).filter(|r| r.live_at(height))
    }

    /// Record a verified fact. `Ok(true)` when it is new; `Ok(false)` when
    /// the same fact is live already (the first prover keeps the record). An
    /// expired record is replaced, and the new prover becomes the first.
    ///
    /// # Errors
    ///
    /// [`FactError::Contradicted`]: the id is live with another value.
    pub fn record(
        &mut self,
        fact: Fact,
        prover: crate::core::address::Address,
        height: u64,
        archive: Option<[u8; 32]>,
    ) -> Result<bool, FactError> {
        let id = fact.id();
        if self.spent.contains(&id) {
            return Err(FactError::Consumed(hex::encode(id)));
        }
        if let Some(existing) = self.facts.get(&id) {
            if existing.live_at(height) {
                if existing.fact.value_hash != fact.value_hash
                    || existing.fact.finality_ref != fact.finality_ref
                {
                    return Err(FactError::Contradicted(hex::encode(id)));
                }
                return Ok(false);
            }
            // Expired but not swept yet: a consumed record still refuses.
            if existing.consumed {
                return Err(FactError::Consumed(hex::encode(id)));
            }
        }
        self.facts.insert(
            id,
            FactRecord {
                fact,
                first_prover: prover,
                verified_at: height,
                consumed: false,
                archive,
            },
        );
        Ok(true)
    }

    /// Mark the single-use fact `id` consumed.
    ///
    /// # Errors
    ///
    /// Unknown (or expired) fact, or one consumed already.
    pub fn consume(&mut self, id: &FactId, height: u64) -> Result<(), FactError> {
        let record = self
            .facts
            .get_mut(id)
            .filter(|r| r.live_at(height))
            .ok_or_else(|| FactError::Unknown(hex::encode(id)))?;
        if record.consumed {
            return Err(FactError::Consumed(hex::encode(id)));
        }
        record.consumed = true;
        Ok(())
    }

    /// Drop the facts of `domain` above `height`.
    fn forget_above(&mut self, domain: crate::domain::types::DomainId, height: u64) {
        self.facts
            .retain(|_, r| r.fact.domain != domain || r.fact.height <= height);
    }

    /// Whether [`Self::expire`] at `height` finds anything.
    fn holds_expired(&self, height: u64) -> bool {
        self.facts.values().any(|r| !r.live_at(height))
    }

    /// Drop the facts whose time ran out at `height`. Returns how many.
    /// A consumed fact leaves its id in `spent`, so proving it again does not
    /// make it usable again.
    pub fn expire(&mut self, height: u64) -> usize {
        let before = self.facts.len();
        let mut newly_spent = Vec::new();
        self.facts.retain(|id, r| {
            let live = r.live_at(height);
            if !live && r.consumed {
                newly_spent.push(*id);
            }
            live
        });
        for id in newly_spent {
            if self.spent.insert(id) {
                self.spent_digest =
                    hash_fields_bytes(&[b"BDLM_FACT_SPENT_V1", &self.spent_digest, &id]);
            }
        }
        before - self.facts.len()
    }

    /// The ledger's commitment.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let rows: Vec<[u8; 32]> = self.facts.iter().map(|(id, r)| r.row(id)).collect();
        let mut fields: Vec<&[u8]> = Vec::with_capacity(rows.len() + 3);
        fields.push(b"BDLM_FACT_LEDGER_V1");
        for row in &rows {
            fields.push(row);
        }
        // Only once a consumed fact has expired, so the root of a ledger that
        // never retired one is the root it always had.
        if !self.spent.is_empty() {
            fields.push(b"spent");
            fields.push(&self.spent_digest);
        }
        hash_fields_bytes(&fields)
    }
}

/// The split of a fact's usage fee: `(first prover, burned)`.
#[must_use]
pub const fn fact_usage_split(fee: u64) -> (u64, u64) {
    let prover = fee.saturating_mul(FACT_PROVER_SHARE_BPS) / 10_000;
    (prover, fee - prover)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_tick_alone_is_no_external_intake() {
        let mut registries = SettlementRegistries::new();
        assert!(!registries.has_external_intake());
        registries.on_block_end(5);
        assert!(!registries.has_external_intake());
        assert_eq!(registries.external_intake.registry.height(), 5);
    }

    #[test]
    fn the_root_is_a_pure_function_of_the_registries() {
        let mut a = SettlementRegistries::new();
        let mut b = SettlementRegistries::new();
        a.on_block_end(3);
        b.on_block_end(3);
        assert_eq!(a.root(), b.root());
        b.on_block_end(4);
        assert_ne!(a.root(), b.root());
    }

    #[test]
    fn object_layer_empty_registry_keeps_state_root() {
        let plain = SettlementRegistries::new();
        let mut with_params = SettlementRegistries::new();
        // Genesis parameters alone are not a record.
        with_params.object_layer.params.min_class_bond = 7;
        assert!(with_params.object_layer.is_empty());
        assert_eq!(plain.root(), with_params.root());
        // And an empty registry stays out of the serialization.
        let json = serde_json::to_string(&plain).unwrap();
        assert!(!json.contains("object_layer"));
    }

    #[test]
    fn an_object_layer_record_changes_the_settlement_root() {
        use crate::object_layer::ObjectLayerRegistry;
        let mut registries = SettlementRegistries::new();
        let before = registries.root();
        registries.object_layer = ObjectLayerRegistry::default().into();
        registries.object_layer.departure_seq = 0;
        registries
            .object_layer
            .home_nonces
            .insert(crate::object_layer::HomeIdentity([1; 32]), 1);
        assert_ne!(before, registries.root());
    }

    /// A table no transaction wrote to is copied by no block, whatever it
    /// holds; the block a row runs out at writes to its table alone.
    #[test]
    fn a_block_copies_only_the_settlement_tables_it_writes_to() {
        use crate::bud::registry::TombstoneKind;
        use crate::core::address::Address;
        use crate::settlement::content_facts::{deletion_fact, DeletionRecord};

        /// The names of the tables `a` and `b` do not share.
        macro_rules! written {
            ($a:expr, $b:expr; $($table:ident)*) => {
                [$((stringify!($table), $a.$table.is_shared_with(&$b.$table)),)*]
                    .into_iter()
                    .filter_map(|(name, shared)| (!shared).then_some(name))
                    .collect::<Vec<_>>()
            };
        }
        let written = |a: &SettlementRegistries, b: &SettlementRegistries| {
            written!(a, b; domains commitments sovereign proof_claims relayer relayer_policy
                app_binding shared_security quantum object_layer claimed_domain_finality delivery
                facts swaps outbox mirrors bundles domain_data)
        };
        let consensus = std::sync::Arc::new(crate::consensus::pow::PoWEngine::new(0));
        let mut chain = crate::chain::blockchain::Blockchain::new(consensus, None, 45_262, None);
        chain.produce_block(Address::zero()).unwrap();
        let deleted = DeletionRecord {
            commitment: [3; 32],
            kind: TombstoneKind::OwnerDeleted,
            epoch: 0,
        };
        let facts = &mut chain.state.settlement.facts;
        facts
            .record(deletion_fact(&deleted, 1), Address::zero(), 1, None)
            .unwrap();
        let before = chain.state.settlement.clone();
        chain.produce_block(Address::zero()).unwrap();
        let mut after = chain.state.settlement.clone();
        assert_eq!(after.facts.len(), 1);
        assert_eq!(written(&before, &after), Vec::<&str>::new());

        after.on_block_end(FACT_TTL_BLOCKS);
        assert_eq!(written(&before, &after), Vec::<&str>::new());
        after.on_block_end(1 + FACT_TTL_BLOCKS);
        assert_eq!(written(&before, &after), ["facts"]);
        assert!(after.facts.is_empty());
        assert_ne!(before.root(), after.root());
    }

    #[test]
    fn a_app_binding_registration_changes_the_settlement_root() {
        let mut registries = SettlementRegistries::new();
        let before = registries.root();
        registries
            .app_binding
            .register(7, b"app".to_vec(), [2u8; 32], 1)
            .expect("the test AppBinding row is valid");
        assert_ne!(before, registries.root());
    }

    #[test]
    fn pinned_external_committee_before_domain_registration_binds_state_root() {
        use crate::core::account::AccountState;
        use crate::cross_domain::external::ethereum::PinnedCommittee;

        let mut empty = AccountState::new();
        let empty_root = empty.state_root_body();
        assert!(!empty.settlement.has_external_intake());

        let mut pinned = AccountState::new();
        pinned
            .settlement
            .external_intake
            .pinned_ethereum_committees
            .insert(
                "ethereum-mainnet".into(),
                PinnedCommittee {
                    period: 1_024,
                    aggregate_pubkey: vec![0x33; 48],
                    next_committee_root: [0x34; 32],
                },
            );
        assert!(pinned.settlement.has_external_intake());
        assert_ne!(pinned.state_root_body(), empty_root);
    }

    #[test]
    fn ulp_domains_root_folds_active_committed_domains_and_skips_uncommitted_or_frozen() {
        use crate::aggregation::universal_light_proof::{
            ulp_domains_root, UlpDomainKind, UlpDomainSnapshot,
        };
        use crate::core::address::Address;
        use crate::crypto::facts::{AssumptionClass, CryptoFacts, ObservedScheme};
        use crate::domain::types::{
            ConsensusDomain, ConsensusKind, DomainCommitment, DomainStatus, RootScheme,
        };

        let mut registries = SettlementRegistries::new();
        assert_eq!(registries.ulp_domains_root(), None);

        let dom = ConsensusDomain {
            id: 7,
            kind: ConsensusKind::Bft,
            status: DomainStatus::Active,
            domain_chain_id: 7_007,
            operator: Some(Address::from([1u8; 32])),
            operator_bond: crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND,
            config_hash: [0xAA; 32],
            validator_set_hash: [0xBB; 32],
            finality_adapter: "tendermint-v1".into(),
            min_confirmations: 1,
            bridge_enabled: true,
            block_hash_scheme: RootScheme::Sha256,
            state_root_scheme: RootScheme::Sha256,
            tx_root_scheme: RootScheme::Sha256,
            last_committed_height: 15,
            last_committed_hash: [0x15; 32],
            pow_parameters: None,
            zk_program_allowlist: Vec::new(),
            plugin_code_hash: None,
            genesis_state_root: [0u8; 32],
        };
        registries
            .domains
            .register(dom.clone())
            .expect("register active BFT domain");
        // Without a matching DomainCommitment in `commitments`, `ulp_domains_root` stays `None`.
        assert_eq!(registries.ulp_domains_root(), None);

        let mut facts = CryptoFacts::new();
        facts.record(ObservedScheme::Proof(AssumptionClass::Hash));
        registries.domains.record_observed(7, &facts);

        let c10 = DomainCommitment {
            domain_id: 7,
            domain_height: 10,
            domain_block_hash: [0x10; 32],
            parent_domain_block_hash: [0x09; 32],
            state_root: [0x20; 32],
            tx_root: [0x21; 32],
            event_root: [0x22; 32],
            finality_proof_hash: [0x23; 32],
            consensus_kind: ConsensusKind::Bft,
            validator_set_hash: [0xBB; 32],
            timestamp_ms: 1_000,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        let c15 = DomainCommitment {
            domain_height: 15,
            domain_block_hash: [0x15; 32],
            parent_domain_block_hash: [0x10; 32],
            state_root: [0x30; 32],
            event_root: [0x32; 32],
            sequence: 2,
            ..c10.clone()
        };
        registries.commitments.insert(c10).expect("insert h=10");
        registries.commitments.insert(c15).expect("insert h=15");

        let expected = ulp_domains_root(&[UlpDomainSnapshot {
            domain_id: 7,
            external_chain_id: 7_007,
            kind: UlpDomainKind::TendermintBft,
            prev_height: 10,
            finalized_height: 15,
            state_root: [0x30; 32],
            event_root: [0x32; 32],
            anchor_hash: [0xBB; 32],
            security_weight: dom.operator_bond,
            pq_attested: true,
            outflow_bps: 0,
            verification_mode:
                crate::aggregation::universal_light_proof::UlpVerificationMode::HubVerified,
        }]);
        assert_eq!(registries.ulp_domains_root(), Some(expected));

        // Freezing the domain excludes it from active ULP-1 settlement roots.
        registries
            .domains
            .set_status(7, DomainStatus::Frozen)
            .expect("freeze domain");
        assert_eq!(registries.ulp_domains_root(), None);
    }

    #[test]
    fn universal_finality_certificate_derives_three_buckets_from_consensus_state() {
        use crate::consensus::universal_finality::{
            FinalityBucket, FinalityPendingReason, FinalityVerdict,
        };
        use crate::core::address::Address;
        use crate::crypto::facts::{AssumptionClass, CryptoFacts, ObservedScheme};
        use crate::domain::types::{
            ConsensusDomain, ConsensusKind, DomainCommitment, DomainStatus, RootScheme,
        };

        let mut registries = SettlementRegistries::new();
        assert_eq!(registries.finality_certificate_root(100), None);
        assert_eq!(registries.universal_finality_certificate(100), None);

        // Baseline guarantees only certify kinds whose registered adapter
        // attests the full commitment set; a bare BFT registration binds
        // nothing until a verified proof says otherwise, so the Established
        // row uses an attestation-complete kind on purpose.
        let make_domain =
            |id: u32, kind: ConsensusKind, status: DomainStatus, last_h: u64| ConsensusDomain {
                id,
                kind,
                status,
                domain_chain_id: 7_000 + u64::from(id),
                operator: Some(Address::from([1u8; 32])),
                operator_bond: crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND,
                config_hash: [0xAA; 32],
                validator_set_hash: [0xBB; 32],
                finality_adapter: "tendermint-v1".into(),
                min_confirmations: 1,
                bridge_enabled: true,
                block_hash_scheme: RootScheme::Sha256,
                state_root_scheme: RootScheme::Sha256,
                tx_root_scheme: RootScheme::Sha256,
                last_committed_height: last_h,
                last_committed_hash: if last_h > 0 { [0x15; 32] } else { [0u8; 32] },
                pow_parameters: None,
                zk_program_allowlist: Vec::new(),
                plugin_code_hash: None,
                genesis_state_root: [0u8; 32],
            };

        registries
            .domains
            .register(make_domain(
                1,
                ConsensusKind::AiInference,
                DomainStatus::Active,
                15,
            ))
            .expect("register domain 1");
        let mut facts = CryptoFacts::new();
        facts.record(ObservedScheme::Proof(AssumptionClass::Hash));
        registries.domains.record_observed(1, &facts);
        registries
            .commitments
            .insert(DomainCommitment {
                domain_id: 1,
                domain_height: 15,
                domain_block_hash: [0x15; 32],
                parent_domain_block_hash: [0x14; 32],
                state_root: [0x30; 32],
                tx_root: [0x31; 32],
                event_root: [0x32; 32],
                finality_proof_hash: [0x33; 32],
                consensus_kind: ConsensusKind::AiInference,
                validator_set_hash: [0xBB; 32],
                timestamp_ms: 1_000,
                sequence: 1,
                producer: None,
                state_updates: std::collections::BTreeMap::new(),
                hub_echo: None,
                echo_opening: None,
                delivered: Vec::new(),
            })
            .expect("insert commitment for domain 1");

        registries
            .domains
            .register(make_domain(2, ConsensusKind::Bft, DomainStatus::Active, 0))
            .expect("register domain 2");

        registries
            .domains
            .register(make_domain(3, ConsensusKind::Bft, DomainStatus::Active, 0))
            .expect("register domain 3");
        registries
            .domains
            .set_status(3, DomainStatus::Frozen)
            .expect("freeze domain 3");

        let cert = registries
            .universal_finality_certificate(100)
            .expect("certificate must be built");
        assert_eq!(
            registries.finality_certificate_root(100),
            Some(cert.certificate_digest)
        );
        assert_eq!(cert.established_count, 1);
        assert_eq!(cert.pending_count, 1);
        assert_eq!(cert.refuted_count, 1);
        assert_eq!(cert.verify_integrity(), Ok(()));

        let p1 = cert.prove_domain(1).expect("proof for domain 1");
        assert_eq!(p1.bucket, FinalityBucket::Established);
        assert_eq!(p1.entry.verdict, FinalityVerdict::Established);
        assert!(p1.verify(&cert.established_root));

        let p2 = cert.prove_domain(2).expect("proof for domain 2");
        assert_eq!(p2.bucket, FinalityBucket::Pending);
        assert_eq!(
            p2.entry.verdict,
            FinalityVerdict::Pending {
                reason: FinalityPendingReason::EvidenceMissing,
            }
        );
        assert!(p2.verify(&cert.pending_root));

        let p3 = cert.prove_domain(3).expect("proof for domain 3");
        assert_eq!(p3.bucket, FinalityBucket::Refuted);
        assert_eq!(p3.entry.verdict, FinalityVerdict::Refuted { code: 1 });
        assert!(p3.verify(&cert.refuted_root));
    }

    #[test]
    fn a_domain_silent_past_the_trust_period_stops_carrying_value() {
        use crate::consensus::universal_finality::{
            FinalityBucket, FinalityPendingReason, FinalityVerdict, FINALITY_TRUST_PERIOD_BLOCKS,
        };
        use crate::core::address::Address;
        use crate::crypto::facts::{AssumptionClass, CryptoFacts, ObservedScheme};
        use crate::domain::types::{
            ConsensusDomain, ConsensusKind, DomainCommitment, DomainStatus, RootScheme,
        };
        use crate::settlement::finality_gate::{
            enforce_domain_not_refuted, ValueGate, ValueGateRefusal,
        };

        let accepted_at: u64 = 1_000;
        let mut registries = SettlementRegistries::new();
        registries
            .domains
            .register(ConsensusDomain {
                id: 9,
                kind: ConsensusKind::AiInference,
                status: DomainStatus::Active,
                domain_chain_id: 7_009,
                operator: Some(Address::from([1u8; 32])),
                operator_bond: crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND,
                config_hash: [0xAA; 32],
                validator_set_hash: [0xBB; 32],
                finality_adapter: "tendermint-v1".into(),
                min_confirmations: 1,
                bridge_enabled: true,
                block_hash_scheme: RootScheme::Sha256,
                state_root_scheme: RootScheme::Sha256,
                tx_root_scheme: RootScheme::Sha256,
                last_committed_height: 15,
                last_committed_hash: [0x15; 32],
                pow_parameters: None,
                zk_program_allowlist: Vec::new(),
                plugin_code_hash: None,
                genesis_state_root: [0u8; 32],
            })
            .expect("register domain 9");
        let mut facts = CryptoFacts::new();
        facts.record(ObservedScheme::Proof(AssumptionClass::Hash));
        registries.domains.record_observed(9, &facts);
        registries
            .commitments
            .insert_at_height(
                DomainCommitment {
                    domain_id: 9,
                    domain_height: 15,
                    domain_block_hash: [0x15; 32],
                    parent_domain_block_hash: [0x14; 32],
                    state_root: [0x30; 32],
                    tx_root: [0x31; 32],
                    event_root: [0x32; 32],
                    finality_proof_hash: [0x33; 32],
                    consensus_kind: ConsensusKind::AiInference,
                    validator_set_hash: [0xBB; 32],
                    timestamp_ms: 1_000,
                    sequence: 1,
                    producer: None,
                    state_updates: std::collections::BTreeMap::new(),
                    hub_echo: None,
                    echo_opening: None,
                    delivered: Vec::new(),
                },
                accepted_at,
            )
            .expect("accept the commitment at settlement height 1000");

        // At the bound the row still stands and the mint door is open.
        let at_bound = accepted_at + FINALITY_TRUST_PERIOD_BLOCKS;
        let fresh = registries
            .universal_finality_certificate(at_bound)
            .expect("certificate");
        let row = fresh.prove_domain(9).expect("row");
        assert_eq!(row.bucket, FinalityBucket::Established);
        assert_eq!(
            enforce_domain_not_refuted(&registries, at_bound, ValueGate::BridgeMint, 9),
            Ok(())
        );

        // One block later the domain has been silent past its trust period:
        // the row falls back to evidence-missing and moves no value.
        let stale = at_bound + 1;
        let cert = registries
            .universal_finality_certificate(stale)
            .expect("a stale domain still yields a certificate");
        assert_eq!(cert.verify_integrity(), Ok(()));
        let row = cert.prove_domain(9).expect("row");
        assert_eq!(row.bucket, FinalityBucket::Pending);
        assert_eq!(
            row.entry.verdict,
            FinalityVerdict::Pending {
                reason: FinalityPendingReason::EvidenceMissing,
            }
        );
        assert_eq!(cert.established_count, 0);
        assert_eq!(
            enforce_domain_not_refuted(&registries, stale, ValueGate::BridgeMint, 9),
            Err(ValueGateRefusal::DomainPending {
                domain_id: 9,
                reason: FinalityPendingReason::EvidenceMissing,
            })
        );
        assert_ne!(fresh.certificate_digest, cert.certificate_digest);
    }

    #[test]
    fn the_trust_period_is_one_hour_of_settlement_slots() {
        assert_eq!(
            crate::consensus::universal_finality::FINALITY_TRUST_PERIOD_BLOCKS
                * crate::core::chain_config::SLOT_MS,
            60 * 60 * 1_000
        );
    }

    /// Any object at any height names a fact of its own, and one base fee
    /// kept it for a fact lifetime: the ledger every block walks grew without
    /// end.
    #[test]
    fn a_filling_fact_ledger_asks_a_deposit_that_comes_back_at_expiry() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        const CHAIN: u64 = 45_262;
        let prover = Address::from([1u8; 32]);
        let mut state = AccountState::new();
        state.current_block_height = 100;
        state.try_add_balance(&prover, 1_000_000_000).unwrap();
        let fact = |n: u64| {
            let mut subject = [0xAA; 32];
            subject[..8].copy_from_slice(&n.to_be_bytes());
            Fact {
                domain: 3,
                height: 5,
                kind: FactKind::Event,
                subject,
                value_hash: [2u8; 32],
                finality_ref: [6u8; 32],
                guarantee: crate::consensus::universal_finality::FinalityGuarantee::settlement_hub(
                ),
            }
        };
        let filler = Address::from([9u8; 32]);
        for n in 1..FREE_FACTS as u64 {
            let facts = &mut state.settlement.facts;
            facts.record(fact(n), filler, 100, None).unwrap();
        }
        let supply = state.total_bud_committed();
        state
            .record_priced_fact(fact(1_000_000), prover, 1, None)
            .unwrap();
        assert_eq!(state.get_balance(&prover), 1_000_000_000);
        let deposit = state.settlement.facts.row_deposit();
        assert!(deposit > 0);
        // The deposit stands beside the fee, and a refusal records nothing.
        let short = 1_000_000_000 - deposit + 1;
        let poor = state
            .record_priced_fact(fact(1_000_001), prover, short, None)
            .unwrap_err();
        assert!(poor.contains("crowded"), "{poor}");
        assert_eq!(state.settlement.facts.len(), FREE_FACTS);
        state
            .record_priced_fact(fact(1_000_001), prover, 1, None)
            .unwrap();
        assert_eq!(state.get_balance(&prover), 1_000_000_000 - deposit);
        // The same live fact again is no new row and locks nothing more, and
        // needs no money for one either.
        state
            .record_priced_fact(fact(1_000_001), prover, short, None)
            .unwrap();
        assert_eq!(state.get_balance(&prover), 1_000_000_000 - deposit);
        assert_eq!(state.total_bud_committed(), supply);
        state.advance_epoch(0, CHAIN);
        assert_eq!(state.get_balance(&prover), 1_000_000_000 - deposit);
        let later = 100 + FACT_TTL_BLOCKS;
        assert_eq!(state.settlement.facts.expire(later), FREE_FACTS + 1);
        state.current_block_height = later;
        state.advance_epoch(0, CHAIN);
        assert_eq!(state.get_balance(&prover), 1_000_000_000);
        assert_eq!(state.total_bud_committed(), supply);
    }
}
