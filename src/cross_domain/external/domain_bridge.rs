//! The seam between the permissionless external-domain registry and the
//! consensus-domain finality interface.
//!
//! `ExternalFinalityAdapter` works on opaque evidence. `DomainFinalityAdapter`
//! works on a `DomainCommitment` and feeds the global-header path. This module
//! is the narrow translation between them: evidence crosses as the existing
//! `FinalityProof::Raw` envelope, the external adapter derives an attestation,
//! and only an attestation matching the commitment can finalize the domain.
//!
//! The bridge does not approve the external domain and does not compute a
//! trust score. It only checks identity, versioned evidence, proof binding and
//! the height/root that the local commitment is about.
//!
//! WIRING: wired - `Blockchain::verify_domain_commitment_finality` constructs
//! this bridge for a `ConsensusKind::Custom` domain whose `finality_adapter`
//! is [`EXTERNAL_DOMAIN_FINALITY_ADAPTER`], rebuilding the adapter from the
//! consensus-resident intake entry (`settlement.external_intake`) and the
//! policy the
//! domain was admitted under. The registry state that feeds it and the
//! commitment path are documented in `intake.rs`.

use crate::cross_domain::external::spec::{
    AdapterId, ExternalFinalityAdapter, RawConsensusEvidence, VerificationPolicy,
};
use crate::crypto::facts::{CryptoFacts, CryptoObserver, NullObserver};
use crate::domain::finality_adapter::{
    DomainFinalityAdapter, FinalityError, FinalityProof, FinalityStatus,
};
use crate::domain::types::{ConsensusDomain, DomainCommitment};

/// The adapter name used by a consensus domain whose proof is supplied by the
/// external-domain framework. The external system's consensus kind remains in
/// its adapter descriptor; this value only selects the local translation.
pub const EXTERNAL_DOMAIN_FINALITY_ADAPTER: &str = "external-domain-finality-v1";

/// Maximum byte budget for an encoded external-evidence carrier: matches the
/// largest admitted adapter payload (`zkvm_proof::MAX_PAYLOAD_BYTES`) plus a
/// bounded 64 KiB envelope margin for metadata fields, enforced symmetrically
/// on both encoding and decoding so no proof accepted by an adapter is dropped
/// at the bridge carrier boundary and no oversized envelope is serialized.
pub const MAX_EXTERNAL_EVIDENCE_BYTES: usize =
    crate::cross_domain::external::zkvm_proof::MAX_PAYLOAD_BYTES + 64 * 1024;

/// Encodes external evidence into the existing raw finality-proof envelope.
///
/// Keeping this as a function, rather than making every caller know that the
/// bridge uses bincode, gives the wire format one place to change when proof
/// envelopes are versioned. The evidence's own `evidence_version` is still
/// checked by the adapter; bincode is only the local carrier.
///
/// # Errors
///
/// Returns an error if the evidence exceeds [`MAX_EXTERNAL_EVIDENCE_BYTES`]
/// or if the carrier cannot serialize it.
pub fn encode_external_evidence(
    evidence: &RawConsensusEvidence,
) -> Result<FinalityProof, FinalityError> {
    if evidence.payload.len() > MAX_EXTERNAL_EVIDENCE_BYTES {
        return Err(FinalityError(format!(
            "external evidence payload is {} bytes, above the {MAX_EXTERNAL_EVIDENCE_BYTES} carrier limit",
            evidence.payload.len()
        )));
    }
    let payload = bincode::serialize(evidence)
        .map_err(|error| FinalityError(format!("external evidence cannot be encoded: {error}")))?;
    if payload.len() > MAX_EXTERNAL_EVIDENCE_BYTES {
        return Err(FinalityError(format!(
            "encoded external evidence carrier is {} bytes, above the {MAX_EXTERNAL_EVIDENCE_BYTES} carrier limit",
            payload.len()
        )));
    }
    Ok(FinalityProof::Raw(payload))
}

/// Decodes the local carrier. It does not validate the evidence: only the
/// bound adapter may interpret its payload or decide whether it is final.
///
/// # Errors
///
/// Returns an error for a non-raw proof or a malformed carrier.
pub fn decode_external_evidence(
    proof: &FinalityProof,
) -> Result<RawConsensusEvidence, FinalityError> {
    let FinalityProof::Raw(payload) = proof else {
        return Err(FinalityError(
            "external-domain finality requires a raw evidence envelope".to_string(),
        ));
    };
    // The carrier is peer-supplied: bound both its bytes and every advertised
    // collection count before a Serde visitor can reserve attacker-declared
    // capacity. The shared decoder preserves the fixint wire encoding.
    crate::network::bounded_bincode::decode_bounded_bincode(payload, MAX_EXTERNAL_EVIDENCE_BYTES)
        .map_err(|error| FinalityError(format!("external evidence carrier is malformed: {error}")))
}

/// A consensus-facing adapter backed by one permissionless external adapter.
///
/// The trait object is captured at construction, so a caller cannot register
/// one adapter and silently swap another at verification time. A node that
/// wants to serve another external network constructs another bridge and
/// registers another local domain.
pub struct ExternalDomainFinalityBridge {
    adapter: Box<dyn ExternalFinalityAdapter>,
    adapter_id: AdapterId,
    policy: VerificationPolicy,
}

impl ExternalDomainFinalityBridge {
    /// Convenience: kept for adapter registration. The descriptor is captured
    /// once so every later proof is checked against the same adapter identity.
    #[must_use]
    pub fn new(adapter: Box<dyn ExternalFinalityAdapter>, policy: VerificationPolicy) -> Self {
        let adapter_id = adapter.descriptor().id;
        Self {
            adapter,
            adapter_id,
            policy,
        }
    }

    /// WIRING: the registration path displays the adapter identity before it
    /// submits the bridge to a consensus-domain registry.
    #[must_use]
    pub fn adapter_id(&self) -> AdapterId {
        self.adapter_id
    }
}

impl DomainFinalityAdapter for ExternalDomainFinalityBridge {
    fn adapter_name(&self) -> &'static str {
        EXTERNAL_DOMAIN_FINALITY_ADAPTER
    }

    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        self.verify_finality_observed_in(registry, domain, commitment, proof, &mut NullObserver)
    }

    fn verify_finality_observed_in(
        &self,
        _registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
        observer: &mut dyn CryptoObserver,
    ) -> Result<FinalityStatus, FinalityError> {
        if domain.id != commitment.domain_id {
            return Ok(FinalityStatus::Rejected(format!(
                "commitment domain {} does not match local domain {}",
                commitment.domain_id, domain.id
            )));
        }
        if !domain.is_active() {
            return Ok(FinalityStatus::Rejected(format!(
                "domain {} is not active",
                domain.id
            )));
        }
        if domain.finality_adapter != EXTERNAL_DOMAIN_FINALITY_ADAPTER {
            return Ok(FinalityStatus::Rejected(format!(
                "domain {} is not bound to the external-domain finality adapter",
                domain.id
            )));
        }
        // The pin and family gates read only adapter-owned data, so they run
        // before the peer-supplied carrier is decoded: an adapter with no
        // anchor could never accept any carrier, and parsing hostile bytes for
        // it is cost paid for nothing.
        let descriptor = self.adapter.descriptor();
        let anchor_pinned = self.adapter.has_pinned_trust_anchor();
        let known_family =
            crate::domain::finality_proof_model::ExternalVerifierFamily::from_consensus_kind(
                &descriptor.consensus_kind,
            );
        if let Some(family) = known_family {
            let checked: Result<(), crate::domain::finality_proof_model::ExternalShapeError> =
                family.verify_descriptor(&descriptor, anchor_pinned);
            if let Err(err) = checked {
                return Ok(FinalityStatus::Rejected(format!(
                    "external family profile refused: {err}"
                )));
            }
        } else if !anchor_pinned {
            return Ok(FinalityStatus::Rejected(
                "external adapter has no pinned trust anchor".to_string(),
            ));
        }
        // The trust model is the adapter's own declaration too: refused
        // before a single peer-supplied byte is decoded.
        if known_family.is_none()
            && matches!(
                descriptor.trust_model,
                crate::cross_domain::external::spec::TrustModel::TrustedParty
            )
        {
            return Ok(FinalityStatus::Rejected(
                "external adapter declares TrustModel::TrustedParty, which cannot finalize a domain commitment"
                    .to_string(),
            ));
        }
        // The commitment-only refusals read nothing the peer's carrier
        // holds, so they too run before it is decoded.
        // The remaining free fields: no external evidence carries
        // them, so a commitment that claims them is claiming data nobody
        // looked at. `parent_domain_block_hash` is the exception - it is
        // chain-linked to the previous ATTACHED hash at the blockchain seam
        // (blockchain.rs), and `sequence` keys the registry rather than
        // attesting anything.
        if commitment.validator_set_hash != [0u8; 32]
            || commitment.timestamp_ms != 0
            || commitment.producer.is_some()
            || !commitment.state_updates.is_empty()
        {
            return Ok(FinalityStatus::Rejected(
                "the commitment claims validator set, timestamp, producer or state updates \
                 that no external evidence attests"
                    .to_string(),
            ));
        }

        // The commitment hash is checked here as well as by the surrounding
        // blockchain path. Keeping this invariant at the translation seam
        // prevents a future direct caller from finalizing with a proof whose
        // bytes were not the ones the commitment recorded.
        let proof_hash = crate::domain::hash_finality_proof(proof)?;
        if proof_hash != commitment.finality_proof_hash {
            return Ok(FinalityStatus::Rejected(
                "external finality proof hash does not match the commitment".to_string(),
            ));
        }
        let evidence = decode_external_evidence(proof)?;
        let mut seen = CryptoFacts::new();
        let attestation = self
            .adapter
            .verify_observed(&evidence, &self.policy, &mut seen)
            .map_err(|error| {
                FinalityError(format!("external adapter refused evidence: {error}"))
            })?;

        let shape_checked: Result<
            crate::domain::finality_proof_model::FinalityProofShape,
            crate::domain::finality_proof_model::ExternalShapeError,
        > = crate::domain::finality_proof_model::FinalityProofShape::from_external_attestation(
            &descriptor,
            &attestation,
        );
        let shape = match shape_checked {
            Ok(shape) => shape,
            Err(err) => {
                return Ok(FinalityStatus::Rejected(format!(
                    "external finality proof shape refused: {err}"
                )));
            }
        };

        // The policy's `require_slashable` is enforced at
        // the BRIDGE, for every adapter - not only the one adapter that
        // happened to check it. The rule itself is the policy's
        // (`VerificationPolicy::admits_backing`), the same text the registry's
        // intake door reads, so the two doors cannot drift apart on what
        // counts as slashable: a signature set with an explicit local
        // confiscation claim, and nothing else.
        if let Err(err) = self.policy.admits_backing(&attestation.security) {
            return Ok(FinalityStatus::Rejected(format!(
                "the bridge refused the attestation's backing: {err}"
            )));
        }
        if attestation.adapter != self.adapter_id || evidence.adapter != self.adapter_id {
            return Ok(FinalityStatus::Rejected(
                "the evidence and attestation do not name the bridge's adapter".to_string(),
            ));
        }
        let evidence_domain = crate::cross_domain::external::spec::DomainKey::from_parts(
            &evidence.adapter,
            &evidence.network,
        );
        if attestation.domain != evidence_domain {
            return Ok(FinalityStatus::Rejected(
                "the attestation belongs to a different external network".to_string(),
            ));
        }
        if attestation.evidence_digest != evidence.digest() {
            return Ok(FinalityStatus::Rejected(
                "the attestation is not derived from the submitted evidence".to_string(),
            ));
        }
        if attestation.height != commitment.domain_height {
            return Ok(FinalityStatus::Rejected(format!(
                "external height {} does not match local commitment height {}",
                attestation.height, commitment.domain_height
            )));
        }
        if attestation.state_root != commitment.state_root {
            return Ok(FinalityStatus::Rejected(
                "external state root does not match local commitment state root".to_string(),
            ));
        }
        // Every binding-critical field is ATTESTED or
        // EMPTY, and its bit in `shape.binds` agrees with the presence of the
        // attested sub-root. Before this, one valid evidence for
        // (height, state_root) could carry any block hash, event root and
        // transaction root - the later checks that rely on those fields rested
        // on unattested data.
        for (name, flag, committed, attested) in [
            (
                "domain_block_hash",
                crate::domain::finality_proof_model::BINDS_BLOCK_HASH,
                commitment.domain_block_hash,
                attestation.attested_block_hash,
            ),
            (
                "event_root",
                crate::domain::finality_proof_model::BINDS_EVENT_ROOT,
                commitment.event_root,
                attestation.attested_event_root,
            ),
            (
                "tx_root",
                crate::domain::finality_proof_model::BINDS_TX_ROOT,
                commitment.tx_root,
                attestation.attested_tx_root,
            ),
        ] {
            match attested {
                Some(value) if value == committed && (shape.binds & flag) != 0 => {}
                Some(_) => {
                    return Ok(FinalityStatus::Rejected(format!(
                        "external attestation does not bind the commitment's {name}"
                    )));
                }
                None if committed == [0u8; 32] && (shape.binds & flag) == 0 => {}
                None => {
                    return Ok(FinalityStatus::Rejected(format!(
                        "the adapter attests no {name}; the commitment must not claim one"
                    )));
                }
            }
        }
        // Only a commitment that finalizes reports what the adapter checked.
        for row in seen.observed() {
            for _ in 0..row.count {
                observer.observe(row.scheme);
            }
        }
        Ok(FinalityStatus::Finalized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::address::Address;
    use crate::cross_domain::external::spec::{
        AdapterDescriptor, FinalityAttestation, FinalityKind, ProofSystem, SecurityBacking,
        TimeUnit, TrustModel,
    };
    use crate::domain::types::{ConsensusKind, DomainStatus, RootScheme};

    struct FixtureAdapter {
        descriptor: AdapterDescriptor,
        evidence: RawConsensusEvidence,
        wrong_domain: bool,
    }

    impl ExternalFinalityAdapter for FixtureAdapter {
        fn descriptor(&self) -> AdapterDescriptor {
            self.descriptor.clone()
        }

        fn has_pinned_trust_anchor(&self) -> bool {
            true
        }

        fn verify(
            &self,
            evidence: &RawConsensusEvidence,
            _policy: &VerificationPolicy,
        ) -> Result<FinalityAttestation, crate::cross_domain::external::spec::AdapterError>
        {
            if evidence != &self.evidence {
                return Err(
                    crate::cross_domain::external::spec::AdapterError::Malformed {
                        offset: 0,
                        reason: "fixture mismatch".to_string(),
                    },
                );
            }
            Ok(FinalityAttestation {
                adapter: self.descriptor.id,
                domain: crate::cross_domain::external::spec::DomainKey::from_parts(
                    &self.descriptor.id,
                    if self.wrong_domain {
                        "another-network"
                    } else {
                        &evidence.network
                    },
                ),
                height: evidence.declared_height,
                state_root: evidence.declared_root,
                // The fixture attests exactly what its commitment claims
                // ( binding).
                attested_block_hash: Some([5; 32]),
                attested_event_root: Some([1; 32]),
                attested_tx_root: Some([2; 32]),
                finalized_at: evidence.declared_height,
                time_unit: TimeUnit::Height,
                // An unslashable signature set ( fixture): the
                // slashable-only policy must refuse it.
                security: SecurityBacking::SignatureSet {
                    scheme: crate::crypto::facts::ObservedScheme::Scheme(
                        crate::crypto::scheme::SchemeId::BLS12381_MINSIG,
                    ),
                    signers: 3,
                    required: 2,
                    total_weight: 3,
                    slashable: false,
                },
                evidence_digest: evidence.digest(),
                adapter_version: self.descriptor.adapter_version,
                evidence_version: evidence.evidence_version,
            })
        }

        fn fault_probes(&self) -> Vec<crate::cross_domain::external::selftest::FaultProbe> {
            Vec::new()
        }
    }

    /// Deliberately omits `has_pinned_trust_anchor`: the trait default must not
    /// let a third-party adapter claim an anchor it never declared.
    struct ImplicitAnchorAdapter(FixtureAdapter);

    impl ExternalFinalityAdapter for ImplicitAnchorAdapter {
        fn descriptor(&self) -> AdapterDescriptor {
            self.0.descriptor()
        }

        fn verify(
            &self,
            evidence: &RawConsensusEvidence,
            policy: &VerificationPolicy,
        ) -> Result<FinalityAttestation, crate::cross_domain::external::spec::AdapterError>
        {
            self.0.verify(evidence, policy)
        }

        fn fault_probes(&self) -> Vec<crate::cross_domain::external::selftest::FaultProbe> {
            self.0.fault_probes()
        }
    }

    fn fixture() -> (FixtureAdapter, ConsensusDomain, DomainCommitment) {
        let descriptor = AdapterDescriptor {
            id: AdapterId::from_name("fixture-net"),
            name: "fixture-net".to_string(),
            adapter_version: 1,
            accepted_evidence_versions: vec![1],
            consensus_kind: "fixture-consensus".to_string(),
            finality_kind: FinalityKind::ProtocolFinality,
            required_depth: 0,
            time_unit: TimeUnit::Height,
            trust_model: TrustModel::HonestMajority { set_size: 3 },
        };
        let evidence = RawConsensusEvidence {
            adapter: descriptor.id,
            evidence_version: 1,
            network: "fixture".to_string(),
            payload: vec![1, 2, 3],
            declared_height: 7,
            declared_root: [8; 32],
            submitter: Address::from([3; 32]),
        };
        let domain = ConsensusDomain {
            id: 7,
            kind: ConsensusKind::Custom("fixture-consensus".to_string()),
            status: DomainStatus::Active,
            domain_chain_id: 77,
            operator: Some(Address::from([4; 32])),
            operator_bond: 1_000_000,
            config_hash: [0; 32],
            validator_set_hash: [0; 32],
            finality_adapter: EXTERNAL_DOMAIN_FINALITY_ADAPTER.to_string(),
            min_confirmations: 1,
            bridge_enabled: true,
            block_hash_scheme: RootScheme::Sha256,
            state_root_scheme: RootScheme::Sha256,
            tx_root_scheme: RootScheme::Sha256,
            last_committed_height: 6,
            last_committed_hash: [6; 32],
            pow_parameters: None,
            zk_program_allowlist: Vec::new(),
            plugin_code_hash: None,
            genesis_state_root: [0; 32],
        };
        let commitment = DomainCommitment {
            domain_id: 7,
            domain_height: 7,
            domain_block_hash: [5; 32],
            parent_domain_block_hash: [4; 32],
            state_root: [8; 32],
            tx_root: [2; 32],
            event_root: [1; 32],
            finality_proof_hash: [0; 32],
            consensus_kind: domain.kind.clone(),
            validator_set_hash: [0; 32],
            timestamp_ms: 0,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        (
            FixtureAdapter {
                descriptor,
                evidence,
                wrong_domain: false,
            },
            domain,
            commitment,
        )
    }

    /// A refusal the adapter's own declarations decide comes before the
    /// peer-supplied carrier is decoded: undecodable bytes still read as
    /// that refusal, not as a decoding error.
    fn assert_refused_before_carrier_decode(
        adapter: Box<dyn ExternalFinalityAdapter>,
        expected_reason: &str,
    ) -> Result<FinalityStatus, FinalityError> {
        let (_, domain, mut commitment) = fixture();
        let proof = FinalityProof::Raw(vec![0xde, 0xad, 0xbe, 0xef]);
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let bridge = ExternalDomainFinalityBridge::new(adapter, VerificationPolicy::proven(100));
        let result = bridge.verify_finality(&domain, &commitment, &proof);
        assert!(
            matches!(&result, Ok(FinalityStatus::Rejected(reason)) if reason.contains(expected_reason)),
            "a declaration-only refusal must precede carrier decoding: {result:?}"
        );
        result
    }

    #[test]
    fn an_unpinned_custom_adapter_is_refused_before_carrier_decode() {
        let (adapter, _, _) = fixture();
        let result = assert_refused_before_carrier_decode(
            Box::new(ImplicitAnchorAdapter(adapter)),
            "no pinned trust anchor",
        );
        assert!(matches!(result, Ok(FinalityStatus::Rejected(_))));
    }

    #[test]
    fn a_trusted_party_adapter_is_refused_before_carrier_decode() {
        let (mut adapter, _, _) = fixture();
        adapter.descriptor.trust_model = TrustModel::TrustedParty;
        let result =
            assert_refused_before_carrier_decode(Box::new(adapter), "TrustModel::TrustedParty");
        assert!(matches!(result, Ok(FinalityStatus::Rejected(_))));
    }

    #[test]
    fn commitment_only_refusals_come_before_carrier_decode() {
        let garbage = FinalityProof::Raw(vec![0xde, 0xad, 0xbe, 0xef]);
        let (adapter, domain, mut commitment) = fixture();
        let bridge =
            ExternalDomainFinalityBridge::new(Box::new(adapter), VerificationPolicy::proven(100));
        // A proof whose hash the commitment did not record.
        commitment.finality_proof_hash = [0x77; 32];
        let result = bridge.verify_finality(&domain, &commitment, &garbage);
        assert!(
            matches!(&result, Ok(FinalityStatus::Rejected(reason)) if reason.contains("proof hash")),
            "{result:?}"
        );
        // A commitment claiming a field no external evidence attests.
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&garbage).unwrap();
        commitment.timestamp_ms = 1;
        let result = bridge.verify_finality(&domain, &commitment, &garbage);
        assert!(
            matches!(&result, Ok(FinalityStatus::Rejected(reason)) if reason.contains("no external evidence attests")),
            "{result:?}"
        );
    }

    #[test]
    fn raw_carrier_round_trips_without_adapter_interpretation() {
        let (adapter, _, _) = fixture();
        let proof = encode_external_evidence(&adapter.evidence).expect("encode");
        let decoded = decode_external_evidence(&proof).expect("decode");
        assert_eq!(decoded, adapter.evidence);
    }

    #[test]
    fn evidence_from_one_network_cannot_finalize_another_network() {
        let (mut adapter, domain, mut commitment) = fixture();
        let proof = encode_external_evidence(&adapter.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        adapter.wrong_domain = true;
        let bridge =
            ExternalDomainFinalityBridge::new(Box::new(adapter), VerificationPolicy::proven(100));
        assert!(matches!(
            bridge.verify_finality(&domain, &commitment, &proof).unwrap(),
            FinalityStatus::Rejected(message) if message.contains("different external network")
        ));
    }

    #[test]
    fn bridge_requires_the_commitment_to_bind_the_same_proof_bytes() {
        let (adapter, domain, mut commitment) = fixture();
        let proof = encode_external_evidence(&adapter.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let bridge =
            ExternalDomainFinalityBridge::new(Box::new(adapter), VerificationPolicy::proven(100));
        assert_eq!(
            bridge
                .verify_finality(&domain, &commitment, &proof)
                .unwrap(),
            FinalityStatus::Finalized
        );
        // Bytes the commitment does not bind are refused before any adapter
        // reads them.
        let wrong = FinalityProof::Raw(vec![0; 3]);
        assert!(matches!(
            bridge.verify_finality(&domain, &commitment, &wrong),
            Ok(FinalityStatus::Rejected(message)) if message.contains("does not match the commitment")
        ));
    }

    /// A valid evidence cannot carry a free block hash,
    /// event root or transaction root - the fields are attested or empty.
    #[test]
    fn unattested_commitment_fields_are_refused() {
        type Mutation = fn(&mut DomainCommitment);
        let rows: [(&str, Mutation); 3] = [
            ("domain_block_hash", |c| c.domain_block_hash = [9; 32]),
            ("event_root", |c| c.event_root = [9; 32]),
            ("tx_root", |c| c.tx_root = [9; 32]),
        ];
        for (name, mutate) in rows {
            let (adapter, domain, mut commitment) = fixture();
            let proof = encode_external_evidence(&adapter.evidence).expect("encode");
            commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
            mutate(&mut commitment);
            let bridge = ExternalDomainFinalityBridge::new(
                Box::new(adapter),
                VerificationPolicy::proven(100),
            );
            let status = bridge
                .verify_finality(&domain, &commitment, &proof)
                .unwrap();
            assert!(
                matches!(status, FinalityStatus::Rejected(_)),
                "{name} was accepted unattested"
            );
        }
    }

    /// The bridge enforces `require_slashable` for every
    /// adapter - the fixture's backing is an unslashable signature set and
    /// must be refused under such a policy.
    #[test]
    fn require_slashable_is_enforced_at_the_bridge() {
        let (adapter, domain, mut commitment) = fixture();
        let proof = encode_external_evidence(&adapter.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let mut policy = VerificationPolicy::proven(100);
        policy.require_slashable = true;
        let bridge = ExternalDomainFinalityBridge::new(Box::new(adapter), policy);
        let status = bridge
            .verify_finality(&domain, &commitment, &proof)
            .unwrap();
        assert!(
            matches!(status, FinalityStatus::Rejected(_)),
            "an unslashable set passed a slashable-only policy"
        );
        empty_security_backing_is_rejected_even_without_slashable_policy();
        degenerate_signature_work_or_authority_backing_is_rejected();
        attestation_time_unit_drift_from_descriptor_is_rejected();
        builtin_consensus_family_descriptor_downgrade_is_rejected();
    }

    #[test]
    fn inactive_or_mismatched_domain_is_rejected_at_bridge() {
        let (adapter, mut domain, mut commitment) = fixture();
        let proof = encode_external_evidence(&adapter.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let bridge =
            ExternalDomainFinalityBridge::new(Box::new(adapter), VerificationPolicy::proven(100));

        domain.status = DomainStatus::Frozen;
        let frozen_status = bridge
            .verify_finality(&domain, &commitment, &proof)
            .unwrap();
        assert!(matches!(frozen_status, FinalityStatus::Rejected(_)));

        domain.status = DomainStatus::Active;
        commitment.domain_id = domain.id.saturating_add(1);
        let wrong_id = bridge
            .verify_finality(&domain, &commitment, &proof)
            .unwrap();
        assert!(matches!(wrong_id, FinalityStatus::Rejected(_)));
    }

    #[test]
    fn carrier_cap_covers_zkvm_payload_ceiling_and_rejects_oversize_symmetrically() {
        use crate::cross_domain::external::zkvm_proof::MAX_PAYLOAD_BYTES;

        const {
            assert!(MAX_EXTERNAL_EVIDENCE_BYTES > MAX_PAYLOAD_BYTES);
        };
        let (mut adapter, _domain, _commitment) = fixture();
        // A full-size zkVM-class payload inside MAX_PAYLOAD_BYTES round-trips cleanly.
        adapter.evidence.payload = vec![0x5Au8; MAX_PAYLOAD_BYTES];
        let encoded =
            encode_external_evidence(&adapter.evidence).expect("zkVM-sized evidence fits");
        let decoded = decode_external_evidence(&encoded).expect("round-trips");
        assert_eq!(decoded.payload.len(), MAX_PAYLOAD_BYTES);

        // Exceeding MAX_EXTERNAL_EVIDENCE_BYTES fails on BOTH encode and decode.
        adapter.evidence.payload = vec![0xA5u8; MAX_EXTERNAL_EVIDENCE_BYTES];
        assert!(encode_external_evidence(&adapter.evidence).is_err());
        let oversized_wire = FinalityProof::Raw(vec![0u8; MAX_EXTERNAL_EVIDENCE_BYTES + 1]);
        assert!(decode_external_evidence(&oversized_wire).is_err());
    }

    struct CustomBackingAdapter {
        descriptor: AdapterDescriptor,
        evidence: RawConsensusEvidence,
        security: SecurityBacking,
        attestation_time_unit: TimeUnit,
    }

    impl ExternalFinalityAdapter for CustomBackingAdapter {
        fn descriptor(&self) -> AdapterDescriptor {
            self.descriptor.clone()
        }

        fn has_pinned_trust_anchor(&self) -> bool {
            true
        }

        fn verify(
            &self,
            evidence: &RawConsensusEvidence,
            _policy: &VerificationPolicy,
        ) -> Result<FinalityAttestation, crate::cross_domain::external::spec::AdapterError>
        {
            if evidence != &self.evidence {
                return Err(
                    crate::cross_domain::external::spec::AdapterError::Malformed {
                        offset: 0,
                        reason: "custom fixture mismatch".to_string(),
                    },
                );
            }
            Ok(FinalityAttestation {
                adapter: self.descriptor.id,
                domain: crate::cross_domain::external::spec::DomainKey::from_parts(
                    &self.descriptor.id,
                    &evidence.network,
                ),
                height: evidence.declared_height,
                state_root: evidence.declared_root,
                attested_block_hash: Some([5; 32]),
                attested_event_root: Some([1; 32]),
                attested_tx_root: Some([2; 32]),
                finalized_at: evidence.declared_height,
                time_unit: self.attestation_time_unit,
                security: self.security,
                evidence_digest: evidence.digest(),
                adapter_version: self.descriptor.adapter_version,
                evidence_version: evidence.evidence_version,
            })
        }

        fn fault_probes(&self) -> Vec<crate::cross_domain::external::selftest::FaultProbe> {
            Vec::new()
        }
    }

    #[test]
    fn work_backing_does_not_satisfy_a_slashable_policy() {
        let (mut base, domain, mut commitment) = fixture();
        base.descriptor.finality_kind = FinalityKind::Probabilistic;
        let proof = encode_external_evidence(&base.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let adapter = CustomBackingAdapter {
            descriptor: base.descriptor,
            evidence: base.evidence,
            security: SecurityBacking::Work { difficulty_bits: 1 },
            attestation_time_unit: TimeUnit::Height,
        };
        let mut policy = VerificationPolicy::proven(100);
        policy.require_slashable = true;
        let bridge = ExternalDomainFinalityBridge::new(Box::new(adapter), policy);
        let status = bridge
            .verify_finality(&domain, &commitment, &proof)
            .unwrap();
        assert!(
            matches!(
                status,
                FinalityStatus::Rejected(ref message) if message.contains("slashable")
            ),
            "proof-of-work backing must not satisfy a slashable-only policy: {status:?}"
        );
    }

    #[test]
    fn validity_backing_does_not_satisfy_a_slashable_policy() {
        let (mut base, domain, mut commitment) = fixture();
        base.descriptor.finality_kind = FinalityKind::Proven;
        let proof = encode_external_evidence(&base.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let adapter = CustomBackingAdapter {
            descriptor: base.descriptor,
            evidence: base.evidence,
            security: SecurityBacking::Zk {
                system: ProofSystem::BudlumZkVm,
                public_inputs_digest: [0; 32],
            },
            attestation_time_unit: TimeUnit::Height,
        };
        let mut policy = VerificationPolicy::proven(100);
        policy.require_slashable = true;
        let bridge = ExternalDomainFinalityBridge::new(Box::new(adapter), policy);
        let status = bridge
            .verify_finality(&domain, &commitment, &proof)
            .unwrap();
        assert!(
            matches!(
                status,
                FinalityStatus::Rejected(ref message) if message.contains("slashable")
            ),
            "validity-proof backing must not satisfy a slashable-only policy: {status:?}"
        );
    }

    fn empty_security_backing_is_rejected_even_without_slashable_policy() {
        let (base, domain, mut commitment) = fixture();
        let proof = encode_external_evidence(&base.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let adapter = CustomBackingAdapter {
            descriptor: base.descriptor,
            evidence: base.evidence,
            security: SecurityBacking::None,
            attestation_time_unit: TimeUnit::Height,
        };
        let mut policy = VerificationPolicy::proven(100);
        policy.require_slashable = false;
        let bridge = ExternalDomainFinalityBridge::new(Box::new(adapter), policy);
        let status = bridge
            .verify_finality(&domain, &commitment, &proof)
            .unwrap();
        assert!(
            matches!(
                status,
                FinalityStatus::Rejected(ref message) if message.contains("security backing")
            ),
            "SecurityBacking::None must never finalize a domain commitment: {status:?}"
        );
    }

    fn degenerate_signature_work_or_authority_backing_is_rejected() {
        let scheme = crate::crypto::facts::ObservedScheme::Scheme(
            crate::crypto::scheme::SchemeId::BLS12381_MINSIG,
        );
        let bad_backings = [
            SecurityBacking::SignatureSet {
                scheme,
                signers: 0,
                required: 0,
                total_weight: 0,
                slashable: false,
            },
            SecurityBacking::SignatureSet {
                scheme,
                signers: 1,
                required: 2,
                total_weight: 10,
                slashable: true,
            },
            SecurityBacking::Work { difficulty_bits: 0 },
            SecurityBacking::Authority { count: 0 },
        ];
        for bad in bad_backings {
            let (base, domain, mut commitment) = fixture();
            let proof = encode_external_evidence(&base.evidence).expect("encode");
            commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
            let adapter = CustomBackingAdapter {
                descriptor: base.descriptor,
                evidence: base.evidence,
                security: bad,
                attestation_time_unit: TimeUnit::Height,
            };
            let mut policy = VerificationPolicy::proven(100);
            policy.require_slashable = false;
            let bridge = ExternalDomainFinalityBridge::new(Box::new(adapter), policy);
            let status = bridge
                .verify_finality(&domain, &commitment, &proof)
                .unwrap();
            assert!(
                matches!(
                    status,
                    FinalityStatus::Rejected(ref message) if message.contains("finality proof shape")
                ),
                "degenerate backing {bad:?} must be rejected: {status:?}"
            );
        }
    }

    fn attestation_time_unit_drift_from_descriptor_is_rejected() {
        let (mut base, domain, mut commitment) = fixture();
        base.descriptor.time_unit = TimeUnit::Slot;
        let proof = encode_external_evidence(&base.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let adapter = CustomBackingAdapter {
            descriptor: base.descriptor,
            evidence: base.evidence,
            security: SecurityBacking::Authority { count: 3 },
            attestation_time_unit: TimeUnit::UnixSeconds,
        };
        let mut policy = VerificationPolicy::proven(100);
        policy.require_slashable = false;
        let bridge = ExternalDomainFinalityBridge::new(Box::new(adapter), policy);
        let status = bridge
            .verify_finality(&domain, &commitment, &proof)
            .unwrap();
        assert!(
            matches!(
                status,
                FinalityStatus::Rejected(ref message) if message.contains("time unit")
            ),
            "mismatched attestation time unit must be rejected: {status:?}"
        );
    }

    fn builtin_consensus_family_descriptor_downgrade_is_rejected() {
        let (mut base, domain, mut commitment) = fixture();
        base.descriptor.consensus_kind = "stark-state-diff-validity-rollup".to_string();
        base.descriptor.finality_kind = FinalityKind::Probabilistic;
        base.descriptor.trust_model = TrustModel::TrustedParty;
        let proof = encode_external_evidence(&base.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let adapter = CustomBackingAdapter {
            descriptor: base.descriptor,
            evidence: base.evidence,
            security: SecurityBacking::Authority { count: 1 },
            attestation_time_unit: TimeUnit::Height,
        };
        let mut policy = VerificationPolicy::proven(100);
        policy.require_slashable = false;
        let bridge = ExternalDomainFinalityBridge::new(Box::new(adapter), policy);
        let status = bridge
            .verify_finality(&domain, &commitment, &proof)
            .unwrap();
        assert!(
            matches!(
                status,
                FinalityStatus::Rejected(ref message) if message.contains("family profile")
            ),
            "downgraded built-in family descriptor must be rejected: {status:?}"
        );
    }

    #[test]
    fn bridge_refuses_unpinned_trust_anchor_for_builtin_and_custom_families() {
        let closed_tm =
            crate::cross_domain::external::tendermint::TendermintFinalityAdapter::new_pinned(
                "mainnet",
                "cosmoshub-4",
                None,
            );
        let tm_desc = closed_tm.descriptor();
        let tm_ev = RawConsensusEvidence {
            adapter: tm_desc.id,
            evidence_version: 1,
            network: "mainnet".to_string(),
            payload: vec![1, 2, 3],
            declared_height: 7,
            declared_root: [8; 32],
            submitter: Address::from([3; 32]),
        };
        let tm_proof = encode_external_evidence(&tm_ev).expect("encode");
        let (_, mut domain, mut commitment) = fixture();
        domain.kind = ConsensusKind::Custom(tm_desc.consensus_kind);
        commitment.consensus_kind = domain.kind.clone();
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&tm_proof).unwrap();
        let tm_bridge =
            ExternalDomainFinalityBridge::new(Box::new(closed_tm), VerificationPolicy::proven(100));
        let tm_status = tm_bridge
            .verify_finality(&domain, &commitment, &tm_proof)
            .expect("verify");
        assert!(
            matches!(
                tm_status,
                FinalityStatus::Rejected(ref message) if message.contains("requires a pinned trust anchor")
            ),
            "unpinned built-in adapter must be rejected with MissingTrustAnchor: {tm_status:?}"
        );
    }

    #[test]
    fn unpinned_adapter_is_refused_before_the_carrier_is_decoded() {
        let closed_tm =
            crate::cross_domain::external::tendermint::TendermintFinalityAdapter::new_pinned(
                "mainnet",
                "cosmoshub-4",
                None,
            );
        let tm_desc = closed_tm.descriptor();
        let (_, mut domain, mut commitment) = fixture();
        domain.kind = ConsensusKind::Custom(tm_desc.consensus_kind);
        commitment.consensus_kind = domain.kind.clone();
        // A carrier that cannot be decoded: reading it would surface a
        // malformed-carrier error instead of the missing pin.
        let garbage = FinalityProof::Raw(vec![0xde, 0xad, 0xbe, 0xef]);
        let bridge =
            ExternalDomainFinalityBridge::new(Box::new(closed_tm), VerificationPolicy::proven(100));
        let status = bridge
            .verify_finality(&domain, &commitment, &garbage)
            .expect("the pin refusal is a status, not a carrier decode error");
        assert!(
            matches!(
                status,
                FinalityStatus::Rejected(ref message) if message.contains("pinned trust anchor")
            ),
            "an unpinned built-in adapter must be refused for the missing pin: {status:?}"
        );

        let (adapter, domain, commitment) = fixture();
        let bridge = ExternalDomainFinalityBridge::new(
            Box::new(ImplicitAnchorAdapter(adapter)),
            VerificationPolicy::proven(100),
        );
        let status = bridge
            .verify_finality(&domain, &commitment, &garbage)
            .expect("the pin refusal is a status, not a carrier decode error");
        assert!(
            matches!(
                status,
                FinalityStatus::Rejected(ref message) if message.contains("no pinned trust anchor")
            ),
            "an unpinned custom adapter must be refused for the missing pin: {status:?}"
        );
    }

    #[test]
    fn anchor_contract_refuses_custom_adapter_without_declaration() {
        let (adapter, domain, mut commitment) = fixture();
        let proof = encode_external_evidence(&adapter.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let bridge = ExternalDomainFinalityBridge::new(
            Box::new(ImplicitAnchorAdapter(adapter)),
            VerificationPolicy::proven(100),
        );
        let status = bridge
            .verify_finality(&domain, &commitment, &proof)
            .expect("verify");
        assert!(
            matches!(
                status,
                FinalityStatus::Rejected(ref message) if message.contains("no pinned trust anchor")
            ),
            "an adapter that omits the anchor declaration must fail closed: {status:?}"
        );
    }

    #[test]
    fn bridge_refuses_trusted_party_and_cross_family_security_backing() {
        let (mut base, domain, mut commitment) = fixture();
        base.descriptor.trust_model = TrustModel::TrustedParty;
        let proof = encode_external_evidence(&base.evidence).expect("encode");
        commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();
        let trusted_party_adapter = CustomBackingAdapter {
            descriptor: base.descriptor,
            evidence: base.evidence,
            security: SecurityBacking::Authority { count: 1 },
            attestation_time_unit: TimeUnit::Height,
        };
        let mut policy = VerificationPolicy::proven(100);
        policy.require_slashable = false;
        let bridge = ExternalDomainFinalityBridge::new(Box::new(trusted_party_adapter), policy);
        let status = bridge
            .verify_finality(&domain, &commitment, &proof)
            .expect("verify");
        assert!(
            matches!(
                status,
                FinalityStatus::Rejected(ref message) if message.contains("TrustedParty")
            ),
            "custom TrustedParty adapter must be rejected: {status:?}"
        );

        let (mut stark_base, mut stark_domain, mut stark_commitment) = fixture();
        stark_base.descriptor.consensus_kind = "stark-state-diff-validity-rollup".to_string();
        stark_base.descriptor.finality_kind = FinalityKind::Proven;
        stark_base.descriptor.trust_model = TrustModel::Trustless;
        stark_domain.kind = ConsensusKind::Custom("stark-state-diff-validity-rollup".to_string());
        stark_commitment.consensus_kind = stark_domain.kind.clone();
        let stark_proof = encode_external_evidence(&stark_base.evidence).expect("encode");
        stark_commitment.finality_proof_hash =
            crate::domain::hash_finality_proof(&stark_proof).unwrap();
        let wrong_backing_adapter = CustomBackingAdapter {
            descriptor: stark_base.descriptor,
            evidence: stark_base.evidence,
            security: SecurityBacking::SignatureSet {
                scheme: crate::crypto::facts::ObservedScheme::Scheme(
                    crate::crypto::scheme::SchemeId::BLS12381_MINSIG,
                ),
                signers: 3,
                required: 2,
                total_weight: 3,
                slashable: true,
            },
            attestation_time_unit: TimeUnit::Height,
        };
        let mut stark_policy = VerificationPolicy::proven(100);
        stark_policy.require_slashable = false;
        let stark_bridge =
            ExternalDomainFinalityBridge::new(Box::new(wrong_backing_adapter), stark_policy);
        let stark_status = stark_bridge
            .verify_finality(&stark_domain, &stark_commitment, &stark_proof)
            .expect("verify");
        assert!(
            matches!(
                stark_status,
                FinalityStatus::Rejected(ref message) if message.contains("security backing mismatch")
            ),
            "Proven validity rollup family must refuse SignatureSet backing: {stark_status:?}"
        );
    }
}
