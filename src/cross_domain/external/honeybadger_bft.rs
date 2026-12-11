//! Disabled HoneyBadgerBFT signature profile.
//!
//! This adapter depended on a retired signature scheme. It no longer parses,
//! constructs, or verifies HoneyBadgerBFT signature evidence. Registration and
//! verification fail closed until a separately approved profile exists.

use serde::{Deserialize, Serialize};

use crate::crypto::facts::CryptoObserver;
use crate::domain::types::Hash32;

use super::selftest::{BytePatch, ExpectedRefusal, FaultProbe, RefusalKind};

use super::spec::{
    AdapterDescriptor, AdapterError, AdapterId, ExternalFinalityAdapter, FinalityAttestation,
    FinalityKind, RawConsensusEvidence, TimeUnit, TrustModel, VerificationPolicy,
};

/// Stable identifier retained only so ingress can reject the retired profile.
pub const ADAPTER_NAME: &str = "honeybadger-bft-v1";
/// Adapter implementation version.
pub const ADAPTER_VERSION: u32 = 1;
/// Evidence version formerly associated with this profile.
pub const EVIDENCE_VERSION: u32 = 1;
/// Minimum committee size formerly used by this profile.
pub const MIN_HBBFT_VALIDATORS: usize = 4;
/// Maximum committee size formerly used by this profile.
pub const MAX_HBBFT_VALIDATORS: usize = 128;
/// Payload ceiling retained for API compatibility only; no payload is decoded.
pub const MAX_HBBFT_PAYLOAD_BYTES: usize = 1_536 * 1024;

fn disabled_error() -> AdapterError {
    AdapterError::ConsensusRule {
        rule: "HoneyBadgerBFT signature profile is disabled".into(),
    }
}

/// A validator record without a signature key. The old key-bearing serialized
/// shape is not accepted by this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoneyBadgerValidator {
    /// Unique validator identity digest.
    pub validator_id: Hash32,
    /// Voting weight.
    pub weight: u64,
}

/// Governance-pinned committee metadata for a disabled adapter profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedHoneyBadgerCommittee {
    /// External network identifier.
    pub network_id: String,
    /// Non-zero genesis commitment.
    pub genesis_hash: Hash32,
    /// Validator-set epoch.
    pub committee_epoch: u64,
    /// Lowest evidence epoch accepted by the pin.
    pub min_acs_epoch: u64,
    /// Validator table.
    pub validators: Vec<HoneyBadgerValidator>,
}

impl PinnedHoneyBadgerCommittee {
    /// Always rejects because this profile has no approved signature scheme.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::ConsensusRule`] for every committee.
    pub fn validate(&self) -> Result<u128, AdapterError> {
        Err(disabled_error())
    }

    /// Digest of the non-secret committee metadata. It does not authorize use
    /// of this disabled profile.
    #[must_use]
    pub fn canonical_pin_digest(&self) -> Hash32 {
        let committee_epoch = self.committee_epoch.to_le_bytes();
        let min_acs_epoch = self.min_acs_epoch.to_le_bytes();
        let mut validator_digests = Vec::with_capacity(self.validators.len());
        for validator in &self.validators {
            let weight = validator.weight.to_le_bytes();
            validator_digests.push(crate::core::hash::hash_fields_bytes(&[
                b"BDLM_HBBFT_DISABLED_PIN_V1",
                &validator.validator_id,
                &weight,
            ]));
        }
        let mut fields: Vec<&[u8]> = Vec::with_capacity(5 + validator_digests.len());
        fields.push(b"BDLM_HBBFT_DISABLED_PIN_V1");
        fields.push(self.network_id.as_bytes());
        fields.push(&self.genesis_hash);
        fields.push(&committee_epoch);
        fields.push(&min_acs_epoch);
        fields.extend(validator_digests.iter().map(|digest| digest.as_slice()));
        crate::core::hash::hash_fields_bytes(&fields)
    }
}

/// A retired-profile equivocation envelope. Its old signature fields are not
/// part of this type, so legacy evidence cannot be verified through this API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RbcEquivocationProof {
    /// Genesis commitment of the source network.
    pub genesis_hash: Hash32,
    /// Committee epoch.
    pub committee_epoch: u64,
    /// Asynchronous common-subset epoch.
    pub acs_epoch: u64,
    /// Proposer index.
    pub proposer_index: u16,
    /// First conflicting root.
    pub first_root: Hash32,
    /// Second conflicting root.
    pub second_root: Hash32,
}

/// Always rejects equivocation evidence for this disabled profile.
///
/// # Errors
///
/// Returns [`AdapterError::ConsensusRule`] for every proof.
pub fn verify_rbc_equivocation(
    _pinned: &PinnedHoneyBadgerCommittee,
    _proof: &RbcEquivocationProof,
) -> Result<(Hash32, u64), AdapterError> {
    Err(disabled_error())
}

/// Adapter shell retained only to return a stable, explicit refusal.
pub struct HoneyBadgerBftAdapter {
    descriptor: AdapterDescriptor,
    network: String,
    pinned: Option<PinnedHoneyBadgerCommittee>,
    golden: Option<RawConsensusEvidence>,
}

impl HoneyBadgerBftAdapter {
    /// Constructs a fail-closed adapter shell.
    #[must_use]
    pub fn new(network: &str, pinned: Option<PinnedHoneyBadgerCommittee>) -> Self {
        let set_size = pinned
            .as_ref()
            .and_then(|committee| u64::try_from(committee.validators.len()).ok())
            .unwrap_or(0);
        Self {
            descriptor: AdapterDescriptor {
                id: AdapterId::from_name(ADAPTER_NAME),
                name: ADAPTER_NAME.to_string(),
                adapter_version: ADAPTER_VERSION,
                accepted_evidence_versions: vec![EVIDENCE_VERSION],
                consensus_kind: "asynchronous-common-subset-bft-disabled".to_string(),
                finality_kind: FinalityKind::ProtocolFinality,
                required_depth: 1,
                time_unit: TimeUnit::Epoch,
                trust_model: TrustModel::HonestMajority { set_size },
            },
            network: network.to_string(),
            pinned,
            golden: None,
        }
    }

    /// Attaches a golden sample for the admission harness. The sample cannot
    /// make this adapter admissible; verification still fails closed.
    #[must_use]
    pub fn with_golden(mut self, golden: RawConsensusEvidence) -> Self {
        self.golden = Some(golden);
        self
    }
}

impl ExternalFinalityAdapter for HoneyBadgerBftAdapter {
    fn descriptor(&self) -> AdapterDescriptor {
        self.descriptor.clone()
    }

    fn has_pinned_trust_anchor(&self) -> bool {
        let _ = (&self.network, &self.pinned, &self.golden);
        false
    }

    fn verify(
        &self,
        _evidence: &RawConsensusEvidence,
        _policy: &VerificationPolicy,
    ) -> Result<FinalityAttestation, AdapterError> {
        Err(disabled_error())
    }

    fn verify_observed(
        &self,
        _evidence: &RawConsensusEvidence,
        _policy: &VerificationPolicy,
        _observer: &mut dyn CryptoObserver,
    ) -> Result<FinalityAttestation, AdapterError> {
        Err(disabled_error())
    }

    /// The profile is disabled, so every probe must meet the same refusal:
    /// the consensus rule that says the profile does not verify anything.
    /// A probe that expected a parse-level refusal would claim the adapter
    /// still reads the payload, which it does not.
    fn fault_probes(&self) -> Vec<FaultProbe> {
        let refused = || ExpectedRefusal::Kind(RefusalKind::ConsensusRule);
        vec![
            FaultProbe {
                name: "refuses any HoneyBadgerBFT evidence version".into(),
                patch: BytePatch::EvidenceVersion { value: 9 },
                expect: refused(),
            },
            FaultProbe {
                name: "refuses a foreign HoneyBadgerBFT network".into(),
                patch: BytePatch::Network {
                    value: format!("{}-foreign", self.network),
                },
                expect: refused(),
            },
            FaultProbe {
                name: "refuses a declared HoneyBadgerBFT height".into(),
                patch: BytePatch::DeclaredHeight { value: u64::MAX },
                expect: refused(),
            },
            FaultProbe {
                name: "refuses a declared HoneyBadgerBFT root".into(),
                patch: BytePatch::DeclaredRoot { value: [0xFE; 32] },
                expect: refused(),
            },
            FaultProbe {
                name: "refuses an empty HoneyBadgerBFT payload".into(),
                patch: BytePatch::TruncatePayload { keep: 0 },
                expect: refused(),
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::address::Address;

    #[test]
    fn disabled_profile_cannot_be_pinned_or_verify_evidence() {
        let committee = PinnedHoneyBadgerCommittee {
            network_id: "hbbft-test".into(),
            genesis_hash: [1; 32],
            committee_epoch: 1,
            min_acs_epoch: 1,
            validators: vec![HoneyBadgerValidator {
                validator_id: [2; 32],
                weight: 1,
            }],
        };
        assert!(committee.validate().is_err());

        let adapter = HoneyBadgerBftAdapter::new("hbbft-test", Some(committee));
        assert!(!adapter.has_pinned_trust_anchor());
        let evidence = RawConsensusEvidence {
            adapter: AdapterId::from_name(ADAPTER_NAME),
            evidence_version: EVIDENCE_VERSION,
            network: "hbbft-test".into(),
            payload: Vec::new(),
            declared_height: 1,
            declared_root: [3; 32],
            submitter: Address::from([4; 32]),
        };
        assert!(adapter
            .verify(&evidence, &VerificationPolicy::strict(1))
            .is_err());
    }
}
