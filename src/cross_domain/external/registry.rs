//! The external-domain registry: permissionless registration, bond, status and
//! the intake path every attestation passes through.
//!
//! # Permissionless means permissionless
//!
//! There is no approval step in this module. Anybody may register a domain by
//! posting a bond, a descriptor and an admission report. Budlum does not decide
//! whether the domain is good; it decides whether the *evidence* is a valid
//! proof under the adapter's own declared rules. A domain whose attestations
//! keep failing simply accumulates refusals, and the refusals are visible in
//! its profile.
//!
//! The one thing that is not optional is admission: a domain that has not
//! passed its adapter's self-test never leaves [`DomainState::Registered`], so
//! nothing routes through it. That is not a quality judgement, it is a
//! precondition - an adapter that has not demonstrated its refusals has not
//! demonstrated anything.

use crate::core::address::Address;
use crate::cross_domain::external::profile::{DomainRecord, DomainState, StateEvent};
use crate::cross_domain::external::prover::{DomainEconomics, ProverBond};
use crate::cross_domain::external::selftest::AdmissionReport;
use crate::cross_domain::external::spec::{
    AdapterDescriptor, AdapterError, DomainKey, ExternalFinalityAdapter, FinalityAttestation,
    RawConsensusEvidence, SecurityBacking, VerificationPolicy,
};
use crate::cross_domain::external::versioning::VersionPolicy;
use crate::crypto::facts::CryptoFacts;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Why a registration or intake was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error("domain {0} is already registered")]
    AlreadyRegistered(String),
    #[error("domain {0} is not registered")]
    UnknownDomain(String),
    #[error("an external domain needs a non-empty network name")]
    EmptyNetwork,
    #[error("admission did not pass: golden={golden_verified} admitted={admitted} probes={passed}/{total}")]
    AdmissionFailed {
        golden_verified: bool,
        admitted: bool,
        passed: usize,
        total: usize,
    },
    #[error("the descriptor names adapter {found} but this domain is bound to {expected}")]
    DescriptorMismatch { expected: String, found: String },
    #[error("the posted bond {posted} is below the required {required}")]
    InsufficientBond { posted: u128, required: u128 },
    #[error("the domain is in state {state}, which does not serve attestations")]
    NotServing { state: String },
    #[error("the prover's bond {live} does not cover the domain's current ceiling")]
    ProverUnderbonded { live: u128 },
    #[error("the prover {0} has no bond with this domain")]
    UnknownProver(String),
    #[error("the prover {0} already holds a bond with this domain")]
    ProverAlreadyBonded(String),
    #[error("prover {found} did not carry the accepted attestation; its carrier was {expected}")]
    AttestationProverMismatch { expected: String, found: String },
    #[error("an attestation at height {height} already exists from evidence version {version}")]
    DuplicateAttestation { height: u64, version: u32 },
    #[error("the adapter refused: {0}")]
    Adapter(AdapterError),
    #[error("the version gate refused: {0}")]
    Version(AdapterError),
    #[error("the evidence {evidence} was already slashed against this prover")]
    AlreadySlashed { evidence: String },
    #[error("the admission report's digest {found} does not match the one registered {expected}")]
    AdmissionDigestMismatch { expected: String, found: String },
    #[error("admission adapter version {found} does not match the descriptor's {expected}")]
    AdmissionAdapterVersionMismatch { expected: u32, found: u32 },
    #[error("admission evidence version {version} is not in the descriptor and version policy")]
    AdmissionEvidenceVersionMismatch { version: u32 },
    #[error("the external domain's version policy is inconsistent")]
    InvalidVersionPolicy,
    #[error("the prover {0} is already leaving; its unbonding window is running")]
    UnbondAlreadyAnnounced(String),
    #[error("the prover {0} is leaving and carries no new evidence")]
    ProverLeaving(String),
    #[error("the prover {0} has not begun to leave, so there is nothing to withdraw")]
    NoUnbondPending(String),
    #[error("a bond that began to leave at epoch {began} stays slashable until epoch {matures}")]
    UnbondingWindowOpen { began: u64, matures: u64 },
    #[error("a bond cannot be withdrawn while a quorum round its prover answered is open")]
    OpenRoundBlocksExit,
    #[error("the retirement reason cannot be empty or whitespace")]
    RetireReasonEmpty,
    #[error("the retirement reason is {len} bytes; the limit is {max}")]
    RetireReasonTooLong { len: usize, max: usize },
    #[error("the readmission reason cannot be empty or whitespace")]
    ReadmitReasonEmpty,
}

/// A domain's full registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRegistration {
    pub record: DomainRecord,
    pub economics: DomainEconomics,
    pub versions: VersionPolicy,
    /// The digest of the admission report the domain was admitted under. A
    /// probe set is part of what the bond covers, so changing it is a new
    /// admission - see [`ExternalDomainRegistry::readmit`].
    pub admission_digest: [u8; 32],
    /// Attestations accepted, keyed by height and then by evidence version.
    /// Both keys, because during a fork window the same height can be
    /// attested under two versions and both are true statements about
    /// different formats.
    #[serde(with = "crate::core::map_keys")]
    pub attestations: BTreeMap<(u64, u32), FinalityAttestation>,
    /// The prover that carried each accepted evidence digest. Keeping this
    /// beside the attestation makes slashing addressable to the actual
    /// carrier; accepting a proof and later charging an unrelated bond would
    /// turn permissionless registration into arbitrary confiscation.
    /// `serde(default)` is not a migration for bincode
    /// (not self-describing) - a registration written before this trailing
    /// field existed fails to decode, loudly, at load. See `IntakeState`.
    #[serde(default, with = "crate::core::map_keys")]
    pub attestation_provers: BTreeMap<[u8; 32], Address>,
    pub provers: BTreeMap<Address, ProverBond>,
    /// The parent block each accepted attestation's verified evidence binds,
    /// keyed like `attestations`; absent where the adapter binds none. Read
    /// by [`Self::slot_status`] to tell a live slot from one its own
    /// successor contradicts.
    #[serde(default, with = "crate::core::map_keys")]
    pub attested_parents: BTreeMap<(u64, u32), [u8; 32]>,
}

impl DomainRegistration {
    #[must_use]
    pub fn domain(&self) -> DomainKey {
        self.record.domain
    }

    /// The most recent accepted attestation, by height then version.
    #[must_use]
    /// WIRING: wired - the consensus binding (`intake`) owns this registry
    /// inside `AccountState::settlement`; the newest accepted attestation is
    /// part of the state the block root commits.
    pub fn latest_attestation(&self) -> Option<&FinalityAttestation> {
        self.attestations
            .keys()
            .max()
            .and_then(|k| self.attestations.get(k))
    }

    /// Whether the accepted slot `(height, version)` still reads as true:
    /// [`SlotStatus::Superseded`] when the accepted successor of the same
    /// version descends from another block, held when successors disagree.
    /// A slot that is not in the book reads live; there is nothing to read.
    ///
    /// [`SlotStatus::Superseded`]: crate::cross_domain::external::slot_validity::SlotStatus::Superseded
    #[must_use]
    pub fn slot_status(
        &self,
        height: u64,
        version: u32,
    ) -> crate::cross_domain::external::slot_validity::SlotStatus {
        let block = self
            .attestations
            .get(&(height, version))
            .and_then(|att| att.attested_block_hash);
        let successors = height.checked_add(1).and_then(|next| {
            self.attested_parents
                .get(&(next, version))
                .map(|parent| (next, *parent))
        });
        crate::cross_domain::external::slot_validity::status_of(height, block, successors)
    }

    /// Accepted slots that no longer read live: superseded by, or held
    /// against, an accepted successor of the same evidence version.
    #[must_use]
    pub fn contradicted_slots(
        &self,
    ) -> Vec<(
        (u64, u32),
        crate::cross_domain::external::slot_validity::SlotStatus,
    )> {
        self.attestations
            .keys()
            .map(|(height, version)| ((*height, *version), self.slot_status(*height, *version)))
            .filter(|(_, status)| !status.is_live())
            .collect()
    }
}

/// The registry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalDomainRegistry {
    #[serde(with = "crate::core::map_keys")]
    domains: BTreeMap<DomainKey, DomainRegistration>,
    /// Height the registry is at, supplied by the caller on every mutating
    /// call. The registry has no clock of its own, for the same reason the
    /// adapters do not: a component that reads a wall clock cannot be
    /// replayed deterministically, and cannot be tested.
    height: u64,
}

impl ExternalDomainRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn height(&self) -> u64 {
        self.height
    }

    /// Advances the registry's height. Monotonic by construction: a height
    /// that goes backwards would let a sunset window reopen.
    /// WIRING: wired - the block-import path drives the registry clock
    /// through `IntakeState::on_block_committed` on both commit paths.
    pub fn set_height(&mut self, height: u64) {
        if height > self.height {
            self.height = height;
        }
    }

    #[must_use]
    pub fn domain(&self, key: &DomainKey) -> Option<&DomainRegistration> {
        self.domains.get(key)
    }

    /// Mutable registration handle for intake policy transitions and
    /// for the facts the intake writes beside an accepted attestation.
    pub fn domain_mut(&mut self, key: &DomainKey) -> Option<&mut DomainRegistration> {
        self.domains.get_mut(key)
    }

    pub fn domains(&self) -> impl Iterator<Item = &DomainRegistration> {
        self.domains.values()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.domains.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// What a new domain owes besides a passed exam: a name nobody holds, a
    /// version policy that fits the adapter and the sample, and the bond.
    /// Asked before the exam, which costs a verification per probe.
    pub(crate) fn check_seat(
        &self,
        network: &str,
        descriptor: &AdapterDescriptor,
        economics: &DomainEconomics,
        versions: &VersionPolicy,
        evidence_version: u32,
        bond_atoms: u128,
    ) -> Result<DomainKey, RegistryError> {
        if network.is_empty() {
            return Err(RegistryError::EmptyNetwork);
        }
        if versions.adapter != descriptor.id {
            return Err(RegistryError::DescriptorMismatch {
                expected: hex(&descriptor.id.0),
                found: hex(&versions.adapter.0),
            });
        }
        if !versions.is_consistent() {
            return Err(RegistryError::InvalidVersionPolicy);
        }
        if !descriptor
            .accepted_evidence_versions
            .contains(&evidence_version)
            || versions.window(evidence_version).is_none()
        {
            return Err(RegistryError::AdmissionEvidenceVersionMismatch {
                version: evidence_version,
            });
        }
        let required = economics.required_bond_atoms();
        if bond_atoms < required {
            return Err(RegistryError::InsufficientBond {
                posted: bond_atoms,
                required,
            });
        }
        let domain = DomainKey::from_parts(&descriptor.id, network);
        // A retired domain whose last bond was paid out holds its name no
        // longer. The name is the external chain's own: kept for ever, one
        // account that registered a chain and retired it would have shut
        // everybody else out of that chain, at the price of a wait.
        let is_taken = self
            .domains
            .get(&domain)
            .is_some_and(|reg| reg.record.state != DomainState::Retired || !reg.provers.is_empty());
        if is_taken {
            return Err(RegistryError::AlreadyRegistered(hex(domain.as_bytes())));
        }
        Ok(domain)
    }

    /// Registers a domain. Permissionless: the only requirements are a bond
    /// that covers the declared ceiling and an admission report that passed.
    ///
    /// # Errors
    ///
    /// A duplicate registration, a failed admission, a descriptor that does not
    /// match the adapter id, or a bond below the requirement. `network` is
    /// explicit because the same adapter can serve many external networks;
    /// deriving it from the version list would make every later submission
    /// miss the registration.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        network: &str,
        descriptor: AdapterDescriptor,
        economics: DomainEconomics,
        versions: VersionPolicy,
        admission: &AdmissionReport,
        bond_atoms: u128,
        poster: Address,
    ) -> Result<DomainKey, RegistryError> {
        if !admission.admitted
            || !admission.golden_verified
            || admission.total() == 0
            || admission.passed() != admission.total()
        {
            return Err(RegistryError::AdmissionFailed {
                golden_verified: admission.golden_verified,
                admitted: admission.admitted,
                passed: admission.passed(),
                total: admission.total(),
            });
        }
        if admission.adapter_version != descriptor.adapter_version {
            return Err(RegistryError::AdmissionAdapterVersionMismatch {
                expected: descriptor.adapter_version,
                found: admission.adapter_version,
            });
        }
        let domain = self.check_seat(
            network,
            &descriptor,
            &economics,
            &versions,
            admission.evidence_version,
            bond_atoms,
        )?;

        // What a retired registration of the chain leaves behind: its history,
        // where the faults judged already are (a fault proof stays valid, and
        // would freeze the new domain with an old offence), and the schemes it
        // was seen to use. Its attestations go, since no bond answers for them.
        let (mut history, crypto_facts, from) = match self.domains.remove(&domain) {
            Some(retired) => (
                retired.record.history,
                retired.record.crypto_facts,
                DomainState::Retired,
            ),
            None => (Vec::new(), CryptoFacts::new(), DomainState::Registered),
        };
        history.push(StateEvent {
            at_height: self.height,
            from,
            to: DomainState::Admitted,
            reason: format!(
                "admitted with {} probes, bond {bond_atoms}",
                admission.total()
            ),
        });
        let record = DomainRecord {
            domain,
            descriptor: descriptor.clone(),
            state: DomainState::Admitted,
            bond_atoms,
            bond_posters: 1,
            evidence_forks: 0,
            accepted_evidence_versions: descriptor.accepted_evidence_versions,
            attestations_accepted: 0,
            attestations_refused: 0,
            last_accepted_height: None,
            last_verified_at: None,
            last_backing: None,
            crypto_facts,
            history,
        };

        let mut provers = BTreeMap::new();
        provers.insert(
            poster,
            ProverBond {
                prover: poster,
                bond_atoms,
                ceiling_atoms: economics.routing_ceiling_atoms,
                slashed_atoms: 0,
                slashings: Vec::new(),
                accepted: 0,
                refused: 0,
                unbonding_epoch: None,
            },
        );

        self.domains.insert(
            domain,
            DomainRegistration {
                record,
                economics,
                versions,
                admission_digest: admission.digest(),
                attestations: BTreeMap::new(),
                attestation_provers: BTreeMap::new(),
                provers,
                attested_parents: BTreeMap::new(),
            },
        );
        Ok(domain)
    }

    /// Replaces a domain's version policy. The one sanctioned later mutation
    /// of a registration: an evidence-format fork. The caller (the consensus
    /// intake) is expected to have built the new policy by
    /// `VersionPolicy::schedule_fork` on the stored one, so consistency was
    /// already enforced; this still refuses a policy for a different adapter,
    /// because that is not a fork, it is a swap.
    ///
    /// # Errors
    ///
    /// An unknown domain, an inconsistent policy, or one naming another
    /// adapter.
    pub fn set_version_policy(
        &mut self,
        domain: &DomainKey,
        versions: VersionPolicy,
    ) -> Result<(), RegistryError> {
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        if versions.adapter != reg.record.descriptor.id {
            return Err(RegistryError::DescriptorMismatch {
                expected: hex(&reg.record.descriptor.id.0),
                found: hex(&versions.adapter.0),
            });
        }
        if !versions.is_consistent() {
            return Err(RegistryError::InvalidVersionPolicy);
        }
        reg.record.accepted_evidence_versions =
            versions.windows.iter().map(|w| w.version).collect();
        reg.versions = versions;
        Ok(())
    }

    /// Re-admits a domain under a new probe set - the only way the probe set
    /// changes. Records the transition, because a domain that was re-admitted
    /// after failures is a fact a reader is entitled to.
    ///
    /// # Errors
    ///
    /// An unknown domain, a failed admission, or (for a domain that is not
    /// Faulted) a report identical to the one already registered.
    pub fn readmit(
        &mut self,
        domain: &DomainKey,
        admission: &AdmissionReport,
        reason: &str,
    ) -> Result<(), RegistryError> {
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        // A quantum-isolated domain leaves isolation only through the
        // protocol decision that lifts the alarm, and a retired domain does
        // not come back: neither is reopened by an operator's re-admission.
        if matches!(
            reg.record.state,
            DomainState::QuantumIsolated | DomainState::Retired
        ) {
            return Err(RegistryError::NotServing {
                state: reg.record.state.as_str().to_string(),
            });
        }
        if reason.trim().is_empty() {
            return Err(RegistryError::ReadmitReasonEmpty);
        }
        if !admission.admitted
            || !admission.golden_verified
            || admission.total() == 0
            || admission.passed() != admission.total()
        {
            return Err(RegistryError::AdmissionFailed {
                golden_verified: admission.golden_verified,
                admitted: admission.admitted,
                passed: admission.passed(),
                total: admission.total(),
            });
        }
        if admission.adapter_version != reg.record.descriptor.adapter_version {
            return Err(RegistryError::AdmissionAdapterVersionMismatch {
                expected: reg.record.descriptor.adapter_version,
                found: admission.adapter_version,
            });
        }
        // The sample is the one the domain registered with. A fork ends its
        // format for new evidence, and the adapter still has to verify it: asked
        // for a format without an end, no domain came back once it had forked.
        let version_known = reg
            .record
            .accepted_evidence_versions
            .contains(&admission.evidence_version)
            && reg.versions.window(admission.evidence_version).is_some();
        if !version_known {
            return Err(RegistryError::AdmissionEvidenceVersionMismatch {
                version: admission.evidence_version,
            });
        }
        let digest = admission.digest();
        // Admission is deterministic, so a re-run on the same binary yields the
        // digest already on record. For a healthy domain an equal digest means
        // nothing changed and the call is refused. A Faulted domain has no
        // other way out (a dispute is not a probe set change), so for it the
        // operator's explicit re-admission is accepted with the same digest.
        if digest == reg.admission_digest && reg.record.state != DomainState::Faulted {
            return Err(RegistryError::AdmissionDigestMismatch {
                expected: hex(&reg.admission_digest),
                found: hex(&digest),
            });
        }
        let from = reg.record.state;
        reg.admission_digest = digest;
        reg.record.state = DomainState::Admitted;
        reg.record.history.push(StateEvent {
            at_height: self.height,
            from,
            to: DomainState::Admitted,
            reason: reason.to_string(),
        });
        Ok(())
    }

    /// Isolate every serving domain that has not shown a post-quantum
    /// scheme: the quantum alarm stands. A domain is left in service only
    /// when every scheme observed on it is hash based; a classical domain, a
    /// lattice one, and a domain that has shown nothing yet all fail closed
    /// into [`DomainState::QuantumIsolated`]. One already outside the serving
    /// states keeps its state. Returns how many moved.
    pub fn isolate_classical_domains(&mut self) -> usize {
        let height = self.height;
        let mut moved = 0;
        for reg in self.domains.values_mut() {
            let post_quantum = reg.record.crypto_facts.quantum_class()
                == Some(crate::crypto::facts::QuantumClass::Hash);
            if post_quantum
                || !matches!(
                    reg.record.state,
                    DomainState::Registered | DomainState::Admitted | DomainState::Active
                )
            {
                continue;
            }
            let from = reg.record.state;
            reg.record.state = DomainState::QuantumIsolated;
            reg.record.history.push(StateEvent {
                at_height: height,
                from,
                to: DomainState::QuantumIsolated,
                reason: "quantum alarm Isolate: the domain has shown no post-quantum scheme"
                    .to_string(),
            });
            moved += 1;
        }
        moved
    }

    /// Move every quantum-isolated domain to `Faulted`: the protocol decided
    /// the alarm is lifted. Nothing is put back in service; a `Faulted`
    /// domain serves again only once its operator readmits it. Returns how
    /// many moved.
    pub fn release_quantum_isolation(&mut self) -> usize {
        let height = self.height;
        let mut moved = 0;
        for reg in self.domains.values_mut() {
            if reg.record.state != DomainState::QuantumIsolated {
                continue;
            }
            reg.record.state = DomainState::Faulted;
            reg.record.history.push(StateEvent {
                at_height: height,
                from: DomainState::QuantumIsolated,
                to: DomainState::Faulted,
                reason: "quantum alarm lifted by protocol decision; readmission required"
                    .to_string(),
            });
            moved += 1;
        }
        moved
    }

    /// The intake path. Runs the version gate, the adapter, the policy, the
    /// prover's bond and the duplicate check - in that order, because the
    /// cheapest and most structural refusals come first.
    ///
    /// # Errors
    ///
    /// Any [`RegistryError`]. A refusal is recorded in the domain's counters
    /// before it is returned, so "how often is this domain refused" is a fact
    /// even for the calls that fail.
    pub fn submit(
        &mut self,
        adapter: &dyn ExternalFinalityAdapter,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<FinalityAttestation, RegistryError> {
        let domain = DomainKey::from_parts(&adapter.descriptor().id, &evidence.network);
        let height = self.height;

        // Everything below needs the registration; take it once and hold the
        // key, not a borrow, so the counters can be updated on the way out.
        // One lookup, then clone out what the checks need. Taking the
        // registration once matters for a reason that is not stylistic:
        //
        // The previous shape fell back to `VersionPolicy::single(descriptor.id,
        // evidence.evidence_version, 0)` and `DomainEconomics::default()` when
        // the lookup missed. Those fallbacks were unreachable - the line above
        // already returned on a miss - but they were reachable *by an edit*,
        // and the version fallback was a hole: it built the version policy from
        // the evidence's own declared version, which is the evidence choosing
        // the rules it is checked against. An unreachable fallback that would
        // be a hole if it became reachable is a worse thing to leave behind
        // than no fallback at all.
        let Some(reg) = self.domains.get(&domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        let descriptor = reg.record.descriptor.clone();
        let versions = reg.versions.clone();
        let economics = reg.economics;
        let prover_bond = reg.provers.get(&evidence.submitter).cloned();

        let refusal = self.check(
            adapter,
            &descriptor,
            &versions,
            &economics,
            prover_bond.as_ref(),
            evidence,
            policy,
            BookedSlot::Taken,
        );

        match refusal {
            Ok((attestation, observed)) => {
                if let Some(reg) = self.domains.get_mut(&domain) {
                    reg.attestations.insert(
                        (attestation.height, attestation.evidence_version),
                        attestation.clone(),
                    );
                    reg.attestation_provers
                        .insert(attestation.evidence_digest, evidence.submitter);
                    reg.record.attestations_accepted =
                        reg.record.attestations_accepted.saturating_add(1);
                    let prev_h = reg.record.last_accepted_height.unwrap_or(0);
                    reg.record.last_accepted_height = Some(prev_h.max(attestation.height));
                    reg.record.last_verified_at = Some(height);
                    reg.record.last_backing = Some(attestation.security);
                    reg.record.crypto_facts.merge(&observed);
                    if reg.record.state == DomainState::Admitted {
                        reg.record.state = DomainState::Active;
                        reg.record.history.push(StateEvent {
                            at_height: height,
                            from: DomainState::Admitted,
                            to: DomainState::Active,
                            reason: "first accepted attestation".to_string(),
                        });
                    }
                    if let Some(bond) = reg.provers.get_mut(&evidence.submitter) {
                        bond.accepted = bond.accepted.saturating_add(1);
                    }
                }
                Ok(attestation)
            }
            Err(err) => {
                if let Some(reg) = self.domains.get_mut(&domain) {
                    reg.record.attestations_refused =
                        reg.record.attestations_refused.saturating_add(1);
                    // A refusal is a fact about the caller's input, not about
                    // the domain: any caller can make one. It moves the
                    // counters only. A domain faults through `mark_faulted`,
                    // when a quorum round freezes in dispute.
                    if let Some(bond) = reg.provers.get_mut(&evidence.submitter) {
                        bond.refused = bond.refused.saturating_add(1);
                    }
                }
                Err(err)
            }
        }
    }

    /// Verification without commitment: the same checks [`Self::submit`]
    /// runs, none of its bookkeeping. The quorum path needs this split -
    /// each prover's evidence must be judged when it arrives, but nothing
    /// may enter the attestation book until the round decides, because a
    /// stored attestation is a fact and a round that has not decided has
    /// not produced one.
    ///
    /// # Errors
    ///
    /// Any [`RegistryError`], exactly as [`Self::submit`] would refuse.
    /// Counters are NOT updated; the round's own entries are the record.
    pub fn evaluate(
        &self,
        adapter: &dyn ExternalFinalityAdapter,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<FinalityAttestation, RegistryError> {
        let domain = DomainKey::from_parts(&adapter.descriptor().id, &evidence.network);
        let Some(reg) = self.domains.get(&domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        let descriptor = reg.record.descriptor.clone();
        let versions = reg.versions.clone();
        let economics = reg.economics;
        let prover_bond = reg.provers.get(&evidence.submitter).cloned();
        self.check(
            adapter,
            &descriptor,
            &versions,
            &economics,
            prover_bond.as_ref(),
            evidence,
            policy,
            BookedSlot::Confirmable,
        )
        .map(|(attestation, _observed)| attestation)
    }

    /// Evaluates evidence for domain commitment verification without writing
    /// the intake book. Because `SubmitCommitment` does not insert into
    /// `reg.attestations`, an already-recorded intake attestation at
    /// `(height, version)` must not block commitment verification (otherwise a
    /// single bonded prover on a quorum-less domain could fill the next slot
    /// and freeze settlement), while tombstoned/slashed claims remain refused.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if the domain is unknown, not serving, fails
    /// version/bond/adapter checks, or names a slashed claim.
    pub fn evaluate_for_commitment(
        &self,
        adapter: &dyn ExternalFinalityAdapter,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<FinalityAttestation, RegistryError> {
        let domain = DomainKey::from_parts(&adapter.descriptor().id, &evidence.network);
        let Some(reg) = self.domains.get(&domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        let descriptor = reg.record.descriptor.clone();
        let versions = reg.versions.clone();
        let economics = reg.economics;
        let prover_bond = reg.provers.get(&evidence.submitter).cloned();
        self.check(
            adapter,
            &descriptor,
            &versions,
            &economics,
            prover_bond.as_ref(),
            evidence,
            policy,
            BookedSlot::Readable,
        )
        .map(|(attestation, _observed)| attestation)
    }

    /// Commits a round-winning attestation to the domain's book. The quorum
    /// path's counterpart to the bookkeeping half of [`Self::submit`]: the
    /// attestation was already verified through [`Self::evaluate`] when its
    /// evidence arrived, and the round has since decided for it.
    ///
    /// # Errors
    ///
    /// An unknown domain, or an attestation already held for the same
    /// height/version slot - the duplicate rule holds on this path too.
    pub fn commit_attestation(
        &mut self,
        attestation: &FinalityAttestation,
        submitter: Address,
    ) -> Result<(), RegistryError> {
        let height = self.height;
        let Some(reg) = self.domains.get_mut(&attestation.domain) else {
            return Err(RegistryError::UnknownDomain(hex(attestation
                .domain
                .as_bytes())));
        };
        if !reg.record.state.serves() {
            return Err(RegistryError::NotServing {
                state: reg.record.state.as_str().to_string(),
            });
        }
        let slot = (attestation.height, attestation.evidence_version);
        let claim_tombstone = slashed_claim_tombstone(
            attestation.height,
            attestation.evidence_version,
            &attestation.state_root,
        );
        let was_slashed = reg.attestation_provers.contains_key(&claim_tombstone)
            || reg
                .provers
                .values()
                .flat_map(|b| &b.slashings)
                .any(|s| s.evidence_digest == attestation.evidence_digest);
        // What one prover carried before the domain asked for a quorum stands
        // in the book, and its carrier goes on answering for it: the quorum
        // confirms it and does not replace it.
        let standing = reg.attestations.get(&slot);
        let confirms = standing.is_some_and(|carried| {
            carried.commits_same_roots(attestation)
                && !reg.is_quorum_decided(slot.0, slot.1, &attestation.state_root)
        });
        if (standing.is_some() && !confirms) || was_slashed {
            return Err(RegistryError::DuplicateAttestation {
                height: attestation.height,
                version: attestation.evidence_version,
            });
        }
        if !confirms {
            reg.attestations.insert(slot, attestation.clone());
            reg.attestation_provers
                .insert(attestation.evidence_digest, submitter);
        }
        reg.attestation_provers.insert(
            quorum_decided_marker(
                attestation.height,
                attestation.evidence_version,
                &attestation.state_root,
            ),
            submitter,
        );
        reg.record.attestations_accepted = reg.record.attestations_accepted.saturating_add(1);
        let prev_h = reg.record.last_accepted_height.unwrap_or(0);
        reg.record.last_accepted_height = Some(prev_h.max(attestation.height));
        reg.record.last_verified_at = Some(height);
        reg.record.last_backing = Some(attestation.security);
        // The quorum path verified this attestation when its evidence arrived
        // (`evaluate`); the scheme its backing names is what that
        // verification observed.
        if let Some(scheme) = attestation.security.observed_scheme() {
            reg.record.crypto_facts.record(scheme);
        }
        if reg.record.state == DomainState::Admitted {
            reg.record.state = DomainState::Active;
            reg.record.history.push(StateEvent {
                at_height: height,
                from: DomainState::Admitted,
                to: DomainState::Active,
                reason: "first accepted attestation (quorum)".to_string(),
            });
        }
        if let Some(bond) = reg.provers.get_mut(&submitter) {
            bond.accepted = bond.accepted.saturating_add(1);
        }
        Ok(())
    }

    /// Bonds an additional prover to a registered domain. Registration bonds
    /// the poster; a quorum is several bonded provers, and this is how the
    /// others post theirs. The same sufficiency rule as at registration:
    /// the bond must cover the domain's routing ceiling, because a quorum
    /// of insufficient bonds is a quorum of unslashable voices.
    ///
    /// # Errors
    ///
    /// An unknown domain, an insufficient bond, or a prover that already
    /// holds a bond here - topping up is a different operation from
    /// bonding, and conflating them would let a slashed prover quietly
    /// reset its history.
    pub fn bond_prover(
        &mut self,
        domain: &DomainKey,
        prover: Address,
        bond_atoms: u128,
    ) -> Result<(), RegistryError> {
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        // A retired domain has nothing to carry, and a bond posted on it would
        // keep the name of its chain taken.
        if reg.record.state == DomainState::Retired {
            return Err(RegistryError::NotServing {
                state: reg.record.state.as_str().to_string(),
            });
        }
        let required = reg.economics.required_bond_atoms();
        if bond_atoms < required {
            return Err(RegistryError::InsufficientBond {
                required,
                posted: bond_atoms,
            });
        }
        if reg.provers.contains_key(&prover) {
            return Err(RegistryError::ProverAlreadyBonded(hex(prover.as_bytes())));
        }
        reg.provers.insert(
            prover,
            ProverBond {
                prover,
                bond_atoms,
                ceiling_atoms: reg.economics.routing_ceiling_atoms,
                slashed_atoms: 0,
                slashings: Vec::new(),
                accepted: 0,
                refused: 0,
                unbonding_epoch: None,
            },
        );
        reg.sync_record_bond_facts();
        Ok(())
    }

    /// The most bytes a retirement reason may carry. The reason is stored in
    /// the domain's history, which is consensus state.
    const MAX_RETIRE_REASON_BYTES: usize = 256;

    /// Starts `prover`'s exit from `domain` at `epoch`.
    ///
    /// Nothing is released here: the bond stays escrowed and slashable for the
    /// unbonding window, and [`Self::withdraw_bond`] hands it back afterwards.
    /// From `epoch` on the prover carries no new evidence, so the window covers
    /// everything it ever carried. That is what a dispute needs of the bond,
    /// and no state of the domain asks for more: a faulted domain returns only
    /// when its registrant readmits it, and an isolated one only by a vote, so
    /// an exit that waited for either might wait for ever.
    ///
    /// # Errors
    ///
    /// Unknown domain or prover, or an exit already under way.
    pub fn request_unbond(
        &mut self,
        domain: &DomainKey,
        prover: Address,
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        let Some(bond) = reg.provers.get_mut(&prover) else {
            return Err(RegistryError::UnknownProver(hex(prover.as_bytes())));
        };
        if bond.unbonding_epoch.is_some() {
            return Err(RegistryError::UnbondAlreadyAnnounced(
                hex(prover.as_bytes()),
            ));
        }
        bond.unbonding_epoch = Some(epoch);
        Ok(epoch)
    }

    /// Releases the bond of `prover` once its exit has served
    /// `window_epochs`, and removes it from the domain's prover table.
    ///
    /// Returns the live atoms (posted minus slashed) the caller must hand
    /// back from escrow. The state of the domain does not matter: a
    /// contradiction is heard in every state, and it had the whole window to
    /// be brought. `awaits_decision` says that a round the prover answered is
    /// still open, which lasts no longer than a round is kept.
    ///
    /// # Errors
    ///
    /// Unknown domain or prover, no exit under way, a window still open, or
    /// an answer that still waits for its round.
    pub fn withdraw_bond(
        &mut self,
        domain: &DomainKey,
        prover: Address,
        epoch: u64,
        window_epochs: u64,
        awaits_decision: bool,
    ) -> Result<u128, RegistryError> {
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        let Some(bond) = reg.provers.get(&prover) else {
            return Err(RegistryError::UnknownProver(hex(prover.as_bytes())));
        };
        let Some(began) = bond.unbonding_epoch else {
            return Err(RegistryError::NoUnbondPending(hex(prover.as_bytes())));
        };
        if !bond.unbonding_matured(epoch, window_epochs) {
            return Err(RegistryError::UnbondingWindowOpen {
                began,
                matures: began.saturating_add(window_epochs),
            });
        }
        if awaits_decision {
            return Err(RegistryError::OpenRoundBlocksExit);
        }
        let freed = reg
            .provers
            .remove(&prover)
            .map_or(0, |bond| bond.live_atoms());
        reg.sync_record_bond_facts();
        Ok(freed)
    }

    /// The bonds of retired domains whose window has passed at `epoch`.
    pub(crate) fn matured_retired_bonds(
        &self,
        epoch: u64,
        window_epochs: u64,
    ) -> Vec<(DomainKey, Address, u128)> {
        self.domains
            .iter()
            .filter(|(_, reg)| reg.record.state == DomainState::Retired)
            .flat_map(|(key, reg)| reg.provers.values().map(move |bond| (*key, bond)))
            .filter(|(_, bond)| bond.unbonding_matured(epoch, window_epochs))
            .map(|(key, bond)| (key, bond.prover, bond.live_atoms()))
            .collect()
    }

    /// Retires a domain at its registrant's request, at `epoch`.
    ///
    /// Terminal for this registration: it never serves again, and the
    /// transition is kept in its history. Once every bond is paid out anybody
    /// may register the chain anew. Every bond that was not already leaving begins its exit
    /// at `epoch`, so the registrant's bond (and every prover's) comes back
    /// only once the unbonding window after retirement has passed. A faulted
    /// or isolated domain retires too, and that is no way out of a dispute:
    /// its bonds answer for the window like any other. Moves no atoms. The
    /// caller checks that the sender is the registrant.
    ///
    /// # Errors
    ///
    /// The two reason checks, an unknown domain, or a domain that is retired
    /// already.
    pub fn retire(
        &mut self,
        domain: &DomainKey,
        reason: &str,
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        if reason.trim().is_empty() {
            return Err(RegistryError::RetireReasonEmpty);
        }
        if reason.len() > Self::MAX_RETIRE_REASON_BYTES {
            return Err(RegistryError::RetireReasonTooLong {
                len: reason.len(),
                max: Self::MAX_RETIRE_REASON_BYTES,
            });
        }
        let height = self.height;
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        let from = reg.record.state;
        if from == DomainState::Retired {
            return Err(RegistryError::NotServing {
                state: from.as_str().to_string(),
            });
        }
        reg.record.state = DomainState::Retired;
        reg.record.history.push(StateEvent {
            at_height: height,
            from,
            to: DomainState::Retired,
            reason: reason.to_string(),
        });
        for bond in reg.provers.values_mut() {
            bond.unbonding_epoch.get_or_insert(epoch);
        }
        Ok(height)
    }

    /// Marks a domain faulted with a stated reason, if it currently serves.
    /// The quorum path calls this when a round freezes in dispute: two
    /// bonded provers carrying different finalised headers at the same
    /// height is exactly the situation the fault state describes, and the
    /// domain must stop serving until the challenge game resolves it.
    ///
    /// # Errors
    ///
    /// An unknown domain. Already-faulted and non-serving states are not
    /// errors - the fault is recorded once, not stacked.
    pub fn mark_faulted(&mut self, domain: &DomainKey, reason: &str) -> Result<(), RegistryError> {
        let height = self.height;
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        if reg.record.state != DomainState::Faulted && reg.record.state.serves() {
            let from = reg.record.state;
            reg.record.state = DomainState::Faulted;
            reg.record.history.push(StateEvent {
                at_height: height,
                from,
                to: DomainState::Faulted,
                reason: reason.to_string(),
            });
        }
        Ok(())
    }

    /// The checks, in order. Split out of [`Self::submit`] so the intake path
    /// above stays readable and the order is in one place.
    #[allow(clippy::too_many_arguments)]
    fn check(
        &self,
        adapter: &dyn ExternalFinalityAdapter,
        descriptor: &AdapterDescriptor,
        versions: &VersionPolicy,
        economics: &DomainEconomics,
        prover: Option<&ProverBond>,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
        booked: BookedSlot,
    ) -> Result<(FinalityAttestation, CryptoFacts), RegistryError> {
        // 1. The adapter must be the one this domain is bound to. Without this
        //    an adapter could be swapped under a domain that already has a
        //    bond and a history.
        if adapter.descriptor().id != descriptor.id {
            return Err(RegistryError::DescriptorMismatch {
                expected: hex(&descriptor.id.0),
                found: hex(&adapter.descriptor().id.0),
            });
        }

        // 2. The envelope must name the adapter bound to this domain. The
        //    adapter is expected to repeat this check, but the registry keeps
        //    the boundary fail-closed even for a newly written adapter.
        if evidence.adapter != descriptor.id {
            return Err(RegistryError::Adapter(AdapterError::WrongAdapter {
                expected: hex(&descriptor.id.0),
                found: hex(&evidence.adapter.0),
            }));
        }

        // 3. One height/version slot can hold only one accepted evidence
        //    format. Without this check a replay would overwrite the first
        //    attestation while incrementing the accepted counter again.
        let domain = DomainKey::from_parts(&descriptor.id, &evidence.network);
        // A domain that does not serve (Faulted after a dispute) takes no
        // new attestation. Without this the fault would be a label only.
        if let Some(reg) = self.domains.get(&domain) {
            if !reg.record.state.serves() {
                return Err(RegistryError::NotServing {
                    state: reg.record.state.as_str().to_string(),
                });
            }
        }
        let claim_tombstone = slashed_claim_tombstone(
            evidence.declared_height,
            evidence.evidence_version,
            &evidence.declared_root,
        );
        if self.domains.get(&domain).is_some_and(|reg| {
            reg.attestation_provers.contains_key(&claim_tombstone)
                || match booked {
                    BookedSlot::Readable => false,
                    BookedSlot::Confirmable
                        if reg.awaits_quorum(
                            evidence.declared_height,
                            evidence.evidence_version,
                            &evidence.declared_root,
                        ) =>
                    {
                        false
                    }
                    BookedSlot::Taken | BookedSlot::Confirmable => {
                        reg.attestations
                            .contains_key(&(evidence.declared_height, evidence.evidence_version))
                            || reg.attestation_provers.contains_key(&evidence.digest())
                    }
                }
        }) {
            return Err(RegistryError::DuplicateAttestation {
                height: evidence.declared_height,
                version: evidence.evidence_version,
            });
        }

        // 4. The version gate, before the adapter parses anything. An unknown
        //    format is refused here rather than being handed to an adapter that
        //    might guess.
        versions
            .gate(evidence.evidence_version, evidence.declared_height)
            .map_err(RegistryError::Version)?;

        // 5. The prover must exist and their bond must still cover the
        //    ceiling. Checked against the live bond, so a slashed prover stops
        //    serving without anybody having to remove them.
        let Some(bond) = prover else {
            return Err(RegistryError::UnknownProver(hex(evidence
                .submitter
                .as_bytes())));
        };
        if !economics.admits(bond) {
            return Err(RegistryError::ProverUnderbonded {
                live: bond.live_atoms(),
            });
        }
        // What a leaving prover carried on its last day would outlive the
        // bond that answers for it.
        if bond.unbonding_epoch.is_some() {
            return Err(RegistryError::ProverLeaving(hex(evidence
                .submitter
                .as_bytes())));
        }

        // 6. The adapter itself.
        let mut observed = CryptoFacts::new();
        let attestation = adapter
            .verify_observed(evidence, policy, &mut observed)
            .map_err(RegistryError::Adapter)?;

        // The adapter output is bound back to the registered domain before
        // any counters are incremented. Checking only the digest, height and
        // root would let a broken adapter return an attestation for another
        // adapter, domain or format while still looking internally coherent.
        if attestation.adapter != descriptor.id {
            return Err(RegistryError::Adapter(AdapterError::DeclarationMismatch {
                field: "adapter",
            }));
        }
        if attestation.domain != domain {
            return Err(RegistryError::Adapter(AdapterError::DeclarationMismatch {
                field: "domain",
            }));
        }
        if attestation.adapter_version != descriptor.adapter_version {
            return Err(RegistryError::Adapter(AdapterError::DeclarationMismatch {
                field: "adapter_version",
            }));
        }
        if attestation.evidence_version != evidence.evidence_version {
            return Err(RegistryError::Adapter(AdapterError::DeclarationMismatch {
                field: "evidence_version",
            }));
        }

        // The attestation must agree with the evidence it claims to come
        //    from. An adapter that produces an attestation about a different
        //    height than the evidence declares is broken, and this is where
        //    that is caught rather than trusted.
        if attestation.evidence_digest != evidence.digest() {
            return Err(RegistryError::Adapter(AdapterError::DeclarationMismatch {
                field: "evidence_digest",
            }));
        }
        if attestation.height != evidence.declared_height {
            return Err(RegistryError::Adapter(AdapterError::DeclarationMismatch {
                field: "height",
            }));
        }
        if attestation.state_root != evidence.declared_root {
            return Err(RegistryError::Adapter(AdapterError::DeclarationMismatch {
                field: "state_root",
            }));
        }

        // 7. The caller's policy, against the backing the adapter attested.
        //    Every adapter refuses an unslashable backing itself when the
        //    policy demands one, and the registry repeats the rule here for
        //    the reason it repeats the adapter binding in step 2: the
        //    boundary stays fail-closed for an adapter that forgets. The rule
        //    itself lives on the policy (`VerificationPolicy::admits_backing`)
        //    so the adapters, the bridge and this door all read one text.
        policy
            .admits_backing(&attestation.security)
            .map_err(RegistryError::Adapter)?;

        Ok((attestation, observed))
    }

    /// Slashes a prover whose attestation was contradicted. Returns the amount
    /// taken and the challenger's reward.
    ///
    /// # Errors
    ///
    /// An unknown domain or prover, or an attestation that was never accepted
    /// - slashing for something that never landed would be a way to take a
    ///   bond without proving anything.
    pub fn slash(
        &mut self,
        domain: &DomainKey,
        prover: Address,
        evidence_digest: [u8; 32],
        value_atoms: u128,
        challenger: Address,
    ) -> Result<(u128, u128), RegistryError> {
        let height = self.height;
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        let accepted = reg
            .attestations
            .values()
            .any(|a| a.evidence_digest == evidence_digest);
        // The carrier map survives a slash (it is the receipt), while the
        // attestation itself is withdrawn - so a repeat slash is
        // recognised through the carrier and the bond record below, and the
        // "never landed" refusal must wait until after the already-slashed
        // check or it shadows it.
        let Some(owner) = reg.attestation_provers.get(&evidence_digest).copied() else {
            return Err(if accepted {
                RegistryError::Adapter(AdapterError::Unavailable {
                    reason: "the accepted attestation has no recorded carrier".to_string(),
                })
            } else {
                RegistryError::Adapter(AdapterError::DeclarationMismatch {
                    field: "evidence_digest",
                })
            });
        };
        if owner != prover {
            return Err(RegistryError::AttestationProverMismatch {
                expected: hex(owner.as_bytes()),
                found: hex(prover.as_bytes()),
            });
        }
        // One piece of evidence is one offence: repeating the call would
        // drain the bond for the same attestation.
        if reg.provers.get(&prover).is_some_and(|bond| {
            bond.slashings
                .iter()
                .any(|slashing| slashing.evidence_digest == evidence_digest)
        }) {
            return Err(RegistryError::AlreadySlashed {
                evidence: hex(&evidence_digest),
            });
        }
        if !accepted {
            return Err(RegistryError::Adapter(AdapterError::DeclarationMismatch {
                field: "evidence_digest",
            }));
        }
        // A carrier that served its window and left has nothing to lose here.
        // Its claim is false all the same, and it goes from the book.
        let (taken, reward) = match reg.provers.get_mut(&prover) {
            Some(bond) => {
                let penalty = reg.economics.penalty_for(value_atoms, bond.live_atoms());
                let reward = reg.economics.challenge.for_slash(penalty);
                (
                    bond.slash(height, evidence_digest, penalty, challenger, reward),
                    reward,
                )
            }
            None => (0, 0),
        };
        // The bond record clamps the reward it *records* to what the slash
        // actually took; the value handed back to the caller has to be the same
        // one, or the escrow seam refuses a reward larger than the slash - and
        // by then the attestation below has already been withdrawn, so the
        // evidence could never be presented again. Clamped here, the escrow
        // step cannot be the thing that fails after the point of no return.
        let reward = reward.min(taken);
        // A contradicted attestation is withdrawn from
        // the served book, and both its carrier digest and its domain-separated
        // `(height, version, state_root)` claim tombstone remain recorded in
        // `attestation_provers` so no second prover can replay the contradicted
        // claim under a fresh carrier digest while still letting an honest root
        // claim the freed `(height, version)` slot.
        // What the withdrawn claim said of its parent goes with it: left
        // behind, it would go on calling the slot below superseded.
        let withdrawn: Vec<((u64, u32), [u8; 32])> = reg
            .attestations
            .iter()
            .filter(|(_, a)| a.evidence_digest == evidence_digest)
            .map(|(slot, a)| {
                (
                    *slot,
                    slashed_claim_tombstone(a.height, a.evidence_version, &a.state_root),
                )
            })
            .collect();
        for (slot, tombstone) in withdrawn {
            reg.attestation_provers.insert(tombstone, Address::zero());
            reg.attested_parents.remove(&slot);
        }
        reg.attestations
            .retain(|_, a| a.evidence_digest != evidence_digest);
        reg.sync_record_bond_facts();
        Ok((taken, reward))
    }

    /// Withdraws accepted attestations that a verified proof-of-work witness
    /// out-worked. Nobody is charged: the carrier waited the registered depth
    /// and the external network reorganised underneath it. Each withdrawn
    /// claim is tombstoned exactly as a slashed one is, so it can be neither
    /// served nor accepted again, and the carrier receipt stays in the book.
    /// Returns how many attestations left the book.
    ///
    /// Invoked exclusively by
    /// [`crate::cross_domain::external::intake::IntakeState::adjudicate_work_reorg`]
    /// after both branches of the witness were verified by the adapter.
    ///
    /// # Errors
    ///
    /// An unknown domain.
    pub(crate) fn withdraw_outworked(
        &mut self,
        domain: &DomainKey,
        slots: &[(u64, u32)],
    ) -> Result<usize, RegistryError> {
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        let mut withdrawn = 0usize;
        for slot in slots {
            reg.attested_parents.remove(slot);
            if let Some(attestation) = reg.attestations.remove(slot) {
                reg.attestation_provers.insert(
                    slashed_claim_tombstone(
                        attestation.height,
                        attestation.evidence_version,
                        &attestation.state_root,
                    ),
                    Address::zero(),
                );
                withdrawn = withdrawn.saturating_add(1);
            }
        }
        Ok(withdrawn)
    }

    /// Invoked exclusively by [`crate::cross_domain::external::intake::IntakeState::slash_on_contradiction`]
    /// after full cryptographic adapter verification of a conflicting finality proof.
    pub(crate) fn slash_verified_contradiction(
        &mut self,
        domain: &DomainKey,
        prover: Address,
        evidence_digest: [u8; 32],
        value_atoms: u128,
        challenger: Address,
    ) -> Result<(u128, u128), RegistryError> {
        self.slash(domain, prover, evidence_digest, value_atoms, challenger)
    }

    /// Slashes a prover whose pending fork schedule was refuted inside its
    /// challenge window. The fork never reached the version policy, so the
    /// domain keeps serving; the proposer loses its whole live bond, since a
    /// fork that sunsets a live format would have stopped every honest
    /// prover. One refutation digest is one offence.
    pub(crate) fn slash_fork_proposer(
        &mut self,
        domain: &DomainKey,
        proposer: Address,
        challenge_digest: [u8; 32],
        challenger: Address,
    ) -> Result<(u128, u128), RegistryError> {
        let height = self.height;
        let Some(reg) = self.domains.get_mut(domain) else {
            return Err(RegistryError::UnknownDomain(hex(domain.as_bytes())));
        };
        let Some(bond) = reg.provers.get_mut(&proposer) else {
            return Err(RegistryError::UnknownProver(hex(proposer.as_bytes())));
        };
        if bond
            .slashings
            .iter()
            .any(|slashing| slashing.evidence_digest == challenge_digest)
        {
            return Err(RegistryError::AlreadySlashed {
                evidence: hex(&challenge_digest),
            });
        }
        let penalty = bond.live_atoms();
        let reward = reg.economics.challenge.for_slash(penalty);
        let taken = bond.slash(height, challenge_digest, penalty, challenger, reward);
        let reward = reward.min(taken);
        reg.sync_record_bond_facts();
        Ok((taken, reward))
    }
}

impl DomainRegistration {
    pub(super) fn sync_record_bond_facts(&mut self) {
        self.record.bond_atoms = self
            .provers
            .values()
            .fold(0u128, |acc, b| acc.saturating_add(b.live_atoms()));
        self.record.bond_posters =
            self.provers.values().filter(|b| b.live_atoms() > 0).count() as u64;
    }

    /// Whether the slot holds `state_root` on the word of one prover, with no
    /// quorum behind it.
    fn awaits_quorum(&self, height: u64, version: u32, state_root: &[u8; 32]) -> bool {
        self.attestations
            .get(&(height, version))
            .is_some_and(|att| &att.state_root == state_root)
            && !self.is_quorum_decided(height, version, state_root)
    }

    /// Returns `true` iff `(height, version, state_root)` is currently in the
    /// attestation book AND was committed by a quorum round (`commit_attestation`).
    #[must_use]
    pub fn is_quorum_decided(&self, height: u64, version: u32, state_root: &[u8; 32]) -> bool {
        self.attestations
            .get(&(height, version))
            .is_some_and(|att| &att.state_root == state_root)
            && self
                .attestation_provers
                .contains_key(&quorum_decided_marker(height, version, state_root))
    }
}

/// What an attestation already in the book means to an evidence check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BookedSlot {
    /// The slot is taken, whatever stands in it.
    Taken,
    /// A vote in a quorum round: a slot one prover filled before the domain
    /// asked for a quorum still takes votes for the same root.
    Confirmable,
    /// A read of the evidence against the book: nothing is written.
    Readable,
}

fn quorum_decided_marker(height: u64, version: u32, state_root: &[u8; 32]) -> [u8; 32] {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_EXTERNAL_QUORUM_DECIDED_V1".as_slice(),
        &height.to_le_bytes(),
        &version.to_le_bytes(),
        state_root.as_slice(),
    ])
}

fn slashed_claim_tombstone(height: u64, version: u32, state_root: &[u8; 32]) -> [u8; 32] {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_EXTERNAL_WITHDRAWN_CLAIM_V1".as_slice(),
        &height.to_le_bytes(),
        &version.to_le_bytes(),
        state_root.as_slice(),
    ])
}

/// Lowercase hex, for error messages. Local rather than imported so this
/// module does not depend on a display helper that may itself change format.
#[must_use]
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// The backing an adapter reports when it has none yet. Exposed so a test can
/// build an attestation without inventing a shape.
#[must_use]
pub fn no_backing() -> SecurityBacking {
    SecurityBacking::None
}

#[cfg(test)]
mod tests {
    // The R3 registry had no direct tests at all - the
    // prior header, quorum and encoding defects are all caught by these probes.
    use super::*;
    use crate::cross_domain::external::selftest::{admit, FaultProbe};
    use crate::cross_domain::external::spec::{
        FinalityKind, TimeUnit, TrustModel, VerificationPolicy,
    };
    use crate::cross_domain::external::versioning::VersionPolicy;
    use crate::cross_domain::external::{ChallengeReward, DomainEconomics, ProverFee};
    use crate::cross_domain::AdapterId;

    struct Fix;

    impl crate::cross_domain::external::spec::ExternalFinalityAdapter for Fix {
        fn descriptor(&self) -> AdapterDescriptor {
            AdapterDescriptor {
                id: AdapterId::from_name("fix"),
                name: "fix".to_string(),
                adapter_version: 1,
                accepted_evidence_versions: vec![1],
                consensus_kind: "none".to_string(),
                finality_kind: FinalityKind::Proven,
                required_depth: 0,
                time_unit: TimeUnit::Height,
                trust_model: TrustModel::Trustless,
            }
        }

        fn verify(
            &self,
            evidence: &RawConsensusEvidence,
            _policy: &VerificationPolicy,
        ) -> Result<FinalityAttestation, AdapterError> {
            if evidence.evidence_version != 1 {
                return Err(AdapterError::UnsupportedEvidenceVersion {
                    version: evidence.evidence_version,
                    accepted: "1".to_string(),
                });
            }
            if evidence.payload == b"golden" {
                Ok(FinalityAttestation {
                    adapter: AdapterId::from_name("fix"),
                    domain: DomainKey::from_parts(&AdapterId::from_name("fix"), &evidence.network),
                    height: evidence.declared_height,
                    state_root: evidence.declared_root,
                    attested_block_hash: None,
                    attested_event_root: None,
                    attested_tx_root: None,
                    finalized_at: evidence.declared_height,
                    time_unit: TimeUnit::Height,
                    security: crate::cross_domain::external::spec::SecurityBacking::None,
                    evidence_digest: evidence.digest(),
                    adapter_version: 1,
                    evidence_version: 1,
                })
            } else {
                Err(AdapterError::ConsensusRule {
                    rule: "only the golden payload".to_string(),
                })
            }
        }

        fn fault_probes(&self) -> Vec<FaultProbe> {
            vec![FaultProbe {
                name: "a corrupted payload is refused".to_string(),
                patch: crate::cross_domain::external::selftest::BytePatch::InPayload {
                    offset: 0,
                    bytes: vec![0xFF],
                },
                expect: crate::cross_domain::external::selftest::ExpectedRefusal::Any,
            }]
        }

        fn golden_evidence(&self) -> Option<RawConsensusEvidence> {
            Some(RawConsensusEvidence {
                adapter: AdapterId::from_name("fix"),
                evidence_version: 1,
                network: "testnet".to_string(),
                payload: b"golden".to_vec(),
                declared_height: 1,
                declared_root: [2; 32],
                submitter: Address::from([7u8; 32]),
            })
        }
    }

    fn economics() -> DomainEconomics {
        DomainEconomics {
            routing_ceiling_atoms: 1_000,
            fee: ProverFee {
                base_atoms: 1,
                value_bps: 10,
            },
            challenge: ChallengeReward {
                bps_of_slash: 1_000,
                floor_atoms: 5,
            },
            unbonding_heights: 100,
        }
    }

    /// A registered domain with one bonded prover, plus the accepted
    /// attestation that prover carried.
    fn registered() -> (ExternalDomainRegistry, DomainKey, FinalityAttestation) {
        let mut registry = ExternalDomainRegistry::new();
        let admission = admit(&Fix, &VerificationPolicy::strict(10));
        assert!(admission.admitted, "the fixture adapter must admit");
        let econ = economics();
        let bond = econ.required_bond_atoms();
        let key = registry
            .register(
                "testnet",
                Fix.descriptor(),
                econ,
                VersionPolicy::single(AdapterId::from_name("fix"), 1, 100),
                &admission,
                bond,
                Address::from([7u8; 32]),
            )
            .expect("a fresh domain registers");
        let att = Fix
            .verify(
                &Fix.golden_evidence().expect("the fixture has golden"),
                &VerificationPolicy::strict(10),
            )
            .expect("the golden verifies");
        registry
            .commit_attestation(&att, Address::from([7u8; 32]))
            .expect("the accepted attestation commits");
        (registry, key, att)
    }

    #[test]
    fn a_leaving_bond_stays_slashable_and_returns_only_its_live_part_after_the_window() {
        let (mut registry, key, att) = registered();
        let prover = Address::from([7u8; 32]);
        let posted = registry.domain(&key).expect("domain").record.bond_atoms;
        assert_eq!(
            registry.withdraw_bond(&key, prover, 0, 100, false),
            Err(RegistryError::NoUnbondPending(hex(prover.as_bytes())))
        );
        assert_eq!(registry.request_unbond(&key, prover, 5), Ok(5));
        assert_eq!(
            registry.domain(&key).expect("domain").record.bond_atoms,
            posted,
            "starting an exit releases nothing"
        );
        assert_eq!(
            registry.request_unbond(&key, prover, 6),
            Err(RegistryError::UnbondAlreadyAnnounced(
                hex(prover.as_bytes())
            ))
        );
        // A fault proof landing inside the window still cuts the bond.
        let (taken, _) = registry
            .slash(
                &key,
                prover,
                att.evidence_digest,
                50,
                Address::from([9u8; 32]),
            )
            .expect("a leaving bond is still slashable");
        assert!(taken > 0);
        assert_eq!(
            registry.withdraw_bond(&key, prover, 104, 100, false),
            Err(RegistryError::UnbondingWindowOpen {
                began: 5,
                matures: 105
            })
        );
        let freed = registry
            .withdraw_bond(&key, prover, 105, 100, false)
            .expect("a matured exit releases the bond");
        assert_eq!(freed, posted - taken, "never the slashed part");
        let reg = registry.domain(&key).expect("domain");
        assert!(!reg.provers.contains_key(&prover));
        assert_eq!(reg.record.bond_atoms, 0);
    }

    /// Only a registrant ends a fault and only a vote ends an isolation, so a
    /// bond that waited for either could wait for ever. The window is what a
    /// dispute gets, in every state of the domain.
    #[test]
    fn no_state_of_the_domain_holds_a_bond_past_its_window() {
        let prover = Address::from([7u8; 32]);
        for state in [
            DomainState::Registered,
            DomainState::Admitted,
            DomainState::Active,
            DomainState::Faulted,
            DomainState::QuantumIsolated,
        ] {
            let (mut registry, key, att) = registered();
            registry.domain_mut(&key).expect("domain").record.state = state;
            assert_eq!(registry.request_unbond(&key, prover, 3), Ok(3), "{state:?}");
            assert!(matches!(
                registry.withdraw_bond(&key, prover, 102, 100, false),
                Err(RegistryError::UnbondingWindowOpen { .. })
            ));
            let mut challenged = registry.clone();
            let (taken, _) = challenged
                .slash(
                    &key,
                    prover,
                    att.evidence_digest,
                    50,
                    Address::from([9u8; 32]),
                )
                .expect("a leaving bond answers in every state");
            assert!(taken > 0, "{state:?}");
            assert!(registry
                .withdraw_bond(&key, prover, 103, 100, false)
                .is_ok_and(|freed| freed > 0));
        }
        let (mut registry, key, _) = registered();
        assert!(matches!(
            registry.request_unbond(&key, Address::from([3u8; 32]), 0),
            Err(RegistryError::UnknownProver(_))
        ));
        registry.request_unbond(&key, prover, 0).expect("exit");
        assert_eq!(
            registry.withdraw_bond(&key, prover, 500, 100, true),
            Err(RegistryError::OpenRoundBlocksExit)
        );
    }

    /// A prover that has begun to leave carries nothing new: its window would
    /// not cover what it brought on the last day.
    #[test]
    fn a_leaving_prover_carries_no_new_evidence() {
        let (mut registry, key, _) = registered();
        let prover = Address::from([7u8; 32]);
        let reg = registry.domain(&key).expect("domain");
        let bond = reg.provers[&prover].clone();
        let mut evidence = Fix.golden_evidence().expect("the fixture has golden");
        evidence.submitter = prover;
        let policy = VerificationPolicy::strict(10);
        let carried = |registry: &ExternalDomainRegistry, bond: &ProverBond| {
            let reg = registry.domain(&key).expect("domain");
            registry.check(
                &Fix,
                &reg.record.descriptor,
                &reg.versions,
                &reg.economics,
                Some(bond),
                &evidence,
                &policy,
                BookedSlot::Readable,
            )
        };
        carried(&registry, &bond).expect("a standing prover carries it");
        registry.request_unbond(&key, prover, 4).expect("exit");
        let leaving = registry.domain(&key).expect("domain").provers[&prover].clone();
        assert_eq!(
            carried(&registry, &leaving).expect_err("a leaving prover is refused"),
            RegistryError::ProverLeaving(hex(prover.as_bytes()))
        );
    }

    /// A claim proven false after its carrier left takes no bond, and still
    /// goes from the book.
    #[test]
    fn a_false_claim_leaves_the_book_when_its_carrier_is_gone() {
        let (mut registry, key, att) = registered();
        let prover = Address::from([7u8; 32]);
        registry.request_unbond(&key, prover, 0).expect("exit");
        registry
            .withdraw_bond(&key, prover, 100, 100, false)
            .expect("the window has passed");
        let refute = |registry: &mut ExternalDomainRegistry| {
            registry.slash(
                &key,
                prover,
                att.evidence_digest,
                50,
                Address::from([9u8; 32]),
            )
        };
        assert_eq!(refute(&mut registry), Ok((0, 0)));
        let reg = registry.domain(&key).expect("domain");
        assert!(reg.attestations.is_empty());
        assert!(refute(&mut registry).is_err(), "once is enough");
    }

    #[test]
    fn retirement_starts_every_exit_and_releases_bonds_after_the_window() {
        let (mut registry, key, _) = registered();
        let prover = Address::from([7u8; 32]);
        assert_eq!(
            registry.retire(&key, "   ", 10),
            Err(RegistryError::RetireReasonEmpty)
        );
        let long = "x".repeat(ExternalDomainRegistry::MAX_RETIRE_REASON_BYTES + 1);
        assert!(matches!(
            registry.retire(&key, &long, 10),
            Err(RegistryError::RetireReasonTooLong { .. })
        ));
        registry
            .retire(&key, "the adapter is no longer maintained", 10)
            .expect("a serving domain retires");
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(reg.record.state, DomainState::Retired);
        let last = reg.record.history.last().expect("history");
        assert_eq!(last.to, DomainState::Retired);
        assert_eq!(reg.provers[&prover].unbonding_epoch, Some(10));
        assert!(matches!(
            registry.retire(&key, "again", 11),
            Err(RegistryError::NotServing { .. })
        ));
        assert!(matches!(
            registry.request_unbond(&key, prover, 11),
            Err(RegistryError::UnbondAlreadyAnnounced(_))
        ));
        assert!(matches!(
            registry.withdraw_bond(&key, prover, 109, 100, false),
            Err(RegistryError::UnbondingWindowOpen { .. })
        ));
        assert!(registry
            .withdraw_bond(&key, prover, 110, 100, false)
            .is_ok());

        // Retiring out of a dispute starts the window and nothing more.
        let (mut registry, key, _) = registered();
        registry.mark_faulted(&key, "dispute").expect("fault");
        registry.retire(&key, "leaving", 0).expect("it retires");
        assert!(matches!(
            registry.withdraw_bond(&key, prover, 99, 100, false),
            Err(RegistryError::UnbondingWindowOpen { .. })
        ));
    }

    #[test]
    fn slash_charges_the_carrier_and_withdraws_the_attestation() {
        let (mut registry, key, att) = registered();
        let initial_bond = registry.domain(&key).expect("domain").record.bond_atoms;
        let (taken, reward) = registry
            .slash(
                &key,
                Address::from([7u8; 32]),
                att.evidence_digest,
                50,
                Address::from([9u8; 32]),
            )
            .expect("the carrier of an accepted attestation is slashable");
        assert!(taken > 0, "the slash must take something");
        assert!(reward <= taken, "the reward can never exceed the slash");
        // The contradicted attestation is withdrawn -
        // `latest_attestation` must not keep serving it as valid.
        let reg = registry.domain(&key).expect("domain");
        assert!(
            reg.latest_attestation().is_none(),
            "a slashed attestation must not be served"
        );
        let live_after_slash = initial_bond.saturating_sub(taken);
        assert_eq!(
            reg.record.bond_atoms, live_after_slash,
            "DomainRecord.bond_atoms must reflect live unslashed bond after slash"
        );
        assert_eq!(
            crate::cross_domain::external::profile::profile_of(&reg.record).bond_atoms,
            live_after_slash
        );

        // Bonding a second prover updates both live bond total and poster count.
        registry
            .bond_prover(&key, Address::from([8u8; 32]), initial_bond)
            .expect("second prover bonds");
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(
            reg.record.bond_atoms,
            live_after_slash.saturating_add(initial_bond)
        );
        assert_eq!(reg.record.bond_posters, 2);

        // The second prover carries its own accepted attestation; slashing
        // names that carried digest, never a guessed one.
        let mut second = att.clone();
        second.height = att.height.saturating_add(1);
        second.finalized_at = att.finalized_at.saturating_add(1);
        second.state_root = [0xAD; 32];
        second.evidence_digest = [0xAE; 32];
        registry
            .commit_attestation(&second, Address::from([8u8; 32]))
            .expect("the second prover's attestation commits");
        assert!(matches!(
            registry.slash_verified_contradiction(
                &key,
                Address::from([8u8; 32]),
                [0xAF; 32],
                u128::MAX,
                Address::from([9u8; 32]),
            ),
            Err(RegistryError::Adapter(AdapterError::DeclarationMismatch {
                field: "evidence_digest"
            }))
        ));

        // The verified-intake handoff slashes the second prover's full bond,
        // dropping its live contribution and active poster count back to 1.
        let (verified_taken, _) = registry
            .slash_verified_contradiction(
                &key,
                Address::from([8u8; 32]),
                [0xAE; 32],
                u128::MAX,
                Address::from([9u8; 32]),
            )
            .expect("verified contradiction slashes second prover");
        assert_eq!(verified_taken, initial_bond);
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(reg.record.bond_atoms, live_after_slash);
        assert_eq!(reg.record.bond_posters, 1);
    }

    #[test]
    fn slash_names_the_carrier_not_a_guess() {
        let (mut registry, key, att) = registered();
        let err = registry
            .slash(
                &key,
                Address::from([8u8; 32]),
                att.evidence_digest,
                50,
                Address::from([9u8; 32]),
            )
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::AttestationProverMismatch { .. }),
            "charging a bond that did not carry the attestation is confiscation, got: {err:?}"
        );
        let err = registry
            .slash(
                &key,
                Address::from([7u8; 32]),
                [0xEE; 32],
                50,
                Address::from([9u8; 32]),
            )
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::Adapter(_)),
            "slashing for something that never landed is refused, got: {err:?}"
        );
    }

    #[test]
    fn one_digest_is_slashed_once() {
        let (mut registry, key, att) = registered();
        registry
            .slash(
                &key,
                Address::from([7u8; 32]),
                att.evidence_digest,
                10,
                Address::from([9u8; 32]),
            )
            .expect("first slash");
        let err = registry
            .slash(
                &key,
                Address::from([7u8; 32]),
                att.evidence_digest,
                10,
                Address::from([9u8; 32]),
            )
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::AlreadySlashed { .. }),
            "the same evidence must not empty a bond twice, got: {err:?}"
        );
    }

    /// Re-admission refuses a blank reason, and never reopens a domain the
    /// quantum alarm isolated or one that retired.
    #[test]
    fn readmit_refuses_a_blank_reason_and_an_isolated_domain() {
        let (mut registry, key, _att) = registered();
        let admission = admit(&Fix, &VerificationPolicy::strict(10));
        registry
            .mark_faulted(&key, "blank reason check")
            .expect("faults");
        assert_eq!(
            registry.readmit(&key, &admission, "  \t\n"),
            Err(RegistryError::ReadmitReasonEmpty)
        );
        assert_eq!(
            registry.isolate_classical_domains(),
            0,
            "a faulted domain is not serving"
        );
        registry
            .readmit(&key, &admission, "reopen")
            .expect("a faulted domain reopens");
        assert_eq!(
            registry.isolate_classical_domains(),
            1,
            "a domain that has shown no post-quantum scheme is isolated"
        );
        assert!(matches!(
            registry.readmit(&key, &admission, "bypass the alarm"),
            Err(RegistryError::NotServing { .. })
        ));
        // The decision that lifts the alarm moves the domain to Faulted, and
        // only its operator's readmission brings it back.
        assert_eq!(registry.release_quantum_isolation(), 1);
        assert_eq!(registry.release_quantum_isolation(), 0);
        assert_eq!(
            registry.domain(&key).map(|r| r.record.state),
            Some(DomainState::Faulted)
        );
        registry
            .readmit(&key, &admission, "the alarm was lifted")
            .expect("readmitted after the lift");
    }

    #[test]
    fn readmit_reopens_a_faulted_domain_but_is_not_an_edit() {
        let (mut registry, key, _att) = registered();
        let admission = admit(&Fix, &VerificationPolicy::strict(10));
        // A serving domain cannot be "re-admitted" with the identical report
        // - that is not a readmission, it is nothing.
        let err = registry.readmit(&key, &admission, "no reason").unwrap_err();
        assert!(
            matches!(err, RegistryError::AdmissionDigestMismatch { .. })
                || matches!(err, RegistryError::Adapter(_))
                || matches!(err, RegistryError::InvalidVersionPolicy),
            "an identical report on a serving domain is refused, got: {err:?}"
        );
        registry.mark_faulted(&key, "test").expect("faults");
        // no:: the exit from Faulted WORKS even though
        // admission is deterministic - the same digest is exactly what a
        // Faulted domain re-presents.
        registry
            .readmit(&key, &admission, "probes fixed nothing; state restored")
            .expect("a Faulted domain readmits under the same admission");
        let reg = registry.domain(&key).expect("domain");
        assert!(
            reg.record.state.serves(),
            "after readmit the domain serves again"
        );
    }

    #[test]
    fn a_faulted_domain_takes_no_new_attestation() {
        let (mut registry, key, _att) = registered();
        registry.mark_faulted(&key, "dispute").expect("faults");
        registry.mark_faulted(&key, "again").expect("not an error");
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(reg.record.state, DomainState::Faulted);
        let faults: Vec<_> = reg
            .record
            .history
            .iter()
            .filter(|e| e.to == DomainState::Faulted)
            .collect();
        assert_eq!(faults.len(), 1, "the fault is recorded once, not stacked");
        let mut other = Fix
            .verify(
                &Fix.golden_evidence().expect("golden"),
                &VerificationPolicy::strict(10),
            )
            .expect("golden verifies");
        other.height = 2;
        other.evidence_version = 1;
        let err = registry
            .commit_attestation(&other, Address::from([7u8; 32]))
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::NotServing { .. }),
            "a Faulted domain must not commit, got: {err:?}"
        );
    }

    #[test]
    fn the_duplicate_slot_rule_holds() {
        let (mut registry, _key, att) = registered();
        let err = registry
            .commit_attestation(&att, Address::from([7u8; 32]))
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::DuplicateAttestation { .. }),
            "one slot, one attestation, got: {err:?}"
        );
        let mut v2 = att.clone();
        v2.evidence_version = 2;
        // A different evidence version is a different slot and commits.
        registry
            .commit_attestation(&v2, Address::from([7u8; 32]))
            .expect("version 2 has its own slot");
    }

    #[test]
    fn a_policy_swap_stays_on_the_adapter() {
        let (mut registry, key, _att) = registered();
        let err = registry
            .set_version_policy(
                &key,
                VersionPolicy::single(AdapterId::from_name("other"), 1, 100),
            )
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::DescriptorMismatch { .. }),
            "a policy for another adapter is a swap, not a fork, got: {err:?}"
        );
        let err = registry
            .set_version_policy(
                &key,
                VersionPolicy {
                    windows: Vec::new(),
                    ..VersionPolicy::single(AdapterId::from_name("fix"), 1, 100)
                },
            )
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::InvalidVersionPolicy),
            "an inconsistent policy is refused, got: {err:?}"
        );
        registry
            .set_version_policy(
                &key,
                VersionPolicy::single(AdapterId::from_name("fix"), 1, 100),
            )
            .expect("the sanctioned mutation installs");
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(reg.record.accepted_evidence_versions, vec![1]);
    }

    #[test]
    fn intake_state_round_trips_through_bincode() {
        let (registry, key, _att) = registered();
        let state = crate::cross_domain::external::intake::IntakeState {
            registry,
            ..Default::default()
        };
        let bytes = bincode::serialize(&state).expect("serialises");
        let back: crate::cross_domain::external::intake::IntakeState =
            bincode::deserialize(&bytes).expect("the current shape decodes");
        assert_eq!(state, back, "the consensus state must round trip");
        assert!(back.registry.domain(&key).is_some());
    }

    /// A slot whose accepted successor of the same version descends from
    /// another block reads superseded; a successor built on it keeps it live;
    /// withdrawing the successor drops its parent with it.
    #[test]
    fn a_slot_contradicted_by_its_successor_reads_superseded() {
        use crate::cross_domain::external::slot_validity::SlotStatus;
        let (mut registry, key, att) = registered();
        let slot = (att.height, att.evidence_version);
        let next_slot = (att.height + 1, att.evidence_version);
        {
            let reg = registry.domain_mut(&key).expect("domain");
            reg.attestations
                .get_mut(&slot)
                .expect("slot")
                .attested_block_hash = Some([0xA1; 32]);
            let mut next = att;
            next.height += 1;
            next.attested_block_hash = Some([0xB2; 32]);
            next.evidence_digest = [0xD1; 32];
            reg.attestation_provers
                .insert([0xD1; 32], Address::from([7; 32]));
            reg.attestations.insert(next_slot, next);
            reg.attested_parents.insert(next_slot, [0xA1; 32]);
        }
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(reg.slot_status(slot.0, slot.1), SlotStatus::Live);
        assert!(reg.contradicted_slots().is_empty());

        registry
            .domain_mut(&key)
            .expect("domain")
            .attested_parents
            .insert(next_slot, [0xEE; 32]);
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(
            reg.slot_status(slot.0, slot.1),
            SlotStatus::Superseded {
                at_height: next_slot.0,
                parent: [0xEE; 32]
            }
        );
        assert_eq!(reg.contradicted_slots().len(), 1);
        // A slashed successor stops speaking about the slot below it.
        let mut slashed = registry.clone();
        slashed
            .slash(
                &key,
                Address::from([7; 32]),
                [0xD1; 32],
                1,
                Address::from([8; 32]),
            )
            .expect("the successor's claim is withdrawn");
        let after = slashed.domain(&key).expect("domain");
        assert_eq!(after.slot_status(slot.0, slot.1), SlotStatus::Live);
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(reg.slot_status(next_slot.0, next_slot.1), SlotStatus::Live);

        registry
            .withdraw_outworked(&key, &[next_slot])
            .expect("withdraw");
        let reg = registry.domain(&key).expect("domain");
        assert!(!reg.attested_parents.contains_key(&next_slot));
        assert_eq!(reg.slot_status(slot.0, slot.1), SlotStatus::Live);
    }

    #[test]
    fn slashed_attestation_cannot_be_resubmitted_or_served_again() {
        let (mut registry, key, att) = registered();
        let prover = Address::from([7u8; 32]);
        let challenger = Address::from([8u8; 32]);
        assert!(registry
            .domain(&key)
            .unwrap()
            .latest_attestation()
            .is_some());

        registry
            .slash(&key, prover, att.evidence_digest, 50, challenger)
            .expect("slash succeeds");
        assert!(
            registry
                .domain(&key)
                .unwrap()
                .latest_attestation()
                .is_none(),
            "slashed attestation must be withdrawn from latest_attestation"
        );

        // Even with a fresh well-bonded prover submitting the byte-identical
        // fraud-proven evidence, both `submit` and `commit_attestation` must refuse.
        let second_prover = Address::from([9u8; 32]);
        let required = registry
            .domain(&key)
            .unwrap()
            .economics
            .required_bond_atoms();
        registry
            .bond_prover(&key, second_prover, required)
            .expect("bond second prover");
        let original_evidence = Fix.golden_evidence().expect("golden");
        assert_eq!(original_evidence.digest(), att.evidence_digest);
        let err = registry
            .submit(&Fix, &original_evidence, &VerificationPolicy::strict(10))
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::DuplicateAttestation { .. }),
            "re-submitting slashed evidence must be refused, got: {err:?}"
        );
        let commit_err = registry
            .commit_attestation(&att, second_prover)
            .unwrap_err();
        assert!(
            matches!(commit_err, RegistryError::DuplicateAttestation { .. }),
            "re-committing slashed attestation must be refused, got: {commit_err:?}"
        );
        assert!(
            registry
                .domain(&key)
                .unwrap()
                .latest_attestation()
                .is_none(),
            "latest_attestation must stay empty after rejected replay"
        );
    }

    #[test]
    fn readmit_and_last_accepted_height_monotonicity() {
        let (mut registry, key, att) = registered();
        // Advance height to 50, then commit an older historical height 10:
        // `last_accepted_height` must stay at 50 rather than rewinding to 10.
        let mut h50 = att.clone();
        h50.height = 50;
        h50.evidence_digest = [0x50; 32];
        registry
            .commit_attestation(&h50, Address::from([7u8; 32]))
            .unwrap();
        assert_eq!(
            registry.domain(&key).unwrap().record.last_accepted_height,
            Some(50)
        );

        let mut h10 = att;
        h10.height = 10;
        h10.evidence_digest = [0x10; 32];
        registry
            .commit_attestation(&h10, Address::from([7u8; 32]))
            .unwrap();
        assert_eq!(
            registry.domain(&key).unwrap().record.last_accepted_height,
            Some(50),
            "historical attestation must not rewind last_accepted_height"
        );

        // Fault the domain and verify forged 0-probe or mismatched-version
        // AdmissionReports cannot reopen it.
        registry.mark_faulted(&key, "fault").unwrap();
        let zero_probes = AdmissionReport {
            adapter_version: 1,
            evidence_version: 1,
            golden_verified: true,
            probes: Vec::new(),
            probe_commitment: [0; 32],
            admitted: true,
        };
        assert!(registry.readmit(&key, &zero_probes, "forged").is_err());

        let mut wrong_ver = admit(&Fix, &VerificationPolicy::strict(10));
        wrong_ver.evidence_version = 99;
        assert!(registry.readmit(&key, &wrong_ver, "wrong-ev").is_err());

        let mut wrong_av = admit(&Fix, &VerificationPolicy::strict(10));
        wrong_av.adapter_version = 2;
        assert!(registry.readmit(&key, &wrong_av, "wrong-av").is_err());
    }

    #[test]
    fn quorum_decided_slot_evaluates_for_commitment_until_slashed() {
        let (mut registry, key, att) = registered();
        let prover = Address::from([7u8; 32]);
        let challenger = Address::from([8u8; 32]);
        let evidence = Fix.golden_evidence().expect("golden");
        let policy = VerificationPolicy::strict(10);

        // Intake evaluation still refuses a slot already occupied.
        let dup_err = registry.evaluate(&Fix, &evidence, &policy).unwrap_err();
        assert!(matches!(
            dup_err,
            RegistryError::DuplicateAttestation { .. }
        ));

        // Commitment evaluation allows an already-occupied intake slot (whether
        // quorum-decided or single-prover) while still checking adapter, version
        // window, and prover bond.
        let evaluated = registry
            .evaluate_for_commitment(&Fix, &evidence, &policy)
            .expect("existing slot must evaluate cleanly for commitment");
        assert_eq!(evaluated.state_root, att.state_root);

        // Once fraud-slashed, commitment evaluation must still refuse the claim.
        registry
            .slash(&key, prover, att.evidence_digest, 50, challenger)
            .expect("slash succeeds");
        let slashed_err = registry
            .evaluate_for_commitment(&Fix, &evidence, &policy)
            .unwrap_err();
        assert!(matches!(
            slashed_err,
            RegistryError::DuplicateAttestation { .. }
        ));
    }

    /// The fixture adapter with the backing of the caller's choosing. It
    /// ignores the policy exactly as [`Fix`] does, which is the point: it
    /// stands in for an adapter that forgot the rule, so the test measures
    /// what the registry does on its own.
    struct FixBacked(crate::cross_domain::external::spec::SecurityBacking);

    impl crate::cross_domain::external::spec::ExternalFinalityAdapter for FixBacked {
        fn descriptor(&self) -> AdapterDescriptor {
            Fix.descriptor()
        }

        fn verify(
            &self,
            evidence: &RawConsensusEvidence,
            policy: &VerificationPolicy,
        ) -> Result<FinalityAttestation, AdapterError> {
            let mut attestation = Fix.verify(evidence, policy)?;
            attestation.security = self.0;
            Ok(attestation)
        }

        fn fault_probes(&self) -> Vec<FaultProbe> {
            Fix.fault_probes()
        }

        fn golden_evidence(&self) -> Option<RawConsensusEvidence> {
            Fix.golden_evidence()
        }
    }

    /// A registered domain with one bonded prover and no attestation yet, so
    /// the golden evidence is still free to submit.
    fn registered_empty() -> (ExternalDomainRegistry, DomainKey) {
        let mut registry = ExternalDomainRegistry::new();
        let admission = admit(&Fix, &VerificationPolicy::strict(10));
        assert!(admission.admitted, "the fixture adapter must admit");
        let econ = economics();
        let bond = econ.required_bond_atoms();
        let key = registry
            .register(
                "testnet",
                Fix.descriptor(),
                econ,
                VersionPolicy::single(AdapterId::from_name("fix"), 1, 100),
                &admission,
                bond,
                Address::from([7u8; 32]),
            )
            .expect("a fresh domain registers");
        (registry, key)
    }

    fn slashable_policy() -> VerificationPolicy {
        VerificationPolicy {
            require_slashable: true,
            ..VerificationPolicy::strict(10)
        }
    }

    /// The caller demanded slashable backing; the adapter ignored the demand
    /// and attested none. The registry must refuse on its own, record the
    /// refusal, and store nothing - on both the commit path and the
    /// verification-only path the quorum uses.
    #[test]
    fn the_registry_refuses_an_unslashable_backing_the_policy_forbids() {
        use crate::cross_domain::external::spec::{ProofSystem, SecurityBacking};
        use crate::crypto::facts::ObservedScheme;
        use crate::crypto::scheme::SchemeId;

        let unslashable = [
            SecurityBacking::None,
            SecurityBacking::Authority { count: 4 },
            SecurityBacking::Work {
                difficulty_bits: 80,
            },
            SecurityBacking::Zk {
                system: ProofSystem::Stark,
                public_inputs_digest: [3; 32],
            },
            SecurityBacking::SignatureSet {
                scheme: ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG),
                signers: 512,
                required: 342,
                total_weight: 512,
                slashable: false,
            },
        ];
        for backing in unslashable {
            let (mut registry, key) = registered_empty();
            let adapter = FixBacked(backing);
            let golden = adapter.golden_evidence().expect("golden");
            assert!(
                adapter.verify(&golden, &slashable_policy()).is_ok(),
                "the fixture must ignore the policy, or the test measures the adapter"
            );

            let err = registry
                .evaluate(&adapter, &golden, &slashable_policy())
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    RegistryError::Adapter(AdapterError::UnslashableBacking)
                ),
                "evaluate must refuse {backing:?} under require_slashable, got: {err:?}"
            );

            let err = registry
                .submit(&adapter, &golden, &slashable_policy())
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    RegistryError::Adapter(AdapterError::UnslashableBacking)
                ),
                "submit must refuse {backing:?} under require_slashable, got: {err:?}"
            );
            let reg = registry.domain(&key).expect("domain");
            assert_eq!(reg.record.attestations_accepted, 0, "{backing:?}");
            assert_eq!(reg.record.attestations_refused, 1, "{backing:?}");
            assert!(reg.latest_attestation().is_none(), "{backing:?}");
            assert_eq!(
                reg.record.state,
                DomainState::Admitted,
                "a refusal is not a first acceptance ({backing:?})"
            );
        }
    }

    /// The same evidence under the same demand, with a backing that satisfies
    /// it, and under no demand with a backing that would not: both accepted,
    /// so the rule refuses exactly what the policy names and nothing else.
    #[test]
    fn the_registry_takes_the_backing_the_policy_admits() {
        use crate::cross_domain::external::spec::SecurityBacking;
        use crate::crypto::facts::ObservedScheme;
        use crate::crypto::scheme::SchemeId;

        let bonded = SecurityBacking::SignatureSet {
            scheme: ObservedScheme::Scheme(SchemeId::ED25519),
            signers: 100,
            required: 67,
            total_weight: 100,
            slashable: true,
        };
        let (mut registry, key) = registered_empty();
        let adapter = FixBacked(bonded);
        let golden = adapter.golden_evidence().expect("golden");
        let att = registry
            .submit(&adapter, &golden, &slashable_policy())
            .expect("a slashable signature set satisfies require_slashable");
        assert_eq!(att.security, bonded);
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(reg.record.attestations_accepted, 1);
        assert_eq!(reg.record.attestations_refused, 0);
        assert_eq!(reg.record.last_backing, Some(bonded));

        let (mut registry, key) = registered_empty();
        let golden = Fix.golden_evidence().expect("golden");
        registry
            .submit(&Fix, &golden, &VerificationPolicy::strict(10))
            .expect("without the demand an empty backing is the adapter's business");
        let reg = registry.domain(&key).expect("domain");
        assert_eq!(reg.record.attestations_accepted, 1);
        assert_eq!(reg.record.last_backing, Some(SecurityBacking::None));
    }
}
