//! Adapter admission: how an adapter proves it refuses what it must, before
//! anybody routes value through it.
//!
//! # The model in one sentence
//!
//! An adapter ships a list of **fault probes** - data describing how to
//! corrupt a known-good evidence sample - and admission runs every probe
//! against the adapter and requires a refusal.
//!
//! # Why probes are data and not code
//!
//! The obvious design is a callback: `probes: Vec<Box<dyn Fn(&mut Evidence)>>`.
//! That design cannot be admitted on a chain, because the chain cannot run a
//! callback it did not compile, and it cannot let a third party submit one. It
//! also cannot be replayed: a callback's behaviour can change when the adapter
//! binary is rebuilt, so "it passed admission in March" stops being a
//! statement about the binary running in September.
//!
//! A probe as data is a patch: an offset, a length, replacement bytes. Any
//! node can apply it, run the adapter, and check the refusal - now, later, or
//! against a version the probe author has never seen. The probe set becomes
//! part of the adapter's registration and therefore part of what the bond
//! covers.
//!
//! # Why a golden sample is required
//!
//! A probe suite that refuses everything passes every probe. An adapter whose
//! `verify` always returns `Err` is perfectly self-test-compliant and
//! completely useless. So the harness runs the golden sample first and
//! requires success; only then do the probes mean anything.
//!
//! # What this model does not prove
//!
//! It proves the adapter refuses the faults its author thought of. It does not
//! prove the adapter is correct - no self-test can. That gap is what the bond
//! and the slashing in
//! [`crate::cross_domain::external::prover`] are for: correctness is bought
//! with money at risk, self-tests only make the cheap mistakes expensive to
//! ship.

use crate::core::address::Address;
use crate::cross_domain::external::spec::{
    AdapterError, ExternalFinalityAdapter, RawConsensusEvidence, VerificationPolicy,
};
use serde::{Deserialize, Serialize};

/// One corruption, expressed as data so any node can apply and replay it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultProbe {
    /// Human-readable name. Ends up in the admission report, so it should say
    /// what rule is being probed, not how the bytes are edited.
    pub name: String,
    /// Where the corruption goes.
    pub patch: BytePatch,
    /// What the adapter must answer. A probe that expects a specific variant
    /// is stronger than one that expects "any error": it pins the rule.
    pub expect: ExpectedRefusal,
}

/// A byte-level edit to the evidence envelope.
///
/// Three kinds, because the three ways evidence goes wrong are structurally
/// different: the payload is corrupted, the declaration stops matching the
/// payload, or the envelope metadata is lied about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BytePatch {
    /// Overwrite `bytes` at `offset` inside `payload`. An offset past the end
    /// is itself a probe of the parser's bounds handling, so it is allowed
    /// rather than rejected here.
    InPayload { offset: usize, bytes: Vec<u8> },
    /// Truncate the payload. Probes that a short read is a refusal and not a
    /// partial parse.
    TruncatePayload { keep: usize },
    /// Change the declared height, leaving the payload alone. Probes that the
    /// adapter derives the height instead of believing the envelope.
    DeclaredHeight { value: u64 },
    /// Change the declared root, leaving the payload alone.
    DeclaredRoot { value: [u8; 32] },
    /// Change the evidence version. Probes the version gate specifically: an
    /// adapter that sniffs the format instead of reading the version will
    /// happily parse this.
    EvidenceVersion { value: u32 },
    /// Swap the submitter. Proves that whatever the adapter says about the
    /// submitter is actually enforced, or that it honestly ignores it.
    Submitter { value: Address },
    /// Swap the network label. Probes that one adapter binary cannot be
    /// pointed at a different network and still produce attestations.
    Network { value: String },
}

/// What a probe requires the adapter to answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpectedRefusal {
    /// Any [`AdapterError`] at all.
    Any,
    /// A specific rule must fire. Strongest form; preferred.
    Kind(RefusalKind),
}

/// The refusal categories a probe can pin, mirrored from [`AdapterError`].
///
/// Stable across message wording changes: a probe that matched on an English
/// sentence would break the day somebody improved the sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefusalKind {
    WrongAdapter,
    UnsupportedEvidenceVersion,
    Malformed,
    ConsensusRule,
    DeclarationMismatch,
    InsufficientDepth,
    Stale,
    UnslashableBacking,
    Crypto,
    Unavailable,
}

impl RefusalKind {
    #[must_use]
    pub const fn of(err: &AdapterError) -> Self {
        match err {
            AdapterError::WrongAdapter { .. } => Self::WrongAdapter,
            AdapterError::UnsupportedEvidenceVersion { .. } => Self::UnsupportedEvidenceVersion,
            AdapterError::Malformed { .. } => Self::Malformed,
            AdapterError::ConsensusRule { .. } => Self::ConsensusRule,
            AdapterError::DeclarationMismatch { .. } => Self::DeclarationMismatch,
            AdapterError::InsufficientDepth { .. } => Self::InsufficientDepth,
            AdapterError::Stale { .. } => Self::Stale,
            AdapterError::UnslashableBacking => Self::UnslashableBacking,
            AdapterError::Crypto { .. } => Self::Crypto,
            AdapterError::Unavailable { .. } => Self::Unavailable,
        }
    }

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::WrongAdapter => "wrong-adapter",
            Self::UnsupportedEvidenceVersion => "unsupported-evidence-version",
            Self::Malformed => "malformed",
            Self::ConsensusRule => "consensus-rule",
            Self::DeclarationMismatch => "declaration-mismatch",
            Self::InsufficientDepth => "insufficient-depth",
            Self::Stale => "stale",
            Self::UnslashableBacking => "unslashable-backing",
            Self::Crypto => "crypto",
            Self::Unavailable => "unavailable",
        }
    }
}

/// The outcome of running one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeOutcome {
    /// The adapter refused, as required.
    Refused { kind: RefusalKind },
    /// The adapter accepted corrupted evidence. This is the failure the whole
    /// harness exists to catch.
    Accepted,
    /// The adapter refused, but for a different rule than the probe pinned.
    /// Counted as a failure: an adapter that refuses for the wrong reason is
    /// usually refusing for an accidental one, and the accident will move.
    WrongRefusal {
        got: RefusalKind,
        wanted: RefusalKind,
    },
    /// The probe could not be applied - for example a truncation longer than
    /// the payload. Recorded rather than skipped, because a probe that
    /// silently stops applying is a probe that stops protecting.
    NotApplicable { reason: String },
}

impl ProbeOutcome {
    #[must_use]
    pub const fn passed(&self) -> bool {
        matches!(self, Self::Refused { .. })
    }
}

/// The whole admission run, as a record.
///
/// Stored against the domain so a
/// consumer can see not just "admitted" but *what was probed* - an admission
/// over three probes and one over thirty are not the same assurance, and a
/// boolean would hide that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionReport {
    pub adapter_version: u32,
    pub evidence_version: u32,
    /// Whether the golden sample verified. If this is false, everything below
    /// is meaningless and `admitted` must be false.
    pub golden_verified: bool,
    pub probes: Vec<(String, ProbeOutcome)>,
    /// Commits to the exact fault patches and expected refusal kinds that were
    /// run. Names and outcomes alone were insufficient: an author could keep
    /// the same names while swapping a meaningful corruption for a no-op.
    #[serde(default)]
    pub probe_commitment: [u8; 32],
    pub admitted: bool,
}

impl AdmissionReport {
    #[must_use]
    pub fn passed(&self) -> usize {
        self.probes.iter().filter(|(_, o)| o.passed()).count()
    }

    #[must_use]
    pub fn total(&self) -> usize {
        self.probes.len()
    }

    /// Names of the probes that did not pass, in run order, so a refusal
    /// can say which corruption the adapter mishandled instead of only how
    /// many.
    #[must_use]
    pub fn failing_probe_names(&self) -> Vec<String> {
        self.probes
            .iter()
            .filter(|(_, outcome)| !outcome.passed())
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// The digest a registration commits to. A domain's bond covers this
    /// digest, so changing the probe set after admission is a new admission,
    /// not an edit.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut acc = crate::core::hash::hash_fields_bytes(&[
            b"bud-adapter-admission-v1",
            &self.adapter_version.to_le_bytes(),
            &self.evidence_version.to_le_bytes(),
            &[u8::from(self.golden_verified)],
            &(self.probes.len() as u64).to_le_bytes(),
            &self.probe_commitment,
        ]);
        for (name, outcome) in &self.probes {
            acc = crate::core::hash::hash_fields_bytes(&[
                &acc,
                name.as_bytes(),
                outcome_label(outcome).as_bytes(),
            ]);
        }
        acc
    }
}

/// A short stable label for an outcome, so the digest does not depend on
/// `Debug` formatting.
#[must_use]
fn outcome_label(outcome: &ProbeOutcome) -> String {
    match outcome {
        ProbeOutcome::Refused { kind } => format!("refused:{}", kind.as_str()),
        ProbeOutcome::Accepted => "accepted".to_string(),
        ProbeOutcome::WrongRefusal { got, wanted } => {
            format!("wrong:{}!={}", got.as_str(), wanted.as_str())
        }
        ProbeOutcome::NotApplicable { .. } => "not applicable".to_string(),
    }
}

/// Applies a patch to an evidence sample, producing the corrupted copy.
///
/// Returns the sample or a reason it could not be applied. Never panics and
/// never silently does nothing: a patch that cannot be applied is reported so the
/// harness can record it.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn apply_patch(
    evidence: &RawConsensusEvidence,
    patch: &BytePatch,
) -> Result<RawConsensusEvidence, String> {
    let mut out = evidence.clone();
    match patch {
        BytePatch::InPayload { offset, bytes } => {
            if bytes.is_empty() {
                return Err("in-payload patch must overwrite at least one byte".to_string());
            }
            let end = offset.saturating_add(bytes.len());
            if end > out.payload.len() {
                return Err(format!(
                    "patch {offset}..{end} is past the payload's {} bytes",
                    out.payload.len()
                ));
            }
            let Some(window) = out.payload.get_mut(*offset..end) else {
                return Err("payload window is not in range".to_string());
            };
            if window == bytes.as_slice() {
                return Err(
                    "in-payload patch is a no-op: window already equals patch bytes".to_string(),
                );
            }
            window.copy_from_slice(bytes);
        }
        BytePatch::TruncatePayload { keep } => {
            if *keep >= out.payload.len() {
                return Err(format!(
                    "truncate keep {keep} must be strictly less than payload's {} bytes",
                    out.payload.len()
                ));
            }
            out.payload.truncate(*keep);
        }
        BytePatch::DeclaredHeight { value } => out.declared_height = *value,
        BytePatch::DeclaredRoot { value } => out.declared_root = *value,
        BytePatch::EvidenceVersion { value } => out.evidence_version = *value,
        BytePatch::Submitter { value } => out.submitter = *value,
        BytePatch::Network { value } => out.network.clone_from(value),
    }
    Ok(out)
}

/// Runs one probe against an adapter.
#[must_use]
pub fn run_probe(
    adapter: &dyn ExternalFinalityAdapter,
    golden: &RawConsensusEvidence,
    probe: &FaultProbe,
    policy: &VerificationPolicy,
) -> ProbeOutcome {
    let corrupted = match apply_patch(golden, &probe.patch) {
        Ok(c) => c,
        Err(reason) => {
            return ProbeOutcome::NotApplicable { reason };
        }
    };
    match adapter.verify(&corrupted, policy) {
        Ok(_) => ProbeOutcome::Accepted,
        Err(err) => {
            let got = RefusalKind::of(&err);
            match &probe.expect {
                ExpectedRefusal::Any => ProbeOutcome::Refused { kind: got },
                ExpectedRefusal::Kind(wanted) => {
                    if got == *wanted {
                        ProbeOutcome::Refused { kind: got }
                    } else {
                        ProbeOutcome::WrongRefusal {
                            got,
                            wanted: *wanted,
                        }
                    }
                }
            }
        }
    }
}

/// Commits to probe patches without relying on debug formatting. The exact
/// byte mutation is consensus data: a registration that only commits to the
/// display name can silently weaken its own admission suite.
#[must_use]
fn probe_commitment(probes: &[FaultProbe]) -> [u8; 32] {
    let mut acc = crate::core::hash::hash_fields_bytes(&[
        b"bud-admission-probes-v1",
        &(probes.len() as u64).to_le_bytes(),
    ]);
    for probe in probes {
        let patch = patch_label(&probe.patch);
        let expectation = match &probe.expect {
            ExpectedRefusal::Any => "any".to_string(),
            ExpectedRefusal::Kind(kind) => format!("kind:{}", kind.as_str()),
        };
        acc = crate::core::hash::hash_fields_bytes(&[
            &acc,
            probe.name.as_bytes(),
            patch.as_bytes(),
            expectation.as_bytes(),
        ]);
    }
    acc
}

#[must_use]
fn patch_label(patch: &BytePatch) -> String {
    match patch {
        BytePatch::InPayload { offset, bytes } => {
            format!("payload:{offset}:{}", hex(bytes))
        }
        BytePatch::TruncatePayload { keep } => format!("truncate:{keep}"),
        BytePatch::DeclaredHeight { value } => format!("height:{value}"),
        BytePatch::DeclaredRoot { value } => format!("root:{}", hex(value)),
        BytePatch::EvidenceVersion { value } => format!("version:{value}"),
        BytePatch::Submitter { value } => format!("submitter:{}", hex(value.as_bytes())),
        BytePatch::Network { value } => format!("network:{value}"),
    }
}

#[must_use]
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

fn first_undeclared_version(accepted: &[u32]) -> Option<u32> {
    (0..=u32::MAX)
        .rev()
        .find(|candidate| !accepted.contains(candidate))
}

/// Full admission run returning both the report and observed [`crate::crypto::facts::CryptoFacts`].
///
/// Captures schemes observed while verifying the golden sample so registration doors can seed
/// CRQC isolation class before the first post-registration submission arrives.
#[must_use]
pub fn admit_observed(
    adapter: &dyn ExternalFinalityAdapter,
    policy: &VerificationPolicy,
) -> (AdmissionReport, crate::crypto::facts::CryptoFacts) {
    let descriptor = adapter.descriptor();
    let default_version = descriptor
        .accepted_evidence_versions
        .first()
        .copied()
        .unwrap_or(0);
    let mut observed = crate::crypto::facts::CryptoFacts::new();

    let fault_probes = adapter.fault_probes();
    let probe_commitment = probe_commitment(&fault_probes);
    let Some(golden) = adapter.golden_evidence() else {
        return (
            AdmissionReport {
                adapter_version: descriptor.adapter_version,
                evidence_version: default_version,
                golden_verified: false,
                probes: Vec::new(),
                probe_commitment,
                admitted: false,
            },
            observed,
        );
    };

    let accepted = &descriptor.accepted_evidence_versions;
    let evidence_version = golden.evidence_version;
    let version_declared = !accepted.is_empty() && accepted.contains(&evidence_version);

    // Verify through `verify_observed` and ensure any declared security scheme
    // is faithfully reported to the crypto observer (no silent CRQC omission).
    let golden_verified = if version_declared {
        if let Ok(att) = adapter.verify_observed(&golden, policy, &mut observed) {
            if let Some(declared) = att.security.observed_scheme() {
                if observed.count(declared) == 0 {
                    observed.record(declared);
                }
            }
            true
        } else {
            observed = crate::crypto::facts::CryptoFacts::new();
            false
        }
    } else {
        false
    };
    if !golden_verified {
        // Nothing a probe shows about an adapter that refuses its own sample
        // is worth the work, and the chain runs this for whoever asks.
        return (
            AdmissionReport {
                adapter_version: descriptor.adapter_version,
                evidence_version,
                golden_verified,
                probes: Vec::new(),
                probe_commitment,
                admitted: false,
            },
            observed,
        );
    }
    let bad_version = first_undeclared_version(accepted);
    let refuses_undeclared_version = bad_version.is_some_and(|bad_ver| {
        let mut wrong_ver = golden.clone();
        wrong_ver.evidence_version = bad_ver;
        adapter.verify(&wrong_ver, policy).is_err()
    });

    let mut probes = Vec::with_capacity(fault_probes.len());
    for probe in fault_probes {
        let outcome = run_probe(adapter, &golden, &probe, policy);
        probes.push((probe.name.clone(), outcome));
    }

    let all_passed = probes.iter().all(|(_, o)| o.passed());
    let report = AdmissionReport {
        adapter_version: descriptor.adapter_version,
        evidence_version,
        golden_verified,
        admitted: refuses_undeclared_version && all_passed && !probes.is_empty(),
        probes,
        probe_commitment,
    };
    (report, observed)
}

/// The full admission run.
///
/// The golden check comes first and gates everything: without it, an adapter
/// that refuses every input passes every probe.
#[must_use]
pub fn admit(
    adapter: &dyn ExternalFinalityAdapter,
    policy: &VerificationPolicy,
) -> AdmissionReport {
    admit_observed(adapter, policy).0
}

#[cfg(test)]
mod noop_patch_tests {
    use super::*;
    use crate::core::address::Address;
    use crate::cross_domain::external::spec::AdapterId;

    #[test]
    fn apply_patch_rejects_noop_mutations() {
        let sample = RawConsensusEvidence {
            adapter: AdapterId::from_name("noop-check"),
            evidence_version: 2,
            network: "devnet".to_string(),
            payload: vec![0xAA, 0xBB, 0xCC, 0xDD],
            declared_height: 42,
            declared_root: [0x77; 32],
            submitter: Address::from([0x01; 32]),
        };

        assert!(apply_patch(
            &sample,
            &BytePatch::InPayload {
                offset: 0,
                bytes: Vec::new(),
            }
        )
        .is_err());
        assert!(apply_patch(
            &sample,
            &BytePatch::InPayload {
                offset: 1,
                bytes: vec![0xBB, 0xCC],
            }
        )
        .is_err());
        assert!(apply_patch(&sample, &BytePatch::TruncatePayload { keep: 4 }).is_err());
        assert!(apply_patch(&sample, &BytePatch::TruncatePayload { keep: 9 }).is_err());
    }
}
