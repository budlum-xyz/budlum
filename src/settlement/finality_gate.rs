//! Single finality decision point shared by every cross-domain value gate.
//!
//! Instead of each value-moving subsystem re-implementing its own finality
//! heuristic, every gate routes through this module:
//! - bridge mint and unlock (`crate::cross_domain::bridge_tx`),
//! - relayer intent settlement (`crate::settlement::domains`),
//! - app-binding claims (`crate::settlement::app_binding`),
//! - object-layer arrivals (`crate::settlement::domains`),
//! - universal payment routing (`crate::unification`), and
//! - wallet route preflight queries (`crate::rpc::server`).

use std::fmt;

use crate::consensus::universal_finality::{
    compose_cross_domain_route, independence_group_bonds, EconomicSecurityBound, FinalityBinds,
    FinalityBucket, FinalityGuarantee, FinalityPendingReason, FinalityVerdict,
    GlobalFinalityCertificate, JoinWork, RouteFinalityBound,
};
use crate::settlement::registries::SettlementRegistries;

/// How many blocks the aggregate proof may lag the tip before a header reads
/// `DelayExceeded`.
const MAX_BATCH_PROOF_DELAY_BLOCKS: u64 = 8;

/// Where a block stands against the height the aggregate proof covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootProofStatus {
    /// Covered by an anchored aggregate proof (`block_height <= proven_height`).
    Proven,
    /// Not proven yet, within `MAX_BATCH_PROOF_DELAY_BLOCKS`.
    PendingProof { blocks_behind: u64 },
    /// The proof lags further than `MAX_BATCH_PROOF_DELAY_BLOCKS`.
    DelayExceeded { blocks_behind: u64 },
}

/// Classify `block_height` against `proven_height`.
#[must_use]
pub const fn classify_root_proof_status(block_height: u64, proven_height: u64) -> RootProofStatus {
    if block_height <= proven_height {
        return RootProofStatus::Proven;
    }
    let lag = block_height - proven_height;
    if lag <= MAX_BATCH_PROOF_DELAY_BLOCKS {
        RootProofStatus::PendingProof { blocks_behind: lag }
    } else {
        RootProofStatus::DelayExceeded { blocks_behind: lag }
    }
}

/// Minimum batch-proof liveness level required by a value gate.
///
/// Liveness does not depend on the prover: when the prover lags behind
/// finalized voted blocks, `VotedOnly` gates continue to settle while
/// `ProvenRequired` gates wait until `proven_height` catches up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofRequirement {
    /// Voted finality suffices; proceeds while batch proving is `PendingProof`
    /// or `DelayExceeded`.
    VotedOnly,
    /// Requires `RootProofStatus::Proven` (`block_height <= proven_height`);
    /// refuses while `PendingProof` or `DelayExceeded`.
    ProvenRequired,
}

/// Parameters for enforcing batch-proof liveness on a value gate decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofLivenessCheck {
    /// Finalized block height inspected by the gate.
    pub block_height: u64,
    /// Latest height covered by an anchored aggregate proof.
    pub proven_height: u64,
    /// Whether voted finality suffices or a proven root is required.
    pub requirement: ProofRequirement,
}

/// Value-carrying settlement gate requesting a finality decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueGate {
    /// Bridge supply mint on Budlum from a verified external lock event.
    BridgeMint,
    /// Bridge supply unlock on Budlum from a verified external burn event.
    BridgeUnlock,
    /// Relayer intent fee payout against a verified external execution result.
    RelayerIntentSettle,
    /// App-binding payout claim anchored to an origin domain event.
    AppBindingClaim,
    /// Universal object-layer asset arrival from a home domain.
    ObjectLayerArrive,
    /// Multi-domain universal payment routing across the settlement hub.
    UniversalPayment,
}

impl ValueGate {
    /// The commitments every cross-domain value move demands of its rows.
    ///
    /// Each gate moves value on an event the origin emitted, so the event root
    /// is the floor. A caller may add to it; passing
    /// [`FinalityBinds::NONE`] does not take it away.
    const fn required_binds(self) -> FinalityBinds {
        match self {
            Self::BridgeMint
            | Self::BridgeUnlock
            | Self::RelayerIntentSettle
            | Self::AppBindingClaim
            | Self::ObjectLayerArrive
            | Self::UniversalPayment => FinalityBinds::EVENT_ROOT,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::BridgeMint => "bridge-mint",
            Self::BridgeUnlock => "bridge-unlock",
            Self::RelayerIntentSettle => "relayer-intent-settle",
            Self::AppBindingClaim => "app-binding-claim",
            Self::ObjectLayerArrive => "object-layer-arrive",
            Self::UniversalPayment => "universal-payment",
        }
    }
}

/// Fail-closed refusal produced by the single finality decision gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueGateRefusal {
    /// No consensus domains are registered, so no finality certificate exists.
    CertificateUnavailable,
    /// The caller required commitments the move's rows do not carry.
    ///
    /// `compose` fixes a floor: an `Established` row binds `FINALITY_BINDS_ALL`.
    /// That floor is about *entering* a certificate. A value move has its own
    /// requirement - a bridge mint needs the event root, a bare balance
    /// statement does not - and stating it is how the requirement is checked
    /// against the row instead of assumed from the flag.
    RequiredBindMissing {
        /// Domain whose row lacks a required commitment.
        domain_id: u32,
        /// Required commitments, as a bit set.
        required_binds: FinalityBinds,
        /// Commitments the row carries, as a bit set.
        present_binds: FinalityBinds,
    },
    /// The certificate does not re-derive from its own rows: it was built by
    /// hand instead of by [`crate::consensus::universal_finality::compose`].
    ///
    /// `compose` is the only place an `Established` row's commitment bindings
    /// are checked (`FINALITY_BINDS_ALL` and positive fault tolerance). The rows
    /// and the certificate carry public fields, so a caller can assemble one
    /// that never went through `compose` and hand it to this gate; the bindings
    /// would then be unchecked while every downstream check still passes.
    CertificateNotDerived,
    /// The domain's declared quantum posture does not survive an active CRQC
    /// alarm, and the value gate was asked to move value across it.
    ///
    /// `ConsensusSentry` tracks `DomainQuantumPosture` and freezes a
    /// classical-only domain once the alarm is raised. That was a separate call:
    /// a caller that skipped `enforce_sentry_circuit_clear` moved value under a
    /// posture nobody checked. The posture is now a parameter of the gate.
    QuantumPostureUnfit {
        /// Domain whose posture does not survive the alarm.
        domain_id: u32,
        /// Canonical posture label.
        posture: String,
    },
    /// Required domain is not present in the checkpoint certificate.
    DomainMissing {
        /// Missing domain identifier.
        domain_id: u32,
    },
    /// Domain is in the `Refuted` bucket and cannot move value.
    DomainRefuted {
        /// Refuted domain identifier.
        domain_id: u32,
        /// Rejection code carried by the certificate row.
        code: u16,
    },
    /// Domain is still in the `Pending` bucket and cannot move value.
    DomainPending {
        /// Pending domain identifier.
        domain_id: u32,
        /// Pending reason carried by the certificate row.
        reason: FinalityPendingReason,
    },
    /// Consensus Sentry circuit breaker escalated this domain out of `Open`.
    SentryCircuitEscalated {
        /// Value gate that refused settlement.
        gate: ValueGate,
        /// Domain whose Sentry circuit is escalated.
        domain_id: u32,
        /// Canonical uppercase circuit label (`THROTTLED`, `HALTED`, `FROZEN`).
        circuit: &'static str,
    },
    /// Composed route guarantee fails `admits_cross_domain_value` or has zero fault tolerance.
    RouteFinalityInsufficient {
        /// Source domain identifier.
        source_domain: u32,
        /// Optional target domain identifier.
        target_domain: Option<u32>,
        /// Deterministic human-readable guarantee label of the insufficient route.
        label: String,
    },
    /// Value gate requires a proven block root (`block_height <= proven_height`),
    /// but the prover has not yet covered `block_height`.
    ProofPending {
        /// Finalized block height inspected by the gate.
        block_height: u64,
        /// Latest height covered by an anchored aggregate proof.
        proven_height: u64,
        /// Exact `RootProofStatus` lag classification (`PendingProof` or `DelayExceeded`).
        status: RootProofStatus,
    },
}

impl fmt::Display for ValueGateRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CertificateUnavailable => {
                write!(f, "universal finality certificate is unavailable")
            }
            Self::DomainMissing { domain_id } => {
                write!(f, "domain {domain_id} is absent from the finality certificate")
            }
            Self::RequiredBindMissing {
                domain_id,
                required_binds,
                present_binds,
            } => write!(
                f,
                "domain {domain_id} binds {present_binds} but this move requires {required_binds}"
            ),
            Self::CertificateNotDerived => write!(
                f,
                "the certificate does not re-derive from its rows (compose was bypassed): \
                 an Established row would skip the commitment-binding check"
            ),
            Self::QuantumPostureUnfit { domain_id, posture } => write!(
                f,
                "domain {domain_id} declares quantum posture {posture}, which does not \
                 survive an active CRQC alarm"
            ),
            Self::DomainRefuted { domain_id, code } => write!(
                f,
                "domain {domain_id} is refuted in the finality certificate (code {code})"
            ),
            Self::DomainPending { domain_id, reason } => write!(
                f,
                "domain {domain_id} is pending in the finality certificate ({reason:?})"
            ),
            Self::SentryCircuitEscalated {
                gate,
                domain_id,
                circuit,
            } => write!(
                f,
                "{} refused: consensus sentry circuit for domain {domain_id} is {circuit}",
                gate.as_str()
            ),
            Self::RouteFinalityInsufficient {
                source_domain,
                target_domain,
                label,
            } => write!(
                f,
                "route finality insufficient for source {source_domain} -> {target_domain:?} ({label})"
            ),
            Self::ProofPending {
                block_height,
                proven_height,
                status,
            } => write!(
                f,
                "value gate waiting for aggregate proof at height {block_height} (proven_height={proven_height}, status={status:?})"
            ),
        }
    }
}

/// Certified value-transfer verdict returned when a route passes the single
/// finality gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueGateVerdict {
    /// Gate that requested the check.
    pub gate: ValueGate,
    /// Source domain identifier.
    pub source_domain: u32,
    /// Target domain identifier (`None` when terminating at the settlement hub).
    pub target_domain: Option<u32>,
    /// Weakest-link route bound computed by [`compose_cross_domain_route`].
    pub route: RouteFinalityBound,
    /// Weakest-link composed guarantee across the route.
    pub guarantee: FinalityGuarantee,
    /// Deterministic human-readable label of [`Self::guarantee`].
    pub guarantee_label: String,
    /// Certificate bucket of the source domain (`FinalityBucket::Established`).
    pub source_bucket: FinalityBucket,
    /// Safe per-epoch cross-domain value outflow ceiling in atoms.
    pub safe_value_outflow_ceiling_atoms: u128,
    /// The work the route was priced over, in validators, one leg per
    /// independence group. No certificate row carries a validator count, so
    /// `population` is zero and `work` is the lower bound of one corrupt
    /// validator per group: two disjoint groups report `work = 2`, a shared
    /// or undeclared group `work = 1`.
    pub join_work: JoinWork,
}

/// Compose and admit a cross-domain value route through [`compose_cross_domain_route`]
/// and [`FinalityGuarantee::admits_cross_domain_value`].
///
/// Returns `Some(route)` only when both the source and target domain
/// guarantees admit cross-domain value transfer, the composed weakest-link
/// route admits transfer, and the bottleneck fault tolerance is strictly
/// positive.
#[must_use]
fn evaluate_route_guarantee(
    source: &FinalityGuarantee,
    hub: &FinalityGuarantee,
    target: &FinalityGuarantee,
) -> Option<RouteFinalityBound> {
    let route = compose_cross_domain_route(source, hub, target);
    if !source.admits_cross_domain_value()
        || !target.admits_cross_domain_value()
        || !route.source_admits_value_transfer
        || route.bottleneck_fault_tolerance_bps == 0
    {
        return None;
    }
    Some(route)
}

/// Evaluate whether `gate` may move value out of `source_domain` (optionally
/// into `target_domain`) using strictly the derived [`GlobalFinalityCertificate`].
///
/// Fails closed if either domain is missing, `Pending`, or `Refuted`, or if
/// `evaluate_route_guarantee` rejects the weakest-link composed guarantee.
///
/// # Errors
///
/// Returns [`ValueGateRefusal`] describing the exact certificate or route
/// invariant that blocked value transfer.
pub fn check_certificate_value_gate(
    cert: &GlobalFinalityCertificate,
    sentry: &crate::cross_domain::external::sentry::ConsensusSentry,
    gate: ValueGate,
    source_domain: u32,
    target_domain: Option<u32>,
    required_binds: FinalityBinds,
) -> Result<ValueGateVerdict, ValueGateRefusal> {
    // The bindings check lives in `compose`, not here. A certificate whose rows
    // were assembled by hand never passes through it, so the gate re-derives the
    // certificate from its own rows before reading a single verdict.
    cert.verify_integrity()
        .map_err(|_| ValueGateRefusal::CertificateNotDerived)?;
    // The quantum posture and the circuit are parameters of the decision,
    // not separate calls a caller may forget: handed the Sentry, the door
    // asks both for every domain on the route.
    enforce_quantum_posture(sentry, source_domain)?;
    enforce_sentry_circuit_clear(sentry, gate, source_domain)?;
    if let Some(dst) = target_domain {
        enforce_quantum_posture(sentry, dst)?;
        enforce_sentry_circuit_clear(sentry, gate, dst)?;
    }
    let src = cert
        .prove_domain(source_domain)
        .ok_or(ValueGateRefusal::DomainMissing {
            domain_id: source_domain,
        })?;
    match src.entry.verdict {
        FinalityVerdict::Established => {}
        FinalityVerdict::Refuted { code } => {
            return Err(ValueGateRefusal::DomainRefuted {
                domain_id: source_domain,
                code,
            });
        }
        FinalityVerdict::Pending { reason } => {
            return Err(ValueGateRefusal::DomainPending {
                domain_id: source_domain,
                reason,
            });
        }
    }

    let hub = FinalityGuarantee::settlement_hub();
    let (target_guarantee, target_econ_ceiling, target_row) = match target_domain {
        Some(dst_id) => {
            let dst = cert
                .prove_domain(dst_id)
                .ok_or(ValueGateRefusal::DomainMissing { domain_id: dst_id })?;
            match dst.entry.verdict {
                FinalityVerdict::Established => {}
                FinalityVerdict::Refuted { code } => {
                    return Err(ValueGateRefusal::DomainRefuted {
                        domain_id: dst_id,
                        code,
                    });
                }
                FinalityVerdict::Pending { reason } => {
                    return Err(ValueGateRefusal::DomainPending {
                        domain_id: dst_id,
                        reason,
                    });
                }
            }
            let dst_econ = EconomicSecurityBound::derive(
                &dst.entry.guarantee,
                dst.entry.bond_atoms,
                dst.entry.bond_atoms,
            );
            (
                dst.entry.guarantee,
                dst_econ.safe_value_outflow_ceiling_atoms,
                Some((dst.entry.independence_group_id, dst.entry.bond_atoms)),
            )
        }
        None => (hub, u128::MAX, None),
    };

    // What this move requires, checked against what the rows carry: the
    // gate's own floor and whatever the caller adds. Placed after both
    // verdict reads so a pending or refuted domain is refused with the more
    // precise reason rather than with a binding complaint.
    let required_binds = gate.required_binds().union(required_binds);
    enforce_required_binds(cert, source_domain, required_binds)?;
    if let Some(dst) = target_domain {
        enforce_required_binds(cert, dst, required_binds)?;
    }

    let composed = src.entry.guarantee.meet(&hub).meet(&target_guarantee);
    let Some(route) = evaluate_route_guarantee(&src.entry.guarantee, &hub, &target_guarantee)
    else {
        return Err(ValueGateRefusal::RouteFinalityInsufficient {
            source_domain,
            target_domain,
            label: composed.label(),
        });
    };
    // Price the route over its independence groups. The groups come from the
    // rows (derived from each domain's registered validator set), not from a
    // caller: rows in one group share a validator set, so one corrupt set
    // breaks both and one bond stands behind the route; a row with no
    // registered set shares with everything. Only rows in disjoint registered
    // groups make the adversary buy a minority in each, and only then do
    // both bonds stand behind the route.
    let mut rows = vec![(src.entry.independence_group_id, src.entry.bond_atoms)];
    rows.extend(target_row);
    let group_bonds = independence_group_bonds(&rows);
    let join_work = JoinWork::over_groups(&vec![None; group_bonds.len()]);
    let pair = src.entry.guarantee.meet(&target_guarantee);
    let safe_ceiling = if group_bonds.len() > 1 && pair.slashable_backing {
        // Both legs must be slashable for both bonds to be at risk; the
        // fraction is the weaker leg's, taken over the summed bonds.
        let total_bond = group_bonds
            .iter()
            .try_fold(0u128, |acc, bond| acc.checked_add(*bond));
        total_bond
            .and_then(|total| EconomicSecurityBound::derive_conjunction(&pair, &group_bonds, total))
            .map_or(0, |econ| econ.safe_value_outflow_ceiling_atoms)
    } else {
        let src_econ = EconomicSecurityBound::derive(
            &src.entry.guarantee,
            src.entry.bond_atoms,
            src.entry.bond_atoms,
        );
        src_econ
            .safe_value_outflow_ceiling_atoms
            .min(target_econ_ceiling)
    };
    Ok(ValueGateVerdict {
        gate,
        source_domain,
        target_domain,
        route,
        guarantee: composed,
        guarantee_label: composed.label(),
        source_bucket: src.bucket,
        safe_value_outflow_ceiling_atoms: safe_ceiling,
        join_work,
    })
}

/// Check the commitments a value move requires against the ones its rows carry.
///
/// The requirement is a bit set, not a boolean: requiring every commitment
/// everywhere would be simple and would refuse sound routes, and requiring none
/// would make the check decorative. `0` means "this move makes no binding
/// demand", and then nothing is refused.
///
/// A domain absent from the certificate does not meet a non-empty
/// requirement: it is refused with the same `DomainMissing` `prove_domain`
/// gives, so the reason does not depend on which check reaches it first.
///
/// # Errors
///
/// Returns [`ValueGateRefusal::RequiredBindMissing`] naming both bit sets when
/// the row is present and under-bound, and [`ValueGateRefusal::DomainMissing`]
/// when it is absent.
pub(crate) fn enforce_required_binds(
    cert: &GlobalFinalityCertificate,
    domain_id: u32,
    required_binds: FinalityBinds,
) -> Result<(), ValueGateRefusal> {
    if required_binds.is_empty() {
        return Ok(());
    }
    // `prove_domain` returns an inclusion proof, not the row: the fields live
    // behind `entry`.
    // A requirement against a row that is not there is not met: the check
    // fails closed instead of reading absence as coverage.
    let Some(proof) = cert.prove_domain(domain_id) else {
        return Err(ValueGateRefusal::DomainMissing { domain_id });
    };
    if !proof.entry.binds.covers(required_binds) {
        return Err(ValueGateRefusal::RequiredBindMissing {
            domain_id,
            required_binds,
            present_binds: proof.entry.binds,
        });
    }
    Ok(())
}

/// Refuse value transfer across a domain whose declared quantum posture does
/// not survive the sentry's active CRQC alarm.
///
/// The sentry freezes such a domain on its own circuit, and
/// [`enforce_sentry_circuit_clear`] refuses it when the caller remembers to ask.
/// This asks the same question as part of the value decision, so the route
/// arithmetic is unreachable without it.
///
/// A domain the sentry does not watch has no declared posture and is admitted
/// here: the sentry is not the registry of record, and the certificate's own
/// `guarantee.quantum_posture` still folds into the route meet.
///
/// # Errors
///
/// Returns [`ValueGateRefusal::QuantumPostureUnfit`] when the alarm is active and
/// the watched domain's posture does not `survive_crqc`.
pub(crate) fn enforce_quantum_posture(
    sentry: &crate::cross_domain::external::sentry::ConsensusSentry,
    domain_id: u32,
) -> Result<(), ValueGateRefusal> {
    if !sentry.crqc_alarm_active() {
        return Ok(());
    }
    let key = crate::cross_domain::external::sentry::ConsensusSentry::domain_key_for_id(domain_id);
    if let Some(watched) = sentry.domain(&key) {
        if !watched.policy.quantum_posture.survives_crqc() {
            return Err(ValueGateRefusal::QuantumPostureUnfit {
                domain_id,
                posture: format!("{:?}", watched.policy.quantum_posture),
            });
        }
    }
    Ok(())
}

/// Evaluate a value gate with explicit batch-proof liveness enforcement.
///
/// Under `ProofRequirement::VotedOnly`, the gate succeeds whenever the
/// finality certificate, sentry quantum posture, and required binds pass,
/// even if the prover is behind (`PendingProof` or `DelayExceeded`),
/// preserving chain liveness.
/// Under `ProofRequirement::ProvenRequired`, the gate refuses with
/// `ValueGateRefusal::ProofPending` until `proven_height >= block_height`.
///
/// # Errors
///
/// Returns `ValueGateRefusal` if the finality certificate rejects the route
/// or if `requirement == ProofRequirement::ProvenRequired` while
/// `block_height > proven_height`.
pub fn check_certificate_value_gate_with_proof_level(
    cert: &GlobalFinalityCertificate,
    sentry: &crate::cross_domain::external::sentry::ConsensusSentry,
    gate: ValueGate,
    source_domain: u32,
    target_domain: Option<u32>,
    required_binds: FinalityBinds,
    liveness: ProofLivenessCheck,
) -> Result<ValueGateVerdict, ValueGateRefusal> {
    let verdict = check_certificate_value_gate(
        cert,
        sentry,
        gate,
        source_domain,
        target_domain,
        required_binds,
    )?;
    if liveness.requirement == ProofRequirement::ProvenRequired {
        let status = classify_root_proof_status(liveness.block_height, liveness.proven_height);
        if status != RootProofStatus::Proven {
            return Err(ValueGateRefusal::ProofPending {
                block_height: liveness.block_height,
                proven_height: liveness.proven_height,
                status,
            });
        }
    }
    Ok(verdict)
}

/// Refuse any value-moving gate whose `domain_id` is in the certificate's
/// `Refuted` bucket at `checkpoint_height`.
///
/// # Errors
///
/// Returns [`ValueGateRefusal::DomainRefuted`] when `domain_id` is refuted in
/// the derived [`GlobalFinalityCertificate`].
pub fn enforce_domain_not_refuted(
    registries: &SettlementRegistries,
    checkpoint_height: u64,
    gate: ValueGate,
    domain_id: u32,
) -> Result<(), ValueGateRefusal> {
    let Some(cert) = registries.universal_finality_certificate(checkpoint_height) else {
        return Ok(());
    };
    if let Some(proof) = cert.prove_domain(domain_id) {
        match proof.entry.verdict {
            FinalityVerdict::Refuted { code } => {
                let _ = gate.as_str();
                return Err(ValueGateRefusal::DomainRefuted { domain_id, code });
            }
            FinalityVerdict::Pending {
                reason:
                    reason @ (FinalityPendingReason::AttestationUnbound
                    | FinalityPendingReason::RuleNotSatisfied
                    | FinalityPendingReason::BondUnverified),
            } => {
                let _ = gate.as_str();
                return Err(ValueGateRefusal::DomainPending { domain_id, reason });
            }
            FinalityVerdict::Pending {
                reason: FinalityPendingReason::EvidenceMissing,
            } => {
                // If the domain already claims a non-zero committed height but
                // lacks a bound commitment/state root, refuse fail-closed.
                if proof.entry.height > 0 {
                    let _ = gate.as_str();
                    return Err(ValueGateRefusal::DomainPending {
                        domain_id,
                        reason: FinalityPendingReason::EvidenceMissing,
                    });
                }
            }
            FinalityVerdict::Established => {}
        }
    }
    Ok(())
}

/// Fail-closed check against the deterministic [`crate::cross_domain::external::sentry::ConsensusSentry`]
/// circuit breaker for `domain_id`.
///
/// Whenever Sentry has registered `domain_id` and escalated its circuit out of
/// `Open` (`Throttled`, `Halted`, or `Frozen`), value settlement is refused
/// immediately in that block without any admin override.
///
/// # Errors
///
/// Returns [`ValueGateRefusal::SentryCircuitEscalated`] when Sentry blocks
/// settlement for `domain_id`.
pub fn enforce_sentry_circuit_clear(
    sentry: &crate::cross_domain::external::sentry::ConsensusSentry,
    gate: ValueGate,
    domain_id: u32,
) -> Result<(), ValueGateRefusal> {
    let key = crate::cross_domain::external::sentry::ConsensusSentry::domain_key_for_id(domain_id);
    if let Some(watched) = sentry.domain(&key) {
        if !watched.circuit.accepts_settlement() {
            return Err(ValueGateRefusal::SentryCircuitEscalated {
                gate,
                domain_id,
                circuit: watched.circuit.label(),
            });
        }
    }
    Ok(())
}

/// Halt the circuit of `domain_id` for a test: a stall past its bound.
#[cfg(test)]
pub(crate) fn halt_sentry_circuit(state: &mut crate::core::account::AccountState, domain_id: u32) {
    use crate::cross_domain::external::sentry::{
        ConsensusSentry, DomainQuantumPosture, SentryCircuitState, SentryDomainPolicy,
        SentryObservation, DEFAULT_MAX_RESTAKE_SHARE_PPM,
    };
    let key = ConsensusSentry::domain_key_for_id(domain_id);
    let sentry = &mut state.bridge_state.consensus_sentry;
    if sentry.domain(&key).is_none() {
        let policy = SentryDomainPolicy {
            consensus_family: "test-domain".into(),
            quantum_posture: DomainQuantumPosture::ClassicalOnly,
            max_finality_stall_secs: 60,
            min_trusting_window_secs: 30,
            max_reorg_blocks: 0,
            max_consecutive_proof_failures: 2,
            max_restake_share_ppm: DEFAULT_MAX_RESTAKE_SHARE_PPM,
            recovery_cooldown_secs: 300,
        };
        sentry
            .register_domain(key.clone(), policy)
            .expect("register sentry domain");
    }
    sentry
        .observe(&SentryObservation {
            domain_id: key.clone(),
            height: 100,
            state_root: [0x22; 32],
            observed_at_secs: 1_000,
            remaining_trust_window_secs: Some(600),
            restake_share_ppm: 100_000,
        })
        .expect("initial observation");
    sentry.check_liveness(1_000 + 3_600 * 24);
    assert_ne!(
        sentry.domain(&key).expect("watched").circuit,
        SentryCircuitState::Open
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::universal_finality::{
        compose, DomainFinalityEntry, FinalityBinds, FinalityComposeError, FinalityReversibility,
        FINALITY_BINDS_ALL,
    };
    use crate::crypto::facts::QuantumClass;

    /// A certificate above the threshold needs no sentry: with no alarm the
    /// posture question is not asked. This helper represents an *out of scope* sentry.
    fn empty_sentry() -> crate::cross_domain::external::sentry::ConsensusSentry {
        crate::cross_domain::external::sentry::ConsensusSentry::new()
    }

    /// Single-domain certificate above the threshold.
    fn single_domain_cert(id: u32) -> GlobalFinalityCertificate {
        compose(&[entry(
            id,
            FinalityReversibility::CryptographicValidity,
            true,
            5_000,
            FinalityVerdict::Established,
        )])
        .expect("compose established certificate")
    }

    fn entry(
        id: u32,
        reversibility: FinalityReversibility,
        slashable: bool,
        bps: u16,
        verdict: FinalityVerdict,
    ) -> DomainFinalityEntry {
        DomainFinalityEntry {
            domain_id: id,
            height: 50 + u64::from(id),
            checkpoint_height: 100,
            state_root: [u8::try_from(id).unwrap_or(1); 32],
            adapter_id: "pow-header-v1".to_owned(),
            adapter_version: 1,
            finality_proof_hash: [0x11; 32],
            guarantee_backing_hash: [0x22; 32],
            bond_atoms: 10_000_000,
            binds: FinalityBinds::ALL,
            guarantee: FinalityGuarantee {
                reversibility,
                quantum_posture: QuantumClass::Hash,
                attestation: FINALITY_BINDS_ALL,
                slashable_backing: slashable,
                data_availability: false,
                fault_tolerance_bps: bps,
            },
            independence_group_id: None,
            verdict,
        }
    }

    #[test]
    fn single_gate_admits_established_value_routes_and_refuses_pending_refuted_or_weak() {
        let cert = compose(&[
            entry(
                1,
                FinalityReversibility::ProbabilisticWork { confirmations: 6 },
                false,
                4_999,
                FinalityVerdict::Established,
            ),
            entry(
                2,
                FinalityReversibility::CryptographicValidity,
                false,
                9_999,
                FinalityVerdict::Established,
            ),
            entry(
                3,
                FinalityReversibility::DeterministicQuorum,
                true,
                3_333,
                FinalityVerdict::Pending {
                    reason: FinalityPendingReason::EvidenceMissing,
                },
            ),
            entry(
                4,
                FinalityReversibility::DeterministicQuorum,
                true,
                3_333,
                FinalityVerdict::Refuted { code: 1 },
            ),
            entry(
                5,
                FinalityReversibility::DeterministicQuorum,
                false,
                3_333,
                FinalityVerdict::Established,
            ),
        ])
        .expect("compose cert");

        // All 6 gate labels admit an Established value-admitting route (1 -> 2).
        for gate in [
            ValueGate::BridgeMint,
            ValueGate::BridgeUnlock,
            ValueGate::RelayerIntentSettle,
            ValueGate::AppBindingClaim,
            ValueGate::ObjectLayerArrive,
            ValueGate::UniversalPayment,
        ] {
            let verdict = check_certificate_value_gate(
                &cert,
                &empty_sentry(),
                gate,
                1,
                Some(2),
                FinalityBinds::NONE,
            )
            .expect("established value route must pass");
            assert_eq!(verdict.gate, gate);
            assert_eq!(verdict.source_bucket, FinalityBucket::Established);
            assert!(verdict.safe_value_outflow_ceiling_atoms > 0);
        }

        // Pending domain is refused.
        assert!(matches!(
            check_certificate_value_gate(
                &cert,
                &empty_sentry(),
                ValueGate::BridgeMint,
                3,
                Some(2),
                FinalityBinds::NONE
            ),
            Err(ValueGateRefusal::DomainPending { domain_id: 3, .. })
        ));
        assert!(matches!(
            check_certificate_value_gate(
                &cert,
                &empty_sentry(),
                ValueGate::UniversalPayment,
                1,
                Some(3),
                FinalityBinds::NONE
            ),
            Err(ValueGateRefusal::DomainPending { domain_id: 3, .. })
        ));

        // Refuted domain is refused.
        assert!(matches!(
            check_certificate_value_gate(
                &cert,
                &empty_sentry(),
                ValueGate::AppBindingClaim,
                4,
                None,
                FinalityBinds::NONE
            ),
            Err(ValueGateRefusal::DomainRefuted {
                domain_id: 4,
                code: 1
            })
        ));

        // Non-slashable DeterministicQuorum fails admits_cross_domain_value.
        assert!(matches!(
            check_certificate_value_gate(
                &cert,
                &empty_sentry(),
                ValueGate::ObjectLayerArrive,
                5,
                Some(2),
                FinalityBinds::NONE
            ),
            Err(ValueGateRefusal::RouteFinalityInsufficient {
                source_domain: 5,
                ..
            })
        ));

        // Absent domain is refused.
        assert_eq!(
            check_certificate_value_gate(
                &cert,
                &empty_sentry(),
                ValueGate::RelayerIntentSettle,
                99,
                None,
                FinalityBinds::NONE
            ),
            Err(ValueGateRefusal::DomainMissing { domain_id: 99 })
        );
    }

    #[test]
    fn sentry_circuit_escalation_halts_all_value_gates() {
        use crate::cross_domain::external::sentry::{
            ConsensusSentry, DomainQuantumPosture, SentryCircuitState, SentryDomainPolicy,
            SentryObservation, DEFAULT_MAX_RESTAKE_SHARE_PPM,
        };

        let mut sentry = ConsensusSentry::new();
        let domain_id = 77u32;
        let key = ConsensusSentry::domain_key_for_id(domain_id);
        sentry
            .register_domain(
                key.clone(),
                SentryDomainPolicy {
                    consensus_family: "cometbft-v1".into(),
                    quantum_posture: DomainQuantumPosture::ClassicalOnly,
                    max_finality_stall_secs: 60,
                    min_trusting_window_secs: 30,
                    max_reorg_blocks: 0,
                    max_consecutive_proof_failures: 2,
                    max_restake_share_ppm: DEFAULT_MAX_RESTAKE_SHARE_PPM,
                    recovery_cooldown_secs: 300,
                },
            )
            .expect("register sentry domain");

        for gate in [
            ValueGate::BridgeMint,
            ValueGate::BridgeUnlock,
            ValueGate::RelayerIntentSettle,
            ValueGate::AppBindingClaim,
            ValueGate::ObjectLayerArrive,
            ValueGate::UniversalPayment,
        ] {
            enforce_sentry_circuit_clear(&sentry, gate, domain_id)
                .expect("open sentry circuit admits value");
        }

        sentry
            .observe(&SentryObservation {
                domain_id: key.clone(),
                height: 100,
                state_root: [0x22; 32],
                observed_at_secs: 1_000,
                remaining_trust_window_secs: Some(600),
                restake_share_ppm: 100_000,
            })
            .expect("initial observation");
        let alerts = sentry.check_liveness(1_100);
        assert!(
            !alerts.is_empty(),
            "liveness stall must produce sentry alert"
        );
        assert_eq!(
            sentry.domain(&key).expect("watched").circuit,
            SentryCircuitState::Halted
        );

        for gate in [
            ValueGate::BridgeMint,
            ValueGate::BridgeUnlock,
            ValueGate::RelayerIntentSettle,
            ValueGate::AppBindingClaim,
            ValueGate::ObjectLayerArrive,
            ValueGate::UniversalPayment,
        ] {
            let err = enforce_sentry_circuit_clear(&sentry, gate, domain_id).unwrap_err();
            assert_eq!(
                err,
                ValueGateRefusal::SentryCircuitEscalated {
                    gate,
                    domain_id,
                    circuit: "HALTED",
                }
            );
        }
    }
    #[test]
    fn refresh_consensus_sentry_indexes_domain_id_key_and_blocks_stalled_domain() {
        use crate::core::account::AccountState;
        use crate::domain::default_domain;
        use crate::domain::types::ConsensusKind;

        let mut state = AccountState::new();
        let mut dom = default_domain(42, ConsensusKind::PoS, 42, "pos", 0);
        dom.last_committed_height = 5;
        dom.last_committed_hash = [0x42; 32];
        state
            .settlement
            .domains
            .register(dom)
            .expect("register domain 42");

        state.refresh_consensus_sentry(1_000);
        let key = crate::cross_domain::external::sentry::ConsensusSentry::domain_key_for_id(42);
        assert!(
            state.bridge_state.consensus_sentry.domain(&key).is_some(),
            "refresh_consensus_sentry must populate canonical domain:<id> key"
        );
        assert!(enforce_sentry_circuit_clear(
            &state.bridge_state.consensus_sentry,
            ValueGate::BridgeMint,
            42,
        )
        .is_ok());

        // Advance well past max_finality_stall_secs (3600s) with no progress.
        state.refresh_consensus_sentry(10_000);
        let err = enforce_sentry_circuit_clear(
            &state.bridge_state.consensus_sentry,
            ValueGate::BridgeMint,
            42,
        )
        .expect_err("stalled domain must trigger Sentry circuit breaker on domain:<id>");
        assert!(matches!(
            err,
            ValueGateRefusal::SentryCircuitEscalated {
                gate: ValueGate::BridgeMint,
                domain_id: 42,
                ..
            }
        ));
    }

    fn mint_door(
        state: &crate::core::account::AccountState,
        domain_id: u32,
    ) -> Result<(), ValueGateRefusal> {
        enforce_sentry_circuit_clear(
            &state.bridge_state.consensus_sentry,
            ValueGate::BridgeMint,
            domain_id,
        )
    }

    fn domain_at(id: u32, height: u64) -> crate::domain::ConsensusDomain {
        let mut domain = crate::domain::default_domain(
            id,
            crate::domain::types::ConsensusKind::PoS,
            u64::from(id),
            "pos",
            0,
        );
        domain.last_committed_height = height;
        domain.last_committed_hash = [u8::try_from(height).expect("small"); 32];
        domain
    }

    /// [`domain_at`] under a finality that attests its state root, so the
    /// certificate settles on the commitment of its tip.
    fn mined_at(id: u32, height: u64) -> crate::domain::ConsensusDomain {
        let mut domain = crate::domain::default_domain(
            id,
            crate::domain::types::ConsensusKind::PoW,
            u64::from(id),
            crate::domain::POW_HEADER_CHAIN_ADAPTER,
            6,
        );
        domain.last_committed_height = height;
        domain.last_committed_hash = [u8::try_from(height).expect("small"); 32];
        domain
    }

    /// The commitment of the block [`domain_at`] puts at `height`.
    fn commitment_at(id: u32, height: u8) -> crate::domain::types::DomainCommitment {
        crate::domain::types::DomainCommitment {
            domain_id: id,
            domain_height: u64::from(height),
            domain_block_hash: [height; 32],
            parent_domain_block_hash: [0; 32],
            state_root: [0xB1; 32],
            tx_root: [0xC1; 32],
            event_root: [0xE5; 32],
            finality_proof_hash: [0xD1; 32],
            consensus_kind: crate::domain::types::ConsensusKind::PoW,
            validator_set_hash: [0; 32],
            timestamp_ms: 1_000,
            sequence: u64::from(height),
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        }
    }

    /// An outage closes the value doors of a domain and its next finalized
    /// block opens them. They used to stay closed for the life of the chain.
    #[test]
    fn the_doors_of_a_domain_open_again_after_an_outage() {
        let mut state = crate::core::account::AccountState::new();
        state
            .settlement
            .domains
            .register(domain_at(42, 5))
            .expect("register");
        state.refresh_consensus_sentry(1_000);
        state.refresh_consensus_sentry(10_000);
        assert!(mint_door(&state, 42).is_err());
        let domain = state.settlement.domains.get_mut(42).expect("domain 42");
        domain.last_committed_height = 6;
        domain.last_committed_hash = [6; 32];
        state.refresh_consensus_sentry(10_003);
        assert_eq!(mint_door(&state, 42), Ok(()));
    }

    /// A closed circuit refuses a solver as a frozen record does, so it stops
    /// the clock of the intents on the domain as well, and the clock runs again
    /// once the circuit is open.
    #[test]
    fn a_closed_circuit_stops_the_clock_of_the_open_intents() {
        use crate::core::address::Address;
        use crate::relayer::{PolicyEnvelope, RelayerActionKind, SolverBid, UserIntent};

        let (owner, solver) = (Address([1; 32]), Address([2; 32]));
        let mut state = crate::core::account::AccountState::new();
        for id in [41, 42] {
            let domain = mined_at(id, 5);
            state.settlement.domains.register(domain).expect("register");
        }
        let show = |state: &mut crate::core::account::AccountState, domain: u32, height: u8| {
            let row = state.settlement.domains.get_mut(domain).expect("domain");
            row.last_committed_height = u64::from(height);
            row.last_committed_hash = [height; 32];
            let shown = commitment_at(domain, height);
            let at = state.current_block_height;
            let commitments = &mut state.settlement.commitments;
            commitments.insert_at_height(shown, at).expect("evidence");
        };
        state.current_block_height = 1;
        show(&mut state, 41, 5);
        show(&mut state, 42, 5);
        state.refresh_consensus_sentry(1_000);
        assert!(state.settlement.relayer_policy.frozen_domains.is_empty());

        let policy = PolicyEnvelope {
            owner,
            session_key: None,
            spending_cap: 100,
            allowed_domains: vec![],
            requires_multisig: false,
            requires_hsm: false,
            expires_at_block: 1_000,
        };
        let action = RelayerActionKind::ExternalTransaction {
            chain: crate::core::transaction::ExternalChain::Custom(42),
            target_address: "0x00000000000000000000000000000000000000B2".into(),
            payload_hash: [0x51; 32],
        };
        let hash = policy.policy_hash();
        let intent = UserIntent::new(owner, 41, 42, action, 50, 60, 7, hash, Address([9; 32]));
        let registry = &mut state.settlement.relayer_policy;
        let id = registry.submit_intent(intent, &policy, 1).expect("intent");
        registry.lock_escrow(id, 40).expect("escrow");
        let bid = SolverBid {
            intent_id: id,
            relayer: solver,
            quoted_fee: 10,
            proof_commitment: [1; 32],
            bond: 1,
            expires_at_block: 61,
        };
        registry.submit_bid(bid, 1).expect("bid");
        registry.award_intent(id, owner, solver, 1).expect("award");

        // Domain 42 falls silent; 41 goes on. The doors are shut from block 20
        // to block 58, two blocks before the deadline.
        state.current_block_height = 20;
        show(&mut state, 41, 6);
        state.refresh_consensus_sentry(10_000);
        assert!(mint_door(&state, 42).is_err());
        let suspended = |state: &crate::core::account::AccountState| {
            let marks = &state.settlement.relayer_policy.frozen_domains;
            marks
                .iter()
                .map(|(id, since)| (*id, *since))
                .collect::<Vec<_>>()
        };
        assert_eq!(suspended(&state), [(42, 20)]);
        state.current_block_height = 30;
        state.refresh_consensus_sentry(10_003);
        assert_eq!(suspended(&state), [(42, 20)], "one suspension, one start");
        state.current_block_height = 58;
        show(&mut state, 42, 6);
        state.refresh_consensus_sentry(10_006);
        assert_eq!(mint_door(&state, 42), Ok(()));
        assert!(suspended(&state).is_empty());

        // 38 closed blocks carry the deadline from 60 to 98.
        let registry = &mut state.settlement.relayer_policy;
        let early = registry
            .expire_intent(id, 97)
            .expect_err("the solver still has its blocks");
        assert!(early.contains("not expired"), "{early}");
        let (_, escrow, unhonoured) = registry.expire_intent(id, 98).expect("overdue");
        assert_eq!((escrow, unhonoured.len()), (40, 1));
    }

    /// The certificate drops a domain whose last evidence is older than the
    /// trust period, however little time the block clock says went by. No
    /// delivery passes from that block on, and the clock stops with it.
    #[test]
    fn a_domain_the_certificate_drops_stops_the_clock_of_the_open_intents() {
        use crate::consensus::universal_finality::FINALITY_TRUST_PERIOD_BLOCKS;
        use crate::core::address::Address;
        use crate::relayer::{PolicyEnvelope, RelayerActionKind, UserIntent};

        let mut state = crate::core::account::AccountState::new();
        for id in [41, 42] {
            let domain = mined_at(id, 5);
            state.settlement.domains.register(domain).expect("register");
            let shown = commitment_at(id, 5);
            let commitments = &mut state.settlement.commitments;
            commitments.insert_at_height(shown, 1).expect("evidence");
        }
        let last = 1 + FINALITY_TRUST_PERIOD_BLOCKS;
        let at = |state: &mut crate::core::account::AccountState, height: u64| {
            state.current_block_height = height;
            state.refresh_consensus_sentry(1_000);
            state.settlement.relayer_policy.frozen_domains.clone()
        };
        // Nobody works on either: there is no clock to stop.
        assert!(at(&mut state, last).is_empty());

        let owner = Address([1; 32]);
        let policy = PolicyEnvelope {
            owner,
            session_key: None,
            spending_cap: 100,
            allowed_domains: vec![],
            requires_multisig: false,
            requires_hsm: false,
            expires_at_block: last + 1_000,
        };
        let action = RelayerActionKind::ExternalTransaction {
            chain: crate::core::transaction::ExternalChain::Custom(42),
            target_address: "0x00000000000000000000000000000000000000B2".into(),
            payload_hash: [0x51; 32],
        };
        let hash = policy.policy_hash();
        let end = last + 500;
        let intent = UserIntent::new(owner, 41, 42, action, 50, end, 7, hash, Address([9; 32]));
        let registry = &mut state.settlement.relayer_policy;
        let id = registry
            .submit_intent(intent, &policy, last)
            .expect("intent");
        registry.lock_escrow(id, 40).expect("escrow");
        assert!(at(&mut state, last - 1).is_empty());
        let door = |state: &crate::core::account::AccountState, height: u64| {
            enforce_domain_not_refuted(
                &state.settlement,
                height,
                ValueGate::RelayerIntentSettle,
                42,
            )
        };
        assert_eq!(door(&state, last), Ok(()));
        assert_eq!(at(&mut state, last), [(41, last), (42, last)].into());
        assert!(door(&state, last + 1).is_err());
        assert_eq!(mint_door(&state, 42), Ok(()));

        // Both come back with fresh evidence, 20 and 30 blocks later.
        for (domain, height) in [(41, last + 20), (42, last + 30)] {
            let row = state.settlement.domains.get_mut(domain).expect("domain");
            row.last_committed_height = 6;
            row.last_committed_hash = [6; 32];
            let shown = commitment_at(domain, 6);
            let commitments = &mut state.settlement.commitments;
            commitments
                .insert_at_height(shown, height)
                .expect("evidence");
            at(&mut state, height);
        }
        let registry = &mut state.settlement.relayer_policy;
        assert!(registry.frozen_domains.is_empty());
        assert!(registry.expire_intent(id, end + 29).is_err());
        registry.expire_intent(id, end + 30).expect("overdue");
    }

    /// The canary book holds the quantum alarm. It never reached the Sentry:
    /// the posture question was asked of a flag nothing set, and the health
    /// surface answered "no alarm" under one.
    #[test]
    fn the_canary_alarm_reaches_the_sentry_and_leaves_it() {
        use crate::security::quantum_canary::{AlarmLevel, CanaryClaim, CanaryId};
        let mut state = crate::core::account::AccountState::new();
        state
            .settlement
            .domains
            .register(domain_at(42, 5))
            .expect("register");
        state.refresh_consensus_sentry(1_000);
        assert_eq!(
            enforce_quantum_posture(&state.bridge_state.consensus_sentry, 42),
            Ok(())
        );
        state.settlement.quantum.force_solved(
            CanaryId::EccK1,
            CanaryClaim {
                commit_height: 1,
                claimer: crate::core::address::Address::from([1; 32]),
                accepted_height: 2,
            },
        );
        state.refresh_consensus_sentry(1_003);
        assert!(state.bridge_state.consensus_sentry.crqc_alarm_active());
        assert!(matches!(
            enforce_quantum_posture(&state.bridge_state.consensus_sentry, 42),
            Err(ValueGateRefusal::QuantumPostureUnfit { domain_id: 42, .. })
        ));
        assert!(mint_door(&state, 42).is_err());

        state
            .settlement
            .quantum
            .lift(AlarmLevel::Clear, 3)
            .expect("the alarm is lowered");
        state.refresh_consensus_sentry(1_006);
        assert!(!state.bridge_state.consensus_sentry.crqc_alarm_active());
        assert_eq!(mint_door(&state, 42), Ok(()));
    }

    /// The Sentry watches the domains the registries hold, and no others.
    #[test]
    fn the_sentry_forgets_a_domain_that_left_the_registry() {
        let mut state = crate::core::account::AccountState::new();
        state
            .settlement
            .domains
            .register(domain_at(42, 0))
            .expect("register");
        state.settlement.domains.open_lease(42, 0);
        state.refresh_consensus_sentry(1_000);
        assert_eq!(state.bridge_state.consensus_sentry.domain_count(), 1);
        state
            .settlement
            .domains
            .reclaim_domain(42)
            .expect("reclaim");
        state.refresh_consensus_sentry(1_003);
        assert_eq!(state.bridge_state.consensus_sentry.domain_count(), 0);
    }

    #[test]
    fn enforce_domain_not_refuted_rejects_pending_retired_and_unbound_domains() {
        use crate::domain::default_domain;
        use crate::domain::types::{ConsensusKind, DomainStatus};
        use crate::settlement::registries::SettlementRegistries;

        let mut regs = SettlementRegistries::new();
        let mut dom = default_domain(77, ConsensusKind::PoS, 77, "pos", 0);
        dom.last_committed_height = 3;
        dom.last_committed_hash = [0x77; 32];
        regs.domains.register(dom).expect("register");

        // Domain claims height 3 without a matching commitment -> Pending(EvidenceMissing) refused.
        let err = enforce_domain_not_refuted(&regs, 10, ValueGate::BridgeMint, 77)
            .expect_err("non-zero height without commitment must be refused fail-closed");
        assert_eq!(
            err,
            ValueGateRefusal::DomainPending {
                domain_id: 77,
                reason: FinalityPendingReason::EvidenceMissing,
            }
        );

        // Retired domain -> Pending(RuleNotSatisfied) refused.
        regs.domains.get_mut(77).unwrap().status = DomainStatus::Retired;
        let err_retired = enforce_domain_not_refuted(&regs, 10, ValueGate::BridgeUnlock, 77)
            .expect_err("retired domain must be refused");
        assert_eq!(
            err_retired,
            ValueGateRefusal::DomainPending {
                domain_id: 77,
                reason: FinalityPendingReason::RuleNotSatisfied,
            }
        );
    }

    /// A frozen domain is the one state the certificate builder maps to
    /// `Refuted`, so every door refuses it, whatever its commitment shows.
    #[test]
    fn a_frozen_domain_cannot_anchor_value() {
        use crate::domain::default_domain;
        use crate::domain::types::{ConsensusKind, DomainStatus};
        use crate::settlement::registries::SettlementRegistries;

        let mut regs = SettlementRegistries::new();
        let mut dom = default_domain(78, ConsensusKind::PoS, 78, "pos", 0);
        dom.last_committed_height = 3;
        dom.last_committed_hash = [0x78; 32];
        regs.domains.register(dom).expect("register");
        assert_eq!(
            regs.domains.get(78).map(|d| d.status),
            Some(DomainStatus::Active)
        );
        regs.domains.get_mut(78).expect("domain").status = DomainStatus::Frozen;

        for gate in [
            ValueGate::BridgeMint,
            ValueGate::BridgeUnlock,
            ValueGate::RelayerIntentSettle,
            ValueGate::AppBindingClaim,
            ValueGate::ObjectLayerArrive,
            ValueGate::UniversalPayment,
        ] {
            assert_eq!(
                enforce_domain_not_refuted(&regs, 10, gate, 78),
                Err(ValueGateRefusal::DomainRefuted {
                    domain_id: 78,
                    code: 1,
                }),
                "{gate:?} must refuse a frozen domain"
            );
        }
    }

    #[test]
    fn evaluate_route_guarantee_refuses_weak_or_unslashable_target_domain() {
        let strong_source = FinalityGuarantee {
            reversibility: FinalityReversibility::DeterministicQuorum,
            quantum_posture: QuantumClass::Hash,
            attestation: FINALITY_BINDS_ALL,
            slashable_backing: true,
            data_availability: false,
            fault_tolerance_bps: 3_333,
        };
        let hub = FinalityGuarantee::settlement_hub();
        let unslashable_target = FinalityGuarantee {
            reversibility: FinalityReversibility::DeterministicQuorum,
            quantum_posture: QuantumClass::Hash,
            attestation: FINALITY_BINDS_ALL,
            slashable_backing: false,
            data_availability: false,
            fault_tolerance_bps: 3_333,
        };
        assert!(
            evaluate_route_guarantee(&strong_source, &hub, &unslashable_target).is_none(),
            "route must fail closed when target domain lacks slashable cross-domain value admission"
        );

        let attested_target = FinalityGuarantee {
            reversibility: FinalityReversibility::DeterministicQuorum,
            quantum_posture: QuantumClass::Hash,
            attestation: FINALITY_BINDS_ALL,
            slashable_backing: true,
            data_availability: false,
            fault_tolerance_bps: 3_333,
        };
        assert!(
            evaluate_route_guarantee(&strong_source, &hub, &attested_target).is_some(),
            "established slashable source and target must pass evaluate_route_guarantee"
        );
    }

    /// A route moves value when each of its two legs alone would, and the bar
    /// of a work leg is six confirmations. The meet of the legs does not
    /// answer this: deep work met with a quorum that has nothing at stake
    /// reads as deep work.
    #[test]
    fn a_route_moves_value_only_when_each_leg_alone_would() {
        use FinalityReversibility::{
            CryptographicValidity, DataAvailabilitySampled, DeterministicQuorum, ProbabilisticWork,
        };
        let leg = |reversibility, slashable_backing| FinalityGuarantee {
            reversibility,
            quantum_posture: QuantumClass::Hash,
            attestation: FINALITY_BINDS_ALL,
            slashable_backing,
            data_availability: false,
            fault_tolerance_bps: 2_500,
        };
        let work = |confirmations| leg(ProbabilisticWork { confirmations }, false);
        let legs = [
            (work(5), false),
            (work(6), true),
            (work(7), true),
            (leg(DeterministicQuorum, false), false),
            (leg(DeterministicQuorum, true), true),
            (
                leg(DataAvailabilitySampled { min_samples: 64 }, false),
                false,
            ),
            (leg(CryptographicValidity, false), true),
        ];
        let hub = FinalityGuarantee::settlement_hub();
        for (source, out) in &legs {
            assert_eq!(source.admits_cross_domain_value(), *out);
            for (target, into) in &legs {
                assert_eq!(
                    evaluate_route_guarantee(source, &hub, target).is_some(),
                    *out && *into,
                    "{source:?} to {target:?}"
                );
            }
        }
        let quorum = leg(DeterministicQuorum, false);
        assert!(work(6).meet(&quorum).admits_cross_domain_value());
        assert!(evaluate_route_guarantee(&work(6), &hub, &quorum).is_none());
    }

    // -- Gate 1: certificate origin ----------------------------------------
    #[test]
    fn hand_built_certificate_cannot_pass_value_gate() {
        // `compose` enforces binds; but the fields are `pub`. A hand-built
        // certificate never sees that gate. The gate now re-derives the certificate
        // from its rows: a certificate that cannot be derived carries no value.
        let mut elle = single_domain_cert(11);
        elle.checkpoint_height = elle.checkpoint_height.saturating_add(1);

        assert_eq!(
            check_certificate_value_gate(
                &elle,
                &empty_sentry(),
                ValueGate::BridgeMint,
                11,
                None,
                FinalityBinds::NONE,
            ),
            Err(ValueGateRefusal::CertificateNotDerived)
        );
    }

    #[test]
    fn composed_certificate_passes_value_gate() {
        // The gate does not refuse a correct certificate: the new check is
        // fail-closed but does not break the function. Without this test the one
        // above would also green-light a gate that refuses everything.
        let cert = single_domain_cert(12);
        check_certificate_value_gate(
            &cert,
            &empty_sentry(),
            ValueGate::BridgeMint,
            12,
            None,
            FinalityBinds::NONE,
        )
        .expect("composed certificate must pass the derivation gate");
    }

    #[test]
    fn a_row_edited_after_compose_cannot_move_value() {
        // Inflating the bond of an established row after compose leaves the
        // bucket root and digest behind: the certificate no longer re-derives.
        let mut inflated = single_domain_cert(14);
        inflated.established[0].bond_atoms = u128::MAX;
        assert_eq!(
            check_certificate_value_gate(
                &inflated,
                &empty_sentry(),
                ValueGate::BridgeMint,
                14,
                None,
                FinalityBinds::NONE,
            ),
            Err(ValueGateRefusal::CertificateNotDerived)
        );

        // Moving a pending row into the established bucket, counts and all,
        // is refused the same way: compose would put it back.
        let mut promoted = compose(&[
            entry(
                15,
                FinalityReversibility::CryptographicValidity,
                true,
                5_000,
                FinalityVerdict::Established,
            ),
            entry(
                16,
                FinalityReversibility::CryptographicValidity,
                true,
                5_000,
                FinalityVerdict::Pending {
                    reason: FinalityPendingReason::EvidenceMissing,
                },
            ),
        ])
        .expect("compose two rows");
        let row = promoted.pending.remove(0);
        promoted.established.push(row);
        promoted.pending_count = 0;
        promoted.established_count = 2;
        assert_eq!(
            check_certificate_value_gate(
                &promoted,
                &empty_sentry(),
                ValueGate::BridgeMint,
                16,
                None,
                FinalityBinds::NONE,
            ),
            Err(ValueGateRefusal::CertificateNotDerived)
        );
    }

    #[test]
    fn the_shared_door_asks_the_sentry_circuit() {
        use crate::cross_domain::external::sentry::{
            ConsensusSentry, DomainQuantumPosture, SentryDomainPolicy, SentryObservation,
            DEFAULT_MAX_RESTAKE_SHARE_PPM,
        };
        let cert = single_domain_cert(17);
        let mut sentry = ConsensusSentry::new();
        let key = ConsensusSentry::domain_key_for_id(17);
        sentry
            .register_domain(
                key.clone(),
                SentryDomainPolicy {
                    consensus_family: "test-family".into(),
                    quantum_posture: DomainQuantumPosture::PurePostQuantum,
                    max_finality_stall_secs: 60,
                    min_trusting_window_secs: 30,
                    max_reorg_blocks: 0,
                    max_consecutive_proof_failures: 2,
                    max_restake_share_ppm: DEFAULT_MAX_RESTAKE_SHARE_PPM,
                    recovery_cooldown_secs: 300,
                },
            )
            .expect("register sentry domain");
        let door = |sentry: &ConsensusSentry| {
            check_certificate_value_gate(
                &cert,
                sentry,
                ValueGate::BridgeMint,
                17,
                None,
                FinalityBinds::NONE,
            )
        };
        door(&sentry).expect("an open circuit admits value");
        sentry
            .observe(&SentryObservation {
                domain_id: key,
                height: 100,
                state_root: [0x22; 32],
                observed_at_secs: 1_000,
                remaining_trust_window_secs: Some(600),
                restake_share_ppm: 100_000,
            })
            .expect("initial observation");
        sentry.check_liveness(1_100);
        assert!(matches!(
            door(&sentry),
            Err(ValueGateRefusal::SentryCircuitEscalated { domain_id: 17, .. })
        ));
    }

    #[test]
    fn the_gate_verdict_does_not_depend_on_row_order() {
        let a = entry(
            21,
            FinalityReversibility::CryptographicValidity,
            true,
            5_000,
            FinalityVerdict::Established,
        );
        let b = entry(
            22,
            FinalityReversibility::DeterministicQuorum,
            true,
            3_333,
            FinalityVerdict::Established,
        );
        let forward = compose(&[a.clone(), b.clone()]).expect("compose forward");
        let backward = compose(&[b, a]).expect("compose backward");
        assert_eq!(forward, backward);
        let gate = |cert: &GlobalFinalityCertificate| {
            check_certificate_value_gate(
                cert,
                &empty_sentry(),
                ValueGate::BridgeMint,
                21,
                Some(22),
                FinalityBinds::NONE,
            )
        };
        assert_eq!(gate(&forward), gate(&backward));
    }

    // -- Gate 2: quantum posture ------------------------------------------
    #[test]
    fn crqc_alarm_stops_value_on_classical_domain() {
        use crate::cross_domain::external::sentry::{
            ConsensusSentry, DomainQuantumPosture, SentryDomainPolicy,
            DEFAULT_MAX_RESTAKE_SHARE_PPM,
        };

        let domain_id = 13u32;
        let mut sentry = ConsensusSentry::new();
        sentry
            .register_domain(
                ConsensusSentry::domain_key_for_id(domain_id),
                SentryDomainPolicy {
                    consensus_family: "cometbft-v1".into(),
                    quantum_posture: DomainQuantumPosture::ClassicalOnly,
                    max_finality_stall_secs: 60,
                    min_trusting_window_secs: 30,
                    max_reorg_blocks: 0,
                    max_consecutive_proof_failures: 2,
                    max_restake_share_ppm: DEFAULT_MAX_RESTAKE_SHARE_PPM,
                    recovery_cooldown_secs: 300,
                },
            )
            .expect("register sentry domain");
        sentry.activate_crqc_alarm(1_700_000_000);

        let cert = single_domain_cert(domain_id);
        // Posture does not fit: refuse.
        assert!(matches!(
            check_certificate_value_gate(
                &cert,
                &sentry,
                ValueGate::BridgeMint,
                domain_id,
                None,
                FinalityBinds::NONE,
            ),
            Err(ValueGateRefusal::QuantumPostureUnfit { domain_id: 13, .. })
        ));
        // The same call passes without an alarm: the quantum gate is tied to CRQC,
        // not permanent.
        let without_alarm = ConsensusSentry::new();
        check_certificate_value_gate(
            &cert,
            &without_alarm,
            ValueGate::BridgeMint,
            domain_id,
            None,
            FinalityBinds::NONE,
        )
        .expect("no alarm, no posture refusal");
    }

    #[test]
    fn crqc_alarm_checks_target_domain_too() {
        use crate::cross_domain::external::sentry::{
            ConsensusSentry, DomainQuantumPosture, SentryDomainPolicy,
            DEFAULT_MAX_RESTAKE_SHARE_PPM,
        };

        let source_id = 14u32;
        let target_id = 15u32;
        let mut sentry = ConsensusSentry::new();
        for d in [source_id, target_id] {
            sentry
                .register_domain(
                    ConsensusSentry::domain_key_for_id(d),
                    SentryDomainPolicy {
                        consensus_family: "cometbft-v1".into(),
                        // Source is PQ-hardened, target classical: only the target may refuse.
                        quantum_posture: if d == source_id {
                            DomainQuantumPosture::PurePostQuantum
                        } else {
                            DomainQuantumPosture::ClassicalOnly
                        },
                        max_finality_stall_secs: 60,
                        min_trusting_window_secs: 30,
                        max_reorg_blocks: 0,
                        max_consecutive_proof_failures: 2,
                        max_restake_share_ppm: DEFAULT_MAX_RESTAKE_SHARE_PPM,
                        recovery_cooldown_secs: 300,
                    },
                )
                .expect("register sentry domain");
        }
        sentry.activate_crqc_alarm(1_700_000_000);

        let cert = compose(&[
            entry(
                source_id,
                FinalityReversibility::CryptographicValidity,
                true,
                5_000,
                FinalityVerdict::Established,
            ),
            entry(
                target_id,
                FinalityReversibility::CryptographicValidity,
                true,
                5_000,
                FinalityVerdict::Established,
            ),
        ])
        .expect("compose two established rows");

        assert!(matches!(
            check_certificate_value_gate(
                &cert,
                &sentry,
                ValueGate::BridgeMint,
                source_id,
                Some(target_id),
                FinalityBinds::NONE
            ),
            Err(ValueGateRefusal::QuantumPostureUnfit { domain_id: 15, .. })
        ));
    }

    // -- Gate 3: binds the caller required --------------------------------
    #[test]
    fn required_binds_are_enforced() {
        use crate::consensus::universal_finality::FinalityBinds;
        // `compose` says "fully bound". But if the caller only requires the event
        // root, the set the row carries must be asked: if it is not, the `binds`
        // field is decoration and a later narrowed row passes silently.
        let cert = single_domain_cert(21);
        // A fully bound row satisfies any requirement.
        enforce_required_binds(&cert, 21, FinalityBinds::EVENT_ROOT)
            .expect("fully bound row satisfies any requirement");
    }

    #[test]
    fn no_bind_requirement_is_silent() {
        // 0 = "this move imposes no bind requirement". No refusal.
        let cert = single_domain_cert(22);
        enforce_required_binds(&cert, 22, FinalityBinds::NONE).expect("no requirement, no refusal");
    }

    #[test]
    fn every_value_gate_demands_the_event_root() {
        for gate in [
            ValueGate::BridgeMint,
            ValueGate::BridgeUnlock,
            ValueGate::RelayerIntentSettle,
            ValueGate::AppBindingClaim,
            ValueGate::ObjectLayerArrive,
            ValueGate::UniversalPayment,
        ] {
            assert!(
                gate.required_binds().covers(FinalityBinds::EVENT_ROOT),
                "{gate:?} must demand the event root"
            );
            // A caller passing no requirement keeps the floor.
            assert!(gate
                .required_binds()
                .union(FinalityBinds::NONE)
                .covers(FinalityBinds::EVENT_ROOT));
        }
    }

    #[test]
    fn bind_gate_refuses_a_missing_domain() {
        // A requirement against a row the certificate does not hold is not
        // met. The refusal is the same `DomainMissing` `prove_domain` gives,
        // so whichever check reaches the domain first reports one reason.
        let cert = single_domain_cert(23);
        assert_eq!(
            enforce_required_binds(&cert, 99, FinalityBinds::ALL),
            Err(ValueGateRefusal::DomainMissing { domain_id: 99 })
        );
        enforce_required_binds(&cert, 99, FinalityBinds::NONE).expect("no requirement, no refusal");
    }

    #[test]
    fn compose_rejects_unclaimed_binds() {
        use crate::consensus::universal_finality::FinalityBinds;
        // The row says "fully bound" but only carries the state root. If `compose`
        // accepts that, the `binds` field has no force left.
        let missing = DomainFinalityEntry {
            binds: FinalityBinds::STATE_ROOT,
            ..entry(
                24,
                FinalityReversibility::CryptographicValidity,
                true,
                5_000,
                FinalityVerdict::Established,
            )
        };
        assert_eq!(
            compose(&[missing]),
            Err(FinalityComposeError::AttestationUnbound { domain_id: 24 })
        );
    }

    #[test]
    fn a_row_that_lacks_a_demanded_binding_is_refused_with_both_sets() {
        use crate::consensus::universal_finality::FinalityBinds;
        // A pending row may carry a narrow binding set (`compose` polices the
        // binding claim only for established rows), so this is the one shape
        // that reaches the refusal without hand-building a certificate.
        let cert = compose(&[DomainFinalityEntry {
            binds: FinalityBinds::EVENT_ROOT,
            ..entry(
                25,
                FinalityReversibility::CryptographicValidity,
                true,
                5_000,
                FinalityVerdict::Pending {
                    reason: FinalityPendingReason::EvidenceMissing,
                },
            )
        }])
        .expect("compose a pending row with a narrow binding set");
        let demand = FinalityBinds::STATE_ROOT.union(FinalityBinds::EVENT_ROOT);
        assert_eq!(
            enforce_required_binds(&cert, 25, demand),
            Err(ValueGateRefusal::RequiredBindMissing {
                domain_id: 25,
                required_binds: demand,
                present_binds: FinalityBinds::EVENT_ROOT,
            })
        );
        // A demand the narrow row does meet is not refused: the check is a
        // set comparison, not "all or nothing".
        enforce_required_binds(&cert, 25, FinalityBinds::EVENT_ROOT)
            .expect("the demanded binding is present");
    }

    /// Two value-admitting quorum rows with a `10_000` atom bond each, in the
    /// given independence groups.
    fn grouped_cert(source: Option<u32>, target: Option<u32>) -> GlobalFinalityCertificate {
        let row = |id: u32, group: Option<u32>| DomainFinalityEntry {
            bond_atoms: 10_000,
            independence_group_id: group,
            ..entry(
                id,
                FinalityReversibility::DeterministicQuorum,
                true,
                3_333,
                FinalityVerdict::Established,
            )
        };
        compose(&[row(1, source), row(2, target)]).expect("compose grouped certificate")
    }

    fn route_verdict(cert: &GlobalFinalityCertificate) -> ValueGateVerdict {
        check_certificate_value_gate(
            cert,
            &empty_sentry(),
            ValueGate::UniversalPayment,
            1,
            Some(2),
            FinalityBinds::NONE,
        )
        .expect("a quorum route between established rows passes")
    }

    #[test]
    fn a_route_over_one_validator_set_prices_one_bond() {
        let verdict = route_verdict(&grouped_cert(Some(4), Some(4)));
        assert_eq!(
            verdict.safe_value_outflow_ceiling_atoms, 3_333,
            "one corrupt set breaks both rows, so one bond stands behind the route"
        );
        assert_eq!(
            verdict.join_work,
            JoinWork {
                work: 1,
                population: 0
            }
        );
    }

    #[test]
    fn a_route_over_two_disjoint_groups_prices_both_bonds() {
        let verdict = route_verdict(&grouped_cert(Some(4), Some(5)));
        assert_eq!(
            verdict.safe_value_outflow_ceiling_atoms, 6_666,
            "a minority in each group, so both bonds at the weaker leg's 3333 bps"
        );
        assert_eq!(
            verdict.join_work,
            JoinWork {
                work: 2,
                population: 0
            },
            "two groups, and no validator count is invented from the bonds"
        );
        // The composed guarantee is still the meet: the grouping prices bonds,
        // it never raises the fraction.
        assert_eq!(verdict.guarantee.fault_tolerance_bps, 3_333);
    }

    #[test]
    fn an_undeclared_group_adds_no_bond() {
        for (source, target) in [(None, Some(4)), (Some(4), None), (None, None)] {
            let verdict = route_verdict(&grouped_cert(source, target));
            assert_eq!(
                verdict.safe_value_outflow_ceiling_atoms, 3_333,
                "({source:?}, {target:?}): an undeclared row shares a group with everything"
            );
            assert_eq!(verdict.join_work.work, 1);
        }
    }

    #[test]
    fn an_unslashable_pair_is_not_priced_over_summed_bonds() {
        let row = |id: u32, group: Option<u32>| DomainFinalityEntry {
            bond_atoms: 10_000,
            independence_group_id: group,
            ..entry(
                id,
                FinalityReversibility::CryptographicValidity,
                false,
                9_999,
                FinalityVerdict::Established,
            )
        };
        let cert = compose(&[row(1, Some(4)), row(2, Some(5))]).expect("compose");
        let verdict = route_verdict(&cert);
        assert_eq!(
            verdict.safe_value_outflow_ceiling_atoms, 10_000,
            "no bond is slashable, so two groups do not double the routing ceiling"
        );
    }
}
