//! The epoch-evidence mode machine (`Open`, `Shadow`, `Proven`) and the
//! deep-lock native archive switch.
//!
//! Invariants in every mode: finality never waits for a proof, tip
//! verification is always local, work-lane signatures never enter a proof,
//! and there is no single-lane finality.

use serde::{Deserialize, Serialize};

use super::LdfError;

/// What the ledger carries for an epoch-end checkpoint's signing-lane
/// signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LdfEvidenceMode {
    /// The open blob of openings (initial mode). Local verification decides.
    Open,
    /// Open blob and a proof, compared. Local verification decides; a
    /// divergence freezes and raises an alarm.
    Shadow,
    /// A proof in place of the blob; deep-lock native signatures continue.
    Proven,
}

/// The status of one epoch record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EpochRecordStatus {
    /// The open blob.
    OpenBlob,
    /// A proof.
    Proven,
    /// Back to the open blob after the proof deadline passed.
    OpenBlobAfterDelay,
}

/// The conditions for proofs to decide, all together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenConditions {
    /// Proof bytes below half the opening bytes they replace.
    pub proof_under_half_the_openings: bool,
    /// Proving time below half an epoch on one reference machine.
    pub proving_under_half_an_epoch: bool,
    /// Peak memory below the reference bound.
    pub memory_under_bound: bool,
    /// Soundness recomputed at 128 bits in the proven regime.
    pub soundness_recomputed: bool,
    /// Shadow epochs without divergence at or above the minimum.
    pub shadow_epochs_clean: bool,
    /// External audit of circuit and verifier completed.
    pub external_audit: bool,
    /// A dual-lane two-thirds decision.
    pub dual_lane_decision: bool,
    /// The recursion criteria met.
    pub recursion_criteria: bool,
}

impl ProvenConditions {
    /// Whether every condition holds.
    #[must_use]
    pub const fn all(&self) -> bool {
        self.proof_under_half_the_openings
            && self.proving_under_half_an_epoch
            && self.memory_under_bound
            && self.soundness_recomputed
            && self.shadow_epochs_clean
            && self.external_audit
            && self.dual_lane_decision
            && self.recursion_criteria
    }
}

/// Why the mode changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModeTrigger {
    /// A dual-lane two-thirds decision.
    Decision,
    /// A proof-system alarm.
    ProofAlarm,
    /// The shadow comparison diverged.
    Divergence,
    /// `ProofMissLimit` consecutive epochs without a proof.
    ProofMisses,
}

/// The mode machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceModeMachine {
    /// The current mode.
    pub mode: LdfEvidenceMode,
    /// Whether deep locks keep the native signatures (on at genesis).
    pub native_archive: bool,
    /// Consecutive epochs without a delivered proof in `Proven`.
    pub missed_proofs: u64,
}

impl Default for EvidenceModeMachine {
    fn default() -> Self {
        Self {
            mode: LdfEvidenceMode::Open,
            native_archive: true,
            missed_proofs: 0,
        }
    }
}

impl EvidenceModeMachine {
    /// Move to `to` on `trigger`.
    ///
    /// # Errors
    ///
    /// [`LdfError::Mode`] when the transition is not one the table allows.
    pub fn transition(
        &mut self,
        to: LdfEvidenceMode,
        trigger: ModeTrigger,
        circuit_running: bool,
        conditions: &ProvenConditions,
    ) -> Result<(), LdfError> {
        use LdfEvidenceMode::{Open, Proven, Shadow};
        let allowed = match (self.mode, to, trigger) {
            (Open, Shadow, ModeTrigger::Decision) => circuit_running,
            (Shadow, Proven, ModeTrigger::Decision) => conditions.all(),
            (Proven, Open, _) => true,
            (Shadow, Open, ModeTrigger::Decision | ModeTrigger::Divergence) => true,
            _ => false,
        };
        if !allowed {
            return Err(LdfError::Mode("transition not allowed"));
        }
        if to != Proven && !self.native_archive {
            // Guardrail: the native archive may be off only in `Proven`.
            self.native_archive = true;
        }
        self.mode = to;
        self.missed_proofs = 0;
        Ok(())
    }

    /// Record an epoch's proof outcome in `Proven`; after `limit` misses in
    /// a row the mode falls back to `Open` on its own.
    pub fn record_epoch(&mut self, proof_delivered: bool, limit: u64) -> EpochRecordStatus {
        if self.mode != LdfEvidenceMode::Proven {
            return EpochRecordStatus::OpenBlob;
        }
        if proof_delivered {
            self.missed_proofs = 0;
            return EpochRecordStatus::Proven;
        }
        self.missed_proofs += 1;
        if self.missed_proofs >= limit {
            self.mode = LdfEvidenceMode::Open;
            self.native_archive = true;
            self.missed_proofs = 0;
        }
        EpochRecordStatus::OpenBlobAfterDelay
    }

    /// Switch the deep-lock native archive. It may be turned off only while
    /// proofs decide (`Proven`); the two can never be off together.
    ///
    /// # Errors
    ///
    /// [`LdfError::Mode`] for turning the archive off outside `Proven`.
    pub fn set_native_archive(&mut self, on: bool) -> Result<(), LdfError> {
        if !on && self.mode != LdfEvidenceMode::Proven {
            return Err(LdfError::Mode(
                "the native archive may be off only in proven mode",
            ));
        }
        self.native_archive = on;
        Ok(())
    }
}
