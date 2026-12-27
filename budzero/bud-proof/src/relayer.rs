//! Relay of canonical-production consensus results (R1, 2026-08-28).
//!
//! The regeneration gate (budlum `xtask/gates`) independently reproduces the
//! canonical programs and pins their hashes; the ZKVM verifier holds the same
//! set in `canonical_set`. This module is the proof-side half of the relay:
//! it verifies a proof against the canonical set, turns the outcome into a
//! deterministic, keccak-signed JSON report (status, tokens, timestamp), and
//! emits a machine-readable `relay-token` line.
//!
//! The signature is Keccak-256 over a canonical byte payload of the report
//! fields (fixed field order, little-endian integers, raw hash bytes, ASCII
//! strings NUL-terminated). It needs no key: anyone can recompute the payload
//! from the report and check `report_sig`, which makes the report verifiable
//! by an external monitor without trusting the producer.
//!
//! The gate-side consumer (`relay` gate in budlum xtask) reads this same
//! report format, compares the canonical-set token against its own
//! regeneration (diverse double compiling), and writes the signed
//! `relay-status.json` it ships to external watchers.

use crate::adapter::{ExecutionPublicInputs, ProofEnvelope, VerifyError};
use crate::canonical_set;
use crate::transfer_verdict::{verdict_of, TransferVerdict};
use bud_isa::MainnetActivation;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tiny_keccak::{Hasher, Keccak};

/// Schema version of the report; bumped when the payload layout changes.
pub const RELAY_SCHEMA_VERSION: u32 = 1;

/// Status of a relayed verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayStatus {
    Ok,
    Alarm,
}

/// A specific reason the relay raised an alarm. Kept as a small enum so the
/// gate and external monitors can branch on it; details carry the free-text
/// remainder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlarmCode {
    /// Proof verified but the program is outside the canonical set.
    NonCanonicalProgram,
    /// STARK verification failed (tampered or bogus proof).
    InvalidProof,
    /// Public inputs did not match the proof envelope.
    PublicInputsMismatch,
    /// Envelope metadata rejected (version/backend/p3/fri/params).
    InvalidEnvelope,
    /// Proof bytes could not be deserialized.
    DeserializationError,
    /// The proof is valid but the canonical transfer program's logged events
    /// broke conservation (Σinputs != Σoutputs). A proof attests the trace;
    /// this is the law check the proof alone does not answer.
    TransferViolation,
    /// The nullifier of the transfer is spent, or the spent set could not
    /// say. The program did nothing wrong: only this transfer is refused.
    NullifierRefused,
}

/// Proof fingerprint: the envelope fields an external party can compare
/// without re-verifying the STARK.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofFingerprint {
    pub proof_format_version: u32,
    pub backend: String,
    pub p3_version: String,
    pub fri_params_id: String,
    pub degree_bits: u32,
    #[serde(with = "hex_ser")]
    pub public_inputs_hash: [u8; 32],
    pub proof_bytes_len: usize,
}

/// Alarm detail: code + free-text.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlarmDetail {
    pub code: AlarmCode,
    pub detail: String,
}

/// The canonical, deterministic, keccak-signed relay report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalRelayReport {
    pub schema_version: u32,
    pub status: RelayStatus,
    pub verified_at_unix: u64,
    #[serde(with = "hex_ser")]
    pub program_hash: [u8; 32],
    pub is_canonical: bool,
    #[serde(with = "hex_ser")]
    pub canonical_set_digest: [u8; 32],
    pub proof: ProofFingerprint,
    pub alarm: Option<AlarmDetail>,
    /// Keccak-256 over `canonical_payload()` - recomputable by anyone.
    #[serde(with = "hex_ser")]
    pub report_sig: [u8; 32],
}

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(bytes);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Serialize `[u8; 32]` hash fields as lowercase hex strings in JSON, so
/// external consumers (monitors, the relay gate) read them as text instead
/// of byte arrays.
mod hex_ser {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        s.serialize_str(&hex)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        // Decode from the bytes, never by slicing the `str`: a 64-byte
        // string holding a multi-byte character put a slice boundary inside
        // that character, and the parse of a foreign report became a panic.
        let bytes = text.as_bytes();
        if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(serde::de::Error::custom("expected 64 hex characters"));
        }
        let nibble = |b: u8| -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => b - b'A' + 10,
            }
        };
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = (nibble(bytes[i * 2]) << 4) | nibble(bytes[i * 2 + 1]);
        }
        Ok(out)
    }
}

fn hex16(bytes: &[u8; 32]) -> String {
    hex32(bytes)[..16].to_string()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sanitize_nul(s: &str) -> String {
    s.replace('\0', "?")
}

fn has_nul(s: &str) -> bool {
    s.as_bytes().contains(&0)
}

impl CanonicalRelayReport {
    /// The canonical byte payload the signature covers.
    ///
    /// Fixed order: schema_version (u32 LE), status byte, verified_at
    /// (u64 LE), program_hash (32 raw), is_canonical byte, canonical set
    /// digest (32 raw), proof_format_version (u32 LE), degree_bits (u32 LE),
    /// public_inputs_hash (32 raw), proof_bytes_len (u32 LE), backend /
    /// p3_version / fri_params_id as NUL-terminated ASCII, then the alarm:
    /// a single NUL byte when there is none, or code (NUL-terminated ASCII)
    /// + detail (NUL-terminated ASCII) when there is one. Backend strings
    ///   are ASCII by construction; anything else would trip the relay gate's
    ///   cross-check, not silently change the payload.
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut p: Vec<u8> = Vec::new();
        p.extend_from_slice(&self.schema_version.to_le_bytes());
        p.push(match self.status {
            RelayStatus::Ok => 0u8,
            RelayStatus::Alarm => 1u8,
        });
        p.extend_from_slice(&self.verified_at_unix.to_le_bytes());
        p.extend_from_slice(&self.program_hash);
        p.push(self.is_canonical as u8);
        p.extend_from_slice(&self.canonical_set_digest);
        p.extend_from_slice(&self.proof.proof_format_version.to_le_bytes());
        p.extend_from_slice(&self.proof.degree_bits.to_le_bytes());
        p.extend_from_slice(&self.proof.public_inputs_hash);
        p.extend_from_slice(&(self.proof.proof_bytes_len as u32).to_le_bytes());
        for s in [
            &self.proof.backend,
            &self.proof.p3_version,
            &self.proof.fri_params_id,
        ] {
            p.extend_from_slice(s.as_bytes());
            p.push(0);
        }
        match &self.alarm {
            None => p.push(0),
            Some(a) => {
                p.extend_from_slice(match a.code {
                    AlarmCode::NonCanonicalProgram => b"non_canonical_program",
                    AlarmCode::InvalidProof => b"invalid_proof",
                    AlarmCode::PublicInputsMismatch => b"public_inputs_mismatch",
                    AlarmCode::InvalidEnvelope => b"invalid_envelope",
                    AlarmCode::DeserializationError => b"deserialization_error",
                    AlarmCode::TransferViolation => b"transfer_violation",
                    AlarmCode::NullifierRefused => b"nullifier_refused",
                });
                p.push(0);
                p.extend_from_slice(a.detail.as_bytes());
                p.push(0);
            }
        }
        p
    }

    /// Recompute the signature and check it against `report_sig`, failing
    /// closed on schema mismatch, embedded NUL field smuggling, u32 length
    /// truncation, or contradictory status/alarm/canonical invariants.
    pub fn verify_report_sig(&self) -> bool {
        if self.schema_version != RELAY_SCHEMA_VERSION {
            return false;
        }
        if u32::try_from(self.proof.proof_bytes_len).is_err() {
            return false;
        }
        if has_nul(&self.proof.backend)
            || has_nul(&self.proof.p3_version)
            || has_nul(&self.proof.fri_params_id)
            || self.alarm.as_ref().is_some_and(|a| has_nul(&a.detail))
        {
            return false;
        }
        match self.status {
            RelayStatus::Ok => {
                if !self.is_canonical
                    || self.alarm.is_some()
                    || self.canonical_set_digest == [0u8; 32]
                {
                    return false;
                }
            }
            RelayStatus::Alarm => {
                if self.alarm.is_none() {
                    return false;
                }
            }
        }
        ct_eq_32(&keccak256(&self.canonical_payload()), &self.report_sig)
    }

    /// Pretty JSON serialization (deterministic field order).
    ///
    /// # Errors
    ///
    /// Propagates the serializer's error; every field of the report is a
    /// plain integer, byte array or `String`, so the failure is a writer
    /// problem, not a shape problem.
    pub fn report_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Machine-readable token line for grepping consumers:
    /// `relay-token <hex16> relay-status <ok|alarm> relay-canonical-set <hex16>`.
    /// The 16-hex token is the first half of the report signature, so a
    /// monitor that only greps the token can still confirm freshness by
    /// re-reading the full JSON.
    pub fn relay_token_line(&self) -> String {
        format!(
            "relay-token {} relay-status {} relay-canonical-set {}",
            hex16(&self.report_sig),
            match self.status {
                RelayStatus::Ok => "ok",
                RelayStatus::Alarm => "alarm",
            },
            hex16(&self.canonical_set_digest),
        )
    }

    /// Write the JSON report to `path` (used by tooling/CI to publish the
    /// report for the gate-side relay).
    ///
    /// # Errors
    ///
    /// Reports a serializer failure as an `Other` io error, so a caller that
    /// only handles io still sees why the file did not appear.
    pub fn write_report(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = self.report_json().map_err(std::io::Error::other)?;
        std::fs::write(path, json)
    }
}

/// Current unix time in seconds.
/// The system clock cannot stamp a relay report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockError;

impl std::fmt::Display for ClockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("system clock is before the Unix epoch")
    }
}

/// The live clock, or a hard error when the system time is unusable (for
/// example before the epoch). The previous `unwrap_or(0)` stamped a signed
/// report with `verified_at = 0`, which a signature-only verifier could
/// mistake for a fresh report; a clock failure now refuses to stamp one.
pub fn now_unix() -> Result<u64, ClockError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| ClockError)
}

fn alarm_from_verify_error(e: &VerifyError) -> AlarmDetail {
    let (code, detail) = match e {
        VerifyError::NonCanonicalProgram(h) => (
            AlarmCode::NonCanonicalProgram,
            format!("program hash {}", hex32(h)),
        ),
        VerifyError::InvalidProof => (
            AlarmCode::InvalidProof,
            String::from("STARK verification failed"),
        ),
        VerifyError::PublicInputsMismatch => (
            AlarmCode::PublicInputsMismatch,
            String::from("public inputs mismatch"),
        ),
        VerifyError::InvalidEnvelope(msg) => (AlarmCode::InvalidEnvelope, sanitize_nul(msg)),
        VerifyError::DeserializationError(msg) => {
            (AlarmCode::DeserializationError, sanitize_nul(msg))
        }
    };
    AlarmDetail { code, detail }
}

fn fingerprint_of(envelope: &ProofEnvelope) -> ProofFingerprint {
    ProofFingerprint {
        proof_format_version: envelope.proof_format_version,
        backend: sanitize_nul(&envelope.backend),
        p3_version: sanitize_nul(&envelope.p3_version),
        fri_params_id: sanitize_nul(&envelope.fri_params_id),
        degree_bits: envelope.degree_bits,
        public_inputs_hash: envelope.public_inputs_hash,
        proof_bytes_len: envelope.proof_bytes.len(),
    }
}

impl CanonicalRelayReport {
    /// Build a report from a verification outcome. `verified` carries the
    /// error when the canonical verification failed.
    fn from_outcome(
        envelope: &ProofEnvelope,
        pi: &ExecutionPublicInputs,
        verified: Result<(), VerifyError>,
        at_unix: u64,
    ) -> Self {
        let program_hash = pi.program_hash;
        // A digest that cannot be assembled means the pinned table itself is
        // broken; the report then claims nothing is canonical, which routes
        // the proof through the existing NonCanonicalProgram alarm instead of
        // a panic. The gate's canonical-set token pins the same value, so a
        // broken table cannot pass silently.
        let set_digest = canonical_set::canonical_set_digest();
        let mut report = CanonicalRelayReport {
            schema_version: RELAY_SCHEMA_VERSION,
            status: RelayStatus::Ok,
            verified_at_unix: at_unix,
            program_hash,
            is_canonical: set_digest.is_some()
                && canonical_set::is_canonical_program_hash(&program_hash),
            canonical_set_digest: set_digest.unwrap_or([0u8; 32]),
            proof: fingerprint_of(envelope),
            alarm: None,
            report_sig: [0u8; 32],
        };
        match verified {
            Ok(()) => {
                // Ok status implies canonical (verify_canonical_program
                // refuses non-canonical programs), but keep the report honest
                // about what was checked.
            }
            Err(e) => {
                report.status = RelayStatus::Alarm;
                report.alarm = Some(alarm_from_verify_error(&e));
            }
        }
        report.report_sig = keccak256(&report.canonical_payload());
        report
    }
}

/// Verify `envelope` against `pi`/`program` with the canonical-program
/// requirement and return the signed relay report, stamped at `at_unix`.
///
/// The clock is a parameter, not a hidden dependency: a re-run with the same
/// timestamp and the same inputs reproduces the signature byte-for-byte,
/// which is what makes the report auditable after the fact. `budcli relay`
/// passes the live clock (`now_unix`) unless the operator pins the time with
/// `--verified-at`.
///
/// `activation` is the opcode activation state the relay verifies under, and
/// it is explicit so that no caller opens a staged opcode by omission. The
/// canonical set contains the storage challenge, which uses `VerifyMerkle`:
/// under `MainnetActivation::default()` that program is refused with an
/// `InvalidEnvelope` alarm, and only a relay run with the opcode activated
/// accepts it.
pub fn verify_and_report_at(
    envelope: &ProofEnvelope,
    pi: &ExecutionPublicInputs,
    program: &[u64],
    activation: MainnetActivation,
    at_unix: u64,
) -> CanonicalRelayReport {
    let verified = crate::plonky3_prover::Plonky3Adapter::verify_canonical_program_with_activation(
        envelope, pi, program, activation,
    );
    // The report signs `envelope.degree_bits`, so it must be the
    // value the verifier derived from `trace_len`, not a free field.
    let verified = verified.and_then(|()| check_degree_bits(envelope, pi));
    CanonicalRelayReport::from_outcome(envelope, pi, verified, at_unix)
}

/// The envelope `degree_bits` must equal the trace degree the verifier
/// derives from the bound `trace_len` (the same formula as the prover).
fn check_degree_bits(
    envelope: &ProofEnvelope,
    pi: &ExecutionPublicInputs,
) -> Result<(), VerifyError> {
    let rows = usize::try_from(pi.trace_len)
        .ok()
        .and_then(crate::plonky3_air::bud_air_rows);
    match rows {
        Some(n) if n.trailing_zeros() == envelope.degree_bits => Ok(()),
        _ => Err(VerifyError::InvalidEnvelope(
            "degree_bits does not match trace_len".to_string(),
        )),
    }
}

/// Verify and re-run the canonical transfer program against the bound public
/// inputs.
///
/// Today the canonical transfer is a fixed specimen, and every field re-derived
/// here (`event_digest`, `initial_state_root`, `trace_len`, `exit_code`,
/// `gas_used`) is already bound by the AIR - so a disagreement after a
/// successful STARK verify means the proof path and the re-execution path
/// disagreed, which is exactly the independent second derivation exists to
/// provide. Re-execution needs no untrusted inputs because the program is
/// fixed and deterministic, and the `event_digest` is a field sum, not a hash,
/// so nothing is read off caller-supplied events. When transfers become
/// parameterized (real amounts, recipients, secrets), this same re-derivation
/// against the proof-bound inputs is what makes a wrong conservation flag
/// impossible to hide; until then the AIR binding already rejects it.
/// The spent-set the relay consults for the transfer's claimed nullifier (S1
/// of the regeneration design: double-spend). The VM derives and compares the
/// nullifier but never asks whether it was already spent; the relay-side
/// check closes that gap without touching the ISA or the consensus surface.
pub trait SpentSet {
    /// Whether `nullifier` is already spent. An `Err` means the oracle could
    /// not answer, and the relay must fail closed.
    fn is_spent(&self, nullifier: u64) -> Result<bool, String>;
}

/// The re-execution of the canonical transfer program and the public-input
/// values a correct proof must bind. Re-execution is the motor: it needs
/// no untrusted inputs because the program is fixed and deterministic.
struct TransferReexecution {
    receipt: bud_vm::ExecutionReceipt,
    registers: [u64; 32],
    trace_len: usize,
    gas_used: u64,
    event_digest: [u8; 32],
    init_root: [u8; 32],
}

fn reexecute_transfer(program: &[u64]) -> TransferReexecution {
    let mut vm = bud_vm::Vm::new(64);
    let receipt = vm.run_receipt(program);
    let event_digest = receipt.event_digest;
    let init_root = crate::initial_state_root_of(
        &crate::initial_memory_reads(&vm.trace),
        &crate::initial_register_reads(&vm.trace),
    );
    TransferReexecution {
        receipt,
        registers: vm.registers,
        trace_len: vm.trace.len(),
        gas_used: vm.gas_used,
        event_digest,
        init_root,
    }
}

fn mark_alarm(report: &mut CanonicalRelayReport, code: AlarmCode, detail: String) {
    report.status = RelayStatus::Alarm;
    report.alarm = Some(AlarmDetail { code, detail });
    report.report_sig = keccak256(&report.canonical_payload());
}

fn mark_transfer_violation(report: &mut CanonicalRelayReport, detail: String) {
    mark_alarm(report, AlarmCode::TransferViolation, detail);
}

/// Verify and re-run the canonical transfer program against the bound public
/// inputs.
///
/// Today the canonical transfer is a fixed specimen, and every field re-derived
/// here (`event_digest`, `initial_state_root`, `trace_len`, `exit_code`,
/// `gas_used`) is already bound by the AIR - so a disagreement after a
/// successful STARK verify means the proof path and the re-execution path
/// disagreed, which is exactly the independent second derivation exists to
/// provide. Re-execution needs no untrusted inputs because the program is
/// fixed and deterministic, and the `event_digest` is a field sum, not a hash,
/// so nothing is read off caller-supplied events. When transfers become
/// parameterized (real amounts, recipients, secrets), this same re-derivation
/// against the proof-bound inputs is what makes a wrong conservation flag
/// impossible to hide; until then the AIR binding already rejects it.
pub fn verify_and_report_with_reexecution_at(
    envelope: &ProofEnvelope,
    pi: &ExecutionPublicInputs,
    program: &[u64],
    activation: MainnetActivation,
    at_unix: u64,
) -> CanonicalRelayReport {
    let mut report = verify_and_report_at(envelope, pi, program, activation, at_unix);

    // A failed verification is already an alarm; the re-execution check must
    // not overwrite that classification.
    if report.status == RelayStatus::Alarm {
        return report;
    }

    // The re-execution law check applies only to the canonical transfer
    // program; reading a "verdict" off any other program would be a shape
    // error, not a detection.
    if !canonical_set::is_canonical_transfer_program(&pi.program_hash) {
        return report;
    }

    let reexec = reexecute_transfer(program);

    if !reexec.receipt.success {
        mark_transfer_violation(
            &mut report,
            String::from("canonical transfer program must reach Halt"),
        );
        return report;
    }

    // The logged decision vector must classify as a conserving transfer. This
    // is the raw-event check that does not pass through the digest comparison:
    // the canonical program logs [conservation, nullifier], and anything that
    // is not a `ConservationHolds` verdict is a violation even if a proof
    // bound a matching digest.
    let verdict = verdict_of(&reexec.receipt.events);
    if !matches!(verdict, TransferVerdict::ConservationHolds { .. }) {
        mark_transfer_violation(
            &mut report,
            format!("logged events classify as {verdict:?}, not a conserving transfer"),
        );
        return report;
    }

    // Every value the proof bound must match what the canonical program
    // actually does. The conservation flag is the low limb of the digest:
    // an honest run logs [1, 0] and anything else means the trace recorded
    // Σin != Σout (or a fabricated nullifier) and was proven anyway.
    let mut mismatch: Option<String> = None;
    if reexec.event_digest != pi.event_digest {
        mismatch = Some(format!(
            "event digest {} != re-executed {} (conservation flag is not 1)",
            hex32(&pi.event_digest),
            hex32(&reexec.event_digest)
        ));
    } else if reexec.init_root != pi.initial_state_root {
        mismatch = Some(String::from(
            "initial state root differs from the re-executed transfer",
        ));
    } else if reexec.trace_len as u64 != pi.trace_len {
        mismatch = Some(format!(
            "trace length {} != canonical {}",
            pi.trace_len, reexec.trace_len
        ));
    } else if reexec.receipt.exit_code != pi.exit_code {
        mismatch = Some(format!(
            "exit code {} != canonical {}",
            pi.exit_code, reexec.receipt.exit_code
        ));
    } else if reexec.gas_used != pi.gas_used {
        mismatch = Some(format!(
            "gas used {} != canonical {}",
            pi.gas_used, reexec.gas_used
        ));
    }

    if let Some(detail) = mismatch {
        mark_transfer_violation(&mut report, detail);
    }
    report
}

/// Verify, re-execute, and ask the spent-set about the transfer's claimed
/// nullifier (S1 of the regeneration design: double-spend).
///
/// The claimed nullifier is read from the re-executed register the schema
/// assigns to it (r8, see `private_transfer.rs`), so a parameterized transfer
/// builder feeds per-transfer claims through the same seam with no relay
/// change and no ISA change. A spent nullifier - or an oracle that cannot
/// answer, which must fail closed - is an [`AlarmCode::NullifierRefused`]: an
/// alarm on this transfer, never on the program every transfer runs.
pub fn verify_and_report_with_spentset_at(
    envelope: &ProofEnvelope,
    pi: &ExecutionPublicInputs,
    program: &[u64],
    activation: MainnetActivation,
    spent_set: &dyn SpentSet,
    at_unix: u64,
) -> CanonicalRelayReport {
    let mut report =
        verify_and_report_with_reexecution_at(envelope, pi, program, activation, at_unix);

    // A failed verification or a re-execution mismatch is already an alarm;
    // the spent-set check must not overwrite that classification.
    if report.status == RelayStatus::Alarm {
        return report;
    }
    if !canonical_set::is_canonical_transfer_program(&pi.program_hash) {
        return report;
    }

    // The re-execution is negligible (~tens of microseconds) next to the
    // verification it follows; reading the nullifier off the re-executed
    // registers is what keeps it untrusted-input-free.
    let reexec = reexecute_transfer(program);
    if !reexec.receipt.success {
        mark_transfer_violation(
            &mut report,
            String::from("canonical transfer program must reach Halt"),
        );
        return report;
    }

    let claimed = reexec.registers[8];
    match spent_set.is_spent(claimed) {
        Ok(false) => {}
        Ok(true) => {
            mark_alarm(
                &mut report,
                AlarmCode::NullifierRefused,
                format!("nullifier 0x{claimed:016x} already spent (double-spend)"),
            );
        }
        Err(e) => {
            mark_alarm(
                &mut report,
                AlarmCode::NullifierRefused,
                format!("spent-set oracle could not answer for 0x{claimed:016x}: {e}"),
            );
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::ProverAdapter;
    use crate::plonky3_prover::Plonky3Adapter;
    use bud_isa::{Instruction, Opcode};
    use bud_vm::Vm;

    fn inst(opcode: Opcode, rd: u8, rs1: u8, rs2: u8, imm: i32) -> u64 {
        Instruction {
            opcode,
            rd,
            rs1,
            rs2,
            imm,
        }
        .encode()
    }

    /// A canonical program: the storage challenge is produced by
    /// `canonical_set`'s own helper (used by gate tests as well).
    fn storage_challenge_program() -> Vec<u64> {
        vec![
            inst(Opcode::VerifyMerkle, 1, 2, 3, 256),
            inst(Opcode::Halt, 0, 0, 0, 0),
        ]
    }

    /// A transfer violation bans the program every transfer runs, so nobody
    /// may raise one with an honest proof. Whoever proves the transfer picks
    /// the registers and the memory the run starts from; none of them reaches
    /// a value the re-execution compares.
    #[test]
    fn no_starting_state_makes_an_honest_transfer_a_violation() {
        let program = bud_vm::private_transfer::build_private_transfer_check_program()
            .expect("canonical transfer build");
        let compared = |vm: &Vm, receipt: &bud_vm::ExecutionReceipt| {
            (
                receipt.success,
                receipt.exit_code,
                receipt.event_digest,
                crate::initial_state_root_of(
                    &crate::initial_memory_reads(&vm.trace),
                    &crate::initial_register_reads(&vm.trace),
                ),
                vm.trace.len(),
                vm.gas_used,
            )
        };
        let mut plain = Vm::new(64);
        let receipt = plain.run_receipt(&program);
        let expected = compared(&plain, &receipt);
        assert!(expected.0, "the transfer halts");
        for register in 1..32 {
            for value in [1, u64::MAX] {
                let mut vm = Vm::new(64);
                vm.registers[register] = value;
                let receipt = vm.run_receipt(&program);
                assert_eq!(compared(&vm, &receipt), expected, "r{register} = {value}");
            }
        }
        for memory in [0, 64, 4096] {
            let mut vm = Vm::new(memory);
            vm.memory.fill(0xFF);
            let receipt = vm.run_receipt(&program);
            assert_eq!(
                compared(&vm, &receipt),
                expected,
                "{memory} bytes of memory"
            );
        }
    }

    fn dummy_pi(vm: &Vm, program: &[u64]) -> ExecutionPublicInputs {
        use tiny_keccak::Hasher as _;
        let mut hasher = Keccak::v256();
        for &w in program {
            hasher.update(&w.to_le_bytes());
        }
        let mut program_hash = [0u8; 32];
        hasher.finalize(&mut program_hash);
        ExecutionPublicInputs {
            chain_id: 1,
            program_hash,
            initial_state_root: [0u8; 32],
            final_state_root: [0u8; 32],
            sender: 0,
            nonce: 0,
            block_height: 0,
            sender_words: vm.syscall_sender_words(),
            memory_words: vm.memory_words(),
            gas_limit: vm.gas_limit,
            gas_used: vm.gas_used,
            exit_code: 0,
            trace_len: vm.trace.len() as u64,
            event_digest: [0u8; 32],
            state_writes_digest: [0u8; 32],
        }
    }

    #[test]
    fn degree_bits_must_match_trace_len() {
        let program = vec![inst(Opcode::Halt, 0, 0, 0, 0)];
        let mut vm = Vm::new(1024);
        vm.run_receipt(&program);
        let pi = dummy_pi(&vm, &program);
        let envelope = ProofEnvelope {
            proof_format_version: crate::adapter::PROOF_FORMAT_VERSION,
            backend: "Plonky3-Keccak-Goldilocks".to_string(),
            p3_version: "0.8.0".to_string(),
            fri_params_id: "fri-blowup8-q76-pow16".to_string(),
            public_inputs_hash: [0u8; 32],
            proof_bytes: vec![0u8; 8],
            degree_bits: 6,
        };
        assert!(pi.trace_len < 10, "the specimen must fit the 64 row floor");
        assert!(check_degree_bits(&envelope, &pi).is_ok());
        let mut wrong = envelope.clone();
        wrong.degree_bits = 22;
        assert!(check_degree_bits(&wrong, &pi).is_err());
    }

    fn prove_canonical() -> (ProofEnvelope, ExecutionPublicInputs, Vec<u64>) {
        let program = storage_challenge_program();
        let mut vm = Vm::new(4096);
        // VerifyMerkle imm=256 as storage challenge: the VM is fail-closed on
        // mainnet; proof still must verify (tier 1 path).
        let receipt = vm.run_receipt(&program);
        assert!(receipt.success, "storage challenge must run");
        let pi = dummy_pi(&vm, &program);
        let envelope = Plonky3Adapter::prove(&vm.trace, &pi, &program).unwrap();
        (envelope, pi, program)
    }

    #[test]
    fn canonical_proof_produces_ok_report_with_valid_signature() {
        let (envelope, pi, program) = prove_canonical();
        let report = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        assert_eq!(report.status, RelayStatus::Ok);
        assert!(report.is_canonical);
        assert!(report.alarm.is_none());
        assert!(report.verify_report_sig(), "report signature must verify");
        // The canonical-set token must match the gate's `canonical-set` token
        // prefix (measured from the gate run).
        assert_eq!(&hex16(&report.canonical_set_digest)[..], "408c221f435aaffd");
        // The relay token is a stable function of the report.
        assert!(report.relay_token_line().starts_with("relay-token "));
        assert!(report.relay_token_line().contains("relay-status ok"));
    }

    #[test]
    fn non_canonical_program_produces_alarm_report() {
        let program = vec![
            inst(Opcode::Add, 1, 2, 3, 4),
            inst(Opcode::Halt, 0, 0, 0, 0),
        ];
        let mut vm = Vm::new(1024);
        let receipt = vm.run_receipt(&program);
        assert!(receipt.success);
        let pi = dummy_pi(&vm, &program);
        let envelope = Plonky3Adapter::prove(&vm.trace, &pi, &program).unwrap();
        let report = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        assert_eq!(report.status, RelayStatus::Alarm);
        assert!(!report.is_canonical);
        let alarm = report.alarm.as_ref().expect("alarm present");
        assert_eq!(alarm.code, AlarmCode::NonCanonicalProgram);
        assert!(report.verify_report_sig(), "alarm reports are signed too");
        assert!(report.relay_token_line().contains("relay-status alarm"));
    }

    /// The default testnet activation refuses the canonical storage challenge;
    /// only an explicit full activation permits it.
    #[test]
    fn default_activation_refuses_the_canonical_verify_merkle_program() {
        let (envelope, pi, program) = prove_canonical();
        let accepted = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        assert_eq!(accepted.status, RelayStatus::Ok);
        assert!(accepted.is_canonical);
        assert!(accepted.verify_report_sig());

        let report = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::default(),
            1_700_000_000,
        );
        assert_ne!(
            report.status,
            RelayStatus::Ok,
            "the closed opcode must not be accepted"
        );
        assert_eq!(report.status, RelayStatus::Alarm);
        let alarm = report.alarm.as_ref().expect("alarm present");
        assert_eq!(alarm.code, AlarmCode::InvalidEnvelope);
        assert!(
            alarm.detail.contains("VerifyMerkle") && alarm.detail.contains("not activated"),
            "the alarm names the opcode: {}",
            alarm.detail
        );
        assert!(report.verify_report_sig(), "the refusal is signed too");
    }

    #[test]
    fn tampered_proof_produces_invalid_proof_alarm() {
        let (mut envelope, pi, program) = prove_canonical();
        // Flip a byte in the proof payload.
        if let Some(b) = envelope.proof_bytes.get_mut(0) {
            *b ^= 0x01;
        }
        let report = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        assert_eq!(report.status, RelayStatus::Alarm);
        // Flipping the first byte may break postcard deserialization (or
        // produce a structurally valid proof that fails STARK verification) -
        // either way it is an alarm, and the report stays signed.
        assert!(
            matches!(
                report.alarm.as_ref().map(|a| a.code),
                Some(AlarmCode::InvalidProof) | Some(AlarmCode::DeserializationError)
            ),
            "unexpected alarm code: {:?}",
            report.alarm
        );
        assert!(report.verify_report_sig());
    }

    #[test]
    fn signature_is_deterministic_and_tamper_evident() {
        let (envelope, pi, program) = prove_canonical();
        let r1 = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        let r2 = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        assert_eq!(r1.report_sig, r2.report_sig, "same input, same signature");
        assert_eq!(r1.relay_token_line(), r2.relay_token_line());

        // Tampering with any signed field breaks the signature check.
        let mut r3 = r1.clone();
        r3.proof.proof_bytes_len += 1;
        assert!(!r3.verify_report_sig(), "fingerprint tamper must break sig");
        let mut r4 = r1.clone();
        r4.verified_at_unix += 1;
        assert!(!r4.verify_report_sig(), "timestamp tamper must break sig");
    }

    #[test]
    fn write_report_to_temp_dir_and_reread() {
        let (envelope, pi, program) = prove_canonical();
        let report = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        let dir = std::env::temp_dir().join(format!("bud-relayer-test-{}", std::process::id()));
        let path = dir.join("relay-report.json");
        report.write_report(&path).expect("write report");
        let text = std::fs::read_to_string(&path).expect("read report");
        let parsed: CanonicalRelayReport = serde_json::from_str(&text).expect("json parses");
        assert!(parsed.verify_report_sig());
        assert_eq!(parsed, report);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_json_roundtrips() {
        let (envelope, pi, program) = prove_canonical();
        let report = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        let json = report.report_json().expect("relay report serializes");
        let parsed: CanonicalRelayReport = serde_json::from_str(&json).expect("json parses");
        assert_eq!(parsed, report);
        assert!(parsed.verify_report_sig());
    }

    /// A foreign report whose hash field is 64 bytes long but not ASCII. The
    /// old decoder sliced the `str` by byte index and panicked inside the
    /// multi-byte character; a monitor parsing a report it did not write
    /// must get an error, not an abort.
    #[test]
    fn a_non_ascii_hash_field_is_an_error_not_a_panic() {
        let (envelope, pi, program) = prove_canonical();
        let report = verify_and_report_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        let json = report.report_json().expect("relay report serializes");
        let good = hex32(&report.program_hash);
        let bad = format!("{}{}", "\u{20ac}".repeat(21), "a"); // 64 bytes, 22 chars
        assert_eq!(bad.len(), 64);
        let forged = json.replacen(&good, &bad, 1);
        assert_ne!(forged, json, "the program hash was replaced");
        let parsed: Result<CanonicalRelayReport, _> = serde_json::from_str(&forged);
        assert!(parsed.is_err(), "refused as a deserialization error");
    }

    fn prove_transfer() -> (ProofEnvelope, ExecutionPublicInputs, Vec<u64>) {
        let program = bud_vm::private_transfer::build_private_transfer_check_program()
            .expect("canonical transfer build");
        let mut vm = Vm::new(64);
        let receipt = vm.run_receipt(&program);
        assert!(receipt.success, "canonical transfer must reach Halt");
        assert_eq!(
            receipt.events,
            vec![1, 0],
            "canonical verdicts [conservation, nullifier]"
        );
        let mut pi = dummy_pi(&vm, &program);
        pi.event_digest = receipt.event_digest;
        let envelope = Plonky3Adapter::prove(&vm.trace, &pi, &program).unwrap();
        (envelope, pi, program)
    }

    #[test]
    fn canonical_transfer_passes_reexecution_check() {
        let (envelope, pi, program) = prove_transfer();
        let report = verify_and_report_with_reexecution_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        assert_eq!(report.status, RelayStatus::Ok);
        assert!(report.is_canonical);
        assert!(report.alarm.is_none(), "no alarm for the honest specimen");
        assert!(report.verify_report_sig());
    }

    struct MockSpentSet {
        spent: std::collections::HashSet<u64>,
        fail: bool,
    }

    impl SpentSet for MockSpentSet {
        fn is_spent(&self, nullifier: u64) -> Result<bool, String> {
            if self.fail {
                return Err(String::from("oracle unreachable"));
            }
            Ok(self.spent.contains(&nullifier))
        }
    }

    #[test]
    fn unspent_nullifier_passes_the_spentset_check() {
        let (envelope, pi, program) = prove_transfer();
        let oracle = MockSpentSet {
            spent: std::collections::HashSet::new(),
            fail: false,
        };
        let report = verify_and_report_with_spentset_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            &oracle,
            1_700_000_000,
        );
        assert_eq!(report.status, RelayStatus::Ok);
        assert!(report.alarm.is_none());
    }

    #[test]
    fn a_spent_nullifier_alarms_on_the_transfer() {
        use bud_vm::private_transfer::CANONICAL_CLAIMED_NULLIFIER;
        let (envelope, pi, program) = prove_transfer();
        let oracle = MockSpentSet {
            spent: std::collections::HashSet::from([CANONICAL_CLAIMED_NULLIFIER as u64]),
            fail: false,
        };
        let report = verify_and_report_with_spentset_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            &oracle,
            1_700_000_000,
        );
        assert_eq!(report.status, RelayStatus::Alarm);
        let alarm = report.alarm.as_ref().expect("alarm present");
        assert_eq!(alarm.code, AlarmCode::NullifierRefused);
        assert!(
            alarm.detail.contains("double-spend"),
            "detail must name the double-spend, got: {}",
            alarm.detail
        );
        assert!(report.verify_report_sig());
    }

    #[test]
    fn oracle_failure_fails_closed() {
        let (envelope, pi, program) = prove_transfer();
        let oracle = MockSpentSet {
            spent: std::collections::HashSet::new(),
            fail: true,
        };
        let report = verify_and_report_with_spentset_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            &oracle,
            1_700_000_000,
        );
        assert_eq!(report.status, RelayStatus::Alarm);
        assert_eq!(
            report.alarm.as_ref().map(|a| a.code),
            Some(AlarmCode::NullifierRefused),
            "an oracle that cannot answer must fail closed"
        );
    }

    #[test]
    fn live_clock_never_stamps_zero_silently() {
        match now_unix() {
            Ok(t) => assert!(t > 0, "a usable clock must be after the epoch"),
            Err(e) => panic!("clock failure must be loud, not a silent zero: {e}"),
        }
    }

    #[test]
    fn tampered_transfer_digest_is_rejected_by_stark_not_relabeled() {
        let (envelope, mut pi, program) = prove_transfer();
        // The event_digest is a field sum, not a hash: a caller-supplied
        // [1, x-1] relabel would keep the same sum. The re-execution path must
        // never read events off the caller, and tampering the bound digest
        // must surface as the verification error it is, not as a verdict.
        pi.event_digest[0] ^= 0x01;
        let report = verify_and_report_with_reexecution_at(
            &envelope,
            &pi,
            &program,
            MainnetActivation::full(),
            1_700_000_000,
        );
        assert_eq!(report.status, RelayStatus::Alarm);
        assert_ne!(
            report.status,
            RelayStatus::Ok,
            "a tampered bound digest must never be relabeled as a clean relay"
        );
        assert!(
            matches!(
                report.alarm.as_ref().map(|a| a.code),
                Some(AlarmCode::InvalidProof) | Some(AlarmCode::PublicInputsMismatch)
            ),
            "a tampered bound digest must stay a verification error, got: {:?}",
            report.alarm
        );
        assert!(report.verify_report_sig());
    }

    #[test]
    fn budprf03_relayer_refuses_nul_smuggling_len_truncation_and_inconsistent_reports() {
        let make_signed = |mut r: CanonicalRelayReport| {
            r.report_sig = keccak256(&r.canonical_payload());
            r
        };
        let valid_digest = canonical_set::canonical_set_digest().expect("digest");
        let base = CanonicalRelayReport {
            schema_version: RELAY_SCHEMA_VERSION,
            status: RelayStatus::Ok,
            verified_at_unix: 1_700_000_000,
            program_hash: [0x11u8; 32],
            is_canonical: true,
            canonical_set_digest: valid_digest,
            proof: ProofFingerprint {
                proof_format_version: 1,
                backend: "Plonky3-Keccak-Goldilocks".into(),
                p3_version: "0.8.0".into(),
                fri_params_id: "prod".into(),
                degree_bits: 4,
                public_inputs_hash: [0x22u8; 32],
                proof_bytes_len: 128,
            },
            alarm: None,
            report_sig: [0u8; 32],
        };
        assert!(make_signed(base.clone()).verify_report_sig());

        // 1. NUL-byte field boundary smuggling in backend/p3_version/fri_params_id/alarm.detail.
        let mut smuggled = base.clone();
        smuggled.proof.backend = "Plonky3\x000.5.2".into();
        smuggled.proof.p3_version = "prod".into();
        assert!(
            !make_signed(smuggled).verify_report_sig(),
            "embedded NUL in backend must be refused by verify_report_sig"
        );

        let mut smuggled_detail = base.clone();
        smuggled_detail.status = RelayStatus::Alarm;
        smuggled_detail.alarm = Some(AlarmDetail {
            code: AlarmCode::InvalidProof,
            detail: "bad\0injected".into(),
        });
        assert!(
            !make_signed(smuggled_detail).verify_report_sig(),
            "embedded NUL in alarm.detail must be refused by verify_report_sig"
        );

        // 2. proof_bytes_len > u32::MAX (silent truncation collision with proof_bytes_len % 2^32).
        if usize::BITS > 32 {
            let mut truncated = base.clone();
            truncated.proof.proof_bytes_len = (1usize << 32) + 128;
            assert!(
                !make_signed(truncated).verify_report_sig(),
                "proof_bytes_len exceeding u32::MAX must be refused"
            );
        }

        // 3. Semantic contradictions must fail closed even with recomputed report_sig.
        let mut ok_noncanonical = base.clone();
        ok_noncanonical.is_canonical = false;
        assert!(
            !make_signed(ok_noncanonical).verify_report_sig(),
            "Ok report with is_canonical=false must be refused"
        );

        let mut ok_with_alarm = base.clone();
        ok_with_alarm.alarm = Some(AlarmDetail {
            code: AlarmCode::InvalidProof,
            detail: "contradiction".into(),
        });
        assert!(
            !make_signed(ok_with_alarm).verify_report_sig(),
            "Ok report carrying an alarm must be refused"
        );

        let mut alarm_without_detail = base.clone();
        alarm_without_detail.status = RelayStatus::Alarm;
        alarm_without_detail.alarm = None;
        assert!(
            !make_signed(alarm_without_detail).verify_report_sig(),
            "Alarm report with alarm=None must be refused"
        );

        let mut bad_schema = base;
        bad_schema.schema_version = RELAY_SCHEMA_VERSION + 99;
        assert!(
            !make_signed(bad_schema).verify_report_sig(),
            "unknown schema_version must be refused"
        );

        // 4. Adversarial envelope carrying embedded NULs must sanitize cleanly so the resulting
        // Alarm report remains self-verifying.
        let evil_env = ProofEnvelope {
            proof_format_version: crate::adapter::PROOF_FORMAT_VERSION,
            backend: "evil\0backend".into(),
            p3_version: "0.5\0.2".into(),
            fri_params_id: "fri\0x".into(),
            public_inputs_hash: [0u8; 32],
            proof_bytes: vec![0u8; 4],
            degree_bits: 4,
        };
        let pi = ExecutionPublicInputs {
            chain_id: 1,
            program_hash: [0xAA; 32],
            initial_state_root: [0u8; 32],
            final_state_root: [0u8; 32],
            sender: 0,
            nonce: 0,
            block_height: 0,
            sender_words: [0; 4],
            memory_words: 1 << 29,
            gas_limit: 10,
            gas_used: 1,
            exit_code: 0,
            trace_len: 1,
            event_digest: [0u8; 32],
            state_writes_digest: [0u8; 32],
        };
        let alarm_rep = CanonicalRelayReport::from_outcome(
            &evil_env,
            &pi,
            Err(VerifyError::InvalidEnvelope("bad\0env".into())),
            1_700_000_000,
        );
        assert_eq!(alarm_rep.status, RelayStatus::Alarm);
        assert!(
            alarm_rep.verify_report_sig(),
            "sanitized alarm report from adversarial envelope must verify"
        );
    }
}
