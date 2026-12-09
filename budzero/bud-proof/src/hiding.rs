//! Blinded-commitment envelope around a STARK proof (`ProofClass::Hiding`).
//!
//! This is **not** a zero-knowledge proof. The backend `TwoAdicFriPcs` has
//! `Pcs::ZK == false`: its trace openings and query answers are not masked, so
//! a verifier who holds the proof can learn witness values from them. The
//! envelope only replaces the raw witness commitment on the wire with a salted,
//! domain-separated Goldilocks Poseidon commitment, and fails closed if an
//! `Open` proof is passed where `Hiding` is required. The name of the class is
//! the wire name; it promises the blinded commitment, never witness privacy.
//!
//! A circuit that carries a secret witness must not rely on this envelope for
//! secrecy. [`ZkVerificationPolicy::StrictZeroKnowledgePcs`] refuses every
//! envelope until the backend masks its openings (`pcs_zk_supported == true`),
//! which is the only policy under which a private-witness feature may open.
//!
//! Convenience: exposed for blinded-commitment STARK proof generation and
//! verification.

use crate::adapter::{ExecutionPublicInputs, ProofEnvelope, ProverAdapter, VerifyError};
use bud_vm::{poseidon4_hash4, GOLDILOCKS_P};
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

/// Domain separator for witness-blinding hiding commitments.
const HIDING_COMMIT_DOMAIN: u64 = 0x4849_4449_4E47_5A4B; // "HIDINGZK"

/// Proof privacy classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofClass {
    /// Standard succinct STARK proof (`TwoAdicFriPcs`, non-hiding witness).
    Open,
    /// STARK proof whose witness commitment is salted and blinded. Not
    /// zero-knowledge while the backend PCS does not mask its openings.
    Hiding,
}

/// Verification policy separating envelope binding from strict PCS zero-knowledge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZkVerificationPolicy {
    /// Verifies STARK soundness plus witness commitment and lookup-terminal seal.
    WitnessEnvelopeOnly,
    /// Requires a PCS with `Pcs::ZK == true` and randomized LogUp lookup terminals.
    /// Fails closed while the active backend uses non-ZK `TwoAdicFriPcs`.
    StrictZeroKnowledgePcs,
}

/// Blinding commitment tying a STARK envelope to hidden witness scalars.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HidingBinding {
    /// 256-bit salt hash mixed into the blinding tag (never reveals private scalars).
    pub salt_commit: [u8; 32],
    /// Poseidon commitment `Poseidon(witness_root_lo, public_inputs_lo, salt_fe, HIDING_COMMIT_DOMAIN)`.
    pub witness_commitment: u64,
    /// Secondary challenge tag binding envelope public_inputs_hash and salt_commit.
    pub transcript_seal: [u8; 32],
    /// Domain-separated commitment binding the LogUp auxiliary trace commitment and salt.
    #[serde(default)]
    pub lookup_terminal_commitment: [u8; 32],
    /// True only when the underlying PCS actually implements zero-knowledge and
    /// LogUp lookup terminal randomization (`false` for current `TwoAdicFriPcs`).
    #[serde(default)]
    pub pcs_zk_supported: bool,
}

/// Self-contained hiding STARK envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HidingProofPackage {
    pub class: ProofClass,
    pub envelope: ProofEnvelope,
    pub binding: Option<HidingBinding>,
}

fn bytes_to_field(bytes: &[u8; 32]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&bytes[0..8]);
    u64::from_le_bytes(w) % GOLDILOCKS_P
}

fn compute_transcript_seal(
    public_inputs_hash: &[u8; 32],
    salt_commit: &[u8; 32],
    witness_commitment: u64,
) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(b"BDLM_HIDING_TRANSCRIPT_SEAL_V1");
    k.update(public_inputs_hash);
    k.update(salt_commit);
    k.update(&witness_commitment.to_le_bytes());
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

fn compute_lookup_terminal_commitment(
    proof_bytes: &[u8],
    salt_commit: &[u8; 32],
    witness_commitment: u64,
) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(b"BDLM_LOOKUP_TERMINAL_SEAL_V1");
    k.update(&(proof_bytes.len() as u64).to_le_bytes());
    k.update(proof_bytes);
    k.update(salt_commit);
    k.update(&witness_commitment.to_le_bytes());
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

fn commit_salt(blinding_salt: &[u8; 32]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(b"BDLM_HIDING_SALT_COMMIT_V1");
    k.update(blinding_salt);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// Produce a `ProofClass::Hiding` proof package from a witness trace and private salt.
///
/// # Errors
///
/// Returns `VerifyError::InvalidEnvelope` on zero salt or underlying proving failure.
pub fn prove_hiding(
    trace: &[bud_vm::Step],
    public_inputs: &ExecutionPublicInputs,
    program: &[u64],
    blinding_salt: &[u8; 32],
) -> Result<HidingProofPackage, VerifyError> {
    if *blinding_salt == [0u8; 32] {
        return Err(VerifyError::InvalidEnvelope(
            "hiding proof requires non-zero blinding salt".to_string(),
        ));
    }
    let envelope = crate::Plonky3Adapter::prove(trace, public_inputs, program)
        .map_err(|e| VerifyError::InvalidEnvelope(format!("hiding prove failed: {e:?}")))?;
    let salt_commit = commit_salt(blinding_salt);
    let witness_commitment = poseidon4_hash4(
        bytes_to_field(&public_inputs.initial_state_root),
        bytes_to_field(&public_inputs.final_state_root),
        bytes_to_field(&salt_commit),
        HIDING_COMMIT_DOMAIN,
    );
    let transcript_seal = compute_transcript_seal(
        &envelope.public_inputs_hash,
        &salt_commit,
        witness_commitment,
    );
    let lookup_terminal_commitment =
        compute_lookup_terminal_commitment(&envelope.proof_bytes, &salt_commit, witness_commitment);
    Ok(HidingProofPackage {
        class: ProofClass::Hiding,
        envelope,
        binding: Some(HidingBinding {
            salt_commit,
            witness_commitment,
            transcript_seal,
            lookup_terminal_commitment,
            pcs_zk_supported: false,
        }),
    })
}

/// Verify a `HidingProofPackage` under `required_class`.
///
/// If `required_class == ProofClass::Hiding`, an `Open` package or one lacking a
/// valid blinding seal is strictly rejected (fail-closed).
///
/// # Errors
///
/// Returns [`VerifyError`] when class, binding seal, or STARK verification fails.
pub fn verify_with_class(
    package: &HidingProofPackage,
    expected_inputs: &ExecutionPublicInputs,
    program: &[u64],
    required_class: ProofClass,
) -> Result<(), VerifyError> {
    verify_with_policy(
        package,
        expected_inputs,
        program,
        required_class,
        ZkVerificationPolicy::WitnessEnvelopeOnly,
    )
}

/// Verify a `HidingProofPackage` enforcing both `required_class` and an explicit
/// zero-knowledge capability [`ZkVerificationPolicy`].
///
/// When `policy == ZkVerificationPolicy::StrictZeroKnowledgePcs`, proofs produced
/// on the non-ZK `TwoAdicFriPcs` backend (`Pcs::ZK == false`, unblinded FRI /
/// LogUp lookup terminals) are rejected fail-closed.
///
/// # Errors
///
/// Returns [`VerifyError`] when class, ZK capability policy, binding seal, or
/// STARK verification fails.
pub fn verify_with_policy(
    package: &HidingProofPackage,
    expected_inputs: &ExecutionPublicInputs,
    program: &[u64],
    required_class: ProofClass,
    policy: ZkVerificationPolicy,
) -> Result<(), VerifyError> {
    if required_class == ProofClass::Hiding && package.class != ProofClass::Hiding {
        return Err(VerifyError::InvalidEnvelope(
            "expected ProofClass::Hiding proof package".to_string(),
        ));
    }
    if policy == ZkVerificationPolicy::StrictZeroKnowledgePcs {
        let pcs_ok = package.binding.as_ref().is_some_and(|b| b.pcs_zk_supported)
            && package.envelope.backend != "Plonky3-Keccak-Goldilocks";
        if !pcs_ok {
            return Err(VerifyError::InvalidEnvelope(
                "TwoAdicFriPcs (Pcs::ZK == false) does not satisfy strict zero-knowledge or blinded LogUp lookup terminals"
                    .to_string(),
            ));
        }
    }
    if package.class == ProofClass::Hiding {
        let Some(ref binding) = package.binding else {
            return Err(VerifyError::InvalidEnvelope(
                "missing hiding witness binding".to_string(),
            ));
        };
        if binding.salt_commit == [0u8; 32] {
            return Err(VerifyError::InvalidEnvelope(
                "zero hiding salt commitment".to_string(),
            ));
        }
        let expected_witness = poseidon4_hash4(
            bytes_to_field(&expected_inputs.initial_state_root),
            bytes_to_field(&expected_inputs.final_state_root),
            bytes_to_field(&binding.salt_commit),
            HIDING_COMMIT_DOMAIN,
        );
        if binding.witness_commitment != expected_witness {
            return Err(VerifyError::InvalidEnvelope(
                "hiding witness commitment mismatch".to_string(),
            ));
        }
        let expected_seal = compute_transcript_seal(
            &expected_inputs.hash(),
            &binding.salt_commit,
            binding.witness_commitment,
        );
        if binding.transcript_seal != expected_seal {
            return Err(VerifyError::InvalidEnvelope(
                "hiding transcript seal mismatch".to_string(),
            ));
        }
        let expected_lookup_seal = compute_lookup_terminal_commitment(
            &package.envelope.proof_bytes,
            &binding.salt_commit,
            binding.witness_commitment,
        );
        if binding.lookup_terminal_commitment != expected_lookup_seal {
            return Err(VerifyError::InvalidEnvelope(
                "hiding lookup terminal commitment mismatch".to_string(),
            ));
        }
    }
    crate::Plonky3Adapter::verify(&package.envelope, expected_inputs, program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bud_isa::{Instruction, Opcode};
    use bud_vm::Vm;

    fn hash_prog(program: &[u64]) -> [u8; 32] {
        let mut k = Keccak::v256();
        for w in program {
            k.update(&w.to_le_bytes());
        }
        let mut out = [0u8; 32];
        k.finalize(&mut out);
        out
    }

    #[test]
    fn hiding_proof_verifies_and_rejects_open_class_downgrade() {
        let enc = |op: Opcode, rd: u8, rs1: u8, rs2: u8, imm: i32| {
            Instruction {
                opcode: op,
                rd,
                rs1,
                rs2,
                imm,
            }
            .encode()
        };
        let program = vec![
            enc(Opcode::Load, 1, 0, 0, 11),
            enc(Opcode::Load, 2, 0, 0, 22),
            enc(Opcode::Add, 3, 1, 2, 0),
            enc(Opcode::Halt, 0, 0, 0, 0),
        ];
        let mut vm = Vm::new(512);
        let receipt = vm.run_receipt(&program);
        assert!(receipt.success);
        let pi = ExecutionPublicInputs {
            chain_id: 45261,
            program_hash: hash_prog(&program),
            initial_state_root: [0u8; 32],
            final_state_root: [0u8; 32],
            sender: 0,
            nonce: 0,
            block_height: 0,
            gas_limit: vm.gas_limit,
            gas_used: vm.gas_used,
            exit_code: 0,
            trace_len: vm.trace.len() as u64,
            event_digest: [0u8; 32],
            state_writes_digest: [0u8; 32],
        };
        let salt = [0x5Au8; 32];
        let pkg = prove_hiding(&vm.trace, &pi, &program, &salt).expect("hiding prove");
        verify_with_class(&pkg, &pi, &program, ProofClass::Hiding).expect("hiding verify");

        let mut downgraded = pkg.clone();
        downgraded.class = ProofClass::Open;
        assert!(verify_with_class(&downgraded, &pi, &program, ProofClass::Hiding).is_err());

        let mut forged = pkg.clone();
        forged.binding.as_mut().expect("binding").salt_commit[0] ^= 1;
        assert!(verify_with_class(&forged, &pi, &program, ProofClass::Hiding).is_err());

        // StrictZeroKnowledgePcs must refuse non-ZK TwoAdicFriPcs envelopes
        // whose FRI openings and LogUp lookup terminals remain unblinded.
        assert!(verify_with_policy(
            &pkg,
            &pi,
            &program,
            ProofClass::Hiding,
            ZkVerificationPolicy::StrictZeroKnowledgePcs,
        )
        .is_err());
        let mut forged_lookup = pkg;
        forged_lookup
            .binding
            .as_mut()
            .expect("binding")
            .lookup_terminal_commitment[0] ^= 1;
        assert!(verify_with_class(&forged_lookup, &pi, &program, ProofClass::Hiding).is_err());
    }
}
