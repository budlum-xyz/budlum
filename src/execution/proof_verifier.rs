//! `BudZKVM` Proof Verification Integration.
//!
//! This module bridges the STARK proof system (`bud-proof`) with the
//! Executor layer. When a ZKVM execution proof is submitted:
//!
//! 1. Deserialize the `ProofEnvelope`
//! 2. Verify `public_inputs_hash` matches the claimed execution
//! 3. Verify the STARK proof against the public inputs
//! 4. If valid, update the contract state root
//!
//! ## Design decisions
//! - Proof verification is **deterministic** - same proof + inputs = same result
//!   On every node. No randomness, no side effects.
//! - Failed verification is a validation error, NOT a panic, the network
//!   Continues operating even with garbage proofs.
//! - The verification gas cost is bounded by `proof.degree_bits` - larger
//!   Proofs cost more gas, preventing `DoS` via huge proofs.

use bud_proof::ProverAdapter;
use sha3::{Digest, Keccak256};

/// Maximum proof size in bytes (prevents `DoS` via oversized proofs).
pub const MAX_PROOF_BYTES: usize = 1 << 20; // 1 MB

/// Maximum degree bits (prevents `DoS` via huge trace).
pub const MAX_DEGREE_BITS: u32 = 24; // 2^24 = 16M rows

/// Gas cost per degree bit (linear scaling).
pub const GAS_PER_DEGREE_BIT: u64 = 1000;

/// The proof format version accepted. Read from the proof library, which is
/// the only place the number is written: the library refuses every other
/// version, so a second copy here could only disagree with it.
pub const MIN_PROOF_FORMAT_VERSION: u32 = bud_proof::adapter::PROOF_FORMAT_VERSION;

/// Errors during proof verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofVerifyError {
    /// Proof envelope too large.
    ProofTooLarge { size: usize, max: usize },
    /// Degree bits exceed maximum.
    DegreeTooLarge { degree_bits: u32, max: u32 },
    /// Proof format version too old.
    FormatVersionTooOld { version: u32, min: u32 },
    /// Public inputs hash mismatch.
    PublicInputsMismatch { expected: [u8; 32], got: [u8; 32] },
    /// STARK proof verification failed.
    InvalidProof(String),
    /// Deserialization error.
    DeserializationError(String),
    /// Unsupported proof backend.
    UnsupportedBackend(String),
    /// Gas limit exceeded.
    GasExceeded { required: u64, limit: u64 },
}

impl std::fmt::Display for ProofVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProofTooLarge { size, max } => {
                write!(f, "proof too large: {size} bytes (max {max})")
            }
            Self::DegreeTooLarge { degree_bits, max } => {
                write!(f, "degree bits too large: {degree_bits} (max {max})")
            }
            Self::FormatVersionTooOld { version, min } => {
                write!(f, "proof format version {version} too old (min {min})")
            }
            Self::PublicInputsMismatch { expected, got } => {
                write!(
                    f,
                    "public inputs hash mismatch: expected {}, got {}",
                    hex::encode(expected),
                    hex::encode(got)
                )
            }
            Self::InvalidProof(msg) => {
                write!(f, "invalid STARK proof: {msg}")
            }
            Self::DeserializationError(msg) => {
                write!(f, "proof deserialization error: {msg}")
            }
            Self::UnsupportedBackend(backend) => {
                write!(f, "unsupported proof backend: {backend}")
            }
            Self::GasExceeded { required, limit } => {
                write!(f, "proof verification gas exceeded: {required} > {limit}")
            }
        }
    }
}

impl std::error::Error for ProofVerifyError {}

/// Result of a successful proof verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProof {
    /// The program hash that was executed.
    pub program_hash: [u8; 32],
    /// The initial state root before execution.
    pub initial_state_root: [u8; 32],
    /// The final state root after execution.
    pub final_state_root: [u8; 32],
    /// Gas consumed by verification.
    pub verification_gas: u64,
    /// The trace length (number of execution steps).
    pub trace_len: u64,
}

/// Envelope structure for a ZKVM proof (matches `bud-proof::ProofEnvelope`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProofEnvelope {
    pub proof_format_version: u32,
    pub backend: String,
    pub p3_version: String,
    pub fri_params_id: String,
    pub public_inputs_hash: [u8; 32],
    pub proof_bytes: Vec<u8>,
    pub degree_bits: u32,
}

/// Public inputs for the execution proof.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ExecutionPublicInputs {
    pub chain_id: u64,
    pub program_hash: [u8; 32],
    pub initial_state_root: [u8; 32],
    pub final_state_root: [u8; 32],
    pub sender: u64,
    pub nonce: u64,
    pub block_height: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub exit_code: u64,
    pub trace_len: u64,
    pub event_digest: [u8; 32],
    pub state_writes_digest: [u8; 32],
}

impl ExecutionPublicInputs {
    /// Canonical serialization for hashing.
    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(176);
        bytes.extend_from_slice(&self.chain_id.to_le_bytes());
        bytes.extend_from_slice(&self.program_hash);
        bytes.extend_from_slice(&self.initial_state_root);
        bytes.extend_from_slice(&self.final_state_root);
        bytes.extend_from_slice(&self.sender.to_le_bytes());
        bytes.extend_from_slice(&self.nonce.to_le_bytes());
        bytes.extend_from_slice(&self.block_height.to_le_bytes());
        bytes.extend_from_slice(&self.gas_limit.to_le_bytes());
        bytes.extend_from_slice(&self.gas_used.to_le_bytes());
        bytes.extend_from_slice(&self.exit_code.to_le_bytes());
        bytes.extend_from_slice(&self.trace_len.to_le_bytes());
        bytes.extend_from_slice(&self.event_digest);
        bytes.extend_from_slice(&self.state_writes_digest);
        bytes
    }

    /// Keccak-256 hash of canonical bytes, aligned with `bud_proof`.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let bytes = self.to_canonical_bytes();
        let mut hasher = Keccak256::new();
        hasher.update(&bytes);
        hasher.finalize().into()
    }

    fn to_bud_proof(&self) -> bud_proof::ExecutionPublicInputs {
        bud_proof::ExecutionPublicInputs {
            chain_id: self.chain_id,
            program_hash: self.program_hash,
            initial_state_root: self.initial_state_root,
            final_state_root: self.final_state_root,
            sender: self.sender,
            nonce: self.nonce,
            block_height: self.block_height,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            exit_code: self.exit_code,
            trace_len: self.trace_len,
            event_digest: self.event_digest,
            state_writes_digest: self.state_writes_digest,
        }
    }
}

impl ProofEnvelope {
    fn to_bud_proof(&self) -> bud_proof::ProofEnvelope {
        bud_proof::ProofEnvelope {
            proof_format_version: self.proof_format_version,
            backend: self.backend.clone(),
            p3_version: self.p3_version.clone(),
            fri_params_id: self.fri_params_id.clone(),
            public_inputs_hash: self.public_inputs_hash,
            proof_bytes: self.proof_bytes.clone(),
            degree_bits: self.degree_bits,
        }
    }
}

/// The proof verifier - stateless, deterministic.
pub struct ProofVerifier;

impl ProofVerifier {
    /// Verify a proof envelope against expected public inputs.
    ///
    /// Steps:
    /// 1. Validate the envelope structure (the one shared check: size,
    ///    degree, format version, backend allowlist, metadata presence)
    /// 2. Verify `public_inputs_hash` matches
    /// 3. Verify the STARK proof (when STARK backend is linked)
    /// 4. Return verified proof with state transition info
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn verify(
        envelope: &ProofEnvelope,
        expected_inputs: &ExecutionPublicInputs,
        program: &[u64],
        gas_limit: u64,
    ) -> Result<VerifiedProof, ProofVerifyError> {
        // 1-3. Structure. One definition of a well-formed envelope, not a
        // copy of three of its five checks: the copy this replaced let an
        // envelope with an empty or foreign backend and no `p3_version` or
        // `fri_params_id` through to the adapter, and `VerifiedProof` carries
        // neither field, so nothing downstream could refuse it.
        Self::validate_envelope_structure(envelope)?;

        // 4. Gas check
        let verification_gas = u64::from(envelope.degree_bits) * GAS_PER_DEGREE_BIT;
        if verification_gas > gas_limit {
            return Err(ProofVerifyError::GasExceeded {
                required: verification_gas,
                limit: gas_limit,
            });
        }

        // 5. Public inputs hash and execution-bound consistency
        if expected_inputs.trace_len == 0 {
            return Err(ProofVerifyError::InvalidProof(
                "public inputs trace_len must be non-zero".into(),
            ));
        }
        if expected_inputs.gas_used > expected_inputs.gas_limit {
            return Err(ProofVerifyError::InvalidProof(
                "public inputs gas_used exceeds gas_limit".into(),
            ));
        }
        if !1u64
            .checked_shl(envelope.degree_bits)
            .is_some_and(|rows| rows >= expected_inputs.trace_len)
        {
            return Err(ProofVerifyError::InvalidProof(
                "envelope degree_bits underprices expected trace_len".into(),
            ));
        }
        let computed_hash = expected_inputs.hash();
        if computed_hash != envelope.public_inputs_hash {
            return Err(ProofVerifyError::PublicInputsMismatch {
                expected: computed_hash,
                got: envelope.public_inputs_hash,
            });
        }

        // 6. Backend-specific STARK verification through `bud_proof`.
        let converted_envelope = envelope.to_bud_proof();
        let converted_inputs = expected_inputs.to_bud_proof();
        bud_proof::DefaultAdapter::verify(&converted_envelope, &converted_inputs, program)
            .map_err(|e| ProofVerifyError::InvalidProof(format!("{e:?}")))?;

        Ok(VerifiedProof {
            program_hash: expected_inputs.program_hash,
            initial_state_root: expected_inputs.initial_state_root,
            final_state_root: expected_inputs.final_state_root,
            verification_gas,
            trace_len: expected_inputs.trace_len,
        })
    }

    /// Quick structural validation without full STARK verification.
    /// Used for pre-flight checks before committing gas.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_envelope_structure(envelope: &ProofEnvelope) -> Result<(), ProofVerifyError> {
        if envelope.proof_bytes.len() > MAX_PROOF_BYTES {
            return Err(ProofVerifyError::ProofTooLarge {
                size: envelope.proof_bytes.len(),
                max: MAX_PROOF_BYTES,
            });
        }
        if envelope.degree_bits > MAX_DEGREE_BITS {
            return Err(ProofVerifyError::DegreeTooLarge {
                degree_bits: envelope.degree_bits,
                max: MAX_DEGREE_BITS,
            });
        }
        if envelope.proof_format_version < MIN_PROOF_FORMAT_VERSION {
            return Err(ProofVerifyError::FormatVersionTooOld {
                version: envelope.proof_format_version,
                min: MIN_PROOF_FORMAT_VERSION,
            });
        }
        if envelope.proof_format_version > MIN_PROOF_FORMAT_VERSION {
            return Err(ProofVerifyError::InvalidProof(format!(
                "proof format version {} is newer than the supported version {MIN_PROOF_FORMAT_VERSION}",
                envelope.proof_format_version
            )));
        }
        if envelope.backend.is_empty() {
            return Err(ProofVerifyError::UnsupportedBackend("empty".into()));
        }
        // The same word the transaction gate accepts. Checked here rather than
        // trusted from there, because this function is the definition of a
        // well-formed envelope and any other caller - a relayer, a test, a future
        // entry point - has to be refused by the same rule, not by a copy of it.
        if envelope.backend != crate::execution::executor::AI_EXECUTION_BACKEND_PLONKY3 {
            return Err(ProofVerifyError::UnsupportedBackend(
                envelope.backend.clone(),
            ));
        }
        if envelope.p3_version.is_empty() || envelope.fri_params_id.is_empty() {
            return Err(ProofVerifyError::InvalidProof(
                "proof metadata incomplete (p3_version / fri_params_id)".into(),
            ));
        }
        Ok(())
    }
}

// ─── Tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::zkvm::{prove_bytecode, DEFAULT_CONTRACT_GAS_LIMIT};
    use bud_isa::{Instruction, Opcode};

    fn make_inputs() -> ExecutionPublicInputs {
        ExecutionPublicInputs {
            chain_id: 45262,
            program_hash: [1u8; 32],
            initial_state_root: [2u8; 32],
            final_state_root: [3u8; 32],
            sender: 100,
            nonce: 1,
            block_height: 50,
            gas_limit: 1_000_000,
            gas_used: 50_000,
            exit_code: 0,
            trace_len: 1024,
            event_digest: [4u8; 32],
            state_writes_digest: [0u8; 32],
        }
    }

    fn make_envelope(inputs: &ExecutionPublicInputs) -> ProofEnvelope {
        ProofEnvelope {
            proof_format_version: MIN_PROOF_FORMAT_VERSION,
            backend: crate::execution::executor::AI_EXECUTION_BACKEND_PLONKY3.into(),
            p3_version: "0.6".into(),
            fri_params_id: "test-fri".into(),
            public_inputs_hash: inputs.hash(),
            proof_bytes: vec![0u8; 100],
            degree_bits: 10,
        }
    }

    fn sample_bytecode() -> Vec<u8> {
        let program = vec![
            Instruction {
                opcode: Opcode::Load,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: 7,
            }
            .encode(),
            Instruction {
                opcode: Opcode::Log,
                rd: 0,
                rs1: 1,
                rs2: 0,
                imm: 0,
            }
            .encode(),
            Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            }
            .encode(),
        ];
        program.into_iter().flat_map(u64::to_le_bytes).collect()
    }

    fn real_bundle() -> (ProofEnvelope, ExecutionPublicInputs, Vec<u64>) {
        let (proof, inputs, program) =
            prove_bytecode(&sample_bytecode(), DEFAULT_CONTRACT_GAS_LIMIT)
                .expect("proof generation");
        (
            ProofEnvelope {
                proof_format_version: proof.proof_format_version,
                backend: proof.backend,
                p3_version: proof.p3_version,
                fri_params_id: proof.fri_params_id,
                public_inputs_hash: proof.public_inputs_hash,
                proof_bytes: proof.proof_bytes,
                degree_bits: proof.degree_bits,
            },
            ExecutionPublicInputs {
                chain_id: inputs.chain_id,
                program_hash: inputs.program_hash,
                initial_state_root: inputs.initial_state_root,
                final_state_root: inputs.final_state_root,
                sender: inputs.sender,
                nonce: inputs.nonce,
                block_height: inputs.block_height,
                gas_limit: inputs.gas_limit,
                gas_used: inputs.gas_used,
                exit_code: inputs.exit_code,
                trace_len: inputs.trace_len,
                event_digest: inputs.event_digest,
                state_writes_digest: inputs.state_writes_digest,
            },
            program,
        )
    }

    #[test]
    fn valid_proof_verifies_against_bud_proof_backend() {
        let (envelope, inputs, program) = real_bundle();
        // The structural gate must accept the id the prover actually emits;
        // it once pinned `"Plonky3"`, a name no prover writes, so a genuine
        // envelope was refused before verification and a spoofed one that
        // passed the gate was refused by the library.
        ProofVerifier::validate_envelope_structure(&envelope)
            .expect("a prover-emitted envelope passes the structural gate");
        assert_eq!(
            envelope.backend,
            crate::execution::executor::AI_EXECUTION_BACKEND_PLONKY3
        );
        let verified = ProofVerifier::verify(&envelope, &inputs, &program, 1_000_000).unwrap();
        assert_eq!(verified.program_hash, inputs.program_hash);
        assert_eq!(verified.final_state_root, inputs.final_state_root);
        assert!(verified.verification_gas > 0);
    }

    #[test]
    fn oversized_proof_rejected() {
        let inputs = make_inputs();
        let mut envelope = make_envelope(&inputs);
        envelope.proof_bytes = vec![0u8; MAX_PROOF_BYTES + 1];

        let err = ProofVerifier::verify(&envelope, &inputs, &[], 1_000_000).unwrap_err();
        assert!(matches!(err, ProofVerifyError::ProofTooLarge { .. }));
    }

    #[test]
    fn degree_too_large_rejected() {
        let inputs = make_inputs();
        let mut envelope = make_envelope(&inputs);
        envelope.degree_bits = MAX_DEGREE_BITS + 1;

        let err = ProofVerifier::verify(&envelope, &inputs, &[], 1_000_000).unwrap_err();
        assert!(matches!(err, ProofVerifyError::DegreeTooLarge { .. }));
    }

    #[test]
    fn format_version_too_old_rejected() {
        let inputs = make_inputs();
        let mut envelope = make_envelope(&inputs);
        envelope.proof_format_version = 0;

        let err = ProofVerifier::verify(&envelope, &inputs, &[], 1_000_000).unwrap_err();
        assert!(matches!(err, ProofVerifyError::FormatVersionTooOld { .. }));
    }

    #[test]
    fn public_inputs_mismatch_rejected() {
        let inputs = make_inputs();
        let mut envelope = make_envelope(&inputs);
        envelope.public_inputs_hash[0] ^= 0xFF; // tamper

        let err = ProofVerifier::verify(&envelope, &inputs, &[], 1_000_000).unwrap_err();
        assert!(matches!(err, ProofVerifyError::PublicInputsMismatch { .. }));
    }

    #[test]
    fn gas_limit_exceeded_rejected() {
        let inputs = make_inputs();
        let mut envelope = make_envelope(&inputs);
        envelope.degree_bits = 20; // 20 * 1000 = 20000 gas

        let err = ProofVerifier::verify(&envelope, &inputs, &[], 10_000).unwrap_err();
        assert!(matches!(err, ProofVerifyError::GasExceeded { .. }));
    }

    #[test]
    fn public_inputs_hash_is_deterministic() {
        let inputs = make_inputs();
        let h1 = inputs.hash();
        let h2 = inputs.hash();
        assert_eq!(h1, h2);
    }

    #[test]
    fn different_inputs_different_hash() {
        let inputs1 = make_inputs();
        let mut inputs2 = inputs1.clone();
        inputs2.chain_id = 9999;
        assert_ne!(inputs1.hash(), inputs2.hash());
    }

    /// `verify` refuses what `validate_envelope_structure` refuses: the
    /// backend allowlist and the metadata presence are not optional on the
    /// full path either.
    #[test]
    fn verify_applies_every_structural_check() {
        let inputs = make_inputs();
        type Edit = fn(&mut ProofEnvelope);
        let edits: [(Edit, &str); 3] = [
            (|e| e.backend = String::new(), "empty backend"),
            (|e| e.backend = "Plonky3".into(), "foreign backend"),
            (|e| e.p3_version = String::new(), "missing p3_version"),
        ];
        for (edit, what) in edits {
            let mut envelope = make_envelope(&inputs);
            edit(&mut envelope);
            let structural = ProofVerifier::validate_envelope_structure(&envelope).unwrap_err();
            let full = ProofVerifier::verify(&envelope, &inputs, &[], 1_000_000).unwrap_err();
            assert_eq!(
                structural, full,
                "{what}: verify must refuse with the structural error"
            );
        }
    }

    #[test]
    fn validate_envelope_structure_catches_all_basics() {
        let inputs = make_inputs();
        let envelope = make_envelope(&inputs);
        assert!(ProofVerifier::validate_envelope_structure(&envelope).is_ok());

        let mut bad = envelope.clone();
        bad.backend = String::new();
        assert!(ProofVerifier::validate_envelope_structure(&bad).is_err());
    }

    #[test]
    fn verification_gas_limit_still_scales_before_backend_check() {
        let inputs = make_inputs();
        let mut envelope = make_envelope(&inputs);
        envelope.degree_bits = 20;

        let err =
            ProofVerifier::verify(&envelope, &inputs, &[], 19 * GAS_PER_DEGREE_BIT).unwrap_err();
        assert!(matches!(err, ProofVerifyError::GasExceeded { .. }));

        let backend_err = ProofVerifier::verify(&envelope, &inputs, &[], 1_000_000).unwrap_err();
        assert!(matches!(backend_err, ProofVerifyError::InvalidProof(_)));
    }

    /// Every structural check has to be in one place, or copies drift.
    ///
    /// The executor's `AiAttachExecutionProof` arm had copied three of these
    /// five by hand: size, degree bits and format version. It had not copied
    /// the empty-backend refusal, and it had not copied the requirement that
    /// `p3_version` and `fri_params_id` be present.
    ///
    /// Those two fields say which prover version and which FRI parameter set
    /// a proof was produced under. An envelope that names neither cannot be
    /// verified against anything, and it was reaching
    /// `attach_execution_proof` and being recorded as attached evidence.
    ///
    /// This test enumerates all five, so the next person to copy them has to
    /// copy five or fail here.
    #[test]
    fn structural_validation_refuses_each_missing_field() {
        let inputs = make_inputs();
        let good = make_envelope(&inputs);
        ProofVerifier::validate_envelope_structure(&good)
            .expect("the fixture must be well formed, or the negatives prove nothing");

        let cases: Vec<(&str, ProofEnvelope)> = vec![
            ("oversized proof", {
                let mut e = good.clone();
                e.proof_bytes = vec![0u8; MAX_PROOF_BYTES + 1];
                e
            }),
            ("degree bits above the cap", {
                let mut e = good.clone();
                e.degree_bits = MAX_DEGREE_BITS + 1;
                e
            }),
            ("format version below the floor", {
                let mut e = good.clone();
                e.proof_format_version = MIN_PROOF_FORMAT_VERSION - 1;
                e
            }),
            ("no backend named", {
                let mut e = good.clone();
                e.backend = String::new();
                e
            }),
            ("no prover version named", {
                let mut e = good.clone();
                e.p3_version = String::new();
                e
            }),
            ("no FRI parameter set named", {
                let mut e = good.clone();
                e.fri_params_id = String::new();
                e
            }),
        ];

        for (what, envelope) in cases {
            assert!(
                ProofVerifier::validate_envelope_structure(&envelope).is_err(),
                "an envelope with {what} must be refused; a caller that copied \
                 only some of these checks would let it through"
            );
        }
    }

    /// The executor must call the shared check, not restate it.
    ///
    /// Measured against the source rather than asserted about behaviour,
    /// because the failure mode is a copy that omits a check: the omission is
    /// invisible at the copy site, since what is missing is not written
    /// anywhere. This fails if the call is removed, and it fails if the
    /// hand-written bounds come back alongside it.
    #[test]
    fn the_execution_proof_path_calls_the_shared_structural_check() {
        let executor_src = include_str!("executor.rs");

        assert!(
            executor_src.contains("validate_envelope_structure("),
            "the AiAttachExecutionProof arm must ask the verifier what a \
             well-formed envelope is instead of restating three of its five \
             checks by hand"
        );

        // And the two bounds it used to restate are no longer compared
        // inline. Assembled at runtime so this assertion's own text cannot
        // satisfy the search it performs.
        //
        // `MAX_PROOF_BYTES` is deliberately not in this list. It is checked
        // before deserialization, and that is the one bound which cannot be
        // delegated: the shared function takes a decoded envelope, and
        // decoding is exactly the work that refusal avoids paying for.
        for constant in [
            "MIN_PROOF_FORMAT".to_string() + "_VERSION",
            "MAX_DEGREE".to_string() + "_BITS",
        ] {
            assert!(
                !executor_src.contains(&constant),
                "{constant} is compared inline again. It belongs to \
                 validate_envelope_structure, which also refuses an empty \
                 backend and a missing p3_version or fri_params_id; a copy \
                 that restates the bounds will not restate those, and the \
                 omission is invisible at the copy site"
            );
        }
    }

    #[test]
    fn underpriced_degree_bits_below_trace_len_rejected() {
        let mut inputs = make_inputs();
        inputs.trace_len = 2048;
        let mut envelope = make_envelope(&inputs);
        // 2^10 = 1024 < 2048: caller underprices verification gas by spoofing degree_bits.
        envelope.degree_bits = 10;
        envelope.public_inputs_hash = inputs.hash();

        let err = ProofVerifier::verify(&envelope, &inputs, &[], 1_000_000).unwrap_err();
        assert!(matches!(err, ProofVerifyError::InvalidProof(_)));
    }

    #[test]
    fn zero_trace_or_gas_overrun_in_public_inputs_rejected() {
        let mut zero_trace = make_inputs();
        zero_trace.trace_len = 0;
        let env_zero = make_envelope(&zero_trace);
        let err_zero = ProofVerifier::verify(&env_zero, &zero_trace, &[], 1_000_000).unwrap_err();
        assert!(matches!(err_zero, ProofVerifyError::InvalidProof(_)));

        let mut overrun = make_inputs();
        overrun.gas_used = overrun.gas_limit + 1;
        let env_over = make_envelope(&overrun);
        let err_over = ProofVerifier::verify(&env_over, &overrun, &[], 1_000_000).unwrap_err();
        assert!(matches!(err_over, ProofVerifyError::InvalidProof(_)));
    }

    /// The structural gate and the proof library agree on exactly one format
    /// version, because the gate reads the library's constant. A version on
    /// either side of it is refused before any proof byte is read.
    #[test]
    fn accepted_format_version_is_the_library_version() {
        assert_eq!(
            MIN_PROOF_FORMAT_VERSION,
            bud_proof::adapter::PROOF_FORMAT_VERSION
        );
        let inputs = make_inputs();
        let mut envelope = make_envelope(&inputs);
        ProofVerifier::validate_envelope_structure(&envelope).expect("the library version passes");
        envelope.proof_format_version = bud_proof::adapter::PROOF_FORMAT_VERSION - 1;
        assert!(matches!(
            ProofVerifier::validate_envelope_structure(&envelope),
            Err(ProofVerifyError::FormatVersionTooOld { .. })
        ));
        envelope.proof_format_version = bud_proof::adapter::PROOF_FORMAT_VERSION + 1;
        assert!(matches!(
            ProofVerifier::validate_envelope_structure(&envelope),
            Err(ProofVerifyError::InvalidProof(_))
        ));
    }
}
