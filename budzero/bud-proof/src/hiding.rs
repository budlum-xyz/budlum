//! The hiding proof class (`ProofClass::Hiding`).
//!
//! An open proof is succinct and sound and hides nothing: its out-of-domain
//! openings are evaluations of the trace polynomials, and a holder of the
//! proof and the public inputs can solve them for trace cells. A hiding proof
//! is produced under [`crate::plonky3_prover::build_hiding_config`]: every
//! committed matrix carries random columns and random rows, every Merkle leaf
//! is salted, and the batched FRI polynomial is masked, with all of that
//! randomness drawn from a generator seeded by the operating system. What a
//! verifier reads is then independent of the witness.
//!
//! The class is not a label on an open proof. It is the envelope's backend
//! string, a tag both sides absorb into the transcript, a different proof
//! shape and a different minimum trace height, so a proof of one class does
//! not verify as the other.
//!
//! Convenience: exposed for witness-hiding STARK proof generation and verification.

use crate::adapter::{ExecutionPublicInputs, ProofEnvelope, VerifyError};
use crate::plonky3_prover::{Plonky3Adapter, BACKEND_HIDING, BACKEND_OPEN};
use crate::ProverAdapter;
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

/// Proof privacy classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofClass {
    /// Succinct and sound; reveals the trace to a reader of the proof.
    Open,
    /// Zero-knowledge: produced under the hiding PCS.
    Hiding,
}

/// A proof envelope together with the class it claims.
///
/// The claim is checked against the envelope: a package whose `class` and
/// envelope backend disagree is refused.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HidingProofPackage {
    pub class: ProofClass,
    pub envelope: ProofEnvelope,
}

/// The initial-image salt a 32-byte blinding salt stands for: two field
/// elements, domain separated from every other use of the bytes.
#[must_use]
pub fn image_salt_from_blinding(blinding_salt: &[u8; 32]) -> [u64; 2] {
    let mut keccak = Keccak::v256();
    keccak.update(b"BDLM_HIDING_IMAGE_SALT_V1");
    keccak.update(blinding_salt);
    let mut out = [0u8; 32];
    keccak.finalize(&mut out);
    let lane = |at: usize| {
        let mut word = [0u8; 8];
        word.copy_from_slice(&out[at..at + 8]);
        u64::from_le_bytes(word) % bud_vm::GOLDILOCKS_P
    };
    [lane(0), lane(8)]
}

/// `initial_state_root` of a trace's starting image, salted with
/// [`image_salt_from_blinding`]. The statement [`prove_hiding_salted`] proves.
#[must_use]
pub fn salted_initial_state_root(trace: &[bud_vm::Step], blinding_salt: &[u8; 32]) -> [u8; 32] {
    crate::adapter::initial_state_root_salted(
        image_salt_from_blinding(blinding_salt),
        &crate::plonky3_prover::initial_memory_reads(trace),
        &crate::plonky3_prover::initial_register_reads(trace),
    )
}

fn check_salt(blinding_salt: &[u8; 32]) -> Result<(), VerifyError> {
    if *blinding_salt == [0u8; 32] {
        return Err(VerifyError::InvalidEnvelope(
            "hiding proof requires non-zero blinding salt".to_string(),
        ));
    }
    Ok(())
}

/// Produce a `ProofClass::Hiding` proof of the statement `public_inputs`.
///
/// `blinding_salt` is a secret of the caller. It is mixed into the seed of
/// the hiding generator next to the operating system's entropy, so the proof
/// stays hiding on a machine whose system generator is weak.
///
/// The initial image is not salted here: `public_inputs.initial_state_root`
/// is the plain root. Use [`prove_hiding_salted`] when the image is private.
///
/// # Errors
///
/// Returns `VerifyError::InvalidEnvelope` on a zero salt or a proving failure.
pub fn prove_hiding(
    trace: &[bud_vm::Step],
    public_inputs: &ExecutionPublicInputs,
    program: &[u64],
    blinding_salt: &[u8; 32],
) -> Result<HidingProofPackage, VerifyError> {
    check_salt(blinding_salt)?;
    let envelope = Plonky3Adapter::prove_hiding(trace, public_inputs, program, None, blinding_salt)
        .map_err(|e| VerifyError::InvalidEnvelope(format!("hiding prove failed: {e:?}")))?;
    Ok(HidingProofPackage {
        class: ProofClass::Hiding,
        envelope,
    })
}

/// [`prove_hiding`] for a private initial image.
///
/// `public_inputs.initial_state_root` has to be
/// [`salted_initial_state_root`] of the trace and the same salt: the root
/// then hides the image entries, which a plain root of a small image does
/// not.
///
/// # Errors
///
/// Returns `VerifyError::InvalidEnvelope` on a zero salt or a proving failure.
pub fn prove_hiding_salted(
    trace: &[bud_vm::Step],
    public_inputs: &ExecutionPublicInputs,
    program: &[u64],
    blinding_salt: &[u8; 32],
) -> Result<HidingProofPackage, VerifyError> {
    check_salt(blinding_salt)?;
    let envelope = Plonky3Adapter::prove_hiding(
        trace,
        public_inputs,
        program,
        Some(image_salt_from_blinding(blinding_salt)),
        blinding_salt,
    )
    .map_err(|e| VerifyError::InvalidEnvelope(format!("hiding prove failed: {e:?}")))?;
    Ok(HidingProofPackage {
        class: ProofClass::Hiding,
        envelope,
    })
}

/// Wrap an open proof as a package of class `Open`.
#[must_use]
pub fn open_package(envelope: ProofEnvelope) -> HidingProofPackage {
    HidingProofPackage {
        class: ProofClass::Open,
        envelope,
    }
}

/// Verify a package under `required_class`.
///
/// The package is verified as the class it claims, by the verifier of that
/// class, and the claim has to match the envelope. When `required_class` is
/// `Hiding`, an `Open` package is refused: an open proof of a private
/// statement is a disclosure, however valid it is.
///
/// # Errors
///
/// Returns [`VerifyError`] when the class or the STARK verification fails.
pub fn verify_with_class(
    package: &HidingProofPackage,
    expected_inputs: &ExecutionPublicInputs,
    program: &[u64],
    required_class: ProofClass,
) -> Result<(), VerifyError> {
    if required_class == ProofClass::Hiding && package.class != ProofClass::Hiding {
        return Err(VerifyError::InvalidEnvelope(
            "expected ProofClass::Hiding proof package".to_string(),
        ));
    }
    let labelled = match package.class {
        ProofClass::Open => BACKEND_OPEN,
        ProofClass::Hiding => BACKEND_HIDING,
    };
    if package.envelope.backend != labelled {
        return Err(VerifyError::InvalidEnvelope(
            "proof class does not match the envelope backend".to_string(),
        ));
    }
    match package.class {
        ProofClass::Open => Plonky3Adapter::verify(&package.envelope, expected_inputs, program),
        ProofClass::Hiding => {
            Plonky3Adapter::verify_hiding(&package.envelope, expected_inputs, program)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bud_isa::{Instruction, Opcode};
    use bud_vm::Vm;

    fn fixture() -> (Vec<u64>, Vm, ExecutionPublicInputs) {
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
            program_hash: crate::canonical_set::program_hash_of(&program),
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
        };
        (program, vm, pi)
    }

    #[test]
    fn hiding_proof_verifies_and_rejects_open_class_downgrade() {
        let (program, vm, pi) = fixture();
        let salt = [0x5Au8; 32];
        let pkg = prove_hiding(&vm.trace, &pi, &program, &salt).expect("hiding prove");
        verify_with_class(&pkg, &pi, &program, ProofClass::Hiding).expect("hiding verify");
        // a hiding proof also satisfies a consumer that asks for no privacy
        verify_with_class(&pkg, &pi, &program, ProofClass::Open).expect("open requirement");

        // relabelling the package is refused, whichever class is required
        let mut downgraded = pkg.clone();
        downgraded.class = ProofClass::Open;
        assert!(verify_with_class(&downgraded, &pi, &program, ProofClass::Hiding).is_err());
        assert!(verify_with_class(&downgraded, &pi, &program, ProofClass::Open).is_err());

        // a zero salt is refused before anything is proven
        assert!(prove_hiding(&vm.trace, &pi, &program, &[0u8; 32]).is_err());
    }

    /// The two classes do not verify as each other, by label or by proof.
    #[test]
    fn the_classes_are_not_interchangeable() {
        let (program, vm, pi) = fixture();
        let hiding = prove_hiding(&vm.trace, &pi, &program, &[7u8; 32]).expect("hiding prove");
        let open = open_package(Plonky3Adapter::prove(&vm.trace, &pi, &program).expect("prove"));
        verify_with_class(&open, &pi, &program, ProofClass::Open).expect("open verify");
        assert!(verify_with_class(&open, &pi, &program, ProofClass::Hiding).is_err());

        // each verifier refuses the other class's envelope outright
        assert!(Plonky3Adapter::verify(&hiding.envelope, &pi, &program).is_err());
        assert!(Plonky3Adapter::verify_hiding(&open.envelope, &pi, &program).is_err());

        // and relabelling the envelope does not turn one proof into the other
        let mut relabelled = open.envelope.clone();
        relabelled.backend = BACKEND_HIDING.to_string();
        assert!(Plonky3Adapter::verify_hiding(&relabelled, &pi, &program).is_err());
        let mut relabelled = hiding.envelope.clone();
        relabelled.backend = BACKEND_OPEN.to_string();
        assert!(Plonky3Adapter::verify(&relabelled, &pi, &program).is_err());
    }

    /// Two hiding proofs of one statement differ: the masks are fresh.
    #[test]
    fn hiding_proofs_of_one_statement_differ() {
        let (program, vm, pi) = fixture();
        let salt = [9u8; 32];
        let first = prove_hiding(&vm.trace, &pi, &program, &salt).expect("first");
        let second = prove_hiding(&vm.trace, &pi, &program, &salt).expect("second");
        assert_ne!(first.envelope.proof_bytes, second.envelope.proof_bytes);
        verify_with_class(&first, &pi, &program, ProofClass::Hiding).expect("first verifies");
        verify_with_class(&second, &pi, &program, ProofClass::Hiding).expect("second verifies");
    }

    /// The hiding generator is seeded by the system: two generators built
    /// from the same caller input do not produce the same stream.
    #[test]
    fn hiding_rng_is_os_seeded() {
        use rand::Rng;
        let mut a = crate::plonky3_prover::hiding_rng_from_os(b"same").expect("entropy");
        let mut b = crate::plonky3_prover::hiding_rng_from_os(b"same").expect("entropy");
        assert_ne!(a.next_u64(), b.next_u64());
    }
}
