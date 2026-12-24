//! A proof that the program claims of a frame hold, checked without trusting
//! the aggregator.
//!
//! The fold proof of [`super::stark::StarkBackend`] binds the shape and the
//! claims of a frame, and an attestation says who aggregated them; neither
//! says that a leaf is true. A [`LeafProof`] does, for the claims it can
//! cover: every [`Claim::Prog`] of the frame is a `BudZKVM` execution whose
//! proof was verified inside the recursive circuit of
//! [`bud_proof::recursion`].
//!
//! Signature and polynomial claims have no circuit. A frame that holds one is
//! refused here by position, so "leaf proven" is never said of a frame that
//! still rests on the aggregator's bond ([`super::fraud`]).
//!
//! WIRING: library - a reader of a frame calls it. Consensus accepts frames through
//! [`super::chain::check_block`] and `AggMode` is off on every network; a
//! network that turns program aggregation on asks [`verify_proven_frame`]
//! for the leaves.

use bud_proof::adapter::ExecutionPublicInputs;
use bud_proof::recursion::{
    prove_batch, verify_batch, BatchError, BatchProof, Execution, ExecutionStatement,
};
use serde::{Deserialize, Serialize};

use super::backend::{AggBackend, AggError};
use super::claim::Claim;
use super::frame::ClaimFrame;
use super::programs::prog_claim::{claim_of_execution, execute_vm_program, ProgClaimError};
use crate::domain::types::{DomainId, Hash32};

/// One proven program claim as it travels: what the verifier needs to state
/// the execution. The proof covers all leaves together.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramLeaf {
    /// Program words.
    pub program: Vec<u64>,
    /// The input commitment the program published.
    pub input_hash: Hash32,
    /// The output commitment the program published.
    pub output_hash: Hash32,
    /// Public inputs of the execution.
    pub public_inputs: ExecutionPublicInputs,
}

/// The leaves of a frame and the recursive proof over them, in the order of
/// the frame's claims.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafProof {
    /// One entry per claim.
    pub leaves: Vec<ProgramLeaf>,
    /// The proof that every leaf ran.
    pub proof: BatchProof,
}

/// Why leaves were refused or could not be proven.
#[derive(Debug)]
pub enum LeafError {
    /// The frame itself does not verify.
    Frame(AggError),
    /// The claim at this position has no circuit.
    NoCircuit(usize),
    /// The leaf at this position is not the claim at that position.
    Claim(usize),
    /// The proof has another number of leaves than the frame has claims.
    Count,
    /// The program could not be executed to its claim.
    Program(ProgClaimError),
    /// The recursive proof could not be made or does not verify.
    Proof(BatchError),
}

impl std::fmt::Display for LeafError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frame(e) => write!(f, "frame: {e:?}"),
            Self::NoCircuit(at) => write!(f, "claim {at} is of a kind without a circuit"),
            Self::Claim(at) => write!(f, "leaf {at} does not state claim {at}"),
            Self::Count => write!(f, "the proof and the frame differ in length"),
            Self::Program(e) => write!(f, "{e}"),
            Self::Proof(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LeafError {}

/// A program to run and prove: the VM holds its memory image.
pub struct ProgramRun<'a> {
    /// Program words.
    pub program: &'a [u64],
    /// The machine, with the inputs the program reads already in memory.
    pub vm: bud_vm::Vm,
    /// The input commitment the program has to publish.
    pub input_hash: Hash32,
    /// The output commitment the program has to publish.
    pub output_hash: Hash32,
}

/// Run every program and prove all of them under one recursive proof. The
/// leaves come out in claim-digest order, the order of a frame's claims.
///
/// # Errors
///
/// A program does not run to its claim, or proving fails.
/// exposed for: aggregators that attach a leaf proof to a program frame.
pub fn prove_leaves(domain: DomainId, runs: Vec<ProgramRun<'_>>) -> Result<LeafProof, LeafError> {
    let mut leaves = Vec::with_capacity(runs.len());
    for mut run in runs {
        let public_inputs = execute_vm_program(
            run.program,
            &mut run.vm,
            run.input_hash,
            run.output_hash,
            domain,
        )
        .map_err(LeafError::Program)?;
        let leaf = ProgramLeaf {
            program: run.program.to_vec(),
            input_hash: run.input_hash,
            output_hash: run.output_hash,
            public_inputs,
        };
        let claim = claim_of(domain, &leaf).ok_or(LeafError::Claim(leaves.len()))?;
        leaves.push((claim.digest(domain), leaf, run.vm));
    }
    leaves.sort_unstable_by_key(|(digest, _, _)| *digest);
    let executions: Vec<Execution<'_>> = leaves
        .iter()
        .map(|(_, leaf, vm)| Execution {
            trace: &vm.trace,
            public_inputs: &leaf.public_inputs,
            program: &leaf.program,
        })
        .collect();
    let proof = prove_batch(&executions, bud_isa::MainnetActivation::default())
        .map_err(LeafError::Proof)?;
    Ok(LeafProof {
        leaves: leaves.into_iter().map(|(_, leaf, _)| leaf).collect(),
        proof,
    })
}

fn claim_of(domain: DomainId, leaf: &ProgramLeaf) -> Option<Claim> {
    claim_of_execution(
        domain,
        &leaf.program,
        &leaf.input_hash,
        &leaf.output_hash,
        &leaf.public_inputs,
    )
    .ok()
}

/// Check that every claim holds: each is a program claim, its leaf states
/// exactly that claim, and the recursive proof covers all leaves.
///
/// # Errors
///
/// [`LeafError`] naming the first claim that is not proven.
pub(crate) fn verify_leaves(
    domain: DomainId,
    claims: &[Claim],
    proof: &LeafProof,
) -> Result<(), LeafError> {
    if let Some(at) = claims
        .iter()
        .position(|claim| !matches!(claim, Claim::Prog { .. }))
    {
        return Err(LeafError::NoCircuit(at));
    }
    if claims.len() != proof.leaves.len() {
        return Err(LeafError::Count);
    }
    for (at, (claim, leaf)) in claims.iter().zip(&proof.leaves).enumerate() {
        if claim_of(domain, leaf).as_ref() != Some(claim) {
            return Err(LeafError::Claim(at));
        }
    }
    let statements: Vec<ExecutionStatement<'_>> = proof
        .leaves
        .iter()
        .map(|leaf| ExecutionStatement {
            public_inputs: &leaf.public_inputs,
            program: &leaf.program,
        })
        .collect();
    verify_batch(
        &statements,
        bud_isa::MainnetActivation::default(),
        &proof.proof,
    )
    .map_err(LeafError::Proof)
}

/// Verify a frame and, inside the circuit, every one of its leaves. An
/// aggregator's valid signature does not stand in for a false leaf here.
///
/// # Errors
///
/// The frame does not verify under `backend`, or a leaf is not proven.
/// exposed for: networks that turn program aggregation on, and light clients.
pub fn verify_proven_frame<B: AggBackend>(
    backend: &B,
    domain: DomainId,
    frame: &ClaimFrame,
    proof: &LeafProof,
) -> Result<(), LeafError> {
    backend.verify(frame, domain).map_err(LeafError::Frame)?;
    verify_leaves(domain, &frame.claims, proof)
}

#[cfg(test)]
mod tests {
    use budlum_budl::lms::LmsHeight;
    use zeroize::Zeroizing;

    use super::*;
    use crate::aggregation::backend::TickCtx;
    use crate::aggregation::frame::FrameLimits;
    use crate::aggregation::params::AggParams;
    use crate::aggregation::programs::asm::Asm;
    use crate::aggregation::programs::prog_claim::{emit_swrite_digest_cells, write_digest_cells};
    use crate::aggregation::stark::{StarkBackend, STARK_PARAMETER_SET};
    use crate::core::address::Address;
    use crate::crypto::scheme::{SchemeId, SchemeStatusRegistry};

    const DOMAIN: DomainId = 43;

    /// A program that publishes the two digests its memory holds.
    fn publisher() -> Vec<u64> {
        let mut a = Asm::new();
        emit_swrite_digest_cells(&mut a, 0, 0);
        emit_swrite_digest_cells(&mut a, 8, 8);
        a.halt();
        a.finish().expect("assembles").code
    }

    fn run<'a>(program: &'a [u64], input: u8, output: u8) -> ProgramRun<'a> {
        let (input_hash, output_hash) = ([input; 32], [output; 32]);
        let mut vm = bud_vm::Vm::new(4096);
        write_digest_cells(&mut vm, 0, &input_hash);
        write_digest_cells(&mut vm, 8, &output_hash);
        ProgramRun {
            program,
            vm,
            input_hash,
            output_hash,
        }
    }

    /// An aggregator with a good key signs a frame whose second leaf is
    /// false. The fold and the attestation verify; the leaves do not.
    #[test]
    fn frame_with_an_invalid_leaf_is_refused() {
        let program = publisher();
        let proof =
            prove_leaves(DOMAIN, vec![run(&program, 1, 2), run(&program, 3, 4)]).expect("proves");
        let claims: Vec<Claim> = proof
            .leaves
            .iter()
            .map(|leaf| claim_of(DOMAIN, leaf).expect("a claim"))
            .collect();

        let backend = StarkBackend::new(
            SchemeStatusRegistry::genesis(),
            FrameLimits::from(&AggParams::default()),
            STARK_PARAMETER_SET,
        );
        let ctx = TickCtx::from_seed(DOMAIN, &Zeroizing::new([5; 32]), LmsHeight::H5);
        let sealed = |mut claims: Vec<Claim>| {
            claims.sort_unstable_by_key(|claim| claim.digest(DOMAIN));
            let frame = backend.seal_tick(&ctx, claims).expect("sealed");
            backend
                .verify(&frame, DOMAIN)
                .expect("the fold alone accepts");
            frame
        };

        let honest = sealed(claims.clone());
        verify_proven_frame(&backend, DOMAIN, &honest, &proof).expect("proven leaves");

        // The program never wrote this output.
        let Claim::Prog {
            program_hash,
            input_hash,
            ..
        } = claims[1]
        else {
            panic!("a program claim");
        };
        let lie = Claim::Prog {
            program_hash,
            input_hash,
            output_hash: [9; 32],
        };
        let frame = sealed(vec![claims[0].clone(), lie]);
        assert!(matches!(
            verify_proven_frame(&backend, DOMAIN, &frame, &proof),
            Err(LeafError::Claim(_))
        ));

        // A prover that also rewrites the leaf to match the lie: every host
        // check passes and only the recursive proof is left to refuse.
        let mut forged = proof.clone();
        let at = frame
            .claims
            .iter()
            .position(|claim| !claims.contains(claim))
            .expect("the false claim");
        let digest = crate::aggregation::programs::agg_merge::published_writes_digest_many(&[
            &input_hash,
            &[9; 32],
        ]);
        let mut false_leaf = proof.leaves[1].clone();
        false_leaf.output_hash = [9; 32];
        false_leaf.public_inputs.state_writes_digest = digest;
        false_leaf.public_inputs.final_state_root = digest;
        forged.leaves = vec![proof.leaves[0].clone(); 2];
        forged.leaves[at] = false_leaf;
        assert!(matches!(
            verify_proven_frame(&backend, DOMAIN, &frame, &forged),
            Err(LeafError::Proof(_))
        ));

        // A signature claim has no circuit, whoever attests it.
        let signature = Claim::Sig {
            scheme: SchemeId::ML_DSA_87,
            signer: Address::from([1; 32]),
            msg_hash: [2; 32],
        };
        let frame = sealed(vec![claims[0].clone(), signature]);
        assert!(matches!(
            verify_proven_frame(&backend, DOMAIN, &frame, &proof),
            Err(LeafError::NoCircuit(_))
        ));
        assert!(matches!(
            verify_leaves(DOMAIN, &claims[..1], &proof),
            Err(LeafError::Count)
        ));
    }
}
