//! BudZKVM executions as children.

use bud_vm::Step;
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;
use p3_util::log2_strict_usize;

use super::{
    hiding_commitment_digest, open_commitment, prove_open_child, recursion_hiding_config,
    recursion_hiding_setup_config, Child, ChildShape, ChildStatement, ChildWitness, DIGEST,
};
use crate::adapter::{ExecutionPublicInputs, ProverError, VerifyError};
use crate::bud_stark::{prove_with_preprocessed, setup_preprocessed};
use crate::plonky3_air::{BudAir, AUX_WIDTH, PREPROCESSED_WIDTH};
use crate::plonky3_prover::{
    aux_trace_generator, checked_trace_rows, hiding_rng_from_os, to_public_values,
    trace_matrix_class, Plonky3Adapter,
};

/// The shape of an execution proof over `2^log_rows` rows in either class.
#[must_use]
pub fn vm_child_shape(log_rows: usize, hiding: bool) -> ChildShape {
    // The constraints do not read the program: it enters through the
    // preprocessed commitment, which the child's statement names.
    let air = BudAir {
        hiding,
        num_steps: 0,
        program: Vec::new(),
    };
    ChildShape::new(&air, log_rows, PREPROCESSED_WIDTH, AUX_WIDTH, hiding)
}

/// The statement a verifier expects for one execution, and the log-rows its
/// proof has. Applies every rule the stand-alone verifier applies to a
/// statement, then commits to the program itself.
///
/// # Errors
///
/// The statement breaks one of those rules.
pub fn vm_statement(
    public_inputs: &ExecutionPublicInputs,
    program: &[u64],
    activation: bud_isa::MainnetActivation,
    hiding: bool,
) -> Result<(ChildStatement, usize), VerifyError> {
    let rows = Plonky3Adapter::statement_rows(public_inputs, program, activation, hiding)?;
    let log_rows = log2_strict_usize(rows);
    let air = BudAir {
        hiding,
        num_steps: usize::try_from(public_inputs.trace_len)
            .map_err(|_| VerifyError::PublicInputsMismatch)?,
        program: program.to_vec(),
    };
    let preprocessed = if hiding {
        setup_preprocessed(&recursion_hiding_setup_config(AUX_WIDTH), &air, log_rows)
            .map(|(_, vk)| hiding_commitment_digest(&vk))
    } else {
        // The zero digest means the ROM refused the program.
        open_commitment(&air, log_rows, AUX_WIDTH)
            .ok()
            .filter(|digest| *digest != [Goldilocks::ZERO; DIGEST])
    }
    .ok_or_else(|| {
        VerifyError::InvalidEnvelope("BudAir preprocessed ROM rejected program".to_string())
    })?;
    Ok((
        ChildStatement {
            preprocessed,
            public_values: to_public_values(public_inputs),
        },
        log_rows,
    ))
}

/// Prove one execution as a child. The hiding class keeps its property: the
/// recursive proof is over the masked openings the child proof already
/// publishes.
///
/// # Errors
///
/// As [`crate::adapter::ProverAdapter::prove`], and when the system supplies
/// no entropy for the hiding class.
pub fn prove_vm_child(
    trace: &[Step],
    public_inputs: &ExecutionPublicInputs,
    program: &[u64],
    hiding: bool,
    image_salt: Option<[u64; 2]>,
) -> Result<Child, ProverError> {
    Plonky3Adapter::check_terminal_step(trace, public_inputs)?;
    checked_trace_rows(trace.len())?;
    let (matrix, num_steps) =
        trace_matrix_class(trace, program, public_inputs, image_salt, hiding)?;
    let log_rows = log2_strict_usize(p3_matrix::Matrix::height(&matrix));
    let air = BudAir {
        hiding,
        num_steps,
        program: program.to_vec(),
    };
    let public_values = to_public_values(public_inputs);
    let aux = aux_trace_generator(matrix.clone(), num_steps, program.to_vec());
    if !hiding {
        let aux = (AUX_WIDTH, aux);
        return prove_open_child(&air, matrix, Some(aux), public_values)
            .map_err(|e| ProverError::TraceGenerationError(e.to_string()));
    }
    let (data, vk) = setup_preprocessed(&recursion_hiding_setup_config(AUX_WIDTH), &air, log_rows)
        .ok_or_else(|| {
            ProverError::TraceGenerationError(
                "BudAir preprocessed ROM rejected program".to_string(),
            )
        })?;
    let config = recursion_hiding_config(AUX_WIDTH, hiding_rng_from_os(&[])?);
    let proof = prove_with_preprocessed(
        &config,
        &air,
        matrix,
        Some(aux),
        &public_values,
        Some(&data),
    );
    Ok(Child {
        statement: ChildStatement {
            preprocessed: hiding_commitment_digest(&vk),
            public_values,
        },
        proof: ChildWitness::from(&proof),
    })
}
