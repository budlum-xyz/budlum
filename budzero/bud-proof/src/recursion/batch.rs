//! One proof object for a list of VM executions of any lengths.
//!
//! A tree holds children of one shape, and the shape of an execution is its
//! trace height. A batch therefore has one tree per height that occurs in the
//! list, lowest height first. A tree has two proofs under each proof and is
//! filled by repeating the last execution of its height. Both the trees and
//! the filling follow from the list of statements alone, so a verifier builds
//! the same trees without asking the prover.

use std::collections::BTreeMap;

use bud_isa::MainnetActivation;
use bud_vm::Step;
use serde::{Deserialize, Serialize};

use super::{
    prove_vm_child, vm_child_shape, vm_statement, Child, ChildStatement, RecursionEnvelope,
    RecursionError, Tree, MAX_LEVELS,
};
use crate::adapter::{ExecutionPublicInputs, ProverError, VerifyError};

/// Proofs under one proof.
const FAN_IN: usize = 2;
/// Most executions of one height in a batch.
/// exposed for: a caller that splits its executions into batches.
pub const MAX_BATCH: usize = 1 << MAX_LEVELS;

/// One execution to prove.
pub struct Execution<'a> {
    /// The trace the VM recorded.
    pub trace: &'a [Step],
    /// What the execution states.
    pub public_inputs: &'a ExecutionPublicInputs,
    /// The program that ran.
    pub program: &'a [u64],
}

/// The statement of one execution, as a verifier knows it.
#[derive(Clone, Copy)]
pub struct ExecutionStatement<'a> {
    /// What the execution states.
    pub public_inputs: &'a ExecutionPublicInputs,
    /// The program that ran.
    pub program: &'a [u64],
}

/// The proof of a batch: one root per trace height, lowest first.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchProof {
    /// The roots.
    pub roots: Vec<RecursionEnvelope>,
}

/// Why a batch was refused or could not be proven.
#[derive(Debug)]
pub enum BatchError {
    /// The execution at this position has no proof.
    Execution(usize, ProverError),
    /// The statement at this position breaks a rule of the stand-alone
    /// verifier.
    Statement(usize, VerifyError),
    /// The list and the roots do not have the same heights.
    Shape,
    /// A tree could not be built, proven or verified.
    Tree(RecursionError),
}

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Execution(at, e) => write!(f, "execution {at}: {e:?}"),
            Self::Statement(at, e) => write!(f, "statement {at}: {e:?}"),
            Self::Shape => write!(f, "the proof has other trees than the list"),
            Self::Tree(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for BatchError {}

impl From<RecursionError> for BatchError {
    fn from(e: RecursionError) -> Self {
        Self::Tree(e)
    }
}

/// Fill a tree with `items`: the number of levels and the repeated list.
fn fill<T: Clone>(items: &[T]) -> Result<(usize, Vec<T>), BatchError> {
    let last = items.last().ok_or(BatchError::Shape)?;
    if items.len() > MAX_BATCH {
        return Err(RecursionError::Size(format!("{} executions", items.len())).into());
    }
    let capacity = items.len().next_power_of_two().max(FAN_IN);
    let mut filled = items.to_vec();
    filled.resize(capacity, last.clone());
    Ok((capacity.ilog2() as usize, filled))
}

fn tree(log_rows: usize, levels: usize) -> Result<Tree, BatchError> {
    Ok(Tree::new(vm_child_shape(log_rows, false), FAN_IN, levels)?)
}

/// The statements of a batch by trace height.
fn statements(
    list: &[ExecutionStatement<'_>],
    activation: MainnetActivation,
) -> Result<BTreeMap<usize, Vec<ChildStatement>>, BatchError> {
    let mut by_height = BTreeMap::<usize, Vec<ChildStatement>>::new();
    for (at, item) in list.iter().enumerate() {
        let (statement, log_rows) =
            vm_statement(item.public_inputs, item.program, activation, false)
                .map_err(|e| BatchError::Statement(at, e))?;
        by_height.entry(log_rows).or_default().push(statement);
    }
    Ok(by_height)
}

/// Prove a list of executions.
///
/// # Errors
///
/// An execution has no valid proof, or more than [`MAX_BATCH`] executions
/// share one trace height.
pub fn prove_batch(
    list: &[Execution<'_>],
    activation: MainnetActivation,
) -> Result<BatchProof, BatchError> {
    let mut by_height = BTreeMap::<usize, Vec<Child>>::new();
    for (at, item) in list.iter().enumerate() {
        let (_, log_rows) = vm_statement(item.public_inputs, item.program, activation, false)
            .map_err(|e| BatchError::Statement(at, e))?;
        let child = prove_vm_child(item.trace, item.public_inputs, item.program, false, None)
            .map_err(|e| BatchError::Execution(at, e))?;
        by_height.entry(log_rows).or_default().push(child);
    }
    let roots = by_height
        .into_iter()
        .map(|(log_rows, children)| {
            let (levels, filled) = fill(&children)?;
            Ok(tree(log_rows, levels)?.prove(&filled)?)
        })
        .collect::<Result<_, BatchError>>()?;
    Ok(BatchProof { roots })
}

/// Verify that every execution of `list` happened, in this order within each
/// trace height, and that the proof covers nothing else.
///
/// # Errors
///
/// A statement breaks a rule of the stand-alone verifier, the proof is for
/// another list, or it does not verify.
pub fn verify_batch(
    list: &[ExecutionStatement<'_>],
    activation: MainnetActivation,
    proof: &BatchProof,
) -> Result<(), BatchError> {
    let by_height = statements(list, activation)?;
    if by_height.len() != proof.roots.len() {
        return Err(BatchError::Shape);
    }
    for ((log_rows, children), root) in by_height.iter().zip(&proof.roots) {
        let (levels, filled) = fill(children)?;
        // Read the cheap field before building the circuits.
        if usize::from(root.level) != levels {
            return Err(BatchError::Shape);
        }
        tree(*log_rows, levels)?.verifier().verify(root, &filled)?;
    }
    Ok(())
}
