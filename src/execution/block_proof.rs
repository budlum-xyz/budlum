//! One proof for every contract call of a block.
//!
//! Each plain `ContractCall` of a block is one `BudZKVM` execution. A
//! [`BlockCallsProof`] covers all of them with the recursive proof of
//! [`bud_proof::recursion`]. The verifier takes the block and derives from it
//! everything a call is a function of: the program, the sender, the nonce,
//! the height, the chain and the gas limit. What the proof adds is the
//! outcome: gas, trace length, event digest and storage-write digest.
//!
//! What it does not say: the state root of the block. Balances, fees and every
//! other transaction kind change state outside the VM, and the calls that read
//! and write contract storage run through the coordinator. A block holding
//! such a call is refused by position instead of being half proven. Validators
//! re-execute every block; this proof is evidence for a reader that does not.
//!
//! WIRING: library - a reader that does not re-execute blocks calls it. No consensus rule reads it.

use bud_proof::adapter::ExecutionPublicInputs;
use bud_proof::recursion::{
    prove_batch, verify_batch, BatchError, BatchProof, Execution, ExecutionStatement,
};
use serde::{Deserialize, Serialize};

use super::zkvm::{contract_statement, trace_for_block, TxContext, DEFAULT_CONTRACT_GAS_LIMIT};
use crate::core::block::Block;
use crate::core::transaction::{Transaction, TransactionType};

/// The proof of the contract calls of one block.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockCallsProof {
    /// The public inputs of each call, in block order.
    pub calls: Vec<ExecutionPublicInputs>,
    /// The recursive proof over all of them.
    pub proof: BatchProof,
}

/// Why a block's calls could not be proven or were refused. A number is a
/// position in the block's transaction list.
#[derive(Debug)]
pub enum BlockProofError {
    /// The call runs through the coordinator, which has no circuit.
    NoCircuit(usize),
    /// The call does not run; a valid block holds no such call.
    Call(usize, String),
    /// The stated inputs are not those of the block's transaction.
    Statement(usize),
    /// The proof has another number of calls than the block.
    Count,
    /// The recursive proof could not be made or does not verify.
    Proof(BatchError),
}

impl std::fmt::Display for BlockProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCircuit(at) => write!(f, "transaction {at} is a call without a circuit"),
            Self::Call(at, e) => write!(f, "transaction {at} does not run: {e}"),
            Self::Statement(at) => write!(f, "the proof states another call than transaction {at}"),
            Self::Count => write!(f, "the proof and the block differ in the number of calls"),
            Self::Proof(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for BlockProofError {}

/// The plain contract calls of `block` with their positions.
fn calls(block: &Block) -> Result<Vec<(usize, &Transaction)>, BlockProofError> {
    let calls = block
        .transactions
        .iter()
        .enumerate()
        .filter(|(_, tx)| tx.tx_type == TransactionType::ContractCall);
    calls
        .map(|(at, tx)| {
            if super::coordinator::is_uel_tx_payload(&tx.data)
                || super::coordinator::stateful_contract::is_stateful_contract_payload(&tx.data)
            {
                Err(BlockProofError::NoCircuit(at))
            } else {
                Ok((at, tx))
            }
        })
        .collect()
}

/// Prove every contract call of `block`.
///
/// # Errors
///
/// A call has no circuit or does not run, or proving fails.
/// exposed for: provers that publish execution proofs of finished blocks.
pub fn prove_block_calls(block: &Block) -> Result<BlockCallsProof, BlockProofError> {
    let traces = calls(block)?
        .into_iter()
        .map(|(at, tx)| {
            trace_for_block(
                &tx.data,
                DEFAULT_CONTRACT_GAS_LIMIT,
                TxContext::of(tx, block.index),
                tx.chain_id,
            )
            .map_err(|e| BlockProofError::Call(at, e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let executions: Vec<Execution<'_>> = traces
        .iter()
        .map(|call| Execution {
            trace: &call.vm.trace,
            public_inputs: &call.public_inputs,
            program: &call.program,
        })
        .collect();
    let proof = prove_batch(&executions, bud_isa::MainnetActivation::default())
        .map_err(BlockProofError::Proof)?;
    Ok(BlockCallsProof {
        calls: traces.into_iter().map(|call| call.public_inputs).collect(),
        proof,
    })
}

/// Verify the outcome of every contract call of `block` without running one.
/// On success `proof.calls` are the outcomes, in block order.
///
/// # Errors
///
/// A call has no circuit, the proof states another call, or it does not
/// verify.
/// exposed for: readers that check a block's calls without the VM.
pub fn verify_block_calls(block: &Block, proof: &BlockCallsProof) -> Result<(), BlockProofError> {
    let calls = calls(block)?;
    if calls.len() != proof.calls.len() {
        return Err(BlockProofError::Count);
    }
    let mut programs = Vec::with_capacity(calls.len());
    for ((at, tx), stated) in calls.iter().zip(&proof.calls) {
        let (program, expected) = contract_statement(
            &tx.data,
            DEFAULT_CONTRACT_GAS_LIMIT,
            TxContext::of(tx, block.index),
            tx.chain_id,
            stated,
        )
        .map_err(|e| BlockProofError::Call(*at, e))?;
        if expected != *stated {
            return Err(BlockProofError::Statement(*at));
        }
        programs.push(program);
    }
    let statements: Vec<ExecutionStatement<'_>> = proof
        .calls
        .iter()
        .zip(&programs)
        .map(|(public_inputs, program)| ExecutionStatement {
            public_inputs,
            program,
        })
        .collect();
    verify_batch(
        &statements,
        bud_isa::MainnetActivation::default(),
        &proof.proof,
    )
    .map_err(BlockProofError::Proof)
}

#[cfg(test)]
mod tests {
    use bud_isa::{Instruction, Opcode};

    use super::*;
    use crate::core::address::Address;
    use crate::execution::zkvm::ZkVmExecutor;

    fn bytecode(program: &[(Opcode, u8, u8, u8, i32)]) -> Vec<u8> {
        program
            .iter()
            .flat_map(|&(opcode, rd, rs1, rs2, imm)| {
                Instruction {
                    opcode,
                    rd,
                    rs1,
                    rs2,
                    imm,
                }
                .encode()
                .to_le_bytes()
            })
            .collect()
    }

    fn call(sender: u8, nonce: u64, data: Vec<u8>) -> Transaction {
        let mut tx = Transaction::new(Address::from([sender; 32]), Address::zero(), 0, data);
        tx.tx_type = TransactionType::ContractCall;
        tx.nonce = nonce;
        tx
    }

    /// The proof's outcome of every call is what re-execution gives, and no
    /// other outcome, block or order verifies.
    #[test]
    fn the_block_proof_and_re_execution_agree() {
        // Logs its nonce, writes it to a slot.
        let logs = bytecode(&[
            (Opcode::Syscall, 1, 0, 0, 3),
            (Opcode::Log, 0, 1, 0, 0),
            (Opcode::SWrite, 0, 1, 0, 5),
            (Opcode::Halt, 0, 0, 0, 0),
        ]);
        let transfer = Transaction::new(
            Address::from([1; 32]),
            Address::from([2; 32]),
            5,
            Vec::new(),
        );
        let block = Block::new(
            7,
            "00".repeat(32),
            vec![call(1, 3, logs.clone()), transfer, call(2, 4, logs)],
        );
        let proof = prove_block_calls(&block).expect("proves");
        verify_block_calls(&block, &proof).expect("verifies");

        let calls = calls(&block).expect("plain calls");
        assert_eq!(calls.len(), 2);
        for ((_, tx), stated) in calls.iter().zip(&proof.calls) {
            let receipt = ZkVmExecutor::execute_for_block(
                &tx.data,
                DEFAULT_CONTRACT_GAS_LIMIT,
                TxContext::of(tx, block.index),
            )
            .expect("the block path runs it");
            assert_eq!(receipt.gas_used, stated.gas_used);
            assert_eq!(receipt.steps as u64, stated.trace_len);
            assert_eq!(receipt.events, vec![tx.nonce]);
            assert_eq!(
                stated.event_digest,
                bud_proof::event_digest_from_events(&receipt.events)
            );
            assert_ne!(stated.state_writes_digest, [0; 32]);
        }

        let mut outcome = proof.clone();
        outcome.calls[0].gas_used += 1;
        assert!(matches!(
            verify_block_calls(&block, &outcome),
            Err(BlockProofError::Proof(_))
        ));
        let mut swapped = proof.clone();
        swapped.calls.swap(0, 1);
        assert!(matches!(
            verify_block_calls(&block, &swapped),
            Err(BlockProofError::Statement(0))
        ));
        let mut higher = block.clone();
        higher.index += 1;
        assert!(matches!(
            verify_block_calls(&higher, &proof),
            Err(BlockProofError::Statement(0))
        ));
        let mut shorter = block;
        shorter.transactions.pop();
        assert!(matches!(
            verify_block_calls(&shorter, &proof),
            Err(BlockProofError::Count)
        ));
    }

    /// A call the circuit does not cover is named, not skipped.
    #[test]
    fn a_stateful_call_is_refused_by_position() {
        let mut data =
            crate::execution::coordinator::stateful_contract::STATEFUL_CONTRACT_MAGIC.to_vec();
        data.resize(64, 0);
        let block = Block::new(1, "00".repeat(32), vec![call(1, 0, data)]);
        assert!(matches!(
            prove_block_calls(&block),
            Err(BlockProofError::NoCircuit(0))
        ));
    }
}
