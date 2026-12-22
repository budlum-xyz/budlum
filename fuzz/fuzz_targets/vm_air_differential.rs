#![no_main]

//! The VM and the AIR, run on the same program and compared.
//!
//! # The gap this closes
//!
//! `vm_execute` asserts that the VM returns. `zk_verifier` asserts that the
//! verifier returns on bytes nobody proved. Neither asks the question the
//! proof system exists to answer: is every execution the VM performs one the
//! AIR accepts, and does the AIR accept only that. A load from an address
//! that is not a multiple of eight was performed by the VM and read by the
//! AIR as a different cell for as long as no test put the two side by side.
//!
//! # What this asserts
//!
//! For a short program built from the input:
//!
//! * the VM returns a receipt;
//! * when the execution ended for a reason the proof cannot show, the prover
//!   refuses it and does not panic;
//! * otherwise the prover produces a proof of the receipt's statement and the
//!   verifier accepts it, whether the run succeeded or faulted;
//! * the same proof is refused for a statement that differs in one field.
//!
//! # Why the program is built and not read
//!
//! A random 64-bit word is almost never an instruction, so raw words would
//! spend the budget on the first decode fault. Each instruction is assembled
//! from five input bytes: an opcode from the list of activated opcodes, three
//! register indices and an immediate picked from a small set that mixes
//! aligned addresses, unaligned ones, values next to the memory bound and
//! plain small numbers. Every byte the fuzzer flips changes one field.
//!
//! # Cost
//!
//! One iteration proves and verifies. The program is capped at sixteen
//! instructions and the gas at ninety-six, which keeps the trace at the
//! smallest height the prover builds.

use bud_isa::{Instruction, Opcode};
use bud_proof::{DefaultAdapter, ExecutionPublicInputs, ProverAdapter};
use libfuzzer_sys::fuzz_target;

/// Instructions in a fuzzed program.
const MAX_INSTRUCTIONS: usize = 16;

/// Gas for one program: a loop stops after a few dozen steps.
const GAS_LIMIT: u64 = 96;

/// Memory of the fuzzed machine, in bytes.
const MEMORY_BYTES: usize = 4096;

/// Opcodes open under the default activation, so the verifier reads the proof.
const OPCODES: [Opcode; 28] = [
    Opcode::Halt,
    Opcode::Add,
    Opcode::Sub,
    Opcode::Mul,
    Opcode::Div,
    Opcode::Inv,
    Opcode::And,
    Opcode::Not,
    Opcode::Eq,
    Opcode::Neq,
    Opcode::Lt,
    Opcode::Gt,
    Opcode::Lte,
    Opcode::Gte,
    Opcode::Jmp,
    Opcode::Jnz,
    Opcode::Call,
    Opcode::Ret,
    Opcode::Load,
    Opcode::Store,
    Opcode::Push,
    Opcode::Pop,
    Opcode::Assert,
    Opcode::Log,
    Opcode::SRead,
    Opcode::SWrite,
    Opcode::Poseidon,
    Opcode::Syscall,
];

/// Immediates worth trying: aligned and unaligned addresses, the memory
/// bound and its neighbours, jump distances, syscall numbers, small values.
const IMMEDIATES: [i32; 24] = [
    0,
    1,
    2,
    3,
    6,
    7,
    8,
    9,
    16,
    64,
    2048,
    2052,
    4080,
    4088,
    4089,
    4096,
    4104,
    -1,
    -2,
    -8,
    1 << 20,
    i32::MAX,
    i32::MIN,
    5,
];

fn build_program(data: &[u8]) -> Vec<u64> {
    let mut program = Vec::new();
    for chunk in data.chunks(5).take(MAX_INSTRUCTIONS) {
        let byte = |k: usize| chunk.get(k).copied().unwrap_or(0);
        let opcode = OPCODES[usize::from(byte(0)) % OPCODES.len()];
        let imm = IMMEDIATES[usize::from(byte(4)) % IMMEDIATES.len()];
        // Syscalls 10 to 13 are refused by the verifier before the proof is
        // read, and none of the immediates above names one.
        program.push(
            Instruction {
                opcode,
                rd: byte(1) % 32,
                rs1: byte(2) % 32,
                rs2: byte(3) % 32,
                imm,
            }
            .encode(),
        );
    }
    program
}

fuzz_target!(|data: &[u8]| {
    let program = build_program(data);
    if program.is_empty() {
        return;
    }

    let mut vm = bud_vm::Vm::with_gas_limit(MEMORY_BYTES, GAS_LIMIT);
    let receipt = vm.run_receipt(&program);

    let inputs = ExecutionPublicInputs {
        chain_id: 45_262,
        program_hash: bud_proof::canonical_set::program_hash_of(&program),
        initial_state_root: bud_proof::initial_state_root_of(
            &bud_proof::initial_memory_reads(&vm.trace),
            &bud_proof::initial_register_reads(&vm.trace),
        ),
        final_state_root: receipt.state_writes_digest,
        sender: vm.context.sender,
        nonce: vm.context.nonce,
        block_height: vm.context.block_height,
        sender_words: vm.syscall_sender_words(),
        memory_words: vm.memory_words(),
        gas_limit: vm.gas_limit,
        gas_used: receipt.gas_used,
        exit_code: receipt.exit_code,
        trace_len: receipt.trace_len,
        event_digest: receipt.event_digest,
        state_writes_digest: receipt.state_writes_digest,
    };

    let unprovable = vm
        .trace
        .last()
        .is_none_or(|step| step.fault == Some(bud_vm::FaultKind::Unprovable));
    let proved = DefaultAdapter::prove(&vm.trace, &inputs, &program);
    if unprovable {
        assert!(
            proved.is_err(),
            "the prover accepted an execution it cannot show: {:?}",
            receipt.error
        );
        return;
    }

    let envelope = match proved {
        Ok(envelope) => envelope,
        Err(error) => panic!(
            "the VM performed an execution the prover refuses: {error:?} \
             (exit {}, error {:?})",
            receipt.exit_code, receipt.error
        ),
    };
    if let Err(error) = DefaultAdapter::verify(&envelope, &inputs, &program) {
        panic!(
            "the VM performed an execution the AIR rejects: {error:?} \
             (exit {}, error {:?})",
            receipt.exit_code, receipt.error
        );
    }

    // One field of the statement moved: the proof is for the other statement.
    let mut moved = inputs.clone();
    match data.first().copied().unwrap_or(0) % 5 {
        0 => moved.gas_used = moved.gas_used.wrapping_add(1),
        1 => moved.exit_code ^= 1,
        2 => moved.trace_len = moved.trace_len.wrapping_add(1),
        3 => moved.event_digest[0] ^= 1,
        _ => moved.memory_words = moved.memory_words.wrapping_add(1),
    }
    assert!(
        DefaultAdapter::verify(&envelope, &moved, &program).is_err(),
        "a proof verified for a statement that differs from the one proven"
    );
});
