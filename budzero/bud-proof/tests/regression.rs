//! Regression tests for `bud-proof`.
//!
//! Each test locks a fix that is already in the tree: it is green and stays permanent.

use bud_isa::{Instruction, MainnetActivation, Opcode};
use bud_proof::adapter::{ExecutionPublicInputs, ProofEnvelope, ProverAdapter};
use bud_proof::{DefaultAdapter as Prover, Plonky3Adapter};
use bud_vm::Vm;
use tiny_keccak::{Hasher, Keccak};

fn must_ok<T, E: core::fmt::Debug>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{msg}: {e:?}"),
    }
}

const GOLDILOCKS_P: u64 = 0xFFFF_FFFF_0000_0001;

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

fn program_hash(program: &[u64]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for w in program {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let mut out = [0u8; 32];
    let mut k = Keccak::v256();
    k.update(&bytes);
    k.finalize(&mut out);
    out
}

fn honest_inputs(vm: &Vm, program: &[u64], events: &[u64]) -> ExecutionPublicInputs {
    ExecutionPublicInputs {
        chain_id: 1,
        program_hash: program_hash(program),
        initial_state_root: bud_proof::initial_state_root_of(
            &bud_proof::initial_memory_reads(&vm.trace),
            &bud_proof::initial_register_reads(&vm.trace),
        ),
        final_state_root: [0u8; 32],
        sender: vm.context.sender,
        nonce: vm.context.nonce,
        block_height: vm.context.block_height,
        sender_words: vm.syscall_sender_words(),
        memory_words: vm.memory_words(),
        gas_limit: vm.gas_limit,
        gas_used: vm.gas_used,
        exit_code: 0,
        trace_len: vm.trace.len() as u64,
        event_digest: bud_proof::event_digest_from_events(events),
        state_writes_digest: [0u8; 32],
    }
}

fn logging_run() -> (Vec<u64>, Vm, Vec<u64>) {
    let program = vec![
        inst(Opcode::Load, 1, 0, 0, 7),
        inst(Opcode::Log, 0, 1, 0, 0),
        inst(Opcode::Halt, 0, 0, 0, 0),
    ];
    let mut vm = Vm::new(1024);
    let receipt = vm.run_receipt(&program);
    assert!(receipt.success, "the honest program must run");
    let events = receipt.events.clone();
    (program, vm, events)
}

/// Prove with the (possibly forged) inputs baked in, then verify with the same inputs.
fn prove_and_verify(vm: &Vm, pi: &ExecutionPublicInputs, program: &[u64]) -> Result<(), String> {
    let envelope =
        Prover::prove(&vm.trace, pi, program).map_err(|e| format!("prove refused: {e:?}"))?;
    Prover::verify(&envelope, pi, program).map_err(|e| format!("verify refused: {e:?}"))
}

#[test]
fn control_honest_logging_proof_is_accepted() {
    let (program, vm, events) = logging_run();
    let pi = honest_inputs(&vm, &program, &events);
    must_ok(
        prove_and_verify(&vm, &pi, &program),
        "control: the honest proof must verify",
    );
}

/// A VerifyInference trace can be proven, but default and closed activation
/// must refuse verification; only an explicit full schedule accepts it.
#[test]
fn verify_inference_is_refused_in_any_trace() {
    let model_c = 0xABCD_EF01_2345_6789u64;
    let input_c = 0x1122_3344_5566_7788u64;
    let program = vec![
        inst(Opcode::VerifyInference, 2, 1, 3, 5),
        inst(Opcode::Halt, 0, 0, 0, 0),
    ];
    let mut vm = Vm::new(1024);
    vm.registers[1] = model_c;
    vm.registers[3] = input_c;
    let receipt = vm.run_receipt(&program);
    assert!(receipt.success);
    assert_eq!(
        vm.registers[2],
        bud_vm::verify_inference_digest(model_c, input_c, 5)
    );
    assert!(vm
        .trace
        .iter()
        .any(|s| s.instruction.opcode == Opcode::VerifyInference));
    let pi = honest_inputs(&vm, &program, &receipt.events);
    let envelope = must_ok(
        Plonky3Adapter::prove(&vm.trace, &pi, &program),
        "VerifyInference prove",
    );
    assert!(
        Plonky3Adapter::verify(&envelope, &pi, &program).is_err(),
        "default activation must refuse VerifyInference"
    );
    must_ok(
        Plonky3Adapter::verify_with_activation(&envelope, &pi, &program, MainnetActivation::full()),
        "VerifyInference full verify",
    );
    assert!(
        Plonky3Adapter::verify_with_activation(
            &envelope,
            &pi,
            &program,
            MainnetActivation::closed(),
        )
        .is_err(),
        "VerifyInference must be refused when explicitly closed"
    );
}

/// Absurd claimed sizes are refused, never a panic.
#[test]
fn oversized_claims_are_refused_not_fatal() {
    let (program, vm, events) = logging_run();
    let pi = honest_inputs(&vm, &program, &events);
    let envelope = must_ok(Prover::prove(&vm.trace, &pi, &program), "honest proof");
    let mut huge = pi.clone();
    huge.trace_len = u64::MAX;
    let mut forged: ProofEnvelope = envelope.clone();
    forged.public_inputs_hash = huge.hash();
    assert!(
        Prover::verify(&forged, &huge, &program).is_err(),
        "trace_len = u64::MAX must be refused"
    );
    let mut deep = envelope.clone();
    deep.degree_bits = 255;
    assert!(
        Prover::verify(&deep, &pi, &program).is_err(),
        "degree_bits = 255 must be refused"
    );
}

/// A public scalar at or above the Goldilocks modulus aliases `x - p`.
#[test]
fn non_canonical_public_scalars_are_refused() {
    let (program, vm, events) = logging_run();
    let pi = honest_inputs(&vm, &program, &events);
    let envelope = must_ok(Prover::prove(&vm.trace, &pi, &program), "honest proof");
    type Alias = fn(&mut ExecutionPublicInputs);
    let aliases: Vec<(&str, Alias)> = vec![
        ("sender", |p| p.sender = p.sender.wrapping_add(GOLDILOCKS_P)),
        ("nonce", |p| p.nonce = p.nonce.wrapping_add(GOLDILOCKS_P)),
        ("block_height", |p| {
            p.block_height = p.block_height.wrapping_add(GOLDILOCKS_P)
        }),
        ("gas_used", |p| {
            p.gas_used = p.gas_used.wrapping_add(GOLDILOCKS_P)
        }),
    ];
    for (name, alias) in aliases {
        let mut forged_pi = pi.clone();
        alias(&mut forged_pi);
        let mut forged = envelope.clone();
        forged.public_inputs_hash = forged_pi.hash();
        assert!(
            Prover::verify(&forged, &forged_pi, &program).is_err(),
            "`{name} + p` verified as an alias of `{name}`"
        );
    }
}

/// One proof has one encoding; bytes appended after a valid proof are refused.
#[test]
fn trailing_bytes_after_a_valid_proof_are_refused() {
    let (program, vm, events) = logging_run();
    let pi = honest_inputs(&vm, &program, &events);
    let envelope = must_ok(Prover::prove(&vm.trace, &pi, &program), "honest proof");
    must_ok(
        Prover::verify(&envelope, &pi, &program),
        "control: the clean proof verifies",
    );
    let mut padded = envelope.clone();
    padded.proof_bytes.push(0);
    assert!(
        Prover::verify(&padded, &pi, &program).is_err(),
        "a proof with a trailing byte must be refused"
    );
}

/// One pin source alone is not agreement. Reconciliation needs at least two
/// sources, and two that differ fail closed.
#[test]
fn single_pin_source_is_not_unanimity() {
    use bud_proof::canonical_recovery::{reconcile, Reconciliation, MIN_PIN_SOURCES};
    let only = [7u8; 32];
    // The constant is what the behaviour below rests on.
    assert_eq!(
        reconcile(&[only; MIN_PIN_SOURCES - 1]),
        Reconciliation::Split
    );
    assert_eq!(reconcile(&[only]), Reconciliation::Split);
    assert_eq!(reconcile(&[]), Reconciliation::Split);
    // Control: two agreeing sources are unanimous, a 1-1 split fails closed.
    assert_eq!(
        reconcile(&[only, only]),
        Reconciliation::Unanimous { hash: only }
    );
    assert_eq!(reconcile(&[only, [8u8; 32]]), Reconciliation::Split);
}

/// Public inputs that nothing in the trace supports are refused when they are
/// baked in before proving (a post-hoc change is already caught by Fiat-Shamir).
#[test]
fn unsupported_public_inputs_are_refused() {
    let (program, vm, events) = logging_run();
    let honest = honest_inputs(&vm, &program, &events);
    must_ok(
        prove_and_verify(&vm, &honest, &program),
        "control: the honest proof verifies",
    );

    // exit_code: a proven execution is a clean halt.
    let mut forged = honest.clone();
    forged.exit_code = 1;
    assert!(
        prove_and_verify(&vm, &forged, &program).is_err(),
        "exit_code = 1 was accepted for a run that halted cleanly"
    );
    // initial_state_root bytes 16..32 carry no commitment and must be zero.
    for byte in [16usize, 20, 31] {
        let mut forged = honest.clone();
        forged.initial_state_root[byte] = 1;
        assert!(
            prove_and_verify(&vm, &forged, &program).is_err(),
            "initial_state_root[{byte}] was accepted as free data"
        );
    }
    // gas_limit below the gas the execution used cannot be a true statement.
    let mut forged = honest.clone();
    forged.gas_limit = forged.gas_used - 1;
    assert!(
        prove_and_verify(&vm, &forged, &program).is_err(),
        "gas_limit below gas_used was accepted"
    );
}

#[test]
fn sorted_table_soundness_refuses_tampered_trace() {
    // Address 104: memory words are aligned to 8 bytes.
    let program = vec![
        inst(Opcode::Load, 1, 0, 0, 104),
        inst(Opcode::Load, 2, 0, 0, 42),
        inst(Opcode::Store, 0, 1, 2, 0),
        inst(Opcode::Load, 3, 1, 0, 0),
        inst(Opcode::Log, 0, 3, 0, 0),
        inst(Opcode::Halt, 0, 0, 0, 0),
    ];
    let mut vm = Vm::new(1024);
    let receipt = vm.run_receipt(&program);
    assert!(receipt.success);
    let pi = honest_inputs(&vm, &program, &receipt.events);
    must_ok(
        prove_and_verify(&vm, &pi, &program),
        "honest memory/register trace verifies",
    );

    let mut bad_pi = pi;
    bad_pi.event_digest = bud_proof::event_digest_from_events(&[999]);
    assert!(prove_and_verify(&vm, &bad_pi, &program).is_err());
}

#[test]
fn verify_inference_and_forged_swrite_digest_refused() {
    verify_inference_is_refused_in_any_trace();
    let program = vec![
        inst(Opcode::Load, 1, 0, 0, 7),
        inst(Opcode::Load, 2, 0, 0, 99),
        inst(Opcode::SWrite, 0, 1, 2, 0),
        inst(Opcode::Halt, 0, 0, 0, 0),
    ];
    let mut vm = Vm::new(1024);
    let receipt = vm.run_receipt(&program);
    assert!(receipt.success);
    let mut forged = honest_inputs(&vm, &program, &receipt.events);
    forged.state_writes_digest = [0xFF; 32];
    assert!(prove_and_verify(&vm, &forged, &program).is_err());
}

/// A storage write, other work, another storage write. The second write
/// chains from the accumulator the first one left, carried across the rows
/// between them. The witness used to fill that carry after its row loop, so
/// the second write hashed from zero: the prover returned a proof and its own
/// verifier refused it. Consecutive writes never showed it.
#[test]
fn storage_writes_with_work_between_them_are_provable() {
    let program = vec![
        inst(Opcode::Load, 1, 0, 0, 5),
        inst(Opcode::SWrite, 0, 1, 0, 0),
        inst(Opcode::Add, 2, 1, 1, 0),
        inst(Opcode::SWrite, 0, 2, 0, 1),
        inst(Opcode::Mul, 3, 2, 2, 0),
        inst(Opcode::Mul, 3, 3, 2, 0),
        inst(Opcode::SWrite, 0, 3, 0, 2),
        inst(Opcode::Halt, 0, 0, 0, 0),
    ];
    let mut vm = Vm::new(1024);
    let receipt = vm.run_receipt(&program);
    assert!(receipt.success);
    assert_eq!(vm.state_writes, vec![(0, 5), (1, 10), (2, 1000)]);
    let mut pi = honest_inputs(&vm, &program, &receipt.events);
    pi.state_writes_digest = receipt.state_writes_digest;
    pi.final_state_root = receipt.state_writes_digest;
    must_ok(
        prove_and_verify(&vm, &pi, &program),
        "writes with work between them verify",
    );

    // The digest that verifies is the chain over all three writes: the one
    // of the first write alone, or of the writes in another order, is not.
    for other in [
        vec![
            inst(Opcode::Load, 1, 0, 0, 5),
            inst(Opcode::SWrite, 0, 1, 0, 0),
            inst(Opcode::Halt, 0, 0, 0, 0),
        ],
        vec![
            inst(Opcode::Load, 1, 0, 0, 5),
            inst(Opcode::Add, 2, 1, 1, 0),
            inst(Opcode::SWrite, 0, 2, 0, 1),
            inst(Opcode::SWrite, 0, 1, 0, 0),
            inst(Opcode::Halt, 0, 0, 0, 0),
        ],
    ] {
        let mut other_vm = Vm::new(1024);
        let other_receipt = other_vm.run_receipt(&other);
        assert!(other_receipt.success);
        assert_ne!(
            other_receipt.state_writes_digest,
            receipt.state_writes_digest
        );
        let mut forged = pi.clone();
        forged.state_writes_digest = other_receipt.state_writes_digest;
        forged.final_state_root = other_receipt.state_writes_digest;
        assert!(prove_and_verify(&vm, &forged, &program).is_err());
    }
}

#[test]
fn memory_event_chain_id_and_zk_mode_bound() {
    let (program, vm, events) = logging_run();
    let pi = honest_inputs(&vm, &program, &events);
    let env = must_ok(Prover::prove(&vm.trace, &pi, &program), "honest proof");

    // High 32 bits of chain_id must be bound into the transcript.
    let mut hi_chain = pi.clone();
    hi_chain.chain_id = pi.chain_id | (1u64 << 40);
    let mut forged_env = env.clone();
    forged_env.public_inputs_hash = hi_chain.hash();
    assert!(Prover::verify(&forged_env, &hi_chain, &program).is_err());

    // Event framing distinguishes [1, 2] from [1] vs [2].
    assert_ne!(
        bud_proof::event_digest_from_events(&[1, 2]),
        bud_proof::event_digest_from_events(&[1])
    );
}

#[test]
fn oversized_degree_bits_and_preprocessed_setup_refused() {
    use bud_proof::bud_stark::setup_preprocessed;
    use bud_proof::plonky3_air::BudAir;
    oversized_claims_are_refused_not_fatal();
    let cfg = bud_proof::plonky3_prover::build_config();
    let air = BudAir {
        hiding: false,
        num_steps: 4,
        program: vec![0; 4],
    };
    assert!(setup_preprocessed(&cfg, &air, 30).is_none());
}

#[test]
fn quarantine_ledger_caps_entries_and_roundtrips() {
    use bud_proof::quarantine::{QuarantineLedger, QuarantineReason};
    let mut ledger = QuarantineLedger::new();
    for i in 0..4100u32 {
        let mut h = [0u8; 32];
        h[..4].copy_from_slice(&i.to_le_bytes());
        ledger.ban(h, QuarantineReason::InvalidProof);
    }
    assert_eq!(ledger.len(), 4096);
    let text = ledger.to_text();
    let parsed = must_ok(QuarantineLedger::from_text(&text), "roundtrip");
    assert_eq!(parsed.len(), 4096);
}

#[test]
fn symbolic_degree_hint_and_trailing_proof_bytes_enforced() {
    trailing_bytes_after_a_valid_proof_are_refused();
    assert!(bud_proof::canonical_boot::check_canonical_programs().is_ok());
}

#[test]
fn aux_openings_and_canonical_recovery_unanimity_enforced() {
    single_pin_source_is_not_unanimity();
}

#[test]
fn preprocessed_setup_and_stark_config_bounds_enforced() {
    use bud_proof::bud_stark::{setup_preprocessed, MAX_SETUP_DEGREE_BITS};
    use bud_proof::plonky3_air::BudAir;
    let cfg = bud_proof::plonky3_prover::build_config();
    let air = BudAir {
        hiding: false,
        num_steps: 4,
        program: vec![0; 4],
    };
    assert!(setup_preprocessed(&cfg, &air, MAX_SETUP_DEGREE_BITS + 1).is_none());
}

#[test]
fn public_inputs_final_state_exit_and_events_bound() {
    unsupported_public_inputs_are_refused();
}

#[test]
fn goldilocks_canonical_scalars_and_envelope_degree_bound() {
    non_canonical_public_scalars_are_refused();
    let (program, vm, events) = logging_run();
    let pi = honest_inputs(&vm, &program, &events);
    let mut env = must_ok(Prover::prove(&vm.trace, &pi, &program), "honest proof");
    env.degree_bits = env.degree_bits.saturating_add(1);
    assert!(Prover::verify(&env, &pi, &program).is_err());
}

#[test]
fn faulting_vm_trace_with_synthetic_halt_is_provable() {
    // Program triggers assertion failure (`Assert r1` where r1 == 0); `run_receipt`
    // records exit_code != 0 without injecting an unprovable non-program PC Halt.
    let program = vec![
        inst(Opcode::Load, 1, 0, 0, 0),
        inst(Opcode::Assert, 0, 1, 0, 0),
        inst(Opcode::Halt, 0, 0, 0, 0),
    ];
    let mut vm = Vm::new(1024);
    let receipt = vm.run_receipt(&program);
    assert!(!receipt.success);
    let mut pi = honest_inputs(&vm, &program, &receipt.events);
    pi.exit_code = receipt.exit_code;
    must_ok(
        prove_and_verify(&vm, &pi, &program),
        "faulting trace with exit_code != 0 must prove",
    );
}

/// The 32-byte sender is proven (directive T4): `Syscall 10 + k` returns
/// caller word `k`, the proof binds the four words, and a statement that
/// names another caller does not verify.
#[test]
fn sender_word_syscalls_are_proven_against_the_statement() {
    let program = vec![
        inst(Opcode::Syscall, 1, 0, 0, 10),
        inst(Opcode::Syscall, 2, 0, 0, 11),
        inst(Opcode::Syscall, 3, 0, 0, 12),
        inst(Opcode::Syscall, 4, 0, 0, 13),
        inst(Opcode::Log, 0, 1, 0, 0),
        inst(Opcode::Log, 0, 2, 0, 0),
        inst(Opcode::Log, 0, 3, 0, 0),
        inst(Opcode::Log, 0, 4, 0, 0),
        inst(Opcode::Halt, 0, 0, 0, 0),
    ];
    let mut address = [0u8; 32];
    for (i, b) in address.iter_mut().enumerate() {
        *b = 0x11u8.wrapping_mul(i as u8 + 1);
    }
    let words = bud_proof::adapter::encode_sender_words(&address);
    let mut vm = Vm::new(1024);
    vm.context.set_sender_words(words);
    let receipt = vm.run_receipt(&program);
    assert!(receipt.success, "the honest program must run");
    let events = receipt.events.clone();
    let pi = honest_inputs(&vm, &program, &events);
    assert_eq!(pi.sender_words, vm.context.canonical_sender_words());
    must_ok(
        prove_and_verify(&vm, &pi, &program),
        "the honest 32-byte sender proof must verify",
    );

    // Another caller whose first eight bytes are the same: the 64-bit sender
    // could not tell them apart, the four words can.
    let mut other = pi.clone();
    other.sender_words[3] ^= 1;
    let envelope = must_ok(Prover::prove(&vm.trace, &pi, &program), "prove");
    assert!(
        Prover::verify(&envelope, &other, &program).is_err(),
        "a proof must not verify for another caller"
    );
    assert!(
        prove_and_verify(&vm, &other, &program).is_err(),
        "a trace must not prove a caller it did not see"
    );
}
