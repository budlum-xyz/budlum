//! The acceptance tests of `docs/pq/RECURSION_PLAN.md`.

use bud_isa::{Instruction, MainnetActivation, Opcode};
use bud_vm::Vm;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};

use crate::chips::fib::{build_fibonacci_trace, FibonacciAir};

use super::builder::{Builder, Lane};
use super::config::{EF, F};
use super::*;

type Digest4 = [super::builder::Wire; DIGEST];
use crate::adapter::ExecutionPublicInputs;

pub(crate) fn execution(a: i32, b: i32) -> (Vec<u64>, Vm, ExecutionPublicInputs) {
    let enc = |opcode, rd, rs1, rs2, imm| {
        Instruction {
            opcode,
            rd,
            rs1,
            rs2,
            imm,
        }
        .encode()
    };
    let program = vec![
        enc(Opcode::Load, 1, 0, 0, a),
        enc(Opcode::Load, 2, 0, 0, b),
        enc(Opcode::Add, 3, 1, 2, 0),
        enc(Opcode::Halt, 0, 0, 0, 0),
    ];
    let mut vm = Vm::new(512);
    assert!(vm.run_receipt(&program).success);
    let inputs = ExecutionPublicInputs {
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
    (program, vm, inputs)
}

fn child(a: i32, b: i32, hiding: bool) -> (Child, usize) {
    let (program, vm, inputs) = execution(a, b);
    let child = prove_vm_child(&vm.trace, &inputs, &program, hiding, None).expect("child proves");
    let (statement, log_rows) =
        vm_statement(&inputs, &program, MainnetActivation::default(), hiding).expect("statement");
    assert_eq!(statement, child.statement);
    (child, log_rows)
}

/// The wire arithmetic is the challenge field's: `X^3 = X + 1`.
#[test]
fn the_multiplication_formula_is_the_field() {
    let element = |s: u64| {
        EF::from_basis_coefficients_fn(|i| {
            F::from_u64(s.wrapping_mul(0x9E37_79B9_7F4A_7C15 + i as u64))
        })
    };
    for seed in 1..50 {
        let (x, y) = (element(seed), element(seed + 1000));
        let limbs = |v: EF| -> [F; 3] {
            let c: &[F] = v.as_basis_coefficients_slice();
            [c[0], c[1], c[2]]
        };
        let (a, b) = (limbs(x), limbs(y));
        let (x3, x4) = (a[1] * b[2] + a[2] * b[1], a[2] * b[2]);
        assert_eq!(
            limbs(x * y),
            [
                a[0] * b[0] + x3,
                a[0] * b[1] + a[1] * b[0] + x3 + x4,
                a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + x4
            ]
        );
    }
}

/// A small circuit through every row kind.
fn small_circuit(values: [u64; 9]) -> (Circuit, [F; DIGEST]) {
    let mut b = Builder::new();
    let wires: Vec<_> = values
        .iter()
        .map(|v| b.base_witness(F::from_u64(*v)))
        .collect();
    let alpha = b.constant(EF::from_basis_coefficients_fn(|i| F::from_usize(i + 3)));
    let lanes: Vec<Lane> = wires.iter().map(|w| Lane::Wire(*w)).collect();
    let (_, sum) = b.leaf(&lanes, Some(alpha));
    let bits = b.bits(wires[0]);
    let top = b.path(&bits[..2], &[[F::ONE; 4], [F::TWO; 4]]);
    let digest: Digest4 = core::array::from_fn(|i| b.out(top, i));
    let expected = wires
        .iter()
        .rev()
        .fold(b.zero, |acc, w| b.mul_add(acc, alpha, *w));
    b.assert_eq(sum.expect("a folded leaf"), expected);
    let digest = b.hash_wires(&digest);
    let public = digest.map(|w| b.base_value(w));
    assert!(b.satisfied());
    (b.finish(digest).expect("laid out"), public)
}

/// The small circuit, proven and verified. `break_it`
/// may corrupt the main trace after the circuit is laid out.
fn small(break_it: impl FnOnce(&mut Vec<F>)) -> bool {
    let (mut circuit, public) = small_circuit([5, 1, 2, 3, 4, 5, 6, 7, 8]);
    let (template, _) = small_circuit([0; 9]);
    assert_eq!(circuit.preprocessed, template.preprocessed);
    let level = Level::new(template).expect("setup");
    break_it(&mut circuit.main.values);
    let proof = level.prove(circuit, &public).expect("the prover runs");
    verify_with_preprocessed(
        &recursion_config(RECURSION_AUX_WIDTH),
        &RecursionAir::default(),
        &proof,
        &public,
        Some(&level.key.vk),
    )
    .is_ok()
}

#[test]
fn a_small_circuit_verifies() {
    assert!(small(|_| {}));
}

/// Each corruption breaks one kind of constraint: a state lane, a port of an
/// arithmetic slot, the side of a Merkle step.
///
/// In a debug build the prover itself refuses a broken trace by panicking.
#[test]
#[cfg(not(debug_assertions))]
fn a_corrupted_trace_is_refused() {
    let width = super::air::MAIN_WIDTH;
    for column in [0, super::air::BIT, super::air::POW, super::air::ALU] {
        assert!(
            !small(move |main| main[3 * width + column] += F::ONE),
            "column {column}"
        );
    }
}

/// The bus names every value a second operation reads; the constraints name
/// the rest. What stays with the prover is a slot port nobody else reads and
/// the fold and path cells of a row that does neither.
#[test]
fn no_cell_a_circuit_reads_is_the_provers_to_choose() {
    use super::air::{
        ACC, ALU, BIT, FOLD_A, MAIN_WIDTH, PORT_ACC, PORT_ALU, P_F_FOLD, P_F_PATH, P_PORTS,
    };
    let (circuit, public) = small_circuit([5, 1, 2, 3, 4, 5, 6, 7, 8]);
    let height = circuit.main.values.len() / MAIN_WIDTH;
    let fixed = Arc::new(circuit.preprocessed);
    let air = RecursionAir::with_circuit(Arc::clone(&fixed));
    let buses = |main: &RowMajorMatrix<F>, random: &[EF]| aux_trace(main, &fixed, random).values;
    let free =
        crate::free_cells::free_cells_of(&air, &circuit.main, &public, 0..height, Some(&buses));
    let set = |row: usize, column: usize| fixed.values[row * PRE_WIDTH + column] != F::ZERO;
    let read = |row: usize, port: usize| set(row, P_PORTS + 2 * port + 1);
    let asked = |row: usize, flag: usize| row > 0 && set(row - 1, flag);
    for (row, column) in free {
        let may_be_free = match column {
            BIT => !asked(row, P_F_PATH),
            c if (FOLD_A..ACC).contains(&c) => !asked(row, P_F_FOLD),
            c if (ACC..ALU).contains(&c) => !asked(row, P_F_FOLD) && !read(row, PORT_ACC),
            c if c >= ALU => !read(row, PORT_ALU + (c - ALU) / 3),
            _ => false,
        };
        assert!(may_be_free, "row {row} column {column}");
    }
}

#[test]
fn the_circuit_does_not_depend_on_the_witness() {
    let (child, log_rows) = child(11, 22, false);
    let shape = vm_child_shape(log_rows, false);
    let children = [child];
    let real = leaf_circuit(&shape, 1, Some(&children)).expect("real");
    let empty = leaf_circuit(&shape, 1, None).expect("empty");
    assert!(real.satisfied);
    assert!(!empty.satisfied);
    assert_eq!(real.preprocessed, empty.preprocessed);
}

/// The circuit accepts a real child and refuses it after any single change.
fn every_part_is_checked(hiding: bool) {
    use p3_maybe_rayon::prelude::*;
    let (child, log_rows) = child(11, 22, hiding);
    let shape = vm_child_shape(log_rows, hiding);
    let satisfied = |child: Child| {
        leaf_circuit(&shape, 1, Some(&[child]))
            .map(|c| c.satisfied)
            .unwrap_or(false)
    };
    assert!(satisfied(child.clone()));
    let parts = child.proof.tamper_points();
    let accepted: Vec<usize> = (0..parts)
        .into_par_iter()
        .filter(|part| {
            let mut tampered = child.clone();
            tampered.proof.tamper(*part);
            satisfied(tampered)
        })
        .collect();
    assert_eq!(accepted, Vec::<usize>::new(), "of {parts} changes");
    let mut statement = child.clone();
    statement.statement.public_values[0] += F::ONE;
    assert!(!satisfied(statement), "public value");
    let mut program = child;
    program.statement.preprocessed[0] += F::ONE;
    assert!(!satisfied(program), "program");
}

#[test]
fn the_circuit_checks_every_part_of_an_open_child() {
    every_part_is_checked(false);
}

#[test]
fn the_circuit_checks_every_part_of_a_hiding_child() {
    every_part_is_checked(true);
}

/// R-6: `verify(parent)` implies the child statement, for both classes.
fn a_parent_over_one_child(hiding: bool) {
    let (child, log_rows) = child(11, 22, hiding);
    let tree = Tree::new(vm_child_shape(log_rows, hiding), 1, 1).expect("tree");
    let started = std::time::Instant::now();
    let envelope = tree.prove(std::slice::from_ref(&child)).expect("proves");
    let proving = started.elapsed();
    let verifier = tree.verifier();
    let started = std::time::Instant::now();
    verifier
        .verify(&envelope, std::slice::from_ref(&child.statement))
        .expect("verifies");
    println!(
        "hiding {hiding}: {:?}, {} bytes, proved in {proving:?}, verified in {:?}",
        tree.sizes(),
        envelope.proof.len(),
        started.elapsed()
    );

    let mut other = child.statement.clone();
    other.public_values[0] += F::ONE;
    assert!(matches!(
        verifier.verify(&envelope, &[other]),
        Err(RecursionError::Proof(_))
    ));

    // R-8: another level, another key, a second encoding.
    let refused = |change: &dyn Fn(&mut RecursionEnvelope)| {
        let mut envelope = envelope.clone();
        change(&mut envelope);
        verifier
            .verify(&envelope, std::slice::from_ref(&child.statement))
            .expect_err("refused")
    };
    assert_eq!(refused(&|e| e.level = 0), RecursionError::Key);
    assert_eq!(refused(&|e| e.level = 2), RecursionError::Key);
    assert_eq!(refused(&|e| e.key[0] ^= 1), RecursionError::Key);
    assert_eq!(refused(&|e| e.proof.push(0)), RecursionError::Encoding);
}

#[test]
fn a_parent_verifies_an_open_child() {
    a_parent_over_one_child(false);
}

#[test]
fn a_parent_verifies_a_hiding_child() {
    a_parent_over_one_child(true);
}

/// A child of eight rows without a preprocessed or auxiliary trace.
fn small_child(seed: u64) -> Child {
    let (trace, public_values) = build_fibonacci_trace(3, seed, seed + 1);
    prove_open_child(
        &FibonacciAir,
        trace,
        None,
        public_values.map(F::from_u64).to_vec(),
    )
    .expect("child proves")
}

/// R-7: a tree over `fan_in^levels` children, and every change of the list.
fn a_tree(fan_in: usize, levels: usize) {
    let shape = ChildShape::new(&FibonacciAir, 3, 0, 0, false);
    let tree = Tree::new(shape, fan_in, levels).expect("tree");
    let children: Vec<Child> = (0..tree.capacity() as u64).map(small_child).collect();
    let statements: Vec<ChildStatement> = children.iter().map(|c| c.statement.clone()).collect();
    let started = std::time::Instant::now();
    let envelope = tree.prove(&children).expect("proves");
    println!(
        "{} children: {:?}, {} bytes, proved in {:?}",
        children.len(),
        tree.sizes(),
        envelope.proof.len(),
        started.elapsed()
    );
    let verifier = tree.verifier();
    verifier.verify(&envelope, &statements).expect("verifies");

    let refused = |statements: Vec<ChildStatement>| {
        verifier
            .verify(&envelope, &statements)
            .expect_err("refused")
    };
    let mut swapped = statements.clone();
    swapped.swap(0, fan_in);
    assert!(matches!(refused(swapped), RecursionError::Proof(_)));
    let mut duplicated = statements.clone();
    duplicated[1] = duplicated[0].clone();
    assert!(matches!(refused(duplicated), RecursionError::Proof(_)));
    let mut dropped = statements;
    dropped.pop();
    assert!(matches!(refused(dropped), RecursionError::Size(_)));

    // One invalid child, or one invalid leaf proof, fails the tree.
    let mut invalid = children[..fan_in].to_vec();
    invalid[fan_in - 1].proof.tamper(0);
    assert!(matches!(
        tree.prove_leaf(&invalid),
        Err(RecursionError::Child(_))
    ));
    let leaf = tree.prove_leaf(&children[..fan_in]).expect("a leaf");
    let mut group = vec![leaf; fan_in];
    group[0].statement[0] ^= 1;
    assert!(matches!(
        tree.prove_node(&group),
        Err(RecursionError::Child(_))
    ));
    // A leaf proof is not a root, and a root is not a leaf.
    assert_eq!(
        verifier
            .verify(
                &group[1].envelope,
                &children
                    .iter()
                    .map(|c| c.statement.clone())
                    .collect::<Vec<_>>()
            )
            .expect_err("refused"),
        RecursionError::Key
    );
}

#[test]
fn a_tree_verifies_and_binds_the_list_of_children() {
    a_tree(2, 2);
}

/// Two executions under one batch: another order, another list and a false
/// statement are refused.
#[test]
fn a_batch_binds_every_execution() {
    let activation = MainnetActivation::default();
    let runs = [execution(1, 2), execution(3, 4)];
    let list: Vec<_> = runs
        .iter()
        .map(|(program, vm, public_inputs)| Execution {
            trace: &vm.trace,
            public_inputs,
            program,
        })
        .collect();
    let proof = prove_batch(&list, activation).expect("the batch proves");
    let statement = |at: usize| ExecutionStatement {
        public_inputs: &runs[at].2,
        program: &runs[at].0,
    };
    let verify = |list: &[ExecutionStatement<'_>]| verify_batch(list, activation, &proof);
    verify(&[statement(0), statement(1)]).expect("the batch verifies");
    assert!(verify(&[statement(1), statement(0)]).is_err());
    assert!(verify(&[statement(0)]).is_err());
    assert!(verify(&[]).is_err());
    let mut lie = runs[1].2.clone();
    lie.gas_used += 1;
    let lie = ExecutionStatement {
        public_inputs: &lie,
        program: &runs[1].0,
    };
    assert!(verify(&[statement(0), lie]).is_err());
}

#[test]
fn an_empty_batch_has_no_roots() {
    let activation = MainnetActivation::default();
    let proof = prove_batch(&[], activation).expect("nothing to prove");
    assert!(proof.roots.is_empty());
    verify_batch(&[], activation, &proof).expect("nothing to verify");
}
