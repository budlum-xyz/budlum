//! Every cell of an honest trace, changed one at a time.
//!
//! A cell no constraint reads is a cell the prover chooses. That is fine for
//! padding and for witnesses of an operation the row does not perform, and it
//! is a forgery anywhere else. The tests that forge one named cell cover the
//! holes somebody thought of; this one asks the question of all of them and
//! holds the answer against a list. One cell at a time: a forgery that has to
//! change several cells together is what the named tests are for.

use bud_isa::{Instruction, Opcode};
use bud_vm::{FaultKind, Vm};
use p3_air::{Air, BaseAir, RowWindow};
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::ViewPair;
use p3_matrix::Matrix;

use crate::adapter::{initial_state_root_of, ExecutionPublicInputs};
use crate::bud_stark::{StarkGenericConfig, VerifierConstraintFolder};
use crate::plonky3_air::*;
use crate::plonky3_prover::{
    aux_trace_generator, initial_memory_reads, initial_register_reads, to_public_values,
    trace_matrix, ChipStarkConfig,
};

type Challenge = <ChipStarkConfig as StarkGenericConfig>::Challenge;

/// A chain no other test proves for, so no constant of theirs can match.
const CHAIN: u64 = 0xF4EE;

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

struct Honest {
    air: BudAir,
    main: RowMajorMatrix<Goldilocks>,
    wide: Vec<Challenge>,
    fixed: Vec<Challenge>,
    public: Vec<Goldilocks>,
    cpu_rows: usize,
    opcodes: Vec<Opcode>,
    fault: Option<FaultKind>,
    random: [Challenge; 3],
    alpha: Challenge,
}

fn lift(values: &[Goldilocks]) -> Vec<Challenge> {
    values.iter().copied().map(Challenge::from).collect()
}

impl Honest {
    fn of(program: Vec<u64>, setup: impl FnOnce(&mut Vm)) -> Self {
        let mut vm = Vm::new(4096);
        setup(&mut vm);
        let receipt = vm.run_receipt(&program);
        let public = ExecutionPublicInputs {
            chain_id: CHAIN,
            program_hash: [0u8; 32],
            initial_state_root: initial_state_root_of(
                &initial_memory_reads(&vm.trace),
                &initial_register_reads(&vm.trace),
            ),
            final_state_root: receipt.state_writes_digest,
            sender: vm.context.sender,
            nonce: vm.context.nonce,
            block_height: vm.context.block_height,
            sender_words: vm.syscall_sender_words(),
            memory_words: vm.memory_words(),
            gas_limit: vm.gas_limit,
            gas_used: vm.gas_used,
            exit_code: u32::from(!receipt.success).into(),
            trace_len: vm.trace.len() as u64,
            event_digest: receipt.event_digest,
            state_writes_digest: receipt.state_writes_digest,
        };
        let (main, cpu_rows) = trace_matrix(&vm.trace, &program, &public).expect("bounded trace");
        let air = BudAir {
            hiding: false,
            num_steps: vm.trace.len(),
            program,
        };
        let fixed = BaseAir::<Goldilocks>::preprocessed_trace(&air).expect("bounded steps");
        assert_eq!(fixed.height(), main.height());
        let small = Challenge::from_u64;
        Self {
            wide: lift(&main.values),
            fixed: lift(&fixed.values),
            public: to_public_values(&public),
            cpu_rows,
            opcodes: vm
                .trace
                .iter()
                .map(|step| step.instruction.opcode)
                .collect(),
            fault: vm.trace.last().and_then(|step| step.fault),
            random: challenges(),
            alpha: small(0x2545_f491_4f6c_dd1d).exp_u64(54_321),
            air,
            main,
        }
    }

    fn aux(&self) -> Vec<Challenge> {
        let build = aux_trace_generator::<Challenge>(
            self.main.clone(),
            self.cpu_rows,
            self.air.program.clone(),
        );
        lift(&build(&self.random).values)
    }

    /// Whether every constraint holds at `row`.
    fn holds(&self, aux: &[Challenge], row: usize) -> bool {
        let rows = self.main.height();
        let next = (row + 1) % rows;
        let width = aux.len() / rows;
        let at = |values: &[Challenge], width: usize, row: usize| {
            values[row * width..(row + 1) * width].to_vec()
        };
        let (main_a, main_b) = (
            at(&self.wide, TRACE_WIDTH, row),
            at(&self.wide, TRACE_WIDTH, next),
        );
        let (aux_a, aux_b) = (at(aux, width, row), at(aux, width, next));
        let fixed_a = at(&self.fixed, PREPROCESSED_WIDTH, row);
        let fixed_b = at(&self.fixed, PREPROCESSED_WIDTH, next);
        let flag = |on: bool| if on { Challenge::ONE } else { Challenge::ZERO };
        let mut folder = VerifierConstraintFolder::<ChipStarkConfig> {
            main: ViewPair::new(
                RowMajorMatrixView::new_row(&main_a),
                RowMajorMatrixView::new_row(&main_b),
            ),
            aux: ViewPair::new(
                RowMajorMatrixView::new_row(&aux_a),
                RowMajorMatrixView::new_row(&aux_b),
            ),
            preprocessed: ViewPair::new(
                RowMajorMatrixView::new_row(&fixed_a),
                RowMajorMatrixView::new_row(&fixed_b),
            ),
            preprocessed_window: RowWindow::from_two_rows(&fixed_a, &fixed_b),
            random: &self.random,
            public_values: &self.public,
            is_first_row: flag(row == 0),
            is_last_row: flag(row + 1 == rows),
            is_transition: flag(row + 1 != rows),
            alpha: self.alpha,
            accumulator: Challenge::ZERO,
        };
        self.air.eval(&mut folder);
        folder.accumulator == Challenge::ZERO
    }

    /// Whether the trace still satisfies the AIR with `value` in one cell and
    /// the buses rebuilt over it.
    fn survives(&mut self, row: usize, column: usize, value: Goldilocks) -> bool {
        let rows = self.main.height();
        let cell = row * TRACE_WIDTH + column;
        let honest = self.main.values[cell];
        self.main.values[cell] = value;
        self.wide[cell] = value.into();
        let aux = self.aux();
        let holds = self.holds(&aux, row)
            && self.holds(&aux, (row + rows - 1) % rows)
            && self.holds(&aux, rows - 1);
        self.main.values[cell] = honest;
        self.wide[cell] = honest.into();
        holds
    }

    fn cell(&self, row: usize, column: usize) -> Goldilocks {
        self.main.values[row * TRACE_WIDTH + column]
    }

    /// Whether the table of this module lets the prover choose this cell.
    fn may_be_free(&self, row: usize, column: usize) -> bool {
        use Opcode as O;
        let set = |flag: usize| self.cell(row, flag) == Goldilocks::ONE;
        let next_set = |flag: usize| self.cell(row + 1, flag) == Goldilocks::ONE;
        let op = self.opcodes[row];
        let is = |ops: &[Opcode]| ops.contains(&op);
        let last = row + 1 == self.cpu_rows;
        let fault = self.fault.filter(|_| last);
        let expands = set(COL_VM_MERKLE_IS_EXPAND);
        let block = |base: usize, len: usize| (base..base + len).contains(&column);
        match column {
            // Fetch and operands: an expansion row fetches nothing, a halt
            // uses no operand, and not every opcode has a result.
            COL_RS2_IDX | COL_RAW_INST | COL_INST_COST => expands,
            COL_RS1_VAL | COL_RS2_VAL => expands || is(&[O::Halt]),
            COL_RD_VAL_NEW | COL_RD_IDX_INV => {
                let silent = [
                    O::Halt,
                    O::Jmp,
                    O::Jnz,
                    O::Call,
                    O::Ret,
                    O::Store,
                    O::Push,
                    O::Assert,
                    O::Log,
                    O::SWrite,
                    O::HashInit,
                    O::HashAbsorb,
                ];
                expands || is(&silent)
            }
            // Bound to the public values on the first or the last row.
            COL_GAS_LIMIT | COL_CHAIN_ID => row != 0,
            _ if block(COL_FINAL_ROOT_0, 8) => !last,
            // Witnesses of one operation, on the rows of the others. A Merkle
            // expansion row uses some of the same columns.
            COL_JNZ_COND => !is(&[O::Jnz]),
            COL_DIV_INV | COL_DIV_ZERO => !is(&[O::Div]) && !expands,
            COL_INV_ZERO => !is(&[O::Inv, O::Not]) && !expands,
            COL_EQ_DIFF_INV => !is(&[O::Eq, O::Neq]),
            COL_ASSERT_INV => !is(&[O::Assert]) || fault.is_some(),
            _ if (COL_CMP_RS1_BASE..=COL_CMP_LT_RAW).contains(&column) => {
                let eq = column >= COL_CMP_EQ_BASE;
                !is(&[O::Lt, O::Gt, O::Lte, O::Gte]) && (eq || !is(&[O::And]))
            }
            _ if (COL_POSEIDON_STATE_BASE..COL_POSEIDON_END).contains(&column) => {
                let hashes = [
                    O::Poseidon,
                    O::Log,
                    O::SWrite,
                    O::PrivacyCommit,
                    O::NullifierCheck,
                    O::HashAbsorb,
                ];
                // Syscall 6 logs two events, the others log nothing.
                let marker = is(&[O::Syscall]) && self.cell(row, COL_IMM) == Goldilocks::new(6);
                !is(&hashes) && !marker && !set(COL_MERKLE_HASH) && !set(COL_IMG_ACTIVE)
            }
            _ if block(COL_STACK_PTR_BITS_BASE, STACK_PTR_BITS) => !is(&[O::Push, O::Call]),
            _ if block(COL_SYSCALL_SENDER_INV_BASE, 4) => !is(&[O::Syscall]),
            // The register table: its rows, and the order of neighbours.
            COL_REG_CLK | COL_REG_IDX | COL_REG_VAL | COL_REG_IS_WRITE | COL_REG_SUB_CLK => {
                !set(COL_REG_ACTIVE)
            }
            COL_REG_SAME => !next_set(COL_REG_ACTIVE),
            _ if block(COL_REG_ORD_BITS_BASE, REG_ORD_BITS) => !next_set(COL_REG_ACTIVE),
            // The memory table, likewise.
            COL_MEM_CLK | COL_MEM_VAL | COL_MEM_IS_WRITE | COL_MEM_TID => !set(COL_MEM_ACTIVE),
            COL_MEM_SAME | COL_MEM_TOP_SAME => !next_set(COL_MEM_ACTIVE),
            _ if block(COL_MEM_ORD_BITS_BASE, MEM_ORD_BITS) => !next_set(COL_MEM_ACTIVE),
            _ if block(COL_MEM_BOUND_BITS_BASE, MEM_BOUND_BITS) => {
                self.cell(row, COL_MEM_TID) != Goldilocks::ONE || !set(COL_MEM_ACTIVE)
            }
            // The image rows.
            COL_IMG_KEY | COL_IMG_VAL | COL_IMG_KIND => !set(COL_IMG_ACTIVE),
            // The Merkle walk.
            COL_VM_MERKLE_KEY
            | COL_VM_MERKLE_BIT
            | COL_VM_MERKLE_SIBLING
            | COL_VM_MERKLE_ROUND
            | COL_MERKLE_RESULT
            | COL_MERKLE_KEY_REM => !expands,
            _ if block(COL_MERKLE_CUR, 4) => !expands,
            // A word of the buffer nobody wrote yet, on the first row.
            _ if block(COL_MERKLE_BUF, 4) => !expands || row == 1,
            COL_MERKLE_EQ | COL_MERKLE_ACC => !set(COL_MERKLE_ROOTG),
            // The witness of a fault, by its kind.
            _ if block(COL_FAULT_ADDR_BITS_BASE, FAULT_ADDR_BITS)
                || column == COL_FAULT_ADDR_HI_INV =>
            {
                !matches!(
                    fault,
                    Some(
                        FaultKind::MemoryMisaligned
                            | FaultKind::MemoryHigh
                            | FaultKind::MemoryOutOfBounds
                    )
                )
            }
            _ if block(COL_FAULT_RANGE_BITS_BASE, FAULT_RANGE_BITS) => !matches!(
                fault,
                Some(FaultKind::OutOfGas | FaultKind::MemoryOutOfBounds)
            ),
            // Inverse witnesses. Each proves that a difference is not zero
            // and says nothing when it is: the flag beside it is what binds.
            COL_REG_INIT_INV | COL_JNZ_COND_INV | COL_STORAGE_SLOT_INV | COL_MERKLE_DINV
            | COL_REG_SAME_INV | COL_RS1_IDX_INV | COL_CMP_RS1_HI_INV | COL_CMP_RS2_HI_INV
            | COL_MEM_SAME_INV | COL_MEM_TOP_SAME_INV | COL_FAULT_INV => true,
            _ if block(COL_SYSCALL_INV_BASE, 4) => true,
            // Reserved, read by no constraint.
            RESERVED => true,
            _ => false,
        }
    }

    /// Change every cell of `rows` and collect the ones the AIR lets through
    /// although the table does not.
    fn audit(mut self, title: &str, rows: impl IntoIterator<Item = usize>) -> Vec<String> {
        let aux = self.aux();
        for row in 0..self.main.height() {
            assert!(self.holds(&aux, row), "{title}: honest row {row}");
        }
        let mut holes = Vec::new();
        for row in rows {
            let bound: Vec<usize> = (0..TRACE_WIDTH)
                .filter(|&column| !self.may_be_free(row, column))
                .collect();
            for column in bound {
                let honest = self.cell(row, column);
                for other in [
                    honest + Goldilocks::ONE,
                    Goldilocks::ONE - honest,
                    Goldilocks::new(0x0123_4567_89ab_cdef),
                ] {
                    if other != honest && self.survives(row, column, other) {
                        let op = self.opcodes[row];
                        holes.push(format!("{title}: column {column}, row {row} ({op:?})"));
                        break;
                    }
                }
            }
        }
        holes
    }
}

/// The column of a removed witness; the layout keeps its place.
const RESERVED: usize = 33;

fn halt() -> u64 {
    inst(Opcode::Halt, 0, 0, 0, 0)
}

fn assert_no_hole(holes: Vec<String>) {
    assert!(
        holes.is_empty(),
        "the prover chooses these cells:\n{}",
        holes.join("\n")
    );
}

#[test]
fn no_cell_of_an_executed_row_is_the_provers_to_choose() {
    use Opcode as O;
    let program = vec![
        inst(O::Load, 1, 0, 0, 7),
        inst(O::Load, 2, 0, 0, 5),
        inst(O::Load, 9, 0, 0, 104),
        inst(O::Add, 3, 1, 2, 0),
        inst(O::Sub, 3, 1, 2, 0),
        inst(O::Mul, 3, 1, 2, 0),
        inst(O::Div, 3, 1, 2, 0),
        inst(O::Inv, 3, 1, 0, 0),
        inst(O::And, 3, 1, 2, 0),
        inst(O::Not, 3, 1, 0, 0),
        inst(O::Eq, 3, 1, 2, 0),
        inst(O::Neq, 3, 1, 2, 0),
        inst(O::Lt, 3, 1, 2, 0),
        inst(O::Gt, 3, 1, 2, 0),
        inst(O::Lte, 3, 1, 2, 0),
        inst(O::Gte, 3, 1, 2, 0),
        inst(O::Jnz, 0, 1, 0, 1),
        inst(O::Assert, 0, 1, 0, 0),
        inst(O::Poseidon, 6, 1, 2, 0),
        inst(O::Log, 0, 1, 0, 0),
        halt(),
    ];
    let honest = Honest::of(program, |_| {});
    let rows = 0..honest.cpu_rows;
    let mut holes = honest.audit("arithmetic", rows);

    let program = vec![
        inst(O::PrivacyCommit, 3, 1, 2, 0),
        inst(O::NullifierCheck, 4, 1, 2, 0),
        inst(O::SumConservation, 5, 1, 2, 0),
        inst(O::HashInit, 0, 0, 0, 0),
        inst(O::HashAbsorb, 0, 1, 2, 0),
        inst(O::HashSqueeze, 8, 0, 0, 0),
        halt(),
    ];
    let honest = Honest::of(program, |vm| {
        vm.registers[1] = 5;
        vm.registers[2] = 5;
    });
    let rows = 0..honest.cpu_rows;
    holes.extend(honest.audit("commitments", rows));
    assert_no_hole(holes);
}

#[test]
fn no_cell_of_a_row_that_touches_state_is_the_provers_to_choose() {
    use Opcode as O;
    let program = vec![
        inst(O::Load, 3, 1, 0, 0),
        inst(O::Load, 4, 1, 0, 8),
        inst(O::Store, 0, 1, 2, 8),
        inst(O::Load, 4, 1, 0, 8),
        inst(O::Call, 0, 0, 0, 3),
        inst(O::Jmp, 0, 0, 0, 10),
        halt(),
        inst(O::Push, 0, 2, 0, 0),
        inst(O::Pop, 5, 0, 0, 0),
        inst(O::SWrite, 0, 2, 6, -1),
        inst(O::SRead, 7, 6, 0, -1),
        inst(O::Syscall, 8, 2, 0, 2),
        inst(O::Syscall, 8, 2, 0, 3),
        inst(O::Syscall, 8, 2, 0, 6),
        inst(O::Ret, 0, 0, 0, 0),
        halt(),
    ];
    let honest = Honest::of(program, |vm| {
        vm.registers[1] = 64;
        vm.registers[2] = 5;
        vm.registers[6] = 9;
        vm.memory[64..72].copy_from_slice(&77u64.to_le_bytes());
        vm.context.sender = 0xAAAA;
        vm.context.block_height = 0xBBBB;
        vm.context.nonce = 0xCCCC;
    });
    assert_eq!(honest.fault, None);
    let rows = 0..honest.cpu_rows;
    assert_no_hole(honest.audit("state", rows));
}

#[test]
fn no_cell_of_a_faulted_row_is_the_provers_to_choose() {
    use Opcode as O;
    let mut holes = Vec::new();
    for (kind, first) in [
        (FaultKind::AssertionFailed, inst(O::Assert, 0, 0, 0, 0)),
        (FaultKind::StackUnderflow, inst(O::Pop, 1, 0, 0, 0)),
        (FaultKind::StackUnderflow, inst(O::Ret, 0, 0, 0, 0)),
        (FaultKind::MemoryMisaligned, inst(O::Load, 1, 2, 0, 3)),
        (FaultKind::MemoryOutOfBounds, inst(O::Store, 0, 2, 2, 4096)),
        (FaultKind::MemoryHigh, inst(O::Load, 1, 3, 0, 0)),
        (FaultKind::OutOfGas, inst(O::Mul, 1, 0, 0, 0)),
    ] {
        let honest = Honest::of(vec![first, halt()], |vm| {
            vm.registers[2] = 8;
            vm.registers[3] = 1 << 40;
            if kind == FaultKind::OutOfGas {
                vm.gas_limit = 0;
            }
        });
        assert_eq!(honest.fault, Some(kind));
        let rows = 0..honest.cpu_rows;
        holes.extend(honest.audit(&format!("{kind:?}"), rows));
    }
    assert_no_hole(holes);
}

#[test]
fn no_cell_of_a_merkle_walk_is_the_provers_to_choose() {
    let key = 0x5aa5_0ff0_1234_9876u64;
    let mut node = [0xBEEF, 2, 3, 4];
    let mut words = vec![key];
    words.extend(node);
    for level in 0..64u64 {
        let sibling = [100 + level, 200 + level, 300 + level, 400 + level];
        node = if (key >> level) & 1 == 0 {
            bud_vm::merkle_node(node, sibling)
        } else {
            bud_vm::merkle_node(sibling, node)
        };
        words.extend(sibling);
    }
    words.extend(node);
    let honest = Honest::of(
        vec![inst(Opcode::VerifyMerkle, 1, 0, 0, 256), halt()],
        |vm| {
            for (i, word) in words.iter().enumerate() {
                vm.memory[256 + 8 * i..264 + 8 * i].copy_from_slice(&word.to_le_bytes());
            }
        },
    );
    // The call, the first and last word of the leaf, one level and the root.
    let last = honest.cpu_rows - 1;
    assert_no_hole(honest.audit("merkle", [0, 1, 4, 5, 8, last - 4, last - 1, last]));
}

/// The auxiliary trace of a main trace, one value per base-field column, under
/// the challenges of [`challenges`].
pub(crate) type Buses<'a> =
    &'a dyn Fn(&RowMajorMatrix<Goldilocks>, &[Challenge]) -> Vec<Goldilocks>;

/// Bus challenges no trace of a test depends on.
fn challenges() -> [Challenge; 3] {
    [
        0x9e37_79b9_7f4a_7c15,
        0x5851_f42d_4c95_7f2d,
        0x1405_7b7e_f767_814f,
    ]
    .map(|seed| Challenge::from_u64(seed).exp_u64(12_345))
}

/// The cells of `rows` that `air` lets change alone, as `(row, column)`, with
/// the buses rebuilt over the change. Every row of the honest trace must pass
/// first.
pub(crate) fn free_cells_of<A>(
    air: &A,
    main: &RowMajorMatrix<Goldilocks>,
    public: &[Goldilocks],
    rows: impl IntoIterator<Item = usize>,
    buses: Option<Buses<'_>>,
) -> Vec<(usize, usize)>
where
    A: BaseAir<Goldilocks> + for<'a> Air<VerifierConstraintFolder<'a, ChipStarkConfig>>,
{
    let mut main = main.clone();
    let (height, width) = (main.height(), main.width());
    let fixed = air
        .preprocessed_trace()
        .unwrap_or_else(|| RowMajorMatrix::new(Vec::new(), 0));
    let (fixed_width, fixed) = (fixed.width(), lift(&fixed.values));
    let random = challenges();
    let alpha = Challenge::from_u64(0x2545_f491_4f6c_dd1d).exp_u64(54_321);
    let flag = |on: bool| if on { Challenge::ONE } else { Challenge::ZERO };
    let aux_of = |main: &RowMajorMatrix<Goldilocks>| {
        buses.map_or_else(Vec::new, |build| lift(&build(main, &random)))
    };
    let holds = |main: &RowMajorMatrix<Goldilocks>, aux: &[Challenge], row: usize| {
        let next = (row + 1) % height;
        let main_a = lift(&main.values[row * width..(row + 1) * width]);
        let main_b = lift(&main.values[next * width..(next + 1) * width]);
        let aux_width = aux.len() / height;
        let view = |cells| RowMajorMatrixView::new_row(cells);
        let pair = |values, width: usize| {
            let values: &[Challenge] = values;
            (
                &values[row * width..(row + 1) * width],
                &values[next * width..(next + 1) * width],
            )
        };
        let (aux_a, aux_b) = pair(aux, aux_width);
        let (fixed_a, fixed_b) = pair(&fixed, fixed_width);
        let mut folder = VerifierConstraintFolder::<ChipStarkConfig> {
            main: ViewPair::new(view(&main_a), view(&main_b)),
            aux: ViewPair::new(view(aux_a), view(aux_b)),
            preprocessed: ViewPair::new(view(fixed_a), view(fixed_b)),
            preprocessed_window: RowWindow::from_two_rows(fixed_a, fixed_b),
            random: &random,
            public_values: public,
            is_first_row: flag(row == 0),
            is_last_row: flag(row + 1 == height),
            is_transition: flag(row + 1 != height),
            alpha,
            accumulator: Challenge::ZERO,
        };
        air.eval(&mut folder);
        folder.accumulator == Challenge::ZERO
    };
    let aux = aux_of(&main);
    for row in 0..height {
        assert!(holds(&main, &aux, row), "honest row {row}");
    }
    let mut free = Vec::new();
    for row in rows {
        for column in 0..width {
            let cell = row * width + column;
            let honest = main.values[cell];
            let others = [
                honest + Goldilocks::ONE,
                Goldilocks::ONE - honest,
                Goldilocks::new(0x0123_4567_89ab_cdef),
            ];
            for other in others.into_iter().filter(|other| *other != honest) {
                main.values[cell] = other;
                let aux = aux_of(&main);
                if [row, (row + height - 1) % height, height - 1]
                    .into_iter()
                    .all(|row| holds(&main, &aux, row))
                {
                    free.push((row, column));
                    break;
                }
            }
            main.values[cell] = honest;
        }
    }
    free
}
