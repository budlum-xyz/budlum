//! Admission switch for adapters whose STARK leg reads a parent state through
//! the proof's initial-image public input.
//!
//! Two adapters lean on that input as their only link to the parent state:
//! the STARK validity rollup (state continuity) and the heterogeneous
//! multi-prover (its STARK leg). The link is as strong as the commitment the
//! AIR places behind the public input. That commitment was a linear fold with
//! public constants, under which two parent states shared one value, and the
//! switch was closed. It is a Poseidon chain now, linked entry by entry to the
//! first reads of the execution (`bud_proof::plonky3_air::COL_IMG_ACTIVE`),
//! so the switch is open.
//!
//! This module is the one place that states whether the commitment is strong
//! enough for those adapters to rely on. Production builds answer from the
//! constant below. The refusal path stays in the adapters; their tests close
//! the switch for the current thread only, through a guard that restores it
//! on drop.

/// Whether the initial-image public input is a collision-resistant commitment
/// to the starting image. `false` closes STARK continuity admission.
const INITIAL_IMAGE_IS_COLLISION_RESISTANT: bool = true;

#[cfg(test)]
thread_local! {
    static FORCED_FOR_THIS_TEST: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Returns whether an adapter may treat a verified STARK as evidence of the
/// parent state named by its initial-image public input.
#[must_use]
pub fn stark_continuity_admission_open() -> bool {
    #[cfg(test)]
    {
        if let Some(forced) = FORCED_FOR_THIS_TEST.with(std::cell::Cell::get) {
            return forced;
        }
    }
    INITIAL_IMAGE_IS_COLLISION_RESISTANT
}

/// Whether `program` reads all four caller words.
///
/// Whoever produces a proof picks its caller words, and the proof is as valid
/// under one choice as under another. An adapter that carries a batch header
/// or a chain tip in those words therefore learns something about it only from
/// a program that reads them and refuses a wrong value. What the program does
/// with the words is for whoever pins it to review; one that never reads them
/// cannot have checked anything, so its proof would let anyone put a
/// withdrawal root of their own next to a genuine state transition.
#[must_use]
pub(crate) fn program_reads_every_caller_word(program: &[u64]) -> bool {
    (bud_isa::SYSCALL_SENDER_WORD_FIRST..=bud_isa::SYSCALL_SENDER_WORD_LAST).all(|word| {
        program.iter().any(|&raw| {
            bud_isa::Instruction::decode_any(raw).is_ok_and(|instruction| {
                instruction.opcode == bud_isa::Opcode::Syscall && instruction.imm == word
            })
        })
    })
}

/// The instructions a test program starts with to read its caller words.
#[cfg(test)]
pub(crate) fn caller_word_reads_for_test() -> Vec<u64> {
    (bud_isa::SYSCALL_SENDER_WORD_FIRST..=bud_isa::SYSCALL_SENDER_WORD_LAST)
        .zip(20u8..)
        .map(|(imm, rd)| {
            bud_isa::Instruction {
                opcode: bud_isa::Opcode::Syscall,
                rd,
                rs1: 0,
                rs2: 0,
                imm,
            }
            .encode()
        })
        .collect()
}

/// Opens STARK continuity admission for the current test thread until dropped.
#[cfg(test)]
pub(crate) struct OpenStarkContinuityForTest;

#[cfg(test)]
impl OpenStarkContinuityForTest {
    pub(crate) fn new() -> Self {
        FORCED_FOR_THIS_TEST.with(|c| c.set(Some(true)));
        Self
    }
}

#[cfg(test)]
impl Drop for OpenStarkContinuityForTest {
    fn drop(&mut self) {
        FORCED_FOR_THIS_TEST.with(|c| c.set(None));
    }
}

/// Closes STARK continuity admission for the current test thread until
/// dropped, to exercise the refusal path the adapters keep.
#[cfg(test)]
pub(crate) struct ClosedStarkContinuityForTest;

#[cfg(test)]
impl ClosedStarkContinuityForTest {
    pub(crate) fn new() -> Self {
        FORCED_FOR_THIS_TEST.with(|c| c.set(Some(false)));
        Self
    }
}

#[cfg(test)]
impl Drop for ClosedStarkContinuityForTest {
    fn drop(&mut self) {
        FORCED_FOR_THIS_TEST.with(|c| c.set(None));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three of the four words leave a quarter of the binding unread.
    #[test]
    fn a_program_that_skips_one_caller_word_does_not_read_them_all() {
        let reads = caller_word_reads_for_test();
        assert!(program_reads_every_caller_word(&reads));
        for skipped in 0..reads.len() {
            let mut partial = reads.clone();
            partial.remove(skipped);
            assert!(!program_reads_every_caller_word(&partial));
        }
        let context = bud_vm::syscall_context::build_syscall_context_check_program().unwrap();
        assert!(!program_reads_every_caller_word(&context));
    }
}
