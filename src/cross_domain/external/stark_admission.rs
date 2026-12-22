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
pub const INITIAL_IMAGE_IS_COLLISION_RESISTANT: bool = true;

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
