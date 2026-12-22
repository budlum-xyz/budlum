//! Admission switch for adapters whose STARK leg reads a parent state through
//! the proof's initial-image public input.
//!
//! Two adapters lean on that input as their only link to the parent state:
//! the STARK validity rollup (state continuity) and the heterogeneous
//! multi-prover (its STARK leg). The link is as strong as the commitment the
//! AIR places behind the public input. While that commitment is a linear fold
//! with public constants, two different parent states share one value and a
//! prover can move between them with a single subtraction, so a proof that
//! verifies says nothing about which parent it started from.
//!
//! This module is the one place that states whether the commitment is strong
//! enough for those adapters to rely on. Production builds answer from the
//! constant below. Tests of the adapters' other rules open the switch for the
//! current thread only, through a guard that closes it again on drop.

/// Whether the initial-image public input is a collision-resistant commitment
/// to the starting image. `false` keeps STARK continuity admission closed.
pub const INITIAL_IMAGE_IS_COLLISION_RESISTANT: bool = false;

#[cfg(test)]
thread_local! {
    static OPEN_FOR_THIS_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Returns whether an adapter may treat a verified STARK as evidence of the
/// parent state named by its initial-image public input.
#[must_use]
pub fn stark_continuity_admission_open() -> bool {
    #[cfg(test)]
    {
        if OPEN_FOR_THIS_TEST.with(std::cell::Cell::get) {
            return true;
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
        OPEN_FOR_THIS_TEST.with(|c| c.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for OpenStarkContinuityForTest {
    fn drop(&mut self) {
        OPEN_FOR_THIS_TEST.with(|c| c.set(false));
    }
}
