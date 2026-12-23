//! When an archive may replace raw window proofs by one aggregate.
//!
//! An archive node keeps the witness bytes of every window. A recursive proof
//! over a span of windows can stand in for them, under two rules:
//!
//! 1. it must save at least half of the bytes, else the span stays raw;
//! 2. the raw proofs may go only after the aggregate has been verified here,
//!    against the statements recomputed from the span itself.
//!
//! Rule 2 is a type: the only value that names a deletable span is
//! [`ReplaceableSpan`], and only [`confirm`] makes one.
//!
//! WIRING: closed - no archive keeps window proofs while the stamp is off on every network.

use bud_proof::recursion::{ChildStatement, RecursionEnvelope, RecursionError, TreeVerifier};

use crate::keccak_chip::KeccakChipError;
use crate::threshold::{decide, ArchiveDecision};
use crate::window_air::{batch_child_statement, WindowStatement};

/// Why a span stays raw.
/// exposed for: the refusal of `confirm`.
#[derive(Debug, PartialEq, Eq)]
pub enum KeepRaw {
    /// The aggregate does not save half of the bytes.
    TooLarge,
    /// A window of the span is not a valid statement list.
    Window(KeccakChipError),
    /// The aggregate does not verify for this span.
    Unverified(RecursionError),
}

/// exposed for: the answer of `confirm`.
///
/// A span whose raw proofs may be deleted. Holding one means the aggregate
/// verified for exactly these windows.
#[derive(Debug)]
pub struct ReplaceableSpan {
    windows: usize,
    saved_bytes: usize,
}

impl ReplaceableSpan {
    /// Number of windows the aggregate stands in for.
    #[must_use]
    pub const fn windows(&self) -> usize {
        self.windows
    }

    /// Bytes the deletion frees.
    /// exposed for: the archive's report of what it dropped.
    #[must_use]
    pub const fn saved_bytes(&self) -> usize {
        self.saved_bytes
    }
}

/// Decide whether `aggregate` may replace the raw proofs of `windows`, whose
/// archived witnesses take `witness_bytes`.
///
/// # Errors
///
/// The reason the raw proofs must stay.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn confirm(
    verifier: &TreeVerifier,
    windows: &[Vec<WindowStatement>],
    witness_bytes: usize,
    aggregate: &RecursionEnvelope,
) -> Result<ReplaceableSpan, KeepRaw> {
    if decide(aggregate.proof.len() as u64, witness_bytes as u64) == ArchiveDecision::KeepLite {
        return Err(KeepRaw::TooLarge);
    }
    let statements = windows
        .iter()
        .map(|window| batch_child_statement(window))
        .collect::<Result<Vec<ChildStatement>, _>>()
        .map_err(KeepRaw::Window)?;
    verifier
        .verify(aggregate, &statements)
        .map_err(KeepRaw::Unverified)?;
    Ok(ReplaceableSpan {
        windows: windows.len(),
        saved_bytes: witness_bytes - aggregate.proof.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_of_the_bytes_is_the_threshold() {
        assert!(decide(0, 0) == ArchiveDecision::KeepLite);
        assert!(decide(50, 100) == ArchiveDecision::KeepLite);
        assert!(decide(49, 100) == ArchiveDecision::ProduceFull);
        // An odd total rounds against nobody: 50 is less than 50.5.
        assert!(decide(50, 101) == ArchiveDecision::ProduceFull);
        assert!(decide(51, 101) == ArchiveDecision::KeepLite);
    }
}
