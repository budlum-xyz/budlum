//! Budlum finality on an SVM home chain: closed.
//!
//! The pull profiles Budlum serves are `evm-ldf` and `wasm-ldf`, and both
//! verify the same rule: two thirds of lane A signed the checkpoint with a
//! BLS12-381 aggregate and two thirds of the work-lane committee signed its
//! subject with LMS over SHA-256. Lane A needs a BLS12-381 pairing on the
//! target, and the SVM runtime offers none (its pairing syscalls are
//! alt_bn128). A verifier that cannot check both lanes checks neither and
//! trusts none: every proof is refused, no height is ever final, and the
//! settlement endpoint beside it stays undeployable. When the runtime gains
//! a BLS12-381 pairing, the rule this verifier implements is the reference
//! in `budlum_types::export`.
//!
//! The four-query `IBudlumFinality` surface (`height_final`,
//! `root_at_height`, `latest_final_height`, `finality_mode_at_height`) is
//! kept so the endpoint compiles against the shape a profile will fill.
//! There is no committee key, no Ed25519 path, no admin, no upgrade path
//! and no pause switch.

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::program_error::ProgramError;

/// Custom error: every proof is refused, no SVM pull profile exists.
pub const ERR_CLOSED: u32 = 0x4255_0110;

/// Verification mode recorded when a Budlum height becomes final.
/// Discriminants match Solidity `FinalityMode`.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum FinalityMode {
    None = 0,
    ClassicalOnly = 1,
    PostQuantumOnly = 2,
    Hybrid = 3,
}

/// Proof format accepted by this verifier.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ProofFormat {
    None = 0,
    Signature = 1,
    Succinct = 2,
}

/// One finalized checkpoint (none is ever recorded while closed).
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct CheckpointEntry {
    pub height: u64,
    pub state_root: [u8; 32],
    pub header_hash: [u8; 32],
    pub mode: FinalityMode,
}

/// PDA state account (seed `b"verifier"`).
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifierState {
    pub latest_final_height: u64,
    pub checkpoints: Vec<CheckpointEntry>,
}

/// Proof format accepted by this verifier: none.
#[must_use]
pub const fn accepted_proof_format() -> ProofFormat {
    ProofFormat::None
}

/// Submitting a checkpoint is always refused: the verifier is closed.
///
/// # Errors
///
/// Always [`ERR_CLOSED`].
pub fn submit(_state: &mut VerifierState, _proof: &[u8]) -> Result<(), ProgramError> {
    Err(ProgramError::Custom(ERR_CLOSED))
}

/// Whether `height` is final.
#[must_use]
pub fn height_final(state: &VerifierState, height: u64) -> bool {
    state
        .checkpoints
        .iter()
        .any(|c| c.height == height && c.mode != FinalityMode::None)
}

/// The state root recorded at `height`, zero when none.
#[must_use]
pub fn root_at_height(state: &VerifierState, height: u64) -> [u8; 32] {
    state
        .checkpoints
        .iter()
        .find(|c| c.height == height)
        .map_or([0; 32], |c| c.state_root)
}

/// The global header hash recorded at `height`, zero when none.
#[must_use]
pub fn header_at(state: &VerifierState, height: u64) -> [u8; 32] {
    state
        .checkpoints
        .iter()
        .find(|c| c.height == height)
        .map_or([0; 32], |c| c.header_hash)
}

/// The latest final height.
#[must_use]
pub fn latest_final_height(state: &VerifierState) -> u64 {
    state.latest_final_height
}

/// The finality mode at `height`.
#[must_use]
pub fn finality_mode_at_height(state: &VerifierState, height: u64) -> FinalityMode {
    state
        .checkpoints
        .iter()
        .find(|c| c.height == height)
        .map_or(FinalityMode::None, |c| c.mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_proof_is_refused_and_nothing_becomes_final() {
        let mut state = VerifierState::default();
        for proof in [&[][..], &[1, 2, 3][..], &[0u8; 4096][..]] {
            assert_eq!(
                submit(&mut state, proof),
                Err(ProgramError::Custom(ERR_CLOSED))
            );
        }
        assert_eq!(state, VerifierState::default());
        assert!(!height_final(&state, 1));
        assert_eq!(latest_final_height(&state), 0);
        assert_eq!(finality_mode_at_height(&state, 1), FinalityMode::None);
        assert_eq!(accepted_proof_format(), ProofFormat::None);
    }
}
