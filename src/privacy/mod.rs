//! chain privacy-layer state (note/UTXO parallel subtree).
//!
//! Isolated from NFT, B.U.D. and Data Market state. Receives
//! Public halves of wallet `PrivateTransferIntent` via
//! `TransactionType::PrivateTransferSubmit`.

pub(crate) mod note_registry;
pub mod private_transfer_v1;
mod submit;

pub use note_registry::{is_note_hash, L1NoteRegistry};
pub use private_transfer_v1::{
    compute_note_commitment, derive_note_nullifier, derive_owner_pk, prove_private_transfer_v1,
    MerklePathV1, OutputNoteDraftV1, PrivateTransferV1Error, PrivateTransferV1Proof,
    PrivateTransferV1PublicInputs, ShieldedNoteV1, SpendWitnessV1,
};
pub use submit::{ConfidentialTransferProofBundle, PrivateTransferSubmit};
