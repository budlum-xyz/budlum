//! Dedicated Plonky3 STARK coprocessor chips (`BoundKeccakAir`, the fold
//! AIR and batch sponge proofs).
//!
//! WIRING: `budlum_core::aggregation::programs::agg_merge_proof` and the
//! `StarkBackend` of the node drive the Keccak and fold chips. No lattice
//! arithmetic chip is kept: verifying a lattice signature inside the machine
//! took about twelve million steps a signature and stopped being a target.

pub mod batch;
pub mod fib;
pub mod fold;
pub mod keccak;
