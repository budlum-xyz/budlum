//! The STARK configurations recursion works over.
//!
//! Same field, challenge field and FRI parameters as the two proof classes of
//! [`crate::plonky3_prover`]. The commitments and the transcript use the
//! width-12 Poseidon permutation the VM and `bud_vm::POSEIDON_MDS` share, so
//! that a parent circuit can recompute them in one row per permutation. A
//! Keccak permutation costs a parent about twenty times as much.
//!
//! A proof that stays outside a tree keeps the Keccak configuration. A proof
//! that becomes a child is produced under the configurations here, and its
//! class tags separate the two transcripts.

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::CubicTrinomialExtensionField;
use p3_field::Field;
use p3_fri::TwoAdicFriPcs;
use p3_goldilocks::poseidon1::{default_goldilocks_poseidon1_12, Poseidon1Goldilocks};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};

use crate::bud_stark::StarkConfig;
use crate::plonky3_prover::{
    fri_parameters, HidingRng, HIDING_RANDOM_CODEWORDS, HIDING_SALT_ELEMS,
    PROOF_CLASS_TAG_RECURSION_HIDING, PROOF_CLASS_TAG_RECURSION_OPEN,
};

/// Base field.
pub(super) type F = Goldilocks;
/// Challenge field.
pub(super) type EF = CubicTrinomialExtensionField<Goldilocks>;
/// State width of the permutation.
pub(super) const WIDTH: usize = 12;
/// Lanes one permutation absorbs.
pub(super) const RATE: usize = 8;
/// Lanes of a digest.
pub const DIGEST: usize = 4;

type Perm = Poseidon1Goldilocks<WIDTH>;
type Hash = PaddingFreeSponge<Perm, WIDTH, RATE, DIGEST>;
type Compress = TruncatedPermutation<Perm, 2, DIGEST, WIDTH>;
type Packed = <F as Field>::Packing;
/// WIRING: `ChildConfig` of the open class opens its rows through it.
pub(super) type ValMmcs = MerkleTreeMmcs<Packed, Packed, Hash, Compress, 2, DIGEST>;
pub(super) type FriMmcs = ExtensionMmcs<F, EF, ValMmcs>;
type Challenger = DuplexChallenger<F, Perm, WIDTH, RATE>;
type Pcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, ValMmcs, FriMmcs>;

/// WIRING: the hiding class commits through it.
pub(super) type HidingValMmcs = p3_merkle_tree::MerkleTreeHidingMmcs<
    Packed,
    Packed,
    Hash,
    Compress,
    HidingRng,
    2,
    DIGEST,
    HIDING_SALT_ELEMS,
>;
/// WIRING: the hiding class folds through it.
pub(super) type HidingFriMmcs = ExtensionMmcs<F, EF, HidingValMmcs>;
type HidingPcs =
    p3_fri::HidingFriPcs<F, Radix2DitParallel<F>, HidingValMmcs, HidingFriMmcs, HidingRng>;

/// The configuration of open children and of every recursive proof.
pub type RecursionConfig = StarkConfig<Pcs, EF, Challenger>;
/// The configuration of hiding children.
pub type RecursionHidingConfig = StarkConfig<HidingPcs, EF, Challenger>;

/// The configuration of open children whose auxiliary trace has `aux_width`
/// extension columns.
#[must_use]
pub fn recursion_config(aux_width: usize) -> RecursionConfig {
    let perm = default_goldilocks_poseidon1_12();
    let val_mmcs = ValMmcs::new(Hash::new(perm.clone()), Compress::new(perm.clone()), 0);
    let (fri, security) = fri_parameters(
        FriMmcs::new(val_mmcs.clone()),
        PROOF_CLASS_TAG_RECURSION_OPEN,
    );
    let pcs = Pcs::new(Radix2DitParallel::default(), val_mmcs, fri);
    RecursionConfig::new_with_security(pcs, Challenger::new(perm), security)
        .with_aux_width(aux_width)
}

/// The configuration of hiding children around `rng`: the prover passes
/// [`crate::plonky3_prover::hiding_rng_from_os`].
#[must_use]
pub fn recursion_hiding_config(aux_width: usize, mut rng: HidingRng) -> RecursionHidingConfig {
    use rand::SeedableRng;
    let perm = default_goldilocks_poseidon1_12();
    let val_mmcs = HidingValMmcs::new(
        Hash::new(perm.clone()),
        Compress::new(perm.clone()),
        0,
        HidingRng::from_rng(&mut rng),
    );
    let (fri, mut security) = fri_parameters(
        HidingFriMmcs::new(val_mmcs.clone()),
        PROOF_CLASS_TAG_RECURSION_HIDING,
    );
    security.push(HIDING_RANDOM_CODEWORDS as u64);
    security.push(HIDING_SALT_ELEMS as u64);
    let pcs = HidingPcs::new(
        Radix2DitParallel::default(),
        val_mmcs,
        fri,
        HIDING_RANDOM_CODEWORDS,
        rng,
    );
    RecursionHidingConfig::new_with_security(pcs, Challenger::new(perm), security)
        .with_aux_width(aux_width)
}

/// The configuration the public preprocessed trace of a hiding child is
/// committed under: its generator is fixed, as in
/// [`crate::plonky3_prover::build_hiding_config`].
#[must_use]
pub fn recursion_hiding_setup_config(aux_width: usize) -> RecursionHidingConfig {
    use rand::SeedableRng;
    recursion_hiding_config(aux_width, HidingRng::from_seed([0u8; 32]))
}
