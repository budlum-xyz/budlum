//! Recursive verification: one proof for many.
//!
//! A *leaf* proof states that `k` child proofs verify. A *node* proof states
//! that `k` leaf or node proofs of the level below verify. Each level is its
//! own circuit with its own verification key, and a node carries the key of
//! its children as constants, so no key ever comes from a proof.
//!
//! The public value of every recursive proof is one digest, the *statement*:
//!
//! - a child: `H(TAG_CHILD, preprocessed commitment, public values)`;
//! - a leaf: `H(TAG_LEAF, child statements in order)`;
//! - a node: `H(TAG_NODE, child statements in order)`.
//!
//! The verifier recomputes the digest from the list of children it expects.
//! Swapping, dropping or repeating a child changes it. A tree holds exactly
//! `fan_in^levels` children, so one digest never stands for two lists.
//!
//! Children are proven under [`config`], where every hash is Poseidon.

mod air;
mod batch;
mod builder;
mod config;
mod verifier;
mod vm;

#[cfg(test)]
pub(crate) mod tests;

use std::sync::Arc;

use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::{CryptographicHasher, PaddingFreeSponge};
use serde::{Deserialize, Serialize};

pub use air::{RecursionAir, RECURSION_AUX_WIDTH};
pub use batch::{
    prove_batch, verify_batch, BatchError, BatchProof, Execution, ExecutionStatement, MAX_BATCH,
};
pub use config::{
    recursion_config, recursion_hiding_config, recursion_hiding_setup_config, RecursionConfig,
    RecursionHidingConfig, DIGEST,
};
pub use verifier::{ChildShape, ChildWitness};
pub use vm::{prove_vm_child, vm_child_shape, vm_statement};

use crate::bud_stark::{
    prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, PreprocessedProverData,
    PreprocessedVerifierKey, Proof, ProverConstraintFolder, SymbolicAirBuilder,
};
use air::{aux_trace, PRE_WIDTH, RECURSION_MAX_LOG_ROWS};
use builder::{Builder, Circuit};
use config::F;

/// Separates the three kinds of statement from each other and from every
/// other use of the sponge.
const TAG_CHILD: u64 = 0x4255_445A_4348_4C44;
const TAG_LEAF: u64 = 0x4255_445A_4C45_4146;
const TAG_NODE: u64 = 0x4255_445A_4E4F_4445;

/// Largest supported number of proofs under one proof.
/// exposed for: a prover that chooses the shape of its tree.
pub const MAX_FAN_IN: usize = 16;
/// Largest supported number of levels.
pub const MAX_LEVELS: usize = 8;

/// A digest of four field elements.
pub type Digest = [F; DIGEST];

fn sponge(input: impl IntoIterator<Item = F>) -> Digest {
    let hash = PaddingFreeSponge::<_, 12, 8, DIGEST>::new(
        p3_goldilocks::poseidon1::default_goldilocks_poseidon1_12(),
    );
    hash.hash_iter(input)
}

/// What a child proof states: which preprocessed trace it is for (the
/// program, or the key of a fixed chip) and its public values. A child
/// without a preprocessed trace has the zero digest there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildStatement {
    /// Commitment to the child's preprocessed trace.
    pub preprocessed: Digest,
    /// The child's public values.
    pub public_values: Vec<F>,
}

impl ChildStatement {
    /// The digest the leaf circuit computes for this child.
    pub fn digest(&self) -> Digest {
        sponge(
            [F::from_u64(TAG_CHILD)]
                .into_iter()
                .chain(self.preprocessed)
                .chain(self.public_values.iter().copied()),
        )
    }
}

/// A child to aggregate: its statement and its proof.
#[derive(Clone)]
pub struct Child {
    /// What the proof states.
    pub statement: ChildStatement,
    /// The proof, from either configuration of [`config`].
    pub proof: ChildWitness,
}

/// The preprocessed commitment of `air` over `2^log_rows` rows, for the
/// statement of an open child; the zero digest when the AIR has none.
///
/// # Errors
///
/// The AIR's preprocessed trace does not have that height.
pub fn open_commitment<A>(
    air: &A,
    log_rows: usize,
    aux_width: usize,
) -> Result<Digest, RecursionError>
where
    A: p3_air::Air<SymbolicAirBuilder<F>>
        + for<'a> p3_air::Air<ProverConstraintFolder<'a, RecursionConfig>>,
{
    if p3_air::BaseAir::<F>::preprocessed_trace(air).is_none() {
        return Ok([F::ZERO; DIGEST]);
    }
    setup_preprocessed(&recursion_config(aux_width), air, log_rows)
        .map(|(_, vk)| commitment_digest(&vk))
        .ok_or_else(|| RecursionError::Size(format!("no preprocessed trace of 2^{log_rows} rows")))
}

/// The generator of an auxiliary trace from the drawn challenges.
/// exposed for: the type of the trace builder's result.
pub type AuxTrace = Box<dyn FnOnce(&[config::EF]) -> RowMajorMatrix<F>>;

/// Prove any AIR as an open child. `aux` is the width of the auxiliary trace
/// in extension columns and its generator, for an AIR that has one.
///
/// # Errors
///
/// The AIR's preprocessed trace does not have the height of `trace`.
pub fn prove_open_child<A>(
    air: &A,
    trace: RowMajorMatrix<F>,
    aux: Option<(usize, AuxTrace)>,
    public_values: Vec<F>,
) -> Result<Child, RecursionError>
where
    A: p3_air::Air<SymbolicAirBuilder<F>>
        + for<'a> p3_air::Air<ProverConstraintFolder<'a, RecursionConfig>>
        + for<'a> p3_air::Air<p3_air::DebugConstraintBuilder<'a, F>>,
{
    let rows = p3_matrix::Matrix::height(&trace);
    if !rows.is_power_of_two() {
        return Err(RecursionError::Size(format!("a trace of {rows} rows")));
    }
    let (aux_width, aux) = aux.map_or((0, None), |(width, aux)| (width, Some(aux)));
    let config = recursion_config(aux_width);
    let setup = if p3_air::BaseAir::<F>::preprocessed_trace(air).is_some() {
        let log_rows = p3_util::log2_strict_usize(rows);
        let setup = setup_preprocessed(&config, air, log_rows).ok_or_else(|| {
            RecursionError::Size(format!("no preprocessed trace of 2^{log_rows} rows"))
        })?;
        Some(setup)
    } else {
        None
    };
    let proof = prove_with_preprocessed(
        &config,
        air,
        trace,
        aux,
        &public_values,
        setup.as_ref().map(|(data, _)| data),
    );
    Ok(Child {
        statement: ChildStatement {
            preprocessed: setup.map_or([F::ZERO; DIGEST], |(_, vk)| commitment_digest(&vk)),
            public_values,
        },
        proof: ChildWitness::from(&proof),
    })
}

/// The digest of a preprocessed commitment, for [`ChildStatement`].
pub fn commitment_digest(vk: &PreprocessedVerifierKey<RecursionConfig>) -> Digest {
    verifier::root(&vk.commitment)
}

/// The same for a child of the hiding class.
pub fn hiding_commitment_digest(vk: &PreprocessedVerifierKey<RecursionHidingConfig>) -> Digest {
    verifier::root(&vk.commitment)
}

/// The key of one level: all a verifier needs of its circuit.
/// exposed for: the type of `Tree::keys` and `TreeVerifier`.
#[derive(Clone)]
pub struct LevelKey {
    vk: PreprocessedVerifierKey<RecursionConfig>,
}

impl LevelKey {
    /// The circuit commitment.
    pub fn digest(&self) -> Digest {
        commitment_digest(&self.vk)
    }

    /// Rows of the circuit, as a power of two.
    #[must_use]
    pub const fn log_rows(&self) -> usize {
        self.vk.degree_bits
    }
}

/// Size of a circuit, for the measurements.
/// exposed for: the type of `Tree::sizes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitSize {
    /// Trace rows, as a power of two.
    pub log_rows: usize,
    /// Poseidon permutations.
    pub permutations: usize,
    /// Extension multiply-adds.
    pub arithmetic: usize,
}

struct Level {
    key: LevelKey,
    prover: PreprocessedProverData<RecursionConfig>,
    size: CircuitSize,
}

/// The circuits of a tree over children of one shape.
pub struct Tree {
    shape: ChildShape,
    fan_in: usize,
    levels: Vec<Level>,
}

/// A recursive proof as it travels: the level names the circuit, and the key
/// digest states which one the prover used. A verifier compares both with
/// its own key before it reads the proof.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecursionEnvelope {
    /// Height of the proof in the tree; leaves are level 1.
    pub level: u8,
    /// Commitment to the circuit of that level.
    pub key: [u64; DIGEST],
    /// The proof, in `postcard`.
    pub proof: Vec<u8>,
}

impl RecursionEnvelope {
    fn decode(&self) -> Result<Proof<RecursionConfig>, RecursionError> {
        let proof: Proof<RecursionConfig> =
            postcard::from_bytes(&self.proof).map_err(|_| RecursionError::Encoding)?;
        // One proof, one encoding.
        if postcard::to_allocvec(&proof).ok().as_ref() != Some(&self.proof) {
            return Err(RecursionError::Encoding);
        }
        Ok(proof)
    }
}

/// The proof of one subtree and what it states, so that the proofs of a
/// large tree can be made in separate steps or on separate machines.
/// exposed for: the prover of a large tree, as the `window_tree` example is.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subtree {
    /// The statement digest the proof has as its public value.
    pub statement: [u64; DIGEST],
    /// The proof.
    pub envelope: RecursionEnvelope,
}

/// Why a recursive proof was refused or could not be made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecursionError {
    /// The tree or list of children has an unsupported size.
    Size(String),
    /// A child does not verify, or is not of the shape the circuit is for.
    Child(String),
    /// The envelope is for another circuit.
    Key,
    /// The proof does not decode, or decodes in a second way.
    Encoding,
    /// The proof does not verify for the expected children.
    Proof(String),
}

impl core::fmt::Display for RecursionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Size(why) => write!(f, "unsupported tree: {why}"),
            Self::Child(why) => write!(f, "child refused: {why}"),
            Self::Key => f.write_str("the proof is for another circuit"),
            Self::Encoding => f.write_str("the proof does not decode"),
            Self::Proof(why) => write!(f, "the proof does not verify: {why}"),
        }
    }
}

impl std::error::Error for RecursionError {}

/// Build the circuit over `children`, or over `shape` alone when only the
/// circuit is wanted.
fn leaf_circuit(
    shape: &ChildShape,
    fan_in: usize,
    children: Option<&[Child]>,
) -> Result<Circuit, String> {
    let mut b = Builder::new();
    let zeros = vec![F::ZERO; shape.public_values()];
    let mut digests = vec![b.base_constant(F::from_u64(TAG_LEAF))];
    for at in 0..fan_in {
        let child = children.and_then(|c| c.get(at));
        let verified = verifier::verify(
            &mut b,
            shape,
            child.map_or([F::ZERO; DIGEST], |c| c.statement.preprocessed),
            child.map_or(&zeros, |c| &c.statement.public_values),
            child.map(|c| &c.proof),
        )?;
        let zero = b.zero;
        let mut statement = vec![b.base_constant(F::from_u64(TAG_CHILD))];
        statement.extend(verified.preprocessed.unwrap_or([zero; DIGEST]));
        statement.extend(verified.public_values);
        digests.extend(b.hash_wires(&statement));
    }
    let statement = b.hash_wires(&digests);
    b.finish(statement)
}

fn node_circuit(
    child: &LevelKey,
    fan_in: usize,
    children: Option<&[(Digest, ChildWitness)]>,
) -> Result<Circuit, String> {
    let mut b = Builder::new();
    let shape = ChildShape::new(
        &RecursionAir::default(),
        child.log_rows(),
        PRE_WIDTH,
        RECURSION_AUX_WIDTH,
        false,
    );
    let key = child.digest();
    let mut digests = vec![b.base_constant(F::from_u64(TAG_NODE))];
    for at in 0..fan_in {
        let proof = children.and_then(|c| c.get(at));
        let statement = proof.map_or([F::ZERO; DIGEST], |(digest, _)| *digest);
        let verified = verifier::verify(&mut b, &shape, key, &statement, proof.map(|p| &p.1))?;
        // The children's circuit is a constant of this one.
        for (wire, lane) in verified.preprocessed.into_iter().flatten().zip(key) {
            let expected = b.base_constant(lane);
            b.assert_eq(wire, expected);
        }
        digests.extend(verified.public_values);
    }
    let statement = b.hash_wires(&digests);
    b.finish(statement)
}

impl Level {
    fn new(circuit: Circuit) -> Result<Self, RecursionError> {
        let log_rows = p3_util::log2_strict_usize(circuit.preprocessed.values.len() / PRE_WIDTH);
        if log_rows > RECURSION_MAX_LOG_ROWS {
            return Err(RecursionError::Size(format!(
                "a circuit of 2^{log_rows} rows"
            )));
        }
        let size = CircuitSize {
            log_rows,
            permutations: circuit.hash_rows,
            arithmetic: circuit.alu_ops,
        };
        let config = recursion_config(RECURSION_AUX_WIDTH);
        let air = RecursionAir::with_circuit(Arc::new(circuit.preprocessed));
        let (prover, vk) = setup_preprocessed(&config, &air, log_rows)
            .ok_or_else(|| RecursionError::Size(format!("a circuit of 2^{log_rows} rows")))?;
        Ok(Self {
            key: LevelKey { vk },
            prover,
            size,
        })
    }

    fn prove(
        &self,
        circuit: Circuit,
        statement: &Digest,
    ) -> Result<Proof<RecursionConfig>, RecursionError> {
        if !circuit.satisfied {
            return Err(RecursionError::Child(
                "a child proof does not verify".to_string(),
            ));
        }
        let config = recursion_config(RECURSION_AUX_WIDTH);
        let preprocessed = Arc::new(circuit.preprocessed);
        let air = RecursionAir::with_circuit(Arc::clone(&preprocessed));
        let main = circuit.main.clone();
        Ok(prove_with_preprocessed(
            &config,
            &air,
            circuit.main,
            Some(Box::new(move |challenges: &[_]| {
                aux_trace(&main, &preprocessed, challenges)
            })),
            statement,
            Some(&self.prover),
        ))
    }
}

impl Tree {
    /// Build the circuits of a tree of `levels` levels where every proof
    /// covers `fan_in` proofs of the level below.
    ///
    /// # Errors
    ///
    /// [`RecursionError::Size`] outside `2..=MAX_FAN_IN` and
    /// `1..=MAX_LEVELS`, or when a circuit outgrows the supported trace.
    pub fn new(shape: ChildShape, fan_in: usize, levels: usize) -> Result<Self, RecursionError> {
        if !(1..=MAX_FAN_IN).contains(&fan_in) || !(1..=MAX_LEVELS).contains(&levels) {
            return Err(RecursionError::Size(format!(
                "{levels} levels of {fan_in} proofs each"
            )));
        }
        if fan_in == 1 && levels > 1 {
            return Err(RecursionError::Size(
                "a tree over one child has one level".to_string(),
            ));
        }
        shape.check().map_err(RecursionError::Size)?;
        let circuit = leaf_circuit(&shape, fan_in, None).map_err(RecursionError::Size)?;
        let mut built = vec![Level::new(circuit)?];
        while built.len() < levels {
            let Some(below) = built.last() else { break };
            let circuit = node_circuit(&below.key, fan_in, None).map_err(RecursionError::Size)?;
            built.push(Level::new(circuit)?);
        }
        Ok(Self {
            shape,
            fan_in,
            levels: built,
        })
    }

    /// Number of children the tree holds.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.levels.iter().fold(1, |n, _| n * self.fan_in)
    }

    /// The sizes of the circuits, leaves first.
    #[must_use]
    pub fn sizes(&self) -> Vec<CircuitSize> {
        self.levels.iter().map(|level| level.size).collect()
    }

    /// The keys of the levels, leaves first.
    #[must_use]
    pub fn verifier(&self) -> TreeVerifier {
        TreeVerifier {
            fan_in: self.fan_in,
            levels: self.levels.iter().map(|level| level.key.clone()).collect(),
        }
    }

    /// Prove one leaf: `fan_in` children verify.
    ///
    /// # Errors
    ///
    /// [`RecursionError::Size`] for another number of children and
    /// [`RecursionError::Child`] when one of them does not verify.
    pub fn prove_leaf(&self, children: &[Child]) -> Result<Subtree, RecursionError> {
        self.check_group(children.len())?;
        let level = self.levels.first().ok_or(RecursionError::Key)?;
        let circuit = leaf_circuit(&self.shape, self.fan_in, Some(children))
            .map_err(RecursionError::Child)?;
        let statement = combine(TAG_LEAF, children.iter().map(|c| c.statement.digest()));
        Self::seal(1, level, circuit, statement)
    }

    /// Prove one node over `fan_in` proofs of the same level.
    ///
    /// # Errors
    ///
    /// As [`Self::prove_leaf`]; also [`RecursionError::Key`] when a proof is
    /// for another circuit or the tree has no level above it.
    pub fn prove_node(&self, children: &[Subtree]) -> Result<Subtree, RecursionError> {
        self.check_group(children.len())?;
        let below = children
            .first()
            .map_or(0, |c| usize::from(c.envelope.level));
        let key = &below
            .checked_sub(1)
            .and_then(|index| self.levels.get(index))
            .ok_or(RecursionError::Key)?
            .key;
        let level = self.levels.get(below).ok_or(RecursionError::Key)?;
        let mut proofs = Vec::with_capacity(children.len());
        for child in children {
            if child.envelope.level as usize != below || child.envelope.key != lanes(key.digest()) {
                return Err(RecursionError::Key);
            }
            let proof = child.envelope.decode()?;
            proofs.push((child.statement.map(F::from_u64), ChildWitness::from(&proof)));
        }
        let circuit =
            node_circuit(key, self.fan_in, Some(&proofs)).map_err(RecursionError::Child)?;
        let statement = combine(TAG_NODE, proofs.iter().map(|(digest, _)| *digest));
        Self::seal(below + 1, level, circuit, statement)
    }

    fn check_group(&self, children: usize) -> Result<(), RecursionError> {
        if children == self.fan_in {
            Ok(())
        } else {
            Err(RecursionError::Size(format!(
                "{children} proofs under a proof of {}",
                self.fan_in
            )))
        }
    }

    fn seal(
        height: usize,
        level: &Level,
        circuit: Circuit,
        statement: Digest,
    ) -> Result<Subtree, RecursionError> {
        let proof = level.prove(circuit, &statement)?;
        Ok(Subtree {
            statement: lanes(statement),
            envelope: RecursionEnvelope {
                level: u8::try_from(height).unwrap_or(u8::MAX),
                key: lanes(level.key.digest()),
                proof: postcard::to_allocvec(&proof).map_err(|_| RecursionError::Encoding)?,
            },
        })
    }

    /// Prove that every child verifies.
    ///
    /// # Errors
    ///
    /// [`RecursionError::Size`] when the list does not fill the tree,
    /// [`RecursionError::Child`] when a child does not verify.
    pub fn prove(&self, children: &[Child]) -> Result<RecursionEnvelope, RecursionError> {
        if children.len() != self.capacity() {
            return Err(RecursionError::Size(format!(
                "{} children for a tree of {}",
                children.len(),
                self.capacity()
            )));
        }
        let mut proofs = children
            .chunks(self.fan_in)
            .map(|group| self.prove_leaf(group))
            .collect::<Result<Vec<_>, _>>()?;
        while proofs.len() > 1 {
            proofs = proofs
                .chunks(self.fan_in)
                .map(|group| self.prove_node(group))
                .collect::<Result<Vec<_>, _>>()?;
        }
        proofs
            .pop()
            .map(|root| root.envelope)
            .ok_or_else(|| RecursionError::Size("an empty tree".to_string()))
    }
}

fn lanes(digest: Digest) -> [u64; DIGEST] {
    digest.map(|lane| lane.as_canonical_u64())
}

fn combine(tag: u64, digests: impl IntoIterator<Item = Digest>) -> Digest {
    sponge(
        [F::from_u64(tag)]
            .into_iter()
            .chain(digests.into_iter().flatten()),
    )
}

/// The verifying half of a [`Tree`].
#[derive(Clone)]
pub struct TreeVerifier {
    fan_in: usize,
    levels: Vec<LevelKey>,
}

impl TreeVerifier {
    /// The statement of the root over `children`, in order.
    ///
    /// # Errors
    ///
    /// [`RecursionError::Size`] when the list does not fill the tree.
    pub fn statement(&self, children: &[ChildStatement]) -> Result<Digest, RecursionError> {
        let capacity = self.levels.iter().fold(1usize, |n, _| n * self.fan_in);
        if children.len() != capacity {
            return Err(RecursionError::Size(format!(
                "{} children for a tree of {capacity}",
                children.len()
            )));
        }
        let mut digests: Vec<Digest> = children.iter().map(ChildStatement::digest).collect();
        for level in 0..self.levels.len() {
            let tag = if level == 0 { TAG_LEAF } else { TAG_NODE };
            digests = digests
                .chunks(self.fan_in)
                .map(|group| combine(tag, group.iter().copied()))
                .collect();
        }
        digests
            .first()
            .copied()
            .ok_or_else(|| RecursionError::Size("an empty tree".to_string()))
    }

    /// Check that `envelope` proves exactly `children`, in order.
    ///
    /// # Errors
    ///
    /// The envelope is for another circuit, does not decode canonically, or
    /// does not verify.
    pub fn verify(
        &self,
        envelope: &RecursionEnvelope,
        children: &[ChildStatement],
    ) -> Result<(), RecursionError> {
        let statement = self.statement(children)?;
        let key = self.levels.last().ok_or(RecursionError::Key)?;
        if usize::from(envelope.level) != self.levels.len() || envelope.key != lanes(key.digest()) {
            return Err(RecursionError::Key);
        }
        let proof = envelope.decode()?;
        if proof.degree_bits != key.log_rows() {
            return Err(RecursionError::Key);
        }
        verify_with_preprocessed(
            &recursion_config(RECURSION_AUX_WIDTH),
            &RecursionAir::default(),
            &proof,
            &statement,
            Some(&key.vk),
        )
        .map_err(|e| RecursionError::Proof(format!("{e:?}")))
    }
}
