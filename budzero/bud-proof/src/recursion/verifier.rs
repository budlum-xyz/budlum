//! The STARK verifier as a circuit.
//!
//! [`verify`] records, over a [`Builder`], every check
//! [`crate::bud_stark::verify_with_preprocessed`] makes for one child: the
//! transcript with its proof-of-work checks, the constraint identity at the
//! challenge point, all query openings and the FRI folding.
//!
//! What native code decides from the statement (widths, degree, number of
//! queries, fold schedule) is fixed here when the circuit is built, so it is
//! part of the verification key and never read from a proof.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use p3_air::symbolic::{
    AirLayout, BaseEntry, BaseLeaf, ExtEntry, ExtLeaf, SymbolicAirBuilder, SymbolicExpr,
    SymbolicExpression, SymbolicExpressionExt,
};
use p3_air::Air;
use p3_challenger::CanObserve;
use p3_commit::Mmcs;
use p3_field::{Field, PrimeCharacteristicRing, TwoAdicField};
use p3_fri::{BatchMultiOpening, FriProof, FriShape, PcsShape};
use p3_goldilocks::poseidon1::{default_goldilocks_poseidon1_12, Poseidon1Goldilocks};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::PrunedMerklePaths;
use p3_symmetric::{MerkleCap, Permutation};

use super::air::{MAX_CHILD_OPENINGS, RECURSION_MAX_LOG_ROWS};
use super::builder::{Builder, Lane, Wire};
use super::config::{RecursionConfig, RecursionHidingConfig, DIGEST, EF, F, RATE, WIDTH};
use crate::bud_stark::{get_log_num_quotient_chunks, Commitments, OpenedValues, Proof};
use crate::plonky3_prover::{
    fri_parameters, HIDING_RANDOM_CODEWORDS, HIDING_SALT_ELEMS, PROOF_CLASS_TAG_RECURSION_HIDING,
    PROOF_CLASS_TAG_RECURSION_OPEN,
};

type Digest = [F; DIGEST];

/// One constraint of the child, in emission order.
#[derive(Clone)]
enum Constraint {
    Base(SymbolicExpression<F>),
    Ext(SymbolicExpressionExt<F, EF>),
}

/// Everything about a child its circuit fixes.
#[derive(Clone)]
pub struct ChildShape {
    hiding: bool,
    /// Rows of the committed trace, as a power of two (masked rows included).
    degree_bits: usize,
    main_width: usize,
    preprocessed_width: usize,
    /// Auxiliary width in base columns.
    aux_width: usize,
    public_values: usize,
    quotient_chunks: usize,
    constraints: Arc<Vec<Constraint>>,
}

impl ChildShape {
    /// The shape of a proof for `air` over `2^log_rows` rows.
    ///
    /// `aux_width` is the AIR's auxiliary width in extension columns, zero
    /// for an AIR that has none. The two proof classes are `hiding` or not.
    pub fn new<A>(
        air: &A,
        log_rows: usize,
        preprocessed_width: usize,
        aux_width: usize,
        hiding: bool,
    ) -> Self
    where
        A: Air<SymbolicAirBuilder<F, EF>> + Air<SymbolicAirBuilder<F>>,
    {
        let layout = AirLayout {
            preprocessed_width,
            main_width: p3_air::BaseAir::<F>::width(air),
            num_public_values: p3_air::BaseAir::<F>::num_public_values(air),
            permutation_width: aux_width,
            num_permutation_challenges: if aux_width > 0 { 3 } else { 0 },
            ..Default::default()
        };
        let mut symbolic = SymbolicAirBuilder::<F, EF>::new(layout);
        air.eval(&mut symbolic);
        let (base, ext) = (
            symbolic.base_constraints(),
            symbolic.extension_constraints(),
        );
        let order = symbolic.constraint_layout();
        let mut constraints: Vec<(usize, Constraint)> = order
            .base_indices
            .into_iter()
            .zip(base.into_iter().map(Constraint::Base))
            .chain(
                order
                    .ext_indices
                    .into_iter()
                    .zip(ext.into_iter().map(Constraint::Ext)),
            )
            .collect();
        constraints.sort_by_key(|(index, _)| *index);
        let zk = usize::from(hiding);
        let log_chunks = get_log_num_quotient_chunks::<F, A>(air, layout, 1 << log_rows, zk);
        Self {
            hiding,
            degree_bits: log_rows + zk,
            main_width: layout.main_width,
            preprocessed_width,
            aux_width: aux_width * 3,
            public_values: layout.num_public_values,
            quotient_chunks: 1 << (log_chunks + zk),
            constraints: Arc::new(constraints.into_iter().map(|(_, c)| c).collect()),
        }
    }

    /// Number of public values of the child.
    #[must_use]
    pub const fn public_values(&self) -> usize {
        self.public_values
    }

    /// Refuse a shape outside the one the soundness figures are for.
    pub(super) fn check(&self) -> Result<(), String> {
        let openings: usize = self.claims().iter().flatten().flatten().sum();
        if openings > MAX_CHILD_OPENINGS {
            return Err(format!("a child of {openings} openings"));
        }
        if self.degree_bits > RECURSION_MAX_LOG_ROWS {
            return Err(format!("a child of 2^{} rows", self.degree_bits));
        }
        Ok(())
    }

    const fn mask(&self) -> usize {
        if self.hiding {
            HIDING_RANDOM_CODEWORDS
        } else {
            0
        }
    }

    const fn salt(&self) -> usize {
        if self.hiding {
            HIDING_SALT_ELEMS
        } else {
            0
        }
    }

    const fn class_tag(&self) -> u64 {
        if self.hiding {
            PROOF_CLASS_TAG_RECURSION_HIDING
        } else {
            PROOF_CLASS_TAG_RECURSION_OPEN
        }
    }

    /// Openings per commitment, matrix and point, in transcript order.
    fn claims(&self) -> Vec<Vec<Vec<usize>>> {
        let mask = self.mask();
        let mut claims = Vec::new();
        if self.hiding {
            claims.push(vec![vec![3 + mask]]);
        }
        claims.push(vec![vec![self.main_width + mask; 2]]);
        if self.aux_width > 0 {
            claims.push(vec![vec![self.aux_width + mask; 2]]);
        }
        claims.push(vec![vec![3 + mask]; self.quotient_chunks]);
        if self.preprocessed_width > 0 {
            claims.push(vec![vec![self.preprocessed_width]]);
        }
        claims
    }

    /// Log-height of the committed codewords.
    fn log_height(&self) -> usize {
        self.degree_bits + parameters(self.class_tag()).0.log_blowup
    }

    fn schedule(&self) -> Vec<usize> {
        let (fri, _) = parameters(self.class_tag());
        p3_fri::fold_schedule(
            &[self.log_height()],
            fri.log_blowup + fri.log_final_poly_len,
            fri.max_log_arity,
        )
    }

    /// A witness of the right shape with every value zero: enough to build
    /// the circuit, and refused by it.
    fn zero_witness(&self) -> ChildWitness {
        let (fri, _) = parameters(self.class_tag());
        let queries = fri.num_queries;
        let claims = self.claims();
        let salt = self.salt();
        let rounds: Vec<RoundWitness> = self
            .schedule()
            .into_iter()
            .map(|log_arity| RoundWitness {
                commit: [F::ZERO; DIGEST],
                pow: F::ZERO,
                siblings: vec![vec![EF::ZERO; (1 << log_arity) - 1]; queries],
                salts: vec![vec![F::ZERO; salt]; queries],
                hashes: Vec::new(),
            })
            .collect();
        ChildWitness {
            trace: [F::ZERO; DIGEST],
            aux: [F::ZERO; DIGEST],
            quotient: [F::ZERO; DIGEST],
            random: [F::ZERO; DIGEST],
            inputs: claims
                .iter()
                .map(|matrices| InputWitness {
                    rows: vec![
                        matrices
                            .iter()
                            .map(|points| vec![F::ZERO; points[0]])
                            .collect();
                        queries
                    ],
                    salts: vec![vec![vec![F::ZERO; salt]; matrices.len()]; queries],
                    hashes: Vec::new(),
                })
                .collect(),
            openings: claims
                .into_iter()
                .map(|matrices| {
                    matrices
                        .into_iter()
                        .map(|points| points.into_iter().map(|n| vec![EF::ZERO; n]).collect())
                        .collect()
                })
                .collect(),
            rounds,
            final_poly: vec![EF::ZERO; 1 << fri.log_final_poly_len],
            query_pow: F::ZERO,
        }
    }

    /// Whether `witness` has the sizes this shape fixes.
    fn admits(&self, witness: &ChildWitness) -> bool {
        let (fri, _) = parameters(self.class_tag());
        let (claims, salt, queries) = (self.claims(), self.salt(), fri.num_queries);
        let schedule = self.schedule();
        let openings: Vec<Vec<Vec<usize>>> = witness
            .openings
            .iter()
            .map(|c| c.iter().map(|m| m.iter().map(Vec::len).collect()).collect())
            .collect();
        openings == claims
            && witness.inputs.len() == claims.len()
            && witness.inputs.iter().zip(&claims).all(|(input, matrices)| {
                input.rows.len() == queries
                    && input.salts.len() == queries
                    && input.rows.iter().all(|row| {
                        row.len() == matrices.len()
                            && row.iter().zip(matrices).all(|(r, m)| r.len() == m[0])
                    })
                    && input
                        .salts
                        .iter()
                        .all(|s| s.len() == matrices.len() && s.iter().all(|s| s.len() == salt))
            })
            && witness.rounds.len() == schedule.len()
            && witness.rounds.iter().zip(&schedule).all(|(round, arity)| {
                round.siblings.len() == queries
                    && round.salts.len() == queries
                    && round.siblings.iter().all(|s| s.len() == (1 << arity) - 1)
                    && round.salts.iter().all(|s| s.len() == salt)
            })
            && witness.final_poly.len() == 1 << fri.log_final_poly_len
    }
}

fn parameters(class_tag: u64) -> (p3_fri::FriParameters<()>, Vec<u64>) {
    fri_parameters((), class_tag)
}

/// The openings of one input commitment at every query.
#[derive(Clone)]
struct InputWitness {
    /// `rows[query][matrix]`, random codewords included.
    rows: Vec<Vec<Vec<F>>>,
    /// `salts[query][matrix]`, empty vectors in the open class.
    salts: Vec<Vec<Vec<F>>>,
    /// The deduplicated siblings of all paths.
    hashes: Vec<Digest>,
}

/// One FRI folding round.
#[derive(Clone)]
struct RoundWitness {
    commit: Digest,
    pow: F,
    siblings: Vec<Vec<EF>>,
    salts: Vec<Vec<F>>,
    hashes: Vec<Digest>,
}

/// A child proof with the class-specific nesting removed.
#[derive(Clone)]
pub struct ChildWitness {
    trace: Digest,
    aux: Digest,
    quotient: Digest,
    random: Digest,
    /// `openings[commitment][matrix][point]`, random codewords appended.
    openings: Vec<Vec<Vec<Vec<EF>>>>,
    inputs: Vec<InputWitness>,
    rounds: Vec<RoundWitness>,
    final_poly: Vec<EF>,
    query_pow: F,
}

/// One value of a proof, for the tamper tests.
#[cfg(test)]
enum Cell<'a> {
    Base(&'a mut F),
    Ext(&'a mut EF),
}

#[cfg(test)]
impl ChildWitness {
    /// One value from every place the proof carries data.
    fn cells(&mut self) -> Vec<Cell<'_>> {
        let mut cells = vec![
            Cell::Base(&mut self.trace[0]),
            Cell::Base(&mut self.quotient[1]),
            Cell::Base(&mut self.query_pow),
        ];
        for optional in [&mut self.aux, &mut self.random] {
            if *optional != [F::ZERO; DIGEST] {
                cells.push(Cell::Base(&mut optional[2]));
            }
        }
        cells.extend(self.final_poly.iter_mut().map(Cell::Ext));
        for point in self.openings.iter_mut().flatten().flatten() {
            cells.extend(point.last_mut().map(Cell::Ext));
        }
        for input in &mut self.inputs {
            cells.extend(
                input
                    .rows
                    .iter_mut()
                    .flatten()
                    .flatten()
                    .next()
                    .map(Cell::Base),
            );
            cells.extend(
                input
                    .salts
                    .iter_mut()
                    .flatten()
                    .flatten()
                    .last()
                    .map(Cell::Base),
            );
            cells.extend(input.hashes.iter_mut().flatten().last().map(Cell::Base));
        }
        for round in &mut self.rounds {
            cells.push(Cell::Base(&mut round.commit[0]));
            cells.push(Cell::Base(&mut round.pow));
            cells.extend(round.siblings.iter_mut().flatten().last().map(Cell::Ext));
            cells.extend(round.salts.iter_mut().flatten().next().map(Cell::Base));
            cells.extend(round.hashes.iter_mut().flatten().next().map(Cell::Base));
        }
        cells
    }

    pub(super) fn tamper_points(&self) -> usize {
        self.clone().cells().len()
    }

    pub(super) fn tamper(&mut self, part: usize) {
        match self.cells().into_iter().nth(part) {
            Some(Cell::Base(value)) => *value += F::ONE,
            Some(Cell::Ext(value)) => *value += EF::ONE,
            None => {}
        }
    }
}

type Cap = MerkleCap<F, Digest>;

/// The digest a commitment holds. The recursion trees have a cap of height
/// zero, so there is exactly one root.
pub(super) fn root(cap: &Cap) -> Digest {
    cap.roots().first().copied().unwrap_or([F::ZERO; DIGEST])
}

/// The two shapes of a shared Merkle opening.
trait SharedOpening {
    fn split(&self, queries: usize, matrices: usize) -> (Vec<Vec<Vec<F>>>, Vec<Digest>);
}

impl SharedOpening for PrunedMerklePaths<F, DIGEST> {
    fn split(&self, queries: usize, matrices: usize) -> (Vec<Vec<Vec<F>>>, Vec<Digest>) {
        (
            vec![vec![Vec::new(); matrices]; queries],
            self.sibling_hashes.clone(),
        )
    }
}

impl SharedOpening for (Vec<Vec<Vec<F>>>, PrunedMerklePaths<F, DIGEST>) {
    fn split(&self, _: usize, _: usize) -> (Vec<Vec<Vec<F>>>, Vec<Digest>) {
        (self.0.clone(), self.1.sibling_hashes.clone())
    }
}

fn assemble<InputMmcs, FriMmcs>(
    commitments: &Commitments<Cap>,
    opened: &OpenedValues<EF>,
    masks: Option<&Vec<Vec<Vec<Vec<EF>>>>>,
    fri: &FriProof<EF, FriMmcs, F, Vec<BatchMultiOpening<F, InputMmcs>>>,
) -> ChildWitness
where
    InputMmcs: Mmcs<F, MultiProof: SharedOpening>,
    FriMmcs: Mmcs<EF, Commitment = Cap, MultiProof: SharedOpening>,
{
    let points = |local: &Vec<EF>, next: &Option<Vec<EF>>| {
        let mut points = vec![local.clone()];
        points.extend(next.clone());
        points
    };
    let mut openings: Vec<Vec<Vec<Vec<EF>>>> = Vec::new();
    if let Some(random) = &opened.random {
        openings.push(vec![vec![random.clone()]]);
    }
    openings.push(vec![points(&opened.trace_local, &opened.trace_next)]);
    if let Some(local) = &opened.aux_trace_local {
        openings.push(vec![points(local, &opened.aux_trace_next)]);
    }
    openings.push(
        opened
            .quotient_chunks
            .iter()
            .map(|chunk| vec![chunk.clone()])
            .collect(),
    );
    if let Some(local) = &opened.preprocessed_local {
        openings.push(vec![points(local, &opened.preprocessed_next)]);
    }
    for (commitment, masks) in openings.iter_mut().zip(masks.into_iter().flatten()) {
        for (matrix, masks) in commitment.iter_mut().zip(masks) {
            for (values, mask) in matrix.iter_mut().zip(masks) {
                values.extend(mask);
            }
        }
    }
    let digest = |cap: &Option<Cap>| cap.as_ref().map_or([F::ZERO; DIGEST], root);
    ChildWitness {
        trace: root(&commitments.trace),
        aux: digest(&commitments.aux_trace),
        quotient: root(&commitments.quotient_chunks),
        random: digest(&commitments.random),
        openings,
        inputs: fri
            .input_openings
            .iter()
            .map(|input| {
                let rows = input.opened_values.clone();
                let matrices = rows.first().map_or(0, Vec::len);
                let (salts, hashes) = input.opening_proof.split(rows.len(), matrices);
                InputWitness {
                    rows,
                    salts,
                    hashes,
                }
            })
            .collect(),
        rounds: fri
            .commit_phase_openings
            .iter()
            .zip(&fri.commit_phase_commits)
            .zip(&fri.commit_pow_witnesses)
            .map(|((opening, commit), pow)| {
                let siblings = opening.sibling_values.clone();
                let (salts, hashes) = opening.opening_proof.split(siblings.len(), 1);
                RoundWitness {
                    commit: root(commit),
                    pow: *pow,
                    siblings,
                    salts: salts
                        .into_iter()
                        .map(|s| s.into_iter().flatten().collect())
                        .collect(),
                    hashes,
                }
            })
            .collect(),
        final_poly: fri.final_poly.clone(),
        query_pow: fri.query_pow_witness,
    }
}

impl From<&Proof<RecursionConfig>> for ChildWitness {
    fn from(proof: &Proof<RecursionConfig>) -> Self {
        assemble(
            &proof.commitments,
            &proof.opened_values,
            None,
            &proof.opening_proof,
        )
    }
}

impl From<&Proof<RecursionHidingConfig>> for ChildWitness {
    fn from(proof: &Proof<RecursionHidingConfig>) -> Self {
        let (masks, fri) = &proof.opening_proof;
        assemble(&proof.commitments, &proof.opened_values, Some(masks), fri)
    }
}

/// Collects the constants a domain separator absorbs.
#[derive(Default)]
struct Recorder(Vec<F>);

impl CanObserve<F> for Recorder {
    fn observe(&mut self, value: F) {
        self.0.push(value);
    }
}

/// `DuplexChallenger` over wires.
#[derive(Default)]
struct Transcript {
    started: bool,
    input: Vec<Wire>,
    /// The last permutation and how many of its lanes are still unread.
    output: Option<(usize, usize)>,
}

impl Transcript {
    fn observe(&mut self, b: &mut Builder, wire: Wire) {
        self.output = None;
        self.input.push(wire);
        if self.input.len() == RATE {
            self.duplex(b);
        }
    }

    fn observe_all(&mut self, b: &mut Builder, wires: &[Wire]) {
        for wire in wires {
            self.observe(b, *wire);
        }
    }

    fn observe_constants(&mut self, b: &mut Builder, values: &[F]) {
        for value in values {
            let wire = b.base_constant(*value);
            self.observe(b, wire);
        }
    }

    fn duplex(&mut self, b: &mut Builder) {
        let count = self.input.len();
        let mut lanes = [if count == 0 { Lane::Chain } else { Lane::Zero }; RATE];
        for (lane, wire) in lanes.iter_mut().zip(self.input.drain(..)) {
            *lane = Lane::Wire(wire);
        }
        let row = b.permute(lanes, self.started, count as u64, None);
        self.started = true;
        self.output = Some((row, RATE));
    }

    fn sample(&mut self, b: &mut Builder) -> Wire {
        let (row, left) = match self.output {
            Some((row, left)) if left > 0 && self.input.is_empty() => (row, left),
            _ => {
                self.duplex(b);
                self.output.unwrap_or((0, RATE))
            }
        };
        self.output = Some((row, left - 1));
        b.out(row, left - 1)
    }

    fn sample_ext(&mut self, b: &mut Builder) -> Wire {
        let limbs = [self.sample(b), self.sample(b), self.sample(b)];
        b.pack(limbs)
    }

    /// Absorb a proof-of-work witness and require `bits` zero bits.
    fn proof_of_work(&mut self, b: &mut Builder, witness: F, bits: usize) {
        if bits == 0 {
            return;
        }
        let wire = b.base_witness(witness);
        self.observe(b, wire);
        let sample = self.sample(b);
        for bit in b.bits(sample).into_iter().take(bits) {
            let zero = b.zero;
            b.assert_eq(bit, zero);
        }
    }
}

/// An opened value: its wire and its base coefficients.
type Opened = (Wire, [Wire; 3]);

fn open(b: &mut Builder, value: EF) -> Opened {
    use p3_field::BasedVectorSpace;
    let coefficients: &[F] = value.as_basis_coefficients_slice();
    let limbs =
        core::array::from_fn(|i| b.base_witness(coefficients.get(i).copied().unwrap_or(F::ZERO)));
    (b.pack(limbs), limbs)
}

fn digest_wires(b: &mut Builder, digest: Digest) -> [Wire; DIGEST] {
    digest.map(|v| b.base_witness(v))
}

/// The statement of one verified child.
pub(super) struct Verified {
    /// Commitment to its preprocessed trace, `None` when it has none.
    pub preprocessed: Option<[Wire; DIGEST]>,
    pub public_values: Vec<Wire>,
}

/// Record the verification of one child. `witness` is `None` while only the
/// circuit is wanted.
///
/// # Errors
///
/// The proof does not have the shape the circuit is for.
pub(super) fn verify(
    b: &mut Builder,
    shape: &ChildShape,
    preprocessed: Digest,
    public_values: &[F],
    witness: Option<&ChildWitness>,
) -> Result<Verified, String> {
    let zero;
    let witness = if let Some(witness) = witness {
        witness
    } else {
        zero = shape.zero_witness();
        &zero
    };
    if !shape.admits(witness) || public_values.len() != shape.public_values {
        return Err("the proof does not have the shape of this circuit".to_string());
    }
    let (fri, security) = parameters(shape.class_tag());
    let mut security: Vec<F> = security.into_iter().map(F::from_u64).collect();
    if shape.hiding {
        security.push(F::from_usize(HIDING_RANDOM_CODEWORDS));
        security.push(F::from_usize(HIDING_SALT_ELEMS));
    }
    if fri.batch_proof_of_work_bits != 0 || fri.log_final_poly_len != 0 || fri.max_log_arity > 2 {
        return Err("the circuit does not cover these FRI parameters".to_string());
    }
    let init_bits = shape.degree_bits - usize::from(shape.hiding);

    // The STARK transcript.
    let mut t = Transcript::default();
    t.observe_constants(
        b,
        &[shape.degree_bits, init_bits, shape.preprocessed_width].map(F::from_usize),
    );
    t.observe_constants(b, &security);
    let trace_commit = digest_wires(b, witness.trace);
    t.observe_all(b, &trace_commit);
    let preprocessed = (shape.preprocessed_width > 0).then(|| {
        let commit = digest_wires(b, preprocessed);
        t.observe_all(b, &commit);
        commit
    });
    let public_wires: Vec<Wire> = public_values.iter().map(|v| b.base_witness(*v)).collect();
    t.observe_all(b, &public_wires);
    let mut challenges = Vec::new();
    let aux_commit = (shape.aux_width > 0).then(|| {
        challenges = (0..3).map(|_| t.sample_ext(b)).collect();
        let commit = digest_wires(b, witness.aux);
        t.observe_all(b, &commit);
        commit
    });
    let alpha = t.sample_ext(b);
    let quotient_commit = digest_wires(b, witness.quotient);
    t.observe_all(b, &quotient_commit);
    let random_commit = shape.hiding.then(|| {
        let commit = digest_wires(b, witness.random);
        t.observe_all(b, &commit);
        commit
    });
    let zeta = t.sample_ext(b);
    let generator = b.base_constant(F::two_adic_generator(init_bits));
    let zeta_next = b.mul(zeta, generator);

    // The opening transcript.
    let claims = shape.claims();
    let mut seed = Recorder::default();
    PcsShape {
        claimed_evaluation_counts: claims.clone(),
        batch_pow_bits: 0,
    }
    .domain_separator::<F, EF>()
    .seed(&mut seed);
    t.observe_constants(b, &seed.0);
    let openings: Vec<Vec<Vec<Vec<Opened>>>> = witness
        .openings
        .iter()
        .map(|c| {
            c.iter()
                .map(|m| {
                    m.iter()
                        .map(|p| p.iter().map(|v| open(b, *v)).collect())
                        .collect()
                })
                .collect()
        })
        .collect();
    for (_, limbs) in openings.iter().flatten().flatten().flatten() {
        t.observe_all(b, limbs);
    }
    let batch = t.sample_ext(b);

    let log_height = shape.log_height();
    let schedule = shape.schedule();
    let mut seed = Recorder::default();
    FriShape::with_schedule(&fri, schedule.clone(), log_height)
        .domain_separator::<F, EF>()
        .seed(&mut seed);
    t.observe_constants(b, &seed.0);
    let mut rounds = Vec::with_capacity(schedule.len());
    for round in &witness.rounds {
        let commit = digest_wires(b, round.commit);
        t.observe_all(b, &commit);
        t.proof_of_work(b, round.pow, fri.commit_proof_of_work_bits);
        rounds.push((commit, t.sample_ext(b)));
    }
    let final_values: Vec<Opened> = witness.final_poly.iter().map(|v| open(b, *v)).collect();
    for (_, limbs) in &final_values {
        t.observe_all(b, limbs);
    }
    let final_value = final_values.first().map_or(b.zero, |(wire, _)| *wire);
    t.proof_of_work(b, witness.query_pow, fri.query_proof_of_work_bits);
    let samples: Vec<Wire> = (0..fri.num_queries).map(|_| t.sample(b)).collect();

    // The constraint identity.
    let mut order = 0;
    let mut take = |present: bool| {
        let at = order;
        order += usize::from(present);
        at
    };
    let _ = take(shape.hiding);
    let trace_at = take(true);
    let aux_at = take(shape.aux_width > 0);
    let quotient_at = take(true);
    let preprocessed_at = take(shape.preprocessed_width > 0);
    let row = |commitment: usize, point: usize, width: usize| -> Vec<Wire> {
        openings
            .get(commitment)
            .and_then(|c| c.first())
            .and_then(|m| m.get(point))
            .map_or_else(Vec::new, |values| {
                values.iter().take(width).map(|(wire, _)| *wire).collect()
            })
    };
    let aux_row = |b: &mut Builder, point: usize| -> Vec<Wire> {
        if shape.aux_width == 0 {
            return Vec::new();
        }
        let flat = row(aux_at, point, shape.aux_width);
        flat.chunks_exact(3)
            .map(|c| b.pack([c[0], c[1], c[2]]))
            .collect()
    };
    let env = Environment {
        main: [
            row(trace_at, 0, shape.main_width),
            row(trace_at, 1, shape.main_width),
        ],
        aux: [aux_row(b, 0), aux_row(b, 1)],
        preprocessed: if shape.preprocessed_width > 0 {
            row(preprocessed_at, 0, shape.preprocessed_width)
        } else {
            Vec::new()
        },
        public_values: public_wires.clone(),
        challenges,
        selectors: Selectors::at(b, zeta, init_bits),
    };
    let folded = env.fold(b, &shape.constraints, alpha)?;
    let quotient = quotient(b, shape, zeta, &openings[quotient_at]);
    let product = b.mul(folded, env.selectors.inv_vanishing);
    b.assert_eq(product, quotient);

    // The claimed side of the reduced opening, the same for every query.
    let mut commits = Vec::new();
    commits.extend(random_commit);
    commits.push(trace_commit);
    commits.extend(aux_commit);
    commits.push(quotient_commit);
    commits.extend(preprocessed);
    let batching = Batching::new(b, batch, &openings);

    // Per query: the index bits still in use, the inverse point and the
    // running evaluation.
    let mut queries: Vec<Query> = samples
        .into_iter()
        .map(|sample| {
            let bits: Vec<Wire> = b.bits(sample).into_iter().take(log_height).collect();
            let one = b.one;
            // `x = GENERATOR * g^rev(index)`, held as the inverse of `g^rev`.
            let inverse = point_factor(b, one, &bits, true);
            Query {
                index: index_of(b, &bits),
                bits,
                inverse,
                folded: one,
            }
        })
        .collect();

    let hasher = Hasher::new();
    let input_paths: Vec<Vec<Vec<Digest>>> = witness
        .inputs
        .iter()
        .map(|input| {
            let leaves = input.rows.iter().zip(&input.salts).zip(&queries);
            let leaves = leaves.map(|((rows, salts), query)| {
                let row = rows.iter().zip(salts).flat_map(|(r, s)| r.iter().chain(s));
                (query.index, hasher.leaf(row.copied()))
            });
            hasher.paths(&leaves.collect::<Vec<_>>(), &input.hashes, log_height)
        })
        .collect();
    for (at, query) in queries.iter_mut().enumerate() {
        let mut sums = Vec::with_capacity(commits.len());
        for ((commit, input), paths) in commits.iter().zip(&witness.inputs).zip(&input_paths) {
            sums.push(opened_rows(b, batch, &input.rows[at], &input.salts[at]));
            let top = b.path(&query.bits, &paths[at]);
            b.expect_digest(top, commit);
        }
        let shift = b.base_constant(F::GENERATOR);
        let x = divide(b, shift, query.inverse);
        query.folded = batching.reduce(b, &sums, x, [zeta, zeta_next]);
    }

    let mut height = log_height;
    for ((round, (commit, beta)), log_arity) in witness.rounds.iter().zip(&rounds).zip(&schedule) {
        height -= log_arity;
        let mut groups = Vec::with_capacity(queries.len());
        let mut leaves = Vec::with_capacity(queries.len());
        for (at, query) in queries.iter_mut().enumerate() {
            let high = query.bits.split_off(*log_arity);
            let low = core::mem::replace(&mut query.bits, high);
            query.index >>= log_arity;
            // Drop the low bits from the point: `s = x / g^rev(low)`.
            query.inverse = point_factor(b, query.inverse, &low, false);
            let group = Group::open(b, query.folded, &low, &round.siblings[at]);
            let row = group.limbs().map(|limb| b.base_value(limb));
            let salt = round.salts[at].iter().copied();
            leaves.push((query.index, hasher.leaf(row.chain(salt))));
            groups.push(group);
        }
        let paths = hasher.paths(&leaves, &round.hashes, height);
        for (at, (query, group)) in queries.iter_mut().zip(&groups).enumerate() {
            group.hash(b, &round.salts[at]);
            let top = b.path(&query.bits, &paths[at]);
            b.expect_digest(top, commit);
            query.folded = group.fold(b, *beta, query.inverse);
            query.inverse = b.square_times(query.inverse, *log_arity);
        }
    }
    for query in &queries {
        b.assert_eq(query.folded, final_value);
    }

    Ok(Verified {
        preprocessed,
        public_values: public_wires,
    })
}

/// One query while the circuit folds it.
struct Query {
    index: usize,
    bits: Vec<Wire>,
    inverse: Wire,
    folded: Wire,
}

/// The number the bits spell in the witness, low bit first.
fn index_of(b: &Builder, bits: &[Wire]) -> usize {
    bits.iter().enumerate().fold(0, |acc, (i, bit)| {
        acc | usize::from(b.value(*bit) == EF::ONE) << i
    })
}

/// `acc * prod(g_{i+1}^{±bit_i})`: with `inverted` the inverse of
/// `g^rev(index)`, without it the factor that removes those bits again.
fn point_factor(b: &mut Builder, acc: Wire, bits: &[Wire], inverted: bool) -> Wire {
    bits.iter().enumerate().fold(acc, |acc, (i, bit)| {
        let g = F::two_adic_generator(i + 1);
        let factor = if inverted { g.inverse() } else { g };
        let delta = b.base_constant(factor - F::ONE);
        let selected = b.mul(acc, *bit);
        b.mul_add(selected, delta, acc)
    })
}

/// `a / d`; unsatisfiable when `d` is zero and `a` is not.
fn divide(b: &mut Builder, a: Wire, d: Wire) -> Wire {
    let inverse = b.inverse(d);
    b.mul(a, inverse)
}

/// Bind one query's rows of a commitment into the hash rows and return
/// `sum(batch^i * row[i])` over the opened columns, one sum per matrix run.
fn opened_rows(b: &mut Builder, batch: Wire, rows: &[Vec<F>], salts: &[Vec<F>]) -> Wire {
    let salted = salts.iter().any(|s| !s.is_empty());
    if !salted {
        let lanes: Vec<Lane> = rows.iter().flatten().map(|v| Lane::Free(*v)).collect();
        return b.leaf(&lanes, Some(batch)).1.unwrap_or(b.zero);
    }
    if let ([row], [salt]) = (rows, salts) {
        // The salt sits after the row in the leaf: take its share back out.
        let salt: Vec<Wire> = salt.iter().map(|v| b.base_witness(*v)).collect();
        let lanes: Vec<Lane> = row
            .iter()
            .map(|v| Lane::Free(*v))
            .chain(salt.iter().map(|w| Lane::Wire(*w)))
            .collect();
        let sum = b.leaf(&lanes, Some(batch)).1.unwrap_or(b.zero);
        let tail = horner(b, batch, &salt);
        let power = b.power(batch, row.len());
        return b.sub_mul(sum, power, tail);
    }
    let mut lanes = Vec::new();
    let mut values = Vec::new();
    for (row, salt) in rows.iter().zip(salts) {
        for value in row {
            let wire = b.base_witness(*value);
            values.push(wire);
            lanes.push(Lane::Wire(wire));
        }
        lanes.extend(salt.iter().map(|v| Lane::Free(*v)));
    }
    b.leaf(&lanes, None);
    horner(b, batch, &values)
}

/// `sum(base^i * values[i])`.
fn horner(b: &mut Builder, base: Wire, values: &[Wire]) -> Wire {
    values
        .iter()
        .rev()
        .fold(b.zero, |acc, value| b.mul_add(acc, base, *value))
}

/// The batched opening claim. The claims of one commitment are contiguous
/// powers of the batch challenge, matrix by matrix and point by point.
struct Batching {
    /// Per point: `sum(batch^i * claimed_i)`.
    claimed: [Wire; 2],
    /// Per commitment and point, the power its opened row is weighed with.
    weights: Vec<[Option<Wire>; 2]>,
}

impl Batching {
    fn new(b: &mut Builder, batch: Wire, openings: &[Vec<Vec<Vec<Opened>>>]) -> Self {
        let mut claimed = [b.zero; 2];
        let mut weights = Vec::with_capacity(openings.len());
        let mut offset = 0;
        for commitment in openings {
            // Several matrices in one commitment all open at the first point
            // only, so their claims form one contiguous run too.
            let mut runs: [Vec<Wire>; 2] = [Vec::new(), Vec::new()];
            for matrix in commitment {
                for (run, values) in runs.iter_mut().zip(matrix) {
                    run.extend(values.iter().map(|(wire, _)| *wire));
                }
            }
            let mut weight = [None; 2];
            for (point, run) in runs.iter().enumerate() {
                if run.is_empty() {
                    continue;
                }
                let power = b.power(batch, offset);
                let sum = horner(b, batch, run);
                claimed[point] = b.mul_add(power, sum, claimed[point]);
                weight[point] = Some(power);
                offset += run.len();
            }
            weights.push(weight);
        }
        Self { claimed, weights }
    }

    /// `sum over points of (claimed - opened) / (point - x)`.
    fn reduce(&self, b: &mut Builder, sums: &[Wire], x: Wire, points: [Wire; 2]) -> Wire {
        let mut total = b.zero;
        for (at, point) in points.into_iter().enumerate() {
            let mut numerator = self.claimed[at];
            for (weight, sum) in self.weights.iter().zip(sums) {
                if let Some(weight) = weight[at] {
                    numerator = b.sub_mul(numerator, weight, *sum);
                }
            }
            let distance = b.sub(point, x);
            let inverse = b.inverse(distance);
            total = b.mul_add(numerator, inverse, total);
        }
        total
    }
}

/// One FRI group: the evaluations over a coset of size two or four.
struct Group {
    values: Vec<Opened>,
}

impl Group {
    fn open(b: &mut Builder, folded: Wire, low: &[Wire], siblings: &[EF]) -> Self {
        let position = index_of(b, low);
        let mut values: Vec<EF> = siblings.to_vec();
        values.insert(position.min(values.len()), b.value(folded));
        let values: Vec<Opened> = values.into_iter().map(|v| open(b, v)).collect();
        // The running evaluation is the entry the index names.
        let mut layer: Vec<Wire> = values.iter().map(|(wire, _)| *wire).collect();
        for bit in low {
            layer = layer
                .chunks_exact(2)
                .map(|pair| {
                    let difference = b.sub(pair[1], pair[0]);
                    b.mul_add(*bit, difference, pair[0])
                })
                .collect();
        }
        if let Some(selected) = layer.first() {
            b.assert_eq(*selected, folded);
        }
        Self { values }
    }

    fn limbs(&self) -> impl Iterator<Item = Wire> + '_ {
        self.values.iter().flat_map(|(_, limbs)| *limbs)
    }

    fn hash(&self, b: &mut Builder, salt: &[F]) {
        let lanes: Vec<Lane> = self
            .limbs()
            .map(Lane::Wire)
            .chain(salt.iter().map(|v| Lane::Free(*v)))
            .collect();
        b.leaf(&lanes, None);
    }

    /// Fold by two until one value is left, squaring the challenge and the
    /// point each time. `inverse` is `1 / s` for the coset `s * <g>` in
    /// bit-reversed order.
    fn fold(&self, b: &mut Builder, beta: Wire, inverse: Wire) -> Wire {
        let half = b.base_constant(F::TWO.inverse());
        let mut layer: Vec<Wire> = self.values.iter().map(|(wire, _)| *wire).collect();
        let (mut beta, mut inverse) = (beta, inverse);
        while layer.len() > 1 {
            let scaled = b.mul(beta, inverse);
            let scaled = b.mul(scaled, half);
            let bits = layer.len().trailing_zeros() as usize;
            layer = layer
                .chunks_exact(2)
                .enumerate()
                .map(|(pair, values)| {
                    // The pair sits at `±s * g^rev(pair)`.
                    let g = F::two_adic_generator(bits)
                        .exp_u64(p3_util::reverse_bits_len(pair, bits - 1) as u64);
                    let g_inverse = b.base_constant(g.inverse());
                    let weight = b.mul(scaled, g_inverse);
                    let sum = b.add(values[0], values[1]);
                    let difference = b.sub(values[0], values[1]);
                    let even = b.mul(sum, half);
                    b.mul_add(difference, weight, even)
                })
                .collect();
            beta = b.mul(beta, beta);
            inverse = b.mul(inverse, inverse);
        }
        layer.first().copied().unwrap_or(b.zero)
    }
}

/// The selectors at the challenge point, as
/// `TwoAdicMultiplicativeCoset::selectors_at_point` over the subgroup.
struct Selectors {
    first: Wire,
    last: Wire,
    transition: Wire,
    inv_vanishing: Wire,
}

impl Selectors {
    fn at(b: &mut Builder, zeta: Wire, log_rows: usize) -> Self {
        let one = b.one;
        let power = b.square_times(zeta, log_rows);
        let vanishing = b.sub(power, one);
        let last_point = b.base_constant(F::two_adic_generator(log_rows).inverse());
        let from_first = b.sub(zeta, one);
        let transition = b.sub(zeta, last_point);
        Self {
            first: divide(b, vanishing, from_first),
            last: divide(b, vanishing, transition),
            transition,
            inv_vanishing: b.inverse(vanishing),
        }
    }
}

/// The quotient at the challenge point, from its chunks.
fn quotient(b: &mut Builder, shape: &ChildShape, zeta: Wire, chunks: &[Vec<Vec<Opened>>]) -> Wire {
    // Chunk `i` lives over `GENERATOR * w^i * K`, `|K| = 2^chunk_bits`.
    let chunk_bits = shape.degree_bits - usize::from(shape.hiding);
    let log_chunks = chunks.len().trailing_zeros() as usize;
    let w = F::two_adic_generator(chunk_bits + log_chunks);
    let shifts: Vec<F> = (0..chunks.len())
        .map(|i| F::GENERATOR * w.exp_u64(i as u64))
        .collect();
    let power = b.square_times(zeta, chunk_bits);
    let vanishing: Vec<Wire> = shifts
        .iter()
        .map(|shift| {
            let scale = b.base_constant(shift.inverse().exp_power_of_2(chunk_bits));
            let scaled = b.mul(power, scale);
            let one = b.one;
            b.sub(scaled, one)
        })
        .collect();
    // Products of all vanishing values but one.
    let mut prefix = vec![b.one];
    for value in &vanishing {
        let last = prefix.last().copied().unwrap_or(b.one);
        prefix.push(b.mul(last, *value));
    }
    let mut suffix = b.one;
    let mut total = b.zero;
    for (i, chunk) in chunks.iter().enumerate().rev() {
        let scale: F = shifts
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, other)| (shifts[i] * other.inverse()).exp_power_of_2(chunk_bits) - F::ONE)
            .product::<F>()
            .inverse();
        let scale = b.base_constant(scale);
        let others = b.mul(prefix[i], suffix);
        let weight = b.mul(others, scale);
        let limb = |i: usize| {
            chunk
                .first()
                .and_then(|values| values.get(i))
                .map_or(b.zero, |(wire, _)| *wire)
        };
        let limbs = [limb(0), limb(1), limb(2)];
        let value = b.pack(limbs);
        total = b.mul_add(weight, value, total);
        suffix = b.mul(suffix, vanishing[i]);
    }
    total
}

/// What the constraint leaves refer to.
struct Environment {
    main: [Vec<Wire>; 2],
    aux: [Vec<Wire>; 2],
    preprocessed: Vec<Wire>,
    public_values: Vec<Wire>,
    challenges: Vec<Wire>,
    selectors: Selectors,
}

/// A leaf type the evaluator can resolve.
trait Resolve: Sized {
    fn resolve(&self, env: &Environment, b: &mut Builder, memo: &mut Memo) -> Option<Wire>;
}

/// Values of shared sub-expressions, by address. The expressions outlive the
/// evaluation, so an address names one node.
type Memo = HashMap<usize, Wire>;

impl Resolve for BaseLeaf<Goldilocks> {
    fn resolve(&self, env: &Environment, b: &mut Builder, _: &mut Memo) -> Option<Wire> {
        match self {
            Self::Variable(v) => match v.entry {
                BaseEntry::Main { offset } => env.main.get(offset)?.get(v.index).copied(),
                BaseEntry::Preprocessed { offset: 0 } => env.preprocessed.get(v.index).copied(),
                // The child does not open its next preprocessed row; the
                // native verifier reads zeros there.
                BaseEntry::Preprocessed { .. } => Some(b.zero),
                BaseEntry::Public => env.public_values.get(v.index).copied(),
                BaseEntry::Periodic => None,
            },
            Self::IsFirstRow => Some(env.selectors.first),
            Self::IsLastRow => Some(env.selectors.last),
            Self::IsTransition => Some(env.selectors.transition),
            Self::Constant(value) => Some(b.base_constant(*value)),
        }
    }
}

impl Resolve for ExtLeaf<F, EF> {
    fn resolve(&self, env: &Environment, b: &mut Builder, memo: &mut Memo) -> Option<Wire> {
        match self {
            Self::Base(expression) => evaluate(expression, env, b, memo),
            Self::ExtVariable(v) => match v.entry {
                ExtEntry::Permutation { offset } => env.aux.get(offset)?.get(v.index).copied(),
                ExtEntry::Challenge => env.challenges.get(v.index).copied(),
                ExtEntry::PermutationValue => None,
            },
            Self::ExtConstant(value) => Some(b.constant(*value)),
        }
    }
}

fn evaluate<A: Resolve>(
    expression: &SymbolicExpr<A>,
    env: &Environment,
    b: &mut Builder,
    memo: &mut Memo,
) -> Option<Wire> {
    let address = core::ptr::from_ref(expression) as usize;
    if let Some(wire) = memo.get(&address) {
        return Some(*wire);
    }
    let wire = match expression {
        SymbolicExpr::Leaf(leaf) => leaf.resolve(env, b, memo)?,
        SymbolicExpr::Add { x, y, .. } => {
            // One slot computes `x * y + z`, so a sum takes a product with it.
            let (product, other) = match (x.as_ref(), y.as_ref()) {
                (_, SymbolicExpr::Mul { x: p, y: q, .. }) => (Some((p, q)), x),
                (SymbolicExpr::Mul { x: p, y: q, .. }, _) => (Some((p, q)), y),
                _ => (None, x),
            };
            if let Some((p, q)) = product {
                let p = evaluate(p, env, b, memo)?;
                let q = evaluate(q, env, b, memo)?;
                let other = evaluate(other, env, b, memo)?;
                b.mul_add(p, q, other)
            } else {
                let x = evaluate(x, env, b, memo)?;
                let y = evaluate(y, env, b, memo)?;
                b.add(x, y)
            }
        }
        SymbolicExpr::Sub { x, y, .. } => {
            let from = evaluate(x, env, b, memo)?;
            if let SymbolicExpr::Mul { x: p, y: q, .. } = y.as_ref() {
                let p = evaluate(p, env, b, memo)?;
                let q = evaluate(q, env, b, memo)?;
                b.sub_mul(from, p, q)
            } else {
                let y = evaluate(y, env, b, memo)?;
                b.sub(from, y)
            }
        }
        SymbolicExpr::Neg { x, .. } => {
            let x = evaluate(x, env, b, memo)?;
            let zero = b.zero;
            b.sub(zero, x)
        }
        SymbolicExpr::Mul { x, y, .. } => {
            let x = evaluate(x, env, b, memo)?;
            let y = evaluate(y, env, b, memo)?;
            b.mul(x, y)
        }
    };
    memo.insert(address, wire);
    Some(wire)
}

impl Environment {
    /// All constraints folded by Horner's rule in emission order.
    fn fold(
        &self,
        b: &mut Builder,
        constraints: &[Constraint],
        alpha: Wire,
    ) -> Result<Wire, String> {
        let mut memo = Memo::new();
        let mut acc = b.zero;
        for constraint in constraints {
            let value = match constraint {
                Constraint::Base(expression) => evaluate(expression, self, b, &mut memo),
                Constraint::Ext(expression) => evaluate(expression, self, b, &mut memo),
            }
            .ok_or("a constraint reads a column the circuit does not carry")?;
            acc = b.mul_add(acc, alpha, value);
        }
        Ok(acc)
    }
}

/// The native hash, to rebuild the Merkle paths a proof deduplicates.
struct Hasher(Poseidon1Goldilocks<WIDTH>);

impl Hasher {
    fn new() -> Self {
        Self(default_goldilocks_poseidon1_12())
    }

    fn digest(state: [F; WIDTH]) -> Digest {
        core::array::from_fn(|i| state[i])
    }

    /// The padding-free sponge.
    fn leaf(&self, row: impl Iterator<Item = F>) -> Digest {
        let mut state = [F::ZERO; WIDTH];
        let mut filled = 0;
        for value in row {
            if filled == RATE {
                self.0.permute_mut(&mut state);
                filled = 0;
            }
            state[filled] = value;
            filled += 1;
        }
        self.0.permute_mut(&mut state);
        Self::digest(state)
    }

    fn compress(&self, left: Digest, right: Digest) -> Digest {
        let mut state = [F::ZERO; WIDTH];
        state[..DIGEST].copy_from_slice(&left);
        state[DIGEST..2 * DIGEST].copy_from_slice(&right);
        Self::digest(self.0.permute(state))
    }

    /// The full sibling path of every leaf. `hashes` holds, level by level
    /// and by ascending parent, the siblings no other opened leaf implies. A
    /// missing one reads as zero, and the circuit then refuses the root.
    fn paths(
        &self,
        leaves: &[(usize, Digest)],
        hashes: &[Digest],
        depth: usize,
    ) -> Vec<Vec<Digest>> {
        let mut hashes = hashes.iter().copied();
        let mut level: BTreeMap<usize, Digest> = leaves.iter().copied().collect();
        let mut paths = vec![Vec::with_capacity(depth); leaves.len()];
        for height in 0..depth {
            let parents: BTreeSet<usize> = level.keys().map(|index| index >> 1).collect();
            let mut above = BTreeMap::new();
            for parent in parents {
                let mut child = |index: usize| {
                    *level
                        .entry(index)
                        .or_insert_with(|| hashes.next().unwrap_or([F::ZERO; DIGEST]))
                };
                let (left, right) = (child(2 * parent), child(2 * parent + 1));
                above.insert(parent, self.compress(left, right));
            }
            for (path, (index, _)) in paths.iter_mut().zip(leaves) {
                let sibling = level.get(&((index >> height) ^ 1)).copied();
                path.push(sibling.unwrap_or([F::ZERO; DIGEST]));
            }
            level = above;
        }
        paths
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chips::fib::FibonacciAir;

    /// The low-degree test batches a column once per opening point, so the
    /// bound the soundness figure stands on is a bound on openings.
    #[test]
    fn a_child_is_bounded_by_its_openings() {
        let mut shape = ChildShape::new(&FibonacciAir, 3, 0, 0, false);
        let quotient = 3 * shape.quotient_chunks;
        shape.main_width = (MAX_CHILD_OPENINGS - quotient) / 2;
        shape.check().expect("within the bound");
        shape.main_width += 1;
        assert!(shape.main_width < MAX_CHILD_OPENINGS);
        shape.check().expect_err("more openings than the bound");
    }
}
