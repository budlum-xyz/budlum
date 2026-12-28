# BudZero recursion plan

Status: R-1 to R-9 are implemented in `budzero/bud-proof/src/recursion` and
the `archive` module of the stamp crate. Each step below names the test that carries
its acceptance. The circuit has had no independent review (audit package A5),
and no consensus rule rests on it.

## Why recursion

The full stamp proves the post-quantum half of every
signature in a finality window. One proof per window is already smaller than
the raw witnesses for large windows, but the saving that matters is one proof
per many windows (a handoff period of 86,400 blocks is 8,640 windows). That
needs a proof that verifies other proofs.

The stamp (`BUDLUM.md`) does not wait for this
work: it proves only the ML-DSA-87 legs of one block, `AggMode` opens off on
every network, and it is switched on per network only with the measurement
record of its activation gate (`src/aggregation/stamp.rs`). Recursion can
fold many such block proofs into one; no gate depends on it.

## Fixed inputs

- Prover: the Budlum fork of the Plonky3 univariate STARK
  (`budzero/bud-proof/src/bud_stark`), Goldilocks base field, a cubic
  extension for challenges, Keccak-256 Merkle commitments, FRI.
- Hash of a proof that stays outside a tree: Keccak-f[1600].
- Hash of a proof that enters a tree, and of every recursive proof: the
  width-12 Poseidon permutation the VM and the wallet already use (rate 8,
  capacity 4, 256 bit digest). This is the choice decision 8 of the zero
  knowledge directive leaves open, made for the measured reason below. The two
  configurations have different class tags, so a proof of one is not a proof
  of the other.
- Soundness target: at least 128 provable bits at every level
  (`cargo run --manifest-path xtask/tools/Cargo.toml -- stark-soundness`).

## Steps

### R-1 Transcript chip

Implement the verifier's Fiat-Shamir duplex over the Keccak chip: absorb
field elements and digests, squeeze challenges in the cubic extension, grind
check.

Accept: the in-circuit transcript produces the same challenges as the native
verifier transcript on 1,000 random proof transcripts, byte for byte.

Done: `a_small_circuit_verifies` and every parent test replay whole native transcripts; one wrong challenge fails them. The Keccak transcript chip (`chips/transcript.rs`) stays as the circuit of the outer configuration.

### R-2 Extension field arithmetic rows

Add multiplication and inversion of the cubic extension as constrained rows
(a few base multiplications each, with the inverse as a witnessed value and a
product check).

Accept: random operand pairs agree with the native `p3-field` results, and a
row with a wrong inverse is rejected by the AIR.

Done: `the_multiplication_formula_is_the_field`, `a_corrupted_trace_is_refused`.

### R-3 Merkle path verification rows

Verify a Keccak Merkle path of a given depth against a root: one Keccak-f
call per level, left and right selected by the index bit.

Accept: valid paths of depth 1 to 24 verify in the circuit; a flipped sibling,
a flipped index bit or a wrong root is rejected.

Done: `the_circuit_checks_every_part_of_an_open_child` changes a sibling, a leaf and a root of every tree. The Keccak path chip is `chips/merkle_path.rs`.

### R-4 FRI query rows

For each query: open the committed layers, check the folding relation
`f_{i+1}(x^2) = fold(f_i(x), f_i(-x), beta_i)`, and check the final
polynomial. The number of queries and the folding arity come from the child
proof's `build_config`, as public inputs of the parent.

Accept: the circuit accepts every proof the native verifier accepts in the
test corpus and rejects a proof with one tampered FRI opening at each layer.

Done: the same test changes one opening, one commitment and one proof-of-work witness of every FRI round.

### R-5 Constraint evaluation at the out-of-domain point

Evaluate the child AIR's constraint polynomial at the sampled point from the
opened trace values and compare with the quotient opening. The child AIR is
fixed per recursion level, so its constraint evaluator is compiled into the
parent AIR (no interpreter in the circuit).

Accept: for the PulAir child, the parent accepts a valid child proof and
rejects a child proof whose trace opening is changed by one field element.

Done: the same test changes one opened value of every commitment and point, for the VM; `a_window_is_a_child_of_a_recursive_proof` for the stamp window.

### R-6 Single-child recursion

Compose R-1 to R-5 into a parent circuit that verifies exactly one child
proof and exposes the child's public inputs (the statement root of the full stamp)
as its own.

Accept: end to end, `verify(parent)` implies the child statement; the parent
proof size and prover time are measured and written to
`docs/pq/MEASUREMENTS.md`; the parent reaches 128 provable bits on its own
parameters.

Done: `a_parent_verifies_an_open_child`, `a_parent_verifies_a_hiding_child`; figures in `docs/pq/MEASUREMENTS.md`, section "Recursion".

### R-7 Aggregation of k children

Verify k child proofs in one parent (k from a fixed set, for example 8) and
expose a Merkle root over the k statements. Build a tree: windows to epochs to
handoff periods.

Accept: a tree over 64 windows verifies; swapping, dropping or duplicating a
child changes the root or fails the parent; one invalid child fails the tree.

Done: `a_tree_verifies_and_binds_the_list_of_children` on every run; the tree over 64 windows with `examples/window_tree.rs`, measured.

### R-8 Wire format and versioning

Version the proof envelope (`PROOF_FORMAT_VERSION`), bind the recursion level
and the child verification key digest into the statement, and refuse a proof
whose level or key digest is not the expected one.

Accept: a level-1 proof presented as level 0, and a proof under another
child key digest, are rejected.

Done: `RecursionEnvelope`; the end of `a_parent_over_one_child` presents another level, another key and a second encoding.

### R-9 Archive wiring

Let the archive compaction path replace a span of raw window proofs by
one aggregate when `pul_full_bytes < 0.5 * witness_bytes_in_archive` holds for
the span, and keep the raw proofs until the aggregate is confirmed.

Accept: below the threshold nothing is produced; above it the aggregate
verifies and the raw proofs may be deleted; an aggregate that does not verify
never allows deletion.

Done: `archive::confirm`; `a_window_is_a_child_of_a_recursive_proof` and `half_of_the_bytes_is_the_threshold`.

## Order and parallelism

R-1, R-2 and R-3 are independent. R-4 needs R-1, R-2 and R-3. R-5 needs R-2.
R-6 needs R-4 and R-5. R-7 needs R-6. R-8 and R-9 need R-7.

## Risks recorded

- A child costs tens of thousands of permutations: 17,719 for one VM
  execution, about 31,000 for a stamp window. With the Keccak chip (24 rows of
  2,633 columns each) one child would need over 400,000 rows of that width.
  That is why children use Poseidon; the cost of the choice is one more
  assumption, the one the note commitments already rest on.
- A tree is tied to one child shape: one AIR, one trace length, one class.
  Executions of different lengths need one tree per length.
- An independent review of the recursion circuit is required before any claim
  rests on it (audit package A5).
