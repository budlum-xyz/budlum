# Post-quantum audit scope

Thirteen packages: the original six and seven for locked dual finality (`LDF_DESIGN.md`). Each package names its scope, the threat it answers
(see `THREAT_MODEL.md`), and the tests and gates that carry its evidence. A
package closes when every finding of the external report has a task, and every
task has a commit SHA and a CI run number. Claim rung I-4 opens only
when all thirteen packages are closed. The hardware requirement for mainnet
key custody is decided during the external audit; until then no document
makes a hardware claim.

| Package | Status |
|---|---|
| A1 Signatures, composite, key derivation | OPEN (not yet sent) |
| A2 election chain | OPEN (not yet sent) |
| A3 Frost Alarm (canaries) | OPEN (not yet sent) |
| A4 PUL-Lite, Seal Layer, regeneration | OPEN (not yet sent) |
| A5 BudZero parameters, VerifyMerkle, Poseidon set | OPEN (not yet sent) |
| A6 Network PQ layer and HPKE | OPEN (not yet sent) |
| A7 BUDL | OPEN (not yet sent) |
| A8 LMS integration | OPEN (not yet sent) |
| A9 Delay ladder | OPEN (not yet sent) |
| A10 LDF protocol | OPEN (not yet sent) |
| A11 `AuthPolicy` and address version 4 | OPEN (not yet sent) |
| A12 Decision engine and guardrails | OPEN (not yet sent) |
| A13 Epoch proof circuit | OPEN (not yet sent) |

## A1 Signatures, composite, key derivation

Scope:

- `src/crypto/scheme.rs`: scheme ids, suites, the status ladder and the
  chain-state registry.
- `src/crypto/pq.rs`: the verification facade and the dual ML-DSA verifier
  (RustCrypto `ml-dsa` and `libcrux-ml-dsa`, portable backend), the
  disagreement metric.
- `src/crypto/composite.rs`: the composite message representative and the
  two-component verification.
- `src/crypto/ctx.rs`: FIPS 204/205 context strings.
- `src/crypto/key_derivation.rs`, `crates/wallet-core`: the SHAKE256 branch
  derivation, 24-word entropy, passphrase, account and index.
- `src/crypto/address_v3.rs`: address V3.
- `src/core/transaction.rs`, `src/core/tx_bundle.rs`: TxV7, TxV8, bundles,
  recovery rotation.

Threat: a forged user or validator signature; a scheme confusion; a context or
suite substitution; key branch correlation.

Evidence: `src/crypto/pq_vector_tests.rs` (ACVP, Wycheproof and known-bug
vectors), composite rejection tests in `src/crypto/composite.rs`,
`crates/wallet-core/kat/`, gates `scheme-is-never-inferred`, `pq-ctx-is-bound`,
`wallet-node-address-agree`, `classical-crypto-is-paired`.

## A2 election chain

Scope: `src/consensus/hash_chain_election.rs`, the registration binding in
`src/consensus/registration.rs`, and the epoch randomness derivation.

Threat: leader prediction before the reveal, grinding, commitment copying,
chain exhaustion.

Evidence: unit tests in `src/consensus/hash_chain_election.rs` (valid reveal, wrong
preimage, uniqueness, activation delay, exhaustion, threshold distribution).

## A3 Frost Alarm (canaries)

Scope: `src/security/quantum_canary.rs`, `src/security/alarm_effects.rs`, the
`CanaryCommit` and `CanaryReveal` executor arms.

Threat: a false alarm (a proof accepted that does not show the capability), a
missed alarm, front-running of a claim, a state transition that differs
between nodes.

Evidence: pinned genesis digests of the canary set, commit and reveal tests,
alarm effect tests per level.

## A4 PUL-Lite, Seal Layer, regeneration

Scope: witness budgets and pruning (`src/consensus/budget.rs`,
`src/chain/snapshot.rs` pruning), the Handoff Certificate
(`src/consensus/handoff.rs`), and regeneration from the three levels of locked
dual finality (`src/domain/pq_canonical.rs`: deep lock, LDF certificate, block
lock), `regen_health.rs`, `regen_mempool.rs`, `regeneration_stage.rs`. Anchor
V2, the Root Seal, the cold committee and resealing were removed; the deep lock
of package A10 replaces them.

Threat: a witness deleted before finality, a below-threshold handoff accepted,
a node regenerated onto a fork from a classical or unsigned source, a deep lock
taken without the bridge rule.

Evidence: INV-06, INV-10, INV-13 and INV-14 tests (see `CLAIMS.md`).

## A5 BudZero parameters, VerifyMerkle, Poseidon set

Scope: `budzero/bud-proof/src/plonky3_prover.rs` (`build_config`), the
`stark-soundness` tool, the Poseidon set in `budzero/bud-vm` and the AIR,
the 256-bit VerifyMerkle node, the `budzero/bud-pul` chips.

Threat: a soundness level below 128 provable bits; a 64-bit binding; a VM and
AIR mismatch.

Evidence: the `stark-soundness` tool output in `MEASUREMENTS.md`, the
`security-parameters` and `no-pairing-snark-in-verification-path` gates, VM
and AIR parity tests.

## A6 Network PQ layer and HPKE

Scope: `src/crypto/tls.rs` (rustls with aws-lc-rs, X25519MLKEM768 only), the
RPC TLS listener, `src/crypto/hpke.rs` (KEM 0x647a, HKDF-SHA256,
ChaCha20-Poly1305), the B.U.D. key package (`src/storage/view_grant.rs`), the
Pollen policy (`src/pollen/data_rights.rs`). The ML-DSA peer identity proof
in `src/network/peer_auth.rs` is not called from the transport and is
therefore outside the layer that is enforced today.

Threat: a classical-only key exchange, a downgrade, a recipient confusion in
HPKE, a gossip author signature treated as consensus input.

Evidence: negotiated group tests, HPKE KAT and round-trip tests, the Pollen
policy rejection test, the gossip author test.

## A7 BUDL

Scope: `crates/budl` (FIPS 205 XMSS layer over SHAKE-256, WOTS+ with
checksum, leaf map, seed chain and ratchet, sign-once stores, ownership and
handover messages).

Threat: a forgery under a used or unused leaf; a second signature released on
a used leaf after a crash or a restored backup; a leaf-map confusion; a seed
that survives the ratchet.

Evidence: the round-trip, refusal, checksum, domination, sign-once, crash and
restored-backup tests in `crates/budl/src/tests.rs`, the frozen known-answer
digest, the fuzz target, the used-leaf canary.

## A8 LMS integration

Scope: `src/crypto/lms/` (RFC 8554 verifier and signer, counter state,
double-use evidence), the work-lane key record in `src/ldf/work_lane.rs`.

Threat: a counter reused on one fork; a backup that rewinds the counter; a
signature accepted under the wrong parameter set.

Evidence: `src/crypto/lms/tests.rs`, the LMS canary, `the_counter_rule_refuses_reuse_on_one_fork`.

## A9 Delay ladder

Scope: `src/consensus/poh.rs` (tick and absorb, parallel segment
verification, calibration), the ladder fields of the block lock.

Threat: a ladder computed faster than the parameters assume; a segment that
verifies without being computed.

Evidence: tick and absorb vectors, segment verification tests, the hardware
ratio measurement obligation in `LDF_DESIGN.md`.

## A10 LDF protocol

Scope: `src/ldf/` (votes and commitments, commitment tree, certificate and
mutual lock, block lock, attestations, deep lock and bridge rule, light
client, evidence mode, fork choice, grade, keys and handovers, slashing,
witness store, work lane).

Threat: a single-lane certificate; an opening counted without being present;
an attestation that does not bind the signing lane's state; a deep lock that
bridges on fewer than a third of the previous sets; a slash executed under a
hash-signature alarm.

Evidence: `src/ldf/tests.rs` and the module tests under `src/ldf/`.

## A11 `AuthPolicy` and address version 4

Scope: `src/crypto/auth_policy.rs` (policy digest, address derivation,
network minimum, restricted mode, account operations, delays and vetoes,
device counters) and derivation version 2 in `src/crypto/key_derivation.rs`
(two root secrets, the separate root seed, the per-device BUDL era master,
the wallet's mirror of the policy digest and the version-4 address).

Threat: a domain signature removed or moved to another transaction; a policy
below the minimum that still moves value; a recovery that skips its veto; a
wallet whose address differs from the node's for the same policy; a root key
that a thief of the transaction phrase can also derive without being warned.

Evidence: the tests in `src/crypto/auth_policy.rs` (among them
`the_wallet_mirror_derives_the_policy_address`) and in
`src/crypto/key_derivation.rs`.

## A12 Decision engine and guardrails

Scope: `Proposal::finalize` and the proposal types in
`src/core/governance.rs`, `src/ldf/policy.rs`, `HARD_GUARDRAILS` in
`src/core/constitution.rs`.

Threat: a decision without two thirds of a lane; a guardrail weakened by a
decision; a parameter outside its coded bounds.

Evidence: `early_close_needs_two_thirds_of_each_lane`, the nine guardrail
tests named in the `governance-invariants` gate, the tests in
`src/ldf/policy.rs`.

## A13 Epoch proof circuit

Scope: the shadow epoch circuit (fixed-function, Keccak chip with a lookup
to the step table, segment bound), its verifier and parameter set.

Threat: an accepted proof of a false statement; a segment overlap; a weight
sum that does not reach the quorum.

Evidence: the proof canary; the corrupted-witness, fuzz and differential tests
the circuit must carry before `Shadow` can be decided.
