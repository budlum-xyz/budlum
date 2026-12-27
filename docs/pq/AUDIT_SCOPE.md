# Post-quantum audit scope

Six packages. Each package names its scope, the threat it answers
(see `THREAT_MODEL.md`), and the tests and gates that carry its evidence. A
package closes when every finding of the external report has a task, and every
task has a commit SHA and a CI run number. Claim rung I-4 opens only
when all six packages are closed.

| Package | Status |
|---|---|
| A1 Signatures, account policy, key derivation | OPEN (not yet sent) |
| A2 HCLE chain | OPEN (not yet sent) |
| A3 Quantum canary alarm | OPEN (not yet sent) |
| A4 PUL-Lite, Seal Layer, regeneration | OPEN (not yet sent) |
| A5 BudZero parameters, VerifyMerkle, Poseidon set | OPEN (not yet sent) |
| A6 Network PQ layer and HPKE | OPEN (not yet sent) |

## A1 Signatures, account policy, key derivation

Scope:

- `src/crypto/scheme.rs`: scheme ids, the status ladder and the
  chain-state registry.
- `src/crypto/pq.rs`: the verification facade and the dual ML-DSA verifier
  (RustCrypto `ml-dsa` and `libcrux-ml-dsa`, portable backend), the
  disagreement metric.
- `src/crypto/auth_policy.rs`: the policy message representative, the
  three-domain verification (Ed25519, ML-DSA-87, device BUDL), the root key
  and Address V4.
- `src/crypto/authority.rs`: the `PoA` authority pair (Ed25519 and ML-DSA-87).
- `src/crypto/ctx.rs`: FIPS 204/205 context strings.
- `src/crypto/key_derivation.rs`, `crates/wallet-core`: the SHAKE256 branch
  derivation, 24-word entropy, passphrase, account and index.
- `src/core/transaction.rs`: the policy transaction (version 9) and the
  device leaf rule; `src/account_abstraction/auth_policy.rs`: the policy
  state and the policy change door.

Threat: a forged user or authority signature; a scheme confusion; a context
substitution; a reused device leaf; key branch correlation.

Evidence: `src/crypto/pq_vector_tests.rs` (ACVP, Wycheproof and known-bug
vectors), the rejection tests in `src/crypto/auth_policy.rs` and
`src/crypto/authority.rs`,
`crates/wallet-core/kat/`, gates `scheme-is-never-inferred`, `pq-ctx-is-bound`,
`wallet-node-address-agree`, `classical-crypto-is-paired`.

## A2 HCLE chain

Scope: `src/consensus/hash_chain_election.rs`, including the chain
registration and its activation delay, and the epoch randomness derivation.

Threat: leader prediction before the reveal, grinding, commitment copying,
chain exhaustion.

Evidence: unit tests in `src/consensus/hash_chain_election.rs` (valid reveal, wrong
preimage, uniqueness, activation delay, exhaustion, threshold distribution).

## A3 Quantum canary alarm

Scope: `src/security/quantum_canary.rs`, `src/security/alarm_effects.rs`, the
`CanaryCommit` and `CanaryReveal` executor arms.

Threat: a false alarm (a proof accepted that does not show the capability), a
missed alarm, front-running of a claim, a state transition that differs
between nodes.

Evidence: pinned genesis digests of the canary set, commit and reveal tests,
alarm effect tests per level.

## A4 PUL-Lite, LDF, regeneration

Scope: witness budgets and pruning (`src/consensus/budget.rs`,
`src/chain/snapshot.rs` pruning), the LDF dual-lane finality
(`src/consensus/ldf/`: lane signatures, lanes, certificate, deep lock, block
lock, echo, leak), the LMS signer (`crates/budl/src/lms.rs`), and
regeneration (`src/domain/pq_canonical.rs`, `src/chain/state_recovery/health.rs`,
`src/chain/state_recovery/mempool.rs`, `src/chain/state_recovery/stage.rs`).

Threat: a witness deleted before finality, a one-lane certificate, a deep lock
without its bridge, or a lane set change that `next_lane_set_root` does not
commit accepted, an LMS leaf reused,
a node regenerated onto a fork from a classical or unsigned source.

Evidence: witness retention (`a_witness_above_finality_is_kept`,
`a_finalized_witness_waits_for_the_retention_period` in
`src/persistence/witness_retention.rs`), the one-lane refusal
(`one_lane_alone_never_certifies` in `src/consensus/ldf/certificate.rs`), and
the state-recovery doors in `src/chain/state_recovery/stage.rs`
(`a_non_canonical_target_is_refused_and_leaves_no_trace`,
`a_target_without_its_post_quantum_seal_is_refused_and_leaves_no_trace`,
`the_forgery_door_refuses_a_target_without_its_post_quantum_seal`,
`material_is_reclassified_not_discarded`). The claims INV-06, INV-10, INV-13
and INV-14 in `CLAIMS.md` stay `planned` until their rows name evidence the
`pq-claims-are-backed` gate accepts; no document cites them before that.

## A5 BudZero parameters, VerifyMerkle, Poseidon set

Scope: `budzero/bud-proof/src/plonky3_prover.rs` (`build_config`, the
`PQ_PROFILE_*` constants), the `stark-soundness` tool, the Poseidon set in
`budzero/bud-vm` and the AIR, the 256-bit VerifyMerkle node, the
`budzero/bud-pul` chips, and the circuits added by the ZK closure work:

- the wide hash (`HashInit`, `HashAbsorb`, `HashSqueeze`) in `bud-vm` and
  `plonky3_air.rs`, and the `hash4` intrinsic and 256-bit `Map<K, V>` entries
  in `budzero/bud-compiler/src/codegen.rs`;
- the image chain that binds the initial memory, registers and salt;
- the proven fault rows and the memory and call-depth bounds;
- the 32-byte caller words (syscalls 10 to 13) and the
  `PUBLIC_INPUT_BINDINGS` table;
- the hiding PCS in `budzero/bud-proof/src/hiding.rs` and
  `budzero/bud-proof/src/bud_stark`;
- the shielded transfer circuit in `src/privacy/private_transfer_v1.rs`;
- the universal light proof circuit and its verification mode in
  `src/aggregation/universal_light_proof.rs`, and the post-quantum profile it is
  proven under, `budzero/bud-proof/src/pq.rs`;
- the recursion circuit, its child class and its trees in
  `budzero/bud-proof/src/recursion/`, and the archive rule in
  `budzero/bud-pul/src/archive.rs`;
- the leaf proof of a frame (`src/aggregation/leaf_proof.rs`) and the proof of a
  block's contract calls (`src/execution/block_proof.rs`);
- the SHA-256 subroutine and the Bitcoin header chain program in
  `src/aggregation/programs/sha256.rs` and `src/aggregation/pow_chain.rs`.

Threat: a soundness level below 128 provable bits; a 64-bit binding; a VM and
AIR mismatch; a hiding proof that reveals its witness; a public input the AIR
does not constrain.

Evidence: the `stark-soundness` tool output in `MEASUREMENTS.md`, the
`security-parameters`, `no-pairing-snark-in-verification-path`,
`no-64-bit-binding` and `public-inputs-are-bound` gates, the
`vm_air_differential` fuzz target, VM and AIR parity tests, and the proof of
concept tests in `budzero/bud-proof/tests/zk_audit_pocs.rs` and
`tests/zk_audit_pocs.rs`.

## A6 Network PQ layer and HPKE

Scope: `src/crypto/tls.rs` (rustls with aws-lc-rs, X25519MLKEM768 only), the
RPC TLS listener, `crates/bud-core/src/hpke.rs` (KEM 0x647a, HKDF-SHA256,
ChaCha20-Poly1305), the B.U.D. key package (`crates/bud-core/src/keys.rs`), the
Data market policy (`src/data_market/data_rights.rs`). Peer identity on the
transport is libp2p's Noise handshake; there is no separate ML-DSA peer
identity proof in the tree.

Threat: a classical-only key exchange, a downgrade, a recipient confusion in
HPKE, a gossip author signature treated as consensus input.

Evidence: negotiated group tests, HPKE KAT and round-trip tests, the data market
policy rejection test, the gossip author test.
