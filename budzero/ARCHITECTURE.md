# BudZKVM Architecture

BudZKVM is the execution and proving stack of Budlum: a small language, a register
virtual machine and a STARK prover over the Goldilocks field. This page says what
the code does today; `docs/pq/CLAIMS.md` lists the security claims and where each
is proven.

## 1. Programming Language: BudL (.bud)
- **Statically Typed**: Integers are Goldilocks field elements or 64-bit words.
- **ZK-Intrinsics**: `poseidon()` (one 64-bit lane, not for binding), `hash4()` (the
  256-bit machine hash, returned as a `Digest4` of four words), `constrain()` and
  `emit()`.
- **State Management**: `storage` blocks and `Map<K, V>`. A map entry lives in an
  eight-slot block chosen by the 256-bit `hash4` digest of `(map, key)`; the block
  stores the digest next to the value, so two keys can share a block only through a
  256-bit collision, and an entry held by another key is refused.

## 2. Compiler Pipeline
- **Lexer**: Tokenizes source using `logos`.
- **Parser**: Recursive descent parser building an Abstract Syntax Tree (AST).
- **Sema**: Semantic analyzer for symbol resolution and type checking.
- **Codegen**: Translates AST to Bud-ISA bytecode with jump patching.

## 3. Virtual Machine: BudVM
- **Register-based ISA**: 32 general-purpose 64-bit registers.
- **Execution Trace**: Records every state transition (PC, registers, opcodes) for proving.
- **Syscalls**: Host-provided context. The caller is a 256-bit word read through
  syscalls 10 to 13; the AIR binds each word to the public statement.
- **Events**: `Log` values are folded into a four-lane hash chain whose final value is
  a public input.

## 4. Proving Layer: bud-proof
- **AIR**: `plonky3_air.rs` constrains the CPU, memory, storage, the wide hash and
  the image chain. Every public input is listed in `PUBLIC_INPUT_BINDINGS` with the
  constraint that binds it.
- **STARK Prover**: Plonky3 0.8.0 (pinned fork in `bud_stark`), Keccak-256 Merkle
  commitments, FRI over the cubic extension of Goldilocks. The measured soundness is
  in `docs/pq/MEASUREMENTS.md`.
- **Initial image**: the memory, registers and salt the program starts from are
  hashed into the image chain and bound to the initial state root.
- **Hiding class**: `prove_hiding` and `prove_hiding_salted` use the hiding PCS
  (random codewords and salted Merkle leaves).
- **Post-quantum profile**: `prove_pq` and `verify_pq` use Keccak-512, the degree 5
  extension and rate 1/16. The universal light proof is built with it.
- **Recursion** (`bud-proof/src/recursion`): a tree of proofs checks child proofs in
  the AIR, FRI included. Its inner commitments use Poseidon. `prove_batch` proves a
  list of executions, one tree per trace height. The plan and what each step holds
  is in `docs/pq/RECURSION_PLAN.md`.
- **Aggregation in the node**: a frame folds verified results under a bonded
  aggregator signature with a fraud challenge (`src/aggregation/fraud.rs`). For
  program claims `src/aggregation/leaf_proof.rs` replaces that trust by a recursive
  proof; signature and polynomial claims have no circuit.

## 5. State Layer: bud-state
- **Merkle Roots**: a depth-64 sparse Merkle tree over Keccak-256 with leaf and node
  domain bytes.
- **Account Model**: Tracking nonces and balances.

## Execution Flow
`Source (.bud)` -> `Bytecode` -> `VM Execution` -> `Trace` -> `STARK Proof` -> `Verifier`
