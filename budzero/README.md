# BudZero: BudZKVM

STARK-provable execution for **[Budlum](https://github.com/budlum-xyz/budlum)**, the consensus of consensuses.

A compact deterministic ISA, a gas-metered VM that emits execution traces, and a [Plonky3](https://github.com/Plonky3/Plonky3) 0.8.0 STARK prover/verifier (an exactly pinned fork in `bud-proof/src/bud_stark`). Domains produce state; BudZKVM proves the computation that produced it.

[![CI](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml/badge.svg)](https://github.com/budlum-xyz/budlum/actions)
[![License: PolyForm Shield 1.0.0](https://img.shields.io/badge/License-PolyForm_Shield_1.0.0-blue.svg)](../LICENSE.md)
[![Rust](https://img.shields.io/badge/rust-stable-orange)](https://www.rust-lang.org/)

---

## Role in the stack

```
  Consensus domains (PoW / PoS / PoA / BFT / ZK)
                    │
                    ▼
         Budlum L1 settlement (proofs + bridge)
                    │
                    ▼
         ┌─────────────────────┐
         │  BudZero (this repo) │
         │  ISA · VM · STARK    │
         └─────────────────────┘
```

Budlum-core depends on `bud-isa`, `bud-vm`, and `bud-proof` directly from this
in-tree workspace (`budzero/`). L1 and proof-system compatibility now share one
repository commit. The committed `Cargo.lock` is included in the source-tree
integrity pins (`xtask/gates/pins/budzero-tree.pins`); dependency lock updates
must refresh that pin in the same commit.

---

## Workspace crates

| Crate | Purpose |
| --- | --- |
| `bud-isa` | Opcode set, encode/decode, **Production vs Testing profiles** |
| `bud-vm` | Interpreter, gas, storage ops, trace emission |
| `bud-proof` | Plonky3 AIR, prover, verifier, public inputs |
| `bud-compiler` | BudL → bytecode |
| `bud-state` | Account state + nested transaction backup stack |
| `bud-cli` / `bud-node` | Tooling |

---

## Quick start

```bash
git clone https://github.com/budlum-xyz/budlum.git
cd budlum/budzero

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

**Feature flags**

| Feature | Effect |
| --- | --- |
| default | **Production** ISA, experimental opcodes (e.g. `VerifyMerkle`) rejected at decode |
| `experimental` | Enables experimental opcodes for ZK harness / research (`bud-proof` enables this for itself) |

---

## Soundness work (honest status)

This crate set is the [`budzero/`](./) tree **inside this monorepo** (there is no separate `budlum-xyz/BudZero` checkout; this is the source). The AIR contains constraints for `VerifyMerkle` and `VerifyInference`; both remain closed under the default testnet activation. Explicit full activation is limited to tests until the opening gates pass.

| Item | Status |
| --- | --- |
| Public inputs (Z-A) | Every public input has a row in `PUBLIC_INPUT_BINDINGS` (`plonky3_air.rs`) naming its constraint; the `public-inputs-are-bound` gate refuses a row without one. `trace_len` is counted in the AIR, the event digest is a four-lane hash chain, and the 32-byte caller (syscalls 10 to 13) is proven against four public words |
| Initial image | Memory, registers and salt are hashed into the image chain; the root is a public input |
| Hiding class | `prove_hiding` uses the hiding PCS (random codewords, salted Merkle leaves, OS-seeded masks); the open class does not hide |
| 256-bit binding | `hash4` (`HashInit`/`HashAbsorb`/`HashSqueeze`) is the binding hash; `Map<K, V>` entries, shielded notes and adapter bindings use it; the `no-64-bit-binding` gate refuses a 64-bit hash on those paths |
| Faults | A fault row is proven: the program ROM is looked up and gas is constrained after it |
| Recursion | Trees over VM executions and stamp windows (`bud-proof/src/recursion`); no circuit for ML-DSA signatures or polynomial openings |
| Soundness negative taxonomy (`tests/soundness_negatives.rs`) | Four-layer suite: (1) VM-step mutation -> real prove/verify refusal, (2) Direct AIR-witness & independent Register / Memory+Storage / Program LogUp + Div(0)/Inv(0)/padding mutations -> `prove_matrix_envelope` -> verifier refusal, (3) Public-input, program & `BudL` private `witness` binding, (4) Serialized proof corruption |
| Private `witness` input (`BudL` + `bud-vm`) | `witness { name: u64 }` / `witness::name` staged in `[WITNESS_BASE, HEAP_BASE)` (`2048..4096`), proved through `initial_memory_reads` & Memory LogUp; a private witness needs the hiding class (`budzero/bud-proof/src/hiding.rs`), because the open class reveals trace values at the opened points |
| `VerifyMerkle` path AIR (Z-B) | Expansion + Poseidon round checks; pre-round currents, single-round path hash, original-only root check, expand gas |
| Valid 64-level prove | `proves_verify_merkle_over_256_bit_nodes`: one `VerifyMerkle` walk of all 64 levels proves and verifies (explicit test activation) |
| Production gate | `MainnetActivation::default()` keeps `VerifyMerkle` and `VerifyInference` closed; ISA `is_experimental()==false` |
| `VerifyInference` | Opcode and 30-round Poseidon commitment AIR (`DOMAIN_VERIFY_INFERENCE`) are present; default testnet activation stays closed |
| Termination / halt (Z-C/D) | Landed .zk |
| Storage gas (SRead/SWrite) | Higher than Load/Store; AIR aligned |
| performance benches | Planned Tur **13.5** |
| external audit | Checklist Tur **13.9** (not claimed done) |

Z-B 64-depth constraints exist. Merkle membership and inference commitment checks
remain disabled on testnet until their opening gates and independent reviews pass.
**B.U.D.** proof-of-storage productization remains a separate integration on top of
this L1 primitive.

---

## Gas (selected)

| Opcode | Gas |
| --- | --- |
| Load / Store | 3 |
| SRead | 8 |
| SWrite | 12 |
| Poseidon / VerifyMerkle | 10 |

---

## State (`bud-state`)

- Nested transactions use a **LIFO `backup_stack`** (not a single-slot backup).
- `State::save()` returns `Result` (no process-killing `expect` on I/O failure).

---

## Development gates

CI enforces:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace` (run from `budzero/`): the count is whatever CI
   measures on the current tree; it is not copied into this file, because a
   copied number drifts the moment a test is added.

The module separation rule: the BudZero count is reported on its own row in
the root README dashboard table; it is not mixed into the Core count.

No `#[allow(clippy::…)]` as a substitute for fixing lints on new work.

---

## Relationship to Budlum

The root CI runs Budlum and this complete workspace from the same checkout.
There is no external pin to drift: any prover/verifier change must pass both CI
jobs in one commit.

---

## License

PolyForm Shield 1.0.0, see [LICENSE.md](../LICENSE.md).

## See also

- [Budlum L1](https://github.com/budlum-xyz/budlum), settlement, bridge, multi-consensus
