# UEL Execution Limits and Launch Refusal Matrix

This table records every intentional launch execution boundary and upstream
feature exclusion. Every row names the module that enforces the refusal and the
automated test that locks it.

## Engine or model

A boundary means something different for an environment that executes deployed
code and for one that only stores it. An *engine* executes the code a user
deploys; a *model* validates and stores it and runs only built-in handlers. The
refusals below hold for both, but a model refuses nothing a deployed program
could do, because no deployed program runs.

| Environment | Engine or model | What runs today | Module |
|---|---|---|---|
| EVM (`0x01`) | Engine | An in-tree interpreter of a subset of the Prague opcode set executes deployed bytecode | `src/execution/coordinator/evm_ee.rs` |
| WASM (`0x02`) | Model | Modules are validated and stored; built-in CosmWasm-style handlers (CW20, CW721, universal calls) run, deployed contract code does not | `src/execution/coordinator/wasm_ee.rs` |
| SVM (`0x03`) | Model | ELF programs are validated and stored; built-in programs run, and a call to a deployed program returns without executing it: there is no SBPF interpreter | `src/execution/coordinator/svm_ee.rs` |
| Move (`0x04`) | Model | A framework subset (`aptos_account`, `coin`, `fungible_asset`, `randomness`) runs natively; deployed module bytecode is not executed | `src/execution/coordinator/move_ee.rs` |
| BudZero (`0x00`) | Engine | The BudZKVM executes deployed programs and proves them | `src/execution/budzero_ee/mod.rs` |

## Refusal matrix

| Environment | Excluded or Bounded Feature | Rationale | Enforcing Module | Verification Test |
|---|---|---|---|---|
| EVM (`0x01`) | EIP-4844 type-3 blob transactions (`BLOBHASH`, `BLOBBASEFEE`) | Object storage lives in B.U.D. 3.0 rather than ephemeral EVM blobs | `src/execution/coordinator/foreign/ethereum.rs` | `evm_blob_tx_refused` |
| EVM (`0x01`) | `SELFDESTRUCT` full account deletion | Prague EIP-6780 semantics apply; full code deletion outside same-tx creation is disabled | `src/execution/coordinator/evm_ee.rs` | `uel_conformance_evm` |
| EVM (`0x01`) | EIP-3860 initcode above `49,152` bytes | Bounds deploy metering and worker frame size | `src/execution/coordinator/evm_ee.rs` | `uel_conformance_evm` |
| Ethereum RPC | `eth_getProof` (`-32601` Method not found) | `execution_root` is a depth-256 sparse binary Merkle tree, not an Ethereum hexary MPT; proofs are served by `bud_getExecutionProof` | `src/rpc/compat/ethereum.rs` | `eth_get_proof_returns_method_not_found` |
| WASM (`0x02`) | Floating-point value types (`f32`, `f64`), float opcodes (`0x2a..0x2b`, `0x38..0x39`, `0x43..0x44`, `0x5b..0x66`, `0x8b..0xa6`, `0xb2..0xbf`), and `0xfc:0..=7` `trunc_sat` | Prevents NaN payload non-determinism across x86_64 and aarch64 | `src/execution/coordinator/wasm_ee.rs` | `wasm_float_code_refused` |
| WASM (`0x02`) | Linear memory above `1,024` pages (`64 MiB`) | Bounds worker memory per contract invocation | `src/execution/coordinator/wasm_ee.rs` | `uel_conformance_wasm` |
| WASM (`0x02`) | IBC entry points (`ibc_*`) and `StakingMsg` / `DistributionMsg` / `GovMsg` / `IbcMsg` | Cross-domain settlement and staking belong to Budlum native consensus | `src/execution/coordinator/wasm_ee.rs` | `wasm_ibc_entry_points_refused` |
| SVM (`0x03`) | SBPF JIT compilation (`jit_enabled = false`) | Guarantees cross-architecture interpreter determinism and eliminates JIT gadget surface | `src/execution/coordinator/svm_ee.rs` | `svm_jit_is_disabled` |
| SVM (`0x03`) | Solana Vote and Stake built-in programs | Consensus voting and validator staking belong exclusively to Budlum native validator seats | `src/execution/coordinator/svm_ee.rs` | `uel_conformance_svm` |
| Move (`0x04`) | Block-STM parallel execution (`block_stm_parallel = false`) | Sequential deterministic execution at T-Launch (parallel scheduling is not enabled) | `src/execution/coordinator/move_ee.rs` | `move_sequential_randomness_staking_refusal_and_universal_call` |
| Move (`0x04`) | Aptos staking and governance framework modules (`0x1::stake`, `0x1::aptos_governance`, `0x1::voting`, `0x1::delegation_pool`) | Staking and governance belong to Budlum native protocol | `src/execution/coordinator/move_ee.rs` | `uel_conformance_move` |
| Move (`0x04`) | Aptos OIDC keyless accounts | Classical/OIDC witness complexity excluded at T-Launch | `src/execution/coordinator/foreign/aptos.rs` | `uel_foreign_tx_replay_refused` |
| BudZero (`0x00`) | `VerifyMerkle` closed in the default production profile; `VerifyInference` independently active | The path proof does not bind a challenged shard, so no storage credit or slashing follows from it; testnet `45261` cannot opt into `full()` | `budzero/bud-isa/src/lib.rs`, `budzero/bud-cli/src/main.rs`, `src/execution/budzero_ee/mod.rs` | `verify_merkle_is_closed_on_testnet`, `verify_inference_is_active_on_testnet`, `testnet_rejects_noncanonical_activation` |
| All EEs | Cross-environment re-entrancy (`A -> B -> A`) and call depth `> 8` | Each stateless worker holds one execution stack at T-Launch (`ReentrancyForbidden`) | `src/execution/coordinator/overlay.rs` | `uel_reentrancy_forbidden`, `uel_depth_limit` |
| Foreign Lane | Classical foreign account touching post-quantum holdings (K-3) | Prevents quantum key compromise of classical ECDSA/Ed25519 accounts from draining PQ holdings | `src/execution/coordinator/foreign/mod.rs` | `foreign_account_cannot_touch_pq_holding` | <!-- claim:L-WALLET-01 -->

---

# Universal Execution Layer Resource Limits and Cross-Architecture Determinism

This document specifies the deterministic gas bounds, memory ceilings, call-depth
limits, and cross-architecture (`x86_64` and `aarch64`) execution rules enforced
across Budlum's execution environments.

## 1. Per-Transaction and Per-Block Ceilings

| Limit | Value | Scope | Notes |
|---|---:|---|---|
| Maximum block gas | `60,000,000` | Per block | Shared hard BGU ceiling; `BLOCK_BGU_LIMIT` in `src/execution/coordinator/gas.rs` |
| Maximum single-transaction gas | `15,000,000` | Per transaction | Prevents single-call block monopolization |
| BudZero per-block soft contract gas | `60,000,000` | BudZero contract calls | `MAX_BLOCK_CONTRACT_GAS`; exactly sixty full `1,000,000`-BGU calls, with the next refused before execution |
| Maximum cross-environment call depth | `8` | `UniversalCall` stack | Bounds nested EVM <-> WASM <-> SVM <-> Move invocations |
| Worker linear memory ceiling | `64 MiB` | Per EE worker invocation | Enforced identically on `x86_64` and `aarch64` |
| Maximum contract / module bytecode | `512 KiB` | Deploy / store | Applies to EVM initcode, CosmWasm `.wasm`, SVM ELF, and Move modules |
| Base transfer gas | `21,000` | Native / EVM | Matches `config/testnet-genesis.json` `gas_schedule.transfer_gas` |
| Per-byte calldata gas | `1` | All envelopes | Matches `gas_schedule.gas_per_byte` |
| Post-quantum signature verification gas | `500` | `ML-DSA-65` | Matches `gas_schedule.gas_per_signature` | <!-- claim:L-FINALITY-01 -->

## 2. Cross-Architecture Determinism Rules (`x86_64` == `aarch64`)

1. **Zero floating-point instructions in consensus or contract execution:** WASM float
 opcodes and host floating-point arithmetic are rejected at validation time so NaN
 payload differences between `x86_64` and `aarch64` never arise.
2. **Canonical integer serialization:** All state commitments, gas counters, and cross-EE
 `UniversalCall` envelopes encode integers in explicit little-endian fixed-width fields
 (`u64` / `u128`), never target-dependent `usize`.
3. **Failure-atomic call frames:** Every nested `UniversalCall` executes against a candidate
 state overlay; any frame revert rolls back its child state mutations while charging
 exact consumed gas.

## 3. BudZero Block-Budget Reconciliation 

The former BudZero soft budget was `64 * DEFAULT_CONTRACT_GAS_LIMIT`, or
`64,000,000` BGU at one BudZero gas per BGU. That exceeded the `60,000,000`-BGU
hard block limit. `MAX_BLOCK_CONTRACT_GAS` now equals that hard limit: sixty full
contract calls are admissible and the sixty-first is refused before execution.
A compile-time assertion prevents a per-call limit above one block, and
`src/tests/conformance_locks.rs` locks the native coordinator, BudZero soft cap,
external conformance-runner constant, this table and the 60/61-call boundary.

The 60,000,000 block-gas ceiling is the value the native coordinator, the BudZero soft cap
and the external conformance runner all agree on; the 60/61-call boundary is pinned by the
conformance lock rather than by documentation.
This budget correction is not evidence that the upstream ecosystem conformance
packages or cross-architecture nightly matrix have passed.
