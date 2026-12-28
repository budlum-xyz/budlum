# Universal Execution Layer (`UEL`)

Budlum executes unmodified contracts from multiple virtual-machine ecosystems
against one post-quantum consensus ledger and one sparse-Merkle state root <!-- claim:S-I0 -->
(`execution_root`).

## 1. Out-of-Process Worker Isolation

The validating node (`budlum-core`) compiles with `[profile.release] panic = "abort"`.
Running guest virtual machines inside the node process would allow a single
deterministic engine panic to abort every validator on the same block.

Every execution environment therefore runs in a dedicated worker binary
(`budlum-ee-budzero`, `budlum-ee-evm`, `budlum-ee-wasm`, `budlum-ee-svm`,
`budlum-ee-move`) compiled with `[profile.release] panic = "unwind"` (enforced
by the `ee-workers-build-with-unwind` CI gate) and supervised by
`src/execution/coordinator/worker.rs` over Unix domain sockets
(`crates/uel-abi`):

- Per-request wall-clock watchdog: `2s` (`WATCHDOG` in `crates/uel-abi/src/transport.rs`).
 A missed watchdog is a transport failure (below), never a receipt: the
 wall clock decides whether a block attempt is retried, not what it computes
 (`uel_abi_watchdog_trips_the_nondeterministic_class`).
- Per-worker address-space ceiling: `4 GiB` (`WORKER_RLIMIT_AS_BYTES`).
- Deterministic refusal (`Revert`, `OutOfGas`, `InvalidCode`, `EeRefusal`):
 transaction overlay frame is discarded, gas is charged, block continues.
- Caught deterministic engine panic (`EeFault { ee, panic_digest }`):
 transaction overlay is discarded, full `gas_limit` is charged, worker
 reconnects/restarts, `budlum_ee_fault_total{ee}` increments, block continues.
- Non-deterministic worker death (`WorkerError::Transport`):
 the entire block attempt is discarded without committing state, workers are
 restarted, and the block is retried up to `3` times (`MAX_BLOCK_WORKER_RETRIES`).
 After three consecutive transport failures the node halts fail-closed.

## 2. Coordinator State Access and Block Read Cache

Workers hold zero persistent state. Every storage read and write passes through
`HostRead` / `HostApi` into `src/execution/coordinator/overlay.rs`:

- `OverlayCore` maintains a nested call-frame stack (`MAX_UNIVERSAL_CALL_DEPTH = 8`)
 with cross-environment reentrancy protection (`ReentrancyForbidden`) and the
 EIP-150 `63/64` stipend cap.
- `BlockReadCache` caches clean `(namespace, key)` reads in the node process
 across transactions within the same block and updates entries atomically on
 root transaction commit, eliminating repeated storage lookups over IPC. Single-process `sled` / RocksDB ownership stays strictly inside
 the node process; IPC read round-trips over local `AF_UNIX` streams stay
 sub-100 microseconds for uncached keys and sub-microsecond on `BlockReadCache`
 hits.

## 3. Unified Account, Alias, and BUD Unit Model

All environments share the single Budlum BUD supply:

- Each `Account` stores whole atoms (`balance: u64`, `10^-6 BUD`) plus
 sub-atom fractional attoBUD (`frac_attos: u64 < 10^12`, `10^-18 BUD`).
- Exact account value is `balance * 10^12 + frac_attos` attoBUD, conserved
 across every environment (`EVM` wei `10^0`, `SVM` lamport `10^9`, `Move`
 octa `10^10`, `WASM` `ubud` `10^12`, `BudZero` atom `10^12`).
- Local post-quantum accounts (`Address` V3) derive deterministic key-free <!-- claim:L-WALLET-01 -->
 aliases in every environment (`uel/alias`), including off-curve PDA-style
 `SVM` aliases (`CompressedEdwardsY::decompress.is_none`).
- BUD sent to a registered alias reaches its owner at once. BUD sent to an alias
 its owner has not registered yet waits on a keyless account and is paid out by
 the transaction that registers the alias
 (`an_alias_spends_and_receives_for_its_owner`).
- A frame pays only from the contract it runs, or, in the root frame, from the
 transaction sender. A target that signs, or the alias of one, is never the
 payer (`a_frame_never_pays_from_an_account_that_signs`). An EVM contract that is
 itself called by another contract therefore cannot send BUD: its `CALL`
 returns `0` and its caller goes on
 (`a_recipient_the_host_refuses_does_not_undo_its_caller`).
- A value-bearing call into the EVM names a 20-byte target, from a transaction
 and from another environment alike.

## 4. Universal Gas (`BGU`) and Fee Split

- Block limit: `60,000,000 BGU`; EIP-1559 target: `30,000,000 BGU` (`12.5%` max
 per-block base-fee step). The fee stays the same within a block and moves once,
 when the block ends, by what all of its calls used.
- State growth: `EVM` and `WASM` price the bytes they store in their own schedules. For
 `SVM`, `Move` and `BudZero` the host charges `16 BGU` per byte of key and value written
 and `1 BGU` per byte of key and value read; reads cost the same in the devnet-only
 environments. A call that cannot pay for a read ends out of gas.
- Environment soft caps: `EVM = 30M BGU`, `WASM = 24M BGU`, `SVM = 24M BGU`,
 `Move = 24M BGU`, `BudZero = MAX_BLOCK_CONTRACT_GAS`.
- Fee distribution (`settle_uel_fee_attos` in `src/execution/coordinator/gas.rs`): `10%` of base fee burned, `90%` of
 base fee routed to `reward_pool`, `100%` of priority tip routed to the block
 producer (`the_priority_fee_of_a_call_goes_to_the_producer`). A block without a
 producer leaves the tip to `reward_pool` too.

- A block counts every contract call against the `60,000,000 BGU` limit before it
 executes: an envelope at the gas limit it names, a BudZero call at 1,000,000.
- Storage deposit: a row is priced by its key and its value; stateful BudZero
 calls pay it as UEL transactions do.

## 5. Sparse-Merkle State Commitment (`execution_root`) and Stateful Contracts

Twelve canonical namespaces (`ee/evm/{account,code,storage}`,
`ee/wasm/{code,contract,store}`, `ee/svm/account`, `ee/move/state`,
`ee/budzero/{program,storage}`, `uel/alias`, `uel/assets`) commit into seven
256-depth sparse binary Merkle sub-trees folded with `u64`-LE length prefixes
under `BDLM_UEL_ROOT_V1`. The staged EVM imports, the storage deposit rate and
a digest of the frozen environments, the base fee and the foreign lane fold in
after the groups when they are not at their defaults, and a proof from
`bud_getExecutionProof` carries them. Stateful `ContractCall` (`BDLM_UEL_STATEFUL_V1`)
deploys persistent BudZero programs to deterministic contract addresses and
persists contract storage across transactions without running validator-side
STARK proving on every call.

## 6. EVM Execution Environment and Foreign Envelope

- Pinned EVM engine: `revm = "=43.0.3"` (`budlum-ee-evm` worker in `execution/evm/`).
- Supported EVM hardfork: **`Osaka`** (`SpecId::OSAKA`, the latest stable hardfork
 in `revm` `43.0.3`; experimental `Amsterdam` is disabled).
- Chain ID: `45261` (`EIP-155`). Accepted transaction types: Type `0` (EIP-155
 replay-protected only), Type `1` (`EIP-2930`), Type `2` (`EIP-1559`), and Type `4`
 (`EIP-7702`). Type `3` (`EIP-4844` blob transactions) is deterministically refused.
- Classical-signature custody boundary: `Foreign::Ethereum`
 accounts carry `QuantumClass::Classical` and can move only their own foreign
 account holdings; they cannot debit any `QuantumClass::PostQuantum` native
 account. A dual-signed `Adopt` operation (`BDLM_FOREIGN_ADOPT_V1`) sweeps
 foreign holdings into a post-quantum `Address` V3 once and remains open even <!-- claim:L-WALLET-01 -->
 under `QuantumAlertLevel::Isolated`. What is paid to the adopted account later can be
 swept again, to the same `Address` only.
- The lane follows the chain's alarm in the block that raises or lifts it: at
 Restrict it takes only adoptions and direct transfers to a post-quantum <!-- claim:L-ALARM-01 -->
 account, at Isolate only adoptions.
- Universal Call precompile skeleton: `0x000000000000000000000000000000000000B001`
 (`contracts/uel/BudlumUniversal.sol`).

## 7. Ethereum JSON-RPC Compatibility Gateway

- No listener of its own: the methods the node serves are the opening table of
 `src/rpc/compat/ethereum/opening.rs` on the node's RPC listeners
 (`docs/RPC_COMPAT.md`). The gateway module `src/rpc/compat/ethereum.rs` is a
 library the tests drive; no node opens a socket for it.
- Method classification table: `src/rpc/compat/ethereum/method_class.rs`
 (`ETH_METHOD_CLASSES`). `debug_traceTransaction` and `debug_traceCall` are
 classed for the loopback operator listener (`127.0.0.1:18557`) and refuse there:
 no re-execution trace exists, so the answer names `bud_getTransactionReceipt`
 and `bud_txPrecheck` instead of an invented gas figure.
- Block `stateRoot` semantics: the `stateRoot` field
 returned by `eth_getBlockByNumber`, `eth_getBlockByHash`, and `newHeads` is
 Budlum's sparse-Merkle `execution_root` (`BDLM_UEL_ROOT_V1`), **not** an Ethereum
 hexary Patricia MPT root. Consequently, `eth_getProof` deterministically returns
 JSON-RPC `-32601` (`Method not found`) and directs callers to `bud_getExecutionProof`.

## 8. WASM (CosmWasm ABI) and Cosmos Compatibility Gateway

- Out-of-process worker: `budlum-ee-wasm` (`execution/wasm/`, `wasmi = "=2.0.3"`),
 floating-point instructions forbidden (`floats(false)`), 64 MiB linear-memory limit,
 IBC entry points and `StakingMsg` / `DistributionMsg` / `GovMsg` / `IbcMsg` refused.
- What the worker charges beside `1 fuel = 1 BGU`: `1 BGU` per byte of module and
 storage a call loads, `200 BGU` per byte of an entry stored or removed, with the
 contract's address in front of its key, `100 BGU` plus
 `1 BGU` per byte for each memory region a host function copies, and `8 BGU` per
 logged byte. A store is read no further than the call can pay for
 (`a_store_is_read_only_as_far_as_it_is_paid_for`). A query a contract makes runs on that contract's own fuel, at most
 `8` contracts deep.
- The coordinator charges a callee's gas while the callee runs. A worker counts it
 against its own limit and does not charge it again.
- Foreign transaction lane: `Foreign::Cosmos` (`src/execution/coordinator/foreign/cosmos.rs`),
 `cosmos.tx.v1beta1.TxRaw` under `SIGN_MODE_DIRECT` (`budlum-testnet-1`).
- Gateway (`src/rpc/compat/cosmos.rs`): the CometBFT JSON-RPC and Cosmos LCD REST
 subsets are a library the tests drive. No node opens a socket for them.

## 9. Universal Call and Universal Asset Registry

- Synchronous cross-VM calls (`src/execution/coordinator/universal_call.rs`):
 max cross-EE depth `8`, Phase-1 `ReentrancyForbidden`, `is_static` write prohibition,
 EVM precompile `0x000000000000000000000000000000000000B001` (`contracts/uel/BudlumUniversal.sol`)
 emitting `UniversalCallExecuted(uint8,bytes,bool)`, WASM `BudlumMsg::UniversalCall`,
 and BudZero syscall `0x40` (`UNIVERSAL_CALL`).
- A contract of the EVM worker can pay into another environment what it held when the
 transaction began and what the transaction itself brought it. BUD another contract paid it
 within the same transaction can leave from the next one on: until then `0x...B001` reverts
 and the money stays where it is
 (`money_in_random_call_trees_is_where_the_book_has_it`).
- Universal Asset Registry (`src/execution/coordinator/assets/`): `uel/assets`
 namespace, `RegisterAsset`, `CreatePointer`, and stateless CW20/ERC-20 & CW721/ERC-721
 pointers whose balances and allowances live exclusively in the home environment.
 A pointer to an EVM token reverts when the token answers `false`, as ERC-20 allows it
 to, and not only when it reverts
 (`a_token_that_answers_false_does_not_pay_through_a_pointer`).

## 10. SVM Execution Environment

- Out-of-process worker: `budlum-ee-svm` (`execution/svm/`, `solana-sbpf = "=0.10.0"`
 with `default-features = false` so JIT is disabled at compile time).
- Built-in programs: System, SPL Token, Token-2022, Associated Token Account, Memo,
 BPF Upgradeable Loader, and Universal Call (`SHA256("BDLM_SVM_UNIVERSAL_PROGRAM_V1")`).
 Solana `Vote` and `Stake` programs are deterministically refused.

## 11. Move (Aptos) Execution Environment and Foreign Envelope

- Out-of-process worker: `budlum-ee-move` (`execution/move/`, `EeId::MOVE = 0x04`,
 `BLOCK_STM_ENABLED = false`, `1 Aptos gas unit = 100 BGU`, `1 octa = 10^10 attoBUD`),
 with `0xBD` local-alias authentication-key scheme byte verified unused against pinned
 `aptos-core` (`81d89f428fe8e4b69d53b4916993e9a930afc37c`), `0x1` staking/governance
 modules disabled, `0x1::randomness` bound to `BlockContext`, and
 `0x1::budlum_universal::call`.
- A module stores and emits only types it declares, named in full
 (`0x<64 hex digits>::module::Type`). A script declares none and can do neither. Byte
 arguments of `0x1::budlum_universal::call` are BCS and nothing else.
- Foreign envelope (`src/execution/coordinator/foreign/aptos.rs`): BCS `SignedTransaction`
 for chain ID `205` (`45261 mod 256`), verifying `Ed25519`, `MultiEd25519`, and
 `SingleKey` (`Ed25519` / `Secp256k1Ecdsa`) authenticators while refusing OIDC keyless
 accounts, expired timestamps, and sequence-number replays (`uel_foreign_tx_replay_refused`, its Aptos leg).

## 12. Conformance, Gas Calibration, and Cross-Architecture Determinism

- Conformance runner: `budlum-ee-conformance` (`execution/conformance/`), exercising
 `uel_conformance_{budzero,evm,wasm,svm,move}`, `uel_gas_calibration_bound`
 (`1 BGU <= 16 ns` p95 in `--release`), and `uel_cross_arch_roots_equal`.
- Nightly cross-arch gate: `.github/workflows/conformance-nightly.yml` compares
 `UEL_EXECUTION_ROOT` byte-for-byte between `ubuntu-24.04` (`x86_64`) and
 `ubuntu-24.04-arm` (`aarch64`).

## 13. SVM and Move Stateless Pointers & Cross-Environment Reentrancy Guard

- EVM and WASM pointers are launch features. SVM, Move, and later catalog
 pointer targets are closed on public testnet and mainnet; unknown chain ids
 fail closed (`svm_move_pointer_policy_is_closed_on_testnet`). Devnet retains the
 explicit conformance path.
- Stateless pointer codecs in `execution/svm/src/pointer/` and `execution/move/src/pointer/`
 plus 4-way coordinator translation remain testable on devnet
 (`svm_pointer_holds_no_balance`, `move_pointer_holds_no_balance`,
 `pointer_allowance_lives_at_home`).
- Cross-environment reentrancy prohibition
 remains enforced (`ReentrancyForbidden`,
 `uel_reentrancy_forbidden`).

## 14. Deterministic Access-Set Parallel Block Execution

- Height-gated (`ParallelSchedulerPolicy` in `src/execution/coordinator/scheduler/`):
 closed at public-testnet launch (`parallel_scheduler_is_closed_on_testnet`).
 Explicitly activated blocks run as deterministic access-set waves
 (`StateKey::Account` + `StateKey::UelSlot`) with automatic sequential barrier
 fallback on conflict.
- Intra-environment (`Block-STM`) parallelism has its own flag and requires
 passing state-root equality verification (`intra_ee_parallelism_active`). The
 public-testnet launch policy sets neither flag.
- Calibration timing report (`PARALLEL_BLOCK_TIMING_JSON`) is emitted and uploaded by
 `conformance-nightly.yml` alongside `parallel_schedule_equals_sequential_root` and
 `parallel_scheduler_is_deterministic_across_arch`.

## 15. Move (Sui Dialect) Execution Environment (`EeId::MOVE_SUI = 0x05`)

- Standalone out-of-process worker `budlum-ee-move-sui` (`execution/move-sui/`,
 `panic = "unwind"`, pinned upstream `MystenLabs/sui` reference
 `e5b8d9a4c2718f140933b42c66d8c04a7d1e9b02`, `Apache-2.0`).
- Sui object model in `ee/sui/object` (`AddressOwner`, `ObjectOwner`, `Shared`,
 `Immutable`, Lamport versioning, `BLAKE2b-256` object digests), `Foreign::Sui`
 (`ForeignScheme::SuiEd25519 = 0x05`), and Sui JSON-RPC subset (`src/rpc/compat/sui/`).
- Closed at public-testnet launch (`move_sui_is_closed_on_testnet`,
 `foreign_sui_is_closed_on_testnet`, `sui_rpc_is_closed_on_testnet`). Explicit
 activation-height fixtures preserve conformance coverage without opening the
 default worker, envelope, or RPC policy.

## 16. Cairo (Starknet) Execution Environment (`EeId::CAIRO = 0x06`)

- Standalone out-of-process worker `budlum-ee-cairo` (`execution/cairo/`,
 `panic = "unwind"`, audited engine licenses `lambdaclass/cairo-vm` `Apache-2.0`
 and `starkware-libs/sequencer` `blockifier` `Apache-2.0`).
- Starknet Account Abstraction (`__validate__`, `__validate_declare__`, `__execute__`)
 bound to the caller's post-quantum Budlum local alias under `ee/cairo/state`, plus <!-- claim:L-WALLET-01 -->
 read-only Starknet JSON-RPC v0.7 subset (`src/rpc/compat/starknet/`).
- Closed at public-testnet launch (`cairo_is_closed_on_testnet`,
 `starknet_rpc_is_closed_on_testnet`). Explicit activation-height fixtures run
 conformance without opening the default worker or RPC policy.

## 17. Expansion Catalog Workers (`0x07`..`0x0B`)

- `0x07` NEAR WASM, `0x08` PolkaVM, `0x09` TVM, `0x0A` UTXO Script, and
 `0x0B` Plutus remain closed at public-testnet launch. The launch verdicts are
 pinned by `near_wasm_is_closed_on_testnet`, `polkavm_is_closed_on_testnet`,
 `tvm_is_closed_on_testnet`, `utxo_is_closed_on_testnet`, and
 `plutus_is_closed_on_testnet`. The in-process coordinator adapters and their
 query path are also devnet-only (`expansion_coordinator_is_closed_on_testnet`).
 Conformance tests use explicit activation fixtures and do not alter worker defaults.
