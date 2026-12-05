# Deterministic Parallel Block Execution

## 0. Wiring status

The coordinator's production entry point is `execute_block_with_policy`, and
its scheduler activation is closed at launch. The scoped-thread
`execute_block_checked` path described below is opt-in and is not selected by
the coordinator yet. These design and regression locks are therefore not
evidence that multithreaded execution is active on testnet or mainnet. Worker
panic and missing-result accounting fail the checked block rather than silently
skipping a transaction.

## 1. Invariants

`src/execution/coordinator/scheduler/` schedules and executes intra-block
transactions across worker threads while preserving three invariants: a single
total transaction order, all-or-nothing block atomicity, and byte-identical
state roots across `x86_64` and `aarch64`.

1. **Conservative access sets (`access_set`).** Unsponsored native `Transfer`
   transactions declare `writes = {Account(from), Account(to)}`. Any
   transaction with a non-empty `authorization` or with global or validator
   state side effects (`Stake`, universal calls, governance, storage) receives
   `AccessSet::global` and forms a full barrier wave.
2. **Pure wave planner (`plan`).** Ordered collections only (`BTreeMap`,
   `BTreeSet`): no floating point, no hash seeds, no wall-clock input, no
   threads. Disjoint transfers are grouped into concurrent waves, so the plan is
   identical on every architecture.
3. **Scoped multithreaded execution (`execute_block_checked`).** Multi-transaction
   disjoint waves run on bounded OS worker threads (`std::thread::scope`,
   capped by `ParallelExecutionConfig::worker_threads`) over isolated
   per-transaction account slices (`burn_reserve_address`, `team_vesting`,
   `epoch_index`, `base_fee`, and the touched `{from, to}` accounts). Worker
   results are merged back in canonical block order, followed by
   `Executor::finalize_block_checked` (fee burn, application/protocol fee split,
   passed governance actions). Any refusal in any wave discards the candidate
   state and leaves the caller's `AccountState` byte-for-byte unchanged.
4. **Intra-environment Block-STM (`BlockStmConfig`).** Disabled by default
   (`BlockStmConfig { enabled: false }`, and
   `ParallelExecutionConfig::block_stm_enabled = false` until calibration
   benchmarks sign off). When enabled, `execute_planned_block` speculatively
   evaluates key-scoped transactions against the pre-block snapshot, validates
   every touched account's `(balance, nonce)` version against the committed
   prefix, and falls back to sequential execution (`block_stm_replays`,
   `ScheduleReport::block_stm_fallbacks`) whenever a read/write conflict is
   observed.

## 2. Verification locks

- `parallel_schedule_equals_sequential_root`: randomized blocks (`Transfer` plus
  `Stake` barriers, self-transfers, overdrawn refusals, live block-producer fee
  splits) produce byte-identical state roots sequentially, in parallel waves
  (including reverse-wave order) and under Block-STM.
- `block_stm_and_wave_executor_equal_sequential_root`: randomized blocks give
  the same root under sequential execution, default wave execution and
  `BlockStmConfig { enabled: true }`.
- `parallel_scheduler_is_deterministic_across_arch`: pins the canonical wave
  decomposition (`PINNED_WAVES`) so cross-architecture builds cannot diverge.
- `multithreaded_wave_rolls_back_atomically_on_later_failure`: a failure in a
  later wave rolls the whole block back.
