# Ceremony Rehearsal Runbook and Drill Specifications

This document defines the rehearsal topology (`ops/rehearsal/topology.toml`),
the ceremony rehearsal artifact, and the seven mandatory chaos, load and
cross-environment drills (`T-1` through `T-7`) verified by
`src/registry/rehearsal.rs` and `tests/rehearsal/main.rs`.

## 1. Topology floors

- **Full validators:** at least `8` independent Full-class validators across at
  least `3` cloud regions and at least `2` cloud providers.
- **P2P relays and gateways:** at least `4` circuit-relay v2 nodes and at least
  `2` B.U.D. 3.0 upload gateways.
- **Mobile validators:** at least `20` physical Android phones plus at least
  `1,000` headless simulated Mobile validators running the mobile validator
  core.
- **Services:** a public RPC listener, a loopback-only operator RPC listener, a
  PoW-gated faucet, an explorer indexer, and a Prometheus + Grafana stack.
- **Steady-state soak:** at least `72` continuous hours (`259,200` seconds)
  before running `T-1..T-7`.

The devnet drill rehearsal runs on chain `45262` with
`config/rehearsal-genesis.json`. The multi-region ceremony rehearsal runs on the
testnet chain `45261`; its node list (eight Full validators across
`eu-central`, `us-east` and `ap-southeast` on two providers, and two upload
gateways) is the `[ceremony]` part of `ops/rehearsal/topology.toml`.

## 2. Ceremony rehearsal artifact

- **Fixture:** `config/ceremony-rehearsal-genesis.json`, chain ID `45261`.
- **Fixture entries:** `8` sorted placeholder validator addresses; the live
  artifact requires distinct validated operator records.
- **Supply check:** `100,000,000 BUD` (`100_000_000_000_000` atomic units
  across `community`, `liquidity`, `ecosystem`, `team` and `burn_reserve`).
- **Assembler:** `budlum_core::chain::genesis_ceremony::assemble`
  (`cargo run --manifest-path xtask/tools/Cargo.toml -- testnet-genesis`).
- **Ceremony wrapper:** `ops/rehearsal/genesis_rehearsal.py <public-records-dir>
  [output-dir]`. It accepts the `bud validator init` byte-array schema, stages
  public fields only, invokes the Rust assembler, compares every output
  registration with the validated inputs, and publishes a checksummed artifact.
  Its template is `config/ceremony-rehearsal-template.json`. Python regressions
  cover duplicate and secret inputs, hostile filenames, assembler substitution,
  reordering, and publication failures.

## 3. Mandatory drills and pass criteria

The in-repository verification is deterministic: Rust tests in
`src/tests/ceremony_and_drills.rs` and `tests/churn/main.rs` lock the protocol
behaviour of each drill. A drill counts as run in the field only when a
provisioned fleet records live telemetry (into `target/testnet-rehearsal.md`)
and the result is appended to [RESULTS.md](RESULTS.md); no external hardware
measurement is invented here.

| Drill | Scenario | Pass criterion | In-repository verification | Field runbook step |
|---|---|---|---|---|
| `T-1` | Simultaneous shutdown of 100% of Mobile validators | Finality latency stays within the 500 ms baseline, `0` objects are lost, Full-class reads continue | `drill_t1_and_t4_mobile_departure_and_one_epoch_activation`, `all_mobile_departure_does_not_touch_finality` | Stop the headless Mobile fleet and the Android cohort; `budlum_finality_lag_blocks` stays flat and segment reads succeed from `n_full` shares |
| `T-2` | Sudden crash of 10% (at least 1) of Full validators | Finality lags by at most `2` checkpoints; standby seat handover completes within `3` checkpoints | `drill_t2_and_t3_full_stop_standby_handover_and_recovery_mode`, `ten_percent_full_departure_keeps_finality` | Terminate 1 of 8 Full validators; confirm both bounds |
| `T-3` | More than 1/3 of active seats halted for `50` blocks, then restored | `budlum_finality_stalled` fires after `8` chain-specific checkpoints (`16` blocks on the devnet rehearsal, `40` on testnet) and finality resumes once seats return | `drill_t2_and_t3_full_stop_standby_handover_and_recovery_mode`, `finality_stall_enters_recovery_mode` | Pause 3 of 8 Full validators for 50 blocks; the alert fires and returns to `0` on recovery |
| `T-4` | Mobile validators reconnect and submit `ResumeValidator` | Duty activates after `1` epoch boundary, zero stake is slashed, lazy repair drains the backlog to `0` | `drill_t1_and_t4_mobile_departure_and_one_epoch_activation`, `churn_1000_validators_20_epochs_zero_segment_loss` | Restart the Mobile fleet; activation at `E + 1` and zero segment loss |
| `T-5` | Storage load: `>= 100 GiB` uploaded plus `>= 10,000` small objects with concurrent views | All uploads register, sub-symbol objects pack into `AggregationVolume`, `0` concurrent view failures | `bud3` segment and aggregation tests (`src/storage/bud3/`) | Run the upload/view load generator against both gateways; archive throughput and disk growth to `RESULTS.md` |
| `T-6` | Multi-environment execution: Foundry, Hardhat, viem, CosmJS, Anchor, Aptos CLI, plus an atomic EVM-to-CW20 transfer | All six toolchains complete green; the cross-environment call commits atomically | `composite_call_is_atomic_and_bounded` | Run the multi-client end-to-end scripts against the rehearsal RPC endpoints |
| `T-7` | Public JSON-RPC load under rate limiting | HTTP `429` is emitted (`budlum_rpc_rate_limited_total > 0`) with `0` unhandled `5xx` responses or panics | `drill_t7_public_rpc_listener_separation_and_admin_isolation`, `src/rpc/method_class.rs` | Run the HTTP burst generator against the public RPC `:8545`; record the `429` ratio |
