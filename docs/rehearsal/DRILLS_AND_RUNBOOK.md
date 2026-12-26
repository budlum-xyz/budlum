# Ceremony Rehearsal, Multi-Region Topology, and Drill Suite

## 1. Rehearsal Ceremony Artifact

- **Fixture**: `config/ceremony-rehearsal-genesis.json`
- **Chain ID**: `45261`
- **Fixture entries**: `8` sorted placeholder validator addresses; the live artifact requires distinct validated operator records
- **Supply Check**: `100,000,000 BUD` (`100_000_000_000_000` atomic units across `community`, `liquidity`, `ecosystem`, `team`, and `burn_reserve`)
- **Assembler & Validator**:
 - Rust: `budlum_core::chain::genesis_ceremony::assemble` (`cargo run --manifest-path xtask/tools/Cargo.toml -- testnet-genesis`)
 - Ceremony wrapper: `ops/rehearsal/genesis_rehearsal.py <validator-records-dir> [output-dir] --work-members <dir> --echo-domain-record <file>... --heir-ledger <address> --heir-period <n> --heir-committee <root>`. It reads the public records of `bud validator init`, `bud work init` and `bud domain quorum-init`, stages public fields only, invokes `bud genesis assemble` (`BUD_BIN` names the program when `bud` is not on the path), compares every validator, work member, echo signer and heir value of the output with the validated inputs, and publishes a checksummed artifact that a second call does not replace. The network rehearsal (`budlum-tools testnet-rehearsal --local --network`) runs it on real records and starts a node from what it published. Its template is `config/ceremony-rehearsal-template.json`; the separate devnet drill fixture is unchanged. Python regressions cover duplicate/secret inputs, hostile filenames, assembler substitution, reordering, and publication failures.

---

## 2. Multi-Region Rehearsal Topology (`ops/rehearsal/rehearsal-topology.toml`)

The rehearsal manifest defines the target topology required before external 72-hour burn-in:

- `8` Full validators distributed across `3` geographic regions (`eu-central`, `us-east`, `ap-southeast`) and `2` independent cloud providers.
- `4` Full-validator relay nodes (`DutyKind::RelayReservation`) and `2` upload gateways (`DutyKind::UploadGateway`).
- Dedicated public RPC listener, loopback-only operator RPC listener, PoW-gated faucet, explorer indexer, Prometheus + Grafana stack, `>= 20` physical Android phones, and `1,000` headless simulated Mobile validators.

---

## 3. Drill Matrix (`T-1` through `T-7`)

No external hardware measurement is fabricated: deterministic in-repository protocol drills are locked by automated Rust tests in `src/tests/ceremony_and_drills.rs` and `tests/churn/main.rs`, while external multi-region / physical-phone soak runs record live telemetry into `target/testnet-rehearsal.md` when executed on provisioned infrastructure:

| Drill | Scenario | In-Repository Deterministic Verification | External 72h Fleet Runbook Step |
|---|---|---|---|
| **T-1** | All Mobile validators stop simultaneously; finality latency is unchanged and reads continue from Full class. | `drill_t1_and_t4_mobile_departure_and_one_epoch_activation`, `all_mobile_departure_does_not_touch_finality` | Stop headless Mobile fleet + Android cohort; verify `budlum_finality_lag` stays flat and segment reads succeed from `n_full` shares. |
| **T-2** | 10% of Full validators stop suddenly; finality continues and silent seats rotate to standby within 3 checkpoint intervals. | `drill_t2_and_t3_full_stop_standby_handover_and_recovery_mode`, `ten_percent_full_departure_keeps_finality` | Terminate 1 of 8 Full validators; verify checkpoint finality continues within <= 2 checkpoints and standby promotion completes within 3 checkpoints. |
| **T-3** | > 1/3 of active seats stop for 50 blocks; `budlum_finality_stalled` fires and clears once seats return. | `drill_t2_and_t3_full_stop_standby_handover_and_recovery_mode`, `finality_stall_enters_recovery_mode` | Pause 3 of 8 Full validators for 50 blocks; confirm `budlum_finality_stalled == 1` fires after eight chain-specific checkpoints and returns to `0` upon finality recovery. |
| **T-4** | Returning Mobile validators activate pending transitions after 1 epoch (`E + 1`) and repair drains. | `drill_t1_and_t4_mobile_departure_and_one_epoch_activation`, `churn_random_leave_and_return_keeps_finality` (30 validators; no automated test runs the 1,000-validator scale) | Restart Mobile fleet; submit quota/resume updates and verify activation at `E + 1` plus zero segment loss. |
| **T-5** | 100 GiB aggregate upload, 10,000 small objects, concurrent view reads. | `bud` segment/BOF-1 pipeline & aggregation tests (`src/bud/`) | Run upload/view load generator against `gateway-eu-01` and `gateway-us-01`; archive throughput & disk growth to `RESULTS.md`. |
| **T-6** | Foundry, Hardhat, viem, CosmJS, Anchor, and Aptos CLI scenarios + cross-environment EVM -> CW20 atomic call. | UEL & Object Layer composite atomicity tests (`composite_call_is_atomic_and_bounded`) | Run multi-client external E2E scripts against rehearsal RPC endpoints once UEL gateways merge. |
| **T-7** | Public RPC flood load; rate limiting (`429`) and admin-method isolation. | `drill_t7_public_rpc_listener_separation_and_admin_isolation`, `src/rpc/method_class.rs` | Run HTTP burst generator against public RPC `:8545`; record `budlum_rpc_rate_limited_total` and `429` ratio. |
