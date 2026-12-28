# Testnet launch checklist

Internal. The testnet opens with the rows that are open in
`.quality/testnet-feature-matrix.toml`. A closed row opens closed: it stays
fail-closed on every entry point and opens only when its exit test passes. The
testnet launches when every row below holds. The go / no-go decision is the
last row.

| # | Topic | Condition | Where it is checked |
|---|---|---|---|
| 1 | Opening condition | The LDF scenario tests, every B.U.D. acceptance row and the exit test of every feature are green; the legacy storage and numbered B.U.D. baselines are empty; every critical finding has a test that failed before its fix and passes after it | `src/tests/ldf_scenarios.rs`, `.quality/testnet-feature-matrix.toml`, `.github/no-legacy-storage-baseline.txt`, `.github/no-numbered-bud-baseline.txt` |
| 2 | Genesis ceremony | At least 8 validators in lane A and at least 8 in lane B, better more, because a lane of 8 has nobody to spare; each on its own machine; the starting sets of the three echo domains; parameters equal to the table in `docs/TESTNET.md`. There is no anchor key register and no cold council | The genesis check in `src/chain/genesis.rs` refuses fewer than eight members in a lane, and an echo domain with fewer than four authorities or validators or with a member named without its keys (`a_launch_genesis_that_names_its_echo_signers_without_keys_is_refused`) |
| 3 | Domains live | The PoW, BFT and PoA domains produce blocks and each writes the hub echo. A domain that shares the hub's engine is not an echo domain | `bud_getDomainInfo` (`lastCommittedHeight`) and `budlum_echo_domains_in_window`; step 7 of the network rehearsal (`budlum-tools testnet-rehearsal --local --network`) |
| 4 | LDF | At least 1,000 consecutive checkpoints final under LDF; missed slot rate and lock latency measured; the first deep lock and the bridge rule verified | Metrics and alerts of row 9 |
| 5 | Grade rehearsal | One echo domain is stopped on purpose: finality goes on and only the grade drops, from `triple_family` to `triple` with the PoA domain away; when its echo returns, `triple_family` comes back | Receipt `grade` field, `bud_subscribe` finalized heads; step 8 of the network rehearsal |
| 6 | Lane loss rehearsal | Each lane is pushed below its quorum: blocks go on with their lane B lock, finality pauses, operations that need finality wait, and finality returns with the lane. Lane B goes away as a whole: blocks go on as provisional, and a catch-up lock closes the stretch when it returns. Lane A goes away as a whole: the lock leaders propose in its place | Receipt `provisional` field, `finalizedHeight` in `bud_getStatus`, `budlum_fallback_blocks_recent`; steps 12 to 15 of the network rehearsal, each with the alarms an operator hears. The weight of a silent lane falls only when its silence is witnessed on the heir chain (`src/tests/ldf_scenarios.rs`; `BUDLUM.md`, "Finality") |
| 7 | B.U.D. real-size rehearsal | The storage steps of the local rehearsal (`budlum-tools testnet-rehearsal --local`, steps 12 to 18) pass on four or more Full validators running the custody duty worker: a sealed and a public 1 MiB upload acknowledged by every first holder; read back byte for byte and through a grant; an audit answered; a stopped holder's share rebuilt and acknowledged elsewhere; a deleted object tombstoned and served by no validator; a public object handed over to the NFT holder when its owner deletes it; a site published, served by the name gateway, changed and served again. The nightly `--large` run (steps 19 and 20, `bud-nightly.yml`) sends 64 MiB + 1 byte public and 4 GiB sealed through `put` and `get`, each command under 256 MB resident | `xtask/tools/src/testnet_rehearsal_storage.rs`, `bud storage put`, `get`, `status`, `delete`, `bud bns publish-site` |
| 8 | Public services | Seed nodes, RPC, faucet (a live transfer proven), explorer API, content gateway, status page | `docs/TESTNET.md`, Services |
| 9 | Monitoring | Alerts for finality latency, lock latency, missed slots, provisional block count, hash signature leaf counters, domain staleness, custody health and the repair queue | `ops/monitoring/` |
| 10 | Documents | `README.md`, `README.tr.md`, `docs/TESTNET.md`, `docs/BUD.md`, `docs/VALIDATOR_GUIDE.md`; every `<...>` value filled; `pq_claims_are_backed` green | `xtask/gates/` |
| 11 | Gates | The `no_legacy_storage` and `no_numbered_bud` baselines empty; every row of the feature matrix bound to its test: an open row to its opening test and launch gates, a closed row to the test that proves it refuses | `launch_matrix_tests_exist` |
| 12 | Reset and incident process | The reset announcement rule, the incident channel and the disclosure address are published | `docs/SECURITY.md`, `docs/TESTNET.md` |
| 13 | Go / no-go | Rows 1 to 12 done; no open critical finding | Release owner |

A feature that is closed in the matrix does not hold the launch and is not
taken out of the tree: it launches closed, every entry point refuses it, and it
opens in a later release once its exit test passes. Private sealed
deduplication between owners is closed by design and is not a launch feature.
