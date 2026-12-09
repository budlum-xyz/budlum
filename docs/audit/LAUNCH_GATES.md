# Testnet launch gates

The public testnet opens only when every gate below is closed. A gate closes
on a recorded run (a CI run, a field log, a signed approval), never on test
data with fixed values. Until then its status is **no evidence**.

Every feature reaches testnet behind its own gate test: a feature whose test
is red holds the launch; it is not opened in an unsafe form, and it is not
shipped disabled.

| Gate | Condition | Status | Evidence |
|---|---|---|---|
| 01 | No open critical or high finding; a finding that stays open has its feature closed and tested | no evidence | [FINDINGS.md](FINDINGS.md) |
| 02 | Every feature and every transaction type has a green behaviour test; a feature closed by design has a green refusal test. The matrix carries one row per transaction type, and a type without a row does not compile | no evidence | `.quality/testnet-feature-matrix.toml` |
| 03 | No legacy storage code remains | no evidence | |
| 04 | B.U.D. acceptance tests green, nightly tests included | no evidence | |
| 05 | Committee finality, seat rotation and immediate duty hand-over | no evidence | |
| 06 | Churn simulation | no evidence | |
| 07 | Rehearsal drill: mass departure of mobile validators | no evidence | [rehearsal results](../rehearsal/RESULTS.md) |
| 08 | Rehearsal drill: departure of 10% of full validators | no evidence | [rehearsal results](../rehearsal/RESULTS.md) |
| 09 | The remaining rehearsal drills | no evidence | [rehearsal results](../rehearsal/RESULTS.md) |
| 10 | At least 20 physical phones took part | no evidence | |
| 11 | Device matrix: 24 hours, battery, NAT | no evidence | |
| 12 | Execution conformance suites | no evidence | |
| 13 | Tooling tests | no evidence | |
| 14 | Atomic cross-environment calls | no evidence | |
| 15 | Cross-architecture root equality | no evidence | |
| 16 | Gas calibration | no evidence | |
| 17 | Genesis ceremony rehearsal: at least 8 consensus-lane and 8 work-lane validators, each on its own machine | no evidence | `config/testnet-genesis.json` is a template |
| 18 | NAT traversal nightly tests and rehearsal rates | no evidence | |
| 19 | Economic invariants (supply conservation) | no evidence | |
| 20 | RPC rules, method tables and rate limits | no evidence | |
| 21 | Faucet, explorer, dashboards and alerts worked in the rehearsal | no evidence | |
| 22 | Two independent reviews complete | no evidence | |
| 23 | README content rules: definition blocks, no placeholders, numbers from a run | no evidence | |
| 24 | The concept-name gate runs in absolute mode | no evidence | `.github/concept-names-baseline.txt` |
| 25 | CI and every nightly workflow green for the last 7 nights | no evidence | |
| 26 | Reproducible release, software bill of materials, signatures | no evidence | `.github/workflows/release.yml` runs the chain on a `v*` tag and refuses to publish unless both builds match and the manifest signature verifies under `release/RELEASE_PUBKEY.hex`; the gate closes on the first tag run after the release key ceremony |
| 27 | Bridge and AI layer exit tests green | no evidence | |
| 28 | Locked dual finality is the enforced rule: 1,000 consecutive checkpoints final on a multi-device network (8 + 8 validators); temporary block, melt, catch-up lock and rewind drills; the first deep lock and the bridge rule; echo grades recorded | no evidence | |
| 29 | Cryptographic readiness levels Q0 and Q1 complete; a drill recorded for each of the three canary alarms | no evidence | |
| 30 | A profile-A device ran for 24 hours as one node of a multi-node network; the profile-B verification budget was measured | no evidence | |
