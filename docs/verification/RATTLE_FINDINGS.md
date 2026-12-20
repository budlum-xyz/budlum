# Rattle findings

Budlum's security-critical arithmetic is mirrored in Rattle crates under
`verify/rattle/`. Each crate states the mathematical property as a contract
over unbounded naturals, so the Rattle compiler refuses any code whose
machine arithmetic (saturating, wrapping or panicking on overflow) can make
it disagree with the property.

Run: `verify/rattle/check.sh /path/to/anthropics/rattle/rattle`.

| Status | Meaning |
|---|---|
| **Pending** | The crate is written; the Rattle compiler has not yet checked it. |
| **Proved** | `check.sh` built the crate with exit 0. |
| **Refused** | Rattle left the listed goals open: the code is wrong. |

## F-001: saturating two-thirds checks change meaning on large totals

- **Where:** `src/consensus/ldf/lanes.rs` (`LaneSet::reaches_two_thirds`,
  `exceeds_one_third`), `src/cross_domain/external/{ton_catchain,based_preconf}.rs`
  (`has_supermajority`, `min_supermajority_weight`), `auxpow_pop.rs`,
  `restaking_avs.rs`, `mysticeti_dag.rs` (`quorum_stake`), and the
  `min_signers_for_quorum` loops of `hotstuff.rs`, `mysticeti_dag.rs`,
  `solana_tower_bft.rs`. `tendermint.rs::quorum_threshold` used an unchecked
  `* 2`.
- **Defect:** `weight.saturating_mul(3) >= total.saturating_mul(2)`. Once
  `total > u128::MAX / 2`, the right side is `u128::MAX` and any
  `weight > u128::MAX / 3` saturates to it too, so the check passes. With
  `total = 0.6·MAX` it accepts `weight = 0.34·MAX`, about 57% of the total,
  as two thirds. `LaneSet` weights are unbounded `u128` and its total is a
  saturating sum, so the lane-A/lane-B certificate check in Locked Dual
  Finality inherits this. `min_supermajority_weight` likewise returns
  `MAX/3 + 1` instead of `⌊2·total/3⌋ + 1` once `2·total` saturates.
  The strict `>` forms are sound but refuse every quorum in that range.
- **Fix:** `src/consensus/quorum_math.rs`, exact and multiplication-free:
  with `total = 3q + r`, the strict threshold is `2q + 1 + [r = 2]` and the
  at-least threshold is `2q + r`. All the call sites above now use it.
- **Rattle:** `verify/rattle/quorum` (the fix) is expected to prove;
  `verify/rattle/legacy_quorum` (the old code, same contracts) is expected to
  be refused. **Status: Pending** — the Rattle compiler bootstrap had not
  finished when this was committed (see below).
- **Tests:** `consensus::quorum_math` (4 new, including the 0.6·MAX case);
  the 159 existing tests of the nine touched modules pass.

## Bootstrap log

| Step | Result |
|---|---|
| Stage 0, `antt` (Cargo, release, musl) | built |
| Stage 1, sources and MIR of the bootstrap compiler (2679 batches) | done |
| Stage 1, `assemble.sh` survey and code pieces | not finished: the step restarts its survey on each run, so it needs one uninterrupted run longer than this session's 10-minute command limit |
| Stages 2–5 | not started |
