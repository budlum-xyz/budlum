# Rattle findings

Budlum's security-critical arithmetic is mirrored in Rattle crates under
`verify/rattle/`. Each crate states the mathematical property as a contract
over unbounded naturals, so the Rattle compiler refuses any code whose
machine arithmetic (saturating, wrapping or panicking on overflow) can make
it disagree with the property.

Run, with a Rattle checkout whose `./bootstrap.sh` has built
`rattle/build/rattle`:

```
ln -sfn /path/to/anthropics/rattle/rattle verify/rattle/.rattle
cd verify/rattle && bazelisk build //quorum
```

The build of `//quorum` succeeds only if every contract is proved.
`//legacy_quorum` is the pre-fix code and must fail.

| Status | Meaning |
|---|---|
| **Pending** | The crate is written; the Rattle compiler has not yet checked it. |
| **Proved** | `bazelisk build` built the crate with exit 0. |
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
- **Rattle, fix Proved:** `//quorum` builds with exit 0, so every
  contract of the five functions holds for every `u128` input
  ([log](rattle-logs/F-001-quorum-proved.log)).
- **Rattle, old code Refused:** `//legacy_quorum` leaves a false goal in
  all four functions, each with the values that break it
  ([log](rattle-logs/F-001-legacy_quorum-refused.log)):

  | Old function | Rattle's counterexample |
  |---|---|
  | `LaneSet::reaches_two_thirds` | `total = 2^127`, `weight = (2^128 - 1)/3`: returns `true`, but `3·weight < 2·total` |
  | `has_supermajority` | `total = 2^127`, `signed = (2^128 - 1)/3 + 1`: returns `false`, but `3·signed > 2·total` |
  | `min_supermajority_weight` | `total = 2^127 + 1`: returns `(2^128 - 1)/3 + 1`, and `3·result ≤ 2·total` |
  | `tendermint::quorum_threshold` | `total = 2^127`: `total * 2` overflows (a panic with `overflow-checks = true`) |

- **Contracts are not vacuous:** changing the fix's `2q + 2` to `2q + 1`
  is refused at `total = 2`
  ([log](rattle-logs/F-001-quorum-mutant-refused.log)).
- **Tests:** `consensus::quorum_math` (4 new, including the 0.6·MAX case);
  the 159 existing tests of the nine touched modules pass.

## The compiler

Rattle commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, bootstrapped in full in this session:

| Step | Result |
|---|---|
| Stage 0, `antt` (Cargo, release, musl) | built |
| Stage 1, the bootstrap compiler, built by `antt` (2679 MIR batches, 418 code pieces) | built; the backend theorem (`Compiled.antt`) and the target check passed |
| Stage 2, the whole compiler with its prover, built by stage 1 (209 crates) | built |
| Stage 3, a dev build, built by stage 2 | built |
| Stages 4 and 5, O3 with the checked-in profile | built, and **equal byte for byte** |
| `build/rattle` | sha256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` |

The session limits a command to 10 minutes, so each step ran in the
foreground in pieces. The pieces were cut only where the bootstrap's own
steps already skip finished work: `evaluate` skips an existing output, and
each per-crate compiler step was marked when it exited 0. Rattle's
assemble script clears its survey on start, so the driver kept that state between pieces
and redid the unfinished batches of the last round first. Stages 4 and 5
being equal is the bootstrap's own acceptance check.

Bazel (9.3.1) re-checks Rattle's standard library proofs (core, os,
access, global, alloc, heap, std) before Budlum's crates, since no release
proof results were used.

## F-002: strict two-thirds checks refuse every quorum on large totals

- **Where:** `aptos_jolteon_bft.rs`, `hotstuff.rs` (QC check),
  `hotstuff_faults.rs`, `heterogeneous_multiprover.rs`, `da_sampling.rs`,
  `dag_bft.rs` (five checks), and the `min_signers_for_quorum` loops of
  `casper_ffg.rs`, `dag_bft.rs` and `da_sampling.rs`, all in
  `src/cross_domain/external/`.
- **Defect:** `signed.saturating_mul(3) <= total.saturating_mul(2)` as the
  refusal. It is sound, but once both products saturate it refuses a true
  supermajority, so a committee with total weight above `u128::MAX / 2`
  can never finalize. This is the same arithmetic as the old
  `has_supermajority`, for which Rattle printed the counterexample
  `total = 2^127`, `signed = (2^128 - 1)/3 + 1` (F-001's log).
- **Fix:** each site now calls `quorum_math::has_strict_two_thirds`, which
  `//quorum` proves equal to `total > 0 ∧ 3·signed > 2·total` for every
  input. The results differ only where a product used to saturate.
- **Tests:** the 42 tests of the six touched adapters pass.
