# Embedded store choice

The mobile core keeps custody shares under `noBackupFilesDir/bud/`. The
directory is an embedded store. This file records the choice criteria.
It does not record a winner: no measurement has been run yet, and an
unmeasured number is not written.

## Criteria

1. Crash safety: a kill in the middle of an accept or a release must not
 lose the directory invariant (every file is a whole share, every
 recorded id has a file).
2. Pure Rust: the crate must build for `aarch64-linux-android`,
 `x86_64-linux-android`, `armv7-linux-androideabi`, `aarch64-apple-ios`
 and `aarch64-apple-ios-sim` without a C toolchain inside the crate.
3. Licence: compatible with `LicenseRef-PolyForm-Shield-1.0.0` at the
 repository root. The store crate's own licence must be OSI-approved
 or public domain.
4. Binary size: the store must not dominate the mobile core binary. The
 comparison is measured on the same target, same profile, and written
 here when the measurement exists.

## Candidates

- `redb`
- a flat file per share plus an append-only log of ids

`sled` is not a candidate (maintenance status).

## Current code

This slice keeps shares in memory (`ShareStore`). The host
will mount a crash-safe backend once the measurement in this file names
one. Until then no production phone build ships.

## Garden phones

The Garden app runs the whole node in its own process
(`budlum_core::node_entry::NodeHandle`), so a Garden phone keeps its chain,
its party sessions and its B.U.D. shares in the node's own store, not in this
crate's `ShareStore`. That store is the one the node uses on servers; no
second store is written for the phone.

No measurement of either candidate, or of the node's store on a phone, has
been taken yet. The comparison above is still open and nothing here claims a
size, a speed or a crash result.
