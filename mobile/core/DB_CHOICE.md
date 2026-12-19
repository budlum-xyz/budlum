# Embedded store choice

The mobile core keeps custody shares under `noBackupFilesDir/bud/`. The
directory is an embedded store. This file records the choice criteria and
the choice.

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

## Choice

A flat file per share (`ShareStore::open`, `MobileNode::open_store`). It is
chosen on criteria 1 to 3, which are properties of the code rather than
numbers:

1. Crash safety: each share is written to a `.tmp` file, synced, renamed
 into place and the directory synced. The file carries the SHA-256 of its
 record, so a torn or flipped file is dropped when the directory is
 opened, and leftover `.tmp` files are removed. The directory itself is
 the list of held ids, so no separate log can disagree with it. The tests
 `a_kill_before_the_rename_leaves_no_share_and_no_temporary_file`,
 `a_damaged_share_file_is_dropped_not_held`,
 `a_share_file_under_another_id_is_refused` and
 `a_share_written_to_the_directory_is_held_again_after_reopening` pin it.
2. Pure Rust: it uses `std::fs` and the `sha2` the crate already has; it
 adds no crate and no C code.
3. Licence: nothing is added.

Criterion 4 is not measured. Because the choice adds no dependency there is
no store crate whose size could dominate the binary, but no size of the
mobile core binary with either candidate has been taken, and none is
written here. `redb` stays the candidate to measure against if a later
slice needs indexed reads.

`ShareStore::new()` still keeps shares in memory for tests and for a host
that does not call `open_store`.

## Garden phones

The Garden app runs the whole node in its own process
(`budlum_core::node_entry::NodeHandle`), so a Garden phone keeps its chain,
its party sessions and its B.U.D. shares in the node's own store, not in this
crate's `ShareStore`. That store is the one the node uses on servers; no
second store is written for the phone.

No measurement of either candidate, or of the node's store on a phone, has
been taken yet. The comparison above is still open and nothing here claims a
size, a speed or a crash result.
