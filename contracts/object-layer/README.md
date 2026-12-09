# Object-layer settlement endpoints

One settlement endpoint and one Budlum finality verifier per home VM family.
The Budlum side reads them through
`src/object_layer/family/<family>.rs`; the canonical digests that a charter
is checked against are computed from these files (`FamilyProfile::canonical_build`).

| Family | Endpoint | Verifier | Toolchain |
|---|---|---|---|
| EVM | `BudlumSettlementEndpoint.sol` | `BudlumObjectLayerFinality.sol` | Foundry, solc 0.8.26 |
| CosmWasm | `cosmwasm/src/contract.rs` | `cosmwasm/src/verifier.rs` | cosmwasm/optimizer |
| SVM | `svm/src/lib.rs` | `svm/src/verifier.rs` | cargo build-sbf |
| Move | `move/sources/settlement_endpoint.move` | `move/sources/budlum_verifier.move` | aptos move compile |

Common rules, every family:

- No admin key, no upgrade path, no pause switch.
- `deposit` measures what it received (balance difference) and emits
  `budlum/object-layer/arrive/v1`.
- `home_call` binds the caller (`msg.sender`, `info.sender`, the signer) and
  a per-sender nonce, and emits `budlum/object-layer/call/v1`.
- `accept_header` takes a Budlum checkpoint only when the verifier says it is
  final, and restarts the silence clock.
- `release` and `escape` need an opening of the object-layer root in an
  accepted Budlum header (global header V9). Until that step
  lands they refuse, and **no endpoint may be deployed**: custody would have
  no exit. The verifiers are fail-closed for the same reason, until the
  succinct Budlum finality proof lands.

The event layouts are pinned by the Rust translators' fixtures
(`src/object_layer/family/*.rs`, `mod fixture`).

## What every pull request checks

`.github/workflows/solidity.yml` runs on every pull request:

- the endpoint and verifier sources of every family against
  `canonical-sources.sha256`, the digests `FamilyProfile::canonical_build`
  records (a core test holds the two together, so a source change updates
  the record in the same change);
- the unit tests of every family (Foundry, `cargo test` for CosmWasm and SVM,
  `aptos move test`);
- the deployable code of every family: the EVM bytecode, the CosmWasm wasm,
  the SVM SBF program (`cargo build-sbf`, Agave and platform tools pinned by
  checksum) and the Move bytecode, each with its digest in the run summary.
