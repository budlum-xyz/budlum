# Object-layer settlement endpoints

One settlement endpoint and one Budlum finality verifier per home VM family.
The Budlum side reads them through
`src/object_layer/family/<family>.rs`; the canonical digests that a charter
is checked against are computed from these files (`FamilyProfile::canonical_build`).

| Family | Endpoint | Verifier | Pull profile | Toolchain |
|---|---|---|---|---|
| EVM | `BudlumSettlementEndpoint.sol` | `BudlumFinalityVerifier.sol` (reads `external-domain/BudlumFinalityVerifier.sol`) | `evm-ldf` | Foundry, solc 0.8.26 |
| CosmWasm | `cosmwasm/src/contract.rs` | `cosmwasm/src/verifier.rs` | `wasm-ldf` | cosmwasm/optimizer |
| SVM | `svm/src/lib.rs` | `svm/src/verifier.rs` | none: closed | cargo build-sbf |
| Move | `move/sources/settlement_endpoint.move` | `move/sources/budlum_verifier.move` | none: closed | aptos move compile |

The pull profiles verify one rule: two thirds of lane A signed the
checkpoint with a BLS12-381 aggregate whose keys the lane A set root
commits, and two thirds of the work-lane committee signed its subject with
LMS over SHA-256. The committee is followed through the `next_lane_set_root`
of the epoch's last checkpoint block. `wasm-ldf` links the node's own
reference verifier (`budlum_types::export`) and pairs with the host's
BLS12-381 functions (`cosmwasm_2_1`); a host without them cannot store the
contract. SVM and Move offer no BLS12-381 pairing a profile can use, so
their verifiers refuse every proof and their endpoints stay undeployable.
A set is trusted for a window fixed at deployment, counted from the time of
the block that committed it and shorter than Budlum's unbonding period:
members that took their bonds out lose nothing by signing a second history.
A verifier nobody rotated within the window accepts nothing more.
No verifier has a fixed committee key, an Ed25519 or ML-DSA path, a
BLS-only mode or an optimistic window.

The CosmWasm tests replay `cosmwasm/src/testdata/wasm_ldf_fixture.json`,
which the node writes from its own keys and certificates
(`BUDLUM_WRITE_LDF_FIXTURE=1 cargo test --lib ldf_fixture`) after its
reference verifier has checked every proof in it.

Common rules, every family:

- No admin key, no upgrade path, no pause switch.
- `deposit` measures what it received (balance difference) and emits
  `budlum/object-layer/arrive/v1`.
- `home_call` binds the caller (`msg.sender`, `info.sender`, the signer) and
  a per-sender nonce, and emits `budlum/object-layer/call/v1`.
- `accept_header` takes a Budlum checkpoint only when the verifier says it is
  final, and restarts the silence clock.
- `release` and `escape` need an opening of the object-layer root in an
  accepted Budlum header (global header V12). Until that step
  lands they refuse, and **no endpoint may be deployed**: custody would have
  no exit.

The event layouts are pinned by the Rust translators' fixtures
(`src/object_layer/family/*.rs`, `mod fixture`).
