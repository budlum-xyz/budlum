# Ethereum-side contracts

Solidity 0.8.26, built and tested with Foundry through the Rust wrapper
:

```
cargo run --manifest-path xtask/tools/Cargo.toml -- contracts build
cargo run --manifest-path xtask/tools/Cargo.toml -- contracts test
cargo run --manifest-path xtask/tools/Cargo.toml -- contracts deploy
```

The `Solidity` workflow compiles every file with a pinned solc and runs
`contracts test` with a pinned Foundry. The tests carry their own cheat-code
interface (`test/Harness.sol`); the tree has no Solidity dependency.

No contract has an upgrade path or a pause switch. `AppBindingExecutor` has one
immutable deployment authority: the domain operator uses it only to mirror a
finalized Budlum award into an exact, one-use origin-call permit. It cannot
replace a permit, execute it, or redirect its result unless it is itself the
awarded origin account recorded by that permit.

| Contract | Purpose | Budlum side |
|---|---|---|
| `external-domain/BudlumFinalityVerifier.sol` | The `evm-ldf` pull profile: verifies a Budlum LDF checkpoint with both lanes, lane A as a BLS12-381 aggregate over the EIP-2537 precompiles and the work-lane committee as LMS (RFC 8554, SHA-256) signatures, and follows committee rotations through the block hash preimage. No owner, no challenge window, no fallback to one lane | `src/light_client/export_profile.rs` (`bud_getLdfExportProof`, reference verifier) |
| `lib/BudlumLms.sol`, `lib/BudlumLaneSet.sol` | LMS verification and the lane set, subject and rotation hashing the verifier uses | `budlum_budl::lms`, `budlum_types::ldf` |
| `app_binding/AppBindingExecutor.sol` | A solver makes an AppBinding intent's call through it; it emits the fulfilment message | `AppBindingTx::Fulfill`, `fulfilled_payload_hash` |
| `app_binding/AppBindingExecutor.sol` (`BudlumAppBindingClaimer`) | What an origin application inherits to name its Budlum payout | `AppBindingTx::Claim`, `claim_payload_hash` |
| `app_binding/BudlumPaymentReceiver.sol` | On-chain check of an AppBinding payment: finalized state root, global header, AppBinding root, payment window | `verify_app_binding_payment` |
| `app_binding/BudlumRemoteAccountFactory.sol` | AppBinding level 3: CREATE2 accounts a Budlum user controls with Budlum payments | AppBinding payments with a call authorization as memo |
| `erc7786/BudlumGateway.sol` | Sends a message to the hub behind the ERC-7786 source interface. It takes none in | `erc7786_payload_hash` |
| `shared_security/BudlumRegistrar.sol` | The shared security AVS: binds a Budlum validator and BLS key to an EigenLayer operator, reports allocations | `SharedSecurityTx::Observe`, `allocation_payload_hash` |
| `shared_security/BudlumSlasher.sol` | Slashes an operator for a Budlum finality double vote, verified with EIP-2537 | `checkpoint_signing_message` |

## Under the quantum alarm

The verifier has no alarm switch of its own. It records a height only when
both lanes verified: lane A's BLS12-381 aggregate and an LMS signature from
every counted work-lane member. `ClassicalOnly` is never recorded, so no
receiver can settle on the classical half alone, whatever it overrides. A
broken curve lets an attacker forge lane A's aggregate, but not the work
lane's hash-based quorum, so the verifier can still only record a root the
work lane signed. On Budlum the alarm at Isolate takes the BLS certificate
out of finality (`bls_required_for_finality`); a deployment that wants to stop
reading new heights at that point stops submitting to the verifier.

## Speaking to Budlum

Every contract that sends Budlum a message emits one log shape
(`lib/BudlumOutbound.sol`):

```
event BudlumOutbound(bytes kind, bytes32 indexed recipient,
                     bytes32 indexed correlationId, bytes32 payloadHash)
```

`src/cross_domain/evm/outbound.rs` (`message_from_log`) turns it into a
cross-domain message whose sender is the emitting contract. Payload hashes use
the Budlum field hash (`lib/BudlumHash.sol`, `hash_fields_bytes` in Rust):
SHA-256 over every field, each preceded by its little-endian u64 length. The
known-answer tests on both sides (`test/AppBinding.t.sol`, `test/SharedSecurity.t.sol`,
and the matching Rust tests) pin the same values.

## Deployment

Addresses and constructor parameters live in `config/testnet-ethereum.toml`.
The deployment rule: no deployment while any negative
test (`test/EvmLdfVerifier.t.sol`, `test/BudlumFinalityVerifier.t.sol`) is red in CI. The deployer key never
enters the tree: `contracts deploy` reads the keystore path from
`BUDLUM_ETH_KEYSTORE`, the endpoint from `BUDLUM_ETH_RPC_URL`, and forge reads
the password from `ETH_PASSWORD`.

The `evm-ldf` verifier needs no draft precompile. The work-lane committee's
LMS signatures are SHA-256 chains (precompile 0x02, live everywhere), and lane
A's BLS12-381 aggregate uses the EIP-2537 precompiles, live since Prague. On a
chain without EIP-2537 every checkpoint is refused; nothing is ever trusted
on one lane alone. The constructor takes the lane set roots `bud_getLdfTrust`
answers at the ceremony; every later committee rotation is followed through
the block hash preimage that commits the next sets.

The fixture the tests replay (`test/LdfFixture.sol`) is generated by the node
from its own keys and certificates and checked against the Rust reference
verifier first (`BUDLUM_WRITE_LDF_FIXTURE=1 cargo test --lib evm_ldf_fixture`);
the Rust test fails when the committed fixture drifts from what the node
produces.
