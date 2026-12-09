# Standard 4: `IBudlumFinality` read surface and family counterparts

| Field | Value |
|---|---|
| Status | Draft: this revision describes the LDF-aware surface; the deployed verifiers still carry the predecessor attestation path, and conformance lands with the LDF certificate |
| Consumers | contracts, wallets, explorers and indexers on any chain Budlum settles |
| Vectors | published together with the LDF-aware verifiers |
| Production sources | `contracts/external-domain/BudlumFinalityVerifier.sol`, `contracts/lib/BudlumHash.sol`, `contracts/object-layer/cosmwasm/src/verifier.rs`, `contracts/object-layer/svm/src/verifier.rs` |

The finality read surface is one interface with one meaning everywhere. Every family
counterpart must answer the same four questions with the same discriminants, because a
consumer that routes on "is this height final" must not have to learn five dialects
of it.

## The surface

```solidity
enum FinalityGrade { None, Dual, DualFamily, Triple, TripleFamily }   // 0 .. 4

interface IBudlumFinality {
    function rootAtHeight(uint64 height) external view returns (bytes32);
    function heightFinal(uint64 height) external view returns (bool);
    function latestFinalHeight() external view returns (uint64);
    function finalityGradeAtHeight(uint64 height) external view returns (FinalityGrade);
}
```

| Method | Contract for a conforming implementation |
|---|---|
| `rootAtHeight(h)` | the state root Budlum committed at `h`; **`bytes32(0)` if `h` was never LDF-final**, never a revert. A zero return is the only encoding of "no answer" that survives being called inside another contract's loop |
| `heightFinal(h)` | true iff `h` is covered by an LDF certificate this verifier has accepted (standard 3, part 10). It is not a synonym for "seen" |
| `latestFinalHeight()` | the highest LDF-final height, `0` when nothing is final. Monotone: it never decreases for a live verifier |
| `finalityGradeAtHeight(h)` | the number of independent confirmations recorded for `h`. A grade recorded for a height is never rewritten later |

## `FinalityGrade` discriminants

| Value | Name | Meaning |
|---|---|---|
| 0 | `None` | no accepted LDF certificate covers this height |
| 1 | `Dual` | both local lanes certified it: lane A's BLS quorum and lane B's LMS attestations |
| 2 | `DualFamily` | `Dual` plus a recorded echo from a different consensus family |
| 3 | `Triple` | reserved: further registered echoes |
| 4 | `TripleFamily` | reserved: further registered echoes from different families |

There is no single-lane value. A certificate signed by one lane only is not final in any
mode, so no discriminant can represent it; a surface that could would invite a consumer
to accept it. The grade is a single byte inside the signing message on the Rust
counterparts and a `uint8`-sized enum value in Solidity.

## What a verifier holds, and how it moves

A verifier keeps one piece of committee state: the **current lane set root** (standard 3,
part 10). It advances only through the `next_lane_set_root` written in the last
checkpoint block of an epoch, and only when that block carries an LDF certificate that
verifies against the current root. No administrator key, upgrade path or pause switch
moves it, so a consuming contract that pins the verifier's address stays valid across
committee changes.

Accepting an LDF certificate on chain means all of:

1. lane A: the BLS12-381 aggregate verifies over the signing root, and the signing seats,
   each opened against the current lane set root, reach `floor(2A/3) + 1`;
2. lane B: each LMS attestation verifies over the same signing root with its public key
   opened against the current lane set root, and the attesting seats reach
   `floor(2A/3) + 1`; LMS needs SHA-256 only, so no family needs a precompile for it;
3. the certificate's chain id equals the verifier's configured Budlum chain id;
4. both mutual-lock fields are present.

## Signing root (EVM)

```text
signingRoot = keccak256(concat(
    "bud-ldf-signing-root-v1", bytes32(block.chainid),
    bytes8(height), stateRoot, bytes8(epoch), bytes8(budlumChainId), ldfRoot))
```

Three rules a re-implementation must not "tidy up":

1. **Variable-length fields are hashed before they enter a fixed-width slot.** A list of
   attestations or an opening path enters as `keccak256(field)`, not as an ABI tail. A
   consumer that writes plain `abi.encode` over a struct gets a different digest, and a
   different one per field length, which is how an implementation passes its own
   fixtures and fails the network.
2. **The signing root binds `block.chainid`.** The root a validator signs must be
   host-chain-bound, or the same signatures are replayable on every chain that accepts
   Budlum certificates.
3. **`budlumChainId` is Budlum's**, checked against the verifier's own configuration
   before anything is hashed. A zero state root and a wrong Budlum chain id both revert;
   they are not false returns, because "no" and "you pointed at the wrong network" must
   not share an encoding.

`bytes8(x)` is the 8 big-endian bytes of a `uint64`; `bytes32(block.chainid)` is its
32-byte big-endian form. Truncation of a wider integer is a revert, not a wrap.

## Events (the indexer contract)

| Event | Emitted when | A consumer may treat it as |
|---|---|---|
| `CertificateAccepted(ldfRoot, height, stateRoot, grade)` | both lanes verify and the certificate is accepted | finality at `grade` |
| `CommitteeAdvanced(epoch, laneSetRoot)` | the last checkpoint block of an epoch moved the lane set root | the committee for `epoch` is now in force |
| `EchoRecorded(height, family)` | an echo from another family raised the grade of a final height | a higher grade; finality itself was already there |

## Family counterparts

| Family | Answers the surface via | Lane verification |
|---|---|---|
| EVM | `IBudlumFinality` (above) | BLS12-381 aggregate through the precompiles, LMS through `sha256` |
| CosmWasm | `height_final`, `root_at_height`, `latest_final_height`, `finality_grade_at_height` in `contracts/object-layer/cosmwasm/src/verifier.rs` | BLS through the host API, LMS in contract code (SHA-256 only) |
| Solana object layer | the same functions over `VerifierState` in `contracts/object-layer/svm/src/verifier.rs` | BLS through the syscall, LMS in program code (SHA-256 only) |

The counterpart rule: **a digest recomputed on one family must equal the digest recorded
by another family for the same (height, state root, epoch, grade)**. If it does not, the
two verifiers disagree about what they accepted, and that is a settlement-level fault,
not a formatting bug. The committee advance is committed the same way on every family,
so a committee change cannot be applied on one host and not the other.

## What is deliberately absent, and why it is a problem

- **No alert level.** `QuantumAlertLevel` (`Level0Open`, `Level1Advisory`,
  `Level2Restricted`, `Level3Isolated`, `src/execution/coordinator/foreign/mod.rs`)
  governs which foreign transactions Budlum admits, and this surface exposes no view for
  it. A downstream contract therefore cannot stop honouring withdrawals when Budlum's
  canary escalates. Closing this is the on-chain half of the canary work: one
  `alertLevel()` view returning the same four discriminants, readable in the same
  checkpoint that the certificate root updates.
- **No `proofOfInclusion(height)`** on this surface. Inclusion is standard 3; a consumer
  that needs it verifies against `rootAtHeight`, which is why `rootAtHeight` is
  specified to return the *committed* root rather than a per-host summary hash.

## Vectors

The vector file for this standard is published together with the LDF-aware verifiers.
It covers the signing root, the committee advance, and the refusals every family must
agree on: a header that is not LDF-final, an old committee certifying a new epoch, the
new committee accepted after the last checkpoint block of an epoch, a wrong
`next_lane_set_root`, seats below quorum in lane A, attestations below quorum in lane B,
and a wrong chain id. The Rust light client and each contract family must give the same
answer for every case.

## Boundary of this document

| Claimed | Not claimed |
|---|---|
| the four views have one meaning across the families, and their encodings are fixed | that every deployed verifier instance has been audited for these semantics |
| a height is final only when both lanes certified it | that the grade prices risk: it counts confirmations, it does not add security bits |
| the signing root is reproducible from this text | that a consumer's own withdrawal delay is long enough; that is an operator parameter |
