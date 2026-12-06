# Gas of the `evm-ldf` verifier

The `evm-ldf` profile verifies an LDF certificate on an EVM chain: lane A as a
BLS12-381 aggregate through the EIP-2537 precompiles, lane B as LMS-SHA256
attestations through the SHA-256 precompile. Updating a target is the
expensive part of the profile, so the cost is measured and kept under a fixed
budget.

## How it is measured

`contracts/test/EvmLdfVerifier.t.sol` measures the two writes a target pays
for, under the Prague profile (EIP-2537 present), with the node's own fixture
(`contracts/test/LdfFixture.sol`, regenerated from `src/tests/evm_ldf_fixture.rs`):

* `submit` of one checkpoint certified by both lanes;
* `rotate` of a committee rotation (checkpoint plus the next lane sets).

`test_prague_gas_checkpoint_and_rotation_stay_under_the_budget` fails if
either write reaches `LDF_UPDATE_GAS_BUDGET` (15,000,000 gas, half a 30M
block), so an update always fits beside other traffic. The Solidity workflow
runs it on every pull request.

## What drives the cost

* lane A: one G2 aggregation per signer (`G2ADD`), one hash-to-G1 and one
  two-pair pairing check, independent of the number of signers beyond the
  additions;
* lane B: one LMS verification per counted signature (Winternitz chains over
  SHA-256), the dominant term;
* the lane-set roots: one Merkle path per member checked.

## How the cost is kept down

* sparse updates: a target needs only the checkpoints it reads, and a
  rotation only at a committee change;
* a repeated checkpoint is a no-op;
* a succinct proof of the whole LDF check replaces both lanes once the
  quantum conditions for the `stark` profile hold; until then no claim rests <!-- claim:L-PROOF-01 -->
  on it.

The measured values are reported by `forge test --gas-report` in the Solidity
workflow's log.
