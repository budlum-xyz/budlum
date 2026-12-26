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

`test_prague_gas_of_one_committee_signature` measures `attestLaneB`, which
records committee signatures ahead of the update that counts them, and fails
if six signatures would leave the budget.

## Measured values

With the committed fixture (four lane A members of whom three sign, four
committee members of whom three sign, W=8 LMS keys), Foundry v1.3.5, solc
0.8.26, optimizer at 200 runs, Prague; `forge test --gas-report`:

| Write | Gas |
|---|---|
| `submit`, three signatures a lane | 4,652,184 |
| `submit`, four signatures a lane, a lane A of five | 5,864,634 |
| `rotate`, three signatures a lane | 5,748,426 |
| `attestLaneB`, three signatures | 4,129,626 |

A committee signature costs about 1.3M gas here, and the exact figure moves
with the digits of the message: a digit `d` of the message leaves `255 - d`
hashes to the verifier, over 34 chains.

## What drives the cost

* lane A: one G2 aggregation per signer (`G2ADD`), one hash-to-G1 and one
  two-pair pairing check, independent of the number of signers beyond the
  additions;
* lane B: one LMS verification per counted signature (Winternitz chains over
  SHA-256), the dominant term;
* the lane-set roots: every member's leaf and the tree over them;
* a rotation reached through header links: one block preimage per block
  between the committing checkpoint and the certified one.

## A committee larger than one transaction

A committee has at most 32 seats. With 32 members of one seat each a
checkpoint needs 22 signatures, about 29M gas by the figure above: more than
the budget, and more than the 2^24 gas one transaction may use (EIP-7825).
`attestLaneB(subject, laneB, signatures)` verifies some of them, checks the
committee list against the trusted root and keeps one bit per member under the
subject's digest. `submit` and `rotate` count those bits together with the
signatures the proof itself carries. Nothing is final by an attested bit, a
bit is kept only for a signature that verified, and a subject under sets the
verifier does not trust is refused.

## How the cost is kept down

* sparse updates: a target needs only the checkpoints it reads, and a
  rotation only at a committee change;
* a repeated checkpoint is a no-op;
* a succinct proof of the whole LDF check replaces both lanes once the
  quantum conditions for the `stark` profile hold; until then no claim rests <!-- claim:L-PROOF-01 -->
  on it.

The measured values are reported by `forge test --gas-report` in the Solidity
workflow's log.
