# Writing a domain adapter

An adapter is the code that reads another network's finality evidence and
tells Budlum what that network has finalized. Budlum settles two kinds of
domain, and each has its own door:

| Kind | Door | Adapter interface |
|---|---|---|
| Consensus domains (PoW, BFT, PoA, ZK) settled by commitment | `TransactionType::Settlement` (`SettlementTx::RegisterDomain`, `SubmitCommitment`) | `src/domain/finality_adapter.rs` |
| External networks (Ethereum, a BudZKVM program) settled by evidence | `TransactionType::ExternalDomain` (`Register`, `SubmitEvidence`) | `ExternalFinalityAdapter` in `src/cross_domain/external/spec.rs` |

Both doors run inside blocks. No RPC writes adapter state; a node that
receives evidence over the network only forwards the transaction.

## 1. The external adapter interface

`ExternalFinalityAdapter` has four required methods and one optional one:

- `descriptor()`: the adapter's identity (`AdapterId`), version, accepted
  evidence versions, finality kind, required depth, time unit and trust
  model. It is read at registration and compared on every call, so an
  adapter cannot be swapped under a domain that already points at its id.
- `verify(evidence, policy)`: derives the height and root from the payload
  and returns a `FinalityAttestation`, or an `AdapterError`. There is no
  partial attestation: when in doubt, refuse.
- `fault_probes()`: the negative cases the adapter must refuse, written as
  data (`FaultProbe` with a `BytePatch` and an `ExpectedRefusal`).
- `golden_evidence()`: one known-good evidence sample for the current
  evidence version.

Rules every adapter follows:

1. Read the evidence version from the envelope; never sniff the format.
2. Derive the height and root from the payload and refuse a declaration
   that does not match (`DeclarationMismatch`).
3. Take time from `policy.now`; an adapter has no clock.
4. Refuse with the most specific `AdapterError` variant. Probes pin the
   variant through `RefusalKind`, and a probe that pins a variant is
   stronger than one that accepts any error.

## 2. Admission

Registration runs `admit` (`src/cross_domain/external/selftest.rs`): the
golden sample must verify, then every probe is applied to the golden sample
and must be refused as it expects. The report commits to the exact probes
that ran (`probe_commitment`), so a probe cannot be swapped for a no-op
under the same name. The probe set and the golden sample are part of the
registration and of what the bond covers.

Admission proves that the adapter refuses the faults its author thought
of. It does not prove that the adapter is correct. Correctness is backed by
the bond: a prover whose evidence is shown wrong is slashed.

Run the same harness locally before bonding anything:

```
bud domain selftest --adapter zkvm --network <label> --golden golden.json \
    [--program-hash <hex>] [--chain-id <id>] [--now <time>]
```

Every family runs with the spec the registration will carry:

```
bud domain selftest --spec-file <spec file> --golden golden.json \
    [--policy-file <policy file>] [--now <time>]
```

The spec file holds an `AdapterSpec` and the policy file a
`VerificationPolicy`, both in JSON; without `--policy-file` the strict policy at `--now` applies. The
adapter is built exactly as the node builds it at registration
(`intake::admit_spec`). The registration additionally requires that
governance pinned the spec's committee or anchor for its network and checks
the economics; those are node state, so the self-test does not answer them.

`golden.json` is a `RawConsensusEvidence` in JSON. The command prints the
admission report and exits non-zero when the adapter would not be
admitted.

Registration, evidence and the other external domain doors are sent with
`bud tx submit --tx-type-file <file>`, the file holding the
`ExternalDomain` transaction type as JSON.

## 3. Registering and operating

1. Register the domain with `ExternalDomainTx::Register`. The poster must
   be the sender, and the bond is escrowed from the poster's balance; a
   refused registration returns it.
2. Bond additional provers with `BondProver`.
3. Submit evidence with `SubmitEvidence`. The submitter must be the sender.
   Evidence the registry refuses for a registered domain is still an
   accepted transaction: the refusal is recorded.
4. A faulted domain returns with `Readmit`, which reruns admission from the
   stored spec and golden sample. It waits for the freeze to run its
   resolution period: the later of the intake guard's cooldown and one
   first-strike cooldown counted from the block the domain last became
   faulted.
   A bond does not wait for it. `Unbond` starts a prover's exit in every state
   of the domain and `Retire` the registrant's: from then on the prover carries
   no new evidence, a contradiction still takes the bond, and `Withdraw` pays
   it back once the unbonding window has passed.
5. A new evidence format is introduced with `ScheduleFork`; a multi-prover
   rule with `SetQuorumPolicy`. Only the registrant changes the rules.
   A claim accepted before the rule stays in the book and its carrier goes on
   answering for it, but no commitment stands on it until a round of provers
   confirms it. A change of the rule restarts the rounds still taking votes.
   A round that refuses says only that the bytes its provers carried prove
   nothing: it does not count against the domain, it keeps the claims already
   given, and the height stays open to evidence that verifies.

A proof-of-work domain is refuted with a work witness, by anyone.
`SubmitFaultProof` with a `WorkReorg` proof carries the header chain an
accepted attestation committed to and a competing chain from the same
pinned checkpoint that leaves the attested block out. The door acts when
the competing chain carries more work than the attested one by the
registered confirmation depth, counted at the attested tip's difficulty:
the out-worked attestation is withdrawn and the domain freezes. A carrier
that waited the registered depth is not charged, and the sender is paid
nothing. `bud domain work-witness` builds the transaction from three files
of hex headers (the shared run, the attested tail, the competing tail) and
refuses a run that is not whole headers before it signs.

A frozen domain does not serve. `bud_getExternalDomainProfile` keeps
`lastBacking` as the record of what was once checked, and derives the
guarantee it reports from the backing in force, which is none once the
domain is faulted, isolated or retired: such a domain reports no fault
tolerance and a closed value outflow.

A settlement domain that reads the chain stops with it, in the same
transaction, at every door that moves value: no mint, no unlock, and no fact it
vouched for closes a swap or prepares a bundle. How it comes back depends on
what stopped it:

| What happened | What the settlement domain does | What opens it again |
|---|---|---|
| A contradiction or a fault was proven (`ChallengeContradiction`, `ChallengeAncestry`, `SubmitFaultProof`) | it is `Frozen` and its bridge ceiling is closed for good | governance (`UnfreezeConsensusDomain`) for the domain; bridged value needs a new domain |
| Its provers dispute one height, or the quantum alarm isolated it <!-- claim:L-ALARM-01 --> | it stays `Active`, its facts are quarantined and its certificate row is pending | `Readmit` of the external chain |

A lock toward a stopped domain returns to its owner at the lock's own expiry.

While the quantum alarm stands at Isolate, only a domain that has shown a <!-- claim:L-ALARM-01 -->
hash-based scheme serves. The rule holds for as long as the alarm stands, not
only in the block it was raised: `Register` refuses any other domain before
its bond moves, `Readmit` refuses one ahead of the resolution period
(`ClassicalUnderQuantumAlarm`), and the isolation sweep runs again behind every
accepted settlement and external-domain transaction, so a domain that shows a
classical scheme in later evidence is isolated by that transaction. Only a
governance decision (`LiftQuantumAlarm`) lowers the alarm; the domains it
isolated then become faulted and return through `Readmit`.

A registrant leaves by `Retire`; a domain that stayed faulted for 100,000 hub
blocks is retired by anybody. Every bond on the domain then waits one
unbonding window and is paid out by the chain itself; after that anybody may
register the external chain again, with a new bond and a new exam. The new
registration keeps the history of the old one, so an offence that was judged is
not judged twice. Retiring a faulted or isolated domain does not end its stop:
the settlement domains bound to it stay quarantined until the chain is
registered again.

External-domain writes are refused on mainnet until the mainnet readiness
gates are met (`docs/MAINNET_READINESS.md`).

## 4. Consensus domains

A consensus domain is registered with `bud domain register-pow` (PoW,
header-chain adapter) or a `SettlementTx::RegisterDomain` transaction built
by the domain's own tooling. The operator must be the sender and its bond
is escrowed. Any account may carry a commitment, with no bond: the finality
proof the registered adapter checks in the block decides. The block proposer
also carries the commitments it gathers from gossip itself, as signed
settlement transactions in its own block (see `docs/SETTLEMENT.md`,
"Carriage without relayers").
Equivocation or a parent mismatch freezes the domain in the block; a
governance unfreeze is applied in a later block. A PoW domain whose bridge is
off is the exception: the rival is refused and the domain goes on, because
anybody can mine one (`docs/SETTLEMENT.md`, "Reorg rule"). A custom
domain is accepted only with the `external-domain-finality-v1` adapter: a
rule that only one node's own code can decide is refused.

The registered set hash names the signers of a quorum domain. The set changes
only through `SettlementTx::ChangeSignerSet`: a quorum of the current set signs
the next one, under the same rule that finalizes the domain's blocks
(`docs/SETTLEMENT.md`, "Changing a domain's signers").

`bud domain retire --key-file OPERATOR --domain 4711` ends a domain and
returns its operator bond, once the domain committed nothing for 100,000 hub
blocks (`docs/SETTLEMENT.md`, "Retiring a domain"). The id is spent then. A
prover bond the operator posted behind the domain's value ceiling leaves on
its own: `bud bridge unbond-prover`, and `bud bridge withdraw-bond` after the
window.

## 5. What each adapter actually checks

This table is the contract `CommitmentAttestation::for_domain` encodes; the
settlement layer reads it to decide which commitment fields a proof licenses
(bridging, event-root trust, external-root anchoring). It is pinned by
`settlement::domains::tests::the_attestation_table_matches_what_the_adapters_actually_bind`.

| Adapter | Binds parent | Binds `state_root` | Notes |
|---|---|---|---|
| `poa-authority-quorum` | yes | yes | authorities sign the whole commitment digest |
| `pow-header-chain-v1` | yes | yes | header carries parent, roots, timestamp |
| `bitcoin-spv-v1` | yes | no | header carries parent, merkle root, timestamp; no state root |
| `ai-inference-threshold` | yes | yes | attesters reuse the `PoA` signing message; a stake certificate reaches the adapter but binds no root, so settlement refuses it |
| `zk-proof-verification` | no | yes | the accepted claim binds the state root |
| `pos-qc-finality`, `bft-quorum-commit` | no | no | the certificate signs `(chain_id, epoch, height, hash)` |
| `dag-tip-vote-v1` | no | no | same certificate shape |
| `poh-hash-chain-v1` | no | no | parent held by the adapter's slot equation: block hash is the parent digest advanced one slot |
| `pospace-plot-v1` | no | no | parent held by the adapter's plot equation: block hash is the plot response to the parent-derived challenge |
| `external-domain-finality-v1` | no | no | `Custom` domains; the external intake checks the evidence, the table licenses nothing |

The parent column describes the proof, not the domain. A PoH or PoSpace
domain also finalizes on a stake certificate, which signs no parent, so the
table cannot claim one; the parent is protected instead by the equation the
adapter checks for every proof variant before the certificate is read.

The PoH and PoSpace rows exist because those adapters were previously vacuous: PoH
called `verify_poh_sequence(hash, height, 0, hash)`  -  zero steps from a value
to itself  -  and PoSpace computed `compute_plot_response(block_hash,
state_root)` and verified that value against itself. Both are true for every
input, so any commitment finalized. Each is now a real equation over fields a
submitter cannot choose independently:

- **PoH.** `block_hash == poh_step^steps(parent_domain_block_hash,
  height * steps)` with `steps = hashes_per_slot`. A producer builds it with
  `domain::producer::build_poh_commitment`, which derives the digest before
  signing; the BFT certificate then seals that digest.
- **PoSpace.** `block_hash == compute_plot_response(plot_commitment,
  commitment_challenge(parent_domain_block_hash, height))`, where the plot
  commitment travels in `state_root`. `build_pospace_commitment` derives it.

`state_root` is deliberately *not* marked as attested for PoSpace: the
equation proves the field is a plot commitment the block answers a challenge
for, not that it is the domain's state root, and that flag gates external-root
anchoring.

## 6. Wire class: network or family model

Every external verifier family carries a wire class
(`cross_domain::external::spec::WireClass`), and
`bud_getExternalDomainProfile` reports it as `wireClass`:

- `network`: the adapter verifies the bytes the external network itself
  signs, and the tree holds at least three real mainnet vectors for it,
  re-fetchable from a public source. Today only the Ethereum sync-committee
  adapter (`gasper-pos`) qualifies, with its vectors in `tests/vectors/ethereum`.
- `family-model`: the adapter verifies Budlum's own encoding of the family's
  consensus rules. Its guarantee is a model of the family, not the real
  network's finality, and must not be presented as such.

A registration carries its golden sample inside one transaction, and so does
every later piece of evidence, so evidence above 160 KiB has no way onto the
chain. That closes the three families whose evidence is a BudZKVM proof
(`StarkValidityRollup`, `HeterogeneousMultiProver`, `MinaSuccinctRecursive`,
about 900,000 bytes each) on every network. A chain that proves its rule takes
the road of section 7, whose proofs travel in parts.

A family moves to `network` only in the change that adds its vectors; the
test `network_wire_class_requires_three_mainnet_vectors` refuses a `network`
class with fewer than three.

## 7. A consensus the hub has no adapter for

A chain whose finality rule is none of the kinds above still settles on the
hub: you write its rule as a `BudZKVM` program, and the domain advances when a
proof shows that the program accepted the next block. The hub runs no code of
yours. It checks the proof, that the program is one the domain's operator
allowed, and that the run continued the state the domain stands on.

`budzero/work_chain` holds a complete example, a small work chain: its rule
(`work_chain.bud`), the compiled program (`work_chain.budc`), its first state
(`genesis.json`) and two blocks. The commands below are the ones the testnet
rehearsal runs. `OPERATOR` and `PROVER` are wallet files; they may be the same
one, and any account may prove.

### The rule as a program

A program takes the old state and the new block as `witness` fields, checks
the block with `constrain`, and writes the new state to `storage`. The state
root of a domain is a hash over those writes, in the order they were made.

The program has to **open** the state it continues. Its first events are the
marker `6004496033388644686`, then for every write of the old state the slot
and the value, and no other event follows. The hub computes the root of that
list and compares it with the root the domain stands on, so an old state of
the prover's own making is refused. The program may use the values it named,
and nothing else, as the old state.

A program may ask who calls it (`msg::sender`) and at which height
(`block::number`). The hub answers for both: the caller is the account that
submits the proof, and the height is that of one of the last 128 blocks. A
proof that ran with another caller or height is refused, so a rule may let one
account write or close at a block. There is no nonce (`msg::nonce` is 0).

A state holds at most 64 writes. A chain with more keeps the root of a tree of
its own in a few slots and opens it from the witness with `hash4`.

Compile it with the toolchain in `budzero/`:

```
cd budzero
cargo run --release -p bud-cli -- deploy \
    --program work_chain/work_chain.bud --output work_chain/work_chain.budc
```

### Register, allow, prove

```
bud domain register-zk --key-file OPERATOR --id 4711 --chain-id 4711 \
    --genesis-state-file budzero/work_chain/genesis.json
bud domain zk-program --key-file OPERATOR --domain 4711 \
    --bytecode budzero/work_chain/work_chain.budc
bud domain zk-proof --key-file PROVER --domain 4711 --opens-state \
    --state-file budzero/work_chain/genesis.json \
    --bytecode budzero/work_chain/work_chain.budc \
    --witness-file budzero/work_chain/block-1.json
bud domain zk-proof --key-file PROVER --domain 4711 --opens-state \
    --bytecode budzero/work_chain/work_chain.budc \
    --witness-file budzero/work_chain/block-2.json
```

- `--genesis-state-file` is a JSON list of `[slot, value]`: the writes the
  first state consists of.
- A domain accepts no proof before its operator allowed a program. Allowing
  another one is how the rule changes; `zk-program --revoke` ends the old one.
  Who holds the operator's key decides the rule.
- `--witness-file` holds the program's own witness fields, here a payload and
  a nonce. `zk-proof` puts the old state in front of them.
- Only the first proof needs `--state-file`. A proof publishes the state it
  reached, the hub keeps the newest one (`zkState` of `bud_getDomainInfo`),
  and anybody can prove the next step from it. After a governance reset of the
  domain's height the file is needed once more.
- A witness is not hidden by the proof.

A proof takes about 930,000 bytes, and one transaction holds at most 160 KiB.
`zk-proof` therefore posts it in parts of 128 KiB
(`SettlementTx::PostProofPart`), waits until they are on the chain, and sends
the submission that names them. A part stays 60 blocks. Three parts fill a
block, so a proof uses the room of about three blocks: prove several of your
blocks in one run where you can. A claim may move the domain up to 1,024
heights at once (`--height`).

### What this gives, and what it does not

- The domain's root is final on the hub with the block that took the proof.
  `bud_getDomainInfo` shows it.
- The proof shows that the rule held. Whether the rule is the right one for
  your chain, and whether another valid history exists beside this one, is
  for the program: a rule that lets two blocks follow the same parent lets
  whoever proves first decide.
- A zk domain attests a state root and no event root, so the bridge does not
  mint or unlock from it, and it does not raise the hub's finality grade.
- The `ZkVm` family of external domains (`bud domain external register`) is
  closed on every network: its proof does not bind the chain it was made for.
  A registration is refused with that reason. The way in is the one above.
