# Settlement and AppBinding

Settlement writes are block-only. A signed `TransactionType::Settlement`
transaction is the only production write path for the settlement registries;
RPC methods expose reads and point writers at `bud_sendRawTransaction`.

## Doors

`SettlementTx` carries every settlement write:

| Variant | Writes |
|---|---|
| `RegisterDomain`, `SubmitCommitment`, `RegisterSovereignTemplate`, `SetZkProgram`, `SubmitZkProof` | consensus domains, their commitments and anchors |
| `ChangeSignerSet` | the next signer set of a quorum domain |
| `RetireDomain` | the end of a domain: its record leaves the registry, its operator bond goes home |
| `ProofMarket` | proof-market escrow, tasks, receipts, payments and refunds |
| `RelayerIntent` | outbound relayer intents, solver bids, settlement and expiry |
| `AppBinding` | AppBinding applications, payments, ownership claims and solver intents |

Proof-market escrow is never a one-way deposit. `FundEscrow` moves unassigned
BUD into the market and `WithdrawEscrow` returns any amount not reserved by a
live task to the same signed sender. Retired task IDs are retained only through
the epoch in which they were used: every admitted ID commits to the chain's
current `created_epoch`, so an older ID cannot be re-derived after the boundary
and lifetime market use cannot fill a permanent global denylist.

## One signer is no quorum

A registration carries the hash of a signer set, so the hub learns how many
keys a domain has with its first commitment. On the testnet and on mainnet it
refuses the commitment when one party could have made it alone: a set of
fewer than three authorities or fewer than four validators, one validator
that holds the quorum of the stake, or a permissioned domain with one
admitted authority left. Such a domain does not freeze. It waits until its
admin admits a second authority, and until then the last one can neither
commit nor name another set.

## Admission to a permissioned domain

A `PoA` domain with an admin is permissioned: of its registered authorities
only the admitted ones count, and only while their KYC horizon runs. The first
admin comes from a governance proposal (`PoaAddAdmin`) or from the genesis;
later ones from an admin too (`bud domain poa add-admin`). An account applies for
itself with the hash of its dossier, an admin approves, rejects, revokes or
renews (`bud domain poa`), and `bud domain poa show` reads admins, members and the trail of
decisions. The chain never holds the dossier.

A revocation counts from its place in the block. A commitment in front of it
stands; one behind it that carries the revoked signature is refused, and the
authorities that remain sign that height without it. Neither order freezes the
domain.

The last admin cannot leave through the admin door. Governance may replace a
lost one: `PoaAddAdmin` for the successor first, then `PoaRemoveAdmin`. In the
other order the second proposal is refused when the domain ever revoked an
authority that was not admitted again: without an admin there is no admission,
every registered key counts, and the revoked one would come back. A domain
that revoked nobody may give its admission up that way.

## Retiring a domain

`RetireDomain` ends a domain, used or not. Its operator sends it. The door
takes it when:

- the domain came in through `RegisterDomain`; a domain the genesis seeded
  never leaves;
- the domain is active. A frozen domain first needs the governance thaw, so
  no operator walks out of a contradiction;
- the domain committed nothing for 100,000 hub blocks. Its last commitment
  stays open to a contradiction for that long, and a stolen operator key
  cannot end a domain that is running;
- no claimed application and no object-layer charter stands on it.

The operator bond goes back in the same transaction. The commitments, proof
claims, template, `PoA` membership, data binding and waiting deliveries of the
domain leave the state with its record, and the id is never given out again.
Bridge transfers do not hold a domain: their expiry counts hub blocks, so an
open one returns its units on time without the domain. Write the audit exports
you still owe before you retire: they read the commitments that leave.

An unused domain needs no transaction. When somebody registers a domain, the
registry first returns the slots and bonds of the domains that never committed
anything for the same 100,000 blocks.

## Changing a domain's signers

A PoA, BFT, PoS, DAG, PoH or PoSpace domain registers the hash of its signer
set. `ChangeSignerSet` carries the current set, the next set and the
signatures of the current one over both. The door takes it when:

- the domain is known, not retired, and its registered hash is the hash of the
  carried current set;
- the change names the number of changes the domain had before, so a signed
  change applies once and never again after the set comes back;
- more than two thirds of the current set signed: composite authority keys for
  a PoA set (admitted ones, if the domain is permissioned), stake over the
  BUDL hash-signature keys for a validator set;
- the next set passes the rules of a new domain: size, stake, BLS proof of
  possession, production key row on a public network, no key twice, and a leaf
  left for the domain's next block. A hash-signature tree that stays in the
  set stays with its member and in the same form.

A hash-signature key keeps its last 16 leaves for these signatures and signs
no block with them, so a set whose block leaves are spent can still name the
next one. The change takes effect in its block. Commitments that wait above
the domain's tip are dropped with the set that signed them, and a set that
left can neither finalize nor freeze the domain. A frozen domain may change
its set; the change does not open it.

## Carriage without relayers

The rule is: whoever carries a proof needs no bond; whoever makes a promise
does.

- **Built-in carriage.** A node checks a gossiped `VerifiedDomainCommitment`
  against its own state and gathers it (`Blockchain::gather_carriage`, at
  most `MAX_PENDING_CARRIAGE`). The proposer puts each gathered commitment
  into its next block as a signed `SettlementTx::SubmitCommitment`
  (`Blockchain::submit_carriage`). Gossip never applies a commitment.
- **User carriage.** Any account may send `SubmitCommitment`,
  `DeliverMessage`, `BridgeTx::Mint`, `BridgeTx::Unlock` or
  `BridgeTx::RelayProof`, with no RELAYER bond. The proof decides.
- **The fee.** The carrier pays the fee. A carriage that does useful work
  (a commitment that advances its domain, a delivered message, a mint, an
  unlock, a relayed proof) gets the fee's protocol share back: the inclusion
  share. A stale carriage pays the whole fee.
- **Promises keep their bond.** Relayer intent bids and AppBinding bids are
  promises to act on another chain; they still need an active RELAYER bond.

These plain variants are the permissionless doors. There is no second,
"direct" family of variants beside them: a twin door with the same rules
would be one more path to keep in step, and the RELAYER role never gates
any of them. Each one checks finality and the Merkle path itself, and each
refuses a domain that is frozen or behind a tripped sentry before it reads
the carried proof.

A carrier reads what it carries from the hub without trusting the node:
`bud_getDomainCommitment(domain_id, domain_height)` returns the accepted
commitment with its inclusion path into the commitment registry root, which
the settlement block header commits (`domain_commitment_root`).
The leaves stand in the order the hub accepted them, so a new commitment
changes the end of the tree: commitments are kept for good, and a block pays
for the ones it carries and not for the ones before it.
The read is content-addressed: the row is named by its key
`(domain_id, domain_height)` and the answer proves itself, so any node,
mirror or cache may serve it and a reader trusts none of them. A full node
never needs the channel: every row reaches it inside the block that carries
it, and a block whose rows it cannot rebuild is invalid, not queued. A peer
answer checked only against the requested key would let the answering peer
fabricate the row, so no retrieval path accepts a row without its proof.

### The sentry circuit

Every door that moves value for a domain asks the consensus sentry
(`cross_domain::external::sentry`) first and refuses unless the domain's
circuit is `Open`. The circuit is the strictest level among the holds that
stand, and each hold goes with its reason:

| Hold | Level | Goes when |
|---|---|---|
| `FINALITY_STALL` (an hour without a higher finalized height) | `HALTED` | the finalized height advances |
| `SHALLOW_REORG` (the height fell back by at most six blocks) | `HALTED` | the new branch passes the old height |
| `PROOF_FAILURES` | `HALTED` | the finalized height advances |
| `REGISTRY_FROZEN` | `HALTED` | the registry thaws the domain |
| `TRUSTING_WINDOW_LOW`, `TRUSTING_WINDOW_EXPIRED` | `THROTTLED`, `HALTED` | the light client is refreshed |
| `RESTAKE_OVER_CAP` | `THROTTLED` | the restake share falls to the cap |
| `QUANTUM_EXPOSURE` (classical cryptography under the alarm at Isolate) | `FROZEN` | the alarm is lowered, or the domain has shown a hash-based scheme |
| `CONFLICTING_FINALITY`, `DEEP_REORG`, `RESTAKE_AT_CEILING` | `FROZEN` | governance has judged the fault, and an hour has passed since it |

`UnfreezeConsensusDomain` is the vote for the last row: it accepts a domain
whose registry record is frozen or whose circuit a safety fault froze. The
sentry watches on from the tip the decision leaves, so a tip reset is not read
as a reorg, and a new fault after the vote voids it. An alert is written once,
when a hold begins. `bud_getDomainHealth` names the holds of a domain in
`circuitHolds`.

A tip reset also takes back what the dropped blocks had shown: their facts,
consumed or not, the locks the domain showed for undecided bundles, the domain's
echoes, and its stored data above the target height. The hub messages those blocks
had taken in wait for the domain again. A swap or bundle that was already decided
stays decided.

### Mandatory inclusion (in-tree domains)

A message one domain sends another (`SettlementTx::DeliverMessage`) enters the
target's delivery queue (`settlement::delivery`) with the hub height it
arrived at. The domain's blocks name the messages they take in
(`DomainCommitment::delivered`); the block header commits the list's root
through its hub echo (`HubEcho::delivered_root`), so the domain's finality
proof binds the list. The header is the hub's own (`EchoOpening::BlockHeader`,
or `PowHeader` for a work domain).

A message still queued `DELIVERY_DEADLINE_CHECKPOINTS` (8) checkpoints after
it arrived is due. The first block after one that landed past the due height
has to take it in: a block that leaves it out is invalid under the domain's
own rules (`check_domain_block_delivery`) and its commitment is refused at the
hub. A domain passes no message over while it lives.

What a block owes is settled when the block before it lands and does not grow
while the block is on its way, because its signers sign one block per height:

- a list holds at most 256 messages, and a full one is complete when it takes
  the oldest;
- a message past its expiry is owed no more, and a block that names it anyway
  is good. A sender who wants inclusion to be mandatory gives the message an
  expiry past its due height;
- the queue forgets a message together with the message registry, 10,000 blocks
  after its expiry.

The rule covers the domains whose proof binds such a header: PoW
(`pow-header-chain-v1`), PoS, BFT and PoA. A message for any other domain is
registered and proven from the message root; nothing makes that domain take it
in, and `bud_getPendingDeliveries` answers `"mandatory": false`. A PoS, BFT or
PoA domain whose block hash is not the hash of the hub's block header cannot
show a list, so it stops at its first due message until that expires. Run
such a chain behind an external adapter instead.

The domain producer reads the queue through its hub light client or
`bud_getPendingDeliveries`, which also returns the root its next echo commits.
The queue is part of the settlement root.

The message registry holds 65,536 live messages. Half of them are the
bridge's own; the messages domains send share the other half, and a domain
that holds fewer than 16 always has room. One sender holds at most 256 from
one source domain. A message a domain sends has a custom kind: the bridge's
kinds say that units moved, and only the bridge writes them.

### External echoes

The echo duty belongs to the in-tree domains. An external chain may echo a
checkpoint too, on request: writing there costs that chain's fee, and
whoever wants the echo pays it. No pool pays for it. The commitment carries
the echo and an opening that descends from a root the chain's finality
attests (`settlement::hub_echo`):

| Chain | Where the echo is written | Opening |
|---|---|---|
| EVM | `echoes[checkpoint_height]` of an echo contract, a `mapping(uint256 => bytes32)` at slot 0 | account proof against the state root, then the slot's storage proof |
| Bitcoin-like | an output `OP_RETURN "BDLMECHO" digest` | the transaction's Merkle branch to the block's transaction root; the work rule's confirmation depth |
| Cosmos | the module key `hub_echo/<checkpoint height>` | ICS-23 existence proof against the state root |

An external chain takes whatever is written, so only an echo that matches
the certificate the hub recorded counts; one that names another
certificate is not counted and freezes nothing. The eligibility rules
(family, depth, overlap, staleness) are the same as for an in-tree echo.

## Facts and binding proofs

The binding layer speaks one language: the **fact**. A fact is one thing a
domain's finality established, under `fact_id = H(tag ‖ domain ‖ kind ‖
subject ‖ height)`: a state root, a storage slot, an event, a message, a hub
checkpoint (kinds `StateRoot`, `StorageSlot`, `Transaction`, `Event`,
`Message`, `ContentRecord`, `ContentCustody`, `Deletion`, `Identity`,
`HubCheckpoint`).

A **binding proof** (`settlement::binding_proof::BindingProof`) binds a fact
to its domain's finality: the fact, the opening that descends from a
committed root to the value (`CommitmentRoot`, `EventTree`, `Ics23`,
`HubCheckpoint`), the pointer to the established commitment, and optionally
the proof archive. The hub derives the finality reference (the commitment
digest, or the LDF certificate digest of a hub checkpoint) and the guarantee
itself.

The **Fact Ledger** is part of the settlement registries (`facts`), not a
ledger of its own: its root enters the settlement root and, through it, the
Module Root Tree. Each record keeps the value hash, the finality reference
and guarantee, the first prover, the height it was verified at, a consumed
flag and the archive.

- **Verify once, use everywhere.** Any transaction may carry up to four
  proof attachments (`Transaction::proofs`, inside the signing hash): a
  binding proof, which the executor verifies and records before the action,
  with the sender as first prover; or the 32-byte id of a live fact.
- **Fees.** The first prover pays the verification: one base fee per
  binding proof plus one per started KiB of its opening. Each later use of
  the fact by id pays one base fee; half goes to the first prover and half
  is burned. There is no pool.
- **Bounded.** A fact leaves the ledger `FACT_TTL_BLOCKS` (100,800) blocks
  after it was verified. Its proof, kept in the archive, proves it again.
- **Single use.** A value-creating fact (an `Event` or `Message`) is
  consumed by its first use. A bridge mint consumes the fact of the lock
  event it mints against, alongside the bridge's own replay protection; a
  mint that names the lock event's live fact needs no Merkle path.
- **The proof archive is B.U.D.** An opening travels inline (at most 64
  KiB). The prover may archive it as public B.U.D. content and name the
  object: the hub checks that the object is live and that its content id is
  the opening's public content id.
- **Reads.** `bud_getFact` returns one fact by id, with `frozen` set while
  its domain is quarantined, `final` once it may leave the hub and
  `dataAvailability` when its guarantee carries the flag.
- **Quarantine.** A domain whose history is contradicted is `Frozen`, and
  the freeze takes effect in the same block: the domain leaves the echo
  window, every co-finality read drops it and recomputes the grade, and
  its facts are neither named nor consumed (a message, swap, bundle or mint
  that rests on one is refused). The facts are held, not used up: when the
  dual-lane vote thaws the domain they are usable again until their time
  runs out.
- **Waiting for finality.** Once both lanes run, a fact that moves value (an
  inbox slot that settles a message, a payment that closes a swap) does so
  only after the hub checkpoint that recorded it is LDF-final; a
  `Deletion` fact reports `sharesReleasable` once its checkpoint is final;
  `bud_appBindingPaymentProof` answers only from an LDF-final checkpoint,
  and a bridge unlock waits for one; a
  `ReplaceObject` needs attesters from both lanes; a takedown runs through
  its own two-lane vote gate.

- **High-value releases.** From 100,000 BUD on, a bridge unlock and a payment
  proof also wait for a `DualFamily` grade: a genesis echo domain of the work
  or the authority family confirmed the checkpoint that recorded what they
  rest on, or a later one. An amount in parts is measured whole: an unlock
  with everything its domain moved in the same window of the bridge guard, a
  payment with the others of its application that no echoed checkpoint covers
  yet. While no such echo domain is live the hub's own finality is enough,
  and in one-lane mode no unlock leaves at all. A burn whose unlock did not
  come before its expiry is refunded.

### Swaps that a payment closes

`SwapTx::Open` locks BUD for a counterparty until a secret or a payment on
another chain closes the swap (`src/settlement/swap.rs`). The opener names the
payment by where it stands:

- a storage slot and the value it will hold. The slot has to be one that only
  the payment can write, and one open swap waits for it at a time: a second
  one could use the payment's fact up and leave the first to its refund;
- or an event: the contract that emits it and the hash of its terms. Its
  payload is `payment_digest(swap id, terms)`, so a payment for another swap
  closes nothing. `ClaimByFact` carries the event beside its fact.

The side that learns the secret last needs time left to use it. The
counterparty of a hash lock holds the secret and claims on the hub, so the
hub lock times out first and the lock on the other chain later, by more than a
claim there takes. A payment that closes a swap by its fact reaches the hub,
proven and final, before the timeout: from that height on only the refund
works. While the payment's domain is frozen nothing can show the payment, so
those blocks move the end of the fact close and of the refund, by at most
100,800 (`a_freeze_of_the_payment_domain_does_not_run_the_swap_out`). The
secret's own timeout does not move: the lock on the other chain is set by it.

### Content facts and mirrors

Three fact kinds come from the hub's own B.U.D. state
(`settlement::content_facts`). Each rests on the hub block at its height:
that block's header commits the Fact Ledger through the Module Root Tree.
They leave the hub only from LDF-final checkpoints: until the checkpoint
that recorded one is final, the hub refuses to let it be named or consumed
(`FactError::NotFinal`), `bud_getFact` reports `"final": false` and a
mirror notice reports the same.

- **`ContentRecord`, on request.** `ContentFactTx::Prove` (a settlement
  transaction) records what the chain holds for a live object: its
  commitment, content id, owner, visibility class (`Public`, `Listed`,
  `Sealed`), the last paid epoch and whether its custody fully stands. The
  sender is the first prover. A light client reads the same record from a
  finalized header's `bud_root` (`bud::registry::BudObjectInclusion`).
- **`ContentCustody`, on request.** `ContentFactTx::ProveCustody` records
  where the custody of a live object stands: the placement epoch and
  directory, whether every first holder acknowledged, how many holders are
  lost, how many renewals wait, the epoch and whether the custody fully
  stands.
- **Domain data availability.** A domain that keeps its block data in
  B.U.D. names the object that holds it, through a committed domain height
  (`ContentFactTx::BindDomainData`, sent by the domain's operator; each new
  binding covers more heights and starts without a proof). A custody proof
  of that object that finds the custody standing sets `data_availability`
  in the guarantee of the domain's facts up to that height (`bud_getFact`
  shows `"dataAvailability"`, the guarantee label ends with
  `|data-available`). An epoch boundary that finds the object gone or its
  custody fallen clears it. The flag composes as a weakest link: a route
  keeps it only when every leg has it.
- **`Deletion`, by the chain.** An object that leaves the registry (owner
  deletion, expiry or takedown) becomes a `Deletion` fact at the end of the
  block that removed it, before the state root. Its first prover is the
  chain itself (the zero address), so its usage fee is burned whole.
- **Mirrors.** The owner names the contracts on other chains that show an
  object (`RegisterMirror`, `DropMirror`; at most 16 per object, each on a
  registered domain). When the object is deleted, every mirror gets a
  notice naming the deletion fact; its contract verifies the fact through
  the hub verifier and burns or updates its own record. Notices leave the
  registry with their fact. `bud_getContentMirrors` lists an object's
  mirrors and notices.

## Atomic bundles

A bundle (`settlement::bundle`) is a set of steps on several domains that
all happen or none does. It names its steps (a domain, the digest of the
action there and the contract that locks for it) and a hub deadline, and runs
in three phases:

1. **Prepare.** Each step locks on its own domain, and the contract the step
   names emits an event whose payload is the step's lock digest. Once that
   event is a live `Event` fact, `BundleTx::Prepare` records it against the
   step, before the deadline. The same payload from another emitter prepares
   nothing. The bundle's id binds the contracts, so every party checks them
   before it locks.
2. **Decide.** Anyone may ask. With every step prepared, no step's domain
   frozen, out of service or gone and an LDF certificate on the checkpoint that holds the last
   preparation, the hub writes a `BundleDecision` fact that says committed.
   With the deadline passed without that and a checkpoint at or past the
   deadline LDF final, it says aborted. Before LDF finality there is no
   decision. Past the deadline the hub decides by itself at the end of a
   block.
3. **Settle.** Each domain reads the decision fact and completes its step
   or releases its lock. One missing step rolls every step back.

At most 16 steps per bundle and 64 undecided bundles per opener. The deadline
lies at most 100,800 blocks ahead, the lifetime of a fact: a decided bundle
leaves the book with its decision fact, and by then its id cannot open again
and be decided the other way. A domain settles its step within that time.
`bud_getBundle` reads one.

## External evidence

A relayer intent, an AppBinding claim and an AppBinding fulfilment prove something that
happened on another domain the same way the bridge relay does: a
`RelayerExternalResult` whose cross-domain message is committed by its
result leaf, and a Merkle path from that leaf to the external root consensus
has anchored for the domain (`verify_anchored_result`). The door then checks
that the message says the specific thing it needs: the intent it executed,
the payout an application names, or the call a fulfilment made. A real but
unrelated anchored event settles nothing.

## Remote App Binding (`app_binding`)

In-block settlement transactions implement remote app binding (`docs/APP_BINDING.md`
is the integrator guide). The door is active only on devnet `45262`; public
testnet `45261` and mainnet `45260` fail closed. In short:

- `Register` is permissionless and idempotent and names no owner.
- `Claim` sets the owner from an anchored claim event of the application.
- `Pay` pays the owner, or the keyless mirror account while unclaimed.
- `OpenIntent`, `Bid`, `Award`, `Fulfill`, `Refund` buy a call on the origin chain with
  escrowed BUD from a bonded solver.

The registry, the payment window, open intents, domain executors and the
claim replay set are part of the settlement root and of the global header
(`app_binding_root`, V7). `bud_getAppBindingApplication`, `bud_appBindingPaymentProof` and the
remote-app-binding fields of `bud_getSettlementInfo` are read-only; these
legacy wire identifiers remain unchanged for compatibility.

### Relayer intent awards

Before executing externally, the intent owner submits a signed
`RelayerIntentTx::Award { intent_id, solver }`. It locks the bid of the solver
the owner names. A later underbid cannot displace that award.
The bid and intent must each have at least eight blocks left; operators should
choose longer windows when the target chain needs more time for finality. After
the selected bid expires, the owner can award another eligible bid. Solvers
should wait for the award to finalize before acting. The intent-executed
receipt must name the awarded Budlum relayer in `message.recipient`; a public
receipt for another solver cannot be reused. On intent expiry only an awarded
bid still live through the deadline can be slashed; unawarded or earlier-lapsed
bids are not liveness offences.

A freeze of the source or target domain carries the deadline along with it, up
to 100,800 blocks (three and a half days at three-second slots). An intent whose
domain is still frozen then can be expired like any other: the owner takes the
escrow back, and the awarded relayer, who could not deliver, is not slashed.

## Reorg rule (probabilistic proof of work)

Settlement is irreversible: a commitment that advanced a domain is never
rolled back. For a `PoW` domain finality is probabilistic
(`FinalityReversibility::ProbabilisticWork`), so when a rival root appears at
the accepted height the domain freezes for equivocation and every later
checkpoint certificate carries it as `Refuted` instead of `Established`: the
domain's value path closes while all previously applied global state stays.
Reorg probability is priced into the value threshold rather than into
rollback: a `ProbabilisticWork` guarantee admits cross-domain value only at
six confirmations or more, and two rival roots at one height are never
accepted as equivalent. `tests/pow_reorg_after_settlement_tests.rs` pins each
of these.

The freeze protects value, and work names no signer who could be held to it.
A work domain whose bridge is off carries no value, and its difficulty floor
is one its own producer meets in seconds (the testnet work echo domain: 20
leading zero bits). There a freeze would be a switch anybody could buy, so the
first finalized block stands and a rival is refused: at a committed height, on
another branch, or as an echo that names another certificate.

An external proof-of-work domain follows the same rule through its own door:
an accepted Bitcoin SPV attestation that the network out-works by the
registered depth is withdrawn by a `WorkReorg` fault proof, and the domain
freezes without charging the carrier.
