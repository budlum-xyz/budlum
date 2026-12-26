# Budlum signatures and finality

This file is the short form of the signature and finality design the code implements. Every
invariant named here is bound to the test that proves it in [docs/pq/CLAIMS.md](docs/pq/CLAIMS.md);
the measured numbers are in [docs/pq/MEASUREMENTS.md](docs/pq/MEASUREMENTS.md).

## Accounts

An account is an account policy (V5). A transaction (`TxV10`) is signed in one of three forms:

| Form | Legs | When |
|---|---|---|
| Full | Ed25519, ML-DSA-87 and the device's BUDL-2 key (W=256, rows D3 and D5), every live leg | always admitted |
| Session | Ed25519 and the device key, under an open session's budget, expiry and classes | below the `Restrict` alarm level |
| Stamped | as full, with the ML-DSA-87 leg proven by the block's stamp | only while `AggMode` is on, which it is not on any network |

A dead leg is skipped and must be empty; the same device leaf is never accepted twice; the
SLH-DSA-SHAKE-256s root key alone changes the policy, and recovery opens only while the root's
family is disabled.

## Finality

Two lanes certify every checkpoint: lane A signs with `BUDL2_L5_W8` (SHAKE-256), lane B with
`LMS_SHA256_W8` (SHA-256). Each member also holds a standby key of the other family; when the
registry disables a family, its lane signs with the standbys. A lane counts only with at least
eight live members, and a certificate needs two thirds of each lane.

A lane does not fall below eight by itself: a member that leaves, is suspended or is slashed keeps
its seat, and its stake or bond, until another member takes it. When the keys of too many members ran
out, no certificate can count the lane, and the next epoch boundary seats the sets the chain has
committed without one; a light client then takes a new trust.

**When a lane goes silent.** Finality pauses until two thirds of the lane sign again, or until
one-lane mode takes over. That mode needs two things from operators: somebody relays the heir's
headers and entries, and the surviving lane's anchors are sent to the heir's ledger from an Ethereum
wallet (`bud validator heir-write` prints the calls); no node pays Ethereum gas by itself. While nobody does either, no weight melts and finality waits.

**When lane A stops proposing.** Lane A elects the producer of every block. Once its last block is
`fallback_gap_slots` slots old (20 on both public networks), or as soon as it is dead, the lane B
lock leaders of the height propose in its place, rank by rank, one slot apart
([src/consensus/ldf/fallback.rs](src/consensus/ldf/fallback.rs)). The block carries the `FALLBACK`
flag and one signature, the leader's lock over it, which binds the whole header. On one parent and at
one ladder step a lane A block of the same or an earlier slot goes first.

**One-lane mode.** When one lane loses its quorum, the other anchors two-thirds half certificates in the heir's
ledger: [contracts/BudlumHeirLog.sol](contracts/BudlumHeirLog.sol), ownerless and not upgradeable,
on the chain the genesis names (Ethereum Sepolia for testnet). Every witnessed checkpoint melts the
silent lane a little, never faster than the heir's own finalized clock runs from the first anchor on;
a valid alive mark, on any anchor not answered yet, undoes it. After the full witnessed period the silent
lane is dead and the chain runs in one-lane mode: a canonical anchor of the surviving lane is final
at the `succession` grade, below `dual`. The heir orders; it never signs. The dead lane returns
after sixteen joint checkpoints and an anchor over the last of them. Bridge exits and governance
wait for the return. The chain reads the ledger through its own light client of the heir's beacon chain
([src/consensus/ldf/heir_client.rs](src/consensus/ldf/heir_client.rs)): the genesis names one sync
committee, and every `LaneTx::HeirHeader` is a finality update that committee, or its proved
successor, signed. Relayers carry the ledger with `LaneTx::HeirSync`
([tools/heir-relayer/README.md](tools/heir-relayer/README.md)); a skipped entry is refused, and one that does not fit the transaction is named
by its digest and carried by the next. Both are
free and refused when they move nothing. The client knows the heir's fork schedule at genesis: a
later fork of the heir needs a protocol upgrade, and until then the heir proves nothing new. A
client that misses a whole sync-committee period (about 27 hours) has to be handed every committee
in between.

A client that runs no node verifies a succession with the ledger proof and the digest chain of
its entries, and a return over the joint run it verified itself
([src/light_client/succession.rs](src/light_client/succession.rs)). `bud_getLaneStatus` reports
the grade, each lane's state, one-lane mode, whether both lanes share a family and the heir cursor.

## The stamp

A stamped block replaces its transactions' ML-DSA-87 signatures with one proof over the leg
statements, and keeps the raw signatures in an annex served on its own topic for the retention
window. Only the lattice leg is provable: lane, device, Ed25519 and root signatures never enter a
proof. A stamped block needs its lane B lock, its frame never exceeds half of the raw bytes it
replaces, and a false proof is slashed through `ProofFault`. `AggMode` opens off on every network
and moves only with the measured record of its activation gate.
([src/aggregation/stamp.rs](src/aggregation/stamp.rs)).

## Canaries

The genesis publishes a BUDL-2 key, an LMS key and an always-failing BudISA program whose secret
or proof nobody holds, with a bounty paid from the canary escrow (1,000 BUD each on mainnet; a
mainnet genesis with a zero bounty is refused). A valid break disables the rows it covers: lane A
moves to its LMS standbys on a BUDL-2 break, lane B to its BUDL-2 standbys on an LMS break, and a
proof break turns `AggMode` off. The alarm levels are `Watch` (notice only), `Restrict` (sessions,
the stamp and new registrations in the affected scheme stop) and `Isolate` (the scheme is disabled).

## Prohibitions

No lane, device or Ed25519 signature in a proof. No finality on one leg. No leak without a witness
outside devnet. No lane signer that rests on a counter file. No device seed recoverable from a
mnemonic. No owner, upgrade or withdrawal in the ledger contract. No `HeirSync` that skips an entry
without its data. No number written as measured that was not measured.
