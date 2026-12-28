# Validator guide (testnet)

Budlum is the consensus of consensuses. Every block is built by two local
consensus lanes that check each other, every checkpoint becomes final only
when both lanes have signed it, and the finality of other chains is echoed on
top as extra, independent confirmation.

This guide covers the hub's own validators in both lanes of Locked Dual
Finality, and the producers of the in-tree echo domains. Every value marked
TESTNET-DEFAULT is a testnet parameter; mainnet values are decided
separately.

## Two lanes

Every hub validator serves exactly one lane. An address cannot be in both
lanes: the chain refuses a work-lane registration from a lane A member, and
the lane A set leaves out every work-lane member. Switching takes effect at
the next epoch boundary. A new lane B member can hold a committee seat from
the fourth epoch after the one it joined in: the seed that draws a committee
is fixed by then, so nobody can pick an address that draws well.

| | Lane A (proof of stake) | Lane B (work lane) |
|---|---|---|
| Job | Propose blocks, vote on checkpoints, hold B.U.D. custody shares | Run the delay ladder, lock blocks, attest checkpoints, produce proof work |
| Keys | Ed25519 signing key, BLS with proof of possession, BUDL-2 hash signature key, HCLE chain (derived from the lane seed) | LMS hash signature key, HCLE chain (its leader election proof) |
| Join | `bud validator init --lane a`, then `bud validator join --lane a` | `bud validator init --lane b --member <wallet>`, then `bud validator join --lane b --wallet-key-file <wallet file>` |
| Minimum stake | 1,000 BUD | 1,000 BUD |

`bud validator init --lane b` and `bud validator join --lane b` are the same
as `bud work init` and `bud work join`. The lane B bond is never below the
network's validator minimum stake.

Each node keeps its keys in one sealed key file: `bud validator init` seals
it with PBKDF2 and XChaCha20-Poly1305 under the password that
`BUDLUM_KEY_PASSWORD_FILE` (an owner-only file holding the password on its
first line) or `BUDLUM_KEY_PASSWORD` gives, and the node opens it with the
same variable. A testnet node refuses an unsealed key file; `--plaintext`
writes one for a devnet only.

Hash signature keys are stateful. The work-lane node keeps the LMS leaf
counter in the key file itself (its `next_leaf` line, outside the sealed
part) and replaces the whole file crash-safely before every signature. The
lane A node keeps its counter in `<key file>.next_leaf` beside the validator
key file, written the same way, and also resumes above the last leaf the chain
accepted from its key (section 7). Both nodes need write access to the folder
of the key file, and refuse to start while another process signs with it. A
work-lane node whose counter is behind the chain, as after a restored backup,
passes over the 64 leaves above the highest one the chain took from it. That is
a safety net and not a backup plan: the chain does not know what the node
signed and no block carried.

Never run one key on two machines, and never bring back an old copy of a work
key or of a `.next_leaf` file: signing twice with one leaf is slashable. Two
blocks sealed for one height are a double signature in any round and on any
parent. When a validator moves, stop the old machine for good and copy the
key file with its `.next_leaf` file. An old image of the whole machine brings
an old counter back too: start such a node without its keys, let it reach the
tip, and only then give it the keys again. A validator without a single peer
produces nothing on testnet and mainnet, because it cannot know whether its tip
is old.

## Lane A duties

1. Propose blocks in your slot and vote on every checkpoint.
2. Keep your B.U.D. custody shares online. An audit must be answered within
   2 hours (Full) or 24 hours (Mobile). A share is lost only after 1 day
   (Full) or 7 days (Mobile) unseen, and it can be reclaimed before it is
   replaced.
3. When you are the assigned repairer or rebaser, do the work within the
   handover window or the task moves to the next validator.

## Lane B duties

1. Keep the delay ladder running; every lock and attestation carries its
   newest value.
2. When you are the lock leader for a height, validate the proposal as a full
   node and sign the block lock. Three ranks may lock each round and each
   backup rank waits one second (`lock_rank_timeout_ms`) after the one before
   it. Every lock reveals the next link of your HCLE chain. The lock order
   and the committee draw come from the HCLE epoch seed, the reveals of two
   epochs back, so no block content moves them.
3. When you hold a committee seat, verify the lane A openings of every
   checkpoint and attest the LDF certificate.
4. Never lock two blocks at the same height and round: half the bond is
   burned. Signing two different checkpoints in either lane burns all of it.

```
export BUDLUM_KEY_PASSWORD_FILE=./secrets/key-password
bud validator init --lane b --member <wallet address> \
  --key-file ./secrets/work-lane.key --record-out ./work-record.json
bud --rpc-url http://127.0.0.1:18545 --signing-chain-id 45261 \
  validator join --lane b --key-file ./secrets/work-lane.key \
  --wallet-key-file ./secrets/wallet.json --stake-bud 1000
BUDLUM_WORK_LANE_KEY_FILE=./secrets/work-lane.key budlum-core --config config/testnet.toml
```

The work key file holds the LMS seed sealed, mode 0600; the node reads it
only from `BUDLUM_WORK_LANE_KEY_FILE`, never from the config or a log.
The leaves of its tree are kept in `<key file>.*.leaves` like those of the
lane A key (section 5).

Make a key file for each network. The leaf of a signature follows from its
height, so one key on two networks signs every leaf twice, which gives its
one-time keys away and costs the bond. The first network a file is used on is
written into its `chain` line, and the node and `bud work` refuse it on any
other.

### Keep a lane B seat across key eras

A lane B key signs one era of 524,288 slots, about 18 days on the testnet, and
never one slot more: a one-time leaf belongs to one height. The member registers the
keys of its next eras from its wallet, which the node does not hold:

```
bud --rpc-url http://127.0.0.1:18545 --signing-chain-id 45261 \
  work handover --key-file ./secrets/wallet.json \
  --work-key-file ./secrets/work-lane.key --eras 2
bud --rpc-url http://127.0.0.1:18545 work status --address <wallet address>
```

- Each era starts where the last registered one ends, and the chain keeps up to
  eight ahead. The node takes the next key at its first slot, without a restart.
- An era registers a standby key beside its LMS key (`--no-standby` leaves it
  out). The lane signs with it should governance disable the LMS scheme.
  `bud work standby` registers the one of the current era.
- The public keys name the member they were made for (12 bytes of the LMS
  identifier and of the standby's signer parameter), and the chain takes a
  lane B key, or a standby on either lane, from that member only. Somebody who
  copies a pending handover cannot register it first.
- Deriving the keys of an era takes minutes on every core. On the node's own
  machine run the command under `nice`.
- `budlum_lane_b_eras_ahead` and `budlum_lane_b_leaves_left` tell how far the
  member is covered, and `BudlumLaneBLeavesLow` fires while a tenth of the last
  registered era is left. A member whose era ended is not live: it neither
  locks nor attests, and is not slashed. A late handover brings it back.
- Each lock the member leads opens one link of its HCLE chain, which holds a
  million. `bud work refresh-hcle` registers the next chain before the last
  link; `BudlumLaneBHcleLow` warns in time.

### Leave the work lane

`bud work exit` leaves the lane: the member draws no further seat, and it
keeps the seats it holds until the epoch ends, so keep its node running until
then. A lane that has nobody to spare (eight members on the testnet) keeps the
seat until another member joins: the node goes on until then, and
`bud work withdraw` answers `StillSeated`. It returns the bond one unbonding
delay after the exit, or after the last epoch the member still held a seat, if
that is later: the bond answers for what the member signed there. The key
file is spent with that: the chain drops the leaf record of the membership and
refuses its key from then on, so joining again needs a fresh `bud work init`.

## Domain producer

`budlum-domain-producer` produces the blocks of an in-tree domain (PoW, BFT,
PoA). Each block carries the echo of the newest final hub checkpoint
(`HubEcho`) and takes in the hub messages that wait for the domain, the oldest
256 of them: a block that takes in hub messages without an echo, or whose echo
commits another delivery list, is refused. So is one that leaves out a message
that was due (8 checkpoints after it arrived) when the block before it landed.
A signed block stays good however long it takes to land. Write an echo only for a
checkpoint whose LDF certificate you verified yourself. The hub checks every
echo against its own LDF window: an echo that names another certificate or
another block for a checkpoint the hub recorded freezes the domain (a work
domain whose bridge is off is not frozen by it; the echo does not count).

The signers of a PoA or BFT domain make their keys with

```
bud domain quorum-init --kind bft --count 4 --chain-id 45261 \
  --keys-out ./secrets/echo-bft.keys --record-out ./echo-bft.json
```

The record holds public keys only. The hub checks every block of the domain
against these keys, so a genesis (`--echo-domain-record`) and a registration
(`bud domain register-poa --record`, `register-bft --record`) take the record,
never a list of addresses. A PoA set has 3 to 16 authorities, a BFT set 4 to
48 validators: the proof of a larger set does not fit a transaction.

Signers of several operators each make their own keys (`--count 1`) and publish
their record. Wherever a command takes a record, the option may be repeated:
the members of all records add up, in the order of the files.

### Running an echo domain

```
budlum-domain-producer --follow 1 --signing-chain-id 45261 \
  --key-file <wallet>

budlum-domain-producer --follow 3 --signing-chain-id 45261 \
  --quorum-record ./echo-bft.json --work-dir ./echo-bft \
  --quorum-keys ./secrets/echo-bft.keys --key-file <wallet>
```

`--follow <domain>` echoes checkpoint after checkpoint until it is stopped. It
reads the hub through `--rpc-url`; that has to be a hub node you run yourself,
because the producer checks the certificate's signatures but takes the lane
sets from the node. `--witness-rpc <url>` names further nodes that have to give
the same certificate before it is echoed. The wallet pays one fee per block.
A wallet device signs 1,024 transactions; before that is spent the producer
lists the account's next device on the chain and moves the key file to it. The
faucet and the custody worker of a node with `[custody] duty_key_file` do the
same. Keep the 24 words of such a wallet as its backup: an older copy of the
key file would sign with leaves that are spent.

- The PoW producer (domain 1) mines three blocks per checkpoint
  (`--work-blocks`). A block goes to the hub when enough of the domain's next
  blocks stand on it: six for a block with an echo. The grade therefore rises
  two checkpoints after the checkpoint is final. When another miner's block
  comes first, the producer mines on from that one.
- The signers of a PoA or BFT domain share a work directory (a shared mount or
  a synchronized folder; it holds public data). One process carries the
  blocks: it has the wallet key (`--key-file`) and proposes. Every process
  with `--quorum-keys` checks the proposal against its own hub node, says that
  it is ready, and signs once two thirds of the set are ready. One process may
  do both. Run one carrier per domain; when it is gone, start another one with
  the same work directory.
- `--every <n>` echoes every n-th checkpoint only. On the testnet, with a
  checkpoint every 15 seconds, a BFT signer's key lasts about eleven days at
  one block per checkpoint. The producer says when a key comes near its end:
  change the signer set before it does (below).

A signer signs one block per height and writes that to `<key file>.spent`
before it signs. For a BFT signer it is the leaf of a one-time key; for a PoA
authority two blocks at one height would freeze the domain. Should a signed
block become one the hub refuses (the carrier stayed away for minutes between
the signatures and the submission), change the signer set: new keys sign that
height again.

### Signing a single block

`--bft-spec <job>` and `--poa-spec <job>` sign one block from a JSON job;
`bud domain record --id <id> --out <file>` writes the `domain` field of the
job. Signers on separate machines each sign it with `--write-share <file>`,
and any one of them builds the payload with one `--share <file>` per signer. A
share holds signatures only.

### The key files

Keep `<key file>.spent` with the key file, never restore an
older copy of it, and never run two copies of the keys. The
`<key file>.*.leaves` files hold public leaf rows that save deriving the whole
key tree for each block; the producer rebuilds a missing one. A key has two
one-time leaves for each domain height: one signs the block, the other one
changes of the signer set. The producer warns when a key nears its last block.

### Changing the signer set

A quorum domain replaces its signers with a change that more than two thirds
of the current set signed: a key was lost, a member leaves, or the BFT keys
near their last block. The new members make their keys first. BFT keys start
at the height they take over from (`quorum-init --from-height`).

```
bud --signing-chain-id 45261 domain set-change-plan --id 3 \
  --current ./echo-bft.json --next ./echo-bft-next.json --out plan.json
bud --signing-chain-id 45261 domain set-change-sign --plan plan.json \
  --quorum-keys ./secrets/echo-bft.keys --out share-1.json
bud --signing-chain-id 45261 domain set-change-submit --plan plan.json \
  --share share-1.json --share share-2.json --key-file <wallet>
```

The signing step prints who stays, who leaves and who joins; read it before
the share leaves the machine. The change counts from the block that carries
it: the old set finalizes nothing afterwards, and its blocks that wait above
the domain's tip are dropped. A frozen domain may change its set, and stays
frozen until governance opens it. A plan is good for one change; after another
change of the same domain, make a new plan. Each plan a BFT signer signs costs
it one of the 16 changes its key can sign.

## 1. What a lane A validator does

- Proposes blocks when its HCLE reveal wins the height. The chance is its
  share of the stake, and a height that nobody wins, or whose winner is
  missing, is drawn again every 3 s. The reveal is the next link of a hash
  chain the validator registered; nobody else knows it before the block. A
  block carries the time it was made at: keep the clock on NTP.
- Signs finality votes (BLS and its BUDL-2 hash signature) at every finality
  checkpoint. A checkpoint is final only when two thirds of each lane have
  signed it: lane A by stake, lane B by committee seat.
- Earns a share of the validation reward pool every epoch, by stake.
- Risks its stake: a double signature is slashed, a liveness fault is
  jailed.

## 2. Requirements

| Item | Testnet value | Where it is set |
|---|---|---|
| Minimum stake | 1,000 BUD | `Network::Testnet` in `src/core/chain_config.rs` |
| Epoch | 50 slots of 3 s (150 s) | same |
| Finality checkpoint | every 5 blocks | same |
| Unbonding | 1,152 epochs (48 hours) | `Network::Testnet` in `src/core/chain_config.rs` |
| Keys | signing key, BLS key with proof of possession, lane A key (BUDL-2), HCLE chain (derived from the lane seed) | `bud validator init --lane a` |

Hardware figures are not published yet: they have not been measured (see
section 11). Nothing in this guide is an estimate presented as a measurement.

## 3. Generate keys and the public record

```
export BUDLUM_KEY_PASSWORD_FILE=./secrets/key-password
bud validator init --lane a \
  --key-file ./secrets/testnet-validator.key \
  --record-out ./validator-record.json \
  --chain-id 45261 \
  --moniker my-validator \
  --identity-file ./secrets/node-id.key
```

- The key file holds the secret keys sealed under the key password, mode
  0600. Keep it on the validator host and back it up offline with the
  password kept apart. Mainnet refuses any key file; mainnet validators use
  an HSM.
- The record holds public keys only: the validator address, the BLS key, the
  BLS proof of possession bound to chain 45261 and to the address, the lane A
  key, and the head of the HCLE chain. It is safe to publish.
- `--identity-file` names the node's P2P identity (`p2p.identity_file`,
  created when missing); the record then carries its public key as
  `peer_key`. Genesis seats the validator in the directory under that key,
  so the shares placed on it reach its node and repairs find it. A genesis
  validator whose record names no node holds custody duties nobody can
  deliver to. `bud node identity` prints the same key.
- These keys are new and Budlum-only. Never reuse an Ethereum validator key
  here, and never reuse these keys on Ethereum.

## 4. Launch validators: the genesis ceremony

The testnet genesis is assembled from at least eight operators' records, at
least eight work-lane records and the records of the echo domains' signers. The
template in `config/testnet-genesis.json` has no validators; a node refuses
it.

1. Each operator sends its `validator-record.json` to the coordinator.
2. The coordinator puts the records in one directory and runs:

   ```
   cargo run --manifest-path xtask/tools/Cargo.toml -- testnet-genesis \
     --operators ./records \
     --community <faucet address> \
     --liquidity <address> --ecosystem <address> \
     --team <address> --burn-reserve <address> \
     --work-members ./work-records \
     --echo-domain-record ./echo-poa.json --echo-domain-record ./echo-bft.json \
     --heir-ledger <anchor log address on Sepolia> \
     --heir-period <sync-committee period> --heir-committee ./committee.ssz \
     --out config/testnet-genesis.json
   ```

   The tool checks every proof of possession against chain 45261 and the
   operator's address, requires at least eight members in each lane and the
   keys of at least four PoA authorities and four BFT validators, checks that the
   genesis holds exactly the 100M fixed supply (the validators' stake and the
   reward pool are drawn from the ecosystem share), and prints the genesis
   hash.
3. Every operator runs the same command on the same inputs and compares the
   hash before starting its node. All inputs are public, so the assembly is
   reproducible.

The genesis file is where the consensus parameters come from. Its `ldf`
section holds the Locked Dual Finality set (committee seats, lock ranks and
their timeout, the leak and deep lock bounds, the work lane's shares, the
echo stale bound, overlap cap and work depth); its `bud` section holds the
B.U.D. set. A file without `ldf` runs the chain's profile, the values in
`docs/TESTNET.md`. A set whose epoch or checkpoint differs from the chain's
block production, or whose shares are not basis points, is refused.

## 5. Run the node

```
budlum-core --config config/testnet.toml \
  --validator-key-file ./secrets/testnet-validator.key
```

`config/testnet.toml` selects the testnet profile, the genesis file and the
loopback RPC listeners. Add your peers to `bootnodes` or pass `--bootstrap`;
a node with no peer source refuses to start. `bud_getStatus` reports the
tip (`blockNumber`) and the finalized height (`finalizedHeight`).

`bud validator init` derives the whole one-time key tree of the lane key and
stores its leaves in `<key file>.<signer>.<row>.<window>.<era start>.leaves`,
32 bytes a leaf; the node reads them at every start. Copy these files with
the key file when it moves to another machine. They hold public data only: a
backup may leave them out, and a node that finds none, or a damaged one,
derives the tree again on every core before it joins the network and stores
it. That takes minutes for a testnet key, so do it before the machine takes
over, not while the validator is offline. `bud validator handover` stores the
tree of the next era the same way; the files of an era that ended may be
deleted.

## 6. Join a running testnet

1. Get BUD from the faucet (`bud faucet request --url <faucet url>
   --address <address>`) or from another holder. Joining needs the minimum
   stake plus two fees; one faucet grant (100 BUD) pays fees and not a stake.
   Keep some BUD in the validator's account after joining: governance votes and
   the lane A handover and the next HCLE chain (section 7) are transactions of
   that account.
2. Bond the stake and register the keys:

   ```
   bud --rpc-url http://127.0.0.1:18545 --signing-chain-id 45261 \
     validator join --lane a --key-file ./secrets/testnet-validator.key --stake-bud 1000
   ```

   This sends a `Stake` transaction and then a `RegisterConsensusKeys`
   transaction, both signed with the validator's signing key. The replay
   domain is the one `--signing-chain-id` names (45261 on testnet); `bud`
   refuses to sign without it and refuses to sign if the node answers with a
   different chain id. The keys are
   checked in block, including the proof of possession for the node's chain
   id.
3. The validator is active from the next epoch and starts producing and
   voting once its node runs with the same key file.

## 7. Hand the lane A key over to its next era

The lane A key has two leaves of its BUDL tree for every block height: one for
a block message and one for the finality message of a checkpoint. The testnet
row has 2^20 leaves, so one era covers 524,288 heights, about 18 days at 3 s.
The keys of a genesis all start at height 0, so their eras end together. Every
era's tree is derived from the same root seed through a forward-secure seed
chain: once a height is signed, the running signer overwrites the chain link
that produced it and every link below, so its memory holds no seed of an
earlier position. The key file keeps the root seed, from which every era
derives: guard it like the stake itself.

A running validator hands over by itself. In the last sixteenth of the era
(about 27 hours on testnet) the node derives the next era's tree on one core
beside its duties, stores the leaves next to the key file, and sends the
handover from the validator's own account with one of its next blocks. The
account needs the fee. The log says `lane A handover submitted`. A node that
finds no next-era key on the chain when little time is left logs the command
to run by hand:

```
bud --rpc-url http://127.0.0.1:18545 --signing-chain-id 45261 \
  validator handover --key-file ./secrets/testnet-validator.key \
  --era-start <height>
```

- The node plans the next era to start 64 epochs before the current one ends,
  at an epoch boundary: the lane set changes only once the checkpoint that
  commits it is final, and the old key signs until then.
- The next era may start at any height after the current one and no later than
  the end of the current era. A validator that was away past that end may name
  a start up to 4,096 heights ahead, so its seat comes back.
- The chain checks that the new key is on the same row and window, was not
  registered by anyone else, and that its scheme is active. It takes over at
  the first epoch boundary at or after its start.
- Eras may overlap: one position signs one message with one digest under
  either key, because the randomizer is keyed by the absolute position. No
  one-time key is used twice.
- The chain records, per validator, the last height it accepted a finality
  signature of the lane A key for. A restarted node resumes above it and never
  signs a checkpoint the chain already holds.

### The next HCLE chain

A block a validator leads opens one link of its HCLE chain, which holds
1,048,576 of them: with eight equal validators on the testnet, ten months. The
key file holds eight chains, one after another. When 65,536 links are left the
node registers the next one from the validator's own account, as it does with
the lane key, and it counts three epochs later. Nothing has to be restarted.

`hcle` and `nextHcle` in `bud validator status` show the chain in force and the
one that waits; `BudlumLaneAHcleLow` fires when the node could not register.
Then run `bud validator hcle --key-file ./secrets/testnet-validator.key`, or
add `--seed-file <file>` to go on with a chain of another seed: 64 hex
characters, mode 0600. Such a node runs with the file named in
`BUDLUM_HCLE_SEED_FILE` and keeps its key file, whose chain leads until the new
one counts.

## 8. Leave

```bash
bud --rpc-url <node> --signing-chain-id 45261 validator exit --key-file validator.key
bud --rpc-url <node> validator status --address <validator address>
```

`exit` unbonds the validator's whole own stake, or `--amount-bud` of it, with
an `Unstake` transaction. Delegated stake is not the validator's to take out.
The stake enters the unbonding queue and is released to the validator's account
after the unbonding period; `status` shows each entry with its release epoch
(`pendingSelfExit`). Stake in the queue stays slashable: a fault proven during
unbonding cuts the queue entry by the same ratio. A jailed validator cannot
exit until its jail ends (`jailUntilEpoch`).

Keep the node running until the next epoch. A lane A that has nobody to spare
(eight validators on the testnet) keeps the seat of a validator that leaves
whole, and its stake waits in the queue, until another validator has joined:
`budlum_lane_held_seats` counts such seats.

The bond of a Mobile validator is not in the consensus set but in its directory
record. `bud validator leave --key-file owner.key` (`ValidatorTx::Leave`) removes
the record and unbonds the bond over the same window. The owner may register
again. Release the shares the phone holds first.

Rewards and released stake arrive in the account of the key set.
`bud validator send --key-file validator.key --to <wallet> --amount <base units>`
moves them to a wallet.

### Refusing one object

`bud validator reports` shows what people reported to this node and
`bud validator decline` refuses to hold a reported volume
(`docs/OPERATIONS.md`, "What a validator keeps for people"). A decline costs
no stake; the chain limits how many one validator holds at a time.

## 9. Faults

| Fault | Evidence | Result |
|---|---|---|
| Double signature (two different blocks signed for the same height) | Slashing evidence in a block | Stake slashed by the registry's rate; validator jailed |
| LDF double sign (two different checkpoints signed at one position, either lane) | Two signatures in a block | The whole bond burned |
| Lock equivocation (lane B: two locks for one height and round) | Two locks in a block | Half the bond burned |
| Absence (no block, no block lock and no checkpoint signature on chain in an epoch) | Recorded at the epoch close | No reward for that epoch; suspended after `liveness_max_missed_epochs` (20) such epochs in a row, never slashed. `bud validator resume` lifts it one epoch later |

A jailed validator is paid nothing from the reward pool while jailed. A jail
ends by itself, at the epoch `jailUntilEpoch` names.

A suspension does not end by itself. A suspended validator (away for about 50
minutes on the testnet) has no duties and earns nothing, and its stake stays
whole. Bring its node back to the head of the chain, then ask for the seat:

```
bud --rpc-url http://127.0.0.1:18545 --signing-chain-id 45261 \
  validator resume --key-file ./secrets/testnet-validator.key
```

The seat returns at the epoch the command prints. A validator that signs
nothing in the first four epochs after that is suspended again. The transaction
is paid from the validator's own account. The node says in its log that it is suspended, and
`BudlumValidatorSuspended` fires on it.

## 10. Rewards

Rewards come from a pre-funded pool, not from minting. The testnet genesis
moves 10M BUD from the ecosystem share into a keyless pool account. At every
epoch boundary the block transition pays
the closing epoch's budget (pool divided by 100,000 epochs, capped by what
the pool holds) to the active, unjailed, unslashed validators, in proportion
to stake. There is no fixed yield: what a validator earns is what the
transition paid, readable from its balance history.

## Governance

An eligible lane A validator proposes and votes with its own account; a lane
B member votes from its wallet with its bond. Both are a `Vote` transaction.

```text
bud governance propose --validator-key-file <keys> --proposal-file <proposal.json> --duration <epochs>
bud governance vote --validator-key-file <keys> --proposal <id> [--against]
bud governance vote --key-file <wallet> --proposal <id>            # lane B member
bud governance proposals [--before-id <id>]                        # bud_getProposals
bud governance proposal --id <id>                                  # bud_getProposal
```

The proposal file holds one `ProposalType` as JSON, for example
`{"WhitelistVerifier":{"address":"<hex>"}}`. A proposal costs the escalating
proposal fee: `2^n` times the base fee, where `n` is the number of proposals
the proposer already made in the epoch. Without `--fee` the CLI takes the
node's `bud_estimateGas` quote.

Transactions of an existing type without a subcommand of their own (`PoA`
onboarding, identity, settlement doors, external domains, bridge) are sent
with `bud tx submit --tx-type-file <file>`, the file holding the
`TransactionType` as JSON. `bud domain poa-onboarding --id <domain>`
(`bud_getPoaOnboarding`) reads a domain's admins, membership records, frozen
accounts and the audit trails of both; the chain holds KYC commitments, not
dossiers. An application locks a deposit of 1 BUD, more once the domain's
member table is past half full. It returns when an admin
decides the application, when the applicant takes it back
(`bud domain poa withdraw`), or when the domain leaves the registry.

## 11. Resource measurement (open)

The launch checklist asks for measured CPU, memory, disk and bandwidth for
one validator, and separately for a personal validator (phone, mini PC). No
measurement has been taken yet, so no figure is given. The method:

1. Run the four-validator rehearsal (`ops/docker-compose.yml`, see
   `xtask/tools devnet-multinode-smoke`).
2. Sample `docker stats` (CPU, memory, network I/O) every 10 s for one hour.
3. Record the data directory size every 1,000 blocks.
4. Repeat on the personal-validator hardware with the same profile.

## 12. Leader election needs no HSM key

A slot leader proves its election with the next link of its HCLE chain, a
hash chain whose head it registered with its consensus keys. The chain is
derived from the lane seed, so an HSM-held signing key does not stop a
validator from producing: the node opens the chain from the key file or the
seed file the environment names.
