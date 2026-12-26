# Budlum Testnet

Budlum Testnet is the public test network of the consensus of consensuses.
Chain id `45261`, network magic `BDLT`. Testnet BUD has no value. The network
can be reset; resets are announced on `<STATUS_PAGE>` at least 72 hours ahead
unless a security incident requires otherwise.

`<TESTNET_DOMAIN>` and `<STATUS_PAGE>` are published by the operators at
launch. Until then no public endpoint exists, and every address below is the
one a node, faucet or indexer listens on locally. Common questions are
answered in `docs/FAQ.md`.

## Services

| Service | Public address | Local listener |
|---|---|---|
| P2P | `/dns4/seed1.<TESTNET_DOMAIN>/tcp/5001/p2p/<peer id>` | `0.0.0.0:5001` |
| JSON-RPC (HTTPS) | `https://rpc.<TESTNET_DOMAIN>` | `127.0.0.1:18545` |
| WebSocket | `wss://rpc.<TESTNET_DOMAIN>` | `127.0.0.1:18545` |
| Faucet | `https://faucet.<TESTNET_DOMAIN>` | `127.0.0.1:18600` |
| Explorer API | `https://explorer-api.<TESTNET_DOMAIN>` | `127.0.0.1:18700` |
| Content gateway | `https://bud.<TESTNET_DOMAIN>` | `budlum-gateway` |
| Metrics | not public | `127.0.0.1:19090` |
| Status page | `<STATUS_PAGE>` | - |

Subscriptions: `bud_subscribe("newHeads" | "finalizedHeads" | "logs", address?)`.
A finalized head carries a `finality` object with its covering checkpoint, the
LDF certificate digest and the current grade; the newest heads are sent again
when an echo raises their grade. The public listener accepts keyless reads
and signed transactions (`bud_sendRawTransaction`, `eth_sendRawTransaction`)
at 600 requests per minute per client IP. Operator
methods are refused there and need `BUDLUM_RPC_API_KEY` on the loopback
operator listener (`127.0.0.1:18546`), which is never exposed.

TLS is terminated by Caddy (`ops/Caddyfile.testnet`); the node, the faucet
and the indexer speak plain HTTP on loopback. The explorer API contract is
[explorer-api.openapi.yaml](explorer-api.openapi.yaml).

## Parameters

| Parameter | Value |
|---|---|
| Slot | 3 s: no block comes before its slot, and a height nobody wins is drawn again after 3 s. A block carries the time it was made at |
| Epoch | 50 slots (150 s) |
| Checkpoint | every 5 blocks |
| Finality | LDF certificate: two thirds of lane A weight and two thirds of lane B committee seats, each counted separately |
| Lane A (proof of stake) | proposes and votes; at least 8 validators at genesis |
| Lane B (work lane) | locks blocks and attests checkpoints; at least 8 validators at genesis |
| Lane B committee | `min(32, 2 × lane B validators)` seats, 2 seats per validator |
| Lock candidates per height | 3, one second apart |
| Provisional blocks | after round 2 without a lock |
| Deep lock | every 3,600 s (1,200 blocks) |
| Echo domains at genesis | PoW (work), BFT (stake quorum), PoA (authority) |
| PoW echo domain | 20 leading zero bits, bridge off: it echoes and carries no value |
| Echo counted | BFT and PoA after their own finality; PoW after 6 confirmations; a domain silent for 8 checkpoints is stale |
| Minimum validator stake | 1,000 BUD in either lane |
| Work lane share | 25% of net fees and 25% of the consensus share of the epoch reward |
| Block reward | none; rewards come from the reward pool and fees |
| Reward pool | 10M BUD over 100,000 epochs, paid by stake every epoch |
| Mempool | 50,000 entries, 200 per sender, minimum fee 1 |
| Supply | 100M BUD fixed; the testnet genesis carries the mainnet distribution |
| Governance | two thirds of eligible weight in each lane |
| B.U.D. price | 1 BUD per GiB per year, minimum 0.001 BUD |
| B.U.D. lifetime | at least 16 epochs (40 minutes: the placement and acknowledgment window), no ceiling; `--days`, `--hours`, `--epochs` or `--until`, rounded up to whole 150 s epochs |
| B.U.D. redundancy | `n / (n - f)` with `f = floor((n - 1) / 3)` of `n` Full holders: 1.33x to 1.50x |
| B.U.D. audit answer window | 2 h (Full), 24 h (Mobile) |

## Use the testnet

1. **Open a wallet.** `bud wallet create --key-file ./secrets/wallet.json`
   prints 24 words once and seals them with your password
   (`--password-file` or `BUD_WALLET_PASSWORD`). The wallet is an account
   policy: Ed25519, ML-DSA-87 and a hash signature key for this device, and an
   SLH-DSA root key that alone changes the policy. The 24 words derive every
   key, the root key included: keep them offline and apart from every device.
   12-word phrases are refused. Sealed content cannot be recovered without
   your keys. `bud wallet import` restores from the 24 words (read from
   standard input); `bud wallet address` prints the address.
2. **Get test BUD.**
   `bud faucet request --url https://faucet.<TESTNET_DOMAIN> --address <address>`
   solves the faucet's work challenge and asks for a grant. Limits: 100 BUD
   per grant, one grant per address and per client IP per 24 hours, and
   100,000 BUD per UTC day. Do not send an address-only `POST /request`: the
   server requires a fresh challenge and a solved nonce.
3. **Send a transaction.** `bud` speaks plain HTTP, so point it at a node you
   run (or reach over an SSH tunnel):
   ```
   bud --rpc-url http://127.0.0.1:18545 --signing-chain-id 45261 tx send \
     --key-file ./secrets/wallet.json --to <recipient> --amount 1000000
   ```
   1 BUD = 1,000,000 units. `--signing-chain-id` has no default on purpose:
   the node's `bud_chainId` answer is untrusted input, so the client compares
   the flag with it and refuses to sign on a mismatch. The ids are 45260
   mainnet, 45261 testnet and 45262 devnet.
4. **Watch it become final.** `bud_getTransactionReceipt` reports the
   transaction `in_block` (lane A proposed, lane B locked; `provisional` when
   the block was accepted without a lock), then `final` (both lanes signed the
   checkpoint). After that its `grade` rises as echo domains confirm it:
   `dual`, `dual_family`, `triple`, `triple_family`. The echo domains are the
   ones the genesis seeds (ids 1 to 7, which no block can register); a domain
   registered later may carry an echo in its blocks, but its echo does not
   raise a grade. Value is settled at `final`.
5. **Add a device.** A device signs 1,024 transactions; list the next one
   before that (another funded wallet can do it afterwards,
   `--carrier-key-file`). `bud wallet device add` registers this device's own hash
   signature key in your account policy. Each device keeps its own counter.
6. **Store content.** `bud storage put --key-file ./secrets/wallet.json <file>`
   seals it on your machine and stores it.
   `bud storage get --key-file ./secrets/wallet.json <commitment> --out <file>`
   brings it back. See `docs/BUD.md`.
7. **Become a validator.** Choose a lane and follow `docs/VALIDATOR_GUIDE.md`.
   `bud validator exit` takes the stake out again, and `bud validator status`
   shows a seat's stake, jail and slash record.
8. **Delegate.** `bud --rpc-url http://127.0.0.1:18545 --signing-chain-id 45261
   delegate --key-file ./secrets/wallet.json --validator <validator>
   --amount-bud <amount>` signs from that wallet; `bud undelegate` starts the
   exit and `bud withdraw-delegation` pays it out after the unbonding period
   (see the [delegation guide](DELEGATION.md)).
9. **Prove who you are.** The hub binds accounts on other chains and `.bud`
   names to your account; DIDs and credentials live on an institution's own
   chain. `docs/IDENTITY.md` has the commands.
10. **Back a bridged domain.** On the public testnet a bridge flow from an
    external domain is refused until governance installs a ceiling for it.
    The domain's operator backs that ceiling with `bud --rpc-url
    http://127.0.0.1:18545 --signing-chain-id 45261 bridge post-bond --key-file
    ./secrets/wallet.json --domain <id> --bond-bud <amount>` and pins the
    key its state statements are signed with by `bud ... bridge pin-prover
    --domain <id> --prover-ed25519-pubkey 0x<32 bytes>`. Anyone holding two
    of that key's signatures over different roots for one height sends
    `bud ... bridge report-double-root --domain <id> --domain-height <h>
    --state-root-a 0x<32> --ed25519-sig-a <hex> --state-root-b 0x<32>
    --ed25519-sig-b <hex>`: the node checks both signatures, slashes the
    bond, pays the sender the finder's share and freezes the domain.
    The bond comes back in two steps: `bud ... bridge unbond-prover
    --domain <id>`, from which moment it backs no transfer but still answers
    for a double root, and `bud ... bridge withdraw-bond --domain <id>` once
    the unbonding window has passed (1,152 epochs, about two days).

## What is open

The testnet opens with the rows that are open in
`.quality/testnet-feature-matrix.toml`; a closed row opens closed, refuses on
every entry point, and opens when its exit test passes. Open from the first
block: locked blocks, LDF finality, deep
locks and echo grades; the in-tree PoW, BFT and PoA domains; B.U.D. sealed and
public storage, custody, repair and deletion; direct grants; text, QR and
single-frame codes; enshrined, user-carried and pull carriage and the
settlement registry; the key release board; Polen; the wallet catalog,
guardian recovery and per-device keys; the reference fabric, successor
assignment and lineage proofs; embedded links; outbound data facts and
external echoes; live content; shared dictionaries for public content.
Private transfers and the note registry are closed on the testnet (open on a
devnet only); there is no unmasked private transfer on any network.
Closed at launch, among the 34 closed rows: the object layer and object
replacement, the parallel scheduler, the Cairo, Move on Sui, NEAR WASM,
Plutus, PolkaVM, TVM and UTXO environments, AI execution proofs and
`VerifyInference`, Ethereum sync committee finality, shared security and app
binding, relay requests to another chain (`UniversalRelay`, which would cost a
fee nobody earns), live streams, optical camera capture and the party relay.
Cross-owner deduplication of sealed content is off by design. Each verdict,
open or closed, is proved by a test named in
`.quality/testnet-feature-matrix.toml`.

## Network shape

The testnet is a multi-device network. There is no single-device mode, and
Garden also needs more than one device. The smallest healthy network is eight
lane A validators, eight lane B validators, four PoA authorities, four BFT
validators and at least one PoW miner, each on its own machine. Eight per lane
is also the least a certificate counts, so a network of that size has nobody to
spare: a member that leaves or is suspended keeps its seat and its stake until
another one joins. Start with more than eight in each lane.

## Known limits

- No independent audit yet. Locked Dual Finality is new.
- Finality needs both lanes. If either lane loses quorum, blocks continue and
  finality pauses until two thirds of the lane sign again. Lane A proposes the
  blocks; when it is silent for a minute, the lock leaders of lane B propose in
  its place, one block a minute. A lane that loses more than a third of its
  weight for good becomes final again only through the one-lane mode of
  `BUDLUM.md`, and that needs people who relay the heir chain's headers and pay
  for the surviving lane's anchors there. Until they do, no weight melts and
  finality waits.
- BudZero proofs start as open blobs; proof compression gains authority only
  after its soundness and recursion criteria pass. A proof is never the only
  safeguard.
- An external chain without BLS pairing support cannot run the Budlum
  verifier; its gas cost is measured and published (`docs/EVM_LDF_GAS.md`).
- Content made public cannot be made private again; re-sealing creates a new
  object.

## Report a problem

Security issues: `docs/SECURITY.md`, privately. Everything else: the issue
tracker.

## Operator notes

### First run: SoftHSM signer

`config/testnet.toml` uses the SoftHSM signer. A fresh host has no token and
no SoftHSM2 configuration, so follow `ops/TESTNET_FIRST_RUN.md` before
starting a node. The short form: install `softhsm2`, copy
`ops/softhsm2.conf` to `/etc/budlum/softhsm2.conf`, initialise the token,
write the user PIN to `/etc/budlum/hsm.env`, and prepare a testnet-specific
systemd override. The unit exports `SOFTHSM2_CONF`, but its generic mainnet
`ExecStart` must not be started unchanged; genesis, peers and key paths remain
operator prerequisites. The host-level startup and backup procedures are in
`ops/TESTNET_FIRST_RUN.md` and `ops/BACKUP_AND_RESTORE.md`.

### Run a node

```
budlum-core --config config/testnet.toml
```

Add `--validator-key-file` for a validator (see the validator guide). The
operations runbook is `docs/OPERATIONS.md`.

The public Caddy host runs the services in **proxy mode**, not direct mode:

```
budlum-faucet serve --rpc-url http://127.0.0.1:18545 \
  --key-file ./secrets/faucet.key --password-file ./secrets/faucet.password \
  --state-file ./data/testnet/faucet-state.json \
  --listen 127.0.0.1:18600 --trusted-proxy 127.0.0.1
budlum-indexer --rpc-url http://127.0.0.1:18545 \
  --db ./data/testnet/indexer --listen 127.0.0.1:18700 \
  --trusted-proxy 127.0.0.1
```

Both listeners require an explicit identity mode. `--trusted-proxy` is
repeatable; only those immediate peers may connect, and they must supply a
valid `X-Forwarded-For`. The sample Caddyfile is an Internet edge and
replaces that header with its actual peer address. If an additional proxy is
in front, configure and verify its trust chain separately; never trust a
header supplied by an untrusted client. Loopback is a boundary between
machines, not between users on one machine: do not let untrusted local
processes connect directly to these listeners. For direct local use, replace
`--trusted-proxy` with `--allow-direct`; forwarded headers are then ignored.

Both services cap concurrent connections and enforce header and connection
lifetimes; the faucet also bounds body reads. The explorer limits each client
and globally budgets forwarded node RPCs (120 per minute, eight concurrently).
Its follower uses at most 300 RPCs per minute, leaving capacity under a
600-per-minute node limit for other local users. The faucet reserves a
request's cooldown and daily allowance before RPC submission: if the node
rejects a transaction or the reply is lost, do not assume the allowance is
available to retry. Start the faucet with the required `--state-file` on
durable, access-controlled storage; keep it across restarts and back it up
together with the funding key, following
[the backup procedure](../ops/BACKUP_AND_RESTORE.md). Do not delete or reset
this file to clear a cooldown or daily cap. Verify the node's chain ID and
funding balance before exposing the service.

Local rehearsals:

- `ops/testnet-local.yml`: the testnet profile end to end on one machine,
  for rehearsal only: ceremony, validators, an RPC node (`127.0.0.1:28545`),
  the faucet (`127.0.0.1:28600`), the explorer API (`127.0.0.1:28700`),
  Prometheus and Grafana (`127.0.0.1:23000`).
  `docker compose -f ops/testnet-local.yml up -d --build`
- `budlum-tools testnet-rehearsal --local`: the same profile as native
  processes, driven through the chain, module and storage steps and written
  up as a report. With `--network` it drives the network steps instead: a
  node that syncs from nothing, three echo domains with their producers, one
  of them stopped, crashes and a restored backup, two seats cut off, an even
  split, each lane below its quorum, each lane away as a whole, load on the
  public listener, a proof checked without a node and the genesis assembled
  again. After each step every node has to hold one finalized history. A
  Prometheus with the rules of `ops/monitoring/alerts.yml` (`--prometheus`)
  watches: the alarms of a drill have to ring, and none on a network that is
  well. `--doors` drives every open door of the chain from its own client:
  ballots, a bank domain with its bridge round, identities, external and zk
  domains and the life of a validator. `--soak` lets the chain run until a
  thousand checkpoints in a row are final on both lanes, more than four
  hours. `churn-nightly.yml` runs all three.
- `ops/docker-compose.yml`: the devnet the CI smoke drives
  (`cargo run --manifest-path xtask/tools/Cargo.toml -- devnet-multinode-smoke`).

### Sepolia contracts

None are deployed yet. `contracts deploy` writes the addresses to
`config/testnet-ethereum.toml`; they are listed here after the deployment
ceremony. See `contracts/README.md`.

| Contract | Address |
|---|---|
| `BudlumFinalityVerifier` | not deployed |
| `AppBindingExecutor` | not deployed |
| `BudlumRemoteAccountFactory` | not deployed |
| `BudlumRegistrar` (shared security AVS) | not deployed |
| `BudlumSlasher` (deployed by the registrar) | not deployed |

### Validator resources

Measured, never estimated. Run against a live validator:

```
cargo run --manifest-path xtask/tools/Cargo.toml -- resource-sample --pid <node pid> --data-dir <data dir> --seconds 600
```

| Profile | CPU | Peak RSS | Disk growth | Network |
|---|---|---|---|---|
| Server validator | not yet measured | not yet measured | not yet measured | not yet measured |
| Personal validator (mini PC, phone) | not yet measured | not yet measured | not yet measured | not yet measured |
