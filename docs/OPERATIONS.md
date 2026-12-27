# Operations runbook (testnet)

How to run a Budlum testnet node day to day: keys, backups, restores,
upgrades and incidents. Endpoints and
parameters are in `docs/TESTNET.md`; validator duties in
`docs/VALIDATOR_GUIDE.md`.

## 1. Keys

| Key | Created by | Lives in | Secret |
|---|---|---|---|
| Lane A validator key set (signing, BLS, BUDL-2 lane seed, which also derives the HCLE chain) | `bud validator init --lane a` | `./secrets/testnet-validator.key` (0600, sealed) | yes |
| Lane B work key (LMS seed and its leaf counter) | `bud validator init --lane b` | `./secrets/work-lane.key` (0600, sealed; the counter is a clear line), named by `BUDLUM_WORK_LANE_KEY_FILE` | yes |
| Node key password | the operator | the owner-only file `BUDLUM_KEY_PASSWORD_FILE` names | yes, apart from the key files |
| Event hook secret (optional) | the operator and the backend | the owner-only file `BUDLUM_EVENT_HOOK_SECRET_FILE` names; the node posts signed notifications to `BUDLUM_EVENT_HOOK_URL` (feed `BUDLUM_EVENT_HOOK_FEED`, `finalizedHeads` by default) | yes |
| Validator ceremony record | `bud validator init` | anywhere | no |
| P2P identity | `bud node identity` or the first node start | `./secrets/testnet-node-id.key` | yes (it is the peer id) |
| Faucet key (a policy wallet sealed with a password; it also holds the device's leaf counter, written before every grant, and moves to the account's next device before 1,024 grants) | `budlum-faucet keygen` | `./secrets/faucet.key` (0600, sealed; password from `--password-file` or `BUD_WALLET_PASSWORD`) | yes |

Rules:

- `secrets/` and `data/` are ignored by git; never commit, paste or log a
  key.
- Back up every secret file offline, encrypted, in two places.
- A lost validator key cannot be recovered: unbond with it while you still
  have it, or the stake stays bonded to a validator nobody can run.
- Never run the same validator key on two hosts at once. Two nodes signing
  with one key produce two blocks for one slot, which is a slashable double
  signature.

## 2. Backups

The node writes verified backups of its database on a schedule
(`config/testnet.toml`, `[storage]`: `backups_enabled`, `backup_dir`,
`backup_interval_secs` = 3600, `backup_retention_count` = 24).

- One backup now: `budlum-core --config config/testnet.toml --backup-now`
  writes one verified backup and exits.
- A flag typed on the command line wins over the environment, and the
  environment over the config file.
- Check the database: `budlum-core --db-path <path> --check-db`; add
  `--repair-db` to rebuild the index after a failed check.
- The drill (backup, restore into an empty directory, integrity check):
  `cargo run --manifest-path xtask/tools/Cargo.toml -- backup-drill`.
- What a backup has to contain beyond the database - the vote high-water
  marks above all - and what the drill does not prove:
  `ops/BACKUP_AND_RESTORE.md`.

A backup is not the only way back: the chain is replayed from blocks, so a
node can also resync from peers. A backup saves the time a full replay takes.

### Pruned nodes

`--features-pruning` keeps the headers of old blocks and drops their bodies,
1 000 blocks behind the tip and never above finality. The node cannot replay
what it dropped, so three things follow:

- It starts from a file in `snapshot_dir`. Back that directory up together with
  the database: the database alone does not start a pruned node. The newest
  usable snapshot and two older ones are kept.
- Pruning stays on. Started without it, the node refuses and says so.
- It serves no block below the pruned height. Keep at least one node with every
  block (no pruning, or `--features-archive-mode`), or no new node can sync from
  genesis. Run the indexer and the relayer against such a node too.

`bud_pruneStatus` reports the height as `bodies_pruned_through`.

## 3. Restore

1. Stop the node.
2. Move the damaged database aside (keep it for the incident report).
3. `budlum-core --db-path <empty path> --restore-backup <backup file>`
   restores into an empty directory and exits.
4. `budlum-core --db-path <path> --check-db` must pass.
5. Restore the backed-up vote high-water marks to the **configured**
   `p2p.vote_history_db` path before signing again. A `.budbak` does not include
   this file; never substitute an empty file or another validator's marks.
   The local two-seat rehearsal keeps separate `validator<seat>/vote-history.json`
   files in each validator volume (pairs 1+5, 2+6, 3+7, 4+8). Restore both
   files to their original seat paths before restarting either process; follow
   the sidecar steps in `ops/BACKUP_AND_RESTORE.md` for banned peers and faucet
   state as well. If a signing validator's marks cannot be recovered, stop and
   investigate before bringing that key back online. The leaf counter
   `<validator key file>.next_leaf` is not part of a restore: leave the one that
   is there, and never replace it by an older copy.
6. Start the node; it replays any blocks after the backup from its peers.

## 4. Upgrades

1. Read the release notes for a consensus change. A consensus change on the
   testnet comes with a new genesis or an activation height
; never mix versions across one.
2. Take a backup (`--backup-now`).
3. Stop the node, replace the binary, start it.
4. Watch `bud_getStatus`: `blockNumber` must grow and `finalizedHeight` must
   follow.
5. Validators upgrade one at a time. While fewer than two thirds of the
   stake runs the new binary, finality waits; it does not fork.

## 5. Monitoring

Prometheus scrapes each node's metrics listener (loopback; scrape through a
local agent). Rules: `ops/monitoring/alerts.yml`. Dashboard:
`ops/monitoring/grafana/budlum-testnet.json`.

A storage holder's custody work shows in the series the duty worker writes:
`budlum_bud_duty_acks_total` and `budlum_bud_duty_proofs_total` grow as
acknowledgements and audit answers are included, `budlum_bud_duty_pending` is
the work still waiting, `budlum_bud_duty_last_error` is the unix time of the
last refusal, and `budlum_bud_repair_symbols_pushed_total` and
`budlum_bud_repair_undecodable_total` count the repairs it sent and the ones
it could not decode. A node with neither a validator key nor a `[custody]
duty_key_file` does no custody duty and says so at startup (`docs/BUD.md`, custody).

The scrape topology is two configs: `ops/prometheus.yml` (the compose mesh,
node1-node5) and `ops/monitoring/testnet-local-prometheus.yml` (the rehearsal).
Both mount `ops/monitoring/alerts.yml` where the config reads it and both carry
a `node` job for the host's node_exporter, which is the only source of
`node_filesystem_avail_bytes`: `BudlumDiskFillingUp` cannot fire without it.
`src/tests/scrape_topology_covers_the_rules.rs` holds that.

The public edge is `ops/Caddyfile.testnet`: TLS, a 2 MB body cap and HSTS on
`rpc.`, `faucet.` and `explorer-api.` under `TESTNET_DOMAIN`, forwarding to the
loopback listeners the node, the faucet and the indexer bind. The operator
listener and the metrics listener are never proxied. `src/tests/caddy_edges_match_the_services.rs`
holds the ports on both sides to each other.

### What a validator keeps for people

A validator answers sealed questions, keeps envelopes for devices that are
off and takes reports (`docs/BUD.md`, section 7). Its files stand beside the
board key, all under that file's name with another ending. None of it is
part of the chain; only the board key cannot be made again.

| ending | holds | when it is lost |
|---|---|---|
| `.board` | 32 random bytes: the node's ticket and release keys | the node leaves the boards it sits on without answering; back it up like a key |
| `.mail` | envelopes, one directory a day, for thirty days | the other four keepers of each envelope have it |
| `.reports` | files people reported, each proved to lie in its volume | the reports are gone; a person can send one again |
| `.lane`, `.carry` | a relay's lane and the meters that owe it | what the meters still owed is not paid |

The reports hold what a stranger sent, opened. Read them with
`bud validator reports --dir <board key name>.reports`; `--open <name> --out
<file>` writes the file, `--drop <name>` removes a report. Nothing is
declined by itself: `bud validator decline --key-file <key> --object
<commitment>` refuses the volume, and the shares this validator holds of it
move to others without a penalty.

A node becomes a relay for people with `[p2p] relay_offer_kbps`, the setting
that also offers it for calls. It buys its lane with the validator's account.

### RPC transport security

The public RPC listener can terminate TLS itself: set `rpc.tls_cert_file` and
`rpc.tls_key_file` (PEM) in the node config, or `--rpc-tls-cert-file` and
`--rpc-tls-key-file`. The listener speaks TLS 1.3 and offers X25519MLKEM768
(RFC 10024) as its only key-exchange group, so a client that offers X25519
alone cannot connect. On mainnet a public RPC listener off loopback needs TLS;
a loopback listener behind a TLS front stays valid. A certificate without its
key stops the node at start.

### What one RPC client may hold

`max_connections` counts sockets, and behind a TLS proxy every client arrives
on the proxy's. The node therefore also counts by client address, the same one
the rate limit uses (`trusted_proxies` decides whose `X-Forwarded-For` it
believes): at most 32 unfinished requests and WebSockets for each address or
IPv6 `/64`, and 128 for each IPv6 `/48`; the next one is answered `429`. One
`/48` also makes at most 16 times one client's requests per minute, and holds
at most a quarter of `max_connections`. A request has 30 seconds for its
headers and 60 for its body and the call (`408`), its answer 60 seconds to be
read, and a connection without a request 150 seconds. A WebSocket that leaves
a ping unanswered is closed after 40 seconds; every browser and WebSocket
library answers by itself. A caller on loopback that names no client, such as
an indexer on the same machine, has no share of its own to use up. A proxy
named in `trusted_proxies` counts against the total alone.

### How fast a node passes its users' transactions on

Every node counts what each peer sends it, and bans a peer whose own messages
keep outrunning the budget. Transactions have a budget of their own: 20 units
a second and 100 at once, one unit for every started 8 KiB, so a wallet's
transaction is one unit. The node that took the transactions offers them below
that, 15 units a second and 25 at once, the best fee for each byte first and
one account's transactions in the order of their nonces. That fills the
blocks: about 50 wallet transactions fit into one. A service that hands in
more than one node passes on spreads its transactions over several nodes. The
node waits with 1,024 transactions at most; one that falls out of that list
stays in the node's own pool and is offered again when its sender hands it in
once more.

A peer is blamed for a transaction only when no node could have taken it: a
bad signature, another chain's id, a closed type. What a node refuses because
of the blocks and the rival transactions it holds itself is dropped without a
charge.

## 6. Incidents

| Alert | First checks | Actions |
|---|---|---|
| `BudlumChainHalted` | Peer count; logs for "validate" refusals; clock (NTP) | Restart a stuck node; if every node is stuck, collect logs from all and escalate. |
| `BudlumForkSuspected` / `BudlumNodesDisagreeOnHeight` | `budlum_reorged_blocks_total` beside `budlum_reorgs_total` (one replaced block a minute is normal); compare `bud_getBlockByNumber` hashes across nodes at the same height | Stop the minority node, restore or resync it; keep its database for the report. |
| `BudlumNodesDisagreeOnFinality` | `budlum_finalized_height` and `budlum_finalized_hash_prefix` of every node: which nodes share a value; `bud_getBlockByNumber` at that height on each side | Two finalized states cannot merge. Stop the faucet, bridge and relayer services, stop no validator until the sides are known, keep every database and escalate. The side whose nodes also count `budlum_state_root_mismatch_total` computed another state. |
| `BudlumPeerCountLow` | Firewall on 5001; bootnodes and DNS seeds | Fix the peer source; a node with no peer source refuses to start. |
| `BudlumRpcRateLimitedSpike` | `budlum_rpc_rate_limited_total` by node and the source-IP distribution | Check for an abuse burst or a trusted-proxy mistake before changing the per-IP quota. |
| `BudlumRpcRefusalRateHigh` | The limited/total RPC ratio beside the affected routes and clients | Separate attack traffic from a client retry loop; fix the client or edge policy rather than hiding the alert. |
| `BudlumFaucetGrantSpike` | Faucet `GET /metrics`, PoW difficulty, cooldown state and acknowledged submissions | Investigate automated demand; only acknowledged submissions increment this counter, so reconcile ambiguous reservations separately. |
| `BudlumLockLagHigh` | `budlum_lock_lag_blocks` beside `budlum_provisional_blocks_recent`; lane B members online | Blocks go on without locks only as provisional blocks, which means that most of lane B is away. Bring the lane B members back; a catch-up lock closes the stretch. |
| `BudlumCheckpointsWithoutQuorum` | `budlum_checkpoints_without_quorum` on every node; lane A and lane B attendance | Growing everywhere is a lane under quorum; on one node it is that node's view. A node that logs `vote lock` holds a precommit for a checkpoint the chain left in a reorg, and stays silent until two thirds vote past it. If a third or more of lane A logs it, finality waits on purpose: find out whether any node holds a certificate of the named checkpoint before anybody touches a vote history. Compare `bud_getStatus` before acting. |
| `BudlumProvisionalBlocks` | Which lane B members stopped locking, and their key and clock | None of the three lock leaders of a height delivered, so most of lane B is away; one that only lost its quorum still locks blocks. Finality pauses, and a catch-up lock closes the stretch when the lane returns. Restore the lane, not the node. |
| `BudlumFallbackBlocks` | Which lane A validators are online, their clocks and their peers | Lane A proposes nothing and the lane B lock leaders keep the chain at one block a minute, without finality. Bring the validators back: the first of them that proposes takes over again at once. |
| `BudlumMissedSlotsHigh` | `budlum_consensus_round_seconds`, peer count and NTP on the validators | A round passes when the draw elects nobody, which costs a healthy network 52 to 58 rounds in 100 blocks, and when the elected leader does not deliver. Above 90, about a third of the stake is missing: find the validators that are offline or late; `BudlumProvisionalBlocks` tells whether it is the locks that come late. |
| `BudlumEchoDomainStale` | `budlum_echo_domains_in_window` over six hours, and the stopped domain's own node | Finality goes on and only the grade drops. Restart the echo domain; its echo returns with its next commitment. |
| `BudlumDomainFrozen` | The log line `DOMAIN_FROZEN` that names the domain and the block; `bud_getDomainHealth` for its `circuitHolds` | Its signers contradicted themselves, so it takes no commitment and moves no value. Find out with the domain's operator which key signed twice and have it revoked first. `bud governance draft unfreeze-domain` writes the proposal that lets the domain go on. |
| `BudlumValidatorSuspended` | Why the validator was away: its log, clock and peers over the last 20 epochs; `bud validator status --address <validator>` | Bring the node back to the head first. Then run `bud validator resume` with its key file: the seat returns one epoch later. The stake is untouched. A validator that resumes and stays away is suspended again. |
| `BudlumLaneSeatsHeld` | `budlum_lane_held_seats` and `budlum_lane_spare_members`; which seated member left, is suspended or was slashed | A lane needs eight members with a live key on the testnet, and one that has nobody to spare keeps the seat of a member that leaves. Its stake or bond is paid out once the seat is taken. Let another validator join the lane, or bring the suspended one back (`bud validator resume`). A leaving operator keeps the node running until then. |
| `BudlumLaneBelowFloor` | `budlum_lane_spare_members`; the key eras of the members (`bud validator status`, `bud work status`) | Finality has stopped because the keys of too many members ran out. Each of them registers a key of the current era (`bud validator handover`, `bud work handover`). The epoch boundary after the next commitment of the sets seats them without a certificate; light clients then take a new trust (`budlum-light trust`). |
| `BudlumLaneBLeavesLow` | `budlum_lane_b_leaves_left`, `budlum_lane_b_leaves_total` and `budlum_lane_b_eras_ahead` of the member | A lane B key signs one era of slots, about 18 days on the testnet, and this one ends with no later era registered. Run `bud work handover --eras <n>` with the member's wallet and its work key file; the node takes the next key at its first slot without a restart. A member whose era ended cannot lock or attest until it hands over. |
| `BudlumLaneAHcleLow` | `budlum_lane_a_hcle_links_left` of the validator; `hcle` and `nextHcle` in `bud validator status`; the balance of the validator's account | Every block the validator leads opens one link of its HCLE chain, and without a link it leads none. Its node registers the next chain of the key file when 65,536 links are left. It could not: the account cannot pay the fee, the signing key sits in an HSM, or the seed's last chain is in use. Pay the account, or run `bud validator hcle` with the key file (`--seed-file` for a new seed). The new chain counts three epochs later. |
| `BudlumLaneBHcleLow` | `budlum_lane_b_hcle_links_left` of the member | Each lock the member leads opens one link of its HCLE chain, and a member without a link leads no lock. Run `bud work refresh-hcle` with the member's wallet and its work key file; the new chain counts from the next epoch on and the node finds it by itself. At 0 with a fresh key file the node holds another file than the one the member registered. |
| `BudlumFinalityLagHigh` | `budlum_finality_lag` in blocks against the block time; one node or all | The blocks-based companion of the checkpoint rule, kept for a chain whose interval is unknown to the reader. If the checkpoint rule is green and this one is red, the node's own emit path is behind, not the network. |
| `BudlumMempoolNearFull` | `budlum_rpc_rate_limited_total`; senders | Spam is bounded per sender (200) and evicted by fee; raise nothing in config without review. |
| `BudlumMempoolEvicting` | `budlum_mempool_evictions`, fee floor | Eviction by fee is normal under load; eviction of everything is a floor set too low for the market. |
| `BudlumDiskFillingUp` | Data directory size | Add disk; enable pruning only on non-archive nodes, and see "Pruned nodes" in section 2 first: a pruned node cannot go back. |
| `BudlumDatabaseLostBlocks` | The disk: `dmesg`, SMART, the filesystem | The database keeps a checksum on every record and reads up to the first one that fails, so the blocks it opened with are sound and the node fetches the others from its peers. The leaf counter and the vote history lie in files of their own and did not go back. Move the data directory to a sound disk (section 2) before the loss repeats. |
| `BudlumNodeExporterUnavailable` | Host node_exporter on port 9100 and Prometheus `up{job="node"}` | Restore host exporter and verify the filesystem gauges before trusting disk alerts. |
| `BudlumFinalityRecoveryThreshold` | `budlum_finality_lag_checkpoints`, which validator last voted, whether the committee still has two thirds of the stake | Treat this as the operator recovery threshold; inspect the live committee and presence records. Do not restart the node as a first move; a restart loses nothing here and tells you nothing. |
| `BudlumFinalityLagCheckpoints` | The same series at half the trigger | Growing on every node is a network problem; growing on one is that node's view. Compare `bud_getStatus` across nodes before touching anything. |
| `BudlumStateRootMismatch` | The refusal log line naming the height, and `bud_getBlockByNumber` hashes at that height against a peer | A determinism split. Stop the node: it has already refused to adopt and continuing only widens the gap. Keep its database. |
| `BudlumBudSegmentsAtRisk` | `budlum_bud_repair_backlog` beside it, then `budlum-tools placement-table` for how many losses a segment of that size tolerates | A segment decodes with up to `f` holders lost, and a segment whose repair space ran out waits for governance to open a new one. Watch the backlog; only a growing backlog is action. |
| `BudlumBudRepairBacklog` | Whether any Full validator is eligible to take a repair, and the audit miss counts | Repairs are assigned to Full validators. No Full validator with room means the network, not the node. |
| `BudlumBudAuditLatencyHigh` | `budlum_bud_audit_latency_seconds` p90 by node, and the holders whose audits are open | A missed window makes the holder suspect; staying unseen for the loss time (24 hours for a Full holder) makes it lost and its shares are renewed at once. Check the holders' connectivity before the window closes. |
| `BudlumBudMobileCustodyMissing` | `budlum_bud_custody_bytes` by class, and the objects placed on this node | This is required network-wide placement, not a remote-disk measurement. A flat zero with live objects is a placement problem, not churn. |
| `BudlumRelayReservationsStuck` | The pending file beside the relayer cursor (`relayer-pending.json`; `PENDING_FILE_NAME` in `src/relayer/worker.rs`) and the age of each entry | A depth that does not fall means result transactions are not reaching finality; check the fee and the nonce of one entry. |
| `BudlumRelayReservationNeedsOperator` | The one logged line per pass naming the entry | A person must look the external transaction up by nonce and clear or complete the entry. There is no automatic resolution. |
| A validator key may have leaked | - | Stop the validator at once (double-sign risk), unbond with the old key from a clean host, generate new keys, rejoin. |

For each incident write: time line, alerts, actions, cause, and what changes
so it does not happen again. Security issues follow `docs/SECURITY.md`.
