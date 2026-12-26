# Heir relayer

Status: the chain verifies the heir itself, from the sync committee its genesis
names. No node writes to the ledger; the entries of a silent lane's section are
written by hand (last section). What a silent lane means until then is in
[BUDLUM.md](../../BUDLUM.md), "Finality".

One-lane mode reads the heir's ledger,
`contracts/BudlumHeirLog.sol`, deployed on Ethereum (Sepolia for testnet,
mainnet for mainnet). The genesis names its address (`heir.ledger_address`,
`bud genesis assemble --heir-ledger`).

Anyone may relay, and a relay needs no fee. There are two kinds.

## Headers

`LaneTx::HeirHeader` moves the chain's light client of the heir's beacon chain.
Fetch SSZ (`Accept: application/octet-stream`) from a beacon node:

```bash
beacon=https://beacon.sepolia.example
curl -fsS -H 'Accept: application/octet-stream' -o finality.ssz \
    "$beacon/eth/v1/beacon/light_client/finality_update"
# The committee of period P comes with the update of period P - 1.
curl -fsS -H 'Accept: application/octet-stream' -o committee.ssz \
    "$beacon/eth/v1/beacon/light_client/updates?start_period=$((P - 1))&count=1"
bud --rpc-url http://127.0.0.1:8545 validator heir-header \
    --key-file validator.keys.json --update finality.ssz --committee committee.ssz
```

Once per period (8,192 slots, about 27 hours) relay the `updates` answer of the
current period as `--update`: it hands the next committee over. A period nobody
handed over stops the client until its update is relayed.

The ceremony takes the first committee the same way:
`bud genesis assemble --heir-period P --heir-committee committee.ssz`. The
coordinator compares the root with a second, independent beacon node.

## Ledger entries

`LaneTx::HeirSync` carries the ledger:

1. Pick a heir block whose state root the chain's light client holds
   (`heir_roots` of `bud_getLaneStatus`).
2. Read the ledger's `count` (slot 0) and `acc` (slot 1) with
   `eth_getProof` at that block.
3. Read every `Entry(uint64 sequence, bytes32 acc, bytes data)` event from the
   chain's cursor up to `count`, check each against its stated digest
   (`acc' = keccak256(acc ‖ keccak256(data))`).
4. Send `HeirSync { root_ref, count, acc, proof, entries, rest, below }`.

Anybody writes to the ledger and one transaction holds 160 KiB, so a sync
carries the entries that fit and names the later ones in `rest` by their
Keccak-256 digests. When even the digests do not fit, a sync without entries
steps down from the proved count over 256 digests or more to `below`, the
ledger's digest there; the chain keeps that point (`heir_marks` of
`bud_getLaneStatus`) and the next sync opens against the lowest one with the
proof `Held`. The command below does all of this until the ledger is read.

The chain refuses a sync whose entries leave a gap or do not chain to `acc`,
and replays the entries in order: anchors (`0x01`), alive marks (`0x02`) and door
transactions (`0x03`).

```bash
bud --rpc-url http://127.0.0.1:8545 validator heir-sync \
    --key-file validator.keys.json \
    --eth-rpc https://sepolia.example \
    --ledger 0x...                     \
    --heir-block 7000000
```

The command reads the cursor from the node. The code is `src/relayer/heir.rs`
(decoding and assembly, with tests) and `src/bin/support/validator_cli.rs`.

## Writing to the ledger

`BudlumHeirLog.write(bytes)` takes at least `2_000_000 * block.basefee` wei. The
CLI prints the calldata; any Ethereum wallet sends it, for example:

```bash
# The live lane's next anchor, one call per part. Each part holds signatures
# of its own; the chain adds up those of one checkpoint in any order.
bud --rpc-url http://127.0.0.1:8545 validator heir-write | while read -r data; do
    cast send --value 0.05ether "$LEDGER" "$data"
done
# A lane, validator, key registration or stake transaction the live lane
# keeps out of blocks.
bud validator heir-write --door signed-tx.json
```

An alive mark needs the signatures of more than a third of the silent lane; the
entry format is `LaneAlive::entry`, and no command gathers them yet.
