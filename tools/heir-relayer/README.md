# Heir relayer

Status: this relay does not work on testnet or mainnet yet. The chain checks a
sync against the state root it anchored for the heir domain, and no domain of a
public genesis anchors the root of an Ethereum chain, so every sync is refused.
No node writes to the ledger either. The genesis names the contract all the
same, because the address is genesis data. What a silent lane means until then
is in [BUDLUM.md](../../BUDLUM.md), "Finality".

One-lane mode reads the heir's ledger,
`contracts/BudlumHeirLog.sol`, deployed on Ethereum (Sepolia for testnet,
mainnet for mainnet). The genesis names its address (`heir.ledger_address`,
`bud genesis assemble --heir-ledger`).

Anyone may relay. A relay is one `LaneTx::HeirSync` transaction:

1. Pick the heir block whose state root the chain anchored for the heir
   domain (`external_roots[1]`, written when the Ethereum domain commitment is
   accepted).
2. Read the ledger's `count` (slot 0) and `acc` (slot 1) with
   `eth_getProof` at that block.
3. Read every `Entry(uint64 sequence, bytes32 acc, bytes data)` event from the
   chain's cursor up to `count`, check each against its stated digest
   (`acc' = keccak256(acc ‖ keccak256(data))`).
4. Send `HeirSync { root_ref, count, acc, proof, entries }`.

The chain refuses a sync whose entries leave a gap or do not chain to `acc`,
and replays the rest in order: anchors (`0x01`), alive marks (`0x02`) and door
transactions (`0x03`). The relay pays the ordinary lane fee.

```bash
bud --rpc-url http://127.0.0.1:8545 validator heir-sync \
    --key-file validator.keys.json \
    --eth-rpc https://sepolia.example \
    --ledger 0x...                     \
    --heir-block 7000000              \
    --from-count 0
```

The code is `src/relayer/heir.rs` (decoding and assembly, with tests) and
`run_heir_sync` in `src/bin/bud.rs` (the RPC calls).

Writers of the ledger (anchor, alive and door entries) call
`BudlumHeirLog.write(bytes)` with at least `2_000_000 * block.basefee` wei;
the entry bytes come from `HalfCertificate::entries`, `LaneAlive::entry` and
`succession::door_entry`.
