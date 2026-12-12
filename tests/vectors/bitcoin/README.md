# Bitcoin mainnet payment vector

`bitcoin-mainnet-170.json`: block 170, the first transaction that moved
bitcoin between two keys (index 1, a one-sibling branch). Fields:

| Field | Meaning |
|---|---|
| `block_id` | block hash, display (reversed) byte order |
| `header` | the 80-byte header, wire order |
| `txid` | display order |
| `stripped_tx` | the transaction without witness data, wire order |
| `index` | leaf position in the block's transaction tree |
| `branch` | Merkle siblings, display order, leaf to root |

The block-170 txid is also locked in `src/tests/blockchair_fixture_locks.rs`.
Checked independently by `tools/chain-vectors/bitcoin_payment_vector.py`
against a caller-pinned block id; the Rust test
(`src/tests/real_chain_vectors.rs`) runs the production
`verify_spv_raw_tx_inclusion` over the same bytes.
