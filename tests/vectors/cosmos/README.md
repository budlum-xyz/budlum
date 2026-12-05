# Cosmos Hub validator-set vector

Real `cosmoshub-4` data for the CometBFT `ValidatorSet.Hash()` tests in
`src/cross_domain/external/tendermint.rs`
(`a_real_cosmos_hub_set_hashes_to_its_header_commitment`).

| File | What it is |
|---|---|
| `cosmoshub-4-34194000-validator-set.json` | the full validator set of the header at height 34194000 (180 validators, 180 distinct voting powers) and that header's `validators_hash` |

Captured from a public CometBFT RPC endpoint for `cosmoshub-4`
(`/validators?height=34194000`, two pages of 100, and `/block?height=34194000`
for the header). Every address is `SHA256(public_key)[..20]` of its key, which
the test checks.

The validators are stored in address order on purpose. CometBFT keeps a set in
`ValidatorsByVotingPower` order (voting power descending, then address
ascending), and the Merkle root is taken over that order. A set whose powers are
all equal cannot tell the two orders apart, so only a real set with unequal
powers pins the rule. `address_ordered_root` is the root of the same leaves in
address order: the header does not commit to it, and the adapter must never
produce it.

To recheck independently: fetch the same two endpoints from any `cosmoshub-4`
node, build one `SimpleValidator{pub_key, voting_power}` protobuf per
validator, order by voting power descending and address ascending, and take the
RFC-6962 root (`0x00` leaf prefix, `0x01` inner prefix, split at the largest
power of two below the length).
