# Tendermint / CometBFT mainnet vectors

Real mainnet data for the CometBFT commit adapter in
`src/cross_domain/external/tendermint.rs`. Three commit vectors from two
networks earn the adapter its network wire-compatibility class
(`src/cross_domain/external/wire_compatibility.rs`).

| File | What it is |
|---|---|
| `noble-1-64239414-commit.json` | a `noble-1` commit: 7 validators of equal power, 5 precommits; the header fields, the validator set and the signatures |
| `cosmoshub-4-34150000-commit.json` | a `cosmoshub-4` commit: 180 validators of unequal power, all 180 precommits |
| `cosmoshub-4-34194000-commit.json` | a `cosmoshub-4` commit at the height of the validator-set vector below |
| `cosmoshub-4-34194000-validator-set.json` | the same 180-validator set in address order, the header's `validators_hash`, and the root the address-only order would give |

Each commit file was captured from a public CometBFT RPC endpoint of its
network: `/commit?height=H` for the header and the commit, and
`/validators?height=H` (pages of 100) for the set. Only precommits for the
block (`block_id_flag` 2) are kept. Times are the RPC's RFC 3339 values,
carried as whole seconds and nanoseconds; hashes and keys are hex.

To recheck independently, fetch the same endpoints from any node of the
network and compare. A conforming verifier must:

1. recompute the header hash (CometBFT `Header.Hash()`) and match `block_hash`;
2. recompute `ValidatorSet.Hash()` over the set in `ValidatorsByVotingPower`
   order (voting power descending, then address ascending) and match
   `validators_hash`; a set of equal powers cannot tell this from address
   order, which is why the `cosmoshub-4` vectors are here;
3. verify every precommit over its canonical vote sign bytes, with the round
   field omitted when it is 0, and reach more than two thirds of the voting
   power.

`address_ordered_root` in the validator-set file is the root of the same leaves
in address order. The header does not commit to it, and the adapter must never
produce it.
