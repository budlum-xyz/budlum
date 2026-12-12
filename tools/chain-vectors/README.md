# Real-chain vector tools

Independent Python implementations that fetch or re-check the real-chain
vectors under `tests/vectors/`. They share no code with the Rust crate: a
vector only becomes a fixture after one of these agrees with it. Standard
library only, except `cryptography` for ed25519. Network access is read-only
public RPC; no tool needs a secret.

| Tool | Offline | What it does |
|---|---|---|
| `bitcoin_payment_vector.py VECTOR BLOCK_ID` | yes | header hash, txid and Merkle branch of a payment vector against a pinned block id (`tests/vectors/bitcoin/`) |
| `near_light_client_reference.py --vector FILE` | yes | NEAR wire rules (borsh, SHA-256 block hash, ed25519, > 2/3 stake) over a stored light-client block (`tests/vectors/near/`); without `--vector` it fetches a fresh block |
| `near_wire_compat_measure.py` | no | counts real approvals that verify under NEAR's message versus the `near_doomslug` adapter digest |
| `cometbft_validator_set_hash.py SET` | yes | CometBFT `ValidatorSet.Hash()` in chain order versus address order |
| `cosmos_golden_sample_fetch.py [HEIGHT]` | no | writes a cosmoshub-4 commit as a golden sample |
| `cosmos_golden_sample_verify.py SAMPLE...` | yes | addresses, set root, canonical-precommit ed25519 signatures and the 2/3 + 1 quorum of a golden sample |
| `cosmos_validator_set_churn.py [BLOCKS]` | no | how often `validators_hash` changes on cosmoshub-4 |
| `ethereum_next_committee_branch_check.py [PERIOD...]` | no | confirms `next_sync_committee_branch` opens the attested header's state root |
| `ethereum_next_committee_fetch.py OUT [PERIOD...]` | no | writes next-period committee SSZ and prints the Rust constants |

`cometbft_common.py`, `ethereum_common.py` and the helpers in
`near_light_client_reference.py` are shared by the scripts above. Every
online fetch goes through `https_json.py`, whose opener has an HTTPS handler
only: a plain-http, file or other URL is refused before it is opened.
