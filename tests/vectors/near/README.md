# NEAR mainnet light-client vector

`near-mainnet-226974331.json` holds a real `next_light_client_block` response
for height 226974331 and the epoch's validator list (`producers`, with
stake), fetched from the public mainnet RPC on 2026-11-30.

Under NEAR's own rules (borsh layout, SHA-256 block hash,
`ApprovalInner::Endorsement` over `next_block_hash` at height + 2, ed25519,
more than 2/3 of block-producer stake) the approvals reach quorum
(`expected_ok: true`). `tools/chain-vectors/near_light_client_reference.py
--vector` re-checks this offline.

The production `near_doomslug` adapter is a family model: it hashes headers
and approvals with Budlum domain-separated digests, so it cannot accept this
data. The vector is the golden sample a wire-compatible verifier must pass
before it replaces the family model; it is not read by a Rust test today.
