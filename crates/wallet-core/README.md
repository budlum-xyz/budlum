# Budlum Wallet Core

BIP39 mnemonics and account-policy signing for Budlum. <!-- claim:L-WALLET-01 -->

An account signs under its account policy: an Ed25519 key, an ML-DSA-87 key
and a per-device hash key, all three over one message representative. The
address (version 4) commits to every opening key. The policy code is the
node's own file (`src/crypto/auth_policy.rs`), mounted by path, so the wallet
and the node sign and verify with the same code.

## Permissionless Relayer

This is a **wallet**, not a relayer. The wallet signs transactions; the user
submits them to any permissionless relayer (stake + slashing). Wallet-core
contains **no** relayer registration/stake/whitelist code.

## Usage

```rust
use budlum_wallet_core::wallet_v3::WalletV3;

let wallet = WalletV3::from_entropy(&[1u8; 32], "").unwrap();
let account = wallet.account(0, 0, 0, 0).unwrap();
println!("Address: {}", hex::encode(account.address));
```

A transfer is signed with `transfer::signed_transfer_v9_json` (or
`transfer::signed_transfer_after_simulation`, which first checks that the
simulation the user saw still describes the live chain).

## Features

- BIP39 mnemonic (24 words for a V3 wallet)
- Account-policy keys and Address V4 (`wallet_v3`, `crypto::key_derivation`)
- Policy (version 9) transfer signing; the signing hash is pinned by the same
  vector in the node's tests
- Pre-sign checks: simulation freshness and agent spending caps (`tx_safety`)
- `.bud` recipient proofs and finality checkpoint verification
- JSON-RPC bodies and answers for the node's public listener (`rpc`
  feature; transport-free)
- Browser: `wasm` feature exports `BrowserWallet` (a policy account of a V3
  wallet: address and version 9 transfer signing) and the RPC helpers;
  `web/index.html` is a test page that signs and sends. Built for
  `wasm32-unknown-unknown` in CI.
- Planned: UniFFI (Kotlin/Swift). Not built yet; the binding descriptor's
  `bindings_are_wired` stays false until it is.
