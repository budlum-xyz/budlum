# Standards Budlum speaks

Budlum names its domains, accounts, orders and messages in the forms other
chains and wallets already read. This page maps each standard to the code that
implements it and the test that pins it.

| Standard | What it is in Budlum | Code | Pinned by |
|---|---|---|---|
| CAIP-2 | A domain's outside name (`eip155:1`, `bip122:…`, `solana:…`); the hub is `budlum:<chain id>`. Domain records bind one CAIP-2 id each. | `src/unification/interop.rs` (`ChainId`), `src/domain/registry.rs` (`domain_id_by_caip2`) | `caip_ids_parse_print_and_refuse_their_grammar` |
| CAIP-10 | An account's outside name: `namespace:reference:address`. | `src/unification/interop.rs` (`AccountId`) | same |
| ERC-7930 | The binary interoperable address hub messages to EVM and Solana carry: version, CAIP-350 chain type, chain reference, address. | `to_erc7930`, `from_erc7930`; `BudlumGateway.interopAddress` | `the_erc7930_form_matches_the_standards_example_and_round_trips`, `test_erc7786_interop_address_is_the_erc7930_form` |
| ERC-7828 | The readable form `address@namespace:reference#checksum`; the checksum catches a mistyped chain. | `to_erc7828`, `from_erc7828` | `the_readable_form_catches_a_wrong_chain` |
| ERC-7683 | A relayer intent seen as a cross-chain order, so existing solver networks can fill it. | `erc7683_order` | `an_external_transaction_intent_is_an_erc7683_order` |
| ERC-7786 | The source side: a contract sends to the hub with `sendMessage`. There is no destination side (`receiveMessage`): the hub settles a message to an external chain by the inbox slot of its receiver (`src/settlement/outbox.rs`), and no such receiver exists for Ethereum yet. | `contracts/erc7786/BudlumGateway.sol`, `erc7786_payload_hash` | `contracts/test/Erc7786Gateway.t.sol` |
| IBC v2 | Cosmos chains verify the hub with the `wasm-ldf` light client (both LDF lanes; closed where the host offers no BLS12-381 pairing). | `contracts/object-layer/cosmwasm/src/verifier.rs` | its fixture tests |
| EIP-2537 | The BLS12-381 precompiles the `evm-ldf` verifier checks lane A with. | `contracts/lib/BudlumBls.sol` | `test_prague_*` |

`bud_interopAddress` gives one account in all three address forms; it reads
any of them.

## Account binding

One hub identity can answer for its accounts on other chains
(`src/registry/account_binding.rs`, held in the identity registry). The
account key signs the binding statement: the hub account and the account in
CAIP-10 form and a one-time number the hub keeps per hub address (an EIP-191
personal signature for `eip155`, an Ed25519 signature for `solana`); the
hub transaction (`IdentityTx::BindAccount`) speaks for the hub side. An
account binds to one hub address at a time, at most eight per hub address,
and the owner revokes with `IdentityTx::UnbindAccount`. A binding may name
the remote account (`BudlumRemoteAccountFactory`) the hub identity drives on
that chain. `bud_bnsResolveFull` answers a name with its hub address and
every bound account, in CAIP-10 and ERC-7930 forms. Pinned by
`an_evm_account_binds_answers_and_is_revoked_through_the_door`.

## No custody

Value crosses chains without a vault (`src/settlement/swap.rs`,
`src/settlement/outbox.rs`, `src/cross_domain/bridge_tx.rs`):

* chains that run the hub verifier: proof-carrying objects and remote
  accounts (`BudlumRemoteAccountFactory`);
* chains that cannot (Bitcoin): hash-locked or fact-closed swaps; the opener
  names who emits the payment's event and what it says, and the hub side
  closes by itself once such an event from after the opening is a live fact;
* lock-and-mint opens per source domain only once its ceiling is installed by
  a two-lane governance action.

A message to an external chain that is never taken in is refunded by an
absence proof (an empty inbox slot past its deadline), with no keeper. When the
target proves neither its delivery nor its absence, the sender takes the value
back without a proof 201,600 hub blocks after the send, so whoever carries the
effect out settles it before that height. Only the external chain a canonical id
names takes messages, and only with a finality that attests its state root; no
launch genesis seats one, so on the public networks a send is refused.

## Web2 doors

| Door | Where |
|---|---|
| `GET /bud/<commitment>`: immutable cache, `ETag` = commitment, single byte ranges | `src/web_gateway/content_path.rs`, `src/bin/budlum-gateway.rs` |
| `.bud` sites by host name | `src/web_gateway/` |
| OpenRPC: `docs/openrpc.json`, generated from the method declarations, each method with its listener (`x-listener`) and effect (`x-effect`); a node answers `rpc.discover` with it and `budlum-core --print-openrpc` prints it. The explorer API is OpenAPI (`docs/explorer-api.openapi.yaml`) | `src/rpc/openrpc.rs` |
| S3-compatible face: `PUT`, `GET`, `HEAD` object and `ListObjectsV2`, path-style; the bucket is the wallet's BNS name and the key is the catalog name under it. `bud storage s3` runs beside the wallet on loopback and seals each object with the wallet's keys before it leaves the machine; deleting stays `bud storage delete` because it burns the object's NFT | `src/bud/s3_face.rs`, `bud storage s3` in `src/bin/support/storage_cli.rs` |
| Sign in with a passkey: the device passkey's PRF output unlocks the wallet key file (`bud wallet passkey`); the chain signature is still the account's AuthPolicy, so the passkey alone signs nothing | `src/wallet/mod.rs` (`seal_with_passkey`, `open_with_passkey`), `BUD_WALLET_PASSKEY_PRF_FILE` |
| Event hooks: the node posts each `finalizedHeads` (or `newHeads`) notification to a backend with `Budlum-Signature: t=<unix>,v1=<HMAC-SHA256(secret, "<t>.<body>")>`; the backend checks the MAC and the timestamp window before acting | `src/rpc/event_hooks.rs`, `BUDLUM_EVENT_HOOK_URL`, `BUDLUM_EVENT_HOOK_SECRET_FILE`, `BUDLUM_EVENT_HOOK_FEED` |
| DNS binding: the domain's zone publishes `_budlum.<domain> TXT "budlum-bns=<name>.bud"` and the BNS name lists the domain in its `dns` record; the binding holds only when both halves agree (`bud bns dns-bind`, `bud bns dns-check`, which reports whether the DNS answer was DNSSEC-validated) | `src/bns/dns_bind.rs` |
| `bud://` links: `bud://<commitment>` and `bud://<name>.bud/<path>`; with no native app, `GET /open?uri=<link>` on the gateway redirects to `/bud/<commitment>` or to the site (a page can register it for `web+bud:`) | `src/web_gateway/content_path.rs` (`fallback_location`, `open_redirect`), `src/bin/budlum-gateway.rs` |
