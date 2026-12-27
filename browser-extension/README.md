# Budlum BNS Browser Extension (Manifest V3)

Gateway-free cryptographic resolver for `.bud` and `*.budlum.xyz` names.

## Architecture

- **Host interception (`rules.json`)**: Uses Manifest V3 `declarativeNetRequest` to route `*.bud` and non-reserved `*.budlum.xyz` main-frame navigations to `resolver.html`. Every label in `src/registry/params.rs::RESERVED_LABELS` is explicitly excluded so core Budlum endpoints (`api`, `rpc`, `docs`, `explorer`, `gateway`, etc.) are never hijacked. The patterns only find the host's suffix, with or without a port or a trailing dot; which names are valid is `bns_host.js`'s decision, because a pattern that counts label lengths exceeds the browser's rule memory limit and is dropped without an error. `background.js` adds the visited address to the redirect at install (`host_rules.js`); until then the resolver opens without a target and refuses.
- **Light client (`light_client.js`)**: keeps an LDF trust (the lane sets that certify the chain) in extension storage and walks from it to the checkpoint a node proves names at: `bud_getModuleProof` names the checkpoint and the registry root, `BrowserHeaderFollower` asks for the checkpoint, the lane set hand-overs and the deep locks it needs and verifies each one. The registry root is used only when it opens the state root both lanes certified.
- **Local proof verification (`resolver.js`)**: Queries configured Budlum RPC endpoints via `bud_bnsGetProof` at that checkpoint and verifies Merkle inclusion/absence proofs inside the browser using `crates/wallet-core` compiled to WebAssembly (`BrowserHeaderBook`, `verify_bns_proof`, `resolve_bns`).
- **Site bundle check (`resolver.js`)**: for a name that serves a site, fetches its app bundle (`bud_bnsGetAppBundle`) and the name's proof at the verified checkpoint, verifies the bundle with `verify_app_bundle` (the content the name's leaf binds, the manifest record, the policy its `app.policy` record binds, the window) and compares the digest with the `x-bud-app-bundle` header the gateway answered with. A gateway that serves another manifest than the chain binds is reported, not trusted.
- **Fail-closed boundary**: Unverified RPC answers are never rendered. Without a trust, when no endpoint leads from the trust to a certified checkpoint, or when no proof matches the registry root of that checkpoint, resolution refuses cleanly.
- **Sealed content sovereignty**: Decryption keys for Sealed B.U.D. objects stay strictly inside browser memory and are never sent to any gateway or RPC server.

- **Object viewer (`viewer.html?object=<commitment>#<key>`)**: reads a B.U.D. object with `crates/bud-client` in a worker of the extension. The endpoint carries symbols; the checks, the decoding and the opening of a sealed object happen here, and the key stands in the fragment, which no request carries. The page saves the bytes and renders none of them.


## The first trust

Every later step is checked against the lane sets the extension starts from, so
the first ones must not come from the node it asks. Print them from the
published genesis file and paste the output into the popup:

```bash
budlum-light trust --genesis genesis.json
```

The extension replaces the trust with the one it reached each time it follows
the chain.

## Building the local WASM bundle

```bash
wasm-pack build crates/wallet-core \
  --target web \
  --out-dir ../../browser-extension/wasm \
  -- --features wasm
```

The viewer needs the storage client as well:

```bash
cargo run --release --locked --manifest-path xtask/tools/Cargo.toml -- web-client
mkdir -p browser-extension/bud-client
cp -r crates/bud-client/js crates/bud-client/pkg browser-extension/bud-client/
```

Then load `browser-extension/` as an unpacked Manifest V3 extension in Chromium or Firefox.

## License

Licensed under the **PolyForm Shield License 1.0.0** (see [`LICENSE.md`](../LICENSE.md)).
Required Notice: Copyright budlum-xyz (https://github.com/budlum-xyz)
