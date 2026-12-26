#!/usr/bin/env bash
# Build the browser module into crates/bud-client/pkg: the wasm of a release
# build and the glue wasm-bindgen writes for it. `js/index.js` is the entry a
# page imports.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --locked --target wasm32-unknown-unknown --features wasm
wasm-bindgen --target web --out-dir pkg \
  target/wasm32-unknown-unknown/release/bud_client.wasm
../bud-web/build.sh pkg
