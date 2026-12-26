#!/usr/bin/env bash
# Build the QR video machine for a page, into the directory given or
# crates/bud-client/pkg: one module every worker of the machine runs.
set -euo pipefail
out="$(mkdir -p "${1:-$(dirname "$0")/../bud-client/pkg}" && cd "${1:-$(dirname "$0")/../bud-client/pkg}" && pwd)"
cd "$(dirname "$0")"
RUSTFLAGS="-C target-feature=+simd128 -C link-arg=--max-memory=2147483648 -C link-arg=-zstack-size=4194304" \
  cargo build --release --locked --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/bud_web.wasm "$out/bud_web.wasm"
