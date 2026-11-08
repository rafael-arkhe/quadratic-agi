#!/usr/bin/env bash
set -euo pipefail

echo "Building arkhe-mobile-verify for WASM target (wasm32-unknown-unknown)..."
cargo build -p arkhe-mobile-verify --target wasm32-unknown-unknown --release

WASM_FILE="target/wasm32-unknown-unknown/release/arkhe_mobile_verify.wasm"
if [ -f "$WASM_FILE" ]; then
    echo "WASM artifact successfully emitted at: $WASM_FILE"
    ls -lh "$WASM_FILE"
else
    echo "Error: WASM artifact not found at $WASM_FILE" >&2
    exit 1
fi

echo "WASM verification engine build step complete."
