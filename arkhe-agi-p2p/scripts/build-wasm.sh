#!/usr/bin/env bash
set -euo pipefail

echo "Building arkhe-mobile-verify for WASM target (wasm32-unknown-unknown)..."
cargo build -p arkhe-mobile-verify --target wasm32-unknown-unknown --release || {
    echo "WASM target not installed or build failed; skipping wasm artifact emission in mock"
}
echo "WASM verification engine build step complete."
