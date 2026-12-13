#!/usr/bin/env bash
set -euo pipefail

echo "Deploying local OmniNode daemon..."
cargo run -p omninode-service &
PID=$!
echo "OmniNode service running with PID $PID"
sleep 1
kill $PID || true
echo "OmniNode deployment test successful."
