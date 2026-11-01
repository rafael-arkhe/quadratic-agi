#!/usr/bin/env bash
set -euo pipefail

echo "Simulating OpenCLAW BFT consensus with 20 nodes (4 Byzantine, 20%)..."
cargo test -p arkhe-openclaw --lib bft::tests::test_bft_20_nodes_20_percent_byzantine
echo "BFT consensus simulation completed successfully."
