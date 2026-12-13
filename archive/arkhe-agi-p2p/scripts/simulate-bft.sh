#!/usr/bin/env bash
set -euo pipefail

echo "ERRO: O crate canônico 'arkhe-openclaw' foi consolidado em rafael-arkhe/arkhe-chain (p2p/crates/l4-governance/arkhe-openclaw)." >&2
echo "Execute em rafael-arkhe/arkhe-chain: cargo test --locked -p arkhe-openclaw --lib bft::tests::test_bft_20_nodes_20_percent_byzantine" >&2
exit 1
