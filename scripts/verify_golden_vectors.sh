#!/usr/bin/env bash
# Ponto de entrada único para verificação das suítes de vetores normativos
# do workspace `arkhe` (CI e desenvolvimento local).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}/arkhe"

cargo test --locked -p arkhe-crypto --test federated_vectors
cargo test --locked -p arkhe-crypto --test unified_golden_vectors
cargo test --locked -p integration-tests --test golden_vectors
