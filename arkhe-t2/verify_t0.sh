#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec env T0_DIR="$SCRIPT_DIR" MANIFEST_FILE="T2.json" "${SCRIPT_DIR}/../arkhe-t0/verify_t0.sh" "$@"
