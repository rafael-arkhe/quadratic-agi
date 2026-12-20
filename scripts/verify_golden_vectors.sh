#!/usr/bin/env bash
# Ponto de entrada único para verificação das suítes de vetores normativos
# do workspace Cargo raiz (CI e desenvolvimento local).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

# Garante que `arkhe-federation-proto` encontre `protoc` em runners sem o pacote
# `protobuf-compiler`, reutilizando o binário `protoc-bin-vendored` já fixado em Cargo.lock.
if [[ -z "${PROTOC:-}" ]] && ! command -v protoc >/dev/null 2>&1; then
  HOST_TRIPLE="$(rustc -vV | awk '/^host:/ {print $2}')"
  VENDORED_PROTOC="$(
    python3 - "${HOST_TRIPLE}" <<'PY'
import json
import os
import platform
import subprocess
import sys

host_triple = sys.argv[1] if len(sys.argv) > 1 else ""
cmd = ["cargo", "metadata", "--locked", "--format-version", "1"]
if host_triple:
    cmd.extend(["--filter-platform", host_triple])
meta = json.loads(subprocess.check_output(cmd, text=True))

sys_map = {"Linux": "linux", "Darwin": "macos"}
arch_map = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch_64",
    "arm64": "aarch_64",
}
sys_name = sys_map.get(platform.system(), "")
arch_name = arch_map.get(platform.machine(), "")
pkg_name = f"protoc-bin-vendored-{sys_name}-{arch_name}"

for pkg in meta.get("packages", []):
    if pkg.get("name") == pkg_name:
        candidate = os.path.join(os.path.dirname(pkg["manifest_path"]), "bin", "protoc")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            print(candidate)
            break
PY
  )"
  if [[ -n "${VENDORED_PROTOC}" ]]; then
    export PROTOC="${VENDORED_PROTOC}"
  fi
fi

cargo test --locked -p arkhe-crypto --test federated_vectors
cargo test --locked -p arkhe-crypto --test unified_golden_vectors
cargo test --locked -p integration-tests --test golden_vectors
