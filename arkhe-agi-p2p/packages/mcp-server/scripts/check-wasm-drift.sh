#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMMITTED_DIR="${PKG_DIR}/wasm"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

bash "${SCRIPT_DIR}/build-wasm.sh" "${TMP_DIR}"

EXPECTED_FILES=(
  "arkhe_mmr.js"
  "arkhe_mmr.d.ts"
  "arkhe_mmr_bg.wasm.d.ts"
  "arkhe_mmr_bg.wasm"
)

DRIFT=0
for file in "${EXPECTED_FILES[@]}"; do
  if [[ ! -f "${COMMITTED_DIR}/${file}" ]]; then
    echo "Deriva detectada: arquivo versionado ausente: ${COMMITTED_DIR}/${file}" >&2
    DRIFT=1
    continue
  fi
  if [[ ! -f "${TMP_DIR}/${file}" ]]; then
    echo "Deriva detectada: arquivo esperado não foi gerado: ${TMP_DIR}/${file}" >&2
    DRIFT=1
    continue
  fi
  if [[ "${file}" == *.wasm ]]; then
    if ! cmp -s "${COMMITTED_DIR}/${file}" "${TMP_DIR}/${file}"; then
      echo "Deriva binária detectada em ${file} (execute 'pnpm --filter @arkhe/mcp-server run build:wasm' e versione os artefatos)." >&2
      DRIFT=1
    fi
  else
    if ! diff -u "${COMMITTED_DIR}/${file}" "${TMP_DIR}/${file}"; then
      echo "Deriva de binding detectada em ${file} (execute 'pnpm --filter @arkhe/mcp-server run build:wasm' e versione os artefatos)." >&2
      DRIFT=1
    fi
  fi
done

if [[ "${DRIFT}" -ne 0 ]]; then
  echo "Falha na verificação de deriva WASM: os artefatos em arkhe-agi-p2p/packages/mcp-server/wasm/ divergem de crates/arkhe-mmr." >&2
  exit 1
fi

echo "Verificação de deriva WASM aprovada: todos os artefatos coincidem exatamente com crates/arkhe-mmr."
