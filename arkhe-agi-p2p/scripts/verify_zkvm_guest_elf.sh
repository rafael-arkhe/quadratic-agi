#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUEST_DIR="${SCRIPT_DIR}/../crates/common/arkhe-zkvm-guest"

if [[ ! -f "${GUEST_DIR}/Cargo.toml" ]]; then
  echo "Erro: manifesto arkhe-zkvm-guest não encontrado em ${GUEST_DIR}" >&2
  exit 1
fi

TMP_BUILD_1="$(mktemp -d)"
TMP_BUILD_2="$(mktemp -d)"
trap 'rm -rf "${TMP_BUILD_1}" "${TMP_BUILD_2}"' EXIT

REPRO_RUSTFLAGS="--remap-path-prefix=${GUEST_DIR}=/arkhe-zkvm-guest --remap-path-prefix=${HOME}=/home/builder -C debuginfo=0 -C strip=symbols"

build_once() {
  local target_dir="$1"
  (
    cd "${GUEST_DIR}"
    CARGO_INCREMENTAL=0 \
    CARGO_TARGET_DIR="${target_dir}" \
    RUSTFLAGS="${REPRO_RUSTFLAGS}" \
    cargo build --release --locked --bin arkhe-zkvm-guest
  )
  sha256sum "${target_dir}/release/arkhe-zkvm-guest" | awk '{print $1}'
}

HASH_1="$(build_once "${TMP_BUILD_1}")"
HASH_2="$(build_once "${TMP_BUILD_2}")"

if [[ "${HASH_1}" != "${HASH_2}" ]]; then
  echo "Erro: compilação do ELF arkhe-zkvm-guest não determinística (${HASH_1} != ${HASH_2})" >&2
  exit 1
fi

echo "ELF determinístico verificado (arkhe-zkvm-guest): sha256=${HASH_1}"
