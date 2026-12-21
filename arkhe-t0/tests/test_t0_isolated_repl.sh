#!/usr/bin/env bash
set -euo pipefail

# Teste de consumidor/integração do contrato fail-closed T0HermeticEnvSpec em arkhe-t0/verify_t0.sh.
# Garante que replicações independentes produzam digest idêntico sob ambientes limpos ou poluídos
# e que contaminação de ambiente ou TMPDIR não isolado falhe em modo fail-closed com --strict-env.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T0_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERIFY_SCRIPT="${T0_ROOT}/verify_t0.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf -- "$TMP_ROOT"' EXIT

PASS_COUNT=0
FAIL_COUNT=0

sha256_of() {
    sha256sum -- "$1" | awk '{print $1}'
}

assert_exit_code() {
    local expected_code="$1"
    local name="$2"
    shift 2

    local actual_code=0
    "$@" >/dev/null 2>&1 || actual_code=$?

    if [ "$actual_code" -eq "$expected_code" ]; then
        echo "✅ PASS (exit ${actual_code}): ${name}"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL (esperado exit ${expected_code}, obtido exit ${actual_code}): ${name}" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

extract_digest() {
    local output="$1"
    printf '%s\n' "$output" | awk -F'=' '/^T0_VERIFICATION_DIGEST=/{val=$2} END{if (val != "") print val}'
}

make_fixture() {
    local dir="$1"
    local content="${2:-conteudo normativo deterministico}"
    mkdir -p "$dir"
    printf '%s\n' "$content" > "$dir/spec.md"
    printf 'notas auxiliares\n' > "$dir/notes.md"
    local spec_sha notes_sha
    spec_sha="$(sha256_of "$dir/spec.md")"
    notes_sha="$(sha256_of "$dir/notes.md")"

    cat > "$dir/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "t0_date": "2026-10-31T00:00:00Z",
  "hash_algorithm": "sha256-hex-lowercase",
  "artifacts": [
    {
      "path": "spec.md",
      "sha256": "${spec_sha}",
      "tau": "LEMMA",
      "normative": true
    },
    {
      "path": "notes.md",
      "sha256": "${notes_sha}",
      "tau": "LEMMA",
      "normative": false
    }
  ],
  "signatures": {
    "git_commit": "PENDING",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
}

test_verify_t0_reproduces_identical_digest_in_clean_env() {
    echo "Executando test_verify_t0_reproduces_identical_digest_in_clean_env..."

    # 1. Contrato T0HermeticEnvSpec deve estar exposto explicitamente
    local contract_out
    contract_out="$("$VERIFY_SCRIPT" --print-hermetic-contract)"
    if grep -q "T0HermeticEnvSpec" <<<"$contract_out" \
        && grep -q "20=ENV_CONTAMINATED" <<<"$contract_out" \
        && grep -q "21=TMPDIR_UNISOLATED" <<<"$contract_out" \
        && grep -q "Allowlist:" <<<"$contract_out"; then
        echo "✅ PASS: contrato T0HermeticEnvSpec exposto por --print-hermetic-contract"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL: saída de --print-hermetic-contract incompleta: ${contract_out}" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi

    local fix_dir="$TMP_ROOT/fixture_a"
    make_fixture "$fix_dir" "payload deterministico v1"

    # Criar arquivo malicioso para simular GIT_CONFIG_GLOBAL hostil
    local evil_git_cfg="$TMP_ROOT/evil_gitconfig"
    printf '[invalid_section\n\tcorrupted = true\n' > "$evil_git_cfg"

    # 2. Execução sob ambiente limpo (env -i PATH=...)
    local clean_out clean_digest
    clean_out="$(env -i PATH="$PATH" T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --hashes-only 2>/dev/null)" || clean_out=""
    clean_digest="$(extract_digest "$clean_out")"
    if [[ "$clean_digest" =~ ^[0-9a-f]{64}$ ]]; then
        echo "✅ PASS: ambiente limpo (env -i) emitiu T0_VERIFICATION_DIGEST válido (${clean_digest:0:12}...)"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL: ambiente limpo não emitiu T0_VERIFICATION_DIGEST SHA-256 válido (obtido: '${clean_digest}')" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi

    # 3. Execução sob ambiente poluído (LC_ALL, TZ, GIT_CONFIG_GLOBAL, ARKHE_UNKNOWN_VAR, TMPDIR)
    local polluted_out polluted_digest
    polluted_out="$(env \
        LC_ALL="pt_BR.UTF-8" \
        TZ="America/Sao_Paulo" \
        GIT_CONFIG_GLOBAL="$evil_git_cfg" \
        ARKHE_UNKNOWN_VAR="1" \
        TMPDIR="/tmp" \
        T0_DIR="$fix_dir" \
        "$VERIFY_SCRIPT" --hashes-only 2>/dev/null)" || polluted_out=""
    polluted_digest="$(extract_digest "$polluted_out")"

    if [ -n "$clean_digest" ] && [ "$clean_digest" = "$polluted_digest" ]; then
        echo "✅ PASS: ambiente poluído produziu T0_VERIFICATION_DIGEST idêntico ao ambiente limpo"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL: divergência de digest entre ambiente limpo ('${clean_digest}') e poluído ('${polluted_digest}')" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi

    # 4. Execução sob ambiente limpo com --strict-env deve passar e produzir o mesmo digest
    local strict_clean_out strict_clean_digest strict_clean_rc=0
    strict_clean_out="$(env -i PATH="$PATH" T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --strict-env --hashes-only 2>/dev/null)" || strict_clean_rc=$?
    strict_clean_digest="$(extract_digest "$strict_clean_out")"
    if [ "$strict_clean_rc" -eq 0 ] && [ -n "$clean_digest" ] && [ "$strict_clean_digest" = "$clean_digest" ]; then
        echo "✅ PASS: --strict-env em ambiente limpo (env -i) passou com digest idêntico"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL: --strict-env em ambiente limpo falhou (rc=${strict_clean_rc}, digest='${strict_clean_digest}')" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi

    # 5. Rejeição fail-closed (exit 20 = ENV_CONTAMINATED) sob --strict-env para cada variável contaminante
    assert_exit_code 20 \
        "--strict-env rejeita ARKHE_UNKNOWN_VAR=1 (20=ENV_CONTAMINATED)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" ARKHE_UNKNOWN_VAR=1 "$VERIFY_SCRIPT" --strict-env --hashes-only

    assert_exit_code 20 \
        "--strict-env rejeita LC_ALL=pt_BR.UTF-8 (20=ENV_CONTAMINATED)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" LC_ALL="pt_BR.UTF-8" "$VERIFY_SCRIPT" --strict-env --hashes-only

    assert_exit_code 20 \
        "--strict-env rejeita TZ=America/Sao_Paulo (20=ENV_CONTAMINATED)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" TZ="America/Sao_Paulo" "$VERIFY_SCRIPT" --strict-env --hashes-only

    assert_exit_code 20 \
        "--strict-env rejeita GIT_CONFIG_GLOBAL=/tmp/evil (20=ENV_CONTAMINATED)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" GIT_CONFIG_GLOBAL="/tmp/evil" "$VERIFY_SCRIPT" --strict-env --hashes-only

    assert_exit_code 20 \
        "--strict-env rejeita combinação completa de ambiente poluído (20=ENV_CONTAMINATED)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" \
            LC_ALL="pt_BR.UTF-8" \
            TZ="America/Sao_Paulo" \
            GIT_CONFIG_GLOBAL="/tmp/evil" \
            ARKHE_UNKNOWN_VAR="1" \
            "$VERIFY_SCRIPT" --strict-env --hashes-only

    # 6. Rejeição fail-closed (exit 21 = TMPDIR_UNISOLATED) para TMPDIR compartilhado/não isolado
    assert_exit_code 21 \
        "--strict-env rejeita TMPDIR=/tmp não isolado (21=TMPDIR_UNISOLATED)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" TMPDIR="/tmp" "$VERIFY_SCRIPT" --strict-env --hashes-only

    # 7. Digest deve mudar quando conteúdo do artefato/manifesto muda (anti-constante)
    local fix_dir_b="$TMP_ROOT/fixture_b"
    make_fixture "$fix_dir_b" "payload deterministico v2 diferente"
    local digest_b_out digest_b
    digest_b_out="$(env -i PATH="$PATH" T0_DIR="$fix_dir_b" "$VERIFY_SCRIPT" --hashes-only 2>/dev/null)" || digest_b_out=""
    digest_b="$(extract_digest "$digest_b_out")"
    if [[ "$digest_b" =~ ^[0-9a-f]{64}$ ]] && [ "$digest_b" != "$clean_digest" ]; then
        echo "✅ PASS: T0_VERIFICATION_DIGEST altera quando artefatos mudam"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL: T0_VERIFICATION_DIGEST não refletiu alteração de artefato (a='${clean_digest}', b='${digest_b}')" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi

    # 8. Isolamento de GIT_CONFIG_GLOBAL hostil em verificação com histórico Git (--superseded-by)
    local git_repo="$TMP_ROOT/git_hermetic_repo"
    mkdir -p "$git_repo/arkhe-t0" "$git_repo/arkhe-t1"
    git -C "$git_repo" init -q
    git -C "$git_repo" config user.name "Hermetic Test"
    git -C "$git_repo" config user.email "hermetic@example.com"
    printf 'v1\n' > "$git_repo/arkhe-t0/spec.md"
    git -C "$git_repo" add arkhe-t0/spec.md
    git -C "$git_repo" commit -q --no-gpg-sign -m "t0 freeze"
    local t0_sha spec_v1_sha spec_v2_sha
    t0_sha="$(git -C "$git_repo" rev-parse HEAD)"
    spec_v1_sha="$(sha256_of "$git_repo/arkhe-t0/spec.md")"

    cat > "$git_repo/arkhe-t0/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "artifacts": [
    { "path": "spec.md", "sha256": "${spec_v1_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "${t0_sha}",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    printf 'v2\n' > "$git_repo/arkhe-t0/spec.md"
    spec_v2_sha="$(sha256_of "$git_repo/arkhe-t0/spec.md")"
    cat > "$git_repo/arkhe-t1/T1.json" <<EOF
{
  "schema_version": "arkhe-t1-v1",
  "supersedes_artifacts": [
    {
      "path": "../arkhe-t0/spec.md",
      "predecessor_manifest": "../arkhe-t0/T0.json",
      "predecessor_sha256": "${spec_v1_sha}",
      "new_sha256": "${spec_v2_sha}"
    }
  ],
  "artifacts": [
    { "path": "../arkhe-t0/spec.md", "sha256": "${spec_v2_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "PENDING",
    "sigstore_bundle": "T1.json.bundle"
  }
}
EOF
    local git_clean_out git_polluted_out git_clean_digest git_polluted_digest
    git_clean_out="$(env -i PATH="$PATH" T0_DIR="$git_repo/arkhe-t0" "$VERIFY_SCRIPT" --superseded-by ../arkhe-t1/T1.json --hashes-only 2>/dev/null)" || git_clean_out=""
    git_polluted_out="$(env LC_ALL="pt_BR.UTF-8" TZ="America/Sao_Paulo" GIT_CONFIG_GLOBAL="$evil_git_cfg" ARKHE_UNKNOWN_VAR="1" T0_DIR="$git_repo/arkhe-t0" "$VERIFY_SCRIPT" --superseded-by ../arkhe-t1/T1.json --hashes-only 2>/dev/null)" || git_polluted_out=""
    git_clean_digest="$(extract_digest "$git_clean_out")"
    git_polluted_digest="$(extract_digest "$git_polluted_out")"
    if [[ "$git_clean_digest" =~ ^[0-9a-f]{64}$ ]] && [ "$git_clean_digest" = "$git_polluted_digest" ]; then
        echo "✅ PASS: verificação Git (--superseded-by) imune a GIT_CONFIG_GLOBAL hostil com digest idêntico"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL: verificação Git divergiu sob GIT_CONFIG_GLOBAL hostil (limpo='${git_clean_digest}', poluído='${git_polluted_digest}')" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

test_verify_t0_reproduces_identical_digest_in_clean_env

echo ""
echo "Resumo dos testes T0HermeticEnvSpec: ${PASS_COUNT} aprovados, ${FAIL_COUNT} falharam."
if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
fi
