#!/usr/bin/env bash
set -euo pipefail

# Teste de consumidor/integração do contrato T0HermeticEnvSpec em arkhe-t0/verify_t0.sh.
# Garante que a re-execução auto-hermética via `env -i` elimine variáveis arbitrárias
# injetadas no processo pai e reproduza digest canônico idêntico do relatório de ambiente.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T0_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERIFY_SCRIPT="${T0_ROOT}/verify_t0.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

PASS_COUNT=0
FAIL_COUNT=0

pass_check() {
    echo "✅ PASS: $1"
    PASS_COUNT=$((PASS_COUNT + 1))
}

fail_check() {
    echo "❌ FAIL: $1" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

sha256_of() {
    sha256sum -- "$1" | awk '{print $1}'
}

make_minimal_fixture() {
    local dir="$1"
    mkdir -p "$dir"
    printf 'especificação normativa hermética\n' > "$dir/spec.md"
    local spec_sha
    spec_sha="$(sha256_of "$dir/spec.md")"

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
    }
  ],
  "signatures": {
    "git_commit": "PENDING",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
}

validate_env_report_schema() {
    local report_path="$1"
    python3 - "$report_path" <<'PY'
import hashlib
import json
import re
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)

assert doc.get("schema_version") == "arkhe-t0-env-report-v1", f"schema_version inválido: {doc.get('schema_version')}"
assert doc.get("contract") == "T0HermeticEnvSpec", f"contract inválido: {doc.get('contract')}"
assert doc.get("hermetic_reexec_active") is True, f"hermetic_reexec_active esperado true: {doc.get('hermetic_reexec_active')}"
assert doc.get("canonical_path") == "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", (
    f"canonical_path inesperado: {doc.get('canonical_path')}"
)
assert doc.get("unexpected_env_keys") == [], f"chaves inesperadas sobreviveram: {doc.get('unexpected_env_keys')}"

sanitized = doc.get("sanitized_env")
assert isinstance(sanitized, dict), "sanitized_env deve ser objeto JSON"
assert sanitized.get("PATH") == doc["canonical_path"], "sanitized_env.PATH diverge de canonical_path"
assert sanitized.get("LC_ALL") == "C.UTF-8", f"LC_ALL inesperado: {sanitized.get('LC_ALL')}"
assert sanitized.get("LANG") == "C.UTF-8", f"LANG inesperado: {sanitized.get('LANG')}"
assert sanitized.get("TZ") == "UTC", f"TZ inesperado: {sanitized.get('TZ')}"
assert sanitized.get("ARKHE_T0_HERMETIC_ACTIVE") == "1", "sentinela ARKHE_T0_HERMETIC_ACTIVE ausente"

digest = doc.get("canonical_env_sha256")
assert isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), f"canonical_env_sha256 malformado: {digest}"

canonical_bytes = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
expected_digest = hashlib.sha256(canonical_bytes).hexdigest()
assert digest == expected_digest, f"canonical_env_sha256 divergente: declarado={digest}, calculado={expected_digest}"

for forbidden in (
    "ARBITRARY_SECRET",
    "EVIL_PAYLOAD",
    "ARKHE_UNLISTED_VAR",
    "PYTHONSTARTUP",
    "SPOOFED_LEAK",
    "LD_PRELOAD",
):
    assert forbidden not in sanitized, f"variável injetada sobreviveu no subambiente: {forbidden}"
PY
}

test_verify_t0_reproduces_identical_digest_in_clean_env() {
    echo "Executando test_verify_t0_reproduces_identical_digest_in_clean_env..."

    # 1. Contrato explícito deve estar publicado via --print-hermetic-env-contract
    local contract_out
    if contract_out="$("$VERIFY_SCRIPT" --print-hermetic-env-contract 2>&1)" \
        && grep -q "T0HermeticEnvSpec" <<<"$contract_out" \
        && grep -q "arkhe-t0-env-report-v1" <<<"$contract_out"; then
        pass_check "contrato T0HermeticEnvSpec exposto por --print-hermetic-env-contract"
    else
        fail_check "saída de --print-hermetic-env-contract não contém T0HermeticEnvSpec/arkhe-t0-env-report-v1"
    fi

    local fixture_dir="$TMP_ROOT/fixture"
    make_minimal_fixture "$fixture_dir"

    local clean_report="$TMP_ROOT/env_report_clean.json"
    local dirty_report="$TMP_ROOT/env_report_dirty.json"
    local spoofed_report="$TMP_ROOT/env_report_spoofed.json"
    local allowlisted_report="$TMP_ROOT/env_report_allowlisted.json"

    # 2. Execução em ambiente mínimo (env -i) gera relatório válido
    if env -i \
        PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        T0_DIR="$fixture_dir" \
        "$VERIFY_SCRIPT" --hashes-only --emit-env-report "$clean_report" >/dev/null 2>&1 \
        && [ -s "$clean_report" ] \
        && validate_env_report_schema "$clean_report"; then
        pass_check "execução em ambiente limpo (env -i) emite relatório arkhe-t0-env-report-v1 válido"
    else
        fail_check "execução em ambiente limpo (env -i) não emitiu relatório arkhe-t0-env-report-v1 válido"
    fi

    # 3. Execução com variáveis arbitrárias e PATH contaminado no processo pai
    local evil_bin_dir="$TMP_ROOT/evil_bin"
    mkdir -p "$evil_bin_dir"
    if env \
        T0_DIR="$fixture_dir" \
        ARBITRARY_SECRET="nao-pode-sobreviver" \
        EVIL_PAYLOAD="1" \
        ARKHE_UNLISTED_VAR="bloqueado-por-allowlist" \
        PYTHONSTARTUP="/tmp/nao_executar.py" \
        TZ="America/Sao_Paulo" \
        LC_ALL="C" \
        LANG="pt_BR.UTF-8" \
        PATH="${evil_bin_dir}:${PATH:-/usr/bin:/bin}" \
        "$VERIFY_SCRIPT" --hashes-only --emit-env-report "$dirty_report" >/dev/null 2>&1 \
        && [ -s "$dirty_report" ] \
        && validate_env_report_schema "$dirty_report"; then
        pass_check "execução com variáveis arbitrárias no processo pai sanitiza o subambiente"
    else
        fail_check "execução com variáveis arbitrárias no processo pai falhou ou vazou variáveis"
    fi

    # 4. Digest canônico e hash do relatório devem ser idênticos entre ambiente limpo e contaminado
    if [ -s "$clean_report" ] && [ -s "$dirty_report" ]; then
        local clean_digest dirty_digest clean_file_sha dirty_file_sha
        clean_digest="$(jq -er '.canonical_env_sha256' "$clean_report")"
        dirty_digest="$(jq -er '.canonical_env_sha256' "$dirty_report")"
        clean_file_sha="$(sha256_of "$clean_report")"
        dirty_file_sha="$(sha256_of "$dirty_report")"

        if [ "$clean_digest" = "$dirty_digest" ]; then
            pass_check "canonical_env_sha256 idêntico entre ambiente limpo e contaminado (${clean_digest:0:12}...)"
        else
            fail_check "canonical_env_sha256 divergiu (limpo=${clean_digest}, contaminado=${dirty_digest})"
        fi

        if [ "$clean_file_sha" = "$dirty_file_sha" ]; then
            pass_check "SHA-256 integral do relatório de ambiente é idêntico entre ambiente limpo e contaminado"
        else
            fail_check "SHA-256 integral do relatório divergiu (limpo=${clean_file_sha}, contaminado=${dirty_file_sha})"
        fi
    else
        fail_check "relatórios ausentes para comparação de digest entre ambiente limpo e contaminado"
    fi

    # 5. Spoofing da sentinela ARKHE_T0_HERMETIC_ACTIVE=1 junto a variável injetada/PATH adulterado deve ainda forçar env -i
    if env \
        T0_DIR="$fixture_dir" \
        ARKHE_T0_HERMETIC_ACTIVE="1" \
        SPOOFED_LEAK="bypass-tentativa" \
        PATH="${evil_bin_dir}:/usr/bin:/bin" \
        "$VERIFY_SCRIPT" --hashes-only --emit-env-report "$spoofed_report" >/dev/null 2>&1 \
        && [ -s "$spoofed_report" ] \
        && validate_env_report_schema "$spoofed_report"; then
        local spoofed_digest clean_digest_ref
        spoofed_digest="$(jq -er '.canonical_env_sha256' "$spoofed_report")"
        clean_digest_ref="$(jq -er '.canonical_env_sha256' "$clean_report" 2>/dev/null || true)"
        if [ -n "$clean_digest_ref" ] && [ "$spoofed_digest" = "$clean_digest_ref" ]; then
            pass_check "spoofing de ARKHE_T0_HERMETIC_ACTIVE=1 com variável injetada é neutralizado e reproduz digest idêntico"
        else
            fail_check "spoofing de ARKHE_T0_HERMETIC_ACTIVE=1 alterou o digest (esperado=${clean_digest_ref}, obtido=${spoofed_digest})"
        fi
    else
        fail_check "spoofing de ARKHE_T0_HERMETIC_ACTIVE=1 não foi sanitizado corretamente"
    fi

    # 6. Variáveis documentadas na allowlist (ex.: MANIFEST_FILE) são preservadas explicitamente
    if env \
        T0_DIR="$fixture_dir" \
        MANIFEST_FILE="T0.json" \
        ARBITRARY_SECRET="deve-sumir" \
        "$VERIFY_SCRIPT" --hashes-only --emit-env-report "$allowlisted_report" >/dev/null 2>&1 \
        && [ -s "$allowlisted_report" ] \
        && validate_env_report_schema "$allowlisted_report" \
        && [ "$(jq -er '.sanitized_env.MANIFEST_FILE' "$allowlisted_report")" = "T0.json" ]; then
        pass_check "variável documentada da allowlist (MANIFEST_FILE) preservada enquanto variáveis arbitrárias são descartadas"
    else
        fail_check "variável documentada da allowlist (MANIFEST_FILE) não foi preservada corretamente"
    fi

    # 7. --emit-env-report com argumento vazio deve falhar fail-closed (exit 14)
    local rc=0
    env T0_DIR="$fixture_dir" "$VERIFY_SCRIPT" --hashes-only --emit-env-report "" >/dev/null 2>&1 || rc=$?
    if [ "$rc" -eq 14 ]; then
        pass_check "--emit-env-report vazio falha fail-closed com exit 14"
    else
        fail_check "--emit-env-report vazio retornou exit ${rc} (esperado 14)"
    fi
}

test_verify_t0_reproduces_identical_digest_in_clean_env

echo ""
echo "Resumo dos testes T0HermeticEnvSpec: ${PASS_COUNT} aprovados, ${FAIL_COUNT} falharam."
if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
fi
