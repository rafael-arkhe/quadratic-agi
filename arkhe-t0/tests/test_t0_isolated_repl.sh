#!/usr/bin/env bash
set -euo pipefail

# Teste de consumidor/integração do contrato fail-closed T0HermeticEnvSpec em arkhe-t0/verify_t0.sh.
# Garante que:
#   1. A re-execução auto-hermética via `env -i` elimine variáveis arbitrárias injetadas no
#      processo pai e reproduza digest canônico idêntico do relatório de ambiente (--emit-env-report)
#      e de verificação (T0_VERIFICATION_DIGEST);
#   2. Contaminação de ambiente ou TMPDIR não isolado falhe em modo fail-closed com --strict-env
#      (20=ENV_CONTAMINATED, 21=TMPDIR_UNISOLATED);
#   3. A invocação de cosign via ARKHE_COSIGN_BIN use HOME efêmero isolado sem poluir sanitized_env.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T0_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERIFY_SCRIPT="${T0_ROOT}/verify_t0.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf -- "$TMP_ROOT"' EXIT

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
assert sanitized.get("GIT_CONFIG_NOSYSTEM") == "1", f"GIT_CONFIG_NOSYSTEM inesperado: {sanitized.get('GIT_CONFIG_NOSYSTEM')}"
assert sanitized.get("GIT_CONFIG_GLOBAL") == "/dev/null", f"GIT_CONFIG_GLOBAL inesperado: {sanitized.get('GIT_CONFIG_GLOBAL')}"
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
    "HOME",
    "TMPDIR",
):
    assert forbidden not in sanitized, f"variável injetada sobreviveu no subambiente: {forbidden}"
PY
}

test_verify_t0_reproduces_identical_digest_in_clean_env() {
    echo "Executando test_verify_t0_reproduces_identical_digest_in_clean_env..."

    # 1. Contrato explícito deve estar publicado via --print-hermetic-env-contract e --print-hermetic-contract
    local contract_out contract_alias_out
    if contract_out="$("$VERIFY_SCRIPT" --print-hermetic-env-contract 2>&1)" \
        && grep -q "T0HermeticEnvSpec" <<<"$contract_out" \
        && grep -q "arkhe-t0-env-report-v1" <<<"$contract_out" \
        && grep -q "20=ENV_CONTAMINATED" <<<"$contract_out" \
        && grep -q "21=TMPDIR_UNISOLATED" <<<"$contract_out" \
        && grep -q "Allowlist:" <<<"$contract_out"; then
        pass_check "contrato T0HermeticEnvSpec exposto por --print-hermetic-env-contract"
    else
        fail_check "saída de --print-hermetic-env-contract incompleta: ${contract_out}"
    fi

    if contract_alias_out="$("$VERIFY_SCRIPT" --print-hermetic-contract 2>&1)" \
        && [ "$contract_alias_out" = "$contract_out" ]; then
        pass_check "alias --print-hermetic-contract reproduz o mesmo contrato T0HermeticEnvSpec"
    else
        fail_check "alias --print-hermetic-contract divergiu de --print-hermetic-env-contract"
    fi

    local fix_dir="$TMP_ROOT/fixture_a"
    make_fixture "$fix_dir" "payload deterministico v1"

    # Criar arquivo malicioso para simular GIT_CONFIG_GLOBAL hostil
    local evil_git_cfg="$TMP_ROOT/evil_gitconfig"
    printf '[invalid_section\n\tcorrupted = true\n' > "$evil_git_cfg"

    local clean_report="$TMP_ROOT/env_report_clean.json"
    local dirty_report="$TMP_ROOT/env_report_dirty.json"
    local spoofed_report="$TMP_ROOT/env_report_spoofed.json"
    local allowlisted_report="$TMP_ROOT/env_report_allowlisted.json"

    # 2. Execução em ambiente mínimo (env -i) gera relatório válido e T0_VERIFICATION_DIGEST válido
    local clean_out clean_digest
    clean_out="$(env -i \
        PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        T0_DIR="$fix_dir" \
        "$VERIFY_SCRIPT" --hashes-only --emit-env-report "$clean_report" 2>/dev/null)" || clean_out=""
    clean_digest="$(extract_digest "$clean_out")"
    if [ -s "$clean_report" ] && validate_env_report_schema "$clean_report"; then
        pass_check "execução em ambiente limpo (env -i) emite relatório arkhe-t0-env-report-v1 válido"
    else
        fail_check "execução em ambiente limpo (env -i) não emitiu relatório arkhe-t0-env-report-v1 válido"
    fi
    if [[ "$clean_digest" =~ ^[0-9a-f]{64}$ ]]; then
        pass_check "ambiente limpo (env -i) emitiu T0_VERIFICATION_DIGEST válido (${clean_digest:0:12}...)"
    else
        fail_check "ambiente limpo não emitiu T0_VERIFICATION_DIGEST SHA-256 válido (obtido: '${clean_digest}')"
    fi

    # 3. Execução com variáveis arbitrárias, GIT_CONFIG_GLOBAL hostil, TMPDIR=/tmp e PATH contaminado
    local evil_bin_dir="$TMP_ROOT/evil_bin"
    mkdir -p "$evil_bin_dir"
    local polluted_out polluted_digest
    polluted_out="$(env \
        -u MANIFEST_FILE \
        -u ARKHE_REPO_MAP \
        -u ARKHE_SUPERSEDED_BY \
        -u ARKHE_REQUIRE_PREREG \
        -u ARKHE_PREREG_MANIFEST \
        -u ARKHE_PREREG_DIGEST \
        -u ARKHE_PREREG_ALLOWED_SIGNERS \
        -u ARKHE_COSIGN_BIN \
        -u ARKHE_STRICT_ENV \
        -u ARKHE_TOOLCHAIN_ENVELOPE \
        T0_DIR="$fix_dir" \
        ARBITRARY_SECRET="nao-pode-sobreviver" \
        EVIL_PAYLOAD="1" \
        ARKHE_UNLISTED_VAR="bloqueado-por-allowlist" \
        ARKHE_UNKNOWN_VAR="1" \
        PYTHONSTARTUP="/tmp/nao_executar.py" \
        GIT_CONFIG_GLOBAL="$evil_git_cfg" \
        TMPDIR="/tmp" \
        TZ="America/Sao_Paulo" \
        LC_ALL="pt_BR.UTF-8" \
        LANG="pt_BR.UTF-8" \
        PATH="${evil_bin_dir}:${PATH:-/usr/bin:/bin}" \
        "$VERIFY_SCRIPT" --hashes-only --emit-env-report "$dirty_report" 2>/dev/null)" || polluted_out=""
    polluted_digest="$(extract_digest "$polluted_out")"

    if [ -s "$dirty_report" ] && validate_env_report_schema "$dirty_report"; then
        pass_check "execução com variáveis arbitrárias no processo pai sanitiza o subambiente"
    else
        fail_check "execução com variáveis arbitrárias no processo pai falhou ou vazou variáveis"
    fi

    if [ -n "$clean_digest" ] && [ "$clean_digest" = "$polluted_digest" ]; then
        pass_check "ambiente poluído produziu T0_VERIFICATION_DIGEST idêntico ao ambiente limpo"
    else
        fail_check "divergência de T0_VERIFICATION_DIGEST entre ambiente limpo ('${clean_digest}') e poluído ('${polluted_digest}')"
    fi

    # 4. Digest canônico e hash do relatório de ambiente devem ser idênticos entre ambiente limpo e contaminado
    if [ -s "$clean_report" ] && [ -s "$dirty_report" ]; then
        local clean_env_digest dirty_env_digest clean_file_sha dirty_file_sha
        clean_env_digest="$(jq -er '.canonical_env_sha256' "$clean_report")"
        dirty_env_digest="$(jq -er '.canonical_env_sha256' "$dirty_report")"
        clean_file_sha="$(sha256_of "$clean_report")"
        dirty_file_sha="$(sha256_of "$dirty_report")"

        if [ "$clean_env_digest" = "$dirty_env_digest" ]; then
            pass_check "canonical_env_sha256 idêntico entre ambiente limpo e contaminado (${clean_env_digest:0:12}...)"
        else
            fail_check "canonical_env_sha256 divergiu (limpo=${clean_env_digest}, contaminado=${dirty_env_digest})"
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
        -u MANIFEST_FILE \
        -u ARKHE_REPO_MAP \
        -u ARKHE_SUPERSEDED_BY \
        -u ARKHE_REQUIRE_PREREG \
        -u ARKHE_PREREG_MANIFEST \
        -u ARKHE_PREREG_DIGEST \
        -u ARKHE_PREREG_ALLOWED_SIGNERS \
        -u ARKHE_COSIGN_BIN \
        -u ARKHE_STRICT_ENV \
        -u ARKHE_TOOLCHAIN_ENVELOPE \
        T0_DIR="$fix_dir" \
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
        -u ARKHE_COSIGN_BIN \
        -u ARKHE_STRICT_ENV \
        T0_DIR="$fix_dir" \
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
    assert_exit_code 14 \
        "--emit-env-report vazio falha fail-closed com exit 14" \
        env T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --hashes-only --emit-env-report ""

    # 8. Execução sob ambiente limpo com --strict-env deve passar e produzir o mesmo T0_VERIFICATION_DIGEST
    local strict_clean_out strict_clean_digest strict_clean_rc=0
    strict_clean_out="$(env -i PATH="$PATH" T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --strict-env --hashes-only 2>/dev/null)" || strict_clean_rc=$?
    strict_clean_digest="$(extract_digest "$strict_clean_out")"
    if [ "$strict_clean_rc" -eq 0 ] && [ -n "$clean_digest" ] && [ "$strict_clean_digest" = "$clean_digest" ]; then
        pass_check "--strict-env em ambiente limpo (env -i) passou com digest idêntico"
    else
        fail_check "--strict-env em ambiente limpo falhou (rc=${strict_clean_rc}, digest='${strict_clean_digest}')"
    fi

    # 9. Rejeição fail-closed (exit 20 = ENV_CONTAMINATED) sob --strict-env para cada variável contaminante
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

    # 10. Rejeição fail-closed (exit 21 = TMPDIR_UNISOLATED) para TMPDIR compartilhado/não isolado
    assert_exit_code 21 \
        "--strict-env rejeita TMPDIR=/tmp não isolado (21=TMPDIR_UNISOLATED)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" TMPDIR="/tmp" "$VERIFY_SCRIPT" --strict-env --hashes-only

    # 11. Digest deve mudar quando conteúdo do artefato/manifesto muda (anti-constante)
    local fix_dir_b="$TMP_ROOT/fixture_b"
    make_fixture "$fix_dir_b" "payload deterministico v2 diferente"
    local digest_b_out digest_b
    digest_b_out="$(env -i PATH="$PATH" T0_DIR="$fix_dir_b" "$VERIFY_SCRIPT" --hashes-only 2>/dev/null)" || digest_b_out=""
    digest_b="$(extract_digest "$digest_b_out")"
    if [[ "$digest_b" =~ ^[0-9a-f]{64}$ ]] && [ "$digest_b" != "$clean_digest" ]; then
        pass_check "T0_VERIFICATION_DIGEST altera quando artefatos mudam"
    else
        fail_check "T0_VERIFICATION_DIGEST não refletiu alteração de artefato (a='${clean_digest}', b='${digest_b}')"
    fi

    # 12. Isolamento de GIT_CONFIG_GLOBAL hostil em verificação com histórico Git (--superseded-by)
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
        pass_check "verificação Git (--superseded-by) imune a GIT_CONFIG_GLOBAL hostil com digest idêntico"
    else
        fail_check "verificação Git divergiu sob GIT_CONFIG_GLOBAL hostil (limpo='${git_clean_digest}', poluído='${git_polluted_digest}')"
    fi

    # 13. Invocação de cosign via ARKHE_COSIGN_BIN recebe HOME efêmero isolado sem vazar HOME do processo pai
    local cosign_mock_dir="$TMP_ROOT/cosign_mock"
    local cosign_probe_out="$TMP_ROOT/cosign_probe.txt"
    local parent_home="$TMP_ROOT/parent_home_secret"
    mkdir -p "$cosign_mock_dir" "$parent_home"
    cat > "$cosign_mock_dir/cosign" <<EOF
#!/usr/bin/env bash
set -euo pipefail
{
    printf 'HOME=%s\n' "\${HOME:-}"
    printf 'XDG_CACHE_HOME=%s\n' "\${XDG_CACHE_HOME:-}"
    printf 'TUF_ROOT=%s\n' "\${TUF_ROOT:-}"
    printf 'ARBITRARY_SECRET=%s\n' "\${ARBITRARY_SECRET:-}"
} > "${cosign_probe_out}"
if [ "\${1:-}" = "version" ]; then
    printf 'GitVersion:    v2.4.1\n'
fi
[ -n "\${HOME:-}" ] && [ -d "\${HOME}" ]
EOF
    chmod +x "$cosign_mock_dir/cosign"

    local t4_dir="${T0_ROOT}/../arkhe-t4"
    local cosign_report="$TMP_ROOT/env_report_cosign.json"
    if [ -f "${t4_dir}/T4.json" ] \
        && env \
            -u ARKHE_STRICT_ENV \
            HOME="$parent_home" \
            ARBITRARY_SECRET="nao-vazar-para-cosign" \
            ARKHE_COSIGN_BIN="$cosign_mock_dir/cosign" \
            T0_DIR="$t4_dir" \
            MANIFEST_FILE="T4.json" \
            "$VERIFY_SCRIPT" --emit-env-report "$cosign_report" >/dev/null 2>&1 \
        && [ -s "$cosign_probe_out" ] \
        && validate_env_report_schema "$cosign_report" \
        && ! grep -q "^HOME=${parent_home}$" "$cosign_probe_out" \
        && grep -q "^HOME=/tmp/" "$cosign_probe_out" \
        && grep -q "^ARBITRARY_SECRET=$" "$cosign_probe_out" \
        && [ "$(jq -r '.sanitized_env.HOME // empty' "$cosign_report")" = "" ]; then
        pass_check "ARKHE_COSIGN_BIN executa cosign com HOME efêmero isolado sem poluir sanitized_env"
    else
        fail_check "ARKHE_COSIGN_BIN falhou ao isolar HOME efêmero ou vazou variáveis para cosign"
    fi
}

test_verify_t0_rejects_toolchain_envelope_drift_fail_closed() {
    echo "Executando test_verify_t0_rejects_toolchain_envelope_drift_fail_closed..."

    local envelope_file="${T0_ROOT}/toolchain-envelope.json"
    local fix_dir="$TMP_ROOT/fixture_toolchain"
    make_fixture "$fix_dir" "payload deterministico toolchain v1"

    # 1. --print-toolchain-envelope deve expor o manifesto declarativo canônico
    local printed_envelope
    if printed_envelope="$("$VERIFY_SCRIPT" --print-toolchain-envelope 2>&1)" \
        && jq -e '
            .schema_version == "arkhe-t0-toolchain-envelope-v1" and
            .contract == "T0ToolchainEnvelope" and
            .exit_code == 22 and
            .error_code == "TOOLCHAIN_ENVELOPE_DRIFT" and
            (.tools | has("jq") and has("python3") and has("git") and has("cosign") and (has("sha256sum") | not))
        ' <<<"$printed_envelope" >/dev/null 2>&1; then
        pass_check "--print-toolchain-envelope expõe arkhe-t0-toolchain-envelope-v1 válido"
    else
        fail_check "--print-toolchain-envelope não retornou manifesto arkhe-t0-toolchain-envelope-v1 válido"
    fi

    # Helper para validar exit 22 e diagnóstico TOOLCHAIN_ENVELOPE_DRIFT em stderr
    assert_toolchain_drift() {
        local name="$1"
        shift
        local stderr_file="$TMP_ROOT/toolchain_drift_stderr.txt"
        local rc=0
        "$@" >/dev/null 2>"$stderr_file" || rc=$?
        if [ "$rc" -eq 22 ] && grep -Fq "TOOLCHAIN_ENVELOPE_DRIFT" "$stderr_file"; then
            pass_check "${name} (exit 22, TOOLCHAIN_ENVELOPE_DRIFT)"
        else
            fail_check "${name} (esperado exit 22 + TOOLCHAIN_ENVELOPE_DRIFT, obtido exit ${rc}, stderr='$(cat "$stderr_file")')"
        fi
    }

    # 2. Envelope com faixa mínima impossível para jq deve falhar fail-closed (exit 22)
    local drift_jq_env="$TMP_ROOT/envelope_drift_jq.json"
    jq '.tools.jq.min_version = "99.0.0" | .tools.jq.max_version_exclusive = "100.0.0"' \
        "$envelope_file" > "$drift_jq_env"
    assert_toolchain_drift \
        "rejeita drift de versão de jq fora do envelope" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" \
            "$VERIFY_SCRIPT" --hashes-only --toolchain-envelope "$drift_jq_env"

    # 3. Envelope com faixa mínima impossível para python3 deve falhar fail-closed (exit 22)
    local drift_py_env="$TMP_ROOT/envelope_drift_python3.json"
    jq '.tools.python3.min_version = "99.0.0" | .tools.python3.max_version_exclusive = "100.0.0"' \
        "$envelope_file" > "$drift_py_env"
    assert_toolchain_drift \
        "rejeita drift de versão de python3 fora do envelope" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" \
            "$VERIFY_SCRIPT" --hashes-only --toolchain-envelope "$drift_py_env"

    # 4. Mock de cosign abaixo do mínimo permitido (v1.13.1) contra o envelope padrão deve falhar (exit 22)
    local cosign_old="$TMP_ROOT/cosign_old"
    cat > "$cosign_old" <<'EOF'
#!/usr/bin/env bash
printf 'GitVersion:    v1.13.1\n'
EOF
    chmod +x "$cosign_old"
    assert_toolchain_drift \
        "rejeita cosign abaixo da faixa permitida no envelope padrão (v1.13.1)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" ARKHE_COSIGN_BIN="$cosign_old" \
            "$VERIFY_SCRIPT" --hashes-only

    # 5. Mock de cosign igual/acima do teto exclusivo (v3.0.0) contra o envelope padrão deve falhar (exit 22)
    local cosign_new="$TMP_ROOT/cosign_new"
    cat > "$cosign_new" <<'EOF'
#!/usr/bin/env bash
printf 'GitVersion:    v3.0.0\n'
EOF
    chmod +x "$cosign_new"
    assert_toolchain_drift \
        "rejeita cosign acima do teto exclusivo do envelope padrão (v3.0.0)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" ARKHE_COSIGN_BIN="$cosign_new" \
            "$VERIFY_SCRIPT" --hashes-only

    # 6. Manifesto de envelope ausente ou com schema inválido deve falhar fail-closed (exit 22)
    assert_toolchain_drift \
        "rejeita manifesto de envelope inexistente" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" \
            "$VERIFY_SCRIPT" --hashes-only --toolchain-envelope "$TMP_ROOT/inexistente.json"

    local bad_schema_env="$TMP_ROOT/envelope_bad_schema.json"
    jq '.schema_version = "arkhe-t0-toolchain-envelope-v999"' "$envelope_file" > "$bad_schema_env"
    assert_toolchain_drift \
        "rejeita manifesto de envelope com schema_version inválido" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" \
            "$VERIFY_SCRIPT" --hashes-only --toolchain-envelope "$bad_schema_env"

    # 7. --emit-env-report deve registrar toolchain_versions (jq, python3, git, cosign) e toolchain_envelope_sha256
    local cosign_ok="$TMP_ROOT/cosign_ok"
    cat > "$cosign_ok" <<'EOF'
#!/usr/bin/env bash
printf 'GitVersion:    v2.4.1\n'
EOF
    chmod +x "$cosign_ok"

    local tc_report="$TMP_ROOT/env_report_toolchain.json"
    local expected_env_sha
    expected_env_sha="$(sha256_of "$envelope_file")"
    if env -i \
        PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        T0_DIR="$fix_dir" \
        ARKHE_COSIGN_BIN="$cosign_ok" \
        "$VERIFY_SCRIPT" --hashes-only --emit-env-report "$tc_report" >/dev/null 2>&1 \
        && [ -s "$tc_report" ] \
        && python3 - "$tc_report" "$expected_env_sha" <<'PY'
import json
import re
import sys

report_path, expected_sha = sys.argv[1], sys.argv[2]
with open(report_path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)

env_sha = doc.get("toolchain_envelope_sha256")
assert env_sha == expected_sha, f"toolchain_envelope_sha256 divergente: obtido={env_sha}, esperado={expected_sha}"

versions = doc.get("toolchain_versions")
assert isinstance(versions, dict), f"toolchain_versions ausente ou não-objeto: {versions!r}"
assert "sha256sum" not in versions, f"sha256sum não deve constar em toolchain_versions: {versions!r}"
for tool in ("jq", "python3", "git", "cosign"):
    val = versions.get(tool)
    assert isinstance(val, str) and re.fullmatch(r"\d+\.\d+\.\d+", val), (
        f"versão efetiva inválida para {tool}: {val!r}"
    )
assert versions["cosign"] == "2.4.1", f"versão efetiva de cosign inesperada: {versions['cosign']!r}"
PY
    then
        pass_check "--emit-env-report registra toolchain_versions (jq, python3, git, cosign) sem sha256sum e toolchain_envelope_sha256"
    else
        fail_check "--emit-env-report não registrou toolchain_versions e toolchain_envelope_sha256 válidos"
    fi

    # 8. verify_t0.sh --hashes-only não depende do binário externo sha256sum
    #    (deve passar sem sha256sum no PATH e com sha256sum uutils coreutils 0.10.0)
    local baseline_out baseline_digest
    baseline_out="$(env -i PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --hashes-only 2>&1 || true)"
    baseline_digest="$(extract_digest "$baseline_out")"

    local no_sha_bin="$TMP_ROOT/no_sha256sum_bin"
    mkdir -p "$no_sha_bin"
    python3 - "$no_sha_bin" <<'PY'
import os
import sys

dst_dir = sys.argv[1]
for src_dir in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"):
    if not os.path.isdir(src_dir):
        continue
    for name in os.listdir(src_dir):
        if name == "sha256sum":
            continue
        dst = os.path.join(dst_dir, name)
        if os.path.lexists(dst):
            continue
        src = os.path.join(src_dir, name)
        if os.path.isfile(src) and os.access(src, os.X_OK):
            os.symlink(src, dst)
PY

    local verify_no_sha="$TMP_ROOT/verify_t0_no_sha256sum.sh"
    python3 - "$VERIFY_SCRIPT" "$verify_no_sha" "$no_sha_bin" <<'PY'
import sys

src_path, dst_path, bin_dir = sys.argv[1:4]
with open(src_path, "r", encoding="utf-8") as fh:
    content = fh.read()
needle = 'readonly T0_HERMETIC_CANONICAL_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"'
assert needle in content, "T0_HERMETIC_CANONICAL_PATH não encontrado em verify_t0.sh"
patched = content.replace(needle, f'readonly T0_HERMETIC_CANONICAL_PATH="{bin_dir}"', 1)
with open(dst_path, "w", encoding="utf-8") as fh:
    fh.write(patched)
PY
    chmod +x "$verify_no_sha"

    local out_no_sha digest_no_sha
    if out_no_sha="$(env -i PATH="$no_sha_bin" T0_DIR="$fix_dir" "$verify_no_sha" --hashes-only --toolchain-envelope "$envelope_file" 2>&1)" \
        && digest_no_sha="$(extract_digest "$out_no_sha")" \
        && [ -n "$baseline_digest" ] \
        && [ "$digest_no_sha" = "$baseline_digest" ]; then
        pass_check "verify_t0.sh --hashes-only passa sem sha256sum no PATH com T0_VERIFICATION_DIGEST idêntico"
    else
        fail_check "verify_t0.sh --hashes-only falhou sem sha256sum no PATH ou divergiu no digest (out='${out_no_sha:-}')"
    fi

    cat > "$no_sha_bin/sha256sum" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then
    printf 'sha256sum (uutils coreutils) 0.10.0\n'
    exit 0
fi
echo "ERRO: sha256sum externo não deve ser invocado por verify_t0.sh" >&2
exit 99
EOF
    chmod +x "$no_sha_bin/sha256sum"

    local out_uutils digest_uutils
    if out_uutils="$(env -i PATH="$no_sha_bin" T0_DIR="$fix_dir" "$verify_no_sha" --hashes-only --toolchain-envelope "$envelope_file" 2>&1)" \
        && digest_uutils="$(extract_digest "$out_uutils")" \
        && [ -n "$baseline_digest" ] \
        && [ "$digest_uutils" = "$baseline_digest" ]; then
        pass_check "verify_t0.sh --hashes-only passa com sha256sum (uutils coreutils) 0.10.0 sem invocá-lo"
    else
        fail_check "verify_t0.sh --hashes-only falhou com sha256sum (uutils coreutils) 0.10.0 (out='${out_uutils:-}')"
    fi

    # 9. Validação por implementação (implementations) em T0ToolchainEnvelope via manifesto customizado e PATH controlado
    local impl_envelope_file="$TMP_ROOT/envelope_with_sha256sum_impls.json"
    jq '.tools.sha256sum = {
        "required": true,
        "required_when": "always",
        "version_args": ["--version"],
        "implementations": {
            "gnu-coreutils": {
                "pattern": "GNU coreutils",
                "min_version": "8.30.0",
                "max_version_exclusive": "10.0.0"
            },
            "uutils-coreutils": {
                "pattern": "uutils coreutils",
                "min_version": "0.0.24",
                "max_version_exclusive": "1.0.0"
            }
        }
    }' "$envelope_file" > "$impl_envelope_file"

    make_sha256sum_mock_env() {
        local mock_tag="$1"
        local version_line="$2"
        local mock_dir="$TMP_ROOT/sha256sum_mock_${mock_tag}"
        local mock_bin_dir="${mock_dir}/bin"
        local mock_verify="${mock_dir}/verify_t0.sh"
        mkdir -p "$mock_bin_dir"
        cat > "${mock_bin_dir}/sha256sum" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = "--version" ]; then
    printf '%s\n' '${version_line}'
    exit 0
fi
echo "ERRO: sha256sum externo não deve ser invocado para hashing por verify_t0.sh" >&2
exit 99
EOF
        chmod +x "${mock_bin_dir}/sha256sum"
        sed "s|^readonly T0_HERMETIC_CANONICAL_PATH=.*|readonly T0_HERMETIC_CANONICAL_PATH=\"${mock_bin_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"|" \
            "$VERIFY_SCRIPT" > "$mock_verify"
        chmod +x "$mock_verify"
        printf '%s\n' "$mock_verify"
    }

    local mock_uutils_ok mock_uutils_ok_report
    mock_uutils_ok="$(make_sha256sum_mock_env "uutils_ok" "sha256sum (uutils coreutils) 0.10.0")"
    mock_uutils_ok_report="$TMP_ROOT/env_report_sha256sum_uutils_ok.json"
    if env -i PATH="$PATH" T0_DIR="$fix_dir" \
        "$mock_uutils_ok" --hashes-only --toolchain-envelope "$impl_envelope_file" \
        --emit-env-report "$mock_uutils_ok_report" >/dev/null 2>&1 \
        && [ -s "$mock_uutils_ok_report" ] \
        && python3 - "$mock_uutils_ok_report" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)
versions = doc.get("toolchain_versions", {})
assert versions.get("sha256sum") == "0.10.0", f"sha256sum inesperado: {versions.get('sha256sum')!r}"
assert versions.get("sha256sum_impl") == "uutils-coreutils", (
    f"sha256sum_impl inesperado: {versions.get('sha256sum_impl')!r}"
)
PY
    then
        pass_check "aceita sha256sum (uutils coreutils) 0.10.0 e registra sha256sum_impl=uutils-coreutils"
    else
        fail_check "deveria aceitar sha256sum (uutils coreutils) 0.10.0 dentro da faixa [0.0.24, 1.0.0)"
    fi

    local mock_gnu_ok mock_gnu_ok_report
    mock_gnu_ok="$(make_sha256sum_mock_env "gnu_ok" "sha256sum (GNU coreutils) 9.4")"
    mock_gnu_ok_report="$TMP_ROOT/env_report_sha256sum_gnu_ok.json"
    if env -i PATH="$PATH" T0_DIR="$fix_dir" \
        "$mock_gnu_ok" --hashes-only --toolchain-envelope "$impl_envelope_file" \
        --emit-env-report "$mock_gnu_ok_report" >/dev/null 2>&1 \
        && [ -s "$mock_gnu_ok_report" ] \
        && python3 - "$mock_gnu_ok_report" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)
versions = doc.get("toolchain_versions", {})
assert versions.get("sha256sum") == "9.4.0", f"sha256sum inesperado: {versions.get('sha256sum')!r}"
assert versions.get("sha256sum_impl") == "gnu-coreutils", (
    f"sha256sum_impl inesperado: {versions.get('sha256sum_impl')!r}"
)
PY
    then
        pass_check "aceita sha256sum (GNU coreutils) 9.4 e registra sha256sum_impl=gnu-coreutils"
    else
        fail_check "deveria aceitar sha256sum (GNU coreutils) 9.4 dentro da faixa [8.30.0, 10.0.0)"
    fi

    local mock_uutils_old
    mock_uutils_old="$(make_sha256sum_mock_env "uutils_old" "sha256sum (uutils coreutils) 0.0.10")"
    assert_toolchain_drift \
        "rejeita sha256sum (uutils coreutils) 0.0.10 abaixo da faixa permitida [0.0.24, 1.0.0)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" \
            "$mock_uutils_old" --hashes-only --toolchain-envelope "$impl_envelope_file"

    local mock_unknown_impl
    mock_unknown_impl="$(make_sha256sum_mock_env "unknown_impl" "sha256sum (acme-hash) 9.4")"
    assert_toolchain_drift \
        "rejeita sha256sum de implementação desconhecida (acme-hash 9.4)" \
        env -i PATH="$PATH" T0_DIR="$fix_dir" \
            "$mock_unknown_impl" --hashes-only --toolchain-envelope "$impl_envelope_file"
}

test_verify_t0_reproduces_identical_digest_in_clean_env
test_verify_t0_rejects_toolchain_envelope_drift_fail_closed

echo ""
echo "Resumo dos testes T0HermeticEnvSpec / T0ToolchainEnvelope: ${PASS_COUNT} aprovados, ${FAIL_COUNT} falharam."
if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
fi
