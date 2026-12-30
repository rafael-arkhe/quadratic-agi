#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Contrato T0HermeticEnvSpec (Interface / Especificação Canônica de Ambiente)
# ==============================================================================
# Define o contrato obrigatório de re-execução auto-hermética via `env -i` em
# verify_t0.sh e o schema canônico do relatório opcional de ambiente:
#
#   Contrato: "T0HermeticEnvSpec"
#   Especificação canônica: "arkhe-t0-hermetic-env-v1"
#   Schema do relatório (--emit-env-report <path>): "arkhe-t0-env-report-v1"
#   Variáveis fixas canônicas no subambiente:
#     - PATH                     : "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#     - LC_ALL                   : "C.UTF-8"
#     - LANG                     : "C.UTF-8"
#     - TZ                       : "UTC"
#     - GIT_CONFIG_NOSYSTEM      : "1"
#     - GIT_CONFIG_GLOBAL        : "/dev/null"
#     - ARKHE_T0_HERMETIC_ACTIVE : "1" (sentinela interno verificado contra allowlist)
#   Allowlist estrita de variáveis propagadas do processo pai (somente se definidas):
#     - T0_DIR
#     - MANIFEST_FILE
#     - ARKHE_REPO_MAP
#     - ARKHE_SUPERSEDED_BY
#     - ARKHE_REQUIRE_PREREG
#     - ARKHE_PREREG_MANIFEST
#     - ARKHE_PREREG_DIGEST
#     - ARKHE_PREREG_ALLOWED_SIGNERS
#     - ARKHE_COSIGN_BIN
#     - ARKHE_STRICT_ENV
#     - ARKHE_TOOLCHAIN_ENVELOPE
#
#   Schema JSON do relatório (--emit-env-report <path>):
#     - schema_version           : "arkhe-t0-env-report-v1"
#     - contract                 : "T0HermeticEnvSpec"
#     - hermetic_reexec_active   : boolean == true
#     - canonical_path           : string == T0_HERMETIC_CANONICAL_PATH
#     - allowlist                : array ordenado de nomes permitidos
#     - sanitized_env            : objeto ordenado com o subambiente efetivo
#                                  (excluindo transitórios do shell: PWD, OLDPWD, SHLVL, _)
#     - unexpected_env_keys      : array ordenado (deve ser [] em execução válida)
#     - canonical_env_sha256     : SHA-256 hex minúsculo (64 chars) do JSON
#                                  canônico compacto de sanitized_env
#     - toolchain_versions       : objeto ordenado com versões efetivas (jq, python3, git, cosign)
#     - toolchain_envelope_sha256: SHA-256 hex minúsculo (64 chars) do manifesto de envelope
#
#   Códigos de saída fail-closed (T0HermeticEnvSpec / T0ToolchainEnvelope):
#     14 = T0_HERMETIC_EXIT_ENV_VIOLATION    (violação de isolamento ou falha ao emitir relatório)
#     20 = T0_HERMETIC_EXIT_ENV_CONTAMINATED (variável contaminante ou fora da allowlist com --strict-env)
#     21 = T0_HERMETIC_EXIT_TMPDIR_UNISOLATED (TMPDIR compartilhado, inseguro ou falha ao isolar temporários)
#     22 = T0_TOOLCHAIN_EXIT_DRIFT           (TOOLCHAIN_ENVELOPE_DRIFT: ferramenta ausente ou fora do envelope)
# ==============================================================================
readonly T0_HERMETIC_CONTRACT_NAME="T0HermeticEnvSpec"
readonly T0_HERMETIC_SPEC_VERSION="arkhe-t0-hermetic-env-v1"
readonly T0_HERMETIC_ENV_REPORT_SCHEMA="arkhe-t0-env-report-v1"
readonly T0_HERMETIC_CANONICAL_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
readonly T0_HERMETIC_CANONICAL_LC_ALL="C.UTF-8"
readonly T0_HERMETIC_CANONICAL_LANG="C.UTF-8"
readonly T0_HERMETIC_CANONICAL_TZ="UTC"
readonly T0_HERMETIC_GIT_CONFIG_NOSYSTEM="1"
readonly T0_HERMETIC_GIT_CONFIG_GLOBAL="/dev/null"
readonly T0_HERMETIC_SENTINEL_VAR="ARKHE_T0_HERMETIC_ACTIVE"
readonly -a T0_HERMETIC_ALLOWED_ENV_VARS=(
    "T0_DIR"
    "MANIFEST_FILE"
    "ARKHE_REPO_MAP"
    "ARKHE_SUPERSEDED_BY"
    "ARKHE_REQUIRE_PREREG"
    "ARKHE_PREREG_MANIFEST"
    "ARKHE_PREREG_DIGEST"
    "ARKHE_PREREG_ALLOWED_SIGNERS"
    "ARKHE_COSIGN_BIN"
    "ARKHE_STRICT_ENV"
    "ARKHE_TOOLCHAIN_ENVELOPE"
)
readonly T0_HERMETIC_EXIT_ENV_VIOLATION=14
readonly T0_HERMETIC_EXIT_ENV_CONTAMINATED=20
readonly T0_HERMETIC_EXIT_TMPDIR_UNISOLATED=21
readonly T0_TOOLCHAIN_CONTRACT_NAME="T0ToolchainEnvelope"
readonly T0_TOOLCHAIN_ENVELOPE_SCHEMA="arkhe-t0-toolchain-envelope-v1"
readonly T0_TOOLCHAIN_ERROR_CODE="TOOLCHAIN_ENVELOPE_DRIFT"
readonly T0_TOOLCHAIN_EXIT_DRIFT=22

t0_hermetic_env_contract() {
    local allowlist_csv
    allowlist_csv="$(IFS=','; printf '%s' "${T0_HERMETIC_ALLOWED_ENV_VARS[*]}")"
    cat <<EOF
Contrato: ${T0_HERMETIC_CONTRACT_NAME}
Versão: ${T0_HERMETIC_SPEC_VERSION}
Schema: ${T0_HERMETIC_ENV_REPORT_SCHEMA}
PATH canônico: ${T0_HERMETIC_CANONICAL_PATH}
Ambiente canônico: LC_ALL=${T0_HERMETIC_CANONICAL_LC_ALL}, LANG=${T0_HERMETIC_CANONICAL_LANG}, TZ=${T0_HERMETIC_CANONICAL_TZ}, GIT_CONFIG_NOSYSTEM=${T0_HERMETIC_GIT_CONFIG_NOSYSTEM}, GIT_CONFIG_GLOBAL=${T0_HERMETIC_GIT_CONFIG_GLOBAL}
Allowlist: ${allowlist_csv}
Códigos fail-closed: ${T0_HERMETIC_EXIT_ENV_VIOLATION}=ENV_VIOLATION, ${T0_HERMETIC_EXIT_ENV_CONTAMINATED}=ENV_CONTAMINATED, ${T0_HERMETIC_EXIT_TMPDIR_UNISOLATED}=TMPDIR_UNISOLATED, ${T0_TOOLCHAIN_EXIT_DRIFT}=${T0_TOOLCHAIN_ERROR_CODE}
EOF
}

t0_print_toolchain_envelope() {
    local envelope_path="${TOOLCHAIN_ENVELOPE_FILE:-}"
    if [ -z "$envelope_path" ]; then
        local script_dir
        script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
        envelope_path="${script_dir}/toolchain-envelope.json"
    fi
    if [ ! -f "$envelope_path" ] || [ ! -s "$envelope_path" ]; then
        echo "❌ [${T0_TOOLCHAIN_CONTRACT_NAME}] Manifesto de envelope ausente ou vazio (${T0_TOOLCHAIN_ERROR_CODE}): '${envelope_path}'." >&2
        exit "$T0_TOOLCHAIN_EXIT_DRIFT"
    fi
    cat "$envelope_path"
}

t0_resolve_env_bin() {
    if command -v env >/dev/null 2>&1; then
        command -v env
    elif [ -x /usr/bin/env ]; then
        printf '%s\n' "/usr/bin/env"
    elif [ -x /bin/env ]; then
        printf '%s\n' "/bin/env"
    else
        echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Utilitário 'env' não encontrado para re-execução auto-hermética." >&2
        exit "$T0_HERMETIC_EXIT_ENV_VIOLATION"
    fi
}

t0_hermetic_is_isolated_tmpdir() {
    local dir="$1"
    if [ -z "$dir" ] || [ -L "$dir" ] || [ ! -d "$dir" ] || [ ! -w "$dir" ] || [ ! -O "$dir" ]; then
        return 1
    fi
    local normalized="${dir%/}"
    if [ -z "$normalized" ] || [ "$normalized" = "/tmp" ] || [ "$normalized" = "/var/tmp" ]; then
        return 1
    fi
    local perms
    perms="$(stat -c '%a' "$dir" 2>/dev/null || stat -f '%Lp' "$dir" 2>/dev/null || true)"
    if [ "$perms" != "700" ]; then
        return 1
    fi
    return 0
}

t0_hermetic_is_allowlisted_var() {
    local candidate="$1"
    local allowed_var
    for allowed_var in "${T0_HERMETIC_ALLOWED_ENV_VARS[@]}"; do
        if [ "$candidate" = "$allowed_var" ]; then
            return 0
        fi
    done
    return 1
}

t0_validate_strict_env_before_reexec() {
    local env_bin="$1"
    local entry name
    while IFS= read -r -d '' entry; do
        name="${entry%%=*}"
        [ -z "$name" ] && continue
        case "$name" in
            PATH|PWD|OLDPWD|SHLVL|_|"${T0_HERMETIC_SENTINEL_VAR}")
                ;;
            TMPDIR)
                if ! t0_hermetic_is_isolated_tmpdir "${TMPDIR:-}"; then
                    echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] TMPDIR não isolado rejeitado em modo --strict-env (TMPDIR_UNISOLATED): '${TMPDIR:-}'." >&2
                    exit "$T0_HERMETIC_EXIT_TMPDIR_UNISOLATED"
                fi
                ;;
            LC_ALL)
                if [ "${LC_ALL:-}" != "$T0_HERMETIC_CANONICAL_LC_ALL" ] && [ "${LC_ALL:-}" != "C" ]; then
                    echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Variável contaminante rejeitada em modo --strict-env (ENV_CONTAMINATED): LC_ALL='${LC_ALL:-}' (esperado '${T0_HERMETIC_CANONICAL_LC_ALL}')." >&2
                    exit "$T0_HERMETIC_EXIT_ENV_CONTAMINATED"
                fi
                ;;
            LANG)
                if [ "${LANG:-}" != "$T0_HERMETIC_CANONICAL_LANG" ] && [ "${LANG:-}" != "C" ]; then
                    echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Variável contaminante rejeitada em modo --strict-env (ENV_CONTAMINATED): LANG='${LANG:-}' (esperado '${T0_HERMETIC_CANONICAL_LANG}')." >&2
                    exit "$T0_HERMETIC_EXIT_ENV_CONTAMINATED"
                fi
                ;;
            TZ)
                if [ "${TZ:-}" != "$T0_HERMETIC_CANONICAL_TZ" ]; then
                    echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Variável contaminante rejeitada em modo --strict-env (ENV_CONTAMINATED): TZ='${TZ:-}' (esperado '${T0_HERMETIC_CANONICAL_TZ}')." >&2
                    exit "$T0_HERMETIC_EXIT_ENV_CONTAMINATED"
                fi
                ;;
            GIT_CONFIG_NOSYSTEM)
                if [ "${GIT_CONFIG_NOSYSTEM:-}" != "$T0_HERMETIC_GIT_CONFIG_NOSYSTEM" ]; then
                    echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Variável contaminante rejeitada em modo --strict-env (ENV_CONTAMINATED): GIT_CONFIG_NOSYSTEM='${GIT_CONFIG_NOSYSTEM:-}' (esperado '${T0_HERMETIC_GIT_CONFIG_NOSYSTEM}')." >&2
                    exit "$T0_HERMETIC_EXIT_ENV_CONTAMINATED"
                fi
                ;;
            GIT_CONFIG_GLOBAL)
                if [ "${GIT_CONFIG_GLOBAL:-}" != "$T0_HERMETIC_GIT_CONFIG_GLOBAL" ]; then
                    echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Variável contaminante rejeitada em modo --strict-env (ENV_CONTAMINATED): GIT_CONFIG_GLOBAL='${GIT_CONFIG_GLOBAL:-}' (esperado '${T0_HERMETIC_GIT_CONFIG_GLOBAL}')." >&2
                    exit "$T0_HERMETIC_EXIT_ENV_CONTAMINATED"
                fi
                ;;
            *)
                if ! t0_hermetic_is_allowlisted_var "$name"; then
                    echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Variável fora da allowlist rejeitada em modo --strict-env (ENV_CONTAMINATED): ${name}." >&2
                    exit "$T0_HERMETIC_EXIT_ENV_CONTAMINATED"
                fi
                ;;
        esac
    done < <("$env_bin" -0)
}

t0_env_is_hermetic() {
    local env_bin="$1"
    [ "${ARKHE_T0_HERMETIC_ACTIVE:-}" = "1" ] || return 1
    [ "${PATH:-}" = "$T0_HERMETIC_CANONICAL_PATH" ] || return 1
    [ "${LC_ALL:-}" = "$T0_HERMETIC_CANONICAL_LC_ALL" ] || return 1
    [ "${LANG:-}" = "$T0_HERMETIC_CANONICAL_LANG" ] || return 1
    [ "${TZ:-}" = "$T0_HERMETIC_CANONICAL_TZ" ] || return 1
    [ "${GIT_CONFIG_NOSYSTEM:-}" = "$T0_HERMETIC_GIT_CONFIG_NOSYSTEM" ] || return 1
    [ "${GIT_CONFIG_GLOBAL:-}" = "$T0_HERMETIC_GIT_CONFIG_GLOBAL" ] || return 1

    local entry name
    while IFS= read -r -d '' entry; do
        name="${entry%%=*}"
        [ -z "$name" ] && continue
        case "$name" in
            PATH|LC_ALL|LANG|TZ|GIT_CONFIG_NOSYSTEM|GIT_CONFIG_GLOBAL|PWD|SHLVL|_|"${T0_HERMETIC_SENTINEL_VAR}")
                continue
                ;;
        esac
        if ! t0_hermetic_is_allowlisted_var "$name"; then
            return 1
        fi
    done < <("$env_bin" -0)
    return 0
}

t0_hermetic_reexec_if_needed() {
    local env_bin
    env_bin="$(t0_resolve_env_bin)"
    if t0_env_is_hermetic "$env_bin"; then
        return 0
    fi

    local strict_requested=0
    case "${ARKHE_STRICT_ENV:-0}" in
        1|true|TRUE)
            strict_requested=1
            ;;
        0|false|FALSE|"")
            ;;
        *)
            echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Valor inválido para ARKHE_STRICT_ENV: '${ARKHE_STRICT_ENV}' (esperado 0 ou 1)." >&2
            exit "$T0_HERMETIC_EXIT_ENV_CONTAMINATED"
            ;;
    esac
    local arg
    for arg in "$@"; do
        if [ "$arg" = "--strict-env" ]; then
            strict_requested=1
            break
        fi
    done
    if [ "$strict_requested" -eq 1 ]; then
        t0_validate_strict_env_before_reexec "$env_bin"
    fi

    local -a env_args=(
        "-i"
        "PATH=${T0_HERMETIC_CANONICAL_PATH}"
        "LC_ALL=${T0_HERMETIC_CANONICAL_LC_ALL}"
        "LANG=${T0_HERMETIC_CANONICAL_LANG}"
        "TZ=${T0_HERMETIC_CANONICAL_TZ}"
        "GIT_CONFIG_NOSYSTEM=${T0_HERMETIC_GIT_CONFIG_NOSYSTEM}"
        "GIT_CONFIG_GLOBAL=${T0_HERMETIC_GIT_CONFIG_GLOBAL}"
        "${T0_HERMETIC_SENTINEL_VAR}=1"
    )
    local allowed_var
    for allowed_var in "${T0_HERMETIC_ALLOWED_ENV_VARS[@]}"; do
        if [[ -n "${!allowed_var+x}" ]]; then
            env_args+=("${allowed_var}=${!allowed_var}")
        fi
    done

    exec "$env_bin" "${env_args[@]}" bash "${BASH_SOURCE[0]}" "$@"
}

# Re-execução auto-hermética obrigatória antes de qualquer leitura de ambiente ou argumentos.
t0_hermetic_reexec_if_needed "$@"

# ==============================================================================
# Contrato T0PreregCheck (Interface / Especificação Canônica Fail-Closed)
# ==============================================================================
# Define o contrato obrigatório para validação de manifestos pré-registrados
# antes da execução de experimentos verificados por verify_t0.sh:
#
#   Schema canônico esperado: "arkhe-t0-prereg-v1"
#   Campos obrigatórios do manifesto pré-registrado (JSON):
#     - schema_version           : string == "arkhe-t0-prereg-v1"
#     - experiment_id            : string não vazia (^[A-Za-z0-9._:-]+$)
#     - locked                   : boolean == true
#     - locked_before_execution  : boolean == true
#     - locked_at                : timestamp ISO-8601 UTC (YYYY-MM-DDTHH:MM:SSZ)
#     - execution_started_at     : (opcional) timestamp ISO-8601 UTC >= locked_at
#     - protocol                 : objeto com:
#         * hypothesis           : string não vazia
#         * metrics              : array não vazio de strings não vazias
#         * seeds                : array não vazio de inteiros
#         * falsifiers           : array não vazio de strings não vazias
#     - canonical_sha256         : SHA-256 hex minúsculo (64 chars) do payload
#                                  canônico `jq -cS 'del(.canonical_sha256, .signature)'`
#     - signature                : objeto com:
#         * scheme               : "ssh-ed25519"
#         * signer               : string não vazia (identidade em allowed_signers)
#         * signature_file       : caminho relativo seguro para o arquivo .sig
#         * allowed_signers      : caminho relativo seguro para allowed_signers
#
#   Assinatura criptográfica esperada:
#     ssh-keygen -Y verify -f <allowed_signers> -I <signer> \
#       -n "arkhe-t0-prereg" -s <signature_file> < <payload_canônico>
#
#   Códigos de saída fail-closed (T0PreregCheck):
#     10 = T0_PREREG_EXIT_MISSING           (manifesto pré-registrado ausente)
#     11 = T0_PREREG_EXIT_INVALID_SCHEMA    (JSON/schema inválido, não travado ou pós-hoc)
#     12 = T0_PREREG_EXIT_DIGEST_MISMATCH   (divergência no SHA-256 canônico ou esperado)
#     13 = T0_PREREG_EXIT_SIGNATURE_INVALID (assinatura ausente, inválida ou chave não autorizada)
# ==============================================================================
readonly T0_PREREG_CONTRACT_NAME="T0PreregCheck"
readonly T0_PREREG_SCHEMA_VERSION="arkhe-t0-prereg-v1"
readonly T0_PREREG_SIG_SCHEME="ssh-ed25519"
readonly T0_PREREG_SIG_NAMESPACE="arkhe-t0-prereg"
readonly T0_PREREG_EXIT_MISSING=10
readonly T0_PREREG_EXIT_INVALID_SCHEMA=11
readonly T0_PREREG_EXIT_DIGEST_MISMATCH=12
readonly T0_PREREG_EXIT_SIGNATURE_INVALID=13

t0_prereg_check_contract() {
    cat <<EOF
Contrato: ${T0_PREREG_CONTRACT_NAME}
Schema: ${T0_PREREG_SCHEMA_VERSION}
Assinatura: ${T0_PREREG_SIG_SCHEME} (namespace=${T0_PREREG_SIG_NAMESPACE})
Códigos fail-closed: missing=${T0_PREREG_EXIT_MISSING}, schema=${T0_PREREG_EXIT_INVALID_SCHEMA}, digest=${T0_PREREG_EXIT_DIGEST_MISMATCH}, signature=${T0_PREREG_EXIT_SIGNATURE_INVALID}
EOF
}

HASHES_ONLY=0
STRICT_ENV=0
EMIT_ENV_REPORT=""
WORK_DIR=""
T0_HERMETIC_TMPDIR=""
T0_VERIFIED_PREREG_SHA256=""
declare -a T0_VERIFIED_ARTIFACT_RECORDS=()
REQUIRE_PREREG=0
PREREG_MANIFEST=""
PREREG_EXPECTED_DIGEST=""
PREREG_ALLOWED_SIGNERS_OVERRIDE=""
COSIGN_BIN_OVERRIDE=""
TOOLCHAIN_ENVELOPE_FILE=""
T0_TOOLCHAIN_VERSIONS_JSON="{}"
T0_TOOLCHAIN_ENVELOPE_SHA256=""
declare -A REPO_MAP=()
declare -a SUPERSEDED_BY_MANIFESTS=()

usage() {
    cat <<'EOF'
Uso: verify_t0.sh [--manifest <arquivo>] [--repo-map <nome>=<dir>]... [--superseded-by <manifesto>]... [--require-prereg] [--prereg <arquivo>] [--prereg-digest <sha256>] [--prereg-allowed-signers <arquivo>] [--emit-env-report <arquivo>] [--toolchain-envelope <arquivo>] [--strict-env] [--hashes-only] [--print-prereg-contract] [--print-hermetic-env-contract|--print-hermetic-contract] [--print-toolchain-envelope] [-h|--help]

Verifica um manifesto selado Arkhe (padrão: T0.json; sobrescreva via --manifest ou MANIFEST_FILE):
  1. Valida o schema JSON do manifesto, artefatos não vazios, >= 1 entrada normative: true
     e cobertura completa de scope.normative em artifacts[].
  2. Executa o portão fail-closed T0PreregCheck quando --require-prereg/--prereg é informado
     ou quando o manifesto declara metadados de experimento/pré-registro (exige manifesto
     pré-registrado assinado e travado antes da execução; --hashes-only nunca pula este portão).
  3. Se --superseded-by (ou ARKHE_SUPERSEDED_BY) for fornecido, verifica recursivamente cada
     manifesto sucessor (fail-closed) e redireciona a checagem SHA-256 dos artefatos substituídos
     para o blob histórico em signatures.git_commit do manifesto predecessor.
  4. Verifica os digests SHA-256 de todos os artefatos listados (incluindo referências
     cross-repo <repo>:<caminho> via --repo-map ou ARKHE_REPO_MAP).
  5. Salvo quando --hashes-only for passado, verifica signatures.sigstore_bundle com
     cosign verify-blob e signatures.git_commit com git verify-commit.

Opções:
  --manifest <arquivo>                 Nome do manifesto dentro de T0_DIR (padrão: T0.json).
  --repo-map <nome>=<dir>              Mapeia prefixo de repositório externo (<nome>:<caminho>) para diretório local.
  --superseded-by <manifesto>          Caminho para manifesto sucessor assinado com supersedes_artifacts.
  --require-prereg                     Exige validação fail-closed T0PreregCheck (falha se pré-registro ausente).
  --prereg <arquivo>                   Caminho para o manifesto pré-registrado (arkhe-t0-prereg-v1).
  --prereg-digest <sha256>             Digest SHA-256 canônico travado esperado para o pré-registro.
  --prereg-allowed-signers <arquivo>   Arquivo allowed_signers confiável para verificar a assinatura do pré-registro.
  --emit-env-report <arquivo>          Emite relatório JSON canônico (arkhe-t0-env-report-v1) com digest SHA-256 do ambiente sanitizado e versões da toolchain.
  --toolchain-envelope <arquivo>       Caminho para o manifesto de envelope operacional (arkhe-t0-toolchain-envelope-v1).
  --strict-env                         Falha em modo fail-closed (20=ENV_CONTAMINATED, 21=TMPDIR_UNISOLATED)
                                       diante de variáveis de ambiente contaminantes ou TMPDIR não isolado.
  --hashes-only                        Verifica schema e hashes SHA-256 dos artefatos T0–T4 (pula Cosign/Git com aviso;
                                       NÃO pula T0PreregCheck quando pré-registro é exigido).
  --print-prereg-contract              Exibe o contrato T0PreregCheck e sai com código 0.
  --print-hermetic-env-contract        Exibe o contrato T0HermeticEnvSpec e sai com código 0 (alias: --print-hermetic-contract).
  --print-toolchain-envelope           Exibe o manifesto declarativo T0ToolchainEnvelope (arkhe-t0-toolchain-envelope-v1) e sai com código 0.
  -h, --help                           Exibe esta mensagem de ajuda e sai.

Variáveis de ambiente (allowlist estrita preservada na re-execução env -i):
  T0_DIR                               Diretório de trabalho contendo o manifesto alvo.
  MANIFEST_FILE                        Nome do manifesto dentro de T0_DIR (padrão: T0.json).
  ARKHE_REPO_MAP                       Mapeamentos cross-repo separados por vírgula (<nome>=<dir>,...).
  ARKHE_SUPERSEDED_BY                  Caminhos para manifestos sucessores separados por vírgula.
  ARKHE_REQUIRE_PREREG                 Define 1 para exigir T0PreregCheck em modo fail-closed.
  ARKHE_PREREG_MANIFEST                Caminho para o manifesto pré-registrado.
  ARKHE_PREREG_DIGEST                  Digest SHA-256 canônico travado esperado.
  ARKHE_PREREG_ALLOWED_SIGNERS         Arquivo allowed_signers confiável para T0PreregCheck.
  ARKHE_COSIGN_BIN                     Caminho explícito para o binário cosign (opcional).
  ARKHE_STRICT_ENV                     Define 1 para exigir T0HermeticEnvSpec em modo fail-closed.
  ARKHE_TOOLCHAIN_ENVELOPE             Caminho explícito para o manifesto T0ToolchainEnvelope (opcional).
EOF
}

canonical_path() {
    local p="$1"
    if command -v realpath >/dev/null 2>&1; then
        realpath -m -- "$p"
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$p"
    else
        echo "❌ Neither realpath nor python3 is available to canonicalize paths." >&2
        exit 1
    fi
}

register_repo_map() {
    local spec="$1"
    if [[ "$spec" != *=* ]]; then
        echo "❌ Invalid repo mapping '$spec': expected <name>=<dir>." >&2
        exit 1
    fi
    local repo_name="${spec%%=*}"
    local repo_dir="${spec#*=}"
    if [[ ! "$repo_name" =~ ^[A-Za-z0-9._-]+$ ]]; then
        echo "❌ Invalid repo name '$repo_name' in mapping '$spec'." >&2
        exit 1
    fi
    if [ -z "$repo_dir" ]; then
        echo "❌ Empty directory path for repo '$repo_name' in mapping '$spec'." >&2
        exit 1
    fi
    if [ ! -d "$repo_dir" ]; then
        echo "❌ Mapped directory for repo '$repo_name' does not exist: $repo_dir" >&2
        exit 1
    fi
    local abs_dir
    abs_dir="$(cd "$repo_dir" && pwd -P)"
    REPO_MAP["$repo_name"]="$abs_dir"
}

t0_load_sanitized_env() {
    MANIFEST_FILE="${MANIFEST_FILE:-T0.json}"
    WORK_DIR="${T0_DIR:-}"
    PREREG_MANIFEST="${ARKHE_PREREG_MANIFEST:-}"
    PREREG_EXPECTED_DIGEST="${ARKHE_PREREG_DIGEST:-}"
    PREREG_ALLOWED_SIGNERS_OVERRIDE="${ARKHE_PREREG_ALLOWED_SIGNERS:-}"
    COSIGN_BIN_OVERRIDE="${ARKHE_COSIGN_BIN:-}"
    TOOLCHAIN_ENVELOPE_FILE="${ARKHE_TOOLCHAIN_ENVELOPE:-}"

    case "${ARKHE_REQUIRE_PREREG:-0}" in
        1|true|TRUE)
            REQUIRE_PREREG=1
            ;;
        0|false|FALSE|"")
            ;;
        *)
            echo "❌ [T0PreregCheck] Valor inválido para ARKHE_REQUIRE_PREREG: '${ARKHE_REQUIRE_PREREG}' (esperado 0 ou 1)." >&2
            exit "$T0_PREREG_EXIT_INVALID_SCHEMA"
            ;;
    esac

    case "${ARKHE_STRICT_ENV:-0}" in
        1|true|TRUE)
            STRICT_ENV=1
            ;;
        0|false|FALSE|"")
            ;;
        *)
            echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Valor inválido para ARKHE_STRICT_ENV: '${ARKHE_STRICT_ENV}' (esperado 0 ou 1)." >&2
            exit "$T0_HERMETIC_EXIT_ENV_CONTAMINATED"
            ;;
    esac

    if [ -n "$PREREG_MANIFEST" ] || [ -n "$PREREG_EXPECTED_DIGEST" ] || [ -n "$PREREG_ALLOWED_SIGNERS_OVERRIDE" ]; then
        REQUIRE_PREREG=1
    fi

    if [ -n "${ARKHE_REPO_MAP:-}" ]; then
        local -a _env_repo_maps=()
        local _entry
        IFS=',' read -r -a _env_repo_maps <<< "$ARKHE_REPO_MAP"
        for _entry in "${_env_repo_maps[@]}"; do
            if [ -n "$_entry" ]; then
                register_repo_map "$_entry"
            fi
        done
    fi

    if [ -n "${ARKHE_SUPERSEDED_BY:-}" ]; then
        local -a _env_superseded_by=()
        local _entry
        IFS=',' read -r -a _env_superseded_by <<< "$ARKHE_SUPERSEDED_BY"
        for _entry in "${_env_superseded_by[@]}"; do
            if [ -n "$_entry" ]; then
                SUPERSEDED_BY_MANIFESTS+=("$_entry")
            fi
        done
    fi
}

t0_load_sanitized_env

while [ "$#" -gt 0 ]; do
    case "$1" in
        --manifest)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ --manifest requires a non-empty filename argument." >&2
                usage >&2
                exit 1
            fi
            MANIFEST_FILE="$2"
            shift 2
            ;;
        --manifest=*)
            MANIFEST_FILE="${1#*=}"
            if [ -z "$MANIFEST_FILE" ]; then
                echo "❌ --manifest requires a non-empty filename argument." >&2
                usage >&2
                exit 1
            fi
            shift
            ;;
        --repo-map)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ --repo-map requires a <name>=<dir> argument." >&2
                usage >&2
                exit 1
            fi
            register_repo_map "$2"
            shift 2
            ;;
        --repo-map=*)
            _repo_map_arg="${1#*=}"
            if [ -z "$_repo_map_arg" ]; then
                echo "❌ --repo-map requires a <name>=<dir> argument." >&2
                usage >&2
                exit 1
            fi
            register_repo_map "$_repo_map_arg"
            unset _repo_map_arg
            shift
            ;;
        --superseded-by)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ --superseded-by requires a non-empty manifest path argument." >&2
                usage >&2
                exit 1
            fi
            SUPERSEDED_BY_MANIFESTS+=("$2")
            shift 2
            ;;
        --superseded-by=*)
            _sup_arg="${1#*=}"
            if [ -z "$_sup_arg" ]; then
                echo "❌ --superseded-by requires a non-empty manifest path argument." >&2
                usage >&2
                exit 1
            fi
            SUPERSEDED_BY_MANIFESTS+=("$_sup_arg")
            unset _sup_arg
            shift
            ;;
        --require-prereg)
            REQUIRE_PREREG=1
            shift
            ;;
        --prereg)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ [T0PreregCheck] --prereg exige um caminho de arquivo não vazio." >&2
                usage >&2
                exit "$T0_PREREG_EXIT_MISSING"
            fi
            PREREG_MANIFEST="$2"
            REQUIRE_PREREG=1
            shift 2
            ;;
        --prereg=*)
            PREREG_MANIFEST="${1#*=}"
            if [ -z "$PREREG_MANIFEST" ]; then
                echo "❌ [T0PreregCheck] --prereg exige um caminho de arquivo não vazio." >&2
                usage >&2
                exit "$T0_PREREG_EXIT_MISSING"
            fi
            REQUIRE_PREREG=1
            shift
            ;;
        --prereg-digest)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ [T0PreregCheck] --prereg-digest exige um SHA-256 hex de 64 caracteres." >&2
                usage >&2
                exit "$T0_PREREG_EXIT_DIGEST_MISMATCH"
            fi
            PREREG_EXPECTED_DIGEST="$2"
            REQUIRE_PREREG=1
            shift 2
            ;;
        --prereg-digest=*)
            PREREG_EXPECTED_DIGEST="${1#*=}"
            if [ -z "$PREREG_EXPECTED_DIGEST" ]; then
                echo "❌ [T0PreregCheck] --prereg-digest exige um SHA-256 hex de 64 caracteres." >&2
                usage >&2
                exit "$T0_PREREG_EXIT_DIGEST_MISMATCH"
            fi
            REQUIRE_PREREG=1
            shift
            ;;
        --prereg-allowed-signers)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ [T0PreregCheck] --prereg-allowed-signers exige um caminho de arquivo não vazio." >&2
                usage >&2
                exit "$T0_PREREG_EXIT_SIGNATURE_INVALID"
            fi
            PREREG_ALLOWED_SIGNERS_OVERRIDE="$2"
            REQUIRE_PREREG=1
            shift 2
            ;;
        --prereg-allowed-signers=*)
            PREREG_ALLOWED_SIGNERS_OVERRIDE="${1#*=}"
            if [ -z "$PREREG_ALLOWED_SIGNERS_OVERRIDE" ]; then
                echo "❌ [T0PreregCheck] --prereg-allowed-signers exige um caminho de arquivo não vazio." >&2
                usage >&2
                exit "$T0_PREREG_EXIT_SIGNATURE_INVALID"
            fi
            REQUIRE_PREREG=1
            shift
            ;;
        --emit-env-report)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ [T0HermeticEnvSpec] --emit-env-report exige um caminho de arquivo não vazio." >&2
                usage >&2
                exit "$T0_HERMETIC_EXIT_ENV_VIOLATION"
            fi
            EMIT_ENV_REPORT="$2"
            shift 2
            ;;
        --emit-env-report=*)
            EMIT_ENV_REPORT="${1#*=}"
            if [ -z "$EMIT_ENV_REPORT" ]; then
                echo "❌ [T0HermeticEnvSpec] --emit-env-report exige um caminho de arquivo não vazio." >&2
                usage >&2
                exit "$T0_HERMETIC_EXIT_ENV_VIOLATION"
            fi
            shift
            ;;
        --toolchain-envelope)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ [${T0_TOOLCHAIN_CONTRACT_NAME}] --toolchain-envelope exige um caminho de arquivo não vazio (${T0_TOOLCHAIN_ERROR_CODE})." >&2
                usage >&2
                exit "$T0_TOOLCHAIN_EXIT_DRIFT"
            fi
            TOOLCHAIN_ENVELOPE_FILE="$2"
            shift 2
            ;;
        --toolchain-envelope=*)
            TOOLCHAIN_ENVELOPE_FILE="${1#*=}"
            if [ -z "$TOOLCHAIN_ENVELOPE_FILE" ]; then
                echo "❌ [${T0_TOOLCHAIN_CONTRACT_NAME}] --toolchain-envelope exige um caminho de arquivo não vazio (${T0_TOOLCHAIN_ERROR_CODE})." >&2
                usage >&2
                exit "$T0_TOOLCHAIN_EXIT_DRIFT"
            fi
            shift
            ;;
        --print-prereg-contract)
            t0_prereg_check_contract
            exit 0
            ;;
        --print-hermetic-env-contract|--print-hermetic-contract)
            t0_hermetic_env_contract
            exit 0
            ;;
        --print-toolchain-envelope)
            t0_print_toolchain_envelope
            exit 0
            ;;
        --strict-env)
            STRICT_ENV=1
            shift
            ;;
        --hashes-only)
            HASHES_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "❌ Argumento desconhecido ou não permitido: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

# ==============================================================================
# Inicialização Hermética de Temporários (T0HermeticEnvSpec)
# ==============================================================================
t0_hermetic_cleanup() {
    if [ -n "${T0_HERMETIC_TMPDIR:-}" ] && [ -d "$T0_HERMETIC_TMPDIR" ]; then
        rm -rf -- "$T0_HERMETIC_TMPDIR"
    fi
}

t0_hermetic_env_init() {
    # Cria TMPDIR isolado (0700) sem herdar TMPDIR externo e registra limpeza automática.
    # Mantém T0_HERMETIC_TMPDIR fora do ambiente exportado para preservar o digest canônico
    # determinístico de --emit-env-report (sanitized_env livre de caminhos temporários).
    T0_HERMETIC_TMPDIR="$(mktemp -d "/tmp/arkhe-t0-hermetic.XXXXXX" 2>/dev/null || true)"
    if [ -z "$T0_HERMETIC_TMPDIR" ] || [ ! -d "$T0_HERMETIC_TMPDIR" ]; then
        echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Falha ao criar diretório temporário isolado (TMPDIR_UNISOLATED)." >&2
        exit "$T0_HERMETIC_EXIT_TMPDIR_UNISOLATED"
    fi
    trap t0_hermetic_cleanup EXIT
    chmod 700 "$T0_HERMETIC_TMPDIR"
    if ! t0_hermetic_is_isolated_tmpdir "$T0_HERMETIC_TMPDIR"; then
        echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Diretório temporário não atende ao contrato de isolamento 0700 (TMPDIR_UNISOLATED): $T0_HERMETIC_TMPDIR" >&2
        exit "$T0_HERMETIC_EXIT_TMPDIR_UNISOLATED"
    fi
    mkdir -m 700 -p "${T0_HERMETIC_TMPDIR}/home" "${T0_HERMETIC_TMPDIR}/home/.cache" "${T0_HERMETIC_TMPDIR}/home/.sigstore/root"
}

t0_hermetic_env_init

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -n "$EMIT_ENV_REPORT" ]; then
    EMIT_ENV_REPORT="$(canonical_path "$EMIT_ENV_REPORT")"
fi
if [ -n "$TOOLCHAIN_ENVELOPE_FILE" ]; then
    TOOLCHAIN_ENVELOPE_FILE="$(canonical_path "$TOOLCHAIN_ENVELOPE_FILE")"
else
    TOOLCHAIN_ENVELOPE_FILE="${SCRIPT_DIR}/toolchain-envelope.json"
fi

# ==============================================================================
# Validação Fail-Closed do Envelope Operacional da Toolchain (T0ToolchainEnvelope)
# ==============================================================================
t0_validate_toolchain_envelope() {
    if ! command -v python3 >/dev/null 2>&1; then
        echo "❌ [${T0_TOOLCHAIN_CONTRACT_NAME}] python3 não encontrado no PATH canônico (${T0_TOOLCHAIN_ERROR_CODE})." >&2
        exit "$T0_TOOLCHAIN_EXIT_DRIFT"
    fi

    local has_superseded=0
    if [ "${#SUPERSEDED_BY_MANIFESTS[@]}" -gt 0 ]; then
        has_superseded=1
    fi

    local validation_out
    if ! validation_out="$(python3 - \
        "$TOOLCHAIN_ENVELOPE_FILE" \
        "$T0_TOOLCHAIN_ENVELOPE_SCHEMA" \
        "$T0_TOOLCHAIN_CONTRACT_NAME" \
        "$T0_TOOLCHAIN_ERROR_CODE" \
        "$HASHES_ONLY" \
        "$has_superseded" \
        "$COSIGN_BIN_OVERRIDE" \
        "$T0_HERMETIC_TMPDIR" <<'PY'
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import unicodedata


def _reject_non_finite_json_constant(token: str) -> object:
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não finita proibida pela disciplina AACA/F0.1: {token!r}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def loads_strict_json(raw_text: str) -> object:
    return json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )

(
    envelope_path,
    expected_schema,
    contract_name,
    error_code,
    hashes_only_raw,
    has_superseded_raw,
    cosign_override,
    hermetic_tmpdir,
) = sys.argv[1:9]

hashes_only = hashes_only_raw == "1"
has_superseded = has_superseded_raw == "1"

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
COSIGN_GIT_VERSION_RE = re.compile(r"GitVersion:\s*v?(\d+)\.(\d+)(?:\.(\d+))?")
GENERIC_VERSION_RE = re.compile(r"(?:^|[^0-9.])v?(\d+)\.(\d+)(?:\.(\d+))?")


def fail(reasons: list[str]) -> None:
    sys.stderr.write(
        f"❌ [{contract_name}] Desvio ou falha no envelope da toolchain ({error_code}):\n"
    )
    for reason in reasons:
        sys.stderr.write(f"   - {reason}\n")
    sys.exit(1)


def parse_semver_strict(raw: object, field_name: str) -> tuple[int, int, int] | None:
    if not isinstance(raw, str):
        return None
    match = SEMVER_RE.fullmatch(raw.strip())
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


try:
    with open(envelope_path, "rb") as fh:
        raw_bytes = fh.read()
except OSError as exc:
    fail([f"não foi possível ler o manifesto '{envelope_path}': {exc}"])

if not raw_bytes:
    fail([f"manifesto de envelope vazio: '{envelope_path}'"])

envelope_sha256 = hashlib.sha256(raw_bytes).hexdigest()

try:
    doc = loads_strict_json(raw_bytes.decode("utf-8"))
except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
    fail([f"JSON inválido em '{envelope_path}': {exc}"])

schema_errors: list[str] = []
if not isinstance(doc, dict):
    schema_errors.append("raiz do envelope deve ser um objeto JSON")
else:
    if doc.get("schema_version") != expected_schema:
        schema_errors.append(
            f"schema_version inválido: esperado '{expected_schema}', obtido {doc.get('schema_version')!r}"
        )
    if doc.get("contract") != contract_name:
        schema_errors.append(
            f"contract inválido: esperado '{contract_name}', obtido {doc.get('contract')!r}"
        )
    tools = doc.get("tools")
    if not isinstance(tools, dict) or len(tools) == 0:
        schema_errors.append("tools deve ser um objeto não vazio")
    else:
        for required_tool in ("jq", "python3", "git", "cosign"):
            if required_tool not in tools:
                schema_errors.append(f"tools.{required_tool} ausente no manifesto de envelope")
        for tool_name, spec in tools.items():
            if not isinstance(spec, dict):
                schema_errors.append(f"tools.{tool_name} deve ser um objeto JSON")
                continue
            has_impls = "implementations" in spec
            if has_impls:
                if "min_version" in spec or "max_version_exclusive" in spec:
                    schema_errors.append(
                        f"tools.{tool_name} não deve misturar implementations com min_version/max_version_exclusive no nível raiz"
                    )
                impls = spec.get("implementations")
                if not isinstance(impls, dict) or len(impls) == 0:
                    schema_errors.append(
                        f"tools.{tool_name}.implementations deve ser um objeto JSON não vazio"
                    )
                else:
                    for impl_name, impl_spec in impls.items():
                        if not isinstance(impl_name, str) or not impl_name.strip():
                            schema_errors.append(
                                f"tools.{tool_name}.implementations contém nome de implementação vazio"
                            )
                            continue
                        if not isinstance(impl_spec, dict):
                            schema_errors.append(
                                f"tools.{tool_name}.implementations.{impl_name} deve ser um objeto JSON"
                            )
                            continue
                        pattern = impl_spec.get("pattern")
                        if not isinstance(pattern, str) or len(pattern) == 0:
                            schema_errors.append(
                                f"tools.{tool_name}.implementations.{impl_name}.pattern deve ser string regex não vazia"
                            )
                        else:
                            try:
                                re.compile(pattern)
                            except re.error as exc:
                                schema_errors.append(
                                    f"tools.{tool_name}.implementations.{impl_name}.pattern regex inválida ({pattern!r}): {exc}"
                                )
                        impl_min = parse_semver_strict(
                            impl_spec.get("min_version"),
                            f"tools.{tool_name}.implementations.{impl_name}.min_version",
                        )
                        impl_max = parse_semver_strict(
                            impl_spec.get("max_version_exclusive"),
                            f"tools.{tool_name}.implementations.{impl_name}.max_version_exclusive",
                        )
                        if impl_min is None:
                            schema_errors.append(
                                f"tools.{tool_name}.implementations.{impl_name}.min_version deve ser semver X.Y.Z"
                            )
                        if impl_max is None:
                            schema_errors.append(
                                f"tools.{tool_name}.implementations.{impl_name}.max_version_exclusive deve ser semver X.Y.Z"
                            )
                        if impl_min is not None and impl_max is not None and not (impl_min < impl_max):
                            schema_errors.append(
                                f"tools.{tool_name}.implementations.{impl_name}: min_version ({impl_spec.get('min_version')}) deve ser < max_version_exclusive ({impl_spec.get('max_version_exclusive')})"
                            )
            else:
                min_v = parse_semver_strict(spec.get("min_version"), f"tools.{tool_name}.min_version")
                max_v = parse_semver_strict(
                    spec.get("max_version_exclusive"), f"tools.{tool_name}.max_version_exclusive"
                )
                if min_v is None:
                    schema_errors.append(f"tools.{tool_name}.min_version deve ser semver X.Y.Z")
                if max_v is None:
                    schema_errors.append(
                        f"tools.{tool_name}.max_version_exclusive deve ser semver X.Y.Z"
                    )
                if min_v is not None and max_v is not None and not (min_v < max_v):
                    schema_errors.append(
                        f"tools.{tool_name}: min_version ({spec.get('min_version')}) deve ser < max_version_exclusive ({spec.get('max_version_exclusive')})"
                    )
            v_args = spec.get("version_args")
            if not isinstance(v_args, list) or len(v_args) == 0 or not all(
                isinstance(a, str) and len(a) > 0 for a in v_args
            ):
                schema_errors.append(
                    f"tools.{tool_name}.version_args deve ser lista não vazia de strings"
                )

if schema_errors:
    fail(schema_errors)


def resolve_tool_bin(tool_name: str) -> tuple[str | None, str | None]:
    if tool_name == "cosign":
        if cosign_override:
            if os.path.isfile(cosign_override) and os.access(cosign_override, os.X_OK):
                return cosign_override, None
            return None, f"ARKHE_COSIGN_BIN não é executável: '{cosign_override}'"
        found = shutil.which("cosign")
        if found:
            return found, None
        candidates = sorted(glob.glob("/opt/hostedtoolcache/cosign/*/*/cosign")) + [
            "/home/runner/.cosign/cosign"
        ]
        for cand in candidates:
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand, None
        return None, None
    return shutil.which(tool_name), None


def is_tool_required(spec: dict) -> bool:
    if spec.get("required") is True:
        return True
    req_when = spec.get("required_when", "")
    if req_when == "always":
        return True
    if req_when == "signatures":
        return (not hashes_only) or bool(cosign_override)
    if req_when == "signatures_or_superseded":
        return (not hashes_only) or has_superseded
    return False


def extract_version(tool_name: str, text: str) -> tuple[int, int, int] | None:
    if tool_name == "cosign":
        match = COSIGN_GIT_VERSION_RE.search(text)
        if match is not None:
            return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))
    match = GENERIC_VERSION_RE.search(text)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


violations: list[str] = []
detected_versions: dict[str, str | None] = {}

for tool_name in sorted(doc["tools"].keys()):
    spec = doc["tools"][tool_name]
    impls = spec.get("implementations")
    v_args = spec["version_args"]

    bin_path, resolve_err = resolve_tool_bin(tool_name)
    if resolve_err is not None:
        violations.append(f"{tool_name}: {resolve_err}")
        continue

    if bin_path is None:
        if is_tool_required(spec):
            if impls is not None:
                impl_list = ", ".join(sorted(impls.keys()))
                violations.append(
                    f"{tool_name}: binário obrigatório ausente (implementações aceitas: {impl_list})"
                )
            else:
                violations.append(
                    f"{tool_name}: binário obrigatório ausente (faixa exigida [{spec['min_version']}, {spec['max_version_exclusive']}))"
                )
        else:
            detected_versions[tool_name] = None
            if impls is not None:
                detected_versions[f"{tool_name}_impl"] = None
        continue

    tool_env = dict(os.environ)
    if tool_name == "cosign" and hermetic_tmpdir:
        cosign_home = os.path.join(hermetic_tmpdir, "home")
        tool_env["TMPDIR"] = hermetic_tmpdir
        tool_env["HOME"] = cosign_home
        tool_env["XDG_CACHE_HOME"] = os.path.join(cosign_home, ".cache")
        tool_env["TUF_ROOT"] = os.path.join(cosign_home, ".sigstore", "root")

    try:
        proc = subprocess.run(
            [bin_path, *v_args],
            capture_output=True,
            text=True,
            timeout=15,
            env=tool_env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        violations.append(f"{tool_name}: falha ao executar '{bin_path} {' '.join(v_args)}': {exc}")
        continue

    if proc.returncode != 0:
        violations.append(
            f"{tool_name}: comando de versão falhou (exit {proc.returncode}): {proc.stderr.strip()}"
        )
        continue

    combined_output = f"{proc.stdout}\n{proc.stderr}"
    matched_impl: str | None = None
    if impls is not None:
        matched_impls = [
            impl_name
            for impl_name, impl_spec in sorted(impls.items())
            if re.search(impl_spec["pattern"], combined_output) is not None
        ]
        if len(matched_impls) == 0:
            impl_list = ", ".join(sorted(impls.keys()))
            violations.append(
                f"{tool_name}: implementação desconhecida ou não declarada em '{combined_output.strip()}' (implementações aceitas: {impl_list})"
            )
            continue
        if len(matched_impls) > 1:
            violations.append(
                f"{tool_name}: implementação ambígua em '{combined_output.strip()}' (múltiplos matches: {', '.join(matched_impls)})"
            )
            continue
        matched_impl = matched_impls[0]
        range_spec = impls[matched_impl]
    else:
        range_spec = spec

    min_raw = range_spec["min_version"]
    max_raw = range_spec["max_version_exclusive"]
    min_ver = parse_semver_strict(min_raw, "min_version")
    max_ver = parse_semver_strict(max_raw, "max_version_exclusive")

    actual_ver = extract_version(tool_name, combined_output)
    if actual_ver is None:
        tool_label = f"{tool_name} ({matched_impl})" if matched_impl else tool_name
        violations.append(
            f"{tool_label}: não foi possível extrair versão semver de '{combined_output.strip()}'"
        )
        continue

    ver_str = f"{actual_ver[0]}.{actual_ver[1]}.{actual_ver[2]}"
    if not (min_ver <= actual_ver < max_ver):
        tool_label = f"{tool_name} ({matched_impl})" if matched_impl else tool_name
        violations.append(
            f"{tool_label}: versão efetiva {ver_str} fora do envelope permitido [{min_raw}, {max_raw})"
        )
        continue

    detected_versions[tool_name] = ver_str
    if matched_impl is not None:
        detected_versions[f"{tool_name}_impl"] = matched_impl

if violations:
    fail(violations)

print(envelope_sha256)
print(json.dumps(detected_versions, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
PY
    )"; then
        exit "$T0_TOOLCHAIN_EXIT_DRIFT"
    fi

    T0_TOOLCHAIN_ENVELOPE_SHA256="$(printf '%s\n' "$validation_out" | sed -n '1p')"
    T0_TOOLCHAIN_VERSIONS_JSON="$(printf '%s\n' "$validation_out" | sed -n '2p')"
    if [[ ! "$T0_TOOLCHAIN_ENVELOPE_SHA256" =~ ^[0-9a-f]{64}$ ]] || [ -z "$T0_TOOLCHAIN_VERSIONS_JSON" ]; then
        echo "❌ [${T0_TOOLCHAIN_CONTRACT_NAME}] Saída interna inválida da validação de toolchain (${T0_TOOLCHAIN_ERROR_CODE})." >&2
        exit "$T0_TOOLCHAIN_EXIT_DRIFT"
    fi
}

t0_validate_toolchain_envelope

t0_sha256_file() {
    python3 -c '
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as fh:
    for chunk in iter(lambda: fh.read(65536), b""):
        h.update(chunk)
print(h.hexdigest())
' "$1"
}

t0_sha256_stdin() {
    python3 -c '
import hashlib, sys
h = hashlib.sha256()
stream = sys.stdin.buffer
for chunk in iter(lambda: stream.read(65536), b""):
    h.update(chunk)
print(h.hexdigest())
'
}

WORK_DIR="${WORK_DIR:-$SCRIPT_DIR}"
cd "$WORK_DIR"

t0_emit_env_report_if_requested() {
    if [ -z "$EMIT_ENV_REPORT" ]; then
        return 0
    fi

    local report_dir
    report_dir="$(dirname "$EMIT_ENV_REPORT")"
    if [ ! -d "$report_dir" ]; then
        echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] Diretório de destino inexistente para --emit-env-report: '$report_dir'." >&2
        exit "$T0_HERMETIC_EXIT_ENV_VIOLATION"
    fi

    local allowlist_csv
    allowlist_csv="$(IFS=','; echo "${T0_HERMETIC_ALLOWED_ENV_VARS[*]}")"

    if ! python3 - \
        "$EMIT_ENV_REPORT" \
        "$T0_HERMETIC_ENV_REPORT_SCHEMA" \
        "$T0_HERMETIC_CONTRACT_NAME" \
        "$T0_HERMETIC_CANONICAL_PATH" \
        "$T0_HERMETIC_CANONICAL_LC_ALL" \
        "$T0_HERMETIC_CANONICAL_LANG" \
        "$T0_HERMETIC_CANONICAL_TZ" \
        "$T0_HERMETIC_GIT_CONFIG_NOSYSTEM" \
        "$T0_HERMETIC_GIT_CONFIG_GLOBAL" \
        "$T0_HERMETIC_SENTINEL_VAR" \
        "$allowlist_csv" \
        "$T0_TOOLCHAIN_ENVELOPE_SHA256" \
        "$T0_TOOLCHAIN_VERSIONS_JSON" <<'PY'
import hashlib
import json
import os
import re
import sys
import unicodedata


def _reject_non_finite_json_constant(token: str) -> object:
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não finita proibida pela disciplina AACA/F0.1: {token!r}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def loads_strict_json(raw_text: str) -> object:
    return json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )

(
    report_path,
    schema_version,
    contract_name,
    canonical_path,
    canonical_lc_all,
    canonical_lang,
    canonical_tz,
    canonical_git_nosystem,
    canonical_git_global,
    sentinel_var,
    allowlist_csv,
    toolchain_envelope_sha256,
    toolchain_versions_raw,
) = sys.argv[1:14]

allowed_propagated = [item for item in allowlist_csv.split(",") if item]
fixed_keys = {
    "PATH",
    "LC_ALL",
    "LANG",
    "TZ",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_GLOBAL",
    sentinel_var,
}
shell_transients = {"PWD", "OLDPWD", "SHLVL", "_"}
full_allowlist = sorted(fixed_keys | set(allowed_propagated))
allowed_set = set(full_allowlist)

unexpected_keys = sorted(
    k for k in os.environ.keys() if k not in allowed_set and k not in shell_transients
)
sanitized_env = {
    k: os.environ[k]
    for k in sorted(os.environ.keys())
    if k not in shell_transients
}

violations: list[str] = []
if os.environ.get(sentinel_var) != "1":
    violations.append(f"{sentinel_var} != '1'")
if os.environ.get("PATH") != canonical_path:
    violations.append(f"PATH divergente do canônico: {os.environ.get('PATH')!r}")
if os.environ.get("LC_ALL") != canonical_lc_all:
    violations.append(f"LC_ALL divergente do canônico: {os.environ.get('LC_ALL')!r}")
if os.environ.get("LANG") != canonical_lang:
    violations.append(f"LANG divergente do canônico: {os.environ.get('LANG')!r}")
if os.environ.get("TZ") != canonical_tz:
    violations.append(f"TZ divergente do canônico: {os.environ.get('TZ')!r}")
if os.environ.get("GIT_CONFIG_NOSYSTEM") != canonical_git_nosystem:
    violations.append(
        f"GIT_CONFIG_NOSYSTEM divergente do canônico: {os.environ.get('GIT_CONFIG_NOSYSTEM')!r}"
    )
if os.environ.get("GIT_CONFIG_GLOBAL") != canonical_git_global:
    violations.append(
        f"GIT_CONFIG_GLOBAL divergente do canônico: {os.environ.get('GIT_CONFIG_GLOBAL')!r}"
    )
if unexpected_keys:
    violations.append(f"variáveis não permitidas no subambiente: {unexpected_keys}")
if not re.fullmatch(r"[0-9a-f]{64}", toolchain_envelope_sha256):
    violations.append(f"toolchain_envelope_sha256 malformado: {toolchain_envelope_sha256!r}")

try:
    toolchain_versions = loads_strict_json(toolchain_versions_raw)
    if not isinstance(toolchain_versions, dict):
        violations.append("toolchain_versions deve ser objeto JSON")
except (json.JSONDecodeError, ValueError) as exc:
    violations.append(f"toolchain_versions JSON inválido: {exc}")
    toolchain_versions = {}

if violations:
    sys.stderr.write(
        f"❌ [{contract_name}] Violação de isolamento hermético: {'; '.join(violations)}\n"
    )
    sys.exit(1)

canonical_payload = json.dumps(
    sanitized_env, sort_keys=True, separators=(",", ":"), ensure_ascii=False
).encode("utf-8")
canonical_env_sha256 = hashlib.sha256(canonical_payload).hexdigest()

report = {
    "allowlist": full_allowlist,
    "canonical_env_sha256": canonical_env_sha256,
    "canonical_path": canonical_path,
    "contract": contract_name,
    "hermetic_reexec_active": True,
    "sanitized_env": sanitized_env,
    "schema_version": schema_version,
    "toolchain_envelope_sha256": toolchain_envelope_sha256,
    "toolchain_versions": toolchain_versions,
    "unexpected_env_keys": unexpected_keys,
}

with open(report_path, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False))
    fh.write("\n")
PY
    then
        exit "$T0_HERMETIC_EXIT_ENV_VIOLATION"
    fi

    echo "✅ [${T0_HERMETIC_CONTRACT_NAME}] Relatório de ambiente sanitizado emitido: ${EMIT_ENV_REPORT}"
}

if [ ! -f "$MANIFEST_FILE" ]; then
    echo "❌ $MANIFEST_FILE not found in $WORK_DIR." >&2
    exit 1
fi

echo "Validating $MANIFEST_FILE manifest schema..."

# Validação estrutural determinística em Python stdlib (imune a divergências
# de precedência entre versões do jq), com diagnóstico explícito por campo em stderr.
if ! python3 - "$MANIFEST_FILE" <<'PY'
import json
import re
import sys
import unicodedata


def _reject_non_finite_json_constant(token: str) -> object:
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não finita proibida pela disciplina AACA/F0.1: {token!r}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def loads_strict_json(raw_text: str) -> object:
    return json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


manifest_path = sys.argv[1]
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")

try:
    with open(manifest_path, "r", encoding="utf-8") as fh:
        data = loads_strict_json(fh.read())
except json.JSONDecodeError as exc:
    sys.stderr.write(
        f"❌ Invalid {manifest_path} manifest: JSON inválido "
        f"(linha {exc.lineno}, coluna {exc.colno}: {exc.msg}).\n"
    )
    sys.exit(1)
except (UnicodeDecodeError, ValueError) as exc:
    sys.stderr.write(
        f"❌ Invalid {manifest_path} manifest: JSON inválido ({exc}).\n"
    )
    sys.exit(1)
except OSError as exc:
    sys.stderr.write(
        f"❌ Invalid {manifest_path} manifest: falha ao ler arquivo ({exc}).\n"
    )
    sys.exit(1)

errors: list[str] = []

if not isinstance(data, dict):
    errors.append("raiz: deve ser um objeto JSON")
else:
    artifacts = data.get("artifacts")
    normative_paths: list[str] = []
    if not isinstance(artifacts, list) or len(artifacts) == 0:
        errors.append("artifacts: deve ser um array não vazio")
    else:
        for idx, entry in enumerate(artifacts):
            if not isinstance(entry, dict):
                errors.append(f"artifacts[{idx}]: deve ser um objeto JSON")
                continue

            path = entry.get("path")
            if not isinstance(path, str) or len(path) == 0:
                errors.append(f"artifacts[{idx}].path: deve ser string não vazia")

            sha256 = entry.get("sha256")
            if not isinstance(sha256, str) or SHA256_RE.fullmatch(sha256) is None:
                errors.append(
                    f"artifacts[{idx}].sha256: deve ser SHA-256 hex minúsculo de 64 caracteres"
                )

            normative = entry.get("normative")
            if not isinstance(normative, bool):
                errors.append(f"artifacts[{idx}].normative: deve ser booleano")
            elif normative is True and isinstance(path, str) and len(path) > 0:
                normative_paths.append(path)

        if len(normative_paths) == 0:
            errors.append(
                "artifacts: deve conter ao menos uma entrada com normative: true"
            )

    scope = data.get("scope")
    if isinstance(scope, dict) and "normative" in scope:
        scope_normative = scope["normative"]
        if not isinstance(scope_normative, list) or len(scope_normative) == 0:
            errors.append("scope.normative: deve ser um array não vazio")
        else:
            for idx, norm_path in enumerate(scope_normative):
                if not isinstance(norm_path, str) or len(norm_path) == 0:
                    errors.append(
                        f"scope.normative[{idx}]: deve ser string não vazia"
                    )
                    continue

                if norm_path.endswith("/"):
                    covered = any(p.startswith(norm_path) for p in normative_paths)
                else:
                    covered = any(p == norm_path for p in normative_paths)

                if not covered:
                    errors.append(
                        f"scope.normative[{idx}]: caminho '{norm_path}' não coberto por "
                        f"nenhum artefato com normative: true em artifacts[]"
                    )

    signatures = data.get("signatures")
    if not isinstance(signatures, dict):
        errors.append("signatures: deve ser um objeto JSON")
    else:
        git_commit = signatures.get("git_commit")
        if not isinstance(git_commit, str) or len(git_commit) == 0:
            errors.append("signatures.git_commit: deve ser string não vazia")

        sigstore_bundle = signatures.get("sigstore_bundle")
        if not isinstance(sigstore_bundle, str) or len(sigstore_bundle) == 0:
            errors.append("signatures.sigstore_bundle: deve ser string não vazia")

    if "supersedes_artifacts" in data:
        supersedes = data["supersedes_artifacts"]
        if not isinstance(supersedes, list):
            errors.append("supersedes_artifacts: deve ser um array")
        else:
            for idx, entry in enumerate(supersedes):
                if not isinstance(entry, dict):
                    errors.append(
                        f"supersedes_artifacts[{idx}]: deve ser um objeto JSON"
                    )
                    continue

                sup_path = entry.get("path")
                if not isinstance(sup_path, str) or len(sup_path) == 0:
                    errors.append(
                        f"supersedes_artifacts[{idx}].path: deve ser string não vazia"
                    )

                pred_manifest = entry.get("predecessor_manifest")
                if not isinstance(pred_manifest, str) or len(pred_manifest) == 0:
                    errors.append(
                        f"supersedes_artifacts[{idx}].predecessor_manifest: deve ser string não vazia"
                    )

                if "predecessor_sha256" in entry:
                    pred_sha = entry["predecessor_sha256"]
                    if not isinstance(pred_sha, str) or SHA256_RE.fullmatch(pred_sha) is None:
                        errors.append(
                            f"supersedes_artifacts[{idx}].predecessor_sha256: "
                            f"deve ser SHA-256 hex minúsculo de 64 caracteres"
                        )

                if "new_sha256" in entry:
                    new_sha = entry["new_sha256"]
                    if not isinstance(new_sha, str) or SHA256_RE.fullmatch(new_sha) is None:
                        errors.append(
                            f"supersedes_artifacts[{idx}].new_sha256: "
                            f"deve ser SHA-256 hex minúsculo de 64 caracteres"
                        )

if errors:
    sys.stderr.write(
        f"❌ Invalid {manifest_path} manifest: falha na validação estrutural do schema:\n"
    )
    for err in errors:
        sys.stderr.write(f"   - {err}\n")
    sys.exit(1)
PY
then
    exit 1
fi

is_safe_relative_path() {
    local rel="$1"
    if [ -z "$rel" ] || [[ "$rel" == /* ]] || [[ "$rel" == ".." ]] || [[ "$rel" == ../* ]] || [[ "$rel" == */.. ]] || [[ "$rel" == */../* ]]; then
        return 1
    fi
    return 0
}

validate_utc_order() {
    local locked_ts="$1"
    local started_ts="${2:-}"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$locked_ts" "$started_ts" <<'PY'
from datetime import datetime
import sys

locked_raw = sys.argv[1]
started_raw = sys.argv[2]

def parse_utc(val: str) -> datetime:
    if not val.endswith("Z"):
        raise ValueError("timestamp deve terminar com Z (UTC)")
    return datetime.strptime(val, "%Y-%m-%dT%H:%M:%SZ")

try:
    locked_dt = parse_utc(locked_raw)
    if started_raw:
        started_dt = parse_utc(started_raw)
        if locked_dt > started_dt:
            sys.exit(2)
except ValueError:
    sys.exit(1)
PY
    else
        if ! date -u -d "$locked_ts" >/dev/null 2>&1; then
            return 1
        fi
        if [ -n "$started_ts" ]; then
            if ! date -u -d "$started_ts" >/dev/null 2>&1; then
                return 1
            fi
            if [[ "$locked_ts" > "$started_ts" ]]; then
                return 2
            fi
        fi
    fi
}

t0_prereg_check() {
    local prereg_path="$PREREG_MANIFEST"
    local expected_digest="$PREREG_EXPECTED_DIGEST"
    local outer_exec_started=""
    local outer_exp_id=""

    if jq -e 'has("experiment_id")' "$MANIFEST_FILE" >/dev/null 2>&1; then
        outer_exp_id="$(jq -r '.experiment_id // empty' "$MANIFEST_FILE")"
    fi

    if jq -e 'has("preregistration")' "$MANIFEST_FILE" >/dev/null 2>&1; then
        if ! jq -e '.preregistration | type == "object"' "$MANIFEST_FILE" >/dev/null 2>&1; then
            echo "❌ [T0PreregCheck] Bloco 'preregistration' ausente, nulo ou inválido em $MANIFEST_FILE." >&2
            exit "$T0_PREREG_EXIT_MISSING"
        fi

        local manifest_prereg_path manifest_expected_sha
        manifest_prereg_path="$(jq -r '.preregistration.manifest_path // empty' "$MANIFEST_FILE")"
        manifest_expected_sha="$(jq -r '.preregistration.expected_sha256 // empty' "$MANIFEST_FILE")"
        outer_exec_started="$(jq -r '.preregistration.execution_started_at // empty' "$MANIFEST_FILE")"

        if [ -n "$manifest_prereg_path" ]; then
            if ! is_safe_relative_path "$manifest_prereg_path"; then
                echo "❌ [T0PreregCheck] Caminho inválido em preregistration.manifest_path (absoluto ou path traversal rejeitado): $manifest_prereg_path" >&2
                exit "$T0_PREREG_EXIT_INVALID_SCHEMA"
            fi
            if [ -n "$prereg_path" ]; then
                local cli_canon manifest_canon
                cli_canon="$(canonical_path "$prereg_path")"
                manifest_canon="$(canonical_path "$manifest_prereg_path")"
                if [ "$cli_canon" != "$manifest_canon" ]; then
                    echo "❌ [T0PreregCheck] Divergência entre --prereg ('$prereg_path') e preregistration.manifest_path ('$manifest_prereg_path')." >&2
                    exit "$T0_PREREG_EXIT_INVALID_SCHEMA"
                fi
            else
                prereg_path="$manifest_prereg_path"
            fi
        fi

        if [ -n "$manifest_expected_sha" ]; then
            if [[ ! "$manifest_expected_sha" =~ ^[0-9a-f]{64}$ ]]; then
                echo "❌ [T0PreregCheck] preregistration.expected_sha256 malformado em $MANIFEST_FILE: '$manifest_expected_sha'." >&2
                exit "$T0_PREREG_EXIT_DIGEST_MISMATCH"
            fi
            if [ -n "$expected_digest" ] && [ "$expected_digest" != "$manifest_expected_sha" ]; then
                echo "❌ [T0PreregCheck] Divergência entre --prereg-digest ('$expected_digest') e preregistration.expected_sha256 ('$manifest_expected_sha')." >&2
                exit "$T0_PREREG_EXIT_DIGEST_MISMATCH"
            fi
            expected_digest="$manifest_expected_sha"
        fi
    fi

    if [ -n "$expected_digest" ] && [[ ! "$expected_digest" =~ ^[0-9a-f]{64}$ ]]; then
        echo "❌ [T0PreregCheck] --prereg-digest malformado (esperado SHA-256 hex minúsculo de 64 caracteres): '$expected_digest'." >&2
        exit "$T0_PREREG_EXIT_DIGEST_MISMATCH"
    fi

    if [ -z "$prereg_path" ] || [ ! -f "$prereg_path" ] || [ ! -s "$prereg_path" ]; then
        echo "❌ [T0PreregCheck] Manifesto pré-registrado ausente ou vazio: '${prereg_path:-<não informado>}'." >&2
        exit "$T0_PREREG_EXIT_MISSING"
    fi

    echo "Validando manifesto pré-registrado ($T0_PREREG_CONTRACT_NAME): $prereg_path..."

    if ! jq -e \
        --arg schema_ver "$T0_PREREG_SCHEMA_VERSION" \
        --arg sig_scheme "$T0_PREREG_SIG_SCHEME" '
        type == "object" and
        (.schema_version == $schema_ver) and
        (.experiment_id | type == "string" and test("^[A-Za-z0-9._:-]+$")) and
        (.locked == true) and
        (.locked_before_execution == true) and
        (.locked_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")) and
        ((has("execution_started_at") | not) or (.execution_started_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"))) and
        (.protocol | type == "object") and
        (.protocol.hypothesis | type == "string" and (gsub("^\\s+|\\s+$"; "") | length > 0)) and
        (.protocol.metrics | type == "array" and length > 0 and ([.[] | type == "string" and length > 0] | all)) and
        (.protocol.seeds | type == "array" and length > 0 and ([.[] | type == "number" and (. == floor)] | all)) and
        (.protocol.falsifiers | type == "array" and length > 0 and ([.[] | type == "string" and length > 0] | all)) and
        (.canonical_sha256 | type == "string" and test("^[0-9a-f]{64}$")) and
        (.signature | type == "object") and
        (.signature.scheme == $sig_scheme) and
        (.signature.signer | type == "string" and length > 0) and
        (.signature.signature_file | type == "string" and length > 0) and
        (.signature.allowed_signers | type == "string" and length > 0)
    ' "$prereg_path" >/dev/null 2>&1; then
        echo "❌ [T0PreregCheck] Manifesto pré-registrado inválido ou não travado ($prereg_path): exige schema '${T0_PREREG_SCHEMA_VERSION}', locked=true, locked_before_execution=true, protocol completo, canonical_sha256 e signature '${T0_PREREG_SIG_SCHEME}'." >&2
        exit "$T0_PREREG_EXIT_INVALID_SCHEMA"
    fi

    local prereg_exp_id prereg_locked_at prereg_exec_started
    prereg_exp_id="$(jq -er '.experiment_id' "$prereg_path")"
    prereg_locked_at="$(jq -er '.locked_at' "$prereg_path")"
    prereg_exec_started="$(jq -r '.execution_started_at // empty' "$prereg_path")"

    if [ -n "$outer_exp_id" ] && [ "$outer_exp_id" != "$prereg_exp_id" ]; then
        echo "❌ [T0PreregCheck] experiment_id divergente entre $MANIFEST_FILE ('$outer_exp_id') e $prereg_path ('$prereg_exp_id')." >&2
        exit "$T0_PREREG_EXIT_INVALID_SCHEMA"
    fi

    local effective_exec_started="$prereg_exec_started"
    if [ -n "$outer_exec_started" ]; then
        if [[ ! "$outer_exec_started" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; then
            echo "❌ [T0PreregCheck] preregistration.execution_started_at malformado em $MANIFEST_FILE: '$outer_exec_started'." >&2
            exit "$T0_PREREG_EXIT_INVALID_SCHEMA"
        fi
        effective_exec_started="$outer_exec_started"
    fi

    local ts_rc=0
    validate_utc_order "$prereg_locked_at" "$effective_exec_started" || ts_rc=$?
    if [ "$ts_rc" -eq 2 ]; then
        echo "❌ [T0PreregCheck] Pré-registro pós-hoc rejeitado: locked_at ('$prereg_locked_at') é posterior a execution_started_at ('$effective_exec_started')." >&2
        exit "$T0_PREREG_EXIT_INVALID_SCHEMA"
    elif [ "$ts_rc" -ne 0 ]; then
        echo "❌ [T0PreregCheck] Timestamp UTC inválido no manifesto pré-registrado (locked_at='$prereg_locked_at', execution_started_at='$effective_exec_started')." >&2
        exit "$T0_PREREG_EXIT_INVALID_SCHEMA"
    fi

    local payload_tmp="${T0_HERMETIC_TMPDIR}/prereg.payload.json"
    if ! jq -cS 'del(.canonical_sha256, .signature)' "$prereg_path" > "$payload_tmp"; then
        echo "❌ [T0PreregCheck] Falha ao serializar payload canônico de $prereg_path." >&2
        exit "$T0_PREREG_EXIT_INVALID_SCHEMA"
    fi

    local actual_prereg_sha256 declared_prereg_sha256
    actual_prereg_sha256="$(t0_sha256_file "$payload_tmp")"
    declared_prereg_sha256="$(jq -er '.canonical_sha256' "$prereg_path")"

    if [ "$actual_prereg_sha256" != "$declared_prereg_sha256" ]; then
        echo "❌ [T0PreregCheck] Adulteração detectada em $prereg_path: canonical_sha256 divergente." >&2
        echo "   Declarado:  $declared_prereg_sha256" >&2
        echo "   Calculado:  $actual_prereg_sha256" >&2
        exit "$T0_PREREG_EXIT_DIGEST_MISMATCH"
    fi

    if [ -n "$expected_digest" ] && [ "$actual_prereg_sha256" != "$expected_digest" ]; then
        echo "❌ [T0PreregCheck] Manifesto pré-registrado diverge do digest travado esperado." >&2
        echo "   Esperado:   $expected_digest" >&2
        echo "   Calculado:  $actual_prereg_sha256" >&2
        exit "$T0_PREREG_EXIT_DIGEST_MISMATCH"
    fi

    if ! command -v ssh-keygen >/dev/null 2>&1; then
        echo "❌ [T0PreregCheck] ssh-keygen não encontrado para verificar assinatura '${T0_PREREG_SIG_SCHEME}'." >&2
        exit "$T0_PREREG_EXIT_SIGNATURE_INVALID"
    fi

    local prereg_abs prereg_dir prereg_signer prereg_sig_rel prereg_signers_rel sig_file_abs allowed_signers_abs
    prereg_abs="$(canonical_path "$prereg_path")"
    prereg_dir="$(dirname "$prereg_abs")"
    prereg_signer="$(jq -er '.signature.signer' "$prereg_path")"
    prereg_sig_rel="$(jq -er '.signature.signature_file' "$prereg_path")"
    prereg_signers_rel="$(jq -er '.signature.allowed_signers' "$prereg_path")"

    if ! is_safe_relative_path "$prereg_sig_rel"; then
        echo "❌ [T0PreregCheck] signature.signature_file inválido (absoluto ou path traversal rejeitado): '$prereg_sig_rel'." >&2
        exit "$T0_PREREG_EXIT_SIGNATURE_INVALID"
    fi

    sig_file_abs="${prereg_dir}/${prereg_sig_rel}"
    if [ ! -s "$sig_file_abs" ]; then
        echo "❌ [T0PreregCheck] Arquivo de assinatura ausente ou vazio: '$sig_file_abs'." >&2
        exit "$T0_PREREG_EXIT_SIGNATURE_INVALID"
    fi

    if [ -n "$PREREG_ALLOWED_SIGNERS_OVERRIDE" ]; then
        allowed_signers_abs="$(canonical_path "$PREREG_ALLOWED_SIGNERS_OVERRIDE")"
    else
        if ! is_safe_relative_path "$prereg_signers_rel"; then
            echo "❌ [T0PreregCheck] signature.allowed_signers inválido (absoluto ou path traversal rejeitado): '$prereg_signers_rel'." >&2
            exit "$T0_PREREG_EXIT_SIGNATURE_INVALID"
        fi
        allowed_signers_abs="${prereg_dir}/${prereg_signers_rel}"
    fi

    if [ ! -s "$allowed_signers_abs" ]; then
        echo "❌ [T0PreregCheck] Arquivo allowed_signers ausente ou vazio: '$allowed_signers_abs'." >&2
        exit "$T0_PREREG_EXIT_SIGNATURE_INVALID"
    fi

    if ! ssh-keygen -Y verify \
        -f "$allowed_signers_abs" \
        -I "$prereg_signer" \
        -n "$T0_PREREG_SIG_NAMESPACE" \
        -s "$sig_file_abs" < "$payload_tmp" >/dev/null 2>&1; then
        echo "❌ [T0PreregCheck] Assinatura criptográfica inválida ou signatário não autorizado para '$prereg_path' (signatário='$prereg_signer')." >&2
        exit "$T0_PREREG_EXIT_SIGNATURE_INVALID"
    fi

    T0_VERIFIED_PREREG_SHA256="$actual_prereg_sha256"
    echo "✅ [T0PreregCheck] Manifesto pré-registrado validado (experimento=${prereg_exp_id}, sha256=${actual_prereg_sha256:0:12}..., signatário=${prereg_signer})."
}

# Ativação automática fail-closed quando o manifesto declara experimento ou pré-registro.
if jq -e 'has("preregistration") or has("experiment_id") or ((.schema_version? | type == "string") and (.schema_version | startswith("arkhe-t0-experiment-")))' "$MANIFEST_FILE" >/dev/null 2>&1; then
    REQUIRE_PREREG=1
fi

# O portão T0PreregCheck executa obrigatoriamente antes de qualquer retorno antecipado (--hashes-only).
if [ "$REQUIRE_PREREG" -eq 1 ]; then
    t0_prereg_check
fi

declare -A SUPERSEDED_PATHS=()
declare -A SUPERSEDED_PREDECESSOR_SHA=()
CURRENT_MANIFEST_CANON="$(canonical_path "$WORK_DIR/$MANIFEST_FILE")"

if [ "${#SUPERSEDED_BY_MANIFESTS[@]}" -gt 0 ]; then
    for succ_spec in "${SUPERSEDED_BY_MANIFESTS[@]}"; do
        succ_abs="$(canonical_path "$succ_spec")"
        if [ ! -f "$succ_abs" ]; then
            echo "❌ Superseding manifest not found: $succ_spec (resolved: $succ_abs)" >&2
            exit 1
        fi
        if [ "$succ_abs" = "$CURRENT_MANIFEST_CANON" ]; then
            echo "❌ Manifest cannot supersede itself: $succ_spec" >&2
            exit 1
        fi
        if ! jq -e '(.supersedes_artifacts | type == "array" and length > 0)' "$succ_abs" >/dev/null 2>&1; then
            echo "❌ Superseding manifest '$succ_spec' must declare a non-empty supersedes_artifacts array." >&2
            exit 1
        fi

        succ_dir="$(dirname "$succ_abs")"
        succ_file="$(basename "$succ_abs")"
        succ_cmd=(env -i "PATH=${PATH}" "T0_DIR=${succ_dir}" "MANIFEST_FILE=${succ_file}")
        if [ -n "$COSIGN_BIN_OVERRIDE" ]; then
            succ_cmd+=("ARKHE_COSIGN_BIN=${COSIGN_BIN_OVERRIDE}")
        fi
        if [ -n "$TOOLCHAIN_ENVELOPE_FILE" ]; then
            succ_cmd+=("ARKHE_TOOLCHAIN_ENVELOPE=${TOOLCHAIN_ENVELOPE_FILE}")
        fi
        succ_cmd+=("${SCRIPT_DIR}/verify_t0.sh")
        for _rm_key in "${!REPO_MAP[@]}"; do
            succ_cmd+=(--repo-map "${_rm_key}=${REPO_MAP[$_rm_key]}")
        done
        if [ "$STRICT_ENV" -eq 1 ]; then
            succ_cmd+=(--strict-env)
        fi
        if [ "$HASHES_ONLY" -eq 1 ]; then
            succ_cmd+=(--hashes-only)
        fi

        echo "Verifying superseding manifest (fail-closed): $succ_spec..."
        if ! "${succ_cmd[@]}"; then
            echo "❌ Superseding manifest verification FAILED: $succ_spec" >&2
            exit 1
        fi

        declare -A _succ_artifacts=()
        while IFS= read -r -d '' _s_path && IFS= read -r -d '' _s_sha; do
            if [[ "$_s_path" =~ ^([A-Za-z0-9._-]+):(.*)$ ]]; then
                continue
            fi
            _s_canon="$(cd "$succ_dir" && canonical_path "$_s_path")"
            _succ_artifacts["$_s_canon"]="$_s_sha"
        done < <(jq -j '.artifacts[] | .path, "\u0000", .sha256, "\u0000"' "$succ_abs")

        matched_any=0
        while IFS= read -r -d '' sup_path && IFS= read -r -d '' pred_manifest && IFS= read -r -d '' pred_sha && IFS= read -r -d '' new_sha; do
            pred_abs="$(cd "$succ_dir" && canonical_path "$pred_manifest")"
            if [ "$pred_abs" != "$CURRENT_MANIFEST_CANON" ]; then
                continue
            fi
            art_abs="$(cd "$succ_dir" && canonical_path "$sup_path")"
            if [[ -z "${_succ_artifacts[$art_abs]+x}" ]]; then
                echo "❌ Superseding manifest '$succ_spec' lists '$sup_path' in supersedes_artifacts, but does not seal it in artifacts[]." >&2
                exit 1
            fi
            if [ -n "$new_sha" ] && [ "${_succ_artifacts[$art_abs]}" != "$new_sha" ]; then
                echo "❌ Superseding manifest '$succ_spec' has new_sha256 mismatch for '$sup_path' (supersedes_artifacts=${new_sha}, artifacts=${_succ_artifacts[$art_abs]})." >&2
                exit 1
            fi
            SUPERSEDED_PATHS["$art_abs"]="$succ_spec"
            SUPERSEDED_PREDECESSOR_SHA["$art_abs"]="$pred_sha"
            matched_any=1
        done < <(jq -j '.supersedes_artifacts[] | .path, "\u0000", .predecessor_manifest, "\u0000", (.predecessor_sha256 // ""), "\u0000", (.new_sha256 // ""), "\u0000"' "$succ_abs")

        unset _succ_artifacts
        if [ "$matched_any" -eq 0 ]; then
            echo "❌ Superseding manifest '$succ_spec' does not declare any supersedes_artifacts entry targeting '$MANIFEST_FILE'." >&2
            exit 1
        fi
    done
fi

echo "Verifying $MANIFEST_FILE file hashes..."

FAILED=0
CHECKED=0
while IFS= read -r -d '' path && IFS= read -r -d '' expected_sha256; do
    CHECKED=$((CHECKED + 1))

    TARGET_PATH="$path"
    if [[ "$path" =~ ^([A-Za-z0-9._-]+):(.*)$ ]]; then
        REPO_NAME="${BASH_REMATCH[1]}"
        REL_PATH="${BASH_REMATCH[2]}"

        if [ -z "$REL_PATH" ] || [[ "$REL_PATH" == /* ]] || [[ "$REL_PATH" == ".." ]] || [[ "$REL_PATH" == ../* ]] || [[ "$REL_PATH" == */.. ]] || [[ "$REL_PATH" == */../* ]]; then
            echo "❌ Invalid cross-repo path (absolute or path traversal rejected): $path" >&2
            FAILED=1
            continue
        fi

        if [[ -z "${REPO_MAP[$REPO_NAME]+x}" ]]; then
            echo "❌ Missing --repo-map or ARKHE_REPO_MAP mapping for external repo '$REPO_NAME' (referenced by '$path')." >&2
            FAILED=1
            continue
        fi

        MAPPED_ROOT="${REPO_MAP[$REPO_NAME]}"
        TARGET_PATH="${MAPPED_ROOT}/${REL_PATH}"

        if [ ! -f "$TARGET_PATH" ]; then
            echo "❌ File missing in mapped repo '$REPO_NAME': $path (resolved: $TARGET_PATH)" >&2
            FAILED=1
            continue
        fi

        if command -v realpath >/dev/null 2>&1; then
            REAL_TARGET="$(realpath -e -- "$TARGET_PATH" 2>/dev/null || true)"
            if [ -z "$REAL_TARGET" ] || [[ "$REAL_TARGET" != "${MAPPED_ROOT}/"* ]]; then
                echo "❌ Cross-repo path escapes mapped repository root '$MAPPED_ROOT': $path" >&2
                FAILED=1
                continue
            fi
        fi
    else
        CANON_TARGET="$(canonical_path "$TARGET_PATH")"
        if [[ -n "${SUPERSEDED_PATHS[$CANON_TARGET]+x}" ]]; then
            SUP_BY="${SUPERSEDED_PATHS[$CANON_TARGET]}"
            SUP_PRED_SHA="${SUPERSEDED_PREDECESSOR_SHA[$CANON_TARGET]}"
            if [ -n "$SUP_PRED_SHA" ] && [ "$SUP_PRED_SHA" != "$expected_sha256" ]; then
                echo "❌ predecessor_sha256 mismatch in '$SUP_BY' for $path (declared: $SUP_PRED_SHA, expected by $MANIFEST_FILE: $expected_sha256)" >&2
                FAILED=1
                continue
            fi

            HIST_COMMIT="$(jq -er '.signatures.git_commit' "$MANIFEST_FILE")"
            if [ "$HIST_COMMIT" = "PENDING" ] || [[ ! "$HIST_COMMIT" =~ ^[0-9a-f]{40,64}$ ]]; then
                echo "❌ Cannot verify superseded artifact '$path': invalid or PENDING signatures.git_commit '$HIST_COMMIT' in $MANIFEST_FILE." >&2
                FAILED=1
                continue
            fi

            if ! command -v git >/dev/null 2>&1; then
                echo "❌ git could not be found to verify historical blob for superseded artifact '$path'." >&2
                FAILED=1
                continue
            fi

            if ! git cat-file -e "${HIST_COMMIT}^{commit}" 2>/dev/null; then
                echo "❌ Historical commit $HIST_COMMIT not found in local git history for superseded artifact '$path'." >&2
                FAILED=1
                continue
            fi

            REPO_TOPLEVEL="$(canonical_path "$(git rev-parse --show-toplevel)")"
            if [[ "$CANON_TARGET" != "${REPO_TOPLEVEL}/"* ]]; then
                echo "❌ Superseded artifact path '$path' escapes git repository root '$REPO_TOPLEVEL'." >&2
                FAILED=1
                continue
            fi

            REPO_REL_PATH="${CANON_TARGET#"${REPO_TOPLEVEL}/"}"
            if ! git cat-file -e "${HIST_COMMIT}:${REPO_REL_PATH}" 2>/dev/null; then
                echo "❌ Superseded artifact '$REPO_REL_PATH' not found at historical commit $HIST_COMMIT." >&2
                FAILED=1
                continue
            fi

            ACTUAL_HASH="$(git cat-file -p "${HIST_COMMIT}:${REPO_REL_PATH}" | t0_sha256_stdin)"
            if [ "$ACTUAL_HASH" = "$expected_sha256" ]; then
                echo "✅ OK (superseded by $SUP_BY; verified historical blob at ${HIST_COMMIT:0:12}): $path"
                T0_VERIFIED_ARTIFACT_RECORDS+=("${path}"$'\t'"${ACTUAL_HASH}")
            else
                echo "❌ Historical hash mismatch for superseded artifact $path at commit $HIST_COMMIT" >&2
                echo "   Expected: $expected_sha256" >&2
                echo "   Actual:   $ACTUAL_HASH" >&2
                FAILED=1
            fi
            continue
        fi

        if [ ! -f "$TARGET_PATH" ]; then
            echo "❌ File missing: $path" >&2
            FAILED=1
            continue
        fi
    fi

    ACTUAL_HASH="$(t0_sha256_file "$TARGET_PATH")"

    if [ "$ACTUAL_HASH" = "$expected_sha256" ]; then
        echo "✅ OK: $path"
        T0_VERIFIED_ARTIFACT_RECORDS+=("${path}"$'\t'"${ACTUAL_HASH}")
    else
        echo "❌ Hash mismatch for $path" >&2
        echo "   Expected: $expected_sha256" >&2
        echo "   Actual:   $ACTUAL_HASH" >&2
        FAILED=1
    fi
done < <(jq -j '.artifacts[] | .path, "\u0000", .sha256, "\u0000"' "$MANIFEST_FILE")

if [ "$CHECKED" -eq 0 ]; then
    echo "❌ No artifacts were verified from $MANIFEST_FILE." >&2
    exit 1
fi

if [ "$FAILED" -ne 0 ]; then
    echo "❌ File hash verification FAILED." >&2
    exit 1
fi

t0_emit_verification_digest() {
    local verified_git_commit="${1:-}"
    local manifest_sha256 manifest_basename digest
    manifest_sha256="$(t0_sha256_file "$MANIFEST_FILE")"
    manifest_basename="$(basename "$MANIFEST_FILE")"

    digest="$(python3 - \
        "$T0_HERMETIC_SPEC_VERSION" \
        "$manifest_basename" \
        "$manifest_sha256" \
        "$HASHES_ONLY" \
        "$T0_VERIFIED_PREREG_SHA256" \
        "$verified_git_commit" \
        "${LC_ALL:-}" \
        "${TZ:-}" \
        "${GIT_CONFIG_NOSYSTEM:-}" \
        "${GIT_CONFIG_GLOBAL:-}" \
        "${T0_VERIFIED_ARTIFACT_RECORDS[@]}" <<'PY'
import hashlib
import json
import sys

spec_version = sys.argv[1]
manifest_file = sys.argv[2]
manifest_sha256 = sys.argv[3]
hashes_only = sys.argv[4] == "1"
prereg_sha256 = sys.argv[5]
git_commit = sys.argv[6]
lc_all = sys.argv[7]
tz = sys.argv[8]
git_nosystem = sys.argv[9]
git_global = sys.argv[10]

artifacts = []
for raw in sys.argv[11:]:
    path, sha = raw.split("\t", 1)
    artifacts.append({"path": path, "sha256": sha})
artifacts.sort(key=lambda item: (item["path"], item["sha256"]))

payload = {
    "spec_version": spec_version,
    "env": {
        "LC_ALL": lc_all,
        "TZ": tz,
        "GIT_CONFIG_NOSYSTEM": git_nosystem,
        "GIT_CONFIG_GLOBAL": git_global,
    },
    "manifest_file": manifest_file,
    "manifest_sha256": manifest_sha256,
    "hashes_only": hashes_only,
    "prereg_sha256": prereg_sha256,
    "git_commit": git_commit,
    "artifacts": artifacts,
}
canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
print(hashlib.sha256(canonical).hexdigest())
PY
)"
    echo "T0_VERIFICATION_DIGEST=${digest}"
}

echo "✅ All $CHECKED file hashes verified successfully."

if [ "$HASHES_ONLY" -eq 1 ]; then
    t0_emit_env_report_if_requested
    t0_emit_verification_digest ""
    echo "⚠️  WARNING: --hashes-only especificado; pulando verificação de bundle Cosign e assinatura de commit Git (T0PreregCheck permanece obrigatório quando ativo)." >&2
    exit 0
fi

echo ""
echo "Verifying $MANIFEST_FILE cryptographic signatures..."

GIT_COMMIT="$(jq -er '.signatures.git_commit' "$MANIFEST_FILE")"
SIGSTORE_BUNDLE="$(jq -er '.signatures.sigstore_bundle' "$MANIFEST_FILE")"
COSIGN_PUBLIC_KEY="$(jq -r '.signatures.cosign_public_key // empty' "$MANIFEST_FILE")"
CERT_IDENTITY="$(jq -r '.signatures.certificate_identity // empty' "$MANIFEST_FILE")"
CERT_OIDC_ISSUER="$(jq -r '.signatures.certificate_oidc_issuer // empty' "$MANIFEST_FILE")"
GIT_ALLOWED_SIGNERS="$(jq -r '.signatures.git_allowed_signers // empty' "$MANIFEST_FILE")"

# Reject PENDING or malformed commit SHAs
if [ "$GIT_COMMIT" = "PENDING" ] || [[ ! "$GIT_COMMIT" =~ ^[0-9a-f]{40,64}$ ]]; then
    echo "❌ Invalid or pending signatures.git_commit: '$GIT_COMMIT' (must be a full lowercase hex commit SHA)." >&2
    exit 1
fi

# Require sigstore bundle file on disk
if [ ! -s "$SIGSTORE_BUNDLE" ]; then
    echo "❌ Missing or empty Sigstore bundle: $SIGSTORE_BUNDLE" >&2
    exit 1
fi

# Verify Cosign blob signature
resolve_cosign_bin() {
    if [ -n "$COSIGN_BIN_OVERRIDE" ]; then
        if [ -x "$COSIGN_BIN_OVERRIDE" ]; then
            printf '%s\n' "$COSIGN_BIN_OVERRIDE"
            return 0
        fi
        echo "❌ [${T0_HERMETIC_CONTRACT_NAME}] ARKHE_COSIGN_BIN não é executável: '$COSIGN_BIN_OVERRIDE'." >&2
        return 1
    fi
    if command -v cosign >/dev/null 2>&1; then
        command -v cosign
        return 0
    fi
    local candidate
    for candidate in /opt/hostedtoolcache/cosign/*/*/cosign /home/runner/.cosign/cosign; do
        if [ -x "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

run_cosign_hermetic() {
    local cosign_home="${T0_HERMETIC_TMPDIR}/home"
    mkdir -m 700 -p "${cosign_home}/.cache" "${cosign_home}/.sigstore/root"
    env \
        "TMPDIR=${T0_HERMETIC_TMPDIR}" \
        "HOME=${cosign_home}" \
        "XDG_CACHE_HOME=${cosign_home}/.cache" \
        "TUF_ROOT=${cosign_home}/.sigstore/root" \
        "$COSIGN_BIN" "$@"
}

if ! COSIGN_BIN="$(resolve_cosign_bin)"; then
    echo "❌ cosign could not be found. Install cosign to verify $SIGSTORE_BUNDLE, or pass --hashes-only for offline hash-only checks." >&2
    exit 1
fi

if [ -n "$COSIGN_PUBLIC_KEY" ]; then
    if [ ! -s "$COSIGN_PUBLIC_KEY" ]; then
        echo "❌ Missing or empty cosign public key: $COSIGN_PUBLIC_KEY" >&2
        exit 1
    fi
    if jq -e '.rekorBundle != null' "$SIGSTORE_BUNDLE" >/dev/null 2>&1; then
        run_cosign_hermetic verify-blob --key "$COSIGN_PUBLIC_KEY" --bundle "$SIGSTORE_BUNDLE" "$MANIFEST_FILE"
    else
        run_cosign_hermetic verify-blob --key "$COSIGN_PUBLIC_KEY" --bundle "$SIGSTORE_BUNDLE" --offline --insecure-ignore-tlog "$MANIFEST_FILE"
    fi
elif [ -n "$CERT_IDENTITY" ] && [ -n "$CERT_OIDC_ISSUER" ]; then
    run_cosign_hermetic verify-blob \
        --bundle "$SIGSTORE_BUNDLE" \
        --certificate-identity "$CERT_IDENTITY" \
        --certificate-oidc-issuer "$CERT_OIDC_ISSUER" \
        "$MANIFEST_FILE"
else
    echo "❌ $MANIFEST_FILE must specify either signatures.cosign_public_key or both signatures.certificate_identity and signatures.certificate_oidc_issuer." >&2
    exit 1
fi

echo "✅ Cosign bundle verified: $SIGSTORE_BUNDLE"

# Verify Git commit signature
if ! command -v git >/dev/null 2>&1; then
    echo "❌ git could not be found. Install git to verify signatures.git_commit, or pass --hashes-only for offline hash-only checks." >&2
    exit 1
fi

if ! git cat-file -e "${GIT_COMMIT}^{commit}" 2>/dev/null; then
    echo "❌ Commit $GIT_COMMIT not found in local git history. Use a full clone (fetch-depth: 0) before verifying." >&2
    exit 1
fi

if [ -n "$GIT_ALLOWED_SIGNERS" ]; then
    if [ ! -s "$GIT_ALLOWED_SIGNERS" ]; then
        echo "❌ Missing or empty git allowed signers file: $GIT_ALLOWED_SIGNERS" >&2
        exit 1
    fi
    ALLOWED_SIGNERS_ABS="$(cd "$(dirname "$GIT_ALLOWED_SIGNERS")" && pwd)/$(basename "$GIT_ALLOWED_SIGNERS")"
    git -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=${ALLOWED_SIGNERS_ABS}" verify-commit "$GIT_COMMIT"
else
    git verify-commit "$GIT_COMMIT"
fi

echo "✅ Git commit signature verified: $GIT_COMMIT"
t0_emit_env_report_if_requested
t0_emit_verification_digest "$GIT_COMMIT"
echo "✅ $MANIFEST_FILE verification PASSED."
