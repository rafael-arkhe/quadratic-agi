#!/usr/bin/env bash
set -euo pipefail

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
MANIFEST_FILE="${MANIFEST_FILE:-T0.json}"
declare -A REPO_MAP=()
declare -a SUPERSEDED_BY_MANIFESTS=()

usage() {
    cat <<'EOF'
Usage: verify_t0.sh [--manifest <file>] [--repo-map <name>=<dir>]... [--superseded-by <manifest>]... [--hashes-only] [-h|--help]

Verifies an Arkhe sealed manifest (default: T0.json; override via --manifest or MANIFEST_FILE):
  1. Validates manifest JSON schema, non-empty artifacts, >= 1 normative: true entry,
     and that every scope.normative entry is backed by normative: true artifact(s).
  2. If --superseded-by (or ARKHE_SUPERSEDED_BY) is supplied, recursively verifies each
     successor manifest (fail-closed, including Cosign and Git commit signatures unless
     --hashes-only is set) and redirects SHA-256 verification of superseded artifacts
     to the historical blob in signatures.git_commit of the predecessor manifest.
  3. Verifies SHA-256 digests of all listed artifacts (including cross-repo <repo>:<path>
     references resolved via --repo-map or ARKHE_REPO_MAP, safe for paths with spaces).
  4. Unless --hashes-only is passed, verifies signatures.sigstore_bundle with
     cosign verify-blob and signatures.git_commit with git verify-commit.

Options:
  --manifest <file>           Manifest filename inside T0_DIR (default: T0.json).
  --repo-map <name>=<dir>     Map an external repository prefix (<name>:<relpath>) to a local
                              directory. Can be repeated; overrides ARKHE_REPO_MAP entries.
  --superseded-by <manifest>  Path to a signed successor amendment manifest declaring
                              supersedes_artifacts for this manifest. Can be repeated.
  --hashes-only               Verify manifest schema and file SHA-256 hashes only (skips
                              cosign and git commit signature verification with a warning).
  -h, --help                  Show this help message and exit.

Environment:
  ARKHE_REPO_MAP              Comma-separated external repository mappings (<name>=<dir>,...).
  ARKHE_SUPERSEDED_BY         Comma-separated paths to successor amendment manifests.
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

if [ -n "${ARKHE_REPO_MAP:-}" ]; then
    IFS=',' read -r -a _env_repo_maps <<< "$ARKHE_REPO_MAP"
    for _entry in "${_env_repo_maps[@]}"; do
        if [ -n "$_entry" ]; then
            register_repo_map "$_entry"
        fi
    done
    unset _env_repo_maps _entry
fi

if [ -n "${ARKHE_SUPERSEDED_BY:-}" ]; then
    IFS=',' read -r -a _env_superseded_by <<< "$ARKHE_SUPERSEDED_BY"
    for _entry in "${_env_superseded_by[@]}"; do
        if [ -n "$_entry" ]; then
            SUPERSEDED_BY_MANIFESTS+=("$_entry")
        fi
    done
    unset _env_superseded_by _entry
fi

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
        --hashes-only)
            HASHES_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "❌ Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

# Check required hash/JSON tools
if ! command -v jq >/dev/null 2>&1; then
    echo "❌ jq could not be found. Please install jq to verify $MANIFEST_FILE." >&2
    exit 1
fi

if ! command -v sha256sum >/dev/null 2>&1; then
    echo "❌ sha256sum could not be found. Please install coreutils to verify $MANIFEST_FILE." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="${T0_DIR:-$SCRIPT_DIR}"
cd "$WORK_DIR"

if [ ! -f "$MANIFEST_FILE" ]; then
    echo "❌ $MANIFEST_FILE not found in $WORK_DIR." >&2
    exit 1
fi

echo "Validating $MANIFEST_FILE manifest schema..."

# Fail closed on invalid JSON, empty artifacts, invalid artifact entries,
# zero normative: true entries, uncovered scope.normative entries, or missing
# signatures metadata.
if ! jq -e '
    type == "object" and
    (.artifacts | type == "array" and length > 0) and
    ([.artifacts[] | (
        type == "object" and
        (.path | type == "string" and length > 0) and
        (.sha256 | type == "string" and test("^[0-9a-f]{64}$")) and
        (.normative | type == "boolean")
    )] | all) and
    ([.artifacts[] | select(.normative == true)] | length > 0) and
    (
        ((.scope? | type) != "object") or
        ((.scope | has("normative")) | not) or
        (
            (.scope.normative | type == "array" and length > 0) and
            (
                . as $root |
                [
                    .scope.normative[] |
                    (type == "string" and length > 0) and
                    . as $norm_path |
                    (
                        if ($norm_path | endswith("/")) then
                            any($root.artifacts[]; .normative == true and (.path | startswith($norm_path)))
                        else
                            any($root.artifacts[]; .normative == true and .path == $norm_path)
                        end
                    )
                ] | all
            )
        )
    ) and
    (.signatures | type == "object") and
    (.signatures.git_commit | type == "string" and length > 0) and
    (.signatures.sigstore_bundle | type == "string" and length > 0) and
    (
        (has("supersedes_artifacts") | not) or
        (
            (.supersedes_artifacts | type == "array") and
            ([.supersedes_artifacts[] | (
                type == "object" and
                (.path | type == "string" and length > 0) and
                (.predecessor_manifest | type == "string" and length > 0) and
                ((has("predecessor_sha256") | not) or (.predecessor_sha256 | type == "string" and test("^[0-9a-f]{64}$"))) and
                ((has("new_sha256") | not) or (.new_sha256 | type == "string" and test("^[0-9a-f]{64}$")))
            )] | all)
        )
    )
' "$MANIFEST_FILE" >/dev/null 2>&1; then
    echo "❌ Invalid $MANIFEST_FILE manifest: must be valid JSON with non-empty artifacts (valid path/sha256/normative), at least one normative: true entry, complete scope.normative coverage in artifacts, and signatures metadata." >&2
    exit 1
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
        succ_cmd=(env -u ARKHE_SUPERSEDED_BY "T0_DIR=${succ_dir}" "MANIFEST_FILE=${succ_file}" "${SCRIPT_DIR}/verify_t0.sh")
        for _rm_key in "${!REPO_MAP[@]}"; do
            succ_cmd+=(--repo-map "${_rm_key}=${REPO_MAP[$_rm_key]}")
        done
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

            ACTUAL_HASH="$(git cat-file -p "${HIST_COMMIT}:${REPO_REL_PATH}" | sha256sum | awk '{print $1}')"
            if [ "$ACTUAL_HASH" = "$expected_sha256" ]; then
                echo "✅ OK (superseded by $SUP_BY; verified historical blob at ${HIST_COMMIT:0:12}): $path"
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

    ACTUAL_HASH="$(sha256sum -- "$TARGET_PATH" | awk '{print $1}')"

    if [ "$ACTUAL_HASH" = "$expected_sha256" ]; then
        echo "✅ OK: $path"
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

echo "✅ All $CHECKED file hashes verified successfully."

if [ "$HASHES_ONLY" -eq 1 ]; then
    echo "⚠️  WARNING: --hashes-only specified; skipping cosign bundle and git commit signature verification." >&2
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
if ! command -v cosign >/dev/null 2>&1; then
    echo "❌ cosign could not be found. Install cosign to verify $SIGSTORE_BUNDLE, or pass --hashes-only for offline hash-only checks." >&2
    exit 1
fi

if [ -n "$COSIGN_PUBLIC_KEY" ]; then
    if [ ! -s "$COSIGN_PUBLIC_KEY" ]; then
        echo "❌ Missing or empty cosign public key: $COSIGN_PUBLIC_KEY" >&2
        exit 1
    fi
    if jq -e '.rekorBundle != null' "$SIGSTORE_BUNDLE" >/dev/null 2>&1; then
        cosign verify-blob --key "$COSIGN_PUBLIC_KEY" --bundle "$SIGSTORE_BUNDLE" "$MANIFEST_FILE"
    else
        cosign verify-blob --key "$COSIGN_PUBLIC_KEY" --bundle "$SIGSTORE_BUNDLE" --offline --insecure-ignore-tlog "$MANIFEST_FILE"
    fi
elif [ -n "$CERT_IDENTITY" ] && [ -n "$CERT_OIDC_ISSUER" ]; then
    cosign verify-blob \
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
echo "✅ $MANIFEST_FILE verification PASSED."
