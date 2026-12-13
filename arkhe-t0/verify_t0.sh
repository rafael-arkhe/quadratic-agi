#!/usr/bin/env bash
set -euo pipefail

HASHES_ONLY=0
MANIFEST_FILE="${MANIFEST_FILE:-T0.json}"
declare -A REPO_MAP=()

usage() {
    cat <<'EOF'
Usage: verify_t0.sh [--manifest <file>] [--repo-map <name>=<dir>]... [--hashes-only] [-h|--help]

Verifies an Arkhe sealed manifest (default: T0.json; override via --manifest or MANIFEST_FILE):
  1. Validates manifest JSON schema, non-empty artifacts, >= 1 normative: true entry,
     and that every scope.normative entry is backed by normative: true artifact(s).
  2. Verifies SHA-256 digests of all listed artifacts (including cross-repo <repo>:<path>
     references resolved via --repo-map or ARKHE_REPO_MAP, safe for paths with spaces).
  3. Unless --hashes-only is passed, verifies signatures.sigstore_bundle with
     cosign verify-blob and signatures.git_commit with git verify-commit.

Options:
  --manifest <file>       Manifest filename inside T0_DIR (default: T0.json).
  --repo-map <name>=<dir> Map an external repository prefix (<name>:<relpath>) to a local
                          directory. Can be repeated; overrides ARKHE_REPO_MAP entries.
  --hashes-only           Verify manifest schema and file SHA-256 hashes only (skips
                          cosign and git commit signature verification with a warning).
  -h, --help              Show this help message and exit.

Environment:
  ARKHE_REPO_MAP          Comma-separated external repository mappings (<name>=<dir>,...).
EOF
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
        (.scope == null) or (
            (.scope | type == "object") and
            (
                ((.scope | has("normative")) | not) or (
                    (.scope.normative | type == "array" and length > 0) and
                    (
                        .artifacts as $arts |
                        [
                            .scope.normative[] |
                            (type == "string" and length > 0) and
                            . as $norm_entry |
                            if ($norm_entry | endswith("/")) then
                                any($arts[]; .normative == true and (.path | startswith($norm_entry)))
                            else
                                any($arts[]; .normative == true and .path == $norm_entry)
                            end
                        ] | all
                    )
                )
            )
        )
    ) and
    (.signatures | type == "object") and
    (.signatures.git_commit | type == "string" and length > 0) and
    (.signatures.sigstore_bundle | type == "string" and length > 0)
' "$MANIFEST_FILE" >/dev/null 2>&1; then
    echo "❌ Invalid $MANIFEST_FILE manifest: must be valid JSON with non-empty artifacts (valid path/sha256/normative), at least one normative: true entry, complete scope.normative coverage in artifacts, and signatures metadata." >&2
    exit 1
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
