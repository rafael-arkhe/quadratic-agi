#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIFY_SCRIPT="${SCRIPT_DIR}/verify_t0.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

PASS_COUNT=0
FAIL_COUNT=0

assert_pass() {
    local name="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        echo "✅ PASS: $name"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL (expected exit 0): $name" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

assert_fail() {
    local name="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        echo "❌ FAIL (expected non-zero exit): $name" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    else
        echo "✅ PASS (rejected as expected): $name"
        PASS_COUNT=$((PASS_COUNT + 1))
    fi
}

sha256_of() {
    sha256sum -- "$1" | awk '{print $1}'
}

# Helper to build a minimal valid fixture directory (without git/cosign signatures unless added)
make_base_fixture() {
    local dir="$1"
    mkdir -p "$dir"
    printf 'normative spec content\n' > "$dir/spec one.md"
    printf 'readme content\n' > "$dir/README.md"
    local spec_sha readme_sha
    spec_sha="$(sha256_of "$dir/spec one.md")"
    readme_sha="$(sha256_of "$dir/README.md")"

    cat > "$dir/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "t0_date": "2026-10-31T00:00:00Z",
  "hash_algorithm": "sha256-hex-lowercase",
  "artifacts": [
    {
      "path": "spec one.md",
      "sha256": "${spec_sha}",
      "tau": "LEMMA",
      "normative": true
    },
    {
      "path": "README.md",
      "sha256": "${readme_sha}",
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

echo "Running arkhe-t0/verify_t0.sh regression tests..."

# 1. Pass with --hashes-only including spaced path and normative: true
FIX1="$TMP_ROOT/pass_hashes_only_spaced"
make_base_fixture "$FIX1"
assert_pass "hashes-only passes on valid manifest with spaced path and normative: true" \
    env T0_DIR="$FIX1" "$VERIFY_SCRIPT" --hashes-only

# Verify --hashes-only prints a warning
WARN_OUT="$(T0_DIR="$FIX1" "$VERIFY_SCRIPT" --hashes-only 2>&1)"
if grep -qi "WARNING" <<<"$WARN_OUT"; then
    echo "✅ PASS: --hashes-only emits warning"
    PASS_COUNT=$((PASS_COUNT + 1))
else
    echo "❌ FAIL: --hashes-only did not emit a warning" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi

# 2. Fail on invalid JSON
FIX2="$TMP_ROOT/fail_invalid_json"
mkdir -p "$FIX2"
printf '{ invalid json\n' > "$FIX2/T0.json"
assert_fail "invalid JSON fails closed (--hashes-only)" \
    env T0_DIR="$FIX2" "$VERIFY_SCRIPT" --hashes-only
assert_fail "invalid JSON fails closed (default)" \
    env T0_DIR="$FIX2" "$VERIFY_SCRIPT"

# 3. Fail on empty artifacts array
FIX3="$TMP_ROOT/fail_empty_artifacts"
mkdir -p "$FIX3"
cat > "$FIX3/T0.json" <<'EOF'
{
  "schema_version": "arkhe-t0-v1",
  "artifacts": [],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
assert_fail "empty artifacts fails closed" \
    env T0_DIR="$FIX3" "$VERIFY_SCRIPT" --hashes-only

# 4. Fail on zero normative: true entries
FIX4="$TMP_ROOT/fail_zero_normative"
make_base_fixture "$FIX4"
jq '.artifacts |= map(.normative = false)' "$FIX4/T0.json" > "$FIX4/T0.json.tmp"
mv "$FIX4/T0.json.tmp" "$FIX4/T0.json"
assert_fail "zero normative: true entries fails closed" \
    env T0_DIR="$FIX4" "$VERIFY_SCRIPT" --hashes-only

# 5. Fail on hash mismatch for spaced path
FIX5="$TMP_ROOT/fail_spaced_hash_mismatch"
make_base_fixture "$FIX5"
printf 'tampered content\n' >> "$FIX5/spec one.md"
assert_fail "hash mismatch on spaced path fails closed" \
    env T0_DIR="$FIX5" "$VERIFY_SCRIPT" --hashes-only

# 6. Fail on missing artifact file
FIX6="$TMP_ROOT/fail_missing_artifact"
make_base_fixture "$FIX6"
rm -f "$FIX6/spec one.md"
assert_fail "missing artifact file fails closed" \
    env T0_DIR="$FIX6" "$VERIFY_SCRIPT" --hashes-only

# 7. Fail on PENDING git_commit in default mode
FIX7="$TMP_ROOT/fail_pending_commit"
make_base_fixture "$FIX7"
printf '{}' > "$FIX7/T0.json.bundle"
assert_fail "PENDING git_commit fails closed in default mode" \
    env T0_DIR="$FIX7" "$VERIFY_SCRIPT"

# 8. Fail on missing T0.json.bundle in default mode
FIX8="$TMP_ROOT/fail_missing_bundle"
make_base_fixture "$FIX8"
jq '.signatures.git_commit = "0123456789abcdef0123456789abcdef01234567"' "$FIX8/T0.json" > "$FIX8/T0.json.tmp"
mv "$FIX8/T0.json.tmp" "$FIX8/T0.json"
assert_fail "missing T0.json.bundle fails closed in default mode" \
    env T0_DIR="$FIX8" "$VERIFY_SCRIPT"

# 9. Full cryptographic pass/fail tests (signed git commit + cosign bundle)
if command -v cosign >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1; then
    FIX9="$TMP_ROOT/full_crypto_repo"
    mkdir -p "$FIX9/t0"
    git -C "$FIX9" init -q
    git -C "$FIX9" config user.name "T0 Test Signer"
    git -C "$FIX9" config user.email "t0-test@example.com"

    # Generate ephemeral SSH key for git commit signing
    ssh-keygen -q -t ed25519 -N "" -f "$TMP_ROOT/git_signing_key"
    PUB_KEY_CONTENT="$(cat "$TMP_ROOT/git_signing_key.pub")"
    printf 't0-test@example.com namespaces="git" %s\n' "$PUB_KEY_CONTENT" > "$FIX9/t0/allowed_signers"

    # Commit 1: unsigned commit (for negative test)
    printf 'unsigned\n' > "$FIX9/t0/unsigned.txt"
    git -C "$FIX9" add t0/unsigned.txt
    git -C "$FIX9" commit -q --no-gpg-sign -m "unsigned commit"
    UNSIGNED_SHA="$(git -C "$FIX9" rev-parse HEAD)"

    # Commit 2: signed freeze commit
    printf 'normative spec content\n' > "$FIX9/t0/spec with spaces.md"
    git -C "$FIX9" add t0/allowed_signers "t0/spec with spaces.md"
    git -C "$FIX9" -c gpg.format=ssh -c "user.signingkey=$TMP_ROOT/git_signing_key" commit -q -S -m "signed freeze commit"
    SIGNED_SHA="$(git -C "$FIX9" rev-parse HEAD)"

    SPEC_SHA="$(sha256_of "$FIX9/t0/spec with spaces.md")"

    # Generate ephemeral Cosign keypair
    (
        cd "$TMP_ROOT"
        COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1
    )
    cp "$TMP_ROOT/cosign.pub" "$FIX9/t0/cosign.pub"

    cat > "$FIX9/t0/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "t0_date": "2026-10-31T00:00:00Z",
  "hash_algorithm": "sha256-hex-lowercase",
  "artifacts": [
    {
      "path": "spec with spaces.md",
      "sha256": "${SPEC_SHA}",
      "tau": "LEMMA",
      "normative": true
    }
  ],
  "signatures": {
    "git_commit": "${SIGNED_SHA}",
    "git_allowed_signers": "allowed_signers",
    "sigstore_bundle": "T0.json.bundle",
    "cosign_public_key": "cosign.pub"
  }
}
EOF

    COSIGN_PASSWORD="" cosign sign-blob \
        --key "$TMP_ROOT/cosign.key" \
        --bundle "$FIX9/t0/T0.json.bundle" \
        --tlog-upload=false \
        --yes \
        "$FIX9/t0/T0.json" >/dev/null 2>&1

    assert_pass "full verification passes with signed git commit and valid cosign bundle" \
        env T0_DIR="$FIX9/t0" "$VERIFY_SCRIPT"

    # Negative test: tampered T0.json fails cosign verification
    cp "$FIX9/t0/T0.json" "$FIX9/t0/T0.json.orig"
    jq '.t0_date = "2027-01-01T00:00:00Z"' "$FIX9/t0/T0.json.orig" > "$FIX9/t0/T0.json"
    assert_fail "tampered T0.json fails cosign bundle verification" \
        env T0_DIR="$FIX9/t0" "$VERIFY_SCRIPT"

    # Negative test: unsigned git commit fails git verify-commit even with valid cosign bundle
    jq --arg sha "$UNSIGNED_SHA" '.signatures.git_commit = $sha' "$FIX9/t0/T0.json.orig" > "$FIX9/t0/T0.json"
    COSIGN_PASSWORD="" cosign sign-blob \
        --key "$TMP_ROOT/cosign.key" \
        --bundle "$FIX9/t0/T0.json.bundle" \
        --tlog-upload=false \
        --yes \
        "$FIX9/t0/T0.json" >/dev/null 2>&1
    assert_fail "unsigned git commit fails git verify-commit" \
        env T0_DIR="$FIX9/t0" "$VERIFY_SCRIPT"
else
    echo "⚠️  Skipping full cosign/ssh-keygen crypto fixture tests (cosign or ssh-keygen not in PATH)."
fi

echo ""
echo "Test summary: $PASS_COUNT passed, $FAIL_COUNT failed."
if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
fi
