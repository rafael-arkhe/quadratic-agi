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

# 10. Parametrized manifest support (--manifest and MANIFEST_FILE)
FIX10="$TMP_ROOT/parametrized_t1"
make_base_fixture "$FIX10"
mv "$FIX10/T0.json" "$FIX10/T1.json"
assert_fail "default manifest name fails closed when only T1.json exists" \
    env T0_DIR="$FIX10" "$VERIFY_SCRIPT" --hashes-only
assert_pass "--manifest T1.json passes on valid T1 manifest" \
    env T0_DIR="$FIX10" "$VERIFY_SCRIPT" --manifest T1.json --hashes-only
assert_pass "MANIFEST_FILE=T1.json passes on valid T1 manifest" \
    env T0_DIR="$FIX10" MANIFEST_FILE="T1.json" "$VERIFY_SCRIPT" --hashes-only

# 11. Sealed-path diff guard regression tests (check_sealed_diff.sh)
DIFF_SCRIPT="${SCRIPT_DIR}/check_sealed_diff.sh"
FIX11="$TMP_ROOT/sealed_diff_repo"
mkdir -p "$FIX11/arkhe-t0" "$FIX11/spec"
git -C "$FIX11" init -q
git -C "$FIX11" config user.name "T0 Diff Test"
git -C "$FIX11" config user.email "t0-diff@example.com"

printf 'sealed readme\n' > "$FIX11/arkhe-t0/README.md"
printf 'sealed spec v1\n' > "$FIX11/spec/mmr-profile-v1.md"
printf 'unsealed note\n' > "$FIX11/NOTES.md"
printf '{}' > "$FIX11/arkhe-t0/T0.json.bundle"

README_SHA="$(sha256_of "$FIX11/arkhe-t0/README.md")"
SPEC_V1_SHA="$(sha256_of "$FIX11/spec/mmr-profile-v1.md")"

cat > "$FIX11/arkhe-t0/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "artifacts": [
    { "path": "README.md", "sha256": "${README_SHA}", "normative": false },
    { "path": "../spec/mmr-profile-v1.md", "sha256": "${SPEC_V1_SHA}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF

git -C "$FIX11" add .
git -C "$FIX11" commit -q --no-gpg-sign -m "base sealed state"
BASE_SHA="$(git -C "$FIX11" rev-parse HEAD)"

# 11a. Editing an unsealed file passes
printf 'updated unsealed note\n' > "$FIX11/NOTES.md"
git -C "$FIX11" add NOTES.md
git -C "$FIX11" commit -q --no-gpg-sign -m "edit unsealed file"
UNSEALED_EDIT_SHA="$(git -C "$FIX11" rev-parse HEAD)"
assert_pass "sealed-diff allows editing unsealed files" \
    "$DIFF_SCRIPT" --repo-root "$FIX11" --base-ref "$BASE_SHA" --head-ref "$UNSEALED_EDIT_SHA"

# 11b. Editing a sealed artifact fails closed
git -C "$FIX11" checkout -q "$BASE_SHA"
printf 'tampered readme\n' >> "$FIX11/arkhe-t0/README.md"
git -C "$FIX11" add arkhe-t0/README.md
git -C "$FIX11" commit -q --no-gpg-sign -m "tamper sealed readme"
TAMPER_ARTIFACT_SHA="$(git -C "$FIX11" rev-parse HEAD)"
assert_fail "sealed-diff blocks editing sealed artifact (arkhe-t0/README.md)" \
    "$DIFF_SCRIPT" --repo-root "$FIX11" --base-ref "$BASE_SHA" --head-ref "$TAMPER_ARTIFACT_SHA"

# 11c. Restoring a corrupted sealed artifact back to its exact sealed hash is allowed
printf 'sealed readme\n' > "$FIX11/arkhe-t0/README.md"
git -C "$FIX11" add arkhe-t0/README.md
git -C "$FIX11" commit -q --no-gpg-sign -m "restore sealed readme"
RESTORE_SHA="$(git -C "$FIX11" rev-parse HEAD)"
assert_pass "sealed-diff allows restoring corrupted artifact to exact sealed SHA-256" \
    "$DIFF_SCRIPT" --repo-root "$FIX11" --base-ref "$TAMPER_ARTIFACT_SHA" --head-ref "$RESTORE_SHA"

# 11d. Editing a sealed manifest itself fails closed
git -C "$FIX11" checkout -q "$BASE_SHA"
jq '.schema_version = "tampered"' "$FIX11/arkhe-t0/T0.json" > "$FIX11/arkhe-t0/T0.json.tmp"
mv "$FIX11/arkhe-t0/T0.json.tmp" "$FIX11/arkhe-t0/T0.json"
git -C "$FIX11" add arkhe-t0/T0.json
git -C "$FIX11" commit -q --no-gpg-sign -m "tamper sealed manifest"
TAMPER_MANIFEST_SHA="$(git -C "$FIX11" rev-parse HEAD)"
assert_fail "sealed-diff blocks editing frozen manifest (arkhe-t0/T0.json)" \
    "$DIFF_SCRIPT" --repo-root "$FIX11" --base-ref "$BASE_SHA" --head-ref "$TAMPER_MANIFEST_SHA"

# 12. scope.normative completeness regression tests
FIX12="$TMP_ROOT/scope_normative_coverage"
make_base_fixture "$FIX12"
mkdir -p "$FIX12/artifacts"
printf 'wasm bytes\n' > "$FIX12/artifacts/mod.wasm"
printf '{"sha256":"abc"}\n' > "$FIX12/artifacts/mod.sha256.json"
WASM_SHA="$(sha256_of "$FIX12/artifacts/mod.wasm")"
WASM_META_SHA="$(sha256_of "$FIX12/artifacts/mod.sha256.json")"

# 12a. Missing scope.normative entry in artifacts fails closed
cat > "$FIX12/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "scope": {
    "normative": [
      "artifacts/mod.wasm",
      "artifacts/mod.sha256.json"
    ]
  },
  "artifacts": [
    { "path": "artifacts/mod.wasm", "sha256": "${WASM_SHA}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T2.json.bundle"
  }
}
EOF
assert_fail "scope.normative path missing from artifacts fails closed" \
    env T0_DIR="$FIX12" "$VERIFY_SCRIPT" --manifest T2.json --hashes-only

# 12b. scope.normative entry marked normative: false in artifacts fails closed
cat > "$FIX12/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "scope": {
    "normative": [
      "artifacts/mod.wasm",
      "artifacts/mod.sha256.json"
    ]
  },
  "artifacts": [
    { "path": "artifacts/mod.wasm", "sha256": "${WASM_SHA}", "normative": true },
    { "path": "artifacts/mod.sha256.json", "sha256": "${WASM_META_SHA}", "normative": false }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T2.json.bundle"
  }
}
EOF
assert_fail "scope.normative path with normative: false in artifacts fails closed" \
    env T0_DIR="$FIX12" "$VERIFY_SCRIPT" --manifest T2.json --hashes-only

# 12c. Directory prefix in scope.normative with no matching normative artifact fails closed
cat > "$FIX12/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "scope": {
    "normative": [
      "missing_dir/"
    ]
  },
  "artifacts": [
    { "path": "artifacts/mod.wasm", "sha256": "${WASM_SHA}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T2.json.bundle"
  }
}
EOF
assert_fail "scope.normative directory prefix with no matching artifact fails closed" \
    env T0_DIR="$FIX12" "$VERIFY_SCRIPT" --manifest T2.json --hashes-only

# 12d. Complete scope.normative coverage (exact paths and directory prefix) passes
cat > "$FIX12/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "scope": {
    "normative": [
      "artifacts/",
      "artifacts/mod.wasm",
      "artifacts/mod.sha256.json"
    ]
  },
  "artifacts": [
    { "path": "artifacts/mod.wasm", "sha256": "${WASM_SHA}", "normative": true },
    { "path": "artifacts/mod.sha256.json", "sha256": "${WASM_META_SHA}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T2.json.bundle"
  }
}
EOF
assert_pass "complete scope.normative coverage in artifacts with normative: true passes" \
    env T0_DIR="$FIX12" "$VERIFY_SCRIPT" --manifest T2.json --hashes-only

# 13. Sealed-diff protection for arkhe-t2 vendored artifacts and unsealed draft handling
FIX13="$TMP_ROOT/sealed_diff_t2"
mkdir -p "$FIX13/arkhe-t2/artifacts"
git -C "$FIX13" init -q
git -C "$FIX13" config user.name "T2 Diff Test"
git -C "$FIX13" config user.email "t2-diff@example.com"

printf 'wasm v1\n' > "$FIX13/arkhe-t2/artifacts/arkhe_verify_invariants.wasm"
printf '{"v":1}\n' > "$FIX13/arkhe-t2/artifacts/arkhe_verify_invariants.sha256.json"
T2_WASM_SHA="$(sha256_of "$FIX13/arkhe-t2/artifacts/arkhe_verify_invariants.wasm")"
T2_META_SHA="$(sha256_of "$FIX13/arkhe-t2/artifacts/arkhe_verify_invariants.sha256.json")"

# 13a. Unsealed manifest in base (missing signatures) can be sealed
cat > "$FIX13/arkhe-t2/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "artifacts": [
    { "path": "artifacts/arkhe_verify_invariants.wasm", "sha256": "${T2_WASM_SHA}", "normative": true }
  ]
}
EOF
git -C "$FIX13" add .
git -C "$FIX13" commit -q --no-gpg-sign -m "unsealed T2 draft"
UNSEALED_T2_SHA="$(git -C "$FIX13" rev-parse HEAD)"

printf '{}' > "$FIX13/arkhe-t2/T2.json.bundle"
cat > "$FIX13/arkhe-t2/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "artifacts": [
    { "path": "artifacts/arkhe_verify_invariants.wasm", "sha256": "${T2_WASM_SHA}", "normative": true },
    { "path": "artifacts/arkhe_verify_invariants.sha256.json", "sha256": "${T2_META_SHA}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T2.json.bundle"
  }
}
EOF
git -C "$FIX13" add .
git -C "$FIX13" commit -q --no-gpg-sign -m "seal T2"
SEALED_T2_SHA="$(git -C "$FIX13" rev-parse HEAD)"
assert_pass "sealed-diff allows sealing an unsealed draft manifest" \
    "$DIFF_SCRIPT" --repo-root "$FIX13" --base-ref "$UNSEALED_T2_SHA" --head-ref "$SEALED_T2_SHA"

# 13b. Once sealed, modifying vendored WASM artifact fails closed
printf 'tampered wasm\n' > "$FIX13/arkhe-t2/artifacts/arkhe_verify_invariants.wasm"
git -C "$FIX13" add arkhe-t2/artifacts/arkhe_verify_invariants.wasm
git -C "$FIX13" commit -q --no-gpg-sign -m "tamper vendored wasm"
TAMPER_WASM_SHA="$(git -C "$FIX13" rev-parse HEAD)"
assert_fail "sealed-diff blocks modifying vendored WASM artifact in arkhe-t2/artifacts/" \
    "$DIFF_SCRIPT" --repo-root "$FIX13" --base-ref "$SEALED_T2_SHA" --head-ref "$TAMPER_WASM_SHA"

# 13c. Once sealed, modifying T2.json.bundle fails closed
git -C "$FIX13" checkout -q "$SEALED_T2_SHA"
printf '{"tampered":true}\n' > "$FIX13/arkhe-t2/T2.json.bundle"
git -C "$FIX13" add arkhe-t2/T2.json.bundle
git -C "$FIX13" commit -q --no-gpg-sign -m "tamper T2 bundle"
TAMPER_BUNDLE_SHA="$(git -C "$FIX13" rev-parse HEAD)"
assert_fail "sealed-diff blocks modifying sealed T2.json.bundle" \
    "$DIFF_SCRIPT" --repo-root "$FIX13" --base-ref "$SEALED_T2_SHA" --head-ref "$TAMPER_BUNDLE_SHA"

# 14. Cross-repo resolution (--repo-map, ARKHE_REPO_MAP, traversal, and scope.normative)
FIX14="$TMP_ROOT/cross_repo_manifest"
EXT_REPO="$TMP_ROOT/ext_arkhe_chain"
mkdir -p "$FIX14" "$EXT_REPO/verification/artifacts"
printf 'local readme\n' > "$FIX14/README.md"
printf 'wasm bytes v1\n' > "$EXT_REPO/verification/artifacts/arkhe_verify_invariants.wasm"
printf '{"sha256":"demo"}\n' > "$EXT_REPO/verification/artifacts/arkhe_verify_invariants.sha256.json"
printf 'outside secret\n' > "$TMP_ROOT/secret.txt"

LOCAL_README_SHA="$(sha256_of "$FIX14/README.md")"
EXT_WASM_SHA="$(sha256_of "$EXT_REPO/verification/artifacts/arkhe_verify_invariants.wasm")"
EXT_META_SHA="$(sha256_of "$EXT_REPO/verification/artifacts/arkhe_verify_invariants.sha256.json")"
SECRET_SHA="$(sha256_of "$TMP_ROOT/secret.txt")"

cat > "$FIX14/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "scope": {
    "normative": [
      "arkhe-chain:verification/artifacts/arkhe_verify_invariants.wasm",
      "arkhe-chain:verification/artifacts/arkhe_verify_invariants.sha256.json"
    ]
  },
  "artifacts": [
    {
      "path": "README.md",
      "sha256": "${LOCAL_README_SHA}",
      "normative": false
    },
    {
      "path": "arkhe-chain:verification/artifacts/arkhe_verify_invariants.wasm",
      "sha256": "${EXT_WASM_SHA}",
      "normative": true
    },
    {
      "path": "arkhe-chain:verification/artifacts/arkhe_verify_invariants.sha256.json",
      "sha256": "${EXT_META_SHA}",
      "normative": true
    }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T2.json.bundle"
  }
}
EOF

# 14a. Positive: --repo-map <name>=<dir> and --repo-map=<name>=<dir>
assert_pass "--repo-map <name>=<dir> resolves cross-repo artifacts" \
    env T0_DIR="$FIX14" "$VERIFY_SCRIPT" --manifest T2.json --repo-map "arkhe-chain=$EXT_REPO" --hashes-only
assert_pass "--repo-map=<name>=<dir> resolves cross-repo artifacts" \
    env T0_DIR="$FIX14" "$VERIFY_SCRIPT" --manifest T2.json "--repo-map=arkhe-chain=$EXT_REPO" --hashes-only

# 14b. Positive: ARKHE_REPO_MAP environment variable
assert_pass "ARKHE_REPO_MAP resolves cross-repo artifacts" \
    env T0_DIR="$FIX14" ARKHE_REPO_MAP="arkhe-chain=$EXT_REPO" "$VERIFY_SCRIPT" --manifest T2.json --hashes-only

# 14c. Negative: missing repo mapping fails closed
assert_fail "cross-repo manifest without --repo-map or ARKHE_REPO_MAP fails closed" \
    env T0_DIR="$FIX14" "$VERIFY_SCRIPT" --manifest T2.json --hashes-only

# 14d. Negative: tampered external artifact hash fails closed
printf 'tampered wasm\n' >> "$EXT_REPO/verification/artifacts/arkhe_verify_invariants.wasm"
assert_fail "cross-repo artifact hash mismatch fails closed" \
    env T0_DIR="$FIX14" "$VERIFY_SCRIPT" --manifest T2.json --repo-map "arkhe-chain=$EXT_REPO" --hashes-only
printf 'wasm bytes v1\n' > "$EXT_REPO/verification/artifacts/arkhe_verify_invariants.wasm"

# 14e. Negative: cross-repo path traversal with .. fails closed
FIX14_TRAV="$TMP_ROOT/cross_repo_traversal"
mkdir -p "$FIX14_TRAV"
cat > "$FIX14_TRAV/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "artifacts": [
    {
      "path": "arkhe-chain:../secret.txt",
      "sha256": "${SECRET_SHA}",
      "normative": true
    }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T2.json.bundle"
  }
}
EOF
assert_fail "cross-repo path traversal (../secret.txt) fails closed" \
    env T0_DIR="$FIX14_TRAV" "$VERIFY_SCRIPT" --manifest T2.json --repo-map "arkhe-chain=$EXT_REPO" --hashes-only

jq '.artifacts[0].path = "arkhe-chain:verification/../../secret.txt"' "$FIX14_TRAV/T2.json" > "$FIX14_TRAV/T2.json.tmp"
mv "$FIX14_TRAV/T2.json.tmp" "$FIX14_TRAV/T2.json"
assert_fail "cross-repo nested path traversal (verification/../../secret.txt) fails closed" \
    env T0_DIR="$FIX14_TRAV" "$VERIFY_SCRIPT" --manifest T2.json --repo-map "arkhe-chain=$EXT_REPO" --hashes-only

# 14f. Negative: symlink escape outside mapped repo root fails closed
ln -s "$TMP_ROOT/secret.txt" "$EXT_REPO/verification/artifacts/escape_link.txt"
jq '.artifacts[0].path = "arkhe-chain:verification/artifacts/escape_link.txt"' "$FIX14_TRAV/T2.json" > "$FIX14_TRAV/T2.json.tmp"
mv "$FIX14_TRAV/T2.json.tmp" "$FIX14_TRAV/T2.json"
assert_fail "cross-repo symlink escape fails closed" \
    env T0_DIR="$FIX14_TRAV" "$VERIFY_SCRIPT" --manifest T2.json --repo-map "arkhe-chain=$EXT_REPO" --hashes-only
rm -f "$EXT_REPO/verification/artifacts/escape_link.txt"

# 14g. Negative: cross-repo scope.normative entry omitted or normative: false fails closed
FIX14_SCOPE="$TMP_ROOT/cross_repo_scope_mismatch"
mkdir -p "$FIX14_SCOPE"
cp "$FIX14/README.md" "$FIX14_SCOPE/README.md"
jq 'del(.artifacts[2])' "$FIX14/T2.json" > "$FIX14_SCOPE/T2.json"
assert_fail "cross-repo scope.normative entry missing from artifacts fails closed" \
    env T0_DIR="$FIX14_SCOPE" "$VERIFY_SCRIPT" --manifest T2.json --repo-map "arkhe-chain=$EXT_REPO" --hashes-only

jq '.artifacts[2].normative = false' "$FIX14/T2.json" > "$FIX14_SCOPE/T2.json"
assert_fail "cross-repo scope.normative entry with normative: false fails closed" \
    env T0_DIR="$FIX14_SCOPE" "$VERIFY_SCRIPT" --manifest T2.json --repo-map "arkhe-chain=$EXT_REPO" --hashes-only

# 15. Sealed-path diff guard with cross-repo prefixes (check_sealed_diff.sh)
FIX15="$TMP_ROOT/sealed_diff_cross_repo"
mkdir -p "$FIX15/arkhe-t2"
git -C "$FIX15" init -q
git -C "$FIX15" config user.name "T2 Cross-Repo Diff Test"
git -C "$FIX15" config user.email "t2-cross-diff@example.com"

printf 't2 readme\n' > "$FIX15/arkhe-t2/README.md"
printf 'unsealed note\n' > "$FIX15/NOTES.md"
printf '{}' > "$FIX15/arkhe-t2/T2.json.bundle"
printf 'pub\n' > "$FIX15/arkhe-t2/cosign.pub"
T2_README_SHA="$(sha256_of "$FIX15/arkhe-t2/README.md")"

cat > "$FIX15/arkhe-t2/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "artifacts": [
    { "path": "README.md", "sha256": "${T2_README_SHA}", "normative": false },
    { "path": "arkhe-chain:verification/artifacts/arkhe_verify_invariants.wasm", "sha256": "${EXT_WASM_SHA}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T2.json.bundle",
    "cosign_public_key": "cosign.pub"
  }
}
EOF

git -C "$FIX15" add .
git -C "$FIX15" commit -q --no-gpg-sign -m "base sealed T2 cross-repo state"
T2_BASE_SHA="$(git -C "$FIX15" rev-parse HEAD)"

# 15a. Editing unsealed file passes without cross-repo normalization error
printf 'updated note\n' > "$FIX15/NOTES.md"
git -C "$FIX15" add NOTES.md
git -C "$FIX15" commit -q --no-gpg-sign -m "edit unsealed note"
T2_UNSEALED_SHA="$(git -C "$FIX15" rev-parse HEAD)"
assert_pass "sealed-diff ignores cross-repo prefixes and allows unsealed edits" \
    "$DIFF_SCRIPT" --repo-root "$FIX15" --base-ref "$T2_BASE_SHA" --head-ref "$T2_UNSEALED_SHA"

# 15b. Editing local frozen artifact in arkhe-t2/ fails closed
git -C "$FIX15" checkout -q "$T2_BASE_SHA"
printf 'tampered t2 readme\n' >> "$FIX15/arkhe-t2/README.md"
git -C "$FIX15" add arkhe-t2/README.md
git -C "$FIX15" commit -q --no-gpg-sign -m "tamper t2 readme"
T2_TAMPER_README_SHA="$(git -C "$FIX15" rev-parse HEAD)"
assert_fail "sealed-diff blocks editing local frozen artifact (arkhe-t2/README.md)" \
    "$DIFF_SCRIPT" --repo-root "$FIX15" --base-ref "$T2_BASE_SHA" --head-ref "$T2_TAMPER_README_SHA"

# 15c. Editing sealed T2.json or signature bundle fails closed
git -C "$FIX15" checkout -q "$T2_BASE_SHA"
printf '{"tampered":true}\n' > "$FIX15/arkhe-t2/T2.json.bundle"
git -C "$FIX15" add arkhe-t2/T2.json.bundle
git -C "$FIX15" commit -q --no-gpg-sign -m "tamper t2 bundle"
T2_TAMPER_BUNDLE_SHA="$(git -C "$FIX15" rev-parse HEAD)"
assert_fail "sealed-diff blocks editing T2 signature bundle (arkhe-t2/T2.json.bundle)" \
    "$DIFF_SCRIPT" --repo-root "$FIX15" --base-ref "$T2_BASE_SHA" --head-ref "$T2_TAMPER_BUNDLE_SHA"

git -C "$FIX15" checkout -q "$T2_BASE_SHA"
jq '.schema_version = "tampered"' "$FIX15/arkhe-t2/T2.json" > "$FIX15/arkhe-t2/T2.json.tmp"
mv "$FIX15/arkhe-t2/T2.json.tmp" "$FIX15/arkhe-t2/T2.json"
git -C "$FIX15" add arkhe-t2/T2.json
git -C "$FIX15" commit -q --no-gpg-sign -m "tamper t2 manifest"
T2_TAMPER_MANIFEST_SHA="$(git -C "$FIX15" rev-parse HEAD)"
assert_fail "sealed-diff blocks editing sealed T2.json" \
    "$DIFF_SCRIPT" --repo-root "$FIX15" --base-ref "$T2_BASE_SHA" --head-ref "$T2_TAMPER_MANIFEST_SHA"

# 15d. Initial sealing transition of an unsigned base manifest is allowed, while unsealed edits fail closed
FIX15_INIT="$TMP_ROOT/sealed_diff_initial_seal"
mkdir -p "$FIX15_INIT/arkhe-t2"
git -C "$FIX15_INIT" init -q
git -C "$FIX15_INIT" config user.name "T2 Init Test"
git -C "$FIX15_INIT" config user.email "t2-init@example.com"
printf 't2 readme\n' > "$FIX15_INIT/arkhe-t2/README.md"
cat > "$FIX15_INIT/arkhe-t2/T2.json" <<EOF
{
  "schema_version": "arkhe-t2-v1",
  "artifacts": [
    { "path": "README.md", "sha256": "${T2_README_SHA}", "normative": false },
    { "path": "arkhe-chain:verification/artifacts/arkhe_verify_invariants.wasm", "sha256": "${EXT_WASM_SHA}", "normative": true }
  ]
}
EOF
git -C "$FIX15_INIT" add .
git -C "$FIX15_INIT" commit -q --no-gpg-sign -m "unsealed T2 base"
INIT_BASE_SHA="$(git -C "$FIX15_INIT" rev-parse HEAD)"

jq '.schema_version = "still-unsealed"' "$FIX15_INIT/arkhe-t2/T2.json" > "$FIX15_INIT/arkhe-t2/T2.json.tmp"
mv "$FIX15_INIT/arkhe-t2/T2.json.tmp" "$FIX15_INIT/arkhe-t2/T2.json"
git -C "$FIX15_INIT" add arkhe-t2/T2.json
git -C "$FIX15_INIT" commit -q --no-gpg-sign -m "edit without sealing"
INIT_UNSEALED_EDIT_SHA="$(git -C "$FIX15_INIT" rev-parse HEAD)"
assert_fail "sealed-diff blocks editing unsigned base manifest without adding signatures" \
    "$DIFF_SCRIPT" --repo-root "$FIX15_INIT" --base-ref "$INIT_BASE_SHA" --head-ref "$INIT_UNSEALED_EDIT_SHA"

git -C "$FIX15_INIT" checkout -q "$INIT_BASE_SHA"
jq '.signatures = {"git_commit": "0123456789abcdef0123456789abcdef01234567", "sigstore_bundle": "T2.json.bundle"}' \
    "$FIX15_INIT/arkhe-t2/T2.json" > "$FIX15_INIT/arkhe-t2/T2.json.tmp"
mv "$FIX15_INIT/arkhe-t2/T2.json.tmp" "$FIX15_INIT/arkhe-t2/T2.json"
git -C "$FIX15_INIT" add arkhe-t2/T2.json
git -C "$FIX15_INIT" commit -q --no-gpg-sign -m "initial seal of T2"
INIT_SEALED_SHA="$(git -C "$FIX15_INIT" rev-parse HEAD)"
assert_pass "sealed-diff allows one-time initial sealing of unsigned base manifest" \
    "$DIFF_SCRIPT" --repo-root "$FIX15_INIT" --base-ref "$INIT_BASE_SHA" --head-ref "$INIT_SEALED_SHA"

echo ""
echo "Test summary: $PASS_COUNT passed, $FAIL_COUNT failed."
if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
fi
