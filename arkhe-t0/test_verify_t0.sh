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

assert_fail_stderr_contains() {
    local expected_substr="$1"
    local name="$2"
    shift 2

    local stderr_file="$TMP_ROOT/last_stderr.txt"
    local rc=0
    "$@" >/dev/null 2>"$stderr_file" || rc=$?

    if [ "$rc" -eq 0 ]; then
        echo "❌ FAIL (esperado exit != 0, obtido 0): $name" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
        return
    fi

    if grep -Fq "$expected_substr" "$stderr_file"; then
        echo "✅ PASS (rejeitado com diagnóstico '${expected_substr}'): $name"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL (stderr não contém '${expected_substr}'): $name" >&2
        echo "   stderr obtido: $(cat "$stderr_file")" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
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

# 14. Superseded artifact verification (--superseded-by) and check_sealed_diff.sh T(n+1) supersession
if command -v ssh-keygen >/dev/null 2>&1; then
    FIX14="$TMP_ROOT/superseded_chain_repo"
    mkdir -p "$FIX14/arkhe-t0" "$FIX14/arkhe-t3" "$FIX14/spec"
    git -C "$FIX14" init -q
    git -C "$FIX14" config user.name "T3 Chain Test"
    git -C "$FIX14" config user.email "t3-chain@example.com"

    ssh-keygen -q -t ed25519 -N "" -f "$TMP_ROOT/t0_sup_key"
    ssh-keygen -q -t ed25519 -N "" -f "$TMP_ROOT/t3_sup_key"
    printf 't3-chain@example.com namespaces="git" %s\n' "$(cat "$TMP_ROOT/t0_sup_key.pub")" > "$FIX14/arkhe-t0/allowed_signers"
    printf 't3-chain@example.com namespaces="git" %s\n' "$(cat "$TMP_ROOT/t3_sup_key.pub")" > "$FIX14/arkhe-t3/allowed_signers"

    # Commit 1 (unsigned): for negative unsigned-commit test
    printf 'unsigned base\n' > "$FIX14/unsigned.txt"
    git -C "$FIX14" add unsigned.txt
    git -C "$FIX14" commit -q --no-gpg-sign -m "unsigned commit"
    FIX14_UNSIGNED_SHA="$(git -C "$FIX14" rev-parse HEAD)"

    # Commit 2 (signed): T0 historical freeze commit
    printf 'original english spec v1\n' > "$FIX14/spec/mmr-profile-v1.md"
    printf 't0 readme\n' > "$FIX14/arkhe-t0/README.md"
    git -C "$FIX14" add arkhe-t0/allowed_signers arkhe-t0/README.md spec/mmr-profile-v1.md
    git -C "$FIX14" -c gpg.format=ssh -c "user.signingkey=$TMP_ROOT/t0_sup_key" commit -q -S -m "T0 signed freeze"
    FIX14_T0_COMMIT="$(git -C "$FIX14" rev-parse HEAD)"

    ORIG_SPEC_SHA="$(sha256_of "$FIX14/spec/mmr-profile-v1.md")"
    T0_README_SHA="$(sha256_of "$FIX14/arkhe-t0/README.md")"

    cat > "$FIX14/arkhe-t0/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "artifacts": [
    { "path": "README.md", "sha256": "${T0_README_SHA}", "normative": false },
    { "path": "../spec/mmr-profile-v1.md", "sha256": "${ORIG_SPEC_SHA}", "normative": true }
  ],
  "signatures": {
    "git_commit": "${FIX14_T0_COMMIT}",
    "git_allowed_signers": "allowed_signers",
    "sigstore_bundle": "T0.json.bundle",
    "cosign_public_key": "cosign.pub"
  }
}
EOF
    printf '{"base64Signature":"placeholder"}\n' > "$FIX14/arkhe-t0/T0.json.bundle"
    printf 'placeholder-pub\n' > "$FIX14/arkhe-t0/cosign.pub"

    if command -v cosign >/dev/null 2>&1; then
        mkdir -p "$TMP_ROOT/t0_cosign" "$TMP_ROOT/t3_cosign"
        (cd "$TMP_ROOT/t0_cosign" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1)
        (cd "$TMP_ROOT/t3_cosign" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1)
        cp "$TMP_ROOT/t0_cosign/cosign.pub" "$FIX14/arkhe-t0/cosign.pub"
        cp "$TMP_ROOT/t3_cosign/cosign.pub" "$FIX14/arkhe-t3/cosign.pub"
        COSIGN_PASSWORD="" cosign sign-blob \
            --key "$TMP_ROOT/t0_cosign/cosign.key" \
            --bundle "$FIX14/arkhe-t0/T0.json.bundle" \
            --tlog-upload=false --yes "$FIX14/arkhe-t0/T0.json" >/dev/null 2>&1
    else
        printf 'placeholder-pub\n' > "$FIX14/arkhe-t3/cosign.pub"
    fi

    git -C "$FIX14" add arkhe-t0/T0.json arkhe-t0/T0.json.bundle arkhe-t0/cosign.pub
    git -C "$FIX14" commit -q --no-gpg-sign -m "anchor T0 manifest"
    FIX14_BASE_SHA="$(git -C "$FIX14" rev-parse HEAD)"

    # Commit 4 (signed): translate spec/mmr-profile-v1.md to pt-BR and freeze T3
    printf 'especificacao pt-BR v1\n' > "$FIX14/spec/mmr-profile-v1.md"
    printf 't3 readme\n' > "$FIX14/arkhe-t3/README.md"
    git -C "$FIX14" add spec/mmr-profile-v1.md arkhe-t3/README.md arkhe-t3/allowed_signers
    git -C "$FIX14" -c gpg.format=ssh -c "user.signingkey=$TMP_ROOT/t3_sup_key" commit -q -S -m "T3 signed freeze"
    FIX14_T3_COMMIT="$(git -C "$FIX14" rev-parse HEAD)"

    PTBR_SPEC_SHA="$(sha256_of "$FIX14/spec/mmr-profile-v1.md")"
    T3_README_SHA="$(sha256_of "$FIX14/arkhe-t3/README.md")"

    cat > "$FIX14/arkhe-t3/T3.json" <<EOF
{
  "schema_version": "arkhe-t3-v1",
  "supersedes_artifacts": [
    {
      "path": "../spec/mmr-profile-v1.md",
      "predecessor_manifest": "../arkhe-t0/T0.json",
      "predecessor_sha256": "${ORIG_SPEC_SHA}",
      "new_sha256": "${PTBR_SPEC_SHA}"
    }
  ],
  "artifacts": [
    { "path": "README.md", "sha256": "${T3_README_SHA}", "normative": false },
    { "path": "../spec/mmr-profile-v1.md", "sha256": "${PTBR_SPEC_SHA}", "normative": true }
  ],
  "signatures": {
    "git_commit": "${FIX14_T3_COMMIT}",
    "git_allowed_signers": "allowed_signers",
    "sigstore_bundle": "T3.json.bundle",
    "cosign_public_key": "cosign.pub"
  }
}
EOF
    if command -v cosign >/dev/null 2>&1; then
        COSIGN_PASSWORD="" cosign sign-blob \
            --key "$TMP_ROOT/t3_cosign/cosign.key" \
            --bundle "$FIX14/arkhe-t3/T3.json.bundle" \
            --tlog-upload=false --yes "$FIX14/arkhe-t3/T3.json" >/dev/null 2>&1
    else
        printf '{"base64Signature":"placeholder"}\n' > "$FIX14/arkhe-t3/T3.json.bundle"
    fi

    git -C "$FIX14" add arkhe-t3/T3.json arkhe-t3/T3.json.bundle arkhe-t3/cosign.pub
    git -C "$FIX14" commit -q --no-gpg-sign -m "anchor T3 manifest"
    FIX14_T3_HEAD_SHA="$(git -C "$FIX14" rev-parse HEAD)"

    # 14a. Isolated T0 fails after pt-BR translation; with --superseded-by T3 passes
    assert_fail "isolated T0 fails when superseded artifact changed on disk" \
        env T0_DIR="$FIX14/arkhe-t0" "$VERIFY_SCRIPT" --hashes-only
    assert_pass "T0 passes with --superseded-by ../arkhe-t3/T3.json (--hashes-only)" \
        env T0_DIR="$FIX14/arkhe-t0" "$VERIFY_SCRIPT" --superseded-by ../arkhe-t3/T3.json --hashes-only
    assert_pass "T0 passes with ARKHE_SUPERSEDED_BY=../arkhe-t3/T3.json (--hashes-only)" \
        env T0_DIR="$FIX14/arkhe-t0" ARKHE_SUPERSEDED_BY="../arkhe-t3/T3.json" "$VERIFY_SCRIPT" --hashes-only

    # 14b. check_sealed_diff.sh allows modification backed by valid signed T3 in same PR
    assert_pass "sealed-diff allows modifying sealed artifact backed by signed T(n+1) supersession" \
        "$DIFF_SCRIPT" --repo-root "$FIX14" --base-ref "$FIX14_BASE_SHA" --head-ref "$FIX14_T3_HEAD_SHA"

    # 14c. Full cryptographic verification of superseded chain (when cosign is in PATH)
    if command -v cosign >/dev/null 2>&1; then
        assert_pass "full crypto T0 verification passes with signed --superseded-by ../arkhe-t3/T3.json" \
            env T0_DIR="$FIX14/arkhe-t0" "$VERIFY_SCRIPT" --superseded-by ../arkhe-t3/T3.json

        # Tampered T3.json fails closed
        cp "$FIX14/arkhe-t3/T3.json" "$FIX14/arkhe-t3/T3.json.bak"
        jq '.schema_version = "arkhe-t3-tampered"' "$FIX14/arkhe-t3/T3.json.bak" > "$FIX14/arkhe-t3/T3.json"
        assert_fail "tampered successor manifest fails closed in --superseded-by" \
            env T0_DIR="$FIX14/arkhe-t0" "$VERIFY_SCRIPT" --superseded-by ../arkhe-t3/T3.json

        # Unsigned git commit in T3.json fails closed even with re-signed cosign bundle
        jq --arg sha "$FIX14_UNSIGNED_SHA" '.signatures.git_commit = $sha' "$FIX14/arkhe-t3/T3.json.bak" > "$FIX14/arkhe-t3/T3.json"
        COSIGN_PASSWORD="" cosign sign-blob \
            --key "$TMP_ROOT/t3_cosign/cosign.key" \
            --bundle "$FIX14/arkhe-t3/T3.json.bundle" \
            --tlog-upload=false --yes "$FIX14/arkhe-t3/T3.json" >/dev/null 2>&1
        assert_fail "successor manifest with unsigned git commit fails closed in --superseded-by" \
            env T0_DIR="$FIX14/arkhe-t0" "$VERIFY_SCRIPT" --superseded-by ../arkhe-t3/T3.json

        # Restore valid T3.json and bundle
        mv "$FIX14/arkhe-t3/T3.json.bak" "$FIX14/arkhe-t3/T3.json"
        COSIGN_PASSWORD="" cosign sign-blob \
            --key "$TMP_ROOT/t3_cosign/cosign.key" \
            --bundle "$FIX14/arkhe-t3/T3.json.bundle" \
            --tlog-upload=false --yes "$FIX14/arkhe-t3/T3.json" >/dev/null 2>&1
    fi

    # 14d. Negative: successor with unsigned git commit fails closed in check_sealed_diff.sh
    jq --arg sha "$FIX14_UNSIGNED_SHA" '.signatures.git_commit = $sha' "$FIX14/arkhe-t3/T3.json" > "$FIX14/arkhe-t3/T3.json.tmp"
    mv "$FIX14/arkhe-t3/T3.json.tmp" "$FIX14/arkhe-t3/T3.json"
    git -C "$FIX14" add arkhe-t3/T3.json
    git -C "$FIX14" commit -q --no-gpg-sign -m "unsigned T3 commit ref"
    FIX14_BAD_SIG_SHA="$(git -C "$FIX14" rev-parse HEAD)"
    assert_fail "sealed-diff rejects supersession when T(n+1) references unsigned git commit" \
        "$DIFF_SCRIPT" --repo-root "$FIX14" --base-ref "$FIX14_BASE_SHA" --head-ref "$FIX14_BAD_SIG_SHA"

    # 14e. Negative: modifying another non-superseded T0 artifact fails closed
    git -C "$FIX14" checkout -q "$FIX14_T3_HEAD_SHA"
    printf 'tampered t0 readme\n' >> "$FIX14/arkhe-t0/README.md"
    assert_fail "T0 fails closed when non-superseded artifact is tampered even with --superseded-by" \
        env T0_DIR="$FIX14/arkhe-t0" "$VERIFY_SCRIPT" --superseded-by ../arkhe-t3/T3.json --hashes-only
    git -C "$FIX14" add arkhe-t0/README.md
    git -C "$FIX14" commit -q --no-gpg-sign -m "tamper non-superseded T0 artifact"
    FIX14_EXTRA_EDIT_SHA="$(git -C "$FIX14" rev-parse HEAD)"
    assert_fail "sealed-diff rejects PR modifying non-superseded T0 artifact alongside valid T3" \
        "$DIFF_SCRIPT" --repo-root "$FIX14" --base-ref "$FIX14_BASE_SHA" --head-ref "$FIX14_EXTRA_EDIT_SHA"

    # 14f. Regression: T0 and T3 are both already sealed in base_ref, but spec/mmr-profile-v1.md
    # drifted back to T0 bytes in base_ref and is restored to T3 bytes in head_ref.
    git -C "$FIX14" checkout -q "$FIX14_T3_HEAD_SHA"
    printf 'original english spec v1\n' > "$FIX14/spec/mmr-profile-v1.md"
    git -C "$FIX14" add spec/mmr-profile-v1.md
    git -C "$FIX14" commit -q --no-gpg-sign -m "simulate merge regression to T0 spec bytes"
    FIX14_DRIFTED_BASE_SHA="$(git -C "$FIX14" rev-parse HEAD)"

    printf 'especificacao pt-BR v1\n' > "$FIX14/spec/mmr-profile-v1.md"
    git -C "$FIX14" add spec/mmr-profile-v1.md
    git -C "$FIX14" commit -q --no-gpg-sign -m "restore T3 sealed spec bytes"
    FIX14_RESTORED_T3_SHA="$(git -C "$FIX14" rev-parse HEAD)"

    assert_pass "sealed-diff allows restoring T3-superseded artifact when both T0 and T3 are sealed in base_ref" \
        "$DIFF_SCRIPT" --repo-root "$FIX14" --base-ref "$FIX14_DRIFTED_BASE_SHA" --head-ref "$FIX14_RESTORED_T3_SHA"
    assert_pass "T3 verification passes after restoring T3 sealed bytes (--hashes-only)" \
        env T0_DIR="$FIX14/arkhe-t3" MANIFEST_FILE="T3.json" "$VERIFY_SCRIPT" --hashes-only
    assert_pass "T0 passes with --superseded-by ../arkhe-t3/T3.json after restoring T3 sealed bytes (--hashes-only)" \
        env T0_DIR="$FIX14/arkhe-t0" "$VERIFY_SCRIPT" --superseded-by ../arkhe-t3/T3.json --hashes-only
    if command -v cosign >/dev/null 2>&1; then
        assert_pass "full crypto T3 verification passes after restoring T3 sealed bytes" \
            env T0_DIR="$FIX14/arkhe-t3" MANIFEST_FILE="T3.json" "$VERIFY_SCRIPT"
        assert_pass "full crypto T0 verification passes with --superseded-by ../arkhe-t3/T3.json after restore" \
            env T0_DIR="$FIX14/arkhe-t0" "$VERIFY_SCRIPT" --superseded-by ../arkhe-t3/T3.json
    fi

    # Negative: altering spec/mmr-profile-v1.md to arbitrary bytes from drifted base_ref still fails closed
    printf 'arbitrary unsealed bytes\n' > "$FIX14/spec/mmr-profile-v1.md"
    git -C "$FIX14" add spec/mmr-profile-v1.md
    git -C "$FIX14" commit -q --no-gpg-sign -m "tamper spec to arbitrary bytes"
    FIX14_ARBITRARY_SHA="$(git -C "$FIX14" rev-parse HEAD)"
    assert_fail "sealed-diff rejects modifying drifted superseded artifact to arbitrary bytes" \
        "$DIFF_SCRIPT" --repo-root "$FIX14" --base-ref "$FIX14_DRIFTED_BASE_SHA" --head-ref "$FIX14_ARBITRARY_SHA"
fi

# 15. Diagnóstico explícito em stderr por campo inválido de T0.json (contrato independente de versão do jq)
FIX15="$TMP_ROOT/schema_field_diagnostics"
make_base_fixture "$FIX15"

# 15a. JSON sintaticamente inválido reporta erro de parse JSON em stderr
printf '{ "artifacts": [\n' > "$FIX15/bad_json.json"
assert_fail_stderr_contains "JSON inválido" \
    "diagnóstico explícito em stderr para JSON sintaticamente inválido" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_json.json --hashes-only

# 15b. artifacts[0].sha256 malformado reporta campo artifacts[0].sha256 em stderr
jq '.artifacts[0].sha256 = "NOT_A_VALID_SHA256"' "$FIX15/T0.json" > "$FIX15/bad_sha.json"
assert_fail_stderr_contains "artifacts[0].sha256" \
    "diagnóstico explícito em stderr para artifacts[0].sha256 malformado" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_sha.json --hashes-only

# 15c. artifacts[0].normative não-booleano (ex.: inteiro 1) reporta artifacts[0].normative
jq '.artifacts[0].normative = 1' "$FIX15/T0.json" > "$FIX15/bad_norm_type.json"
assert_fail_stderr_contains "artifacts[0].normative" \
    "diagnóstico explícito em stderr para artifacts[0].normative não-booleano" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_norm_type.json --hashes-only

# 15d. scope.normative com caminho exato não coberto reporta scope.normative[0] e o caminho
jq '. + {"scope": {"normative": ["nao_coberto.md"]}}' "$FIX15/T0.json" > "$FIX15/bad_scope_exact.json"
assert_fail_stderr_contains "scope.normative[0]" \
    "diagnóstico explícito em stderr para scope.normative[0] exato não coberto" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_scope_exact.json --hashes-only
assert_fail_stderr_contains "nao_coberto.md" \
    "diagnóstico explícito em stderr inclui o caminho ausente em scope.normative" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_scope_exact.json --hashes-only

# 15e. scope.normative com prefixo de diretório sem correspondência reporta scope.normative[0] e o prefixo
jq '. + {"scope": {"normative": ["dir_inexistente/"]}}' "$FIX15/T0.json" > "$FIX15/bad_scope_dir.json"
assert_fail_stderr_contains "scope.normative[0]" \
    "diagnóstico explícito em stderr para prefixo de diretório em scope.normative[0]" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_scope_dir.json --hashes-only
assert_fail_stderr_contains "dir_inexistente/" \
    "diagnóstico explícito em stderr inclui o prefixo de diretório não coberto" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_scope_dir.json --hashes-only

# 15f. signatures.git_commit vazio reporta signatures.git_commit em stderr
jq '.signatures.git_commit = ""' "$FIX15/T0.json" > "$FIX15/bad_git_commit.json"
assert_fail_stderr_contains "signatures.git_commit" \
    "diagnóstico explícito em stderr para signatures.git_commit vazio" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_git_commit.json --hashes-only

# 15g. signatures.sigstore_bundle ausente reporta signatures.sigstore_bundle em stderr
jq 'del(.signatures.sigstore_bundle)' "$FIX15/T0.json" > "$FIX15/bad_bundle.json"
assert_fail_stderr_contains "signatures.sigstore_bundle" \
    "diagnóstico explícito em stderr para signatures.sigstore_bundle ausente" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_bundle.json --hashes-only

# 15h. supersedes_artifacts[0].predecessor_sha256 malformado reporta o campo em stderr
jq '. + {"supersedes_artifacts": [{"path": "spec one.md", "predecessor_manifest": "../T0.json", "predecessor_sha256": "invalid"}]}' \
    "$FIX15/T0.json" > "$FIX15/bad_supersedes.json"
assert_fail_stderr_contains "supersedes_artifacts[0].predecessor_sha256" \
    "diagnóstico explícito em stderr para supersedes_artifacts[0].predecessor_sha256 malformado" \
    env T0_DIR="$FIX15" "$VERIFY_SCRIPT" --manifest bad_supersedes.json --hashes-only

# 16. Regressão de compatibilidade scope.normative (prefixo de diretório + caminho exato + entrada não-string)
test_scope_normative_compat() {
    local fix_dir="$TMP_ROOT/scope_normative_compat"
    mkdir -p "$fix_dir/artifacts"
    printf 'normative payload\n' > "$fix_dir/artifacts/spec.md"
    local spec_sha
    spec_sha="$(sha256_of "$fix_dir/artifacts/spec.md")"

    # 16a. scope.normative válido (prefixo de diretório + caminho exato) passa
    cat > "$fix_dir/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "scope": {
    "normative": [
      "artifacts/",
      "artifacts/spec.md"
    ]
  },
  "artifacts": [
    { "path": "artifacts/spec.md", "sha256": "${spec_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    assert_pass "scope.normative compat: valid prefix and exact path pass" \
        env T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --hashes-only

    # 16b. Entrada não-string em scope.normative falha de modo fechado com diagnóstico em stderr
    cat > "$fix_dir/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "scope": {
    "normative": [123]
  },
  "artifacts": [
    { "path": "artifacts/spec.md", "sha256": "${spec_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    assert_fail_stderr_contains "scope.normative[0]" \
        "scope.normative compat: non-string entry fails closed with field diagnostic" \
        env T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --hashes-only
}

test_scope_normative_compat

# 17. Rejeição fail-closed de JSON não-estrito (chaves duplicadas e NaN) em T0.json, T0ToolchainEnvelope e check_sealed_diff.sh
test_strict_json_hardening() {
    local fix_dir="$TMP_ROOT/strict_json_hardening"
    make_base_fixture "$fix_dir"
    local spec_sha
    spec_sha="$(sha256_of "$fix_dir/spec one.md")"

    # 17a. T0.json com chave duplicada (raiz e objeto aninhado) e com NaN falha fechado
    cat > "$fix_dir/T0_dup.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "schema_version": "arkhe-t0-v1",
  "artifacts": [
    { "path": "spec one.md", "sha256": "${spec_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    assert_fail_stderr_contains "chave JSON duplicada" \
        "strict JSON: T0.json com chave duplicada falha fechado" \
        env T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --manifest T0_dup.json --hashes-only

    cat > "$fix_dir/T0_nested_dup.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "t0_date": "2026-10-31T00:00:00Z",
  "hash_algorithm": "sha256-hex-lowercase",
  "artifacts": [
    {
      "path": "spec one.md",
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "sha256": "${spec_sha}",
      "normative": false,
      "normative": true
    }
  ],
  "signatures": {
    "git_commit": "PENDING",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    assert_fail_stderr_contains "chave JSON duplicada" \
        "strict JSON: T0.json com chaves duplicadas aninhadas (sha256/normative) falha fechado (--hashes-only)" \
        env T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --manifest T0_nested_dup.json --hashes-only

    cat > "$fix_dir/T0_nan.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "drift_metric": NaN,
  "artifacts": [
    { "path": "spec one.md", "sha256": "${spec_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    assert_fail_stderr_contains "constante JSON não finita" \
        "strict JSON: T0.json com NaN falha fechado" \
        env T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --manifest T0_nan.json --hashes-only

    # 17b. T0ToolchainEnvelope com chave duplicada e com NaN falha fechado (via env e via --toolchain-envelope)
    python3 - "${SCRIPT_DIR}/toolchain-envelope.json" "$fix_dir/envelope_dup.json" "$fix_dir/envelope_nan.json" <<'PY'
import sys

src_path, dup_path, nan_path = sys.argv[1:4]
raw = open(src_path, "r", encoding="utf-8").read().rstrip()
assert raw.endswith("}")
with open(dup_path, "w", encoding="utf-8") as fh:
    fh.write(raw[:-1] + ',\n  "contract": "T0ToolchainEnvelope"\n}\n')
with open(nan_path, "w", encoding="utf-8") as fh:
    fh.write(raw[:-1] + ',\n  "drift_metric": NaN\n}\n')
PY

    assert_fail_stderr_contains "chave JSON duplicada" \
        "strict JSON: T0ToolchainEnvelope com chave duplicada falha fechado" \
        env T0_DIR="$fix_dir" ARKHE_TOOLCHAIN_ENVELOPE="$fix_dir/envelope_dup.json" "$VERIFY_SCRIPT" --hashes-only

    assert_fail_stderr_contains "constante JSON não finita" \
        "strict JSON: T0ToolchainEnvelope com NaN falha fechado" \
        env T0_DIR="$fix_dir" ARKHE_TOOLCHAIN_ENVELOPE="$fix_dir/envelope_nan.json" "$VERIFY_SCRIPT" --hashes-only

    assert_fail_stderr_contains "chave JSON duplicada" \
        "strict JSON: T0ToolchainEnvelope com chave duplicada falha fechado (--toolchain-envelope)" \
        env T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --toolchain-envelope "$fix_dir/envelope_dup.json" --hashes-only

    assert_fail_stderr_contains "constante JSON não finita" \
        "strict JSON: T0ToolchainEnvelope com NaN falha fechado (--toolchain-envelope)" \
        env T0_DIR="$fix_dir" "$VERIFY_SCRIPT" --toolchain-envelope "$fix_dir/envelope_nan.json" --hashes-only

    # 17c. check_sealed_diff.sh com T0.json contendo chave duplicada ou NaN (em base e em HEAD/selagem inicial) falha fechado
    local diff_dup_repo="$TMP_ROOT/strict_json_diff_dup"
    mkdir -p "$diff_dup_repo/arkhe-t0"
    git -C "$diff_dup_repo" init -q
    git -C "$diff_dup_repo" config user.name "Strict JSON Diff Test"
    git -C "$diff_dup_repo" config user.email "strict-json-diff@example.com"
    printf 'sealed readme\n' > "$diff_dup_repo/arkhe-t0/README.md"
    printf 'unsealed note\n' > "$diff_dup_repo/NOTES.md"
    printf '{}' > "$diff_dup_repo/arkhe-t0/T0.json.bundle"
    local diff_readme_sha
    diff_readme_sha="$(sha256_of "$diff_dup_repo/arkhe-t0/README.md")"
    cat > "$diff_dup_repo/arkhe-t0/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "schema_version": "arkhe-t0-v1",
  "artifacts": [
    { "path": "README.md", "sha256": "${diff_readme_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    git -C "$diff_dup_repo" add .
    git -C "$diff_dup_repo" commit -q --no-gpg-sign -m "base duplicate-key manifest"
    local diff_dup_base
    diff_dup_base="$(git -C "$diff_dup_repo" rev-parse HEAD)"
    printf 'edited unsealed note\n' > "$diff_dup_repo/NOTES.md"
    git -C "$diff_dup_repo" add NOTES.md
    git -C "$diff_dup_repo" commit -q --no-gpg-sign -m "edit unsealed file"
    local diff_dup_head
    diff_dup_head="$(git -C "$diff_dup_repo" rev-parse HEAD)"
    assert_fail_stderr_contains "chave JSON duplicada" \
        "strict JSON: check_sealed_diff.sh rejeita T0.json com chave duplicada" \
        "$DIFF_SCRIPT" --repo-root "$diff_dup_repo" --base-ref "$diff_dup_base" --head-ref "$diff_dup_head"

    local diff_nan_repo="$TMP_ROOT/strict_json_diff_nan"
    mkdir -p "$diff_nan_repo/arkhe-t0"
    git -C "$diff_nan_repo" init -q
    git -C "$diff_nan_repo" config user.name "Strict JSON Diff Test"
    git -C "$diff_nan_repo" config user.email "strict-json-diff@example.com"
    printf 'sealed readme\n' > "$diff_nan_repo/arkhe-t0/README.md"
    printf 'unsealed note\n' > "$diff_nan_repo/NOTES.md"
    printf '{}' > "$diff_nan_repo/arkhe-t0/T0.json.bundle"
    cat > "$diff_nan_repo/arkhe-t0/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "drift_metric": NaN,
  "artifacts": [
    { "path": "README.md", "sha256": "${diff_readme_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    git -C "$diff_nan_repo" add .
    git -C "$diff_nan_repo" commit -q --no-gpg-sign -m "base NaN manifest"
    local diff_nan_base
    diff_nan_base="$(git -C "$diff_nan_repo" rev-parse HEAD)"
    printf 'edited unsealed note\n' > "$diff_nan_repo/NOTES.md"
    git -C "$diff_nan_repo" add NOTES.md
    git -C "$diff_nan_repo" commit -q --no-gpg-sign -m "edit unsealed file"
    local diff_nan_head
    diff_nan_head="$(git -C "$diff_nan_repo" rev-parse HEAD)"
    assert_fail_stderr_contains "constante JSON não finita" \
        "strict JSON: check_sealed_diff.sh rejeita T0.json com NaN" \
        "$DIFF_SCRIPT" --repo-root "$diff_nan_repo" --base-ref "$diff_nan_base" --head-ref "$diff_nan_head"

    # 17d. Manifesto com chave duplicada em HEAD/selagem inicial rejeitado por check_sealed_diff.sh
    local diff_head_dup_repo="$TMP_ROOT/strict_json_sealed_diff_head"
    mkdir -p "$diff_head_dup_repo/arkhe-t0"
    git -C "$diff_head_dup_repo" init -q
    git -C "$diff_head_dup_repo" config user.name "Strict JSON Diff Test"
    git -C "$diff_head_dup_repo" config user.email "strict-json@example.com"
    printf 'sealed content\n' > "$diff_head_dup_repo/arkhe-t0/README.md"
    printf '{}' > "$diff_head_dup_repo/arkhe-t0/T0.json.bundle"
    local head_readme_sha
    head_readme_sha="$(sha256_of "$diff_head_dup_repo/arkhe-t0/README.md")"
    cat > "$diff_head_dup_repo/arkhe-t0/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "artifacts": [
    { "path": "README.md", "sha256": "${head_readme_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "PENDING",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    git -C "$diff_head_dup_repo" add .
    git -C "$diff_head_dup_repo" commit -q --no-gpg-sign -m "unsealed base manifest"
    local head_dup_base
    head_dup_base="$(git -C "$diff_head_dup_repo" rev-parse HEAD)"
    cat > "$diff_head_dup_repo/arkhe-t0/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-v1",
  "artifacts": [
    { "path": "README.md", "sha256": "${head_readme_sha}", "normative": true }
  ],
  "signatures": {
    "git_commit": "PENDING",
    "git_commit": "0123456789abcdef0123456789abcdef01234567",
    "sigstore_bundle": "T0.json.bundle"
  }
}
EOF
    git -C "$diff_head_dup_repo" add arkhe-t0/T0.json
    git -C "$diff_head_dup_repo" commit -q --no-gpg-sign -m "initial sealing with duplicate key"
    local head_dup_sha
    head_dup_sha="$(git -C "$diff_head_dup_repo" rev-parse HEAD)"
    assert_fail_stderr_contains "chave JSON duplicada" \
        "strict JSON: manifesto com chave duplicada em HEAD/selagem inicial rejeitado por check_sealed_diff.sh" \
        "$DIFF_SCRIPT" --repo-root "$diff_head_dup_repo" --base-ref "$head_dup_base" --head-ref "$head_dup_sha"
}

test_strict_json_hardening

echo ""
echo "Test summary: $PASS_COUNT passed, $FAIL_COUNT failed."
if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
fi
