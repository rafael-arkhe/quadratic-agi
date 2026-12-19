#!/usr/bin/env bash
set -euo pipefail

# Teste de consumidor/integração do portão fail-closed T0PreregCheck em arkhe-t0/verify_t0.sh.
# Garante que a remoção ou enfraquecimento da validação de pré-registro cause falha imediata.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T0_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERIFY_SCRIPT="${T0_ROOT}/verify_t0.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

PASS_COUNT=0
FAIL_COUNT=0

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

sha256_of() {
    sha256sum -- "$1" | awk '{print $1}'
}

make_experiment_fixture() {
    local dir="$1"
    local include_prereg_block="${2:-0}"
    local expected_prereg_sha="${3:-}"
    local exec_started_at="${4:-2026-10-31T01:00:00Z}"

    mkdir -p "$dir"
    printf 'especificação normativa do experimento\n' > "$dir/spec.md"
    local spec_sha
    spec_sha="$(sha256_of "$dir/spec.md")"

    if [ "$include_prereg_block" -eq 1 ]; then
        cat > "$dir/T0.json" <<EOF
{
  "schema_version": "arkhe-t0-experiment-v1",
  "experiment_id": "exp-acal-001",
  "t0_date": "2026-10-31T00:00:00Z",
  "hash_algorithm": "sha256-hex-lowercase",
  "preregistration": {
    "manifest_path": "prereg.json",
    "expected_sha256": "${expected_prereg_sha}",
    "execution_started_at": "${exec_started_at}"
  },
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
    else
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
    fi
}

make_signed_prereg() {
    local dir="$1"
    local key_path="$2"
    local signer_id="$3"
    local allowed_signers_file="$4"
    local locked_val="${5:-true}"
    local locked_at="${6:-2026-10-31T00:30:00Z}"
    local exec_started_at="${7:-2026-10-31T01:00:00Z}"
    local hypothesis="${8:-Ablação de acoplamento reduz métrica funcional com separação estatística multi-seed}"

    local payload_file="$dir/prereg.payload.json"
    jq -ncS \
        --arg exp_id "exp-acal-001" \
        --argjson locked "$locked_val" \
        --arg locked_at "$locked_at" \
        --arg exec_started_at "$exec_started_at" \
        --arg hypothesis "$hypothesis" '{
        schema_version: "arkhe-t0-prereg-v1",
        experiment_id: $exp_id,
        locked: $locked,
        locked_before_execution: true,
        locked_at: $locked_at,
        execution_started_at: $exec_started_at,
        protocol: {
            hypothesis: $hypothesis,
            metrics: ["ece_calib", "ablation_delta"],
            seeds: [11, 29, 47, 73, 101],
            falsifiers: ["p_value >= 0.01", "ablation_delta <= 0"]
        }
    }' > "$payload_file"

    local canonical_sha
    canonical_sha="$(sha256_of "$payload_file")"

    ssh-keygen -Y sign -f "$key_path" -n "arkhe-t0-prereg" < "$payload_file" > "$dir/prereg.json.sig" 2>/dev/null
    cp "$allowed_signers_file" "$dir/prereg_allowed_signers"

    jq \
        --arg sha "$canonical_sha" \
        --arg signer "$signer_id" '. + {
        canonical_sha256: $sha,
        signature: {
            scheme: "ssh-ed25519",
            signer: $signer,
            signature_file: "prereg.json.sig",
            allowed_signers: "prereg_allowed_signers"
        }
    }' "$payload_file" > "$dir/prereg.json"

    rm -f "$payload_file"
    printf '%s\n' "$canonical_sha"
}

test_verify_t0_fails_on_missing_or_tampered_prereg() {
    echo "Executando test_verify_t0_fails_on_missing_or_tampered_prereg..."

    # Contrato explícito deve estar publicado
    local contract_out
    contract_out="$("$VERIFY_SCRIPT" --print-prereg-contract)"
    if grep -q "T0PreregCheck" <<<"$contract_out" && grep -q "arkhe-t0-prereg-v1" <<<"$contract_out"; then
        echo "✅ PASS: contrato T0PreregCheck exposto por --print-prereg-contract"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "❌ FAIL: saída de --print-prereg-contract não contém T0PreregCheck/arkhe-t0-prereg-v1" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi

    # Gerar chaves efêmeras Ed25519 (autorizada e não autorizada)
    local trusted_key="$TMP_ROOT/trusted_ed25519"
    local rogue_key="$TMP_ROOT/rogue_ed25519"
    local trusted_signers="$TMP_ROOT/trusted_allowed_signers"
    ssh-keygen -q -t ed25519 -N "" -f "$trusted_key"
    ssh-keygen -q -t ed25519 -N "" -f "$rogue_key"
    printf 'prereg-signer@arkhe.local namespaces="arkhe-t0-prereg" %s\n' "$(cat "${trusted_key}.pub")" > "$trusted_signers"

    # (a) Manifesto pré-registrado ausente falha fail-closed (exit 10), inclusive com --hashes-only
    local fix_missing="$TMP_ROOT/missing_prereg"
    make_experiment_fixture "$fix_missing" 0
    assert_exit_code 10 \
        "(a1) --require-prereg sem manifesto pré-registrado falha fail-closed mesmo com --hashes-only" \
        env T0_DIR="$fix_missing" "$VERIFY_SCRIPT" --require-prereg --hashes-only

    assert_exit_code 10 \
        "(a2) --prereg apontando para arquivo inexistente falha fail-closed" \
        env T0_DIR="$fix_missing" "$VERIFY_SCRIPT" --prereg "$fix_missing/nao_existe.json" --hashes-only

    local fix_null_prereg="$TMP_ROOT/null_prereg"
    make_experiment_fixture "$fix_null_prereg" 0
    jq '. + {preregistration: null}' "$fix_null_prereg/T0.json" > "$fix_null_prereg/T0.json.tmp"
    mv "$fix_null_prereg/T0.json.tmp" "$fix_null_prereg/T0.json"
    assert_exit_code 10 \
        "(a3) manifesto com preregistration=null falha fail-closed automaticamente" \
        env T0_DIR="$fix_null_prereg" "$VERIFY_SCRIPT" --hashes-only

    # (c) Manifesto pré-registrado válido, travado antes da execução e assinado passa (exit 0)
    local fix_valid="$TMP_ROOT/valid_prereg"
    mkdir -p "$fix_valid"
    local valid_sha
    valid_sha="$(make_signed_prereg "$fix_valid" "$trusted_key" "prereg-signer@arkhe.local" "$trusted_signers")"
    make_experiment_fixture "$fix_valid" 1 "$valid_sha"

    assert_exit_code 0 \
        "(c1) manifesto de experimento com pré-registro válido, travado e assinado passa" \
        env T0_DIR="$fix_valid" "$VERIFY_SCRIPT" --prereg-allowed-signers "$trusted_signers" --hashes-only

    assert_exit_code 0 \
        "(c2) verificação explícita com --prereg, --prereg-digest e --prereg-allowed-signers passa" \
        env T0_DIR="$fix_valid" "$VERIFY_SCRIPT" \
            --prereg "$fix_valid/prereg.json" \
            --prereg-digest "$valid_sha" \
            --prereg-allowed-signers "$trusted_signers" \
            --hashes-only

    # (b) Manifesto pré-registrado adulterado falha fail-closed
    # (b1) Adulteração pós-hoc do protocolo sem recalcular canonical_sha256 -> exit 12
    local fix_tamper_body="$TMP_ROOT/tamper_body"
    cp -r "$fix_valid" "$fix_tamper_body"
    jq '.protocol.seeds = [1, 2, 3]' "$fix_tamper_body/prereg.json" > "$fix_tamper_body/prereg.json.tmp"
    mv "$fix_tamper_body/prereg.json.tmp" "$fix_tamper_body/prereg.json"
    assert_exit_code 12 \
        "(b1) adulteração pós-hoc de seeds sem recalcular digest falha fail-closed (exit 12)" \
        env T0_DIR="$fix_tamper_body" "$VERIFY_SCRIPT" --prereg-allowed-signers "$trusted_signers" --hashes-only

    # (b2) Adulteração pós-hoc recalculando canonical_sha256 mas sem assinatura válida -> exit 13
    local fix_tamper_rehash="$TMP_ROOT/tamper_rehash"
    cp -r "$fix_valid" "$fix_tamper_rehash"
    jq '.protocol.hypothesis = "Hipótese alterada após observar resultados"' "$fix_tamper_rehash/prereg.json" > "$fix_tamper_rehash/prereg.step1.json"
    local forged_sha
    forged_sha="$(jq -cS 'del(.canonical_sha256, .signature)' "$fix_tamper_rehash/prereg.step1.json" | sha256sum | awk '{print $1}')"
    jq --arg sha "$forged_sha" '.canonical_sha256 = $sha' "$fix_tamper_rehash/prereg.step1.json" > "$fix_tamper_rehash/prereg.json"
    jq --arg sha "$forged_sha" '.preregistration.expected_sha256 = $sha' "$fix_tamper_rehash/T0.json" > "$fix_tamper_rehash/T0.json.tmp"
    mv "$fix_tamper_rehash/T0.json.tmp" "$fix_tamper_rehash/T0.json"
    rm -f "$fix_tamper_rehash/prereg.step1.json"
    assert_exit_code 13 \
        "(b2) adulteração pós-hoc com digest recalculado e assinatura antiga falha fail-closed (exit 13)" \
        env T0_DIR="$fix_tamper_rehash" "$VERIFY_SCRIPT" --prereg-allowed-signers "$trusted_signers" --hashes-only

    # (b3) Manifesto assinado com chave não autorizada (rogue) falha contra trust root confiável -> exit 13
    local fix_rogue="$TMP_ROOT/rogue_signer"
    mkdir -p "$fix_rogue"
    local rogue_sha
    rogue_sha="$(make_signed_prereg "$fix_rogue" "$rogue_key" "prereg-signer@arkhe.local" "$trusted_signers")"
    make_experiment_fixture "$fix_rogue" 1 "$rogue_sha"
    assert_exit_code 13 \
        "(b3) manifesto assinado por chave não autorizada falha fail-closed (exit 13)" \
        env T0_DIR="$fix_rogue" "$VERIFY_SCRIPT" --prereg-allowed-signers "$trusted_signers" --hashes-only

    # (b4) Divergência entre --prereg-digest travado e manifesto válido -> exit 12
    assert_exit_code 12 \
        "(b4) digest esperado divergente em --prereg-digest falha fail-closed (exit 12)" \
        env T0_DIR="$fix_valid" "$VERIFY_SCRIPT" \
            --prereg "$fix_valid/prereg.json" \
            --prereg-digest "0000000000000000000000000000000000000000000000000000000000000000" \
            --prereg-allowed-signers "$trusted_signers" \
            --hashes-only

    # (b5) Manifesto não travado (locked=false) falha fail-closed -> exit 11
    local fix_unlocked="$TMP_ROOT/unlocked_prereg"
    mkdir -p "$fix_unlocked"
    local unlocked_sha
    unlocked_sha="$(make_signed_prereg "$fix_unlocked" "$trusted_key" "prereg-signer@arkhe.local" "$trusted_signers" "false")"
    make_experiment_fixture "$fix_unlocked" 1 "$unlocked_sha"
    assert_exit_code 11 \
        "(b5) manifesto com locked=false falha fail-closed (exit 11)" \
        env T0_DIR="$fix_unlocked" "$VERIFY_SCRIPT" --prereg-allowed-signers "$trusted_signers" --hashes-only

    # (b6) Pré-registro pós-hoc (locked_at > execution_started_at) falha fail-closed -> exit 11
    local fix_posthoc="$TMP_ROOT/posthoc_prereg"
    mkdir -p "$fix_posthoc"
    local posthoc_sha
    posthoc_sha="$(make_signed_prereg "$fix_posthoc" "$trusted_key" "prereg-signer@arkhe.local" "$trusted_signers" "true" "2026-10-31T02:00:00Z" "2026-10-31T01:00:00Z")"
    make_experiment_fixture "$fix_posthoc" 1 "$posthoc_sha" "2026-10-31T01:00:00Z"
    assert_exit_code 11 \
        "(b6) pré-registro pós-hoc (locked_at > execution_started_at) falha fail-closed (exit 11)" \
        env T0_DIR="$fix_posthoc" "$VERIFY_SCRIPT" --prereg-allowed-signers "$trusted_signers" --hashes-only

    # (b7) Flags permissivas de bypass não existem e são rejeitadas fail-closed -> exit 1
    assert_exit_code 1 \
        "(b7) flag permissiva --skip-prereg é rejeitada fail-closed (exit 1)" \
        env T0_DIR="$fix_valid" "$VERIFY_SCRIPT" --skip-prereg --hashes-only
}

test_verify_t0_fails_on_missing_or_tampered_prereg

echo ""
echo "Resumo dos testes T0PreregCheck: ${PASS_COUNT} aprovados, ${FAIL_COUNT} falharam."
if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
fi
