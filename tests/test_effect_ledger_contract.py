"""Testes de contrato cross-language do Effect Ledger (`arkhe.effect-ledger.v1`).

Falham deterministicamente se qualquer estado canônico, transição permitida,
validação fail-closed ou digest determinístico compartilhado com
`rafael-arkhe/arkhe-chain:orchestration/arkhe-runtime/src/effect_ledger.rs`
for removido ou sofrer drift de schema.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest
from agi_core.receipt_kernel import (
    APPROVED_CODE,
    CANONICAL_EFFECT_STATES,
    CANONICAL_EFFECT_TRANSITIONS,
    EFFECT_LEDGER_SCHEMA_VERSION,
    ZERO_BYTES32,
    AgiN1ReceiptSealed,
    EffectLedgerError,
    EffectLedgerState,
    EffectLedgerTransitionRecord,
    canonical_effect_ledger_schema_digest,
    canonical_effect_ledger_schema_json,
    parse_effect_ledger_transition_json,
    parse_effect_state,
    rederive_receipt_hash,
    serialize_effect_ledger_transition_json,
    validate_effect_ledger_boundary_payload,
    validate_effect_transition,
    verify_effect_ledger_transition_for_receipt,
)

EXPECTED_CANONICAL_SCHEMA_JSON = (
    '{"schema_version":"arkhe.effect-ledger.v1",'
    '"states":["Prepare","Execute","Commit","Compensate","RECONCILIATION_REQUIRED"],'
    '"transitions":['
    '["Prepare","Execute"],'
    '["Prepare","Compensate"],'
    '["Execute","Commit"],'
    '["Execute","Compensate"],'
    '["Execute","RECONCILIATION_REQUIRED"],'
    '["RECONCILIATION_REQUIRED","Commit"],'
    '["RECONCILIATION_REQUIRED","Compensate"]]}'
)
EXPECTED_CANONICAL_SCHEMA_DIGEST = (
    "baaa8a1fc54006fdceb0a952ceed682c53fee8c95aca203f51ba9d08aa54946f"
)


def test_canonical_effect_ledger_schema_digest_matches_rust_contract() -> None:
    assert EFFECT_LEDGER_SCHEMA_VERSION == "arkhe.effect-ledger.v1"
    assert canonical_effect_ledger_schema_json() == EXPECTED_CANONICAL_SCHEMA_JSON
    assert canonical_effect_ledger_schema_digest() == EXPECTED_CANONICAL_SCHEMA_DIGEST


def test_canonical_transition_matrix_enforces_exact_seven_edges_fail_closed() -> None:
    allowed = 0
    rejected = 0

    for src in CANONICAL_EFFECT_STATES:
        for dst in CANONICAL_EFFECT_STATES:
            if (src, dst) in CANONICAL_EFFECT_TRANSITIONS:
                assert validate_effect_transition(src, dst) == (src, dst)
                allowed += 1
            else:
                with pytest.raises(EffectLedgerError, match="FAIL_CLOSED"):
                    validate_effect_transition(src, dst)
                rejected += 1

    assert allowed == 7
    assert rejected == 18
    assert EffectLedgerState.COMMIT.is_terminal is True
    assert EffectLedgerState.COMPENSATE.is_terminal is True
    assert EffectLedgerState.PREPARE.is_terminal is False
    assert EffectLedgerState.EXECUTE.is_terminal is False
    assert EffectLedgerState.RECONCILIATION_REQUIRED.is_terminal is False


@pytest.mark.parametrize(
    "invalid_state",
    [
        "",
        "prepare",
        "PREPARE",
        "EXECUTE",
        "COMMIT",
        "COMPENSATE",
        "reconciliation_required",
        "UNCERTAIN",
        "COMPLETED",
        "PENDING",
        "FAILED",
        " Prepare",
        "Prepare ",
        None,
        123,
    ],
)
def test_unknown_and_legacy_wire_states_rejected_fail_closed(invalid_state: object) -> None:
    with pytest.raises(EffectLedgerError, match="FAIL_CLOSED"):
        parse_effect_state(invalid_state)


def test_rust_python_boundary_json_serialization_and_digest_parity() -> None:
    op_id = "11" * 32
    receipt_digest = "aa" * 32

    vectors = [
        (
            EffectLedgerTransitionRecord(
                fence=1,
                from_state=EffectLedgerState.PREPARE,
                operation_id=op_id,
                reason=None,
                receipt_digest=None,
                schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                to_state=EffectLedgerState.EXECUTE,
            ),
            '{"fence":1,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Execute"}',
            "ea4c1ad50fc49a909cd550de9f6bc8eb54e33ec11b6ac232a85d4d83370c72c4",
        ),
        (
            EffectLedgerTransitionRecord(
                fence=2,
                from_state=EffectLedgerState.EXECUTE,
                operation_id=op_id,
                reason=None,
                receipt_digest=receipt_digest,
                schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                to_state=EffectLedgerState.COMMIT,
            ),
            '{"fence":2,"from_state":"Execute","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}',
            "e89857535944eb802cb840eb0c9ce2b8e325d5626b9649f9fd5a1510f3cc53da",
        ),
        (
            EffectLedgerTransitionRecord(
                fence=2,
                from_state=EffectLedgerState.EXECUTE,
                operation_id=op_id,
                reason="upstream probe indeterminate",
                receipt_digest=None,
                schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
            ),
            '{"fence":2,"from_state":"Execute","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":"upstream probe indeterminate","receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"RECONCILIATION_REQUIRED"}',
            "3dbfcd2a9f91ecd4b539f896027e2d3933ed800755b5a68c50d620a7df4806d6",
        ),
        (
            EffectLedgerTransitionRecord(
                fence=3,
                from_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                operation_id=op_id,
                reason="operator rollback",
                receipt_digest=None,
                schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                to_state=EffectLedgerState.COMPENSATE,
            ),
            '{"fence":3,"from_state":"RECONCILIATION_REQUIRED","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":"operator rollback","receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Compensate"}',
            "3ed49dbf4be2f5d977f6026bc17fe6140b2797d4970d01218747b2934dc2aa4b",
        ),
    ]

    for record, expected_json, expected_digest in vectors:
        serialized = serialize_effect_ledger_transition_json(record)
        assert serialized == expected_json
        assert record.canonical_digest_sha256() == expected_digest
        parsed = validate_effect_ledger_boundary_payload(
            serialized, expected_schema_digest=EXPECTED_CANONICAL_SCHEMA_DIGEST
        )
        assert parsed == record

    # Drift de digest do schema deve falhar em modo fail-closed.
    with pytest.raises(EffectLedgerError, match="drift de schema"):
        validate_effect_ledger_boundary_payload(vectors[0][1], expected_schema_digest="00" * 32)

    invalid_payloads = [
        # Campo extra desconhecido
        '{"extra":true,"fence":1,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Execute"}',
        # Estado legado divergente na fronteira
        '{"fence":1,"from_state":"UNCERTAIN","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}',
        # Transição proibida Prepare -> Commit
        '{"fence":1,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}',
        # Drift de schema_version
        '{"fence":1,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v2","to_state":"Execute"}',
        # Commit sem receipt_digest
        '{"fence":2,"from_state":"Execute","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}',
        # RECONCILIATION_REQUIRED sem reason
        '{"fence":2,"from_state":"Execute","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"RECONCILIATION_REQUIRED"}',
        # fence booleano ou zero
        '{"fence":true,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Execute"}',
        '{"fence":0,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Execute"}',
    ]
    for payload in invalid_payloads:
        with pytest.raises(EffectLedgerError, match="FAIL_CLOSED"):
            parse_effect_ledger_transition_json(payload)


def test_verify_effect_ledger_transition_for_receipt_binds_sealed_receipt_fail_closed() -> None:
    receipt = AgiN1ReceiptSealed(
        chain_id=421614,
        gate_address="0x" + ("12" * 20),
        proposal_hash="0x" + ("22" * 32),
        model_id="0x" + ("33" * 32),
        model_name="arkhe-n1",
        model_version="2026.12.19",
        policy_id="0x" + ("44" * 32),
        policy_version="v1",
        context_hash="0x" + ("55" * 32),
        evidence_coverage=9500,
        risk_score=120,
        safety_approved=True,
        safety_reason_code=APPROVED_CODE,
        safety_veto_hash=ZERO_BYTES32,
        decision_code=APPROVED_CODE,
        consent_scope="0x" + ("66" * 32),
        pii_commitment="0x" + ("77" * 32),
        regulatory_trail_hash="0x" + ("88" * 32),
        pinned_model_id="0x" + ("33" * 32),
    )
    receipt_hash_hex = rederive_receipt_hash(receipt)[2:]

    valid_commit = EffectLedgerTransitionRecord(
        fence=2,
        from_state=EffectLedgerState.EXECUTE,
        operation_id="99" * 32,
        reason=None,
        receipt_digest=receipt_hash_hex,
        schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
        to_state=EffectLedgerState.COMMIT,
    )
    verified = verify_effect_ledger_transition_for_receipt(
        valid_commit.to_canonical_json(), receipt
    )
    assert verified == valid_commit

    # Divergência de receipt_digest deve falhar em modo fail-closed.
    tampered_commit = EffectLedgerTransitionRecord(
        fence=2,
        from_state=EffectLedgerState.EXECUTE,
        operation_id="99" * 32,
        reason=None,
        receipt_digest="ff" * 32,
        schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
        to_state=EffectLedgerState.COMMIT,
    )
    with pytest.raises(EffectLedgerError, match="diverge do recibo selado"):
        verify_effect_ledger_transition_for_receipt(tampered_commit.to_canonical_json(), receipt)

    # Transição não-Commit não pode selar recibo.
    non_commit = EffectLedgerTransitionRecord(
        fence=2,
        from_state=EffectLedgerState.EXECUTE,
        operation_id="99" * 32,
        reason="manual check",
        receipt_digest=None,
        schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
        to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
    )
    with pytest.raises(EffectLedgerError, match="exige transição canônica para Commit"):
        verify_effect_ledger_transition_for_receipt(non_commit.to_canonical_json(), receipt)


def test_receipt_kernel_effect_ledger_preserves_copilot_isolation() -> None:
    """Invariante constitucional: `receipt_kernel` nunca importa `agi_core.copilot`."""
    repo_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "packages" / "agi-core" / "src")
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, agi_core.receipt_kernel as rk; "
            "assert rk.canonical_effect_ledger_schema_digest(); "
            "assert 'agi_core.copilot' not in sys.modules",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_parse_effect_ledger_transition_json_rejects_duplicate_keys_nfc_and_non_finite() -> None:
    """Teste consumidor obrigatório F0.1: rejeita chaves duplicadas, colisões NFC e NaN/Infinity.

    Falha imediatamente se `_strict_json_loads` for removido ou substituído por `json.loads` nu
    em `packages/agi-core/src/agi_core/receipt_kernel.py`.
    """
    receipt = AgiN1ReceiptSealed(
        chain_id=421614,
        gate_address="0x" + ("12" * 20),
        proposal_hash="0x" + ("22" * 32),
        model_id="0x" + ("33" * 32),
        model_name="arkhe-n1",
        model_version="2026.12.19",
        policy_id="0x" + ("44" * 32),
        policy_version="v1",
        context_hash="0x" + ("55" * 32),
        evidence_coverage=9500,
        risk_score=120,
        safety_approved=True,
        safety_reason_code=APPROVED_CODE,
        safety_veto_hash=ZERO_BYTES32,
        decision_code=APPROVED_CODE,
        consent_scope="0x" + ("66" * 32),
        pii_commitment="0x" + ("77" * 32),
        regulatory_trail_hash="0x" + ("88" * 32),
        pinned_model_id="0x" + ("33" * 32),
    )
    receipt_hash_hex = rederive_receipt_hash(receipt)[2:]
    op_id = "99" * 32

    # 1. Chave duplicada `to_state` tentando mascarar RECONCILIATION_REQUIRED como Commit.
    duplicate_to_state_payload = (
        f'{{"fence":2,"from_state":"Execute","operation_id":"{op_id}","reason":null,'
        f'"receipt_digest":"{receipt_hash_hex}","schema_version":"arkhe.effect-ledger.v1",'
        '"to_state":"RECONCILIATION_REQUIRED","to_state":"Commit"}'
    )
    with pytest.raises(EffectLedgerError, match=r"FAIL_CLOSED.*(duplicada|NFC)"):
        parse_effect_ledger_transition_json(duplicate_to_state_payload)
    with pytest.raises(EffectLedgerError, match=r"FAIL_CLOSED.*(duplicada|NFC)"):
        verify_effect_ledger_transition_for_receipt(duplicate_to_state_payload, receipt)

    # 2. Colisão de chaves após normalização Unicode NFC (`caf\u00e9` vs `cafe\u0301`).
    nfc_collision_payload = (
        f'{{"caf\\u00e9":1,"cafe\\u0301":2,"fence":2,"from_state":"Execute",'
        f'"operation_id":"{op_id}","reason":null,"receipt_digest":"{receipt_hash_hex}",'
        '"schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}'
    )
    with pytest.raises(EffectLedgerError, match=r"FAIL_CLOSED.*(duplicada|NFC)"):
        parse_effect_ledger_transition_json(nfc_collision_payload)

    # 3. Constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`), inclusive mascaradas por duplicata.
    for token in ("NaN", "Infinity", "-Infinity"):
        non_finite_masked_payload = (
            f'{{"fence":{token},"fence":1,"from_state":"Prepare","operation_id":"{op_id}",'
            '"reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1",'
            '"to_state":"Execute"}'
        )
        with pytest.raises(EffectLedgerError, match=r"FAIL_CLOSED.*não-finita"):
            parse_effect_ledger_transition_json(non_finite_masked_payload)

        non_finite_direct_payload = (
            f'{{"fence":{token},"from_state":"Prepare","operation_id":"{op_id}",'
            '"reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1",'
            '"to_state":"Execute"}'
        )
        with pytest.raises(EffectLedgerError, match=r"FAIL_CLOSED.*não-finita"):
            parse_effect_ledger_transition_json(non_finite_direct_payload)


def test_receipt_kernel_forbids_bare_json_loads_via_ast() -> None:
    """Guarda AST: proíbe `json.loads` nu e `json.dumps` sem `allow_nan=False` em `receipt_kernel.py`."""
    repo_root = Path(__file__).resolve().parents[1]
    kernel_path = repo_root / "packages" / "agi-core" / "src" / "agi_core" / "receipt_kernel.py"
    tree = ast.parse(kernel_path.read_text(encoding="utf-8"), filename=str(kernel_path))

    loads_calls = 0
    dumps_calls = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_json_loads = (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "json"
            and func.attr == "loads"
        )
        is_json_dumps = (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "json"
            and func.attr == "dumps"
        )
        if is_json_loads:
            loads_calls += 1
            kw_names = {kw.arg for kw in node.keywords if kw.arg is not None}
            assert {"object_pairs_hook", "parse_constant"} <= kw_names, (
                f"json.loads nu proibido em receipt_kernel.py:{node.lineno}; "
                "exige object_pairs_hook e parse_constant"
            )
        elif is_json_dumps:
            dumps_calls += 1
            allow_nan_kw = next((kw for kw in node.keywords if kw.arg == "allow_nan"), None)
            assert (
                allow_nan_kw is not None
                and isinstance(allow_nan_kw.value, ast.Constant)
                and allow_nan_kw.value.value is False
            ), f"json.dumps em receipt_kernel.py:{node.lineno} exige allow_nan=False"

    assert loads_calls >= 1, "Esperado ao menos um json.loads estrito em receipt_kernel.py"
    assert dumps_calls >= 2, (
        "Esperados ao menos dois json.dumps com allow_nan=False em receipt_kernel.py"
    )
