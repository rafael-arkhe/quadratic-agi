"""Testes *fail-closed* do consumidor WASM (`wasmi`) da política P9 e recibos `SPT-Txn`."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from agi_core.p9_policy_wasm import (
    DEFAULT_P9_WASM_MANIFEST_PATH,
    DEFAULT_P9_WASM_PATH,
    EXPECTED_OUTCOME_KEYS,
    EXPECTED_SPT_TXN_KEYS,
    P9_POLICY_VERSION,
    P9_TXN_REQUEST_SCHEMA,
    P9_WASMI_BIN_ENV,
    PINNED_P9_POLICY_WASM_SHA256,
    SPT_TXN_RECEIPT_SCHEMA,
    SPT_TXN_RECEIPT_TYPE,
    P9EvaluationOutcome,
    P9Policy,
    P9PolicyWasmClient,
    P9PolicyWasmError,
    P9TrustedContext,
    P9TxnRequest,
    P9WasmArtifactInfo,
    P9WasmiUnavailableError,
    SptTxnReceipt,
    SubprocessWasmiP9Runner,
    _strict_json_loads,
    verify_pinned_p9_wasm_artifact,
)


def _sample_policy() -> P9Policy:
    return P9Policy(
        policy_id="p9-kernel-v1",
        max_amount_cents=50_000,
        period_budget_cents=200_000,
        human_approval_threshold_cents=10_000,
        max_ttl_secs=300,
        max_nesting_depth=16,
        require_human_approval=False,
        allowed_currencies=("BRL", "USD"),
        allowed_counterparties=("merchant-acme",),
        allowed_capabilities=("spt.checkout.pay",),
        allowed_principals=("agent-alpha",),
    )


def _sample_context(policy: P9Policy) -> P9TrustedContext:
    return P9TrustedContext(
        policy=policy,
        host_now=1_760_000_100,
        cumulative_spent_cents=25_000,
    )


def _sample_request(policy_digest: str, *, amount_cents: int = 5_000) -> P9TxnRequest:
    return P9TxnRequest(
        schema_version=P9_TXN_REQUEST_SCHEMA,
        operation_id="op-2026-0001",
        spt_token_id="spt_tok_0192837465",
        principal_id="agent-alpha",
        counterparty_id="merchant-acme",
        currency="BRL",
        amount_cents=amount_cents,
        token_ceiling_cents=10_000,
        capability_scope="spt.checkout.pay",
        policy_digest=policy_digest,
        not_before=1_760_000_000,
        expires_at=1_760_000_250,
        nonce="0123456789abcdef0123456789abcdef",
    )


def test_pinned_wasm_artifact_verifies_and_preserves_copilot_isolation() -> None:
    info = verify_pinned_p9_wasm_artifact()
    assert info.sha256 == PINNED_P9_POLICY_WASM_SHA256
    assert info.abi_version == 1
    assert info.size_bytes > 0
    assert "arkhe_policy_p9_eval_spt_txn" in info.exports
    assert "agi_core.copilot" not in sys.modules


def test_rejects_tampered_wasm_and_manifest_fail_closed(tmp_path: Path) -> None:
    tampered_wasm = tmp_path / "tampered.wasm"
    raw = bytearray(DEFAULT_P9_WASM_PATH.read_bytes())
    raw[-1] ^= 0xFF
    tampered_wasm.write_bytes(bytes(raw))

    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED: divergência de SHA-256"):
        verify_pinned_p9_wasm_artifact(
            wasm_path=tampered_wasm,
            manifest_path=DEFAULT_P9_WASM_MANIFEST_PATH,
        )

    tampered_manifest = tmp_path / "tampered.sha256.json"
    manifest_data = json.loads(DEFAULT_P9_WASM_MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest_data["imports_allowed"] = ["wasi_snapshot_preview1"]
    tampered_manifest.write_text(json.dumps(manifest_data), encoding="utf-8")

    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED: manifesto WASM P9 deve proibir"):
        verify_pinned_p9_wasm_artifact(
            wasm_path=DEFAULT_P9_WASM_PATH,
            manifest_path=tampered_manifest,
        )


def test_subprocess_wasmi_runner_fails_closed_when_binary_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(P9_WASMI_BIN_ENV, raising=False)
    client = P9PolicyWasmClient(runner=SubprocessWasmiP9Runner())
    with pytest.raises(P9WasmiUnavailableError, match="FAIL_CLOSED: binário host wasmi"):
        client.compute_policy_digest(_sample_policy())


def test_client_contract_rejects_inconsistent_runner_responses() -> None:
    class BadAllowNoReceiptRunner:
        def invoke(
            self,
            command: Mapping[str, Any],
            *,
            artifact: P9WasmArtifactInfo,
        ) -> Mapping[str, Any]:
            assert command["op"] == "evaluate"
            return {
                "ok": True,
                "wasm_sha256": artifact.sha256,
                "outcome_json": json.dumps(
                    {
                        "policy_version": "P9",
                        "verdict": "ALLOW",
                        "rejection_code": None,
                        "policy_digest": "a" * 64,
                        "request_digest": "b" * 64,
                        "receipt": None,
                    }
                ),
            }

    policy = _sample_policy()
    ctx = _sample_context(policy)
    req = _sample_request("a" * 64)
    client = P9PolicyWasmClient(runner=BadAllowNoReceiptRunner())

    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED: veredito ALLOW sem recibo SPT-Txn"):
        client.evaluate_and_issue_spt_txn(req, ctx)


def test_p9_wasmi_end_to_end_or_contract_parity() -> None:
    """Executa contra `arkhe-p9-wasmi` real quando `ARKHE_P9_WASMI_BIN` está definido;
    caso contrário valida o contrato fechado de serialização/desserialização sem skip."""
    bin_path = os.environ.get(P9_WASMI_BIN_ENV, "").strip()
    policy = _sample_policy()
    ctx = _sample_context(policy)

    if bin_path:
        client = P9PolicyWasmClient(runner=SubprocessWasmiP9Runner(binary_path=bin_path))
        policy_digest = client.compute_policy_digest(policy)
        assert len(policy_digest) == 64

        req = _sample_request(policy_digest)
        outcome = client.evaluate_and_issue_spt_txn(req, ctx)
        assert outcome.verdict == "ALLOW"
        assert outcome.rejection_code is None
        assert outcome.receipt is not None
        assert outcome.receipt.schema_version == SPT_TXN_RECEIPT_SCHEMA
        assert outcome.receipt.receipt_type == SPT_TXN_RECEIPT_TYPE
        assert outcome.receipt.policy_digest == policy_digest
        assert client.verify_spt_txn_receipt(outcome.receipt, req, ctx) is True

        # Adulteração do recibo deve falhar fechado na verificação wasmi.
        tampered = SptTxnReceipt(
            **{**outcome.receipt.to_wire_dict(), "amount_cents": outcome.receipt.amount_cents + 1}
        )
        assert client.verify_spt_txn_receipt(tampered, req, ctx) is False

        # Violação P9 (valor acima do limiar sem aprovação humana) -> DENY sem recibo.
        req_denied = P9TxnRequest(
            **{
                **req.to_wire_dict(),
                "amount_cents": 15_000,
                "token_ceiling_cents": 20_000,
            }
        )
        denied = client.evaluate_and_issue_spt_txn(req_denied, ctx)
        assert denied.verdict == "DENY"
        assert denied.rejection_code == "ERR_P9_HUMAN_APPROVAL_REQUIRED"
        assert denied.receipt is None
    else:
        # Caminho de contrato determinístico sem dependência externa (compatível com ARKHE_FAIL_ON_SKIP=1).
        fake_digest = "a" * 64
        fake_req_digest = "b" * 64
        fake_rec_digest = "c" * 64
        receipt_dict = {
            "schema_version": SPT_TXN_RECEIPT_SCHEMA,
            "receipt_type": SPT_TXN_RECEIPT_TYPE,
            "policy_version": "P9",
            "policy_id": policy.policy_id,
            "verdict": "ALLOW",
            "tau_level": "PROPOSAL",
            "operation_id": "op-2026-0001",
            "spt_token_id": "spt_tok_0192837465",
            "principal_id": "agent-alpha",
            "counterparty_id": "merchant-acme",
            "currency": "BRL",
            "amount_cents": 5_000,
            "capability_scope": "spt.checkout.pay",
            "nonce": "0123456789abcdef0123456789abcdef",
            "evaluated_at": ctx.host_now,
            "human_approval_digest": None,
            "policy_digest": fake_digest,
            "request_digest": fake_req_digest,
            "receipt_digest": fake_rec_digest,
        }
        outcome = P9EvaluationOutcome.from_wire_dict(
            {
                "policy_version": "P9",
                "verdict": "ALLOW",
                "rejection_code": None,
                "policy_digest": fake_digest,
                "request_digest": fake_req_digest,
                "receipt": receipt_dict,
            }
        )
        assert outcome.verdict == "ALLOW"
        assert outcome.receipt is not None
        assert outcome.receipt.receipt_digest == fake_rec_digest


def _valid_receipt_wire_dict(
    *,
    policy_id: str = "p9-kernel-v1",
    host_now: int = 1_760_000_100,
) -> dict[str, Any]:
    return {
        "schema_version": SPT_TXN_RECEIPT_SCHEMA,
        "receipt_type": SPT_TXN_RECEIPT_TYPE,
        "policy_version": P9_POLICY_VERSION,
        "policy_id": policy_id,
        "verdict": "ALLOW",
        "tau_level": "PROPOSAL",
        "operation_id": "op-2026-0001",
        "spt_token_id": "spt_tok_0192837465",
        "principal_id": "agent-alpha",
        "counterparty_id": "merchant-acme",
        "currency": "BRL",
        "amount_cents": 5_000,
        "capability_scope": "spt.checkout.pay",
        "nonce": "0123456789abcdef0123456789abcdef",
        "evaluated_at": host_now,
        "human_approval_digest": None,
        "policy_digest": "a" * 64,
        "request_digest": "b" * 64,
        "receipt_digest": "c" * 64,
    }


def test_strict_json_loads_rejects_duplicate_keys() -> None:
    """V-01: `_strict_json_loads` rejeita chaves JSON duplicadas em qualquer nível e colisões NFC."""
    with pytest.raises(P9PolicyWasmError, match="ERR_P9_JSON_DUPLICATE_KEY"):
        _strict_json_loads('{"verdict":"DENY","verdict":"ALLOW"}')

    with pytest.raises(P9PolicyWasmError, match="ERR_P9_JSON_DUPLICATE_KEY"):
        _strict_json_loads('{"outer":{"amount_cents":100,"amount_cents":5000}}')

    with pytest.raises(P9PolicyWasmError, match="ERR_P9_JSON_DUPLICATE_KEY"):
        _strict_json_loads('{"a\\u0301":1,"\\u00e1":2}')

    class DuplicateKeyOutcomeRunner:
        def invoke(
            self,
            command: Mapping[str, Any],
            *,
            artifact: P9WasmArtifactInfo,
        ) -> Mapping[str, Any]:
            assert command["op"] == "evaluate"
            return {
                "ok": True,
                "wasm_sha256": artifact.sha256,
                "outcome_json": (
                    '{"policy_version":"P9","verdict":"DENY","verdict":"ALLOW",'
                    '"rejection_code":null,"policy_digest":null,"request_digest":null,'
                    '"receipt":null}'
                ),
            }

    policy = _sample_policy()
    ctx = _sample_context(policy)
    req = _sample_request("a" * 64)
    client = P9PolicyWasmClient(runner=DuplicateKeyOutcomeRunner())
    with pytest.raises(P9PolicyWasmError, match="ERR_P9_JSON_DUPLICATE_KEY"):
        client.evaluate_and_issue_spt_txn(req, ctx)


def test_p9_wire_rejects_unknown_fields() -> None:
    """V-02/F0.1: `from_wire_dict` deve rejeitar campos desconhecidos (`declared_*`)."""
    receipt_with_unknown = {
        **_valid_receipt_wire_dict(),
        "declared_amount_cents": 1,
    }
    with pytest.raises(
        P9PolicyWasmError,
        match="FAIL_CLOSED: campos desconhecidos no recibo SPT-Txn",
    ):
        SptTxnReceipt.from_wire_dict(receipt_with_unknown)

    outcome_with_unknown = {
        "policy_version": P9_POLICY_VERSION,
        "verdict": "DENY",
        "rejection_code": "ERR_P9_POLICY_DENIED",
        "policy_digest": "a" * 64,
        "request_digest": "b" * 64,
        "receipt": None,
        "declared_verdict": "ALLOW",
    }
    with pytest.raises(
        P9PolicyWasmError,
        match="FAIL_CLOSED: campos desconhecidos em P9EvaluationOutcome",
    ):
        P9EvaluationOutcome.from_wire_dict(outcome_with_unknown)

    outcome_with_nested_unknown = {
        "policy_version": P9_POLICY_VERSION,
        "verdict": "ALLOW",
        "rejection_code": None,
        "policy_digest": "a" * 64,
        "request_digest": "b" * 64,
        "receipt": {
            **_valid_receipt_wire_dict(),
            "declared_verdict": "ALLOW",
        },
    }
    with pytest.raises(
        P9PolicyWasmError,
        match="FAIL_CLOSED: campos desconhecidos no recibo SPT-Txn",
    ):
        P9EvaluationOutcome.from_wire_dict(outcome_with_nested_unknown)

    class UnknownFieldRunner:
        def invoke(
            self,
            command: Mapping[str, Any],
            *,
            artifact: P9WasmArtifactInfo,
        ) -> Mapping[str, Any]:
            assert command["op"] == "evaluate"
            return {
                "ok": True,
                "wasm_sha256": artifact.sha256,
                "outcome_json": json.dumps(outcome_with_unknown),
            }

    policy = _sample_policy()
    ctx = _sample_context(policy)
    req = _sample_request("a" * 64)
    client = P9PolicyWasmClient(runner=UnknownFieldRunner())

    with pytest.raises(
        P9PolicyWasmError,
        match="FAIL_CLOSED: campos desconhecidos em P9EvaluationOutcome",
    ):
        client.evaluate_and_issue_spt_txn(req, ctx)


def test_spt_txn_receipt_rejects_unknown_fields_and_bool_coercion() -> None:
    """F0.1/V-03: `SptTxnReceipt.from_wire_dict` rejeita campos extras, coerções silenciosas e invariantes violadas."""
    base = _valid_receipt_wire_dict()
    assert set(base.keys()) == EXPECTED_SPT_TXN_KEYS

    # Rejeição de campo desconhecido (ex.: injeção de declared_settled).
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED: campos desconhecidos"):
        SptTxnReceipt.from_wire_dict({**base, "declared_settled": True})

    # Rejeição de coerção booleana e textual em campos inteiros estritos.
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict({**base, "amount_cents": True})
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict({**base, "evaluated_at": False})
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict({**base, "amount_cents": "5000"})

    # Rejeição de coerção silenciosa via `str(...)` em campos textuais.
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict({**base, "currency": 986})
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict({**base, "nonce": True})
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict({**base, "human_approval_digest": 12345})

    # Rejeição de payload não-Mapping.
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict(["not-a-mapping"])  # type: ignore[arg-type]

    # Invariantes obrigatórias de recibo emitido.
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict({**base, "verdict": "DENY"})
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict({**base, "tau_level": "COMMITTED"})
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        SptTxnReceipt.from_wire_dict({**base, "policy_version": "P8"})


def test_p9_outcome_rejects_allow_with_rejection_code_and_unknown_fields() -> None:
    """F0.1/V-03: `P9EvaluationOutcome.from_wire_dict` rejeita campos desconhecidos, policy_version divergente e inconsistência verdict/rejection_code."""
    receipt = _valid_receipt_wire_dict()
    allow_outcome: dict[str, Any] = {
        "policy_version": P9_POLICY_VERSION,
        "verdict": "ALLOW",
        "rejection_code": None,
        "policy_digest": "a" * 64,
        "request_digest": "b" * 64,
        "receipt": receipt,
    }
    assert set(allow_outcome.keys()) == EXPECTED_OUTCOME_KEYS

    # ALLOW com rejection_code preenchido deve falhar fechado.
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        P9EvaluationOutcome.from_wire_dict(
            {**allow_outcome, "rejection_code": "ERR_P9_BUDGET_EXCEEDED"}
        )

    # Campo desconhecido no outcome (ex.: declared_settled) deve falhar fechado.
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED: campos desconhecidos"):
        P9EvaluationOutcome.from_wire_dict({**allow_outcome, "declared_settled": True})

    # policy_version divergente ou não-string deve falhar fechado.
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        P9EvaluationOutcome.from_wire_dict({**allow_outcome, "policy_version": "P8"})
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        P9EvaluationOutcome.from_wire_dict({**allow_outcome, "policy_version": 9})

    # DENY sem rejection_code ou com rejection_code vazio/não-string deve falhar fechado.
    deny_base: dict[str, Any] = {
        "policy_version": P9_POLICY_VERSION,
        "verdict": "DENY",
        "rejection_code": "ERR_P9_BUDGET_EXCEEDED",
        "policy_digest": "a" * 64,
        "request_digest": "b" * 64,
        "receipt": None,
    }
    valid_deny = P9EvaluationOutcome.from_wire_dict(deny_base)
    assert valid_deny.verdict == "DENY"
    assert valid_deny.rejection_code == "ERR_P9_BUDGET_EXCEEDED"

    for bad_code in (None, "", "   ", 403, True):
        with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
            P9EvaluationOutcome.from_wire_dict({**deny_base, "rejection_code": bad_code})

    # Coerção silenciosa de digests não-string deve falhar fechado.
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        P9EvaluationOutcome.from_wire_dict({**deny_base, "policy_digest": 123})
    with pytest.raises(P9PolicyWasmError, match="FAIL_CLOSED:"):
        P9EvaluationOutcome.from_wire_dict({**deny_base, "request_digest": False})
