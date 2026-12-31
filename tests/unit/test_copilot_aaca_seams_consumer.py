"""Testes consumidores fail-closed dos Seams S5 e S6 da AACA no copiloto AGI-N1.

Valida o acoplamento in-place de `arkhe.aaca.operational-seams.v1` em
`ActionGateCopilotClient` e `SqliteProposalEffectLedger`:
- Seam S5 (`D -> E`): bloqueio fail-closed com `REJECTED_NO_ADMISSION` ou
  `REJECTED_INSUFFICIENT_EPISTEMIC_STATE` (e `REJECTED_ALGORITHM_MISMATCH`) antes
  de qualquer despacho ao `AgiN1GateFacade`.
- Seam S6 (`E -> B`): persistência imutável de `algorithm_card_digest` e
  `gate_verdicts_digest` em `ProposalEffectRecord`/`SqliteProposalEffectLedger` e
  gravação de `AacaReconciliationRecord` (`RECONCILIATION_REQUIRED` + `HOLD` /
  re-auditoria + `REJECTED_UNRECONCILED_FAILURE`) diante de falha de efeito ou
  divergência de digest pós-despacho.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import unicodedata
from pathlib import Path
from typing import Any

import pytest
from agi_core.copilot.effect_ledger import (
    AACA_OPERATIONAL_SEAMS_VERSION,
    AACA_RECEIPT_REF_DOMAIN,
    MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL,
    REASON_REJECTED_ALGORITHM_MISMATCH,
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
    REASON_REJECTED_NO_ADMISSION,
    REASON_REJECTED_UNRECONCILED_FAILURE,
    AacaCompetenceReceiptRef,
    AacaEpistemicState,
    AacaOperationalSeamError,
    AacaReconciliationRecord,
    AacaReconciliationStatus,
    EffectLedgerState,
    SqliteProposalEffectLedger,
)
from agi_core.copilot.mock_backend import MockCopilotBackend
from agi_core.copilot.propose import ActionGateCopilotClient, private_key_to_address
from agi_core.copilot.schemas import HumanDecision, N1Proposal, OnChainReceipt

from tests.unit.fakes.anvil_double import GATE_ADDRESS, LocalAnvilActionGateNode

UNIT_TEST_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


class _CountingRuntimeClient:
    """Wrapper de transporte RPC que contabiliza chamadas reais ao `AgiN1GateFacade`."""

    def __init__(self, inner: LocalAnvilActionGateNode) -> None:
        self._inner = inner
        self.rpc_calls: list[str] = []

    def submit_copilot_rpc(
        self,
        method: str,
        params: list[Any],
        *,
        actor: str | None = None,
        path: str = "",
        timeout_secs: float | None = None,
    ) -> Any:
        self.rpc_calls.append(method)
        return self._inner.submit_copilot_rpc(
            method,
            params,
            actor=actor,
            path=path,
            timeout_secs=timeout_secs,
        )


def _make_attendant(calls: list[str]):
    def _attendant(proposal: N1Proposal, receipt: OnChainReceipt) -> HumanDecision:
        calls.append(proposal.proposal_id)
        return HumanDecision(
            decision_id=f"hd-aaca-{proposal.proposal_id}",
            proposal_id=proposal.proposal_id,
            receipt_hash=receipt.receipt_hash,
            attendant_id="attendant-aaca-01",
            accepted=True,
            rationale_code="AACA_SEAM_VERIFIED",
        )

    return _attendant


def test_copilot_dispatch_enforces_seam_s5_admission_and_s6_effect_ledger_reconciliation(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório que falha se Seam S5 ou Seam S6 for removido.

    Cobre ponta a ponta:
    1. Seam S5 ausente -> `REJECTED_NO_ADMISSION`, 0 chamadas RPC ao `AgiN1GateFacade`.
    2. Seam S5 com `derived_epistemic_state` abaixo do piso de `L3` ->
       `REJECTED_INSUFFICIENT_EPISTEMIC_STATE`, 0 chamadas RPC.
    3. Seam S5 válido (`BOUNDED_VERIFIED` em `L3`) -> despacho permitido, digests
       `algorithm_card_digest` e `gate_verdicts_digest` persistidos no
       `SqliteProposalEffectLedger` e reconciliados (`RECONCILED`).
    4. Seam S6 com divergência de digest pós-despacho -> bloqueia atendente,
       retorna `REJECTED_UNRECONCILED_FAILURE` e persiste `AacaReconciliationRecord`
       com `RECONCILIATION_REQUIRED`, `requires_hold=True` e `requires_reaudit=True`.
    5. Seam S6 com falha de efeito na entrega ao atendente -> persiste
       `AacaReconciliationRecord` (`EFFECT_FAILURE` + `RECONCILIATION_REQUIRED` +
       `HOLD` / re-auditoria).
    """
    node = LocalAnvilActionGateNode()
    rpc_spy = _CountingRuntimeClient(node)
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=31415)
    ledger_path = tmp_path / "copilot_aaca_seams.sqlite3"
    ledger = SqliteProposalEffectLedger(ledger_path)

    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=rpc_spy,
        effect_ledger=ledger,
        require_aaca_admission=True,
        default_containment_level="L3",
    )
    attendant_calls: list[str] = []
    attendant = _make_attendant(attendant_calls)

    # 1) Seam S5: recibo ausente -> REJECTED_NO_ADMISSION (zero RPCs)
    proposal_no_receipt = backend.generate_proposal("approved")
    no_admission = client.propose_and_deliver(
        proposal_no_receipt,
        attendant_callback=attendant,
        idempotency_key="aaca-s5-no-receipt",
    )
    assert no_admission.receipt.approved is False
    assert no_admission.receipt.decision_label == REASON_REJECTED_NO_ADMISSION
    assert no_admission.forwarded_to_attendant is False
    assert no_admission.human_decision is None
    assert client.last_aaca_s5_verdict is not None
    assert client.last_aaca_s5_verdict.admitted is False
    assert client.last_aaca_s5_verdict.reason_code == REASON_REJECTED_NO_ADMISSION
    assert rpc_spy.rpc_calls == []
    assert attendant_calls == []
    assert ledger.get("aaca-s5-no-receipt") is None

    # 2) Seam S5: estado epistêmico abaixo do piso de L3 (exige BOUNDED_VERIFIED)
    insufficient_ref = AacaCompetenceReceiptRef(
        algorithm_id="A3",
        gate_id="A-G2",
        algorithm_card_digest=_sha256_hex("card:A3:v1"),
        gate_verdicts_digest=_sha256_hex("verdicts:A3:A-G2:v1"),
        derived_epistemic_state=AacaEpistemicState.EMPIRICALLY_CALIBRATED,
        containment_level="L2",
    )
    assert MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL["L3"] == AacaEpistemicState.BOUNDED_VERIFIED
    proposal_low_state = backend.generate_proposal("approved")
    low_state_outcome = client.propose_and_deliver(
        proposal_low_state,
        attendant_callback=attendant,
        idempotency_key="aaca-s5-insufficient",
        aaca_receipt_ref=insufficient_ref,
        containment_level="L3",
        algorithm_id="A3",
    )
    assert low_state_outcome.receipt.approved is False
    assert low_state_outcome.receipt.decision_label == REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE
    assert low_state_outcome.forwarded_to_attendant is False
    assert low_state_outcome.human_decision is None
    assert client.last_aaca_s5_verdict is not None
    assert client.last_aaca_s5_verdict.reason_code == REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE
    assert rpc_spy.rpc_calls == []
    assert attendant_calls == []

    # 3) Seam S5 válido + Seam S6 persistência de digests e Commit reconciliado
    card_digest = _sha256_hex("card:A19:v2")
    verdicts_digest = _sha256_hex("verdicts:A19:A-G8:v2")
    finality_digest = _sha256_hex("finality:A19:A-G8:v2")
    valid_ref = AacaCompetenceReceiptRef(
        algorithm_id="A19",
        gate_id="A-G8",
        algorithm_card_digest=card_digest,
        gate_verdicts_digest=verdicts_digest,
        derived_epistemic_state=AacaEpistemicState.BOUNDED_VERIFIED,
        containment_level="L3",
        signed_finality_receipt_digest=finality_digest,
    )
    proposal_ok = backend.generate_proposal("approved")
    with pytest.warns(DeprecationWarning, match="agi-n1-facade-compat-v1"):
        ok_outcome = client.propose_and_deliver(
            proposal_ok,
            attendant_callback=attendant,
            idempotency_key="aaca-s5-s6-commit",
            aaca_receipt_ref=valid_ref,
            containment_level="L3",
            algorithm_id="A19",
            observed_algorithm_card_digest=card_digest,
            observed_gate_verdicts_digest=verdicts_digest,
        )
    assert ok_outcome.receipt.approved is True
    assert ok_outcome.forwarded_to_attendant is True
    assert ok_outcome.human_decision is not None
    assert ok_outcome.effect_state == EffectLedgerState.COMMIT
    assert len(rpc_spy.rpc_calls) > 0
    assert len(attendant_calls) == 1

    # Reabre o banco SQLite para provar persistência durável no Seam S6
    reopened_ledger = SqliteProposalEffectLedger(ledger_path)
    persisted_ok = reopened_ledger.get("aaca-s5-s6-commit")
    assert persisted_ok is not None
    assert persisted_ok.algorithm_card_digest == card_digest
    assert persisted_ok.gate_verdicts_digest == verdicts_digest
    assert persisted_ok.aaca_reconciliation is not None
    assert persisted_ok.aaca_reconciliation.reconciled is True
    assert persisted_ok.aaca_reconciliation.status == AacaReconciliationStatus.RECONCILED
    assert persisted_ok.aaca_reconciliation.requires_hold is False
    assert persisted_ok.aaca_reconciliation.requires_reaudit is False

    # 4) Seam S6: divergência de digest pós-despacho -> RECONCILIATION_REQUIRED + HOLD / re-auditoria
    divergent_card_digest = _sha256_hex("card:A19:tampered")
    proposal_div = backend.generate_proposal("approved")
    with pytest.warns(DeprecationWarning, match="agi-n1-facade-compat-v1"):
        div_outcome = client.propose_and_deliver(
            proposal_div,
            attendant_callback=attendant,
            idempotency_key="aaca-s6-digest-divergence",
            aaca_receipt_ref=valid_ref,
            containment_level="L3",
            algorithm_id="A19",
            observed_algorithm_card_digest=divergent_card_digest,
            observed_gate_verdicts_digest=verdicts_digest,
        )
    assert div_outcome.receipt.approved is False
    assert div_outcome.receipt.decision_label == REASON_REJECTED_UNRECONCILED_FAILURE
    assert div_outcome.forwarded_to_attendant is False
    assert div_outcome.human_decision is None
    assert div_outcome.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert len(attendant_calls) == 1  # Atendente não foi chamado na divergência

    persisted_div = reopened_ledger.get("aaca-s6-digest-divergence")
    assert persisted_div is not None
    assert persisted_div.state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert persisted_div.algorithm_card_digest == card_digest
    assert persisted_div.gate_verdicts_digest == verdicts_digest
    assert isinstance(persisted_div.aaca_reconciliation, AacaReconciliationRecord)
    assert persisted_div.aaca_reconciliation.status == AacaReconciliationStatus.DIGEST_DIVERGENCE
    assert persisted_div.aaca_reconciliation.reconciled is False
    assert persisted_div.aaca_reconciliation.requires_hold is True
    assert persisted_div.aaca_reconciliation.requires_reaudit is True
    assert persisted_div.aaca_reconciliation.recommended_ledger_state == "RECONCILIATION_REQUIRED"
    assert persisted_div.aaca_reconciliation.reason_code == REASON_REJECTED_UNRECONCILED_FAILURE
    assert persisted_div.aaca_reconciliation.observed_algorithm_card_digest == divergent_card_digest
    assert persisted_div.aaca_reconciliation.schema_version == AACA_OPERATIONAL_SEAMS_VERSION
    audit_trail = reopened_ledger.list_aaca_reconciliations("aaca-s6-digest-divergence")
    assert len(audit_trail) == 1
    assert audit_trail[0].status == AacaReconciliationStatus.DIGEST_DIVERGENCE

    # 5) Seam S6: falha de efeito na entrega ao atendente -> EFFECT_FAILURE + HOLD / re-auditoria
    def _failing_attendant(_proposal: N1Proposal, _receipt: OnChainReceipt) -> HumanDecision:
        raise RuntimeError("attendant_channel_timeout")

    proposal_fail = backend.generate_proposal("approved")
    with pytest.warns(DeprecationWarning, match="agi-n1-facade-compat-v1"):
        fail_outcome = client.propose_and_deliver(
            proposal_fail,
            attendant_callback=_failing_attendant,
            idempotency_key="aaca-s6-effect-failure",
            aaca_receipt_ref=valid_ref,
            containment_level="L3",
            algorithm_id="A19",
            observed_algorithm_card_digest=card_digest,
            observed_gate_verdicts_digest=verdicts_digest,
        )
    assert fail_outcome.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert fail_outcome.forwarded_to_attendant is False
    assert fail_outcome.human_decision is None

    persisted_fail = reopened_ledger.get("aaca-s6-effect-failure")
    assert persisted_fail is not None
    assert persisted_fail.state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert persisted_fail.aaca_reconciliation is not None
    assert persisted_fail.aaca_reconciliation.status == AacaReconciliationStatus.EFFECT_FAILURE
    assert persisted_fail.aaca_reconciliation.requires_hold is True
    assert persisted_fail.aaca_reconciliation.requires_reaudit is True
    assert persisted_fail.aaca_reconciliation.reason_code == REASON_REJECTED_UNRECONCILED_FAILURE


def test_seam_s5_rejects_invalid_receipt_fields_and_algorithm_mismatch(tmp_path: Path) -> None:
    """Valida rejeições fail-closed de campos inválidos em `AacaCompetenceReceiptRef` e mismatch de algoritmo."""
    good_card = _sha256_hex("card:A7:v1")
    good_verdicts = _sha256_hex("verdicts:A7:A-G1:v1")

    with pytest.raises(AacaOperationalSeamError) as exc_algo:
        AacaCompetenceReceiptRef(
            algorithm_id="A99",
            gate_id="A-G1",
            algorithm_card_digest=good_card,
            gate_verdicts_digest=good_verdicts,
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            containment_level="L4",
        )
    assert exc_algo.value.reason == REASON_REJECTED_NO_ADMISSION

    with pytest.raises(AacaOperationalSeamError) as exc_gate:
        AacaCompetenceReceiptRef(
            algorithm_id="A7",
            gate_id="A-G9",
            algorithm_card_digest=good_card,
            gate_verdicts_digest=good_verdicts,
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            containment_level="L4",
        )
    assert exc_gate.value.reason == REASON_REJECTED_NO_ADMISSION

    with pytest.raises(AacaOperationalSeamError) as exc_zero:
        AacaCompetenceReceiptRef(
            algorithm_id="A7",
            gate_id="A-G1",
            algorithm_card_digest="0" * 64,
            gate_verdicts_digest=good_verdicts,
            derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            containment_level="L4",
        )
    assert exc_zero.value.reason == REASON_REJECTED_NO_ADMISSION

    node = LocalAnvilActionGateNode()
    rpc_spy = _CountingRuntimeClient(node)
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=99)
    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=rpc_spy,
        effect_ledger_path=tmp_path / "mismatch.sqlite3",
    )
    receipt_a7 = AacaCompetenceReceiptRef(
        algorithm_id="A7",
        gate_id="A-G1",
        algorithm_card_digest=good_card,
        gate_verdicts_digest=good_verdicts,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        containment_level="L5",
        signed_finality_receipt_digest=_sha256_hex("finality:A7:A-G1:v1"),
    )
    direct_receipt = client.submit_proposal(
        backend.generate_proposal("approved"),
        aaca_receipt_ref=receipt_a7,
        containment_level="L5",
        algorithm_id="A12",
    )
    assert direct_receipt.approved is False
    assert direct_receipt.decision_label == REASON_REJECTED_ALGORITHM_MISMATCH
    assert rpc_spy.rpc_calls == []


def test_seam_s6_migrates_legacy_sqlite_schema_and_handles_card_invalidation(
    tmp_path: Path,
) -> None:
    """Garante migração idempotente de banco SQLite legado e reconciliação em invalidação de cartão."""
    db_path = tmp_path / "legacy_ledger.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE proposal_effects (
            idempotency_key TEXT PRIMARY KEY,
            operation_id TEXT NOT NULL UNIQUE,
            proposal_id TEXT NOT NULL,
            proposal_hash TEXT NOT NULL,
            gate_address TEXT NOT NULL,
            state TEXT NOT NULL,
            fence INTEGER NOT NULL,
            forwarded_to_attendant INTEGER NOT NULL,
            receipt_json TEXT,
            human_decision_json TEXT,
            reason TEXT,
            schema_version TEXT NOT NULL,
            created_at_epoch REAL NOT NULL,
            updated_at_epoch REAL NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()

    ledger = SqliteProposalEffectLedger(db_path)
    card_digest = _sha256_hex("card:A10:v1")
    verdicts_digest = _sha256_hex("verdicts:A10:A-G6:v1")
    res = ledger.reserve(
        idempotency_key="legacy-mig-01",
        proposal_id="prop-legacy-01",
        proposal_hash="0x" + ("ab" * 32),
        gate_address=GATE_ADDRESS,
        algorithm_card_digest=card_digest,
        gate_verdicts_digest=verdicts_digest,
    )
    assert res.can_dispatch is True
    assert res.record.algorithm_card_digest == card_digest
    assert res.record.gate_verdicts_digest == verdicts_digest

    ledger.transition(
        idempotency_key="legacy-mig-01",
        to_state=EffectLedgerState.EXECUTE,
        expected_fence=0,
        expected_from_state=EffectLedgerState.PREPARE,
    )
    invalidated = ledger.record_aaca_reconciliation(
        idempotency_key="legacy-mig-01",
        algorithm_card_invalidated=True,
    )
    assert invalidated.state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert invalidated.aaca_reconciliation is not None
    assert invalidated.aaca_reconciliation.status == AacaReconciliationStatus.CARD_INVALIDATED
    assert invalidated.aaca_reconciliation.requires_hold is True
    assert invalidated.aaca_reconciliation.requires_reaudit is True
    assert invalidated.aaca_reconciliation.reason_code == REASON_REJECTED_UNRECONCILED_FAILURE


def test_aaca_receipt_ref_digest_matches_canonical_arkhe_chain_jcs_vector() -> None:
    """Teste consumidor obrigatório que falha se `"containment_level"` voltar, JCS/NFC for removido ou o espelho AACA divergir.

    Valida 100% de paridade cross-repo com `rafael-arkhe/arkhe-chain`
    lendo diretamente o espelho versionado `tests/vectors/aaca_conformance_v1.json`
    (indexado em `tests/vectors/index.json`):
    - Contrato de 7 chaves canônicas (`required_containment_level`, sem chave redundante
      `containment_level`);
    - Digest SHA-256 exato do vetor canônico para `A3`/`A-G2`/`FORMALLY_VERIFIED`/`L3`;
    - Disciplina `UTF-8 -> NFC -> JCS` (equivalência NFC vs NFD, ordenação UTF-16 e
      rejeição fail-closed de NaN/surrogates/colisão NFC).
    """
    repo_root = Path(__file__).resolve().parents[2]
    vectors_path = repo_root / "tests" / "vectors" / "aaca_conformance_v1.json"
    index_path = repo_root / "tests" / "vectors" / "index.json"

    assert vectors_path.is_file(), f"Espelho federado AACA ausente em quadratic-agi: {vectors_path}"
    assert index_path.is_file(), f"Índice federado de vetores ausente: {index_path}"

    index_doc = json.loads(index_path.read_text(encoding="utf-8"))
    aaca_entries = [
        entry
        for entry in index_doc.get("federated_conformance_catalogs", [])
        if entry.get("domain") == "aaca_conformance"
    ]
    assert len(aaca_entries) == 1, (
        "tests/vectors/index.json deve registrar o catálogo federado 'aaca_conformance'"
    )
    assert aaca_entries[0]["path"] == "tests/vectors/aaca_conformance_v1.json"
    actual_catalog_sha256 = hashlib.sha256(vectors_path.read_bytes()).hexdigest()
    assert aaca_entries[0]["sha256"] == actual_catalog_sha256

    catalog = json.loads(vectors_path.read_text(encoding="utf-8"))
    assert catalog["schema_version"] == "arkhe.aaca.conformance-golden-vectors.v1"

    # 1) Vetor canônico cross-repo lido diretamente do espelho `tests/vectors/aaca_conformance_v1.json`
    algorithm_card = catalog["algorithm_card_v1"]
    derivation_formal = catalog["epistemic_state_derivation_aaca_i9"]["with_formal_proof"]
    algorithm_id = algorithm_card["algorithm_id"]
    card_digest_a3 = algorithm_card["a3_canonical_digest"]
    verdicts_digest_a3 = derivation_formal["expected_derivation_digest"]
    required_containment_level = derivation_formal["required_containment_level"]
    expected_epistemic_state = AacaEpistemicState(derivation_formal["expected_epistemic_state"])
    expected_canonical_digest = derivation_formal["expected_receipt_ref_digest"]

    ref = AacaCompetenceReceiptRef(
        algorithm_id=algorithm_id,
        gate_id="A-G2",
        algorithm_card_digest=card_digest_a3,
        gate_verdicts_digest=verdicts_digest_a3,
        derived_epistemic_state=expected_epistemic_state,
        containment_level=required_containment_level,
    )
    payload = ref.canonical_payload()
    assert "containment_level" not in payload
    assert set(payload.keys()) == {
        "algorithm_card_digest",
        "algorithm_id",
        "derived_epistemic_state",
        "gate_id",
        "gate_verdicts_digest",
        "required_containment_level",
    }
    assert payload["required_containment_level"] == required_containment_level
    assert ref.receipt_ref_digest() == expected_canonical_digest

    # Com signed_finality_receipt_digest opcional, o payload tem exatamente as 7 chaves canônicas
    finality_digest = "c" * 64
    ref_with_finality = AacaCompetenceReceiptRef(
        algorithm_id=algorithm_id,
        gate_id="A-G2",
        algorithm_card_digest=card_digest_a3,
        gate_verdicts_digest=verdicts_digest_a3,
        derived_epistemic_state=expected_epistemic_state,
        containment_level=required_containment_level,
        signed_finality_receipt_digest=finality_digest,
    )
    payload_7 = ref_with_finality.canonical_payload()
    assert "containment_level" not in payload_7
    assert set(payload_7.keys()) == {
        "algorithm_card_digest",
        "algorithm_id",
        "derived_epistemic_state",
        "gate_id",
        "gate_verdicts_digest",
        "required_containment_level",
        "signed_finality_receipt_digest",
    }

    # 2) Paridade UTF-8 -> NFC -> JCS (NFC vs NFD, float 1.0 -> 1, ordenação UTF-16)
    jcs_seams_vector = catalog["jcs_unicode_parity"]["aaca_operational_seams"]
    base_jcs_payload: dict[str, Any] = dict(jcs_seams_vector["payload"])
    nfc_note = unicodedata.normalize("NFC", base_jcs_payload["nota_pt_br"])
    nfd_note = unicodedata.normalize("NFD", base_jcs_payload["nota_pt_br"])
    assert nfc_note != nfd_note
    base_jcs_payload["nota_pt_br"] = nfc_note
    nfd_jcs_payload = dict(base_jcs_payload, nota_pt_br=nfd_note)

    class _ProbeReceiptRef(AacaCompetenceReceiptRef):
        _probe_payload: dict[str, Any] = {}

        def canonical_payload(self) -> dict[str, Any]:
            return dict(self._probe_payload)

    class _NfcProbe(_ProbeReceiptRef):
        _probe_payload = base_jcs_payload

    class _NfdProbe(_ProbeReceiptRef):
        _probe_payload = nfd_jcs_payload

    nfc_ref = _NfcProbe(
        algorithm_id=base_jcs_payload["algorithm_id"],
        gate_id=base_jcs_payload["gate_id"],
        algorithm_card_digest=base_jcs_payload["algorithm_card_digest"],
        gate_verdicts_digest=base_jcs_payload["gate_verdicts_digest"],
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        containment_level=base_jcs_payload["required_containment_level"],
    )
    nfd_ref = _NfdProbe(
        algorithm_id=base_jcs_payload["algorithm_id"],
        gate_id=base_jcs_payload["gate_id"],
        algorithm_card_digest=base_jcs_payload["algorithm_card_digest"],
        gate_verdicts_digest=base_jcs_payload["gate_verdicts_digest"],
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        containment_level=base_jcs_payload["required_containment_level"],
    )

    expected_jcs_unicode_digest = jcs_seams_vector["sha256_hex"]
    assert nfc_ref.receipt_ref_digest() == expected_jcs_unicode_digest
    assert nfd_ref.receipt_ref_digest() == expected_jcs_unicode_digest

    # Garante divergência explícita em relação a json.dumps(..., ensure_ascii=True) legado
    legacy_digest = hashlib.sha256(
        AACA_RECEIPT_REF_DOMAIN
        + json.dumps(
            base_jcs_payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    ).hexdigest()
    assert legacy_digest != expected_jcs_unicode_digest

    # 3) Fail-closed: NaN e surrogate UTF-8 inválido devem falhar
    class _NanProbe(_ProbeReceiptRef):
        _probe_payload = dict(base_jcs_payload, escala_inteira=float("nan"))

    class _SurrogateProbe(_ProbeReceiptRef):
        _probe_payload = dict(base_jcs_payload, nota_pt_br="\ud800")

    nan_ref = _NanProbe(
        algorithm_id="A3",
        gate_id="A-G2",
        algorithm_card_digest="a" * 64,
        gate_verdicts_digest="b" * 64,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        containment_level="L2",
    )
    surrogate_ref = _SurrogateProbe(
        algorithm_id="A3",
        gate_id="A-G2",
        algorithm_card_digest="a" * 64,
        gate_verdicts_digest="b" * 64,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        containment_level="L2",
    )
    with pytest.raises((AacaOperationalSeamError, ValueError)):
        nan_ref.receipt_ref_digest()
    with pytest.raises((AacaOperationalSeamError, ValueError)):
        surrogate_ref.receipt_ref_digest()


def test_reconciliation_record_enforces_nfc_closed_schema_and_finite_epoch(tmp_path: Path) -> None:
    """Teste consumidor obrigatório: falha se NFC, semântica fechada ou finitude de epoch for removida."""
    card_digest = _sha256_hex("card:A3:nfc")
    verdicts_digest = _sha256_hex("verdicts:A3:A-G2:nfc")
    reason_nfc = unicodedata.normalize("NFC", "Divergência de digest após despacho")
    reason_nfd = unicodedata.normalize("NFD", reason_nfc)
    assert reason_nfd != reason_nfc

    op_id_nfd = unicodedata.normalize("NFD", "op-reconciliação-01")
    idem_nfd = unicodedata.normalize("NFD", "chave-reconciliação-01")

    rec = AacaReconciliationRecord(
        operation_id=op_id_nfd,
        idempotency_key=idem_nfd,
        status=AacaReconciliationStatus.DIGEST_DIVERGENCE,
        reconciled=False,
        requires_hold=True,
        requires_reaudit=True,
        recommended_ledger_state="RECONCILIATION_REQUIRED",
        reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
        reason=reason_nfd,
        algorithm_card_digest=card_digest,
        gate_verdicts_digest=verdicts_digest,
        recorded_at_epoch=1735000000.25,
    )
    assert rec.reason == reason_nfc
    assert unicodedata.is_normalized("NFC", rec.operation_id)
    assert unicodedata.is_normalized("NFC", rec.idempotency_key)
    assert unicodedata.is_normalized("NFC", rec.reason)

    serialized = rec.to_dict()
    assert serialized["reason"] == reason_nfc
    roundtrip = AacaReconciliationRecord.from_dict(serialized)
    assert roundtrip == rec

    # Persistência em SQLite via SqliteProposalEffectLedger preserva NFC e semântica fechada.
    ledger = SqliteProposalEffectLedger(tmp_path / "nfc_reconciliation.sqlite3")
    ledger.reserve(
        idempotency_key=rec.idempotency_key,
        proposal_id="prop-nfc-01",
        proposal_hash="0x" + ("cd" * 32),
        gate_address=GATE_ADDRESS,
        algorithm_card_digest=card_digest,
        gate_verdicts_digest=verdicts_digest,
    )
    persisted = ledger.transition(
        idempotency_key=rec.idempotency_key,
        to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
        reason=reason_nfd,
        expected_fence=0,
        expected_from_state=EffectLedgerState.PREPARE,
        aaca_reconciliation=rec,
    )
    assert persisted.aaca_reconciliation is not None
    assert persisted.aaca_reconciliation.reason == reason_nfc

    # Semântica fechada em from_dict(): chave desconhecida rejeitada fail-closed.
    bad_payload = dict(serialized)
    bad_payload["unexpected_extra_key"] = "bypass"
    with pytest.raises(AacaOperationalSeamError) as exc_unknown:
        AacaReconciliationRecord.from_dict(bad_payload)
    assert exc_unknown.value.reason == REASON_REJECTED_UNRECONCILED_FAILURE
    assert exc_unknown.value.invariant == "AACA-S6"

    # recorded_at_epoch não-finito ou booleano rejeitado fail-closed em __post_init__ e from_dict().
    for bad_epoch in (float("nan"), float("inf"), float("-inf"), True):
        with pytest.raises(AacaOperationalSeamError) as exc_init:
            AacaReconciliationRecord(
                operation_id="op-epoch-bad",
                idempotency_key="key-epoch-bad",
                status=AacaReconciliationStatus.EFFECT_FAILURE,
                reconciled=False,
                requires_hold=True,
                requires_reaudit=True,
                recommended_ledger_state="RECONCILIATION_REQUIRED",
                reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                reason="falha de efeito",
                recorded_at_epoch=bad_epoch,  # type: ignore[arg-type]
            )
        assert exc_init.value.reason == REASON_REJECTED_UNRECONCILED_FAILURE

        bad_epoch_dict = dict(serialized)
        bad_epoch_dict["recorded_at_epoch"] = bad_epoch
        with pytest.raises(AacaOperationalSeamError) as exc_from_dict:
            AacaReconciliationRecord.from_dict(bad_epoch_dict)
        assert exc_from_dict.value.reason == REASON_REJECTED_UNRECONCILED_FAILURE


def test_copilot_seam_s5_rejects_l5_without_finality_digest_and_s6_rejects_missing_observed_digests(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório que falha se a defesa fail-closed de S5 ou S6 for removida.

    Cobre:
    1. Seam S5 (`evaluate_seam_s5_admission`):
       - `L5/FORMALLY_VERIFIED` com `signed_finality_receipt_digest=None` -> `admitted=False`,
         `reason_code=REJECTED_NO_ADMISSION`.
       - `L3/BOUNDED_VERIFIED` com `signed_finality_receipt_digest=None` -> `admitted=False`,
         `reason_code=REJECTED_NO_ADMISSION`.
       - `algorithm_id=None` mesmo com `signed_finality_receipt_digest` válido -> `admitted=False`,
         `reason_code=REJECTED_NO_ADMISSION`.
    2. Seam S6 (`SqliteProposalEffectLedger.record_aaca_reconciliation` e `propose_and_deliver`):
       - `observed_algorithm_card_digest=None` e `observed_gate_verdicts_digest=None` ->
         `status=MISSING_RECEIPT`, `reconciled=False`, `requires_hold=True`,
         `requires_reaudit=True`, `recommended_ledger_state="RECONCILIATION_REQUIRED"`,
         `reason_code=REJECTED_UNRECONCILED_FAILURE`.
    """
    node = LocalAnvilActionGateNode()
    rpc_spy = _CountingRuntimeClient(node)
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=2026)
    ledger = SqliteProposalEffectLedger(tmp_path / "fail_closed_s5_s6.sqlite3")
    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=rpc_spy,
        effect_ledger=ledger,
        require_aaca_admission=True,
    )

    card_digest = _sha256_hex("card:A19:l5:v1")
    verdicts_digest = _sha256_hex("verdicts:A19:A-G8:l5:v1")
    finality_digest = _sha256_hex("finality:A19:A-G8:l5:v1")

    # 1a) Seam S5: L5/FORMALLY_VERIFIED sem signed_finality_receipt_digest -> REJECTED_NO_ADMISSION
    ref_l5_no_finality = AacaCompetenceReceiptRef(
        algorithm_id="A19",
        gate_id="A-G8",
        algorithm_card_digest=card_digest,
        gate_verdicts_digest=verdicts_digest,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        containment_level="L5",
        signed_finality_receipt_digest=None,
    )
    verdict_l5 = client.evaluate_seam_s5_admission(
        aaca_receipt_ref=ref_l5_no_finality,
        containment_level="L5",
        algorithm_id="A19",
    )
    assert verdict_l5.admitted is False
    assert verdict_l5.reason_code == REASON_REJECTED_NO_ADMISSION

    # 1b) Seam S5: L3/BOUNDED_VERIFIED sem signed_finality_receipt_digest -> REJECTED_NO_ADMISSION
    ref_l3_no_finality = AacaCompetenceReceiptRef(
        algorithm_id="A19",
        gate_id="A-G8",
        algorithm_card_digest=card_digest,
        gate_verdicts_digest=verdicts_digest,
        derived_epistemic_state=AacaEpistemicState.BOUNDED_VERIFIED,
        containment_level="L3",
        signed_finality_receipt_digest=None,
    )
    verdict_l3 = client.evaluate_seam_s5_admission(
        aaca_receipt_ref=ref_l3_no_finality,
        containment_level="L3",
        algorithm_id="A19",
    )
    assert verdict_l3.admitted is False
    assert verdict_l3.reason_code == REASON_REJECTED_NO_ADMISSION

    # 1c) Seam S5: algorithm_id=None com finality válido -> REJECTED_NO_ADMISSION
    ref_l5_valid = AacaCompetenceReceiptRef(
        algorithm_id="A19",
        gate_id="A-G8",
        algorithm_card_digest=card_digest,
        gate_verdicts_digest=verdicts_digest,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        containment_level="L5",
        signed_finality_receipt_digest=finality_digest,
    )
    verdict_no_algo = client.evaluate_seam_s5_admission(
        aaca_receipt_ref=ref_l5_valid,
        containment_level="L5",
        algorithm_id=None,
    )
    assert verdict_no_algo.admitted is False
    assert verdict_no_algo.reason_code == REASON_REJECTED_NO_ADMISSION

    # 2a) Seam S6 direto no ledger: observed_*_digest=None -> MISSING_RECEIPT + RECONCILIATION_REQUIRED
    reserve_res = ledger.reserve(
        idempotency_key="aaca-s6-missing-observed-direct",
        proposal_id="prop-s6-missing-01",
        proposal_hash="0x" + ("cd" * 32),
        gate_address=GATE_ADDRESS,
        algorithm_card_digest=card_digest,
        gate_verdicts_digest=verdicts_digest,
    )
    assert reserve_res.can_dispatch is True
    ledger.transition(
        idempotency_key="aaca-s6-missing-observed-direct",
        to_state=EffectLedgerState.EXECUTE,
        expected_fence=0,
        expected_from_state=EffectLedgerState.PREPARE,
    )
    reconciled_missing = ledger.record_aaca_reconciliation(
        idempotency_key="aaca-s6-missing-observed-direct",
        observed_algorithm_card_digest=None,
        observed_gate_verdicts_digest=None,
    )
    assert reconciled_missing.state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert reconciled_missing.aaca_reconciliation is not None
    assert reconciled_missing.aaca_reconciliation.status == AacaReconciliationStatus.MISSING_RECEIPT
    assert reconciled_missing.aaca_reconciliation.reconciled is False
    assert reconciled_missing.aaca_reconciliation.requires_hold is True
    assert reconciled_missing.aaca_reconciliation.requires_reaudit is True
    assert (
        reconciled_missing.aaca_reconciliation.recommended_ledger_state == "RECONCILIATION_REQUIRED"
    )
    assert (
        reconciled_missing.aaca_reconciliation.reason_code == REASON_REJECTED_UNRECONCILED_FAILURE
    )
    assert reconciled_missing.aaca_reconciliation.observed_algorithm_card_digest is None
    assert reconciled_missing.aaca_reconciliation.observed_gate_verdicts_digest is None

    # 2b) Seam S6 via propose_and_deliver sem observed_*_digest -> bloqueia atendente e força HOLD
    attendant_calls: list[str] = []
    attendant = _make_attendant(attendant_calls)
    proposal = backend.generate_proposal("approved")
    with pytest.warns(DeprecationWarning, match="agi-n1-facade-compat-v1"):
        outcome = client.propose_and_deliver(
            proposal,
            attendant_callback=attendant,
            idempotency_key="aaca-s6-missing-observed-e2e",
            aaca_receipt_ref=ref_l5_valid,
            containment_level="L5",
            algorithm_id="A19",
            observed_algorithm_card_digest=None,
            observed_gate_verdicts_digest=None,
        )
    assert outcome.receipt.approved is False
    assert outcome.receipt.decision_label == REASON_REJECTED_UNRECONCILED_FAILURE
    assert outcome.forwarded_to_attendant is False
    assert outcome.human_decision is None
    assert outcome.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert attendant_calls == []
    assert client.last_aaca_reconciliation is not None
    assert client.last_aaca_reconciliation.status == AacaReconciliationStatus.MISSING_RECEIPT
    assert client.last_aaca_reconciliation.reconciled is False
    assert client.last_aaca_reconciliation.requires_hold is True
    assert client.last_aaca_reconciliation.requires_reaudit is True
    assert client.last_aaca_reconciliation.recommended_ledger_state == "RECONCILIATION_REQUIRED"
    assert client.last_aaca_reconciliation.reason_code == REASON_REJECTED_UNRECONCILED_FAILURE


def test_validate_aaca_digest_hex_rejects_ascii_whitespace_fail_closed() -> None:
    """Rejeita fail-closed digests AACA de 64 caracteres contendo espaços, tabs ou quebras de linha."""
    from agi_core.copilot.effect_ledger import validate_aaca_digest_hex

    for bad_digest in (
        ("a" * 62) + "  ",
        ("a" * 62) + "\t\n",
        " " + ("a" * 62) + " ",
        ("a" * 30) + "  " + ("b" * 32),
    ):
        with pytest.raises(AacaOperationalSeamError, match="FAIL_CLOSED"):
            validate_aaca_digest_hex(bad_digest, field_name="algorithm_card_digest")
