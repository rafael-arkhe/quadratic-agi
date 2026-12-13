"""Testes de integração de governança RSI com `GovernanceRegistry` assinado."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from quadratic_agi.governance import (
    HAS_ARKHE_ANN_PY,
    CognitionBridgeClient,
    CognitionBridgeConfig,
    GovernanceLeaseError,
    MetacognitiveProfile,
    VerificationOutcome,
    verify_governance_registry,
    verify_rsi_evidence,
)

FIXTURES_DIR = Path(__file__).resolve().parents[3] / "arkhe-agi-p2p" / "tests" / "fixtures"
RSI_FIXTURE_PATH = FIXTURES_DIR / "rsi_step_delta_v3_3_sharp.json"
GENESIS_REGISTRY_PATH = FIXTURES_DIR / "test_genesis_governance_registry.json"
EPOCH2_REGISTRY_PATH = FIXTURES_DIR / "test_epoch2_governance_registry.json"

pytestmark = pytest.mark.skipif(
    not HAS_ARKHE_ANN_PY,
    reason="Extensão PyO3 arkhe_ann_py não instalada neste ambiente",
)


def test_verify_rsi_evidence_requires_active_signed_registry():
    bundle = json.loads(RSI_FIXTURE_PATH.read_text(encoding="utf-8"))
    genesis_raw = GENESIS_REGISTRY_PATH.read_text(encoding="utf-8")

    # Sem registro -> falha fechada
    with pytest.raises(GovernanceLeaseError, match=r"obrigatório"):
        verify_rsi_evidence(bundle, registry=None)

    # Com snapshot genesis assinado -> verifica com sucesso
    result = verify_rsi_evidence(bundle, registry=genesis_raw)
    assert result["accumulator_hash"] == bundle["final_accumulator_hash"]
    assert result["winding_index"] == 6
    assert result["registry_epoch"] == 1


def test_cognition_bridge_client_rotates_registry_and_rejects_revoked_pubkey():
    bundle = json.loads(RSI_FIXTURE_PATH.read_text(encoding="utf-8"))
    genesis_raw = GENESIS_REGISTRY_PATH.read_text(encoding="utf-8")
    epoch2_raw = EPOCH2_REGISTRY_PATH.read_text(encoding="utf-8")

    client = CognitionBridgeClient(
        CognitionBridgeConfig(runtime_id="test-l4", allow_deterministic_fallback=True),
        registry=genesis_raw,
    )
    assert client.active_registry.epoch == 1

    gate_res = client.verify_and_gate(
        checkpoint_digest="00" * 32,
        profile=MetacognitiveProfile(),
        constraint_outcomes={"invariante_i07": VerificationOutcome.PASS},
        evidence_bundle=bundle,
    )
    assert gate_res.allowed is True
    assert gate_res.accumulator_hash == bundle["final_accumulator_hash"]

    # Rotação monotônica para época 2 revoga chave de telemetria da época 1
    client.activate_registry(epoch2_raw)
    assert client.active_registry.epoch == 2

    with pytest.raises(GovernanceLeaseError, match=r"untrusted_nostr_pubkey"):
        client.verify_and_gate(
            checkpoint_digest="00" * 32,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"invariante_i07": VerificationOutcome.PASS},
            evidence_bundle=bundle,
        )

    # Tentativa de rollback para época 1 falha fechada
    with pytest.raises(GovernanceLeaseError):
        client.activate_registry(genesis_raw)

    # Registro adulterado falha fechada
    tampered = json.loads(genesis_raw)
    tampered["human_signatures"] = []
    with pytest.raises(GovernanceLeaseError):
        verify_governance_registry(tampered)
