"""Testes fail-closed da governança RSI em `quadratic_agi.governance`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from quadratic_agi.governance import (
    CognitionBridgeClient,
    GovernanceLeaseError,
    HAS_ARKHE_ANN_PY,
    MetacognitiveProfile,
    VerificationOutcome,
    verify_rsi_evidence,
)

FIXTURE_PATH = (
    Path(__file__).resolve().parents[3]
    / "arkhe-agi-p2p"
    / "tests"
    / "fixtures"
    / "rsi_step_delta_v3_3_sharp.json"
)


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


@pytest.mark.skipif(not HAS_ARKHE_ANN_PY, reason="extensão PyO3 arkhe_ann_py não compilada")
def test_verify_rsi_evidence_fails_closed_without_trusted_pubkeys():
    bundle = _load_fixture()
    trusted_pubkeys = [bundle["nostr_event"]["pubkey"]]

    with pytest.raises(GovernanceLeaseError, match="trusted_pubkeys"):
        verify_rsi_evidence(bundle)

    with pytest.raises(GovernanceLeaseError, match="trusted_pubkeys"):
        verify_rsi_evidence(bundle, trusted_pubkeys=[])

    with pytest.raises(GovernanceLeaseError, match="untrusted_nostr_pubkey"):
        verify_rsi_evidence(bundle, trusted_pubkeys=["11" * 32])

    result = verify_rsi_evidence(bundle, trusted_pubkeys=trusted_pubkeys)
    assert result["accumulator_hash"] == bundle["final_accumulator_hash"]
    assert result["winding_index"] == 6


@pytest.mark.skipif(not HAS_ARKHE_ANN_PY, reason="extensão PyO3 arkhe_ann_py não compilada")
def test_verify_and_gate_fails_closed_without_trusted_pubkeys():
    bundle = _load_fixture()
    trusted_pubkeys = [bundle["nostr_event"]["pubkey"]]
    client = CognitionBridgeClient()

    with pytest.raises(GovernanceLeaseError, match="trusted_pubkeys"):
        client.verify_and_gate(
            checkpoint_digest="00" * 32,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle=bundle,
        )

    res = client.verify_and_gate(
        checkpoint_digest="00" * 32,
        profile=MetacognitiveProfile(),
        constraint_outcomes={"safety": VerificationOutcome.PASS},
        evidence_bundle=bundle,
        trusted_pubkeys=trusted_pubkeys,
    )
    assert res.allowed is True
    assert res.accumulator_hash == bundle["final_accumulator_hash"]
