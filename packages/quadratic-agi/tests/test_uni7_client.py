"""Testes do cliente somente-leitura Juno `uni-7` (`agent-registry` `codeId 69` e `task-ledger`/`escrow`)."""

from __future__ import annotations

import base64
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from quadratic_agi.uni7_client import (
    PINNED_AGENT_REGISTRY_CODE_ID,
    PINNED_JUNO_CHAIN_ID,
    TRUST_FIXED_POINT_SCALE,
    Uni7ClientConfig,
    Uni7QueryError,
    Uni7ReadOnlyClient,
    Uni7ScopeError,
    compute_effective_trust_fp,
)

AGENT_REGISTRY_ADDR = "juno1agentregistryuni7code690000000000000000"
ESCROW_ADDR = "juno1taskledgerescrowuni7000000000000000000"
BASE_TIME = 1_765_000_000


def _make_mock_transport(
    *,
    registry_code_id: int = PINNED_AGENT_REGISTRY_CODE_ID,
    agent_data: Mapping[str, Any] | None = None,
    escrow_data: Mapping[str, Any] | None = None,
):
    def _transport(url: str, _timeout: float) -> Mapping[str, Any]:
        if url.endswith(f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}"):
            return {"contract_info": {"code_id": str(registry_code_id)}}

        if f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}/smart/" in url:
            encoded = url.rsplit("/smart/", 1)[1]
            query = json.loads(base64.urlsafe_b64decode(encoded).decode("utf-8"))
            assert "get_agent" in query
            return {
                "data": agent_data
                or {
                    "agent_id": query["get_agent"]["agent_id"],
                    "active": True,
                    "revoked": False,
                    "trust_score": 900_000,
                    "last_updated_at": BASE_TIME,
                }
            }

        if f"/cosmwasm/wasm/v1/contract/{ESCROW_ADDR}/smart/" in url:
            encoded = url.rsplit("/smart/", 1)[1]
            query = json.loads(base64.urlsafe_b64decode(encoded).decode("utf-8"))
            assert "get_escrow_status" in query
            return {
                "data": escrow_data
                or {
                    "agent_id": query["get_escrow_status"]["agent_id"],
                    "proposal_id": query["get_escrow_status"]["proposal_id"],
                    "escrow_amount": 5_000,
                    "disputed": False,
                    "slashed": False,
                    "active": True,
                }
            }

        raise AssertionError(f"URL inesperada: {url}")

    return _transport


def test_pilot_scope_accepts_uni7_code69_and_rejects_juno1_or_unverified_code_id() -> None:
    cfg = Uni7ClientConfig(
        agent_registry_address=AGENT_REGISTRY_ADDR,
        task_ledger_escrow_address=ESCROW_ADDR,
    )
    assert cfg.chain_id == PINNED_JUNO_CHAIN_ID
    assert cfg.agent_registry_code_id == PINNED_AGENT_REGISTRY_CODE_ID

    with pytest.raises(Uni7ScopeError, match="juno-1"):
        Uni7ClientConfig(
            chain_id="juno-1",
            agent_registry_address=AGENT_REGISTRY_ADDR,
            task_ledger_escrow_address=ESCROW_ADDR,
        )

    with pytest.raises(Uni7ScopeError, match="uni-7"):
        Uni7ClientConfig(
            chain_id="uni-6",
            agent_registry_address=AGENT_REGISTRY_ADDR,
            task_ledger_escrow_address=ESCROW_ADDR,
        )

    with pytest.raises(Uni7ScopeError, match="codeId 69"):
        Uni7ClientConfig(
            agent_registry_code_id=70,
            agent_registry_address=AGENT_REGISTRY_ADDR,
            task_ledger_escrow_address=ESCROW_ADDR,
        )


def test_remote_contract_info_code_id_mismatch_fails_closed() -> None:
    cfg = Uni7ClientConfig(
        agent_registry_address=AGENT_REGISTRY_ADDR,
        task_ledger_escrow_address=ESCROW_ADDR,
    )
    client = Uni7ReadOnlyClient(cfg, transport=_make_mock_transport(registry_code_id=70))
    with pytest.raises(Uni7ScopeError, match="codeId 70"):
        client.read_agent_trust("agent-uni7-01")


def test_reads_agent_registry_and_task_escrow_with_decayed_telemetry() -> None:
    cfg = Uni7ClientConfig(
        agent_registry_address=AGENT_REGISTRY_ADDR,
        task_ledger_escrow_address=ESCROW_ADDR,
    )
    client = Uni7ReadOnlyClient(cfg, transport=_make_mock_transport())

    telemetry = client.read_agent_telemetry(
        "agent-uni7-01",
        "prop-001",
        lambda_per_day=50_000,
        now_secs=BASE_TIME + 10 * 86_400,
    )
    assert telemetry.agent.active is True
    assert telemetry.agent.revoked is False
    assert telemetry.agent.trust_score == 900_000
    assert telemetry.escrow.escrow_amount == 5_000
    assert telemetry.escrow.disputed is False
    assert telemetry.escrow.slashed is False
    # 900_000 * exp(-0.05 * 10) = 900_000 * exp(-0.5) ~= 545_877
    assert abs(telemetry.effective_trust_score - 545_877) <= 2


def test_malformed_agent_record_fails_closed() -> None:
    cfg = Uni7ClientConfig(
        agent_registry_address=AGENT_REGISTRY_ADDR,
        task_ledger_escrow_address=ESCROW_ADDR,
    )
    client = Uni7ReadOnlyClient(
        cfg,
        transport=_make_mock_transport(
            agent_data={
                "agent_id": "agent-uni7-01",
                "active": True,
                "revoked": False,
                "trust_score": TRUST_FIXED_POINT_SCALE + 1,
                "last_updated_at": BASE_TIME,
            }
        ),
    )
    with pytest.raises(Uni7QueryError, match="trust_score fora da escala"):
        client.read_agent_trust("agent-uni7-01")


def test_fixed_point_decay_parity_and_monotonicity() -> None:
    # Paridade com os vetores de referência em `ActionGateTrustDecay.t.sol`
    assert abs(compute_effective_trust_fp(1_000_000, 50_000, 10) - 606_530) <= 2
    assert abs(compute_effective_trust_fp(1_000_000, 100_000, 10) - 367_879) <= 2
    assert abs(compute_effective_trust_fp(1_000_000, 200_000, 10) - 135_335) <= 2

    prev = 1_000_000
    for day in range(0, 100):
        curr = compute_effective_trust_fp(1_000_000, 75_000, day)
        assert curr <= 1_000_000
        assert curr <= prev
        prev = curr


def test_governance_ipc_isolation_strips_juno_urls_and_credentials(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Falsificador de isolamento IPC: `bridge_worker` nunca recebe URLs Juno nem credenciais de rede."""
    from quadratic_agi.governance import CognitionBridgeClient, CognitionBridgeConfig

    monkeypatch.setenv("JUNO_RPC_URL", "https://rpc.uni.junonetwork.io")
    monkeypatch.setenv("JUNO_REST_URL", "https://api.uni.junonetwork.io")
    monkeypatch.setenv("JUNO_CHAIN_ID", "uni-7")
    monkeypatch.setenv("ARKHE_API_KEY", "secret-token-must-not-leak")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8888")

    pkg_dir = tmp_path / "arkhe_runtime"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "bridge_worker.py").write_text(
        "\n".join(
            [
                "import json, os, sys",
                "sys.stdin.read()",
                "payload = {",
                "    'anchor': 'NOMINAL_ACTIVE',",
                "    'action': 'MAINTAIN_STEADY_STATE',",
                "    'saturation': 0.1,",
                "    'goal': 'MAINTAIN_STABILITY',",
                "    'prediction_error': 0.01,",
                "    'horizon': 1,",
                "    'env_keys_seen': sorted(os.environ.keys()),",
                "}",
                "sys.stdout.write(json.dumps(payload))",
            ]
        ),
        encoding="utf-8",
    )

    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="ipc-isolation-uni7",
            python_bin=sys.executable,
            runtime_dir=str(pkg_dir.parent),
        )
    )
    decision = client.query_cognition({"cpu_usage": 15.0})

    seen = set(decision.env_keys_seen)
    assert "JUNO_RPC_URL" not in seen
    assert "JUNO_REST_URL" not in seen
    assert "JUNO_CHAIN_ID" not in seen
    assert "ARKHE_API_KEY" not in seen
    assert "HTTPS_PROXY" not in seen
    assert {"PYTHONPATH", "ARKHE_BRIDGE_CPU_LIMIT_SECS", "PYTHONNOUSERSITE"}.issubset(seen)

