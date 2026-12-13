"""Testes ponta-a-ponta do fluxo M3, isolamento do verificador externo e métricas M5 (AGI-N1 Stage 0).

Consome o subpacote `arkhe_runtime.agi_n1_copilot` instalado via referência versionada de
`rafael-arkhe/arkhe-chain` e executa o auditor independente `scripts/verify_proposal_receipt.py`
em processo isolado (sem acesso a `arkhe_runtime` nem `agi_core.copilot`).
"""

from __future__ import annotations

import json
import math
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from arkhe_runtime.agi_n1_copilot.mock_backend import (
    ANVIL_DEFAULT_ADDR,
    ANVIL_DEFAULT_PK,
    DEFAULT_ACTION_SAFETY_BLOCKED,
    DEFAULT_ACTION_WRITE_DENIED,
    DEFAULT_CONSENT_SCOPE,
    MockAgiN1Backend,
    MockAnvilRpcServer,
)
from arkhe_runtime.agi_n1_copilot.propose import AgiN1CopilotClient
from arkhe_runtime.agi_n1_copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_SAFETY_VETO,
    GateDecisionRecord,
    HumanDecision,
    PiiExposureError,
)
from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFY_SCRIPT = REPO_ROOT / "scripts" / "verify_proposal_receipt.py"


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        raise ValueError("lista vazia para cálculo de percentil")
    rank = max(
        0,
        min(len(sorted_values) - 1, math.ceil((pct / 100.0) * len(sorted_values)) - 1),
    )
    return sorted_values[rank]


def _run_external_verifier(
    receipt_path: Path, rpc_url: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(VERIFY_SCRIPT),
            "--receipt",
            str(receipt_path),
            "--rpc-url",
            rpc_url,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def _find_binary(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    candidate = Path.home() / ".local" / "bin" / name
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_rpc(rpc_url: str, timeout_secs: float = 10.0) -> None:
    deadline = time.time() + timeout_secs
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}
    ).encode("utf-8")
    while time.time() < deadline:
        try:
            req = urllib.request.Request(
                rpc_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"Anvil RPC não respondeu em {rpc_url}")


def test_m3_approved_proposal_reaches_human_decision_and_passes_external_verifier(
    tmp_path: Path,
) -> None:
    backend = MockAgiN1Backend()
    with MockAnvilRpcServer() as server:
        client = AgiN1CopilotClient(
            rpc_url=server.rpc_url,
            gate_address=server.simulator.gate_address,
            private_key=ANVIL_DEFAULT_PK,
            sender_address=ANVIL_DEFAULT_ADDR,
        )
        human_calls = 0

        def _human_handler(gd: GateDecisionRecord) -> HumanDecision:
            nonlocal human_calls
            human_calls += 1
            return HumanDecision.from_gate_decision(
                gd, decision="ACCEPT", attendant_id="atendente-n1-m3"
            )

        proposal = backend.build_proposal(
            ticket_id="TKT-M3-OK-001",
            pii_exposed=True,
            consent_scope=DEFAULT_CONSENT_SCOPE,
        )
        result, human_decision = client.propose_and_route(
            proposal, human_decision_handler=_human_handler
        )

        assert result.approved is True
        assert result.gate_decision.reason_code == REASON_APPROVED
        assert human_calls == 1
        assert human_decision is not None
        assert human_decision.receipt_hash == result.receipt.receipt_hash

        receipt_path = client.write_receipt_json(
            result, tmp_path / "approved_receipt.json"
        )
        proc = _run_external_verifier(receipt_path, server.rpc_url)
        assert proc.returncode == 0, f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
        verdict = json.loads(proc.stdout)
        assert verdict["ok"] is True
        assert verdict["approved"] is True
        assert verdict["receipt_hash"] == result.receipt.receipt_hash
        assert verdict["rederived_receipt_hash"] == result.receipt.receipt_hash
        assert verdict["model_version"] == "1.0.0"


def test_m3_rejected_proposals_blocked_before_human_decision_and_receipts_verified(
    tmp_path: Path,
) -> None:
    backend = MockAgiN1Backend()
    cases = [
        (
            "g1_invalid_sig",
            backend.build_proposal(ticket_id="TKT-M3-G1"),
            bytes([0x22] * 65),
            REASON_REJECTED_INVALID_SIGNATURE,
        ),
        (
            "g2_safety_blocked_action",
            backend.build_proposal(
                ticket_id="TKT-M3-G2-ACT", action_type=DEFAULT_ACTION_SAFETY_BLOCKED
            ),
            None,
            REASON_REJECTED_SAFETY_VETO,
        ),
        (
            "g2_pii_without_consent",
            backend.build_proposal(
                ticket_id="TKT-M3-G2-PII",
                pii_exposed=True,
                consent_scope=ZERO_BYTES32_HEX,
            ),
            None,
            REASON_REJECTED_SAFETY_VETO,
        ),
        (
            "g3_policy_risk",
            backend.build_proposal(ticket_id="TKT-M3-G3-RISK", risk_score=6200),
            None,
            REASON_REJECTED_POLICY_VIOLATION,
        ),
        (
            "g3_disallowed_write",
            backend.build_proposal(
                ticket_id="TKT-M3-G3-WRITE",
                action_type=DEFAULT_ACTION_WRITE_DENIED,
                is_write_action=True,
            ),
            None,
            REASON_REJECTED_POLICY_VIOLATION,
        ),
        (
            "g4_empty_evidence",
            backend.build_proposal(ticket_id="TKT-M3-G4", evidence_ids=()),
            None,
            REASON_REJECTED_INSUFFICIENT_EVIDENCE,
        ),
    ]

    with MockAnvilRpcServer() as server:
        client = AgiN1CopilotClient(
            rpc_url=server.rpc_url,
            gate_address=server.simulator.gate_address,
            private_key=ANVIL_DEFAULT_PK,
            sender_address=ANVIL_DEFAULT_ADDR,
        )

        for label, proposal, sig_override, expected_reason in cases:
            human_calls = 0

            def _must_not_run(gd: GateDecisionRecord) -> HumanDecision:
                nonlocal human_calls
                human_calls += 1
                return HumanDecision.from_gate_decision(
                    gd, decision="ACCEPT", attendant_id="atendente-n1-m3"
                )

            result, human_decision = client.propose_and_route(
                proposal,
                human_decision_handler=_must_not_run,
                signature_override=sig_override,
            )
            assert result.approved is False, label
            assert result.gate_decision.reason_code == expected_reason, label
            assert human_decision is None, label
            assert human_calls == 0, f"HumanDecision não pode ser acionado em {label}"

            receipt_path = client.write_receipt_json(result, tmp_path / f"{label}.json")
            proc = _run_external_verifier(receipt_path, server.rpc_url)
            assert proc.returncode == 0, (
                f"{label}: STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
            )
            verdict = json.loads(proc.stdout)
            assert verdict["ok"] is True
            assert verdict["approved"] is False
            assert verdict["decision_code"] == expected_reason


def test_m3_lgpd_blocks_cleartext_pii() -> None:
    backend = MockAgiN1Backend()
    with pytest.raises(PiiExposureError):
        backend.build_proposal(
            ticket_id="TKT-LGPD-01",
            summary_code="Titular 111.222.333-44 solicitou segunda via",
        )


def test_verifier_fails_when_copilot_module_present_in_sys_modules() -> None:
    """Comprova que `verify_proposal_receipt.py` falha se `arkhe_runtime` ou `agi_core.copilot` estiver em `sys.modules`."""
    script_dir = str(VERIFY_SCRIPT.parent)

    # Caso 1: arkhe_runtime carregado em sys.modules
    code_arkhe = (
        f"import sys; sys.path.insert(0, {script_dir!r}); "
        "import arkhe_runtime; "
        "import verify_proposal_receipt as v; "
        "raise SystemExit(v.main(['--receipt', 'nao-usado.json', '--rpc-url', 'http://127.0.0.1:1']))"
    )
    proc_arkhe = subprocess.run(
        [sys.executable, "-c", code_arkhe], capture_output=True, text=True, check=False
    )
    assert proc_arkhe.returncode == 2
    assert "arkhe_runtime" in proc_arkhe.stderr

    # Caso 2: agi_core.copilot presente em sys.modules
    code_agi_core = (
        f"import sys, types; sys.path.insert(0, {script_dir!r}); "
        "sys.modules['agi_core.copilot'] = types.ModuleType('agi_core.copilot'); "
        "import verify_proposal_receipt as v; "
        "raise SystemExit(v.main(['--receipt', 'nao-usado.json', '--rpc-url', 'http://127.0.0.1:1']))"
    )
    proc_agi_core = subprocess.run(
        [sys.executable, "-c", code_agi_core],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_agi_core.returncode == 2
    assert "agi_core.copilot" in proc_agi_core.stderr


def test_verifier_detects_tampered_receipt_hash_and_fields(tmp_path: Path) -> None:
    backend = MockAgiN1Backend()
    with MockAnvilRpcServer() as server:
        client = AgiN1CopilotClient(
            rpc_url=server.rpc_url,
            gate_address=server.simulator.gate_address,
            private_key=ANVIL_DEFAULT_PK,
            sender_address=ANVIL_DEFAULT_ADDR,
        )
        result = client.submit_proposal(
            backend.build_proposal(ticket_id="TKT-TAMPER-001")
        )
        receipt_path = client.write_receipt_json(result, tmp_path / "tampered.json")

        tampered = json.loads(receipt_path.read_text(encoding="utf-8"))
        tampered["risk_score"] = int(tampered["risk_score"]) + 1
        receipt_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")

        proc = _run_external_verifier(receipt_path, server.rpc_url)
        assert proc.returncode == 1
        verdict = json.loads(proc.stdout)
        assert verdict["ok"] is False
        assert verdict["errors"]


def test_m5_latency_rejection_and_acceptance_thresholds(tmp_path: Path) -> None:
    """Valida os limiares M5: p50/p95/p99 <= 100ms, rejeição entre 0% e 50% e acceptance_rate > 0.5."""
    backend = MockAgiN1Backend()
    workload = backend.build_m5_workload(total=30, rejected_count=9)

    latencies_ms: list[float] = []
    approved_count = 0
    rejected_count = 0
    human_decisions_count = 0

    with MockAnvilRpcServer() as server:
        client = AgiN1CopilotClient(
            rpc_url=server.rpc_url,
            gate_address=server.simulator.gate_address,
            private_key=ANVIL_DEFAULT_PK,
            sender_address=ANVIL_DEFAULT_ADDR,
        )

        for idx, scenario in enumerate(workload):
            sig_override = bytes([0x33] * 65) if scenario.tamper_signature else None

            def _accept(
                gd: GateDecisionRecord, attendant_slot: int = idx % 4
            ) -> HumanDecision:
                nonlocal human_decisions_count
                human_decisions_count += 1
                return HumanDecision.from_gate_decision(
                    gd, decision="ACCEPT", attendant_id=f"atendente-m5-{attendant_slot}"
                )

            result, human = client.propose_and_route(
                scenario.proposal,
                human_decision_handler=_accept,
                signature_override=sig_override,
            )
            latencies_ms.append(result.latency_ms)
            assert result.approved is scenario.expected_approved, scenario.name
            assert result.gate_decision.reason_code == scenario.expected_reason_code, (
                scenario.name
            )

            if result.approved:
                approved_count += 1
                assert human is not None
            else:
                rejected_count += 1
                assert human is None

            # Verifica amostra de recibos no auditor externo isolado
            if idx in (0, len(workload) - 1):
                receipt_file = client.write_receipt_json(
                    result, tmp_path / f"m5_{idx}.json"
                )
                proc = _run_external_verifier(receipt_file, server.rpc_url)
                assert proc.returncode == 0, (
                    f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
                )

    sorted_latencies = sorted(latencies_ms)
    p50 = _percentile(sorted_latencies, 50)
    p95 = _percentile(sorted_latencies, 95)
    p99 = _percentile(sorted_latencies, 99)
    total = approved_count + rejected_count
    rejection_rate = rejected_count / total
    acceptance_rate = approved_count / total

    assert human_decisions_count == approved_count
    assert p50 <= 100.0, f"p50 acima de 100ms: {p50:.2f}ms"
    assert p95 <= 100.0, f"p95 acima de 100ms: {p95:.2f}ms"
    assert p99 <= 100.0, f"p99 acima de 100ms: {p99:.2f}ms"
    assert 0.0 < rejection_rate <= 0.50, (
        f"rejection_rate fora de (0, 0.5]: {rejection_rate:.3f}"
    )
    assert acceptance_rate > 0.50, f"acceptance_rate <= 0.5: {acceptance_rate:.3f}"


def test_live_anvil_end_to_end_with_external_verifier(tmp_path: Path) -> None:
    """Teste ponta-a-ponta opcional contra Anvil real quando `../arkhe-chain/contracts/agi-n1` está presente."""
    anvil_bin = _find_binary("anvil")
    forge_bin = _find_binary("forge")
    agi_n1_dir = REPO_ROOT.parent / "arkhe-chain" / "contracts" / "agi-n1"
    if not anvil_bin or not forge_bin or not agi_n1_dir.is_dir():
        pytest.skip(
            "anvil/forge ou checkout irmão ../arkhe-chain/contracts/agi-n1 indisponível"
        )

    port = _free_port()
    rpc_url = f"http://127.0.0.1:{port}"
    anvil_proc = subprocess.Popen(
        [anvil_bin, "--port", str(port), "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_for_rpc(rpc_url)
        subprocess.run(
            [
                forge_bin,
                "script",
                "script/DeployLocal.s.sol:DeployLocal",
                "--rpc-url",
                rpc_url,
                "--broadcast",
            ],
            cwd=str(agi_n1_dir),
            capture_output=True,
            text=True,
            check=True,
        )
        broadcast_file = (
            agi_n1_dir / "broadcast" / "DeployLocal.s.sol" / "31337" / "run-latest.json"
        )
        broadcast_data = json.loads(broadcast_file.read_text(encoding="utf-8"))
        deployed = {
            tx["contractName"]: tx["contractAddress"]
            for tx in broadcast_data.get("transactions", [])
            if tx.get("transactionType") == "CREATE" and tx.get("contractName")
        }
        gate_addr = deployed["AgiN1ActionGate"]

        backend = MockAgiN1Backend()
        client = AgiN1CopilotClient(
            rpc_url=rpc_url,
            gate_address=gate_addr,
            private_key=ANVIL_DEFAULT_PK,
            sender_address=ANVIL_DEFAULT_ADDR,
        )

        # 1. Aprovada no Anvil real + auditoria independente
        res_ok, human_ok = client.propose_and_route(
            backend.build_proposal(ticket_id="TKT-LIVE-ANVIL-OK"),
            human_decision_handler=lambda gd: HumanDecision.from_gate_decision(
                gd, decision="ACCEPT", attendant_id="atendente-live-1"
            ),
        )
        assert res_ok.approved is True
        assert human_ok is not None
        ok_receipt = client.write_receipt_json(res_ok, tmp_path / "live_ok.json")
        proc_ok = _run_external_verifier(ok_receipt, rpc_url)
        assert proc_ok.returncode == 0, (
            f"STDOUT={proc_ok.stdout}\nSTDERR={proc_ok.stderr}"
        )
        assert json.loads(proc_ok.stdout)["ok"] is True

        # 2. Vetada no Anvil real -> bloqueada antes de HumanDecision + auditoria independente
        called = False

        def _blocked_handler(gd: GateDecisionRecord) -> HumanDecision:
            nonlocal called
            called = True
            return HumanDecision.from_gate_decision(
                gd, decision="ACCEPT", attendant_id="atendente-live-1"
            )

        res_veto, human_veto = client.propose_and_route(
            backend.build_proposal(
                ticket_id="TKT-LIVE-ANVIL-VETO",
                action_type=DEFAULT_ACTION_SAFETY_BLOCKED,
            ),
            human_decision_handler=_blocked_handler,
        )
        assert res_veto.approved is False
        assert human_veto is None
        assert called is False
        veto_receipt = client.write_receipt_json(res_veto, tmp_path / "live_veto.json")
        proc_veto = _run_external_verifier(veto_receipt, rpc_url)
        assert proc_veto.returncode == 0, (
            f"STDOUT={proc_veto.stdout}\nSTDERR={proc_veto.stderr}"
        )
        verdict_veto = json.loads(proc_veto.stdout)
        assert verdict_veto["ok"] is True
        assert verdict_veto["approved"] is False
    finally:
        anvil_proc.terminate()
        try:
            anvil_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            anvil_proc.kill()
