"""Bateria M3/M5 do copiloto AGI-N1 em Anvil real com verificador isolado.

Valida:
1. Consumo determinístico do ABI JSON `AgiN1ActionGate.json` (`agi-n1-abi-v1`) sem cópias `.sol`.
2. Fluxo M3 ponta a ponta em JSON-RPC Anvil real até registro de `HumanDecision`.
3. Bloqueio fail-closed para rejeições (`SAFETY_VETO`, `REJECTED_INDETERMINATE`, política,
   evidência e assinatura inválida), garantindo que nenhuma proposta rejeitada chegue ao atendente.
4. Conformidade LGPD / Decreto 13.135/2026 (bloqueio de PII em texto claro e aliases mutáveis).
5. Auditoria independente via `scripts/verify_proposal_receipt.py` com
   `assert 'agi_core.copilot' not in sys.modules`.
6. Coleta e validação das métricas M5 (p50/p95/p99 <= 100ms, 0% < rejeição < 50%,
   `acceptance_rate` > 0.5).
7. Guarda estrutural impedindo que M3/M5 importem ou definam `LocalAnvilActionGateNode`.
"""

from __future__ import annotations

import ast
import http.server
import json
import math
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from agi_core.abi_client import AgiN1ABIRegistry
from agi_core.copilot.mock_backend import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    MockCopilotBackend,
)
from agi_core.copilot.propose import (
    ActionGateCopilotClient,
    private_key_to_address,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_SAFETY_VETO,
    ZERO_BYTES32,
    HumanDecision,
    N1Proposal,
    OnChainReceipt,
    keccak256_hex,
)
from agi_core.receipt_kernel import AGI_N1_RECEIPT_SEALED_TOPIC0

from tests.helpers.real_anvil import (
    ANVIL_ACCOUNT0_PRIVATE_KEY,
    RealAnvilEnvironment,
    start_real_anvil_environment,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER_SCRIPT = REPO_ROOT / "scripts" / "verify_proposal_receipt.py"


@pytest.fixture(scope="module")
def real_anvil_env() -> RealAnvilEnvironment:
    """Inicializa Anvil real com bytecode canônico de `rafael-arkhe/arkhe-chain`."""
    with start_real_anvil_environment() as env:
        yield env


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    rank = max(0, min(len(sorted_values) - 1, math.ceil((pct / 100.0) * len(sorted_values)) - 1))
    return sorted_values[rank]


def test_abi_integrity_and_no_solidity_duplication() -> None:
    """Confirma ABI JSON `AgiN1GateFacade.json`, evento `AgiN1ReceiptSealed` e ausência de cópias `.sol`."""
    registry = AgiN1ABIRegistry()
    hashes = registry.verify_stage_contracts()
    assert set(hashes.keys()) == {
        "AgiN1GateFacade",
        "ModelRegistry",
        "N1EpisodeAnchor",
        "SafetyPlane",
    }

    facade_abi_path = (
        REPO_ROOT
        / "packages"
        / "agievm-client"
        / "src"
        / "agievm_client"
        / "abi"
        / "AgiN1GateFacade.json"
    )
    assert facade_abi_path.is_file(), f"ABI canônico ausente: {facade_abi_path}"
    facade_payload = json.loads(facade_abi_path.read_text(encoding="utf-8"))
    assert facade_payload["contract"] == "AgiN1GateFacade"
    facade_abi = registry.get("AgiN1GateFacade")
    assert "computeSigningDigest" in facade_abi.function_names
    assert "evaluateProposal" in facade_abi.function_names
    assert "evaluateProposalWithCompliance" in facade_abi.function_names
    assert "AgiN1ReceiptSealed" in facade_abi.event_names

    sealed_events = [
        item
        for item in facade_abi.abi
        if item.get("type") == "event" and item.get("name") == "AgiN1ReceiptSealed"
    ]
    assert len(sealed_events) == 1
    sealed_sig = (
        "AgiN1ReceiptSealed("
        + ",".join(str(inp["type"]) for inp in sealed_events[0]["inputs"])
        + ")"
    )
    assert keccak256_hex(sealed_sig.encode("utf-8")) == AGI_N1_RECEIPT_SEALED_TOPIC0

    for legacy_stale_abi in (
        REPO_ROOT / "packages" / "agi-core" / "agi_core" / "abi" / "AgiN1ActionGate.abi.json",
        REPO_ROOT
        / "packages"
        / "agi-core"
        / "src"
        / "agi_core"
        / "abi"
        / "AgiN1ActionGate.abi.json",
        REPO_ROOT
        / "packages"
        / "agi-core"
        / "src"
        / "agi_core"
        / "abi"
        / "AgiN1SafetyPlane.abi.json",
        REPO_ROOT
        / "packages"
        / "agi-core"
        / "src"
        / "agi_core"
        / "abi"
        / "AgiN1Stage3SafetyPlane.abi.json",
        REPO_ROOT
        / "packages"
        / "agi-core"
        / "src"
        / "agi_core"
        / "abi"
        / "ModelVersionRegistry.abi.json",
    ):
        assert not legacy_stale_abi.exists(), (
            f"ABI legado deve permanecer removido: {legacy_stale_abi}"
        )

    forbidden_sol = [
        p
        for p in REPO_ROOT.rglob("*.sol")
        if p.name
        in {"ActionGate.sol", "SafetyPlane.sol", "AgiN1ActionGate.sol", "AgiN1SafetyPlane.sol"}
        and "archive" not in p.parts
    ]
    assert forbidden_sol == [], f"Cópias proibidas de Solidity encontradas: {forbidden_sol}"


def test_isolated_verifier_cli_golden_vectors_and_rpc_isolation(tmp_path: Path) -> None:
    """Valida `scripts/verify_proposal_receipt.py` com golden vectors de 19 campos, RPC `AgiN1ReceiptSealed` e isolamento."""
    vectors = json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "agi_n1_gate_facade_golden_vectors.json").read_text(
            encoding="utf-8"
        )
    )
    vec = vectors["receipt_vectors"][0]
    mmr_vec = vectors["mmr_vectors"][2]
    hd_vec = vectors["human_decision_vectors"][0]
    tx_hash = keccak256_hex(b"golden:tx:approved:001")

    event_log = dict(vec["event_log"])
    event_log["transactionHash"] = tx_hash

    class _RpcHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req.get("method")
            params = req.get("params") or []
            result: Any = None
            if method == "eth_getTransactionReceipt":
                if params and str(params[0]).lower() == tx_hash:
                    result = {"status": "0x1", "transactionHash": tx_hash}
            elif method == "eth_getLogs":
                flt = params[0] if params else {}
                topics = flt.get("topics") or []
                if topics == event_log["topics"]:
                    result = [event_log]
                else:
                    result = []
            body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": result}).encode(
                "utf-8"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RpcHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    rpc_url = f"http://127.0.0.1:{port}"

    try:
        valid_receipt = dict(vec["fields"])
        valid_receipt.update(
            {
                "approved": True,
                "signature_valid": True,
                "receipt_hash": vec["expected_receipt_hash"],
                "tx_hash": tx_hash,
                "block_number": 42,
                "mmr_leaves": mmr_vec["leaves"],
                "mmr_root": mmr_vec["expected_mmr_root"],
                "human_decision": {
                    **hd_vec["input"],
                    "signature": hd_vec["valid_signature"],
                },
            }
        )
        receipt_file = tmp_path / "golden_valid_receipt.json"
        receipt_file.write_text(
            json.dumps(valid_receipt, indent=2, sort_keys=True), encoding="utf-8"
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(receipt_file),
                "--rpc-url",
                rpc_url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        assert "agi_core.copilot_loaded=False" in proc.stdout

        # Vetores de adulteração fail-closed.
        tampered_cases = [
            ("forged_hash", {"receipt_hash": "0x" + "11" * 32}),
            ("tampered_risk", {"risk_score": valid_receipt["risk_score"] + 1}),
            ("tampered_mmr", {"mmr_root": "0x" + "22" * 32}),
            (
                "malleable_sig",
                {
                    "human_decision": {
                        **hd_vec["input"],
                        "signature": hd_vec["malleable_high_s_signature"],
                    }
                },
            ),
            ("missing_sig_valid", {"signature_valid": False}),
        ]
        for label, patch in tampered_cases:
            bad = dict(valid_receipt)
            bad.update(patch)
            bad_file = tmp_path / f"golden_bad_{label}.json"
            bad_file.write_text(json.dumps(bad, indent=2, sort_keys=True), encoding="utf-8")
            bad_proc = subprocess.run(
                [
                    sys.executable,
                    str(VERIFIER_SCRIPT),
                    "--receipt",
                    str(bad_file),
                    "--rpc-url",
                    rpc_url,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert bad_proc.returncode != 0, f"Verificador deveria falhar para {label}"

        # Confirma AssertionError quando agi_core.copilot ou arkhe_runtime está em sys.modules.
        isolation_probe = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import importlib.util, agi_core.copilot; "
                    f"spec = importlib.util.spec_from_file_location('v', {str(VERIFIER_SCRIPT)!r}); "
                    "mod = importlib.util.module_from_spec(spec); "
                    "spec.loader.exec_module(mod)"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert isolation_probe.returncode != 0
        assert "AssertionError" in isolation_probe.stderr

        arkhe_runtime_probe = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import importlib.util, sys, types; "
                    "sys.modules['arkhe_runtime'] = types.ModuleType('arkhe_runtime'); "
                    f"spec = importlib.util.spec_from_file_location('v', {str(VERIFIER_SCRIPT)!r}); "
                    "mod = importlib.util.module_from_spec(spec); "
                    "spec.loader.exec_module(mod)"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert arkhe_runtime_probe.returncode != 0
        assert "AssertionError" in arkhe_runtime_probe.stderr
    finally:
        server.shutdown()
        server.server_close()


def test_m3_and_m5_do_not_import_local_anvil_double() -> None:
    """Guarda estrutural: nenhum teste M3/M5 ou seam pode importar/definir `LocalAnvilActionGateNode`."""
    guarded_files = [
        REPO_ROOT / "tests" / "test_copilot_path.py",
        REPO_ROOT / "tests" / "test_action_gate_seam.py",
    ]
    for path in guarded_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                assert node.name != "LocalAnvilActionGateNode", (
                    f"{path.name} não pode definir LocalAnvilActionGateNode"
                )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    assert "anvil_double" not in alias.name, (
                        f"{path.name} não pode importar {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                assert "anvil_double" not in module and "tests.unit.fakes" not in module, (
                    f"{path.name} não pode importar do dublê unitário ({module})"
                )
                for alias in node.names:
                    assert alias.name != "LocalAnvilActionGateNode", (
                        f"{path.name} não pode importar LocalAnvilActionGateNode"
                    )

    # Confirma que todos os testes M3/M5 possuem o marcador @pytest.mark.anvil_integration.
    copilot_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    required_anvil_tests = {
        "test_m3_approved_proposal_reaches_attendant_and_records_human_decision",
        "test_rejected_and_indeterminate_proposals_never_reach_attendant",
        "test_isolated_verifier_validates_and_rejects_tampering",
        "test_m5_metrics_latency_rejection_and_acceptance_rate",
    }
    found_marked: set[str] = set()
    for node in copilot_tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in required_anvil_tests:
            has_marker = any(
                isinstance(dec, ast.Attribute) and dec.attr == "anvil_integration"
                for dec in node.decorator_list
            )
            assert has_marker, f"{node.name} deve estar marcado com @pytest.mark.anvil_integration"
            found_marked.add(node.name)
    assert found_marked == required_anvil_tests


@pytest.mark.anvil_integration
def test_m3_approved_proposal_reaches_attendant_and_records_human_decision(
    real_anvil_env: RealAnvilEnvironment,
) -> None:
    """Fluxo M3 aprovado em Anvil real: proposta assinada passa em G1->G4 e chega ao atendente N1."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=101)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    proposal = backend.generate_proposal("approved")
    delivered: list[str] = []

    def attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        delivered.append(prop.proposal_id)
        return HumanDecision(
            decision_id=f"hd-{prop.proposal_id}",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-n1-007",
            accepted=True,
            rationale_code="APPROVED_BY_OPERATOR",
        )

    outcome = client.propose_and_deliver(proposal, attendant_callback=attendant)

    assert outcome.receipt.approved is True
    assert outcome.receipt.decision_code == REASON_APPROVED
    assert outcome.receipt.decision_label == "APPROVED"
    assert outcome.receipt.model_version == DEFAULT_MODEL_VERSION
    assert outcome.receipt.pii_commitment != ZERO_BYTES32
    assert outcome.receipt.regulatory_trail_hash != ZERO_BYTES32
    assert outcome.receipt.pinned_model_id != ZERO_BYTES32
    assert outcome.forwarded_to_attendant is True
    assert delivered == [proposal.proposal_id]
    assert outcome.human_decision is not None
    assert outcome.human_decision.accepted is True
    assert outcome.human_decision.receipt_hash == outcome.receipt.receipt_hash


@pytest.mark.anvil_integration
def test_rejected_and_indeterminate_proposals_never_reach_attendant(
    real_anvil_env: RealAnvilEnvironment,
) -> None:
    """Nenhuma proposta rejeitada, `SAFETY_VETO` ou `REJECTED_INDETERMINATE` chega ao atendente."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=202)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    indeterminate_client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.indeterminate_gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    attendant_calls = 0

    def attendant_should_not_be_called(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        nonlocal attendant_calls
        attendant_calls += 1
        raise AssertionError(
            f"Atendente não deveria receber proposta bloqueada: {prop.proposal_id}"
        )

    cases = [
        ("rejected_safety_veto", REASON_REJECTED_SAFETY_VETO, None, client),
        ("indeterminate", REASON_REJECTED_INDETERMINATE, None, indeterminate_client),
        ("rejected_policy", REASON_REJECTED_POLICY_VIOLATION, None, client),
        ("rejected_evidence", REASON_REJECTED_INSUFFICIENT_EVIDENCE, None, client),
        ("rejected_invalid_signature", REASON_REJECTED_INVALID_SIGNATURE, b"\x00" * 65, client),
    ]

    for scenario, expected_code, bad_sig, target_client in cases:
        proposal = backend.generate_proposal(scenario)  # type: ignore[arg-type]
        outcome = target_client.propose_and_deliver(
            proposal,
            attendant_callback=attendant_should_not_be_called,
            override_signature=bad_sig,
        )
        assert outcome.receipt.approved is False
        assert outcome.receipt.decision_code == expected_code
        assert outcome.forwarded_to_attendant is False
        assert outcome.human_decision is None
        if scenario == "rejected_safety_veto":
            assert outcome.receipt.safety_plane_decision.approved is False
            assert outcome.receipt.safety_plane_decision.veto_hash != ZERO_BYTES32

    assert attendant_calls == 0


def test_lgpd_decreto_13135_blocks_plaintext_pii_and_mutable_aliases() -> None:
    """Bloqueia dados pessoais em texto claro no payload e aliases mutáveis de modelo."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    ctx_hash = keccak256_hex(b"ctx:lgpd")
    ev = keccak256_hex(b"ev:lgpd")

    with pytest.raises(ValueError, match="LGPD"):
        N1Proposal(
            proposal_id="prop-pii",
            ticket_ref="TKT-PII-01",
            model_name=DEFAULT_MODEL_NAME,
            model_version=DEFAULT_MODEL_VERSION,
            context_hash=ctx_hash,
            payload=b'{"note":"cliente cpf 123.456.789-00"}',
            action_type="reset_session_token",
            is_write_action=True,
            risk_score=1_000,
            evidence_refs=(ev,),
            evidence_coverage=9_000,
            pii_exposed=False,
            pubkey=signer_addr,
        )

    with pytest.raises(ValueError, match="alias"):
        N1Proposal(
            proposal_id="prop-alias",
            ticket_ref="TKT-ALIAS-01",
            model_name=DEFAULT_MODEL_NAME,
            model_version="latest",
            context_hash=ctx_hash,
            payload=b'{"summary_code":"OK"}',
            action_type="reset_session_token",
            is_write_action=True,
            risk_score=1_000,
            evidence_refs=(ev,),
            evidence_coverage=9_000,
            pii_exposed=False,
            pubkey=signer_addr,
        )


@pytest.mark.anvil_integration
def test_isolated_verifier_validates_and_rejects_tampering(
    real_anvil_env: RealAnvilEnvironment, tmp_path: Path
) -> None:
    """Executa `scripts/verify_proposal_receipt.py` em processo isolado sobre recibos reais de Anvil."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=303)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    approved_outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
    veto_outcome = client.propose_and_deliver(backend.generate_proposal("rejected_safety_veto"))

    for name, receipt in (("approved", approved_outcome.receipt), ("veto", veto_outcome.receipt)):
        receipt_file = tmp_path / f"receipt_{name}.json"
        receipt_file.write_text(
            json.dumps(receipt.to_dict(), indent=2, sort_keys=True), encoding="utf-8"
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(receipt_file),
                "--rpc-url",
                real_anvil_env.rpc_url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, (
            f"Verificador falhou para recibo válido ({name}): {proc.stderr}"
        )
        assert "agi_core.copilot_loaded=False" in proc.stdout

    # Testa adulterações: cada recibo adulterado deve falhar com código != 0.
    tampered_cases = [
        ("bad_hash", {"receipt_hash": "0x" + ("11" * 32)}),
        ("bad_risk", {"risk_score": approved_outcome.receipt.risk_score + 1}),
        ("bad_decision", {"approved": False}),
        ("bad_tx", {"tx_hash": "0x" + ("22" * 32)}),
        ("bad_pii_commitment", {"pii_commitment": "0x" + ("33" * 32)}),
        ("bad_pinned_model_id", {"pinned_model_id": "0x" + ("44" * 32)}),
    ]
    for label, patch in tampered_cases:
        tampered = approved_outcome.receipt.to_dict()
        tampered.update(patch)
        tampered_file = tmp_path / f"tampered_{label}.json"
        tampered_file.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(tampered_file),
                "--rpc-url",
                real_anvil_env.rpc_url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, f"Verificador deveria falhar para recibo adulterado ({label})"

    # Confirma que carregar `agi_core.copilot` antes do verificador dispara AssertionError.
    isolation_probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import importlib.util, agi_core.copilot; "
                f"spec = importlib.util.spec_from_file_location('v', {str(VERIFIER_SCRIPT)!r}); "
                "mod = importlib.util.module_from_spec(spec); "
                "spec.loader.exec_module(mod)"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert isolation_probe.returncode != 0
    assert "AssertionError" in isolation_probe.stderr


@pytest.mark.anvil_integration
def test_m5_metrics_latency_rejection_and_acceptance_rate(
    real_anvil_env: RealAnvilEnvironment, tmp_path: Path
) -> None:
    """Coleta métricas M5 em Anvil real: p50/p95/p99 <= 100ms, 0% < rejeição < 50% e acceptance_rate > 0.5."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=505)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    indeterminate_client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.indeterminate_gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    workload = backend.generate_m5_workload(count=24)
    outcomes = []
    approved_seen = 0

    def attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        nonlocal approved_seen
        approved_seen += 1
        # Aceitação humana determinística (~87.5% das propostas aprovadas on-chain).
        accepted = (approved_seen % 8) != 0
        return HumanDecision(
            decision_id=f"hd-m5-{approved_seen:03d}",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-n1-m5",
            accepted=accepted,
            rationale_code="ACCEPTED_N1" if accepted else "OPERATOR_OVERRIDE_DECLINE",
        )

    for proposal in workload:
        target_client = indeterminate_client if proposal.scenario == "indeterminate" else client
        outcome = target_client.propose_and_deliver(proposal, attendant_callback=attendant)
        outcomes.append(outcome)

    total = len(outcomes)
    rejected = [o for o in outcomes if not o.receipt.approved]
    approved = [o for o in outcomes if o.receipt.approved]

    # Garantia fail-closed: zero propostas rejeitadas chegaram ao atendente ou geraram HumanDecision.
    assert all(not o.forwarded_to_attendant and o.human_decision is None for o in rejected)
    assert all(o.forwarded_to_attendant and o.human_decision is not None for o in approved)

    latencies = sorted(o.latency_ms for o in outcomes)
    p50_ms = _percentile(latencies, 50.0)
    p95_ms = _percentile(latencies, 95.0)
    p99_ms = _percentile(latencies, 99.0)
    rejection_rate = len(rejected) / total
    accepted_count = sum(1 for o in approved if o.human_decision and o.human_decision.accepted)
    acceptance_rate = accepted_count / len(approved)

    report = {
        "total_proposals": total,
        "approved_on_chain": len(approved),
        "rejected_on_chain": len(rejected),
        "p50_ms": round(p50_ms, 3),
        "p95_ms": round(p95_ms, 3),
        "p99_ms": round(p99_ms, 3),
        "rejection_rate": round(rejection_rate, 4),
        "acceptance_rate": round(acceptance_rate, 4),
    }

    assert p50_ms <= 100.0, f"p50 acima do limite M5: {report}"
    assert p95_ms <= 100.0, f"p95 acima do limite M5: {report}"
    assert p99_ms <= 100.0, f"p99 acima do limite M5: {report}"
    assert 0.0 < rejection_rate < 0.50, f"taxa de rejeição fora de (0%, 50%): {report}"
    assert acceptance_rate > 0.50, f"acceptance_rate <= 0.5: {report}"

    # Valida um recibo aprovado do lote M5 com o verificador isolado contra Anvil real.
    sample_receipt = tmp_path / "m5_sample_receipt.json"
    sample_receipt.write_text(
        json.dumps(approved[0].receipt.to_dict(), indent=2, sort_keys=True), encoding="utf-8"
    )
    verify_proc = subprocess.run(
        [
            sys.executable,
            str(VERIFIER_SCRIPT),
            "--receipt",
            str(sample_receipt),
            "--rpc-url",
            real_anvil_env.rpc_url,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_proc.returncode == 0, verify_proc.stderr
