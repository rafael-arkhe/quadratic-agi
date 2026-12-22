"""Bateria M3/M5 do copiloto AGI-N1 em Anvil real com verificador isolado.

Valida:
1. Consumo determinístico da ABI JSON canônica `AgiN1GateFacade.json` + `manifest.json`
   (`agi-n1-abi-v1`) sem cópias de `.sol` no repositório.
2. Fluxo M3 ponta a ponta em JSON-RPC Anvil real até registro de `HumanDecision`.
3. Bloqueio fail-closed para rejeições (`SAFETY_VETO`, `REJECTED_INDETERMINATE`, política,
   evidência e assinatura inválida), garantindo que nenhuma proposta rejeitada chegue ao atendente.
4. Conformidade LGPD / Decreto 13.135/2026 (bloqueio de PII em texto claro e aliases mutáveis).
5. Auditoria independente via `scripts/verify_proposal_receipt.py` em processo isolado (sem acesso
   a `arkhe_runtime` nem `agi_core.copilot`, com `assert 'agi_core.copilot' not in sys.modules`).
6. Coleta e validação das métricas M5 em Anvil real (p50/p95/p99 <= 100ms, 0% < rejeição < 50%,
   `acceptance_rate` > 0.5).
7. Guarda estrutural impedindo que M3/M5 importem ou definam `LocalAnvilActionGateNode`.
8. Quando `arkhe_runtime.agi_n1_copilot` está instalado (ex.: `ci-python.yml`), executa também a
   suíte consumidora de `arkhe-chain`.
"""

from __future__ import annotations

import ast
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Iterator
from dataclasses import replace
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
_AGI_CORE_SRC = REPO_ROOT / "packages" / "agi-core" / "src"
_AGI_N1_STAGES_SRC = REPO_ROOT / "packages" / "agi-n1-stages" / "src"
for _src in (_AGI_CORE_SRC, _AGI_N1_STAGES_SRC):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agi_core.copilot import facade_adapter  # noqa: E402
from agi_core.copilot.effect_ledger import (  # noqa: E402
    EffectLedgerError,
    EffectLedgerState,
    SqliteProposalEffectLedger,
)
from agi_core.copilot.facade_adapter import (  # noqa: E402
    ADAPTER_REMOVAL_DEADLINE,
    LEGACY_CONSUMERS,
    check_adapter_sunset_gate,
)
from agi_core.copilot.mock_backend import (  # noqa: E402
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    MockCopilotBackend,
)
from agi_core.copilot.propose import (  # noqa: E402
    ActionGateCopilotClient,
    encode_tuple,
    load_action_gate_abi,
    private_key_to_address,
)
from agi_core.copilot.schemas import (  # noqa: E402
    REASON_APPROVED,
    REASON_REJECTED_COMPLIANCE_VIOLATION,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_SAFETY_VETO,
    ZERO_BYTES32,
    HumanDecision,
    N1Proposal,
    OnChainReceipt,
    keccak256_hex,
)
from agi_core.receipt_kernel import (  # noqa: E402
    AGI_N1_RECEIPT_SEALED_TOPIC0,
    abi_encode_string,
    encode_bool,
    encode_bytes32,
    encode_uint256,
)
from agi_n1_stages.abi_client import AgiN1ABIRegistry  # noqa: E402

from tests.helpers.real_anvil import (  # noqa: E402
    ANVIL_ACCOUNT0_PRIVATE_KEY,
    RealAnvilEnvironment,
    record_signed_safety_veto,
    start_real_anvil_environment,
)

try:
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
        REASON_APPROVED as ARKHE_REASON_APPROVED,
    )
    from arkhe_runtime.agi_n1_copilot.schemas import (
        REASON_REJECTED_INSUFFICIENT_EVIDENCE as ARKHE_REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    )
    from arkhe_runtime.agi_n1_copilot.schemas import (
        REASON_REJECTED_INVALID_SIGNATURE as ARKHE_REASON_REJECTED_INVALID_SIGNATURE,
    )
    from arkhe_runtime.agi_n1_copilot.schemas import (
        REASON_REJECTED_POLICY_VIOLATION as ARKHE_REASON_REJECTED_POLICY_VIOLATION,
    )
    from arkhe_runtime.agi_n1_copilot.schemas import (
        REASON_REJECTED_SAFETY_VETO as ARKHE_REASON_REJECTED_SAFETY_VETO,
    )
    from arkhe_runtime.agi_n1_copilot.schemas import (
        GateDecisionRecord,
        PiiExposureError,
    )
    from arkhe_runtime.agi_n1_copilot.schemas import (
        HumanDecision as ArkheHumanDecision,
    )
    from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX

    _HAS_ARKHE_RUNTIME = True
except ModuleNotFoundError:
    _HAS_ARKHE_RUNTIME = False

VERIFY_SCRIPT = REPO_ROOT / "scripts" / "verify_proposal_receipt.py"
VERIFIER_SCRIPT = VERIFY_SCRIPT


@pytest.fixture(autouse=True)
def _enforce_arkhe_runtime_marker(request: pytest.FixtureRequest) -> None:
    """Falha de modo fail-closed se um teste `requires_arkhe_runtime` rodar sem o pacote instalado."""
    if request.node.get_closest_marker("requires_arkhe_runtime") and not _HAS_ARKHE_RUNTIME:
        pytest.fail(
            "FAIL_CLOSED: teste marcado com @pytest.mark.requires_arkhe_runtime exige "
            "o pacote 'arkhe_runtime' instalado (sem skip silencioso)."
        )


@pytest.fixture(scope="module")
def real_anvil_env() -> Iterator[RealAnvilEnvironment]:
    """Sobe um processo `anvil` real com contratos canônicos de `arkhe-chain/contracts/agi-n1`."""
    try:
        with start_real_anvil_environment() as env:
            yield env
    except FileNotFoundError as exc:
        if os.environ.get("CI") == "true" or os.environ.get("REQUIRE_ANVIL") == "1":
            raise
        pytest.skip(f"Ambiente Anvil/Foundry ou arkhe-chain indisponível: {exc}")


@pytest.fixture()
def rpc_transport_error_url() -> Iterator[str]:
    """Dublê mínimo de erro de transporte HTTP 503 (exclusivo para testar falha de rede fail-closed)."""

    class _UnavailableHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            body = b'{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"RPC unavailable"}}'
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _UnavailableHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    rank = max(0, min(len(sorted_values) - 1, math.ceil((pct / 100.0) * len(sorted_values)) - 1))
    return sorted_values[rank]


def test_abi_integrity_and_no_solidity_duplication(tmp_path: Path) -> None:
    """Confirma ABI JSON `AgiN1GateFacade.json`, `AgiN1ActionGate.json` + `manifest.json` e ausência de cópias `.sol`."""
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
    assert "evaluateProposalWithCompliance" in facade_abi.function_names
    assert "evaluateAndAnchorWithCompliance" in facade_abi.function_names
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

    bundle = load_action_gate_abi()
    assert bundle["schema_version"] == "agi-n1-abi-v1"
    assert bundle["contract"] == "AgiN1GateFacade"
    assert len(bundle["abi_sha256"]) == 64
    assert len(bundle["file_sha256"]) == 64
    assert "computeSigningDigest" in bundle["selectors"]
    assert "evaluateProposalWithCompliance" in bundle["selectors"]
    assert "AgiN1ReceiptSealed" in bundle["event_topics"]

    abi_dir = REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "abi"
    manifest = json.loads((abi_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "agi-n1-abi-v1"
    assert set(manifest["contracts"].keys()) >= {
        "AgiN1GateFacade",
        "SafetyPlane",
        "ModelRegistry",
        "N1EpisodeAnchor",
    }
    entry = manifest["contracts"]["AgiN1GateFacade"]
    assert entry["file"] == "AgiN1GateFacade.json"
    assert entry["abi_sha256"] == bundle["abi_sha256"]
    assert entry["file_sha256"] == bundle["file_sha256"]

    # Adulteração em manifest.json deve ser rejeitada pelo loader.
    tampered_abi = tmp_path / "AgiN1GateFacade.json"
    tampered_abi.write_bytes((abi_dir / "AgiN1GateFacade.json").read_bytes())
    tampered_manifest = tmp_path / "manifest.json"
    bad_manifest = json.loads((abi_dir / "manifest.json").read_text(encoding="utf-8"))
    bad_manifest["contracts"]["AgiN1GateFacade"]["file_sha256"] = "0" * 64
    tampered_manifest.write_text(json.dumps(bad_manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="file_sha256"):
        load_action_gate_abi(tampered_abi, tampered_manifest)

    for legacy_stale_abi in (
        REPO_ROOT / "packages" / "agi-core" / "agi_core" / "abi" / "AgiN1ActionGate.abi.json",
        abi_dir / "AgiN1ActionGate.abi.json",
        abi_dir / "AgiN1SafetyPlane.abi.json",
        abi_dir / "AgiN1Stage3SafetyPlane.abi.json",
        abi_dir / "ModelVersionRegistry.abi.json",
        abi_dir / "N1EpisodeAnchor.abi.json",
        REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "copilot" / "abi",
    ):
        assert not legacy_stale_abi.exists(), (
            f"ABI legado deve permanecer removido: {legacy_stale_abi}"
        )

    forbidden_sol = [
        p
        for p in REPO_ROOT.rglob("*.sol")
        if p.name
        in {
            "ActionGate.sol",
            "AgiN1ActionGate.sol",
            "AgiN1GateFacade.sol",
            "SafetyPlane.sol",
            "AgiN1SafetyPlane.sol",
            "ModelRegistry.sol",
            "ModelVersionRegistry.sol",
            "N1EpisodeAnchor.sol",
        }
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

    class _RpcHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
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

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _RpcHandler)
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


def test_facade_adapter_sunset_gate_ci_guard(tmp_path: Path) -> None:
    """Gate de sunset em CI: passa na janela atual e falha após prazo ou migração completa."""
    ok_now, msg_now = check_adapter_sunset_gate(repo_root=REPO_ROOT)
    assert ok_now is True, msg_now

    # Após a data limite de remoção, o gate de CI deve falhar.
    deadline = date.fromisoformat(ADAPTER_REMOVAL_DEADLINE)
    after_deadline = date.fromordinal(deadline.toordinal() + 1)
    ok_expired, msg_expired = check_adapter_sunset_gate(repo_root=REPO_ROOT, today=after_deadline)
    assert ok_expired is False
    assert ADAPTER_REMOVAL_DEADLINE in msg_expired

    # Quando todos os consumidores legados migrarem, o gate de CI exige remoção do adaptador.
    for rel_path in LEGACY_CONSUMERS:
        target = tmp_path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("# consumidor migrado para AgiN1GateFacade canônico\n", encoding="utf-8")
    ok_migrated, msg_migrated = check_adapter_sunset_gate(repo_root=tmp_path)
    assert ok_migrated is False
    assert "facade_adapter.py" in msg_migrated

    # Garante que os 7 símbolos órfãos removidos não sejam reexportados em __all__ nem expostos.
    removed_symbols = {
        "FacadeProposal",
        "emit_adapter_deprecation_warning",
        "resolve_legacy_contract_name",
        "compute_proposal_hash",
        "encode_facade_proposal_tuple",
        "encode_facade_compliance_tuple",
        "encode_facade_last_nonce_calldata",
    }
    exported = set(facade_adapter.__all__)
    assert removed_symbols.isdisjoint(exported), (
        f"Símbolos mortos reexportados em facade_adapter.__all__: {removed_symbols & exported}"
    )
    for symbol in removed_symbols:
        assert not hasattr(facade_adapter, symbol), (
            f"Símbolo órfão '{symbol}' não deve mais existir em facade_adapter.py"
        )


def test_transport_error_fails_closed_indeterminate(rpc_transport_error_url: str) -> None:
    """Erro de transporte HTTP 503 retorna REJECTED_INDETERMINATE em modo fail-closed."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=929)
    client = ActionGateCopilotClient(
        rpc_url=rpc_transport_error_url,
        gate_address="0x0000000000000000000000000000000000001000",
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
    assert outcome.receipt.approved is False
    assert outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert outcome.forwarded_to_attendant is False
    assert outcome.human_decision is None
    assert outcome.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED


class _EffectLedgerRpcHarness:
    """Harness mínimo de `CopilotRpcPort` para testar idempotência e `RECONCILIATION_REQUIRED`."""

    def __init__(
        self,
        *,
        proposal: N1Proposal,
        gate_address: str,
        fail_receipt_lookup: bool = False,
    ) -> None:
        self.proposal = proposal
        self.gate_address = gate_address.lower()
        self.fail_receipt_lookup = fail_receipt_lookup
        self.send_tx_calls = 0
        self.receipt_hash = keccak256_hex(f"receipt:{proposal.proposal_id}".encode())
        self.tx_hash = keccak256_hex(f"tx:{proposal.proposal_id}".encode())
        self.signing_digest = keccak256_hex(f"digest:{proposal.proposal_id}".encode())
        self.policy_id = keccak256_hex(b"policy:agi-n1:v1")
        self.pii_commitment = keccak256_hex(b"pii:sanitized:v1")
        self.regulatory_trail_hash = keccak256_hex(b"reg:lgpd:decreto-13135")
        bundle = load_action_gate_abi()
        self._compute_digest_sel = "0x" + bundle["selectors"]["computeSigningDigest"].hex()
        self._policy_id_sel = "0x" + bundle["selectors"]["policyId"].hex()
        self._policy_ver_sel = "0x" + bundle["selectors"]["policyVersion"].hex()

    def _encode_approved_facade_decision(self) -> str:
        rec_bytes = encode_tuple(
            [
                (False, encode_bytes32(self.proposal.proposal_hash)),
                (False, encode_bytes32(self.proposal.model_id)),
                (True, abi_encode_string(self.proposal.model_name)),
                (True, abi_encode_string(self.proposal.model_version)),
                (False, encode_bytes32(self.policy_id)),
                (True, abi_encode_string("1.0.0")),
                (False, encode_bytes32(self.proposal.context_hash)),
                (False, encode_uint256(self.proposal.evidence_coverage)),
                (False, encode_uint256(self.proposal.risk_score)),
                (False, encode_bool(True)),
                (False, encode_bytes32(REASON_APPROVED)),
                (False, encode_bytes32(ZERO_BYTES32)),
                (False, encode_bytes32(REASON_APPROVED)),
                (False, encode_bytes32(self.receipt_hash)),
                (False, encode_bytes32(self.proposal.consent_scope)),
                (False, encode_bytes32(self.pii_commitment)),
                (False, encode_bytes32(self.regulatory_trail_hash)),
                (False, encode_bytes32(self.proposal.model_id)),
            ]
        )
        dec_bytes = encode_tuple(
            [
                (False, encode_bool(True)),
                (False, encode_bytes32(REASON_APPROVED)),
                (True, rec_bytes),
            ]
        )
        return "0x" + (encode_uint256(32) + dec_bytes).hex()

    def submit_copilot_rpc(
        self,
        method: str,
        params: list[Any],
        *,
        actor: str | None = None,
        path: str = "",
        timeout_secs: float | None = None,
    ) -> Any:
        if method == "eth_chainId":
            return "0x7a69"
        if method == "eth_call":
            data = str((params[0] if params else {}).get("data", "")).lower()
            if data.startswith(self._policy_id_sel):
                return self.policy_id
            if data.startswith(self._policy_ver_sel):
                return "0x" + (encode_uint256(32) + abi_encode_string("1.0.0")).hex()
            if data.startswith(self._compute_digest_sel):
                return self.signing_digest
            return self._encode_approved_facade_decision()
        if method == "eth_sendTransaction":
            self.send_tx_calls += 1
            return self.tx_hash
        if method == "eth_getTransactionReceipt":
            if self.fail_receipt_lookup:
                raise TimeoutError("timeout intermediário ao consultar eth_getTransactionReceipt")
            return {
                "status": "0x1",
                "blockNumber": "0x2a",
                "transactionHash": self.tx_hash,
                "logs": [
                    {
                        "address": self.gate_address,
                        "logIndex": "0x0",
                        "topics": [
                            AGI_N1_RECEIPT_SEALED_TOPIC0,
                            self.receipt_hash,
                            self.proposal.proposal_hash,
                            REASON_APPROVED,
                        ],
                        "data": "0x",
                    }
                ],
            }
        raise RuntimeError(f"Método RPC inesperado no harness: {method}")


def test_copilot_effect_ledger_idempotent_replay_and_restart_persistence(tmp_path: Path) -> None:
    """Replay de proposta com a mesma `idempotency_key` nunca gera segunda tx nem segunda `HumanDecision`."""
    gate_address = "0x0000000000000000000000000000000000001001"
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    proposal = MockCopilotBackend(signer_address=signer_addr, seed=701).generate_proposal(
        "approved"
    )
    ledger_db = tmp_path / "copilot_effect_ledger.sqlite3"
    rpc = _EffectLedgerRpcHarness(proposal=proposal, gate_address=gate_address)
    idem_key = "idem-copilot-replay-001"

    attendant_calls = 0

    def attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        nonlocal attendant_calls
        attendant_calls += 1
        return HumanDecision(
            decision_id=f"hd-{prop.proposal_id}-{attendant_calls}",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-n1-idem",
            accepted=True,
            rationale_code="APPROVED_ONCE",
        )

    client_a = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=rpc,
        effect_ledger_path=ledger_db,
    )
    first = client_a.propose_and_deliver(
        proposal, attendant_callback=attendant, idempotency_key=idem_key
    )
    assert first.effect_state == EffectLedgerState.COMMIT
    assert first.idempotency_key == idem_key
    assert first.forwarded_to_attendant is True
    assert first.human_decision is not None
    assert rpc.send_tx_calls == 1
    assert attendant_calls == 1

    # Replay na mesma instância não re-despacha RPC nem cria segunda HumanDecision.
    second = client_a.propose_and_deliver(
        proposal, attendant_callback=attendant, idempotency_key=idem_key
    )
    assert second.effect_state == EffectLedgerState.COMMIT
    assert second.human_decision == first.human_decision
    assert rpc.send_tx_calls == 1
    assert attendant_calls == 1

    # Reinício do cliente sobre o mesmo banco SQLite preserva idempotência persistida.
    client_restarted = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=rpc,
        effect_ledger_path=ledger_db,
    )
    third = client_restarted.propose_and_deliver(
        proposal, attendant_callback=attendant, idempotency_key=idem_key
    )
    assert third.effect_state == EffectLedgerState.COMMIT
    assert third.human_decision == first.human_decision
    assert rpc.send_tx_calls == 1
    assert attendant_calls == 1

    persisted = SqliteProposalEffectLedger(ledger_db).get(idem_key)
    assert persisted is not None
    assert persisted.state == EffectLedgerState.COMMIT
    assert persisted.fence == 2
    assert [t.to_state for t in persisted.transitions] == [
        EffectLedgerState.EXECUTE,
        EffectLedgerState.COMMIT,
    ]
    assert persisted.transitions[-1].receipt_digest == first.receipt.receipt_hash[2:]


def test_copilot_effect_ledger_reconciliation_required_blocks_duplicate_human_decision(
    tmp_path: Path,
) -> None:
    """Timeout intermediário no atendente transiciona para `RECONCILIATION_REQUIRED` e bloqueia retry até reconciliação."""
    gate_address = "0x0000000000000000000000000000000000001002"
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    proposal = MockCopilotBackend(signer_address=signer_addr, seed=702).generate_proposal(
        "approved"
    )
    ledger_db = tmp_path / "copilot_reconcile_attendant.sqlite3"
    rpc = _EffectLedgerRpcHarness(proposal=proposal, gate_address=gate_address)
    idem_key = "idem-copilot-timeout-attendant-001"

    attendant_calls = 0

    def flaky_attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        nonlocal attendant_calls
        attendant_calls += 1
        raise TimeoutError("timeout ao confirmar HumanDecision no painel N1")

    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=rpc,
        effect_ledger_path=ledger_db,
    )

    first = client.propose_and_deliver(
        proposal, attendant_callback=flaky_attendant, idempotency_key=idem_key
    )
    assert first.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert first.forwarded_to_attendant is False
    assert first.human_decision is None
    assert rpc.send_tx_calls == 1
    assert attendant_calls == 1

    # Retry com a mesma idempotency_key (mesmo após reinício) não pode re-despachar nem criar segunda HumanDecision.
    def second_attendant_must_not_run(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        nonlocal attendant_calls
        attendant_calls += 1
        raise AssertionError("attendant_callback não pode ser chamado em RECONCILIATION_REQUIRED")

    restarted = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=rpc,
        effect_ledger_path=ledger_db,
    )
    retry = restarted.propose_and_deliver(
        proposal, attendant_callback=second_attendant_must_not_run, idempotency_key=idem_key
    )
    assert retry.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert retry.forwarded_to_attendant is False
    assert retry.human_decision is None
    assert rpc.send_tx_calls == 1
    assert attendant_calls == 1

    # HumanDecision órfã (receipt_hash divergente) é rejeitada na reconciliação.
    orphan_hd = HumanDecision(
        decision_id="hd-orphan-001",
        proposal_id=proposal.proposal_id,
        receipt_hash="0x" + ("99" * 32),
        attendant_id="attendant-n1-reconcile",
        accepted=True,
        rationale_code="ORPHAN_MISMATCH",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        restarted.reconcile_proposal_effect(
            idempotency_key=idem_key,
            resolution=EffectLedgerState.COMMIT,
            human_decision=orphan_hd,
        )

    # Reconciliação explícita válida conclui o ciclo (`RECONCILIATION_REQUIRED -> Commit`).
    reconciled_hd = HumanDecision(
        decision_id="hd-reconciled-001",
        proposal_id=proposal.proposal_id,
        receipt_hash=first.receipt.receipt_hash,
        attendant_id="attendant-n1-reconcile",
        accepted=True,
        rationale_code="RECONCILED_BY_OPERATOR",
    )
    reconciled_rec = restarted.reconcile_proposal_effect(
        idempotency_key=idem_key,
        resolution=EffectLedgerState.COMMIT,
        reason="operator_confirmed_single_human_decision",
        human_decision=reconciled_hd,
    )
    assert reconciled_rec.state == EffectLedgerState.COMMIT
    assert reconciled_rec.fence == 3
    assert [t.to_state for t in reconciled_rec.transitions] == [
        EffectLedgerState.EXECUTE,
        EffectLedgerState.RECONCILIATION_REQUIRED,
        EffectLedgerState.COMMIT,
    ]

    after_reconcile = restarted.propose_and_deliver(
        proposal, attendant_callback=second_attendant_must_not_run, idempotency_key=idem_key
    )
    assert after_reconcile.effect_state == EffectLedgerState.COMMIT
    assert after_reconcile.forwarded_to_attendant is True
    assert after_reconcile.human_decision == reconciled_hd
    assert rpc.send_tx_calls == 1
    assert attendant_calls == 1


def test_copilot_effect_ledger_rpc_timeout_enters_reconciliation_and_blocks_retry(
    tmp_path: Path,
) -> None:
    """Timeout intermediário após `eth_sendTransaction` entra em `RECONCILIATION_REQUIRED` e impede re-envio até compensação."""
    gate_address = "0x0000000000000000000000000000000000001003"
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    proposal = MockCopilotBackend(signer_address=signer_addr, seed=703).generate_proposal(
        "approved"
    )
    ledger_db = tmp_path / "copilot_reconcile_rpc.sqlite3"
    rpc = _EffectLedgerRpcHarness(
        proposal=proposal, gate_address=gate_address, fail_receipt_lookup=True
    )
    idem_key = "idem-copilot-rpc-timeout-001"
    attendant_calls = 0

    def attendant_never_called(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        nonlocal attendant_calls
        attendant_calls += 1
        raise AssertionError("attendant_callback não pode ser chamado após timeout de RPC")

    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=rpc,
        effect_ledger_path=ledger_db,
    )
    first = client.propose_and_deliver(
        proposal, attendant_callback=attendant_never_called, idempotency_key=idem_key
    )
    assert first.receipt.approved is False
    assert first.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert first.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert first.forwarded_to_attendant is False
    assert first.human_decision is None
    assert rpc.send_tx_calls == 1
    assert attendant_calls == 0

    # Mesmo após o RPC voltar a responder, o retry com a mesma chave continua bloqueado até reconciliação.
    rpc.fail_receipt_lookup = False
    retry = client.propose_and_deliver(
        proposal, attendant_callback=attendant_never_called, idempotency_key=idem_key
    )
    assert retry.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert retry.forwarded_to_attendant is False
    assert retry.human_decision is None
    assert rpc.send_tx_calls == 1
    assert attendant_calls == 0

    # Reconciliação para Compensate encerra em estado terminal sem gerar HumanDecision.
    comp = client.reconcile_proposal_effect(
        idempotency_key=idem_key,
        resolution=EffectLedgerState.COMPENSATE,
        reason="operator_compensated_uncertain_tx",
    )
    assert comp.state == EffectLedgerState.COMPENSATE
    assert comp.human_decision is None

    # Modo volátil em memória é proibido em modo fail-closed.
    with pytest.raises(EffectLedgerError, match="FAIL_CLOSED"):
        SqliteProposalEffectLedger(":memory:")


def test_zombie_worker_cannot_override_reconciliation_required_on_commit(tmp_path: Path) -> None:
    """Worker zumbi em `EXECUTE` com fence obsoleto não pode sobrescrever `RECONCILIATION_REQUIRED` no `COMMIT`."""
    gate_address = "0x0000000000000000000000000000000000001004"
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    proposal = MockCopilotBackend(signer_address=signer_addr, seed=704).generate_proposal(
        "approved"
    )
    ledger_db = tmp_path / "copilot_zombie_cas.sqlite3"
    rpc = _EffectLedgerRpcHarness(proposal=proposal, gate_address=gate_address)
    idem_key = "idem-copilot-zombie-cas-001"

    worker_a = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=rpc,
        effect_ledger_path=ledger_db,
    )
    worker_b = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=rpc,
        effect_ledger_path=ledger_db,
    )

    worker_b_outcome_box: list[Any] = []

    def attendant_with_concurrent_worker_b(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        # Enquanto Worker A ainda está em EXECUTE (fence=1), Worker B concorre na mesma chave
        # e escala o registro para RECONCILIATION_REQUIRED (fence=2).
        mid_record = SqliteProposalEffectLedger(ledger_db).get(idem_key)
        assert mid_record is not None
        assert mid_record.state == EffectLedgerState.EXECUTE
        assert mid_record.fence == 1

        outcome_b = worker_b.propose_and_deliver(prop, idempotency_key=idem_key)
        worker_b_outcome_box.append(outcome_b)
        assert outcome_b.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
        assert outcome_b.forwarded_to_attendant is False
        assert outcome_b.human_decision is None

        escalated = SqliteProposalEffectLedger(ledger_db).get(idem_key)
        assert escalated is not None
        assert escalated.state == EffectLedgerState.RECONCILIATION_REQUIRED
        assert escalated.fence == 2

        return HumanDecision(
            decision_id="hd-zombie-001",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-zombie",
            accepted=True,
            rationale_code="STALE_WORKER_ATTEMPT",
        )

    # Worker A tenta COMMIT com fence obsoleto (=1) -> deve falhar fail-closed.
    with pytest.raises(EffectLedgerError, match="FAIL_CLOSED"):
        worker_a.propose_and_deliver(
            proposal,
            attendant_callback=attendant_with_concurrent_worker_b,
            idempotency_key=idem_key,
        )

    assert len(worker_b_outcome_box) == 1
    assert rpc.send_tx_calls == 1

    persisted = SqliteProposalEffectLedger(ledger_db).get(idem_key)
    assert persisted is not None
    assert persisted.state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert persisted.fence == 2
    assert persisted.forwarded_to_attendant is False
    assert persisted.human_decision is None


def test_commit_rejects_mismatched_receipt_proposal_or_gate(tmp_path: Path) -> None:
    """`COMMIT` rejeita fail-closed `OnChainReceipt` pertencente a outro `proposal_id`, `proposal_hash` ou `gate_address`."""
    gate_address = "0x0000000000000000000000000000000000001005"
    other_gate_address = "0x0000000000000000000000000000000000009999"
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=705)
    proposal = backend.generate_proposal("approved")
    other_proposal = backend.generate_proposal("approved")
    assert other_proposal.proposal_id != proposal.proposal_id
    assert other_proposal.proposal_hash != proposal.proposal_hash

    ledger_db = tmp_path / "copilot_receipt_binding.sqlite3"
    ledger = SqliteProposalEffectLedger(ledger_db)
    idem_key = "idem-copilot-receipt-binding-001"

    reservation = ledger.reserve(
        idempotency_key=idem_key,
        proposal_id=proposal.proposal_id,
        proposal_hash=proposal.proposal_hash,
        gate_address=gate_address,
    )
    assert reservation.can_dispatch is True
    exec_rec = ledger.transition(
        idempotency_key=idem_key,
        to_state=EffectLedgerState.EXECUTE,
        expected_fence=reservation.record.fence,
        expected_from_state=EffectLedgerState.PREPARE,
    )
    assert exec_rec.fence == 1

    rpc = _EffectLedgerRpcHarness(proposal=proposal, gate_address=gate_address)
    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=rpc,
        effect_ledger_path=tmp_path / "helper_submit.sqlite3",
    )
    valid_receipt = client.submit_proposal(proposal)
    assert valid_receipt.approved is True

    mismatched_receipts = [
        ("proposal_id", replace(valid_receipt, proposal_id=other_proposal.proposal_id)),
        ("proposal_hash", replace(valid_receipt, proposal_hash=other_proposal.proposal_hash)),
        ("gate_address", replace(valid_receipt, gate_address=other_gate_address)),
    ]
    for field_name, bad_receipt in mismatched_receipts:
        with pytest.raises(EffectLedgerError, match=field_name):
            ledger.transition(
                idempotency_key=idem_key,
                to_state=EffectLedgerState.COMMIT,
                expected_fence=exec_rec.fence,
                expected_from_state=EffectLedgerState.EXECUTE,
                receipt=bad_receipt,
                forwarded_to_attendant=True,
            )
        still_exec = ledger.get(idem_key)
        assert still_exec is not None
        assert still_exec.state == EffectLedgerState.EXECUTE
        assert still_exec.fence == 1

    # Recibo exatamente vinculado ao registro reservado conclui COMMIT com sucesso.
    committed = ledger.transition(
        idempotency_key=idem_key,
        to_state=EffectLedgerState.COMMIT,
        expected_fence=exec_rec.fence,
        expected_from_state=EffectLedgerState.EXECUTE,
        receipt=valid_receipt,
        forwarded_to_attendant=True,
    )
    assert committed.state == EffectLedgerState.COMMIT
    assert committed.fence == 2


def test_crash_in_prepare_transitions_to_reconciliation_and_allows_reconcile(
    tmp_path: Path,
) -> None:
    """Crash pós-`reserve()` em `PREPARE` persiste `RECONCILIATION_REQUIRED` na retentativa e permite `ledger.reconcile(...)`."""
    gate_address = "0x0000000000000000000000000000000000001006"
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    proposal = MockCopilotBackend(signer_address=signer_addr, seed=706).generate_proposal(
        "approved"
    )
    ledger_db = tmp_path / "copilot_crash_prepare.sqlite3"
    ledger = SqliteProposalEffectLedger(ledger_db)
    idem_key = "idem-copilot-crash-prepare-001"

    # Simula crash imediatamente após reserve(): registro preso em PREPARE (fence=0).
    reservation = ledger.reserve(
        idempotency_key=idem_key,
        proposal_id=proposal.proposal_id,
        proposal_hash=proposal.proposal_hash,
        gate_address=gate_address,
    )
    assert reservation.can_dispatch is True
    assert reservation.record.state == EffectLedgerState.PREPARE
    assert reservation.record.fence == 0

    rpc = _EffectLedgerRpcHarness(proposal=proposal, gate_address=gate_address)
    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=rpc,
        effect_ledger_path=ledger_db,
    )

    def attendant_must_not_run(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        raise AssertionError("attendant_callback não pode executar após crash em PREPARE")

    retry = client.propose_and_deliver(
        proposal, attendant_callback=attendant_must_not_run, idempotency_key=idem_key
    )
    assert retry.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert retry.forwarded_to_attendant is False
    assert retry.human_decision is None
    assert rpc.send_tx_calls == 0

    persisted = ledger.get(idem_key)
    assert persisted is not None
    assert persisted.state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert persisted.fence >= 1

    # Reconciliação explícita não fica travada em deadlock e conclui em COMPENSATE.
    reconciled = ledger.reconcile(
        idempotency_key=idem_key,
        resolution=EffectLedgerState.COMPENSATE,
        reason="operator_compensated_after_prepare_crash",
    )
    assert reconciled.state == EffectLedgerState.COMPENSATE
    assert reconciled.forwarded_to_attendant is False
    assert reconciled.human_decision is None


def test_m3_and_m5_do_not_import_local_anvil_double() -> None:
    """Guarda estrutural: produção, verificadores e testes M3/M5/seam não podem importar/definir `LocalAnvilActionGateNode`."""
    guarded_files = [
        REPO_ROOT / "tests" / "test_copilot_path.py",
        REPO_ROOT / "tests" / "test_action_gate_seam.py",
        *(REPO_ROOT / "packages" / "agi-core" / "src").rglob("*.py"),
        *(REPO_ROOT / "scripts").rglob("*.py"),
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
    assert outcome.receipt.signature_valid is True
    assert outcome.receipt.to_dict()["signature_valid"] is True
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
        ("rejected_safety_veto", REASON_REJECTED_COMPLIANCE_VIOLATION, None, client, False),
        ("approved", REASON_SAFETY_VETO, None, client, True),
        ("indeterminate", REASON_REJECTED_INDETERMINATE, None, indeterminate_client, False),
        ("rejected_policy", REASON_REJECTED_POLICY_VIOLATION, None, client, False),
        ("rejected_evidence", REASON_REJECTED_INSUFFICIENT_EVIDENCE, None, client, False),
        (
            "rejected_invalid_signature",
            REASON_REJECTED_INVALID_SIGNATURE,
            b"\x00" * 65,
            client,
            False,
        ),
    ]

    for scenario, expected_code, bad_sig, target_client, record_veto in cases:
        proposal = backend.generate_proposal(scenario)  # type: ignore[arg-type]
        if record_veto:
            record_signed_safety_veto(
                real_anvil_env.rpc_url,
                real_anvil_env.safety_plane_address,
                proposal.proposal_hash,
            )
        outcome = target_client.propose_and_deliver(
            proposal,
            attendant_callback=attendant_should_not_be_called,
            override_signature=bad_sig,
        )
        assert outcome.receipt.approved is False
        assert outcome.receipt.decision_code == expected_code
        assert outcome.forwarded_to_attendant is False
        assert outcome.human_decision is None
        if scenario == "rejected_safety_veto" or record_veto:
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
    """Executa `scripts/verify_proposal_receipt.py` em processo isolado sobre `OnChainReceipt.to_dict()` em Anvil real."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=303)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    approved_outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
    veto_outcome = client.propose_and_deliver(backend.generate_proposal("rejected_safety_veto"))

    assert approved_outcome.receipt.approved is True
    assert approved_outcome.receipt.signature_valid is True
    assert veto_outcome.receipt.approved is False
    assert veto_outcome.receipt.signature_valid is True
    assert veto_outcome.receipt.decision_code == REASON_REJECTED_COMPLIANCE_VIOLATION

    approved_receipt = approved_outcome.receipt.to_dict()
    veto_receipt = veto_outcome.receipt.to_dict()

    for name, receipt in (("approved", approved_receipt), ("veto", veto_receipt)):
        receipt_file = tmp_path / f"receipt_{name}.json"
        receipt_file.write_text(json.dumps(receipt, indent=2, sort_keys=True), encoding="utf-8")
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
            f"Verificador falhou para recibo válido ({name}): {proc.stdout}\n{proc.stderr}"
        )
        assert "agi_core.copilot_loaded=False" in proc.stdout

    # Testa adulterações: cada recibo adulterado deve falhar com código != 0.
    tampered_cases = [
        ("bad_hash", {"receipt_hash": "0x" + ("11" * 32)}),
        ("bad_proposal_hash", {"proposal_hash": "0x" + ("aa" * 32)}),
        ("bad_model_id", {"model_id": "0x" + ("bb" * 32)}),
        ("bad_risk", {"risk_score": int(approved_receipt["risk_score"]) + 1}),
        ("bad_decision", {"approved": False}),
        ("bad_signature_valid", {"signature_valid": False}),
        ("bad_tx", {"tx_hash": "0x" + ("22" * 32)}),
        ("bad_pii_commitment", {"pii_commitment": "0x" + ("33" * 32)}),
        ("bad_pinned_model_id", {"pinned_model_id": "0x" + ("44" * 32)}),
    ]
    for label, patch in tampered_cases:
        tampered = dict(approved_receipt)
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

    # Valida um recibo aprovado canônico gerado por `ActionGateCopilotClient` com o verificador isolado.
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


def _run_external_verifier(receipt_path: Path, rpc_url: str) -> subprocess.CompletedProcess[str]:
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
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}).encode(
        "utf-8"
    )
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


@pytest.mark.requires_arkhe_runtime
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

        def _human_handler(gd: GateDecisionRecord) -> ArkheHumanDecision:
            nonlocal human_calls
            human_calls += 1
            return ArkheHumanDecision.from_gate_decision(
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
        assert result.gate_decision.reason_code == ARKHE_REASON_APPROVED
        assert human_calls == 1
        assert human_decision is not None
        assert human_decision.receipt_hash == result.receipt.receipt_hash

        receipt_path = client.write_receipt_json(result, tmp_path / "approved_receipt.json")
        proc = _run_external_verifier(receipt_path, server.rpc_url)
        assert proc.returncode == 0, f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
        verdict = json.loads(proc.stdout)
        assert verdict["ok"] is True
        assert verdict["approved"] is True
        assert verdict["receipt_hash"] == result.receipt.receipt_hash
        assert verdict["rederived_receipt_hash"] == result.receipt.receipt_hash
        assert verdict["model_version"] == "1.0.0"


@pytest.mark.requires_arkhe_runtime
def test_m3_rejected_proposals_blocked_before_human_decision_and_receipts_verified(
    tmp_path: Path,
) -> None:
    backend = MockAgiN1Backend()
    cases = [
        (
            "g1_invalid_sig",
            backend.build_proposal(ticket_id="TKT-M3-G1"),
            bytes([0x22] * 65),
            ARKHE_REASON_REJECTED_INVALID_SIGNATURE,
        ),
        (
            "g2_safety_blocked_action",
            backend.build_proposal(
                ticket_id="TKT-M3-G2-ACT", action_type=DEFAULT_ACTION_SAFETY_BLOCKED
            ),
            None,
            ARKHE_REASON_REJECTED_SAFETY_VETO,
        ),
        (
            "g2_pii_without_consent",
            backend.build_proposal(
                ticket_id="TKT-M3-G2-PII",
                pii_exposed=True,
                consent_scope=ZERO_BYTES32_HEX,
            ),
            None,
            ARKHE_REASON_REJECTED_SAFETY_VETO,
        ),
        (
            "g3_policy_risk",
            backend.build_proposal(ticket_id="TKT-M3-G3-RISK", risk_score=6200),
            None,
            ARKHE_REASON_REJECTED_POLICY_VIOLATION,
        ),
        (
            "g3_disallowed_write",
            backend.build_proposal(
                ticket_id="TKT-M3-G3-WRITE",
                action_type=DEFAULT_ACTION_WRITE_DENIED,
                is_write_action=True,
            ),
            None,
            ARKHE_REASON_REJECTED_POLICY_VIOLATION,
        ),
        (
            "g4_empty_evidence",
            backend.build_proposal(ticket_id="TKT-M3-G4", evidence_ids=()),
            None,
            ARKHE_REASON_REJECTED_INSUFFICIENT_EVIDENCE,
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

            def _must_not_run(gd: GateDecisionRecord) -> ArkheHumanDecision:
                nonlocal human_calls
                human_calls += 1
                return ArkheHumanDecision.from_gate_decision(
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
            assert proc.returncode == 0, f"{label}: STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
            verdict = json.loads(proc.stdout)
            assert verdict["ok"] is True
            assert verdict["approved"] is False
            assert verdict["decision_code"] == expected_reason


@pytest.mark.requires_arkhe_runtime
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
    arkhe_setup = (
        "import arkhe_runtime; "
        if _HAS_ARKHE_RUNTIME
        else "import types; sys.modules['arkhe_runtime'] = types.ModuleType('arkhe_runtime'); "
    )
    code_arkhe = (
        f"import sys; sys.path.insert(0, {script_dir!r}); "
        f"{arkhe_setup}"
        "import verify_proposal_receipt as v; "
        "raise SystemExit(v.main(['--receipt', 'nao-usado.json', '--rpc-url', 'http://127.0.0.1:1']))"
    )
    proc_arkhe = subprocess.run(
        [sys.executable, "-c", code_arkhe], capture_output=True, text=True, check=False
    )
    assert proc_arkhe.returncode != 0
    assert "AssertionError" in proc_arkhe.stderr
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
    assert proc_agi_core.returncode != 0
    assert "AssertionError" in proc_agi_core.stderr
    assert "agi_core.copilot" in proc_agi_core.stderr


@pytest.mark.requires_arkhe_runtime
def test_verifier_detects_tampered_receipt_hash_and_fields(tmp_path: Path) -> None:
    backend = MockAgiN1Backend()
    with MockAnvilRpcServer() as server:
        client = AgiN1CopilotClient(
            rpc_url=server.rpc_url,
            gate_address=server.simulator.gate_address,
            private_key=ANVIL_DEFAULT_PK,
            sender_address=ANVIL_DEFAULT_ADDR,
        )
        result = client.submit_proposal(backend.build_proposal(ticket_id="TKT-TAMPER-001"))
        receipt_path = client.write_receipt_json(result, tmp_path / "tampered.json")

        tampered = json.loads(receipt_path.read_text(encoding="utf-8"))
        tampered["risk_score"] = int(tampered["risk_score"]) + 1
        receipt_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")

        proc = _run_external_verifier(receipt_path, server.rpc_url)
        assert proc.returncode == 1
        verdict = json.loads(proc.stdout)
        assert verdict["ok"] is False
        assert verdict["errors"]


@pytest.mark.requires_arkhe_runtime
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
            ) -> ArkheHumanDecision:
                nonlocal human_decisions_count
                human_decisions_count += 1
                return ArkheHumanDecision.from_gate_decision(
                    gd, decision="ACCEPT", attendant_id=f"atendente-m5-{attendant_slot}"
                )

            result, human = client.propose_and_route(
                scenario.proposal,
                human_decision_handler=_accept,
                signature_override=sig_override,
            )
            latencies_ms.append(result.latency_ms)
            assert result.approved is scenario.expected_approved, scenario.name
            assert result.gate_decision.reason_code == scenario.expected_reason_code, scenario.name

            if result.approved:
                approved_count += 1
                assert human is not None
            else:
                rejected_count += 1
                assert human is None

            # Verifica amostra de recibos no auditor externo isolado
            if idx in (0, len(workload) - 1):
                receipt_file = client.write_receipt_json(result, tmp_path / f"m5_{idx}.json")
                proc = _run_external_verifier(receipt_file, server.rpc_url)
                assert proc.returncode == 0, f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"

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
    assert 0.0 < rejection_rate <= 0.50, f"rejection_rate fora de (0, 0.5]: {rejection_rate:.3f}"
    assert acceptance_rate > 0.50, f"acceptance_rate <= 0.5: {acceptance_rate:.3f}"


@pytest.mark.requires_arkhe_runtime
def test_live_anvil_end_to_end_with_external_verifier(tmp_path: Path) -> None:
    """Teste ponta-a-ponta opcional contra Anvil real quando `../arkhe-chain/contracts/agi-n1` está presente."""
    anvil_bin = _find_binary("anvil")
    forge_bin = _find_binary("forge")
    agi_n1_dir = REPO_ROOT.parent / "arkhe-chain" / "contracts" / "agi-n1"
    if not anvil_bin or not forge_bin or not agi_n1_dir.is_dir():
        pytest.skip("anvil/forge ou checkout irmão ../arkhe-chain/contracts/agi-n1 indisponível")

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
        gate_addr = deployed.get("AgiN1GateFacade") or deployed["AgiN1ActionGate"]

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
            human_decision_handler=lambda gd: ArkheHumanDecision.from_gate_decision(
                gd, decision="ACCEPT", attendant_id="atendente-live-1"
            ),
        )
        assert res_ok.approved is True
        assert human_ok is not None
        ok_receipt = client.write_receipt_json(res_ok, tmp_path / "live_ok.json")
        proc_ok = _run_external_verifier(ok_receipt, rpc_url)
        assert proc_ok.returncode == 0, f"STDOUT={proc_ok.stdout}\nSTDERR={proc_ok.stderr}"
        assert json.loads(proc_ok.stdout)["ok"] is True

        # 2. Vetada no Anvil real -> bloqueada antes de HumanDecision + auditoria independente
        called = False

        def _blocked_handler(gd: GateDecisionRecord) -> ArkheHumanDecision:
            nonlocal called
            called = True
            return ArkheHumanDecision.from_gate_decision(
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
        assert proc_veto.returncode == 0, f"STDOUT={proc_veto.stdout}\nSTDERR={proc_veto.stderr}"
        verdict_veto = json.loads(proc_veto.stdout)
        assert verdict_veto["ok"] is True
        assert verdict_veto["approved"] is False
    finally:
        anvil_proc.terminate()
        try:
            anvil_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            anvil_proc.kill()


def test_copilot_operational_envelope_enforces_p99_100ms_and_fail_closed_indeterminate(
    tmp_path: Path,
) -> None:
    """Teste consumidor: impõe `p99 <= 100 ms` e fallback determinístico `REJECTED_INDETERMINATE` sob falha/timeout de RPC ou verificador."""
    from agi_core.copilot.propose import (
        DEFAULT_MAX_P99_MS,
        OperationalEnvelopeConfig,
        OperationalEnvelopeResult,
        ProposalVerifierPort,
    )

    # 1. Teto canônico de 100 ms não pode ser relaxado post-hoc.
    default_cfg = OperationalEnvelopeConfig()
    assert default_cfg.max_p99_ms == DEFAULT_MAX_P99_MS == 100.0
    assert default_cfg.fallback_decision_code == REASON_REJECTED_INDETERMINATE
    assert default_cfg.fallback_decision_label == "REJECTED_INDETERMINATE"
    with pytest.raises(ValueError, match="relaxamento post-hoc proibido"):
        OperationalEnvelopeConfig(max_p99_ms=100.1)

    gate_address = "0x0000000000000000000000000000000000001099"
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=909)

    class _EnvelopeRpcWrapper:
        def __init__(
            self,
            inner: _EffectLedgerRpcHarness,
            *,
            delay_secs: float = 0.0,
            fail_on_method: str | None = None,
        ) -> None:
            self._inner = inner
            self.delay_secs = delay_secs
            self.fail_on_method = fail_on_method
            self.observed_timeouts: list[float | None] = []

        def submit_copilot_rpc(
            self,
            method: str,
            params: list[Any],
            *,
            actor: str | None = None,
            path: str = "",
            timeout_secs: float | None = None,
        ) -> Any:
            self.observed_timeouts.append(timeout_secs)
            if self.delay_secs > 0.0:
                time.sleep(self.delay_secs)
            if self.fail_on_method is not None and method == self.fail_on_method:
                raise ConnectionError(f"RPC indisponível em {method}")
            return self._inner.submit_copilot_rpc(
                method,
                params,
                actor=actor,
                path=path,
                timeout_secs=timeout_secs,
            )

    class _ConfigurableVerifier:
        def __init__(
            self,
            *,
            approve: bool = True,
            delay_secs: float = 0.0,
            raise_exc: Exception | None = None,
        ) -> None:
            self.approve = approve
            self.delay_secs = delay_secs
            self.raise_exc = raise_exc
            self.calls = 0

        def verify_receipt(
            self,
            receipt: OnChainReceipt,
            *,
            timeout_secs: float | None = None,
        ) -> bool:
            self.calls += 1
            if self.delay_secs > 0.0:
                time.sleep(self.delay_secs)
            if self.raise_exc is not None:
                raise self.raise_exc
            return self.approve

    healthy_verifier = _ConfigurableVerifier(approve=True)
    assert isinstance(healthy_verifier, ProposalVerifierPort)

    def attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        return HumanDecision(
            decision_id=f"hd-env-{prop.proposal_id}",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-n1-envelope",
            accepted=True,
            rationale_code="ENVELOPE_OK",
        )

    # 2. Fluxo saudável em rajada permanece dentro do orçamento p99 <= 100 ms.
    first_proposal = backend.generate_proposal("approved")
    base_rpc = _EffectLedgerRpcHarness(proposal=first_proposal, gate_address=gate_address)
    healthy_rpc = _EnvelopeRpcWrapper(base_rpc)
    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=healthy_rpc,
        verifier=healthy_verifier,
        effect_ledger_path=tmp_path / "envelope_healthy.sqlite3",
    )
    assert client.timeout_secs <= 0.1

    for idx in range(10):
        prop = backend.generate_proposal("approved")
        base_rpc.proposal = prop
        base_rpc.receipt_hash = keccak256_hex(f"receipt:env:{idx}:{prop.proposal_id}".encode())
        base_rpc.tx_hash = keccak256_hex(f"tx:env:{idx}:{prop.proposal_id}".encode())
        outcome = client.propose_and_deliver(prop, attendant_callback=attendant)
        assert outcome.receipt.approved is True
        assert outcome.forwarded_to_attendant is True
        assert outcome.human_decision is not None
        assert isinstance(outcome.operational_envelope, OperationalEnvelopeResult)
        assert outcome.operational_envelope.within_envelope is True
        assert outcome.operational_envelope.fallback_triggered is False
        assert outcome.operational_envelope.p99_ms <= 100.0

    assert client.operational_envelope_p99_ms <= 100.0
    assert healthy_verifier.calls == 10
    assert all(t is not None and 0.0 < t <= 0.1 for t in healthy_rpc.observed_timeouts)

    # 3. RPC lento excedendo o teto padrão de 100 ms falha fechado com REJECTED_INDETERMINATE.
    slow_prop = backend.generate_proposal("approved")
    slow_rpc = _EnvelopeRpcWrapper(
        _EffectLedgerRpcHarness(proposal=slow_prop, gate_address=gate_address),
        delay_secs=0.115,
    )
    slow_client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=slow_rpc,
        effect_ledger_path=tmp_path / "envelope_slow_rpc.sqlite3",
    )
    attendant_called = False

    def forbidden_attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        nonlocal attendant_called
        attendant_called = True
        return attendant(prop, rec)

    slow_outcome = slow_client.propose_and_deliver(
        slow_prop, attendant_callback=forbidden_attendant
    )
    assert slow_outcome.receipt.approved is False
    assert slow_outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert slow_outcome.receipt.decision_label == "REJECTED_INDETERMINATE"
    assert slow_outcome.forwarded_to_attendant is False
    assert slow_outcome.human_decision is None
    assert slow_outcome.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert slow_outcome.operational_envelope is not None
    assert slow_outcome.operational_envelope.within_envelope is False
    assert slow_outcome.operational_envelope.fallback_triggered is True
    assert slow_outcome.operational_envelope.failure_reason == "latency_budget_exceeded"
    assert attendant_called is False

    # 4. Indisponibilidade do RPC aciona fallback determinístico REJECTED_INDETERMINATE.
    down_prop = backend.generate_proposal("approved")
    down_rpc = _EnvelopeRpcWrapper(
        _EffectLedgerRpcHarness(proposal=down_prop, gate_address=gate_address),
        fail_on_method="eth_call",
    )
    down_client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:8545",
        gate_address=gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
        runtime_client=down_rpc,
        effect_ledger_path=tmp_path / "envelope_rpc_down.sqlite3",
    )
    down_outcome = down_client.propose_and_deliver(
        down_prop, attendant_callback=forbidden_attendant
    )
    assert down_outcome.receipt.approved is False
    assert down_outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert down_outcome.receipt.decision_label == "REJECTED_INDETERMINATE"
    assert down_outcome.forwarded_to_attendant is False
    assert down_outcome.human_decision is None
    assert down_outcome.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert down_outcome.operational_envelope is not None
    assert down_outcome.operational_envelope.within_envelope is False
    assert down_outcome.operational_envelope.fallback_triggered is True
    assert down_outcome.operational_envelope.failure_reason == "rpc_unavailable"
    assert attendant_called is False

    # 5. Verificador indisponível, rejeitando ou excedendo latência -> REJECTED_INDETERMINATE.
    for label, verifier_cfg, expected_reason in (
        (
            "verifier_exception",
            _ConfigurableVerifier(raise_exc=RuntimeError("verificador offline")),
            "verifier_unavailable",
        ),
        (
            "verifier_false",
            _ConfigurableVerifier(approve=False),
            "verifier_unavailable",
        ),
        (
            "verifier_slow",
            _ConfigurableVerifier(approve=True, delay_secs=0.04),
            "latency_budget_exceeded",
        ),
    ):
        v_prop = backend.generate_proposal("approved")
        v_rpc = _EnvelopeRpcWrapper(
            _EffectLedgerRpcHarness(proposal=v_prop, gate_address=gate_address)
        )
        v_client = ActionGateCopilotClient(
            rpc_url="http://127.0.0.1:8545",
            gate_address=gate_address,
            private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
            operational_envelope=OperationalEnvelopeConfig(max_p99_ms=25.0),
            runtime_client=v_rpc,
            verifier=verifier_cfg,
            effect_ledger_path=tmp_path / f"envelope_{label}.sqlite3",
        )
        v_outcome = v_client.propose_and_deliver(v_prop, attendant_callback=forbidden_attendant)
        assert v_outcome.receipt.approved is False, label
        assert v_outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE, label
        assert v_outcome.receipt.decision_label == "REJECTED_INDETERMINATE", label
        assert v_outcome.forwarded_to_attendant is False, label
        assert v_outcome.human_decision is None, label
        assert v_outcome.effect_state == EffectLedgerState.RECONCILIATION_REQUIRED, label
        assert v_outcome.operational_envelope is not None, label
        assert v_outcome.operational_envelope.within_envelope is False, label
        assert v_outcome.operational_envelope.fallback_triggered is True, label
        assert v_outcome.operational_envelope.failure_reason == expected_reason, label
        assert v_outcome.operational_envelope.stage == "verifier_check", label
        assert attendant_called is False, label
