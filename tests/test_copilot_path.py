"""Bateria M3/M5 do copiloto AGI-N1 em Anvil real com verificador isolado.

Valida:
1. Consumo determinístico da ABI JSON canônica `AgiN1ActionGate.json` + `manifest.json`
   (`agi-n1-abi-v1`) sem cópias de `.sol` no repositório.
2. Fluxo M3 ponta a ponta em processo `anvil` real (bytecode Solidity via `DeployLocal.s.sol`)
   até registro de `HumanDecision`.
3. Bloqueio fail-closed para rejeições (`SAFETY_VETO`, `REJECTED_INDETERMINATE`, política,
   evidência e assinatura inválida), garantindo que nenhuma proposta rejeitada chegue ao atendente.
4. Conformidade LGPD / Decreto 13.135/2026 (bloqueio de PII em texto claro e aliases mutáveis).
5. Auditoria independente via `scripts/verify_proposal_receipt.py` com
   `assert 'agi_core.copilot' not in sys.modules`.
6. Coleta e validação das métricas M5 em Anvil real (p50/p95/p99 <= 100ms, 0% < rejeição < 50%,
   `acceptance_rate` > 0.5).
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from agi_core.copilot.mock_backend import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    MockCopilotBackend,
)
from agi_core.copilot.propose import (
    ActionGateCopilotClient,
    encode_compute_signing_digest_calldata,
    encode_evaluate_calldata,
    encode_tuple,
    load_action_gate_abi,
    private_key_to_address,
    sign_digest_secp256k1,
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
    keccak256,
    keccak256_hex,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER_SCRIPT = REPO_ROOT / "scripts" / "verify_proposal_receipt.py"

# Chave privada determinística padrão da conta 0 do Anvil (uso exclusivo em testes locais).
ANVIL_ACCOUNT0_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
CHAIN_ID = 31337


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _enc_uint(val: int) -> bytes:
    return int(val).to_bytes(32, "big")


def _enc_bool(val: bool) -> bytes:
    return _enc_uint(1 if val else 0)


def _enc_address(addr: str) -> bytes:
    cleaned = addr[2:] if addr.startswith("0x") else addr
    return (b"\x00" * 12) + bytes.fromhex(cleaned)


def _enc_bytes32(hex_val: str) -> bytes:
    cleaned = hex_val[2:] if hex_val.startswith("0x") else hex_val
    return bytes.fromhex(cleaned)


def _enc_bytes(data: bytes) -> bytes:
    return _enc_uint(len(data)) + _pad32(data)


def _enc_string(text: str) -> bytes:
    return _enc_bytes(text.encode("utf-8"))


@dataclass(frozen=True)
class RealAnvilDeployment:
    """Instância real do processo `anvil` com contratos AGI-N1 implantados via `DeployLocal.s.sol`."""

    rpc_url: str
    verifier_address: str
    version_registry_address: str
    safety_plane_address: str
    gate_address: str
    indeterminate_gate_address: str


def _find_foundry_bin(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    candidate = Path.home() / ".foundry" / "bin" / name
    if candidate.is_file():
        return str(candidate)
    raise RuntimeError(
        f"Binário Foundry obrigatório não encontrado no PATH ou ~/.foundry/bin: {name}"
    )


def _find_arkhe_chain_agi_n1_dir() -> Path:
    env_dir = os.environ.get("ARKHE_CHAIN_DIR")
    candidates = [
        Path(env_dir) / "contracts" / "agi-n1" if env_dir else None,
        REPO_ROOT.parent / "arkhe-chain" / "contracts" / "agi-n1",
    ]
    for candidate in candidates:
        if candidate is not None and (candidate / "script" / "DeployLocal.s.sol").is_file():
            return candidate
    raise RuntimeError(
        "Diretório arkhe-chain/contracts/agi-n1 não encontrado; defina ARKHE_CHAIN_DIR."
    )


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _rpc_call(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"Erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def _send_and_wait_tx(
    rpc_url: str,
    *,
    sender: str,
    to: str | None,
    data: str,
    gas: str = "0x5b8d80",
) -> dict[str, Any]:
    tx: dict[str, Any] = {"from": sender, "data": data, "gas": gas}
    if to is not None:
        tx["to"] = to
    tx_hash = _rpc_call(rpc_url, "eth_sendTransaction", [tx])
    receipt = None
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        receipt = _rpc_call(rpc_url, "eth_getTransactionReceipt", [tx_hash])
        if receipt is not None:
            break
        time.sleep(0.002)
    if not isinstance(receipt, dict) or receipt.get("status") != "0x1":
        raise RuntimeError(f"Transação falhou no Anvil real: tx_hash={tx_hash}, receipt={receipt}")
    return receipt


def _fn_selector(signature: str) -> bytes:
    return keccak256(signature.encode("utf-8"))[:4]


def _start_real_anvil_deployment() -> tuple[subprocess.Popen[str], RealAnvilDeployment]:
    anvil_bin = _find_foundry_bin("anvil")
    forge_bin = _find_foundry_bin("forge")
    agi_n1_dir = _find_arkhe_chain_agi_n1_dir()
    port = _free_tcp_port()
    rpc_url = f"http://127.0.0.1:{port}"

    proc = subprocess.Popen(
        [
            anvil_bin,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--chain-id",
            str(CHAIN_ID),
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr_text = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Processo anvil encerrou inesperadamente: {stderr_text}")
        try:
            chain_id_hex = _rpc_call(rpc_url, "eth_chainId", [], timeout_secs=1.0)
            if int(str(chain_id_hex), 16) == CHAIN_ID:
                break
        except Exception:
            time.sleep(0.05)
    else:
        proc.terminate()
        raise RuntimeError(f"Timeout aguardando Anvil real em {rpc_url}")

    deploy = subprocess.run(
        [
            forge_bin,
            "script",
            "script/DeployLocal.s.sol:DeployLocal",
            "--rpc-url",
            rpc_url,
            "--broadcast",
        ],
        cwd=agi_n1_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if deploy.returncode != 0:
        proc.terminate()
        raise RuntimeError(
            f"Falha ao implantar DeployLocal.s.sol no Anvil real:\nSTDOUT:\n{deploy.stdout}\nSTDERR:\n{deploy.stderr}"
        )

    combined_out = f"{deploy.stdout}\n{deploy.stderr}"
    addr_patterns = {
        "verifier": r"verifier:\s+contract ECDSAVerifier\s+(0x[0-9a-fA-F]{40})",
        "version_registry": r"versionRegistry:\s+contract ModelVersionRegistry\s+(0x[0-9a-fA-F]{40})",
        "safety_plane": r"safetyPlane:\s+contract AgiN1SafetyPlane\s+(0x[0-9a-fA-F]{40})",
        "gate": r"gate:\s+contract AgiN1ActionGate\s+(0x[0-9a-fA-F]{40})",
    }
    addrs: dict[str, str] = {}
    for key, pat in addr_patterns.items():
        match = re.search(pat, combined_out)
        if not match:
            proc.terminate()
            raise RuntimeError(f"Endereço {key} não encontrado na saída de DeployLocal.s.sol")
        addrs[key] = match.group(1).lower()

    admin_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)

    # Registra e promove o modelo padrão do copiloto N1 no ModelVersionRegistry real.
    reg_calldata = (
        "0x"
        + (
            _fn_selector("registerModel(string,string,address)")
            + encode_tuple(
                [
                    (True, _enc_string(DEFAULT_MODEL_NAME)),
                    (True, _enc_string(DEFAULT_MODEL_VERSION)),
                    (False, _enc_address("0x0000000000000000000000000000000000002001")),
                ]
            )
        ).hex()
    )
    _send_and_wait_tx(rpc_url, sender=admin_addr, to=addrs["version_registry"], data=reg_calldata)

    promote_calldata = (
        "0x"
        + (
            _fn_selector("promote(string,string)")
            + encode_tuple(
                [
                    (True, _enc_string(DEFAULT_MODEL_NAME)),
                    (True, _enc_string(DEFAULT_MODEL_VERSION)),
                ]
            )
        ).hex()
    )
    _send_and_wait_tx(
        rpc_url, sender=admin_addr, to=addrs["version_registry"], data=promote_calldata
    )

    # Configura allowlists do SafetyPlane e do AgiN1ActionGate para o workload M3/M5.
    for action_name in ("reset_session_token", "override_billing_tier"):
        allow_sp_data = (
            "0x"
            + (
                _fn_selector("setActionTypeAllowed(bytes32,bool)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(keccak256_hex(action_name.encode("utf-8")))),
                        (False, _enc_bool(True)),
                    ]
                )
            ).hex()
        )
        _send_and_wait_tx(rpc_url, sender=admin_addr, to=addrs["safety_plane"], data=allow_sp_data)

    allow_write_data = (
        "0x"
        + (
            _fn_selector("setWriteActionAllowed(bytes32,bool)")
            + encode_tuple(
                [
                    (False, _enc_bytes32(keccak256_hex(b"reset_session_token"))),
                    (False, _enc_bool(True)),
                ]
            )
        ).hex()
    )
    _send_and_wait_tx(rpc_url, sender=admin_addr, to=addrs["gate"], data=allow_write_data)

    # Implanta uma segunda instância real de AgiN1ActionGate apontando para um SafetyPlane sem bytecode
    # para validar REJECTED_INDETERMINATE fail-closed diretamente no bytecode Solidity em Anvil real.
    gate_artifact = json.loads(
        (agi_n1_dir / "out" / "AgiN1ActionGate.sol" / "AgiN1ActionGate.json").read_text(
            encoding="utf-8"
        )
    )
    bytecode_hex = str(gate_artifact["bytecode"]["object"])
    if bytecode_hex.startswith("0x"):
        bytecode_hex = bytecode_hex[2:]
    ctor_args = encode_tuple(
        [
            (False, _enc_address(addrs["verifier"])),
            (False, _enc_address(addrs["version_registry"])),
            (False, _enc_address("0x000000000000000000000000000000000000dead")),
            (False, _enc_bytes32(keccak256_hex(b"agi-n1-policy-stage0"))),
            (True, _enc_string("0.1.0")),
            (False, _enc_uint(5000)),
            (False, _enc_uint(8000)),
            (False, _enc_uint(1)),
        ]
    )
    indeterminate_receipt = _send_and_wait_tx(
        rpc_url,
        sender=admin_addr,
        to=None,
        data="0x" + bytecode_hex + ctor_args.hex(),
    )
    indeterminate_gate = str(indeterminate_receipt["contractAddress"]).lower()

    return proc, RealAnvilDeployment(
        rpc_url=rpc_url,
        verifier_address=addrs["verifier"],
        version_registry_address=addrs["version_registry"],
        safety_plane_address=addrs["safety_plane"],
        gate_address=addrs["gate"],
        indeterminate_gate_address=indeterminate_gate,
    )


@pytest.fixture(scope="module")
def real_anvil_deployment() -> RealAnvilDeployment:
    """Inicia processo `anvil` real e implanta os contratos AGI-N1 via `DeployLocal.s.sol`."""
    proc, deployment = _start_real_anvil_deployment()
    try:
        yield deployment
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture()
def rpc_transport_error_url() -> str:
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


@pytest.fixture()
def anvil_rpc_url(real_anvil_deployment: RealAnvilDeployment) -> str:
    """Retorna a URL JSON-RPC do processo `anvil` real implantado via `DeployLocal.s.sol`."""
    return real_anvil_deployment.rpc_url


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    rank = max(0, min(len(sorted_values) - 1, math.ceil((pct / 100.0) * len(sorted_values)) - 1))
    return sorted_values[rank]


def test_abi_integrity_and_no_solidity_duplication(tmp_path: Path) -> None:
    """Confirma ABI JSON válida (`agi-n1-abi-v1`), `manifest.json` íntegro e ausência de cópias `.sol`."""
    bundle = load_action_gate_abi()
    assert bundle["schema_version"] == "agi-n1-abi-v1"
    assert bundle["contract"] == "AgiN1ActionGate"
    assert len(bundle["abi_sha256"]) == 64
    assert len(bundle["file_sha256"]) == 64
    assert "computeSigningDigest" in bundle["selectors"]
    assert "evaluate" in bundle["selectors"]
    assert "ReceiptSealed" in bundle["event_topics"]
    assert "ReceiptComplianceSealed" in bundle["event_topics"]

    abi_dir = REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "copilot" / "abi"
    manifest = json.loads((abi_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "agi-n1-abi-v1"
    entry = manifest["contracts"]["AgiN1ActionGate"]
    assert entry["file"] == "AgiN1ActionGate.json"
    assert entry["abi_sha256"] == bundle["abi_sha256"]
    assert entry["file_sha256"] == bundle["file_sha256"]

    # Adulteração em manifest.json deve ser rejeitada pelo loader.
    tampered_abi = tmp_path / "AgiN1ActionGate.json"
    tampered_abi.write_bytes((abi_dir / "AgiN1ActionGate.json").read_bytes())
    tampered_manifest = tmp_path / "manifest.json"
    bad_manifest = json.loads((abi_dir / "manifest.json").read_text(encoding="utf-8"))
    bad_manifest["contracts"]["AgiN1ActionGate"]["file_sha256"] = "0" * 64
    tampered_manifest.write_text(json.dumps(bad_manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="file_sha256"):
        load_action_gate_abi(tampered_abi, tampered_manifest)

    obsolete_abi = (
        REPO_ROOT / "packages" / "agi-core" / "agi_core" / "abi" / "AgiN1ActionGate.abi.json"
    )
    assert not obsolete_abi.exists(), f"Cópia obsoleta ainda presente: {obsolete_abi}"

    forbidden_sol = [
        p
        for p in REPO_ROOT.rglob("*.sol")
        if p.name
        in {"ActionGate.sol", "AgiN1ActionGate.sol", "SafetyPlane.sol", "AgiN1SafetyPlane.sol"}
        and "archive" not in p.parts
    ]
    assert forbidden_sol == [], f"Cópias proibidas de Solidity encontradas: {forbidden_sol}"


def test_contract_compute_digest_evaluate_and_receipt_sealed_on_real_anvil(
    real_anvil_deployment: RealAnvilDeployment,
) -> None:
    """Teste de contrato executando computeSigningDigest, evaluate e ReceiptSealed no Anvil real."""
    rpc_url = real_anvil_deployment.rpc_url
    gate_address = real_anvil_deployment.gate_address

    abi_bundle = load_action_gate_abi()
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=909)
    proposal = backend.generate_proposal("approved")

    digest_calldata = encode_compute_signing_digest_calldata(
        proposal.context_hash,
        proposal.payload,
        abi_bundle["selectors"]["computeSigningDigest"],
    )
    digest_hex = _rpc_call(
        rpc_url, "eth_call", [{"to": gate_address, "data": digest_calldata}, "latest"]
    )
    assert isinstance(digest_hex, str) and len(digest_hex) == 66

    sig = sign_digest_secp256k1(ANVIL_ACCOUNT0_PRIVATE_KEY, digest_hex)
    eval_calldata = encode_evaluate_calldata(proposal, sig, abi_bundle["selectors"]["evaluate"])
    eval_raw = _rpc_call(
        rpc_url,
        "eth_call",
        [{"from": signer_addr, "to": gate_address, "data": eval_calldata}, "latest"],
    )
    assert isinstance(eval_raw, str) and eval_raw.startswith("0x") and len(eval_raw) > 2

    receipt = _send_and_wait_tx(rpc_url, sender=signer_addr, to=gate_address, data=eval_calldata)
    receipt_sealed_topic0 = abi_bundle["event_topics"]["ReceiptSealed"]
    matching_logs = [
        log
        for log in receipt.get("logs", [])
        if log.get("address", "").lower() == gate_address
        and log.get("topics")
        and str(log["topics"][0]).lower() == receipt_sealed_topic0
    ]
    assert len(matching_logs) == 1
    assert str(matching_logs[0]["topics"][2]).lower() == proposal.context_hash
    assert str(matching_logs[0]["topics"][3]).lower() == REASON_APPROVED


def test_consumer_seam_14_field_receipt_and_fail_closed_on_real_anvil(
    real_anvil_deployment: RealAnvilDeployment,
    tmp_path: Path,
) -> None:
    """Teste de costura no consumidor (ActionGateCopilotClient e verify_proposal_receipt.py) sobre Anvil real."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=919)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_deployment.rpc_url,
        gate_address=real_anvil_deployment.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    proposal = backend.generate_proposal("approved")
    outcome = client.propose_and_deliver(proposal)

    rec = outcome.receipt
    assert rec.approved is True
    assert rec.decision_code == REASON_APPROVED
    assert rec.consent_scope == proposal.consent_scope
    assert rec.pii_commitment != ZERO_BYTES32
    assert rec.regulatory_trail_hash != ZERO_BYTES32
    expected_pinned_model_id = keccak256_hex(
        encode_tuple(
            [
                (True, _enc_string(DEFAULT_MODEL_NAME)),
                (True, _enc_string(DEFAULT_MODEL_VERSION)),
            ]
        )
    )
    assert rec.pinned_model_id == expected_pinned_model_id

    # Validação do recibo real de 14 campos via scripts/verify_proposal_receipt.py isolado.
    receipt_file = tmp_path / "real_anvil_14_fields.json"
    receipt_file.write_text(json.dumps(rec.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFIER_SCRIPT),
            "--receipt",
            str(receipt_file),
            "--rpc-url",
            real_anvil_deployment.rpc_url,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Verificador falhou no recibo real de 14 campos: {proc.stderr}"
    assert "agi_core.copilot_loaded=False" in proc.stdout

    # Adulteração em qualquer um dos 4 novos campos deve falhar fail-closed.
    for field_name in (
        "consent_scope",
        "pii_commitment",
        "regulatory_trail_hash",
        "pinned_model_id",
    ):
        tampered = rec.to_dict()
        tampered[field_name] = "0x" + ("99" * 32)
        tampered_file = tmp_path / f"tampered_{field_name}.json"
        tampered_file.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        tampered_proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(tampered_file),
                "--rpc-url",
                real_anvil_deployment.rpc_url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert tampered_proc.returncode != 0, (
            f"Verificador deveria falhar ao adulterar {field_name}"
        )

    # Falha fail-closed on-chain (REJECTED_INDETERMINATE) com SafetyPlane indisponível no Anvil real.
    indeterminate_client = ActionGateCopilotClient(
        rpc_url=real_anvil_deployment.rpc_url,
        gate_address=real_anvil_deployment.indeterminate_gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    indet_outcome = indeterminate_client.propose_and_deliver(backend.generate_proposal("approved"))
    assert indet_outcome.receipt.approved is False
    assert indet_outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert indet_outcome.forwarded_to_attendant is False
    assert indet_outcome.human_decision is None


def test_transport_error_fails_closed_indeterminate(
    rpc_transport_error_url: str,
    real_anvil_deployment: RealAnvilDeployment,
) -> None:
    """Erro de transporte HTTP 503 retorna REJECTED_INDETERMINATE em modo fail-closed."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=929)
    client = ActionGateCopilotClient(
        rpc_url=rpc_transport_error_url,
        gate_address=real_anvil_deployment.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
    assert outcome.receipt.approved is False
    assert outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert outcome.forwarded_to_attendant is False
    assert outcome.human_decision is None


def test_m3_approved_proposal_reaches_attendant_and_records_human_decision(
    anvil_rpc_url: str,
    real_anvil_deployment: RealAnvilDeployment,
) -> None:
    """Fluxo M3 aprovado: proposta assinada passa em G1->G4 no Anvil real e chega ao atendente N1."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=101)
    client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.gate_address,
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
    assert outcome.forwarded_to_attendant is True
    assert delivered == [proposal.proposal_id]
    assert outcome.human_decision is not None
    assert outcome.human_decision.accepted is True
    assert outcome.human_decision.receipt_hash == outcome.receipt.receipt_hash


def test_rejected_and_indeterminate_proposals_never_reach_attendant(
    anvil_rpc_url: str,
    real_anvil_deployment: RealAnvilDeployment,
) -> None:
    """Nenhuma proposta rejeitada, `SAFETY_VETO` ou `REJECTED_INDETERMINATE` chega ao atendente."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=202)
    client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    indeterminate_client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.indeterminate_gate_address,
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


def test_isolated_verifier_validates_and_rejects_tampering(
    anvil_rpc_url: str,
    real_anvil_deployment: RealAnvilDeployment,
    tmp_path: Path,
) -> None:
    """Executa `scripts/verify_proposal_receipt.py` em processo isolado sobre recibos reais do Anvil."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=303)
    client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.gate_address,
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
                anvil_rpc_url,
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
                anvil_rpc_url,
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


def test_m5_metrics_latency_rejection_and_acceptance_rate(
    anvil_rpc_url: str,
    real_anvil_deployment: RealAnvilDeployment,
    tmp_path: Path,
) -> None:
    """Coleta métricas M5 em Anvil real: p50/p95/p99 <= 100ms, 0% < rejeição < 50% e acceptance_rate > 0.5."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=505)
    client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.gate_address,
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
        outcome = client.propose_and_deliver(proposal, attendant_callback=attendant)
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

    # Valida um recibo aprovado do lote M5 com o verificador isolado.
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
            anvil_rpc_url,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_proc.returncode == 0, verify_proc.stderr
