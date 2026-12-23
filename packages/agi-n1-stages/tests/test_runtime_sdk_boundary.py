"""Testes de fronteira do SDK canônico `runtime_client.py` nos pacotes de runtime/N1.

Garante que:
1. Nenhuma chamada direta a `urllib.request.urlopen` (ou `urllib.request.Request`) exista fora
   de `packages/agi-core/src/agi_core/runtime_client.py` nos pacotes de runtime/N1.
2. `agi_n1_stages.runtime_client` atua apenas como shim fino de re-exportação para
   `agi_core.runtime_client` (sem duplicar implementação ou chamadas HTTP).
3. `HttpN1EpisodicReader` e `ActionGateCopilotClient`/`_json_rpc` roteiam integralmente pelo
   cliente canônico `HttpRuntimeClient` com token delegado HMAC-SHA256 e timeout fail-closed.
4. O detector AST falha imediatamente se qualquer chamada direta `urllib.request.urlopen`
   for reintroduzida.

NOTA DE ISOLAMENTO TCB:
Este módulo nunca importa `agi_core.runtime_client`, `agi_n1_stages.runtime_client` ou
`agi_n1_stages.episodic` no processo pai do `pytest`, executando as asserções de runtime em
subprocessos isolados para não contaminar `sys.modules` dos testes do verificador TCB.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
_SRC_PATHS: tuple[str, ...] = (
    str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
    str(REPO_ROOT / "packages" / "agi-core" / "src"),
)

CANONICAL_RUNTIME_CLIENT = (
    REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "runtime_client.py"
).resolve()

RUNTIME_N1_PACKAGE_DIRS: tuple[Path, ...] = (
    REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    REPO_ROOT / "packages" / "agi-core" / "src",
)

FORBIDDEN_URLLIB_REQUEST_ATTRS: frozenset[str] = frozenset({"urlopen", "Request"})


def _run_isolated_python(script: str, *, context: str) -> None:
    """Executa verificações dependentes de `runtime_client` em subprocesso Python isolado."""
    bootstrap = (
        "import sys\n"
        f"for _p in {_SRC_PATHS!r}:\n"
        "    if _p not in sys.path:\n"
        "        sys.path.insert(0, _p)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", bootstrap + script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, (
        f"Subprocesso isolado ({context}) falhou:\n"
        f"STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    )


def _find_ad_hoc_urllib_calls(source: str, *, filename: str) -> list[str]:
    """Inspeciona a AST de um módulo Python e retorna violações de `urllib.request` ad-hoc."""
    tree = ast.parse(source, filename=filename)
    violations: list[str] = []
    urllib_request_aliases: set[str] = set()
    urllib_root_aliases: set[str] = set()
    imported_forbidden_names: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name
                if alias.name == "urllib.request":
                    urllib_request_aliases.add(local_name)
                    if alias.asname is None:
                        urllib_root_aliases.add("urllib")
                    violations.append(f"{filename}:{node.lineno}: import direto '{alias.name}'")
                elif alias.name == "urllib":
                    urllib_root_aliases.add(local_name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "urllib.request":
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    if alias.name in FORBIDDEN_URLLIB_REQUEST_ATTRS or alias.name == "*":
                        imported_forbidden_names.add(local_name)
                        violations.append(
                            f"{filename}:{node.lineno}: from urllib.request import {alias.name}"
                        )
            elif mod == "urllib":
                for alias in node.names:
                    if alias.name == "request":
                        local_name = alias.asname or alias.name
                        urllib_request_aliases.add(local_name)
                        violations.append(f"{filename}:{node.lineno}: from urllib import request")

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in imported_forbidden_names:
            violations.append(f"{filename}:{node.lineno}: chamada direta '{func.id}(...)'")
        elif isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_URLLIB_REQUEST_ATTRS:
            target = func.value
            if isinstance(target, ast.Name) and target.id in urllib_request_aliases:
                violations.append(
                    f"{filename}:{node.lineno}: chamada direta '{target.id}.{func.attr}(...)'"
                )
            elif (
                isinstance(target, ast.Attribute)
                and target.attr == "request"
                and isinstance(target.value, ast.Name)
                and target.value.id in urllib_root_aliases
            ):
                violations.append(
                    f"{filename}:{node.lineno}: chamada direta '{target.value.id}.request.{func.attr}(...)'"
                )

    return violations


def test_no_ad_hoc_urllib_calls_bypass_runtime_client() -> None:
    """Garante zero chamadas `urllib.request.urlopen` fora de `runtime_client.py` nos pacotes de runtime/N1."""
    # Prova negativa: o detector deve falhar se qualquer chamada direta for reintroduzida.
    synthetic_samples = (
        "import urllib.request\nurllib.request.urlopen('http://127.0.0.1:8080')\n",
        "from urllib.request import urlopen\nurlopen('http://127.0.0.1:8080')\n",
        "import urllib\nurllib.request.urlopen('http://127.0.0.1:8080')\n",
    )
    for idx, sample in enumerate(synthetic_samples):
        detected = _find_ad_hoc_urllib_calls(sample, filename=f"<synthetic-{idx}>")
        assert detected, f"Detector de fronteira falhou em capturar chamada ad-hoc #{idx}"

    violations: list[str] = []
    scanned_files = 0
    for pkg_dir in RUNTIME_N1_PACKAGE_DIRS:
        assert pkg_dir.is_dir(), f"Diretório esperado ausente: {pkg_dir}"
        for py_file in sorted(pkg_dir.rglob("*.py")):
            if py_file.resolve() == CANONICAL_RUNTIME_CLIENT:
                continue
            scanned_files += 1
            rel = str(py_file.relative_to(REPO_ROOT))
            source = py_file.read_text(encoding="utf-8")
            violations.extend(_find_ad_hoc_urllib_calls(source, filename=rel))

    assert scanned_files > 0
    assert not violations, (
        "Chamadas urllib.request ad-hoc detectadas fora de runtime_client.py:\n"
        + "\n".join(violations)
    )

    _run_isolated_python(
        """
from agi_core import runtime_client as canonical_runtime_client
from agi_n1_stages import runtime_client as stages_runtime_client_shim

assert stages_runtime_client_shim.__all__ == canonical_runtime_client.__all__, (
    f"__all__ divergente: {stages_runtime_client_shim.__all__!r} != {canonical_runtime_client.__all__!r}"
)
for symbol in canonical_runtime_client.__all__:
    assert getattr(stages_runtime_client_shim, symbol) is getattr(
        canonical_runtime_client, symbol
    ), f"Shim agi_n1_stages.runtime_client divergiu de agi_core.runtime_client em {symbol}"
""",
        context="shim_parity",
    )


def test_episodic_reader_uses_canonical_runtime_client_with_hmac_and_fail_closed_timeout() -> None:
    """Valida em subprocesso isolado que `HttpN1EpisodicReader` usa HMAC-SHA256 e timeout fail-closed."""
    _run_isolated_python(
        """
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from agi_n1_stages.episodic import (
    REASON_OK,
    REASON_REJECTED_INDETERMINATE,
    HttpN1EpisodicReader,
)
from agi_n1_stages.runtime_client import (
    HttpRuntimeClient,
    RuntimeClientError,
    RuntimeEvidencePort,
    RuntimeHandoffPort,
    verify_delegated_runtime_token,
)


def _h(label: str) -> str:
    return "0x" + hashlib.sha256(label.encode("utf-8")).hexdigest()


delegation_key = b"quadratic-agi-episodic-sdk-secret-32b"
captured: list[dict[str, Any]] = []
server_mode = {"delay": 0.0}

prop_hash = _h("prop-episodic-sdk-1")
sample_episode = {
    "record_hash": _h("rec-episodic-sdk-1"),
    "proposal_hash": prop_hash,
    "intent_category": "redefinicao_acesso",
    "consent_scope": "consent-n1-v1",
    "mmr_root": _h("mmr-episodic-sdk-1"),
    "evm_tx_hash": _h("tx-episodic-sdk-1"),
    "evm_block_number": 9001,
    "finalized_onchain": True,
    "human_decision": {
        "proposal_hash": prop_hash,
        "decision_type": "APPROVE",
        "operator_id_hash": _h("op-sdk-1"),
        "rationale_hash": _h("rat-sdk-1"),
        "decided_at": 1_760_000_000,
        "signature_verified": True,
    },
}


class _EpisodicHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if server_mode["delay"] > 0:
            time.sleep(server_mode["delay"])
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"code":"AUTH_REQUIRED"}')
            return
        token = auth[len("Bearer ") :].strip()
        try:
            claims = verify_delegated_runtime_token(token, delegation_key)
        except Exception:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"code":"AUTH_INVALID"}')
            return
        captured.append({"path": self.path, "actor": claims["tenant_id"]})
        payload = json.dumps({"receipts": [sample_episode]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


server = ThreadingHTTPServer(("127.0.0.1", 0), _EpisodicHandler)
port = server.server_address[1]
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()

try:
    client = HttpRuntimeClient(
        base_url=f"http://127.0.0.1:{port}",
        delegation_key=delegation_key,
        actor="n1-episodic-tenant",
        timeout_secs=2.0,
    )
    assert isinstance(client, RuntimeEvidencePort)
    assert isinstance(client, RuntimeHandoffPort)

    # Timeout inválido deve falhar fechado na construção.
    try:
        HttpRuntimeClient(
            base_url=f"http://127.0.0.1:{port}",
            delegation_key=delegation_key,
            timeout_secs=0.0,
        )
        raise AssertionError("Esperava RuntimeClientError para timeout_secs=0.0")
    except RuntimeClientError as exc:
        assert "timeout_secs" in str(exc)

    # Sem delegation_key (nem runtime_client) falha fechado.
    try:
        HttpN1EpisodicReader(f"http://127.0.0.1:{port}", delegation_key="")
        raise AssertionError("Esperava RuntimeClientError sem delegation_key")
    except RuntimeClientError as exc:
        assert "FAIL_CLOSED" in str(exc)

    reader = HttpN1EpisodicReader(
        f"http://127.0.0.1:{port}",
        delegation_key=delegation_key,
        actor="n1-episodic-tenant",
        timeout_secs=2.0,
    )
    result = reader.query_finalized_n1_episodes(
        intent_category="redefinicao_acesso",
        consent_scope="consent-n1-v1",
        limit=4,
    )
    assert result.available is True
    assert result.reason_code == REASON_OK
    assert len(result.episodes) == 1
    assert result.episodes[0].proposal_hash == prop_hash
    assert captured and captured[0]["actor"] == "n1-episodic-tenant"
    assert "require_onchain_finality=true" in captured[0]["path"]
    assert "goal=redefinicao_acesso" in captured[0]["path"]

    # Chave HMAC inválida deve retornar REJECTED_INDETERMINATE fail-closed.
    bad_reader = HttpN1EpisodicReader(
        f"http://127.0.0.1:{port}",
        delegation_key=b"wrong-secret-key",
        actor="n1-episodic-tenant",
        timeout_secs=2.0,
    )
    bad_result = bad_reader.query_finalized_n1_episodes(intent_category="redefinicao_acesso")
    assert bad_result.available is False
    assert bad_result.reason_code == REASON_REJECTED_INDETERMINATE

    # Timeout excedido deve falhar fechado em REJECTED_INDETERMINATE.
    server_mode["delay"] = 0.25
    slow_reader = HttpN1EpisodicReader(
        f"http://127.0.0.1:{port}",
        delegation_key=delegation_key,
        actor="n1-episodic-tenant",
        timeout_secs=0.05,
    )
    timeout_result = slow_reader.query_finalized_n1_episodes(
        intent_category="redefinicao_acesso"
    )
    assert timeout_result.available is False
    assert timeout_result.reason_code == REASON_REJECTED_INDETERMINATE
finally:
    server.shutdown()
    server.server_close()
""",
        context="episodic_reader_hmac_timeout",
    )


def test_copilot_rpc_routes_through_runtime_client_with_hmac_and_fail_closed_timeout() -> None:
    """Valida em subprocesso isolado (preservando TCB) que `propose._json_rpc` usa HMAC-SHA256 e timeout fail-closed."""
    _run_isolated_python(
        """
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from agi_core.copilot.propose import _json_rpc
from agi_n1_stages.runtime_client import (
    RuntimeClientError,
    verify_delegated_runtime_token,
)

delegation_key = b"quadratic-agi-copilot-rpc-secret-32b"
captured: list[dict[str, Any]] = []
server_mode = {"delay": 0.0}


class _RpcHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        if server_mode["delay"] > 0:
            time.sleep(server_mode["delay"])
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"code":"AUTH_REQUIRED"}')
            return
        token = auth[len("Bearer ") :].strip()
        try:
            claims = verify_delegated_runtime_token(token, delegation_key)
        except Exception:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"code":"AUTH_INVALID"}')
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        captured.append({"actor": claims["tenant_id"], "method": body.get("method")})
        resp = json.dumps({"jsonrpc": "2.0", "id": 1, "result": "0x7a69"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


server = ThreadingHTTPServer(("127.0.0.1", 0), _RpcHandler)
port = server.server_address[1]
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()

try:
    # 1. Chamada autenticada com HMAC-SHA256 delegado deve retornar resultado esperado.
    res = _json_rpc(
        f"http://127.0.0.1:{port}",
        "eth_chainId",
        [],
        timeout_secs=2.0,
        delegation_key=delegation_key.decode("ascii"),
        actor="n1-copilot-rpc-actor",
    )
    assert res == "0x7a69", f"resultado inesperado: {res!r}"
    assert captured == [{"actor": "n1-copilot-rpc-actor", "method": "eth_chainId"}]

    # 2. Chave inválida deve falhar fechado com RuntimeClientError (HTTP 401).
    try:
        _json_rpc(
            f"http://127.0.0.1:{port}",
            "eth_chainId",
            [],
            timeout_secs=2.0,
            delegation_key="chave-incorreta",
            actor="n1-copilot-rpc-actor",
        )
        raise AssertionError("Esperava falha fail-closed com chave HMAC inválida")
    except RuntimeClientError:
        pass

    # 3. RPC não-loopback sem chave delegada deve falhar fechado.
    try:
        _json_rpc("https://rpc.externo.invalido", "eth_chainId", [], timeout_secs=1.0)
        raise AssertionError("Esperava falha fail-closed para RPC remoto sem chave delegada")
    except RuntimeClientError:
        pass

    # 4. Timeout <= 0 deve falhar fechado.
    try:
        _json_rpc(
            f"http://127.0.0.1:{port}",
            "eth_chainId",
            [],
            timeout_secs=0.0,
            delegation_key=delegation_key.decode("ascii"),
        )
        raise AssertionError("Esperava falha fail-closed para timeout <= 0")
    except RuntimeClientError:
        pass

    # 5. Timeout excedido deve falhar fechado com RuntimeClientError.
    server_mode["delay"] = 0.25
    try:
        _json_rpc(
            f"http://127.0.0.1:{port}",
            "eth_chainId",
            [],
            timeout_secs=0.05,
            delegation_key=delegation_key.decode("ascii"),
        )
        raise AssertionError("Esperava RuntimeClientError em timeout excedido")
    except RuntimeClientError:
        pass
finally:
    server.shutdown()
    server.server_close()
""",
        context="copilot_rpc_hmac_timeout",
    )


def test_stage2_telemetry_mlflow_routes_through_runtime_client_with_hmac_and_fail_closed() -> None:
    """Valida em subprocesso isolado que telemetria MLflow de `telemetry.py` usa `HttpRuntimeClient` com HMAC-SHA256 e fail-closed."""
    _run_isolated_python(
        """
import hashlib
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from agi_n1_stages.runtime_client import (
    RuntimeClientError,
    verify_delegated_runtime_token,
)
from agi_n1_stages.telemetry import (
    TicketTelemetryRecord,
    _mlflow_http_json,
    compute_stage2_telemetry,
)


def _h(label: str) -> str:
    return "0x" + hashlib.sha256(label.encode("utf-8")).hexdigest()


delegation_key = b"quadratic-agi-telemetry-sdk-secret-32b"
captured: list[dict[str, Any]] = []
server_mode = {"delay": 0.0}


class _MlflowAuthHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def _check_auth(self) -> dict[str, Any] | None:
        if server_mode["delay"] > 0:
            time.sleep(server_mode["delay"])
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"code":"AUTH_REQUIRED"}')
            return None
        token = auth[len("Bearer ") :].strip()
        try:
            return verify_delegated_runtime_token(token, delegation_key)
        except Exception:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"code":"AUTH_INVALID"}')
            return None

    def _send(self, code: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        claims = self._check_auth()
        if claims is None:
            return
        captured.append({"method": "GET", "path": self.path, "actor": claims["tenant_id"]})
        self._send(404, {"error_code": "RESOURCE_DOES_NOT_EXIST"})

    def do_POST(self) -> None:
        claims = self._check_auth()
        if claims is None:
            return
        length = int(self.headers.get("Content-Length", "0"))
        _ = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        captured.append({"method": "POST", "path": self.path, "actor": claims["tenant_id"]})
        if self.path.endswith("/experiments/create"):
            self._send(200, {"experiment_id": "exp-sdk-1"})
        elif self.path.endswith("/runs/create"):
            self._send(200, {"run": {"info": {"run_id": "run-sdk-1"}}})
        else:
            self._send(200, {})


server = ThreadingHTTPServer(("127.0.0.1", 0), _MlflowAuthHandler)
port = server.server_address[1]
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()

records = [
    TicketTelemetryRecord(
        ticket_id="TKT-SDK-1",
        mode="assisted",
        escalated=False,
        baseline_aht_seconds=120.0,
        assisted_aht_seconds=60.0,
        receipt_hash=_h("rec-telemetry-sdk-1"),
        predicted_confidence=0.9,
        predicted_uncertainty=0.1,
        outcome_correct=True,
    ),
    TicketTelemetryRecord(
        ticket_id="TKT-SDK-2",
        mode="escalated",
        escalated=True,
        baseline_aht_seconds=120.0,
        assisted_aht_seconds=80.0,
        receipt_hash=_h("rec-telemetry-sdk-2"),
        predicted_confidence=0.8,
        predicted_uncertainty=0.2,
        outcome_correct=True,
    ),
]

try:
    # 1. Endpoint não-loopback sem ARKHE_RUNTIME_DELEGATION_KEY deve falhar fechado.
    os.environ.pop("ARKHE_RUNTIME_DELEGATION_KEY", None)
    try:
        compute_stage2_telemetry(
            records,
            mlflow_tracking_uri="https://mlflow.externo.invalido",
            run_id="stage2-sdk-remote-fail",
            recorded_at=1_760_400_000,
        )
        raise AssertionError("Esperava RuntimeClientError para endpoint remoto sem chave")
    except RuntimeClientError as exc:
        assert "FAIL_CLOSED" in str(exc)

    # 2. Chamada autenticada via ARKHE_RUNTIME_DELEGATION_KEY envia HMAC-SHA256 válido.
    os.environ["ARKHE_RUNTIME_DELEGATION_KEY"] = delegation_key.decode("ascii")
    compute_stage2_telemetry(
        records,
        mlflow_tracking_uri=f"http://127.0.0.1:{port}",
        run_id="stage2-sdk-ok",
        recorded_at=1_760_400_001,
    )
    assert len(captured) == 5
    assert all(entry["actor"] == "quadratic-agi-n1-telemetry" for entry in captured)

    # 3. Chave HMAC inválida deve falhar fechado com RuntimeClientError (HTTP 401).
    os.environ["ARKHE_RUNTIME_DELEGATION_KEY"] = "chave-incorreta"
    try:
        compute_stage2_telemetry(
            records,
            mlflow_tracking_uri=f"http://127.0.0.1:{port}",
            run_id="stage2-sdk-bad-auth",
            recorded_at=1_760_400_002,
        )
        raise AssertionError("Esperava RuntimeClientError para chave HMAC inválida")
    except RuntimeClientError as exc:
        assert "FAIL_CLOSED" in str(exc)

    # 4. Timeout excedido deve falhar fechado com RuntimeClientError.
    os.environ["ARKHE_RUNTIME_DELEGATION_KEY"] = delegation_key.decode("ascii")
    server_mode["delay"] = 0.25
    try:
        _mlflow_http_json(
            f"http://127.0.0.1:{port}",
            "GET",
            "/api/2.0/mlflow/experiments/get-by-name",
            query={"experiment_name": "timeout-probe"},
            timeout_seconds=0.05,
        )
        raise AssertionError("Esperava RuntimeClientError em timeout excedido")
    except RuntimeClientError as exc:
        assert "FAIL_CLOSED" in str(exc)
finally:
    server.shutdown()
    server.server_close()
""",
        context="stage2_telemetry_mlflow_hmac_timeout",
    )


def test_browser_http_transport_enforces_ssrf_no_redirect_body_policy_and_w3c_traceparent() -> None:
    """Valida em subprocesso isolado `BrowserHttpTransport` e `fetch_bounded_http_bytes` (anti-SSRF, 3xx, truncate/reject e W3C)."""
    _run_isolated_python(
        """
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from agi_core.runtime_client import (
    BoundedHttpResponse,
    BrowserHttpTransport,
    RuntimeClientError,
    fetch_bounded_http_bytes,
)

captured_headers: list[dict[str, str | None]] = []


class _TransportHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        captured_headers.append(
            {
                "path": self.path,
                "traceparent": self.headers.get("traceparent"),
                "tracestate": self.headers.get("tracestate"),
                "user-agent": self.headers.get("User-Agent"),
            }
        )
        if self.path == "/redirect-302":
            self.send_response(302)
            self.send_header("Location", "https://evil.example/ssrf")
            self.end_headers()
            return
        if self.path == "/large":
            body = b"A" * 64
        else:
            body = b"<html><body>ok-unified-transport</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = ThreadingHTTPServer(("127.0.0.1", 0), _TransportHandler)
port = server.server_address[1]
base_url = f"http://127.0.0.1:{port}"
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()

try:
    # 1. Anti-SSRF: metadata, link-local, userinfo e HTTP não-loopback bloqueados fail-closed.
    for blocked_url in (
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://user:pass@127.0.0.1/",
        "http://example.com/public",
    ):
        try:
            fetch_bounded_http_bytes(blocked_url, max_bytes=128)
            raise AssertionError(f"Esperava bloqueio anti-SSRF para {blocked_url}")
        except RuntimeClientError as exc:
            assert exc.error_code == "ssrf_blocked", f"error_code inesperado: {exc.error_code}"

    # 2. Política inválida de corpo falha fechado na construção.
    try:
        BrowserHttpTransport(body_limit_policy="allow_all")  # type: ignore[arg-type]
        raise AssertionError("Esperava RuntimeClientError para body_limit_policy inválido")
    except RuntimeClientError as exc:
        assert "body_limit_policy" in str(exc)

    valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    transport = BrowserHttpTransport(
        timeout_secs=2.0,
        max_bytes=16,
        body_limit_policy="reject",
        default_headers={"User-Agent": "Arkhe-Unified-Test/1.0"},
        traceparent=valid_tp,
        tracestate="arkhe=browser-unified",
    )

    # 3. Bloqueio de 3xx com metadados estruturados.
    try:
        transport.fetch(f"{base_url}/redirect-302")
        raise AssertionError("Esperava bloqueio de redirecionamento 302")
    except RuntimeClientError as exc:
        assert exc.error_code == "http_redirect_blocked"
        assert exc.status_code == 302

    # 4. Política `reject` rejeita corpo acima de max_bytes.
    try:
        transport.fetch(f"{base_url}/large")
        raise AssertionError("Esperava response_too_large em body_limit_policy='reject'")
    except RuntimeClientError as exc:
        assert exc.error_code == "response_too_large"

    # 5. Política `truncate` limita exatamente a max_bytes com `truncated=True` e propaga W3C traceparent.
    trunc_resp = transport.fetch(f"{base_url}/large", body_limit_policy="truncate")
    assert isinstance(trunc_resp, BoundedHttpResponse)
    assert trunc_resp.status_code == 200
    assert trunc_resp.truncated is True
    assert trunc_resp.body == b"A" * 16
    assert captured_headers[-1]["traceparent"] == valid_tp
    assert captured_headers[-1]["tracestate"] == "arkhe=browser-unified"
    assert captured_headers[-1]["user-agent"] == "Arkhe-Unified-Test/1.0"

    # 6. `traceparent` malformado / CRLF é sanitizado (nunca enviado) e fallback OTel funciona.
    ok_resp = transport.fetch(
        f"{base_url}/",
        max_bytes=1024,
        traceparent="00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\\r\\nX-Bad: 1",
        tracestate="arkhe=bad",
    )
    assert ok_resp.truncated is False
    assert "ok-unified-transport" in ok_resp.decode_text()
    assert captured_headers[-1]["traceparent"] is None
    assert captured_headers[-1]["tracestate"] is None

    otel_tp = "00-abcdef0123456789abcdef0123456789-0123456789abcdef-01"
    fake_propagate = types.SimpleNamespace(
        inject=lambda carrier: carrier.update(
            {"traceparent": otel_tp, "tracestate": "arkhe=otel-browser"}
        )
    )
    fake_otel = types.SimpleNamespace(propagate=fake_propagate)
    otel_transport = BrowserHttpTransport(timeout_secs=2.0, max_bytes=1024, body_limit_policy="reject")
    with mock.patch.dict(
        sys.modules,
        {"opentelemetry": fake_otel, "opentelemetry.propagate": fake_propagate},
    ):
        otel_transport.fetch(f"{base_url}/")
    assert captured_headers[-1]["traceparent"] == otel_tp
    assert captured_headers[-1]["tracestate"] == "arkhe=otel-browser"
finally:
    server.shutdown()
    server.server_close()
""",
        context="browser_http_transport_unified",
    )
