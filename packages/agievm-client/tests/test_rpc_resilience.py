"""Testes de resiliência RPC (`RpcResiliencePolicy`), failover multi-RPC e fail-closed em `REJECTED_*`."""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Callable
from typing import Any

import pytest
from agievm_client import (
    ARBITRUM_SEPOLIA_CHAIN_ID,
    ActionGateClient,
    AgievmContractError,
    AgievmRpcError,
    ReasonCodes,
    RpcResiliencePolicy,
    SafetyPlaneClient,
    compute_signer_key,
)
from agievm_client import cli as client_cli
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from web3 import Web3

GATE_ADDRESS = Web3.to_checksum_address("0xe7f1725e7734ce288f8367e1bb143e90bb3f0512")
SAFETY_PLANE_ADDRESS = Web3.to_checksum_address("0x5fbdb2315678afecb367f032d93f642f64180aa3")
MODEL_ID = bytes(Web3.keccak(text="chatevm-resilience-v1"))
PROPOSAL_OK = bytes(Web3.keccak(text="proposal-resilience-ok"))
PROPOSAL_REJECTED = bytes(Web3.keccak(text="proposal-resilience-rejected"))
SIGNER_KEY = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, b"\x22" * 20)

SEL_SAFETY_PLANE = bytes(Web3.keccak(text="safetyPlane()"))[:4]
SEL_EVALUATE_ACTION = bytes(Web3.keccak(text="evaluateAction(bytes32,bytes32,bytes32)"))[:4]


class _MockRpcServer:
    """Servidor HTTP JSON-RPC determinístico para simular falhas transitórias e rejeições `REJECTED_*`."""

    def __init__(
        self,
        responder: Callable[[dict[str, Any], int], tuple[int, dict[str, Any] | str]],
    ) -> None:
        self._responder = responder
        self.request_count = 0
        self.eth_call_count = 0
        self._lock = threading.Lock()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def __enter__(self) -> _MockRpcServer:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                with parent._lock:
                    parent.request_count += 1
                    if req.get("method") == "eth_call":
                        parent.eth_call_count += 1
                        call_num = parent.eth_call_count
                    else:
                        call_num = parent.request_count
                status, payload = parent._responder(req, call_num)
                if isinstance(payload, str):
                    body = payload.encode("utf-8")
                    content_type = "text/plain"
                else:
                    body = json.dumps(payload).encode("utf-8")
                    content_type = "application/json"
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                _ = (format, args)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


def _encode_gate_or_safety_response(req: dict[str, Any]) -> dict[str, Any]:
    req_id = req.get("id", 1)
    method = req.get("method")
    if method == "eth_chainId":
        return {"jsonrpc": "2.0", "id": req_id, "result": hex(ARBITRUM_SEPOLIA_CHAIN_ID)}
    call_obj = req["params"][0]
    data_hex = call_obj.get("data") or call_obj.get("input") or "0x"
    calldata = bytes.fromhex(data_hex.removeprefix("0x"))
    selector, payload = calldata[:4], calldata[4:]

    if selector == SEL_SAFETY_PLANE:
        encoded = "0x" + abi_encode(["address"], [SAFETY_PLANE_ADDRESS]).hex()
        return {"jsonrpc": "2.0", "id": req_id, "result": encoded}

    if selector == SEL_EVALUATE_ACTION:
        proposal_hash, _model_id, _signer_key = abi_decode(
            ["bytes32", "bytes32", "bytes32"], payload
        )
        if bytes(proposal_hash) == PROPOSAL_REJECTED:
            encoded = (
                "0x"
                + abi_encode(["bool", "bytes32"], [False, ReasonCodes.REJECTED_SAFETY_PLANE]).hex()
            )
        else:
            encoded = "0x" + abi_encode(["bool", "bytes32"], [True, ReasonCodes.APPROVED]).hex()
        return {"jsonrpc": "2.0", "id": req_id, "result": encoded}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32000, "message": f"Seletor não suportado: 0x{selector.hex()}"},
    }


def test_failover_recovers_on_transient_503_and_does_not_retry_rejected_reason() -> None:
    """Valida failover em HTTP 503 no `ActionGateClient` e ausência absoluta de retry em `REJECTED_*`."""
    sleeps: list[float] = []

    def primary_503(_req: dict[str, Any], _attempt: int) -> tuple[int, str]:
        return 503, "Service Unavailable"

    def secondary_ok(req: dict[str, Any], _attempt: int) -> tuple[int, dict[str, Any]]:
        return 200, _encode_gate_or_safety_response(req)

    def revert_rejected(req: dict[str, Any], _attempt: int) -> tuple[int, dict[str, Any]]:
        if req.get("method") == "eth_chainId":
            return 200, {
                "jsonrpc": "2.0",
                "id": req.get("id", 1),
                "result": hex(ARBITRUM_SEPOLIA_CHAIN_ID),
            }
        return 200, {
            "jsonrpc": "2.0",
            "id": req.get("id", 1),
            "error": {
                "code": 3,
                "message": "execution reverted: REJECTED_INVALID_SIGNATURE",
            },
        }

    with (
        _MockRpcServer(primary_503) as primary,
        _MockRpcServer(secondary_ok) as secondary,
        _MockRpcServer(revert_rejected) as rejected_revert_srv,
    ):
        policy = RpcResiliencePolicy(
            timeout_seconds=5.0,
            max_retries=3,
            backoff_seconds=0.25,
            fallback_rpc_urls=(secondary.url,),
        )
        gate = ActionGateClient(
            policy.build_web3(primary.url),
            GATE_ADDRESS,
            chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
            rpc_policy=policy,
            _sleep_fn=sleeps.append,
        )

        # 1. Endpoint primário falha com HTTP 503 -> failover para secundário recupera com APPROVED
        eval_ok = gate.evaluate_safety_action(
            proposal_hash=PROPOSAL_OK,
            model_id=MODEL_ID,
            signer_key=SIGNER_KEY,
            raise_on_rpc_error=True,
        )
        assert eval_ok.allowed is True
        assert eval_ok.reason_code == ReasonCodes.APPROVED
        assert primary.request_count >= 1
        assert secondary.eth_call_count == 2  # safetyPlane() + evaluateAction()
        assert sleeps  # houve backoff antes do failover

        # 2. Rejeição determinística REJECTED_SAFETY_PLANE nunca dispara retry nem backoff
        sleeps.clear()
        secondary_calls_before = secondary.eth_call_count
        eval_rejected = gate.evaluate_safety_action(
            proposal_hash=PROPOSAL_REJECTED,
            model_id=MODEL_ID,
            signer_key=SIGNER_KEY,
            raise_on_rpc_error=True,
        )
        assert eval_rejected.allowed is False
        assert eval_rejected.reason_code == ReasonCodes.REJECTED_SAFETY_PLANE
        assert eval_rejected.reason_name == "REJECTED_SAFETY_PLANE"
        assert secondary.eth_call_count == secondary_calls_before + 1
        assert sleeps == []

        # 3. Reversão de contrato contendo REJECTED_* nunca dispara retry nem failover
        sleeps.clear()
        secondary_calls_before_revert = secondary.eth_call_count
        gate_revert = ActionGateClient(
            policy.build_web3(rejected_revert_srv.url),
            GATE_ADDRESS,
            chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
            safety_plane_address=SAFETY_PLANE_ADDRESS,
            rpc_policy=policy,
            _sleep_fn=sleeps.append,
        )
        with pytest.raises((AgievmContractError, AgievmRpcError)):
            gate_revert.evaluate_safety_action(
                proposal_hash=PROPOSAL_OK,
                model_id=MODEL_ID,
                signer_key=SIGNER_KEY,
                raise_on_rpc_error=True,
            )
        assert rejected_revert_srv.eth_call_count == 1
        assert secondary.eth_call_count == secondary_calls_before_revert
        assert sleeps == []


def test_default_timeout_matches_connector_blueprint_sla() -> None:
    """Garante que o timeout padrão de `RpcResiliencePolicy` e CLI cumpre o SLA `agievm` (5.0s)."""
    policy = RpcResiliencePolicy()
    assert policy.timeout_seconds == 5.0
    assert policy.max_retries == 3

    w3 = policy.build_web3("http://127.0.0.1:8545")
    request_kwargs = getattr(w3.provider, "_request_kwargs", {})
    assert request_kwargs.get("timeout") == 5.0

    parser = client_cli._build_eval_parser(prog="agievm evaluate", command_name="evaluate")
    parsed = parser.parse_args(
        [
            "--proposal-hash",
            "0x" + PROPOSAL_OK.hex(),
            "--model-id",
            "0x" + MODEL_ID.hex(),
            "--signer-key",
            "0x" + SIGNER_KEY.hex(),
        ]
    )
    assert parsed.timeout == 5.0


def test_rpc_resilience_policy_validation_and_exponential_backoff() -> None:
    """Valida defaults, invariantes fail-closed e backoff exponencial em HTTP 429/503."""
    default_policy = RpcResiliencePolicy()
    assert default_policy.timeout_seconds == 5.0
    assert default_policy.max_retries == 3
    assert default_policy.backoff_seconds == 1.0
    assert default_policy.fallback_rpc_urls == ()

    with pytest.raises(ValueError, match="timeout_seconds"):
        RpcResiliencePolicy(timeout_seconds=0)
    with pytest.raises(ValueError, match="max_retries"):
        RpcResiliencePolicy(max_retries=-1)
    with pytest.raises(ValueError, match="backoff_seconds"):
        RpcResiliencePolicy(backoff_seconds=-0.5)

    sleeps: list[float] = []

    def flaky_429_then_503_then_ok(
        req: dict[str, Any], attempt: int
    ) -> tuple[int, dict[str, Any] | str]:
        if req.get("method") == "eth_chainId":
            return 200, _encode_gate_or_safety_response(req)
        if attempt == 1:
            return 429, "Too Many Requests"
        if attempt == 2:
            return 503, "Service Unavailable"
        return 200, _encode_gate_or_safety_response(req)

    with _MockRpcServer(flaky_429_then_503_then_ok) as flaky:
        policy = RpcResiliencePolicy(timeout_seconds=5.0, max_retries=3, backoff_seconds=1.0)
        plane = SafetyPlaneClient(
            policy.build_web3(flaky.url),
            SAFETY_PLANE_ADDRESS,
            chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
            rpc_policy=policy,
            _sleep_fn=sleeps.append,
        )
        result = plane.evaluate_action(
            proposal_hash=PROPOSAL_OK,
            model_id=MODEL_ID,
            signer_key=SIGNER_KEY,
            raise_on_rpc_error=True,
        )
        assert result.allowed is True
        assert result.reason_code == ReasonCodes.APPROVED
        assert flaky.eth_call_count == 3
        assert sleeps == [1.0, 2.0]


def test_cli_uses_unified_rpc_resilience_policy_for_failover(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida que a CLI `agievm` aplica `RpcResiliencePolicy` com failover multi-RPC."""

    def primary_503(_req: dict[str, Any], _attempt: int) -> tuple[int, str]:
        return 503, "Service Unavailable"

    def secondary_ok(req: dict[str, Any], _attempt: int) -> tuple[int, dict[str, Any]]:
        return 200, _encode_gate_or_safety_response(req)

    with (
        _MockRpcServer(primary_503) as primary,
        _MockRpcServer(secondary_ok) as secondary,
    ):
        rc = client_cli.main(
            [
                "evaluate",
                "--rpc-url",
                primary.url,
                "--fallback-rpc-url",
                secondary.url,
                "--backoff-seconds",
                "0.0",
                "--max-retries",
                "2",
                "--gate-address",
                GATE_ADDRESS,
                "--proposal-hash",
                "0x" + PROPOSAL_OK.hex(),
                "--model-id",
                "0x" + MODEL_ID.hex(),
                "--signer-key",
                "0x" + SIGNER_KEY.hex(),
            ]
        )
        captured = capsys.readouterr()
        assert rc == 0, captured.err
        payload = json.loads(captured.out)
        assert payload["ok"] is True
        assert payload["allowed"] is True
        assert primary.request_count >= 1
        assert secondary.request_count >= 2

        rc_invalid = client_cli.main(
            [
                "evaluate-safety",
                "--rpc-url",
                primary.url,
                "--max-retries",
                "-1",
                "--safety-plane",
                SAFETY_PLANE_ADDRESS,
                "--proposal-hash",
                "0x" + PROPOSAL_OK.hex(),
                "--model-id",
                "0x" + MODEL_ID.hex(),
                "--signer-key",
                "0x" + SIGNER_KEY.hex(),
            ]
        )
        captured_err = capsys.readouterr()
        assert rc_invalid == 2
        err_payload = json.loads(captured_err.err)
        assert err_payload["error_code"] == "CLI_USAGE_ERROR"


def test_rpc_resilience_policy_enforces_fail_closed_ssrf_no_redirects_and_no_env_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida proteção fail-closed contra SSRF (IMDS IPv4/IPv6, RFC1918, CGNAT, DNS rebinding), 3xx e HTTP_PROXY/HTTPS_PROXY."""
    import socket

    from agievm_client import validate_rpc_url

    blocked_urls = (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "https://10.0.0.1/rpc",
        "https://172.16.0.1/rpc",
        "https://192.168.1.1/rpc",
        "https://100.64.0.1/rpc",
        "https://[fc00::1]/rpc",
        "http://rpc.example.com/v1",
        "http://user:secret@127.0.0.1:8545",
    )
    default_policy = RpcResiliencePolicy()
    for bad_url in blocked_urls:
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_rpc_url(bad_url)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            RpcResiliencePolicy(fallback_rpc_urls=(bad_url,))
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            default_policy.build_web3(bad_url)

    # Loopback HTTP bloqueado quando allow_loopback_http=False.
    strict_https_policy = RpcResiliencePolicy(allow_loopback_http=False)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        strict_https_policy.build_web3("http://127.0.0.1:8545")

    # IMDS IPv4/IPv6 continua bloqueado mesmo com allow_private_ips=True.
    private_policy = RpcResiliencePolicy(allow_private_ips=True)
    for always_blocked_imds in (
        "https://169.254.169.254/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            private_policy.build_web3(always_blocked_imds)

    # DNS rebinding: hostname público resolvendo para IMDS, RFC1918, CGNAT ou loopback deve falhar fechado.
    dns_policy = RpcResiliencePolicy(resolve_dns=True)
    for rebind_ip in (
        "169.254.169.254",
        "fd00:ec2::254",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
    ):
        family = socket.AF_INET6 if ":" in rebind_ip else socket.AF_INET

        def _fake_getaddrinfo(
            host: str,
            port: Any,
            *_args: Any,
            _ip: str = rebind_ip,
            _family: int = family,
            **_kwargs: Any,
        ) -> list[Any]:
            del host
            sockaddr = (
                (_ip, int(port or 443), 0, 0)
                if _family == socket.AF_INET6
                else (_ip, int(port or 443))
            )
            return [(_family, socket.SOCK_STREAM, 6, "", sockaddr)]

        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            dns_policy.build_web3("https://rpc.rebinding.example/v1")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            RpcResiliencePolicy(
                fallback_rpc_urls=("https://rpc.rebinding.example/v1",),
                resolve_dns=True,
            )

    # Verifica configuração de transporte em build_web3: allow_redirects=False e session.trust_env=False.
    w3 = default_policy.build_web3("http://127.0.0.1:8545")
    request_kwargs = getattr(w3.provider, "_request_kwargs", {})
    assert request_kwargs.get("timeout") == 5.0
    assert request_kwargs.get("allow_redirects") is False
    session_manager = getattr(w3.provider, "_request_session_manager", None)
    assert session_manager is not None
    session = session_manager.cache_and_return_session(w3.provider.endpoint_uri)
    assert session.trust_env is False

    # Regressão ponta a ponta contra 3xx e sequestro por HTTP_PROXY/HTTPS_PROXY.
    redirect_target_hits: list[str] = []
    proxy_trap_hits: list[str] = []

    class _RedirectAndOkHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            req = json.loads(raw.decode("utf-8"))
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/target")
                self.end_headers()
                return
            if self.path == "/target":
                redirect_target_hits.append(self.path)
            body = json.dumps(
                {"jsonrpc": "2.0", "id": req.get("id", 1), "result": hex(ARBITRUM_SEPOLIA_CHAIN_ID)}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

    class _ProxyTrapHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            proxy_trap_hits.append(self.path)
            self.send_response(502)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

    rpc_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectAndOkHandler)
    proxy_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProxyTrapHandler)
    rpc_thread = threading.Thread(target=rpc_srv.serve_forever, daemon=True)
    proxy_thread = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
    rpc_thread.start()
    proxy_thread.start()
    try:
        rpc_base = f"http://127.0.0.1:{rpc_srv.server_address[1]}"
        trap_proxy = f"http://127.0.0.1:{proxy_srv.server_address[1]}"
        monkeypatch.setenv("HTTP_PROXY", trap_proxy)
        monkeypatch.setenv("HTTPS_PROXY", trap_proxy)
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)

        # Chamada direta deve ignorar HTTP_PROXY/HTTPS_PROXY e alcançar o servidor loopback.
        w3_direct = default_policy.build_web3(f"{rpc_base}/ok")
        assert int(w3_direct.eth.chain_id) == ARBITRUM_SEPOLIA_CHAIN_ID
        assert proxy_trap_hits == []

        # Redirecionamento 302 nunca deve seguir para /target.
        w3_redirect = default_policy.build_web3(f"{rpc_base}/redirect")
        with pytest.raises(Exception):
            _ = w3_redirect.eth.chain_id
        assert redirect_target_hits == []
    finally:
        rpc_srv.shutdown()
        rpc_srv.server_close()
        proxy_srv.shutdown()
        proxy_srv.server_close()
        rpc_thread.join(timeout=2.0)
        proxy_thread.join(timeout=2.0)
