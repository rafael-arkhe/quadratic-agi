"""Testes do cliente HTTP de handoff cognitivo (`POST /v1/cognition/handoff`)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
from agi_core.copilot.governance import (
    CognitionHandoffError,
    CognitionHandoffHttpClient,
)


def _sample_worker_record() -> dict[str, Any]:
    return {
        "module_id": "agi-copilot-n1",
        "module_version": "1.1.0",
        "input_digest": "a" * 64,
        "output_digest": "b" * 64,
        "evidence_refs": ["c" * 64],
        "confidence_bps": 9200,
        "uncertainty_note": "proposta verificada em modo fail-closed",
        "execution_id": "exec-n1-001",
    }


def test_cognition_handoff_http_client() -> None:
    """Valida POST /v1/cognition/handoff com token Bearer estático e falha fechada."""
    captured: list[tuple[str, str, dict[str, Any]]] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            payload = json.loads(raw)
            captured.append((self.path, auth, payload))

            if self.path != "/v1/cognition/handoff":
                self.send_response(404)
                self.end_headers()
                return
            if auth != "Bearer static-handoff-token":
                body = json.dumps({"error": "unauthorized"}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            body = json.dumps(
                {
                    "status": "committed",
                    "record_hash": "d" * 64,
                    "worker_digest": "e" * 64,
                    "execution_id": "exec-n1-001",
                    "intent_digest": "f" * 64,
                    "causal_envelopes": ["d" * 64],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = CognitionHandoffHttpClient(
            runtime_url=f"http://127.0.0.1:{port}",
            api_token="static-handoff-token",
        )
        resp = client.submit_handoff(_sample_worker_record())
        assert resp["status"] == "committed"
        assert resp["record_hash"] == "d" * 64
        assert len(captured) == 1
        assert captured[0][0] == "/v1/cognition/handoff"
        assert captured[0][1] == "Bearer static-handoff-token"
        assert captured[0][2]["worker_record"]["execution_id"] == "exec-n1-001"

        # Token incorreto falha fechado (HTTP 401)
        bad_client = CognitionHandoffHttpClient(
            runtime_url=f"http://127.0.0.1:{port}",
            api_token="token-invalido",
        )
        with pytest.raises(CognitionHandoffError, match="401"):
            bad_client.submit_handoff(_sample_worker_record())
    finally:
        server.shutdown()
        server.server_close()

    # Runtime inacessível falha fechado
    offline_client = CognitionHandoffHttpClient(
        runtime_url=f"http://127.0.0.1:{port}",
        api_token="static-handoff-token",
        timeout_secs=1.0,
    )
    with pytest.raises(CognitionHandoffError, match="inacessível"):
        offline_client.submit_handoff(_sample_worker_record())

    # Token ausente falha fechado antes de enviar
    no_token_client = CognitionHandoffHttpClient(
        runtime_url="http://127.0.0.1:8080",
        api_token="",
    )
    with pytest.raises(CognitionHandoffError, match="fail-closed"):
        no_token_client.submit_handoff(_sample_worker_record())
