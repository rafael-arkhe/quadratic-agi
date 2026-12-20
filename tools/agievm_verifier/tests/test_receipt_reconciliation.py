"""Testes de reconciliação idempotente e estado `RECONCILIATION_REQUIRED` em `agievm_verifier`."""

from __future__ import annotations

import ast
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from agievm_verifier import (
    ReceiptReconciliationRecord,
    ReconciliationState,
    VerifierErrorCode,
    compute_reconciliation_idempotency_key,
    reconcile_tx_receipt,
)
from agievm_verifier import (
    cli as verifier_cli,
)
from agievm_verifier.abi import (
    SELECTOR_MODEL_REGISTRY,
    SELECTOR_REPLAY,
    SELECTOR_RESOLVE,
    Answer,
    ReasonCodes,
    ReceiptAnchoredEvent,
    bytes_to_hex,
    compute_receipt_hash,
    encode_address,
    encode_answer,
    encode_receipt_anchored_log,
    keccak256,
)
from agievm_verifier.rpc import JsonRpcClient

GATE_ADDR = "0x5fc8d32690cc91d4c39d9d3abcbd16989f875707"
REGISTRY_ADDR = "0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0"
MODEL_ADDR = "0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9"

GATE_VERSION = keccak256(b"agievm-stage0-v0.1.0")
POLICY_ID = keccak256(b"policy-stage0-reconciliation")
MODEL_ID = keccak256(b"chatevm-reconciliation-v0")
PROPOSAL_HASH = keccak256(b"proposal-reconciliation-001")
PROMPT = b"reconciliar recibo agievm apos timeout"
REPLY = b"resposta-reconciliada-ok"
CHAT_SEED = keccak256(b"seed-reconciliation-deterministica")
NONCE = 7


def _build_confirmed_stage0_receipt(tx_hash: str) -> tuple[dict[str, Any], bytes]:
    reply_hash = keccak256(REPLY)
    receipt_hash = compute_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=NONCE,
        chat_seed=CHAT_SEED,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    event = ReceiptAnchoredEvent(
        receipt_hash=receipt_hash,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        chat_seed=CHAT_SEED,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        emitter=GATE_ADDR,
    )
    log = encode_receipt_anchored_log(event, emitter=GATE_ADDR)
    receipt = {
        "transactionHash": tx_hash,
        "blockNumber": "0x2a",
        "status": "0x1",
        "logs": [log],
    }
    return receipt, receipt_hash


class _FlakyReceiptRpcServer:
    """Servidor JSON-RPC local que simula timeout de RPC e posterior confirmação do recibo."""

    def __init__(
        self,
        *,
        tx_hash: str,
        confirmed_receipt: dict[str, Any],
        timeout_attempts: int = 1,
        missing_attempts: int = 0,
        delay_seconds: float = 0.6,
    ) -> None:
        self.tx_hash = tx_hash.lower()
        self.confirmed_receipt = confirmed_receipt
        self.timeout_attempts = timeout_attempts
        self.missing_attempts = missing_attempts
        self.delay_seconds = delay_seconds
        self.receipt_queries = 0
        self.total_rpc_calls = 0
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url = ""

    def __enter__(self) -> _FlakyReceiptRpcServer:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                method = req.get("method")
                params = req.get("params", [])

                with parent._lock:
                    parent.total_rpc_calls += 1

                if method == "eth_getTransactionReceipt":
                    with parent._lock:
                        parent.receipt_queries += 1
                        query_num = parent.receipt_queries

                    if query_num <= parent.timeout_attempts:
                        time.sleep(parent.delay_seconds)
                        return

                    if query_num <= parent.timeout_attempts + parent.missing_attempts:
                        result: Any = None
                    else:
                        tx = str(params[0]).lower() if params else ""
                        result = parent.confirmed_receipt if tx == parent.tx_hash else None
                elif method == "eth_call":
                    call_obj = params[0]
                    data_hex = str(call_obj.get("data", "")).lower()
                    selector = bytes.fromhex(data_hex.removeprefix("0x")[:8])
                    if selector == SELECTOR_MODEL_REGISTRY:
                        result = bytes_to_hex(encode_address(REGISTRY_ADDR))
                    elif selector == SELECTOR_RESOLVE:
                        result = bytes_to_hex(encode_address(MODEL_ADDR))
                    elif selector == SELECTOR_REPLAY:
                        result = bytes_to_hex(
                            encode_answer(Answer(read=PROMPT, reply=REPLY, seed=CHAT_SEED))
                        )
                    else:
                        raise AssertionError(f"Seletor inesperado no mock RPC: {selector.hex()}")
                else:
                    raise AssertionError(f"Método RPC inesperado: {method!r}")

                payload = json.dumps(
                    {"jsonrpc": "2.0", "id": req.get("id", 1), "result": result}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except BrokenPipeError:
                    pass

            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


def _assert_zero_arkhe_imports() -> None:
    loaded_arkhe = [
        mod for mod in sys.modules if mod == "arkhe" or mod.startswith(("arkhe.", "arkhe_"))
    ]
    assert loaded_arkhe == [], f"Isolamento S3 violado: módulos arkhe carregados: {loaded_arkhe}"

    src_root = Path(__file__).resolve().parents[1] / "src" / "agievm_verifier"
    for py_file in sorted(src_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root != "arkhe" and not root.startswith("arkhe_"), (
                        f"Import proibido de {alias.name!r} em {py_file.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                assert root != "arkhe" and not root.startswith("arkhe_"), (
                    f"Import proibido de {node.module!r} em {py_file.name}"
                )


def test_rpc_timeout_emits_reconciliation_required_and_reconciles_idempotently(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Timeout de RPC emite `RECONCILIATION_REQUIRED` com chave determinística e reconcilia idempotentemente."""
    tx_hash = bytes_to_hex(keccak256(b"tx-timeout-reconciliation-001"))
    confirmed_receipt, expected_receipt_hash = _build_confirmed_stage0_receipt(tx_hash)
    expected_key = compute_reconciliation_idempotency_key(
        mode="stage0",
        tx_hash=tx_hash,
        prompt=PROMPT,
        gate_address=GATE_ADDR,
        nonce=NONCE,
    )
    # Determinismo invariante a maiúsculas/minúsculas em tx_hash e gate_address.
    assert (
        compute_reconciliation_idempotency_key(
            mode="STAGE0",
            tx_hash=tx_hash.upper(),
            prompt=PROMPT,
            gate_address=GATE_ADDR.upper(),
            nonce=NONCE,
        )
        == expected_key
    )

    store: dict[str, ReceiptReconciliationRecord] = {}
    with _FlakyReceiptRpcServer(
        tx_hash=tx_hash,
        confirmed_receipt=confirmed_receipt,
        timeout_attempts=2,
        delay_seconds=0.35,
    ) as rpc_server:
        rpc_client = JsonRpcClient(rpc_server.url, timeout=0.08)

        # 1. Primeira consulta via cliente sofre timeout de RPC -> RECONCILIATION_REQUIRED.
        pending = reconcile_tx_receipt(
            rpc_client,
            tx_hash=tx_hash,
            prompt=PROMPT,
            mode="stage0",
            reconciliation_store=store,
            gate_address=GATE_ADDR,
            nonce=NONCE,
        )
        assert pending.state == ReconciliationState.RECONCILIATION_REQUIRED
        assert pending.error_code == VerifierErrorCode.RECONCILIATION_REQUIRED.value
        assert pending.verified is False
        assert pending.idempotency_key == expected_key
        assert pending.attempts == 1
        assert len(store) == 1
        assert store[expected_key] == pending

        # 2. Consulta via CLI também emite RECONCILIATION_REQUIRED com a mesma idempotency_key.
        rc_timeout = verifier_cli.main(
            [
                "--mode",
                "stage0",
                "--rpc-url",
                rpc_server.url,
                "--tx-hash",
                tx_hash,
                "--prompt",
                PROMPT.decode("utf-8"),
                "--gate-address",
                GATE_ADDR,
                "--nonce",
                str(NONCE),
                "--timeout",
                "0.08",
            ]
        )
        captured = capsys.readouterr()
        assert rc_timeout == verifier_cli.EXIT_RPC_ERROR
        err_payload = json.loads(captured.err)
        assert err_payload["ok"] is False
        assert err_payload["verified"] is False
        assert err_payload["error_code"] == VerifierErrorCode.RECONCILIATION_REQUIRED.value
        assert (
            err_payload["reconciliation_state"] == ReconciliationState.RECONCILIATION_REQUIRED.value
        )
        assert err_payload["idempotency_key"] == expected_key

        # 3. Re-execução após confirmação do ReceiptAnchored reconcilia sem duplicar nem perder o recibo.
        reconciled = reconcile_tx_receipt(
            rpc_client,
            tx_hash=tx_hash,
            prompt=PROMPT,
            mode="stage0",
            reconciliation_store=store,
            gate_address=GATE_ADDR,
            nonce=NONCE,
        )
        assert reconciled.state == ReconciliationState.RECONCILED
        assert reconciled.verified is True
        assert reconciled.error_code is None
        assert reconciled.idempotency_key == expected_key
        assert reconciled.receipt_hash == bytes_to_hex(expected_receipt_hash)
        assert reconciled.attempts == 2
        assert len(store) == 1
        assert store[expected_key] == reconciled

        calls_after_reconciliation = rpc_server.total_rpc_calls

        # 4. Terceira execução com a mesma chave é estritamente idempotente (zero duplicação, zero RPC extra).
        idempotent_repeat = reconcile_tx_receipt(
            rpc_client,
            tx_hash=tx_hash,
            prompt=PROMPT,
            mode="stage0",
            reconciliation_store=store,
            gate_address=GATE_ADDR,
            nonce=NONCE,
        )
        assert idempotent_repeat == reconciled
        assert len(store) == 1
        assert rpc_server.total_rpc_calls == calls_after_reconciliation

    _assert_zero_arkhe_imports()


def test_reconciliation_distinguishes_terminal_failure_from_pending_timeout() -> None:
    """Falha definitiva (`TX_REVERTED`) e porta fechada (`RPC_TRANSPORT_ERROR`) não viram `RECONCILIATION_REQUIRED`."""
    tx_reverted = bytes_to_hex(keccak256(b"tx-reverted-terminal"))
    reverted_receipt = {
        "transactionHash": tx_reverted,
        "blockNumber": "0x11",
        "status": "0x0",
        "logs": [],
    }
    store: dict[str, ReceiptReconciliationRecord] = {}
    with _FlakyReceiptRpcServer(
        tx_hash=tx_reverted,
        confirmed_receipt=reverted_receipt,
        timeout_attempts=0,
    ) as rpc_server:
        client = JsonRpcClient(rpc_server.url, timeout=1.0)
        rec = reconcile_tx_receipt(
            client,
            tx_hash=tx_reverted,
            prompt=PROMPT,
            mode="stage0",
            reconciliation_store=store,
            gate_address=GATE_ADDR,
            nonce=NONCE,
        )
        assert rec.state == ReconciliationState.TERMINAL_FAILURE
        assert rec.error_code == VerifierErrorCode.TX_REVERTED.value
        assert rec.verified is False
        assert len(store) == 1

    # Porta fechada (ConnectionRefusedError) permanece RPC_TRANSPORT_ERROR, não timeout.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]

    closed_client = JsonRpcClient(f"http://127.0.0.1:{closed_port}", timeout=1.0)
    closed_rec = reconcile_tx_receipt(
        closed_client,
        tx_hash=bytes_to_hex(keccak256(b"tx-closed-port")),
        prompt=PROMPT,
        mode="stage0",
    )
    assert closed_rec.state == ReconciliationState.TERMINAL_FAILURE
    assert closed_rec.error_code == VerifierErrorCode.RPC_TRANSPORT_ERROR.value
    assert closed_rec.verified is False


def test_pending_missing_receipt_reconciles_when_anchored() -> None:
    """Recibo ainda não minerado (`None`) entra em `RECONCILIATION_REQUIRED` e reconcilia ao confirmar."""
    tx_hash = bytes_to_hex(keccak256(b"tx-pending-then-mined"))
    confirmed_receipt, expected_receipt_hash = _build_confirmed_stage0_receipt(tx_hash)
    store: dict[str, ReceiptReconciliationRecord] = {}

    with _FlakyReceiptRpcServer(
        tx_hash=tx_hash,
        confirmed_receipt=confirmed_receipt,
        timeout_attempts=0,
        missing_attempts=1,
    ) as rpc_server:
        client = JsonRpcClient(rpc_server.url, timeout=1.0)
        first = reconcile_tx_receipt(
            client,
            tx_hash=tx_hash,
            prompt=PROMPT,
            mode="stage0",
            reconciliation_store=store,
            gate_address=GATE_ADDR,
            nonce=NONCE,
        )
        assert first.state == ReconciliationState.RECONCILIATION_REQUIRED
        assert first.error_code == VerifierErrorCode.RECONCILIATION_REQUIRED.value

        second = reconcile_tx_receipt(
            client,
            tx_hash=tx_hash,
            prompt=PROMPT,
            mode="stage0",
            reconciliation_store=store,
            gate_address=GATE_ADDR,
            nonce=NONCE,
        )
        assert second.state == ReconciliationState.RECONCILED
        assert second.idempotency_key == first.idempotency_key
        assert second.receipt_hash == bytes_to_hex(expected_receipt_hash)
        assert len(store) == 1
