"""Testes consumidores do grafo de estados resumível e do harness multimodal (`agi-core`).

Valida:
1. Interrupção simulada no nó 2 e retomada idempotente no nó 3 a partir de `checkpoint_digest`,
   sem reexecutar nós já commitados no `CheckpointStore` WAL/JSONL.
2. Execução offline em CI de fixtures multimodais (imagem VLM + áudio ASR->texto) com
   preservação integral de `image_sha256` e `audio_sha256` no recibo final.
3. Propriedades fail-closed contra adulteração no WAL JSONL, digests inválidos e isolamento TCB.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import agi_core.stateful_graph as stateful_graph_module
import pytest
from agi_core.graph_contract import (
    CheckpointRecord,
    CheckpointStore,
    GraphContractError,
    GraphNode,
    MultimodalInput,
)
from agi_core.langgraph_contract import (
    CancellationToken,
    VoiceTurnEvent,
    VoiceTurnEventKind,
    VoiceTurnRequest,
)
from agi_core.stateful_graph import (
    FunctionGraphNode,
    JsonlWalCheckpointStore,
    MultimodalEvalHarness,
    StatefulAgentGraph,
    build_minimal_png_bytes,
    build_minimal_wav_bytes,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_graph_resumes_from_checkpoint_digest_without_reexecuting_completed_nodes(
    tmp_path: Path,
) -> None:
    """Interrupção simulada após commit do nó 2 retoma idempotentemente no nó 3 via `checkpoint_digest`."""
    wal_file = tmp_path / "agent_graph.wal.jsonl"
    store = JsonlWalCheckpointStore(wal_file)
    assert isinstance(store, CheckpointStore)

    execution_counts: dict[str, int] = {"node_1": 0, "node_2": 0, "node_3": 0}

    def node_1(state: dict[str, Any]) -> dict[str, Any]:
        execution_counts["node_1"] += 1
        return {**state, "step_1": "ingestao_ok"}

    def node_2(state: dict[str, Any]) -> dict[str, Any]:
        execution_counts["node_2"] += 1
        return {**state, "step_2": "validacao_ok"}

    def node_3(state: dict[str, Any]) -> dict[str, Any]:
        execution_counts["node_3"] += 1
        return {**state, "step_3": "selagem_ok"}

    nodes = [
        FunctionGraphNode("node_1", node_1),
        FunctionGraphNode("node_2", node_2),
        FunctionGraphNode("node_3", node_3),
    ]
    assert all(isinstance(node, GraphNode) for node in nodes)

    graph = StatefulAgentGraph(nodes=nodes, checkpoint_store=store)
    captured_node2_digest: list[str] = []

    def simulate_crash_after_node2(record: CheckpointRecord) -> None:
        if record.node_id == "node_2":
            captured_node2_digest.append(record.checkpoint_digest)
            raise RuntimeError("interrupção simulada no nó 2 após commit do checkpoint")

    with pytest.raises(RuntimeError, match="interrupção simulada no nó 2"):
        graph.run(
            {"ticket_id": "n1-001"},
            run_id="run-resume-001",
            on_after_checkpoint=simulate_crash_after_node2,
        )

    assert execution_counts == {"node_1": 1, "node_2": 1, "node_3": 0}
    assert len(captured_node2_digest) == 1
    digest_node2 = captured_node2_digest[0]
    assert store.checkpoint_digest == digest_node2

    # Recria o store a partir do mesmo WAL/JSONL para provar durabilidade real em disco.
    reloaded_store = JsonlWalCheckpointStore(wal_file)
    resumed_graph = StatefulAgentGraph(nodes=nodes, checkpoint_store=reloaded_store)

    receipt_first = resumed_graph.run(
        run_id="run-resume-001",
        resume_from_digest=digest_node2,
    )
    assert execution_counts == {"node_1": 1, "node_2": 1, "node_3": 1}
    assert receipt_first.skipped_nodes == ("node_1", "node_2")
    assert receipt_first.executed_nodes == ("node_3",)
    assert receipt_first.state == {
        "ticket_id": "n1-001",
        "step_1": "ingestao_ok",
        "step_2": "validacao_ok",
        "step_3": "selagem_ok",
    }

    # Retomada idempotente a partir do mesmo checkpoint_digest preserva digest determinístico.
    receipt_second = resumed_graph.run(
        run_id="run-resume-001",
        resume_from_digest=digest_node2,
    )
    assert execution_counts == {"node_1": 1, "node_2": 1, "node_3": 2}
    assert receipt_second.final_checkpoint_digest == receipt_first.final_checkpoint_digest
    assert receipt_second.receipt_digest == receipt_first.receipt_digest
    assert len(reloaded_store.list_digests()) == 3


def test_graph_resumes_after_node2_exception_without_reexecuting_node1(tmp_path: Path) -> None:
    """Falha durante execução do nó 2 preserva commit do nó 1 e retoma sem reexecutar nó 1."""
    wal_file = tmp_path / "node2_crash.wal.jsonl"
    store = JsonlWalCheckpointStore(wal_file)
    calls: list[str] = []
    should_fail = {"node_2": True}

    def n1(state: dict[str, Any]) -> dict[str, Any]:
        calls.append("node_1")
        return {**state, "n1": True}

    def n2(state: dict[str, Any]) -> dict[str, Any]:
        calls.append("node_2")
        if should_fail["node_2"]:
            should_fail["node_2"] = False
            raise RuntimeError("falha transitória no nó 2")
        return {**state, "n2": True}

    def n3(state: dict[str, Any]) -> dict[str, Any]:
        calls.append("node_3")
        return {**state, "n3": True}

    graph = StatefulAgentGraph(
        nodes=[
            FunctionGraphNode("node_1", n1),
            FunctionGraphNode("node_2", n2),
            FunctionGraphNode("node_3", n3),
        ],
        checkpoint_store=store,
    )

    with pytest.raises(RuntimeError, match="falha transitória no nó 2"):
        graph.run({"seed": 7}, run_id="run-node2-fail")

    digest_after_node1 = store.checkpoint_digest
    assert len(digest_after_node1) == 64
    assert calls == ["node_1", "node_2"]

    receipt = graph.run(run_id="run-node2-fail", resume_from_digest=digest_after_node1)
    assert calls == ["node_1", "node_2", "node_2", "node_3"]
    assert receipt.skipped_nodes == ("node_1",)
    assert receipt.executed_nodes == ("node_2", "node_3")
    assert receipt.state == {"seed": 7, "n1": True, "n2": True, "n3": True}


def test_multimodal_harness_propagates_media_digests_to_output(tmp_path: Path) -> None:
    """Harness multimodal offline valida fixtures VLM (imagem) e Áudio (ASR->texto) preservando digests."""
    png_bytes = build_minimal_png_bytes()
    wav_bytes = build_minimal_wav_bytes()
    expected_image_sha256 = hashlib.sha256(png_bytes).hexdigest()
    expected_audio_sha256 = hashlib.sha256(wav_bytes).hexdigest()

    vlm_input = MultimodalInput.from_bytes(
        png_bytes,
        mime_type="image/png",
        payload_ref="fixture://ci/vlm_sample_1x1.png",
        text_prompt="Identifique o estado visual do painel de telemetria.",
    )
    audio_input = MultimodalInput.from_bytes(
        wav_bytes,
        mime_type="audio/wav",
        payload_ref="fixture://ci/asr_sample_8khz.wav",
        transcript="confirmar status operacional do protocolo arkhe",
    )

    wal_file = tmp_path / "multimodal_harness.wal.jsonl"
    harness = MultimodalEvalHarness(checkpoint_store=JsonlWalCheckpointStore(wal_file))
    receipt = harness.evaluate(
        [vlm_input, audio_input],
        run_id="run-multimodal-ci-001",
        payload_bytes_by_ref={
            vlm_input.payload_ref: png_bytes,
            audio_input.payload_ref: wav_bytes,
        },
    )

    assert receipt.status == "COMPLETED"
    assert receipt.executed_nodes == (
        "ingest_multimodal_inputs",
        "evaluate_modalities",
        "seal_multimodal_receipt",
    )
    assert receipt.media_digests == {
        "image_sha256": [expected_image_sha256],
        "audio_sha256": [expected_audio_sha256],
    }
    assert receipt.state["eval_summary"] == {
        "total_inputs": 2,
        "image_count": 1,
        "audio_count": 1,
        "all_ok": True,
    }
    evaluations = receipt.state["evaluations"]
    assert evaluations[0]["modality"] == "vlm"
    assert evaluations[0]["image_sha256"] == expected_image_sha256
    assert evaluations[1]["modality"] == "asr"
    assert evaluations[1]["audio_sha256"] == expected_audio_sha256
    assert evaluations[1]["transcript"] == "confirmar status operacional do protocolo arkhe"

    # Execução repetida com os mesmos insumos gera exatamente o mesmo receipt_digest determinístico.
    harness_repeat = MultimodalEvalHarness(
        checkpoint_store=JsonlWalCheckpointStore(tmp_path / "multimodal_harness_repeat.wal.jsonl")
    )
    receipt_repeat = harness_repeat.evaluate(
        [vlm_input, audio_input],
        run_id="run-multimodal-ci-001",
        payload_bytes_by_ref={
            vlm_input.payload_ref: png_bytes,
            audio_input.payload_ref: wav_bytes,
        },
    )
    assert receipt_repeat.final_checkpoint_digest == receipt.final_checkpoint_digest
    assert receipt_repeat.receipt_digest == receipt.receipt_digest


def test_wal_checkpoint_store_rejects_tampered_jsonl_fail_closed(tmp_path: Path) -> None:
    """Adulteração de estado no WAL/JSONL ou digest desconhecido falha fechado."""
    wal_file = tmp_path / "tampered.wal.jsonl"
    store = JsonlWalCheckpointStore(wal_file)
    graph = StatefulAgentGraph(
        nodes=[FunctionGraphNode("n1", lambda s: {**s, "ok": True})],
        checkpoint_store=store,
    )
    receipt = graph.run({"v": 1}, run_id="run-tamper-001")

    with pytest.raises(GraphContractError, match="FAIL_CLOSED"):
        store.resume("0" * 64)

    raw_line = json.loads(wal_file.read_text(encoding="utf-8").splitlines()[0])
    raw_line["state"]["v"] = 999
    wal_file.write_text(json.dumps(raw_line) + "\n", encoding="utf-8")

    with pytest.raises(GraphContractError, match="divergência de integridade"):
        JsonlWalCheckpointStore(wal_file).resume(receipt.final_checkpoint_digest)


def test_multimodal_input_rejects_invalid_digest_or_mime_mismatch_fail_closed() -> None:
    """Valida rejeição fail-closed de SHA-256 malformado ou incompatível com `mime_type`."""
    valid_sha = "a" * 64

    with pytest.raises(GraphContractError, match="64 caracteres hexadecimais"):
        MultimodalInput(
            mime_type="image/png",
            payload_ref="fixture://bad.png",
            image_sha256="not-a-sha256",
        )

    with pytest.raises(GraphContractError, match="image_sha256"):
        MultimodalInput(
            mime_type="image/png",
            payload_ref="fixture://mismatch.png",
            audio_sha256=valid_sha,
        )

    with pytest.raises(GraphContractError, match="audio_sha256"):
        MultimodalInput(
            mime_type="audio/wav",
            payload_ref="fixture://mismatch.wav",
            image_sha256=valid_sha,
        )


def test_stateful_graph_preserves_tcb_isolation_without_importing_copilot() -> None:
    """Importar `graph_contract` e `stateful_graph` nunca carrega `agi_core.copilot`."""
    agi_core_src = str(REPO_ROOT / "packages" / "agi-core" / "src")
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{agi_core_src}{os.pathsep}{existing}" if existing else agi_core_src

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "import agi_core.graph_contract, agi_core.stateful_graph; "
                "assert 'agi_core.copilot' not in sys.modules"
            ),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_vision_gateway_thin_client_verifies_image_sha256_and_grounded_regions() -> None:
    """Cliente fino `VisionGatewayClient` consome `/v1/serving/vision/extract` e falha fechado em digest divergente ou 503."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    from agi_core.runtime_client import (
        RuntimeClientError,
        VisionGatewayClient,
        VisionServingPort,
    )

    png_bytes = build_minimal_png_bytes()
    expected_sha256 = hashlib.sha256(png_bytes).hexdigest()
    mode = {"behavior": "ok"}
    captured_auth: list[str | None] = []

    class _VisionHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            req_body = json.loads(raw.decode("utf-8"))
            captured_auth.append(self.headers.get("Authorization"))
            if self.path != "/v1/serving/vision/extract":
                self.send_response(404)
                self.end_headers()
                return
            if mode["behavior"] == "503":
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps({"error": "vllm_vision_unavailable", "fail_closed": True}).encode(
                        "utf-8"
                    )
                )
                return

            returned_sha = expected_sha256 if mode["behavior"] == "ok" else ("0" * 64)
            resp = {
                "result": {
                    "tenant_id": req_body["tenant_id"],
                    "model": req_body["model"],
                    "backend": req_body["backend"],
                    "mime_type": req_body["mime_type"],
                    "image_sha256": returned_sha,
                    "width": 1,
                    "height": 1,
                    "payload_bytes": len(png_bytes),
                    "extracted_text": "Documento Arkhe",
                    "regions": [
                        {
                            "region_id": "r-0",
                            "label": "text",
                            "text": "Documento Arkhe",
                            "bbox": [0.0, 0.0, 1.0, 1.0],
                            "confidence": 0.99,
                            "image_sha256": returned_sha,
                        }
                    ],
                    "record_digest": "ab" * 32,
                    "signature": "cd" * 32,
                    "signature_alg": "hmac-sha256",
                },
                "fail_closed": True,
                "latency_ms": 4.2,
            }
            payload_out = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload_out)))
            self.end_headers()
            self.wfile.write(payload_out)

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    server = ThreadingHTTPServer(("127.0.0.1", 0), _VisionHandler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = VisionGatewayClient(
            f"http://127.0.0.1:{port}",
            bearer_token="tok-thin-vision",
            timeout_secs=5.0,
        )
        assert isinstance(client, VisionServingPort)

        # 1) Caminho feliz: retorna GroundedDocumentResult com image_sha256 e regiões verificadas.
        doc = client.extract_vision_document(
            tenant_id="tenant-qagi",
            model="qwen2.5-vl-7b",
            mime_type="image/png",
            image_bytes=png_bytes,
        )
        assert doc.image_sha256 == expected_sha256
        assert len(doc.regions) == 1
        assert doc.regions[0].image_sha256 == expected_sha256
        assert doc.regions[0].text == "Documento Arkhe"
        assert captured_auth[-1] == "Bearer tok-thin-vision"

        # 2) Divergência de image_sha256 na resposta -> falha fechada.
        mode["behavior"] = "tampered_sha"
        with pytest.raises(RuntimeClientError, match="image_sha256"):
            client.extract_vision_document(
                tenant_id="tenant-qagi",
                model="qwen2.5-vl-7b",
                mime_type="image/png",
                image_bytes=png_bytes,
            )

        # 3) Gateway 503 -> falha fechada.
        mode["behavior"] = "503"
        with pytest.raises(RuntimeClientError, match="HTTP 503"):
            client.extract_vision_document(
                tenant_id="tenant-qagi",
                model="qwen2.5-vl-7b",
                mime_type="image/png",
                image_bytes=png_bytes,
            )
    finally:
        server.shutdown()
        server.server_close()


def test_multimodal_harness_requires_voice_turn_adapter_in_runtime_and_handles_barge_in(
    tmp_path: Path,
) -> None:
    """Caminho de runtime exige `VoiceTurnAdapter` (sem `_default_offline_asr_evaluator`) e respeita `barge-in`."""
    assert not hasattr(stateful_graph_module, "_default_offline_asr_evaluator")

    wav_bytes = build_minimal_wav_bytes()
    runtime_audio = MultimodalInput.from_bytes(
        wav_bytes,
        mime_type="audio/wav",
        payload_ref="s3://arkhe-runtime/calls/call-01.wav",
        metadata={"audio_duration_ms": 1800},
    )

    # 1. Sem VoiceTurnAdapter, caminho de runtime (não-fixture://) falha fechado.
    harness_no_adapter = MultimodalEvalHarness(
        checkpoint_store=JsonlWalCheckpointStore(tmp_path / "no_adapter.wal.jsonl")
    )
    with pytest.raises(GraphContractError, match="FAIL_CLOSED: avaliação de áudio em runtime"):
        harness_no_adapter.evaluate(
            [runtime_audio],
            run_id="run-runtime-no-adapter",
            payload_bytes_by_ref={runtime_audio.payload_ref: wav_bytes},
        )

    # 2. Com VoiceTurnAdapter plugável, executa STT -> LLM -> TTS e sela transcrição real no recibo.
    tts_emitted = 0

    class StubVoiceTurnAdapter:
        def stream_turn(
            self,
            request: VoiceTurnRequest,
            *,
            cancellation_token: CancellationToken | None = None,
        ):
            nonlocal tts_emitted
            token = cancellation_token or CancellationToken()
            if token.is_cancelled:
                yield VoiceTurnEvent(
                    turn_id=request.turn_id,
                    sequence=0,
                    kind=VoiceTurnEventKind.BARGE_IN_ABORTED,
                    cancel_reason=token.reason or "barge_in",
                )
                return
            yield VoiceTurnEvent(
                turn_id=request.turn_id,
                sequence=0,
                kind=VoiceTurnEventKind.STT_FINAL,
                text="confirmar protocolo de atendimento",
            )
            yield VoiceTurnEvent(
                turn_id=request.turn_id,
                sequence=1,
                kind=VoiceTurnEventKind.LLM_TOKEN,
                text="Protocolo confirmado.",
            )
            tts_emitted += 1
            yield VoiceTurnEvent(
                turn_id=request.turn_id,
                sequence=2,
                kind=VoiceTurnEventKind.TTS_AUDIO_CHUNK,
                audio_chunk=b"TTS-PCM-01",
            )
            yield VoiceTurnEvent(
                turn_id=request.turn_id,
                sequence=3,
                kind=VoiceTurnEventKind.TURN_COMPLETED,
                text="Protocolo confirmado.",
            )

    harness = MultimodalEvalHarness(
        checkpoint_store=JsonlWalCheckpointStore(tmp_path / "voice_adapter.wal.jsonl"),
        voice_turn_adapter=StubVoiceTurnAdapter(),
        max_audio_bytes=4096,
        max_audio_duration_ms=5000,
    )
    receipt = harness.evaluate(
        [runtime_audio],
        run_id="run-runtime-voice-ok",
        payload_bytes_by_ref={runtime_audio.payload_ref: wav_bytes},
    )
    assert receipt.status == "COMPLETED"
    eval_entry = receipt.state["evaluations"][0]
    assert eval_entry["transcript"] == "confirmar protocolo de atendimento"
    assert eval_entry["llm_response"] == "Protocolo confirmado."
    assert eval_entry["aborted"] is False
    assert len(eval_entry["tts_chunk_digests"]) == 1
    assert tts_emitted == 1

    # 3. Cancelamento por `barge-in` aborta o turno de voz sem emitir TTS.
    barge_in = CancellationToken()
    barge_in.cancel("caller_interrupted")
    aborted_receipt = harness.evaluate(
        [runtime_audio],
        run_id="run-runtime-voice-barge-in",
        payload_bytes_by_ref={runtime_audio.payload_ref: wav_bytes},
        cancellation_token=barge_in,
    )
    aborted_entry = aborted_receipt.state["evaluations"][0]
    assert aborted_entry["aborted"] is True
    assert aborted_entry["cancel_reason"] == "caller_interrupted"
    assert aborted_entry["status"] == "ABORTED"
    assert tts_emitted == 1

    # 4. Excesso de duração do áudio falha fechado.
    over_duration_audio = MultimodalInput.from_bytes(
        wav_bytes,
        mime_type="audio/wav",
        payload_ref="s3://arkhe-runtime/calls/call-too-long.wav",
        metadata={"audio_duration_ms": 9000},
    )
    with pytest.raises(GraphContractError, match="FAIL_CLOSED: duração do áudio excede"):
        harness.evaluate(
            [over_duration_audio],
            run_id="run-runtime-voice-overduration",
            payload_bytes_by_ref={over_duration_audio.payload_ref: wav_bytes},
        )
