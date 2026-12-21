"""Testes unitários de consumidor para orquestração em grafo LangGraph em `agi_core`.

Valida o guardrail mecânico obrigatório:
`tests/unit/test_langgraph_runner_consumer.py::test_langgraph_thread_resumes_with_memory_saver_checkpoint`
além do isolamento de interface (`ArkheGraphAdapter`), bridge multimodal (imagem/áudio),
digests determinísticos compatíveis com recibos Arkhe e comportamento fail-closed.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest
from agi_core.langgraph_contract import (
    LANGGRAPH_CONTRACT_SCHEMA_VERSION,
    ArkheGraphAdapter,
    ArkheGraphInput,
    CheckpointerKind,
    GraphExecutionStatus,
    LangGraphContractError,
    MediaModality,
    MultimodalAttachment,
)
from agi_core.langgraph_runner import LangGraphRunner, MultimodalInputBridge

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_CONTEXT_HASH = hashlib.sha256(b"arkhe-copilot-context-v1").hexdigest()


def test_langgraph_thread_resumes_with_memory_saver_checkpoint() -> None:
    """Thread multi-etapa persiste estado no `MemorySaver` e retoma preservando histórico e digest."""
    runner = LangGraphRunner(checkpointer_kind=CheckpointerKind.MEMORY)
    assert isinstance(runner, ArkheGraphAdapter)
    assert runner.checkpointer_kind == CheckpointerKind.MEMORY

    image_attachment = MultimodalAttachment.from_bytes(
        modality=MediaModality.IMAGE,
        mime_type="image/png",
        payload=b"\x89PNG\r\n\x1a\narkhe-frame-01",
        storage_uri="s3://arkhe-evidence/frames/frame-01.png",
        metadata={"source": "camera-front"},
    )
    first_request = ArkheGraphInput(
        thread_id="thread-copilot-001",
        step_input="analisar incidente de fatura com comprovante",
        context_hash=SAMPLE_CONTEXT_HASH,
        attachments=(image_attachment,),
    )

    first_result = runner.invoke(first_request)
    assert first_result.schema_version == LANGGRAPH_CONTRACT_SCHEMA_VERSION
    assert first_result.thread_id == "thread-copilot-001"
    assert first_result.status == GraphExecutionStatus.COMPLETED
    assert first_result.resumed_from_checkpoint is False
    assert len(first_result.steps_executed) == 1
    assert first_result.steps_executed[0].step_index == 0
    assert first_result.output_payload["turn"] == 1
    assert first_result.output_payload["modalities"] == ["image"]
    assert first_result.attachment_digests == (image_attachment.canonical_digest_sha256(),)
    assert runner.get_state_digest("thread-copilot-001") == first_result.state_digest_sha256

    audio_attachment = MultimodalAttachment.from_bytes(
        modality=MediaModality.AUDIO,
        mime_type="audio/wav",
        payload=b"RIFF\x24\x00\x00\x00WAVEfmt arkhe-voice-02",
        storage_uri="s3://arkhe-evidence/audio/voice-02.wav",
        metadata={"channel": "n1-call"},
    )
    resumed_result = runner.resume(
        "thread-copilot-001",
        step_input="confirmar transcrição de áudio do atendente",
        attachments=(audio_attachment,),
    )
    assert resumed_result.thread_id == "thread-copilot-001"
    assert resumed_result.status == GraphExecutionStatus.COMPLETED
    assert resumed_result.resumed_from_checkpoint is True
    assert resumed_result.checkpoint_id != first_result.checkpoint_id
    assert len(resumed_result.steps_executed) == 2
    assert [step.step_index for step in resumed_result.steps_executed] == [0, 1]
    assert resumed_result.output_payload["turn"] == 2
    assert resumed_result.output_payload["history"] == [
        "analisar incidente de fatura com comprovante",
        "confirmar transcrição de áudio do atendente",
    ]
    assert resumed_result.output_payload["modalities"] == ["audio", "image"]
    assert resumed_result.output_payload["multimodal_count"] == 2
    assert resumed_result.attachment_digests == (
        image_attachment.canonical_digest_sha256(),
        audio_attachment.canonical_digest_sha256(),
    )
    assert resumed_result.state_digest_sha256 != first_result.state_digest_sha256
    assert runner.get_state_digest("thread-copilot-001") == resumed_result.state_digest_sha256

    history = runner.get_checkpoint_history("thread-copilot-001")
    assert len(history) >= 2
    assert first_result.checkpoint_id in history
    assert resumed_result.checkpoint_id in history


def test_langgraph_state_digest_is_deterministic_across_independent_runners() -> None:
    """Dois runners independentes com a mesma entrada produzem o mesmo `state_digest_sha256`."""
    attachment = MultimodalAttachment.from_bytes(
        modality=MediaModality.IMAGE,
        mime_type="image/webp",
        payload=b"RIFF\x10\x00\x00\x00WEBPVP8 arkhe-deterministic",
    )
    request = ArkheGraphInput(
        thread_id="thread-deterministic-01",
        step_input="etapa-deterministica-1",
        context_hash=SAMPLE_CONTEXT_HASH,
        attachments=(attachment,),
    )

    runner_a = LangGraphRunner(checkpointer_kind=CheckpointerKind.MEMORY)
    runner_b = LangGraphRunner(checkpointer_kind=CheckpointerKind.MEMORY)

    res_a1 = runner_a.invoke(request)
    res_b1 = runner_b.invoke(request)
    assert res_a1.state_digest_sha256 == res_b1.state_digest_sha256
    assert res_a1.steps_executed == res_b1.steps_executed

    res_a2 = runner_a.resume("thread-deterministic-01", step_input="etapa-deterministica-2")
    res_b2 = runner_b.resume("thread-deterministic-01", step_input="etapa-deterministica-2")
    assert res_a2.state_digest_sha256 == res_b2.state_digest_sha256
    assert res_a2.steps_executed == res_b2.steps_executed


def test_langgraph_resume_unknown_thread_fails_closed() -> None:
    """Retomar uma thread sem checkpoint persistido deve falhar fechado."""
    runner = LangGraphRunner(checkpointer_kind=CheckpointerKind.MEMORY)
    assert runner.get_state_digest("thread-inexistente") is None
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED"):
        runner.resume("thread-inexistente", step_input="tentativa-invalida")


def test_langgraph_postgres_saver_requires_valid_dsn_fail_closed() -> None:
    """Configurar `CheckpointerKind.POSTGRES` sem DSN válido deve falhar fechado."""
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: postgres_dsn"):
        LangGraphRunner(checkpointer_kind=CheckpointerKind.POSTGRES)

    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: postgres_dsn inválido"):
        LangGraphRunner(
            checkpointer_kind=CheckpointerKind.POSTGRES,
            postgres_dsn="sqlite:///tmp/invalido.db",
        )


def test_multimodal_bridge_rejects_invalid_mime_and_supports_custom_processor() -> None:
    """Bridge multimodal bloqueia MIME incompatível e aceita processador determinístico injetado."""
    with pytest.raises(LangGraphContractError, match="mime_type"):
        MultimodalAttachment.from_bytes(
            modality=MediaModality.IMAGE,
            mime_type="audio/wav",
            payload=b"dados-incompativeis",
        )

    bridge = MultimodalInputBridge(
        processor=lambda item: {
            "modality": item.modality.value,
            "sha256_prefix": item.content_sha256[:12],
        }
    )
    runner = LangGraphRunner(
        checkpointer_kind=CheckpointerKind.MEMORY,
        multimodal_bridge=bridge,
    )
    audio = MultimodalAttachment.from_bytes(
        modality=MediaModality.AUDIO,
        mime_type="audio/mpeg",
        payload=b"ID3arkhe-audio-sample",
    )
    result = runner.invoke(
        ArkheGraphInput(
            thread_id="thread-bridge-custom",
            step_input="processar-audio",
            context_hash=SAMPLE_CONTEXT_HASH,
            attachments=(audio,),
        )
    )
    assert result.attachment_digests == (audio.canonical_digest_sha256(),)
    assert result.output_payload["modalities"] == ["audio"]


def test_langgraph_contract_isolates_arkhe_from_langgraph_and_copilot() -> None:
    """Importar `agi_core.langgraph_contract` nunca carrega `langgraph` nem `agi_core.copilot`."""
    agi_core_src = str(REPO_ROOT / "packages" / "agi-core" / "src")
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{agi_core_src}{os.pathsep}{existing}" if existing else agi_core_src
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, agi_core.langgraph_contract as contract; "
                "assert 'langgraph' not in sys.modules; "
                "assert 'agi_core.copilot' not in sys.modules; "
                "assert hasattr(contract, 'ArkheGraphAdapter')"
            ),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert probe.returncode == 0, f"STDOUT={probe.stdout}\nSTDERR={probe.stderr}"
