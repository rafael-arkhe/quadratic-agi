"""Harness de avaliação multimodal (VLM/OCR/ASR) e builders de fixtures (`agi-core`).

Isola a avaliação determinística de entradas multimodais (imagem+texto via
`VisionOcrAdapter` e turno de voz via `VoiceTurnAdapter` ou fixtures `fixture://`)
e os geradores determinísticos de fixtures PNG/WAV para testes offline em CI.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e contratos internos de
`agi_core`, NUNCA importa o módulo `json` bruto nem `agi_core.copilot`, e não
realiza chamadas de rede externas.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from agi_core.graph_contract import (
    CheckpointRecord,
    CheckpointStore,
    GraphExecutionReceipt,
    MultimodalInput,
)
from agi_core.langgraph_contract import (
    DEFAULT_MAX_AUDIO_BYTES,
    DEFAULT_MAX_AUDIO_DURATION_MS,
    CancellationToken,
    GovernanceMandate,
    TripwireEvent,
    VisionOcrAdapter,
    VisionPayloadLimits,
    VoiceTurnAdapter,
)
from agi_core.stateful_graph import (
    _build_minimal_png_bytes_impl,
    _build_minimal_wav_bytes_impl,
    _MultimodalEvalHarnessImpl,
)

if TYPE_CHECKING:
    from agi_core.stateful_graph import StatefulAgentGraph


class MultimodalEvalHarness(_MultimodalEvalHarnessImpl):
    """Harness de avaliação multimodal (VLM/OCR imagem+texto e turno de voz plugável via `VoiceTurnAdapter`)."""

    def __init__(
        self,
        checkpoint_store: CheckpointStore | None = None,
        *,
        vlm_evaluator: Callable[[MultimodalInput], Mapping[str, Any]] | None = None,
        asr_evaluator: Callable[[MultimodalInput], Mapping[str, Any]] | None = None,
        vision_adapter: VisionOcrAdapter | None = None,
        vision_limits: VisionPayloadLimits | None = None,
        voice_turn_adapter: VoiceTurnAdapter | None = None,
        max_audio_bytes: int = DEFAULT_MAX_AUDIO_BYTES,
        max_audio_duration_ms: int = DEFAULT_MAX_AUDIO_DURATION_MS,
        governance_mandate: GovernanceMandate | None = None,
        v1_audit_sink: Callable[[TripwireEvent], None] | None = None,
    ) -> None:
        super().__init__(
            checkpoint_store=checkpoint_store,
            vlm_evaluator=vlm_evaluator,
            asr_evaluator=asr_evaluator,
            vision_adapter=vision_adapter,
            vision_limits=vision_limits,
            voice_turn_adapter=voice_turn_adapter,
            max_audio_bytes=max_audio_bytes,
            max_audio_duration_ms=max_audio_duration_ms,
            governance_mandate=governance_mandate,
            v1_audit_sink=v1_audit_sink,
        )

    @property
    def vision_adapter(self) -> VisionOcrAdapter:
        """Retorna o adaptador de visão OCR/grounding acoplado ao harness multimodal."""
        return super().vision_adapter

    @property
    def graph(self) -> StatefulAgentGraph:
        """Grafo subjacente utilizado pelo harness multimodal."""
        return super().graph

    @property
    def checkpoint_store(self) -> CheckpointStore:
        """Store de checkpoints associado ao harness."""
        return super().checkpoint_store

    def evaluate(
        self,
        inputs: Sequence[MultimodalInput],
        *,
        run_id: str,
        payload_bytes_by_ref: Mapping[str, bytes] | None = None,
        resume_from_digest: str | None = None,
        on_after_checkpoint: Callable[[CheckpointRecord], None] | None = None,
        cancellation_token: CancellationToken | None = None,
    ) -> GraphExecutionReceipt:
        """Executa o harness multimodal validando digests, limites de áudio e propagando-os ao recibo."""
        return super().evaluate(
            inputs,
            run_id=run_id,
            payload_bytes_by_ref=payload_bytes_by_ref,
            resume_from_digest=resume_from_digest,
            on_after_checkpoint=on_after_checkpoint,
            cancellation_token=cancellation_token,
        )


def build_minimal_png_bytes(
    *,
    width: int = 1,
    height: int = 1,
    ocr_text: str | None = None,
) -> bytes:
    """Gera bytes determinísticos de uma imagem PNG válida para fixtures offline de CI."""
    return _build_minimal_png_bytes_impl(width=width, height=height, ocr_text=ocr_text)


def build_minimal_wav_bytes(
    *, sample_rate: int = 8000, samples: Sequence[int] = (0, 1024, -1024, 0)
) -> bytes:
    """Gera bytes determinísticos de áudio WAV PCM 16-bit mono para fixtures offline de CI."""
    return _build_minimal_wav_bytes_impl(sample_rate=sample_rate, samples=samples)


__all__ = [
    "MultimodalEvalHarness",
    "build_minimal_png_bytes",
    "build_minimal_wav_bytes",
]
