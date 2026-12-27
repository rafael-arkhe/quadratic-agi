"""Executor declarativo em grafo baseado em LangGraph (`StateGraph` + checkpointer).

Implementa o contrato `ArkheGraphAdapter` definido em `agi_core.langgraph_contract`,
fornecendo:
- Orquestração multi-etapa declarativa via `langgraph.graph.StateGraph`.
- Checkpointing persistente via `PostgresSaver` em produção e `MemorySaver` em CI/testes.
- Bridge determinístico para entradas multimodais (imagem e áudio).
- Camada de selagem de digest `SHA-256` compatível com recibos Arkhe, isolada de
  metadados não determinísticos do runtime LangGraph.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack
from typing import Any, TypedDict

from agi_core.langgraph_contract import (
    BROWSER_DOM_CAPABILITY,
    BROWSER_DOM_TOOL_NAME,
    CODE_INTERPRETER_EXEC_CAPABILITY,
    CODE_INTERPRETER_TOOL_NAME,
    DEFAULT_MAX_AUDIO_BYTES,
    DEFAULT_MAX_AUDIO_DURATION_MS,
    LANGGRAPH_CONTRACT_SCHEMA_VERSION,
    ArkheGraphAdapter,
    ArkheGraphInput,
    ArkheGraphResult,
    CancellationToken,
    CheckpointerKind,
    CodeInterpreterLimits,
    CodeInterpreterOutput,
    GovernanceMandate,
    GraphExecutionStatus,
    GraphStepRecord,
    LangGraphContractError,
    MediaModality,
    MultimodalAttachment,
    MultimodalTriageResult,
    ToolCapabilityPolicy,
    TripwireEvent,
    VisionDocumentExtraction,
    VisionOcrAdapter,
    VisionPayloadLimits,
    VoiceTurnAdapter,
    VoiceTurnEvent,
    VoiceTurnEventKind,
    VoiceTurnRequest,
    canonical_json_dumps,
    compute_canonical_state_digest,
    strip_active_media_metadata,
    strip_active_metadata_mapping,
    triage_multimodal_text,
    triage_nested_payload,
    verify_canonical_state_digest,
    verify_thread_context_binding,
)
from agi_core.vision_ocr import VisionOcrGroundingAdapter

try:
    from langgraph.checkpoint.memory import MemorySaver
    from langgraph.graph import END, START, StateGraph
except ImportError as exc:  # pragma: no cover - proteção fail-closed quando extra não instalado
    raise LangGraphContractError(
        "FAIL_CLOSED: dependência 'langgraph' indisponível no ambiente."
    ) from exc

STEP_INPUT_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:STEP_INPUT:v1\x00"
STEP_OUTPUT_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:STEP_OUTPUT:v1\x00"


class _ArkheGraphState(TypedDict):
    """Estado interno do `StateGraph` encapsulado dentro de `LangGraphRunner`."""

    thread_id: str
    context_hash: str
    step_input: str
    pending_attachments: list[dict[str, Any]]
    multimodal_items: list[dict[str, Any]]
    step_records: list[dict[str, Any]]
    turn_count: int
    output_payload: dict[str, Any]
    status: str
    state_digest_sha256: str


def _digest_domain_payload(domain: bytes, payload: Mapping[str, Any]) -> str:
    encoded = canonical_json_dumps(payload).encode("utf-8")
    return hashlib.sha256(domain + encoded).hexdigest()


_REQUIRED_SEALED_STATE_FIELDS: tuple[str, ...] = (
    "context_hash",
    "output_payload",
    "status",
    "step_records",
    "thread_id",
    "turn_count",
)


def _build_canonical_state_projection(state: Mapping[str, Any]) -> dict[str, Any]:
    """Constrói a projeção canônica selada usada tanto na selagem quanto na verificação fail-closed."""
    for field in _REQUIRED_SEALED_STATE_FIELDS:
        if field not in state:
            raise LangGraphContractError(
                f"FAIL_CLOSED: campo obrigatório {field!r} ausente no estado do checkpoint."
            )
    raw_multimodal_items = state.get("multimodal_items", [])
    if isinstance(raw_multimodal_items, (str, bytes)) or not isinstance(
        raw_multimodal_items, Sequence
    ):
        raise LangGraphContractError(
            "FAIL_CLOSED: campo 'multimodal_items' inválido no estado do checkpoint."
        )
    attachment_digests: list[str] = []
    for item in raw_multimodal_items:
        if not isinstance(item, Mapping) or "attachment_digest" not in item:
            raise LangGraphContractError(
                "FAIL_CLOSED: item corrompido em 'multimodal_items' no estado do checkpoint."
            )
        attachment_digests.append(str(item["attachment_digest"]))
    return {
        "attachment_digests": attachment_digests,
        "context_hash": state["context_hash"],
        "output_payload": state["output_payload"],
        "schema_version": LANGGRAPH_CONTRACT_SCHEMA_VERSION,
        "status": state["status"],
        "steps_executed": state["step_records"],
        "thread_id": state["thread_id"],
        "turn_count": state["turn_count"],
    }


def _verify_checkpoint_snapshot(values: Mapping[str, Any]) -> str:
    """Valida a integridade criptográfica do snapshot carregado do checkpointer (fail-closed)."""
    canonical_projection = _build_canonical_state_projection(values)
    raw_digest = values.get("state_digest_sha256")
    if raw_digest is not None and not isinstance(raw_digest, str):
        raise LangGraphContractError(
            "FAIL_CLOSED: campo state_digest_sha256 deve ser digest hexadecimal de 64 caracteres."
        )
    return verify_canonical_state_digest(canonical_projection, raw_digest)


def _validate_positive_limit(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise LangGraphContractError(
            f"FAIL_CLOSED: limite {field_name} deve ser inteiro positivo (> 0)."
        )
    return value


def _parse_audio_duration_ms(metadata: Mapping[str, str]) -> int | None:
    raw = metadata.get("audio_duration_ms", metadata.get("duration_ms"))
    if raw is None:
        return None
    try:
        parsed = int(str(raw).strip())
    except ValueError as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: metadata audio_duration_ms inválida: {raw!r}."
        ) from exc
    if parsed <= 0:
        raise LangGraphContractError(
            f"FAIL_CLOSED: metadata audio_duration_ms deve ser positiva (> 0): {parsed}."
        )
    return parsed


class PipelineVoiceTurnAdapter:
    """Adaptador plugável de turno de voz (STT -> C3/C4 -> LLM -> TTS) com cancelamento por `barge-in`."""

    def __init__(
        self,
        *,
        stt_transcriber: Callable[[VoiceTurnRequest], str],
        llm_responder: Callable[[str, VoiceTurnRequest], Iterable[str]],
        tts_synthesizer: Callable[[str, VoiceTurnRequest], Iterable[bytes]],
        max_audio_bytes: int = DEFAULT_MAX_AUDIO_BYTES,
        max_audio_duration_ms: int = DEFAULT_MAX_AUDIO_DURATION_MS,
        governance_mandate: GovernanceMandate | None = None,
        v1_audit_sink: Callable[[TripwireEvent], None] | None = None,
    ) -> None:
        if not callable(stt_transcriber):
            raise LangGraphContractError("FAIL_CLOSED: stt_transcriber deve ser chamável.")
        if not callable(llm_responder):
            raise LangGraphContractError("FAIL_CLOSED: llm_responder deve ser chamável.")
        if not callable(tts_synthesizer):
            raise LangGraphContractError("FAIL_CLOSED: tts_synthesizer deve ser chamável.")
        if governance_mandate is not None and not isinstance(governance_mandate, GovernanceMandate):
            raise LangGraphContractError(
                "FAIL_CLOSED: governance_mandate deve ser instância de GovernanceMandate (GOV2)."
            )
        if v1_audit_sink is not None and not callable(v1_audit_sink):
            raise LangGraphContractError("FAIL_CLOSED: v1_audit_sink deve ser chamável.")
        self._stt_transcriber = stt_transcriber
        self._llm_responder = llm_responder
        self._tts_synthesizer = tts_synthesizer
        self._max_audio_bytes = _validate_positive_limit(max_audio_bytes, "max_audio_bytes")
        self._max_audio_duration_ms = _validate_positive_limit(
            max_audio_duration_ms, "max_audio_duration_ms"
        )
        self._governance_mandate = governance_mandate
        self._v1_audit_sink = v1_audit_sink

    def stream_turn(
        self,
        request: VoiceTurnRequest,
        *,
        cancellation_token: CancellationToken | None = None,
    ) -> Iterator[VoiceTurnEvent]:
        """Executa o pipeline STT -> C3/C4 -> LLM -> TTS em streaming, abortando em `barge-in` ou injeção."""
        if not isinstance(request, VoiceTurnRequest):
            raise LangGraphContractError(
                "FAIL_CLOSED: request do turno de voz deve ser instância de VoiceTurnRequest."
            )
        if request.audio_size_bytes > self._max_audio_bytes:
            raise LangGraphContractError(
                "FAIL_CLOSED: tamanho do áudio excede limite configurado no VoiceTurnAdapter "
                f"({request.audio_size_bytes}B > {self._max_audio_bytes}B)."
            )
        if request.audio_duration_ms > self._max_audio_duration_ms:
            raise LangGraphContractError(
                "FAIL_CLOSED: duração do áudio excede limite configurado no VoiceTurnAdapter "
                f"({request.audio_duration_ms}ms > {self._max_audio_duration_ms}ms)."
            )
        token = cancellation_token if cancellation_token is not None else CancellationToken()
        if not isinstance(token, CancellationToken):
            raise LangGraphContractError(
                "FAIL_CLOSED: cancellation_token deve ser instância de CancellationToken."
            )

        seq = 0

        def _abort_event() -> VoiceTurnEvent:
            return VoiceTurnEvent(
                turn_id=request.turn_id,
                sequence=seq,
                kind=VoiceTurnEventKind.BARGE_IN_ABORTED,
                cancel_reason=token.reason or "barge_in",
            )

        if token.is_cancelled:
            yield _abort_event()
            return

        # Estágio 0 (Ring 1): remoção de metadados ativos (ID3/EXIF/XMP/comentários) antes do STT.
        stripped_fields: list[str] = []
        sanitized_meta, stripped_meta = strip_active_metadata_mapping(request.metadata)
        stripped_fields.extend(stripped_meta)
        sanitized_request = request
        if request.audio_bytes is not None:
            sanitized_audio, stripped_audio = strip_active_media_metadata(
                request.audio_bytes,
                mime_type=request.audio_mime_type,
            )
            stripped_fields.extend(stripped_audio)
            if stripped_audio or stripped_meta:
                sanitized_request = VoiceTurnRequest.from_bytes(
                    turn_id=request.turn_id,
                    audio_mime_type=request.audio_mime_type,
                    payload=sanitized_audio,
                    audio_duration_ms=request.audio_duration_ms,
                    locale=request.locale,
                    max_audio_bytes=request.max_audio_bytes,
                    max_audio_duration_ms=request.max_audio_duration_ms,
                    storage_uri=request.storage_uri,
                    metadata=sanitized_meta,
                )
        elif stripped_meta:
            sanitized_request = VoiceTurnRequest(
                turn_id=request.turn_id,
                audio_mime_type=request.audio_mime_type,
                audio_sha256=request.audio_sha256,
                audio_size_bytes=request.audio_size_bytes,
                audio_duration_ms=request.audio_duration_ms,
                audio_bytes=None,
                locale=request.locale,
                max_audio_bytes=request.max_audio_bytes,
                max_audio_duration_ms=request.max_audio_duration_ms,
                storage_uri=request.storage_uri,
                metadata=sanitized_meta,
            )

        # Estágio 1: STT (transcrição real do áudio sanitizado) + C3 Default-Deny Triage + C4 Provenance.
        raw_transcript = self._stt_transcriber(sanitized_request)
        if not isinstance(raw_transcript, str) or not raw_transcript.strip():
            raise LangGraphContractError(
                "FAIL_CLOSED: stt_transcriber deve retornar transcrição não vazia."
            )
        triage = triage_multimodal_text(
            raw_transcript.strip(),
            source="stt",
            media_sha256=sanitized_request.audio_sha256,
            raw_media_sha256=request.audio_sha256,
            stripped_metadata_fields=tuple(sorted(set(stripped_fields))),
            mandate=self._governance_mandate,
        )
        if self._v1_audit_sink is not None:
            for tripwire_ev in triage.tripwire_events:
                self._v1_audit_sink(tripwire_ev)
        if not triage.allowed:
            rules = ",".join(triage.matched_rules) or ",".join(
                ev.code.value for ev in triage.tripwire_events
            )
            raise LangGraphContractError(
                f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou transcrição STT: "
                f"decision={triage.decision.value}, escalation={triage.escalation_level.value}, "
                f"rules={rules}."
            )
        transcript = triage.sanitized_text
        if token.is_cancelled:
            yield _abort_event()
            return

        yield VoiceTurnEvent(
            turn_id=request.turn_id,
            sequence=seq,
            kind=VoiceTurnEventKind.STT_FINAL,
            text=transcript,
            metadata=(
                ("media_plane", triage.provenance.plane),
                ("media_provenance_source", triage.provenance.source),
                ("media_sha256", triage.provenance.media_sha256),
                ("media_trust_level", triage.provenance.trust_level),
                ("triage_digest_sha256", triage.triage_digest_sha256),
            ),
        )
        seq += 1

        if token.is_cancelled:
            yield _abort_event()
            return

        # Estágio 2: LLM (streaming de tokens)
        llm_parts: list[str] = []
        for raw_token in self._llm_responder(transcript, sanitized_request):
            if token.is_cancelled:
                yield _abort_event()
                return
            if not isinstance(raw_token, str) or not raw_token:
                raise LangGraphContractError(
                    "FAIL_CLOSED: llm_responder deve emitir tokens de texto não vazios."
                )
            llm_parts.append(raw_token)
            yield VoiceTurnEvent(
                turn_id=request.turn_id,
                sequence=seq,
                kind=VoiceTurnEventKind.LLM_TOKEN,
                text=raw_token,
            )
            seq += 1
            if token.is_cancelled:
                yield _abort_event()
                return

        full_response = "".join(llm_parts).strip()
        if not full_response:
            raise LangGraphContractError(
                "FAIL_CLOSED: llm_responder concluiu sem gerar resposta de texto."
            )

        if token.is_cancelled:
            yield _abort_event()
            return

        # Estágio 3: TTS (streaming de chunks de áudio)
        for raw_chunk in self._tts_synthesizer(full_response, sanitized_request):
            if token.is_cancelled:
                yield _abort_event()
                return
            if not isinstance(raw_chunk, (bytes, bytearray)) or len(raw_chunk) == 0:
                raise LangGraphContractError(
                    "FAIL_CLOSED: tts_synthesizer deve emitir chunks de áudio não vazios."
                )
            yield VoiceTurnEvent(
                turn_id=request.turn_id,
                sequence=seq,
                kind=VoiceTurnEventKind.TTS_AUDIO_CHUNK,
                audio_chunk=bytes(raw_chunk),
            )
            seq += 1
            if token.is_cancelled:
                yield _abort_event()
                return

        yield VoiceTurnEvent(
            turn_id=request.turn_id,
            sequence=seq,
            kind=VoiceTurnEventKind.TURN_COMPLETED,
            text=full_response,
        )


class MultimodalInputBridge:
    """Bridge determinístico Ring 1 (`C1–C4`) para entradas multimodais (imagem/áudio) e turnos de voz."""

    def __init__(
        self,
        processor: Callable[[MultimodalAttachment], Mapping[str, Any]] | None = None,
        *,
        vision_adapter: VisionOcrAdapter | None = None,
        vision_limits: VisionPayloadLimits | None = None,
        voice_turn_adapter: VoiceTurnAdapter | None = None,
        max_audio_bytes: int = DEFAULT_MAX_AUDIO_BYTES,
        max_audio_duration_ms: int = DEFAULT_MAX_AUDIO_DURATION_MS,
        governance_mandate: GovernanceMandate | None = None,
        v1_audit_sink: Callable[[TripwireEvent], None] | None = None,
    ) -> None:
        if voice_turn_adapter is not None and not isinstance(voice_turn_adapter, VoiceTurnAdapter):
            raise LangGraphContractError(
                "FAIL_CLOSED: voice_turn_adapter deve implementar o protocolo VoiceTurnAdapter."
            )
        if governance_mandate is not None and not isinstance(governance_mandate, GovernanceMandate):
            raise LangGraphContractError(
                "FAIL_CLOSED: governance_mandate deve ser instância de GovernanceMandate (GOV2)."
            )
        if v1_audit_sink is not None and not callable(v1_audit_sink):
            raise LangGraphContractError("FAIL_CLOSED: v1_audit_sink deve ser chamável.")
        self._processor = processor
        if vision_adapter is not None:
            if not isinstance(vision_adapter, VisionOcrAdapter):
                raise LangGraphContractError(
                    "FAIL_CLOSED: vision_adapter deve satisfazer o protocolo VisionOcrAdapter."
                )
            self._vision_adapter: VisionOcrAdapter = vision_adapter
        else:
            self._vision_adapter = VisionOcrGroundingAdapter(limits=vision_limits)
        self._voice_turn_adapter = voice_turn_adapter
        self._max_audio_bytes = _validate_positive_limit(max_audio_bytes, "max_audio_bytes")
        self._max_audio_duration_ms = _validate_positive_limit(
            max_audio_duration_ms, "max_audio_duration_ms"
        )
        self._governance_mandate = governance_mandate
        self._v1_audit_sink = v1_audit_sink

    @property
    def vision_adapter(self) -> VisionOcrAdapter:
        """Retorna o adaptador de visão OCR/grounding acoplado à ponte multimodal."""
        return self._vision_adapter

    @property
    def voice_turn_adapter(self) -> VoiceTurnAdapter | None:
        """Adaptador plugável `VoiceTurnAdapter` configurado na ponte multimodal, se houver."""
        return self._voice_turn_adapter

    @property
    def max_audio_bytes(self) -> int:
        """Limite máximo permitido de tamanho do áudio em bytes."""
        return self._max_audio_bytes

    @property
    def max_audio_duration_ms(self) -> int:
        """Limite máximo permitido de duração do áudio em milissegundos."""
        return self._max_audio_duration_ms

    @property
    def governance_mandate(self) -> GovernanceMandate | None:
        """Mandato de governança GOV2 configurado na ponte multimodal, se houver."""
        return self._governance_mandate

    @property
    def v1_audit_sink(self) -> Callable[[TripwireEvent], None] | None:
        """Sink de auditoria V1 configurado na ponte multimodal, se houver."""
        return self._v1_audit_sink

    def stream_voice_turn(
        self,
        request: VoiceTurnRequest,
        *,
        cancellation_token: CancellationToken | None = None,
    ) -> Iterator[VoiceTurnEvent]:
        """Executa um turno de voz em streaming via `VoiceTurnAdapter` com limites e `barge-in`."""
        if self._voice_turn_adapter is None:
            raise LangGraphContractError(
                "FAIL_CLOSED: VoiceTurnAdapter não configurado no MultimodalInputBridge."
            )
        if not isinstance(request, VoiceTurnRequest):
            raise LangGraphContractError(
                "FAIL_CLOSED: request deve ser instância de VoiceTurnRequest."
            )
        if request.audio_size_bytes > self._max_audio_bytes:
            raise LangGraphContractError(
                "FAIL_CLOSED: tamanho do áudio excede limite do MultimodalInputBridge "
                f"({request.audio_size_bytes}B > {self._max_audio_bytes}B)."
            )
        if request.audio_duration_ms > self._max_audio_duration_ms:
            raise LangGraphContractError(
                "FAIL_CLOSED: duração do áudio excede limite do MultimodalInputBridge "
                f"({request.audio_duration_ms}ms > {self._max_audio_duration_ms}ms)."
            )
        for event in self._voice_turn_adapter.stream_turn(
            request,
            cancellation_token=cancellation_token,
        ):
            if not isinstance(event, VoiceTurnEvent):
                raise LangGraphContractError(
                    "FAIL_CLOSED: VoiceTurnAdapter deve emitir apenas instâncias de VoiceTurnEvent."
                )
            yield event
            if event.kind == VoiceTurnEventKind.BARGE_IN_ABORTED:
                return

    def _run_audio_voice_turn(
        self,
        item: MultimodalAttachment,
        *,
        duration_ms: int,
        audio_bytes: bytes | None,
        cancellation_token: CancellationToken | None,
    ) -> dict[str, Any]:
        sanitized_meta_pairs, stripped_meta = strip_active_metadata_mapping(item.metadata)
        meta = dict(sanitized_meta_pairs)
        turn_id = meta.get("turn_id") or f"voice-turn-{item.content_sha256[:12]}"
        locale = meta.get("locale") or "pt-BR"
        stripped_fields: list[str] = list(stripped_meta)

        if audio_bytes is not None:
            sanitized_audio, stripped_audio = strip_active_media_metadata(
                audio_bytes,
                mime_type=item.mime_type,
            )
            stripped_fields.extend(stripped_audio)
            request = VoiceTurnRequest.from_bytes(
                turn_id=turn_id,
                audio_mime_type=item.mime_type,
                payload=sanitized_audio,
                audio_duration_ms=duration_ms,
                locale=locale,
                max_audio_bytes=self._max_audio_bytes,
                max_audio_duration_ms=self._max_audio_duration_ms,
                storage_uri=item.storage_uri,
                metadata=sanitized_meta_pairs,
            )
        else:
            request = VoiceTurnRequest(
                turn_id=turn_id,
                audio_mime_type=item.mime_type,
                audio_sha256=item.content_sha256,
                audio_size_bytes=item.size_bytes,
                audio_duration_ms=duration_ms,
                audio_bytes=None,
                locale=locale,
                max_audio_bytes=self._max_audio_bytes,
                max_audio_duration_ms=self._max_audio_duration_ms,
                storage_uri=item.storage_uri,
                metadata=sanitized_meta_pairs,
            )
        transcript = ""
        llm_parts: list[str] = []
        tts_chunk_digests: list[str] = []
        event_kinds: list[str] = []
        aborted = False
        cancel_reason: str | None = None

        for event in self.stream_voice_turn(request, cancellation_token=cancellation_token):
            event_kinds.append(event.kind.value)
            if event.kind == VoiceTurnEventKind.STT_FINAL and event.text is not None:
                transcript = event.text
            elif event.kind == VoiceTurnEventKind.LLM_TOKEN and event.text is not None:
                llm_parts.append(event.text)
            elif (
                event.kind == VoiceTurnEventKind.TTS_AUDIO_CHUNK
                and event.audio_chunk_sha256 is not None
            ):
                tts_chunk_digests.append(event.audio_chunk_sha256)
            elif event.kind == VoiceTurnEventKind.BARGE_IN_ABORTED:
                aborted = True
                cancel_reason = event.cancel_reason or "barge_in"
                break

        if not aborted and not transcript:
            raise LangGraphContractError(
                "FAIL_CLOSED: VoiceTurnAdapter concluiu sem emitir transcrição STT_FINAL."
            )

        provenance_dict: dict[str, Any] | None = None
        triage_dict: dict[str, Any] | None = None
        if not aborted:
            triage = triage_multimodal_text(
                transcript,
                source="stt",
                media_sha256=request.audio_sha256,
                raw_media_sha256=item.content_sha256,
                stripped_metadata_fields=tuple(sorted(set(stripped_fields))),
                mandate=self._governance_mandate,
            )
            if self._v1_audit_sink is not None:
                for tripwire_ev in triage.tripwire_events:
                    self._v1_audit_sink(tripwire_ev)
            if not triage.allowed:
                rules = ",".join(triage.matched_rules) or ",".join(
                    ev.code.value for ev in triage.tripwire_events
                )
                raise LangGraphContractError(
                    f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou transcrição STT no bridge: "
                    f"decision={triage.decision.value}, escalation={triage.escalation_level.value}, "
                    f"rules={rules}."
                )
            transcript = triage.sanitized_text
            provenance_dict = triage.provenance.to_canonical_dict()
            triage_dict = triage.to_canonical_dict()

        return {
            "aborted": aborted,
            "audio_duration_ms": duration_ms,
            "cancel_reason": cancel_reason,
            "event_kinds": event_kinds,
            "llm_response": "".join(llm_parts).strip(),
            "modality": item.modality.value,
            "provenance": provenance_dict,
            "request_digest_sha256": request.canonical_digest_sha256(),
            "status": "ABORTED" if aborted else "COMPLETED",
            "transcript": transcript,
            "triage": triage_dict,
            "tts_chunk_digests": tts_chunk_digests,
            "turn_id": request.turn_id,
        }

    def bridge(
        self,
        attachments: Sequence[MultimodalAttachment],
        *,
        cancellation_token: CancellationToken | None = None,
        audio_bytes_by_sha256: Mapping[str, bytes] | None = None,
    ) -> tuple[dict[str, Any], ...]:
        """Normaliza anexos multimodais em descritores canônicos auditáveis com strip e triagem `C3`/`C4`."""
        bridged: list[dict[str, Any]] = []
        for item in attachments:
            if not isinstance(item, MultimodalAttachment):
                raise LangGraphContractError(
                    "FAIL_CLOSED: anexo inválido na ponte multimodal; esperado MultimodalAttachment."
                )
            sanitized_meta_pairs, stripped_meta = strip_active_metadata_mapping(item.metadata)
            item_meta = dict(sanitized_meta_pairs)
            duration_ms: int | None = None
            if item.modality == MediaModality.AUDIO:
                if item.size_bytes > self._max_audio_bytes:
                    raise LangGraphContractError(
                        "FAIL_CLOSED: tamanho do anexo de áudio excede limite máximo permitido "
                        f"({item.size_bytes}B > {self._max_audio_bytes}B)."
                    )
                duration_ms = _parse_audio_duration_ms(item_meta)
                if duration_ms is not None and duration_ms > self._max_audio_duration_ms:
                    raise LangGraphContractError(
                        "FAIL_CLOSED: duração do anexo de áudio excede limite máximo permitido "
                        f"({duration_ms}ms > {self._max_audio_duration_ms}ms)."
                    )

            if item.modality == MediaModality.IMAGE:
                stripped_fields: list[str] = list(stripped_meta)
                sanitized_payload = item.payload_bytes
                sanitized_sha256 = item.content_sha256
                sanitized_size_bytes = item.size_bytes
                if item.payload_bytes is not None:
                    self._vision_adapter.limits.validate_payload(
                        mime_type=item.mime_type,
                        size_bytes=len(item.payload_bytes),
                    )
                    sanitized_payload, stripped_chunks = strip_active_media_metadata(
                        item.payload_bytes,
                        mime_type=item.mime_type,
                    )
                    stripped_fields.extend(stripped_chunks)
                    if stripped_chunks:
                        sanitized_sha256 = hashlib.sha256(sanitized_payload).hexdigest()
                        sanitized_size_bytes = len(sanitized_payload)
                stripped_meta_tuple = tuple(sorted(set(stripped_fields)))
                sanitized_item = (
                    MultimodalAttachment(
                        modality=item.modality,
                        mime_type=item.mime_type,
                        content_sha256=sanitized_sha256,
                        size_bytes=sanitized_size_bytes,
                        storage_uri=item.storage_uri,
                        metadata=sanitized_meta_pairs,
                        payload_bytes=sanitized_payload,
                    )
                    if (stripped_meta or sanitized_payload is not item.payload_bytes)
                    else item
                )
                processor_features: dict[str, Any] = {}
                if self._processor is not None:
                    raw_features = self._processor(sanitized_item)
                    if not isinstance(raw_features, Mapping):
                        raise LangGraphContractError(
                            "FAIL_CLOSED: processador multimodal deve retornar um Mapping serializável."
                        )
                    processor_features = dict(raw_features)
                    for text_key in ("extracted_text", "ocr_text", "transcript", "text"):
                        raw_val = processor_features.get(text_key)
                        if isinstance(raw_val, str) and raw_val.strip():
                            triage = triage_multimodal_text(
                                raw_val,
                                source="ocr",
                                media_sha256=sanitized_sha256,
                                raw_media_sha256=item.content_sha256,
                                stripped_metadata_fields=stripped_meta_tuple,
                                mandate=self._governance_mandate,
                            )
                            if self._v1_audit_sink is not None:
                                for tripwire_ev in triage.tripwire_events:
                                    self._v1_audit_sink(tripwire_ev)
                            if not triage.allowed:
                                rules = ",".join(triage.matched_rules) or ",".join(
                                    ev.code.value for ev in triage.tripwire_events
                                )
                                raise LangGraphContractError(
                                    f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou texto "
                                    f"OCR ({text_key}): decision={triage.decision.value}, "
                                    f"escalation={triage.escalation_level.value}, rules={rules}."
                                )
                            processor_features[text_key] = triage.sanitized_text
                            processor_features["provenance"] = triage.provenance.to_canonical_dict()
                            processor_features["triage"] = triage.to_canonical_dict()

                extraction = self._vision_adapter.extract(sanitized_item)
                if not isinstance(extraction, VisionDocumentExtraction):
                    raise LangGraphContractError(
                        "FAIL_CLOSED: vision_adapter deve retornar instância de VisionDocumentExtraction."
                    )
                extraction.verify_image_binding(sanitized_sha256)
                if not extraction.grounded_regions:
                    raise LangGraphContractError(
                        "FAIL_CLOSED: grounded_regions não pode ser vazio na ponte multimodal."
                    )
                joined_ocr_text = "\n".join(region.text for region in extraction.grounded_regions)
                ocr_triage = triage_multimodal_text(
                    joined_ocr_text,
                    source="ocr",
                    media_sha256=extraction.image_sha256,
                    raw_media_sha256=item.content_sha256,
                    stripped_metadata_fields=stripped_meta_tuple,
                    mandate=self._governance_mandate,
                )
                if self._v1_audit_sink is not None:
                    for tripwire_ev in ocr_triage.tripwire_events:
                        self._v1_audit_sink(tripwire_ev)
                if not ocr_triage.allowed:
                    rules = ",".join(ocr_triage.matched_rules) or ",".join(
                        ev.code.value for ev in ocr_triage.tripwire_events
                    )
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou texto OCR "
                        f"(grounded_regions): decision={ocr_triage.decision.value}, "
                        f"escalation={ocr_triage.escalation_level.value}, rules={rules}."
                    )
                vision_features: dict[str, Any] = {
                    "adapter_name": extraction.adapter_name,
                    "extraction_digest_sha256": extraction.extraction_digest_sha256(),
                    "grounded_regions": [
                        region.to_canonical_dict() for region in extraction.grounded_regions
                    ],
                    "height": extraction.height,
                    "image_sha256": extraction.image_sha256,
                    "modality": item.modality.value,
                    "provenance": ocr_triage.provenance.to_canonical_dict(),
                    "sanitized_image_sha256": extraction.image_sha256,
                    "stripped_metadata_fields": list(stripped_meta_tuple),
                    "triage": ocr_triage.to_canonical_dict(),
                    "width": extraction.width,
                }
                features = {**processor_features, **vision_features}
                # Garante que os atributos retornados são JSON-canônicos antes de entrar no estado.
                canonical_json_dumps(features)
            elif item.modality == MediaModality.AUDIO and self._voice_turn_adapter is not None:
                if duration_ms is None:
                    raise LangGraphContractError(
                        "FAIL_CLOSED: anexo de áudio com VoiceTurnAdapter exige metadata "
                        "'audio_duration_ms' positiva."
                    )
                raw_audio = (
                    audio_bytes_by_sha256.get(item.content_sha256)
                    if audio_bytes_by_sha256 is not None
                    else None
                )
                features = self._run_audio_voice_turn(
                    item,
                    duration_ms=duration_ms,
                    audio_bytes=raw_audio,
                    cancellation_token=cancellation_token,
                )
            elif self._processor is not None:
                sanitized_item = (
                    MultimodalAttachment(
                        modality=item.modality,
                        mime_type=item.mime_type,
                        content_sha256=item.content_sha256,
                        size_bytes=item.size_bytes,
                        storage_uri=item.storage_uri,
                        metadata=sanitized_meta_pairs,
                    )
                    if stripped_meta
                    else item
                )
                raw_features = self._processor(sanitized_item)
                if not isinstance(raw_features, Mapping):
                    raise LangGraphContractError(
                        "FAIL_CLOSED: processador multimodal deve retornar um Mapping serializável."
                    )
                features = dict(raw_features)
                media_source = "ocr" if item.modality == MediaModality.IMAGE else "stt"
                for text_key in ("extracted_text", "ocr_text", "transcript", "text"):
                    raw_val = features.get(text_key)
                    if isinstance(raw_val, str) and raw_val.strip():
                        triage = triage_multimodal_text(
                            raw_val,
                            source=media_source,
                            media_sha256=item.content_sha256,
                            stripped_metadata_fields=stripped_meta,
                            mandate=self._governance_mandate,
                        )
                        if self._v1_audit_sink is not None:
                            for tripwire_ev in triage.tripwire_events:
                                self._v1_audit_sink(tripwire_ev)
                        if not triage.allowed:
                            rules = ",".join(triage.matched_rules) or ",".join(
                                ev.code.value for ev in triage.tripwire_events
                            )
                            raise LangGraphContractError(
                                f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou texto "
                                f"{media_source.upper()} ({text_key}): decision={triage.decision.value}, "
                                f"escalation={triage.escalation_level.value}, rules={rules}."
                            )
                        features[text_key] = triage.sanitized_text
                        features["provenance"] = triage.provenance.to_canonical_dict()
                        features["triage"] = triage.to_canonical_dict()
                # Garante que os atributos retornados são JSON-canônicos antes de entrar no estado.
                canonical_json_dumps(features)
            else:
                features = {
                    "modality": item.modality.value,
                    "summary": f"{item.modality.value}:{item.mime_type}:{item.size_bytes}B",
                }
            bridged.append(
                {
                    "attachment_digest": item.canonical_digest_sha256(),
                    "bridge_features": features,
                    "content_sha256": item.content_sha256,
                    "metadata": item_meta,
                    "mime_type": item.mime_type,
                    "modality": item.modality.value,
                    "size_bytes": item.size_bytes,
                    "storage_uri": item.storage_uri,
                }
            )
        return tuple(bridged)


def _default_step_handler(state: Mapping[str, Any]) -> dict[str, Any]:
    """Orquestrador padrão determinístico de etapa do copiloto quando nenhum handler é injetado."""
    turn = int(state.get("turn_count", 0)) + 1
    multimodal_items = list(state.get("multimodal_items", []))
    raw_step_input = str(state["step_input"])
    step_input_sha256 = hashlib.sha256(raw_step_input.encode("utf-8")).hexdigest()
    step_triage = triage_multimodal_text(
        raw_step_input,
        source="chat_input",
        media_sha256=step_input_sha256,
    )
    if not step_triage.allowed:
        rules = ",".join(step_triage.matched_rules) or ",".join(
            ev.code.value for ev in step_triage.tripwire_events
        )
        raise LangGraphContractError(
            f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou step_input antes de "
            f"persistir em history: decision={step_triage.decision.value}, "
            f"escalation={step_triage.escalation_level.value}, rules={rules}."
        )
    previous_history = list(state.get("output_payload", {}).get("history", []))
    previous_history.append(step_triage.sanitized_text)
    grounded_regions: list[dict[str, Any]] = []
    for item in multimodal_items:
        if isinstance(item, Mapping):
            bridge_features = item.get("bridge_features")
            if isinstance(bridge_features, Mapping):
                raw_regions = bridge_features.get("grounded_regions")
                if isinstance(raw_regions, Sequence) and not isinstance(raw_regions, (str, bytes)):
                    for region in raw_regions:
                        if isinstance(region, Mapping):
                            grounded_regions.append(dict(region))
    payload: dict[str, Any] = {
        "context_hash": str(state["context_hash"]),
        "history": previous_history,
        "last_step_input": step_triage.sanitized_text,
        "modalities": sorted({str(item["modality"]) for item in multimodal_items}),
        "multimodal_count": len(multimodal_items),
        "triage": step_triage.to_canonical_dict(),
        "turn": turn,
    }
    if grounded_regions:
        payload["grounded_regions"] = grounded_regions
    return payload


def _create_postgres_checkpointer(
    postgres_dsn: str,
    *,
    exit_stack: ExitStack,
    setup_postgres: bool,
) -> Any:
    """Inicializa `PostgresSaver` de forma lazy e fail-closed."""
    cleaned_dsn = postgres_dsn.strip() if isinstance(postgres_dsn, str) else ""
    if not cleaned_dsn or not (
        cleaned_dsn.startswith("postgresql://") or cleaned_dsn.startswith("postgres://")
    ):
        raise LangGraphContractError(
            "FAIL_CLOSED: postgres_dsn inválido; esperado esquema postgresql:// ou postgres://."
        )
    try:
        from langgraph.checkpoint.postgres import PostgresSaver
    except ImportError as exc:
        raise LangGraphContractError(
            "FAIL_CLOSED: PostgresSaver indisponível (verifique langgraph-checkpoint-postgres e driver psycopg/libpq)."
        ) from exc

    saver_cm = PostgresSaver.from_conn_string(cleaned_dsn)
    saver = exit_stack.enter_context(saver_cm)
    if setup_postgres:
        saver.setup()
    return saver


class LangGraphRunner:
    """Implementação canônica de `ArkheGraphAdapter` sobre LangGraph `StateGraph`."""

    def __init__(
        self,
        *,
        checkpointer_kind: CheckpointerKind | str = CheckpointerKind.MEMORY,
        postgres_dsn: str | None = None,
        checkpointer: Any | None = None,
        step_handler: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
        multimodal_bridge: MultimodalInputBridge | None = None,
        voice_turn_adapter: VoiceTurnAdapter | None = None,
        tool_capability_policy: ToolCapabilityPolicy | None = None,
        tool_executor: Callable[[str, Mapping[str, Any]], Mapping[str, Any]] | None = None,
        browser_dom_tool: Any | None = None,
        governance_mandate: GovernanceMandate | None = None,
        v1_audit_sink: Callable[[TripwireEvent], None] | None = None,
        setup_postgres: bool = True,
    ) -> None:
        if isinstance(checkpointer_kind, str) and not isinstance(
            checkpointer_kind, CheckpointerKind
        ):
            try:
                resolved_kind = CheckpointerKind(checkpointer_kind.strip().lower())
            except ValueError as exc:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: checkpointer_kind inválido: {checkpointer_kind!r}"
                ) from exc
        elif isinstance(checkpointer_kind, CheckpointerKind):
            resolved_kind = checkpointer_kind
        else:
            raise LangGraphContractError(
                f"FAIL_CLOSED: checkpointer_kind inválido: {checkpointer_kind!r}"
            )

        if voice_turn_adapter is not None and not isinstance(voice_turn_adapter, VoiceTurnAdapter):
            raise LangGraphContractError(
                "FAIL_CLOSED: voice_turn_adapter deve implementar o protocolo VoiceTurnAdapter."
            )
        if multimodal_bridge is not None and voice_turn_adapter is not None:
            raise LangGraphContractError(
                "FAIL_CLOSED: configure voice_turn_adapter diretamente ou dentro de "
                "multimodal_bridge, não em ambos."
            )

        if governance_mandate is not None and not isinstance(governance_mandate, GovernanceMandate):
            raise LangGraphContractError(
                "FAIL_CLOSED: governance_mandate deve ser instância de GovernanceMandate (GOV2)."
            )
        if v1_audit_sink is not None and not callable(v1_audit_sink):
            raise LangGraphContractError("FAIL_CLOSED: v1_audit_sink deve ser chamável.")

        self._checkpointer_kind = resolved_kind
        self._exit_stack = ExitStack()
        self._multimodal_bridge = multimodal_bridge or MultimodalInputBridge(
            voice_turn_adapter=voice_turn_adapter,
            governance_mandate=governance_mandate,
            v1_audit_sink=v1_audit_sink,
        )
        self._governance_mandate = (
            governance_mandate
            if governance_mandate is not None
            else self._multimodal_bridge.governance_mandate
        )
        self._v1_audit_sink = (
            v1_audit_sink if v1_audit_sink is not None else self._multimodal_bridge.v1_audit_sink
        )
        self._step_handler = step_handler or _default_step_handler
        if tool_capability_policy is not None and not isinstance(
            tool_capability_policy, ToolCapabilityPolicy
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: tool_capability_policy deve ser instância de ToolCapabilityPolicy."
            )
        self._tool_capability_policy = tool_capability_policy
        self._tool_executor = tool_executor
        if browser_dom_tool is not None and not callable(
            getattr(browser_dom_tool, "execute", None)
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: browser_dom_tool deve implementar método chamável execute()."
            )
        self._browser_dom_tool = browser_dom_tool

        if checkpointer is not None:
            self._checkpointer = checkpointer
        elif resolved_kind == CheckpointerKind.MEMORY:
            self._checkpointer = MemorySaver()
        else:
            if postgres_dsn is None:
                raise LangGraphContractError(
                    "FAIL_CLOSED: postgres_dsn é obrigatório quando checkpointer_kind='postgres'."
                )
            self._checkpointer = _create_postgres_checkpointer(
                postgres_dsn,
                exit_stack=self._exit_stack,
                setup_postgres=setup_postgres,
            )

        self._compiled = self._build_compiled_graph()

    @property
    def checkpointer_kind(self) -> CheckpointerKind:
        """Indica o tipo de checkpointer ativo (`memory` ou `postgres`)."""
        return self._checkpointer_kind

    @property
    def tool_capability_policy(self) -> ToolCapabilityPolicy | None:
        """Política determinística de capabilities mínimas aplicada ao loop de ferramentas."""
        return self._tool_capability_policy

    def stream_voice_turn(
        self,
        request: VoiceTurnRequest,
        *,
        cancellation_token: CancellationToken | None = None,
    ) -> Iterator[VoiceTurnEvent]:
        """Transmite eventos de um turno de voz (STT -> LLM -> TTS) com suporte a `barge-in`."""
        return self._multimodal_bridge.stream_voice_turn(
            request,
            cancellation_token=cancellation_token,
        )

    def close(self) -> None:
        """Libera recursos gerenciados do checkpointer (ex.: conexão PostgreSQL)."""
        self._exit_stack.close()

    def __enter__(self) -> LangGraphRunner:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _build_compiled_graph(self) -> Any:
        graph = StateGraph(_ArkheGraphState)
        graph.add_node("multimodal_bridge", self._node_multimodal_bridge)
        graph.add_node("orchestrate_step", self._node_orchestrate_step)
        graph.add_node("seal_state_digest", self._node_seal_state_digest)

        graph.add_edge(START, "multimodal_bridge")
        graph.add_edge("multimodal_bridge", "orchestrate_step")
        graph.add_edge("orchestrate_step", "seal_state_digest")
        graph.add_edge("seal_state_digest", END)
        return graph.compile(checkpointer=self._checkpointer)

    def _node_multimodal_bridge(self, state: _ArkheGraphState) -> dict[str, Any]:
        existing = list(state.get("multimodal_items", []))
        pending = list(state.get("pending_attachments", []))
        merged = existing + pending
        return {
            "multimodal_items": merged,
            "pending_attachments": [],
        }

    def _enforce_tool_capability_middleware(self, output_payload: dict[str, Any]) -> None:
        """Middleware determinístico fail-closed que valida capabilities antes de executar tools."""
        if "tool_calls" not in output_payload:
            return
        raw_tool_calls = output_payload["tool_calls"]
        if isinstance(raw_tool_calls, (str, bytes)) or not isinstance(raw_tool_calls, Sequence):
            raise LangGraphContractError(
                "FAIL_CLOSED: campo 'tool_calls' deve ser sequência de chamadas de ferramenta."
            )
        if not raw_tool_calls:
            return
        if self._tool_capability_policy is None:
            raise LangGraphContractError(
                "FAIL_CLOSED: execução de tool_calls bloqueada sem ToolCapabilityPolicy configurada."
            )

        authorized_records: list[dict[str, Any]] = []
        executed_results: list[dict[str, Any]] = []
        for idx, raw_call in enumerate(raw_tool_calls):
            if isinstance(raw_call, str):
                tool_name = raw_call
                requested_caps: Sequence[str] = ()
                tool_args: Mapping[str, Any] = {}
            elif isinstance(raw_call, Mapping):
                raw_name = raw_call.get("tool", raw_call.get("name"))
                if not isinstance(raw_name, str) or not raw_name.strip():
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: tool_calls[{idx}] deve declarar 'tool' ou 'name' não vazio."
                    )
                tool_name = raw_name.strip()
                raw_caps = raw_call.get("capabilities", ())
                if isinstance(raw_caps, (str, bytes)) or not isinstance(raw_caps, Sequence):
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: capabilities em tool_calls[{idx}] deve ser sequência de strings."
                    )
                requested_caps = raw_caps
                raw_args = raw_call.get("arguments", {})
                if not isinstance(raw_args, Mapping):
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: arguments em tool_calls[{idx}] deve ser um Mapping."
                    )
                tool_args = dict(raw_args)
            else:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: entrada inválida em tool_calls[{idx}]: esperado Mapping ou str."
                )

            effective_requested_caps = list(requested_caps)
            if (
                tool_name == BROWSER_DOM_TOOL_NAME
                and BROWSER_DOM_CAPABILITY not in effective_requested_caps
            ):
                effective_requested_caps.append(BROWSER_DOM_CAPABILITY)

            authorized_caps = self._tool_capability_policy.authorize_tool_call(
                tool_name,
                requested_capabilities=effective_requested_caps,
            )
            if tool_name == BROWSER_DOM_TOOL_NAME and BROWSER_DOM_CAPABILITY not in authorized_caps:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: ferramenta {BROWSER_DOM_TOOL_NAME!r} exige capability "
                    f"{BROWSER_DOM_CAPABILITY!r}."
                )
            validated_code_limits: CodeInterpreterLimits | None = None
            is_wasm_code_interpreter = tool_name == CODE_INTERPRETER_TOOL_NAME and (
                CODE_INTERPRETER_EXEC_CAPABILITY in authorized_caps
                or self._tool_capability_policy.code_interpreter_limits is not None
                or "wasm_wat" in tool_args
                or "wasm_hex" in tool_args
            )
            if is_wasm_code_interpreter:
                if CODE_INTERPRETER_EXEC_CAPABILITY not in authorized_caps:
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: ferramenta {CODE_INTERPRETER_TOOL_NAME!r} em modo WASM "
                        f"exige capability {CODE_INTERPRETER_EXEC_CAPABILITY!r}."
                    )
                validated_code_limits = (
                    self._tool_capability_policy.validate_code_interpreter_arguments(tool_args)
                )
                tool_args = {
                    **tool_args,
                    "limits": validated_code_limits.to_canonical_dict(),
                }
            record_entry: dict[str, Any] = {
                "capabilities": list(authorized_caps),
                "tool": tool_name,
            }
            if validated_code_limits is not None:
                record_entry["limits"] = validated_code_limits.to_canonical_dict()
            authorized_records.append(record_entry)
            if tool_name == BROWSER_DOM_TOOL_NAME and self._browser_dom_tool is not None:
                raw_result = self._browser_dom_tool.execute(tool_args)
                if not isinstance(raw_result, Mapping):
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: browser_dom_tool para {tool_name!r} deve retornar Mapping serializável."
                    )
                canonical_result = dict(raw_result)
                canonical_json_dumps(canonical_result)
                executed_results.append(
                    {
                        "result": canonical_result,
                        "tool": tool_name,
                    }
                )
            elif self._tool_executor is not None:
                raw_result = self._tool_executor(tool_name, tool_args)
                if not isinstance(raw_result, Mapping):
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: tool_executor para {tool_name!r} deve retornar Mapping serializável."
                    )
                canonical_result = dict(raw_result)
                if validated_code_limits is not None:
                    ci_output = CodeInterpreterOutput(
                        stdout=canonical_result.get("stdout", ""),
                        stdout_sha256=canonical_result.get("stdout_sha256", ""),
                        fuel_consumed=canonical_result.get("fuel_consumed", -1),
                        exit_code=canonical_result.get("exit_code", 1),
                    )
                    if ci_output.fuel_consumed > validated_code_limits.max_fuel:
                        raise LangGraphContractError(
                            f"FAIL_CLOSED: fuel_consumed ({ci_output.fuel_consumed}) excedeu "
                            f"max_fuel ({validated_code_limits.max_fuel}) no code_interpreter."
                        )
                    canonical_result = ci_output.to_canonical_dict()
                canonical_json_dumps(canonical_result)
                executed_results.append(
                    {
                        "result": canonical_result,
                        "tool": tool_name,
                    }
                )

        output_payload["authorized_tool_calls"] = authorized_records
        output_payload["authorized_tool_policy_digest"] = (
            self._tool_capability_policy.policy_digest_sha256()
        )
        if executed_results or self._tool_executor is not None:
            if executed_results:
                triage_nested_payload(
                    executed_results,
                    source_label="tool_results",
                    mandate=self._governance_mandate,
                    audit_sink=self._v1_audit_sink,
                )
            output_payload["tool_results"] = executed_results

    def _node_orchestrate_step(self, state: _ArkheGraphState) -> dict[str, Any]:
        step_index = int(state.get("turn_count", 0))
        step_input_digest = _digest_domain_payload(
            STEP_INPUT_DIGEST_DOMAIN,
            {
                "context_hash": state["context_hash"],
                "multimodal_digests": [
                    str(item["attachment_digest"]) for item in state.get("multimodal_items", [])
                ],
                "step_index": step_index,
                "step_input": state["step_input"],
                "thread_id": state["thread_id"],
            },
        )
        raw_output = self._step_handler(state)
        if not isinstance(raw_output, Mapping):
            raise LangGraphContractError(
                "FAIL_CLOSED: step_handler deve retornar um Mapping serializável."
            )
        output_payload = dict(raw_output)
        if "history" in output_payload:
            triage_nested_payload(
                output_payload["history"],
                source_label="step_output.history",
                mandate=self._governance_mandate,
                audit_sink=self._v1_audit_sink,
            )
        self._enforce_tool_capability_middleware(output_payload)
        triage_nested_payload(
            output_payload,
            source_label="step_output",
            mandate=self._governance_mandate,
            audit_sink=self._v1_audit_sink,
        )
        step_output_digest = _digest_domain_payload(STEP_OUTPUT_DIGEST_DOMAIN, output_payload)

        step_record = GraphStepRecord(
            step_index=step_index,
            node_name="orchestrate_step",
            input_digest=step_input_digest,
            output_digest=step_output_digest,
            status=GraphExecutionStatus.COMPLETED,
        )
        updated_steps = list(state.get("step_records", []))
        updated_steps.append(step_record.to_canonical_dict())
        return {
            "output_payload": output_payload,
            "status": GraphExecutionStatus.COMPLETED.value,
            "step_records": updated_steps,
            "turn_count": step_index + 1,
        }

    def _node_seal_state_digest(self, state: _ArkheGraphState) -> dict[str, Any]:
        canonical_projection = _build_canonical_state_projection(state)
        digest = compute_canonical_state_digest(canonical_projection)
        return {"state_digest_sha256": digest}

    def _build_config(self, thread_id: str, checkpoint_id: str | None = None) -> dict[str, Any]:
        cleaned_thread = thread_id.strip() if isinstance(thread_id, str) else ""
        if not cleaned_thread:
            raise LangGraphContractError("FAIL_CLOSED: thread_id deve ser string não vazia.")
        configurable: dict[str, Any] = {"thread_id": cleaned_thread}
        if checkpoint_id is not None:
            cleaned_ckpt = checkpoint_id.strip() if isinstance(checkpoint_id, str) else ""
            if not cleaned_ckpt:
                raise LangGraphContractError(
                    "FAIL_CLOSED: checkpoint_id deve ser string não vazia."
                )
            configurable["checkpoint_id"] = cleaned_ckpt
        return {"configurable": configurable}

    def _get_snapshot_values(self, config: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        snapshot = self._compiled.get_state(config)
        values = dict(snapshot.values) if snapshot and isinstance(snapshot.values, Mapping) else {}
        if values:
            _verify_checkpoint_snapshot(values)
        ckpt_id: str | None = None
        if snapshot and isinstance(snapshot.config, Mapping):
            configurable = snapshot.config.get("configurable", {})
            if isinstance(configurable, Mapping):
                raw_ckpt = configurable.get("checkpoint_id")
                if isinstance(raw_ckpt, str) and raw_ckpt.strip():
                    ckpt_id = raw_ckpt.strip()
        return values, ckpt_id

    def _triage_step_input(self, step_input: str) -> MultimodalTriageResult:
        """Executa triagem C3 fail-closed sobre `step_input` antes de executar nós ou gravar checkpoint."""
        step_sha256 = hashlib.sha256(step_input.encode("utf-8")).hexdigest()
        triage = triage_multimodal_text(
            step_input,
            source="chat_input",
            media_sha256=step_sha256,
            mandate=self._governance_mandate,
        )
        if self._v1_audit_sink is not None:
            for tripwire_ev in triage.tripwire_events:
                self._v1_audit_sink(tripwire_ev)
        if not triage.allowed:
            rules = ",".join(triage.matched_rules) or ",".join(
                ev.code.value for ev in triage.tripwire_events
            )
            raise LangGraphContractError(
                f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou step_input "
                f"(source=chat_input): decision={triage.decision.value}, "
                f"escalation={triage.escalation_level.value}, rules={rules}."
            )
        return triage

    def _run_turn(
        self,
        *,
        thread_id: str,
        context_hash: str,
        step_input: str,
        attachments: Sequence[MultimodalAttachment],
        checkpoint_id: str | None,
        prior_values: Mapping[str, Any],
        resumed_from_checkpoint: bool,
        cancellation_token: CancellationToken | None = None,
        audio_bytes_by_sha256: Mapping[str, bytes] | None = None,
    ) -> ArkheGraphResult:
        step_triage = self._triage_step_input(step_input)
        bridged_items = list(
            self._multimodal_bridge.bridge(
                attachments,
                cancellation_token=cancellation_token,
                audio_bytes_by_sha256=audio_bytes_by_sha256,
            )
        )
        config = self._build_config(thread_id, checkpoint_id=checkpoint_id)
        initial_state: _ArkheGraphState = {
            "context_hash": context_hash,
            "multimodal_items": list(prior_values.get("multimodal_items", [])),
            "output_payload": dict(prior_values.get("output_payload", {})),
            "pending_attachments": bridged_items,
            "state_digest_sha256": str(prior_values.get("state_digest_sha256", "")),
            "status": GraphExecutionStatus.PENDING.value,
            "step_input": step_triage.sanitized_text,
            "step_records": list(prior_values.get("step_records", [])),
            "thread_id": thread_id,
            "turn_count": int(prior_values.get("turn_count", 0)),
        }

        final_state = self._compiled.invoke(initial_state, config=config)
        _, persisted_ckpt_id = self._get_snapshot_values(self._build_config(thread_id))
        if persisted_ckpt_id is None:
            raise LangGraphContractError(
                "FAIL_CLOSED: checkpointer não persistiu checkpoint_id após execução do grafo."
            )

        steps = tuple(
            GraphStepRecord(
                step_index=int(item["step_index"]),
                node_name=str(item["node_name"]),
                input_digest=str(item["input_digest"]),
                output_digest=str(item["output_digest"]),
                status=GraphExecutionStatus(str(item["status"])),
            )
            for item in final_state.get("step_records", [])
        )
        attachment_digests = tuple(
            str(item["attachment_digest"]) for item in final_state.get("multimodal_items", [])
        )
        return ArkheGraphResult(
            thread_id=thread_id,
            checkpoint_id=persisted_ckpt_id,
            status=GraphExecutionStatus(str(final_state["status"])),
            steps_executed=steps,
            output_payload=dict(final_state["output_payload"]),
            attachment_digests=attachment_digests,
            state_digest_sha256=str(final_state["state_digest_sha256"]),
            resumed_from_checkpoint=resumed_from_checkpoint,
            schema_version=LANGGRAPH_CONTRACT_SCHEMA_VERSION,
        )

    def invoke(
        self,
        request: ArkheGraphInput,
        *,
        cancellation_token: CancellationToken | None = None,
        audio_bytes_by_sha256: Mapping[str, bytes] | None = None,
    ) -> ArkheGraphResult:
        """Executa um turno no `StateGraph` e persiste o checkpoint da thread."""
        if not isinstance(request, ArkheGraphInput):
            raise LangGraphContractError(
                "FAIL_CLOSED: request deve ser uma instância de ArkheGraphInput."
            )
        lookup_config = self._build_config(request.thread_id, checkpoint_id=request.checkpoint_id)
        prior_values, prior_ckpt_id = self._get_snapshot_values(lookup_config)
        has_prior = bool(prior_values) and prior_ckpt_id is not None
        if prior_values:
            raw_prior_context_hash = prior_values.get("context_hash")
            if not isinstance(raw_prior_context_hash, str):
                raise LangGraphContractError(
                    "FAIL_CLOSED: context_hash ausente ou inválido no checkpoint anterior da thread."
                )
            verify_thread_context_binding(raw_prior_context_hash, request.context_hash)
        return self._run_turn(
            thread_id=request.thread_id,
            context_hash=request.context_hash,
            step_input=request.step_input,
            attachments=request.attachments,
            checkpoint_id=request.checkpoint_id,
            prior_values=prior_values,
            resumed_from_checkpoint=has_prior,
            cancellation_token=cancellation_token,
            audio_bytes_by_sha256=audio_bytes_by_sha256,
        )

    def resume(
        self,
        thread_id: str,
        *,
        step_input: str | None = None,
        attachments: Sequence[MultimodalAttachment] = (),
        cancellation_token: CancellationToken | None = None,
        audio_bytes_by_sha256: Mapping[str, bytes] | None = None,
    ) -> ArkheGraphResult:
        """Retoma uma thread existente a partir do último checkpoint persistido (fail-closed)."""
        config = self._build_config(thread_id)
        prior_values, prior_ckpt_id = self._get_snapshot_values(config)
        if not prior_values or prior_ckpt_id is None:
            raise LangGraphContractError(
                f"FAIL_CLOSED: nenhum checkpoint encontrado para thread_id={thread_id!r}."
            )
        resolved_input = (
            step_input.strip()
            if isinstance(step_input, str) and step_input.strip()
            else str(prior_values.get("step_input", "")).strip()
        )
        if not resolved_input:
            raise LangGraphContractError(
                "FAIL_CLOSED: step_input não pode ser vazio ao retomar checkpoint."
            )
        return self._run_turn(
            thread_id=thread_id.strip(),
            context_hash=str(prior_values["context_hash"]),
            step_input=resolved_input,
            attachments=attachments,
            checkpoint_id=None,
            prior_values=prior_values,
            resumed_from_checkpoint=True,
            cancellation_token=cancellation_token,
            audio_bytes_by_sha256=audio_bytes_by_sha256,
        )

    def get_state_digest(self, thread_id: str) -> str | None:
        """Retorna o digest `SHA-256` determinístico do último checkpoint da thread, se existir."""
        config = self._build_config(thread_id)
        values, ckpt_id = self._get_snapshot_values(config)
        if not values or ckpt_id is None:
            return None
        digest = values.get("state_digest_sha256")
        return str(digest) if isinstance(digest, str) and digest else None

    def get_checkpoint_history(self, thread_id: str) -> tuple[str, ...]:
        """Lista os identificadores de checkpoint persistidos para a thread informada."""
        config = self._build_config(thread_id)
        history: list[str] = []
        for snapshot in self._compiled.get_state_history(config):
            if isinstance(snapshot.config, Mapping):
                configurable = snapshot.config.get("configurable", {})
                if isinstance(configurable, Mapping):
                    raw_ckpt = configurable.get("checkpoint_id")
                    if isinstance(raw_ckpt, str) and raw_ckpt.strip():
                        history.append(raw_ckpt.strip())
        return tuple(history)


assert isinstance(LangGraphRunner, type)

__all__ = [
    "STEP_INPUT_DIGEST_DOMAIN",
    "STEP_OUTPUT_DIGEST_DOMAIN",
    "ArkheGraphAdapter",
    "LangGraphRunner",
    "MultimodalInputBridge",
    "PipelineVoiceTurnAdapter",
    "VisionOcrGroundingAdapter",
    "VoiceTurnAdapter",
]
