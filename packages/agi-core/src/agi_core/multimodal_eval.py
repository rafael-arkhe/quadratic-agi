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

import hashlib
import struct
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from agi_core.graph_contract import (
    CheckpointRecord,
    CheckpointStore,
    GraphContractError,
    GraphExecutionReceipt,
    MultimodalInput,
    validate_sha256_hex,
)
from agi_core.langgraph_contract import (
    ALLOWED_MEDIA_PROVENANCE_SOURCES,
    C2_DATA_PLANE,
    DEFAULT_MAX_AUDIO_BYTES,
    DEFAULT_MAX_AUDIO_DURATION_MS,
    UNTRUSTED_MEDIA_TRUST_LEVEL,
    CancellationToken,
    GovernanceMandate,
    LangGraphContractError,
    MediaModality,
    MultimodalAttachment,
    MultimodalTriageDecision,
    MultimodalTriageResult,
    TripwireEvent,
    VisionOcrAdapter,
    VisionPayloadLimits,
    VoiceTurnAdapter,
    VoiceTurnEvent,
    VoiceTurnEventKind,
    VoiceTurnRequest,
    strip_active_media_metadata,
    strip_active_metadata_mapping,
    triage_multimodal_text,
)
from agi_core.vision_ocr import (
    VisionOcrGroundingAdapter,
    build_deterministic_png_bytes,
)

if TYPE_CHECKING:
    from agi_core.stateful_graph import StatefulAgentGraph

# Contrato fechado F0.1/F0.2 do campo `triage` obrigatório em todas as entradas de
# `evaluations` seladas no `GraphExecutionReceipt`.
MULTIMODAL_EVAL_TRIAGE_DECISIONS: frozenset[str] = frozenset(
    {"allow_data_only", "block_and_quarantine"}
)
MULTIMODAL_EVAL_TRIAGE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "allowed",
        "decision",
        "escalation_level",
        "instruction_plane_override_blocked",
        "matched_rules",
        "provenance",
        "sanitized_text",
        "tripwire_events",
    }
)
MULTIMODAL_EVAL_PROVENANCE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "media_sha256",
        "plane",
        "raw_media_sha256",
        "source",
        "stripped_metadata_fields",
        "trust_level",
    }
)


def validate_evaluation_triage_entry(entry: Mapping[str, Any], *, index: int) -> None:
    """Valida em esquema fechado (F0.1/F0.2, sem placeholders) o campo `triage` de uma avaliação.

    Toda entrada em `GraphExecutionReceipt.state["evaluations"]` deve carregar um
    dicionário `triage` canônico produzido por `MultimodalEvalHarness._apply_multimodal_c3_guard`,
    com semântica fechada para `decision` (`allow_data_only` | `block_and_quarantine`).
    Entradas bloqueadas (`block_and_quarantine`) nunca podem ser seladas no recibo.
    """
    if not isinstance(entry, Mapping):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}] deve ser mapeamento JSON, obtido {type(entry).__name__}."
        )
    triage = entry.get("triage")
    if not isinstance(triage, Mapping):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}] exige campo obrigatório 'triage' em esquema fechado."
        )
    keys = set(triage.keys())
    missing = sorted(MULTIMODAL_EVAL_TRIAGE_ALLOWED_KEYS - keys)
    extra = sorted(keys - MULTIMODAL_EVAL_TRIAGE_ALLOWED_KEYS)
    if missing or extra:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage viola esquema fechado "
            f"(ausentes={missing}, desconhecidos={extra})."
        )
    decision = triage["decision"]
    if not isinstance(decision, str) or decision not in MULTIMODAL_EVAL_TRIAGE_DECISIONS:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.decision inválido: {decision!r} "
            f"(esperado um de {sorted(MULTIMODAL_EVAL_TRIAGE_DECISIONS)})."
        )
    if decision != MultimodalTriageDecision.ALLOW_DATA_ONLY.value or triage["allowed"] is not True:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}] com decisão {decision!r} não pode ser selada no recibo."
        )
    if triage["instruction_plane_override_blocked"] is not True:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage deve manter instruction_plane_override_blocked=True."
        )
    if not isinstance(triage["sanitized_text"], str):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.sanitized_text deve ser string."
        )
    if triage["matched_rules"] != [] or triage["tripwire_events"] != []:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage selada não pode conter regras/tripwires ativos."
        )
    if triage["escalation_level"] != "L0":
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage selada exige escalation_level='L0'."
        )

    provenance = triage["provenance"]
    if not isinstance(provenance, Mapping):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance deve ser mapeamento JSON."
        )
    prov_keys = set(provenance.keys())
    prov_missing = sorted(MULTIMODAL_EVAL_PROVENANCE_ALLOWED_KEYS - prov_keys)
    prov_extra = sorted(prov_keys - MULTIMODAL_EVAL_PROVENANCE_ALLOWED_KEYS)
    if prov_missing or prov_extra:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance viola esquema fechado "
            f"(ausentes={prov_missing}, desconhecidos={prov_extra})."
        )
    validate_sha256_hex(
        provenance["media_sha256"], f"evaluations[{index}].triage.provenance.media_sha256"
    )
    if provenance["raw_media_sha256"] is not None:
        validate_sha256_hex(
            provenance["raw_media_sha256"],
            f"evaluations[{index}].triage.provenance.raw_media_sha256",
        )
    if provenance["trust_level"] != UNTRUSTED_MEDIA_TRUST_LEVEL:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance.trust_level deve ser {UNTRUSTED_MEDIA_TRUST_LEVEL!r}."
        )
    if provenance["plane"] != C2_DATA_PLANE:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance.plane deve ser {C2_DATA_PLANE!r}."
        )
    if provenance["source"] not in ALLOWED_MEDIA_PROVENANCE_SOURCES:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance.source inválido: {provenance['source']!r}."
        )
    if not isinstance(provenance["stripped_metadata_fields"], list) or not all(
        isinstance(field, str) and field.strip() for field in provenance["stripped_metadata_fields"]
    ):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance.stripped_metadata_fields deve ser lista de strings não vazias."
        )


def _estimate_wav_duration_ms(payload: bytes) -> int | None:
    """Estima a duração em milissegundos de um payload WAV RIFF PCM válido."""
    if len(payload) < 44 or payload[:4] != b"RIFF" or payload[8:12] != b"WAVE":
        return None
    byte_rate: int | None = None
    data_size: int | None = None
    offset = 12
    while offset + 8 <= len(payload):
        chunk_id = payload[offset : offset + 4]
        chunk_size = struct.unpack_from("<I", payload, offset + 4)[0]
        chunk_start = offset + 8
        if chunk_id == b"fmt " and chunk_size >= 16 and chunk_start + 12 <= len(payload):
            byte_rate = struct.unpack_from("<I", payload, chunk_start + 8)[0]
        elif chunk_id == b"data":
            data_size = min(chunk_size, max(0, len(payload) - chunk_start))
            break
        offset = chunk_start + chunk_size + (chunk_size % 2)
    if not byte_rate or byte_rate <= 0 or data_size is None or data_size <= 0:
        return None
    return max(1, round((data_size * 1000) / byte_rate))


def _parse_positive_metadata_int(metadata: Mapping[str, Any], key: str) -> int | None:
    if key not in metadata or metadata[key] is None:
        return None
    raw = metadata[key]
    if isinstance(raw, bool):
        raise GraphContractError(f"FAIL_CLOSED: metadata {key} deve ser inteiro positivo (> 0).")
    try:
        parsed = int(raw)
    except (TypeError, ValueError) as exc:
        raise GraphContractError(f"FAIL_CLOSED: metadata {key} inválida: {raw!r}.") from exc
    if parsed <= 0:
        raise GraphContractError(f"FAIL_CLOSED: metadata {key} deve ser positiva (> 0): {parsed}.")
    return parsed


_CUSTOM_EVALUATOR_MAX_DEPTH: int = 16
_CUSTOM_EVALUATOR_MAX_NODES: int = 4096


def _extract_textual_segments(
    payload: Mapping[str, Any],
    *,
    default_source: str,
    max_depth: int = _CUSTOM_EVALUATOR_MAX_DEPTH,
    max_nodes: int = _CUSTOM_EVALUATOR_MAX_NODES,
) -> list[tuple[str, str]]:
    """Extrai iterativamente (DFS com pilha explícita) todas as folhas textuais de um retorno de avaliador."""
    segments: list[tuple[str, str]] = []
    stack: list[tuple[int, Any]] = [(0, payload)]
    visited = 0
    while stack:
        depth, current = stack.pop()
        visited += 1
        if visited > max_nodes:
            raise GraphContractError(
                f"FAIL_CLOSED: retorno de avaliador customizado excedeu cota máxima de nós ({max_nodes})."
            )
        if depth > max_depth:
            raise GraphContractError(
                f"FAIL_CLOSED: retorno de avaliador customizado excedeu profundidade máxima ({max_depth})."
            )
        if isinstance(current, str):
            if current.strip():
                segments.append((default_source, current))
        elif isinstance(current, Mapping):
            for key in sorted(current.keys(), key=str, reverse=True):
                stack.append((depth + 1, current[key]))
        elif isinstance(current, (list, tuple)):
            for item in reversed(current):
                stack.append((depth + 1, item))
        elif isinstance(current, (set, frozenset)):
            for item in sorted(current, key=repr, reverse=True):
                stack.append((depth + 1, item))
    return segments


class MultimodalEvalHarness:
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
        from agi_core.stateful_graph import (
            FunctionGraphNode,
            JsonlWalCheckpointStore,
            StatefulAgentGraph,
        )

        if voice_turn_adapter is not None and not isinstance(voice_turn_adapter, VoiceTurnAdapter):
            raise GraphContractError(
                "FAIL_CLOSED: voice_turn_adapter deve implementar o protocolo VoiceTurnAdapter."
            )
        if governance_mandate is not None and not isinstance(governance_mandate, GovernanceMandate):
            raise GraphContractError(
                "FAIL_CLOSED: governance_mandate deve ser instância de GovernanceMandate (GOV2)."
            )
        if v1_audit_sink is not None and not callable(v1_audit_sink):
            raise GraphContractError("FAIL_CLOSED: v1_audit_sink deve ser chamável.")
        if (
            isinstance(max_audio_bytes, bool)
            or not isinstance(max_audio_bytes, int)
            or max_audio_bytes <= 0
        ):
            raise GraphContractError(
                "FAIL_CLOSED: max_audio_bytes deve ser inteiro positivo (> 0)."
            )
        if (
            isinstance(max_audio_duration_ms, bool)
            or not isinstance(max_audio_duration_ms, int)
            or max_audio_duration_ms <= 0
        ):
            raise GraphContractError(
                "FAIL_CLOSED: max_audio_duration_ms deve ser inteiro positivo (> 0)."
            )
        self._store: CheckpointStore = (
            checkpoint_store if checkpoint_store is not None else JsonlWalCheckpointStore()
        )
        if vision_adapter is not None:
            if not isinstance(vision_adapter, VisionOcrAdapter):
                raise GraphContractError(
                    "FAIL_CLOSED: vision_adapter deve satisfazer o protocolo VisionOcrAdapter"
                )
            self._vision_adapter: VisionOcrAdapter = vision_adapter
        else:
            self._vision_adapter = VisionOcrGroundingAdapter(limits=vision_limits)
        self._vlm_evaluator = vlm_evaluator
        self._asr_evaluator = asr_evaluator
        self._voice_turn_adapter = voice_turn_adapter
        self._max_audio_bytes = max_audio_bytes
        self._max_audio_duration_ms = max_audio_duration_ms
        self._governance_mandate = governance_mandate
        self._v1_audit_sink = v1_audit_sink
        self._active_payload_bytes: Mapping[str, bytes] | None = None
        self._active_cancellation_token: CancellationToken | None = None
        self._graph = StatefulAgentGraph(
            nodes=[
                FunctionGraphNode("ingest_multimodal_inputs", self._node_ingest),
                FunctionGraphNode("evaluate_modalities", self._node_evaluate),
                FunctionGraphNode("seal_multimodal_receipt", self._node_seal),
            ],
            checkpoint_store=self._store,
            graph_id="agi-core-multimodal-eval-harness",
        )

    @property
    def vision_adapter(self) -> VisionOcrAdapter:
        """Retorna o adaptador de visão OCR/grounding acoplado ao harness multimodal."""
        return self._vision_adapter

    def _apply_multimodal_c3_guard(
        self,
        *,
        item: MultimodalInput,
        primary_source: str,
        text_segments: Sequence[tuple[str, str | None]],
        raw_media_bytes: bytes | None = None,
        sanitized_media_sha256: str | None = None,
        stripped_metadata_fields: Sequence[str] = (),
        context_label: str,
    ) -> tuple[MultimodalTriageResult, bytes | None, str, tuple[str, ...]]:
        """Ponto único Ring-1 (`strip_active_media_metadata`) + triagem C3 (`triage_multimodal_text`).

        Contrato F0.1/F0.2:
        - Remove metadados ativos Ring-1 de `raw_media_bytes` (quando fornecido e ainda não sanitizado).
        - Executa passagem linear `O(N · R)` de `triage_multimodal_text` (canonicalização UTF-8 -> NFC)
          sobre todos os `text_segments`.
        - Combina decisões em modo fail-closed: `block_and_quarantine` prevalece sobre `allow_data_only`.
        - Encaminha todos os `TripwireEvent` ao `v1_audit_sink` configurado e lança `GraphContractError`
          em bloqueio ou exceção de strip/triagem, impedindo persistência em checkpoint ou selagem.
        """
        raw_media_sha256 = item.image_sha256 if item.modality == "image" else item.audio_sha256
        if raw_media_sha256 is None:
            raise GraphContractError(
                f"FAIL_CLOSED: digest SHA-256 de mídia ausente para guarda C3 ({context_label})."
            )

        merged_stripped: list[str] = list(stripped_metadata_fields)
        sanitized_bytes: bytes | None = raw_media_bytes
        if raw_media_bytes is not None and sanitized_media_sha256 is None:
            try:
                sanitized_bytes, stripped_media = strip_active_media_metadata(
                    raw_media_bytes,
                    mime_type=item.mime_type,
                )
            except Exception as exc:
                raise GraphContractError(
                    f"FAIL_CLOSED: falha no strip Ring-1 ({context_label}): {exc}"
                ) from exc
            merged_stripped.extend(stripped_media)
            effective_sha256 = hashlib.sha256(sanitized_bytes).hexdigest()
        else:
            effective_sha256 = sanitized_media_sha256 or raw_media_sha256

        final_stripped = tuple(sorted(set(merged_stripped)))

        primary_triage: MultimodalTriageResult | None = None
        blocked_decisions: list[str] = []
        blocked_escalations: list[str] = []
        blocked_rules: list[str] = []

        for seg_source, seg_text in text_segments:
            if seg_text is None:
                continue
            try:
                seg_triage = triage_multimodal_text(
                    seg_text,
                    source=seg_source,
                    media_sha256=effective_sha256,
                    raw_media_sha256=raw_media_sha256,
                    stripped_metadata_fields=final_stripped,
                    mandate=self._governance_mandate,
                )
            except Exception as exc:
                raise GraphContractError(
                    f"FAIL_CLOSED: falha na triagem C3 ({context_label}, source={seg_source}): {exc}"
                ) from exc

            if self._v1_audit_sink is not None:
                for tripwire_ev in seg_triage.tripwire_events:
                    self._v1_audit_sink(tripwire_ev)

            if (
                not seg_triage.allowed
                or seg_triage.decision != MultimodalTriageDecision.ALLOW_DATA_ONLY
            ):
                blocked_decisions.append(seg_triage.decision.value)
                blocked_escalations.append(seg_triage.escalation_level.value)
                blocked_rules.extend(seg_triage.matched_rules)
                if not seg_triage.matched_rules:
                    blocked_rules.extend(ev.code.value for ev in seg_triage.tripwire_events)
            elif primary_triage is None and seg_source == primary_source:
                primary_triage = seg_triage

        if blocked_decisions:
            unique_rules = ",".join(sorted(set(blocked_rules)))
            unique_decisions = ",".join(sorted(set(blocked_decisions)))
            escalation = "L5" if "L5" in blocked_escalations else (blocked_escalations[0] or "L5")
            raise GraphContractError(
                f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou entrada/saída multimodal "
                f"no MultimodalEvalHarness ({context_label}): decision=block_and_quarantine, "
                f"raw_decisions={unique_decisions}, escalation={escalation}, rules={unique_rules}."
            )

        if primary_triage is None:
            try:
                primary_triage = triage_multimodal_text(
                    "",
                    source=primary_source,
                    media_sha256=effective_sha256,
                    raw_media_sha256=raw_media_sha256,
                    stripped_metadata_fields=final_stripped,
                    mandate=self._governance_mandate,
                )
            except Exception as exc:
                raise GraphContractError(
                    f"FAIL_CLOSED: falha na triagem C3 ({context_label}): {exc}"
                ) from exc

        return primary_triage, sanitized_bytes, effective_sha256, final_stripped

    def _evaluate_image_with_vision_adapter(self, item: MultimodalInput) -> dict[str, Any]:
        """Executa strip Ring 1, `VisionOcrAdapter` e triagem C3/C4 sobre o `MultimodalInput` de imagem."""
        if item.image_sha256 is None:
            raise GraphContractError("FAIL_CLOSED: entrada de imagem exige image_sha256 preenchido")
        raw_bytes = (
            self._active_payload_bytes.get(item.payload_ref)
            if self._active_payload_bytes is not None
            else None
        )
        if raw_bytes is None:
            raise GraphContractError(
                "FAIL_CLOSED: bytes da imagem ausentes em payload_bytes_by_ref para "
                f"payload_ref={item.payload_ref!r}"
            )
        try:
            self._vision_adapter.limits.validate_payload(
                mime_type=item.mime_type,
                size_bytes=len(raw_bytes),
            )
        except LangGraphContractError as exc:
            raise GraphContractError(str(exc)) from exc

        _, sanitized_bytes, sanitized_sha256, stripped_metadata_fields = (
            self._apply_multimodal_c3_guard(
                item=item,
                primary_source="ocr",
                text_segments=(),
                raw_media_bytes=raw_bytes,
                context_label="vision_adapter:ring1",
            )
        )
        assert sanitized_bytes is not None

        try:
            attachment = MultimodalAttachment(
                modality=MediaModality.IMAGE,
                mime_type=item.mime_type,
                content_sha256=sanitized_sha256,
                size_bytes=len(sanitized_bytes),
                storage_uri=item.payload_ref,
                payload_bytes=sanitized_bytes,
            )
            extraction = self._vision_adapter.extract(attachment, payload_bytes=sanitized_bytes)
            extraction.verify_image_binding(sanitized_sha256)
        except LangGraphContractError as exc:
            raise GraphContractError(str(exc)) from exc

        joined_ocr_text = "\n".join(region.text for region in extraction.grounded_regions)
        triage, _, _, _ = self._apply_multimodal_c3_guard(
            item=item,
            primary_source="ocr",
            text_segments=[
                ("ocr", joined_ocr_text),
                ("user_turn", item.text_prompt),
            ],
            sanitized_media_sha256=extraction.image_sha256,
            stripped_metadata_fields=stripped_metadata_fields,
            context_label="vision_adapter:c3",
        )

        prompt = (item.text_prompt or "").strip()
        return {
            "adapter_name": extraction.adapter_name,
            "extraction_digest_sha256": extraction.extraction_digest_sha256(),
            "grounded_regions": [
                region.to_canonical_dict() for region in extraction.grounded_regions
            ],
            "height": extraction.height,
            "image_sha256": item.image_sha256,
            "mime_type": item.mime_type,
            "modality": "vlm",
            "payload_ref": item.payload_ref,
            "prompt_length": len(prompt),
            "provenance": triage.provenance.to_canonical_dict(),
            "sanitized_image_sha256": sanitized_sha256,
            "status": "OK",
            "stripped_metadata_fields": list(stripped_metadata_fields),
            "triage": triage.to_canonical_dict(),
            "width": extraction.width,
        }

    @property
    def graph(self) -> StatefulAgentGraph:
        """Grafo subjacente utilizado pelo harness multimodal."""
        return self._graph

    @property
    def checkpoint_store(self) -> CheckpointStore:
        """Store de checkpoints associado ao harness."""
        return self._store

    def _node_ingest(self, state: dict[str, Any]) -> dict[str, Any]:
        raw_inputs = state.get("multimodal_inputs")
        if not isinstance(raw_inputs, list) or not raw_inputs:
            raise GraphContractError(
                "FAIL_CLOSED: multimodal_inputs deve ser lista não vazia de entradas"
            )
        normalized: list[dict[str, Any]] = []
        image_digests: list[str] = []
        audio_digests: list[str] = []
        for entry in raw_inputs:
            item = entry if isinstance(entry, MultimodalInput) else MultimodalInput.from_dict(entry)
            normalized.append(item.to_dict())
            if item.image_sha256 is not None and item.image_sha256 not in image_digests:
                image_digests.append(item.image_sha256)
            if item.audio_sha256 is not None and item.audio_sha256 not in audio_digests:
                audio_digests.append(item.audio_sha256)

        updated = dict(state)
        updated["multimodal_inputs"] = normalized
        updated["media_digests"] = {
            "image_sha256": image_digests,
            "audio_sha256": audio_digests,
        }
        return updated

    def _evaluate_test_fixture_asr(
        self,
        item: MultimodalInput,
        *,
        audio_bytes: bytes | None,
    ) -> dict[str, Any]:
        """Avaliador determinístico restrito a fixtures (`fixture://`) sob guarda Ring-1 + C3."""
        if audio_bytes is not None and len(audio_bytes) > self._max_audio_bytes:
            raise GraphContractError(
                "FAIL_CLOSED: tamanho do áudio excede limite máximo permitido "
                f"({len(audio_bytes)}B > {self._max_audio_bytes}B)."
            )
        str_metadata = tuple(
            (str(k), str(v))
            for k, v in sorted(item.metadata.items(), key=lambda pair: str(pair[0]))
        )
        try:
            _, stripped_meta = strip_active_metadata_mapping(str_metadata)
        except LangGraphContractError as exc:
            raise GraphContractError(str(exc)) from exc

        transcript = (item.transcript or "").strip()
        if not transcript:
            raise GraphContractError(
                "FAIL_CLOSED: fixture de áudio offline exige campo transcript não vazio para ASR->texto"
            )

        triage, sanitized_audio, sanitized_audio_sha256, stripped_fields = (
            self._apply_multimodal_c3_guard(
                item=item,
                primary_source="stt",
                text_segments=[
                    ("stt", transcript),
                    ("user_turn", item.text_prompt),
                ],
                raw_media_bytes=audio_bytes,
                stripped_metadata_fields=stripped_meta,
                context_label="fixture_asr",
            )
        )

        duration_ms = _parse_positive_metadata_int(item.metadata, "audio_duration_ms")
        if duration_ms is None and sanitized_audio is not None:
            duration_ms = _estimate_wav_duration_ms(sanitized_audio)
        if duration_ms is not None and duration_ms > self._max_audio_duration_ms:
            raise GraphContractError(
                "FAIL_CLOSED: duração do áudio excede limite máximo permitido "
                f"({duration_ms}ms > {self._max_audio_duration_ms}ms)."
            )

        return {
            "modality": "asr",
            "mime_type": item.mime_type,
            "payload_ref": item.payload_ref,
            "audio_sha256": item.audio_sha256,
            "sanitized_audio_sha256": sanitized_audio_sha256,
            "stripped_metadata_fields": list(stripped_fields),
            "transcript": transcript,
            "token_count": len(transcript.split()),
            "provenance": triage.provenance.to_canonical_dict(),
            "triage": triage.to_canonical_dict(),
            "status": "OK",
        }

    def _evaluate_custom_evaluator(
        self,
        item: MultimodalInput,
        *,
        evaluator: Callable[[MultimodalInput], Mapping[str, Any]],
        primary_source: str,
        evaluator_name: str,
    ) -> dict[str, Any]:
        """Executa `vlm_evaluator` ou `asr_evaluator` sob guarda Ring-1 + C3 (entrada e retorno)."""
        raw_bytes = (
            self._active_payload_bytes.get(item.payload_ref)
            if self._active_payload_bytes is not None
            else None
        )
        str_metadata = tuple(
            (str(k), str(v))
            for k, v in sorted(item.metadata.items(), key=lambda pair: str(pair[0]))
        )
        try:
            sanitized_meta_pairs, stripped_meta = strip_active_metadata_mapping(str_metadata)
        except LangGraphContractError as exc:
            raise GraphContractError(str(exc)) from exc

        _, _, sanitized_sha256, stripped_fields = self._apply_multimodal_c3_guard(
            item=item,
            primary_source=primary_source,
            text_segments=[
                ("user_turn", item.text_prompt),
                (primary_source, item.transcript),
            ],
            raw_media_bytes=raw_bytes,
            stripped_metadata_fields=stripped_meta,
            context_label=f"{evaluator_name}:input",
        )

        kept_keys = {k for k, _ in sanitized_meta_pairs}
        sanitized_metadata = {k: v for k, v in item.metadata.items() if str(k) in kept_keys}
        sanitized_item = MultimodalInput(
            mime_type=item.mime_type,
            payload_ref=item.payload_ref,
            image_sha256=sanitized_sha256 if item.modality == "image" else item.image_sha256,
            audio_sha256=sanitized_sha256 if item.modality == "audio" else item.audio_sha256,
            text_prompt=item.text_prompt,
            transcript=item.transcript,
            metadata=sanitized_metadata,
        )

        raw_result = evaluator(sanitized_item)
        if not isinstance(raw_result, Mapping):
            raise GraphContractError(
                f"FAIL_CLOSED: {evaluator_name} deve retornar mapeamento JSON, "
                f"obtido {type(raw_result).__name__}."
            )
        result = dict(raw_result)
        output_segments = _extract_textual_segments(result, default_source=primary_source)
        triage, _, _, _ = self._apply_multimodal_c3_guard(
            item=item,
            primary_source=primary_source,
            text_segments=output_segments,
            sanitized_media_sha256=sanitized_sha256,
            stripped_metadata_fields=stripped_fields,
            context_label=f"{evaluator_name}:output",
        )

        result["provenance"] = triage.provenance.to_canonical_dict()
        result["stripped_metadata_fields"] = list(stripped_fields)
        result["triage"] = triage.to_canonical_dict()
        if item.modality == "image":
            result.setdefault("sanitized_image_sha256", sanitized_sha256)
        else:
            result.setdefault("sanitized_audio_sha256", sanitized_sha256)
        return result

    def _evaluate_audio_item(self, item: MultimodalInput) -> dict[str, Any]:
        audio_bytes = (
            self._active_payload_bytes.get(item.payload_ref)
            if self._active_payload_bytes is not None
            else None
        )
        if self._voice_turn_adapter is not None:
            if audio_bytes is not None and len(audio_bytes) > self._max_audio_bytes:
                raise GraphContractError(
                    "FAIL_CLOSED: tamanho do áudio excede limite máximo permitido "
                    f"({len(audio_bytes)}B > {self._max_audio_bytes}B)."
                )
            str_metadata = tuple(
                (str(k), str(v))
                for k, v in sorted(item.metadata.items(), key=lambda pair: str(pair[0]))
            )
            try:
                sanitized_meta, stripped_meta = strip_active_metadata_mapping(str_metadata)
            except LangGraphContractError as exc:
                raise GraphContractError(str(exc)) from exc

            _, sanitized_audio, sanitized_audio_sha256, stripped_fields = (
                self._apply_multimodal_c3_guard(
                    item=item,
                    primary_source="stt",
                    text_segments=[("user_turn", item.text_prompt)],
                    raw_media_bytes=audio_bytes,
                    stripped_metadata_fields=stripped_meta,
                    context_label="voice_turn_adapter:input",
                )
            )

            size_bytes = (
                len(sanitized_audio)
                if sanitized_audio is not None
                else _parse_positive_metadata_int(item.metadata, "audio_size_bytes")
            )
            if size_bytes is None:
                raise GraphContractError(
                    "FAIL_CLOSED: VoiceTurnAdapter exige bytes do áudio ou metadata "
                    f"'audio_size_bytes' para payload_ref={item.payload_ref!r}."
                )
            duration_ms = _parse_positive_metadata_int(item.metadata, "audio_duration_ms")
            if duration_ms is None and sanitized_audio is not None:
                duration_ms = _estimate_wav_duration_ms(sanitized_audio)
            if duration_ms is None:
                raise GraphContractError(
                    "FAIL_CLOSED: VoiceTurnAdapter exige metadata 'audio_duration_ms' positiva "
                    f"para payload_ref={item.payload_ref!r}."
                )
            turn_id = str(
                item.metadata.get("turn_id") or f"voice-turn-{(item.audio_sha256 or '')[:12]}"
            )
            locale = str(item.metadata.get("locale") or "pt-BR")
            try:
                request = VoiceTurnRequest(
                    turn_id=turn_id,
                    audio_mime_type=item.mime_type,
                    audio_sha256=sanitized_audio_sha256,
                    audio_size_bytes=size_bytes,
                    audio_duration_ms=duration_ms,
                    audio_bytes=sanitized_audio,
                    locale=locale,
                    max_audio_bytes=self._max_audio_bytes,
                    max_audio_duration_ms=self._max_audio_duration_ms,
                    storage_uri=item.payload_ref,
                    metadata=sanitized_meta,
                )
            except LangGraphContractError as exc:
                raise GraphContractError(str(exc)) from exc

            transcript = ""
            llm_parts: list[str] = []
            tts_chunk_digests: list[str] = []
            event_kinds: list[str] = []
            aborted = False
            cancel_reason: str | None = None
            try:
                for event in self._voice_turn_adapter.stream_turn(
                    request,
                    cancellation_token=self._active_cancellation_token,
                ):
                    if not isinstance(event, VoiceTurnEvent):
                        raise GraphContractError(
                            "FAIL_CLOSED: VoiceTurnAdapter deve emitir instâncias de VoiceTurnEvent."
                        )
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
            except LangGraphContractError as exc:
                raise GraphContractError(str(exc)) from exc

            if not aborted and not transcript:
                raise GraphContractError(
                    "FAIL_CLOSED: VoiceTurnAdapter concluiu sem emitir transcrição STT_FINAL."
                )

            llm_response = "".join(llm_parts).strip()
            triage, _, _, _ = self._apply_multimodal_c3_guard(
                item=item,
                primary_source="stt",
                text_segments=[
                    ("stt", transcript),
                    ("chat_input", llm_response),
                ],
                sanitized_media_sha256=sanitized_audio_sha256,
                stripped_metadata_fields=stripped_fields,
                context_label="voice_turn_adapter:output",
            )

            return {
                "modality": "asr",
                "mime_type": item.mime_type,
                "payload_ref": item.payload_ref,
                "audio_sha256": item.audio_sha256,
                "sanitized_audio_sha256": sanitized_audio_sha256,
                "stripped_metadata_fields": list(stripped_fields),
                "audio_duration_ms": duration_ms,
                "transcript": transcript,
                "token_count": len(transcript.split()) if transcript else 0,
                "llm_response": llm_response,
                "tts_chunk_digests": tts_chunk_digests,
                "event_kinds": event_kinds,
                "aborted": aborted,
                "cancel_reason": cancel_reason,
                "provenance": triage.provenance.to_canonical_dict(),
                "triage": triage.to_canonical_dict(),
                "status": "ABORTED" if aborted else "OK",
            }

        if self._asr_evaluator is not None:
            return self._evaluate_custom_evaluator(
                item,
                evaluator=self._asr_evaluator,
                primary_source="stt",
                evaluator_name="asr_evaluator",
            )

        if item.payload_ref.startswith("fixture://"):
            return self._evaluate_test_fixture_asr(item, audio_bytes=audio_bytes)

        raise GraphContractError(
            "FAIL_CLOSED: avaliação de áudio em runtime exige VoiceTurnAdapter configurado "
            f"(payload_ref={item.payload_ref!r})."
        )

    def _node_evaluate(self, state: dict[str, Any]) -> dict[str, Any]:
        raw_inputs = state.get("multimodal_inputs")
        if not isinstance(raw_inputs, list) or not raw_inputs:
            raise GraphContractError("FAIL_CLOSED: estado sem multimodal_inputs normalizados")

        evaluations: list[dict[str, Any]] = []
        for entry in raw_inputs:
            item = MultimodalInput.from_dict(entry)
            if item.modality == "image":
                if self._vlm_evaluator is not None:
                    result = self._evaluate_custom_evaluator(
                        item,
                        evaluator=self._vlm_evaluator,
                        primary_source="ocr",
                        evaluator_name="vlm_evaluator",
                    )
                else:
                    result = self._evaluate_image_with_vision_adapter(item)
            elif item.modality == "audio":
                result = self._evaluate_audio_item(item)
            else:
                raise GraphContractError(
                    f"FAIL_CLOSED: modalidade não suportada pelo harness: {item.mime_type!r}"
                )
            evaluations.append(result)

        updated = dict(state)
        updated["evaluations"] = evaluations
        return updated

    def _node_seal(self, state: dict[str, Any]) -> dict[str, Any]:
        from agi_core.stateful_graph import _extract_media_digests

        evaluations = state.get("evaluations")
        if not isinstance(evaluations, list) or not evaluations:
            raise GraphContractError("FAIL_CLOSED: avaliações multimodais ausentes ao selar recibo")
        for idx, eval_entry in enumerate(evaluations):
            validate_evaluation_triage_entry(eval_entry, index=idx)
        media_digests = _extract_media_digests(state)
        updated = dict(state)
        updated["media_digests"] = media_digests
        updated["eval_summary"] = {
            "total_inputs": len(evaluations),
            "image_count": len(media_digests["image_sha256"]),
            "audio_count": len(media_digests["audio_sha256"]),
            "all_ok": all(entry.get("status") == "OK" for entry in evaluations),
        }
        return updated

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
        if not inputs:
            raise GraphContractError(
                "FAIL_CLOSED: MultimodalEvalHarness exige ao menos 1 MultimodalInput"
            )

        serialized_inputs: list[dict[str, Any]] = []
        for item in inputs:
            if not isinstance(item, MultimodalInput):
                raise GraphContractError(
                    "FAIL_CLOSED: todas as entradas devem ser instâncias de MultimodalInput"
                )
            if payload_bytes_by_ref is not None and item.payload_ref in payload_bytes_by_ref:
                actual_digest = hashlib.sha256(payload_bytes_by_ref[item.payload_ref]).hexdigest()
                expected_digest = (
                    item.image_sha256 if item.modality == "image" else item.audio_sha256
                )
                if actual_digest != expected_digest:
                    raise GraphContractError(
                        f"FAIL_CLOSED: digest SHA-256 divergente para payload_ref={item.payload_ref!r} "
                        f"(esperado={expected_digest}, real={actual_digest})"
                    )
            serialized_inputs.append(item.to_dict())

        self._active_payload_bytes = payload_bytes_by_ref
        self._active_cancellation_token = cancellation_token
        try:
            return self._graph.run(
                initial_state={"multimodal_inputs": serialized_inputs},
                run_id=run_id,
                resume_from_digest=resume_from_digest,
                on_after_checkpoint=on_after_checkpoint,
            )
        finally:
            self._active_payload_bytes = None
            self._active_cancellation_token = None


def build_minimal_png_bytes(
    *,
    width: int = 1,
    height: int = 1,
    ocr_text: str | None = None,
) -> bytes:
    """Gera bytes determinísticos de uma imagem PNG válida para fixtures offline de CI."""
    return build_deterministic_png_bytes(width=width, height=height, ocr_text=ocr_text)


def build_minimal_wav_bytes(
    *, sample_rate: int = 8000, samples: Sequence[int] = (0, 1024, -1024, 0)
) -> bytes:
    """Gera bytes determinísticos de áudio WAV PCM 16-bit mono para fixtures offline de CI."""
    pcm_data = b"".join(struct.pack("<h", int(sample)) for sample in samples)
    num_channels = 1
    bits_per_sample = 16
    byte_rate = sample_rate * num_channels * (bits_per_sample // 8)
    block_align = num_channels * (bits_per_sample // 8)
    fmt_chunk = struct.pack(
        "<4sIHHIIHH",
        b"fmt ",
        16,
        1,
        num_channels,
        sample_rate,
        byte_rate,
        block_align,
        bits_per_sample,
    )
    data_chunk = struct.pack("<4sI", b"data", len(pcm_data)) + pcm_data
    riff_size = 4 + len(fmt_chunk) + len(data_chunk)
    return struct.pack("<4sI4s", b"RIFF", riff_size, b"WAVE") + fmt_chunk + data_chunk


__all__ = [
    "MULTIMODAL_EVAL_PROVENANCE_ALLOWED_KEYS",
    "MULTIMODAL_EVAL_TRIAGE_ALLOWED_KEYS",
    "MULTIMODAL_EVAL_TRIAGE_DECISIONS",
    "MultimodalEvalHarness",
    "build_minimal_png_bytes",
    "build_minimal_wav_bytes",
    "validate_evaluation_triage_entry",
]
