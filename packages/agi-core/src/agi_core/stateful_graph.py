"""Grafo de estados determinístico resumível e harness de avaliação multimodal (`agi-core`).

Substitui loops imperativos ad-hoc por execução declarativa nó-a-nó com checkpointing
autenticado por `checkpoint_digest` em store compatível com WAL/JSONL, além de um
harness offline para avaliação de fixtures multimodais (VLM imagem+texto e áudio
ASR->texto) em CI sem chamadas de rede externas.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e NUNCA importa
`agi_core.copilot` nem realiza chamadas de rede externas.
"""

from __future__ import annotations

import copy
import hashlib
import os
import struct
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from agi_core.artifact_guard import (
    ArtifactGuardError,
    ArtifactRejectionCode,
    assert_not_pickle,
    has_forbidden_pickle_extension,
)
from agi_core.graph_contract import (
    GRAPH_CONTRACT_SCHEMA_VERSION,
    CheckpointRecord,
    CheckpointStore,
    GraphContractError,
    GraphExecutionReceipt,
    GraphNode,
    MultimodalInput,
    canonical_json_bytes,
    compute_checkpoint_digest,
    compute_receipt_digest,
    validate_sha256_hex,
)
from agi_core.langgraph_contract import (
    DEFAULT_MAX_AUDIO_BYTES,
    DEFAULT_MAX_AUDIO_DURATION_MS,
    CancellationToken,
    GovernanceMandate,
    LangGraphContractError,
    MediaModality,
    MultimodalAttachment,
    TripwireEvent,
    VisionOcrAdapter,
    VisionPayloadLimits,
    VoiceTurnAdapter,
    VoiceTurnEvent,
    VoiceTurnEventKind,
    VoiceTurnRequest,
    strict_json_loads,
    strip_active_media_metadata,
    triage_multimodal_text,
)
from agi_core.vision_ocr import (
    VisionOcrGroundingAdapter,
    build_deterministic_png_bytes,
)

try:
    from agi_n1_stages.anti_pickle_guard import (
        UnsafePickleArtifactError as UnsafePickleArtifactError,
    )
    from agi_n1_stages.anti_pickle_guard import (
        assert_not_pickle_artifact,
        assert_not_pickle_file,
    )
except ModuleNotFoundError:  # pragma: no cover - fallback para execução direta do repositório
    _parents = Path(__file__).resolve().parents
    if len(_parents) > 3:
        _agi_n1_stages_src = _parents[3] / "agi-n1-stages" / "src"
        if _agi_n1_stages_src.is_dir() and str(_agi_n1_stages_src) not in sys.path:
            sys.path.insert(0, str(_agi_n1_stages_src))
    from agi_n1_stages.anti_pickle_guard import (
        UnsafePickleArtifactError as UnsafePickleArtifactError,
    )
    from agi_n1_stages.anti_pickle_guard import (
        assert_not_pickle_artifact,
        assert_not_pickle_file,
    )


class _WalUnsafePickleError(ArtifactGuardError, UnsafePickleArtifactError):
    """Rejeição fail-closed unificada (`ArtifactGuardError` + `UnsafePickleArtifactError`) para WAL."""

    def __init__(
        self,
        message: str,
        *,
        code: ArtifactRejectionCode,
        source_name: str = "",
        reason: str = "unsafe_pickle_artifact",
        detail: str = "",
    ) -> None:
        ArtifactGuardError.__init__(
            self,
            message,
            code=code,
            source_name=source_name,
            detail=detail,
        )
        self.reason = reason
        self.artifact_path = source_name


class JsonlWalCheckpointStore:
    """Store fail-closed de checkpoints em formato WAL/JSONL indexado por `checkpoint_digest`."""

    def __init__(self, wal_path: Path | str | None = None, *, fsync: bool = False) -> None:
        self._wal_path: Path | None = Path(wal_path) if wal_path is not None else None
        if self._wal_path is not None:
            if has_forbidden_pickle_extension(str(self._wal_path)):
                raise _WalUnsafePickleError(
                    f"FAIL_CLOSED: extensão pickle proibida para WAL de checkpoint: {self._wal_path}",
                    code=ArtifactRejectionCode.PICKLE_EXTENSION_FORBIDDEN,
                    source_name=str(self._wal_path),
                    reason="pickle_extension_forbidden",
                )
            try:
                assert_not_pickle_artifact(self._wal_path, b"")
            except UnsafePickleArtifactError as exc:
                raise _WalUnsafePickleError(
                    str(exc),
                    code=ArtifactRejectionCode.PICKLE_EXTENSION_FORBIDDEN,
                    source_name=str(self._wal_path),
                    reason=exc.reason,
                ) from exc
        self._fsync = bool(fsync)
        self._records: dict[str, CheckpointRecord] = {}
        self._order: list[str] = []
        self._last_digest: str = ""
        if self._wal_path is not None and self._wal_path.exists():
            self._load_from_wal()

    @property
    def wal_path(self) -> Path | None:
        """Caminho do arquivo WAL/JSONL no disco (ou `None` em modo memória)."""
        return self._wal_path

    @property
    def checkpoint_digest(self) -> str:
        """Último `checkpoint_digest` persistido no store (ou string vazia se vazio)."""
        return self._last_digest

    def list_digests(self) -> tuple[str, ...]:
        """Retorna os digests persistidos na ordem append-only do WAL."""
        if self._wal_path is not None and self._wal_path.exists():
            self._load_from_wal()
        return tuple(self._order)

    def _load_from_wal(self) -> None:
        assert self._wal_path is not None
        try:
            assert_not_pickle_file(self._wal_path)
        except UnsafePickleArtifactError as exc:
            code = (
                ArtifactRejectionCode.PICKLE_EXTENSION_FORBIDDEN
                if "extension" in exc.reason
                else ArtifactRejectionCode.PICKLE_MAGIC_BYTES_DETECTED
            )
            raise _WalUnsafePickleError(
                str(exc),
                code=code,
                source_name=str(self._wal_path),
                reason=exc.reason,
            ) from exc
        loaded: dict[str, CheckpointRecord] = {}
        order: list[str] = []
        last_digest = ""
        raw_bytes = self._wal_path.read_bytes()
        try:
            assert_not_pickle(raw_bytes, source_name=str(self._wal_path))
        except ArtifactGuardError as exc:
            raise _WalUnsafePickleError(
                str(exc),
                code=exc.code,
                source_name=exc.source_name,
                reason=str(exc.code),
                detail=exc.detail,
            ) from exc
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GraphContractError(
                f"FAIL_CLOSED: WAL JSONL não contém UTF-8 válido: {exc}"
            ) from exc
        for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = strict_json_loads(stripped)
            except LangGraphContractError as exc:
                raise GraphContractError(
                    f"FAIL_CLOSED: linha {line_no} do WAL JSONL corrompida: {exc}"
                ) from exc
            if not isinstance(parsed, dict):
                raise GraphContractError(
                    f"FAIL_CLOSED: linha {line_no} do WAL JSONL deve ser objeto JSON"
                )
            record = CheckpointRecord.from_dict(parsed)
            if record.checkpoint_digest in loaded:
                existing_bytes = canonical_json_bytes(loaded[record.checkpoint_digest].to_dict())
                new_bytes = canonical_json_bytes(record.to_dict())
                if existing_bytes != new_bytes:
                    raise GraphContractError(
                        "FAIL_CLOSED: colisão de checkpoint_digest com payload divergente no WAL"
                    )
            else:
                loaded[record.checkpoint_digest] = record
                order.append(record.checkpoint_digest)
            last_digest = record.checkpoint_digest

        self._records = loaded
        self._order = order
        self._last_digest = last_digest

    def save(self, record: CheckpointRecord) -> str:
        """Persiste `record` no WAL/JSONL de forma idempotente e retorna `checkpoint_digest`."""
        if not isinstance(record, CheckpointRecord):
            raise GraphContractError("FAIL_CLOSED: save() exige instância de CheckpointRecord")

        if self._wal_path is not None and self._wal_path.exists():
            self._load_from_wal()

        serialized_bytes = canonical_json_bytes(record.to_dict())
        digest = record.checkpoint_digest

        if digest in self._records:
            existing_bytes = canonical_json_bytes(self._records[digest].to_dict())
            if existing_bytes != serialized_bytes:
                raise GraphContractError(
                    f"FAIL_CLOSED: tentativa de sobrescrever checkpoint_digest {digest} "
                    "com estado divergente"
                )
            self._last_digest = digest
            return digest

        if self._wal_path is not None:
            self._wal_path.parent.mkdir(parents=True, exist_ok=True)
            line = serialized_bytes.decode("utf-8") + "\n"
            with self._wal_path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                if self._fsync:
                    os.fsync(handle.fileno())

        self._records[digest] = CheckpointRecord.from_dict(record.to_dict())
        self._order.append(digest)
        self._last_digest = digest
        return digest

    def resume(self, checkpoint_digest: str) -> CheckpointRecord:
        """Recupera e valida o `CheckpointRecord` indexado por `checkpoint_digest`."""
        normalized = validate_sha256_hex(checkpoint_digest, "checkpoint_digest")
        if self._wal_path is not None and self._wal_path.exists():
            self._load_from_wal()
        if normalized not in self._records:
            raise GraphContractError(
                f"FAIL_CLOSED: checkpoint_digest não encontrado no CheckpointStore: {normalized}"
            )
        stored = self._records[normalized]
        return CheckpointRecord.from_dict(copy.deepcopy(stored.to_dict()))


class FunctionGraphNode:
    """Adaptador declarativo de função pura para o protocolo `GraphNode`."""

    def __init__(
        self,
        node_id: str,
        fn: Callable[[dict[str, Any]], Mapping[str, Any]],
    ) -> None:
        if not isinstance(node_id, str) or not node_id.strip():
            raise GraphContractError("FAIL_CLOSED: node_id deve ser string não vazia")
        self._node_id = node_id
        self._fn = fn

    @property
    def node_id(self) -> str:
        """Identificador único do nó."""
        return self._node_id

    def execute(self, state: dict[str, Any]) -> dict[str, Any]:
        """Executa a função associada e retorna cópia mutável do novo estado."""
        result = self._fn(state)
        if not isinstance(result, Mapping):
            raise GraphContractError(
                f"FAIL_CLOSED: nó '{self._node_id}' retornou tipo inválido "
                f"(esperado Mapping, obtido {type(result).__name__})"
            )
        return dict(result)


def _extract_media_digests(state: Mapping[str, Any]) -> dict[str, list[str]]:
    """Extrai e valida digests multimodais (`image_sha256` e `audio_sha256`) presentes no estado."""
    image_digests: list[str] = []
    audio_digests: list[str] = []

    def _add_unique(target: list[str], value: Any, field_name: str) -> None:
        if value is None:
            return
        validated = validate_sha256_hex(value, field_name)
        if validated not in target:
            target.append(validated)

    raw_media = state.get("media_digests")
    if isinstance(raw_media, Mapping):
        for img in raw_media.get("image_sha256", ()) or ():
            _add_unique(image_digests, img, "media_digests.image_sha256")
        for aud in raw_media.get("audio_sha256", ()) or ():
            _add_unique(audio_digests, aud, "media_digests.audio_sha256")

    raw_inputs = state.get("multimodal_inputs")
    if isinstance(raw_inputs, Sequence) and not isinstance(raw_inputs, (str, bytes)):
        for item in raw_inputs:
            if isinstance(item, MultimodalInput):
                _add_unique(image_digests, item.image_sha256, "multimodal_inputs.image_sha256")
                _add_unique(audio_digests, item.audio_sha256, "multimodal_inputs.audio_sha256")
            elif isinstance(item, Mapping):
                _add_unique(
                    image_digests, item.get("image_sha256"), "multimodal_inputs.image_sha256"
                )
                _add_unique(
                    audio_digests, item.get("audio_sha256"), "multimodal_inputs.audio_sha256"
                )

    return {
        "image_sha256": image_digests,
        "audio_sha256": audio_digests,
    }


class StatefulAgentGraph:
    """Executor determinístico nó-a-nó com retomada idempotente por `checkpoint_digest`."""

    def __init__(
        self,
        nodes: Sequence[GraphNode],
        checkpoint_store: CheckpointStore,
        *,
        graph_id: str = "agi-core-agent-graph",
    ) -> None:
        if not nodes:
            raise GraphContractError("FAIL_CLOSED: StatefulAgentGraph exige ao menos 1 GraphNode")
        if not isinstance(checkpoint_store, CheckpointStore):
            raise GraphContractError(
                "FAIL_CLOSED: checkpoint_store deve satisfazer o protocolo CheckpointStore"
            )
        if not isinstance(graph_id, str) or not graph_id.strip():
            raise GraphContractError("FAIL_CLOSED: graph_id deve ser string não vazia")

        seen_ids: set[str] = set()
        validated_nodes: list[GraphNode] = []
        for node in nodes:
            if not isinstance(node, GraphNode):
                raise GraphContractError(
                    "FAIL_CLOSED: todos os nós devem satisfazer o protocolo GraphNode"
                )
            if not isinstance(node.node_id, str) or not node.node_id.strip():
                raise GraphContractError("FAIL_CLOSED: node_id do GraphNode deve ser não vazio")
            if node.node_id in seen_ids:
                raise GraphContractError(f"FAIL_CLOSED: node_id duplicado no grafo: {node.node_id}")
            seen_ids.add(node.node_id)
            validated_nodes.append(node)

        self._nodes: tuple[GraphNode, ...] = tuple(validated_nodes)
        self._node_ids: tuple[str, ...] = tuple(node.node_id for node in validated_nodes)
        self._checkpoint_store = checkpoint_store
        self._graph_id = graph_id

    @property
    def graph_id(self) -> str:
        """Identificador lógico do grafo."""
        return self._graph_id

    @property
    def node_ids(self) -> tuple[str, ...]:
        """Sequência ordenada dos identificadores de nó do grafo."""
        return self._node_ids

    @property
    def checkpoint_store(self) -> CheckpointStore:
        """Store de checkpoints associado ao grafo."""
        return self._checkpoint_store

    def run(
        self,
        initial_state: Mapping[str, Any] | None = None,
        *,
        run_id: str,
        resume_from_digest: str | None = None,
        on_after_checkpoint: Callable[[CheckpointRecord], None] | None = None,
    ) -> GraphExecutionReceipt:
        """Executa o grafo determinísticamente ou retoma a partir de `resume_from_digest`."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise GraphContractError("FAIL_CLOSED: run_id deve ser string não vazia")

        executed_nodes: list[str] = []
        if resume_from_digest is not None:
            checkpoint = self._checkpoint_store.resume(resume_from_digest)
            if checkpoint.run_id != run_id:
                raise GraphContractError(
                    "FAIL_CLOSED: run_id incompatível com checkpoint retomado "
                    f"(esperado={run_id}, checkpoint={checkpoint.run_id})"
                )
            completed_prefix = checkpoint.completed_nodes
            if (
                len(completed_prefix) > len(self._node_ids)
                or self._node_ids[: len(completed_prefix)] != completed_prefix
            ):
                raise GraphContractError(
                    "FAIL_CLOSED: completed_nodes do checkpoint não corresponde ao prefixo do grafo"
                )
            state: dict[str, Any] = copy.deepcopy(checkpoint.state)
            completed_nodes: list[str] = list(completed_prefix)
            skipped_nodes: tuple[str, ...] = tuple(completed_prefix)
            parent_digest: str | None = checkpoint.checkpoint_digest
            start_index = len(completed_prefix)
        else:
            state = copy.deepcopy(dict(initial_state or {}))
            completed_nodes = []
            skipped_nodes = ()
            parent_digest = None
            start_index = 0

        final_digest = parent_digest
        for idx in range(start_index, len(self._nodes)):
            node = self._nodes[idx]
            next_state = node.execute(copy.deepcopy(state))
            if not isinstance(next_state, Mapping):
                raise GraphContractError(
                    f"FAIL_CLOSED: nó '{node.node_id}' deve retornar Mapping serializável"
                )
            state = copy.deepcopy(dict(next_state))
            completed_nodes.append(node.node_id)
            executed_nodes.append(node.node_id)
            next_node_id = self._node_ids[idx + 1] if idx + 1 < len(self._node_ids) else None

            digest = compute_checkpoint_digest(
                run_id=run_id,
                node_id=node.node_id,
                step_index=idx,
                completed_nodes=completed_nodes,
                next_node_id=next_node_id,
                state=state,
                parent_digest=parent_digest,
                schema_version=GRAPH_CONTRACT_SCHEMA_VERSION,
            )
            record = CheckpointRecord(
                checkpoint_digest=digest,
                run_id=run_id,
                node_id=node.node_id,
                step_index=idx,
                completed_nodes=tuple(completed_nodes),
                next_node_id=next_node_id,
                state=copy.deepcopy(state),
                parent_digest=parent_digest,
                schema_version=GRAPH_CONTRACT_SCHEMA_VERSION,
            )
            self._checkpoint_store.save(record)
            parent_digest = digest
            final_digest = digest

            if on_after_checkpoint is not None:
                on_after_checkpoint(record)

        if final_digest is None:
            raise GraphContractError(
                "FAIL_CLOSED: execução concluída sem nenhum checkpoint_digest commitado"
            )

        media_digests = _extract_media_digests(state)
        receipt_digest = compute_receipt_digest(
            run_id=run_id,
            final_checkpoint_digest=final_digest,
            executed_nodes=executed_nodes,
            skipped_nodes=skipped_nodes,
            media_digests=media_digests,
            state=state,
            status="COMPLETED",
            schema_version=GRAPH_CONTRACT_SCHEMA_VERSION,
        )
        return GraphExecutionReceipt(
            run_id=run_id,
            final_checkpoint_digest=final_digest,
            executed_nodes=tuple(executed_nodes),
            skipped_nodes=skipped_nodes,
            state=state,
            media_digests=media_digests,
            receipt_digest=receipt_digest,
            status="COMPLETED",
            schema_version=GRAPH_CONTRACT_SCHEMA_VERSION,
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


def _evaluate_test_fixture_asr(
    item: MultimodalInput,
    *,
    audio_bytes: bytes | None,
    max_audio_bytes: int,
    max_audio_duration_ms: int,
) -> dict[str, Any]:
    """Avaliador determinístico restrito exclusivamente a fixtures de teste (`fixture://`)."""
    if audio_bytes is not None and len(audio_bytes) > max_audio_bytes:
        raise GraphContractError(
            "FAIL_CLOSED: tamanho do áudio excede limite máximo permitido "
            f"({len(audio_bytes)}B > {max_audio_bytes}B)."
        )
    duration_ms = _parse_positive_metadata_int(item.metadata, "audio_duration_ms")
    if duration_ms is None and audio_bytes is not None:
        duration_ms = _estimate_wav_duration_ms(audio_bytes)
    if duration_ms is not None and duration_ms > max_audio_duration_ms:
        raise GraphContractError(
            "FAIL_CLOSED: duração do áudio excede limite máximo permitido "
            f"({duration_ms}ms > {max_audio_duration_ms}ms)."
        )
    transcript = (item.transcript or "").strip()
    if not transcript:
        raise GraphContractError(
            "FAIL_CLOSED: fixture de áudio offline exige campo transcript não vazio para ASR->texto"
        )
    return {
        "modality": "asr",
        "mime_type": item.mime_type,
        "payload_ref": item.payload_ref,
        "audio_sha256": item.audio_sha256,
        "transcript": transcript,
        "token_count": len(transcript.split()),
        "status": "OK",
    }


class _MultimodalEvalHarnessImpl:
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
            sanitized_bytes, stripped_metadata_fields = strip_active_media_metadata(
                raw_bytes,
                mime_type=item.mime_type,
            )
            sanitized_sha256 = hashlib.sha256(sanitized_bytes).hexdigest()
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
            joined_ocr_text = "\n".join(region.text for region in extraction.grounded_regions)
            triage = triage_multimodal_text(
                joined_ocr_text,
                source="ocr",
                media_sha256=extraction.image_sha256,
                raw_media_sha256=item.image_sha256,
                stripped_metadata_fields=stripped_metadata_fields,
                mandate=self._governance_mandate,
            )
        except LangGraphContractError as exc:
            raise GraphContractError(str(exc)) from exc

        if self._v1_audit_sink is not None:
            for tripwire_ev in triage.tripwire_events:
                self._v1_audit_sink(tripwire_ev)
        if not triage.allowed:
            rules = ",".join(triage.matched_rules) or ",".join(
                ev.code.value for ev in triage.tripwire_events
            )
            raise GraphContractError(
                f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou texto OCR no "
                f"MultimodalEvalHarness: decision={triage.decision.value}, "
                f"escalation={triage.escalation_level.value}, rules={rules}."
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

    def _evaluate_audio_item(self, item: MultimodalInput) -> dict[str, Any]:
        audio_bytes = (
            self._active_payload_bytes.get(item.payload_ref)
            if self._active_payload_bytes is not None
            else None
        )
        if self._voice_turn_adapter is not None:
            size_bytes = (
                len(audio_bytes)
                if audio_bytes is not None
                else _parse_positive_metadata_int(item.metadata, "audio_size_bytes")
            )
            if size_bytes is None:
                raise GraphContractError(
                    "FAIL_CLOSED: VoiceTurnAdapter exige bytes do áudio ou metadata "
                    f"'audio_size_bytes' para payload_ref={item.payload_ref!r}."
                )
            duration_ms = _parse_positive_metadata_int(item.metadata, "audio_duration_ms")
            if duration_ms is None and audio_bytes is not None:
                duration_ms = _estimate_wav_duration_ms(audio_bytes)
            if duration_ms is None:
                raise GraphContractError(
                    "FAIL_CLOSED: VoiceTurnAdapter exige metadata 'audio_duration_ms' positiva "
                    f"para payload_ref={item.payload_ref!r}."
                )
            turn_id = str(
                item.metadata.get("turn_id") or f"voice-turn-{(item.audio_sha256 or '')[:12]}"
            )
            locale = str(item.metadata.get("locale") or "pt-BR")
            str_metadata = tuple(
                (str(k), str(v))
                for k, v in sorted(item.metadata.items(), key=lambda pair: str(pair[0]))
            )
            try:
                request = VoiceTurnRequest(
                    turn_id=turn_id,
                    audio_mime_type=item.mime_type,
                    audio_sha256=item.audio_sha256 or "",
                    audio_size_bytes=size_bytes,
                    audio_duration_ms=duration_ms,
                    audio_bytes=audio_bytes,
                    locale=locale,
                    max_audio_bytes=self._max_audio_bytes,
                    max_audio_duration_ms=self._max_audio_duration_ms,
                    storage_uri=item.payload_ref,
                    metadata=str_metadata,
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

            return {
                "modality": "asr",
                "mime_type": item.mime_type,
                "payload_ref": item.payload_ref,
                "audio_sha256": item.audio_sha256,
                "audio_duration_ms": duration_ms,
                "transcript": transcript,
                "token_count": len(transcript.split()) if transcript else 0,
                "llm_response": "".join(llm_parts).strip(),
                "tts_chunk_digests": tts_chunk_digests,
                "event_kinds": event_kinds,
                "aborted": aborted,
                "cancel_reason": cancel_reason,
                "status": "ABORTED" if aborted else "OK",
            }

        if self._asr_evaluator is not None:
            return dict(self._asr_evaluator(item))

        if item.payload_ref.startswith("fixture://"):
            return _evaluate_test_fixture_asr(
                item,
                audio_bytes=audio_bytes,
                max_audio_bytes=self._max_audio_bytes,
                max_audio_duration_ms=self._max_audio_duration_ms,
            )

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
                    result = dict(self._vlm_evaluator(item))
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
        evaluations = state.get("evaluations")
        if not isinstance(evaluations, list) or not evaluations:
            raise GraphContractError("FAIL_CLOSED: avaliações multimodais ausentes ao selar recibo")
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


def _build_minimal_png_bytes_impl(
    *,
    width: int = 1,
    height: int = 1,
    ocr_text: str | None = None,
) -> bytes:
    """Gera bytes determinísticos de uma imagem PNG válida para fixtures offline de CI."""
    return build_deterministic_png_bytes(width=width, height=height, ocr_text=ocr_text)


def _build_minimal_wav_bytes_impl(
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


from agi_core.multimodal_eval import (  # noqa: E402
    MultimodalEvalHarness,
    build_minimal_png_bytes,
    build_minimal_wav_bytes,
)

__all__ = [
    "FunctionGraphNode",
    "JsonlWalCheckpointStore",
    "MultimodalEvalHarness",
    "StatefulAgentGraph",
    "UnsafePickleArtifactError",
    "assert_not_pickle_artifact",
    "assert_not_pickle_file",
    "build_minimal_png_bytes",
    "build_minimal_wav_bytes",
]
