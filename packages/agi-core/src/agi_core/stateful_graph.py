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
import os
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
    LangGraphContractError,
    strict_json_loads,
)
from agi_core.multimodal_eval import (
    MultimodalEvalHarness,
    build_minimal_png_bytes,
    build_minimal_wav_bytes,
)
from agi_core.usf_p7_studio import (
    UsfBundleDigestContract,
    UsfP7EvidenceBinding,
    UsfWormBlockSink,
    WormBlockReceipt,
    bind_receipt_to_usf_p7_worm,
    enforce_usf_p7_bundle_gate,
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
        usf_p7_bundle: Mapping[str, Any] | str | bytes | Path | None = None,
        worm_trail_path: Path | None = None,
        worm_sink: UsfWormBlockSink | None = None,
    ) -> GraphExecutionReceipt:
        """Executa o grafo determinísticamente ou retoma a partir de `resume_from_digest`."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise GraphContractError("FAIL_CLOSED: run_id deve ser string não vazia")

        if usf_p7_bundle is not None:
            enforce_usf_p7_graph_gate(
                usf_p7_bundle,
                run_id=run_id,
                graph_id=self._graph_id,
                worm_trail_path=worm_trail_path,
                worm_sink=worm_sink,
            )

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

    def export_receipt_to_usf_p7_worm(
        self,
        receipt: GraphExecutionReceipt,
        *,
        policy_decision_id: str,
        execution_id: str | None = None,
    ) -> UsfP7EvidenceBinding:
        """Vincula um `GraphExecutionReceipt` verificado a um registro WORM da USF P7."""
        return export_graph_receipt_to_usf_p7_worm(
            receipt,
            policy_decision_id=policy_decision_id,
            execution_id=execution_id,
        )


def export_graph_receipt_to_usf_p7_worm(
    receipt: GraphExecutionReceipt,
    *,
    policy_decision_id: str,
    execution_id: str | None = None,
) -> UsfP7EvidenceBinding:
    """Revalida `GraphExecutionReceipt` e o vincula a um `UsfWormRecord` sob `USF-FND-003`."""
    if not isinstance(receipt, GraphExecutionReceipt):
        raise GraphContractError(
            "FAIL_CLOSED: export_graph_receipt_to_usf_p7_worm exige GraphExecutionReceipt"
        )
    expected_digest = compute_receipt_digest(
        run_id=receipt.run_id,
        final_checkpoint_digest=receipt.final_checkpoint_digest,
        executed_nodes=receipt.executed_nodes,
        skipped_nodes=receipt.skipped_nodes,
        media_digests=receipt.media_digests,
        state=receipt.state,
        status=receipt.status,
        schema_version=receipt.schema_version,
    )
    if receipt.receipt_digest != expected_digest:
        raise GraphContractError(
            "FAIL_CLOSED: receipt_digest adulterado ao vincular recibo de grafo à USF P7 "
            f"(esperado={expected_digest}, obtido={receipt.receipt_digest})"
        )
    return bind_receipt_to_usf_p7_worm(
        source_kind="stateful_graph",
        receipt_digest=receipt.receipt_digest,
        execution_id=execution_id or receipt.run_id,
        policy_decision_id=policy_decision_id,
    )


def enforce_usf_p7_graph_gate(
    usf_p7_bundle: Mapping[str, Any] | str | bytes | Path,
    *,
    run_id: str,
    graph_id: str = "stateful_graph",
    worm_trail_path: Path | None = None,
    worm_sink: UsfWormBlockSink | None = None,
) -> UsfBundleDigestContract:
    """Valida bundle USF P7 (SHA-256 JCS, `USF-FND-003`, Freeze Gate) antes de executar nós e registra bloqueio WORM."""
    return enforce_usf_p7_bundle_gate(
        usf_p7_bundle,
        source_component=f"stateful_graph:{graph_id}",
        execution_id=run_id,
        worm_trail_path=worm_trail_path,
        worm_sink=worm_sink,
    )


__all__ = [
    "FunctionGraphNode",
    "JsonlWalCheckpointStore",
    "MultimodalEvalHarness",
    "StatefulAgentGraph",
    "UnsafePickleArtifactError",
    "UsfBundleDigestContract",
    "UsfP7EvidenceBinding",
    "WormBlockReceipt",
    "assert_not_pickle_artifact",
    "assert_not_pickle_file",
    "build_minimal_png_bytes",
    "build_minimal_wav_bytes",
    "enforce_usf_p7_graph_gate",
    "export_graph_receipt_to_usf_p7_worm",
]
