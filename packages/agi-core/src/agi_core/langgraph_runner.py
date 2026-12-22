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
from collections.abc import Callable, Mapping, Sequence
from contextlib import ExitStack
from typing import Any, TypedDict

from agi_core.langgraph_contract import (
    LANGGRAPH_CONTRACT_SCHEMA_VERSION,
    ArkheGraphAdapter,
    ArkheGraphInput,
    ArkheGraphResult,
    CheckpointerKind,
    GraphExecutionStatus,
    GraphStepRecord,
    LangGraphContractError,
    MediaModality,
    MultimodalAttachment,
    ToolCapabilityPolicy,
    VisionDocumentExtraction,
    VisionOcrAdapter,
    VisionPayloadLimits,
    canonical_json_dumps,
    compute_canonical_state_digest,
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


class MultimodalInputBridge:
    """Bridge determinístico para entradas multimodais (imagem/áudio) no grafo Arkhe."""

    def __init__(
        self,
        processor: Callable[[MultimodalAttachment], Mapping[str, Any]] | None = None,
        *,
        vision_adapter: VisionOcrAdapter | None = None,
        vision_limits: VisionPayloadLimits | None = None,
    ) -> None:
        self._processor = processor
        if vision_adapter is not None:
            if not isinstance(vision_adapter, VisionOcrAdapter):
                raise LangGraphContractError(
                    "FAIL_CLOSED: vision_adapter deve satisfazer o protocolo VisionOcrAdapter."
                )
            self._vision_adapter: VisionOcrAdapter = vision_adapter
        else:
            self._vision_adapter = VisionOcrGroundingAdapter(limits=vision_limits)

    @property
    def vision_adapter(self) -> VisionOcrAdapter:
        """Retorna o adaptador de visão OCR/grounding acoplado à ponte multimodal."""
        return self._vision_adapter

    def bridge(self, attachments: Sequence[MultimodalAttachment]) -> tuple[dict[str, Any], ...]:
        """Normaliza anexos multimodais em descritores canônicos auditáveis."""
        bridged: list[dict[str, Any]] = []
        for item in attachments:
            if not isinstance(item, MultimodalAttachment):
                raise LangGraphContractError(
                    "FAIL_CLOSED: anexo inválido na ponte multimodal; esperado MultimodalAttachment."
                )
            if item.modality == MediaModality.IMAGE:
                extraction = self._vision_adapter.extract(item)
                if not isinstance(extraction, VisionDocumentExtraction):
                    raise LangGraphContractError(
                        "FAIL_CLOSED: vision_adapter deve retornar instância de VisionDocumentExtraction."
                    )
                extraction.verify_image_binding(item.content_sha256)
                if not extraction.grounded_regions:
                    raise LangGraphContractError(
                        "FAIL_CLOSED: grounded_regions não pode ser vazio na ponte multimodal."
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
                    "width": extraction.width,
                }
                if self._processor is not None:
                    raw_features = self._processor(item)
                    if not isinstance(raw_features, Mapping):
                        raise LangGraphContractError(
                            "FAIL_CLOSED: processador multimodal deve retornar um Mapping serializável."
                        )
                    features = {**dict(raw_features), **vision_features}
                else:
                    features = vision_features
                # Garante que os atributos retornados são JSON-canônicos antes de entrar no estado.
                canonical_json_dumps(features)
            elif self._processor is not None:
                raw_features = self._processor(item)
                if not isinstance(raw_features, Mapping):
                    raise LangGraphContractError(
                        "FAIL_CLOSED: processador multimodal deve retornar um Mapping serializável."
                    )
                features = dict(raw_features)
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
                    "metadata": dict(item.metadata),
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
    previous_history = list(state.get("output_payload", {}).get("history", []))
    previous_history.append(str(state["step_input"]))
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
        "last_step_input": str(state["step_input"]),
        "modalities": sorted({str(item["modality"]) for item in multimodal_items}),
        "multimodal_count": len(multimodal_items),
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
        tool_capability_policy: ToolCapabilityPolicy | None = None,
        tool_executor: Callable[[str, Mapping[str, Any]], Mapping[str, Any]] | None = None,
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

        self._checkpointer_kind = resolved_kind
        self._exit_stack = ExitStack()
        self._multimodal_bridge = multimodal_bridge or MultimodalInputBridge()
        self._step_handler = step_handler or _default_step_handler
        if tool_capability_policy is not None and not isinstance(
            tool_capability_policy, ToolCapabilityPolicy
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: tool_capability_policy deve ser instância de ToolCapabilityPolicy."
            )
        self._tool_capability_policy = tool_capability_policy
        self._tool_executor = tool_executor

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

            authorized_caps = self._tool_capability_policy.authorize_tool_call(
                tool_name,
                requested_capabilities=requested_caps,
            )
            authorized_records.append(
                {
                    "capabilities": list(authorized_caps),
                    "tool": tool_name,
                }
            )
            if self._tool_executor is not None:
                raw_result = self._tool_executor(tool_name, tool_args)
                if not isinstance(raw_result, Mapping):
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: tool_executor para {tool_name!r} deve retornar Mapping serializável."
                    )
                canonical_result = dict(raw_result)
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
        if self._tool_executor is not None:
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
        self._enforce_tool_capability_middleware(output_payload)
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
    ) -> ArkheGraphResult:
        bridged_items = list(self._multimodal_bridge.bridge(attachments))
        config = self._build_config(thread_id, checkpoint_id=checkpoint_id)
        initial_state: _ArkheGraphState = {
            "context_hash": context_hash,
            "multimodal_items": list(prior_values.get("multimodal_items", [])),
            "output_payload": dict(prior_values.get("output_payload", {})),
            "pending_attachments": bridged_items,
            "state_digest_sha256": str(prior_values.get("state_digest_sha256", "")),
            "status": GraphExecutionStatus.PENDING.value,
            "step_input": step_input,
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

    def invoke(self, request: ArkheGraphInput) -> ArkheGraphResult:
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
        )

    def resume(
        self,
        thread_id: str,
        *,
        step_input: str | None = None,
        attachments: Sequence[MultimodalAttachment] = (),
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
    "VisionOcrGroundingAdapter",
]
