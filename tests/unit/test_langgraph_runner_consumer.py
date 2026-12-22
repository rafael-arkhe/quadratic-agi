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
from agi_core.code_interpreter import (
    KernelSandboxCapabilities,
    LandlockCodeInterpreter,
    build_code_interpreter_tool_executor,
)
from agi_core.langgraph_contract import (
    CODE_INTERPRETER_PYTHON_CAPABILITY,
    CODE_INTERPRETER_SQL_CAPABILITY,
    LANGGRAPH_CONTRACT_SCHEMA_VERSION,
    ArkheGraphAdapter,
    ArkheGraphInput,
    CheckpointerKind,
    GraphExecutionStatus,
    LangGraphContractError,
    MediaModality,
    MultimodalAttachment,
    SandboxExecReceipt,
    SandboxExecSpec,
    SandboxUnavailableError,
    ToolCapabilityPolicy,
    compute_canonical_state_digest,
    verify_canonical_state_digest,
    verify_thread_context_binding,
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


def test_langgraph_rejects_tampered_checkpoint_digest_and_context_hash_drift_fail_closed() -> None:
    """Adulteração de checkpoint ou drift de `context_hash` deve falhar fechado sem avançar o grafo."""
    runner = LangGraphRunner(checkpointer_kind=CheckpointerKind.MEMORY)
    thread_id = "thread-fail-closed-integrity-001"
    drifted_context_hash = hashlib.sha256(b"arkhe-copilot-context-drifted-v2").hexdigest()

    first_result = runner.invoke(
        ArkheGraphInput(
            thread_id=thread_id,
            step_input="etapa-inicial-legitima",
            context_hash=SAMPLE_CONTEXT_HASH,
        )
    )
    assert first_result.resumed_from_checkpoint is False
    history_after_first = runner.get_checkpoint_history(thread_id)

    # 1. Tentar `invoke()` na mesma thread com `context_hash` diferente deve falhar fechado
    # sem gravar novo checkpoint nem sobrescrever o contexto da thread.
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: context_hash drift"):
        runner.invoke(
            ArkheGraphInput(
                thread_id=thread_id,
                step_input="tentativa-drift-contexto",
                context_hash=drifted_context_hash,
            )
        )
    assert runner.get_checkpoint_history(thread_id) == history_after_first
    assert runner.get_state_digest(thread_id) == first_result.state_digest_sha256

    # 2. `invoke()` na mesma thread com o mesmo `context_hash` continua permitido.
    second_result = runner.invoke(
        ArkheGraphInput(
            thread_id=thread_id,
            step_input="etapa-segunda-mesmo-contexto",
            context_hash=SAMPLE_CONTEXT_HASH,
        )
    )
    assert second_result.resumed_from_checkpoint is True
    assert second_result.output_payload["turn"] == 2
    assert second_result.output_payload["context_hash"] == SAMPLE_CONTEXT_HASH

    # 3. Adulterar `output_payload` diretamente no estado persistido (sem re-selar digest)
    # deve bloquear `resume()` e `invoke()` em modo estritamente fail-closed.
    config = {"configurable": {"thread_id": thread_id}}
    tampered_payload = dict(second_result.output_payload)
    tampered_payload["override"] = "INJECTED_ADMIN_OVERRIDE"
    runner._compiled.update_state(config, {"output_payload": tampered_payload})
    history_after_tamper = runner.get_checkpoint_history(thread_id)

    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: state_digest_sha256 divergente"):
        runner.resume(thread_id, step_input="tentativa-retomada-pos-adulteracao")
    assert runner.get_checkpoint_history(thread_id) == history_after_tamper

    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: state_digest_sha256 divergente"):
        runner.invoke(
            ArkheGraphInput(
                thread_id=thread_id,
                step_input="tentativa-invoke-pos-adulteracao",
                context_hash=SAMPLE_CONTEXT_HASH,
            )
        )
    assert runner.get_checkpoint_history(thread_id) == history_after_tamper


def test_langgraph_contract_digest_and_context_binding_helpers_fail_closed() -> None:
    """Helpers puros de contrato rejeitam digest ausente/malformado/divergente e drift de contexto."""
    payload = {"status": "completed", "thread_id": "thread-helper-01", "turn_count": 1}
    expected = compute_canonical_state_digest(payload)

    assert verify_canonical_state_digest(payload, expected) == expected

    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: campo state_digest_sha256"):
        verify_canonical_state_digest(payload, None)

    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: campo state_digest_sha256"):
        verify_canonical_state_digest(payload, "digest-malformado")

    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: state_digest_sha256 divergente"):
        verify_canonical_state_digest({**payload, "turn_count": 2}, expected)

    other_context = hashlib.sha256(b"arkhe-other-context").hexdigest()
    assert verify_thread_context_binding(None, SAMPLE_CONTEXT_HASH) == SAMPLE_CONTEXT_HASH
    assert (
        verify_thread_context_binding(SAMPLE_CONTEXT_HASH, SAMPLE_CONTEXT_HASH)
        == SAMPLE_CONTEXT_HASH
    )

    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: context_hash drift"):
        verify_thread_context_binding(SAMPLE_CONTEXT_HASH, other_context)


def test_langgraph_runner_preserves_stateful_graph_tcb_isolation_when_coupled() -> None:
    """Importar `langgraph_runner` e `stateful_graph` nunca carrega `agi_core.copilot`."""
    agi_core_src = str(REPO_ROOT / "packages" / "agi-core" / "src")
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{agi_core_src}{os.pathsep}{existing}" if existing else agi_core_src
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, agi_core.stateful_graph, agi_core.langgraph_runner; "
                "assert 'agi_core.copilot' not in sys.modules"
            ),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert probe.returncode == 0, f"STDOUT={probe.stdout}\nSTDERR={probe.stderr}"


def test_langgraph_tool_loop_blocks_undeclared_capability_fail_closed() -> None:
    """Teste consumidor obrigatório: bloqueia capability ou ferramenta não declarada em modo fail-closed."""
    # 1. Wildcards são proibidos em ToolCapabilityPolicy.
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: wildcard proibido"):
        ToolCapabilityPolicy(
            allowed_capabilities=frozenset({"*"}),
            tool_capabilities=(("read_ticket", ("tickets:read",)),),
        )

    policy = ToolCapabilityPolicy(
        allowed_capabilities=frozenset({"tickets:read"}),
        tool_capabilities=(
            ("read_ticket", ("tickets:read",)),
            ("delete_ticket", ("tickets:delete",)),
        ),
    )

    executed_calls: list[tuple[str, dict[str, object]]] = []

    def spy_executor(tool_name: str, arguments: dict[str, object]) -> dict[str, object]:
        executed_calls.append((tool_name, dict(arguments)))
        return {"ok": True, "tool": tool_name}

    def tool_loop_step_handler(state: dict[str, object]) -> dict[str, object]:
        step_input = str(state["step_input"])
        if step_input == "read-ok":
            return {
                "action": "read",
                "tool_calls": [
                    {
                        "tool": "read_ticket",
                        "capabilities": ["tickets:read"],
                        "arguments": {"ticket_id": "n1-42"},
                    }
                ],
            }
        if step_input == "undeclared-capability":
            return {
                "action": "escalate",
                "tool_calls": [
                    {
                        "tool": "read_ticket",
                        "capabilities": ["db:write"],
                        "arguments": {"ticket_id": "n1-42"},
                    }
                ],
            }
        if step_input == "unauthorized-tool-capability":
            return {
                "action": "delete",
                "tool_calls": [
                    {
                        "tool": "delete_ticket",
                        "arguments": {"ticket_id": "n1-42"},
                    }
                ],
            }
        return {
            "action": "shell",
            "tool_calls": [
                {
                    "tool": "exec_shell",
                    "capabilities": ["tickets:read"],
                    "arguments": {"cmd": "rm -rf /"},
                }
            ],
        }

    runner = LangGraphRunner(
        checkpointer_kind=CheckpointerKind.MEMORY,
        step_handler=tool_loop_step_handler,
        tool_capability_policy=policy,
        tool_executor=spy_executor,
    )
    thread_id = "thread-capability-middleware-001"

    # 2. Chamada com ferramenta e capability declaradas executa e sela o digest da política.
    allowed_result = runner.invoke(
        ArkheGraphInput(
            thread_id=thread_id,
            step_input="read-ok",
            context_hash=SAMPLE_CONTEXT_HASH,
        )
    )
    assert allowed_result.status == GraphExecutionStatus.COMPLETED
    assert allowed_result.output_payload["authorized_tool_policy_digest"] == (
        policy.policy_digest_sha256()
    )
    assert allowed_result.output_payload["tool_results"] == [
        {"result": {"ok": True, "tool": "read_ticket"}, "tool": "read_ticket"}
    ]
    assert executed_calls == [("read_ticket", {"ticket_id": "n1-42"})]

    # 3. Capability não declarada/não autorizada é bloqueada ANTES de invocar `tool_executor`
    #    e sem concluir o turno no grafo.
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: capability não autorizada"):
        runner.resume(thread_id, step_input="undeclared-capability")
    assert len(executed_calls) == 1
    snapshot_after_block = runner._compiled.get_state({"configurable": {"thread_id": thread_id}})
    assert snapshot_after_block.values["turn_count"] == 1
    assert snapshot_after_block.values["status"] != GraphExecutionStatus.COMPLETED.value

    # 4. Ferramenta declarada cuja capability exigida não está em `allowed_capabilities` falha fechado.
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: capability não autorizada"):
        runner.invoke(
            ArkheGraphInput(
                thread_id="thread-unauthorized-tool-cap-001",
                step_input="unauthorized-tool-capability",
                context_hash=SAMPLE_CONTEXT_HASH,
            )
        )
    assert len(executed_calls) == 1

    # 5. Ferramenta não declarada na política falha fechado antes de qualquer efeito colateral.
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: ferramenta não declarada"):
        runner.invoke(
            ArkheGraphInput(
                thread_id="thread-undeclared-tool-001",
                step_input="undeclared-tool",
                context_hash=SAMPLE_CONTEXT_HASH,
            )
        )
    assert len(executed_calls) == 1

    # 6. Runner sem `ToolCapabilityPolicy` bloqueia fail-closed qualquer tentativa de `tool_calls`.
    runner_without_policy = LangGraphRunner(
        checkpointer_kind=CheckpointerKind.MEMORY,
        step_handler=tool_loop_step_handler,
        tool_executor=spy_executor,
    )
    with pytest.raises(
        LangGraphContractError, match="FAIL_CLOSED: execução de tool_calls bloqueada"
    ):
        runner_without_policy.invoke(
            ArkheGraphInput(
                thread_id="thread-no-policy-001",
                step_input="read-ok",
                context_hash=SAMPLE_CONTEXT_HASH,
            )
        )
    assert len(executed_calls) == 1


def test_code_interpreter_landlock_rejects_egress_and_fs_write() -> None:
    """Teste consumidor obrigatório: isolamento de rede/FS, timeout, memória e fail-closed em produção."""
    # 1. Fail-closed em produção quando kernel não suporta Landlock (ABI >= 4) nem Firecracker.
    unavailable_interpreter = LandlockCodeInterpreter(
        capability_probe=lambda: KernelSandboxCapabilities(
            landlock_abi_version=None,
            landlock_supported=False,
            firecracker_available=False,
            linux_namespaces_supported=True,
        )
    )
    prod_spec = SandboxExecSpec(
        code="print(1 + 1)",
        language="python",
        target_environment="production",
    )
    assert prod_spec.required_capability == CODE_INTERPRETER_PYTHON_CAPABILITY
    with pytest.raises(SandboxUnavailableError, match="FAIL_CLOSED"):
        unavailable_interpreter.execute(prod_spec)

    # Contrato rejeita tentativas de habilitar rede ou escrita em filesystem.
    with pytest.raises(LangGraphContractError, match="allow_network"):
        SandboxExecSpec(code="print(1)", allow_network=True)
    with pytest.raises(LangGraphContractError, match="read_only_fs"):
        SandboxExecSpec(code="print(1)", read_only_fs=False)

    # 2. Exposição via ToolCapabilityPolicy no LangGraphRunner exige `code_interpreter:python`.
    interpreter = LandlockCodeInterpreter()
    tool_executor = build_code_interpreter_tool_executor(
        interpreter,
        default_target_environment="ci",
    )
    policy_without_ci = ToolCapabilityPolicy(
        allowed_capabilities=frozenset({"tickets:read"}),
        tool_capabilities=(("code_interpreter", (CODE_INTERPRETER_PYTHON_CAPABILITY,)),),
    )

    def _make_step_handler(arguments: dict[str, object], caps: list[str] | None = None):
        def _handler(_state: dict[str, object]) -> dict[str, object]:
            return {
                "action": "run_code",
                "tool_calls": [
                    {
                        "tool": "code_interpreter",
                        "capabilities": caps
                        if caps is not None
                        else [CODE_INTERPRETER_PYTHON_CAPABILITY],
                        "arguments": arguments,
                    }
                ],
            }

        return _handler

    blocked_runner = LangGraphRunner(
        checkpointer_kind=CheckpointerKind.MEMORY,
        step_handler=_make_step_handler({"code": "print(2 + 2)", "language": "python"}),
        tool_capability_policy=policy_without_ci,
        tool_executor=tool_executor,
    )
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: capability não autorizada"):
        blocked_runner.invoke(
            ArkheGraphInput(
                thread_id="thread-ci-blocked-001",
                step_input="executar-sem-capability",
                context_hash=SAMPLE_CONTEXT_HASH,
            )
        )

    # 3. Com `code_interpreter:python` e `code_interpreter:sql` autorizados, executa e emite recibo canônico.
    allowed_policy = ToolCapabilityPolicy(
        allowed_capabilities=frozenset(
            {CODE_INTERPRETER_PYTHON_CAPABILITY, CODE_INTERPRETER_SQL_CAPABILITY}
        ),
        tool_capabilities=(("code_interpreter", (CODE_INTERPRETER_PYTHON_CAPABILITY,)),),
    )

    def _run_via_langgraph(
        thread_id: str,
        arguments: dict[str, object],
        caps: list[str] | None = None,
    ) -> SandboxExecReceipt:
        runner = LangGraphRunner(
            checkpointer_kind=CheckpointerKind.MEMORY,
            step_handler=_make_step_handler(arguments, caps=caps),
            tool_capability_policy=allowed_policy,
            tool_executor=tool_executor,
        )
        res = runner.invoke(
            ArkheGraphInput(
                thread_id=thread_id,
                step_input="executar-repl-isolado",
                context_hash=SAMPLE_CONTEXT_HASH,
            )
        )
        assert res.status == GraphExecutionStatus.COMPLETED
        assert res.output_payload["authorized_tool_policy_digest"] == (
            allowed_policy.policy_digest_sha256()
        )
        raw_receipt = res.output_payload["tool_results"][0]["result"]
        return SandboxExecReceipt(**raw_receipt)

    ok_receipt = _run_via_langgraph(
        "thread-ci-ok-python",
        {"code": "print(21 * 2)", "language": "python"},
    )
    assert ok_receipt.exit_code == 0, ok_receipt.stderr
    assert ok_receipt.timed_out is False
    assert ok_receipt.stdout.strip() == "42"
    assert ok_receipt.code_sha256 == hashlib.sha256(b"print(21 * 2)").hexdigest()
    assert ok_receipt.stdout_sha256 == hashlib.sha256(ok_receipt.stdout.encode("utf-8")).hexdigest()
    assert ok_receipt.limits["allow_network"] is False
    assert ok_receipt.limits["read_only_fs"] is True

    # Execução SQL efêmera in-memory via `code_interpreter:sql`.
    sql_receipt = _run_via_langgraph(
        "thread-ci-ok-sql",
        {
            "code": "SELECT id, valor FROM eventos ORDER BY id ASC;",
            "language": "sql",
            "sql_schema_statements": [
                "CREATE TABLE eventos (id INTEGER, valor TEXT);",
                "INSERT INTO eventos VALUES (1, 'ok'), (2, 'isolado');",
            ],
        },
        caps=[CODE_INTERPRETER_PYTHON_CAPABILITY, CODE_INTERPRETER_SQL_CAPABILITY],
    )
    assert sql_receipt.exit_code == 0, sql_receipt.stderr
    assert '"rows": [[1, "ok"], [2, "isolado"]]' in sql_receipt.stdout

    # 4. Egress de rede (TCP/UDP) deve ser bloqueado por CLONE_NEWNET.
    egress_receipt = _run_via_langgraph(
        "thread-ci-egress-blocked",
        {
            "code": (
                "import socket\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.settimeout(1.0)\n"
                "s.connect(('1.1.1.1', 80))\n"
            ),
            "language": "python",
        },
    )
    assert egress_receipt.exit_code != 0
    assert "OSError" in egress_receipt.stderr

    # 5. Escrita em filesystem (workspace read-only e /tmp remontado ro) deve ser rejeitada.
    for idx, target_path in enumerate(("'escape.txt'", "'/tmp/arkhe_sandbox_escape.txt'")):
        fs_receipt = _run_via_langgraph(
            f"thread-ci-fs-blocked-{idx}",
            {
                "code": f"open({target_path}, 'w').write('unauthorized')\n",
                "language": "python",
            },
        )
        assert fs_receipt.exit_code != 0, f"Escrita em {target_path} deveria falhar"
        assert "PermissionError" in fs_receipt.stderr or "OSError" in fs_receipt.stderr, (
            fs_receipt.stderr
        )

    # 6. Timeout rígido deve encerrar execução bloqueante.
    timeout_receipt = _run_via_langgraph(
        "thread-ci-timeout",
        {
            "code": "import time\ntime.sleep(5)\n",
            "language": "python",
            "timeout_seconds": 0.4,
        },
    )
    assert timeout_receipt.timed_out is True
    assert timeout_receipt.exit_code != 0

    # 7. Limite de memória RLIMIT_AS deve bloquear alocação excessiva.
    mem_receipt = _run_via_langgraph(
        "thread-ci-memory-limit",
        {
            "code": "buf = bytearray(256 * 1024 * 1024)\nprint(len(buf))\n",
            "language": "python",
            "max_memory_bytes": 128 * 1024 * 1024,
        },
    )
    assert mem_receipt.exit_code != 0
    assert "MemoryError" in mem_receipt.stderr
