"""Testes negativos consumidores e de integração da guarda fail-closed anti-pickle e formatos portáteis.

Valida:
- Contrato `ArtifactGuardPort` e rejeição determinística de `.pkl`/`.pickle` (extensão,
  magic bytes de protocolos 0–5 e ZIP com pickle embutido, inclusive disfarçados com outra extensão).
- Integração fail-closed nos carregadores reais de `quadratic-agi` (`JsonlWalCheckpointStore`,
  `load_action_gate_abi`, `AiArtifactPin`, `AgiN1ABIRegistry`, `juno_skill_mcp` e
  `verify_formal_bundle`).
- Validação de formatos portáteis (`.jinja`/`.j2` anti-SSTI, `.prompt`/`.mdc`,
  `.mtok`/`merges.txt`/`vocab.json`, `.tflite`/`.keras`/`.mlmodel`, `.safetensors`, `.gguf`).
- Manifesto local de release com verificação SHA-256 e smoke tests de SDKs/CLI/MCP.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import io
import json
import pickle
import struct
import subprocess
import sys
import tarfile
import types
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
for _src in (
    REPO_ROOT / "packages" / "agi-core" / "src",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    REPO_ROOT / "packages" / "arkhe-juno-relayer" / "src",
    REPO_ROOT / "tools" / "agievm_verifier" / "src",
    REPO_ROOT / "scripts",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

import verify_formal_bundle  # noqa: E402
from agi_core.artifact_guard import (  # noqa: E402
    RELEASE_MANIFEST_ALLOWED_KEYS,
    RELEASE_MANIFEST_ENTRY_ALLOWED_KEYS,
    RELEASE_SMOKE_CHECK_ALLOWED_KEYS,
    ArtifactFormat,
    ArtifactGuardError,
    ArtifactGuardPort,
    ArtifactRejectionCode,
    FailClosedArtifactGuard,
    JinjaSstiPolicy,
    ReleaseManifestEntry,
    assert_not_pickle,
    build_local_release_manifest,
    validate_artifact_bytes,
    validate_artifact_file,
    validate_jinja_template,
    validate_prompt_artifact,
    verify_local_release_manifest,
)
from agi_core.code_interpreter import _CHILD_BOOTSTRAP_SCRIPT  # noqa: E402
from agi_core.copilot.propose import load_action_gate_abi  # noqa: E402
from agi_core.langgraph_contract import (  # noqa: E402
    LangGraphContractError,
    strict_json_loads,
)
from agi_core.release_manifest import _compute_manifest_digest  # noqa: E402
from agi_core.stateful_graph import JsonlWalCheckpointStore  # noqa: E402
from agi_n1_stages.abi_client import AgiN1ABIRegistry  # noqa: E402
from agi_n1_stages.model_registry import AiArtifactPin, AibomVerificationError  # noqa: E402


def _load_juno_skill_mcp_module() -> types.ModuleType:
    """Carrega `arkhe_juno_relayer.juno_skill_mcp` mesmo em ambiente pytest sem `httpx`/`cryptography`."""
    if (
        importlib.util.find_spec("httpx") is not None
        and importlib.util.find_spec("cryptography") is not None
    ):
        import arkhe_juno_relayer.juno_skill_mcp as mod

        return mod

    if "httpx" not in sys.modules:
        sys.modules["httpx"] = types.ModuleType("httpx")
    if "arkhe_juno_relayer" not in sys.modules:
        pkg = types.ModuleType("arkhe_juno_relayer")
        pkg.__path__ = [
            str(REPO_ROOT / "packages" / "arkhe-juno-relayer" / "src" / "arkhe_juno_relayer")
        ]
        sys.modules["arkhe_juno_relayer"] = pkg
    if "arkhe_juno_relayer.crypto" not in sys.modules:
        crypto_stub = types.ModuleType("arkhe_juno_relayer.crypto")
        from agi_core.receipt_kernel import keccak256, keccak256_hex

        crypto_stub.keccak256 = keccak256  # type: ignore[attr-defined]
        crypto_stub.keccak256_hex = keccak256_hex  # type: ignore[attr-defined]
        sys.modules["arkhe_juno_relayer.crypto"] = crypto_stub
    import arkhe_juno_relayer.juno_skill_mcp as mod

    return mod


def _make_zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_safetensors_bytes(header: dict[str, object], body: bytes = b"\x00\x01\x02\x03") -> bytes:
    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return struct.pack("<Q", len(header_bytes)) + header_bytes + body


def test_fail_closed_guard_implements_artifact_guard_port() -> None:
    guard = FailClosedArtifactGuard()
    assert isinstance(guard, ArtifactGuardPort)


@pytest.mark.parametrize("protocol", [0, 1, 2, 3, 4, 5])
@pytest.mark.parametrize(
    "disguised_name",
    [
        "checkpoint.jsonl",
        "model.safetensors",
        "vocab.json",
        "merges.txt",
        "tokenizer.mtok",
        "system.prompt",
        "template.jinja",
        "model.tflite",
        "model.mlmodel",
    ],
)
def test_disguised_pickle_protocols_0_to_5_rejected_fail_closed(
    protocol: int,
    disguised_name: str,
) -> None:
    """Payloads pickle (protocolos 0–5) disfarçados com outra extensão devem ser rejeitados."""
    payload = pickle.dumps({"weights": [1, 2, 3], "proto": protocol}, protocol=protocol)
    with pytest.raises(ArtifactGuardError) as exc_info:
        validate_artifact_bytes(payload, source_name=disguised_name)
    assert exc_info.value.code == ArtifactRejectionCode.PICKLE_MAGIC_BYTES_DETECTED


def test_pickle_protocol_0_global_rce_payload_rejected_even_without_stop() -> None:
    rce_payload = b"cos\nsystem\n(S'id'\ntR."
    with pytest.raises(ArtifactGuardError) as exc_info:
        assert_not_pickle(rce_payload, source_name="weights.json")
    assert exc_info.value.code == ArtifactRejectionCode.PICKLE_MAGIC_BYTES_DETECTED


@pytest.mark.parametrize(
    "bad_name",
    [
        "model.pkl",
        "weights.pickle",
        "archive.pkl.gz",
        "legacy.dill",
        "estimator.joblib",
        "https://huggingface.co/org/repo/resolve/deadbeef/model.pkl?download=1",
    ],
)
def test_forbidden_pickle_extensions_rejected_fail_closed(bad_name: str) -> None:
    with pytest.raises(ArtifactGuardError) as exc_info:
        assert_not_pickle(b'{"innocent": true}', source_name=bad_name)
    assert exc_info.value.code == ArtifactRejectionCode.PICKLE_EXTENSION_FORBIDDEN


def test_zip_wrapped_pytorch_or_keras_pickle_rejected_fail_closed() -> None:
    """Arquivo ZIP contendo `data.pkl` ou membro com magic bytes pickle é rejeitado fail-closed."""
    pytorch_zip = _make_zip_bytes(
        {
            "archive/data.pkl": pickle.dumps({"layer": 1}, protocol=4),
            "archive/version": b"3\n",
        }
    )
    with pytest.raises(ArtifactGuardError) as exc_info:
        validate_artifact_bytes(pytorch_zip, source_name="weights.safetensors")
    assert exc_info.value.code == ArtifactRejectionCode.PICKLE_EMBEDDED_IN_ARCHIVE

    disguised_keras = _make_zip_bytes(
        {
            "config.json": b'{"class_name": "Sequential"}',
            "metadata.bin": pickle.dumps({"evil": True}, protocol=5),
        }
    )
    with pytest.raises(ArtifactGuardError) as exc_info_keras:
        validate_artifact_bytes(disguised_keras, source_name="model.keras")
    assert exc_info_keras.value.code == ArtifactRejectionCode.PICKLE_EMBEDDED_IN_ARCHIVE


def test_consumer_loaders_reject_pickle_and_disguised_payloads_fail_closed(tmp_path: Path) -> None:
    """Teste negativo consumidor: TODOS os loaders de `quadratic-agi` rejeitam `.pkl`/`.pickle` (direto e disfarçado)."""
    pickle_proto4 = pickle.dumps({"evil": "payload"}, protocol=4)
    pickle_proto0 = b"cos\nsystem\n(S'echo pwned'\ntR."

    # 1. JsonlWalCheckpointStore (agi-core): rejeita extensão .pkl e payload pickle disfarçado de .jsonl
    with pytest.raises(ArtifactGuardError) as wal_ext_exc:
        JsonlWalCheckpointStore(wal_path=tmp_path / "checkpoint.pkl")
    assert wal_ext_exc.value.code == ArtifactRejectionCode.PICKLE_EXTENSION_FORBIDDEN

    disguised_wal = tmp_path / "checkpoint.jsonl"
    disguised_wal.write_bytes(pickle_proto4)
    with pytest.raises(ArtifactGuardError) as wal_magic_exc:
        JsonlWalCheckpointStore(wal_path=disguised_wal)
    assert wal_magic_exc.value.code == ArtifactRejectionCode.PICKLE_MAGIC_BYTES_DETECTED

    # 2. load_action_gate_abi (agi-core copilot): rejeita ABI com payload pickle disfarçado de .json
    abi_dir = tmp_path / "copilot_abi"
    abi_dir.mkdir()
    fake_abi = abi_dir / "AgiN1GateFacade.json"
    fake_manifest = abi_dir / "manifest.json"
    fake_abi.write_bytes(pickle_proto4)
    fake_manifest.write_text("{}", encoding="utf-8")
    with pytest.raises(ArtifactGuardError) as abi_exc:
        load_action_gate_abi(abi_path=fake_abi, manifest_path=fake_manifest)
    assert abi_exc.value.code == ArtifactRejectionCode.PICKLE_MAGIC_BYTES_DETECTED

    # 3. AiArtifactPin (agi-n1-stages model_registry): rejeita artifact_uri apontando para .pkl/.pickle
    pin = AiArtifactPin(
        model_id="arkhe-model-v1",
        hf_commit_sha="a" * 40,
        weights_sha256="b" * 64,
        policy_epoch=1,
        safety_plane_epoch=1,
        signature_ref="sigstore://bundle/1",
        artifact_kind="model",
        artifact_uri=f"https://huggingface.co/arkhe/m/resolve/{'a' * 40}/weights.pkl",
    )
    with pytest.raises(AibomVerificationError) as pin_exc:
        pin.to_canonical_dict()
    assert pin_exc.value.reason == "pickle_artifact_forbidden"

    # 4. AgiN1ABIRegistry (agi-n1-stages abi_client): rejeita manifest.json com payload pickle disfarçado
    stages_abi_dir = tmp_path / "stages_abi"
    stages_abi_dir.mkdir()
    (stages_abi_dir / "manifest.json").write_bytes(pickle_proto4)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        AgiN1ABIRegistry(abi_dir=stages_abi_dir)

    # 5. juno_skill_mcp (arkhe-juno-relayer): rejeita skill payload pickle (proto 4 e proto 0) e ABI .pkl
    juno_mcp = _load_juno_skill_mcp_module()
    with pytest.raises(juno_mcp.JunoSkillMcpError, match="FAIL_CLOSED"):
        juno_mcp.compute_skill_hash(pickle_proto4)
    with pytest.raises(juno_mcp.JunoSkillMcpError, match="FAIL_CLOSED"):
        juno_mcp.compute_skill_hash(pickle_proto0.decode("ascii"))
    pkl_abi = tmp_path / "AegisPolicyRegistry.pkl"
    pkl_abi.write_text("{}", encoding="utf-8")
    with pytest.raises(juno_mcp.AbiLoadError, match="FAIL_CLOSED"):
        juno_mcp.load_pinned_skill_registry_abi(pkl_abi)

    # 6. verify_formal_bundle (scripts): rejeita tarball formal contendo membro .pkl ou magic bytes pickle
    fake_repo = tmp_path / "formal_repo"
    (fake_repo / "formal" / "vendor").mkdir(parents=True)
    tar_path = fake_repo / "formal" / "vendor" / "bundle.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        info = tarfile.TarInfo(name="disguised.json")
        info.size = len(pickle_proto4)
        tf.addfile(info, io.BytesIO(pickle_proto4))
    tar_sha = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    lock_path = fake_repo / "formal" / "bundle.lock.json"
    lock_path.write_text(
        json.dumps(
            {
                "schema_version": verify_formal_bundle.LOCKFILE_SCHEMA_VERSION,
                "bundle_sha256": tar_sha,
                "cache_path": "formal/vendor/bundle.tar.gz",
                "files": {"disguised.json": {"sha256": hashlib.sha256(pickle_proto4).hexdigest()}},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        verify_formal_bundle.load_and_verify_bundle(lock_path)


@pytest.mark.parametrize(
    "ssti_payload",
    [
        "{{ ''.__class__.__mro__[1].__subclasses__() }}",
        "{{ cycler.__init__.__globals__.os.popen('id').read() }}",
        "{% import os %}{{ os.system('id') }}",
        "{{ request.application.__globals__.__builtins__.__import__('os') }}",
        "{{ ()|attr('__class__') }}",
        "{{ lipsum.__globals__['os'].popen('whoami').read() }}",
    ],
)
def test_jinja_templates_reject_ssti_fail_closed(ssti_payload: str) -> None:
    with pytest.raises(ArtifactGuardError) as exc_info:
        validate_jinja_template(ssti_payload, source_name="chat.jinja")
    assert exc_info.value.code == ArtifactRejectionCode.TEMPLATE_SSTI_DETECTED


def test_jinja_and_prompt_artifacts_reject_ssti_block_tags_hex_escapes_and_fullwidth_fail_closed() -> (
    None
):
    """Teste consumidor negativo: rejeita SSTI em blocos `{% ... %}`, escapes, fullwidth e prompts `.prompt`/`.mdc`."""
    policy = JinjaSstiPolicy()
    assert {"import", "from", "print", "include", "extends", "macro"} <= policy.forbidden_directives
    assert {
        "cycler",
        "joiner",
        "namespace",
        "lipsum",
        "request",
        "config",
        "self",
        "os",
        "subprocess",
        "builtins",
        "eval",
        "exec",
    } <= policy.forbidden_identifiers

    malicious_payloads = (
        # Blocos de diretiva `{% ... %}` proibidos e gadgets fora de `{{ ... }}`
        "{% set x = cycler %}{{ x }}",
        "{%- set x = lipsum -%}",
        "{% set g = lipsum %}{{ g }}",
        "{% if namespace %}ok{% endif %}",
        "{% set j = joiner(',') %}",
        "{% set app = request.application %}",
        "{% set cfg = config.items() %}",
        "{% set ref = self._TemplateReference__context %}",
        "{% print(config) %}",
        "{% include '/etc/passwd' %}",
        "{% extends 'base.jinja' %}",
        "{% macro pwn(x) %}{{ x }}{% endmacro %}",
        "{% if request['application'] %}ok{% endif %}",
        "{% set ref = self %}{{ ref }}",
        "{% from 'evil.j2' import helper %}",
        # Acesso via colchetes a gadgets/atributos sensíveis em `{{ ... }}` e `{% ... %}`
        "{{ request['application'] }}",
        '{% set r = request["environ"] %}',
        "{{ config['items'] }}",
        "{{ config['SECRET_KEY'] }}",
        "{% set k = config['ITEMS'] %}",
        "{{ user['__class__'] }}",
        # Ofuscação por escapes hexadecimais, Unicode e octais em literais
        r"{{ ''['\x5f\x5fclass\x5f\x5f'] }}",
        r"{{ ''['\u005f\u005fclass\u005f\u005f'] }}",
        r"{% set attr_name = '\u005f\u005fglobals\u005f\u005f' %}",
        r"{{ ''['\U0000005f\U0000005fclass\U0000005f\U0000005f'] }}",
        r"{{ ()['\U0000005f\U0000005finit\U0000005f\U0000005f'] }}",
        r"{{ ''['\137\137class\137\137'] }}",
        r"{{ '\0' }}",
        # Concatenação estática de dunders
        "{{ ''['__' ~ 'class' ~ '__'] }}",
        "{{ ''['__' + 'globals' + '__'] }}",
        # Confusáveis Unicode / fullwidth (NFKC)
        "{{ ''.\uff3f\uff3fclass\uff3f\uff3f }}",
        "\uff5b\uff5b ''.\uff3f\uff3f\uff43\uff4c\uff41\uff53\uff53\uff3f\uff3f \uff5d\uff5d",
        "\uff5b\uff5b cycler \uff5d\uff5d",
        "{{ \uff43\uff59\uff43\uff4c\uff45\uff52 }}",
        "\uff5b\uff05 set x = \uff43\uff59\uff43\uff4c\uff45\uff52 \uff05\uff5d",
        "\uff5b\uff5b \uff52\uff45\uff51\uff55\uff45\uff53\uff54\uff3b'application'\uff3d \uff5d\uff5d",
        "\uff5b\uff5b ''\uff3b'\\x5f\\x5fclass\\x5f\\x5f'\uff3d \uff5d\uff5d",
        "\uff5b\uff05 include 'secret.txt' \uff05\uff5d",
        # Delimitador não fechado / filtro proibido em bloco `{% ... %}`
        "{{ user_name",
        "{% filter attr %}x{% endfilter %}",
    )

    for payload in malicious_payloads:
        with pytest.raises(ArtifactGuardError, match="FAIL_CLOSED") as exc_jinja:
            validate_jinja_template(payload, source_name="attack.jinja")
        assert exc_jinja.value.code == ArtifactRejectionCode.TEMPLATE_SSTI_DETECTED, payload

        with pytest.raises(ArtifactGuardError, match="FAIL_CLOSED") as exc_bytes_j2:
            validate_artifact_bytes(payload.encode("utf-8"), source_name="attack.j2")
        assert exc_bytes_j2.value.code == ArtifactRejectionCode.TEMPLATE_SSTI_DETECTED, payload

        # `.prompt` direto e via `validate_artifact_bytes`
        with pytest.raises(ArtifactGuardError, match="FAIL_CLOSED") as exc_prompt:
            validate_prompt_artifact(payload.encode("utf-8"), source_name="attack.prompt")
        assert exc_prompt.value.code == ArtifactRejectionCode.TEMPLATE_SSTI_DETECTED, payload

        # `.mdc` com frontmatter YAML válido + corpo Jinja malicioso
        mdc_bytes = (
            f"---\ndescription: Regra de teste\nalwaysApply: false\n---\n{payload}\n".encode()
        )
        with pytest.raises(ArtifactGuardError, match="FAIL_CLOSED") as exc_mdc:
            validate_artifact_bytes(mdc_bytes, source_name="attack.mdc")
        assert exc_mdc.value.code == ArtifactRejectionCode.TEMPLATE_SSTI_DETECTED, payload

    # Casos legítimos devem continuar aceitos (sem falso positivo, incluindo caminhos Windows fora de Jinja)
    safe_template = (
        "Caminho Windows fora de Jinja: C:\\Users\\arkhe\\doc.txt\n"
        "{# comentario de template seguro #}\n"
        "{% if show_header %}Sistema: {{ system_role | upper }}\n{% endif %}"
        "{% for item in items %}- {{ item.name }}\n{% endfor %}"
    )
    assert validate_jinja_template(safe_template, source_name="safe.jinja") == safe_template

    safe_mdc = (
        f"---\ndescription: Prompt seguro\nalwaysApply: true\n---\n{safe_template}"
    ).encode()
    res_safe_mdc = validate_artifact_bytes(safe_mdc, source_name="safe.mdc")
    assert res_safe_mdc.detected_format == ArtifactFormat.PROMPT
    assert res_safe_mdc.safe is True
    assert validate_prompt_artifact(safe_mdc, source_name="safe.mdc").startswith("---")


def test_portable_formats_valid_and_invalid_cases(tmp_path: Path) -> None:
    # .jinja / .j2 válido
    res_j2 = validate_artifact_bytes(
        b"Sistema: {{ system_role }}\nUsuario: {{ user_input }}\n",
        source_name="assistant.j2",
    )
    assert res_j2.detected_format == ArtifactFormat.JINJA
    assert res_j2.safe is True

    # .prompt e .mdc válidos
    res_mdc = validate_artifact_bytes(
        b"---\ndescription: Regra de seguranca\nalwaysApply: true\n---\nSempre validar hashes.\n",
        source_name="security.mdc",
    )
    assert res_mdc.detected_format == ArtifactFormat.PROMPT

    with pytest.raises(ArtifactGuardError) as unclosed_fm:
        validate_artifact_bytes(b"---\ndescription: Sem fechamento\n", source_name="broken.prompt")
    assert unclosed_fm.value.code == ArtifactRejectionCode.INVALID_PROMPT_ARTIFACT

    # vocab.json, merges.txt, .mtok válidos e inválidos
    res_vocab = validate_artifact_bytes(
        b'{"<pad>": 0, "<bos>": 1, "arkhe": 2}',
        source_name="vocab.json",
    )
    assert res_vocab.detected_format == ArtifactFormat.TOKENIZER_VOCAB

    with pytest.raises(ArtifactGuardError) as bad_vocab:
        validate_artifact_bytes(b'{"tok": true}', source_name="vocab.json")
    assert bad_vocab.value.code == ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT

    res_merges = validate_artifact_bytes(
        b"#version: 0.2\na r\nk h\n",
        source_name="merges.txt",
    )
    assert res_merges.detected_format == ArtifactFormat.TOKENIZER_MERGES

    res_mtok = validate_artifact_bytes(b"MTOK\x00\x01\x02\x03", source_name="model.mtok")
    assert res_mtok.detected_format == ArtifactFormat.TOKENIZER_MTOK

    with pytest.raises(ArtifactGuardError) as bad_mtok:
        validate_artifact_bytes(b"\x00\x00\x00\x00", source_name="zero.mtok")
    assert bad_mtok.value.code == ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT

    # .tflite (FlatBuffer magic TFL3), .keras (ZIP com config.json), .mlmodel (Protobuf), .safetensors, .gguf
    tflite_bytes = b"\x1c\x00\x00\x00TFL3\x00\x00\x00\x00"
    res_tflite = validate_artifact_bytes(tflite_bytes, source_name="edge.tflite")
    assert res_tflite.detected_format == ArtifactFormat.TFLITE

    with pytest.raises(ArtifactGuardError) as bad_tflite:
        validate_artifact_bytes(b"\x00\x00\x00\x00NOPE\x00\x00", source_name="edge.tflite")
    assert bad_tflite.value.code == ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT

    keras_bytes = _make_zip_bytes(
        {
            "config.json": b'{"class_name": "Functional", "config": {}}',
            "metadata.json": b'{"keras_version": "3.0.0"}',
        }
    )
    res_keras = validate_artifact_bytes(keras_bytes, source_name="classifier.keras")
    assert res_keras.detected_format == ArtifactFormat.KERAS

    keras_no_cfg = _make_zip_bytes({"metadata.json": b"{}"})
    with pytest.raises(ArtifactGuardError) as bad_keras:
        validate_artifact_bytes(keras_no_cfg, source_name="broken.keras")
    assert bad_keras.value.code == ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT

    # CoreML .mlmodel (tag 0x08 = field 1 specificationVersion, varint 8)
    mlmodel_bytes = b"\x08\x08\x12\x04test"
    res_mlmodel = validate_artifact_bytes(mlmodel_bytes, source_name="vision.mlmodel")
    assert res_mlmodel.detected_format == ArtifactFormat.MLMODEL

    st_file = tmp_path / "weights.safetensors"
    st_bytes = _make_safetensors_bytes(
        {"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}
    )
    st_file.write_bytes(st_bytes)
    res_st = validate_artifact_file(st_file, expected_sha256=hashlib.sha256(st_bytes).hexdigest())
    assert res_st.detected_format == ArtifactFormat.SAFETENSORS

    res_gguf = validate_artifact_bytes(b"GGUF\x03\x00\x00\x00", source_name="local.gguf")
    assert res_gguf.detected_format == ArtifactFormat.GGUF


def test_local_release_manifest_sha256_and_sdk_cli_mcp_smoke_checks(tmp_path: Path) -> None:
    """Manifesto local de release valida SHA-256, smoke tests SDK/CLI/MCP e detecta adulteração."""
    manifest = build_local_release_manifest(REPO_ROOT, run_smoke_tests=True)
    assert len(manifest.entries) >= 10
    surfaces = {c.surface for c in manifest.smoke_checks}
    assert surfaces == {"sdk", "cli", "mcp"}
    assert all(c.passed for c in manifest.smoke_checks)

    manifest_file = tmp_path / "release-manifest.json"
    manifest_file.write_text(
        json.dumps(manifest.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    verified = verify_local_release_manifest(manifest_file, repo_root=REPO_ROOT)
    assert verified.manifest_sha256 == manifest.manifest_sha256

    # Adulteração de SHA-256 deve falhar fechado (CHECKSUM_MISMATCH)
    tampered = manifest.to_dict()
    tampered["entries"][0]["sha256"] = "0" * 64
    tampered_file = tmp_path / "tampered-manifest.json"
    tampered_file.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ArtifactGuardError) as exc_info:
        verify_local_release_manifest(tampered_file, repo_root=REPO_ROOT)
    assert exc_info.value.code == ArtifactRejectionCode.CHECKSUM_MISMATCH


def _find_permissive_json_calls(source: str, filename: str) -> list[str]:
    """Inspeciona a AST Python e retorna violações de `json.load(s)` ou `json.dump(s)` sem `allow_nan=False`."""
    tree = ast.parse(source, filename=filename)
    json_module_aliases: set[str] = set()
    direct_json_aliases: dict[str, str] = {}
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                direct_json_aliases[alias.asname or alias.name] = alias.name

    def _has_allow_nan_false(call_node: ast.Call) -> bool:
        return any(
            kw.arg == "allow_nan" and isinstance(kw.value, ast.Constant) and kw.value.value is False
            for kw in call_node.keywords
        )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target_name: str | None = None
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
        ):
            target_name = node.func.attr
        elif isinstance(node.func, ast.Name) and node.func.id in direct_json_aliases:
            target_name = direct_json_aliases[node.func.id]

        if target_name in {"load", "loads"}:
            violations.append(f"{filename}:{node.lineno} (chamada direta json.{target_name})")
        elif target_name in {"dump", "dumps"} and not _has_allow_nan_false(node):
            violations.append(
                f"{filename}:{node.lineno} (chamada json.{target_name} sem allow_nan=False)"
            )

    return violations


def _find_unhardened_json_loads_calls(source: str, filename: str) -> list[str]:
    """Inspeciona AST Python e exige `parse_constant`, `object_pairs_hook` e `parse_float` não-None em `json.load(s)`."""
    tree = ast.parse(source, filename=filename)
    json_module_aliases: set[str] = set()
    direct_json_aliases: dict[str, str] = {}
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                direct_json_aliases[alias.asname or alias.name] = alias.name

    required_kwargs = ("parse_constant", "object_pairs_hook", "parse_float")

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target_name: str | None = None
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
        ):
            target_name = node.func.attr
        elif isinstance(node.func, ast.Name) and node.func.id in direct_json_aliases:
            target_name = direct_json_aliases[node.func.id]

        if target_name not in {"load", "loads"}:
            continue

        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
        missing = [
            kw_name
            for kw_name in required_kwargs
            if kw_name not in kw_map
            or (isinstance(kw_map[kw_name], ast.Constant) and kw_map[kw_name].value is None)
        ]
        if missing:
            violations.append(
                f"{filename}:{node.lineno} (chamada json.{target_name} sem {', '.join(missing)})"
            )

    return violations


def test_artifact_guard_and_release_manifest_enforce_f01_strict_json_and_closed_schema(
    tmp_path: Path,
) -> None:
    """Contrato F0.1/F0.2: `artifact_guard` e `release_manifest` rejeitam JSON permissivo e esquemas abertos."""
    nfc_key = "caf\u00e9"
    nfd_key = "cafe\u0301"
    assert nfc_key != nfd_key

    # 1. ArtifactFormat.JSON: rejeita NaN, Infinity, -Infinity, overflow IEEE-754 (1e309/-1e309), surrogates isolados, chave duplicada e colisão NFC.
    for bad_json in (
        b'{"score": NaN}',
        b'{"score": Infinity}',
        b'{"score": -Infinity}',
        b'{"score": 1e309}',
        b'{"score": -1e309}',
        b'{"text": "\\uD800"}',
        b'{"text": "\\uDFFF"}',
        b'{"\\uD800": 1}',
        b'{"k": 1, "k": 2}',
        f'{{"{nfc_key}": 1, "{nfd_key}": 2}}'.encode(),
    ):
        with pytest.raises(ArtifactGuardError) as exc_json:
            validate_artifact_bytes(bad_json, source_name="metrics.json")
        assert exc_json.value.code == ArtifactRejectionCode.UNSUPPORTED_ARTIFACT_FORMAT

    # Caso positivo: floats finitos extremos e par substituto UTF-16 válido (\uD83D\uDE00 -> U+1F600) continuam aceitos em UTF-8 estrito.
    valid_surrogate_pair = validate_artifact_bytes(
        b'{"emoji": "\\uD83D\\uDE00", "score": 1e308}', source_name="config.json"
    )
    assert valid_surrogate_pair.detected_format == ArtifactFormat.JSON
    assert valid_surrogate_pair.safe is True
    validate_artifact_bytes(
        b'{"max_finite": 1e308, "min_finite": -1e308, "emoji": "\\uD83D\\uDE00"}',
        source_name="metrics.json",
    )
    assert strict_json_loads('{"ok": 1e308, "emoji": "\\uD83D\\uDE00"}') == {
        "ok": 1e308,
        "emoji": "\U0001f600",
    }
    for raw_bad_strict in (
        '{"overflow": 1e309}',
        '{"overflow": -1e309}',
        '{"lone_high": "\\uD800"}',
        '{"lone_low": "\\uDFFF"}',
        '{"\\uD800": "bad_key"}',
        '{"raw_surrogate": "\ud800"}',
    ):
        with pytest.raises(LangGraphContractError, match="FAIL_CLOSED"):
            strict_json_loads(raw_bad_strict)

    # 2. ArtifactFormat.JSONL: rejeita NaN, Infinity, -Infinity, overflow IEEE-754, surrogates isolados, chave duplicada e colisão NFC em qualquer linha.
    for bad_line in (
        '{"ok": 1}\n{"score": NaN}\n',
        '{"ok": 1}\n{"score": Infinity}\n',
        '{"ok": 1}\n{"score": -Infinity}\n',
        '{"ok": 1}\n{"score": 1e309}\n',
        '{"ok": 1}\n{"score": -1e309}\n',
        '{"ok": 1}\n{"text": "\\uD800"}\n',
        '{"ok": 1}\n{"dup": 1, "dup": 2}\n',
        f'{{"ok": 1}}\n{{"{nfc_key}": 1, "{nfd_key}": 2}}\n',
    ):
        with pytest.raises(ArtifactGuardError) as exc_jsonl:
            validate_artifact_bytes(bad_line.encode("utf-8"), source_name="records.jsonl")
        assert exc_jsonl.value.code == ArtifactRejectionCode.UNSUPPORTED_ARTIFACT_FORMAT

    # 3. ArtifactFormat.TOKENIZER_VOCAB (`vocab.json`): rejeita NaN, Infinity, -Infinity, overflow IEEE-754, surrogates isolados, chave duplicada e colisão NFC.
    for bad_vocab in (
        b'{"tok": NaN}',
        b'{"tok": Infinity}',
        b'{"tok": -Infinity}',
        b'{"tok": 1e309}',
        b'{"tok": -1e309}',
        b'{"\\uD800": 0}',
        b'{"tok": "\\uD800"}',
        b'{"tok": 0, "tok": 1}',
        f'{{"{nfc_key}": 0, "{nfd_key}": 1}}'.encode(),
    ):
        with pytest.raises(ArtifactGuardError) as exc_vocab:
            validate_artifact_bytes(bad_vocab, source_name="vocab.json")
        assert exc_vocab.value.code == ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT

    # 4. ArtifactFormat.KERAS (`config.json` dentro do ZIP): rejeita NaN, Infinity, -Infinity, overflow IEEE-754, surrogates isolados, chave duplicada e colisão NFC.
    for bad_keras_cfg in (
        b'{"class_name": "Sequential", "lr": NaN}',
        b'{"class_name": "Sequential", "lr": Infinity}',
        b'{"class_name": "Sequential", "lr": -Infinity}',
        b'{"class_name": "Sequential", "lr": 1e309}',
        b'{"class_name": "Sequential", "lr": -1e309}',
        b'{"class_name": "\\uD800"}',
        b'{"class_name": "Sequential", "note": "\\uD800"}',
        b'{"class_name": "A", "class_name": "B"}',
        f'{{"{nfc_key}": 1, "{nfd_key}": 2}}'.encode(),
    ):
        keras_zip = _make_zip_bytes({"config.json": bad_keras_cfg})
        with pytest.raises(ArtifactGuardError) as exc_keras:
            validate_artifact_bytes(keras_zip, source_name="model.keras")
        assert exc_keras.value.code == ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT

    # 5. ArtifactFormat.SAFETENSORS (cabeçalho JSON): rejeita NaN, Infinity, -Infinity, overflow IEEE-754, surrogates isolados, chave duplicada e colisão NFC.
    for raw_header in (
        b'{"w": {"dtype": "F32", "shape": [1], "scale": NaN}}',
        b'{"w": {"dtype": "F32", "shape": [1], "scale": Infinity}}',
        b'{"w": {"dtype": "F32", "shape": [1], "scale": -Infinity}}',
        b'{"w": {"dtype": "F32", "shape": [1], "scale": 1e309}}',
        b'{"w": {"dtype": "F32", "shape": [1], "scale": -1e309}}',
        b'{"w": {"dtype": "F32", "shape": [1], "meta": "\\uD800"}}',
        b'{"w": {"dtype": "F32", "shape": [1], "note": "\\uD800"}}',
        b'{"\\uD800": {"dtype": "F32", "shape": [1]}}',
        b'{"w": {"dtype": "F32"}, "w": {"dtype": "F16"}}',
        f'{{"{nfc_key}": {{"dtype": "F32"}}, "{nfd_key}": {{"dtype": "F16"}}}}'.encode(),
    ):
        st_payload = struct.pack("<Q", len(raw_header)) + raw_header + b"\x00\x01\x02\x03"
        with pytest.raises(ArtifactGuardError) as exc_st:
            validate_artifact_bytes(st_payload, source_name="model.safetensors")
        assert exc_st.value.code == ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT

    # 6. Allowlists fechadas (F0.2) e equivalência NFC/NFD no digest do manifesto de release.
    assert RELEASE_MANIFEST_ALLOWED_KEYS == frozenset(
        {"schema_version", "entries", "smoke_checks", "manifest_sha256"}
    )
    assert RELEASE_MANIFEST_ENTRY_ALLOWED_KEYS == frozenset(
        {"path", "sha256", "size_bytes", "kind"}
    )
    assert RELEASE_SMOKE_CHECK_ALLOWED_KEYS == frozenset({"name", "surface", "passed", "detail"})

    digest_nfc = _compute_manifest_digest(
        [
            ReleaseManifestEntry(
                path=f"docs/{nfc_key}.md", sha256="a" * 64, size_bytes=10, kind="spec"
            )
        ]
    )
    digest_nfd = _compute_manifest_digest(
        [
            ReleaseManifestEntry(
                path=f"docs/{nfd_key}.md", sha256="a" * 64, size_bytes=10, kind="spec"
            )
        ]
    )
    assert digest_nfc == digest_nfd

    # 7. `verify_local_release_manifest`: rejeita JSON não-finito, overflow 1e309, surrogate \uD800, chaves duplicadas, colisão NFC e esquemas abertos.
    manifest = build_local_release_manifest(REPO_ROOT, run_smoke_tests=False)
    base_dict = manifest.to_dict()
    base_json = json.dumps(base_dict, ensure_ascii=False, allow_nan=False)

    # 7a. JSON permissivo (NaN, Infinity, overflow IEEE-754, surrogate isolado, chaves duplicadas, colisão NFC, raiz não-objeto)
    for idx, bad_manifest_text in enumerate(
        (
            base_json.replace('"size_bytes":', '"size_bytes": NaN, "ignored":', 1),
            base_json.replace('"size_bytes":', '"size_bytes": Infinity, "ignored":', 1),
            base_json.replace('"size_bytes":', '"size_bytes": 1e309, "ignored":', 1),
            base_json.replace('"size_bytes":', '"size_bytes": -1e309, "ignored":', 1),
            base_json.replace('"spec"', '"\\uD800"', 1),
            base_json.replace('"kind":', '"kind": "\\uD800", "ignored":', 1),
            base_json.replace(
                '"manifest_sha256":',
                f'"manifest_sha256": "{manifest.manifest_sha256}", "manifest_sha256":',
                1,
            ),
            f'{{"{nfc_key}": 1, "{nfd_key}": 2}}',
            "[]",
        )
    ):
        bad_file = tmp_path / f"bad_json_manifest_{idx}.json"
        bad_file.write_text(bad_manifest_text, encoding="utf-8")
        with pytest.raises(ArtifactGuardError) as exc_mf:
            verify_local_release_manifest(bad_file, repo_root=REPO_ROOT)
        assert exc_mf.value.code == ArtifactRejectionCode.CHECKSUM_MISMATCH

    # 7b. Esquema fechado F0.2 em topo, entries e smoke_checks
    entry0 = dict(base_dict["entries"][0])
    invalid_manifest_payloads: list[dict[str, object]] = [
        {**base_dict, "unexpected_top_key": "bypass"},
        {
            **base_dict,
            "entries": [{**entry0, "unexpected_entry_key": 1}, *base_dict["entries"][1:]],
        },
        {
            **base_dict,
            "entries": [
                {k: v for k, v in entry0.items() if k != "size_bytes"},
                *base_dict["entries"][1:],
            ],
        },
        {**base_dict, "entries": [{**entry0, "size_bytes": True}, *base_dict["entries"][1:]]},
        {
            **base_dict,
            "entries": [
                {**entry0, "size_bytes": entry0["size_bytes"] + 1},
                *base_dict["entries"][1:],
            ],
        },
        {**base_dict, "entries": [{**entry0, "path": 123}, *base_dict["entries"][1:]]},
        {**base_dict, "entries": [{**entry0, "kind": 456}, *base_dict["entries"][1:]]},
        {**base_dict, "entries": [entry0, entry0]},
        {
            **base_dict,
            "smoke_checks": [
                {"name": "sdk", "surface": "sdk", "passed": True, "detail": "ok", "rogue": 1}
            ],
        },
        {
            **base_dict,
            "smoke_checks": [{"name": "sdk", "surface": "sdk", "passed": "yes", "detail": "ok"}],
        },
        {**base_dict, "manifest_sha256": 12345},
    ]
    for idx, bad_payload in enumerate(invalid_manifest_payloads):
        bad_file = tmp_path / f"bad_schema_manifest_{idx}.json"
        bad_file.write_text(
            json.dumps(bad_payload, ensure_ascii=False, allow_nan=False),
            encoding="utf-8",
        )
        with pytest.raises(ArtifactGuardError) as exc_schema:
            verify_local_release_manifest(bad_file, repo_root=REPO_ROOT)
        assert exc_schema.value.code == ArtifactRejectionCode.CHECKSUM_MISMATCH


def test_artifact_guard_and_release_manifest_ast_forbid_permissive_json() -> None:
    """Guarda AST (F0.1): proíbe `json.load(s)` e `json.dump(s)` sem `allow_nan=False` em `artifact_guard.py` e `release_manifest.py`."""
    # Anti-vacuidade: verifica que o detector flagra chamadas permissivas (incluindo aliases) e aceita formas estritas.
    assert _find_permissive_json_calls("import json\njson.loads(raw)\n", "<syn>") == [
        "<syn>:2 (chamada direta json.loads)",
    ]
    assert _find_permissive_json_calls("import json as j\nj.dumps(obj)\n", "<syn>") == [
        "<syn>:2 (chamada json.dumps sem allow_nan=False)",
    ]
    assert _find_permissive_json_calls(
        "import json\njson.dumps(obj, allow_nan=True)\n", "<syn>"
    ) == [
        "<syn>:2 (chamada json.dumps sem allow_nan=False)",
    ]
    assert _find_permissive_json_calls(
        "from json import loads as jl, dumps as jd\njl(raw)\njd(obj)\n", "<syn>"
    ) == [
        "<syn>:2 (chamada direta json.loads)",
        "<syn>:3 (chamada json.dumps sem allow_nan=False)",
    ]
    assert (
        _find_permissive_json_calls(
            "import json\njson.dumps(obj, indent=2, ensure_ascii=False, allow_nan=False)\n",
            "<syn>",
        )
        == []
    )
    assert (
        _find_permissive_json_calls(
            "from agi_core.langgraph_contract import canonical_json_dumps, strict_json_loads\n"
            "x = strict_json_loads(raw)\n"
            "y = canonical_json_dumps(x)\n",
            "<syn>",
        )
        == []
    )

    target_modules = (
        REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "artifact_guard.py",
        REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "release_manifest.py",
    )
    all_violations: list[str] = []
    for path in target_modules:
        assert path.is_file(), f"Módulo esperado ausente: {path}"
        source = path.read_text(encoding="utf-8")
        rel_name = str(path.relative_to(REPO_ROOT))
        all_violations.extend(_find_permissive_json_calls(source, rel_name))

    assert all_violations == [], (
        "Chamadas diretas a `json.load(s)` ou `json.dump(s)` sem `allow_nan=False` proibidas em "
        f"`artifact_guard.py` / `release_manifest.py`: {all_violations}"
    )

    # Anti-vacuidade da guarda AST de endurecimento (`parse_float` + `parse_constant` + `object_pairs_hook`).
    assert _find_unhardened_json_loads_calls(
        "import json\njson.loads(raw, parse_constant=fn, object_pairs_hook=hook)\n",
        "<syn>",
    ) == ["<syn>:2 (chamada json.loads sem parse_float)"]
    assert _find_unhardened_json_loads_calls(
        "import json\njson.loads(raw, parse_constant=fn, object_pairs_hook=hook, parse_float=None)\n",
        "<syn>",
    ) == ["<syn>:2 (chamada json.loads sem parse_float)"]
    assert (
        _find_unhardened_json_loads_calls(
            "import json\njson.loads(raw, parse_constant=fn, object_pairs_hook=hook, parse_float=pf)\n",
            "<syn>",
        )
        == []
    )

    langgraph_contract_path = (
        REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "langgraph_contract.py"
    )
    assert langgraph_contract_path.is_file(), f"Módulo esperado ausente: {langgraph_contract_path}"
    unhardened_violations = _find_unhardened_json_loads_calls(
        langgraph_contract_path.read_text(encoding="utf-8"),
        str(langgraph_contract_path.relative_to(REPO_ROOT)),
    )
    unhardened_violations.extend(
        _find_unhardened_json_loads_calls(
            _CHILD_BOOTSTRAP_SCRIPT,
            "packages/agi-core/src/agi_core/code_interpreter.py::_CHILD_BOOTSTRAP_SCRIPT",
        )
    )
    assert unhardened_violations == [], (
        "Chamadas `json.loads` canônicas devem exigir `parse_constant`, `object_pairs_hook` e "
        f"`parse_float`: {unhardened_violations}"
    )


def test_code_interpreter_bootstrap_rejects_ieee754_overflow_and_lone_surrogates() -> None:
    """Teste negativo consumidor F0.1: `_CHILD_BOOTSTRAP_SCRIPT` rejeita overflow IEEE-754 e surrogates isolados."""
    cases: tuple[tuple[str, str], ...] = (
        (
            "float_overflow_pos",
            (
                '{"apply_landlock":false,"code":"print(1)","language":"python",'
                '"max_cpu_seconds":1e309,"max_memory_bytes":67108864,'
                '"sql_schema_statements":[],"workspace_dir":"/tmp"}'
            ),
        ),
        (
            "float_overflow_neg",
            (
                '{"apply_landlock":false,"code":"print(1)","language":"python",'
                '"max_cpu_seconds":-1e309,"max_memory_bytes":67108864,'
                '"sql_schema_statements":[],"workspace_dir":"/tmp"}'
            ),
        ),
        (
            "lone_surrogate_value",
            (
                '{"apply_landlock":false,"code":"\\uD800","language":"python",'
                '"max_cpu_seconds":1,"max_memory_bytes":67108864,'
                '"sql_schema_statements":[],"workspace_dir":"/tmp"}'
            ),
        ),
        (
            "lone_surrogate_key",
            (
                '{"apply_landlock":false,"\\uDFFF":1,"code":"print(1)","language":"python",'
                '"max_cpu_seconds":1,"max_memory_bytes":67108864,'
                '"sql_schema_statements":[],"workspace_dir":"/tmp"}'
            ),
        ),
    )

    for label, raw_stdin in cases:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", _CHILD_BOOTSTRAP_SCRIPT],
            input=raw_stdin,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        assert proc.returncode != 0, f"caso {label!r} deveria falhar fechado, mas retornou 0"
        assert "FAIL_CLOSED" in proc.stderr, (
            f"caso {label!r} sem marcador FAIL_CLOSED em stderr: {proc.stderr!r}"
        )
