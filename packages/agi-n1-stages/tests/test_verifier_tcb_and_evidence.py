"""Testes de isolamento de TCB e barreira evidencial Telemetria vs Prova em `agi_n1_stages.verifier`."""

from __future__ import annotations

import ast
import hashlib
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
for _src in (
    REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    REPO_ROOT / "packages" / "agi-core" / "src",
    REPO_ROOT / "tools" / "agievm_verifier" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_core.receipt_kernel import (  # noqa: E402
    APPROVED_CODE,
    SCHEME_ECDSA_SECP256K1,
    ZERO_BYTES32,
    keccak256_hex,
    private_key_to_address,
    rederive_receipt_hash,
    sign_digest_secp256k1,
)
from agi_n1_stages import verifier as n1_verifier  # noqa: E402
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    ALLOWED_AGI_CORE_MODULES,
    ERR_TCB_ISOLATION_VIOLATION,
    ERR_TELEMETRY_AS_PROOF_REJECTED,
    ERR_UNATTESTED_CONFIRMADO_REJECTED,
    FORBIDDEN_PRODUCER_MODULE_PREFIXES,
    assert_tcb_isolated,
)

_VERIFIER_TCB_FILES: tuple[Path, ...] = (
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "verifier.py",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "abi_client.py",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "compliance.py",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "safety.py",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "telemetry.py",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "governance" / "schema.py",
    REPO_ROOT / "tools" / "agievm_verifier" / "src" / "agievm_verifier" / "agi_n1_receipt_canon.py",
    REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "receipt_kernel.py",
)

_AGI_N1_STAGES_SRC_DIR: Path = REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages"

_TEST_OPERATOR_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"


def _collect_ast_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
    return imports


def _is_forbidden_import(mod: str) -> bool:
    if any(
        mod == prefix or mod.startswith(f"{prefix}.")
        for prefix in FORBIDDEN_PRODUCER_MODULE_PREFIXES
    ):
        return True
    if mod == "agi_core" or mod.startswith("agi_core."):
        return mod not in ALLOWED_AGI_CORE_MODULES
    return False


def test_ast_tcb_import_graph_forbids_producer_runtime_in_verifier_and_deps() -> None:
    """Garante por AST que `verifier.py` e seu grafo transitivo nunca importam o runtime produtor."""
    for file_path in _VERIFIER_TCB_FILES:
        assert file_path.is_file(), f"Arquivo do TCB ausente: {file_path}"
        imported = _collect_ast_imports(file_path)
        violations = sorted(mod for mod in imported if _is_forbidden_import(mod))
        assert violations == [], (
            f"Violação de isolamento TCB em {file_path.relative_to(REPO_ROOT)}: {violations}"
        )


@pytest.mark.parametrize(
    "forbidden_module",
    [
        "arkhe_runtime",
        "arkhe_runtime.api",
        "arkhe",
        "arkhe.kernel",
        "agi_n1_copilot",
        "agi_core.copilot",
        "agi_core.orchestrator",
    ],
)
def test_verifier_sys_modules_guard_rejects_producer_runtime(
    monkeypatch: pytest.MonkeyPatch,
    forbidden_module: str,
) -> None:
    """Garante falha fechada se qualquer módulo do runtime produtor estiver em `sys.modules`."""
    monkeypatch.setitem(sys.modules, forbidden_module, ModuleType(forbidden_module))
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        n1_verifier.assert_copilot_not_loaded()
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        n1_verifier.verify_stage2_bundle({"records": []})


def _make_signed_stage0_receipt() -> dict[str, Any]:
    signer_addr = private_key_to_address(_TEST_OPERATOR_PK)
    signing_digest = keccak256_hex(b"tcb-test-signing-digest")
    model_id = keccak256_hex(b"model:arkhe-agi-n1:1.0.0")
    receipt: dict[str, Any] = {
        "chain_id": 31337,
        "gate_address": "0x5fbdb2315678afecb367f032d93f642f64180aa3",
        "proposal_hash": keccak256_hex(b"proposal:tcb-test"),
        "model_id": model_id,
        "model_name": "arkhe-agi-n1",
        "model_version": "1.0.0",
        "policy_id": keccak256_hex(b"agi-n1-stage0-policy-v1"),
        "policy_version": "2026.01-stage0",
        "context_hash": keccak256_hex(b"context:tcb-test"),
        "evidence_coverage": 9000,
        "evidence_refs_count": 1,
        "risk_score": 2500,
        "signature_valid": True,
        "signing_digest": signing_digest,
        "signer": signer_addr,
        "signature_scheme": SCHEME_ECDSA_SECP256K1,
        "signature": sign_digest_secp256k1(_TEST_OPERATOR_PK, signing_digest),
        "safety_plane_decision": {
            "approved": True,
            "reason_code": APPROVED_CODE,
            "veto_hash": ZERO_BYTES32,
        },
        "decision_code": "APPROVED",
        "consent_scope": keccak256_hex(b"consent-n1-atendimento-v1"),
        "pii_commitment": keccak256_hex(b"pii-sanitized:tcb-test"),
        "regulatory_trail_hash": keccak256_hex(b"trail:tcb-test"),
        "pinned_model_id": model_id,
    }
    receipt["receipt_hash"] = rederive_receipt_hash(receipt)
    return receipt


def test_verifier_rejects_observational_telemetry_as_stage0_receipt_and_confirmado() -> None:
    """Rejeita telemetria observacional e `CONFIRMADO` sem assinatura criptográfica no Estágio 0."""
    valid_receipt = _make_signed_stage0_receipt()
    assert n1_verifier._derive_stage0_decision(valid_receipt) == "APPROVED"

    # 1. Payload marcado como telemetria observacional é rejeitado mesmo com assinatura sintática.
    telemetry_receipt = dict(valid_receipt)
    telemetry_receipt["evidence_kind"] = "observational_telemetry"
    assert n1_verifier._derive_stage0_decision(telemetry_receipt) == "REJECTED_INVALID_SIGNATURE"

    telemetry_only_receipt = dict(valid_receipt)
    telemetry_only_receipt["telemetry_only"] = True
    assert (
        n1_verifier._derive_stage0_decision(telemetry_only_receipt) == "REJECTED_INVALID_SIGNATURE"
    )

    # 2. Payload de telemetria sem assinatura tentando se passar por CONFIRMADO falha fechado.
    unsigned_confirmado: dict[str, Any] = {
        "epistemic_label": "CONFIRMADO",
        "signature_valid": True,
        "model_version": "1.0.0",
        "safety_plane_decision": {"approved": True},
        "risk_score": 1000,
        "evidence_coverage": 9500,
        "decision_code": "APPROVED",
    }
    assert n1_verifier._derive_stage0_decision(unsigned_confirmado) == "REJECTED_INVALID_SIGNATURE"

    report = n1_verifier.verify_all_stages({"stage0_receipts": [unsigned_confirmado]})
    assert report.passed is False
    assert report.stage0_ok is False
    assert any(ERR_UNATTESTED_CONFIRMADO_REJECTED in err for err in report.errors)


def test_verifier_rejects_unattested_confirmado_in_stage2_telemetry_bundle() -> None:
    """Rejeita bundle de telemetria Estágio 2 reivindicando `CONFIRMADO` sem prova atestada."""
    unattested_stage2_bundle = {
        "epistemic_label": "CONFIRMADO",
        "records": [
            {
                "mode": "ASSISTED_FAST_TRACK",
                "escalated": False,
                "can_execute_final_action": False,
                "baseline_aht_seconds": 300.0,
                "assisted_aht_seconds": 150.0,
            }
        ],
        "calibration_episodes": [],
        "baseline_episodes": [],
    }
    errors = n1_verifier.verify_stage2_bundle(unattested_stage2_bundle)
    assert any(ERR_UNATTESTED_CONFIRMADO_REJECTED in err for err in errors)

    telemetry_only_episode = {
        "seed": 1,
        "predicted_confidence": 0.9,
        "observed_correct": True,
        "receipt_hash": "a" * 64,
        "evidence_kind": "telemetry",
    }
    verdict = n1_verifier.verify_stage2_calibration_report(
        [telemetry_only_episode],
        [
            {
                "seed": 1,
                "predicted_confidence": 0.8,
                "observed_correct": False,
                "receipt_hash": "b" * 64,
            }
        ],
    )
    assert verdict.passed is False
    assert any(ERR_TELEMETRY_AS_PROOF_REJECTED in err for err in verdict.errors)


def test_joint_package_test_collection_does_not_leak_runtime_client_to_verifier() -> None:
    """Garante que a coleta conjunta de `packages/agi-n1-stages/tests` não vaze `agi_core.runtime_client`."""
    assert_tcb_isolated(allow_receipt_kernel=True)

    tests_dir = REPO_ROOT / "packages" / "agi-n1-stages" / "tests"
    src_paths = [
        str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
        str(REPO_ROOT / "packages" / "agi-core" / "src"),
        str(REPO_ROOT / "tools" / "agievm_verifier" / "src"),
    ]
    probe_script = f"""
import sys
import pytest

for path in {src_paths!r}:
    if path not in sys.path:
        sys.path.insert(0, path)

from agievm_verifier.agi_n1_receipt_canon import find_forbidden_producer_modules

exit_code = pytest.main(["--collect-only", "-q", "-p", "no:cacheprovider", {str(tests_dir)!r}])
leaked = list(find_forbidden_producer_modules(sys.modules, allow_receipt_kernel=True))
assert exit_code == 0, (
    f"Coleta conjunta de packages/agi-n1-stages/tests falhou com código {{exit_code}}; "
    f"módulos vazados={{leaked}}"
)
assert leaked == [], (
    f"Coleta conjunta vazou módulos proibidos do runtime produtor em sys.modules: {{leaked}}"
)
"""
    env = dict(os.environ)
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join(
        [*src_paths, *([existing_pythonpath] if existing_pythonpath else [])]
    )
    completed = subprocess.run(
        [sys.executable, "-c", probe_script],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert completed.returncode == 0, (
        "Contrato de isolamento na coleta conjunta de packages/agi-n1-stages/tests falhou:\n"
        f"STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    )


def _find_non_strict_json_calls(source: str, filename: str) -> list[str]:
    """Inspeciona AST Python e retorna violações F0.1 em chamadas `json.{load,loads,dump,dumps}`.

    Regras fail-closed (AACA/F0.1):
    - `json.loads` / `json.load`: exigem `parse_constant` e `object_pairs_hook` não-nulos;
    - `json.dumps` / `json.dump`: exigem `allow_nan=False` explícito.
    """
    tree = ast.parse(source, filename=filename)
    json_module_aliases: set[str] = set()
    direct_load_aliases: set[str] = set()
    direct_dump_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                local_name = alias.asname or alias.name
                if alias.name in {"load", "loads"}:
                    direct_load_aliases.add(local_name)
                elif alias.name in {"dump", "dumps"}:
                    direct_dump_aliases.add(local_name)

    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        call_kind: str | None = None
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
        ):
            if node.func.attr in {"load", "loads"}:
                call_kind = f"json.{node.func.attr}"
            elif node.func.attr in {"dump", "dumps"}:
                call_kind = f"json.{node.func.attr}"
        elif isinstance(node.func, ast.Name):
            if node.func.id in direct_load_aliases:
                call_kind = f"json.load*({node.func.id})"
            elif node.func.id in direct_dump_aliases:
                call_kind = f"json.dump*({node.func.id})"

        if call_kind is None:
            continue

        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
        if "load" in call_kind:
            has_parse_constant = "parse_constant" in kw_map and not (
                isinstance(kw_map["parse_constant"], ast.Constant)
                and kw_map["parse_constant"].value is None
            )
            has_pairs_hook = "object_pairs_hook" in kw_map and not (
                isinstance(kw_map["object_pairs_hook"], ast.Constant)
                and kw_map["object_pairs_hook"].value is None
            )
            if not (has_parse_constant and has_pairs_hook):
                violations.append(
                    f"{filename}:{node.lineno} ({call_kind} sem parse_constant + object_pairs_hook)"
                )
        else:
            allow_nan_node = kw_map.get("allow_nan")
            has_allow_nan_false = (
                isinstance(allow_nan_node, ast.Constant) and allow_nan_node.value is False
            )
            if not has_allow_nan_false:
                violations.append(f"{filename}:{node.lineno} ({call_kind} sem allow_nan=False)")

    return violations


def test_agi_n1_stages_ast_enforces_strict_json_and_allow_nan_false() -> None:
    """Guarda AST (AACA/F0.1): proíbe `json.load(s)` sem F0.1 e `json.dump(s)` sem `allow_nan=False`."""
    # Anti-vacuidade: o detector deve flagrar todas as variantes inseguras e aceitar apenas as estritas.
    assert _find_non_strict_json_calls("import json\njson.loads(raw)\n", "<syn>") == [
        "<syn>:2 (json.loads sem parse_constant + object_pairs_hook)"
    ]
    assert _find_non_strict_json_calls("import json\njson.load(fp)\n", "<syn>") == [
        "<syn>:2 (json.load sem parse_constant + object_pairs_hook)"
    ]
    assert _find_non_strict_json_calls(
        "import json\njson.loads(raw, parse_constant=fn)\n", "<syn>"
    ) == ["<syn>:2 (json.loads sem parse_constant + object_pairs_hook)"]
    assert _find_non_strict_json_calls(
        "import json\njson.loads(raw, object_pairs_hook=hook)\n", "<syn>"
    ) == ["<syn>:2 (json.loads sem parse_constant + object_pairs_hook)"]
    assert _find_non_strict_json_calls(
        "import json\njson.loads(raw, parse_constant=None, object_pairs_hook=hook)\n", "<syn>"
    ) == ["<syn>:2 (json.loads sem parse_constant + object_pairs_hook)"]
    assert _find_non_strict_json_calls("import json\njson.dumps(obj)\n", "<syn>") == [
        "<syn>:2 (json.dumps sem allow_nan=False)"
    ]
    assert _find_non_strict_json_calls(
        "import json\njson.dumps(obj, allow_nan=True)\n", "<syn>"
    ) == ["<syn>:2 (json.dumps sem allow_nan=False)"]
    assert _find_non_strict_json_calls("import json\njson.dump(obj, fp)\n", "<syn>") == [
        "<syn>:2 (json.dump sem allow_nan=False)"
    ]
    assert (
        len(
            _find_non_strict_json_calls(
                "from json import loads as jl, dumps as jd\njl(raw)\njd(obj)\n", "<syn>"
            )
        )
        == 2
    )
    assert (
        _find_non_strict_json_calls(
            "import json\n"
            "json.loads(raw, parse_constant=fn, object_pairs_hook=hook)\n"
            "json.dumps(obj, allow_nan=False)\n",
            "<syn>",
        )
        == []
    )

    py_files = sorted(_AGI_N1_STAGES_SRC_DIR.rglob("*.py"))
    rel_paths = {str(p.relative_to(_AGI_N1_STAGES_SRC_DIR)) for p in py_files}
    expected_covered = {
        "abi_client.py",
        "compliance.py",
        "safety.py",
        "orchestrator/core.py",
        "verifier.py",
        "governance/retention.py",
        "governance/schema.py",
        "telemetry.py",
    }
    assert expected_covered <= rel_paths, (
        f"Módulos esperados ausentes na auditoria AST F0.1: {sorted(expected_covered - rel_paths)}"
    )

    violations: list[str] = []
    for path in py_files:
        rel = str(path.relative_to(REPO_ROOT))
        violations.extend(_find_non_strict_json_calls(path.read_text(encoding="utf-8"), rel))

    assert violations == [], (
        "Chamadas JSON não estritas detectadas em `packages/agi-n1-stages/src/agi_n1_stages/` "
        "(migre para `agi_n1_stages.governance.schema.{loads_strict_json,loads_strict_json_object,"
        f"dumps_strict_json,canonical_json_bytes}}`): {violations}"
    )


def test_f01_strict_json_contract_rejects_nan_infinity_duplicate_keys_and_nfc_collisions() -> None:
    """Testes negativos do contrato F0.1 em `agi_n1_stages.governance.schema` e `agi_n1_stages.telemetry`."""
    from agi_n1_stages import telemetry
    from agi_n1_stages.governance.schema import (
        canonical_json_bytes,
        dumps_strict_json,
        loads_strict_json,
        loads_strict_json_object,
    )

    for bad_json in (
        '{"metric": NaN}',
        '{"metric": Infinity}',
        '{"metric": -Infinity}',
        '{"metric": 1e309}',
        '{"metric": -1e309}',
        '{"k": 1, "k": 2}',
        '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
        '{"\\ud800": 1}',
        '{"k": "\\ud800"}',
    ):
        for loader in (loads_strict_json, telemetry.loads_strict_json):
            with pytest.raises(ValueError, match="FAIL_CLOSED") as exc_info:
                loader(bad_json)
            assert not isinstance(exc_info.value, UnicodeError)
        for obj_loader in (loads_strict_json_object, telemetry.loads_strict_json_object):
            with pytest.raises(ValueError, match="FAIL_CLOSED") as exc_info:
                obj_loader(bad_json, context="teste")
            assert not isinstance(exc_info.value, UnicodeError)

    for bad_root_json in ("1e309", "-1e309", '"\\ud800"', '["\\ud800"]'):
        for loader in (loads_strict_json, telemetry.loads_strict_json):
            with pytest.raises(ValueError, match="FAIL_CLOSED") as exc_info:
                loader(bad_root_json)
            assert not isinstance(exc_info.value, UnicodeError)

    for obj_loader in (loads_strict_json_object, telemetry.loads_strict_json_object):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            obj_loader("[1, 2, 3]", context="teste-raiz-lista")

    # Chaves e valores NFD devem ser normalizados para NFC sem retenção de NFD na desserialização estrita.
    nfd_json = '{"cafe\\u0301": "cafe\\u0301", "lista": ["cafe\\u0301", "a\\u0301"]}'
    expected_nfc = {"caf\u00e9": "caf\u00e9", "lista": ["caf\u00e9", "\u00e1"]}
    for loader in (loads_strict_json, telemetry.loads_strict_json):
        parsed = loader(nfd_json)
        assert parsed == expected_nfc
        assert list(parsed.keys()) == ["caf\u00e9", "lista"]
        assert "cafe\u0301" not in parsed
    for obj_loader in (loads_strict_json_object, telemetry.loads_strict_json_object):
        parsed_obj = obj_loader(nfd_json, context="teste-nfd")
        assert parsed_obj == expected_nfc
        assert list(parsed_obj.keys()) == ["caf\u00e9", "lista"]
        assert "cafe\u0301" not in parsed_obj

    for bad_val in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            dumps_strict_json({"v": bad_val})
        with pytest.raises(ValueError):
            canonical_json_bytes({"v": bad_val})
        with pytest.raises(ValueError):
            telemetry._canonical_nfc_jcs_bytes({"v": bad_val})

    # Surrogates isolados devem levantar ValueError explícito (nunca UnicodeEncodeError bruto).
    for surrogate_payload in ({"k": "\ud800"}, {"\ud800": 1}):
        for canonicalizer in (canonical_json_bytes, telemetry._canonical_nfc_jcs_bytes):
            with pytest.raises(ValueError) as exc_info:
                canonicalizer(surrogate_payload)
            assert not isinstance(exc_info.value, UnicodeError)

    # Paridade RFC 8785 (JCS UTF-16-BE): U+1F600 (0xD83D 0xDE00) precede U+E000 (0xE000).
    utf16_payload = {"\ue000": 1, "\U0001f600": 2}
    expected_jcs_bytes = '{"\U0001f600":2,"\ue000":1}'.encode()
    assert canonical_json_bytes(utf16_payload) == expected_jcs_bytes
    assert telemetry._canonical_nfc_jcs_bytes(utf16_payload) == expected_jcs_bytes
    assert (
        telemetry.canonical_nfc_jcs_sha256(utf16_payload)
        == hashlib.sha256(expected_jcs_bytes).hexdigest()
    )


def test_abi_client_compliance_verifier_and_orchestrator_reject_non_strict_json(
    tmp_path: Path,
) -> None:
    """Testes negativos F0.1 nos consumidores (`abi_client`, `compliance`, `retention`, `verifier`, `orchestrator`)."""
    from agi_n1_stages.abi_client import AgiN1ABIRegistry
    from agi_n1_stages.compliance import validate_m6_compliance
    from agi_n1_stages.governance.retention import load_retention_policies

    # 1. abi_client: manifest.json com chave duplicada / colisão NFC / NaN / overflow / surrogate falha fechado.
    for label, raw_manifest in (
        ("dup", '{"schema_version": "agi-n1-abi-v1", "schema_version": "agi-n1-abi-v1"}'),
        ("nfc", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
        ("nan", '{"schema_version": NaN}'),
        ("overflow_pos", '{"schema_version": 1e309}'),
        ("overflow_neg", '{"schema_version": -1e309}'),
        ("surrogate_val", '{"schema_version": "\\ud800"}'),
        ("surrogate_key", '{"\\ud800": "agi-n1-abi-v1"}'),
    ):
        abi_dir = tmp_path / f"abi_manifest_{label}"
        abi_dir.mkdir()
        (abi_dir / "manifest.json").write_text(raw_manifest, encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED") as exc_info:
            AgiN1ABIRegistry(abi_dir=abi_dir)
        assert not isinstance(exc_info.value, UnicodeError)

    # 2. abi_client: artefato ABI individual com chave duplicada falha mesmo com file_sha256 válido.
    bad_abi_dir = tmp_path / "abi_artifact_dup"
    bad_abi_dir.mkdir()
    bad_abi_bytes = b'{"schema_version":"agi-n1-abi-v1","abi":[],"abi":[]}'
    (bad_abi_dir / "AgiN1GateFacade.json").write_bytes(bad_abi_bytes)
    bad_file_sha = hashlib.sha256(bad_abi_bytes).hexdigest()
    valid_dummy = b'{"schema_version":"agi-n1-abi-v1","abi":[]}'
    valid_dummy_sha = hashlib.sha256(valid_dummy).hexdigest()
    for extra in ("ModelRegistry.json", "N1EpisodeAnchor.json", "SafetyPlane.json"):
        (bad_abi_dir / extra).write_bytes(valid_dummy)
    (bad_abi_dir / "manifest.json").write_text(
        (
            '{"schema_version":"agi-n1-abi-v1","source_repo":"rafael-arkhe/arkhe-chain",'
            '"contracts":{'
            f'"AgiN1GateFacade":{{"file":"AgiN1GateFacade.json","source":"s","file_sha256":"{bad_file_sha}","abi_sha256":"0"}},'
            f'"ModelRegistry":{{"file":"ModelRegistry.json","source":"s","file_sha256":"{valid_dummy_sha}","abi_sha256":"0"}},'
            f'"N1EpisodeAnchor":{{"file":"N1EpisodeAnchor.json","source":"s","file_sha256":"{valid_dummy_sha}","abi_sha256":"0"}},'
            f'"SafetyPlane":{{"file":"SafetyPlane.json","source":"s","file_sha256":"{valid_dummy_sha}","abi_sha256":"0"}}'
            "}}"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        AgiN1ABIRegistry(abi_dir=bad_abi_dir)

    # 3. compliance + governance/retention: JSON com duplicata, overflow IEEE-754 ou surrogate falha fechado.
    for idx, bad_matrix in enumerate(
        (
            '{"controls": [], "controls": []}',
            '{"controls": [1e309]}',
            '{"controls": ["\\ud800"]}',
        )
    ):
        bad_m6_dir = tmp_path / f"m6_bad_{idx}"
        bad_m6_dir.mkdir()
        (bad_m6_dir / "matriz-rastreabilidade-m6.json").write_text(bad_matrix, encoding="utf-8")
        (bad_m6_dir / "registro-base-legal-finalidade.json").write_text(
            '{"processing_activities": []}', encoding="utf-8"
        )
        with pytest.raises(ValueError, match="FAIL_CLOSED") as exc_info:
            validate_m6_compliance(compliance_dir=bad_m6_dir)
        assert not isinstance(exc_info.value, UnicodeError)

    for label, bad_reg_raw in (
        ("nfc", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
        ("overflow_pos", '{"retention_days": 1e309}'),
        ("overflow_neg", '{"retention_days": -1e309}'),
        ("surrogate_val", '{"policy": "\\ud800"}'),
        ("surrogate_key", '{"\\ud800": 1}'),
    ):
        bad_reg_path = tmp_path / f"bad_registry_{label}.json"
        bad_reg_path.write_text(bad_reg_raw, encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED") as exc_info:
            load_retention_policies(registry_path=bad_reg_path)
        assert not isinstance(exc_info.value, UnicodeError)

    # 4. verifier: AgiN1ReplicationBundle.compute_digest rejeita NaN e surrogate isolado com ValueError (não UnicodeError).
    bundle = n1_verifier.AgiN1ReplicationBundle(
        model_hashes={"m": "0x" + "11" * 32},
        harness_id="h",
        harness_hash="0x" + "22" * 32,
        seeds=(1,),
        compute_cost={"gpu_hours": float("nan")},
        ticket_anticontamination_proof={"ok": True},
        receipt_hashes=("0x" + "33" * 32,),
        independent_party_id="party-1",
    )
    with pytest.raises(ValueError):
        bundle.compute_digest()

    surrogate_bundle = n1_verifier.AgiN1ReplicationBundle(
        model_hashes={"m": "0x" + "11" * 32},
        harness_id="h-\ud800",
        harness_hash="0x" + "22" * 32,
        seeds=(1,),
        compute_cost={"gpu_hours": 1.0},
        ticket_anticontamination_proof={"ok": True},
        receipt_hashes=("0x" + "33" * 32,),
        independent_party_id="party-1",
    )
    with pytest.raises(ValueError) as exc_info:
        surrogate_bundle.compute_digest()
    assert not isinstance(exc_info.value, UnicodeError)

    # 5. orchestrator/core: _compute_hash rejeita NaN (executado em subprocesso isolado para TCB).
    probe = (
        "from agi_n1_stages.orchestrator.core import N1AdaptiveOrchestrator\n"
        "try:\n"
        "    N1AdaptiveOrchestrator._compute_hash('DOM', {'x': float('nan')})\n"
        "except ValueError:\n"
        "    raise SystemExit(0)\n"
        "raise SystemExit(1)\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(REPO_ROOT / "tools" / "agievm_verifier" / "src"),
            str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
            str(REPO_ROOT / "packages" / "agi-core" / "src"),
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert proc.returncode == 0, (
        f"orchestrator/core._compute_hash não rejeitou NaN com allow_nan=False:\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )


def test_export_usf_p7_compliance_bundle_preserves_tcb_isolation_and_validates_provider() -> None:
    """Garante em runtime que `export_usf_p7_compliance_bundle` não carrega `agi_core` e valida `UsfP7BundleProvider`."""
    from agi_n1_stages.compliance import export_usf_p7_compliance_bundle

    receipt = _make_signed_stage0_receipt()

    # Provedor inválido deve falhar fechado com TypeError.
    with pytest.raises(TypeError, match="FAIL_CLOSED"):
        export_usf_p7_compliance_bundle(
            stage0_receipts=[receipt],
            usf_p7_provider=object(),  # type: ignore[arg-type]
        )

    # Em subprocesso limpo (sem `agi_core`), executar `export_usf_p7_compliance_bundle` com
    # provedor puro stdlib deve manter `assert_tcb_isolated()` íntegro (zero módulos `agi_core`).
    probe = f"""
import hashlib
import sys
from dataclasses import dataclass
from typing import Any

from agi_n1_stages.compliance import (
    USF_P7_FREEZE_GATE_STATUS,
    USF_P7_POLICY_AUTHORITY,
    USF_P7_UI_SECURITY_AUTHORITY,
    UsfP7BundleProvider,
    export_usf_p7_compliance_bundle,
)
from agi_n1_stages.governance.schema import canonical_json_bytes
from agievm_verifier.agi_n1_receipt_canon import assert_tcb_isolated


@dataclass(frozen=True)
class _DictWrapper:
    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return dict(self.payload)


@dataclass(frozen=True)
class _SnapshotStub:
    freeze_authorized: bool = False
    freeze_gate_status: str = USF_P7_FREEZE_GATE_STATUS
    ui_security_authority: str = USF_P7_UI_SECURITY_AUTHORITY
    policy_authority: str = USF_P7_POLICY_AUTHORITY

    def to_dict(self) -> dict[str, Any]:
        return {{
            "freeze_authorized": self.freeze_authorized,
            "freeze_gate_status": self.freeze_gate_status,
            "ui_security_authority": self.ui_security_authority,
            "policy_authority": self.policy_authority,
            "snapshot_sha256": "0" * 64,
        }}


class _PureStdlibProvider:
    def evaluate_ac_matrix_telemetry(self, source: Any, *, now_utc: str | None = None) -> Any:
        return _DictWrapper({{"status": "FAIL_CLOSED_MISSING", "passed_ac_count": None}})

    def export_snapshot(
        self,
        *,
        resolved_finding_ids: Any = (),
        ac_matrix_telemetry_source: Any = None,
        now_utc: str | None = None,
    ) -> Any:
        return _SnapshotStub()

    def verify_snapshot(self, payload: Any) -> Any:
        return _SnapshotStub()

    def export_bundle(
        self,
        *,
        resolved_finding_ids: Any = (),
        ac_matrix_telemetry_source: Any = None,
        now_utc: str | None = None,
    ) -> dict[str, Any]:
        return {{"schema_version": "arkhe.usf-p7-bundle.v1"}}

    def compute_bundle_jcs_sha256(self, payload: Any) -> str:
        body = {{k: v for k, v in payload.items() if k != "bundle_sha256"}}
        return hashlib.sha256(canonical_json_bytes(body)).hexdigest()

    def verify_bundle_jcs(self, payload: Any) -> Any:
        expected = self.compute_bundle_jcs_sha256(payload)
        if payload.get("bundle_sha256") != expected:
            raise ValueError("digest divergente")
        return True


provider = _PureStdlibProvider()
assert isinstance(provider, UsfP7BundleProvider)
bundle = export_usf_p7_compliance_bundle(
    stage0_receipts=[{receipt!r}],
    usf_p7_provider=provider,
)
assert bundle["freeze_authorized"] is False
assert bundle["policy_authority"] == "USF-FND-003"
assert_tcb_isolated()
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
            str(REPO_ROOT / "tools" / "agievm_verifier" / "src"),
        ]
    )
    proc_tcb = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert proc_tcb.returncode == 0, (
        f"export_usf_p7_compliance_bundle violou isolamento TCB em runtime:\n"
        f"STDOUT:\n{proc_tcb.stdout}\nSTDERR:\n{proc_tcb.stderr}"
    )


@pytest.mark.parametrize(
    "bad_commitment",
    [
        "0x" + "aa" + (" " * 60) + "bb",
        "0x" + "aa" + (" " * 36) + "bb",
        "0x" + "aa" + ("\t" * 60) + "bb",
        "0x" + "aa" + ("\n" * 60) + "bb",
        "0x" + "aa" + ("\r\n" * 30) + "bb",
        "0x" + "aa" + ("\r\n" * 18) + "bb",
    ],
)
def test_verifier_is_hex_commitment_rejects_ascii_whitespace_bypass(bad_commitment: str) -> None:
    """Falha fechada: `_is_hex_commitment` deve rejeitar whitespace ASCII em commitments hex."""
    assert n1_verifier._is_hex_commitment(bad_commitment) is False
    assert n1_verifier._is_hex_commitment("0x" + "ab" * 32) is True


def test_verifier_is_hex_commitment_rejects_whitespace_and_blocks_pii_smuggling() -> None:
    """Teste consumidor fail-first: `_is_hex_commitment` deve rejeitar whitespace ASCII.

    Se `bytes.fromhex(value[2:])` for mantido sem validação hexadecimal estrita
    (`parse_strict_hex_bytes`), uma sequência de 11 dígitos (CPF) cercada por espaços
    dentro de uma string `0x...` é classificada como compromisso hex válido e contorna
    `_contains_receipt_pii`.
    """
    # Compromissos hexadecimais canônicos (20, 32 e 65 bytes) permanecem aceitos.
    assert n1_verifier._is_hex_commitment("0x" + "ab" * 20) is True
    assert n1_verifier._is_hex_commitment("0x" + "cd" * 32) is True
    assert n1_verifier._is_hex_commitment("0x" + "ef" * 65) is True

    # Casos inválidos clássicos (prefixo 0X, curto, comprimento ímpar) permanecem rejeitados.
    assert n1_verifier._is_hex_commitment("0X" + "ab" * 20) is False
    assert n1_verifier._is_hex_commitment("0x" + "ab" * 19) is False
    assert n1_verifier._is_hex_commitment("0x" + "a" * 41) is False

    # Strings com whitespace ASCII embutido devem ser rejeitadas fail-closed.
    whitespace_hex_payloads = (
        "0x " + "ab" * 20 + " ",
        "0x" + "ab" * 10 + " " + "cd" * 10 + " ",
        "0x" + "ab" * 10 + "\n\t" + "cd" * 10,
        "0x" + "ab" * 20 + "\r\n",
    )
    for payload in whitespace_hex_payloads:
        assert n1_verifier._is_hex_commitment(payload) is False, (
            f"_is_hex_commitment aceitou whitespace indevidamente: {payload!r}"
        )

    # Vetor real de contorno de PII: CPF de 11 dígitos camuflado com espaços em string 0x...
    # de comprimento par >= 42 (56 chars, 52 dígitos hex + 2 espaços).
    smuggled_cpf_in_hex = "0x" + ("aa" * 10) + " 12345678901 " + ("bb" * 10) + "f"
    assert len(smuggled_cpf_in_hex) >= 42 and len(smuggled_cpf_in_hex) % 2 == 0
    assert n1_verifier._is_hex_commitment(smuggled_cpf_in_hex) is False
    assert n1_verifier._contains_receipt_pii({"note": smuggled_cpf_in_hex}) is True
