"""Orquestração do manifesto local de release (SHA-256), smoke checks e CLI (`agi-core`).

Isola a geração/verificação fail-closed do manifesto local de release, a execução
determinística de smoke checks (`sdk`, `cli`, `mcp`) e o ponto de entrada CLI
anteriormente acoplados a `agi_core.artifact_guard`.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e NUNCA importa
`agi_core.copilot`, `agi_n1_stages`, `langgraph` nem módulos de rede.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import subprocess
import sys
import unicodedata
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agi_core.langgraph_contract import (
    LangGraphContractError,
    canonical_json_dumps,
    strict_json_loads,
)

if TYPE_CHECKING:
    from agi_core.artifact_guard import (
        ReleaseManifest,
        ReleaseManifestEntry,
        ReleaseSmokeCheckResult,
    )

__all__ = [
    "RELEASE_MANIFEST_ALLOWED_KEYS",
    "RELEASE_MANIFEST_ENTRY_ALLOWED_KEYS",
    "RELEASE_MANIFEST_ENTRY_REQUIRED_KEYS",
    "RELEASE_MANIFEST_REQUIRED_KEYS",
    "RELEASE_SMOKE_CHECK_ALLOWED_KEYS",
    "RELEASE_SMOKE_CHECK_REQUIRED_KEYS",
    "build_local_release_manifest",
    "main",
    "run_local_release_smoke_checks",
    "verify_local_release_manifest",
]

# Allowlists fechadas (F0.2) do manifesto local de release.
RELEASE_MANIFEST_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "entries",
        "smoke_checks",
        "manifest_sha256",
    }
)
RELEASE_MANIFEST_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "entries",
        "manifest_sha256",
    }
)
RELEASE_MANIFEST_ENTRY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "path",
        "sha256",
        "size_bytes",
        "kind",
    }
)
RELEASE_MANIFEST_ENTRY_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "path",
        "sha256",
        "size_bytes",
        "kind",
    }
)
RELEASE_SMOKE_CHECK_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "surface",
        "passed",
        "detail",
    }
)
RELEASE_SMOKE_CHECK_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "surface",
        "passed",
    }
)

_CANONICAL_RELEASE_REL_PATHS: tuple[tuple[str, str], ...] = (
    ("pyproject.toml", "workspace_manifest"),
    ("packages/agi-core/pyproject.toml", "sdk_manifest"),
    ("packages/agi-core/src/agi_core/usf_p7_studio.py", "usf_p7_core"),
    ("packages/agi-n1-stages/pyproject.toml", "sdk_manifest"),
    ("packages/agievm-client/pyproject.toml", "sdk_manifest"),
    ("packages/arkhe-juno-relayer/pyproject.toml", "sdk_manifest"),
    ("tools/agievm_verifier/pyproject.toml", "verifier_manifest"),
    ("packages/agi-core/src/agi_core/abi/manifest.json", "abi_manifest"),
    ("packages/agi-n1-stages/src/agi_n1_stages/abi/manifest.json", "abi_manifest"),
    ("packages/agievm-client/src/agievm_client/abi/manifest.json", "abi_manifest"),
    ("formal/bundle.lock.json", "formal_lock"),
    ("spec/arkhe-file-extensions-v1.md", "spec"),
)


def _loads_manifest_json_strict(raw_bytes: bytes, *, source_name: str) -> dict[str, Any]:
    """Desserializa JSON do manifesto de release sob contrato F0.1 estrito."""
    from agi_core.artifact_guard import ArtifactGuardError, ArtifactRejectionCode

    try:
        parsed = strict_json_loads(raw_bytes)
    except LangGraphContractError as exc:
        raise ArtifactGuardError(
            f"FAIL_CLOSED: JSON inválido no manifesto de release {source_name!r}: {exc}",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_name,
        ) from exc
    if not isinstance(parsed, dict):
        raise ArtifactGuardError(
            "FAIL_CLOSED: manifesto de release deve ser objeto JSON na raiz",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_name,
        )
    return parsed


def _dumps_canonical_manifest_entries(entries: Sequence[ReleaseManifestEntry]) -> str:
    """Serializa entradas do manifesto em JSON canônico F0.1 (UTF-8 -> NFC -> RFC 8785 JCS)."""
    from agi_core.artifact_guard import ArtifactGuardError, ArtifactRejectionCode

    ordered_entries = sorted(
        entries,
        key=lambda item: (unicodedata.normalize("NFC", item.path), item.path),
    )
    rendered_items: list[str] = []
    for entry in ordered_entries:
        item_payload = {
            "kind": entry.kind,
            "path": entry.path,
            "sha256": entry.sha256,
            "size_bytes": entry.size_bytes,
        }
        try:
            rendered_items.append(canonical_json_dumps(item_payload))
        except LangGraphContractError as exc:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: entrada não serializável no manifesto ({entry.path!r}): {exc}",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=entry.path,
            ) from exc
    return "[" + ",".join(rendered_items) + "]"


def _validate_closed_keys(
    mapping: dict[str, Any],
    *,
    allowed_keys: frozenset[str],
    required_keys: frozenset[str],
    label: str,
    source_name: str,
) -> None:
    """Impõe esquema fechado F0.2: rejeita campos desconhecidos ou obrigatórios ausentes."""
    from agi_core.artifact_guard import ArtifactGuardError, ArtifactRejectionCode

    unknown = sorted(set(mapping) - allowed_keys)
    if unknown:
        raise ArtifactGuardError(
            f"FAIL_CLOSED: chaves desconhecidas em {label}: {unknown!r}",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_name,
        )
    missing = sorted(required_keys - set(mapping))
    if missing:
        raise ArtifactGuardError(
            f"FAIL_CLOSED: chaves obrigatórias ausentes em {label}: {missing!r}",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_name,
        )


def _validate_smoke_checks_payload(
    raw_smoke_checks: Any,
    *,
    source_name: str,
) -> tuple[ReleaseSmokeCheckResult, ...]:
    """Valida em modo fail-closed a lista `smoke_checks` sob esquema fechado F0.2."""
    from agi_core.artifact_guard import (
        ArtifactGuardError,
        ArtifactRejectionCode,
        ReleaseSmokeCheckResult,
    )

    if not isinstance(raw_smoke_checks, list):
        raise ArtifactGuardError(
            "FAIL_CLOSED: smoke_checks no manifesto de release deve ser lista JSON",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_name,
        )

    validated: list[ReleaseSmokeCheckResult] = []
    for idx, raw_item in enumerate(raw_smoke_checks):
        if not isinstance(raw_item, dict):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: smoke_checks[{idx}] deve ser objeto JSON",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=source_name,
            )
        _validate_closed_keys(
            raw_item,
            allowed_keys=RELEASE_SMOKE_CHECK_ALLOWED_KEYS,
            required_keys=RELEASE_SMOKE_CHECK_REQUIRED_KEYS,
            label=f"smoke_checks[{idx}]",
            source_name=source_name,
        )
        name = raw_item["name"]
        surface = raw_item["surface"]
        passed = raw_item["passed"]
        detail = raw_item.get("detail", "")
        if not isinstance(name, str) or not name.strip():
            raise ArtifactGuardError(
                f"FAIL_CLOSED: smoke_checks[{idx}].name deve ser string não vazia",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=source_name,
            )
        if not isinstance(surface, str) or not surface.strip():
            raise ArtifactGuardError(
                f"FAIL_CLOSED: smoke_checks[{idx}].surface deve ser string não vazia",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=source_name,
            )
        if not isinstance(passed, bool):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: smoke_checks[{idx}].passed deve ser booleano",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=source_name,
            )
        if not isinstance(detail, str):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: smoke_checks[{idx}].detail deve ser string",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=source_name,
            )
        validated.append(
            ReleaseSmokeCheckResult(
                name=name,
                surface=surface,
                passed=passed,
                detail=detail,
            )
        )
    return tuple(validated)


def _compute_manifest_digest(entries: Sequence[ReleaseManifestEntry]) -> str:
    from agi_core.artifact_guard import _sha256_bytes

    canonical = _dumps_canonical_manifest_entries(entries)
    return _sha256_bytes(canonical.encode("utf-8"))


def _build_workspace_pythonpath(repo_root: Path) -> str:
    paths = [
        str(repo_root / "packages" / "agi-core" / "src"),
        str(repo_root / "packages" / "agi-n1-stages" / "src"),
        str(repo_root / "packages" / "agievm-client" / "src"),
        str(repo_root / "packages" / "arkhe-juno-relayer" / "src"),
        str(repo_root / "tools" / "agievm_verifier" / "src"),
        str(repo_root),
    ]
    existing = os.environ.get("PYTHONPATH", "")
    if existing:
        paths.append(existing)
    return os.pathsep.join(paths)


def run_local_release_smoke_checks(repo_root: Path) -> tuple[ReleaseSmokeCheckResult, ...]:
    """Executa smoke tests determinísticos dos SDKs, CLIs e superfícies MCP do repositório."""
    from agi_core.artifact_guard import ReleaseSmokeCheckResult

    resolved_root = repo_root.resolve()
    env = dict(os.environ)
    env["PYTHONPATH"] = _build_workspace_pythonpath(resolved_root)

    checks: list[ReleaseSmokeCheckResult] = []
    probes: tuple[tuple[str, str, list[str], dict[str, str]], ...] = (
        (
            "sdk_agi_core_artifact_guard",
            "sdk",
            [
                sys.executable,
                "-c",
                "from agi_core.artifact_guard import FailClosedArtifactGuard, ArtifactGuardPort; "
                "assert isinstance(FailClosedArtifactGuard(), ArtifactGuardPort)",
            ],
            env,
        ),
        (
            "sdk_agi_core_usf_p7_studio",
            "sdk",
            [
                sys.executable,
                "-c",
                "import sys; from agi_core import get_usf_p7_studio_adapter; "
                "from agi_core.usf_p7_studio import UsfP7StudioPort, verify_usf_p7_snapshot; "
                "adapter = get_usf_p7_studio_adapter(); "
                "assert isinstance(adapter, UsfP7StudioPort); "
                "snap = adapter.export_snapshot(); "
                "assert snap.freeze_authorized is False and snap.ui_security_authority == 'NONE'; "
                "assert snap.policy_authority == 'USF-FND-003' and snap.dag_acyclic is True; "
                "assert verify_usf_p7_snapshot(snap.to_dict()).snapshot_sha256 == snap.snapshot_sha256; "
                "assert 'agi_core.copilot' not in sys.modules",
            ],
            env,
        ),
        (
            "sdk_agi_n1_stages_model_registry",
            "sdk",
            [
                sys.executable,
                "-c",
                "from agi_n1_stages.model_registry import ModelVersionRegistryClient; "
                "assert ModelVersionRegistryClient() is not None",
            ],
            env,
        ),
        (
            "sdk_agievm_verifier_tcb_isolated",
            "sdk",
            [
                sys.executable,
                "-c",
                "import sys; from agievm_verifier.agi_n1_receipt_canon import assert_tcb_isolated; "
                "assert_tcb_isolated(allow_receipt_kernel=False)",
            ],
            {
                **os.environ,
                "PYTHONPATH": str(resolved_root / "tools" / "agievm_verifier" / "src"),
            },
        ),
        (
            "cli_verify_proposal_receipt",
            "cli",
            [
                sys.executable,
                str(resolved_root / "scripts" / "verify_proposal_receipt.py"),
                "--help",
            ],
            env,
        ),
        (
            "cli_verify_receipt",
            "cli",
            [sys.executable, str(resolved_root / "scripts" / "verify_receipt.py"), "--help"],
            env,
        ),
        (
            "cli_verify_formal_bundle",
            "cli",
            [sys.executable, str(resolved_root / "scripts" / "verify_formal_bundle.py"), "--check"],
            env,
        ),
        (
            "cli_usf_p7_studio_snapshot",
            "cli",
            [sys.executable, "-m", "agi_core.usf_p7_studio", "validate-dag"],
            env,
        ),
        (
            "mcp_browser_sidecar_contract",
            "mcp",
            [
                sys.executable,
                "-c",
                "from agi_core.langgraph_contract import MCP_BROWSER_TOOL_NAMES, MCP_BROWSER_TOOL_SCHEMAS; "
                "assert len(MCP_BROWSER_TOOL_NAMES) >= 4 and set(MCP_BROWSER_TOOL_NAMES) <= set(MCP_BROWSER_TOOL_SCHEMAS)",
            ],
            env,
        ),
        (
            "mcp_juno_skill_anti_pickle",
            "mcp",
            [
                sys.executable,
                "-c",
                "import importlib.util, sys, types; "
                "from pathlib import Path; "
                "root = Path('.').resolve(); "
                "sys.modules.setdefault('httpx', types.ModuleType('httpx')); "
                "pkg = types.ModuleType('arkhe_juno_relayer'); "
                "pkg.__path__ = [str(root / 'packages/arkhe-juno-relayer/src/arkhe_juno_relayer')]; "
                "sys.modules.setdefault('arkhe_juno_relayer', pkg)\n"
                "if importlib.util.find_spec('cryptography') is None:\n"
                "    c = types.ModuleType('arkhe_juno_relayer.crypto')\n"
                "    from agi_core.receipt_kernel import keccak256, keccak256_hex\n"
                "    c.keccak256, c.keccak256_hex = keccak256, keccak256_hex\n"
                "    sys.modules['arkhe_juno_relayer.crypto'] = c\n"
                "from arkhe_juno_relayer.juno_skill_mcp import JunoSkillMcpError, compute_skill_hash; "
                "compute_skill_hash('safe skill payload'); "
                "raised = False\n"
                "try:\n"
                "    compute_skill_hash(b'\\x80\\x04\\x95\\x04\\x00\\x00\\x00\\x00\\x00\\x00\\x00}\\x94.')\n"
                "except JunoSkillMcpError:\n"
                "    raised = True\n"
                "assert raised, 'juno_skill_mcp aceitou payload pickle'",
            ],
            env,
        ),
    )

    for name, surface, cmd, probe_env in probes:
        proc = subprocess.run(
            cmd,
            cwd=resolved_root,
            env=probe_env,
            capture_output=True,
            text=True,
            check=False,
        )
        passed = proc.returncode == 0
        detail = (
            "ok"
            if passed
            else (proc.stderr.strip() or proc.stdout.strip() or f"exit={proc.returncode}")
        )
        checks.append(
            ReleaseSmokeCheckResult(
                name=name,
                surface=surface,
                passed=passed,
                detail=detail,
            )
        )

    return tuple(checks)


def build_local_release_manifest(
    repo_root: Path,
    *,
    extra_artifact_paths: Sequence[Path] = (),
    run_smoke_tests: bool = True,
) -> ReleaseManifest:
    """Constrói manifesto local determinístico com SHA-256 e smoke tests (fail-closed)."""
    from agi_core.artifact_guard import (
        RELEASE_MANIFEST_SCHEMA_VERSION,
        ArtifactGuardError,
        ArtifactRejectionCode,
        ReleaseManifest,
        ReleaseManifestEntry,
        _sha256_bytes,
        assert_not_pickle,
    )

    resolved_root = repo_root.resolve()
    entries: list[ReleaseManifestEntry] = []

    for rel_str, kind in _CANONICAL_RELEASE_REL_PATHS:
        target = resolved_root / rel_str
        if not target.is_file():
            raise ArtifactGuardError(
                f"FAIL_CLOSED: artefato canônico de release ausente: {rel_str}",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_str,
            )
        raw = target.read_bytes()
        assert_not_pickle(raw, source_name=rel_str)
        entries.append(
            ReleaseManifestEntry(
                path=rel_str,
                sha256=_sha256_bytes(raw),
                size_bytes=len(raw),
                kind=kind,
            )
        )

    for extra in extra_artifact_paths:
        extra_path = extra.resolve()
        if not extra_path.is_file():
            raise ArtifactGuardError(
                f"FAIL_CLOSED: artefato extra de release ausente: {extra_path}",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=str(extra_path),
            )
        raw = extra_path.read_bytes()
        assert_not_pickle(raw, source_name=str(extra_path))
        try:
            rel_label = str(extra_path.relative_to(resolved_root))
        except ValueError:
            rel_label = extra_path.name
        entries.append(
            ReleaseManifestEntry(
                path=rel_label,
                sha256=_sha256_bytes(raw),
                size_bytes=len(raw),
                kind="release_artifact",
            )
        )

    sorted_entries = tuple(sorted(entries, key=lambda e: e.path))
    smoke_checks = run_local_release_smoke_checks(resolved_root) if run_smoke_tests else ()
    failed_smoke = [c for c in smoke_checks if not c.passed]
    if failed_smoke:
        summary = "; ".join(f"{c.name} ({c.surface}): {c.detail}" for c in failed_smoke)
        raise ArtifactGuardError(
            f"FAIL_CLOSED: falha nos smoke tests de release local: {summary}",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=str(resolved_root),
            detail=summary,
        )

    return ReleaseManifest(
        schema_version=RELEASE_MANIFEST_SCHEMA_VERSION,
        entries=sorted_entries,
        smoke_checks=smoke_checks,
        manifest_sha256=_compute_manifest_digest(sorted_entries),
    )


def verify_local_release_manifest(
    manifest_path: Path,
    *,
    repo_root: Path,
) -> ReleaseManifest:
    """Verifica em modo fail-closed os checksums SHA-256 de um manifesto local de release."""
    from agi_core.artifact_guard import (
        _SHA256_HEX_RE,
        RELEASE_MANIFEST_SCHEMA_VERSION,
        ArtifactGuardError,
        ArtifactRejectionCode,
        ReleaseManifest,
        ReleaseManifestEntry,
        _sha256_bytes,
        assert_not_pickle,
    )

    resolved_manifest = manifest_path.resolve()
    resolved_root = repo_root.resolve()
    source_label = str(resolved_manifest)
    raw_bytes = resolved_manifest.read_bytes()
    assert_not_pickle(raw_bytes, source_name=source_label)

    data = _loads_manifest_json_strict(raw_bytes, source_name=source_label)
    _validate_closed_keys(
        data,
        allowed_keys=RELEASE_MANIFEST_ALLOWED_KEYS,
        required_keys=RELEASE_MANIFEST_REQUIRED_KEYS,
        label="manifesto de release",
        source_name=source_label,
    )

    schema_version = data["schema_version"]
    if not isinstance(schema_version, str) or schema_version != RELEASE_MANIFEST_SCHEMA_VERSION:
        raise ArtifactGuardError(
            f"FAIL_CLOSED: schema_version inválido no manifesto de release: {schema_version!r}",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_label,
        )

    raw_entries = data["entries"]
    if not isinstance(raw_entries, list) or not raw_entries:
        raise ArtifactGuardError(
            "FAIL_CLOSED: manifesto de release sem entradas verificáveis",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_label,
        )

    verified_smoke_checks = (
        _validate_smoke_checks_payload(data["smoke_checks"], source_name=source_label)
        if "smoke_checks" in data
        else ()
    )

    entries: list[ReleaseManifestEntry] = []
    seen_paths_nfc: set[str] = set()
    for idx, item in enumerate(raw_entries):
        if not isinstance(item, dict):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: entries[{idx}] no manifesto de release deve ser objeto JSON",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=source_label,
            )
        _validate_closed_keys(
            item,
            allowed_keys=RELEASE_MANIFEST_ENTRY_ALLOWED_KEYS,
            required_keys=RELEASE_MANIFEST_ENTRY_REQUIRED_KEYS,
            label=f"entries[{idx}]",
            source_name=source_label,
        )

        rel_path = item["path"]
        raw_sha = item["sha256"]
        expected_size = item["size_bytes"]
        kind = item["kind"]

        if not isinstance(rel_path, str) or not rel_path.strip():
            raise ArtifactGuardError(
                f"FAIL_CLOSED: entries[{idx}].path deve ser string não vazia",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=source_label,
            )
        nfc_path = unicodedata.normalize("NFC", rel_path)
        if nfc_path in seen_paths_nfc:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: caminho duplicado (ou colisão NFC) no manifesto: {rel_path!r}",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_path,
            )
        seen_paths_nfc.add(nfc_path)

        if not isinstance(raw_sha, str):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: entries[{idx}].sha256 deve ser string hexadecimal SHA-256",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_path,
            )
        expected_sha = raw_sha.lower()
        if not _SHA256_HEX_RE.match(expected_sha):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: entries[{idx}].sha256 malformado para {rel_path!r}: {raw_sha!r}",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_path,
            )

        if (
            isinstance(expected_size, bool)
            or not isinstance(expected_size, int)
            or expected_size < 0
        ):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: entries[{idx}].size_bytes deve ser inteiro não-negativo",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_path,
            )
        if not isinstance(kind, str) or not kind.strip():
            raise ArtifactGuardError(
                f"FAIL_CLOSED: entries[{idx}].kind deve ser string não vazia",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_path,
            )
        target = (resolved_root / rel_path).resolve()
        if resolved_root not in target.parents and target != resolved_root:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: caminho fora da raiz do repositório no manifesto: {rel_path!r}",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_path,
            )
        if not target.is_file():
            raise ArtifactGuardError(
                f"FAIL_CLOSED: arquivo listado no manifesto ausente: {rel_path!r}",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_path,
            )
        file_bytes = target.read_bytes()
        assert_not_pickle(file_bytes, source_name=rel_path)
        if len(file_bytes) != expected_size:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: size_bytes divergente para {rel_path!r}: "
                f"esperado={expected_size}, obtido={len(file_bytes)}",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_path,
            )
        actual_sha = _sha256_bytes(file_bytes)
        if not hmac.compare_digest(actual_sha, expected_sha):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: SHA-256 divergente para {rel_path!r}: "
                f"esperado={expected_sha}, obtido={actual_sha}",
                code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                source_name=rel_path,
            )
        entries.append(
            ReleaseManifestEntry(
                path=rel_path,
                sha256=actual_sha,
                size_bytes=len(file_bytes),
                kind=kind,
            )
        )

    raw_manifest_sha = data["manifest_sha256"]
    if not isinstance(raw_manifest_sha, str):
        raise ArtifactGuardError(
            "FAIL_CLOSED: manifest_sha256 deve ser string hexadecimal SHA-256",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_label,
        )
    expected_manifest_sha = raw_manifest_sha.lower()
    if not _SHA256_HEX_RE.match(expected_manifest_sha):
        raise ArtifactGuardError(
            f"FAIL_CLOSED: manifest_sha256 malformado: {raw_manifest_sha!r}",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_label,
        )
    computed_manifest_sha = _compute_manifest_digest(entries)
    if not hmac.compare_digest(expected_manifest_sha, computed_manifest_sha):
        raise ArtifactGuardError(
            f"FAIL_CLOSED: manifest_sha256 divergente: "
            f"esperado={expected_manifest_sha}, obtido={computed_manifest_sha}",
            code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
            source_name=source_label,
        )

    return ReleaseManifest(
        schema_version=RELEASE_MANIFEST_SCHEMA_VERSION,
        entries=tuple(entries),
        smoke_checks=verified_smoke_checks,
        manifest_sha256=computed_manifest_sha,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI da guarda fail-closed de artefatos e verificação de manifesto de release local."""
    from agi_core.artifact_guard import ArtifactFormat, validate_artifact_file

    parser = argparse.ArgumentParser(
        description="Guarda fail-closed anti-pickle, validação portátil e manifesto de release SHA-256."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    smoke_cmd = sub.add_parser(
        "smoke-release",
        help="Gera manifesto SHA-256 local e executa smoke tests de SDKs, CLIs e MCP.",
    )
    smoke_cmd.add_argument("--repo-root", type=Path, default=Path("."))
    smoke_cmd.add_argument("--write-manifest", type=Path, default=None)
    smoke_cmd.add_argument("--artifact", type=Path, action="append", default=[])
    smoke_cmd.add_argument("--skip-smoke-tests", action="store_true")

    verify_cmd = sub.add_parser(
        "verify-manifest",
        help="Verifica checksums SHA-256 de um manifesto de release local.",
    )
    verify_cmd.add_argument("--manifest", type=Path, required=True)
    verify_cmd.add_argument("--repo-root", type=Path, default=Path("."))

    val_cmd = sub.add_parser(
        "validate-file",
        help="Valida um artefato em disco sob política fail-closed anti-pickle.",
    )
    val_cmd.add_argument("file", type=Path)
    val_cmd.add_argument("--expected-format", type=str, default=None)
    val_cmd.add_argument("--expected-sha256", type=str, default=None)

    p7_cmd = sub.add_parser(
        "usf-p7-snapshot",
        help="Exporta ou verifica o snapshot determinístico normativo do núcleo USF P7.",
    )
    p7_cmd.add_argument("--output", type=Path, default=None)
    p7_cmd.add_argument("--verify", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "smoke-release":
        manifest = build_local_release_manifest(
            args.repo_root,
            extra_artifact_paths=tuple(args.artifact),
            run_smoke_tests=not args.skip_smoke_tests,
        )
        if args.write_manifest is not None:
            args.write_manifest.parent.mkdir(parents=True, exist_ok=True)
            args.write_manifest.write_text(
                json.dumps(manifest.to_dict(), indent=2, ensure_ascii=False, allow_nan=False)
                + "\n",
                encoding="utf-8",
            )
        print(
            f"ok: manifesto local de release verificado — "
            f"entradas={len(manifest.entries)}, "
            f"smoke_checks={len(manifest.smoke_checks)}, "
            f"manifest_sha256={manifest.manifest_sha256[:16]}"
        )
        return 0

    if args.command == "verify-manifest":
        verified = verify_local_release_manifest(args.manifest, repo_root=args.repo_root)
        print(
            f"ok: manifesto {args.manifest} íntegro — "
            f"entradas={len(verified.entries)}, manifest_sha256={verified.manifest_sha256[:16]}"
        )
        return 0

    if args.command == "validate-file":
        fmt = ArtifactFormat(args.expected_format) if args.expected_format else None
        res = validate_artifact_file(
            args.file,
            expected_format=fmt,
            expected_sha256=args.expected_sha256,
        )
        print(
            f"ok: {res.source_name} formato={res.detected_format.value} "
            f"bytes={res.size_bytes} sha256={res.sha256[:16]}"
        )
        return 0

    if args.command == "usf-p7-snapshot":
        from agi_core.usf_p7_studio import (
            export_usf_p7_snapshot,
            verify_usf_p7_snapshot,
        )

        if args.verify is not None:
            raw_payload = strict_json_loads(args.verify.read_bytes())
            verified_p7 = verify_usf_p7_snapshot(raw_payload)
            print(
                f"ok: snapshot USF P7 verificado — "
                f"freeze_gate={verified_p7.freeze_gate_status}, "
                f"authority={verified_p7.policy_authority}, "
                f"snapshot_sha256={verified_p7.snapshot_sha256[:16]}"
            )
            return 0
        snapshot = export_usf_p7_snapshot(output_path=args.output)
        print(
            f"ok: snapshot USF P7 exportado — "
            f"views={snapshot.views_count}, labs={snapshot.labs_count}, "
            f"freeze_gate={snapshot.freeze_gate_status}, "
            f"snapshot_sha256={snapshot.snapshot_sha256[:16]}"
        )
        return 0

    return 2


def _cli_entrypoint() -> None:
    from agi_core.artifact_guard import ArtifactGuardError

    try:
        raise SystemExit(main())
    except ArtifactGuardError as exc:
        print(f"[{exc.code.value}] {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    _cli_entrypoint()
