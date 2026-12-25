"""Orquestração do manifesto local de release (SHA-256), smoke checks e CLI (`agi-core`).

Isola a geração/verificação fail-closed do manifesto local de release, a execução
determinística de smoke checks (`sdk`, `cli`, `mcp`) e o ponto de entrada CLI
anteriormente acoplados a `agi_core.artifact_guard`.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e NUNCA importa
`agi_core.copilot`, `agi_n1_stages`, `langgraph` nem módulos de rede.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agi_core.artifact_guard import ReleaseManifest, ReleaseSmokeCheckResult

__all__ = [
    "build_local_release_manifest",
    "main",
    "run_local_release_smoke_checks",
    "verify_local_release_manifest",
]


def run_local_release_smoke_checks(repo_root: Path) -> tuple[ReleaseSmokeCheckResult, ...]:
    """Executa smoke tests determinísticos dos SDKs, CLIs e superfícies MCP do repositório."""
    raise NotImplementedError("Implementação pendente no commit de migração de release_manifest.")


def build_local_release_manifest(
    repo_root: Path,
    *,
    extra_artifact_paths: Sequence[Path] = (),
    run_smoke_tests: bool = True,
) -> ReleaseManifest:
    """Constrói manifesto local determinístico com SHA-256 e smoke tests (fail-closed)."""
    raise NotImplementedError("Implementação pendente no commit de migração de release_manifest.")


def verify_local_release_manifest(
    manifest_path: Path,
    *,
    repo_root: Path,
) -> ReleaseManifest:
    """Verifica em modo fail-closed os checksums SHA-256 de um manifesto local de release."""
    raise NotImplementedError("Implementação pendente no commit de migração de release_manifest.")


def main(argv: list[str] | None = None) -> int:
    """CLI da guarda fail-closed de artefatos e verificação de manifesto de release local."""
    raise NotImplementedError("Implementação pendente no commit de migração de release_manifest.")
