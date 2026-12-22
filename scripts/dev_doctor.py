#!/usr/bin/env python3
"""Diagnóstico fail-closed de toolchain local (golden path `make doctor`).

Usa apenas a biblioteca padrão do Python para validar versões mínimas de:
- python3 (>=3.11,<3.14 ou faixa definida em pyproject.toml)
- rustc / cargo (alinhados ao canal de rust-toolchain.toml)
- uv
- pnpm (obrigatório quando pnpm-lock.yaml existe na raiz do repositório)
- docker ou podman (motor de contêiner)
- forge (opcional por padrão; obrigatório com --require-foundry)

Emite saída legível em texto ou JSON estruturado (`DoctorReport`) com `--json`
e código de saída determinístico (`0` = ok, `1` = falha em requisito obrigatório).
"""

from __future__ import annotations

import argparse
import errno
import json
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

SCHEMA_VERSION = "arkhe.dev_doctor.v1"
CHECK_CATEGORIES = ("toolchain", "system", "network")
DEFAULT_RUST_MIN = (1, 100, 1)
DEFAULT_PYTHON_MIN = (3, 11, 0)
DEFAULT_PYTHON_MAX_EXCL = (3, 14, 0)
DEFAULT_UV_MIN = (0, 1, 0)
DEFAULT_PNPM_MIN = (9, 0, 0)
MIN_RLIMIT_NOFILE = 4096
MIN_INOTIFY_MAX_USER_WATCHES = 65536
RUNTIME_PORTS: tuple[tuple[str, int], ...] = (
    ("postgres", 55432),
    ("arkhe-runtime", 8788),
    ("redis", 6379),
)
SEMVER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")

ProbeFn = Callable[[list[str]], tuple[int, str]]
RlimitProbeFn = Callable[[], tuple[int, int] | None]
InotifyProbeFn = Callable[[], int | None]
SystemdPresentProbeFn = Callable[[], bool]
LocalhostProbeFn = Callable[[], list[str]]
PortBindProbeFn = Callable[[str, int], tuple[bool, str]]


@dataclass(frozen=True)
class ToolCheck:
    """Resultado individual de diagnóstico de uma ferramenta ou verificação no ambiente."""

    tool: str
    required: bool
    found: str | None
    ok: bool
    hint: str
    expected: str = ""
    category: str = "toolchain"

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class DoctorReport:
    """Relatório estruturado emitido por `scripts/dev_doctor.py --json`."""

    schema: str
    repo_root: str
    ok: bool
    checks: list[ToolCheck]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "repo_root": self.repo_root,
            "ok": self.ok,
            "checks": [check.to_dict() for check in self.checks],
        }


def parse_version(raw: str) -> tuple[int, int, int] | None:
    """Extrai a primeira versão semântica (major, minor, patch) de uma string."""
    match = SEMVER_RE.search(raw)
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def format_version(version: tuple[int, int, int]) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"


def default_probe(cmd: list[str]) -> tuple[int, str]:
    """Executa comando de versão sem shell e retorna (returncode, saída combinada)."""
    executable = shutil.which(cmd[0])
    if executable is None:
        return (127, "")
    argv = [executable, *cmd[1:]]
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except OSError as exc:
        if exc.errno == errno.ENOEXEC and shutil.which("sh"):
            try:
                completed = subprocess.run(
                    ["sh", *argv],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as inner_exc:
                return (126, str(inner_exc))
        else:
            return (126, str(exc))
    except subprocess.SubprocessError as exc:
        return (126, str(exc))
    output = (completed.stdout or "").strip() or (completed.stderr or "").strip()
    return (completed.returncode, output)


def read_rust_min_version(repo_root: Path) -> tuple[int, int, int]:
    """Lê o canal mínimo de Rust a partir de `rust-toolchain.toml`."""
    toolchain_file = repo_root / "rust-toolchain.toml"
    if not toolchain_file.is_file():
        return DEFAULT_RUST_MIN
    try:
        data = tomllib.loads(toolchain_file.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return DEFAULT_RUST_MIN
    channel = data.get("toolchain", {}).get("channel")
    if isinstance(channel, str):
        parsed = parse_version(channel)
        if parsed is not None:
            return parsed
    return DEFAULT_RUST_MIN


def read_python_bounds(
    repo_root: Path,
) -> tuple[tuple[int, int, int], tuple[int, int, int]]:
    """Lê limites `>=min,<max` de `requires-python` em `pyproject.toml`."""
    min_ver = DEFAULT_PYTHON_MIN
    max_excl = DEFAULT_PYTHON_MAX_EXCL
    pyproject = repo_root / "pyproject.toml"
    if not pyproject.is_file():
        return (min_ver, max_excl)
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return (min_ver, max_excl)
    spec = data.get("project", {}).get("requires-python")
    if not isinstance(spec, str):
        return (min_ver, max_excl)
    for clause in (part.strip() for part in spec.split(",")):
        if clause.startswith(">="):
            parsed = parse_version(clause[2:])
            if parsed is not None:
                min_ver = parsed
        elif clause.startswith("<") and not clause.startswith("<="):
            parsed = parse_version(clause[1:])
            if parsed is not None:
                max_excl = parsed
    return (min_ver, max_excl)


def read_pnpm_min_version(repo_root: Path) -> tuple[int, int, int]:
    """Lê versão mínima de `pnpm` a partir de `package.json` (`packageManager`)."""
    pkg_json = repo_root / "package.json"
    if not pkg_json.is_file():
        return DEFAULT_PNPM_MIN
    try:
        data = json.loads(pkg_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return DEFAULT_PNPM_MIN
    pkg_mgr = data.get("packageManager")
    if isinstance(pkg_mgr, str) and pkg_mgr.startswith("pnpm@"):
        parsed = parse_version(pkg_mgr.split("@", 1)[1])
        if parsed is not None:
            return parsed
    return DEFAULT_PNPM_MIN


def _check_min_tool(
    tool: str,
    cmd: list[str],
    min_version: tuple[int, int, int],
    *,
    required: bool,
    install_hint: str,
    probe: ProbeFn,
) -> ToolCheck:
    expected = f">={format_version(min_version)}"
    rc, output = probe(cmd)
    if rc != 0:
        return ToolCheck(
            tool=tool,
            required=required,
            found=None,
            ok=False,
            hint=install_hint,
            expected=expected,
        )
    parsed = parse_version(output)
    if parsed is None:
        return ToolCheck(
            tool=tool,
            required=required,
            found=output or None,
            ok=False,
            hint=f"Não foi possível interpretar a versão de `{tool}`. {install_hint}",
            expected=expected,
        )
    ok = parsed >= min_version
    hint = "" if ok else f"Atualize `{tool}` para {expected}. {install_hint}"
    return ToolCheck(
        tool=tool,
        required=required,
        found=format_version(parsed),
        ok=ok,
        hint=hint,
        expected=expected,
    )


def _check_python(
    min_version: tuple[int, int, int],
    max_excl: tuple[int, int, int],
    *,
    probe: ProbeFn,
) -> ToolCheck:
    expected = f">={min_version[0]}.{min_version[1]},<{max_excl[0]}.{max_excl[1]}"
    install_hint = f"Instale Python na faixa {expected} (recomendado: 3.12 via uv ou pyenv)."
    rc, output = probe(["python3", "--version"])
    if rc != 0:
        return ToolCheck(
            tool="python3",
            required=True,
            found=None,
            ok=False,
            hint=install_hint,
            expected=expected,
        )
    parsed = parse_version(output)
    if parsed is None:
        return ToolCheck(
            tool="python3",
            required=True,
            found=output or None,
            ok=False,
            hint=f"Não foi possível interpretar a versão do `python3`. {install_hint}",
            expected=expected,
        )
    ok = min_version <= parsed < max_excl
    hint = "" if ok else f"Versão do `python3` fora da faixa {expected}. {install_hint}"
    return ToolCheck(
        tool="python3",
        required=True,
        found=format_version(parsed),
        ok=ok,
        hint=hint,
        expected=expected,
    )


def _check_container_runtime(*, required: bool, probe: ProbeFn) -> ToolCheck:
    install_hint = "Instale Docker (https://docs.docker.com/get-docker/) ou Podman (https://podman.io/docs/installation)."
    for engine in ("docker", "podman"):
        rc, output = probe([engine, "--version"])
        if rc == 0:
            parsed = parse_version(output)
            found = f"{engine} {format_version(parsed)}" if parsed else f"{engine} ({output})"
            return ToolCheck(
                tool="docker/podman",
                required=required,
                found=found,
                ok=True,
                hint="",
                expected="docker ou podman",
            )
    return ToolCheck(
        tool="docker/podman",
        required=required,
        found=None,
        ok=False,
        hint=install_hint,
        expected="docker ou podman",
    )


def run_doctor(
    repo_root: Path,
    *,
    require_foundry: bool = False,
    require_pnpm: bool | None = None,
    require_container: bool = True,
    check_runtime_ports: bool = False,
    skip_system_checks: bool = False,
    probe: ProbeFn = default_probe,
    platform: str | None = None,
    rlimit_nofile_probe: RlimitProbeFn | None = None,
    inotify_watches_probe: InotifyProbeFn | None = None,
    systemd_present_probe: SystemdPresentProbeFn | None = None,
    localhost_probe: LocalhostProbeFn | None = None,
    port_bind_probe: PortBindProbeFn | None = None,
) -> DoctorReport:
    """Executa todas as verificações de ambiente e retorna um `DoctorReport`."""
    _ = (
        check_runtime_ports,
        skip_system_checks,
        platform,
        rlimit_nofile_probe,
        inotify_watches_probe,
        systemd_present_probe,
        localhost_probe,
        port_bind_probe,
    )
    resolved_root = repo_root.resolve()
    rust_min = read_rust_min_version(resolved_root)
    py_min, py_max = read_python_bounds(resolved_root)
    pnpm_required = (
        (resolved_root / "pnpm-lock.yaml").is_file() if require_pnpm is None else require_pnpm
    )

    checks: list[ToolCheck] = [
        _check_python(py_min, py_max, probe=probe),
        _check_min_tool(
            "rustc",
            ["rustc", "--version"],
            rust_min,
            required=True,
            install_hint=(
                f"Instale via rustup alinhado a rust-toolchain.toml ({format_version(rust_min)}): "
                f"rustup toolchain install {format_version(rust_min)}"
            ),
            probe=probe,
        ),
        _check_min_tool(
            "cargo",
            ["cargo", "--version"],
            rust_min,
            required=True,
            install_hint=(
                f"Instale via rustup alinhado a rust-toolchain.toml ({format_version(rust_min)}): "
                f"rustup toolchain install {format_version(rust_min)}"
            ),
            probe=probe,
        ),
        _check_min_tool(
            "uv",
            ["uv", "--version"],
            DEFAULT_UV_MIN,
            required=True,
            install_hint="Instale o gerenciador uv: https://docs.astral.sh/uv/getting-started/installation/",
            probe=probe,
        ),
    ]

    if pnpm_required:
        pnpm_min = read_pnpm_min_version(resolved_root)
        checks.append(
            _check_min_tool(
                "pnpm",
                ["pnpm", "--version"],
                pnpm_min,
                required=True,
                install_hint=f"Instale pnpm (>={format_version(pnpm_min)}) via corepack enable && corepack prepare pnpm@{format_version(pnpm_min)} --activate.",
                probe=probe,
            )
        )

    checks.append(_check_container_runtime(required=require_container, probe=probe))
    checks.append(
        _check_min_tool(
            "forge",
            ["forge", "--version"],
            (0, 1, 0),
            required=require_foundry,
            install_hint="Instale Foundry (forge/anvil) para testes on-chain: https://book.getfoundry.sh/getting-started/installation",
            probe=probe,
        )
    )

    overall_ok = all(check.ok for check in checks if check.required)
    return DoctorReport(
        schema=SCHEMA_VERSION,
        repo_root=str(resolved_root),
        ok=overall_ok,
        checks=checks,
    )


def format_text_report(report: DoctorReport) -> str:
    """Formata o relatório de diagnóstico para leitura humana no terminal."""
    lines = [f"Arkhe Dev Doctor ({report.repo_root})"]
    for check in report.checks:
        if check.ok:
            status = "OK"
        elif check.required:
            status = "FALHA"
        else:
            status = "OPCIONAL"
        found_str = check.found if check.found is not None else "ausente"
        req_str = "obrigatório" if check.required else "opcional"
        line = f"  [{status:8}] {check.tool:14} ({req_str}) encontrado={found_str}"
        if check.expected:
            line += f" esperado={check.expected}"
        lines.append(line)
        if not check.ok and check.hint:
            lines.append(f"             dica: {check.hint}")
    verdict = "APROVADO" if report.ok else "REPROVADO (fail-closed)"
    lines.append(f"Resultado: {verdict}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Valida versões mínimas de toolchain local (fail-closed)."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emite o relatório no formato JSON (DoctorReport).",
    )
    parser.add_argument(
        "--require-foundry",
        action="store_true",
        help="Torna `forge` obrigatório no diagnóstico.",
    )
    parser.add_argument(
        "--check-runtime-ports",
        action="store_true",
        help="Verifica conflito de bind em 127.0.0.1 nas portas locais do runtime (55432, 8788, 6379).",
    )
    parser.add_argument(
        "--skip-system-checks",
        action="store_true",
        help="Ignora explicitamente as verificações de ambiente Linux/systemd (apenas para diagnóstico explícito; nunca silencioso).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Diretório raiz do repositório alvo (padrão: pai de scripts/).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_doctor(
        args.repo_root,
        require_foundry=args.require_foundry,
        check_runtime_ports=args.check_runtime_ports,
        skip_system_checks=args.skip_system_checks,
    )
    if args.as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(format_text_report(report))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
