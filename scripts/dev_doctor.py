#!/usr/bin/env python3
"""Diagnóstico fail-closed de toolchain, sistema e rede local (golden path `make doctor`).

Usa apenas a biblioteca padrão do Python para validar:
- python3 (>=3.11,<3.14 ou faixa definida em pyproject.toml)
- rustc / cargo (alinhados ao canal de rust-toolchain.toml)
- uv
- pnpm (obrigatório quando pnpm-lock.yaml existe na raiz do repositório)
- docker ou podman (binário e acesso real ao daemon via `info`)
- forge (opcional por padrão; obrigatório com --require-foundry)
- ambiente Linux/systemd (`RLIMIT_NOFILE`, `fs.inotify.max_user_watches`, `systemctl is-system-running`)
- rede local (`localhost -> 127.0.0.1` e conflitos de porta loopback sob `--check-runtime-ports`)

Emite saída legível em texto ou JSON estruturado (`DoctorReport`) com `--json`
e código de saída determinístico (`0` = ok, `1` = falha em requisito obrigatório).
"""

from __future__ import annotations

import argparse
import errno
import json
import re
import shutil
import socket
import subprocess
import sys
import tomllib
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

try:
    import resource
except ImportError:  # pragma: no cover - plataformas sem módulo POSIX resource
    resource = None  # type: ignore[assignment]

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


def default_rlimit_nofile_probe() -> tuple[int, int] | None:
    """Lê os limites (soft, hard) de `RLIMIT_NOFILE` no processo atual."""
    if resource is None or not hasattr(resource, "RLIMIT_NOFILE"):
        return None
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return None
    return (int(soft), int(hard))


def default_inotify_watches_probe() -> int | None:
    """Lê `/proc/sys/fs/inotify/max_user_watches` quando presente no host Linux."""
    inotify_path = Path("/proc/sys/fs/inotify/max_user_watches")
    if not inotify_path.is_file():
        return None
    try:
        return int(inotify_path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return -1


def default_systemd_present_probe() -> bool:
    """Retorna True quando o host foi inicializado com systemd (`/run/systemd/system`)."""
    return Path("/run/systemd/system").is_dir()


def default_localhost_probe() -> list[str]:
    """Resolve `localhost` para endereços IPv4 via `socket.getaddrinfo`."""
    try:
        infos = socket.getaddrinfo("localhost", None, socket.AF_INET)
    except OSError:
        return []
    return sorted({str(info[4][0]) for info in infos})


def default_port_bind_probe(host: str, port: int) -> tuple[bool, str]:
    """Valida se a porta TCP em `host` está livre tentando `socket.bind`."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((host, port))
        return (True, "")
    except OSError as exc:
        return (False, exc.strerror or str(exc))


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
    unreachable: tuple[str, str, str] | None = None
    for engine in ("docker", "podman"):
        rc_ver, out_ver = probe([engine, "--version"])
        if rc_ver != 0:
            continue
        parsed = parse_version(out_ver)
        found_ver = f"{engine} {format_version(parsed)}" if parsed else f"{engine} ({out_ver})"
        rc_info, out_info = probe([engine, "info"])
        if rc_info == 0:
            return ToolCheck(
                tool="docker/podman",
                required=required,
                found=found_ver,
                ok=True,
                hint="",
                expected="docker ou podman (daemon acessível)",
                category="toolchain",
            )
        if unreachable is None:
            unreachable = (engine, found_ver, out_info)
    if unreachable is not None:
        engine, found_ver, detail = unreachable
        detail_line = detail.splitlines()[0].strip() if detail.strip() else "sem resposta do daemon"
        return ToolCheck(
            tool="docker/podman",
            required=required,
            found=f"{found_ver} (daemon inacessível)",
            ok=False,
            hint=(
                f"Binário `{engine}` encontrado, mas `{engine} info` falhou ({detail_line}). "
                "Inicie o daemon de contêiner ou verifique as permissões do socket."
            ),
            expected="docker ou podman (daemon acessível)",
            category="toolchain",
        )
    return ToolCheck(
        tool="docker/podman",
        required=required,
        found=None,
        ok=False,
        hint=install_hint,
        expected="docker ou podman (daemon acessível)",
        category="toolchain",
    )


def _check_linux_system(
    *,
    active_platform: str,
    skip_system_checks: bool,
    probe: ProbeFn,
    rlimit_nofile_probe: RlimitProbeFn,
    inotify_watches_probe: InotifyProbeFn,
    systemd_present_probe: SystemdPresentProbeFn,
) -> list[ToolCheck]:
    if skip_system_checks:
        return [
            ToolCheck(
                tool="system-checks",
                required=False,
                found="ignorado (--skip-system-checks)",
                ok=False,
                hint=(
                    "Verificações Linux/systemd ignoradas explicitamente via "
                    "--skip-system-checks (apenas para diagnóstico explícito)."
                ),
                expected="verificações de sistema ativas",
                category="system",
            )
        ]
    if not active_platform.startswith("linux"):
        return []

    checks: list[ToolCheck] = []

    limits = rlimit_nofile_probe()
    if limits is None:
        checks.append(
            ToolCheck(
                tool="linux:nofile",
                required=True,
                found=None,
                ok=False,
                hint=f"Não foi possível ler RLIMIT_NOFILE; garanta limite >={MIN_RLIMIT_NOFILE}.",
                expected=f">={MIN_RLIMIT_NOFILE}",
                category="system",
            )
        )
    else:
        soft, hard = limits
        unlimited = soft < 0 or (resource is not None and soft == resource.RLIM_INFINITY)
        ok_nofile = unlimited or soft >= MIN_RLIMIT_NOFILE
        found_nofile = "ilimitado" if unlimited else f"soft={soft}, hard={hard}"
        hint_nofile = (
            ""
            if ok_nofile
            else (
                f"Aumente RLIMIT_NOFILE para >={MIN_RLIMIT_NOFILE} "
                f"(ex.: `ulimit -n {MIN_RLIMIT_NOFILE}` ou `/etc/security/limits.conf`)."
            )
        )
        checks.append(
            ToolCheck(
                tool="linux:nofile",
                required=True,
                found=found_nofile,
                ok=ok_nofile,
                hint=hint_nofile,
                expected=f">={MIN_RLIMIT_NOFILE}",
                category="system",
            )
        )

    watches = inotify_watches_probe()
    if watches is None:
        checks.append(
            ToolCheck(
                tool="linux:inotify",
                required=False,
                found="indisponível",
                ok=False,
                hint="Arquivo /proc/sys/fs/inotify/max_user_watches ausente neste ambiente.",
                expected=f">={MIN_INOTIFY_MAX_USER_WATCHES}",
                category="system",
            )
        )
    elif watches < 0:
        checks.append(
            ToolCheck(
                tool="linux:inotify",
                required=True,
                found="ilegível",
                ok=False,
                hint="Não foi possível interpretar /proc/sys/fs/inotify/max_user_watches.",
                expected=f">={MIN_INOTIFY_MAX_USER_WATCHES}",
                category="system",
            )
        )
    else:
        ok_inotify = watches >= MIN_INOTIFY_MAX_USER_WATCHES
        hint_inotify = (
            ""
            if ok_inotify
            else (
                f"Aumente fs.inotify.max_user_watches para >={MIN_INOTIFY_MAX_USER_WATCHES}: "
                f"`sudo sysctl -w fs.inotify.max_user_watches={MIN_INOTIFY_MAX_USER_WATCHES}`."
            )
        )
        checks.append(
            ToolCheck(
                tool="linux:inotify",
                required=True,
                found=str(watches),
                ok=ok_inotify,
                hint=hint_inotify,
                expected=f">={MIN_INOTIFY_MAX_USER_WATCHES}",
                category="system",
            )
        )

    if not systemd_present_probe():
        checks.append(
            ToolCheck(
                tool="linux:systemd",
                required=False,
                found="OPCIONAL/container (PID 1 sem systemd)",
                ok=False,
                hint="systemd não gerencia o PID 1 neste ambiente (contêiner ou init alternativo).",
                expected="running",
                category="system",
            )
        )
    else:
        rc_sys, out_sys = probe(["systemctl", "is-system-running"])
        state = out_sys.strip().splitlines()[0].strip() if out_sys.strip() else ""
        ok_sys = rc_sys == 0 and state == "running"
        found_sys = state or f"erro (rc={rc_sys})"
        hint_sys = (
            ""
            if ok_sys
            else (
                "systemd não está em estado saudável (`running`). "
                "Inspecione unidades com falha via `systemctl --failed`."
            )
        )
        checks.append(
            ToolCheck(
                tool="linux:systemd",
                required=True,
                found=found_sys,
                ok=ok_sys,
                hint=hint_sys,
                expected="running",
                category="system",
            )
        )

    return checks


def _check_network(
    *,
    check_runtime_ports: bool,
    localhost_probe: LocalhostProbeFn,
    port_bind_probe: PortBindProbeFn,
) -> list[ToolCheck]:
    addrs = localhost_probe()
    ok_localhost = "127.0.0.1" in addrs
    found_localhost = "127.0.0.1" if ok_localhost else (", ".join(addrs) if addrs else None)
    hint_localhost = (
        ""
        if ok_localhost
        else "Configure `127.0.0.1 localhost` em `/etc/hosts` para garantir resolução loopback local."
    )
    checks: list[ToolCheck] = [
        ToolCheck(
            tool="net:localhost",
            required=True,
            found=found_localhost,
            ok=ok_localhost,
            hint=hint_localhost,
            expected="127.0.0.1",
            category="network",
        )
    ]

    if check_runtime_ports:
        for service, port in RUNTIME_PORTS:
            available, detail = port_bind_probe("127.0.0.1", port)
            found_port = "livre (127.0.0.1)" if available else f"em uso ({detail or 'conflito'})"
            hint_port = (
                ""
                if available
                else (
                    f"Porta local 127.0.0.1:{port} ({service}) já está ocupada. "
                    "Libere a porta ou ajuste a configuração antes de iniciar o runtime."
                )
            )
            checks.append(
                ToolCheck(
                    tool=f"net:port-{port}",
                    required=True,
                    found=found_port,
                    ok=available,
                    hint=hint_port,
                    expected=f"127.0.0.1:{port} disponível ({service})",
                    category="network",
                )
            )

    return checks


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
    active_platform = sys.platform if platform is None else platform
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

    checks.extend(
        _check_linux_system(
            active_platform=active_platform,
            skip_system_checks=skip_system_checks,
            probe=probe,
            rlimit_nofile_probe=(
                default_rlimit_nofile_probe if rlimit_nofile_probe is None else rlimit_nofile_probe
            ),
            inotify_watches_probe=(
                default_inotify_watches_probe
                if inotify_watches_probe is None
                else inotify_watches_probe
            ),
            systemd_present_probe=(
                default_systemd_present_probe
                if systemd_present_probe is None
                else systemd_present_probe
            ),
        )
    )
    checks.extend(
        _check_network(
            check_runtime_ports=check_runtime_ports,
            localhost_probe=(
                default_localhost_probe if localhost_probe is None else localhost_probe
            ),
            port_bind_probe=(
                default_port_bind_probe if port_bind_probe is None else port_bind_probe
            ),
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
        line = f"  [{status:8}] [{check.category:9}] {check.tool:16} ({req_str}) encontrado={found_str}"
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
