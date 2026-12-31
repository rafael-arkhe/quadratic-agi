"""Executor REPL Python/SQL efêmero com isolamento OS-level (Landlock/Firecracker + CLONE_NEWNET).

Implementa o protocolo `SandboxExecutor` de `agi_core.langgraph_contract` e fornece
integração direta com `ToolCapabilityPolicy` no `LangGraphRunner`:
- `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS` (egress zero e mounts read-only).
- `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_FSIZE=0`, `RLIMIT_NOFILE` e timeout rígido.
- Diretório temporário efêmero read-only (`0o500`) destruído ao término.
- Verificação fail-closed (`SandboxUnavailableError`) quando o kernel não suporta
  Landlock LSM (ABI >= 4) em produção ou quando `firecracker-microvm` é solicitado
  sem driver Firecracker/jailer real conectado.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agi_core.langgraph_contract import (
    CODE_INTERPRETER_PYTHON_CAPABILITY,
    CODE_INTERPRETER_SQL_CAPABILITY,
    MIN_LANDLOCK_ABI_VERSION,
    LangGraphContractError,
    SandboxExecReceipt,
    SandboxExecSpec,
    SandboxExecutor,
    SandboxUnavailableError,
    canonical_json_dumps,
)

DEFAULT_SANDBOX_POLICY_DIGEST_DOMAIN: bytes = b"ARKHE:SANDBOX:OS_POLICY:v1\x00"
_SYS_LANDLOCK_CREATE_RULESET: int = 444
_LANDLOCK_CREATE_RULESET_VERSION: int = 1 << 0

_CHILD_BOOTSTRAP_SCRIPT: str = r"""
import ctypes
import errno
import json
import math
import os
import resource
import signal
import sqlite3
import sys
import unicodedata

# Contrato normativo F0.1 do bootstrap do sandbox:
# rejeita constantes não-finitas, overflow IEEE-754 (1e309/-1e309),
# surrogates UTF-8 isolados (\uD800..\uDFFF) e chaves duplicadas/colisões NFC.
def _reject_non_finite_json_constant(token: str) -> None:
    raise SystemExit(
        f"FAIL_CLOSED: constante JSON não-finita proibida no bootstrap do sandbox: {token!r}"
    )


def _parse_strict_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise SystemExit(
            "FAIL_CLOSED: literal float JSON não finito (overflow IEEE-754) "
            f"proibido no bootstrap do sandbox: {token!r}"
        )
    return val


def _validate_strict_utf8_tree(value) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            try:
                item.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise SystemExit(
                    "FAIL_CLOSED: surrogate UTF-8 isolado proibido no bootstrap do sandbox: "
                    f"{exc}"
                ) from None
        elif isinstance(item, dict):
            for k, v in item.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(item, list):
            stack.extend(item)


def _strict_object_pairs_hook(pairs):
    result = {}
    for k, v in pairs:
        normalized = unicodedata.normalize("NFC", k)
        if normalized in result:
            raise SystemExit(
                f"FAIL_CLOSED: chave JSON duplicada ou colisão NFC no bootstrap do sandbox: {k!r}"
            )
        result[normalized] = v
    return result


raw_stdin = sys.stdin.read()
try:
    raw_stdin.encode("utf-8", errors="strict")
except UnicodeEncodeError as exc:
    raise SystemExit(
        f"FAIL_CLOSED: entrada JSON contém surrogate UTF-8 isolado no bootstrap do sandbox: {exc}"
    ) from None

try:
    payload = json.loads(
        raw_stdin,
        parse_constant=_reject_non_finite_json_constant,
        parse_float=_parse_strict_finite_float,
        object_pairs_hook=_strict_object_pairs_hook,
    )
except json.JSONDecodeError as exc:
    raise SystemExit(
        f"FAIL_CLOSED: payload JSON inválido no bootstrap do sandbox: {exc}"
    ) from None

_validate_strict_utf8_tree(payload)

if not isinstance(payload, dict):
    raise SystemExit(
        "FAIL_CLOSED: payload do bootstrap do sandbox deve ser um objeto JSON"
    )

_ALLOWED_BOOTSTRAP_KEYS = frozenset(
    {
        "workspace_dir",
        "max_memory_bytes",
        "max_cpu_seconds",
        "apply_landlock",
        "language",
        "code",
        "sql_schema_statements",
    }
)
_REQUIRED_BOOTSTRAP_KEYS = frozenset(
    {
        "workspace_dir",
        "max_memory_bytes",
        "max_cpu_seconds",
        "apply_landlock",
        "language",
        "code",
    }
)
payload_keys = set(payload.keys())
unknown_keys = sorted(payload_keys - _ALLOWED_BOOTSTRAP_KEYS)
if unknown_keys:
    raise SystemExit(
        f"FAIL_CLOSED: chaves desconhecidas no bootstrap do sandbox: {unknown_keys!r}"
    )
missing_keys = sorted(_REQUIRED_BOOTSTRAP_KEYS - payload_keys)
if missing_keys:
    raise SystemExit(
        f"FAIL_CLOSED: chaves obrigatórias ausentes no bootstrap do sandbox: {missing_keys!r}"
    )

raw_apply_landlock = payload["apply_landlock"]
if not isinstance(raw_apply_landlock, bool):
    raise SystemExit(
        "FAIL_CLOSED: campo apply_landlock deve ser booleano estrito, "
        f"recebido {type(raw_apply_landlock).__name__!r}"
    )

workspace_dir = payload["workspace_dir"]
max_memory_bytes = int(payload["max_memory_bytes"])
max_cpu_seconds = int(payload["max_cpu_seconds"])
apply_landlock = raw_apply_landlock
language = payload["language"]
code = payload["code"]
sql_schema_statements = payload.get("sql_schema_statements", [])

libc = ctypes.CDLL("libc.so.6", use_errno=True)

# 1. Impede escalonamento de privilégios antes de isolar namespaces/Landlock.
PR_SET_NO_NEW_PRIVS = 38
if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
    raise SystemExit(f"FAIL_CLOSED: prctl(PR_SET_NO_NEW_PRIVS) falhou errno={ctypes.get_errno()}")

# 2. Isolamento de rede (CLONE_NEWNET = egress zero) e mount namespace (CLONE_NEWNS).
CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
CLONE_NEWNS = 0x00020000
if libc.unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS) != 0:
    raise SystemExit(f"FAIL_CLOSED: unshare(USER|NET|NS) falhou errno={ctypes.get_errno()}")

# 3. Remonta diretório efêmero e diretórios temporários comuns como read-only,
# preservando as flags de montagem existentes (`statvfs.f_flag`).
# Sob AppArmor/userns (ex.: runners ubuntu-26.04), `mount()` pode retornar EACCES/EPERM:
# somente quando `apply_landlock=True` prosseguimos para o passo 4 (`landlock_restrict_self`
# obrigatório, fail-closed se falhar); quando `apply_landlock=False`, falha fechado aqui.
MS_RDONLY = 1
MS_NOSUID = 2
MS_NODEV = 4
MS_NOEXEC = 8
MS_SYNCHRONOUS = 16
MS_REMOUNT = 32
MS_NOATIME = 1024
MS_NODIRATIME = 2048
MS_BIND = 4096
MS_RELATIME = 1 << 21
ST_RELATIME = getattr(os, "ST_RELATIME", 4096)
_PRESERVED_MOUNT_MASK = (
    MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_SYNCHRONOUS | MS_NOATIME | MS_NODIRATIME
)
remount_ro_enforced = True
for idx, target in enumerate((workspace_dir, "/tmp", "/var/tmp", "/dev/shm")):
    if not os.path.isdir(target):
        continue
    existing_f_flag = os.statvfs(target).f_flag
    preserved_flags = existing_f_flag & _PRESERVED_MOUNT_MASK
    if existing_f_flag & ST_RELATIME:
        preserved_flags |= MS_RELATIME
    bpath = target.encode("utf-8")
    ctypes.set_errno(0)
    remount_errno = 0
    r1 = libc.mount(bpath, bpath, None, MS_BIND, None)
    if r1 != 0:
        remount_errno = ctypes.get_errno()
    else:
        ctypes.set_errno(0)
        r2 = libc.mount(
            None,
            bpath,
            None,
            MS_BIND | MS_REMOUNT | MS_RDONLY | preserved_flags,
            None,
        )
        if r2 != 0:
            remount_errno = ctypes.get_errno()
    if idx < 2 and remount_errno != 0:
        remount_ro_enforced = False
        if not apply_landlock or remount_errno not in (errno.EACCES, errno.EPERM):
            raise SystemExit(
                f"FAIL_CLOSED: remount read-only falhou para {target} errno={remount_errno}"
            )

# 4. Aplica Landlock LSM read-only quando kernel suporta ABI >= 4.
landlock_ro_enforced = False
if apply_landlock:
    class LandlockRulesetAttr(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64)]

    class LandlockPathBeneathAttr(ctypes.Structure):
        _fields_ = [
            ("allowed_access", ctypes.c_uint64),
            ("parent_fd", ctypes.c_int32),
        ]

    SYS_LANDLOCK_CREATE_RULESET = 444
    SYS_LANDLOCK_ADD_RULE = 445
    SYS_LANDLOCK_RESTRICT_SELF = 446
    LANDLOCK_RULE_PATH_BENEATH = 1

    ACCESS_EXECUTE = 1 << 0
    ACCESS_WRITE_FILE = 1 << 1
    ACCESS_READ_FILE = 1 << 2
    ACCESS_READ_DIR = 1 << 3
    ACCESS_REMOVE_DIR = 1 << 4
    ACCESS_REMOVE_FILE = 1 << 5
    ACCESS_MAKE_CHAR = 1 << 6
    ACCESS_MAKE_DIR = 1 << 7
    ACCESS_MAKE_REG = 1 << 8
    ACCESS_MAKE_SOCK = 1 << 9
    ACCESS_MAKE_FIFO = 1 << 10
    ACCESS_MAKE_BLOCK = 1 << 11
    ACCESS_MAKE_SYM = 1 << 12
    ACCESS_REFER = 1 << 13
    ACCESS_TRUNCATE = 1 << 14

    HANDLED_FS = (
        ACCESS_EXECUTE
        | ACCESS_WRITE_FILE
        | ACCESS_READ_FILE
        | ACCESS_READ_DIR
        | ACCESS_REMOVE_DIR
        | ACCESS_REMOVE_FILE
        | ACCESS_MAKE_CHAR
        | ACCESS_MAKE_DIR
        | ACCESS_MAKE_REG
        | ACCESS_MAKE_SOCK
        | ACCESS_MAKE_FIFO
        | ACCESS_MAKE_BLOCK
        | ACCESS_MAKE_SYM
        | ACCESS_REFER
        | ACCESS_TRUNCATE
    )
    READ_ONLY_ACCESS = ACCESS_EXECUTE | ACCESS_READ_FILE | ACCESS_READ_DIR

    attr = LandlockRulesetAttr(handled_access_fs=HANDLED_FS)
    ruleset_fd = libc.syscall(
        SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.sizeof(attr), 0
    )
    if ruleset_fd < 0:
        raise SystemExit(
            f"FAIL_CLOSED: landlock_create_ruleset falhou errno={ctypes.get_errno()}"
        )
    try:
        ro_paths = {
            "/usr",
            "/lib",
            "/lib64",
            "/bin",
            "/etc",
            "/opt",
            sys.prefix,
            sys.base_prefix,
            workspace_dir,
        }
        for path in sorted(ro_paths):
            if not os.path.exists(path):
                continue
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = LandlockPathBeneathAttr(allowed_access=READ_ONLY_ACCESS, parent_fd=fd)
                rc = libc.syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    ctypes.byref(rule),
                    0,
                )
                if rc != 0:
                    raise SystemExit(
                        f"FAIL_CLOSED: landlock_add_rule falhou para {path} errno={ctypes.get_errno()}"
                    )
            finally:
                os.close(fd)
        if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0) != 0:
            raise SystemExit(
                f"FAIL_CLOSED: landlock_restrict_self falhou errno={ctypes.get_errno()}"
            )
        landlock_ro_enforced = True
    finally:
        os.close(ruleset_fd)

if (apply_landlock and not landlock_ro_enforced) or not (
    remount_ro_enforced or landlock_ro_enforced
):
    raise SystemExit(
        "FAIL_CLOSED: nenhuma barreira kernel-level read-only (Landlock LSM ou remount bind ro) ativa."
    )

# 5. Aplica limites rígidos de recursos do SO (memória, CPU, tamanho de arquivo e FDs).
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_CPU, (max_cpu_seconds, max_cpu_seconds))
resource.setrlimit(resource.RLIMIT_AS, (max_memory_bytes, max_memory_bytes))
resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))

# 6. Executa payload isolado (Python ou SQLite in-memory).
if language == "python":
    exec(compile(code, "<arkhe-sandbox>", "exec"), {"__name__": "__main__"})
elif language == "sql":
    conn = sqlite3.connect(":memory:")
    try:
        cur = conn.cursor()
        for stmt in sql_schema_statements:
            cur.execute(stmt)
        cur.execute(code)
        if cur.description is not None:
            columns = [desc[0] for desc in cur.description]
            rows = [list(row) for row in cur.fetchall()]
            try:
                print(
                    json.dumps(
                        {"columns": columns, "rows": rows},
                        sort_keys=True,
                        allow_nan=False,
                    )
                )
            except ValueError as exc:
                raise SystemExit(
                    f"FAIL_CLOSED: resultado SQL contém constante JSON não-finita (NaN/Infinity): {exc}"
                ) from None
        else:
            conn.commit()
            try:
                print(
                    json.dumps(
                        {"rowcount": cur.rowcount},
                        sort_keys=True,
                        allow_nan=False,
                    )
                )
            except ValueError as exc:
                raise SystemExit(
                    f"FAIL_CLOSED: metadado SQL contém constante JSON não-finita (NaN/Infinity): {exc}"
                ) from None
    finally:
        conn.close()
else:
    raise SystemExit(f"FAIL_CLOSED: linguagem não suportada: {language!r}")
"""


@dataclass(frozen=True)
class KernelSandboxCapabilities:
    """Capacidades reais de isolamento reportadas pelo kernel Linux do host."""

    landlock_abi_version: int | None
    landlock_supported: bool
    firecracker_available: bool
    linux_namespaces_supported: bool


def probe_kernel_sandbox_capabilities() -> KernelSandboxCapabilities:
    """Inspeciona o kernel atual para suporte a Landlock LSM (ABI >= 4), Firecracker e namespaces."""
    is_linux = sys.platform.startswith("linux")
    landlock_abi: int | None = None
    landlock_supported = False
    firecracker_available = False

    if is_linux:
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            abi = int(
                libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, 0, 0, _LANDLOCK_CREATE_RULESET_VERSION)
            )
            if abi > 0:
                landlock_abi = abi
                landlock_supported = abi >= MIN_LANDLOCK_ABI_VERSION
        except OSError:
            landlock_abi = None
            landlock_supported = False

        firecracker_available = (
            os.access("/dev/kvm", os.R_OK | os.W_OK)
            and shutil.which("firecracker") is not None
            and shutil.which("jailer") is not None
        )

    return KernelSandboxCapabilities(
        landlock_abi_version=landlock_abi,
        landlock_supported=landlock_supported,
        firecracker_available=firecracker_available,
        linux_namespaces_supported=is_linux,
    )


def _default_policy_digest_sha256() -> str:
    policy = {
        "allow_network": False,
        "flags": [
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
        ],
        "min_landlock_abi": MIN_LANDLOCK_ABI_VERSION,
        "read_only_fs": True,
    }
    encoded = canonical_json_dumps(policy).encode("utf-8")
    return hashlib.sha256(DEFAULT_SANDBOX_POLICY_DIGEST_DOMAIN + encoded).hexdigest()


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _serialize_child_payload(payload: Mapping[str, Any]) -> str:
    """Serializa o payload de bootstrap do subprocesso em JSON estrito (`allow_nan=False`)."""
    try:
        return json.dumps(payload, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: payload do subprocesso não serializável em JSON estrito: {exc}"
        ) from exc


class LandlockCodeInterpreter:
    """Executor REPL Python/SQL efêmero com isolamento OS-level e fail-closed em produção."""

    def __init__(
        self,
        *,
        capability_probe: Callable[[], KernelSandboxCapabilities] | None = None,
        policy_digest_sha256: str | None = None,
        python_executable: str | None = None,
    ) -> None:
        self._capability_probe = capability_probe or probe_kernel_sandbox_capabilities
        self._policy_digest_sha256 = policy_digest_sha256 or _default_policy_digest_sha256()
        self._python_executable = python_executable or sys.executable

    def _resolve_isolation_backend(self, spec: SandboxExecSpec) -> str:
        if spec.isolation_backend == "firecracker-microvm":
            raise SandboxUnavailableError(
                "FAIL_CLOSED: backend 'firecracker-microvm' não possui driver Firecracker/jailer "
                "real conectado em LandlockCodeInterpreter; execução sem isolamento proibida."
            )

        caps = self._capability_probe()
        if spec.target_environment == "production":
            if caps.landlock_supported:
                return "landlock-lsm"
            raise SandboxUnavailableError(
                "FAIL_CLOSED: Landlock LSM (ABI >= 4) indisponível no kernel em produção e "
                "driver Firecracker microVM não conectado; "
                f"ABI detectada={caps.landlock_abi_version!r}; fallback permissivo proibido."
            )

        # Ambiente não-produção (`ci`): usa Landlock LSM se suportado; caso contrário,
        # exige isolamento real por namespaces Linux (CLONE_NEWNET + CLONE_NEWNS) + rlimits.
        if spec.isolation_backend == "landlock-lsm":
            if caps.landlock_supported:
                return "landlock-lsm"
            raise SandboxUnavailableError(
                "FAIL_CLOSED: Landlock LSM (ABI >= 4) solicitado explicitamente, mas indisponível; "
                f"ABI detectada={caps.landlock_abi_version!r}."
            )
        if caps.landlock_supported:
            return "landlock-lsm"
        if caps.linux_namespaces_supported:
            return "linux-ns-rlimit-ci"
        raise SandboxUnavailableError(
            "FAIL_CLOSED: isolamento OS-level por namespaces Linux indisponível neste host."
        )

    def execute(self, spec: SandboxExecSpec) -> SandboxExecReceipt:
        """Executa código Python ou SQL em subprocesso efêmero isolado e emite recibo determinístico."""
        if not isinstance(spec, SandboxExecSpec):
            raise LangGraphContractError("FAIL_CLOSED: spec deve ser instância de SandboxExecSpec.")
        backend = self._resolve_isolation_backend(spec)
        if backend == "firecracker-microvm":
            raise SandboxUnavailableError(
                "FAIL_CLOSED: driver real de Firecracker microVM não conectado."
            )
        apply_landlock = backend == "landlock-lsm"

        with tempfile.TemporaryDirectory(prefix="arkhe-code-interpreter-") as td:
            workspace_path = Path(td)
            os.chmod(workspace_path, 0o500)
            try:
                child_payload = _serialize_child_payload(
                    {
                        "apply_landlock": apply_landlock,
                        "code": spec.code,
                        "language": spec.language,
                        "max_cpu_seconds": spec.max_cpu_seconds,
                        "max_memory_bytes": spec.max_memory_bytes,
                        "sql_schema_statements": list(spec.sql_schema_statements),
                        "workspace_dir": str(workspace_path),
                    }
                )
                child_env = {
                    "HOME": str(workspace_path),
                    "LC_ALL": "C.UTF-8",
                    "PATH": "/usr/bin:/bin",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "TMPDIR": str(workspace_path),
                }
                timed_out = False
                try:
                    completed = subprocess.run(
                        [self._python_executable, "-I", "-c", _CHILD_BOOTSTRAP_SCRIPT],
                        input=child_payload,
                        capture_output=True,
                        text=True,
                        cwd=str(workspace_path),
                        env=child_env,
                        timeout=spec.timeout_seconds,
                        check=False,
                    )
                    stdout = _truncate_utf8(completed.stdout, spec.max_output_bytes)
                    stderr = _truncate_utf8(completed.stderr, spec.max_output_bytes)
                    exit_code = int(completed.returncode)
                except subprocess.TimeoutExpired as exc:
                    timed_out = True
                    raw_out = (
                        exc.stdout.decode("utf-8", errors="replace")
                        if isinstance(exc.stdout, bytes)
                        else (exc.stdout or "")
                    )
                    raw_err = (
                        exc.stderr.decode("utf-8", errors="replace")
                        if isinstance(exc.stderr, bytes)
                        else (exc.stderr or "")
                    )
                    stdout = _truncate_utf8(raw_out, spec.max_output_bytes)
                    stderr = _truncate_utf8(
                        (raw_err + "\n" if raw_err else "")
                        + "FAIL_CLOSED: timeout rígido excedido.",
                        spec.max_output_bytes,
                    )
                    exit_code = -9
            finally:
                os.chmod(workspace_path, 0o700)

        return SandboxExecReceipt(
            code_sha256=spec.code_sha256,
            stdout_sha256=hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            stderr_sha256=hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
            limits=spec.limits_dict(),
            isolation_backend=backend,
            exit_code=exit_code,
            timed_out=timed_out,
            stdout=stdout,
            stderr=stderr,
            policy_digest_sha256=self._policy_digest_sha256,
        )


def build_code_interpreter_tool_executor(
    interpreter: SandboxExecutor | None = None,
    *,
    tool_name: str = "code_interpreter",
    default_target_environment: str = "production",
    default_isolation_backend: str = "auto",
) -> Callable[[str, Mapping[str, Any]], Mapping[str, Any]]:
    """Cria `tool_executor` compatível com `LangGraphRunner` e `ToolCapabilityPolicy`.

    `default_target_environment` e `default_isolation_backend` são parâmetros de
    infraestrutura controlados exclusivamente pelo host e nunca podem ser
    sobrescritos pelos `arguments` da ferramenta.
    """
    executor = interpreter or LandlockCodeInterpreter()

    def _execute_tool(called_tool: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        if called_tool != tool_name:
            raise LangGraphContractError(
                f"FAIL_CLOSED: ferramenta inesperada no executor de sandbox: {called_tool!r}."
            )
        spec = SandboxExecSpec.from_tool_arguments(
            arguments,
            target_environment=default_target_environment,
            isolation_backend=default_isolation_backend,
        )
        receipt = executor.execute(spec)
        return receipt.to_canonical_dict()

    return _execute_tool


__all__ = [
    "CODE_INTERPRETER_PYTHON_CAPABILITY",
    "CODE_INTERPRETER_SQL_CAPABILITY",
    "DEFAULT_SANDBOX_POLICY_DIGEST_DOMAIN",
    "KernelSandboxCapabilities",
    "LandlockCodeInterpreter",
    "SandboxExecReceipt",
    "SandboxExecSpec",
    "SandboxExecutor",
    "SandboxUnavailableError",
    "build_code_interpreter_tool_executor",
    "probe_kernel_sandbox_capabilities",
]
