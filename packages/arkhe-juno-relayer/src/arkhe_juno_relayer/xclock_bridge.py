"""Adaptador off-chain fail-closed entre `xclock-heartbeat-supervisor` (Juno) e `SafetyPlane.recordHeartbeat` (EVM).

Alinhado ao contrato CosmWasm `contracts/cosmwasm/xclock-heartbeat-supervisor/src/msg.rs`
(`QueryMsg::JailRecoveryCapability {}` e `QueryMsg::EvaluateLivenessEnvelope { now_secs }`)
e à ABI canônica `SafetyPlane.json` (`recordHeartbeat(uint64,uint64,bytes32)`).
"""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import os
import subprocess
import time
import urllib.error
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, TypeVar, cast, runtime_checkable

import httpx

from .crypto import keccak256
from .errors import REJECTED_INDETERMINATE, REJECTED_RPC_UNAVAILABLE, RelayerRejectionError
from .juno_skill_mcp import strict_json_loads
from .messages_ptbr import format_operator_message
from .transport import (
    DEFAULT_NODE,
    DEFAULT_TIMEOUT_SECONDS,
    XCLOCK_DECISION_HEALTHY,
    ZERO_PROOF_HASH,
    CommandResult,
    CommandRunner,
    EnvCommandRunner,
    JailRecoveryCapability,
    JunoReceiptAnchorClient,
    LivenessEnvelopeSnapshot,
)

DEFAULT_XCLOCK_LCD_URL = "https://lcd.uni.junonetwork.io"
DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 15.0
DEFAULT_CAST_BIN = "cast"
DEFAULT_EVM_PRIVATE_KEY_ENV = "ARKHE_EVM_PRIVATE_KEY"
DEFAULT_EVM_MAX_RETRIES = 2
DEFAULT_EVM_CONFIRMATIONS = 1
EXPECTED_SAFETY_PLANE_CONTRACT = "SafetyPlane"
SUPPORTED_SAFETY_PLANE_ABI_SCHEMAS: frozenset[str] = frozenset({"agievm-abi-v1", "agi-n1-abi-v1"})
RECORD_HEARTBEAT_SIGNATURE = "recordHeartbeat(uint64,uint64,bytes32)"
MAX_UINT64 = (1 << 64) - 1

HttpGetFn = Callable[[str, float], dict[str, Any]]
NowSecsFn = Callable[[], int]
SleepFn = Callable[[float], None]
_T = TypeVar("_T")


def decode_non_zero_bytes32(raw_hash: str, *, field_name: str = "last_hash") -> str:
    """Decodifica estritamente `raw_hash` em `bytes32` hexadecimal não-nulo (`0x` + 64 hex)."""
    if not isinstance(raw_hash, str) or not raw_hash.strip():
        raise ValueError(f"{field_name} vazio ou ausente.")
    stripped = raw_hash.strip()
    normalized = stripped[2:] if stripped.startswith(("0x", "0X")) else stripped
    if len(normalized) != 64:
        raise ValueError(
            f"{field_name} deve conter exatamente 32 bytes em hex (64 dígitos); obtido {len(normalized)}."
        )
    try:
        decoded = bytes.fromhex(normalized)
    except ValueError as exc:
        raise ValueError(f"{field_name} hexadecimal inválido: {exc}") from exc
    if len(decoded) != 32 or all(byte == 0 for byte in decoded):
        raise ValueError(f"{field_name} não pode ser nulo (0x00..00).")
    return f"0x{normalized.lower()}"


def resolve_default_safety_plane_abi_path(env: Mapping[str, str] | None = None) -> Path:
    """Resolve o caminho da ABI canônica `SafetyPlane.json` no ambiente ou no monorepo."""
    source = env if env is not None else os.environ
    env_override = source.get("ARKHE_SAFETY_PLANE_ABI_PATH", "").strip()
    if env_override:
        candidate = Path(env_override)
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(
            f"ARKHE_SAFETY_PLANE_ABI_PATH aponta para arquivo inexistente: {candidate}"
        )

    relative_candidates = (
        Path("packages/agievm-client/src/agievm_client/abi/SafetyPlane.json"),
        Path("tools/agievm_verifier/src/agievm_verifier/abi/SafetyPlane.json"),
        Path("packages/agi-n1-stages/src/agi_n1_stages/abi/SafetyPlane.json"),
    )
    here = Path(__file__).resolve()
    for parent in here.parents:
        for rel in relative_candidates:
            candidate = parent / rel
            if candidate.is_file():
                return candidate
    raise FileNotFoundError(
        "ABI canônica SafetyPlane.json não encontrada; configure --safety-plane-abi ou ARKHE_SAFETY_PLANE_ABI_PATH."
    )


def _abi_word_uint64(value: int, field_name: str) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} deve ser inteiro uint64, obtido {value!r}.")
    if value <= 0 or value > MAX_UINT64:
        raise ValueError(
            f"{field_name} fora do intervalo uint64 positivo (1..{MAX_UINT64}): {value}."
        )
    return value.to_bytes(32, "big")


@dataclass(frozen=True)
class HeartbeatRelayResult:
    """Resultado imutável de um ciclo de avaliação e submissão de heartbeat `x/clock` -> `SafetyPlane`."""

    decision_code: str
    relayed: bool
    juno_height: int
    juno_timestamp: int
    proof_hash: str
    calldata: str | None = None
    tx_hash: str | None = None
    reason: str | None = None
    endpoint_used: str | None = None
    envelope: LivenessEnvelopeSnapshot | None = None
    capability: JailRecoveryCapability | None = None

    @property
    def ok(self) -> bool:
        """Retorna `True` apenas quando o ciclo foi saudável e o heartbeat foi submetido."""
        return self.decision_code == XCLOCK_DECISION_HEALTHY and self.relayed

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado para saída JSON estruturada da CLI."""
        payload: dict[str, Any] = {
            "decision_code": self.decision_code,
            "relayed": self.relayed,
            "juno_height": self.juno_height,
            "juno_timestamp": self.juno_timestamp,
            "proof_hash": self.proof_hash,
        }
        if self.calldata is not None:
            payload["calldata"] = self.calldata
        if self.tx_hash is not None:
            payload["tx_hash"] = self.tx_hash
        if self.reason is not None:
            payload["reason"] = self.reason
        if self.endpoint_used is not None:
            payload["endpoint_used"] = self.endpoint_used
        if self.envelope is not None:
            payload["liveness_envelope"] = self.envelope.to_dict()
        if self.capability is not None:
            payload["jail_recovery_capability"] = self.capability.to_dict()
        return payload


@runtime_checkable
class SafetyPlaneHeartbeatSink(Protocol):
    """Protocolo de saída EVM para submissão de `SafetyPlane.recordHeartbeat`."""

    def record_heartbeat(
        self,
        *,
        safety_plane_address: str,
        juno_height: int,
        juno_timestamp: int,
        proof_hash: str,
        calldata: str,
    ) -> str:
        """Submete a transação `SafetyPlane.recordHeartbeat` e retorna o `tx_hash`."""
        ...


def _validate_http_url(raw_url: str, *, field_name: str) -> str:
    """Valida em modo fail-closed uma URL HTTP/HTTPS não vazia."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError(f"{field_name} deve ser uma URL HTTP/HTTPS não vazia.")
    cleaned = raw_url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{field_name} inválida (esperado http:// ou https://): {raw_url!r}")
    return cleaned


@dataclass(frozen=True)
class EvmHeartbeatSinkConfig:
    """Configuração imutável do sink EVM Foundry `cast send` para `SafetyPlane.recordHeartbeat`."""

    rpc_url: str
    fallback_rpc_urls: tuple[str, ...] = ()
    cast_bin: str = DEFAULT_CAST_BIN
    private_key_env: str = DEFAULT_EVM_PRIVATE_KEY_ENV
    account: str | None = None
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_retries: int = DEFAULT_EVM_MAX_RETRIES
    confirmations: int = DEFAULT_EVM_CONFIRMATIONS

    def __post_init__(self) -> None:
        primary_rpc = _validate_http_url(self.rpc_url, field_name="rpc_url")
        if isinstance(self.fallback_rpc_urls, (str, bytes)):
            raise ValueError("fallback_rpc_urls deve ser uma sequência de URLs HTTP/HTTPS.")
        normalized_fallbacks: list[str] = []
        for idx, candidate in enumerate(self.fallback_rpc_urls):
            validated = _validate_http_url(candidate, field_name=f"fallback_rpc_urls[{idx}]")
            if validated != primary_rpc and validated not in normalized_fallbacks:
                normalized_fallbacks.append(validated)

        if not isinstance(self.cast_bin, str) or not self.cast_bin.strip():
            raise ValueError("cast_bin deve ser uma string não vazia.")
        if not isinstance(self.private_key_env, str):
            raise ValueError("private_key_env deve ser uma string.")
        if self.account is not None and not isinstance(self.account, str):
            raise ValueError("account deve ser uma string ou None.")
        normalized_account = (
            self.account.strip() if isinstance(self.account, str) and self.account.strip() else None
        )
        if isinstance(self.timeout_seconds, bool) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds deve ser > 0.")
        if (
            isinstance(self.max_retries, bool)
            or not isinstance(self.max_retries, int)
            or self.max_retries < 0
        ):
            raise ValueError("max_retries deve ser um inteiro >= 0.")
        if (
            isinstance(self.confirmations, bool)
            or not isinstance(self.confirmations, int)
            or self.confirmations < 1
        ):
            raise ValueError("confirmations deve ser um inteiro >= 1.")

        object.__setattr__(self, "rpc_url", primary_rpc)
        object.__setattr__(self, "fallback_rpc_urls", tuple(normalized_fallbacks))
        object.__setattr__(self, "cast_bin", self.cast_bin.strip())
        object.__setattr__(self, "private_key_env", self.private_key_env.strip())
        object.__setattr__(self, "account", normalized_account)

    @property
    def rpc_endpoints(self) -> tuple[str, ...]:
        """Retorna a sequência ordenada de endpoints RPC EVM (`rpc_url` + `fallback_rpc_urls`)."""
        return (self.rpc_url, *self.fallback_rpc_urls)


_REVERT_MARKERS: tuple[str, ...] = (
    "execution reverted",
    "revert",
    "staleheartbeatheight",
    "staleheartbeattimestamp",
    "futureheartbeattimestamp",
)


def _normalize_evm_address(raw_addr: str, *, field_name: str = "safety_plane_address") -> str:
    if not isinstance(raw_addr, str) or not raw_addr.strip():
        raise ValueError(f"{field_name} deve ser um endereço EVM não vazio.")
    normalized = raw_addr.strip().lower()
    if not normalized.startswith("0x") or len(normalized) != 42:
        raise ValueError(f"{field_name} inválido (esperado 0x + 40 hex): {raw_addr!r}")
    try:
        bytes.fromhex(normalized[2:])
    except ValueError as exc:
        raise ValueError(f"{field_name} com hexadecimal inválido: {exc}") from exc
    return normalized


def _normalize_calldata(raw_calldata: str) -> str:
    if not isinstance(raw_calldata, str) or not raw_calldata.strip():
        raise ValueError("calldata deve ser uma string hexadecimal não vazia.")
    normalized = raw_calldata.strip().lower()
    if not normalized.startswith("0x"):
        raise ValueError("calldata deve iniciar com prefixo 0x.")
    hex_body = normalized[2:]
    if len(hex_body) < 8 or len(hex_body) % 2 != 0:
        raise ValueError(f"calldata com comprimento hexadecimal inválido: {len(hex_body)}.")
    try:
        bytes.fromhex(hex_body)
    except ValueError as exc:
        raise ValueError(f"calldata hexadecimal inválido: {exc}") from exc
    return normalized


def _decode_process_stream(stream: str | bytes | None) -> str:
    if isinstance(stream, bytes):
        return stream.decode("utf-8", errors="replace")
    return stream or ""


def _is_receipt_status_success(raw_status: Any) -> bool:
    if isinstance(raw_status, bool):
        return False
    if isinstance(raw_status, int):
        return raw_status == 1
    if isinstance(raw_status, str):
        cleaned = raw_status.strip().lower()
        if cleaned.startswith("0x"):
            try:
                return int(cleaned, 16) == 1
            except ValueError:
                return False
        return cleaned == "1"
    return False


def _looks_like_revert(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _REVERT_MARKERS)


def _runner_accepts_env(runner: CommandRunner | EnvCommandRunner) -> bool:
    """Verifica se o executor de comandos aceita o parâmetro nomeado `env`."""
    try:
        signature = inspect.signature(runner)
    except (TypeError, ValueError):
        return False
    for param in signature.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == "env" and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


class CastSafetyPlaneHeartbeatSink:
    """Sink EVM fail-closed via Foundry `cast send` implementando `SafetyPlaneHeartbeatSink`."""

    def __init__(
        self,
        config: EvmHeartbeatSinkConfig,
        *,
        runner: CommandRunner | EnvCommandRunner | None = None,
        env: Mapping[str, str] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        """Inicializa o sink EVM fail-closed via `cast send`.

        Contrato de `runner`:
            - Quando `runner` é `None`, `_run_cast` executa `subprocess.run(..., env=child_env)`
              com injeção isolada de `ETH_PRIVATE_KEY` (modo chave privada) ou remoção
              de `ETH_PRIVATE_KEY` residual (modo `--account`).
            - Quando `runner` implementa `EnvCommandRunner` (aceita `env` ou `**kwargs`),
              `_run_cast` constrói e sanitiza `child_env` antes do despacho e encaminha
              `env=child_env`.
            - Runners legados de 2 argumentos (`CommandRunner`, usados em testes
              unitários) permanecem suportados por compatibilidade retroativa sem
              encaminhamento de `env`.
        """
        if not isinstance(config, EvmHeartbeatSinkConfig):
            raise TypeError("config deve ser uma instância de EvmHeartbeatSinkConfig.")
        self.config = config
        self._runner = runner
        self._env = env
        self._logger = logger or logging.getLogger("arkhe.juno_relayer.xclock_bridge")
        # Valida credencial de assinatura fail-closed já na construção do sink.
        self._resolve_signer()

    def _resolve_signer(self) -> tuple[str | None, str | None]:
        """Valida e retorna exatamente uma fonte de assinatura: `(private_key, account)`."""
        source_env = self._env if self._env is not None else os.environ
        env_name = self.config.private_key_env
        raw_pk = source_env.get(env_name, "") if env_name else ""
        private_key = raw_pk.strip() if isinstance(raw_pk, str) else ""
        account = self.config.account

        if private_key and account is not None:
            raise ValueError(
                format_operator_message(
                    "cli.heartbeat.ambiguous_evm_signer",
                    private_key_env=env_name or DEFAULT_EVM_PRIVATE_KEY_ENV,
                )
            )
        if not private_key and account is None:
            raise ValueError(
                format_operator_message(
                    "cli.heartbeat.missing_evm_signer",
                    private_key_env=env_name or DEFAULT_EVM_PRIVATE_KEY_ENV,
                )
            )
        if private_key and any(ch in private_key for ch in ("\n", "\r", "\x00")):
            raise ValueError("Chave privada EVM inválida na variável de ambiente configurada.")
        return (private_key or None, account)

    def _build_cast_send_cmd(
        self,
        *,
        safety_plane_address: str,
        calldata: str,
        rpc_url: str,
        account: str | None,
    ) -> list[str]:
        cmd = [
            self.config.cast_bin,
            "send",
            safety_plane_address,
            calldata,
            "--rpc-url",
            rpc_url,
            "--confirmations",
            str(self.config.confirmations),
            "--json",
        ]
        if account is not None:
            cmd.extend(["--account", account])
        return cmd

    def _run_cast(
        self,
        cmd: Sequence[str],
        *,
        private_key: str | None,
    ) -> CommandResult | subprocess.CompletedProcess[str]:
        child_env = dict(self._env if self._env is not None else os.environ)
        if private_key is not None:
            child_env["ETH_PRIVATE_KEY"] = private_key
        else:
            child_env.pop("ETH_PRIVATE_KEY", None)
        if self._runner is not None:
            if _runner_accepts_env(self._runner):
                env_runner = cast(EnvCommandRunner, self._runner)
                return env_runner(cmd, self.config.timeout_seconds, env=child_env)
            legacy_runner = cast(CommandRunner, self._runner)
            return legacy_runner(cmd, self.config.timeout_seconds)
        return subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=self.config.timeout_seconds,
            check=False,
            env=child_env,
        )

    @staticmethod
    def _parse_receipt_tx_hash(stdout: str, *, rpc_url: str) -> str:
        try:
            parsed = strict_json_loads(stdout)
        except json.JSONDecodeError as exc:
            raise RelayerRejectionError(
                REJECTED_INDETERMINATE,
                f"Resposta JSON inválida de cast send em {rpc_url}: {exc}",
            ) from exc
        if not isinstance(parsed, Mapping):
            raise RelayerRejectionError(
                REJECTED_INDETERMINATE,
                f"Recibo de cast send em {rpc_url} deve ser um objeto JSON.",
            )
        raw_status = parsed.get("status")
        if not _is_receipt_status_success(raw_status):
            raise RelayerRejectionError(
                REJECTED_INDETERMINATE,
                f"Transação SafetyPlane.recordHeartbeat revertida ou com status inválido "
                f"(status={raw_status!r}) em {rpc_url}.",
            )
        raw_tx_hash = parsed.get("transactionHash")
        if not isinstance(raw_tx_hash, str) or not raw_tx_hash.strip():
            raise RelayerRejectionError(
                REJECTED_INDETERMINATE,
                f"Recibo de cast send sem transactionHash em {rpc_url}.",
            )
        try:
            return decode_non_zero_bytes32(raw_tx_hash, field_name="transactionHash")
        except ValueError as exc:
            raise RelayerRejectionError(
                REJECTED_INDETERMINATE,
                f"transactionHash inválido no recibo de cast send em {rpc_url}: {exc}",
            ) from exc

    def record_heartbeat(
        self,
        *,
        safety_plane_address: str,
        juno_height: int,
        juno_timestamp: int,
        proof_hash: str,
        calldata: str,
    ) -> str:
        """Submete `SafetyPlane.recordHeartbeat` via `cast send` e retorna o `tx_hash` validado."""
        normalized_target = _normalize_evm_address(safety_plane_address)
        _abi_word_uint64(juno_height, "juno_height")
        _abi_word_uint64(juno_timestamp, "juno_timestamp")
        decode_non_zero_bytes32(proof_hash, field_name="proof_hash")
        normalized_calldata = _normalize_calldata(calldata)
        private_key, account = self._resolve_signer()

        transport_errors: list[str] = []
        for _attempt in range(self.config.max_retries + 1):
            for rpc_url in self.config.rpc_endpoints:
                cmd = self._build_cast_send_cmd(
                    safety_plane_address=normalized_target,
                    calldata=normalized_calldata,
                    rpc_url=rpc_url,
                    account=account,
                )
                try:
                    proc = self._run_cast(cmd, private_key=private_key)
                except FileNotFoundError as exc:
                    raise RelayerRejectionError(
                        REJECTED_RPC_UNAVAILABLE,
                        f"Binário Foundry '{self.config.cast_bin}' não encontrado: {exc}",
                    ) from exc
                except (
                    TimeoutError,
                    subprocess.TimeoutExpired,
                    ConnectionError,
                    OSError,
                ) as exc:
                    self._logger.warning(
                        "Falha de transporte EVM ao invocar cast send em %s: %s",
                        rpc_url,
                        exc,
                    )
                    transport_errors.append(f"{rpc_url}: {exc}")
                    continue

                stdout = _decode_process_stream(proc.stdout).strip()
                stderr = _decode_process_stream(proc.stderr).strip()
                if proc.returncode == 0:
                    return self._parse_receipt_tx_hash(stdout, rpc_url=rpc_url)

                combined = f"{stdout}\n{stderr}".strip()
                if _looks_like_revert(combined):
                    raise RelayerRejectionError(
                        REJECTED_INDETERMINATE,
                        f"Transação SafetyPlane.recordHeartbeat revertida em {rpc_url}: {combined}",
                    )
                self._logger.warning(
                    "Falha ao executar cast send em %s (rc=%s): %s",
                    rpc_url,
                    proc.returncode,
                    combined,
                )
                transport_errors.append(f"{rpc_url} (rc={proc.returncode}): {combined}")

        detail = "; ".join(transport_errors) or "nenhum endpoint RPC EVM disponível"
        raise RelayerRejectionError(
            REJECTED_RPC_UNAVAILABLE,
            f"Todos os endpoints RPC EVM falharam ao submeter SafetyPlane.recordHeartbeat: {detail}",
        )


@dataclass(frozen=True)
class XClockHeartbeatBridgeConfig:
    """Configuração imutável do adaptador off-chain `x/clock` v2 -> `SafetyPlane.recordHeartbeat`."""

    xclock_contract: str
    safety_plane_address: str
    lcd_url: str = DEFAULT_XCLOCK_LCD_URL
    fallback_nodes: tuple[str, ...] = ()
    timeout_secs: float = DEFAULT_TIMEOUT_SECONDS
    safety_plane_abi_path: Path | None = None
    initial_relayed_height: int = 0
    initial_relayed_timestamp: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.xclock_contract, str) or not self.xclock_contract.strip():
            raise ValueError("xclock_contract deve ser uma string não vazia.")
        if not isinstance(self.safety_plane_address, str) or not self.safety_plane_address.strip():
            raise ValueError("safety_plane_address deve ser um endereço EVM não vazio.")
        normalized_addr = self.safety_plane_address.strip().lower()
        if not normalized_addr.startswith("0x") or len(normalized_addr) != 42:
            raise ValueError(
                f"safety_plane_address inválido (esperado 0x + 40 hex): {self.safety_plane_address!r}"
            )
        try:
            bytes.fromhex(normalized_addr[2:])
        except ValueError as exc:
            raise ValueError(f"safety_plane_address com hexadecimal inválido: {exc}") from exc

        if not isinstance(self.lcd_url, str) or not self.lcd_url.strip():
            raise ValueError("lcd_url deve ser uma URL não vazia.")
        if isinstance(self.timeout_secs, bool) or self.timeout_secs <= 0:
            raise ValueError("timeout_secs deve ser > 0.")
        if isinstance(self.fallback_nodes, (str, bytes)):
            raise ValueError("fallback_nodes deve ser uma sequência de URLs.")
        if (
            isinstance(self.initial_relayed_height, bool)
            or not isinstance(self.initial_relayed_height, int)
            or self.initial_relayed_height < 0
        ):
            raise ValueError("initial_relayed_height deve ser um inteiro >= 0.")
        if (
            isinstance(self.initial_relayed_timestamp, bool)
            or not isinstance(self.initial_relayed_timestamp, int)
            or self.initial_relayed_timestamp < 0
        ):
            raise ValueError("initial_relayed_timestamp deve ser um inteiro >= 0.")

        primary = self.lcd_url.strip().rstrip("/")
        normalized_fallbacks: list[str] = []
        for node in self.fallback_nodes:
            if not isinstance(node, str):
                raise ValueError("fallback_nodes deve conter apenas strings de URL.")
            cleaned = node.strip().rstrip("/")
            if cleaned and cleaned != primary and cleaned not in normalized_fallbacks:
                normalized_fallbacks.append(cleaned)

        object.__setattr__(self, "xclock_contract", self.xclock_contract.strip())
        object.__setattr__(self, "safety_plane_address", normalized_addr)
        object.__setattr__(self, "lcd_url", primary)
        object.__setattr__(self, "fallback_nodes", tuple(normalized_fallbacks))

    @property
    def lcd_endpoints(self) -> tuple[str, ...]:
        """Retorna a sequência ordenada de endpoints LCD (`lcd_url` primário + `fallback_nodes`)."""
        return (self.lcd_url, *self.fallback_nodes)


class SafetyPlaneHeartbeatAbi:
    """Carregador, validador SHA-256 e codificador ABI para `SafetyPlane.recordHeartbeat`."""

    schema_version: str
    abi_sha256: str
    abi: tuple[Mapping[str, Any], ...]
    record_heartbeat_selector: str

    def __init__(self, payload: Mapping[str, Any]) -> None:
        if not isinstance(payload, Mapping):
            raise ValueError("Conteúdo de SafetyPlane.json deve ser um objeto JSON.")
        schema_version = str(payload.get("schema_version", ""))
        if schema_version not in SUPPORTED_SAFETY_PLANE_ABI_SCHEMAS:
            raise ValueError(
                f"schema_version incompatível em SafetyPlane.json: {schema_version!r} "
                f"(esperado um de {sorted(SUPPORTED_SAFETY_PLANE_ABI_SCHEMAS)})."
            )
        contract = str(payload.get("contract", ""))
        if contract != EXPECTED_SAFETY_PLANE_CONTRACT:
            raise ValueError(
                f"Contrato ABI incompatível: esperado '{EXPECTED_SAFETY_PLANE_CONTRACT}', obtido {contract!r}."
            )
        raw_abi = payload.get("abi")
        if not isinstance(raw_abi, list) or not raw_abi:
            raise ValueError("Campo 'abi' ausente ou vazio em SafetyPlane.json.")
        declared_sha = payload.get("abi_sha256")
        if not isinstance(declared_sha, str) or len(declared_sha) != 64:
            raise ValueError("Campo 'abi_sha256' inválido em SafetyPlane.json.")
        computed_sha = hashlib.sha256(
            json.dumps(raw_abi, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                "utf-8"
            )
        ).hexdigest()
        if computed_sha != declared_sha.lower():
            raise ValueError(
                f"Falha de integridade em SafetyPlane.json: abi_sha256 declarado ({declared_sha}) "
                f"!= calculado ({computed_sha})."
            )

        matched_fn: Mapping[str, Any] | None = None
        for entry in raw_abi:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("type") != "function" or entry.get("name") != "recordHeartbeat":
                continue
            inputs = tuple(str(item.get("type", "")) for item in entry.get("inputs", []))
            outputs = tuple(str(item.get("type", "")) for item in entry.get("outputs", []))
            if inputs == ("uint64", "uint64", "bytes32") and outputs == ():
                matched_fn = entry
                break
        if matched_fn is None:
            raise ValueError(
                f"Função obrigatória `{RECORD_HEARTBEAT_SIGNATURE}` ausente na ABI SafetyPlane.json."
            )

        self.schema_version = schema_version
        self.abi_sha256 = computed_sha
        self.abi = tuple(raw_abi)
        self.record_heartbeat_selector = (
            "0x" + keccak256(RECORD_HEARTBEAT_SIGNATURE.encode("utf-8"))[:4].hex()
        )

    @classmethod
    def from_file(cls, abi_path: str | Path) -> SafetyPlaneHeartbeatAbi:
        """Carrega e valida `SafetyPlane.json` a partir do caminho em disco."""
        path = Path(abi_path)
        if not path.is_file():
            raise FileNotFoundError(f"Arquivo ABI SafetyPlane.json não encontrado: {path}")
        payload = strict_json_loads(path.read_text(encoding="utf-8"))
        return cls(payload)

    def encode_record_heartbeat(
        self,
        *,
        juno_height: int,
        juno_timestamp: int,
        proof_hash: str,
    ) -> str:
        """Codifica `recordHeartbeat(uint64,uint64,bytes32)` conforme ABI Solidity."""
        height_word = _abi_word_uint64(juno_height, "juno_height")
        timestamp_word = _abi_word_uint64(juno_timestamp, "juno_timestamp")
        norm_proof = decode_non_zero_bytes32(proof_hash, field_name="proof_hash")
        proof_word = bytes.fromhex(norm_proof[2:])
        selector_bytes = bytes.fromhex(self.record_heartbeat_selector[2:])
        return "0x" + (selector_bytes + height_word + timestamp_word + proof_word).hex()


class XClockHeartbeatBridge:
    """Adaptador off-chain fail-closed entre Juno `x/clock` v2 e `SafetyPlane.recordHeartbeat`."""

    def __init__(
        self,
        config: XClockHeartbeatBridgeConfig,
        *,
        sink: SafetyPlaneHeartbeatSink,
        abi: SafetyPlaneHeartbeatAbi | None = None,
        http_get: HttpGetFn | None = None,
        now_secs_fn: NowSecsFn | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        if not isinstance(sink, SafetyPlaneHeartbeatSink):
            raise TypeError("sink deve implementar o protocolo SafetyPlaneHeartbeatSink.")
        self.config = config
        self._sink = sink
        if abi is not None:
            self._abi = abi
        else:
            abi_path = (
                config.safety_plane_abi_path
                if config.safety_plane_abi_path is not None
                else resolve_default_safety_plane_abi_path()
            )
            self._abi = SafetyPlaneHeartbeatAbi.from_file(abi_path)
        self._http_get = http_get
        self._now_secs_fn: NowSecsFn = now_secs_fn or (lambda: int(time.time()))
        self._logger = logger or logging.getLogger("arkhe.juno_relayer.xclock_bridge")
        self.last_relayed_height = config.initial_relayed_height
        self.last_relayed_timestamp = config.initial_relayed_timestamp

    @property
    def abi(self) -> SafetyPlaneHeartbeatAbi:
        """Retorna a ABI validada de `SafetyPlane.json` utilizada pela ponte."""
        return self._abi

    def _build_lcd_client(self, lcd_url: str) -> JunoReceiptAnchorClient:
        return JunoReceiptAnchorClient(
            lcd_url=lcd_url,
            rpc_url=DEFAULT_NODE,
            contract_address=self.config.xclock_contract,
            timeout_secs=self.config.timeout_secs,
            http_get=self._http_get,
        )

    def _query_with_failover(
        self,
        operation_name: str,
        fn: Callable[[JunoReceiptAnchorClient], _T],
    ) -> tuple[_T, str]:
        transport_errors: list[str] = []
        for endpoint in self.config.lcd_endpoints:
            client = self._build_lcd_client(endpoint)
            try:
                return fn(client), endpoint
            except (
                TimeoutError,
                ConnectionError,
                OSError,
                urllib.error.URLError,
                httpx.HTTPError,
            ) as exc:
                self._logger.warning(
                    "Falha de transporte LCD ao consultar %s em %s: %s",
                    operation_name,
                    endpoint,
                    exc,
                )
                transport_errors.append(f"{endpoint}: {exc}")
        detail = "; ".join(transport_errors) or "nenhum endpoint LCD disponível"
        raise RelayerRejectionError(
            REJECTED_RPC_UNAVAILABLE,
            f"Todos os endpoints LCD falharam ao consultar {operation_name}: {detail}",
        )

    def query_jail_recovery_capability(self) -> tuple[JailRecoveryCapability, str]:
        """Consulta `QueryMsg::JailRecoveryCapability {}` com failover em `fallback_nodes`."""
        return self._query_with_failover(
            "JailRecoveryCapability",
            lambda client: client.query_jail_recovery_capability(
                contract_address=self.config.xclock_contract
            ),
        )

    def query_liveness_envelope(
        self, *, now_secs: int | None = None
    ) -> tuple[LivenessEnvelopeSnapshot, str]:
        """Consulta `QueryMsg::EvaluateLivenessEnvelope { now_secs }` com failover em `fallback_nodes`."""
        evaluated_now = self._now_secs_fn() if now_secs is None else now_secs
        return self._query_with_failover(
            "EvaluateLivenessEnvelope",
            lambda client: client.query_liveness_envelope(
                now_secs=evaluated_now,
                contract_address=self.config.xclock_contract,
            ),
        )

    def relay_once(self, *, now_secs: int | None = None) -> HeartbeatRelayResult:
        """Executa um ciclo único fail-closed: pré-checagem, avaliação de vivacidade e submissão EVM."""
        # 1. Pré-checagem obrigatória (`JailRecoveryCapability`): aborta se `sudo_unjail_supported != true`.
        try:
            capability, cap_endpoint = self.query_jail_recovery_capability()
        except (RelayerRejectionError, ValueError, TypeError, json.JSONDecodeError) as exc:
            return HeartbeatRelayResult(
                decision_code=REJECTED_INDETERMINATE,
                relayed=False,
                juno_height=0,
                juno_timestamp=0,
                proof_hash=ZERO_PROOF_HASH,
                reason=f"Falha na pré-checagem JailRecoveryCapability: {exc}",
            )

        if capability.sudo_unjail_supported is not True:
            return HeartbeatRelayResult(
                decision_code=REJECTED_INDETERMINATE,
                relayed=False,
                juno_height=0,
                juno_timestamp=0,
                proof_hash=ZERO_PROOF_HASH,
                reason="Supervisor x/clock não declara suporte obrigatório a Sudo(unjail) (sudo_unjail_supported != true).",
                endpoint_used=cap_endpoint,
                capability=capability,
            )

        # 2. Avaliação de vivacidade (`EvaluateLivenessEnvelope { now_secs }`).
        try:
            envelope, env_endpoint = self.query_liveness_envelope(now_secs=now_secs)
        except (RelayerRejectionError, ValueError, TypeError, json.JSONDecodeError) as exc:
            return HeartbeatRelayResult(
                decision_code=REJECTED_INDETERMINATE,
                relayed=False,
                juno_height=0,
                juno_timestamp=0,
                proof_hash=ZERO_PROOF_HASH,
                reason=f"Falha na consulta EvaluateLivenessEnvelope: {exc}",
                endpoint_used=cap_endpoint,
                capability=capability,
            )

        def _reject(reason: str, proof_hash: str = ZERO_PROOF_HASH) -> HeartbeatRelayResult:
            return HeartbeatRelayResult(
                decision_code=REJECTED_INDETERMINATE,
                relayed=False,
                juno_height=envelope.last_block_height,
                juno_timestamp=envelope.last_block_time,
                proof_hash=proof_hash,
                reason=reason,
                endpoint_used=env_endpoint,
                envelope=envelope,
                capability=capability,
            )

        if envelope.decision_code != XCLOCK_DECISION_HEALTHY:
            return _reject(
                f"Supervisor x/clock retornou decision_code={envelope.decision_code!r} (esperado HEALTHY)."
            )
        if envelope.status_reason is not None:
            return _reject(
                f"Supervisor x/clock reportou status não saudável: {envelope.status_reason}."
            )
        if envelope.unjail_recovery_pending:
            return _reject("Recuperação pós-unjail pendente (unjail_recovery_pending=true).")
        if envelope.jailed_since is not None:
            return _reject(f"Supervisor x/clock marcado como jailed_since={envelope.jailed_since}.")
        if envelope.hold_active:
            return _reject("Guarda de partição ativa (partition_guard.hold_active=true).")

        # Monotonicidade alinhada a SafetyPlane.sol:910-918.
        if envelope.last_block_height <= 0:
            return _reject(f"last_block_height inválido ({envelope.last_block_height} <= 0).")
        if envelope.last_block_height <= self.last_relayed_height:
            return _reject(
                f"Altura não monotônica: last_block_height={envelope.last_block_height} "
                f"<= last_relayed_height={self.last_relayed_height}."
            )
        if envelope.last_block_time <= 0:
            return _reject(f"last_block_time inválido ({envelope.last_block_time} <= 0).")
        if envelope.last_block_time < self.last_relayed_timestamp:
            return _reject(
                f"Timestamp regressivo: last_block_time={envelope.last_block_time} "
                f"< last_relayed_timestamp={self.last_relayed_timestamp}."
            )

        # Decodificação estrita de `last_hash` em `bytes32` não-nulo (`!= 0x00..00`).
        try:
            proof_hash = decode_non_zero_bytes32(envelope.last_hash, field_name="last_hash")
            calldata = self._abi.encode_record_heartbeat(
                juno_height=envelope.last_block_height,
                juno_timestamp=envelope.last_block_time,
                proof_hash=proof_hash,
            )
        except ValueError as exc:
            return _reject(f"Payload de heartbeat inválido: {exc}")

        tx_hash = self._sink.record_heartbeat(
            safety_plane_address=self.config.safety_plane_address,
            juno_height=envelope.last_block_height,
            juno_timestamp=envelope.last_block_time,
            proof_hash=proof_hash,
            calldata=calldata,
        )
        self.last_relayed_height = envelope.last_block_height
        self.last_relayed_timestamp = envelope.last_block_time

        return HeartbeatRelayResult(
            decision_code=XCLOCK_DECISION_HEALTHY,
            relayed=True,
            juno_height=envelope.last_block_height,
            juno_timestamp=envelope.last_block_time,
            proof_hash=proof_hash,
            calldata=calldata,
            tx_hash=tx_hash,
            endpoint_used=env_endpoint,
            envelope=envelope,
            capability=capability,
        )

    def run_loop(
        self,
        *,
        once: bool = False,
        interval_seconds: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
        max_iterations: int | None = None,
        sleep_fn: SleepFn | None = None,
    ) -> HeartbeatRelayResult:
        """Executa a ponte em modo único (`once=True`) ou contínuo fail-closed."""
        if isinstance(interval_seconds, bool) or interval_seconds < 0:
            raise ValueError("interval_seconds deve ser >= 0.")
        if max_iterations is not None and (isinstance(max_iterations, bool) or max_iterations < 1):
            raise ValueError("max_iterations deve ser um inteiro >= 1.")

        sleeper = sleep_fn or time.sleep
        iterations = 0
        while True:
            result = self.relay_once()
            iterations += 1
            if once or not result.ok:
                return result
            if max_iterations is not None and iterations >= max_iterations:
                return result
            sleeper(interval_seconds)


__all__ = [
    "DEFAULT_CAST_BIN",
    "DEFAULT_EVM_CONFIRMATIONS",
    "DEFAULT_EVM_MAX_RETRIES",
    "DEFAULT_EVM_PRIVATE_KEY_ENV",
    "DEFAULT_HEARTBEAT_INTERVAL_SECONDS",
    "DEFAULT_XCLOCK_LCD_URL",
    "EXPECTED_SAFETY_PLANE_CONTRACT",
    "MAX_UINT64",
    "RECORD_HEARTBEAT_SIGNATURE",
    "REJECTED_INDETERMINATE",
    "SUPPORTED_SAFETY_PLANE_ABI_SCHEMAS",
    "XCLOCK_DECISION_HEALTHY",
    "ZERO_PROOF_HASH",
    "CastSafetyPlaneHeartbeatSink",
    "EvmHeartbeatSinkConfig",
    "HeartbeatRelayResult",
    "HttpGetFn",
    "JailRecoveryCapability",
    "LivenessEnvelopeSnapshot",
    "NowSecsFn",
    "SafetyPlaneHeartbeatAbi",
    "SafetyPlaneHeartbeatSink",
    "SleepFn",
    "XClockHeartbeatBridge",
    "XClockHeartbeatBridgeConfig",
    "decode_non_zero_bytes32",
    "resolve_default_safety_plane_abi_path",
]
