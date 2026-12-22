"""Adaptador off-chain fail-closed entre `xclock-heartbeat-supervisor` (Juno) e `SafetyPlane.recordHeartbeat` (EVM).

Alinhado ao contrato CosmWasm `contracts/cosmwasm/xclock-heartbeat-supervisor/src/msg.rs`
(`QueryMsg::JailRecoveryCapability {}` e `QueryMsg::EvaluateLivenessEnvelope { now_secs }`)
e à ABI canônica `SafetyPlane.json` (`recordHeartbeat(uint64,uint64,bytes32)`).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .errors import REJECTED_INDETERMINATE
from .transport import (
    DEFAULT_TIMEOUT_SECONDS,
    XCLOCK_DECISION_HEALTHY,
    ZERO_PROOF_HASH,
    JailRecoveryCapability,
    LivenessEnvelopeSnapshot,
)

DEFAULT_XCLOCK_LCD_URL = "https://lcd.uni.junonetwork.io"
DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 15.0
EXPECTED_SAFETY_PLANE_CONTRACT = "SafetyPlane"
SUPPORTED_SAFETY_PLANE_ABI_SCHEMAS: frozenset[str] = frozenset(
    {"agievm-abi-v1", "agi-n1-abi-v1"}
)
RECORD_HEARTBEAT_SIGNATURE = "recordHeartbeat(uint64,uint64,bytes32)"

HttpGetFn = Callable[[str, float], dict[str, Any]]
NowSecsFn = Callable[[], int]
SleepFn = Callable[[float], None]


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
        if (
            not isinstance(self.safety_plane_address, str)
            or not self.safety_plane_address.strip()
        ):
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
    """Interface de carregamento e codificação ABI para `SafetyPlane.recordHeartbeat`."""

    schema_version: str
    abi_sha256: str
    abi: tuple[Mapping[str, Any], ...]
    record_heartbeat_selector: str

    def __init__(self, payload: Mapping[str, Any]) -> None:
        raise NotImplementedError("Implementado no commit seguinte.")

    @classmethod
    def from_file(cls, abi_path: str | Path) -> SafetyPlaneHeartbeatAbi:
        """Carrega e valida `SafetyPlane.json` a partir do caminho em disco."""
        raise NotImplementedError("Implementado no commit seguinte.")

    def encode_record_heartbeat(
        self,
        *,
        juno_height: int,
        juno_timestamp: int,
        proof_hash: str,
    ) -> str:
        """Codifica `recordHeartbeat(uint64,uint64,bytes32)` conforme ABI Solidity."""
        raise NotImplementedError("Implementado no commit seguinte.")


class XClockHeartbeatBridge:
    """Contrato do adaptador off-chain fail-closed entre Juno `x/clock` v2 e `SafetyPlane`."""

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
        self.config = config
        self._sink = sink
        self._abi = abi
        self._http_get = http_get
        self._now_secs_fn = now_secs_fn
        self._logger = logger or logging.getLogger("arkhe.juno_relayer.xclock_bridge")
        self.last_relayed_height = config.initial_relayed_height
        self.last_relayed_timestamp = config.initial_relayed_timestamp

    def query_jail_recovery_capability(self) -> tuple[JailRecoveryCapability, str]:
        """Consulta `QueryMsg::JailRecoveryCapability {}` com failover em `fallback_nodes`."""
        raise NotImplementedError("Implementado no commit seguinte.")

    def query_liveness_envelope(
        self, *, now_secs: int | None = None
    ) -> tuple[LivenessEnvelopeSnapshot, str]:
        """Consulta `QueryMsg::EvaluateLivenessEnvelope { now_secs }` com failover em `fallback_nodes`."""
        raise NotImplementedError("Implementado no commit seguinte.")

    def relay_once(self, *, now_secs: int | None = None) -> HeartbeatRelayResult:
        """Executa um ciclo único fail-closed: pré-checagem, avaliação de vivacidade e submissão EVM."""
        raise NotImplementedError("Implementado no commit seguinte.")

    def run_loop(
        self,
        *,
        once: bool = False,
        interval_seconds: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
        max_iterations: int | None = None,
        sleep_fn: SleepFn | None = None,
    ) -> HeartbeatRelayResult:
        """Executa a ponte em modo único (`once=True`) ou contínuo fail-closed."""
        raise NotImplementedError("Implementado no commit seguinte.")


__all__ = [
    "DEFAULT_HEARTBEAT_INTERVAL_SECONDS",
    "DEFAULT_XCLOCK_LCD_URL",
    "EXPECTED_SAFETY_PLANE_CONTRACT",
    "RECORD_HEARTBEAT_SIGNATURE",
    "REJECTED_INDETERMINATE",
    "SUPPORTED_SAFETY_PLANE_ABI_SCHEMAS",
    "XCLOCK_DECISION_HEALTHY",
    "ZERO_PROOF_HASH",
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
]
