"""Protocolos de transporte e construtores de mensagens CosmWasm para `ReceiptAnchor` na Juno.

Alinhado com `contracts/cosmwasm/receipt-anchor/src/msg.rs`:
- `ExecuteMsg::AnchorReceipt` (transporte direto patrocinado via `x/feepay`)
- `ExecuteMsg::ExecuteAxelarGmp` (transporte preparado para ponte Axelar GMP)
- `ExecuteMsg::CommitPrereg` (compromisso imutável pré-registrado de protocolo ACAL)
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import subprocess
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from .errors import RelayerRejectionError, extract_rejection_reason_code

DEFAULT_JUNOD_BIN = "junod"
DEFAULT_CHAIN_ID = "uni-7"
DEFAULT_NODE = "https://rpc.uni.junonetwork.io:443"
DEFAULT_GAS = "auto"
DEFAULT_BROADCAST_MODE = "sync"
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BACKOFF_SECONDS = 1.0
DEFAULT_TIMEOUT_SECONDS = 10.0

FEEPAY_ZERO_FEE = "0ujuno"
DEFAULT_FEEPAY_ZERO_FEE = FEEPAY_ZERO_FEE

VALID_FUNCTIONAL_EVIDENCE_PROVENANCES: frozenset[str] = frozenset(
    {"hardware_attested", "in_memory_simulation"}
)
VALID_TAU_LABELS: frozenset[str] = frozenset(
    {"CONFIRMADO", "REPORTADO", "DERIVADO", "HIPÓTESE", "NÃO ENCONTRADO"}
)
MAX_U32 = 0xFFFFFFFF

XCLOCK_DECISION_HEALTHY = "HEALTHY"
XCLOCK_DECISION_REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"
ZERO_PROOF_HASH = "0x" + ("00" * 32)

MAX_RPC_RESPONSE_BYTES = 2 * 1024 * 1024
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
    }
)


def validate_rpc_url(url: str, *, allow_loopback_http: bool = True) -> str:
    """Valida URL HTTP/RPC em modo fail-closed contra SSRF, metadata/link-local e HTTP inseguro."""
    if not isinstance(url, str):
        raise ValueError("FAIL_CLOSED: URL RPC/LCD deve ser string válida.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("FAIL_CLOSED: URL RPC/LCD contém caracteres de controle inválidos.")
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("FAIL_CLOSED: URL RPC/LCD vazia ou com espaços inválidos.")
    if "\\" in cleaned:
        raise ValueError("FAIL_CLOSED: URL RPC/LCD não pode conter barra invertida.")

    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("FAIL_CLOSED: URL RPC/LCD deve usar esquema http:// ou https://.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("FAIL_CLOSED: URL RPC/LCD não pode conter credenciais embutidas.")
    if not parsed.hostname:
        raise ValueError("FAIL_CLOSED: URL RPC/LCD sem hostname válido.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("FAIL_CLOSED: porta inválida na URL RPC/LCD.") from exc

    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(
            f"FAIL_CLOSED: host de destino bloqueado por política SSRF/metadata ({host or 'vazio'})."
        )

    is_loopback = False
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        is_loopback = host == "localhost"
    else:
        effective_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
            ip_obj.ipv4_mapped
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
            else ip_obj
        )
        if effective_ip.is_link_local or effective_ip.is_unspecified or effective_ip.is_multicast:
            raise ValueError(
                f"FAIL_CLOSED: endereço IP bloqueado por política SSRF/link-local ({effective_ip})."
            )
        is_loopback = effective_ip.is_loopback

    if parsed.scheme == "http" and (not is_loopback or not allow_loopback_http):
        raise ValueError(
            "FAIL_CLOSED: URL RPC/LCD não-loopback exige esquema https://."
            if not is_loopback
            else "FAIL_CLOSED: HTTP em loopback desabilitado (exige https://)."
        )
    return cleaned


_validate_rpc_url = validate_rpc_url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Bloqueia qualquer redirecionamento HTTP (3xx) em modo fail-closed."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        del req, fp, msg, headers, newurl
        raise RuntimeError(f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).")

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        del req, fp, msg, headers
        raise RuntimeError(f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _read_bounded(stream: Any, max_bytes: int = MAX_RPC_RESPONSE_BYTES) -> bytes:
    """Lê no máximo `max_bytes` bytes de `stream`, falhando fechado se o limite for excedido."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("FAIL_CLOSED: max_bytes deve ser um inteiro positivo.")
    buf = bytearray()
    remaining = max_bytes + 1
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise RuntimeError(
                f"FAIL_CLOSED: resposta HTTP/RPC excedeu o limite máximo permitido ({max_bytes} bytes)."
            )
        remaining = (max_bytes + 1) - len(buf)
    return bytes(buf)


def read_bounded_httpx_response(
    response: Any,
    max_bytes: int = MAX_RPC_RESPONSE_BYTES,
) -> bytes:
    """Valida status no-redirect e lê resposta `httpx` via `iter_bytes()` com limite máximo de bytes."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("FAIL_CLOSED: max_bytes deve ser um inteiro positivo.")
    status_code = getattr(response, "status_code", None)
    if status_code is not None and 300 <= int(status_code) < 400:
        raise RuntimeError(
            f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {int(status_code)})."
        )
    response.raise_for_status()
    headers = getattr(response, "headers", None)
    if headers is not None:
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                declared_len = int(str(content_length).strip())
            except ValueError:
                declared_len = -1
            if declared_len > max_bytes:
                raise RuntimeError(
                    f"FAIL_CLOSED: resposta HTTP/RPC excedeu o limite máximo permitido ({max_bytes} bytes)."
                )
    buf = bytearray()
    for chunk in response.iter_bytes():
        if not chunk:
            continue
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise RuntimeError(
                f"FAIL_CLOSED: resposta HTTP/RPC excedeu o limite máximo permitido ({max_bytes} bytes)."
            )
    return bytes(buf)


def _validate_hex32_non_zero(raw: str, *, field_name: str) -> str:
    """Valida em modo fail-closed um hash/digest hexadecimal de 32 bytes não nulo."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{field_name} não pode ser vazio.")
    stripped = raw.strip()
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
        raise ValueError(f"{field_name} não pode ser nulo (32 bytes zero).")
    return stripped


class CommandResult(Protocol):
    """Protocolo mínimo compatível com `subprocess.CompletedProcess`."""

    @property
    def returncode(self) -> int: ...

    @property
    def stdout(self) -> str | bytes | None: ...

    @property
    def stderr(self) -> str | bytes | None: ...


CommandRunner = Callable[[Sequence[str], float], CommandResult]


class EnvCommandRunner(Protocol):
    """Protocolo de executor de comandos que aceita ambiente isolado (`env`)."""

    def __call__(
        self,
        cmd: Sequence[str],
        timeout_seconds: float,
        *,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult: ...


class JunoAxelarTransport(Protocol):
    """Protocolo de transporte para submissão Axelar GMP e consultas no `ReceiptAnchor` na Juno."""

    def submit_axelar_gmp(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        """Submete `ExecuteMsg::ExecuteAxelarGmp` com taxa `fee` (`0ujuno` sob `x/feepay`)."""
        ...

    def query_anchor_state(self, *, contract_address: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetAnchorState {}` no contrato `ReceiptAnchor`."""
        ...

    def query_receipt(self, *, contract_address: str, receipt_hash: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetReceipt { receipt_hash }` no contrato `ReceiptAnchor`."""
        ...


class JunoReceiptTransport(Protocol):
    """Protocolo unificado de transporte para submissão direta (`AnchorReceipt`) e Axelar GMP."""

    def submit_anchor_receipt(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        """Submete `ExecuteMsg::AnchorReceipt` com taxa `fee` (`0ujuno` sob `x/feepay`)."""
        ...

    def submit_axelar_gmp(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        """Submete `ExecuteMsg::ExecuteAxelarGmp` com taxa `fee` (`0ujuno` sob `x/feepay`)."""
        ...

    def query_anchor_state(self, *, contract_address: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetAnchorState {}` no contrato `ReceiptAnchor`."""
        ...

    def query_receipt(self, *, contract_address: str, receipt_hash: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetReceipt { receipt_hash }` no contrato `ReceiptAnchor`."""
        ...


@dataclass(frozen=True)
class JunoRelayerConfig:
    """Configuração de submissão CLI do relayer de ancoragem na rede Juno (`x/feepay`)."""

    contract_address: str
    from_key: str
    chain_id: str = DEFAULT_CHAIN_ID
    node: str = DEFAULT_NODE
    junod_bin: str = DEFAULT_JUNOD_BIN
    gas: str = DEFAULT_GAS
    broadcast_mode: str = DEFAULT_BROADCAST_MODE
    keyring_backend: str | None = None
    max_retries: int = DEFAULT_MAX_RETRIES
    retry_backoff_seconds: float = DEFAULT_RETRY_BACKOFF_SECONDS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    normalize_signature: bool = True
    fallback_nodes: tuple[str, ...] = ()
    ledger_retention_seconds: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.contract_address, str) or not self.contract_address.strip():
            raise ValueError("contract_address deve ser uma string não vazia.")
        if not isinstance(self.from_key, str) or not self.from_key.strip():
            raise ValueError("from_key deve ser uma string não vazia.")
        if not isinstance(self.node, str) or not self.node.strip():
            raise ValueError("node deve ser uma string não vazia.")
        if (
            isinstance(self.max_retries, bool)
            or not isinstance(self.max_retries, int)
            or self.max_retries < 0
        ):
            raise ValueError("max_retries deve ser um inteiro >= 0.")
        if isinstance(self.retry_backoff_seconds, bool) or self.retry_backoff_seconds < 0:
            raise ValueError("retry_backoff_seconds deve ser >= 0.")
        if isinstance(self.timeout_seconds, bool) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds deve ser > 0.")
        if self.ledger_retention_seconds is not None and (
            isinstance(self.ledger_retention_seconds, bool)
            or not isinstance(self.ledger_retention_seconds, int)
            or self.ledger_retention_seconds <= 0
        ):
            raise ValueError("FAIL_CLOSED: ledger_retention_seconds deve ser um inteiro > 0.")
        if isinstance(self.fallback_nodes, (str, bytes)):
            raise ValueError("fallback_nodes deve ser uma sequência de strings de URL.")
        primary_node = self.node.strip()
        normalized_fallbacks: list[str] = []
        for fallback in self.fallback_nodes:
            if not isinstance(fallback, str):
                raise ValueError("fallback_nodes deve conter apenas strings de URL.")
            cleaned = fallback.strip()
            if cleaned and cleaned != primary_node and cleaned not in normalized_fallbacks:
                normalized_fallbacks.append(cleaned)
        object.__setattr__(self, "node", primary_node)
        object.__setattr__(self, "fallback_nodes", tuple(normalized_fallbacks))

    @property
    def endpoints(self) -> tuple[str, ...]:
        """Retorna a sequência ordenada de endpoints RPC (`node` primário + `fallback_nodes`)."""
        return (self.node, *self.fallback_nodes)


def _parse_non_negative_int(value: Any, *, field_name: str) -> int:
    """Valida e retorna um inteiro não negativo em modo fail-closed."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} deve ser um inteiro não negativo.")
    return value


def _normalize_xclock_proof_hash(raw_hash: str) -> str:
    """Normaliza `last_hash` do supervisor `x/clock` para `bytes32` hexadecimal (`0x...`)."""
    if not isinstance(raw_hash, str):
        raise ValueError("last_hash deve ser uma string.")
    stripped = raw_hash.strip()
    if not stripped:
        return ZERO_PROOF_HASH
    normalized = stripped[2:] if stripped.startswith(("0x", "0X")) else stripped
    if len(normalized) == 64:
        try:
            decoded = bytes.fromhex(normalized)
        except ValueError:
            decoded = b""
        if len(decoded) == 32:
            if all(byte == 0 for byte in decoded):
                return ZERO_PROOF_HASH
            return f"0x{normalized.lower()}"
    return f"0x{hashlib.sha256(stripped.encode('utf-8')).hexdigest()}"


@dataclass(frozen=True)
class LivenessEnvelopeSnapshot:
    """Snapshot tipado da consulta `QueryMsg::EvaluateLivenessEnvelope` do supervisor `x/clock` v2."""

    decision_code: str
    evaluated_at_secs: int
    tick_count: int
    last_block_height: int
    last_block_time: int
    last_hash: str
    unjail_count: int = 0
    last_unjail_height: int = 0
    last_unjail_time: int = 0
    jailed_since: int | None = None
    unjail_recovery_pending: bool = False
    last_ood_drift_secs: int = 0
    hold_active: bool = False
    status_reason: str | None = None
    max_heartbeat_ttl_secs: int | None = None
    max_ood_drift_secs: int | None = None

    @classmethod
    def from_query_response(cls, data: Mapping[str, Any]) -> LivenessEnvelopeSnapshot:
        """Constrói o snapshot a partir da resposta JSON de `EvaluateLivenessEnvelope`."""
        if not isinstance(data, Mapping):
            raise ValueError("Resposta de EvaluateLivenessEnvelope deve ser um objeto JSON.")

        raw_status = data.get("status")
        status_reason: str | None = None
        if isinstance(raw_status, str) and raw_status.strip().lower() == "healthy":
            status_reason = None
        elif isinstance(raw_status, Mapping) and "rejected_indeterminate" in raw_status:
            rejected = raw_status["rejected_indeterminate"]
            if isinstance(rejected, Mapping):
                status_reason = str(rejected.get("reason") or "rejected_indeterminate")
            else:
                status_reason = str(rejected or "rejected_indeterminate")
        else:
            status_reason = f"status_invalido:{raw_status!r}"

        raw_decision = data.get("decision_code")
        decision_code = (
            raw_decision.strip()
            if isinstance(raw_decision, str) and raw_decision.strip()
            else XCLOCK_DECISION_REJECTED_INDETERMINATE
        )

        jailed_raw = data.get("jailed_since")
        jailed_since = (
            None
            if jailed_raw is None
            else _parse_non_negative_int(jailed_raw, field_name="jailed_since")
        )

        unjail_recovery_pending = data.get("unjail_recovery_pending", False)
        if not isinstance(unjail_recovery_pending, bool):
            raise ValueError("unjail_recovery_pending deve ser booleano.")

        partition_guard = data.get("partition_guard")
        hold_active = False
        if isinstance(partition_guard, Mapping):
            raw_hold = partition_guard.get("hold_active", False)
            if not isinstance(raw_hold, bool):
                raise ValueError("partition_guard.hold_active deve ser booleano.")
            hold_active = raw_hold

        envelope_cfg = data.get("envelope")
        max_heartbeat_ttl_secs: int | None = None
        max_ood_drift_secs: int | None = None
        if isinstance(envelope_cfg, Mapping):
            if "max_heartbeat_ttl_secs" in envelope_cfg:
                max_heartbeat_ttl_secs = _parse_non_negative_int(
                    envelope_cfg["max_heartbeat_ttl_secs"],
                    field_name="envelope.max_heartbeat_ttl_secs",
                )
            if "max_ood_drift_secs" in envelope_cfg:
                max_ood_drift_secs = _parse_non_negative_int(
                    envelope_cfg["max_ood_drift_secs"],
                    field_name="envelope.max_ood_drift_secs",
                )

        last_hash_raw = data.get("last_hash", "")
        if not isinstance(last_hash_raw, str):
            raise ValueError("last_hash deve ser uma string.")

        return cls(
            decision_code=decision_code,
            evaluated_at_secs=_parse_non_negative_int(
                data.get("evaluated_at_secs", 0), field_name="evaluated_at_secs"
            ),
            tick_count=_parse_non_negative_int(data.get("tick_count", 0), field_name="tick_count"),
            last_block_height=_parse_non_negative_int(
                data.get("last_block_height", 0), field_name="last_block_height"
            ),
            last_block_time=_parse_non_negative_int(
                data.get("last_block_time", 0), field_name="last_block_time"
            ),
            last_hash=last_hash_raw,
            unjail_count=_parse_non_negative_int(
                data.get("unjail_count", 0), field_name="unjail_count"
            ),
            last_unjail_height=_parse_non_negative_int(
                data.get("last_unjail_height", 0), field_name="last_unjail_height"
            ),
            last_unjail_time=_parse_non_negative_int(
                data.get("last_unjail_time", 0), field_name="last_unjail_time"
            ),
            jailed_since=jailed_since,
            unjail_recovery_pending=unjail_recovery_pending,
            last_ood_drift_secs=_parse_non_negative_int(
                data.get("last_ood_drift_secs", 0), field_name="last_ood_drift_secs"
            ),
            hold_active=hold_active,
            status_reason=status_reason,
            max_heartbeat_ttl_secs=max_heartbeat_ttl_secs,
            max_ood_drift_secs=max_ood_drift_secs,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o snapshot para JSON estruturado."""
        return {
            "decision_code": self.decision_code,
            "evaluated_at_secs": self.evaluated_at_secs,
            "tick_count": self.tick_count,
            "last_block_height": self.last_block_height,
            "last_block_time": self.last_block_time,
            "last_hash": self.last_hash,
            "unjail_count": self.unjail_count,
            "last_unjail_height": self.last_unjail_height,
            "last_unjail_time": self.last_unjail_time,
            "jailed_since": self.jailed_since,
            "unjail_recovery_pending": self.unjail_recovery_pending,
            "last_ood_drift_secs": self.last_ood_drift_secs,
            "hold_active": self.hold_active,
            "status_reason": self.status_reason,
            "max_heartbeat_ttl_secs": self.max_heartbeat_ttl_secs,
            "max_ood_drift_secs": self.max_ood_drift_secs,
        }


@dataclass(frozen=True)
class JailRecoveryCapability:
    """Snapshot tipado da consulta `QueryMsg::JailRecoveryCapability` do supervisor `x/clock` v2."""

    sudo_unjail_supported: bool
    contract_name: str
    contract_version: str
    admin: str
    max_endblocker_gas: int
    unjail_count: int = 0
    last_unjail_height: int = 0
    last_unjail_time: int = 0

    @classmethod
    def from_query_response(cls, data: Mapping[str, Any]) -> JailRecoveryCapability:
        """Constrói a capacidade de recuperação a partir da resposta JSON de `JailRecoveryCapability`."""
        if not isinstance(data, Mapping):
            raise ValueError("Resposta de JailRecoveryCapability deve ser um objeto JSON.")

        sudo_unjail_supported = data.get("sudo_unjail_supported")
        if not isinstance(sudo_unjail_supported, bool):
            raise ValueError("sudo_unjail_supported deve ser booleano.")

        return cls(
            sudo_unjail_supported=sudo_unjail_supported,
            contract_name=str(data.get("contract_name", "")),
            contract_version=str(data.get("contract_version", "")),
            admin=str(data.get("admin", "")),
            max_endblocker_gas=_parse_non_negative_int(
                data.get("max_endblocker_gas", 0), field_name="max_endblocker_gas"
            ),
            unjail_count=_parse_non_negative_int(
                data.get("unjail_count", 0), field_name="unjail_count"
            ),
            last_unjail_height=_parse_non_negative_int(
                data.get("last_unjail_height", 0), field_name="last_unjail_height"
            ),
            last_unjail_time=_parse_non_negative_int(
                data.get("last_unjail_time", 0), field_name="last_unjail_time"
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a capacidade de recuperação para JSON estruturado."""
        return {
            "sudo_unjail_supported": self.sudo_unjail_supported,
            "contract_name": self.contract_name,
            "contract_version": self.contract_version,
            "admin": self.admin,
            "max_endblocker_gas": self.max_endblocker_gas,
            "unjail_count": self.unjail_count,
            "last_unjail_height": self.last_unjail_height,
            "last_unjail_time": self.last_unjail_time,
        }


def build_xclock_heartbeat_payload(
    envelope: LivenessEnvelopeSnapshot,
    capability: JailRecoveryCapability,
) -> dict[str, Any]:
    """Monta em modo fail-closed o payload pronto para `SafetyPlane.recordHeartbeat`."""
    proof_hash = _normalize_xclock_proof_hash(envelope.last_hash)
    is_healthy = (
        envelope.decision_code == XCLOCK_DECISION_HEALTHY
        and envelope.status_reason is None
        and envelope.jailed_since is None
        and not envelope.unjail_recovery_pending
        and not envelope.hold_active
        and capability.sudo_unjail_supported is True
        and envelope.last_block_height > 0
        and envelope.last_block_time > 0
        and proof_hash != ZERO_PROOF_HASH
    )
    return {
        "juno_height": envelope.last_block_height,
        "juno_timestamp": envelope.last_block_time,
        "proof_hash": proof_hash,
        "decision_code": (
            XCLOCK_DECISION_HEALTHY if is_healthy else XCLOCK_DECISION_REJECTED_INDETERMINATE
        ),
    }


@dataclass(frozen=True)
class FunctionalEvidencePayload:
    """Referência estruturada de evidência funcional ACAL e disciplina epistêmica `τ`.

    Alinhada com `FunctionalEvidenceRef` em `contracts/cosmwasm/receipt-anchor/src/state.rs`.
    """

    evidence_digest: str
    provenance: str
    tau_label: str
    prereg_id: str

    def __post_init__(self) -> None:
        _validate_hex32_non_zero(self.evidence_digest, field_name="evidence_digest")
        if not isinstance(self.provenance, str) or not self.provenance.strip():
            raise ValueError("provenance não pode ser vazio.")
        provenance = self.provenance.strip()
        if provenance not in VALID_FUNCTIONAL_EVIDENCE_PROVENANCES:
            raise ValueError(
                f"provenance inválida {self.provenance!r}; esperado 'hardware_attested' ou 'in_memory_simulation'."
            )
        if not isinstance(self.tau_label, str) or not self.tau_label.strip():
            raise ValueError("tau_label não pode ser vazio.")
        tau_label = self.tau_label.strip()
        if tau_label not in VALID_TAU_LABELS:
            raise ValueError(f"tau_label inválido {self.tau_label!r}.")
        if tau_label == "CONFIRMADO" and provenance != "hardware_attested":
            raise ValueError(
                f"tau_label 'CONFIRMADO' exige provenance 'hardware_attested'; obtido {provenance!r}."
            )
        if provenance == "in_memory_simulation" and tau_label not in ("DERIVADO", "HIPÓTESE"):
            raise ValueError(
                f"provenance 'in_memory_simulation' permite apenas DERIVADO ou HIPÓTESE; obtido {tau_label!r}."
            )
        if not isinstance(self.prereg_id, str) or not self.prereg_id.strip():
            raise ValueError("prereg_id não pode ser vazio.")

    def to_dict(self) -> dict[str, str]:
        """Serializa a referência no formato JSON esperado por `ReceiptAnchor`."""
        return {
            "evidence_digest": self.evidence_digest.strip(),
            "provenance": self.provenance.strip(),
            "tau_label": self.tau_label.strip(),
            "prereg_id": self.prereg_id.strip(),
        }


def _serialize_functional_evidence(
    evidence: FunctionalEvidencePayload | Mapping[str, Any],
) -> dict[str, str]:
    """Valida e serializa `functional_evidence` em modo fail-closed para `FunctionalEvidenceRef`."""
    if isinstance(evidence, FunctionalEvidencePayload):
        return evidence.to_dict()
    if not isinstance(evidence, Mapping):
        raise ValueError(
            "functional_evidence deve ser FunctionalEvidencePayload ou mapeamento JSON."
        )
    allowed_keys = {"evidence_digest", "provenance", "tau_label", "prereg_id"}
    extra_keys = set(evidence.keys()) - allowed_keys
    if extra_keys:
        raise ValueError(
            f"functional_evidence contém campos adicionais não permitidos: {sorted(extra_keys)}"
        )
    missing_keys = [key for key in sorted(allowed_keys) if key not in evidence]
    if missing_keys:
        raise ValueError(
            f"functional_evidence com campos obrigatórios ausentes: {', '.join(missing_keys)}"
        )
    payload = FunctionalEvidencePayload(
        evidence_digest=evidence["evidence_digest"],
        provenance=evidence["provenance"],
        tau_label=evidence["tau_label"],
        prereg_id=evidence["prereg_id"],
    )
    return payload.to_dict()


def build_commit_prereg_msg(
    prereg_id: str,
    protocol_hash: str,
    seed_count: int,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::CommitPrereg` compatível com `receipt-anchor/src/msg.rs`."""
    if not isinstance(prereg_id, str) or not prereg_id.strip():
        raise ValueError("prereg_id não pode ser vazio.")
    validated_hash = _validate_hex32_non_zero(protocol_hash, field_name="protocol_hash")
    if (
        isinstance(seed_count, bool)
        or not isinstance(seed_count, int)
        or seed_count < 1
        or seed_count > MAX_U32
    ):
        raise ValueError(f"seed_count deve ser um inteiro entre 1 e {MAX_U32}.")
    return {
        "commit_prereg": {
            "prereg_id": prereg_id.strip(),
            "protocol_hash": validated_hash,
            "seed_count": seed_count,
        }
    }


def build_anchor_receipt_msg(
    *,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str,
    signature: str | bytes,
    model_id: str | None = None,
    chat_seed: str | None = None,
    functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::AnchorReceipt` compatível com `receipt-anchor/src/msg.rs:L58-L70`."""
    if not isinstance(source_chain, str) or not source_chain.strip():
        raise ValueError("source_chain deve ser uma string não vazia.")
    if not isinstance(receipt_hash, str) or not receipt_hash.strip():
        raise ValueError("receipt_hash deve ser uma string não vazia.")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ValueError("timestamp deve ser um inteiro não negativo.")
    if not isinstance(emitter_address, str) or not emitter_address.strip():
        raise ValueError("emitter_address deve ser uma string não vazia.")

    if isinstance(signature, (bytes, bytearray)):
        sig_b64 = base64.b64encode(bytes(signature)).decode("ascii")
    elif isinstance(signature, str) and signature.strip():
        sig_b64 = signature
    else:
        raise ValueError("signature deve ser bytes ou string base64 não vazia.")

    body: dict[str, Any] = {
        "source_chain": source_chain,
        "receipt_hash": receipt_hash,
        "timestamp": timestamp,
        "emitter_address": emitter_address,
        "signature": sig_b64,
    }
    if model_id is not None:
        body["model_id"] = model_id
    if chat_seed is not None:
        body["chat_seed"] = chat_seed
    if functional_evidence is not None:
        body["functional_evidence"] = _serialize_functional_evidence(functional_evidence)
    return {"anchor_receipt": body}


def build_axelar_gmp_execute_msg(
    *,
    source_chain: str,
    source_address: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str,
    signature: str | bytes,
    model_id: str | None = None,
    chat_seed: str | None = None,
    functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::ExecuteAxelarGmp` compatível com `receipt-anchor/src/msg.rs:L75-L79`."""
    if not isinstance(source_chain, str) or not source_chain.strip():
        raise ValueError("source_chain deve ser uma string não vazia.")
    if not isinstance(source_address, str) or not source_address.strip():
        raise ValueError("source_address deve ser uma string não vazia.")
    if not isinstance(receipt_hash, str) or not receipt_hash.strip():
        raise ValueError("receipt_hash deve ser uma string não vazia.")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ValueError("timestamp deve ser um inteiro não negativo.")
    if not isinstance(emitter_address, str) or not emitter_address.strip():
        raise ValueError("emitter_address deve ser uma string não vazia.")

    if isinstance(signature, (bytes, bytearray)):
        sig_b64 = base64.b64encode(bytes(signature)).decode("ascii")
    elif isinstance(signature, str) and signature.strip():
        sig_b64 = signature
    else:
        raise ValueError("signature deve ser bytes ou string base64 não vazia.")

    inner_payload: dict[str, Any] = {
        "receipt_hash": receipt_hash,
        "timestamp": timestamp,
        "emitter_address": emitter_address,
        "signature": sig_b64,
    }
    if model_id is not None:
        inner_payload["model_id"] = model_id
    if chat_seed is not None:
        inner_payload["chat_seed"] = chat_seed
    if functional_evidence is not None:
        inner_payload["functional_evidence"] = _serialize_functional_evidence(functional_evidence)

    payload_bytes = json.dumps(
        inner_payload,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")
    return {
        "execute_axelar_gmp": {
            "source_chain": source_chain,
            "source_address": source_address,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
        }
    }


def build_junod_execute_cmd(
    config: JunoRelayerConfig,
    msg: Mapping[str, Any],
    *,
    node: str | None = None,
) -> list[str]:
    """Monta o comando `junod tx wasm execute` com `--fees 0ujuno` (`x/feepay`)."""
    encoded_msg = json.dumps(msg, separators=(",", ":"), sort_keys=True, allow_nan=False)
    target_node = node.strip() if isinstance(node, str) and node.strip() else config.node
    cmd = [
        config.junod_bin,
        "tx",
        "wasm",
        "execute",
        config.contract_address,
        encoded_msg,
        "--from",
        config.from_key,
        "--chain-id",
        config.chain_id,
        "--node",
        target_node,
        "--fees",
        FEEPAY_ZERO_FEE,
        "--gas",
        config.gas,
        "--broadcast-mode",
        config.broadcast_mode,
        "--output",
        "json",
        "-y",
    ]
    if config.keyring_backend:
        cmd.extend(["--keyring-backend", config.keyring_backend])
    return cmd


def default_command_runner(
    cmd: Sequence[str],
    timeout_seconds: float,
    *,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Executa um comando `junod` via `subprocess.run` sem shell interativo."""
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
        env=env,
    )


class JunoReceiptAnchorClient:
    """Cliente direto para submissão e consulta ao contrato CosmWasm `ReceiptAnchor` na Juno."""

    def __init__(
        self,
        *,
        lcd_url: str,
        rpc_url: str,
        contract_address: str,
        chain_id: str = DEFAULT_CHAIN_ID,
        relayer_key_name: str = "arkhe-relayer",
        timeout_secs: float = 15.0,
        http_get: Callable[[str, float], dict[str, Any]] | None = None,
        tx_submitter: Callable[[dict[str, Any]], str] | None = None,
        runner: CommandRunner | None = None,
    ) -> None:
        self.lcd_url = validate_rpc_url(lcd_url).rstrip("/")
        self.rpc_url = validate_rpc_url(rpc_url).rstrip("/")
        self.contract_address = contract_address
        self.chain_id = chain_id
        self.relayer_key_name = relayer_key_name
        self.timeout_secs = timeout_secs
        self._http_get = http_get or self._default_http_get
        self._tx_submitter = tx_submitter
        self._runner = runner or default_command_runner

    @staticmethod
    def _default_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        validated_url = validate_rpc_url(url)
        req = urllib.request.Request(
            validated_url,
            headers={"Accept": "application/json"},
            method="GET",
        )
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout_secs) as resp:
            status = getattr(resp, "status", None)
            if status is not None and 300 <= int(status) < 400:
                raise RuntimeError(
                    f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {int(status)})."
                )
            raw = _read_bounded(resp, MAX_RPC_RESPONSE_BYTES)
        from .juno_skill_mcp import strict_json_loads

        return strict_json_loads(raw)

    @staticmethod
    def build_anchor_receipt_msg(
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        emitter_address: str,
        signature: bytes | str,
        model_id: str | None = None,
        chat_seed: str | None = None,
        functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Monta o payload JSON de `ExecuteMsg::AnchorReceipt` compatível com o contrato CosmWasm."""
        return build_anchor_receipt_msg(
            source_chain=source_chain,
            receipt_hash=receipt_hash,
            timestamp=timestamp,
            emitter_address=emitter_address,
            signature=signature,
            model_id=model_id,
            chat_seed=chat_seed,
            functional_evidence=functional_evidence,
        )

    def submit_execute_msg(self, msg: dict[str, Any]) -> str:
        """Submete qualquer `ExecuteMsg` (`AnchorReceipt` ou `ExecuteAxelarGmp`) via `x/feepay`."""
        try:
            if self._tx_submitter is not None:
                return self._tx_submitter(msg)
            return self._submit_via_junod(msg)
        except RelayerRejectionError:
            raise
        except Exception as exc:
            reason_code = extract_rejection_reason_code(str(exc))
            raise RelayerRejectionError(reason_code, str(exc)) from exc

    @staticmethod
    def build_commit_prereg_msg(
        prereg_id: str,
        protocol_hash: str,
        seed_count: int,
    ) -> dict[str, Any]:
        """Monta o payload JSON de `ExecuteMsg::CommitPrereg` compatível com o contrato CosmWasm."""
        return build_commit_prereg_msg(
            prereg_id=prereg_id,
            protocol_hash=protocol_hash,
            seed_count=seed_count,
        )

    def submit_commit_prereg(
        self,
        *,
        prereg_id: str,
        protocol_hash: str,
        seed_count: int,
    ) -> str:
        """Submete `CommitPrereg` diretamente à Juno (patrocinado via `x/feepay` com `--fees 0ujuno`)."""
        msg = self.build_commit_prereg_msg(
            prereg_id=prereg_id,
            protocol_hash=protocol_hash,
            seed_count=seed_count,
        )
        return self.submit_execute_msg(msg)

    def submit_anchor_receipt(
        self,
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        emitter_address: str,
        signature: bytes | str,
        model_id: str | None = None,
        chat_seed: str | None = None,
        functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
    ) -> str:
        """Submete `AnchorReceipt` diretamente à Juno (patrocinado via `x/feepay` com `--fees 0ujuno`)."""
        msg = self.build_anchor_receipt_msg(
            source_chain=source_chain,
            receipt_hash=receipt_hash,
            timestamp=timestamp,
            emitter_address=emitter_address,
            signature=signature,
            model_id=model_id,
            chat_seed=chat_seed,
            functional_evidence=functional_evidence,
        )
        return self.submit_execute_msg(msg)

    def _submit_via_junod(self, msg: dict[str, Any]) -> str:
        cmd = [
            DEFAULT_JUNOD_BIN,
            "tx",
            "wasm",
            "execute",
            self.contract_address,
            json.dumps(msg, separators=(",", ":"), sort_keys=True, allow_nan=False),
            "--from",
            self.relayer_key_name,
            "--chain-id",
            self.chain_id,
            "--node",
            self.rpc_url,
            "--gas",
            "250000",
            "--fees",
            FEEPAY_ZERO_FEE,
            "--output",
            "json",
            "-y",
        ]
        proc = self._runner(cmd, self.timeout_secs)
        stdout = (
            proc.stdout.decode("utf-8", errors="replace")
            if isinstance(proc.stdout, bytes)
            else (proc.stdout or "")
        )
        stderr = (
            proc.stderr.decode("utf-8", errors="replace")
            if isinstance(proc.stderr, bytes)
            else (proc.stderr or "")
        )
        combined = f"{stdout}\n{stderr}".strip()
        if proc.returncode != 0:
            reason_code = extract_rejection_reason_code(combined)
            raise RelayerRejectionError(reason_code, combined)
        from .juno_skill_mcp import strict_json_loads

        parsed = strict_json_loads(stdout)
        code = int(parsed.get("code", 0))
        if code != 0:
            raw_log = str(parsed.get("raw_log", combined))
            reason_code = extract_rejection_reason_code(raw_log)
            raise RelayerRejectionError(reason_code, raw_log)
        return str(parsed.get("txhash", ""))

    def smart_query(
        self,
        query_msg: dict[str, Any],
        *,
        contract_address: str | None = None,
    ) -> dict[str, Any]:
        """Executa uma consulta smart CosmWasm via Juno LCD REST API."""
        target_contract = (
            contract_address.strip()
            if isinstance(contract_address, str) and contract_address.strip()
            else self.contract_address
        )
        encoded = base64.b64encode(
            json.dumps(
                query_msg,
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            ).encode("utf-8")
        ).decode("ascii")
        quoted = urllib.parse.quote(encoded, safe="")
        url = f"{self.lcd_url}/cosmwasm/wasm/v1/contract/{target_contract}/smart/{quoted}"
        body = self._http_get(url, self.timeout_secs)
        return dict(body.get("data", body))

    def query_receipt(self, receipt_hash: str) -> dict[str, Any] | None:
        data = self.smart_query({"get_receipt": {"receipt_hash": receipt_hash}})
        return data.get("receipt")

    def query_anchor_state(self) -> dict[str, Any]:
        return self.smart_query({"get_anchor_state": {}})

    def query_liveness_envelope(
        self,
        *,
        now_secs: int | None = None,
        contract_address: str | None = None,
    ) -> LivenessEnvelopeSnapshot:
        """Consulta `QueryMsg::EvaluateLivenessEnvelope { now_secs }` no supervisor `x/clock` v2."""
        evaluated_now = (
            int(time.time())
            if now_secs is None
            else _parse_non_negative_int(now_secs, field_name="now_secs")
        )
        data = self.smart_query(
            {"evaluate_liveness_envelope": {"now_secs": evaluated_now}},
            contract_address=contract_address,
        )
        return LivenessEnvelopeSnapshot.from_query_response(data)

    def query_jail_recovery_capability(
        self,
        *,
        contract_address: str | None = None,
    ) -> JailRecoveryCapability:
        """Consulta `QueryMsg::JailRecoveryCapability {}` no supervisor `x/clock` v2."""
        data = self.smart_query(
            {"jail_recovery_capability": {}},
            contract_address=contract_address,
        )
        return JailRecoveryCapability.from_query_response(data)
